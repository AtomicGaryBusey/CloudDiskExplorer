"""Windows Storage Spaces: reassemble a simple (striped) virtual disk from its member disks.

Storage Spaces is undocumented. This reader is based on the on-disk structures observed on Windows
Server 2022 (pool metadata version 0x0300) and verified by reading files with known SHA-256 hashes
back from a reassembled space (docs/findings/storage-spaces.md). Only the layout we could verify
is supported: simple spaces (striping, no mirror or parity) with one copy. Anything else is
reported, not guessed.

Each member disk has a GPT partition of type E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D. It starts with:

- "SPACEDB " header; bytes 0x30-0x40 are this member's disk GUID
- "SDBC" block at 4096
- 64-byte "SDBB" records from 4608: magic, record number, first record of the entry, part index,
  part count (big-endian), then 48 bytes of entry data. An entry spans `part count` records.

Entry data starts with a type byte; values are length-prefixed big-endian integers:

- type 2, physical disk: id at offset 8 (length-prefixed), disk GUID at 12..28
- type 3, storage space: id at offset 10, GUID at 12..28, name (u16 length + UTF-16BE) at 28,
  then the size and the slab size as length-prefixed integers, and log2(interleave)
- type 4, slab allocation: [_, _, space id, _, _, _, _, virtual offset (256 MiB units), column,
  _, _, disk id, physical offset (256 MiB units)]

Physical data starts 512 MiB into the member's pool partition (offset = (slab + 2) * 256 MiB).
"""

from __future__ import annotations

import errno
import io
import struct
from dataclasses import dataclass, field

from . import seeking

SPACES_PARTITION_TYPE = "e75caf8f-f680-4cee-afa3-b001e56efc2d"
MAX_PARTS = 64   # records one SDBB entry may span (those read here span 1 to 3; a 255-character name needs 12)
UNIT = 256 << 20
DATA_START_UNITS = 2


class SpacesError(Exception):
    pass


def _varints(data: bytes, start: int, limit: int = 32) -> list[int]:
    out, i = [], start
    while i < len(data) and len(out) < limit:
        n = data[i]
        i += 1
        if n > 8 or i + n > len(data):
            break
        out.append(int.from_bytes(data[i : i + n], "big"))
        i += n
    return out


@dataclass
class Slab:
    virtual: int        # virtual offset, 256 MiB units
    column: int
    disk: int           # pool disk id
    physical: int       # physical offset in the member's data area, 256 MiB units
    copy: int = 0
    length: int = 0     # 256 MiB units (0: unknown, use the space's slab size)
    owner: int = 0      # the object (type 3 record) the slab belongs to


@dataclass
class Space:
    id: int
    name: str
    size: int | None = None
    slab_size: int | None = None
    interleave_log2: int | None = None
    object_id: int | None = None                 # the named record's object id: the data slabs carry it
    resiliency: int | None = None                # 1 simple?, 2 mirror, 3 parity (from the named record)
    redundancy: int | None = None                # parity columns per row (PhysicalDiskRedundancy): 1 single, 2 dual
    groups: int | None = None                    # NumberOfGroups: LRC local groups of dual parity (1 = no LRC)
    slabs: list = field(default_factory=list)    # Slab

    def data_slabs(self) -> list:
        """The slabs of the space's data. A resilient space has more objects (a mirror's 256 MiB side area,
        a parity space's journal) whose slabs also start at virtual offset 0; they are not the data."""
        mine = [s for s in self.slabs if s.owner == self.object_id]
        return mine or self.slabs

    @property
    def columns(self) -> int:
        return len({s.column for s in self.data_slabs()}) or 1

    @property
    def copies(self) -> int:
        return len({s.copy for s in self.data_slabs()}) or 1


@dataclass
class Member:
    fh: io.RawIOBase          # the pool partition
    disk_guid: bytes
    disks: dict               # disk id -> GUID
    spaces: dict              # space id -> Space


def is_member(fh) -> bool:
    fh.seek(0)
    return fh.read(8) == b"SPACEDB "


def parse_member(fh) -> Member:
    fh.seek(0)
    meta = fh.read(1 << 20)
    if meta[:8] != b"SPACEDB ":
        raise SpacesError("not a Storage Spaces pool partition")
    if meta[4096:4100] != b"SDBC":
        raise SpacesError("SDBC block not found")
    entries: dict[int, list] = {}
    offset = 4608
    while offset + 64 <= len(meta) and meta[offset : offset + 4] == b"SDBB":
        record = meta[offset : offset + 64]
        _number, first = struct.unpack(">II", record[4:12])
        part, parts = struct.unpack(">HH", record[12:16])
        if parts and part < parts <= MAX_PARTS:   # a larger claim would allocate parts slots for each record
            entries.setdefault(first, [None] * parts)[part] = record[16:]
        offset += 64
    disks, spaces = {}, {}
    for parts in entries.values():
        if any(p is None for p in parts):
            continue
        data = b"".join(parts)
        kind = data[0]
        if kind == 2 and len(data) >= 28:
            disk_id = _varints(data, 8, 1)
            if disk_id:
                disks[disk_id[0]] = data[12:28]
        elif kind == 3 and len(data) >= 30:
            object_id = _varints(data, 8, 1)
            space_id = _varints(data, 10, 1)
            if not space_id:
                continue
            length = struct.unpack(">H", data[28:30])[0]
            name = data[30 : 30 + 2 * length].decode("utf-16-be", "replace").rstrip("\x00")
            if not name:
                spaces.setdefault(space_id[0], Space(space_id[0], ""))   # another object of the space
                continue
            space = spaces.setdefault(space_id[0], Space(space_id[0], ""))
            space.name = name
            space.object_id = object_id[0] if object_id else None
            # After the name: the space size and the slab size, each a length-prefixed integer that
            # is a whole number of 256 MiB units (other fields in between vary by version).
            sizes = []
            i = 30 + 2 * length
            while i < len(data) - 1 and len(sizes) < 2:
                n = data[i]
                if 4 <= n <= 8 and i + 1 + n <= len(data):
                    value = int.from_bytes(data[i + 1 : i + 1 + n], "big")
                    if value >= UNIT and value % UNIT == 0:
                        sizes.append(value)
                        i += 1 + n
                        continue
                i += 1
            if len(sizes) == 2:
                space.size, space.slab_size = sizes
                # Observed on Server 2022 (mirror, parity): 00 01 01 00 00, the resiliency (2 mirror, 3 parity),
                # four length-prefixed integers (redundancy, copies, groups, columns), then log2(interleave).
                if data[i : i + 5] == b"\x00\x01\x01\x00\x00" and i + 5 < len(data):
                    space.resiliency = data[i + 5]
                    end, tail = i + 6, []
                    while len(tail) < 4 and end < len(data) and data[end] <= 8:
                        tail.append(int.from_bytes(data[end + 1 : end + 1 + data[end]], "big"))
                        end += 1 + data[end]
                    if len(tail) == 4:
                        space.redundancy = tail[0]   # PhysicalDiskRedundancy: 1 single parity, 2 dual
                        space.groups = tail[2]       # NumberOfGroups: >1 means dual parity with LRC
                        if end < len(data) and 9 <= data[end] <= 28:
                            space.interleave_log2 = data[end]
        elif kind == 4:
            v = _varints(data, 1, 16)
            if len(v) >= 13:
                spaces.setdefault(v[2], Space(v[2], "")).slabs.append(
                    Slab(virtual=v[7], column=v[8], disk=v[11], physical=v[12], copy=v[9], length=v[5], owner=v[6]))
    return Member(fh, meta[0x30:0x40], disks, spaces)


class _ParityRebuild:
    """Stands in for the one missing member of a single-parity space. Reading `n` bytes at offset `rel` (relative to
    the missing column's slab) returns the XOR of the bytes at the same place in every other column's slab: in each
    row the data cells and their parity cell XOR to zero, so that is the missing cell, whether it held data or
    parity. Only as good as the parity: a write still in the write-back cache when the pool stopped is not in it."""

    def __init__(self, others: list):
        self.others = others        # [(Member, physical byte offset of that column's slab)]
        self.fh = self              # read() treats a column's member as `member.fh`
        self._pos = 0

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence != io.SEEK_SET or offset < 0:   # only VirtualDisk.read seeks here, always absolute
            raise OSError(errno.EINVAL, "invalid seek on a column rebuilt from parity")
        self._pos = offset
        return offset

    def read(self, n: int) -> bytes:
        acc = 0
        for member, base in self.others:
            member.fh.seek(base + self._pos)
            data = member.fh.read(n)
            if len(data) != n:
                raise SpacesError("short read from a member disk while rebuilding from parity")
            acc ^= int.from_bytes(data, "little")
        self._pos += n
        return acc.to_bytes(n, "little")


class VirtualDisk(io.RawIOBase):
    """A simple or mirror storage space as a read-only file object. Each slab of a mirror has a copy on another
    disk; reads use the lowest-numbered copy whose member disk was given (`prefer_copy` picks one)."""

    def __init__(self, members: list[Member], space_id: int, interleave: int):
        self.members = {m.disk_guid: m for m in members}
        reference = members[0]
        space = reference.spaces.get(space_id)
        if space is None or not space.slabs:
            raise SpacesError(f"space {space_id} has no slab allocations")
        slabs = space.data_slabs()
        self.space, self.interleave = space, interleave
        self.columns, self.copies = space.columns, space.copies
        lengths = {sl.length for sl in slabs if sl.length}
        if len(lengths) > 1:
            raise SpacesError(f"slabs of different sizes ({sorted(lengths)} x 256 MiB) in one space: not supported")
        self.slab_size = lengths.pop() * UNIT if lengths else (space.slab_size or UNIT)
        self.size = space.size or 0
        self.missing = {}   # pool disk id -> GUID of members not given
        self.prefer_copy = None
        self.parity = space.resiliency == 3
        if self.parity:
            self._init_parity(reference, slabs)
            self._pos = 0
            return
        self.row_size = self.columns * self.slab_size
        self.map = {}       # (row, column) -> [(copy, member, physical byte offset of the slab)], by copy
        needed = set()
        for sl in slabs:
            row = sl.virtual * UNIT // self.row_size
            needed.add((row, sl.column))
            guid = reference.disks.get(sl.disk)
            member = self.members.get(guid)
            if member is None:
                self.missing[sl.disk] = guid
                continue
            self.map.setdefault((row, sl.column), []).append((sl.copy, member, (sl.physical + DATA_START_UNITS) * UNIT))
        for copies in self.map.values():
            copies.sort(key=lambda c: c[0])
        lost = sorted(needed - set(self.map))
        if lost:
            names = ", ".join(g.hex() if g else str(d) for d, g in self.missing.items())
            raise SpacesError(f"member disk(s) {names} of the pool are missing, and no other copy holds "
                              f"{len(lost)} slab(s) of the space")
        self._pos = 0

    def _init_parity(self, reference, slabs):
        """Set up a parity space (resiliency 3). Data is striped round-robin across all `columns` columns
        (column = unit mod columns); each physical stripe row holds `data_columns` data units and the rest are
        rotating parity units, so the next row begins `data_columns` units later. Reading with every member present
        just takes the data units from their columns, so the parity is never needed.

        Only the parity-unit count differs: single parity has 1, plain dual parity 2 (rotating Reed-Solomon), and
        dual parity with Local Reconstruction Codes (NumberOfGroups g > 1, Windows' default from 11 columns) has
        g + 1 — one XOR parity per local group of data plus one global parity. Confirmed on Windows Server 2022
        images (position patterns; for 12-column LRC, row = unit // 9 matched every sampled block and unit // 10
        did not), identical to the layout documented by the independent woffko/ms-storage-spaces-linux-project RE
        project, and consistent with Microsoft's docs. See docs/forensics/storage-spaces-parity.md."""
        space = self.space
        self.redundancy = space.redundancy or 1
        self.groups = space.groups or 1
        if self.groups > 1:
            if self.redundancy != 2 or self.groups > self.columns // 2:
                raise SpacesError(f"parity space {space.name!r}: {self.groups} LRC groups with redundancy "
                                  f"{self.redundancy} over {self.columns} columns is not a layout Windows makes "
                                  "(corrupt or crafted metadata)")
            self.data_columns = self.columns - self.groups - 1
        else:
            if self.redundancy >= 2 and self.columns >= 11 and space.groups is None:
                # Windows uses LRC by default from 11 columns; without the group count the layout is unknown.
                raise SpacesError(f"{space.name or space.id} is a {self.columns}-column dual-parity space whose LRC "
                                  "group count could not be read from its metadata: not read")
            self.data_columns = self.columns - self.redundancy
        if self.data_columns < 1:
            raise SpacesError(f"parity space {space.name!r}: {self.columns} columns with redundancy "
                              f"{self.redundancy} leaves no data columns")
        # column -> (member, physical byte offset of its slab). One slab per column (one slab group) for now.
        self.columns_map = {}
        missing_columns = []
        for sl in slabs:
            if sl.column in self.columns_map or sl.column in missing_columns:
                raise SpacesError("parity space with more than one slab per column: not supported yet")
            guid = reference.disks.get(sl.disk)
            member = self.members.get(guid)
            if member is None:
                self.missing[sl.disk] = guid
                missing_columns.append(sl.column)
                continue
            self.columns_map[sl.column] = (member, (sl.physical + DATA_START_UNITS) * UNIT)
        self.rebuilt = []   # columns read back by XOR of the rest of their row
        if self.missing:
            names = ", ".join(g.hex() if g else str(d) for d, g in self.missing.items()) or "some"
            if len(missing_columns) != 1 or self.redundancy != 1 or self.groups != 1:
                raise SpacesError(f"parity space {space.name!r}: member disk(s) {names} missing; rebuilding from "
                                  "parity is supported for one missing disk of a single-parity space only")
            # One disk of a single-parity space: every row's cells (data and its one parity) XOR to zero, so the
            # missing cell is the XOR of the same row's cells on every other column.
            others = [self.columns_map[c] for c in sorted(self.columns_map)]
            self.columns_map[missing_columns[0]] = (_ParityRebuild(others), 0)
            self.rebuilt = missing_columns
        # crafted metadata must not map a virtual offset to the wrong physical place: require the data columns to
        # be exactly 0..columns-1, and never let the readable size exceed what the one slab group holds.
        if set(self.columns_map) != set(range(self.columns)):
            raise SpacesError(f"parity space {space.name!r}: columns {sorted(self.columns_map)} are not the "
                              f"expected 0..{self.columns - 1} (corrupt or crafted metadata)")
        self._rows = self.slab_size // self.interleave        # physical stripe rows per column
        self.row_size = self.data_columns * self.slab_size    # virtual bytes in the single slab group
        if self.size > self.row_size:
            self.size = self.row_size                         # clamp a metadata size larger than the slabs hold

    def _locate_parity(self, offset: int):
        """Map a virtual byte offset to (member, physical byte offset, run). Data unit `unit` is on column
        `unit mod columns` at physical row `unit // data_columns` of that column's slab (data_columns = columns -
        redundancy data units per physical row); the parity cells of each row are elsewhere and never read here."""
        unit, within = divmod(offset, self.interleave)
        row = unit // self.data_columns
        if row >= self._rows:                                 # past the slab (only on malformed metadata): zeros
            return None, 0, self.interleave - within
        column = unit % self.columns
        member, base = self.columns_map[column]
        return member, base + row * self.interleave + within, self.interleave - within

    def describe(self) -> str:
        if getattr(self, "parity", False):
            kind = {1: "single-parity", 2: "dual-parity"}.get(self.redundancy, f"{self.redundancy}-redundancy parity")
            if self.groups > 1:
                kind += f" (LRC, {self.groups} groups)"
            text = (f"Storage Spaces {kind} space {self.space.name!r}, {self.columns} columns "
                    f"({self.data_columns} data + {self.columns - self.data_columns} parity), "
                    f"{self.interleave >> 10} KiB interleave")
            if self.rebuilt:
                text += (f"; member disk missing: column {self.rebuilt[0]} is RECONSTRUCTED from parity (XOR of the "
                         "other columns), correct only where the parity was up to date when the pool stopped")
            return text
        kind = {1: "simple", 2: "two-way mirror", 3: "three-way mirror"}.get(self.copies, f"{self.copies}-copy mirror")
        text = (f"Storage Spaces {kind} space {self.space.name!r}, {self.columns} column"
                f"{'s' if self.columns > 1 else ''}, {self.interleave >> 10} KiB interleave")
        if self.prefer_copy is not None:
            text += f"; copy {self.prefer_copy} only"
        if self.missing:
            text += f"; {len(self.missing)} member disk(s) missing, read from the other copies"
        return text

    def compare_copies(self, chunk: int = 1 << 20, progress=None) -> list[tuple[int, int]]:
        """Virtual (offset, length) ranges, in interleave units, where the copies of a mirror differ."""
        out = []
        for (row, column), copies in sorted(self.map.items()):
            if len(copies) < 2:
                continue
            for start in range(0, self.slab_size, chunk):
                blocks = []
                for _copy, member, base in copies:
                    member.fh.seek(base + start)
                    blocks.append(member.fh.read(chunk))
                if all(b == blocks[0] for b in blocks[1:]):
                    continue
                for at in range(0, chunk, self.interleave):
                    piece = [b[at:at + self.interleave] for b in blocks]
                    if any(p != piece[0] for p in piece[1:]):
                        in_column = start + at
                        unit = (in_column // self.interleave) * self.columns + column
                        out.append((row * self.row_size + unit * self.interleave, self.interleave))
            if progress:
                progress(row, column)
        return out

    @property
    def stats(self):
        return self._stats_source.stats

    @property
    def allocated(self):
        return None

    def prefetch_ranges(self, ranges, progress=None) -> int:
        """Translate virtual ranges to member-disk ranges and prefetch them there."""
        per_disk: dict[int, list] = {}
        disks = {}
        for offset, length in ranges:
            end = offset + length
            while offset < end:
                member, physical, run = self._locate(offset)
                take = min(run, end - offset)
                if member is not None:
                    parent = getattr(member.fh, "parent", None)
                    if parent is not None and hasattr(parent, "prefetch_ranges"):
                        disks[id(parent)] = parent
                        per_disk.setdefault(id(parent), []).append((member.fh.offset + physical, take))
                offset += take
        return sum(disks[key].prefetch_ranges(r) for key, r in per_disk.items())

    def close(self):
        # Only the disk returned by open_space owns the members; candidate disks built while
        # verifying the layout are garbage-collected (and closed) without touching them.
        for member in (self.members.values() if getattr(self, "owns_members", False) else ()):
            parent = getattr(member.fh, "parent", None)
            if parent is not None and not parent.closed:
                parent.close()
        super().close()

    def _locate(self, offset: int) -> tuple[Member | None, int, int]:
        if getattr(self, "parity", False):
            return self._locate_parity(offset)
        row, within = divmod(offset, self.row_size)
        unit, unit_offset = divmod(within, self.interleave)
        column = unit % self.columns
        column_offset = (unit // self.columns) * self.interleave + unit_offset
        copies = self.map.get((row, column))
        run = self.interleave - unit_offset
        if not copies:
            return None, 0, run  # unallocated: reads as zeros
        chosen = next((c for c in copies if c[0] == self.prefer_copy), copies[0])
        _copy, member, base = chosen
        return member, base + column_offset, run

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        self._pos = seeking.position(self._pos, self.size, offset, whence)
        return self._pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self._pos
        n = max(0, min(n, self.size - self._pos))
        out = bytearray()
        while n:
            member, physical, run = self._locate(self._pos)
            take = min(n, run)
            if member is None:
                out += bytes(take)
            else:
                member.fh.seek(physical)
                data = member.fh.read(take)
                if len(data) != take:
                    raise SpacesError("short read from a member disk")
                out += data
            self._pos += take
            n -= take
        return bytes(out)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)


def _looks_valid(vdisk: VirtualDisk) -> bool:
    """Check structures spread far across the space, so a wrong interleave can't pass.

    The GPT header, then for every partition: a BitLocker volume's three metadata blocks (offsets in
    its header, each must start with "-FVE-FS-"), or an NTFS volume's $MFT ("FILE") and backup boot
    sector. Partitions without such structures don't count.
    """
    vdisk.seek(512)
    header = vdisk.read(92)
    if header[:8] != b"EFI PART":
        return False
    entries_lba, count, entry_size = struct.unpack_from("<QII", header, 72)
    if entry_size not in (128, 256, 512):   # the entry size is evidence: anything else would read that much
        return False
    vdisk.seek(entries_lba * 512)
    table = vdisk.read(min(count, 128) * entry_size)
    checked = 0
    for i in range(min(count, 128)):
        entry = table[i * entry_size : (i + 1) * entry_size]
        if entry[:16] == bytes(16):
            continue
        first_lba = struct.unpack_from("<Q", entry, 32)[0]
        start = first_lba * 512
        vdisk.seek(start)
        boot = vdisk.read(512)
        if boot[3:11] == b"-FVE-FS-":
            headers = []
            for offset in struct.unpack_from("<QQQ", boot, 0xB0):
                vdisk.seek(start + offset)
                headers.append(vdisk.read(64))
            # Each metadata block starts with "-FVE-FS-" and the three copies describe one volume.
            if any(h[:8] != b"-FVE-FS-" for h in headers) or len({h[16:32] for h in headers}) != 1:
                return False
            checked += 1
        elif boot[3:11] == b"NTFS    ":
            sector = struct.unpack_from("<H", boot, 0x0B)[0]
            cluster = sector * boot[0x0D]
            total = struct.unpack_from("<Q", boot, 0x28)[0]
            mft, mirror = struct.unpack_from("<QQ", boot, 0x30)
            vdisk.seek(start + mft * cluster)
            record0 = vdisk.read(1024)
            vdisk.seek(start + mirror * cluster)
            mirror0 = vdisk.read(1024)
            vdisk.seek(start + total * sector)
            backup = vdisk.read(512)
            # Record 0 must be the $MFT itself (segment number 0 at 0x2C), equal to its copy in
            # $MFTMirr at a distant offset, and the backup boot sector must equal the boot sector.
            if record0[:4] != b"FILE" or struct.unpack_from("<I", record0, 0x2C)[0] != 0:
                return False
            if record0 != mirror0 or backup != boot:
                return False
            # Structure offsets are aligned to large powers of two, where every candidate interleave
            # maps alike. MFT records are not: each stores its own segment number (0x2C), so read
            # the first MiBs of the MFT (crossing many stripe units) and require every record found
            # there to sit at its own position.
            vdisk.seek(start + mft * cluster)
            span = vdisk.read(4 << 20)
            consistent = 0
            for index in range(len(span) // 1024):
                record = span[index * 1024 : index * 1024 + 48]
                if record[:4] != b"FILE" or not struct.unpack_from("<H", record, 0x16)[0] & 1:
                    continue  # unused records (e.g. reserved 16-23) may store segment number 0
                if struct.unpack_from("<I", record, 0x2C)[0] != index:
                    return False
                consistent += 1
            if consistent < 16:
                return False
            checked += 1
    return checked > 0


def assemble(members: list[Member], space_name: str | None = None) -> VirtualDisk:
    """Reassemble a storage space, choosing the interleave that the stored structures confirm."""
    candidates = {}
    for space in members[0].spaces.values():
        if space.slabs and space.name and (space_name is None or space.name == space_name):
            candidates[space.id] = space
    if not candidates:
        names = [s.name for s in members[0].spaces.values() if s.name]
        raise SpacesError(f"no storage space {space_name!r} in this pool; spaces: {', '.join(names) or 'none'}")
    if len(candidates) > 1:
        raise SpacesError("the pool has several spaces; choose one by name: "
                          + ", ".join(s.name for s in candidates.values()))
    space = next(iter(candidates.values()))
    if space.resiliency == 3:   # parity: the interleave is recorded in the metadata, so no search is needed
        interleave = 1 << (space.interleave_log2 or 18)
        vdisk = VirtualDisk(members, space.id, interleave)
        vdisk.interleave_verified = True
        return vdisk
    if space.columns == 1:   # one column: every interleave maps alike; take the recorded one, verify the volume
        interleave = 1 << (space.interleave_log2 or 16)
        vdisk = VirtualDisk(members, space.id, interleave)
        if not _looks_valid(vdisk):
            raise SpacesError("could not verify the layout of this space (no recognizable volume inside)")
        vdisk.interleave_verified = True
        return vdisk
    VirtualDisk(members, space.id, 1 << 16)   # refuses parity and missing slabs before the search
    valid = [1 << log2 for log2 in range(12, 25) if _looks_valid(VirtualDisk(members, space.id, 1 << log2))]
    if len(valid) > 1 and space.interleave_log2 and (1 << space.interleave_log2) in valid:
        valid = [1 << space.interleave_log2]   # several pass; the recorded one is among them
    if len(valid) == 1:
        vdisk = VirtualDisk(members, space.id, valid[0])
        vdisk.interleave_verified = True
        return vdisk
    if not valid:
        raise SpacesError("could not verify the stripe layout of this space "
                          "(unsupported resiliency, missing member, or no recognizable volume inside)")
    raise SpacesError(f"stripe layout is ambiguous (interleaves {valid} all look valid); refusing to guess")


def open_space(spec: str, resolve, open_disk, cache_dir=None) -> VirtualDisk:
    """Open "spaces:NAME1+NAME2[#SpaceName[,copy=N]]": member disks by saved name, URL or path; copy=N reads a
    mirror's copy N only."""
    from pathlib import Path

    from .disk import volumes

    body = spec[len("spaces:"):]
    body, _, space_name = body.partition("#")
    space_name, _, copy = space_name.partition(",copy=")
    if copy and not copy.isdigit():
        raise SpacesError(f"copy={copy!r}: a copy number (0, 1, ...)")
    members = []
    first_disk = None
    for name in [n for n in body.split("+") if n]:
        disk = open_disk(resolve(name), cache_dir=cache_dir)
        first_disk = first_disk or disk
        for vol in volumes(disk, detect=False):
            if is_member(vol.fh):
                members.append(parse_member(vol.fh))
                break
        else:
            raise SpacesError(f"{name} has no Storage Spaces pool partition")
    if not members:
        raise SpacesError("no member disks given")
    vdisk = assemble(members, space_name or None)
    if copy and getattr(vdisk, "parity", False):
        raise SpacesError("copy= selects a mirror copy; a parity space has no copies")
    if copy:
        wanted = int(copy)
        if any(all(c[0] != wanted for c in copies) for copies in vdisk.map.values()):
            raise SpacesError(f"copy {wanted} is not present for every slab (copies: {vdisk.copies}; a member "
                              "holding it may be missing)")
        vdisk.prefer_copy = wanted
    vdisk.owns_members = True
    vdisk._stats_source = first_disk
    vdisk.cache_path = None
    if getattr(first_disk, "cache_path", None) is not None:
        guids = "-".join(sorted(m.disk_guid.hex()[:8] for m in members))
        suffix = f"-copy{vdisk.prefer_copy}" if vdisk.prefer_copy is not None else ""
        vdisk.cache_path = Path(first_disk.cache_path) / f"space-{vdisk.space.id}-{guids}{suffix}"
        vdisk.cache_path.mkdir(parents=True, exist_ok=True)
    return vdisk
