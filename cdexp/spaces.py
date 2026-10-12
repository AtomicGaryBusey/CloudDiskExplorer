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

import io
import struct
from dataclasses import dataclass, field

SPACES_PARTITION_TYPE = "e75caf8f-f680-4cee-afa3-b001e56efc2d"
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
class Space:
    id: int
    name: str
    size: int | None = None
    slab_size: int | None = None
    interleave_log2: int | None = None
    slabs: list = field(default_factory=list)   # (virtual units, column, disk id, physical units)

    @property
    def columns(self) -> int:
        return len({column for _, column, _, _ in self.slabs}) or 1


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
        if parts and part < parts:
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
            space_id = _varints(data, 10, 1)
            if not space_id:
                continue
            length = struct.unpack(">H", data[28:30])[0]
            name = data[30 : 30 + 2 * length].decode("utf-16-be", "replace").rstrip("\x00")
            space = Space(space_id[0], name)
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
            spaces[space.id] = space
        elif kind == 4:
            v = _varints(data, 1, 16)
            if len(v) >= 13:
                spaces.setdefault(v[2], Space(v[2], "")).slabs.append((v[7], v[8], v[11], v[12]))
    return Member(fh, meta[0x30:0x40], disks, spaces)


class VirtualDisk(io.RawIOBase):
    """A simple (striped) storage space as a read-only file object."""

    def __init__(self, members: list[Member], space_id: int, interleave: int):
        self.members = {m.disk_guid: m for m in members}
        reference = members[0]
        space = reference.spaces.get(space_id)
        if space is None or not space.slabs:
            raise SpacesError(f"space {space_id} has no slab allocations")
        self.space, self.interleave = space, interleave
        self.columns = space.columns
        self.slab_size = space.slab_size or UNIT
        self.size = space.size or 0
        self.row_size = self.columns * self.slab_size
        self.map = {}  # (row, column) -> (member, physical byte offset)
        for virtual_units, column, disk_id, physical_units in space.slabs:
            guid = reference.disks.get(disk_id)
            member = self.members.get(guid)
            if member is None:
                raise SpacesError(f"member disk {guid.hex() if guid else disk_id} of the pool is missing")
            row = virtual_units * UNIT // self.row_size
            self.map[(row, column)] = (member, (physical_units + DATA_START_UNITS) * UNIT)
        self._pos = 0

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
        row, within = divmod(offset, self.row_size)
        unit, unit_offset = divmod(within, self.interleave)
        column = unit % self.columns
        column_offset = (unit // self.columns) * self.interleave + unit_offset
        target = self.map.get((row, column))
        run = self.interleave - unit_offset
        if target is None:
            return None, 0, run  # unallocated: reads as zeros
        member, base = target
        return member, base + column_offset, run

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        self._pos = {io.SEEK_SET: 0, io.SEEK_CUR: self._pos, io.SEEK_END: self.size}[whence] + offset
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
    valid = [1 << log2 for log2 in range(12, 25) if _looks_valid(VirtualDisk(members, space.id, 1 << log2))]
    if len(valid) == 1:
        vdisk = VirtualDisk(members, space.id, valid[0])
        vdisk.interleave_verified = True
        return vdisk
    if not valid:
        raise SpacesError("could not verify the stripe layout of this space "
                          "(unsupported resiliency, missing member, or no recognizable volume inside)")
    raise SpacesError(f"stripe layout is ambiguous (interleaves {valid} all look valid); refusing to guess")


def open_space(spec: str, resolve, open_disk, cache_dir=None) -> VirtualDisk:
    """Open "spaces:NAME1+NAME2[#SpaceName]": member disks by saved name, URL or path."""
    from pathlib import Path

    from .disk import volumes

    body = spec[len("spaces:"):]
    body, _, space_name = body.partition("#")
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
    vdisk.owns_members = True
    vdisk._stats_source = first_disk
    vdisk.cache_path = None
    if getattr(first_disk, "cache_path", None) is not None:
        guids = "-".join(sorted(m.disk_guid.hex()[:8] for m in members))
        vdisk.cache_path = Path(first_disk.cache_path) / f"space-{vdisk.space.id}-{guids}"
        vdisk.cache_path.mkdir(parents=True, exist_ok=True)
    return vdisk
