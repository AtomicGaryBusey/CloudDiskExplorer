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
- type 4, slab allocation: four integers (the third groups the records of a space), a flags byte (0x04 on a
  cache or journal object's extents), then slab count, owner object, virtual slab (256 MiB units), column, copy,
  stale marker, disk id, physical slab (256 MiB units)

Physical data starts 512 MiB into the member's pool partition (offset = (slab + 2) * 256 MiB).
"""

from __future__ import annotations

import bisect
import errno
import io
import struct
import zlib
from dataclasses import dataclass, field

from . import seeking
from .unread import answered

SPACES_PARTITION_TYPE = "e75caf8f-f680-4cee-afa3-b001e56efc2d"
MAX_PARTS = 64   # records one SDBB entry may span (those read here span 1 to 3; a 255-character name needs 12)
UNIT = 256 << 20
DATA_START_UNITS = 2


class SpacesError(Exception):
    pass


class SpacesDamage(SpacesError, OSError):
    """A read of a space that cannot be answered: an OSError, as every failed read of a volume is."""


def _varint_run(data: bytes, start: int, limit: int = 32) -> tuple[list[int], int]:
    """Up to `limit` length-prefixed big-endian integers from `start`, and where they end."""
    out, i = [], start
    while i < len(data) and len(out) < limit:
        n = data[i]
        if n > 8 or i + 1 + n > len(data):
            break
        out.append(int.from_bytes(data[i + 1 : i + 1 + n], "big"))
        i += 1 + n
    return out, i


def _varints(data: bytes, start: int, limit: int = 32) -> list[int]:
    return _varint_run(data, start, limit)[0]


def _extent(data: bytes):
    """(sequence, Slab) of an extent record (type 4): four integers, a flags byte (0x04 on the extents of a cache or
    journal object, 0x01 on a copy being regenerated), then slab count, owner object, virtual slab, column, copy,
    stale marker (0xffffffff; 1 seen on a lost disk's copy during a repair), disk and physical slab. None for a record
    cut short."""
    head, i = _varint_run(data, 1, 4)
    if len(head) < 4 or i >= len(data):
        return None
    v, _ = _varint_run(data, i + 1, 8)
    if len(v) < 8:
        return None
    count, owner, virtual, column, copy, stale, disk, physical = v
    return head[2], Slab(virtual=virtual, column=column, disk=disk, physical=physical, copy=copy, length=count,
                         owner=owner, flags=data[i], stale=stale)


NOT_STALE = 0xFFFFFFFF     # an extent's stale marker on every copy Windows reads


@dataclass
class Slab:
    virtual: int        # virtual offset, 256 MiB units
    column: int
    disk: int           # pool disk id
    physical: int       # physical offset in the member's data area, 256 MiB units
    copy: int = 0
    length: int = 0     # 256 MiB units (0: unknown, use the space's slab size)
    owner: int = 0      # the object (type 3 record) the slab belongs to
    flags: int = 0      # 0x01: a copy being regenerated (seen on a repair's new copy); 0x04: a cache or journal object
    stale: int = NOT_STALE  # anything else: a copy Windows no longer trusts (seen as 1 on a lost disk's copy)

    @property
    def marked(self) -> str | None:
        """Why Windows would not read this copy, or None: 'being regenerated' or 'stale'."""
        if self.flags & 0x01:
            return "being regenerated"
        if self.stale != NOT_STALE:
            return "stale"
        return None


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
    guid: bytes = b""                            # as the named record stores it
    provisioning: int | None = None              # 1 thin, 2 fixed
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
    sequence: int = -1        # the update sequence of its configuration copy (-1: it holds none)
    objects: dict = field(default_factory=dict)   # object id -> (columns, log2(interleave)) of a space or child


def is_member(fh) -> bool:
    from .unread import soft

    fh = soft(fh)
    fh.seek(0)
    return fh.read(8) == b"SPACEDB "


_PREFIXES = (b"\x01\x01\x00\x00", b"\x01\x00\x01\x00\x00")   # record versions 16 and 17, before the resiliency


def _parent(data: bytes):
    """(object id, parent object id) of a space or child space record (_object), or None."""
    found = _object(data)
    return found[:2] if found else None


def _object(data: bytes):
    """(object id, parent object id, columns, log2(interleave), provisioning) of a space (type 3) or child space
    (type 6) record, read field by field as woffko lays it out: id, sequence, GUID, name, description, three bytes (0, internal, role), on type 3 size and number,
    provisioning, allocation unit, a byte, the version's prefix, resiliency, redundancy, copies, groups, columns,
    log2(interleave); then on type 3 the cache size, three integers, a security descriptor (length byte), an integer
    and the parent, on type 6 an integer and the parent. None where the record does not parse so."""
    kind = data[0]
    head, i = _varint_run(data, 8, 2)
    if len(head) < 2 or i + 18 > len(data):
        return None
    i += 16                                                   # GUID
    for _ in range(2):                                        # name, description: u16 count + UTF-16BE
        if i + 2 > len(data):
            return None
        i += 2 + 2 * struct.unpack_from(">H", data, i)[0]
    i += 3
    if kind == 3:
        v, i = _varint_run(data, i, 2)
        if len(v) < 2:
            return None
    provisioning = data[i] if i < len(data) else None         # 1 thin, 2 fixed
    i += 1
    v, i = _varint_run(data, i, 1)
    i += 1
    prefix = next((p for p in _PREFIXES if data[i:i + len(p)] == p), None)
    if not v or prefix is None:
        return None
    v, i = _varint_run(data, i + len(prefix) + 1, 4)
    if len(v) < 4 or i >= len(data):
        return None
    columns, interleave_log2 = v[3], data[i]
    i += 1
    if kind == 3:
        v, i = _varint_run(data, i, 4)
        if len(v) < 4 or i >= len(data):
            return None
        i += 1 + data[i]                                      # security descriptor
        v, i = _varint_run(data, i, 2)
    else:
        v, i = _varint_run(data, i, 2)
    return (head[0], v[1], columns, interleave_log2, provisioning) if len(v) == 2 else None


def parse_member(fh) -> Member:
    fh.seek(0)
    meta = fh.read(1 << 20)
    if meta[:8] != b"SPACEDB ":
        raise SpacesError("not a Storage Spaces pool partition")
    if meta[4096:4100] != b"SDBC":
        # Windows keeps the pool configuration on some disks of a large pool only (5 of 17 seen): a member
        # without a copy still holds data, and the configuration comes from another member
        return Member(fh, meta[0x30:0x40], {}, {})
    if len(meta) < 4096 + 0x48:     # the copy's update sequence, read below (the engineering review's D-501)
        raise SpacesError("the pool's configuration copy is cut short")
    entries: dict[int, list] = {}
    disagreeing: set[int] = set()   # records whose parts claim different counts: not whole, left out as a gap is
    offset = 4608
    while offset + 64 <= len(meta) and meta[offset : offset + 4] == b"SDBB":
        record = meta[offset : offset + 64]
        _number, first = struct.unpack(">II", record[4:12])
        part, parts = struct.unpack(">HH", record[12:16])
        if parts and part < parts <= MAX_PARTS:   # a larger claim would allocate parts slots for each record
            held = entries.setdefault(first, [None] * parts)
            if len(held) != parts:              # another part said another count: an IndexError before (D-501)
                disagreeing.add(first)
            else:
                held[part] = record[16:]
        offset += 64
    disks, spaces, extents, parents, objects = {}, {}, [], {}, {}
    for first, parts in entries.items():
        if first in disagreeing or any(p is None for p in parts):
            continue
        data = b"".join(parts)
        kind = data[0]
        if kind in (3, 6):
            found = _object(data)
            if found is not None:
                objects[found[0]] = found[2:4]
                if found[1]:
                    parents[found[0]] = found[1]
        if kind == 2 and len(data) >= 28:
            disk_id = _varints(data, 8, 1)
            if disk_id:
                disks[disk_id[0]] = data[12:28]
        elif kind == 3 and len(data) >= 30:
            # object id and sequence (length-prefixed: an id above 255 takes two bytes), GUID, name
            head, at = _varint_run(data, 8, 2)
            if len(head) < 2 or at + 18 > len(data):
                continue
            object_id, space_id = head
            length = struct.unpack(">H", data[at + 16:at + 18])[0]
            name = data[at + 18:at + 18 + 2 * length].decode("utf-16-be", "replace").rstrip("\x00")
            if not name:
                spaces.setdefault(space_id, Space(space_id, ""))   # another object of the space
                continue
            space = spaces.setdefault(space_id, Space(space_id, ""))
            space.name = name
            space.object_id = object_id
            space.guid = bytes(data[at:at + 16])
            walked = found[4] if kind == 3 and found is not None and found[0] == object_id else None
            # After the name: the space size and the slab size, each a length-prefixed integer that
            # is a whole number of 256 MiB units (other fields in between vary by version).
            if walked in (1, 2):
                space.provisioning = walked
            sizes = []
            i = at + 18 + 2 * length
            while i < len(data) - 1 and len(sizes) < 2:
                n = data[i]
                if 4 <= n <= 8 and i + 1 + n <= len(data):
                    value = int.from_bytes(data[i + 1 : i + 1 + n], "big")
                    if value >= UNIT and value % UNIT == 0:
                        if sizes and data[i - 1] in (1, 2) and walked not in (1, 2):
                            # the byte before the allocation unit, where the record did not parse field by field
                            # (that guess read a fixed 3 GiB simple space as thin: research log 91)
                            space.provisioning = data[i - 1]
                        sizes.append(value)
                        i += 1 + n
                        continue
                i += 1
            if len(sizes) == 2:
                space.size, space.slab_size = sizes
                # A byte, then a prefix that depends on the record version (byte 1): 01 01 00 00 in version 16
                # (Server 2022, Windows 11 24H2), 01 00 01 00 00 in version 17 (pool version 29, Windows 11 build
                # 26300). Then the resiliency (2 mirror, 3 parity), four length-prefixed integers (redundancy,
                # copies, groups, columns) and log2(interleave).
                prefix = next((p for p in (b"\x00\x01\x01\x00\x00", b"\x00\x01\x00\x01\x00\x00")
                               if data[i : i + len(p)] == p), None)
                if prefix is not None and i + len(prefix) < len(data):
                    space.resiliency = data[i + len(prefix)]
                    end, tail = i + len(prefix) + 1, []
                    while len(tail) < 4 and end < len(data) and data[end] <= 8:
                        tail.append(int.from_bytes(data[end + 1 : end + 1 + data[end]], "big"))
                        end += 1 + data[end]
                    if len(tail) == 4:
                        space.redundancy = tail[0]   # PhysicalDiskRedundancy: 1 single parity, 2 dual
                        space.groups = tail[2]       # NumberOfGroups: >1 means dual parity with LRC
                        if end < len(data) and 9 <= data[end] <= 28:
                            space.interleave_log2 = data[end]
        elif kind == 4:
            extent = _extent(data)
            if extent is not None:
                extents.append(extent)
    # An extent belongs to the object that owns it: a space's own data, or a hidden object under it (its write-back
    # cache, a cache container's child, a parity journal), which names its parent object. So each extent goes to the
    # space whose object its owner is or descends from. Records written in one database update share a sequence
    # number, but a space's extents are not all written in one: a thin space's rows as they are first written, a
    # cache copy moved by a repair. An owner whose descent is unknown stays with the group of its own sequence.
    named = {sp.object_id: sid for sid, sp in spaces.items() if sp.object_id is not None}

    def space_of(owner):
        for _ in range(16):
            if owner in named:
                return named[owner]
            owner = parents.get(owner)
            if owner is None:
                return None
        return None

    for sequence, slab in extents:
        sid = space_of(slab.owner)
        sid = sequence if sid is None else sid
        spaces.setdefault(sid, Space(sid, "")).slabs.append(slab)
    return Member(fh, meta[0x30:0x40], disks, spaces, struct.unpack_from(">Q", meta, 4096 + 0x40)[0], objects)


@dataclass
class _Run:
    """Rows `row`..`row + rows - 1` of a parity space, held by one extent per column: column -> (member, physical
    byte offset of the extent)."""
    row: int
    rows: int
    columns: dict


class _ParityRebuild:
    """Stands in for one missing member of a parity space and rebuilds its DATA cells (reads never need its parity
    cells). In stripe s the parity block starts at column P = (C - r - r*s) mod C (r = parity units), data index i is
    at column (P + r + i) mod C, and parity unit j is at column (P + j) mod C. The data indices are split into g
    consecutive groups (the first D mod g one larger; g = 1 without LRC), and parity unit j < g is the XOR of group j.
    So a missing data cell is the XOR of its group's other data cells and that group's XOR parity — never the
    Reed-Solomon / global parity unit. With one group and one parity unit (single parity) that is the whole row.
    Only as good as the parity: a write still in the write-back cache when the pool stopped is not in it."""

    def __init__(self, column: int, columns_map: dict, columns: int, data_columns: int, groups: int, interleave: int):
        self.column, self.columns_map = column, columns_map
        self.c, self.d, self.g, self.il = columns, data_columns, groups, interleave
        self.r = columns - data_columns
        self.fh = self              # read() treats a column's member as `member.fh`
        self._pos = 0

    def _sources(self, stripe: int) -> list:
        """The columns whose cells in `stripe` XOR to this column's data cell."""
        c, d, r, g = self.c, self.d, self.r, self.g
        first = (stripe * d) % c                          # column of data index 0 (= P + r)
        k = (self.column - first) % c                     # this column's data index in the stripe
        if k >= d:
            raise SpacesError("a parity cell of a missing member was asked for: only data cells are read")
        start = 0
        for group in range(g):
            size = d // g + (group < d % g)
            if start <= k < start + size:
                break
            start += size
        parity = (first - r + group) % c                  # parity unit `group` = this group's XOR parity
        return [(first + i) % c for i in range(start, start + size) if i != k] + [parity]

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence != io.SEEK_SET or offset < 0:   # only VirtualDisk.read seeks here, always absolute
            raise OSError(errno.EINVAL, "invalid seek on a column rebuilt from parity")
        self._pos = offset
        return offset

    def read(self, n: int) -> bytes:
        stripe, within = divmod(self._pos, self.il)
        if within + n > self.il:
            raise SpacesError("a read across a stripe unit of a column rebuilt from parity")
        acc = 0
        for column in self._sources(stripe):
            member, base = self.columns_map[column]
            member.fh.seek(base + self._pos)
            data = member.fh.read(n)
            if len(data) != n:
                raise SpacesDamage("short read from a member disk while rebuilding from parity")
            acc ^= int.from_bytes(data, "little")
        self._pos += n
        return acc.to_bytes(n, "little")


class _DualRebuild:
    """Stands in for one of two missing members of a dual-parity or LRC space and rebuilds its DATA cells. In stripe
    s data index i is in column (first + i) % C, first = (s * d) % C, local parity j in (first - r + j) % C and the
    global parity in (first - r + g) % C. With x this column's data index (group G) and y the other missing column:
    - y not in G's XOR equation (a data unit of another group, or a parity unit other than G's local one): G's XOR;
    - y is G's local parity: the global parity, D_x = c_x^-1 (Q + sum of c_k D_k over the other data units);
    - y is a data unit of G: both equations, D_x = (c_x + c_y)^-1 (S_Q + c_y S_P), with S_P = G's local parity plus
      its other data units and S_Q = Q plus c_k D_k over every other data unit (all over GF(16), + is XOR).
    The global parity's code works on whole logical sectors, so a read is widened to sector bounds. Only as good as
    the parity: a write still in the write-back cache when the pool stopped is not in it."""

    def __init__(self, column: int, other: int, columns_map: dict, vdisk, weights: list):
        self.column, self.other, self.columns_map, self.vdisk, self.weights = column, other, columns_map, vdisk, weights
        self.c, self.d, self.g, self.il = vdisk.columns, vdisk.data_columns, vdisk.groups, vdisk.interleave
        self.r = self.c - self.d
        self.sizes = [self.d // self.g + (k < self.d % self.g) for k in range(self.g)]
        self.fh = self              # read() treats a column's member as `member.fh`
        self._pos = 0

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence != io.SEEK_SET or offset < 0:   # only VirtualDisk.read seeks here, always absolute
            raise OSError(errno.EINVAL, "invalid seek on a column rebuilt from parity")
        self._pos = offset
        return offset

    def _cell(self, column: int, at: int, n: int) -> int:
        member, base = self.columns_map[column]
        member.fh.seek(base + at)
        data = member.fh.read(n)
        if len(data) != n:
            raise SpacesDamage("short read from a member disk while rebuilding from parity")
        return int.from_bytes(data, "little")

    def read(self, n: int) -> bytes:
        stripe, within = divmod(self._pos, self.il)
        if within + n > self.il:
            raise SpacesError("a read across a stripe unit of a column rebuilt from parity")
        c, d, r, g = self.c, self.d, self.r, self.g
        first = (stripe * d) % c
        x = (self.column - first) % c
        if x >= d:
            raise SpacesError("a parity cell of a missing member was asked for: only data cells are read")
        group, start = 0, 0
        while not start <= x < start + self.sizes[group]:
            start += self.sizes[group]
            group += 1
        members = range(start, start + self.sizes[group])
        local = (first - r + group) % c
        y = (self.other - first) % c                  # the other missing column's place in this stripe
        cell = stripe * self.il
        if self.other != local and not (y < d and y in members):
            acc = self._cell(local, cell + within, n)  # G's XOR has every other term
            for i in members:
                if i != x:
                    acc ^= self._cell((first + i) % c, cell + within, n)
            self._pos += n
            return acc.to_bytes(n, "little")
        sector = self.vdisk._code_sector()
        lo, hi = within // sector * sector, -(-(within + n) // sector) * sector
        length = hi - lo

        def packets(column):
            return _rs_packets(self._cell(column, cell + lo, length).to_bytes(length, "little"), sector)

        def plus(a, b):
            return [p ^ q for p, q in zip(a, b)]

        sq = packets((first - r + g) % c)              # S_Q: Q plus c_k D_k over the data units known
        for i in range(d):
            if i != x and not (y < d and i == y):
                sq = plus(sq, _rs_times(self.weights[i], packets((first + i) % c)))
        if self.other == local:
            out = _rs_times(_gf16_inverse(self.weights[x]), sq)
        else:
            sp = packets(local)                        # S_P: G's local parity plus its other known data units
            for i in members:
                if i not in (x, y):
                    sp = plus(sp, packets((first + i) % c))
            cy = self.weights[y]
            out = _rs_times(_gf16_inverse(self.weights[x] ^ cy), plus(sq, _rs_times(cy, sp)))
        data = _rs_unpackets(out, length, sector)[within - lo:within - lo + n]
        self._pos += n
        return data


LOG_MAGIC = b"SPACELOG"
SECTOR = 512
_TAIL = SECTOR - 2              # each sector of a log record ends in a u16 tag; the bytes it replaced are kept
_FIRST, _LAST = 0x40, 0x20      # tag bits of a record's first and last sector
_MAX_RECORD = 64 << 20
_POSITION = 0xFFFFFFFF          # an LSN's low 32 bits: its sector in the log; the high bits count the log's laps


class _LogRecord:
    """The data of one write-back cache record, read as a file: the sector-end bytes the log's tags replaced are
    put back from the record's saved-bytes array."""

    def __init__(self, source, data_at: int, saved: bytes):
        self.source, self.data_at, self.saved = source, data_at, saved
        self.fh = self          # VirtualDisk.read reads `member.fh`
        self._pos = 0

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence != io.SEEK_SET or offset < 0:   # only VirtualDisk.read seeks here, always absolute
            raise OSError(errno.EINVAL, "invalid seek in a write-back cache record")
        self._pos = offset
        return offset

    def read(self, n: int) -> bytes:
        self.source.seek(self.data_at + self._pos)
        raw = bytearray(self.source.read(n))
        for sector in range(self._pos // SECTOR, (self._pos + len(raw) + SECTOR - 1) // SECTOR):
            for i in range(2):
                at = sector * SECTOR + _TAIL + i - self._pos
                if 0 <= at < len(raw):
                    raw[at] = self.saved[2 * sector + i]
        self._pos += len(raw)
        return bytes(raw)


def _unstamp(raw: bytearray, header_sectors: int) -> bytes | None:
    """Check a log record's sector tags and put back the bytes they replaced, the header's first (the array of
    saved bytes, one u16 per sector at the offset in 0x3c, is in the header). The saved bytes of the data sectors,
    or None where the tags are not those of one whole record."""
    sectors = len(raw) // SECTOR
    tags = [int.from_bytes(raw[s * SECTOR + _TAIL:s * SECTOR + SECTOR], "little") for s in range(sectors)]
    low = tags[0] & ~(_FIRST | _LAST)
    for s, tag in enumerate(tags):
        want = (_FIRST if s == 0 else 0) | (_LAST if s == sectors - 1 else 0) | low
        if tag != want:
            return None
    saved_at = struct.unpack_from("<I", raw, 0x3C)[0]
    if saved_at < 0x48 or saved_at + 2 * sectors > header_sectors * SECTOR:
        return None
    for s in range(header_sectors):
        raw[s * SECTOR + _TAIL:s * SECTOR + SECTOR] = raw[saved_at + 2 * s:saved_at + 2 * s + 2]
    return bytes(raw[saved_at + 2 * header_sectors:saved_at + 2 * sectors])


JOURNAL_MAGIC = b"SPVDT\0\0\0"
JOURNAL_SLOT = b"SPSLOT\0\0"
PARITY_LOG_AT = 1 << 30         # a SPACELOG cache object's second log starts 1 GiB into it
JOURNAL_MAX_SLOTS = 4096        # SPVDT: 1,024 slots seen (header +0x3c); bounded for crafted values


@dataclass
class Journal:
    """A parity space's record of the rows written to its members (research log 95). Windows marks a row before
    writing to it on the members, and was not seen to clear one in the minutes before a crash; a write still in the
    write-back cache marks nothing. So where a rebuilt column can be wrong because the pool stopped during a write,
    the row is marked. Newer pools keep it in an object of its own (SPVDT: 4 KiB slots, the newest of each 2 GiB
    region counts), Server 2022 as the second log of the write-back cache object (SPACELOG: the newest record's
    parts, one per region)."""
    source: str                     # "SPVDT" or "the write-back cache's second log"
    sequence: int                   # of the slot or record read
    unit: int                       # bytes of the space per bit
    marked: list                    # (start, length) in the space, bytes
    unknown: list                   # (region start, kind) of parts of a kind not read


def _journal_runs(kind: int, body: bytes, limit: int) -> list | None:
    """The marked units of a journal bitmap as (first, count) runs, none past unit `limit`: kind 1 a plain bitmap
    (least significant bit first), kind 2 runs (u16: a count, the high bit set for marked units). Decoded as runs,
    never unit by unit: a crafted run claims up to 32,767 units. None for another kind."""
    out = []

    def add(first, count):
        count = min(count, limit - first)
        if count <= 0:
            return
        if out and out[-1][0] + out[-1][1] == first:
            out[-1][1] += count
        else:
            out.append([first, count])

    if kind == 1:
        for i, byte in enumerate(body[:-(-limit // 8)]):
            for bit in range(8):
                if byte >> bit & 1:
                    add(i * 8 + bit, 1)
        return [tuple(r) for r in out]
    if kind == 2:
        at = 0
        for (run,) in struct.iter_unpack("<H", body[:len(body) & ~1]):
            if at >= limit:
                break
            if run & 0x8000:
                add(at, run & 0x7FFF)
            at += run & 0x7FFF
        return [tuple(r) for r in out]
    return None


def _journal_ranges(runs, start: int, unit: int) -> list:
    return [(start + first * unit, count * unit) for first, count in runs]


def read_journal(fh, base: int) -> Journal | None:
    """The SPVDT object at `base`: the header gives the region size (+0x50), the unit (+0x58) and the slots' size
    (+0x38) and count (+0x3c); each slot (SPSLOT) its sequence (+0x28), its region's start (+0x38), then a bitmap
    (u16 kind, u16 length). None where it does not read so."""
    fh.seek(base)
    head = fh.read(0x60)
    if len(head) < 0x60 or head[:8] != JOURNAL_MAGIC:
        return None
    slot_size, slots = struct.unpack_from("<II", head, 0x38)
    region, unit = struct.unpack_from("<QI", head, 0x50)
    if slot_size != 0x1000 or not 0 < slots <= JOURNAL_MAX_SLOTS or not unit or region % unit:
        return None
    fh.seek(base + 0x2000)
    data = fh.read(slots * slot_size)
    newest = {}
    for at in range(0, len(data) - slot_size + 1, slot_size):
        if data[at:at + 8] != JOURNAL_SLOT:
            continue
        sequence, = struct.unpack_from("<I", data, at + 0x28)
        start, = struct.unpack_from("<Q", data, at + 0x38)
        if start % region == 0 and (start not in newest or sequence > newest[start][0]):
            newest[start] = (sequence, at)
    if not newest:
        return None
    marked, unknown = [], []
    for start, (sequence, at) in sorted(newest.items()):
        kind, length = struct.unpack_from("<HH", data, at + 0x40)
        runs = _journal_runs(kind, data[at + 0x44:at + 0x44 + min(length, slot_size - 0x44)], region // unit)
        if runs is None:
            unknown.append((start, kind))
            continue
        marked += _journal_ranges(runs, start, unit)
    return Journal("SPVDT", max(s for s, _ in newest.values()), unit, marked, unknown)


def read_parity_log(fh, base: int, size: int, unit: int, limit: int) -> Journal | None:
    """The second log of a SPACELOG write-back cache object, at `base`: SPACELOG records whose data are one part per
    region (u64 region start, u32 kind, u32 length, the bitmap, 8-aligned). A bit is one row of the space (`unit`
    bytes: seen with 128 and 512 KiB rows; the record names no unit); nothing past byte `limit` of the space (its
    size) is kept. The record with the highest LSN counts. None where it does not read so."""
    fh.seek(base)
    data = fh.read(min(size, 64 << 20))
    best = None
    for sector in range(8, len(data) // SECTOR):
        at = sector * SECTOR
        if data[at:at + 8] != LOG_MAGIC:
            continue
        lsn, = struct.unpack_from("<Q", data, at + 0x28)
        sectors, header, kind = struct.unpack_from("<III", data, at + 0x30)
        if kind != 3 or lsn & 0xFFFFFFFF != sector or not 0 < header < sectors <= 64:
            continue
        if at + sectors * SECTOR > len(data):
            continue
        if best is None or lsn > best[0]:
            best = (lsn, at, sectors, header)
    if best is None:
        return None
    lsn, at, sectors, header = best
    raw = bytearray(data[at:at + sectors * SECTOR])
    saved = _unstamp(raw, header)
    if saved is None:
        return None
    for i in range(sectors - header):       # the data sectors' last two bytes, kept in the header
        raw[(header + i) * SECTOR + _TAIL:(header + i + 1) * SECTOR] = saved[2 * i:2 * i + 2]
    marked, unknown, at = [], [], header * SECTOR
    while at + 16 <= len(raw):
        start, kind, length = struct.unpack_from("<QII", raw, at)
        if kind not in (1, 2, 3) or at + 16 + length > len(raw):
            break
        runs = _journal_runs(kind, bytes(raw[at + 16:at + 16 + length]), max(0, (limit - start) // unit))
        if runs is None:
            unknown.append((start, kind))
        else:
            marked += _journal_ranges(runs, start, unit)
        at = (at + 16 + length + 7) & ~7
    return Journal("the write-back cache's second log", lsn, unit, marked, unknown)


class WriteCache:
    """The write-back cache of a parity space as Windows Server 2022 (pool version 0x0300) keeps it: a hidden
    mirrored object of the space (1.75 GiB by default) whose first GiB is a log ("SPACELOG"). Each record holds
    whole sectors of one column, addressed by (column, byte offset in the column's slab), so a cached write
    replaces the data cell there, not a virtual range. Writes stay in the log across a clean detach until the log
    needs the room, and the parity on the members is not updated for them, so the log must be read before the
    members: a 17-column image held 774 cells (194 MiB) only there.

    Layout (observed, docs/forensics/storage-spaces-parity.md): a header record at sector 0 and a copy at the log's
    end; records follow at sector = LSN, each with a 0x60-byte header, a saved-bytes array at 0x60 and a descriptor
    (LSN copy, then column at +0x3c, offset at +0x40 within the extent run that starts at the space offset at +0x48);
    every sector's last u16 is a tag. An LSN's low 32 bits are its sector in the log and its high bits count the
    log's laps; where the next record would not fit, the writer goes on at sector 8 with the next lap. The log is
    read from the header's first LSN while records follow on, across one such wrap.

    Records of descriptor kind 0x105 are the log's index (research log 94): every 2,033 data records or so, the
    descriptors of the data records written since the previous index that are still in the log, 40 bytes each (kind 6,
    data offset, length, column, offset, extent run, LSN), the previous index's LSN at +0x40, the count at +0x60. The
    log header names the newest index (0xe8) and the one before (0xf8). An index adds no data: each entry it holds from
    the log's start on is checked against the record read at its LSN, and any that disagrees is said."""

    def __init__(self, fh, base: int, size: int, columns: int, column_size: int):
        self.cells = {}         # (column, its extent run's start in the space) -> [(start, end, lsn, _LogRecord)]
        self.records = self.unknown = 0
        self.indexes = self.index_disagrees = 0
        self._entries = []      # (LSN, column, offset, length, run) the indexes name
        self._written = {}      # LSN -> (column, offset, length, run) of each data record read
        self.wrapped = False
        fh.seek(base)
        raw = bytearray(fh.read(8 * SECTOR))
        if raw[:8] != LOG_MAGIC or _unstamp(raw, 8) is None:
            raise SpacesError("the write-back cache's log header is not readable")
        guid = bytes(raw[0x10:0x20])
        end, lsn = struct.unpack_from("<QQ", raw, 0xB0)
        first = lsn
        end = min(end, size // SECTOR)
        self.laps = 0           # times the records read went on at the log's start

        def head_at(lsn):
            """(sectors, header sectors) of the record whose LSN is `lsn`, at its position; None if it is not there."""
            fh.seek(base + (lsn & _POSITION) * SECTOR)
            head = fh.read(SECTOR)
            if (len(head) < SECTOR or head[:8] != LOG_MAGIC or head[0x10:0x20] != guid
                    or struct.unpack_from("<Q", head, 0x28)[0] != lsn):
                return None
            sectors, header_sectors, kind = struct.unpack_from("<III", head, 0x30)
            if kind != 3 or not 0 < header_sectors <= sectors or sectors * SECTOR > _MAX_RECORD:
                return None
            return sectors, header_sectors

        while True:
            found = head_at(lsn) if 8 <= (lsn & _POSITION) < end else None
            if found is None or (lsn & _POSITION) + found[0] > end:
                # The writer goes on at sector 8 with the next lap where the next record would not fit: that
                # record's LSN there says so. A log's live part is shorter than the log, so it wraps once at most.
                after = ((lsn >> 32) + 1) << 32 | 8
                if self.laps == 0 and head_at(after) is not None:
                    lsn, self.laps = after, 1
                    continue
                # stopped at the log's end, or at a record crossing it (not a layout seen): data may be missing;
                # anywhere else this is the end of what was written
                self.wrapped = found is not None or (lsn & _POSITION) >= end
                break
            sectors, header_sectors = found
            fh.seek(base + (lsn & _POSITION) * SECTOR)
            raw = bytearray(fh.read(sectors * SECTOR))
            saved = _unstamp(raw, header_sectors) if len(raw) == sectors * SECTOR else None
            if saved is None:
                break           # a torn record
            self._add(raw, lsn, header_sectors, saved, fh, base, columns, column_size)
            lsn += sectors
        self.end = (self.laps, lsn & _POSITION)     # how far the log's valid records run, to compare copies
        # Entries from the log's start on name records that are still in it: each must be one read, as it says. (An
        # index written after the last record read is not reached, so nothing it names is past what was read.)
        self.index_disagrees = sum(1 for entry in self._entries
                                   if entry[0] >= first and self._written.get(entry[0]) != entry[1:])

    def _add(self, raw, lsn, header_sectors, saved, fh, base, columns, column_size):
        desc = struct.unpack_from("<I", raw, 0x40)[0]
        sectors = len(raw) // SECTOR
        if desc + 0x50 > header_sectors * SECTOR or struct.unpack_from("<Q", raw, desc)[0] != lsn:
            self.unknown += 1
            return
        kind, data_at, length, column, offset, run = struct.unpack_from("<IIIIQQ", raw, desc + 0x30)
        if kind == 0x105 and self._index(raw, lsn, header_sectors, saved, desc, data_at, length):
            return
        if (kind != 6 or data_at != header_sectors * SECTOR or data_at + length != sectors * SECTOR
                or column >= columns or offset % SECTOR or offset + length > column_size or run % SECTOR):
            self.unknown += 1   # a record shape not seen yet: counted, never guessed at
            return
        self.records += 1
        self._written[lsn] = (column, offset, length, run)
        record = _LogRecord(fh, base + (lsn & _POSITION) * SECTOR + data_at, saved)
        self.cells.setdefault((column, run), []).append((offset, offset + length, lsn, record))

    def _index(self, raw, lsn, header_sectors, saved, desc, data_at, length) -> bool:
        """Take an index record (descriptor kind 0x105): False if it is not of the shape seen."""
        sectors = len(raw) // SECTOR
        if desc + 0x64 > header_sectors * SECTOR:     # the count at +0x60 must be in the header (crafted: past it)
            return False
        own, count = struct.unpack_from("<Q", raw, desc + 0x48)[0], struct.unpack_from("<I", raw, desc + 0x60)[0]
        if (data_at != header_sectors * SECTOR or data_at + length != sectors * SECTOR or own != lsn
                or count * 40 > length):
            return False
        data = bytearray(raw[data_at:])
        for k in range(sectors - header_sectors):       # the data sectors' last two bytes, which their tags replaced
            data[k * SECTOR + _TAIL:(k + 1) * SECTOR] = saved[2 * k:2 * k + 2]
        entries = []
        for i in range(count):
            kind, at, n, column, offset, run, named = struct.unpack_from("<IIIIQQQ", data, 40 * i)
            if kind != 6 or (entries and named <= entries[-1][0]):
                return False
            entries.append((named, column, offset, n, run))
        self.indexes += 1
        self._entries += entries
        return True

    def lookup(self, column: int, offset: int, run: int, start: int = 0):
        """(record, offset in its data, run) of the newest record holding `offset` of `column` in the extent run that
        starts at byte `start` of the space, or (None, 0, run) with run cut where a record starts. (LSN order.)"""
        cells = self.cells.get((column, start), ())
        best = None
        for i, (start, end, _, _) in enumerate(cells):                # LSN order: a later record wins
            if start <= offset < end:
                best = i
        if best is not None:
            start, end, _, record = cells[best]
            run = min(run, end - offset)
        for start, _, _, _ in (cells if best is None else cells[best + 1:]):   # a newer record inside cuts the run
            if offset < start < offset + run:
                run = start - offset
        if best is None:
            return None, 0, run
        return record, offset - cells[best][0], run


SPCACHE_MAGIC = b"SPCACHE\0"
_NO_BLOCK = 0xFFFFFFFF
_PROVISIONAL = 1 << 63
_MAX_SIDE_SLABS = 64            # 16 GiB: a cache Windows makes is 512 MiB to a few GiB
_MAX_SIDE_COPIES = 3            # a cache is a two- or three-way mirror
_MAX_LOG_AREA = 16 << 20        # slot area (4 MiB from Windows) and each checkpoint area (under 1 MiB)


def _crc_ok(buf, at: int = 0x24) -> bool:
    """The zlib CRC-32 of `buf` with its own field at `at` zeroed equals that field."""
    zeroed = bytearray(buf)
    zeroed[at:at + 4] = bytes(4)
    return zlib.crc32(zeroed) == struct.unpack_from("<I", buf, at)[0]


def _cache_entries(buf, at: int, count: int):
    """`count` mapping entries from `at`: (owner offset, cache block, state, run words). Each is u64 offset, u32
    block, u16 state, u16 length of the run words that follow, the next one 8-byte aligned. None if they run past
    `buf`."""
    out = []
    for _ in range(count):
        if at + 0x10 > len(buf):
            return None
        offset, block, state, length = struct.unpack_from("<QIHH", buf, at)
        if at + 0x10 + length > len(buf):
            return None
        out.append((offset, block, state, bytes(buf[at + 0x10:at + 0x10 + length])))
        at += (0x10 + length + 7) & ~7
    return out


_READ_RANK = {None: 0, "being regenerated": 1}     # a mirror's copies, read in this order; stale ones last


class _SideSpace:
    """A hidden object of a space, such as its write-back cache: a mirror of `columns` columns striped in `interleave`
    units like a mirror space's data (one column: no striping). Its 256 MiB slabs by (row, column), each with the
    copies present as (member, physical byte offset), in copy order. (Windows Server 2025 made a two-column
    three-way mirror cache for a dual-parity space; one column for single parity.)"""

    def __init__(self, slabs: dict, columns: int = 1, interleave: int = UNIT):
        self.slabs, self.columns, self.interleave = slabs, columns, interleave
        rows = 0
        while all((rows, column) in slabs for column in range(columns)):
            rows += 1
        self.size = rows * columns * UNIT   # what the header may name: the rows present from the start, no gap
        self.copies = min(max((len(c) for c in slabs.values()), default=0), _MAX_SIDE_COPIES)

    def where(self, offset: int, copy: int = 0):
        """(member, physical offset, bytes left in the interleave unit) of `offset` in copy `copy` (the first copy
        present when that one is not); (None, 0, left) where no copy is."""
        row, within = divmod(offset, self.columns * UNIT)
        unit, at = divmod(within, self.interleave)
        column = unit % self.columns
        copies = self.slabs.get((row, column), ())
        left = self.interleave - at
        if not copies:
            return None, 0, left
        member, base = copies[copy] if copy < len(copies) else copies[0]
        return member, base + (unit // self.columns) * self.interleave + at, left

    def read(self, offset: int, n: int, copy: int = 0) -> bytes | None:
        out = bytearray()
        while n > 0:
            member, physical, left = self.where(offset, copy)
            if member is None:
                return None
            take = min(n, left)
            member.fh.seek(physical)
            data = member.fh.read(take)
            if len(data) != take:
                return None
            out += data
            offset += take
            n -= take
        return bytes(out)


class SpCache:
    """The write-back cache of a space as Windows 11 24H2 and later keep it ("SPCACHE", woffko's
    ms-storage-spaces-linux-project, docs/storage-spaces-format.md): a hidden two-way mirror whose data area holds
    chunks of one full data stripe of the space, addressed by their offset in the space, and a log of 4 KiB slots
    ("SPSLOT") that maps them, with checkpoints ("SPCHECK") of the whole map once the log has wrapped. Windows reads
    a chunk from the cache while the log maps it, so the members hold older data there (or none).

    The map is rebuilt as Windows replays it: the newest valid checkpoint, then the slots from the one it names (from
    slot 0 without one) while their sequence numbers keep rising. Entries in order; a chunk's newest entry counts,
    and only while its cache block was not handed to another chunk later; block 0xffffffff removes the chunk (it was
    destaged); provisional entries (bit 63 of the offset) count only once a later entry commits them. Entries are of
    state 3 (the whole chunk valid), 2 (runs of valid and not valid sectors) or 0 (nothing valid). The slot area is
    read from every copy and the newest valid slot at each position is used; the copies may differ after an unclean
    stop, and that is said."""

    def __init__(self, side: _SideSpace, chunk_size: int, guid_le: bytes, space_size: int):
        self.side = side
        self.chunks = self.provisional = self.unknown = self.unreadable = self.differs = 0
        head = next((h for h in (side.read(0, 0x60, c) for c in range(side.copies))
                     if h and h[:8] == SPCACHE_MAGIC and _crc_ok(h)), None)
        if head is None:
            raise SpacesError("the write-back cache's SPCACHE header is not readable")
        guid = head[8:24]
        (version, struct_size, _seq, slot_at, slot_size, slots, check_at, check_size, checks, data_at, chunk,
         blocks) = struct.unpack_from("<II8xQQIIQIIQII", head, 0x18)
        if guid != guid_le:
            raise SpacesError("the write-back cache names another space as its owner")
        if (version, struct_size, chunk) != (1, 0x60, chunk_size):
            raise SpacesError(f"a write-back cache of a shape not seen yet (version {version}, chunk {chunk} bytes "
                              f"for a data stripe of {chunk_size})")
        if not (0x60 <= slot_at and 0x38 + 0x10 <= slot_size and 0 < slots and slot_size * slots <= _MAX_LOG_AREA
                and slot_at + slot_size * slots <= check_at and check_size <= _MAX_LOG_AREA and checks <= 4
                and check_at + check_size * checks <= data_at and data_at + chunk * blocks <= side.size):
            raise SpacesError("the write-back cache's regions overlap or lie outside it (corrupt or crafted)")
        self.chunk, self.data_at, self.blocks = chunk, data_at, blocks
        # the slot area of each copy; the newest valid slot at each position
        areas = [side.read(slot_at, slot_size * slots, c) for c in range(side.copies)]
        merged = []
        for k in range(slots):
            found = [self._slot(a[k * slot_size:(k + 1) * slot_size], guid, slot_size) if a else None for a in areas]
            if len({f[0] if f else None for f in found}) > 1:
                self.differs += 1
            merged.append(max((f for f in found if f), key=lambda f: f[0], default=None))
        checkpoint = None
        for k in range(checks):
            for c in range(side.copies):
                found = self._checkpoint(side.read(check_at + k * check_size, check_size, c), guid, slots)
                if found and (checkpoint is None or found[0] > checkpoint[0]):
                    checkpoint = found
        last, start, events = 0, 0, []
        self.checkpoint = None          # (sequence, slot the log goes on at) of the checkpoint replayed from
        if checkpoint is not None:
            last, start, events = checkpoint
            self.checkpoint = (last, start)
            events = list(events)
        for i in range(slots):
            slot = merged[(start + i) % slots]
            if slot is None or slot[0] <= last:
                break
            last = slot[0]
            if slot[1] == 0:
                events += slot[2]
            elif slot[1] != 1:          # 1: the slot written when the cache is set up, no mappings
                self.unknown += 1
        self.map = self._replay(events, space_size)

    @staticmethod
    def _slot(buf, guid, slot_size):
        """(sequence, type, entries) of a valid slot, else None."""
        if (len(buf) < slot_size or buf[:8] != b"SPSLOT\0\0" or buf[8:24] != guid
                or struct.unpack_from("<II", buf, 0x18) != (1, slot_size) or not _crc_ok(buf)):
            return None
        kind, _crc, sequence, count = struct.unpack_from("<IIQI", buf, 0x20)
        entries = _cache_entries(buf, 0x38, count)
        return None if entries is None else (sequence, kind, entries)

    @staticmethod
    def _checkpoint(buf, guid, slots):
        """(sequence, slot the log continues at, entries) of a valid checkpoint, else None."""
        if not buf or len(buf) < 0x50 or buf[:8] != b"SPCHECK\0" or buf[8:24] != guid or not _crc_ok(buf[:0x50]):
            return None
        sequence, entries_crc, _used, next_slot = struct.unpack_from("<QIII", buf, 0x28)
        at, size, count = struct.unpack_from("<I4xII", buf, 0x40)
        if next_slot >= slots or at < 0x50 or at + size > len(buf) or zlib.crc32(buf[at:at + size]) != entries_crc:
            return None
        entries = _cache_entries(buf[:at + size], at, count)
        return None if entries is None else (sequence, next_slot, entries)

    def _replay(self, events, space_size):
        chunks, holder, pending = {}, {}, set()
        for offset, block, state, words in events:
            if offset & _PROVISIONAL:
                pending.add(offset & ~_PROVISIONAL)
                continue
            pending.discard(offset)
            if offset % self.chunk or offset >= space_size:
                self.unknown += 1
                continue
            old = chunks.pop(offset, None)
            if old is not None and holder.get(old[0]) == offset:
                del holder[old[0]]
            if block == _NO_BLOCK:
                continue                # destaged: the members hold it
            if block >= self.blocks:
                self.unknown += 1
                continue
            if holder.get(block) is not None:
                chunks.pop(holder[block], None)     # the block went to this chunk: the older mapping is gone
            holder[block] = offset
            chunks[offset] = (block, state, words)
        self.provisional = len(pending)
        sector, out = None, {}
        for offset, (block, state, words) in chunks.items():
            if state == 3:
                runs = None
            elif state == 2:
                lengths = []
                for (word,) in struct.iter_unpack("<H", words[:len(words) & ~1]):
                    if not word:
                        break
                    lengths.append((word & 0x7FFF, bool(word & 0x8000)))
                total = sum(n for n, _ in lengths)
                unit = self.chunk // total if total and self.chunk % total == 0 else 0
                if unit not in (512, 4096) or sector not in (None, unit):
                    self.unknown += 1   # runs that do not cover the chunk in one sector size: not guessed at
                    continue
                sector, runs, at = unit, [], 0
                for n, valid in lengths:
                    runs.append((at, at + n * unit, valid))
                    at += n * unit
            elif state == 0:
                continue                # a block handed out, nothing in it valid yet
            else:
                self.unknown += 1
                continue
            start = self.data_at + block * self.chunk
            step = min(self.side.interleave, UNIT)
            if any(self.side.where(at)[0] is None
                   for at in list(range(start, start + self.chunk, step)) + [start + self.chunk - 1]):
                self.unreadable += 1    # its block is on member disks not given
                continue
            out[offset // self.chunk] = (block, runs)
            self.chunks += 1
        return out

    def lookup(self, offset: int, run: int):
        """(member, physical offset, run) of `offset` of the space where the cache holds it, else (None, 0, run),
        with the run cut where that changes."""
        index, within = divmod(offset, self.chunk)
        run = min(run, self.chunk - within)
        mapped = self.map.get(index)
        if mapped is None:
            return None, 0, run
        block, runs = mapped
        for start, end, valid in runs or ():
            if start <= within < end:
                run = min(run, end - within)
                if not valid:
                    return None, 0, run
                break
        member, physical, left = self.side.where(self.data_at + block * self.chunk + within)
        return member, physical, min(run, left)


def _gf16(a: int, b: int) -> int:
    """a times b in GF(16), modulo x^4 + x + 1."""
    out = 0
    for bit in range(4):
        if b >> bit & 1:
            out ^= a << bit
    for bit in (6, 5, 4):
        if out >> bit & 1:
            out ^= 0b10011 << (bit - 4)
    return out


# The global parity of plain dual parity (no LRC) weights data unit i by these, by the number of data units D (woffko's
# measurements of impulse pools; for D = 5 to 8 verified here on 7- to 10-column Server 2025 spaces, every stripe
# consistent, and every pair of missing members read back as Windows wrote the files).
# LRC weights the units of each group 1, 2, 3, ... instead (verified on a 17-column Server 2022 and an 11-column
# Server 2025 space).
_DUAL_COEFFICIENTS = {5: (9, 1, 8, 2, 11), 6: (13, 9, 4, 1, 12, 8), 7: (13, 9, 4, 1, 12, 8, 5),
                      8: (13, 9, 4, 1, 12, 8, 5, 2)}


def _rs_packets(cell: bytes, sector: int) -> list[int]:
    """The four packets of a cell for the GF(16) bit-matrix code: packet j joins quarter j of every sector (bit j of
    each 4-bit symbol), as one integer."""
    q = sector // 4
    return [int.from_bytes(b"".join(cell[at + j * q:at + (j + 1) * q] for at in range(0, len(cell), sector)), "little")
            for j in range(4)]


def _rs_times(coefficient: int, packets: list[int]) -> list[int]:
    """coefficient times a cell in packet form: output packet i takes input packet j where bit i of c * x^j is set."""
    out = [0, 0, 0, 0]
    for j in range(4):
        product = _gf16(coefficient, 1 << j)
        for i in range(4):
            if product >> i & 1:
                out[i] ^= packets[j]
    return out


def _gf16_inverse(a: int) -> int:
    """The b with a times b = 1 in GF(16)."""
    found = next((b for b in range(1, 16) if _gf16(a, b) == 1), None) if 0 < a < 16 else None
    if found is None:
        raise SpacesError(f"{a} has no inverse in GF(16): the global parity's weights are not a code Windows writes")
    return found


def _rs_unpackets(packets: list[int], length: int, sector: int) -> bytes:
    """The bytes of a cell from its four packets (_rs_packets undone)."""
    q, sectors = sector // 4, length // sector
    parts = [p.to_bytes(q * sectors, "little") for p in packets]
    return b"".join(parts[j][k * q:(k + 1) * q] for k in range(sectors) for j in range(4))


def _stripe_verdict(cell, first: int, c: int, d: int, r: int, sizes, coefficients, sector):
    """None if a stripe agrees with its parity, else (what, column): the one cell whose being wrong explains every
    syndrome ("data", "local parity", "global parity"; column None and "several cells" where none does, "not located"
    without a global parity). `cell(column)` gives the stripe's bytes in that column; data unit i is in column
    (first + i) % c, parity unit j in (first - r + j) % c."""
    wrong, start = [], 0
    for group, size in enumerate(sizes):
        acc = int.from_bytes(cell((first - r + group) % c), "little")
        for i in range(start, start + size):
            acc ^= int.from_bytes(cell((first + i) % c), "little")
        if acc:
            wrong.append((group, start, size, acc))
        start += size
    syndrome = None
    if coefficients is not None:
        q = _rs_packets(cell((first - r + len(sizes)) % c), sector)
        for i in range(d):
            q = [a ^ b for a, b in zip(q, _rs_times(coefficients[i], _rs_packets(cell((first + i) % c), sector)))]
        syndrome = q if any(q) else None
    if not wrong and syndrome is None:
        return None
    if coefficients is None:
        return ("not located", None)
    if not wrong:
        return ("global parity", (first - r + len(sizes)) % c)
    if len(wrong) > 1:
        return ("several cells", None)
    group, start, size, acc = wrong[0]
    if syndrome is None:
        return ("local parity", (first - r + group) % c)
    error = _rs_packets(acc.to_bytes(len(cell(first % c)), "little"), sector)
    for i in range(start, start + size):
        if _rs_times(coefficients[i], error) == syndrome:
            return ("data", (first + i) % c)
    return ("several cells", None)


@dataclass
class ParityCheck:
    """What VirtualDisk.compare_parity found."""
    ranges: list            # (virtual offset, length) of each stripe that does not match its parity
    checked: int            # stripes checked
    culprits: list          # for each range: (what, column, member disk GUID), column/GUID None if not located
    global_parity: str | None   # how the Reed-Solomon global parity was checked (None: single parity has none)


class VirtualDisk(io.RawIOBase):
    """A simple or mirror storage space as a read-only file object. Each slab of a mirror has a copy on another
    disk; reads use the lowest-numbered copy whose member disk was given and that is not marked stale or being
    regenerated (`prefer_copy` picks one)."""

    def __init__(self, members: list[Member], space_id: int, interleave: int, parity_copy: int | None = None):
        self.members = {m.disk_guid: m for m in members}
        self.parity_copy = parity_copy
        reference = members[0]
        self.pool_notes = []
        listed = set(reference.disks.values())
        for m in members[1:]:
            if m.disk_guid not in listed:
                self.pool_notes.append(f"member disk {m.disk_guid.hex()} is not in this pool's current disk list "
                                       "(removed from the pool?): nothing is read from it")
            elif m.spaces and m.sequence < reference.sequence:
                self.pool_notes.append(f"member disk {m.disk_guid.hex()} holds an older copy of the pool "
                                       f"configuration (update {m.sequence}; current {reference.sequence}): a disk "
                                       "the pool lost or retired; it is read only where the current configuration "
                                       "places data on it")
        space = reference.spaces.get(space_id)
        if space is None or not space.slabs:
            raise SpacesError(f"space {space_id} has no slab allocations")
        slabs = space.data_slabs()
        self.space, self.interleave = space, interleave
        self.columns, self.copies = space.columns, space.copies
        lengths = {sl.length for sl in slabs if sl.length}
        self.slab_size = max(lengths) * UNIT if lengths else (space.slab_size or UNIT)
        self.size = space.size or 0
        self.missing = {}   # pool disk id -> GUID of members not given
        self.prefer_copy = None
        self.parity = space.resiliency == 3
        if self.parity:
            self._init_parity(reference, slabs)
            self._pos = 0
            return
        if len(lengths) > 1:
            raise SpacesError(f"slabs of different sizes ({sorted(lengths)} x 256 MiB) in one space: not supported")
        self.row_size = self.columns * self.slab_size
        self.map = {}       # (row, column) -> [(copy, member, physical byte offset of the slab)], read order
        held = {}           # (row, column) -> [(copy, disk GUID or id, why marked or None)], given or not
        needed = set()
        for sl in slabs:
            row = sl.virtual * UNIT // self.row_size
            needed.add((row, sl.column))
            guid = reference.disks.get(sl.disk)
            held.setdefault((row, sl.column), []).append((sl.copy, guid or sl.disk, sl.marked))
            member = self.members.get(guid)
            if member is None:
                self.missing[sl.disk] = guid
                continue
            self.map.setdefault((row, sl.column), []).append((sl.copy, member, (sl.physical + DATA_START_UNITS) * UNIT))
        # A repair cut off (research log 96, a Windows 11 mirror imaged while Windows brought a returning member up
        # to date): the returning disk's copy carries a stale marker, and Windows builds a new copy on another disk
        # (a copy number of its own, flag 0x01) rather than writing the old one again. Neither is read while an
        # unmarked copy is given: the stale one missed the writes made while its disk was away, the new one holds
        # only what the repair reached. With no unmarked copy given, the one being regenerated is read before a
        # stale one: the stale copy missed every write made while its disk was away, the new one only what the
        # repair has not reached (on that image the new copy was complete). The copy being regenerated is not one
        # of the space's copies yet.
        self.copies = max((sum(1 for _c, _g, why in cell if why != "being regenerated") for cell in held.values()),
                          default=1) or 1
        self.marked = []    # (row, 1, column, [(copy, disk GUID or id, why)], copy read), as for parity
        for key, copies in self.map.items():
            why = {c: w for c, _g, w in held[key]}
            copies.sort(key=lambda c: (_READ_RANK.get(why.get(c[0]), 2), c[0]))
            if any(w for _c, _g, w in held[key]):
                self.marked.append((key[0], 1, key[1], sorted(held[key], key=lambda c: c[0]), copies[0][0]))
        self.marked.sort(key=lambda m: (m[0], m[2]))
        lost = sorted(needed - set(self.map))
        if lost:
            names = ", ".join(g.hex() if g else str(d) for d, g in self.missing.items())
            raise SpacesError(f"member disk(s) {names} of the pool are missing, and no other copy holds "
                              f"{len(lost)} slab(s) of the space")
        # Windows 11 build 26300 gives simple and mirror spaces a write-back cache too (SPCACHE, 1 GiB for a mirror,
        # 1.5 GiB for a 3-column simple space), and a thin space's writes into rows it has not allocated yet stay
        # there: NTFS's own, so without it such a space holds no volume (research backlog SS-4 and SS-6)
        self.data_columns = self.columns
        self._open_cache(reference, slabs)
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
        # Extent runs: an extent gives `length` consecutive rows (256 MiB of each column) from row virtual / D.
        # A fixed space usually has one run per column; one made in a fragmented pool has several, a thin one gets
        # a run for each row it writes, wherever there is room. The stripes, and so the rotation of the parity,
        # count from the first row of their run (woffko; verified on a fixed space of two runs whose second starts
        # at a unit that is not a multiple of the columns).
        found = {}
        for sl in slabs:
            length = sl.length or max(1, self.slab_size // UNIT)
            if sl.virtual % self.data_columns:
                raise SpacesError(f"parity space {space.name!r}: an extent starts inside a row (virtual slab "
                                  f"{sl.virtual}, {self.data_columns} data columns): corrupt or crafted metadata")
            found.setdefault((sl.virtual // self.data_columns, length), {}).setdefault(sl.column, []).append(sl)
        self.runs, self.rebuilt, end = [], [], 0
        self.two_missing = False
        self.marked = []        # (first row, rows, column, [(copy, disk GUID or id, why)], read: copy or None)
        for (row, rows), options in sorted(found.items()):
            cells, unread = self._choose_copies(space, row, rows, options, reference)
            # crafted metadata must not map a virtual offset to the wrong physical place: each run holds exactly
            # the columns 0..columns-1, and runs do not overlap (columns whose runs differ are not read)
            if set(cells) != set(range(self.columns)):
                raise SpacesError(f"parity space {space.name!r}: columns {sorted(cells)} are not the expected "
                                  f"0..{self.columns - 1} for rows {row}-{row + rows - 1} (corrupt or crafted "
                                  "metadata, or columns whose extents do not line up: not read)")
            if row < end:
                raise SpacesError(f"parity space {space.name!r}: extent runs overlap at row {row} (corrupt or "
                                  "crafted metadata)")
            end = row + rows
            columns, missing_columns = {}, list(unread)
            for column, sl in cells.items():
                if column in unread:
                    continue
                guid = reference.disks.get(sl.disk)
                member = self.members.get(guid)
                if member is None:
                    self.missing[sl.disk] = guid
                    missing_columns.append(column)
                    continue
                columns[column] = (member, (sl.physical + DATA_START_UNITS) * UNIT)
            coefficients = self._weights()
            if len(missing_columns) > 2 or (len(missing_columns) == 2 and coefficients is None):
                names = ", ".join(g.hex() if g else str(d) for d, g in self.missing.items())
                raise SpacesError(f"parity space {space.name!r}: member disk(s) {names} missing; rebuilding from "
                                  + ("parity is supported for one missing disk only (single parity)"
                                     if self.columns - self.data_columns == 1 else
                                     "parity is supported for up to two missing disks" if len(missing_columns) > 2 else
                                     "two missing disks needs the global parity's weights, not known for "
                                     f"{self.data_columns} data columns"))
            if len(missing_columns) == 1:   # its data cells: the XOR of their group's other cells and parity
                column = missing_columns[0]
                columns[column] = (_ParityRebuild(column, columns, self.columns, self.data_columns, self.groups,
                                                  self.interleave), 0)
            elif missing_columns:           # two: solved with the global (Reed-Solomon) parity where they need it
                self.two_missing = True
                x, y = missing_columns
                columns[x] = (_DualRebuild(x, y, columns, self, coefficients), 0)
                columns[y] = (_DualRebuild(y, x, columns, self, coefficients), 0)
            for column in missing_columns:
                if column not in self.rebuilt:
                    self.rebuilt.append(column)
            self.runs.append(_Run(row, rows, columns))
        self._run_rows = [run.row for run in self.runs]
        self.row_bytes = self.data_columns * UNIT             # virtual bytes in one row
        self.thin = space.provisioning == 1
        if not self.thin and self.size > end * self.row_bytes:
            self.size = end * self.row_bytes                  # clamp a metadata size larger than the runs hold
        # rows below the size that no run holds read as zeros: a thin space's unwritten rows, else damaged metadata
        total = -(-self.size // self.row_bytes)
        self.unallocated = total - sum(max(0, min(r.row + r.rows, total) - r.row) for r in self.runs)
        self.slab_size = end * UNIT                           # a column's length, rows 0 to the last run's end
        self._open_cache(reference, slabs)
        self._pos = 0
        if self.two_missing:
            self._code_sector()         # settled before any read needs it

    def _choose_copies(self, space, row, rows, options, reference):
        """Which extent of each column of a run to read: ({column: Slab}, columns to rebuild from parity).

        A parity column has one copy, except during a repair (Windows Server 2025, research log 95): the copy being
        rebuilt on the new disk carries flag 0x01, the lost disk's copy a stale marker (1 for 0xffffffff), and
        Windows reads neither, but rebuilds the column from parity (the new copy holds only what the repair reached;
        the old one missed the writes made while its disk was away). cdexp does the same, and says so: the marks are
        on-disk metadata, so `parity_copy` (`copy=N` in the source) reads copy N wherever a column has it, marked or
        not. Two copies of a column that are not marked are not a layout Windows was seen to make: not read."""
        wanted = getattr(self, "parity_copy", None)
        cells, unread = {}, []
        for column, slabs in sorted(options.items()):
            slabs = sorted(slabs, key=lambda sl: sl.copy)
            if len({sl.copy for sl in slabs}) < len(slabs):
                raise SpacesError(f"parity space {space.name!r}: two extents for copy {slabs[0].copy} of column "
                                  f"{column} of the same rows (corrupt or crafted metadata): not read")
            clean = [sl for sl in slabs if sl.marked is None]
            pick = next((sl for sl in slabs if sl.copy == wanted), None) if wanted is not None else None
            if pick is None and len(clean) > 1:
                raise SpacesError(f"parity space {space.name!r}: two extents for column {column} of the same rows, "
                                  "neither marked stale or being regenerated: not read")
            chosen = pick or (clean[0] if clean else None)
            if chosen is None:
                chosen = slabs[0]           # a placeholder for the layout checks; the column is rebuilt
                unread.append(column)
            cells[column] = chosen
            if len(slabs) > 1 or chosen.marked is not None:
                self.marked.append((row, rows, column,
                                    [(sl.copy, reference.disks.get(sl.disk) or sl.disk, sl.marked) for sl in slabs],
                                    None if column in unread else chosen.copy))
        return cells, unread

    def _describe_journal(self) -> str:
        """For a rebuilt column: which rows the parity journal marks, where that rebuild can be wrong."""
        journal = getattr(self, "journal", None)
        if journal is None:
            return ("; no parity journal was read, so which rows' parity may be out of date is not known")
        size = sum(length for _, length in journal.marked)
        rows = size // journal.unit
        read = " in the parts it could read" if journal.unknown else ""
        text = (f"; its parity journal ({journal.source}, record {journal.sequence}) marks {rows} row(s) of "
                f"{journal.unit >> 10} KiB ({size >> 20} MiB){read} as written to the members since it was last "
                "cleared: "
                "the rebuilt data can be wrong only in those (where the pool stopped during a write, or a member "
                "missed writes); Windows marks a row before writing it, so the parity of the rest matched its data")
        if journal.marked:
            first = ", ".join(f"{a:#x}+{n >> 10}K" for a, n in journal.marked[:8])
            text += f" (marked: {first}{', ...' if len(journal.marked) > 8 else ''})"
        if journal.unknown:
            text += ("; but part of it is of a kind not read ("
                     + ", ".join(f"kind {k} for the 2 GiB from {start:#x}" for start, k in journal.unknown)
                     + "; kind 3 was seen as a repair began): which rows it marks there is NOT known")
        return text

    def _describe_marked(self) -> str:
        """The columns whose extents were marked stale or being regenerated, and what was read for them."""
        if not self.marked:
            return ""
        merged = []         # runs one after another with the same copies and the same choice: one entry
        for row, rows, column, copies, read in self.marked:
            if merged and merged[-1][2:] == [column, copies, read] and merged[-1][0] + merged[-1][1] == row:
                merged[-1][1] += rows
            else:
                merged.append([row, rows, column, copies, read])
        parts = []
        for row, rows, column, copies, read in merged:
            held = ", ".join(f"copy {c} on disk {g.hex() if isinstance(g, bytes) else g}"
                             + (f" ({why})" if why else "") for c, g, why in copies)
            asked = self.parity_copy if self.parity else self.prefer_copy
            marked = {c: why for c, _g, why in copies}
            if not self.parity and asked in marked:
                read = asked            # a mirror's copy=N reads copy N wherever the slab has it
            if read is None:
                what = "neither read: RECONSTRUCTED from parity, as Windows reads it"
            elif read == asked:
                what = f"copy {read} read as asked (copy=)"
            elif marked.get(read):
                what = (f"copy {read} read, though {marked[read]}: no unmarked copy was given, so these bytes may "
                        "be older than the space's, or hold only what the repair reached")
            else:
                what = f"copy {read} read, the one not marked"
            size = self.row_bytes if self.parity else self.row_size
            start, end = row * size, (row + rows) * size
            parts.append(f"column {column} of bytes {start:#x}-{end:#x} of the space: {held}; {what}")
        return ("; a repair was under way when the pool stopped or its members were imaged (extents marked as "
                "Windows marks them during one): "
                + "; ".join(parts) + " (copy=N in the source reads copy N instead)")

    def _open_cache(self, reference, data_slabs):
        """Find the space's write-back cache among its other objects and read its log (WriteCache). Anything that
        keeps it from being read is said in describe(): its data would read as zeros or as older data."""
        self.cache, self.spcache, self.cache_note, self.cache_copies = None, None, None, None
        self.journal = None
        side = {}
        for sl in self.space.slabs:
            if sl not in data_slabs:
                side.setdefault(sl.owner, []).append(sl)
        for owner, slabs in sorted(side.items()):
            present = []
            for sl in sorted(slabs, key=lambda s: s.copy):
                member = self.members.get(reference.disks.get(sl.disk))
                if member is not None:
                    present.append((sl, member))
            if not any(sl.virtual == 0 and sl.column == 0 for sl, _ in present):   # its header: row 0, column 0
                self.cache_note = (f"the start of its write-back cache (object {owner}) is on member disks not "
                                   "given: data written last may read as zeros or older data")
                continue
            first, member = next(p for p in present if p[0].virtual == 0 and p[0].column == 0)
            member.fh.seek((first.physical + DATA_START_UNITS) * UNIT)
            magic = member.fh.read(8)
            if magic == SPCACHE_MAGIC:
                self._open_spcache(owner, slabs, present, reference.objects.get(owner))
                continue
            if magic == JOURNAL_MAGIC:
                for sl, member in present:      # its copies: the one written last
                    if sl.virtual == 0 and sl.column == 0:
                        found = read_journal(member.fh, (sl.physical + DATA_START_UNITS) * UNIT)
                        if found and (self.journal is None or found.sequence > self.journal.sequence):
                            self.journal = found
                continue
            logs, errors = [], []
            for sl, member in present:
                if sl.virtual != 0 or sl.column != 0:
                    continue
                base = (sl.physical + DATA_START_UNITS) * UNIT
                member.fh.seek(base)
                magic = member.fh.read(8)
                if magic != LOG_MAGIC:
                    break       # another kind of object (a mirror's dirty region table, SPACEDRT)
                if not self.parity:     # SPACELOG addresses parity cells; not seen on a simple or mirror space
                    self.cache_note = ("its write-back cache is a SPACELOG log, not seen yet on a simple or mirror "
                                       "space: NOT read; data written last may read as zeros or older data")
                    break
                try:
                    logs.append((sl.copy, WriteCache(member.fh, base, (sl.length or 1) * UNIT, self.columns,
                                                     self.slab_size)))
                except SpacesError as exc:
                    errors.append(f"copy {sl.copy}: {exc}")
                if (sl.length or 1) > PARITY_LOG_AT // UNIT:    # the second log, from 1 GiB of the object
                    found = read_parity_log(member.fh, base + PARITY_LOG_AT, ((sl.length or 1) * UNIT) - PARITY_LOG_AT,
                                            self.interleave * self.data_columns, self.size)
                    if found and (self.journal is None or found.sequence > self.journal.sequence):
                        self.journal = found
            if logs:
                # The copies of the log can differ (one lagged by 3 records in a Server 2022 image, with the pool
                # cleanly detached): the log that runs furthest is read, as replay would.
                copy, self.cache = max(logs, key=lambda log: (log[1].end, -log[0]))
                if len({(log.end, log.records) for _, log in logs}) > 1:
                    self.cache_copies = ("its write-back cache copies differ ("
                                         + ", ".join(f"copy {c}: {log.records} writes" for c, log in sorted(logs))
                                         + f"); copy {copy}, whose log runs furthest, was read")
            elif errors:
                self.cache_note = "; ".join(errors) + ": data written last may read as zeros or older data"

    def _open_spcache(self, owner, slabs, present, layout=None):
        """Read the SPCACHE write-back cache (SpCache) held by object `owner`, a mirror of `layout` (columns,
        log2(interleave)) from its record; one column where the record was not read."""
        import uuid

        columns, interleave_log2 = layout or (1, None)
        if any(sl.column for sl in slabs) and (columns < 2 or not interleave_log2 or not 9 <= interleave_log2 <= 28):
            self.cache_note = ("its write-back cache spans several columns and its record does not say how: not "
                               "read; data written last may read as zeros or older data")
            return
        if any(sl.column >= columns for sl in slabs) or \
                sum(sl.length or 1 for sl in slabs) > _MAX_SIDE_SLABS * _MAX_SIDE_COPIES or \
                any(sl.virtual + (sl.length or 1) * columns > _MAX_SIDE_SLABS for sl in slabs):
            self.cache_note = ("its write-back cache's extents claim more than a cache Windows makes (corrupt or "
                               "crafted metadata): not read; data written last may read as zeros or older data")
            return
        by_row = {}
        # the copies in the order they are read: a repair's marked copies last, as for the space's data (research
        # log 96: a Windows 11 mirror's cache imaged mid-repair, its lost disk's copy stale, the new one flagged 5)
        for sl, member in sorted(present, key=lambda p: (_READ_RANK.get(p[0].marked, 2), p[0].copy)):
            base = (sl.physical + DATA_START_UNITS) * UNIT
            for j in range(sl.length or 1):             # an extent's length counts rows of its column
                by_row.setdefault((sl.virtual // columns + j, sl.column), []).append((member, base + j * UNIT))
        marked = sorted({(sl.copy, sl.marked) for sl, _m in present if sl.marked})
        if marked:
            self.spcache_repair = ("a repair of its write-back cache was under way ("
                                   + ", ".join(f"copy {c} {why}" for c, why in marked)
                                   + "): where a copy is not marked, it is read")
        side = _SideSpace(by_row, columns, 1 << interleave_log2) if columns > 1 else _SideSpace(by_row)
        try:
            self.spcache = SpCache(side, self.data_columns * self.interleave,
                                   uuid.UUID(bytes=self.space.guid).bytes_le if len(self.space.guid) == 16 else b"",
                                   self.size)
        except SpacesError as exc:
            self.cache_note = f"{exc}: data written last may read as zeros or older data"

    def _locate_parity(self, offset: int):
        """Map a virtual byte offset to (member, physical byte offset, run). Data unit `unit` is on column
        `unit mod columns` at physical row `unit // data_columns` of that column's slab (data_columns = columns -
        redundancy data units per physical row); the parity cells of each row are elsewhere and never read here."""
        unit, within = divmod(offset, self.interleave)
        run = self.interleave - within
        if self.spcache is not None:        # chunks of the space that its write-back cache holds
            member, physical, run = self.spcache.lookup(offset, run)
            if member is not None:
                return member, physical, run
        row = offset // self.row_bytes
        k = bisect.bisect_right(self._run_rows, row) - 1
        if k < 0 or row >= self.runs[k].row + self.runs[k].rows:
            return None, 0, run             # a row no extent holds: zeros
        held = self.runs[k]
        local = unit - held.row * self.row_bytes // self.interleave     # the unit's number within its run
        column = local % self.columns
        cell = (local // self.data_columns) * self.interleave + within  # its offset in the run's extent
        if self.cache is not None:          # the write-back cache holds newer data than the member does
            # (SPACELOG addresses a cell by its extent run's start in the space, column and offset in the run)
            record, at, run = self.cache.lookup(column, cell, run, held.row * self.row_bytes)
            if record is not None:
                return record, at, run
        member, base = held.columns[column]
        return member, base + cell, run

    def describe(self) -> str:
        return "; ".join([self._describe_layout(), *getattr(self, "pool_notes", ())])

    def without(self, guid: bytes) -> str | None:
        """The source that opens this space from the members given, less the one with disk GUID `guid` (its column
        then rebuilt from parity); None where that cannot be said (not opened by open_space, or not a member). A URL's
        query string (a SAS token) and user:password are left out, as in logs, and the whole of one that is held in memory
        only: the source goes into reports."""
        from .blob import recorded

        names = getattr(self, "member_names", None)
        if not names or guid not in names:
            return None
        kept = [recorded(n) if n.startswith(("http://", "https://")) else n for g, n in names.items() if g != guid]
        copy = f",copy={self.prefer_copy}" if self.prefer_copy is not None else ""
        source = f"spaces:{'+'.join(kept)}#{self.space.name}{copy}"
        if any(n.startswith(("http://", "https://")) and recorded(n) != n for g, n in names.items() if g != guid):
            source += " (each URL's token left out: add it back, or give the members by saved name)"
        return source

    def _describe_layout(self) -> str:
        if getattr(self, "parity", False):
            kind = {1: "single-parity", 2: "dual-parity"}.get(self.redundancy, f"{self.redundancy}-redundancy parity")
            if self.groups > 1:
                kind += f" (LRC, {self.groups} groups)"
            text = (f"Storage Spaces {kind} space {self.space.name!r}, {self.columns} columns "
                    f"({self.data_columns} data + {self.columns - self.data_columns} parity), "
                    f"{self.interleave >> 10} KiB interleave")
            if self.thin:
                text += (f"; thin, {-(-self.size // self.row_bytes) - self.unallocated} of "
                         f"{-(-self.size // self.row_bytes)} rows of {self.row_bytes >> 20} MiB allocated (the rest "
                         "reads as zeros)")
            elif self.unallocated:
                text += (f"; {self.unallocated} row(s) below its size have no extent and read as zeros (corrupt or "
                         "crafted metadata?)")
            if len(self.runs) > 1:
                text += f"; {len(self.runs)} extent runs"
            if self.rebuilt:
                held = (f"column {self.rebuilt[0]} is" if len(self.rebuilt) == 1 else
                        f"columns {', '.join(map(str, self.rebuilt))} are")
                how = "XOR of the other columns"
                if self.two_missing:
                    sector = self._code_sector()
                    how = ("its group's XOR, and where two cells of a stripe are missing the Reed-Solomon global "
                           f"parity, its code taken over {sector}-byte sectors ({self._sector_basis})")
                why = "member disk(s) missing" if self.missing else "columns marked during a repair"
                text += (f"; {why}: {held} RECONSTRUCTED from parity ({how}), correct only where "
                         "the parity was up to date when the pool stopped")
                text += self._describe_journal()
            elif getattr(self, "journal", None) is not None and self.journal.unknown:
                # Seen as a repair began: m1 back after missing writes, the regeneration cut off at 17%. Its
                # extents were not marked, and with every member given its column read stale (research log 95).
                text += ("; its parity journal holds a part of a kind not read ("
                         + ", ".join(f"kind {k} for the 2 GiB from {a:#x}" for a, k in self.journal.unknown)
                         + "), as Windows writes when a repair begins: a member may hold data older than the "
                         "others, and a read with every member given returns it; check-disk compares the stripes "
                         "with their parity and says which source to read")
            text += self._describe_marked()
            if self.cache is not None and self.cache.records:
                text += f"; {self.cache.records} write(s) read from its write-back cache"
            if self.cache is not None and self.cache.wrapped:
                text += ("; its write-back cache log reached its end and did not go on at its start as expected: it is "
                         "read only to its end, and data written last "
                         "may read as zeros or older data")
            if self.cache is not None and self.cache.index_disagrees:
                text += (f"; its write-back cache log's index names {self.cache.index_disagrees} write(s) that were "
                         "not read as it says: data written last may read as zeros or older data")
            if self.cache is not None and self.cache.unknown:
                text += (f"; {self.cache.unknown} write-back cache record(s) of a shape not seen yet were NOT read: "
                         "data written last may read as zeros or older data")
            text += self._describe_spcache()
            if self.cache_copies:
                text += "; " + self.cache_copies
            if self.cache_note:
                text += "; " + self.cache_note
            return text
        kind = {1: "simple", 2: "two-way mirror", 3: "three-way mirror"}.get(self.copies, f"{self.copies}-copy mirror")
        text = (f"Storage Spaces {kind} space {self.space.name!r}, {self.columns} column"
                f"{'s' if self.columns > 1 else ''}, {self.interleave >> 10} KiB interleave")
        if self.space.provisioning == 1:
            rows = -(-self.size // self.row_size)
            held = len({row for row, _ in self.map})
            text += (f"; thin, {min(held, rows)} of {rows} rows of {self.row_size >> 20} MiB allocated (the rest "
                     "reads as zeros, or from its write-back cache)")
        if self.prefer_copy is not None:
            everywhere = all(any(c[0] == self.prefer_copy for c in copies) for copies in self.map.values())
            text += (f"; copy {self.prefer_copy} only" if everywhere else
                     f"; copy {self.prefer_copy} where a slab has one (the others as by default)")
        if self.missing:
            text += f"; {len(self.missing)} member disk(s) missing, read from the other copies"
        text += self._describe_marked()
        text += self._describe_spcache()
        if self.cache_note:
            text += "; " + self.cache_note
        return text

    def _describe_spcache(self) -> str:
        """What the SPCACHE write-back cache gave, and what of it was not read (any kind of space)."""
        text = ""
        if getattr(self, "spcache_repair", None):
            text += "; " + self.spcache_repair
        sp = getattr(self, "spcache", None)
        if sp is not None and sp.chunks:
            text += f"; {sp.chunks} chunk(s) of {sp.chunk >> 10} KiB read from its write-back cache (SPCACHE)"
        if sp is not None and sp.unknown:
            text += (f"; {sp.unknown} write-back cache entries of a shape not seen yet were NOT read: data "
                     "written last may read as zeros or older data")
        if sp is not None and sp.unreadable:
            text += (f"; {sp.unreadable} chunk(s) of its write-back cache are on member disks not given: they "
                     "read from the members, which may hold older data")
        if sp is not None and sp.provisional:
            text += (f"; {sp.provisional} write-back cache entries logged before their data and never "
                     "committed were ignored, as Windows does")
        if sp is not None and sp.differs:
            text += (f"; its write-back cache copies differ in {sp.differs} log slot(s) (an unclean stop?): the "
                     "newest slot at each position was read, and Windows may have kept the older one")
        return text

    def compare_parity(self, chunk: int = 1 << 20, progress=None) -> ParityCheck | None:
        """Check every stripe of a parity space against its parity on the members, and where one does not match,
        name the cell (and so the member) that does not fit. Each local group's data cells and its XOR parity XOR to
        zero; with dual parity or LRC the data cells times their coefficients over GF(16) (_rs_times) also give the
        global (Reed-Solomon) parity unit. One wrong cell leaves syndromes that point at it: only a group's XOR
        syndrome, its local parity cell; only the global one, the global parity cell; both, the data cell k of that
        group whose coefficient times the XOR syndrome gives the global syndrome. Single parity cannot point: any
        one cell, rebuilt, makes the stripe consistent.

        The members are checked alone: a write still in the write-back cache has not touched them, so their data and
        parity still agree there (older than what the cache holds). None when a column is rebuilt from parity: a
        rebuilt column matches by construction, so nothing could be found.

        A mismatch means a member holds data older than the others (written while it was away: Windows records
        nothing on disk that says so) or a write cut off between data and parity. In such a stripe what a read
        returns depends on which members are given."""
        if not getattr(self, "parity", False) or self.rebuilt:
            return None
        il, c, d, g = self.interleave, self.columns, self.data_columns, self.groups
        r = c - d
        sizes = [d // g + (k < d % g) for k in range(g)]
        coefficients = self._weights() if r > g else None     # a global parity unit after the local ones
        # never more than `chunk` bytes of a column at once: several stripes when cells are small, a cell in slices
        # when it is larger (the interleave comes from the metadata: up to 256 MiB)
        rows, piece = max(1, chunk // il), min(il, chunk)
        result = ParityCheck([], 0, [], None if r == 1 else "not checked: coefficients not known for this layout")
        order = ()
        if coefficients is not None:
            # The code's packets are quarters of a logical sector (512 or 4096 bytes), which the metadata read here
            # does not give: stripes sampled over the space settle which comes first, and each stripe is tried with
            # both, so stale cells in the sample cannot turn the check off. A stripe that fits either is consistent.
            sector = self._rs_sector(coefficients, sizes, min(piece, 64 << 10))
            order = tuple(size for size in ((sector or 512), 4096 if sector != 4096 else 512) if piece % size == 0)
            result.global_parity = (f"checked (GF(16) code over {sector}-byte sectors)" if sector else
                                    "checked (the sampled stripes did not settle its sector size: each stripe is "
                                    "tried with 512 and 4096 bytes)")
            if not order:
                coefficients, result.global_parity = None, "not checked: cells smaller than a sector"

        def verdict(cell, first):
            if coefficients is None:
                return _stripe_verdict(cell, first, c, d, r, sizes, None, None)
            found = []
            for size in order:
                one = _stripe_verdict(cell, first, c, d, r, sizes, coefficients, size)
                if one is None:
                    return None
                found.append(one)
            return next((one for one in found if one[1] is not None), found[0])
        for run in self.runs:
            stripes = run.rows * UNIT // il
            for s0 in range(0, stripes, rows):
                if run.row * self.row_bytes + s0 * d * il >= self.size:
                    break
                n = min(rows, stripes - s0)
                verdicts = {}
                for sub in range(0, il, piece):
                    cells = {}
                    for column, (member, base) in run.columns.items():
                        member.fh.seek(base + s0 * il + sub)
                        cells[column] = member.fh.read(n * il if n > 1 else piece)
                    for k in range(n):
                        lo, hi = (k * il, (k + 1) * il) if n > 1 else (0, piece)
                        found = verdict(lambda col: cells[col][lo:hi], ((s0 + k) * d) % c)
                        if found is not None:
                            # every slice of a stripe must point at the same cell, or none is named
                            verdicts[k] = found if verdicts.get(k, found) == found else ("several cells", None)
                for k in range(n):
                    virtual = run.row * self.row_bytes + (s0 + k) * d * il
                    if virtual >= self.size:
                        break
                    result.checked += 1
                    if k in verdicts:
                        cell, column = verdicts[k]
                        member = run.columns[column][0] if column is not None else None
                        result.ranges.append((virtual, d * il))
                        result.culprits.append((cell, column, member.disk_guid if member is not None else None))
                if progress:
                    progress(run.row, s0)
        return result

    def _weights(self):
        """The global parity's weight of each data unit (in data-unit order), or None: single parity has no global
        parity, and plain dual parity's are known for 5 to 8 data units."""
        d, g = self.data_columns, self.groups
        if self.columns - d <= g:
            return None
        sizes = [d // g + (k < d % g) for k in range(g)]
        if g > 1:
            weights = [k + 1 for size in sizes for k in range(size)]
        else:
            found = _DUAL_COEFFICIENTS.get(d)
            weights = list(found) if found else None
        # GF(16) has 15 non-zero weights, and two units of a group with one weight could not be told apart: a group
        # of more than 15 data units (only crafted metadata gives one) has no code here
        start = 0
        for size in sizes:
            group = weights[start:start + size] if weights else []
            if weights and (not all(0 < w < 16 for w in group) or len(set(group)) != len(group)):
                return None
            start += size
        return weights

    def _code_sector(self) -> int:
        """The space's logical sector size for the global parity's code when two members are rebuilt with it: where
        its GPT header is ("EFI PART" in sector 1: offset 512 or 4096), else 512, the usual one."""
        if getattr(self, "_sector", None) is None:
            self._sector, self._sector_basis = 512, "assumed: no GPT header found to tell"
            position = self._pos        # probed through the space itself: a read in progress must not move
            for size in (512, 4096):
                self._sector = size            # read with this size: the header itself may need the code
                self.seek(size)
                try:
                    found = self.read(8) == b"EFI PART"
                except SpacesError:
                    found = False
                if found:
                    self._sector_basis = "from where the GPT header is"
                    break
            else:
                self._sector = 512
            self._pos = position
        return self._sector

    def _rs_sector(self, coefficients, sizes, length: int):
        """The sector size the global parity is coded over (its four packets are quarters of a logical sector: 512
        or 4096 bytes), from up to 64 stripes spread over the space whose local parity agrees: the size that makes
        the most of them consistent, or None if neither does."""
        c, d = self.columns, self.data_columns
        r, il = c - d, self.interleave
        score = {512: 0, 4096: 0}
        # up to 64 stripes spread over the space, found by number: the runs' lengths come from the metadata, so the
        # stripes are never listed
        total = sum(run.rows * UNIT // il for run in self.runs)
        for n in range(0, total, max(1, total // 64)):
            for run in self.runs:
                if n < run.rows * UNIT // il:
                    s = n
                    break
                n -= run.rows * UNIT // il
            if run.row * self.row_bytes + s * d * il >= self.size:
                continue
            cells = {}
            for column, (member, base) in run.columns.items():
                member.fh.seek(base + s * il)
                cells[column] = member.fh.read(length)
            if not any(any(v) for v in cells.values()):
                continue        # zeros fit any sector size
            if _stripe_verdict(lambda col: cells[col], (s * d) % c, c, d, r, sizes, None, None) is not None:
                continue        # its local parity does not agree: no help
            for size in score:
                if length % size == 0 and _stripe_verdict(lambda col: cells[col], (s * d) % c, c, d, r, sizes,
                                                           coefficients, size) is None:
                    score[size] += 1
        best = max(score, key=lambda size: (score[size], -size))      # a tie: 512, the usual logical sector
        return best if score[best] else None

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
        run = self.interleave - unit_offset
        if self.spcache is not None:        # chunks of the space that its write-back cache holds
            member, physical, run = self.spcache.lookup(offset, run)
            if member is not None:
                return member, physical, run
        copies = self.map.get((row, column))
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
        out, at = bytearray(), self._pos        # a read that fails leaves the position where it was
        while n:
            member, physical, run = self._locate(at)
            take = min(n, run)
            if member is None:
                out += bytes(take)
            else:
                member.fh.seek(physical)
                data = member.fh.read(take)
                if len(data) != take:
                    raise SpacesDamage("short read from a member disk")
                out += data
            at += take
            n -= take
        self._pos = at
        return bytes(out)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)


UNCHECKED_NOTE = ("the layout was not checked against a volume inside: no NTFS or BitLocker volume on a GPT was "
                  "found in it (a one-column space maps the same for every stripe size, so nothing was guessed; what "
                  "it holds may be ReFS, a raw volume, an MBR table, or nothing)")


def _looks_valid(vdisk: VirtualDisk) -> bool:
    """Check structures spread far across the space, so a wrong interleave can't pass.

    The GPT header, then for every partition: a BitLocker volume's three metadata blocks (offsets in
    its header, each must start with "-FVE-FS-"), or an NTFS volume's $MFT ("FILE") and backup boot
    sector. Partitions without such structures don't count.
    The GPT's LBAs are logical sectors of the space: 512 bytes, or 4096 on a pool of 4 KiB-sector disks (its header
    is in sector 1 either way).
    """
    for lba in (512, 4096):
        vdisk.seek(lba)
        header = vdisk.read(92)
        if header[:8] == b"EFI PART":
            break
    else:
        return False
    entries_lba, count, entry_size = struct.unpack_from("<QII", header, 72)
    if entry_size not in (128, 256, 512):   # the entry size is evidence: anything else would read that much
        return False
    vdisk.seek(entries_lba * lba)
    table = vdisk.read(min(count, 128) * entry_size)
    checked = 0
    for i in range(min(count, 128)):
        entry = table[i * entry_size : (i + 1) * entry_size]
        if entry[:16] == bytes(16):
            continue
        first_lba = struct.unpack_from("<Q", entry, 32)[0]
        start = first_lba * lba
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


def assemble(members: list[Member], space_name: str | None = None, parity_copy: int | None = None) -> VirtualDisk:
    """Reassemble a storage space, choosing the interleave that the stored structures confirm."""
    configured = [m for m in members if m.spaces]
    if not configured:
        raise SpacesError("none of the member disks given holds a copy of the pool configuration")
    # the copy with the highest update sequence is current: a disk the pool lost keeps the copy it had then
    newest = max(configured, key=lambda m: m.sequence)
    members = [newest] + [m for m in members if m is not newest]       # the configuration's reference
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
        vdisk = VirtualDisk(members, space.id, interleave, parity_copy)
        vdisk.interleave_verified = True
        return vdisk
    if space.columns == 1:   # one column: every interleave maps alike; take the recorded one, verify the volume
        interleave = 1 << (space.interleave_log2 or 16)
        vdisk = VirtualDisk(members, space.id, interleave)
        # With one column there is no stripe size to choose, so a volume inside proves nothing about the layout:
        # the check only kept out a space that holds ReFS, a raw volume or an MBR table, which is evidence all the
        # same (the owner's decision, 2026-11-12: open it, and say it was not checked). A damaged GPT must not
        # stop it either.
        try:
            vdisk.interleave_verified = _looks_valid(vdisk)
        except Exception:
            vdisk.interleave_verified = False
        if not vdisk.interleave_verified:
            vdisk.pool_notes.append(UNCHECKED_NOTE)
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


@answered()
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
    opened = []         # closed again if the space does not open: on Windows an open file stays locked
    try:
        members = []
        names = {}          # each member's disk GUID: the name it was given as
        first_disk = None
        for name in [n for n in body.split("+") if n]:
            disk = open_disk(resolve(name), cache_dir=cache_dir)
            opened.append(disk)
            first_disk = first_disk or disk
            for vol in volumes(disk, detect=False):
                if is_member(vol.fh):
                    members.append(parse_member(vol.fh))
                    names.setdefault(members[-1].disk_guid, name)
                    break
            else:
                raise SpacesError(f"{name} has no Storage Spaces pool partition")
        if not members:
            raise SpacesError("no member disks given")
        vdisk = assemble(members, space_name or None, int(copy) if copy else None)
        if copy and getattr(vdisk, "parity", False):
            if not any(c == int(copy) for *_, copies, _read in vdisk.marked for c, _g, _w in copies):
                raise SpacesError(f"copy={copy}: no column of this parity space has a copy {copy} (a parity column has "
                                  "one copy, and two only while a repair moves it)")
            vdisk.prefer_copy = int(copy)
        elif copy:
            wanted = int(copy)
            repairing = any(c == wanted and why for *_, copies, _read in vdisk.marked for c, _g, why in copies)
            if not repairing and any(all(c[0] != wanted for c in copies) for copies in vdisk.map.values()):
                raise SpacesError(f"copy {wanted} is not present for every slab (copies: {vdisk.copies}; a member "
                                  "holding it may be missing)")
            vdisk.prefer_copy = wanted
    except BaseException:
        for disk in opened:
            try:
                disk.close()
            except Exception:
                pass
        raise
    vdisk.owns_members = True
    vdisk.member_names = names
    vdisk._stats_source = first_disk
    vdisk.cache_path = None
    if getattr(first_disk, "cache_path", None) is not None:
        guids = "-".join(sorted(m.disk_guid.hex()[:8] for m in members))
        suffix = f"-copy{vdisk.prefer_copy}" if vdisk.prefer_copy is not None else ""
        vdisk.cache_path = Path(first_disk.cache_path) / f"space-{vdisk.space.id}-{guids}{suffix}"
        vdisk.cache_path.mkdir(parents=True, exist_ok=True)
    return vdisk
