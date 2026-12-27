"""Windows dynamic disks: the Logical Disk Manager (LDM) database, and the volumes it describes.

A dynamic disk (Windows 2000 to Windows Server; deprecated in Windows 11, whose client builds no longer make them)
holds a 1 MiB database that describes every volume of its disk group: simple, spanned, striped, mirrored and
RAID-5 volumes, laid out over the group's disks. Every disk of the group carries a copy of the whole database. This
module reads that database and assembles a volume from the member disks named to it.

On disk (big-endian throughout; the public descriptions of the format, checked against images that Windows Server
2003 R2 and 2008 R2 made, from libldm's test data):

- **PRIVHEAD**, the disk's private header: on an MBR disk (partition type 0x42) at sector 6; on a GPT disk in the
  last sector of the "LDM metadata partition", with copies in the database's sectors 1856 and 2047. It names the disk (a GUID), its disk group, where the disk's data
  area (the "logical disk") starts, and where the database (the "config") is.
- **TOCBLOCK**, a table of contents in the database's sectors 1 or 2, and 2045 or 2046: where the config region is within it.
- **VMDB**, the config region's header: the size of each record slot (VBLK) and where the first one is.
- **VBLKs**, the records, each in one or more slots of a group: a disk group (0x35, 0x45), disks (0x34, 0x44),
  volumes (0x51), components (0x32), partitions (0x33). A volume has one component, or two for a mirror; a
  component (concatenated, striped or RAID-5) has partitions, each a run of sectors on one disk, at an offset
  within the volume or in a column.

Every count, length and offset comes from the disk, so each is bounded: a crafted database fails with LdmError, never
a loop or an allocation of its own choosing.
"""

from __future__ import annotations

import io
import struct
import uuid
from dataclasses import dataclass, field

from .mdraid import CutShort, read_or_end
from .unread import answered

SECTOR = 512
MBR_PRIVHEAD_SECTOR = 6
LDM_METADATA_GUID = uuid.UUID("5808c8aa-7e8f-42e0-85d2-e1e90434cfb3")
LDM_DATA_GUID = uuid.UUID("af9b60a0-1431-4f62-bc68-3311714a69ad")
MAX_CONFIG_SECTORS = 1 << 16    # the database is 2,048 sectors as Windows makes it; a larger one is not read
MAX_VBLK_SIZE = 4096            # a record slot is 128 bytes as Windows makes it
MAX_FRAGMENTS = 64              # slots one record spans
MAX_RECORDS = 1 << 16
MAX_PARTS = 1024                # partitions of one volume
MAX_COMPONENTS = 8              # components of one volume: one, or a mirror's two sides
MAX_COLUMNS = 64
MAX_CHUNK_SECTORS = 1 << 16

# VBLK record types and the flags that add fields
COMPONENT, PARTITION, DISK3, DISK_GROUP3, DISK4, DISK_GROUP4, VOLUME = 0x32, 0x33, 0x34, 0x35, 0x44, 0x45, 0x51
COMP_STRIPED_FLAG = 0x10        # a component's chunk size and column count follow
PART_INDEX_FLAG = 0x08          # a partition's column index follows
VOL_ID1, VOL_ID2, VOL_SIZE2, VOL_DRIVE = 0x08, 0x20, 0x80, 0x02
COMP_TYPES = {1: "striped", 2: "concatenated", 3: "RAID-5"}


class LdmError(Exception):
    pass


class LdmDamage(LdmError, CutShort):
    """A read of a volume that cannot be answered: an OSError, as every failed read of a volume is."""


@dataclass
class PrivHead:
    disk_guid: str
    group_guid: str
    group_name: str
    logical_start: int          # sectors from the disk's start: where partitions' starts count from
    logical_size: int
    config_start: int           # sectors from the disk's start
    config_size: int
    version: tuple[int, int]
    at: int                     # the sector the header was read from
    note: str = ""              # said of it: another copy was read, or its checksum does not hold


@dataclass
class Component:
    oid: int
    name: str
    kind: int                   # 1 striped, 2 concatenated, 3 RAID-5
    parent: int
    chunk: int = 0              # sectors
    columns: int = 0


@dataclass
class Partition:
    oid: int
    name: str
    start: int                  # sectors from the disk's logical start
    volume_offset: int          # sectors within the volume (concatenated components)
    size: int
    parent: int
    disk: int
    index: int = 0              # the column (striped and RAID-5 components)


@dataclass
class Volume:
    oid: int
    name: str
    kind: str                   # "gen" or "raid5"
    size: int                   # sectors
    components: int
    partition_type: int = 0
    guid: str | None = None
    drive_hint: str | None = None


@dataclass
class Database:
    group_name: str
    disks: dict[int, tuple[str, str]] = field(default_factory=dict)        # object ID -> (name, GUID)
    volumes: dict[int, Volume] = field(default_factory=dict)
    components: dict[int, Component] = field(default_factory=dict)
    partitions: dict[int, Partition] = field(default_factory=dict)

    _comps_of: dict | None = field(default=None, repr=False)
    _parts_of: dict | None = field(default=None, repr=False)

    def _index(self) -> None:
        """Components by volume and partitions by component, built once: a layout is then a lookup, not a scan of
        every record (a crafted database of many records would otherwise cost volumes x partitions steps)."""
        self._comps_of, self._parts_of = {}, {}
        for comp in self.components.values():
            self._comps_of.setdefault(comp.parent, []).append(comp)
        for part in self.partitions.values():
            self._parts_of.setdefault(part.parent, []).append(part)

    def layout(self, volume: Volume) -> list[tuple[Component, list[Partition]]]:
        if self._comps_of is None:
            self._index()
        comps = self._comps_of.get(volume.oid, [])
        if len(comps) > MAX_COMPONENTS:
            raise LdmError(f"{volume.name}: {len(comps)} components (a mirror has 2)")
        out = []
        for comp in sorted(comps, key=lambda c: c.oid):
            parts = self._parts_of.get(comp.oid, [])
            if len(parts) > MAX_PARTS:
                raise LdmError(f"{volume.name}: {len(parts)} partitions in one component")
            out.append((comp, parts))
        return out

    def describe(self, volume: Volume) -> str:
        layout = self.layout(volume)
        if volume.kind == "raid5":
            return "RAID-5"
        if len(layout) > 1:
            return "mirrored"
        if not layout:
            return "no components"
        comp, parts = layout[0]
        if comp.kind == 1:
            return "striped"
        return "spanned" if len(parts) > 1 else "simple"


def _read(fh, offset: int, length: int) -> bytes:
    fh.seek(offset)
    data = fh.read(length)
    if len(data) < length:
        raise LdmError(f"the disk ends before byte {offset + length}")
    return data


def _safe(text: str) -> str:
    """A name from the database as cdexp shows it: every character that is not printable escaped (\\xNN, \\uNNNN,
    \\UNNNNNNNN), so no name can move the cursor, colour or retitle a terminal, or pass for other text, wherever it is
    shown (a listing, a description, an error)."""
    out = []
    for ch in text:
        if ch.isprintable():
            out.append(ch)
        else:
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}")
    return "".join(out)


def _text(raw: bytes) -> str:
    return _safe(raw.split(b"\0", 1)[0].decode("ascii", errors="replace"))


def _size(fh) -> int:
    return fh.seek(0, io.SEEK_END)


def sound(raw: bytes) -> bool:
    """Whether a PRIVHEAD's or TOCBLOCK's checksum holds: the sum of its bytes, those of the checksum itself left out
    (so on every copy of both on the 19 disks of the test data, Windows Server 2003 R2's and 2008 R2's)."""
    return struct.unpack_from(">I", raw, 8)[0] == sum(raw) - sum(raw[8:12])


def _metadata_partition(fh, end: int) -> tuple[int, int] | None:
    """(first, last sector) of a GPT disk's LDM metadata partition, by the table at the disk's start or its copy at the end."""
    for at in (1, end - 1):
        try:
            header = _read(fh, at * SECTOR, SECTOR)
            if header[:8] != b"EFI PART":
                continue
            lba, count, entry_size = struct.unpack_from("<QII", header, 72)
            if not (128 <= entry_size <= 4096 and 0 < count <= 1024):
                continue
            table = _read(fh, lba * SECTOR, min(count * entry_size, 1 << 20))
        except (LdmError, OSError, ValueError):
            continue
        for entry in range(0, len(table) - entry_size + 1, entry_size):
            if uuid.UUID(bytes_le=table[entry:entry + 16]) == LDM_METADATA_GUID:
                return struct.unpack_from("<QQ", table, entry + 32)
    return None


def find_privhead(fh) -> PrivHead | None:
    """The disk's PRIVHEAD: at sector 6 of an MBR dynamic disk, or in the last sector of a GPT disk's LDM metadata
    partition; else a copy of it in the database (its sectors 1856 and 2047: on an MBR disk the database is the disk's
    last 2,048 sectors). The first whose checksum holds; where none does, the first there is, which is said (`note`).
    None when the disk has none."""
    from .unread import soft

    fh = soft(fh)                       # a place that cannot be read is no answer about the other
    end = _size(fh) // SECTOR
    metadata = _metadata_partition(fh, end)
    candidates = [MBR_PRIVHEAD_SECTOR, end - 1, end - 192]
    if metadata is not None:
        candidates = [metadata[1], metadata[1] - 191, metadata[0] + 1856, *candidates]
    damaged = None
    for sector in candidates:
        try:
            raw = _read(fh, sector * SECTOR, SECTOR)
        except (LdmError, OSError, ValueError):
            continue
        if raw[:8] != b"PRIVHEAD":
            continue
        major, minor = struct.unpack_from(">HH", raw, 0x0C)
        logical_start, logical_size, config_start, config_size = struct.unpack_from(">QQQQ", raw, 0x11B)
        head = PrivHead(_text(raw[0x30:0x70]).lower(), _text(raw[0xB0:0xF0]).lower(), _text(raw[0xF0:0x110]),
                        logical_start, logical_size, config_start, config_size, (major, minor), sector)
        if sound(raw):
            if sector != candidates[0]:
                head.note = f"its private header in sector {candidates[0]} is damaged: the copy in sector {sector} was read"
            return head
        head.note = f"the checksum of its private header in sector {sector} does not hold, and there is no sound copy"
        damaged = damaged or head
    return damaged


class _Cursor:
    """Fields of one record, each read checked against its end."""

    def __init__(self, data: bytes, at: int):
        self.data, self.at = data, at

    def take(self, n: int) -> bytes:
        if n < 0 or self.at + n > len(self.data):
            raise LdmError("a database record ends inside a field")
        out = self.data[self.at:self.at + n]
        self.at += n
        return out

    def byte(self) -> int:
        return self.take(1)[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def vnum(self) -> int:
        n = self.byte()
        if n > 8:
            raise LdmError(f"a database number of {n} bytes")
        return int.from_bytes(self.take(n), "big")

    def vstr(self) -> str:
        return _safe(self.take(self.byte()).decode("utf-8", errors="replace"))


def read_database(fh, head: PrivHead) -> Database:
    """The disk group's records, from the copy of the database on this disk."""
    from .unread import soft

    if not 0 < head.config_size <= MAX_CONFIG_SECTORS:
        raise LdmError(f"a database of {head.config_size} sectors")
    base = head.config_start * SECTOR
    toc, seen = None, soft(fh)
    for sector in (1, 2, head.config_size - 3, head.config_size - 2):      # the TOCBLOCK and its copies
        if 0 < sector < head.config_size:
            try:
                raw = _read(seen, base + sector * SECTOR, SECTOR)
            except OSError:
                continue
            if raw[:8] == b"TOCBLOCK" and raw[0x24:0x2A] == b"config" and (toc is None or sound(raw)):
                toc = raw
                if sound(raw):
                    break
    if toc is None:
        raise LdmError("no TOCBLOCK in the database")
    config_at, config_sectors = struct.unpack_from(">QQ", toc, 0x2E)
    if not 0 < config_at < head.config_size or not 0 < config_sectors <= head.config_size - config_at:
        raise LdmError("the TOCBLOCK's config region lies outside the database")
    vmdb_at = base + config_at * SECTOR
    vmdb = _read(fh, vmdb_at, SECTOR)
    if vmdb[:4] != b"VMDB":
        raise LdmError("no VMDB where the TOCBLOCK says")
    slot, first = struct.unpack_from(">II", vmdb, 8)
    if not 16 < slot <= MAX_VBLK_SIZE or first >= config_sectors * SECTOR:
        raise LdmError(f"VBLKs of {slot} bytes from byte {first}")
    db = Database(_text(vmdb[0x16:0x35]))
    region = _read(fh, vmdb_at + first, config_sectors * SECTOR - first)
    groups: dict[int, dict[int, bytes]] = {}
    expected: dict[int, int] = {}
    for at in range(0, len(region) - slot + 1, slot):
        block = region[at:at + slot]
        if block[:4] != b"VBLK" or not any(block[16:]):
            continue
        group, record, count = struct.unpack_from(">IHH", block, 8)
        if not 0 < count <= MAX_FRAGMENTS or record >= count:
            continue                        # a slot that is not part of a whole record
        groups.setdefault(group, {})[record] = block[16:]
        if expected.setdefault(group, count) != count:
            expected[group] = -1            # slots of one record saying different counts: not whole (D-501)
        if len(groups) > MAX_RECORDS:
            raise LdmError(f"more than {MAX_RECORDS} database records")
    for group, pieces in groups.items():
        if expected[group] < 0 or len(pieces) != expected[group]:
            continue                        # a record whose slots disagree, or are not all here: left out
        _record(db, b"".join(pieces[i] for i in range(expected[group])))
    return db


def _record(db: Database, data: bytes) -> None:
    if len(data) < 8:
        return
    flags, kind = data[2], data[3]
    cursor = _Cursor(data, 8)
    if kind not in (COMPONENT, PARTITION, DISK3, DISK4, VOLUME):
        return
    oid = cursor.vnum()
    name = cursor.vstr()
    if kind == COMPONENT:
        cursor.vstr()                       # its state
        comp_kind = cursor.byte()
        cursor.take(4)
        cursor.vnum()                       # its partitions' count
        cursor.take(16)                     # the log commit ID and zeros
        parent = cursor.vnum()
        chunk = columns = 0
        if flags & COMP_STRIPED_FLAG:
            cursor.take(1)
            chunk = cursor.vnum()
            columns = cursor.vnum()
        db.components[oid] = Component(oid, name, comp_kind, parent, chunk, columns)
    elif kind == PARTITION:
        cursor.take(12)                     # zeros and the log commit ID
        start = cursor.u64()
        volume_offset = cursor.u64()
        size = cursor.vnum()
        parent = cursor.vnum()
        disk = cursor.vnum()
        index = cursor.vnum() if flags & PART_INDEX_FLAG else 0
        db.partitions[oid] = Partition(oid, name, start, volume_offset, size, parent, disk, index)
    elif kind == DISK3:
        db.disks[oid] = (name, cursor.vstr().lower())
    elif kind == DISK4:
        db.disks[oid] = (name, str(uuid.UUID(bytes=cursor.take(16))))
    elif kind == VOLUME:
        volume_kind = cursor.vstr()
        cursor.vstr()                       # "disable drive letter", empty as Windows writes it
        cursor.take(14 + 7)                 # its state, its type byte and the fields after it
        components = cursor.vnum()
        cursor.take(16)                     # the log commit ID and zeros
        size = cursor.vnum()
        cursor.take(4)
        partition_type = cursor.byte()
        guid = str(uuid.UUID(bytes=cursor.take(16)))
        drive = None
        for flag in (VOL_ID1, VOL_ID2, VOL_SIZE2):
            if flags & flag:
                cursor.vstr()
        if flags & VOL_DRIVE:
            drive = cursor.vstr()
        db.volumes[oid] = Volume(oid, name, volume_kind, size, components, partition_type, guid, drive)


class _Piece:
    """One partition of a volume: a run of sectors on a member disk."""

    def __init__(self, fh, at: int, size: int):
        self.fh, self.at, self.size = fh, at, size      # bytes

    def read(self, offset: int, length: int) -> bytes:
        if offset >= self.size:
            return b""
        self.fh.seek(self.at + offset)
        return self.fh.read(min(length, self.size - offset))


class VolumeStream(io.RawIOBase):
    """A dynamic volume as one read-only stream, assembled from its partitions on the member disks."""

    def __init__(self, size: int, read):
        self.size, self._read, self._pos = size, read, 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        from . import seeking

        self._pos = seeking.position(self._pos, self.size, offset, whence)     # a negative position is refused
        return self._pos

    def read(self, size: int = -1) -> bytes:
        if self._pos >= self.size:
            return b""
        size = self.size - self._pos if size is None or size < 0 else min(size, self.size - self._pos)
        try:
            out = self._read(self._pos, size)
        except LdmError as exc:
            raise LdmDamage(str(exc)) from exc
        if len(out) < size:                 # not an end: what comes after it is there, on this disk or on another
            raise LdmDamage(f"a member disk ends before its data does: of {size} bytes from byte {self._pos} of the "
                            f"volume, {len(out)} are there")
        self._pos += len(out)
        return out

    def readinto(self, buffer) -> int:
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)


def _concatenated(pieces: list[tuple[int, _Piece]]):
    """(volume offset in bytes, piece) pairs: read across them in order, zeros where none is."""
    pieces = sorted(pieces, key=lambda p: p[0])

    def read(offset: int, length: int) -> bytes:
        out = []
        while length > 0:
            here = next(((start, piece) for start, piece in pieces if start <= offset < start + piece.size), None)
            if here is None:
                following = [start for start, _ in pieces if start > offset]
                gap = min(length, (min(following) - offset) if following else length)
                out.append(b"\0" * gap)
            else:
                start, piece = here
                data = piece.read(offset - start, min(length, start + piece.size - offset))
                if not data:
                    break
                out.append(data)
                gap = len(data)
            offset += gap
            length -= gap
        return b"".join(out)

    return read


def _striped(columns: list[_Piece | None], chunk: int):
    """RAID-0 over the columns: chunk (bytes) after chunk, column after column."""
    n = len(columns)

    def read(offset: int, length: int) -> bytes:
        out = []
        while length > 0:
            number, within = divmod(offset, chunk)
            row, column = divmod(number, n)
            take = min(length, chunk - within)
            piece = columns[column]
            if piece is None:
                raise LdmError(f"column {column} of the striped volume is on a disk not given")
            data = piece.read(row * chunk + within, take)
            if len(data) < take:
                break
            out.append(data)
            offset += take
            length -= take
        return b"".join(out)

    return read


def _raid5(columns: list[_Piece | None], chunk: int):
    """RAID-5 over the columns, as Windows lays it out (left-symmetric, found by reading Windows Server 2003 R2's and
    2008 R2's volumes: the other three layouts give no file system): each row's parity on the column counted down
    from the last, its data starting on the column after the parity and wrapping round. A missing column's chunk is
    the XOR of the others'."""
    n = len(columns)
    absent = [i for i, piece in enumerate(columns) if piece is None]
    if len(absent) > 1:
        raise LdmError(f"{len(absent)} columns of the RAID-5 volume are on disks not given: one can be rebuilt")

    def column_read(column: int, at: int, take: int) -> bytes:
        piece = columns[column]
        if piece is not None:
            data = piece.read(at, take)
            if len(data) < take:
                raise LdmError(f"column {column} ends before its byte {at + take}")
            return data
        value = 0
        for other, piece in enumerate(columns):
            if other != column:
                value ^= int.from_bytes(column_read(other, at, take), "little")
        return value.to_bytes(take, "little")

    def read(offset: int, length: int) -> bytes:
        out = []
        while length > 0:
            number, within = divmod(offset, chunk)
            row, position = divmod(number, n - 1)
            parity = (n - 1) - row % n
            column = (parity + 1 + position) % n
            take = min(length, chunk - within)
            out.append(column_read(column, row * chunk + within, take))
            offset += take
            length -= take
        return b"".join(out)

    return read


@dataclass
class Member:
    """A disk named to the reader: its file object and what its PRIVHEAD says."""
    fh: object
    head: PrivHead


def assemble(db: Database, volume: Volume, members: list[Member], side: int | None = None) \
        -> tuple[VolumeStream, str, list[str]]:
    """The volume as a stream, a description, and what is missing (disks not given: the volume is read without them
    when its layout allows, a mirror from either side, RAID-5 one column short). `side` (from 1) picks which side of
    a mirror is read; by default the first that can be. The stream's `side` says which was: (number, count, the
    component's name), or None for a volume that is not a mirror."""
    by_guid = {m.head.disk_guid: m for m in members}
    missing: list[str] = []

    def piece(part: Partition) -> _Piece | None:
        if part.disk not in db.disks:
            raise LdmError(f"{part.name}: its disk (object {part.disk}) is not in the database")
        name, guid = db.disks[part.disk]
        member = by_guid.get(guid)
        if member is None:
            missing.append(name)
            return None
        return _Piece(member.fh, (member.head.logical_start + part.start) * SECTOR, part.size * SECTOR)

    size = volume.size * SECTOR
    layout = db.layout(volume)
    if not layout:
        raise LdmError(f"{volume.name} has no components in the database")
    readers = []
    for comp, parts in layout:
        if comp.kind == 2:                  # concatenated: simple and spanned volumes, and each side of a mirror
            pieces = [(p.volume_offset * SECTOR, piece(p)) for p in parts]
            if any(pc is None for _, pc in pieces):
                readers.append(None)
            else:
                readers.append(_concatenated(pieces))
            continue
        least = 3 if comp.kind == 3 else 1         # RAID-5 needs a parity column and two of data
        if not least <= comp.columns <= MAX_COLUMNS or not 0 < comp.chunk <= MAX_CHUNK_SECTORS:
            raise LdmError(f"{comp.name}: {comp.columns} columns of {comp.chunk} sectors")
        columns: list[_Piece | None] = [None] * comp.columns
        for p in parts:
            if not 0 <= p.index < comp.columns:
                raise LdmError(f"{p.name}: column {p.index} of {comp.columns}")
            columns[p.index] = piece(p)
        if comp.kind == 1:
            readers.append(None if any(c is None for c in columns) else _striped(columns, comp.chunk * SECTOR))
        elif comp.kind == 3:
            readers.append(_raid5(columns, comp.chunk * SECTOR))
        else:
            raise LdmError(f"{comp.name}: a component of type {comp.kind}")
    if side is not None:
        if len(layout) < 2:
            raise LdmError(f"{volume.name} is not a mirror: it has no sides to choose")
        if not 1 <= side <= len(layout):
            raise LdmError(f"{volume.name} has {len(layout)} sides: side {side} is not one")
        if readers[side - 1] is None:
            raise LdmError(f"side {side} of {volume.name} ({layout[side - 1][0].name}) needs disks not given: "
                           f"{', '.join(sorted(set(missing)))}")
        chosen = side - 1
    else:
        usable = [i for i, r in enumerate(readers) if r is not None]
        if not usable:
            raise LdmError(f"{volume.name} ({db.describe(volume)}) needs disks not given: "
                           f"{', '.join(sorted(set(missing)))}")
        chosen = usable[0]
    stream = VolumeStream(size, readers[chosen])
    stream.side = (chosen + 1, len(layout), layout[chosen][0].name) if len(layout) > 1 else None
    stream.sides = [(comp.name, reader) for (comp, _), reader in zip(layout, readers)] if len(layout) > 1 else []
    return stream, db.describe(volume), sorted(set(missing))


class LdmDisk(io.RawIOBase):
    """A dynamic volume opened as a read-only disk (its file system at offset 0); it keeps the member disks open."""

    def __init__(self, stream: VolumeStream, volume: Volume, group: str, kind: str, given: int, missing: list[str]):
        self._stream = stream
        self._kept: list = []
        self._stats_source = None
        self.size = stream.size
        self.volume = volume
        self.group = group
        self.kind = kind
        self.given = given
        self.missing = missing
        self.cache_path = None

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        return self._stream.seek(offset, whence)

    def tell(self) -> int:
        return self._stream.tell()

    def read(self, size: int = -1) -> bytes:
        return read_or_end(self._stream, self.size, size)

    def readinto(self, buffer) -> int:
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)

    @property
    def copies(self) -> int:
        """The sides of a mirror present (1 for any other volume): check-disk compares them when more than one."""
        return max(1, sum(1 for _, reader in getattr(self._stream, "sides", []) if reader is not None))

    @property
    def copies_note(self) -> str:
        side = getattr(self._stream, "side", None)
        read = f"side {side[0]}, {side[2]}" if side else "the first side"
        return f"Windows dynamic mirror; reads use {read} (another with #{self.volume.name}:N)"

    @property
    def copies_hint(self) -> str:
        return f"ldm:...#{self.volume.name}:N"

    def compare_copies(self, chunk: int = 1 << 20, progress=None) -> list[tuple[int, int]]:
        """Volume (offset, length) ranges, in 64 KiB units, where the mirror's sides present differ."""
        readers = [reader for _, reader in getattr(self._stream, "sides", []) if reader is not None]
        if len(readers) < 2:
            return []
        unit = 64 * 1024
        out: list[tuple[int, int]] = []
        for start in range(0, self.size, chunk):
            length = min(chunk, self.size - start)
            blocks = [read(start, length) for read in readers]
            if all(b == blocks[0] for b in blocks[1:]):
                continue
            for at in range(0, length, unit):
                pieces = [b[at:at + unit] for b in blocks]
                if any(p != pieces[0] for p in pieces[1:]):
                    if out and out[-1][0] + out[-1][1] == start + at:
                        out[-1] = (out[-1][0], out[-1][1] + len(pieces[0]))
                    else:
                        out.append((start + at, len(pieces[0])))
            if progress:
                progress(start + length, self.size)
        return out

    @property
    def stats(self):
        return getattr(self._stats_source, "stats", None)

    @property
    def allocated(self):
        return None

    def prefetch_ranges(self, ranges, progress=None) -> int:
        from .blob import not_mapped

        return not_mapped()

    def describe(self) -> str:
        note = ""
        side = getattr(self._stream, "side", None)
        if side and not self.missing:   # both sides here: which one is read, and how to read the other
            number, count, name = side
            note = f"; side {number} of {count} read ({name}): the others with #{self.volume.name}:N"
        if self.missing:
            how = "read from the other side of the mirror" if self.kind == "mirrored" else \
                "the missing column rebuilt from parity" if self.kind == "RAID-5" else "read without it"
            note = f"; {', '.join(self.missing)} not given: {how}"
        return f"Windows dynamic volume {self.volume.name!r} ({self.kind}, disk group {self.group!r}{note})"

    def close(self):
        for disk in self._kept:
            try:
                disk.close()
            except Exception:
                pass
        self._kept = []
        super().close()


def needed_disks(db: Database, volume: Volume) -> set[str]:
    """The names of the disks the volume's partitions are on."""
    return {db.disks.get(p.disk, (f"object {p.disk}", ""))[0] for _, parts in db.layout(volume) for p in parts}


@answered()
def open_volume(spec: str, resolve, open_disk, cache_dir=None) -> LdmDisk:
    """Open ``ldm:DISK1+DISK2[+...][#VOLUME]``: member disks by saved name, URL or path; ``#VOLUME`` names the
    volume (Volume1, as the database names it) when the disks hold more than one."""
    kept: list = []         # closed again if it does not open: on Windows an open file stays locked
    try:
        return _open_volume(spec, resolve, open_disk, cache_dir, kept)
    except BaseException:
        for disk in kept:
            disk.close()
        raise


def _open_volume(spec: str, resolve, open_disk, cache_dir, kept: list) -> LdmDisk:
    body, _, want = spec[len("ldm:"):].partition("#")
    members = []
    for name in [n for n in body.split("+") if n]:
        disk = open_disk(resolve(name), cache_dir=cache_dir)
        kept.append(disk)
        head = find_privhead(disk)
        if head is None:
            raise LdmError(f"{name} is not a dynamic disk (no LDM private header)")
        members.append(Member(disk, head))
    if not members:
        raise LdmError("no member disks given")
    groups = {m.head.group_guid for m in members}
    if len(groups) > 1:
        raise LdmError("the disks belong to different disk groups: name the disks of one group")
    db, failed = None, []
    for member in members:              # each disk of the group has the whole database
        try:
            db = read_database(member.fh, member.head)
            if db.volumes:
                break
            failed.append("no volume in it")
        except LdmError as exc:
            failed.append(str(exc))
    if db is None:
        raise LdmError(failed[0] if len(members) == 1 else f"no disk's copy of the database can be read: {failed[0]}")
    given = {m.head.disk_guid for m in members}
    names = {guid: name for name, guid in db.disks.values()}
    unknown = [m.head.disk_guid for m in members if m.head.disk_guid not in names]
    if unknown:
        raise LdmError(f"disk {unknown[0]} is not in its group's database")
    volumes = sorted(db.volumes.values(), key=lambda v: v.name)
    side = None
    name, colon, number = want.rpartition(":")
    if colon and number.isdigit() and name:      # VOLUME:N, side N of a mirror
        want, side = name, int(number)
    if want:
        chosen = [v for v in volumes if v.name == want]
        if not chosen:
            listed = ", ".join(v.name for v in volumes) or "none"
            raise LdmError(f"no volume named {want!r} in disk group {db.group_name!r} (its volumes: {listed})")
        volume = chosen[0]
    else:
        here = {names[g] for g in given}
        whole = [v for v in volumes if needed_disks(db, v) <= here]

        def readable(v: Volume) -> bool:   # without a disk not given: a mirror's other side, RAID-5 one short
            if not needed_disks(db, v) & here:
                return False
            try:
                assemble(db, v, members)
                return True
            except LdmError:
                return False

        found = whole or [v for v in volumes if readable(v)]
        if len(found) != 1:
            listed = "; ".join(f"{v.name} ({db.describe(v)} on {', '.join(sorted(needed_disks(db, v)))})"
                               for v in volumes)
            say = "none of its volumes can be read from" if not found else \
                f"{len(found)} volumes lie wholly on" if whole else f"{len(found)} volumes can be read from"
            raise LdmError(f"disk group {db.group_name!r}: {say} the disks given; choose one with ldm:...#VOLUME "
                           f"({listed})")
        volume = found[0]
    stream, kind, missing = assemble(db, volume, members, side)
    disk = LdmDisk(stream, volume, db.group_name, kind, len(members), missing)
    disk._kept = kept
    disk._stats_source = members[0].fh
    return disk


@answered()
def describe_member(fh) -> str | None:
    """For a listing: what a dynamic disk's database says of it and its group's volumes; None when it is not a
    dynamic disk. A database that cannot be read (damaged, or crafted to stop a listing) is said, never raised: the
    rest of the listing goes on."""
    try:
        head = find_privhead(fh)
    except (LdmError, OSError, ValueError, struct.error):
        return None
    if head is None:
        return None
    try:
        db = read_database(fh, head)
        me = next((name for name, guid in db.disks.values() if guid == head.disk_guid), "?")
        volumes = "; ".join(f"{v.name} ({db.describe(v)} on {', '.join(sorted(needed_disks(db, v)))})"
                            for v in sorted(db.volumes.values(), key=lambda v: v.name)[:20])
    except (LdmError, OSError, ValueError, struct.error) as exc:
        return f"Windows dynamic disk (its LDM database was not read: {exc})"
    note = f" ({head.note})" if head.note else ""
    return (f"Windows dynamic disk {me} of disk group {db.group_name!r}{note}: {volumes}; open one with "
            f"`ldm:DISK[+DISK...][#VOLUME]`")


def lone_volumes(fh) -> list[tuple[int, Volume, str, str, list[str], VolumeStream]] | None:
    """The volumes of a dynamic disk's group that can be read from this disk alone (simple; spanned or striped wholly
    on it; one side of a mirror), as (their place among the group's volumes by name, the volume, its kind, the
    group's name, the disks not here, its stream). None for a disk that is not dynamic (no private header); raises
    LdmError for a database that is not read."""
    head = find_privhead(fh)
    if head is None:
        return None
    db = read_database(fh, head)
    member = Member(fh, head)
    here = next((name for name, guid in db.disks.values() if guid == head.disk_guid), None)
    out = []
    for n, volume in enumerate(sorted(db.volumes.values(), key=lambda v: v.name)):
        if here is None or here not in needed_disks(db, volume):
            continue
        try:
            stream, kind, missing = assemble(db, volume, [member])
        except LdmError:
            continue                        # needs disks not here: open it with ldm:DISK1+DISK2
        out.append((n, volume, kind, db.group_name, missing, stream))
    return out
