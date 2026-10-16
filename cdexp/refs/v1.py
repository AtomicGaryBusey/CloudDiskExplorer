"""ReFS 1.x (Windows Server 2012 R2 and Windows 8.1: ReFS 1.2; Windows Server 2012 and Windows 8: 1.1): our own
reader, on the same Entry/Stream model as the 3.x reader (fs.py), so the index, cat/cp, the GUI and the rest work
unchanged.

Worked out on a volume Windows Server 2012 R2 made (tests/fixtures/refs-2012r2.vhd.xz, tests/azure/refs1x/),
against Joachim Metz's libfsrefs format notes (GFDL; "Resilient File System (ReFS)", 2012-2023), which name most
structures; where they differ from the volume, the volume wins (noted below). Much of the 1.2 layout was published
before: by Willi Ballenthin (2012-2013, the first public 1.x notes), Henry Georges (MSc thesis, NTNU, 2018) and
Nordvik, Georges, Toolan and Axelsson, "Reverse engineering of ReFS" (Digital Investigation 30, 2019), which
gives the node header's end offset at +0x18, data runs counted in 16 KiB entry blocks, the allocators and
deleted records in node slack and old blocks (docs/findings/refs-1x-2x-prior-work.md). ReFS 1.1 was checked on
Ballenthin's 2012 images (Windows 8 beta build 8250): every block's checksum holds and a 74.5 MB file reads
back with the SHA-256 kernel.org publishes for it.

- Metadata blocks are 16 KiB whatever the cluster size (64 KiB on 1.x), numbered in 16 KiB units from the start
  of the volume. Each starts with a 48-byte header whose first u64 is the block's own number.
- Every metadata block is checked: CRC-64/NVME (the 3.x algorithm; libfsrefs calls it ECMA-182) of the whole
  block, stored in the 24-byte reference that points at it (block number, checksum descriptor, 8-byte value).
  The superblock and the checkpoints check themselves: the same CRC with their own 24-byte self reference zeroed.
- Block 30 is the superblock: checkpoint block numbers at the offset in +0x50 (count at +0x54). Each checkpoint:
  version at +0x34, sequence at +0x40, the number of tree references at +0x58 and their offsets after it; the
  newer sequence wins. 1.2 has six trees (3.x: thirteen); the first is the object table.
- B+ tree nodes: at +0x30 the offset (from there) of the node header; in the header the level at +0x0C, the
  key-index start, row count and end at +0x10/+0x14/+0x18 (3.x: end at +0x20). Rows as on 3.x. An index node's
  values are block references.
- A directory's rows: 0x10 (its own record), 0x30 names: type 2 a directory (object ID at +0, times at +0x10,
  attributes at +0x40), type 1 a file whose record is the value itself, an embedded node with times at +0x28,
  attributes at +0x48, the file ID (directory, ordinal) at +0x50/+0x58, size at +0x68. Hard links do not exist.
- A record's attribute rows use the 3.4 layout (type at key+0x08, name from key+0x0C): named streams inline in
  chunks of at most 4,072 bytes (handled as on 3.4); the data (type 0x80) is an embedded node whose header data
  (at the offset in +0x04) holds the allocated size, size and valid length at +0x0C/+0x14/+0x1C, and whose rows
  are runs: (file offset, length, volume position) in 16 KiB units, then a checksum descriptor (u16 1 when
  checksums follow, u8 type, u8 size of one, u32 bytes that follow). Without integrity it is 0, 0, 8, 0; on an
  integrity stream type 2 (CRC-64/NVME, the metadata algorithm), 8 bytes, one per 16 KiB unit, which follow.
  Measured on integrity.bin of the Server 2012 R2 volume (256 KiB: 16 values, each the CRC-64 of its 16 KiB).

Deleted entries (node slack and old copies of directory blocks), the change journal and check-volume work as on 3.x.
There is no metadata log on 1.2: every block of the Server 2012 R2 volume is accounted for without one (the
change journal and old metadata copies are what record changes; docs/design/refs-plan.md, phase 6). Not read
yet on 1.x: block reference counts. EFS does not exist on ReFS 1.x. See docs/design/refs-plan.md (phase 6).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from ..names import escape_lone_surrogates
from .fs import ROOT, Entry, Extent, RefsFS, Stream, entry_name, win32_attributes
from .minstore import RefsError, Stats, crc64_nvme, readable_units

BLOCK = 16384
SUPERBLOCK = 30
WRITTEN = 0x10


@dataclass
class Ref1:
    block: int
    checksum_type: int
    checksum: bytes

    @classmethod
    def parse(cls, data: bytes, offset: int = 0) -> "Ref1":
        if offset < 0 or offset + 16 > len(data):
            raise RefsError(f"block reference at {offset:#x} outside its {len(data)}-byte buffer")
        block, _z, kind, digest_offset, digest_length = struct.unpack_from("<QHBBH", data, offset)
        start = offset + 8 + digest_offset
        return cls(block, kind, bytes(data[start:start + min(digest_length, 8)]))


@dataclass
class Boot1:
    major: int
    minor: int
    serial: int
    clusters: int
    cluster_size: int


@dataclass
class Object1:
    root: Ref1


@dataclass
class Checkpoint1:
    block: int
    sequence: int
    roots: list
    checksum_ok: bool
    log_lsn: int = 0


def parse_rows1(buf: bytes, base: int) -> tuple[int, list[tuple[int, bytes, bytes]]]:
    """A 1.x B+ tree node at base (a block: 0x30; embedded in a row's value: 0): (level, [(flags, key, value)])."""
    if base + 4 > len(buf):
        raise RefsError("B+ tree node outside its buffer")
    header = base + struct.unpack_from("<I", buf, base)[0]
    if header + 0x20 > len(buf):
        raise RefsError("B+ tree node header outside its buffer")
    level = buf[header + 0x0C]
    start, count, end = struct.unpack_from("<III", buf, header + 0x10)
    if end < start or (end - start) // 4 != count or header + end > len(buf):
        raise RefsError("B+ tree node with an inconsistent key index")
    rows = []
    for i in range(count):
        row = header + struct.unpack_from("<H", buf, header + start + 4 * i)[0]
        if row + 14 > len(buf):
            raise RefsError("B+ tree row outside its node")
        size, key_offset, key_length, flags, value_offset, value_length = struct.unpack_from("<IHHHHH", buf, row)
        if row + size > len(buf) or key_offset + key_length > size or value_offset + value_length > size:
            raise RefsError("B+ tree row outside its node")
        rows.append((flags, bytes(buf[row + key_offset:row + key_offset + key_length]),
                     bytes(buf[row + value_offset:row + value_offset + value_length])))
    return level, rows


def all_rows1(buf: bytes, base: int):
    """Every row a 1.x node still holds, live or not: (live, key, value). As on 3.x, rows sit one after another
    from the header's first-row offset (+0x00) to its data-area end (+0x04), and the key index names only the live
    ones; the others (flag 0x4, "free" in libfsrefs) are deleted or superseded rows not overwritten yet. As on 3.x
    the walk goes on past the data-area end, up to the key index, while rows still parse (minstore.all_rows)."""
    header = base + struct.unpack_from("<I", buf, base)[0]
    if header + 0x20 > len(buf):
        return
    first, used = struct.unpack_from("<II", buf, header)
    start, count, end = struct.unpack_from("<III", buf, header + 0x10)
    live = set()
    if end >= start and (end - start) // 4 == count and header + end <= len(buf):
        live = {header + struct.unpack_from("<H", buf, header + start + 4 * i)[0] for i in range(count)}
    pos, stop = header + first, min(header + max(used, start), len(buf))
    while pos + 16 <= stop:
        size, key_offset, key_length, _flags, value_offset, value_length = struct.unpack_from("<IHHHHH", buf, pos)
        if size < 16 or pos + size > stop or key_offset + key_length > size or value_offset + value_length > size:
            break
        yield (pos in live, bytes(buf[pos + key_offset:pos + key_offset + key_length]),
               bytes(buf[pos + value_offset:pos + value_offset + value_length]))
        pos += size


class Store1:
    """The metadata of one ReFS 1.x volume: blocks, checksums, the checkpoint and the object table."""

    def __init__(self, fh, offset: int = 0):
        self.fh, self.offset = fh, offset
        self.stats = Stats()
        fh.seek(offset)
        boot = fh.read(512)
        sectors, bytes_per_sector, sectors_per_cluster = struct.unpack_from("<QII", boot, 0x18)
        cluster_size = bytes_per_sector * sectors_per_cluster
        self.boot = Boot1(boot[0x28], boot[0x29], struct.unpack_from("<Q", boot, 0x38)[0],
                          sectors * bytes_per_sector // cluster_size, cluster_size)
        self.cluster = BLOCK                     # the unit of block numbers and of file runs
        self.size = sectors * bytes_per_sector
        self.readable_clusters = readable_units(fh, offset, self.size // BLOCK, BLOCK)   # in 16 KiB blocks
        self.checkpoint = self._choose_checkpoint()
        self._objects: dict[int, Object1] | None = None

    # -- blocks ------------------------------------------------------------------------------------------------

    def read(self, offset: int, length: int) -> bytes:
        self.fh.seek(self.offset + offset)
        data = self.fh.read(length)
        if len(data) < length:
            raise RefsError(f"short read at volume byte {offset}")
        return data

    def read_clusters(self, block: int, count: int = 1) -> bytes:
        return self.read(block * BLOCK, count * BLOCK)

    @staticmethod
    def translate(block: int) -> int:
        return block

    def read_page(self, ref: Ref1) -> bytes:
        page = self.read_clusters(ref.block)
        self.stats.pages += 1
        if struct.unpack_from("<Q", page, 0)[0] != ref.block:
            raise RefsError(f"metadata block {ref.block} does not carry its own number")
        if ref.checksum_type == 2 and len(ref.checksum) == 8:
            if struct.pack("<Q", crc64_nvme(page)) == ref.checksum:
                self.stats.checksums_ok += 1
            else:                               # recorded and reported (check-volume), not hidden, as on 3.x
                self.stats.checksums_bad.append((0, ref.block))
        else:
            self.stats.checksums_unchecked += 1
        return page

    def _self_checked(self, block: int, self_ref_field: int) -> tuple[bytes, bool]:
        """A superblock or checkpoint and whether its own checksum holds; self_ref_field is where the block keeps
        the offset of its self reference (+0x58 in the superblock, +0x38 in a checkpoint)."""
        page = self.read_clusters(block)
        self_ref_at, = struct.unpack_from("<I", page, self_ref_field)
        if self_ref_at + 24 > len(page):
            raise RefsError(f"block {block}: its self reference is outside it")
        ref = Ref1.parse(page, self_ref_at)
        zeroed = bytearray(page)
        zeroed[self_ref_at:self_ref_at + 24] = bytes(24)
        return page, ref.checksum_type == 2 and struct.pack("<Q", crc64_nvme(bytes(zeroed))) == ref.checksum

    def _choose_checkpoint(self) -> Checkpoint1:
        superblock = self.read_clusters(SUPERBLOCK)
        if struct.unpack_from("<Q", superblock, 0)[0] != SUPERBLOCK:
            raise RefsError("no ReFS 1.x superblock at block 30")
        offset, count, self_at = struct.unpack_from("<III", superblock, 0x50)
        found = []
        for block in struct.unpack_from(f"<{min(count, 4)}Q", superblock, offset):
            try:
                page, ok = self._self_checked(block, 0x38)
            except (RefsError, struct.error):
                continue
            sequence, = struct.unpack_from("<Q", page, 0x40)
            n, = struct.unpack_from("<I", page, 0x58)
            roots = [Ref1.parse(page, o) for o in struct.unpack_from(f"<{min(n, 16)}I", page, 0x5C)]
            found.append(Checkpoint1(block, sequence, roots, ok))
        if not found:
            raise RefsError("neither checkpoint is readable")
        good = [c for c in found if c.checksum_ok] or found
        return max(good, key=lambda c: c.sequence)

    # -- trees ---------------------------------------------------------------------------------------------------

    @staticmethod
    def visit(seen: set, ref: Ref1) -> None:
        """No block twice in one tree (Minstore.visit): a loop, or a crafted DAG that would fan out."""
        if ref.block in seen:
            raise RefsError(f"B+ tree block {ref.block} is referenced twice in one tree (a loop, or a crafted tree)")
        seen.add(ref.block)

    def walk(self, ref: Ref1, depth: int = 0, seen: set | None = None):
        """The (key, value) rows of a tree's leaves, in order."""
        if depth > 12:
            raise RefsError("B+ tree deeper than 12 levels (a loop?)")
        seen = set() if seen is None else seen
        self.visit(seen, ref)
        level, rows = parse_rows1(self.read_page(ref), 0x30)
        for _flags, key, value in rows:
            if level:
                yield from self.walk(Ref1.parse(value), depth + 1, seen)
            else:
                yield key, value

    def leaf_pages(self, ref: Ref1, depth: int = 0, seen: set | None = None):
        """Every leaf block (bytes) of the tree rooted at ref."""
        if depth > 12:
            raise RefsError("B+ tree deeper than 12 levels (a loop?)")
        seen = set() if seen is None else seen
        self.visit(seen, ref)
        page = self.read_page(ref)
        level, rows = parse_rows1(page, 0x30)
        if level == 0:
            yield page
            return
        for _flags, _key, value in rows:
            yield from self.leaf_pages(Ref1.parse(value), depth + 1, seen)

    def objects(self) -> dict[int, Object1]:
        if self._objects is None:
            self._objects = {}
            for key, value in self.walk(self.checkpoint.roots[0]):
                oid, = struct.unpack_from("<Q", key, 8)
                self._objects[oid] = Object1(Ref1.parse(value))
        return self._objects

    @staticmethod
    def shared() -> set:
        return set()            # block reference counts: not decoded on 1.x


class Refs1FS(RefsFS):
    """A ReFS 1.x volume, browsed like a 3.x one."""

    v1 = True

    def __init__(self, fh, offset: int = 0):
        self.store = Store1(fh, offset)
        self.cluster = BLOCK
        self._dirs: dict[int, list] = {}
        self.data_checksums_ok = 0
        self.data_checksums_bad: list[int] = []

    def describe(self) -> str:
        bad = len(self.store.stats.checksums_bad)
        return (f"ReFS {self.version}, {self.store.boot.cluster_size // 1024} KiB clusters, serial "
                f"{self.store.boot.serial:016x}" + (f"; {bad} metadata block(s) failed their checksum" if bad else ""))

    def _entry(self, oid: int, key: bytes, value: bytes, deleted: bool = False) -> Entry | None:
        if len(key) < 4 or struct.unpack_from("<H", key)[0] != 0x30:
            return None
        kind, = struct.unpack_from("<H", key, 2)
        name = entry_name(key[4:])
        if kind == 2 and len(value) >= 0x48:                # a directory: its object ID, times, attributes
            child, = struct.unpack_from("<Q", value, 0)
            c, m, ch, a = struct.unpack_from("<4Q", value, 0x10)
            attributes, = struct.unpack_from("<I", value, 0x40)
            return Entry(name, True, (child, 0), c, m, ch, a, win32_attributes(attributes) | 0x10, 0, None, False,
                         deleted)
        if kind == 1 and len(value) >= 0x78:                # a file: the value is its record
            c, m, ch, a = struct.unpack_from("<4Q", value, 0x28)
            attributes, = struct.unpack_from("<I", value, 0x48)
            home, ordinal = struct.unpack_from("<QQ", value, 0x50)
            size, = struct.unpack_from("<Q", value, 0x68)
            return Entry(name, False, (home or oid, ordinal), c, m, ch, a, win32_attributes(attributes), size, value,
                         False, deleted)
        return None

    def attributes(self, record: bytes) -> list[tuple[bytes, bytes]]:
        level, rows = parse_rows1(record, 0)
        if level == 0:
            return [(k, v) for _f, k, v in rows]
        out, seen = [], set()
        for _flags, _key, value in rows:
            out.extend(self.store.walk(Ref1.parse(value), seen=seen))
        return out

    def streams(self, entry: Entry) -> list[Stream]:
        if entry.record is None:
            return []
        out, chunks = [], {}
        for key, value in self.attributes(entry.record):
            if len(key) < 12:
                continue
            kind, = struct.unpack_from("<H", key, 8)
            if kind == 0x80 and not key[12:].strip(b"\x00"):
                out.insert(0, self._data(value, entry))
            elif kind == 0xB0:
                name = escape_lone_surrogates(key[12:].decode("utf-16-le", "surrogatepass"))
                chunks.setdefault(name, []).append((struct.unpack_from("<I", key, 4)[0], value))
        out.extend(self._named_streams(chunks, {}))
        return out

    def physical_runs(self, stream: Stream) -> list[tuple[int | None, int]]:
        """(volume block or None for zeros, count) in file order, in 16 KiB units: 1.x has no containers."""
        runs, position = [], 0
        for e in stream.extents:
            if e.vcn > position:
                runs.append((None, e.vcn - position))
            runs.append((None if e.sparse or e.unwritten else e.vlcn, e.length))
            position = e.vcn + e.length
        return runs

    def _data(self, value: bytes, entry: Entry) -> Stream:
        """The data attribute: an embedded node with sizes in its header data and runs as its rows."""
        header = struct.unpack_from("<H", value, 4)[0]
        allocated, size, valid = struct.unpack_from("<QQQ", value, header + 0x0C)
        # System files such as the change journal (object 0x520's "Change Journal") keep their size only in the
        # attribute, as on 3.x: an entry size of 0 defers to it.
        if size != entry.size and not entry.deleted and entry.size != 0:
            raise RefsError(f"data of {entry.name!r}: its attribute says {size} bytes, its entry {entry.size}")
        level, rows = parse_rows1(value, 0)
        if level:
            leaves, seen = [], set()
            for _f, _k, v in rows:
                leaves.extend(self.store.walk(Ref1.parse(v), seen=seen))
        else:
            leaves = [(k, v) for _f, k, v in rows]
        extents = _runs1(leaves)
        if entry.deleted and not level and not extents and not (allocated or size or valid) and entry.size:
            rebuilt = _rebuilt_runs1(value, entry.size)
            if rebuilt:
                return Stream("", entry.size, entry.size, extents=rebuilt, rebuilt=True)
        return Stream("", size, min(valid, size), extents=extents)

    # -- deleted-entry recovery (history.py, RefsFS.deleted) -------------------------------------------------------

    @staticmethod
    def page_rows(page: bytes):
        return all_rows1(page, 0x30)

    @staticmethod
    def page_position(page: bytes) -> tuple[int, int]:
        """(block number, sequence) from a 1.x block header."""
        return struct.unpack_from("<QQ", page, 0)

    def old_table_pages(self, directories: list[int], log=lambda *_: None):
        """Old copies of directory blocks anywhere on the volume. A 1.x block header names no table, so a block
        counts as a directory's if it is a leaf whose file records (live or in slack) name that directory as
        their home (+0x50); blocks of the live directory tables are skipped."""
        store = self.store
        live_blocks = set()
        for oid in directories:
            obj = store.objects().get(oid)
            if obj:
                live_blocks.update(struct.unpack_from("<Q", page, 0)[0] for page in store.leaf_pages(obj.root))
        total = store.size // BLOCK
        for block in range(total):
            if block and block % 65536 == 0:
                log(f"  {block * BLOCK >> 20} of {total * BLOCK >> 20} MiB")
            if block in live_blocks:
                continue
            try:
                page = store.read_clusters(block)
            except RefsError:
                break
            if struct.unpack_from("<Q", page, 0)[0] != block:
                continue
            try:
                header = 0x30 + struct.unpack_from("<I", page, 0x30)[0]
                if header + 0x20 > len(page) or page[header + 0x0C]:
                    continue
                homes = set()
                for _live, key, value in all_rows1(page, 0x30):
                    if len(key) >= 4 and key[:4] == b"\x30\x00\x01\x00" and len(value) >= 0x60:
                        homes.add(struct.unpack_from("<Q", value, 0x50)[0])
            except struct.error:
                continue
            for home in homes:
                if home >= ROOT:
                    yield home, page, block

    def deleted(self, oid: int, live_ids: set | None = None) -> list[Entry]:
        return RefsFS.deleted(self, oid, live_ids)

    def efs_metadata(self, entry: Entry) -> bytes | None:
        return None             # ReFS 1.x does not support EFS


__all__ = ["Refs1FS", "Store1", "parse_rows1", "ROOT"]


def _runs1(rows) -> list[Extent]:
    """A 1.x data attribute's runs from its rows (key, value): (file offset, length, volume position) in 16 KiB
    units, then their checksums (_digests1)."""
    extents = []
    for _key, run in rows:
        if len(run) < 24:
            continue
        vcn, length, position = struct.unpack_from("<QQQ", run, 0)
        extents.append(Extent(vcn, position, length, WRITTEN if position else 0x20, _digests1(run, length)))
    return sorted(extents, key=lambda e: e.vcn)


def _rebuilt_runs1(value: bytes, size: int) -> list[Extent]:
    """The runs of a deleted file whose data attribute was truncated before the delete.

    Deleting a file on 1.2 first truncates it: the attribute's allocated size, size and valid length become 0 and
    its run rows are deleted (flag 0x4), but the rows stay in the embedded node's slack, and the directory entry
    keeps the size (+0x68). Seen on both of Nordvik et al.'s 1.2 images: `DeletedFile.txt` (45 and 26 bytes; the
    data at the run's position is the file's text). The old runs are used only when they start at the file's
    first unit, follow one another without a gap, all point somewhere and cover the size; otherwise none."""
    try:
        rows = [(k, v) for live, k, v in all_rows1(value, 0) if not live]
    except struct.error:
        return []
    extents, position = [], 0
    for e in _runs1(rows):
        if e.vcn != position or not e.vlcn or not e.length:
            return []
        extents.append(e)
        position += e.length
    return extents if extents and position * BLOCK >= size > (position - extents[-1].length) * BLOCK else []


def _digests1(run: bytes, length: int) -> tuple[bytes, ...]:
    """The per-16 KiB checksums after a 1.x run (integrity streams): CRC-64 values when the descriptor says type 2,
    8 bytes each, as many as the run has units. Anything else: none (the data is read without a check)."""
    if len(run) < 32:
        return ()
    present, kind, size, total = struct.unpack_from("<HBBI", run, 24)
    if not present or kind != 2 or size != 8 or total != 8 * length or len(run) < 32 + total:
        return ()
    return tuple(run[32 + 8 * i:40 + 8 * i] for i in range(length))
