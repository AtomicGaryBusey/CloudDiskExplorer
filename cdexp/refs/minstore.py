"""ReFS 3.x metadata layer: boot record, superblock, checkpoint, page references, Minstore B+ trees, the
container table (virtual to physical clusters) and the object table.

Written from the format as documented by forefst (Baptiste Bonnet, docs/structures/*.md: vbr, supb, chkp,
page_header, page_references, btree_node, container_table, object_table) and by Prade et al. (FAU CS-2019-05);
no forefst code is used. Every page checksum that the volume records is recomputed and reported, never
trusted and never fatal: evidence may be damaged, and a reader that refuses a bad page hides the rest.

Layout in brief:
  boot record (sector 0) -> superblock (cluster 30; copies at clusters N-2 and N-3; newest clock wins)
  -> two checkpoints (newest valid clock wins) -> 13 root page references
  -> B+ trees of "MSB+" pages. Pages are 16 KiB (four 4 KiB clusters, one page-reference slot each) or one
  64 KiB cluster. Cluster numbers inside trees are virtual: container = vlcn >> bit_length(CPC), physical =
  container start + (vlcn & (CPC - 1)), from the container table (itself addressed physically).
"""

from __future__ import annotations

import hashlib
import io
import struct
from dataclasses import dataclass, field

SUPERBLOCK_LCN = 30
ROOT_NAMES = ("object table", "medium allocator", "container allocator", "schema table", "parent-child table",
              "object table (copy)", "block refcount", "container table", "container table (copy)",
              "schema table (copy)", "container index", "integrity state", "small allocator")
PHYSICAL_ROOTS = {7, 8, 12}
CHECKSUM_NONE, CHECKSUM_CRC32C, CHECKSUM_CRC64, CHECKSUM_SHA256 = 0, 1, 2, 4


class RefsError(Exception):
    pass


def readable_units(fh, offset: int, claimed: int, unit: int) -> int:
    """The units (clusters or blocks) a boot record claims, cut to what the file object holds past offset: a
    crafted sector count must not make the volume larger than the evidence (allocation.py sizes its sets by it)."""
    try:
        end = fh.seek(0, io.SEEK_END)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return claimed
    if not isinstance(end, int) or end <= offset:
        return claimed
    return min(claimed, (end - offset) // unit)


# -- checksums ------------------------------------------------------------------------------------------

def _crc_table(poly: int, bits: int) -> list[int]:
    table = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ poly if c & 1 else c >> 1
        table.append(c & ((1 << bits) - 1))
    return table


_CRC64 = _crc_table(0x9A6C9329AC4BC9B5, 64)     # CRC-64/NVME (reflected), not ECMA-182
_CRC32C = _crc_table(0x82F63B78, 32)


def crc64_nvme(data: bytes) -> int:
    crc = 0xFFFFFFFFFFFFFFFF
    table = _CRC64
    for b in data:
        crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFFFFFFFFFF


def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    table = _CRC32C
    for b in data:
        crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def boot_checksum(boot: bytes) -> int:
    """The boot record's 16-bit checksum: rotate right by one, add the byte; bytes 3..511 except 0x16-0x17."""
    s = 0
    for i in range(3, 512):
        if i in (0x16, 0x17):
            continue
        s = (((s >> 1) | (s << 15)) + boot[i]) & 0xFFFF
    return s


# -- structures ------------------------------------------------------------------------------------------

@dataclass
class BootRecord:
    major: int
    minor: int
    bytes_per_sector: int
    cluster_size: int
    sectors: int
    checksum_kind: int        # what the volume was formatted with (an upgrade does not change it)
    flags: int
    serial: int
    bytes_per_container: int
    checksum_ok: bool

    @property
    def clusters(self) -> int:
        return self.sectors * self.bytes_per_sector // self.cluster_size


@dataclass
class PageRef:
    lcns: tuple[int, ...]
    checksum_type: int
    checksum: bytes

    @classmethod
    def parse(cls, data: bytes, offset: int = 0) -> "PageRef":
        if offset < 0 or offset + 0x28 > len(data):
            raise RefsError(f"page reference at {offset:#x} outside its {len(data)}-byte buffer")
        lcns = struct.unpack_from("<4Q", data, offset)
        kind, digest_offset, digest_length = struct.unpack_from("<BBI", data, offset + 0x22)
        start = offset + 0x20 + digest_offset
        return cls(lcns, kind, bytes(data[start:start + min(digest_length, 32)]))


@dataclass
class Checkpoint:
    lcn: int
    clock: int
    allocator_clock: int
    major: int
    minor: int
    flags: int
    ref_size: int
    roots: list[PageRef]
    checksum_ok: bool | None
    log_lsn: int = 0     # +0x70: the log position the checkpoint includes; later MLog records are not in it


@dataclass
class Node:
    """One B+ tree page: its level (0 = leaf) and its live rows (key, value) in key-index order."""
    level: int
    rows: list[tuple[bytes, bytes]]
    table_id: int
    clock: int


@dataclass
class ObjectEntry:
    oid: int
    root: PageRef
    lsn: int
    row_size: int


@dataclass
class Stats:
    pages: int = 0
    checksums_ok: int = 0
    checksums_bad: list = field(default_factory=list)     # (table id, first lcn)
    checksums_unchecked: int = 0


class Minstore:
    """The metadata of one ReFS 3.x volume, read through a seekable file object positioned at the volume."""

    def __init__(self, fh, offset: int = 0):
        self.fh = fh
        self.offset = offset
        self.stats = Stats()
        self.boot = self._read_boot()
        if self.boot.major != 3:
            raise RefsError(f"ReFS {self.boot.major}.{self.boot.minor}: only ReFS 3.x is supported yet")
        self.cluster = self.boot.cluster_size
        self.page_size = max(self.cluster, 16384)
        self.slots = self.page_size // self.cluster
        self.superblock_lcn, self.superblock_clock, self.checkpoint_lcns, self.volume_guid = self._read_superblock()
        self.checkpoint = self._choose_checkpoint()
        self.containers: dict[int, int] = {}
        self.container_clusters = 0
        self._load_containers()
        self._objects: dict[int, ObjectEntry] | None = None
        self.readable_clusters = readable_units(fh, offset, self.boot.clusters, self.cluster)

    # -- raw reads --------------------------------------------------------------------------------------

    def read(self, offset: int, length: int) -> bytes:
        self.fh.seek(self.offset + offset)
        data = self.fh.read(length)
        if len(data) < length:
            raise RefsError(f"short read at byte {offset} of the volume")
        return data

    def read_clusters(self, lcn: int, count: int = 1) -> bytes:
        return self.read(lcn * self.cluster, count * self.cluster)

    def translate(self, vlcn: int) -> int:
        """Virtual cluster number to physical, through the container table."""
        cpc = self.container_clusters
        if not cpc:
            raise RefsError("the container table is not loaded")
        container = vlcn >> cpc.bit_length()
        start = self.containers.get(container)
        if start is None:
            raise RefsError(f"virtual cluster {vlcn:#x} is in container {container}, which the table does not list")
        return start + (vlcn & (cpc - 1))

    # -- boot record, superblock, checkpoint -----------------------------------------------------------

    def _read_boot(self) -> BootRecord:
        boot = self.read(0, 512)
        if boot[3:7] != b"ReFS" or boot[0x10:0x14] != b"FSRS":
            raise RefsError("not a ReFS boot record")
        sectors, bps, spc = struct.unpack_from("<QII", boot, 0x18)
        major, minor, kind, flags = struct.unpack_from("<BBHI", boot, 0x28)
        serial, per_container = struct.unpack_from("<QQ", boot, 0x38)
        stored, = struct.unpack_from("<H", boot, 0x16)
        if bps not in (512, 1024, 2048, 4096) or spc not in (1, 2, 4, 8, 16, 32, 64, 128):
            raise RefsError(f"implausible geometry: {bps} bytes per sector, {spc} sectors per cluster")
        return BootRecord(major, minor, bps, bps * spc, sectors, kind, flags, serial, per_container,
                          boot_checksum(boot) == stored)

    def _read_superblock(self):
        best = None
        clusters = self.boot.clusters
        for lcn in (SUPERBLOCK_LCN, clusters - 2, clusters - 3):
            try:
                page = self.read_clusters(lcn)
            except RefsError:
                continue
            if page[:4] != b"SUPB":
                continue
            clock, = struct.unpack_from("<Q", page, 0x68)
            refs_offset, refs_count = struct.unpack_from("<II", page, 0x70)
            if refs_count != 2 or refs_offset + 16 > len(page):
                continue
            lcns = struct.unpack_from("<2Q", page, refs_offset)
            if best is None or clock > best[1]:
                best = (lcn, clock, lcns, bytes(page[0x50:0x60]))
        if best is None:
            raise RefsError("no readable superblock (clusters 30, N-2, N-3)")
        return best

    def _choose_checkpoint(self) -> Checkpoint:
        found = []
        for lcn in self.checkpoint_lcns:
            try:
                found.append(self._read_checkpoint(lcn))
            except (RefsError, struct.error):
                continue
        if not found:
            raise RefsError("neither checkpoint is readable")
        # The newest checkpoint whose self-checksum holds; if none can be checked or all fail, the newest.
        good = [c for c in found if c.checksum_ok is not False] or found
        return max(good, key=lambda c: c.clock)

    def _read_checkpoint(self, lcn: int) -> Checkpoint:
        page = self.read_clusters(lcn, self.slots)
        if page[:4] != b"CHKP":
            raise RefsError(f"no checkpoint at cluster {lcn}")
        major, minor, self_offset, ref_size = struct.unpack_from("<HHII", page, 0x54)
        clock, allocator_clock = struct.unpack_from("<QQ", page, 0x60)
        flags, = struct.unpack_from("<I", page, 0x78)
        count, = struct.unpack_from("<I", page, 0x90)
        if ref_size not in (0x30, 0x48, 0x68) or count != 13:
            raise RefsError(f"checkpoint at cluster {lcn}: unexpected layout (reference size {ref_size:#x}, "
                            f"{count} roots)")
        table = 0x94
        if flags & 0x0200:                       # indirect: 0x94 holds the offset of the offset array
            table, = struct.unpack_from("<I", page, 0x94)
        if table + 13 * 4 > len(page):
            raise RefsError(f"checkpoint at cluster {lcn}: its root table ({table:#x}) is outside it")
        offsets = struct.unpack_from("<13I", page, table)
        roots = [PageRef.parse(page, o) for o in offsets]
        log_lsn, = struct.unpack_from("<Q", page, 0x70)
        return Checkpoint(lcn, clock, allocator_clock, major, minor, flags, ref_size, roots,
                          self._checkpoint_checksum(page, self_offset, ref_size), log_lsn)

    def _checkpoint_checksum(self, page: bytes, self_offset: int, ref_size: int) -> bool | None:
        """The checkpoint's own page reference (at the offset in CHKP+0x58) holds a checksum of the checkpoint:
        over the clusters that reference lists, with the whole reference zeroed. Measured on Server 2025
        (ReFS 3.14, 4 KiB clusters): CRC-32C over one cluster with the 48-byte reference zeroed."""
        if not self_offset or self_offset + ref_size > len(page):
            return None
        ref = PageRef.parse(page, self_offset)
        if not ref.checksum or ref.checksum_type == CHECKSUM_NONE:
            return None
        clusters = max(1, sum(1 for lcn in ref.lcns if lcn not in (0, 0xFFFFFFFFFFFFFFFF)))
        length = clusters * self.cluster
        # the checksum covers those clusters: a page short of them, or a reference outside them, cannot be checked
        # (None), never a mismatch from zeroing past the body's end (the engineering review's D-510)
        if len(page) < length or self_offset + ref_size > length:
            return None
        body = bytearray(page[:length])
        body[self_offset:self_offset + ref_size] = bytes(ref_size)
        return _digest(ref.checksum_type, bytes(body), len(ref.checksum)) == ref.checksum

    # -- pages and trees -------------------------------------------------------------------------------

    def read_page(self, ref: PageRef, physical: bool = False) -> bytes:
        parts = []
        for lcn in ref.lcns[:self.slots]:
            parts.append(self.read_clusters(lcn if physical else self.translate(lcn)))
        page = b"".join(parts)
        self.stats.pages += 1
        if ref.checksum_type in (CHECKSUM_CRC64, CHECKSUM_SHA256, CHECKSUM_CRC32C) and ref.checksum:
            if _digest(ref.checksum_type, page, len(ref.checksum)) == ref.checksum:
                self.stats.checksums_ok += 1
            else:
                self.stats.checksums_bad.append((struct.unpack_from("<Q", page, 0x48)[0], ref.lcns[0]))
        else:
            self.stats.checksums_unchecked += 1
        return page

    @staticmethod
    def parse_node(page: bytes) -> Node:
        if page[:4] != b"MSB+":
            raise RefsError("not a B+ tree page (no MSB+ signature)")
        level, rows = parse_rows(page, 0x50)
        table_id, = struct.unpack_from("<Q", page, 0x48)
        clock, = struct.unpack_from("<Q", page, 0x10)
        return Node(level, rows, table_id, clock)

    @staticmethod
    def visit(seen: set, ref: PageRef, physical: bool = False) -> None:
        """A tree is a tree: a page reached twice in one walk is a loop, or index rows that share a child (a crafted
        DAG of a few pages that the depth limit alone lets fan out into billions of reads)."""
        key = (physical, ref.lcns[0])
        if key in seen:
            raise RefsError(f"B+ tree page at cluster {ref.lcns[0]:#x} is referenced twice in one tree "
                            f"(a loop, or a crafted tree)")
        seen.add(key)

    def leaf_pages(self, ref: PageRef, physical: bool = False, depth: int = 0, seen: set | None = None):
        """Every leaf page (bytes) of the tree rooted at ref."""
        if depth > 16:
            raise RefsError("B+ tree deeper than 16 levels (a loop?)")
        seen = set() if seen is None else seen
        self.visit(seen, ref, physical)
        page = self.read_page(ref, physical)
        node = self.parse_node(page)
        if node.level == 0:
            yield page
            return
        for _key, value in node.rows:
            yield from self.leaf_pages(PageRef.parse(value), physical, depth + 1, seen)

    def walk(self, ref: PageRef, physical: bool = False, depth: int = 0, seen: set | None = None):
        """Every leaf row (key, value) of the tree rooted at ref, in key order."""
        if depth > 16:
            raise RefsError("B+ tree deeper than 16 levels (a loop?)")
        seen = set() if seen is None else seen
        self.visit(seen, ref, physical)
        node = self.parse_node(self.read_page(ref, physical))
        if node.level == 0:
            yield from node.rows
            return
        for _key, value in node.rows:
            yield from self.walk(PageRef.parse(value), physical, depth + 1, seen)

    # -- container table and object table --------------------------------------------------------------

    def _load_containers(self):
        errors = []
        for index in (7, 8):                     # the two copies; the first readable one is used
            try:
                containers, cpc = {}, 0
                for key, value in self.walk(self.checkpoint.roots[index], physical=True):
                    container, = struct.unpack_from("<Q", key, 0)
                    cpc, = struct.unpack_from("<I", value, 0x18)
                    containers[container] = struct.unpack_from("<Q", value, len(value) - 16)[0]
                if containers and cpc and cpc & (cpc - 1) == 0:
                    self.containers, self.container_clusters = containers, cpc
                    return
                errors.append(f"root {index}: no usable rows")
            except (RefsError, struct.error) as exc:
                errors.append(f"root {index}: {exc}")
        raise RefsError("container table unreadable: " + "; ".join(errors))

    def objects(self) -> dict[int, ObjectEntry]:
        """The object table: object ID -> the root page of that object's own table."""
        if self._objects is None:
            errors = []
            for index in (0, 5):
                try:
                    found = {}
                    for key, value in self.walk(self.checkpoint.roots[index]):
                        oid, = struct.unpack_from("<Q", key, 8)
                        lsn, = struct.unpack_from("<Q", value, 0x18)
                        entry = ObjectEntry(oid, PageRef.parse(value, 0x20), lsn, len(value))
                        if oid not in found or lsn >= found[oid].lsn:   # duplicates: keep the newer row
                            found[oid] = entry
                    self._objects = found
                    break
                except (RefsError, struct.error) as exc:
                    errors.append(f"root {index}: {exc}")
            else:
                raise RefsError("object table unreadable: " + "; ".join(errors))
        return self._objects

    def shared(self) -> dict[int, int]:
        """Clusters that more than one file points at (block clone, deduplication): virtual cluster -> extra
        references. From the block reference-count table (root 6): each row covers a range of clusters (key: first
        cluster, count) and holds a u16 per cluster at value+0x1C (worked out on the four test volumes: the non-zero
        entries are exactly the clusters a block-cloned file shares with its source)."""
        if getattr(self, "_shared", None) is None:
            shared = {}
            for key, value in self.walk(self.checkpoint.roots[6]):
                if len(key) < 16:
                    continue
                start, count = struct.unpack_from("<QQ", key, 0)
                if count > 1 << 20 or 0x1C + 2 * count > len(value):
                    continue
                for i, extra in enumerate(struct.unpack_from(f"<{count}H", value, 0x1C)):
                    if extra:
                        shared[start + i] = extra
            self._shared = shared
        return self._shared

    def summary(self) -> dict:
        c = self.checkpoint
        return {
            "version": f"{self.boot.major}.{self.boot.minor}",
            "checkpoint_version": f"{c.major}.{c.minor}",
            "cluster_size": self.cluster,
            "clusters": self.boot.clusters,
            "boot_checksum_ok": self.boot.checksum_ok,
            "superblock_lcn": self.superblock_lcn,
            "checkpoint_lcn": c.lcn,
            "checkpoint_clock": c.clock,
            "checkpoint_flags": c.flags,
            "checkpoint_checksum_ok": c.checksum_ok,
            "page_reference_size": c.ref_size,
            "containers": len(self.containers),
            "clusters_per_container": self.container_clusters,
        }


def parse_rows(buf: bytes, base: int) -> tuple[int, list[tuple[bytes, bytes]]]:
    """A B+ tree node anywhere: in a page (base 0x50) or embedded in a row's value (base = the value's start).
    At base: the offset from base to the node header. In the header: level at +0x0C, key-index start at +0x10,
    row count at +0x14, key-index end at +0x20; each key-index entry is a u16 row offset (from the header)
    and a u16 marker. Only rows the key index names are live. Returns (level, [(key, value), ...])."""
    if base + 4 > len(buf):
        raise RefsError("B+ tree node outside its buffer")
    header = base + struct.unpack_from("<I", buf, base)[0]
    if header + 0x24 > len(buf):
        raise RefsError("B+ tree node header outside its buffer")
    level = buf[header + 0x0C]
    start, count = struct.unpack_from("<II", buf, header + 0x10)
    end, = struct.unpack_from("<I", buf, header + 0x20)
    if end < start or (end - start) // 4 != count or header + end > len(buf):
        raise RefsError("B+ tree node with an inconsistent key index")
    rows = []
    for i in range(count):
        row_offset, _marker = struct.unpack_from("<HH", buf, header + start + 4 * i)
        row = header + row_offset
        if row + 16 > len(buf):
            raise RefsError("B+ tree row outside its node")
        size, key_offset, key_length, _r, value_offset, value_length = struct.unpack_from("<IHHHHH", buf, row)
        if row + size > len(buf) or key_offset + key_length > size or value_offset + value_length > size:
            raise RefsError("B+ tree row outside its node")
        rows.append((bytes(buf[row + key_offset:row + key_offset + key_length]),
                     bytes(buf[row + value_offset:row + value_offset + value_length])))
    return level, rows


def all_rows(buf: bytes, base: int):
    """Every row a node still holds, live or not: (live, key, value). Rows are stored one after another from the
    header's first-row offset (+0x00) to its data-area end (+0x04); the key index names only the live ones, so the
    others are deleted or superseded rows that ReFS has not overwritten yet (node slack). Deleting the last rows
    moves the data-area end back over them, so the walk goes on past it, up to the key index, while rows still
    parse (found on Nordvik et al.'s ReFS 1.2 image, where the deleted DeletedFile.txt they recovered by hand sits
    there; docs/findings/refs-1x-2x-prior-work.md)."""
    header = base + struct.unpack_from("<I", buf, base)[0]
    if header + 0x24 > len(buf):
        return
    first, used = struct.unpack_from("<II", buf, header)
    start, count = struct.unpack_from("<II", buf, header + 0x10)
    end, = struct.unpack_from("<I", buf, header + 0x20)
    live = set()
    if end >= start and (end - start) // 4 == count and header + end <= len(buf):
        live = {header + struct.unpack_from("<H", buf, header + start + 4 * i)[0] for i in range(count)}
    pos, stop = header + first, min(header + max(used, start), len(buf))
    while pos + 16 <= stop:
        size, key_offset, key_length, _r, value_offset, value_length = struct.unpack_from("<IHHHHH", buf, pos)
        if size < 16 or pos + size > stop or key_offset + key_length > size or value_offset + value_length > size:
            break
        yield (pos in live, bytes(buf[pos + key_offset:pos + key_offset + key_length]),
               bytes(buf[pos + value_offset:pos + value_offset + value_length]))
        pos += size


def _digest(kind: int, data: bytes, length: int) -> bytes:
    if kind == CHECKSUM_CRC64:
        return struct.pack("<Q", crc64_nvme(data))[:length]
    if kind == CHECKSUM_CRC32C:
        return struct.pack("<I", crc32c(data))[:length]
    if kind == CHECKSUM_SHA256:
        return hashlib.sha256(data).digest()[:length]
    return b""
