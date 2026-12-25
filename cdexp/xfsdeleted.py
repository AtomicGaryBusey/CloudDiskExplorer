"""XFS: deleted files, from what XFS leaves of them.

When Linux deletes a file on XFS (version 5; checked with Linux 7.0, Docker Desktop's kernel, and xfsprogs 6.1),
the inode is marked free in its allocation group's inode B+tree and its core is cleared as far as di_mode (0),
di_size (0), di_nblocks and di_nextents (0); di_gen is incremented and di_ctime set to the time of the deletion. Its
atime, mtime and crtime stay, and so do the bytes of its data fork: the extent records it last had (16 bytes each:
the file offset, the first block and the block count), which say where its data was, as XFS last wrote the inode in
place. A file made and deleted before that (its inode only in the log, as within one mount of the test image)
leaves no extents. Whether the data is still there is what the free space B+tree says: blocks it lists as free were
not reused since (or were reused and freed again; the data may still be of something else).

A directory entry of a block, leaf or node directory is freed in place: its first four bytes become the free tag
(0xFFFF) and the free region's length, which leaves the inode number's low 32 bits, the name's length, the name, the
file type and the entry's tag (its own offset in the block). An entry inside a larger free region (freed next to
another) keeps its whole inode number. A short-form directory (in its inode) is compacted on delete: its deleted
names are gone unless the last entry was the one deleted.

Checked on images made in a Linux container (tests/fixtures/make-xfs-deleted.sh): every deleted file's extents read
back as xfs_bmap gave them before the deletion, its data's SHA-256 as before, and the names deleted from a block
and a leaf directory with their inode numbers.
"""

from __future__ import annotations

import struct

from .account import NOT_READ
from .unread import unanswered

MAX_INODES = 1 << 26        # inode slots read, at most
MAX_DELETED = 1 << 20       # deleted inodes reported, at most
MAX_DIR_BYTES = 1 << 28     # bytes of one directory read for freed names
MAX_NAMES = 1 << 20
MAX_FREE_EXTENTS = 1 << 22  # free space B+tree records kept
DINODE_MAGIC = b"IN"
DATA_MAGICS = (b"XDB3", b"XDD3", b"XD2B", b"XD2D")


def bmbt_record(raw: bytes) -> tuple[int, int, int, bool]:
    """An extent record: (file block, first file system block, block count, unwritten)."""
    hi, lo = struct.unpack(">QQ", raw)
    return ((hi >> 9) & ((1 << 54) - 1), ((hi & 0x1FF) << 43) | (lo >> 21), lo & 0x1FFFFF, bool(hi >> 63))


class Geometry:
    def __init__(self, sb):
        self.block_size = sb.sb_blocksize
        self.sector_size = sb.sb_sectsize
        self.agblocks = sb.sb_agblocks
        self.agcount = sb.sb_agcount
        self.agblklog = sb.sb_agblklog
        self.inopblog = sb.sb_inopblog
        self.inode_size = sb.sb_inodesize
        self.dir_block = sb.sb_blocksize << sb.sb_dirblklog
        self.v5 = sb.sb_versionnum & 0xF == 5
        self.ftype = self.v5 or bool(getattr(sb, "sb_features2", 0) & 0x200)
        self.dblocks = sb.sb_dblocks
        # the volume's UUIDs, either of which its metadata has (a UUID changed since leaves the old one in it)
        self.uuids = {bytes(u) for u in (getattr(sb, "sb_uuid", None), getattr(sb, "sb_meta_uuid", None)) if u and any(u)} \
            if self.v5 else set()

    def fsb_to_byte(self, fsb: int) -> int:
        """A file system block number (AG in the high bits) as a byte offset in the volume."""
        ag, block = fsb >> self.agblklog, fsb & ((1 << self.agblklog) - 1)
        return (ag * self.agblocks + block) * self.block_size

    def fsb_valid(self, fsb: int, count: int) -> bool:
        ag, block = fsb >> self.agblklog, fsb & ((1 << self.agblklog) - 1)
        return ag < self.agcount and count > 0 and block + count <= self.agblocks

    def inode_byte(self, agno: int, agino: int) -> int:
        block, slot = agino >> self.inopblog, agino & ((1 << self.inopblog) - 1)
        return (agno * self.agblocks + block) * self.block_size + slot * self.inode_size

    def inode_number(self, agno: int, agino: int) -> int:
        return (agno << (self.agblklog + self.inopblog)) | agino

    def inode_valid(self, ino: int) -> bool:
        """An inode number that could be on this volume: its allocation group and block are within it."""
        agino = ino & ((1 << (self.agblklog + self.inopblog)) - 1)
        return 0 < ino and ino >> (self.agblklog + self.inopblog) < self.agcount and \
            agino >> self.inopblog < self.agblocks


def _times(raw: bytes, v5: bool, bigtime: bool) -> dict:
    def ts(at):
        value = struct.unpack_from(">Q", raw, at)[0]
        if bigtime:                         # nanoseconds since 1901-12-13T20:45:52Z
            return value - (1 << 31) * 1_000_000_000
        seconds, nsec = struct.unpack_from(">iI", raw, at)
        return seconds * 1_000_000_000 + nsec
    out = {"accessed": ts(32), "modified": ts(40), "changed": ts(48)}
    out["created"] = ts(144) if v5 else None
    return out


def deleted_inode(raw: bytes, geo: Geometry) -> dict | None:
    """A free inode's leftovers if it was a file or directory with extents: {mode, generation, times, extents};
    None otherwise."""
    if raw[:2] != DINODE_MAGIC:
        return None
    mode, version, fmt = struct.unpack_from(">HBB", raw, 2)
    if mode != 0 or fmt != 2 or version not in (1, 2, 3):
        return None
    fork_at = 176 if version == 3 else 100
    forkoff = raw[82] * 8
    end = fork_at + forkoff if forkoff else len(raw)
    found, last_end = [], -1
    for at in range(fork_at, end - 15, 16):
        record = raw[at:at + 16]
        if not any(record):
            break
        offset, start, count, unwritten = bmbt_record(record)
        if not geo.fsb_valid(start, count) or offset < last_end:
            break                           # not an extent record (or not one in order): the fork is not a list
        found.append((offset, start, count, unwritten))
        last_end = offset + count
    if not found:
        return None
    flags2 = struct.unpack_from(">Q", raw, 120)[0] if version == 3 else 0
    return {"generation": struct.unpack_from(">I", raw, 92)[0], "extents": found,
            **_times(raw, version == 3, bool(flags2 & 0x8))}


def parse_extents(text: str, geo: Geometry) -> list[tuple[int, int, int, bool]]:
    """xfs-log's FILE_BLOCK+COUNT@VOLUME_BYTE list as (file block, file system block number, count, unwritten).
    ValueError where it is not one."""
    out = []
    for part in text.split("; "):
        place, _, flag = part.partition(" ")
        first, _, rest = place.partition("+")
        count, _, at = rest.partition("@")
        ag, block = divmod(int(at) // geo.block_size, geo.agblocks)
        out.append((int(first), ag << geo.agblklog | block, int(count), flag == "unwritten"))
    return out


def scan(fs, geo: Geometry, notes: list, log=None):
    """Each deleted inode of the volume: (inode number, deleted_inode(...))."""
    fh = fs.fh
    slots = 0
    for agno in range(geo.agcount):
        try:
            records = fs.get_allocation_group(agno).walk_agi()
            for rec in records:
                free = rec.ir_free
                slots += 64                       # a record (a chunk) counts whole: a crafted tree cannot run on
                if slots > MAX_INODES:
                    notes.append(f"more than {MAX_INODES} inode slots: the rest not read")
                    return
                for i in range(64):
                    if not free >> i & 1:
                        continue
                    agino = rec.ir_startino + i
                    fh.seek(geo.inode_byte(agno, agino))
                    raw = fh.read(geo.inode_size)
                    if len(raw) < geo.inode_size:
                        continue
                    found = deleted_inode(raw, geo)
                    if found is not None:
                        yield geo.inode_number(agno, agino), found
        except Exception as exc:
            notes.append(f"allocation group {agno}: its inode B+tree not read to its end ({str(exc)[:120]})")
        if log:
            log(f"  allocation group {agno + 1} of {geo.agcount}")


def free_extents(fs, geo: Geometry, notes: list) -> list[tuple[int, int]]:
    """(first block, count) of each free extent, as volume block numbers (AG * agblocks + block), sorted."""
    out = []
    fh = fs.fh
    for agno in range(geo.agcount):
        base = agno * geo.agblocks
        try:
            fh.seek(base * geo.block_size + geo.sector_size)
            agf = fh.read(geo.sector_size)
            if agf[:4] != b"XAGF":
                raise ValueError("no AGF")
            root, = struct.unpack_from(">I", agf, 16)        # agf_roots[0]: the by-block free space B+tree
            stack, seen = [root], set()
            while stack:
                block = stack.pop()
                if block in seen or block >= geo.agblocks or len(seen) > 1 << 20:
                    continue
                seen.add(block)
                fh.seek((base + block) * geo.block_size)
                node = fh.read(geo.block_size)
                magic = node[:4]
                if magic not in (b"AB3B", b"ABTB"):
                    raise ValueError(f"block {block} is not a free space B+tree block")
                level, count = struct.unpack_from(">HH", node, 4)
                head = 56 if magic == b"AB3B" else 16
                if level == 0:
                    for i in range(min(count, (len(node) - head) // 8)):
                        start, length = struct.unpack_from(">II", node, head + 8 * i)
                        out.append((base + start, length))
                    if len(out) > MAX_FREE_EXTENTS:
                        notes.append(f"more than {MAX_FREE_EXTENTS} free extents: the rest not read (a block "
                                     "not among them is called reused)")
                        return _merged(out)
                else:
                    most = (len(node) - head) // 12
                    for i in range(min(count, most)):
                        stack.append(struct.unpack_from(">I", node, head + 8 * most + 4 * i)[0])
        except Exception as exc:
            if unanswered(exc):
                raise
            notes.append(f"allocation group {agno}: its free space not read ({str(exc)[:120]})")
    return _merged(out)


def _merged(extents: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sorted, disjoint (start, count) ranges: overlapping or touching records (a damaged or crafted tree) merged."""
    out: list[list[int]] = []
    for start, count in sorted(extents):
        if out and start <= out[-1][0] + out[-1][1]:
            out[-1][1] = max(out[-1][1], start + count - out[-1][0])
        else:
            out.append([start, count])
    return [(s, n) for s, n in out]


class FreeMap:
    """The free extents, merged, with their starts for lookups (built once)."""

    def __init__(self, free: list[tuple[int, int]]):
        self.free = _merged(free)
        self.starts = [s for s, _ in self.free]


def free_map(fs, geo: Geometry, notes: list) -> "FreeMap | None":
    """The volume's free extents, or None where the disk's source did not give them all."""
    try:
        return FreeMap(free_extents(fs, geo, notes))
    except Exception as exc:
        if unanswered(exc) is None:
            raise
        notes.append(f"the free space was {NOT_READ}: whether the blocks of a deleted file are free is not known here")
        return None


def block_state(extents, geo: Geometry, free: "FreeMap | None") -> str:
    """free (every block still free), reused (none), or partly free; account.NOT_READ without the free space (None)."""
    if free is None:
        return NOT_READ
    import bisect

    starts, free = free.starts, free.free
    total = free_count = 0
    for _, fsb, count, _ in extents:
        ag, block = fsb >> geo.agblklog, fsb & ((1 << geo.agblklog) - 1)
        lo, hi = ag * geo.agblocks + block, ag * geo.agblocks + block + count
        total += count
        i = max(0, bisect.bisect_right(starts, lo) - 1)
        while i < len(free) and free[i][0] < hi:
            s, n = free[i]
            free_count += max(0, min(hi, s + n) - max(lo, s))
            i += 1
    free_count = min(free_count, total)
    if free_count == total:
        return "free"
    return "reused" if free_count == 0 else "partly free"


# a version 5 volume's blocks whose header names the inode they are of: (what, UUID at, place at, inode at)
_DIR_BLOCK, _DA_BLOCK = (24, 8, 40), (32, 16, 48)
OWNED = {b"XARM": ("an extended attribute's value", 16, 40, 32), b"XSLM": ("a symbolic link's target", 16, 40, 32),
         b"BMA3": ("a list of extents", 40, 24, 56),
         **dict.fromkeys((b"XDB3", b"XDD3", b"XDF3"), ("a folder's entries", *_DIR_BLOCK))}
OWNED_DA = {0x3DF1: ("a folder's index", *_DA_BLOCK), 0x3DFF: ("a folder's index", *_DA_BLOCK),       # magic at byte 8
            0x3EBE: ("a folder's index or extended attributes", *_DA_BLOCK),
            0x3BEE: ("extended attributes", *_DA_BLOCK)}
_OWNED_AT_8 = {struct.pack(">H", magic) for magic in OWNED_DA}


def claimed(state: str, words: str) -> str:
    """A blocks_state with what named_by_itself says after it: a claim, which takes the place of nothing the volume and
    its log show."""
    return f"{state}; by their own headers, {words}: used again since, or the file's own data made to look so"


def not_held(fh, geo: Geometry, extents, size: int) -> str:
    """What is said of a file whose extents name blocks past the volume's end, which read as zeros here, or ""."""
    from .filetype import runs_held

    missing = 0
    for file_block, fsb, count, unwritten in extents:
        length = min(count * geo.block_size, size - file_block * geo.block_size)
        if not unwritten and length > 0:
            missing += length - runs_held(fh, [(geo.fsb_to_byte(fsb), length)], length)
    return (f"not whole: {missing} of its {size} bytes lie past the end of the volume, and are given as zeros"
            if missing else "")


def named_by_itself(fh, geo: Geometry, extents, size: int, data: bytes) -> str | None:
    """What a deleted file's blocks say themselves that they are now, where that is no file's data: "2 of its 3 blocks
    are an extended attribute's value of inode N". On a version 5 volume a block of an attribute's value, a link's
    target, a folder or a list of extents has a header with the volume's UUID, its own place and its inode. The first
    two do not go through the log, so the log cannot tell of them; the others may be older than what it still holds.
    It is the blocks' word only: whoever wrote the file could have put such a header in it, so the hash and the type of
    what is there are given with it (the Daybreak review, 2026-12-25: 64 bytes took them away).
    `data`: the file's first `size` bytes, as already read."""
    if not geo.uuids:
        return None
    first, found, total = None, 0, 0
    for file_block, fsb, count, unwritten in extents:
        if unwritten:
            continue
        for i in range(min(count, max(0, -(-size // geo.block_size) - file_block))):
            total += 1
            at = (file_block + i) * geo.block_size
            head = data[at:at + 10]
            if len(head) == 10 and head[:4] not in OWNED and head[8:] not in _OWNED_AT_8:
                continue
            place = geo.fsb_to_byte(fsb + i)
            fh.seek(place)
            raw = fh.read(64)
            kind = OWNED.get(raw[:4]) or (OWNED_DA.get(struct.unpack_from(">H", raw, 8)[0]) if len(raw) == 64 else None)
            if len(raw) < 64 or kind is None:
                continue
            what, uuid_at, place_at, inode_at = kind
            if raw[uuid_at:uuid_at + 16] in geo.uuids and struct.unpack_from(">Q", raw, place_at)[0] * 512 == place:
                found += 1
                first = first or f"{what} of inode {struct.unpack_from('>Q', raw, inode_at)[0]}"
    if not found:
        return None
    return f"{found} of {total} blocks {'is' if found == 1 else 'are'} {first}" + (" (the first)" if found > 1 else "")


def freed_names(block: bytes, geo: Geometry) -> list[dict]:
    """Names left in a directory data block's free regions: {offset, inode, inode_low32, name, ftype}. An entry
    is taken only where its tag (its last two bytes) is its own offset."""
    if block[:4] not in DATA_MAGICS:
        return []
    head = 64 if block[:4] in (b"XDB3", b"XDD3") else 16
    end = len(block)
    if block[:4] in (b"XDB3", b"XD2B"):         # a single-block directory: its leaf entries and tail at the end
        count, = struct.unpack_from(">I", block, len(block) - 8)
        end = len(block) - 8 - 8 * min(count, len(block) // 8)
    out, pos = [], head
    while pos + 8 <= end:
        if block[pos:pos + 2] == b"\xff\xff":
            length, = struct.unpack_from(">H", block, pos + 2)
            if length < 8 or length % 8 or pos + length > end:
                break
            q = pos
            while q + 16 <= pos + length:
                entry = _remnant(block, q, pos, geo)
                if entry:
                    out.append(entry)
                    q += entry["size"]
                else:
                    q += 8
            pos += length
        else:
            namelen = block[pos + 8] if pos + 8 < len(block) else 0
            size = (8 + 1 + namelen + (1 if geo.ftype else 0) + 2 + 7) // 8 * 8
            if not namelen or pos + size > end:
                break
            pos += size
    return out


def _remnant(block: bytes, q: int, region: int, geo: Geometry) -> dict | None:
    namelen = block[q + 8]
    if not namelen:
        return None
    size = (8 + 1 + namelen + (1 if geo.ftype else 0) + 2 + 7) // 8 * 8
    if q + size > len(block) or struct.unpack_from(">H", block, q + size - 2)[0] != q:
        return None
    name = block[q + 9:q + 9 + namelen]
    if b"\0" in name or b"/" in name:
        return None
    low = struct.unpack_from(">I", block, q + 4)[0]
    # The first 4 bytes are a free region's mark and length where one began here, also one merged since into the region
    # before it: then only the low 32 bits are left
    whole = None if q == region or block[q:q + 2] == b"\xff\xff" else struct.unpack_from(">Q", block, q)[0]
    return {"offset": q, "inode": whole, "inode_low32": low, "name": name,
            "ftype": block[q + 9 + namelen] if geo.ftype else None, "size": size}
