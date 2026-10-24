"""A ReiserFS 3.6 image writer for the tests: a superblock at 64 KiB, and a tree of one leaf, or of an internal node
over leaves, built from objects given here. It follows the same format descriptions as cdexp/reiserfs.py, so it checks
the reader's handling of what it writes, not the reading of the format itself: that is checked on images Linux made."""

import struct

BS = 4096
SB_BLOCK = 16                    # 64 KiB
STAT, INDIRECT, DIRECT, DIRECTORY = 0, 1, 2, 3
V1_UNIQUENESS = {STAT: 0, INDIRECT: 0xFFFFFFFE, DIRECT: 0xFFFFFFFF, DIRECTORY: 500}
S_IFDIR, S_IFREG, S_IFLNK = 0o040000, 0o100000, 0o120000


def key(dir_id, objectid, offset, kind, v2=True) -> bytes:
    if v2:
        return struct.pack("<IIQ", dir_id, objectid, offset | kind << 60)
    return struct.pack("<IIII", dir_id, objectid, offset, V1_UNIQUENESS[kind])


def stat_v2(mode, size, mtime, nlink=1, uid=1000, gid=1000) -> bytes:
    return struct.pack("<HHIQIIIIIII", mode, 0, nlink, size, uid, gid, mtime + 2, mtime, mtime + 1, 0, 0)


def directory(entries: list[tuple[bytes, int, int]]) -> tuple[bytes, int]:
    """A directory item's body for (name, dir_id, objectid) entries, and its entry count."""
    heads, names, location = b"", b"", 16 * len(entries)
    total = location + sum(len(n) for n, _, _ in entries)
    end = total
    for i, (name, dir_id, objectid) in enumerate(entries):
        end -= len(name)
        heads += struct.pack("<IIIHH", (i + 1) << 7, dir_id, objectid, end, 4)
        names = name + names
    return heads + names, len(entries)


def leaf(items: list[tuple[bytes, int, bytes, int]]) -> bytes:
    """A leaf of (key, version 0|1, body, entry count) items."""
    block = bytearray(BS)
    at = BS
    for i, (k, version, body, count) in enumerate(items):
        at -= len(body)
        block[at:at + len(body)] = body
        struct.pack_into("<16sHHHH", block, 24 + 24 * i, k, count, len(body), at, version)
    struct.pack_into("<HHHH", block, 0, 1, len(items), at - 24 - 24 * len(items), 0)
    return bytes(block)


def internal(level: int, keys: list[bytes], children: list[int]) -> bytes:
    block = bytearray(BS)
    struct.pack_into("<HHHH", block, 0, level, len(keys), 0, 0)
    for i, k in enumerate(keys):
        block[24 + 16 * i:40 + 16 * i] = k
    for i, child in enumerate(children):
        struct.pack_into("<IHH", block, 24 + 16 * len(keys) + 8 * i, child, BS, 0)
    return bytes(block)


def image(nodes: dict[int, bytes], root: int, height: int, blocks: int = 512, data: dict[int, bytes] | None = None,
          magic: bytes = b"ReIsEr2Fs") -> bytes:
    out = bytearray(blocks * BS)
    sb = bytearray(204)
    struct.pack_into("<11I", sb, 0, blocks, 100, root, 18, 0, 8193, 1024, 1024, 900, 30, 30)
    struct.pack_into("<4H", sb, 44, BS, 972, 10, 1)
    sb[52:52 + len(magic)] = magic
    struct.pack_into("<I3H", sb, 64, 3, height, 1, 2)
    sb[100:105] = b"tests"
    out[SB_BLOCK * BS:SB_BLOCK * BS + len(sb)] = sb
    for number, raw in {**nodes, **(data or {})}.items():
        out[number * BS:number * BS + len(raw)] = raw
    return bytes(out)


TAIL = b"the tail of big.bin, held in its direct item\n"
SMALL = b"hello from a.txt\n"


def sample(two_levels: bool = False) -> tuple[bytes, dict]:
    """/a.txt (a direct item), /docs/big.bin (two indirect blocks, a hole, then a direct tail), /link -> a.txt."""
    big_size = 3 * BS + len(TAIL)
    items_a = [
        (key(1, 2, 0, STAT), 1, stat_v2(S_IFDIR | 0o755, 0, 1_600_000_000, nlink=3), 0xFFFF),
        (key(1, 2, 1, DIRECTORY, v2=False), 0,
         *directory([(b".", 1, 2), (b"..", 0, 1), (b"a.txt", 2, 4), (b"docs", 2, 3), (b"link", 2, 6)])),
        (key(2, 3, 0, STAT), 1, stat_v2(S_IFDIR | 0o700, 0, 1_600_000_100, nlink=2), 0xFFFF),
        (key(2, 3, 1, DIRECTORY, v2=False), 0, *directory([(b".", 2, 3), (b"..", 1, 2), (b"big.bin", 3, 5)])),
        (key(2, 4, 0, STAT), 1, stat_v2(S_IFREG | 0o644, len(SMALL), 1_600_000_200), 0xFFFF),
        (key(2, 4, 1, DIRECT), 1, SMALL + bytes(-len(SMALL) % 8), 0xFFFF),
    ]
    items_b = [
        (key(3, 5, 0, STAT), 1, stat_v2(S_IFREG | 0o600, big_size, 1_600_000_300), 0xFFFF),
        (key(3, 5, 1, INDIRECT), 1, struct.pack("<3I", 200, 0, 202), 0),          # block 0 and 2; a hole between
        (key(3, 5, 3 * BS + 1, DIRECT), 1, TAIL, 0xFFFF),
        (key(2, 6, 0, STAT), 1, stat_v2(S_IFLNK | 0o777, 5, 1_600_000_400), 0xFFFF),
        (key(2, 6, 1, DIRECT), 1, b"a.txt\0\0\0", 0xFFFF),
    ]
    data = {200: b"A" * BS, 202: b"C" * BS}
    if two_levels:
        nodes = {100: internal(2, [key(3, 5, 0, STAT)], [101, 102]), 101: leaf(items_a), 102: leaf(items_b)}
        root, height = 100, 3
    else:
        nodes = {100: leaf(items_a + items_b)}
        root, height = 100, 2
    return image(nodes, root, height, data=data), {"big": b"A" * BS + bytes(BS) + b"C" * BS + TAIL}
