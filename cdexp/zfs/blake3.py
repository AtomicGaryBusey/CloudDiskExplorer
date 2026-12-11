"""BLAKE3 (the BLAKE3 paper and its reference implementation), in Python: ZFS's `blake3` checksum is BLAKE3 in keyed
mode, the pool's 32-byte checksum salt as the key, 32 bytes out. No library holds it here, so it is written out; a
block is at most 16 MiB, so its speed matters only for the rare dataset that chose it (the owner's choice: no new
dependency, 2026-12-11)."""

import struct

IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
CHUNK_START, CHUNK_END, PARENT, ROOT, KEYED_HASH = 1, 2, 4, 8, 16
BLOCK_LEN, CHUNK_LEN = 64, 1024
MASK = 0xFFFFFFFF


def _g(s: list, a: int, b: int, c: int, d: int, x: int, y: int) -> None:
    s[a] = (s[a] + s[b] + x) & MASK
    v = s[d] ^ s[a]
    s[d] = ((v >> 16) | (v << 16)) & MASK
    s[c] = (s[c] + s[d]) & MASK
    v = s[b] ^ s[c]
    s[b] = ((v >> 12) | (v << 20)) & MASK
    s[a] = (s[a] + s[b] + y) & MASK
    v = s[d] ^ s[a]
    s[d] = ((v >> 8) | (v << 24)) & MASK
    s[c] = (s[c] + s[d]) & MASK
    v = s[b] ^ s[c]
    s[b] = ((v >> 7) | (v << 25)) & MASK


def _compress(cv: tuple, block: tuple, counter: int, block_len: int, flags: int) -> list:
    """The compression function: the 16-word state after seven rounds, its halves folded."""
    s = [*cv, *IV[:4], counter & MASK, (counter >> 32) & MASK, block_len, flags]
    m = list(block)
    for r in range(7):
        _g(s, 0, 4, 8, 12, m[0], m[1])
        _g(s, 1, 5, 9, 13, m[2], m[3])
        _g(s, 2, 6, 10, 14, m[4], m[5])
        _g(s, 3, 7, 11, 15, m[6], m[7])
        _g(s, 0, 5, 10, 15, m[8], m[9])
        _g(s, 1, 6, 11, 12, m[10], m[11])
        _g(s, 2, 7, 8, 13, m[12], m[13])
        _g(s, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in PERMUTATION]
    return [s[i] ^ s[i + 8] for i in range(8)] + [s[i + 8] ^ cv[i] for i in range(8)]


def _words(block: bytes) -> tuple:
    return struct.unpack("<16I", block.ljust(BLOCK_LEN, b"\0"))


def _chunk(cv: tuple, data: bytes, counter: int, flags: int) -> tuple[tuple, tuple, int, int]:
    """A chunk's last block, not yet compressed: (its input CV, its words, its length, its flags), so the caller can
    add ROOT when the chunk is the whole input."""
    blocks = [data[i:i + BLOCK_LEN] for i in range(0, len(data), BLOCK_LEN)] or [b""]
    for n, block in enumerate(blocks[:-1]):
        cv = tuple(_compress(cv, _words(block), counter, BLOCK_LEN, flags | (CHUNK_START if n == 0 else 0))[:8])
    last = blocks[-1]
    return cv, _words(last), len(last), flags | (CHUNK_START if len(blocks) == 1 else 0) | CHUNK_END


def keyed_hash(key: bytes, data: bytes) -> bytes:
    """BLAKE3 in keyed mode: 32 bytes of output."""
    if len(key) != 32:
        raise ValueError("a BLAKE3 key is 32 bytes")
    return _tree(struct.unpack("<8I", key), KEYED_HASH, data)


def hash(data: bytes) -> bytes:          # noqa: A001 (BLAKE3's own name for its default mode)
    """BLAKE3's default mode: 32 bytes of output (to check this code against published values)."""
    return _tree(IV, 0, data)


def _tree(key_words: tuple, flags: int, data: bytes) -> bytes:
    chunks = [data[i:i + CHUNK_LEN] for i in range(0, len(data), CHUNK_LEN)] or [b""]
    if len(chunks) == 1:
        cv, words, length, last_flags = _chunk(key_words, chunks[0], 0, flags)
        return struct.pack("<8I", *_compress(cv, words, 0, length, last_flags | ROOT)[:8])
    stack: list = []                     # chaining values of completed subtrees, merged as chunks complete
    for counter, chunk in enumerate(chunks):
        cv, words, length, last_flags = _chunk(key_words, chunk, counter, flags)
        out = tuple(_compress(cv, words, counter, length, last_flags)[:8])
        if counter == len(chunks) - 1:
            # the last chunk merges with every subtree on the stack, the last merge as the root
            while len(stack) > 1:
                out = tuple(_compress(key_words, stack.pop() + out, 0, BLOCK_LEN, flags | PARENT)[:8])
            return struct.pack("<8I", *_compress(key_words, stack.pop() + out, 0, BLOCK_LEN,
                                                 flags | PARENT | ROOT)[:8])
        total = counter + 1                  # merge while the count of chunks so far ends in a zero bit
        while total & 1 == 0:
            out = tuple(_compress(key_words, stack.pop() + out, 0, BLOCK_LEN, flags | PARENT)[:8])
            total >>= 1
        stack.append(out)
    raise AssertionError("unreachable")
