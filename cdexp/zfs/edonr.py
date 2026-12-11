"""Edon-R-512 (with the tweak ZFS uses), in Python: ZFS's `edonr` checksum. ZFS keys it with the pool's checksum salt
by hashing a salt block first (the salt's Edon-R-512, then that digest's), and keeps the first 256 bits of the
512-bit digest. Written from the algorithm (its constants and its quasigroup rows), as OpenZFS 2.2.2 runs it, and
checked against tank11's real blocks (the owner's choice: no new dependency, 2026-12-11)."""

import struct

MASK = (1 << 64) - 1
BLOCK = 128                                       # bytes: sixteen 64-bit words
IV = tuple(int.from_bytes(bytes(range(0x80 + 8 * i, 0x88 + 8 * i)), "big") for i in range(16))
A = 0xAAAAAAAAAAAAAAAA


def _rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & MASK


def _ls1(x: list) -> list:
    x0, x1, x2, x3, x4, x5, x6, x7 = x
    z1, z2 = (x0 + x4) & MASK, (x1 + x7) & MASK
    z5 = (z1 + z2) & MASK
    z3, z4 = (x2 + x3) & MASK, (x5 + x6) & MASK
    z6 = (z3 + z4) & MASK
    return [(A + z5 + x2) & MASK, _rotl((z5 + x3) & MASK, 5), _rotl((z5 + x6) & MASK, 15),
            _rotl((z6 + x7) & MASK, 22), _rotl((z6 + x1) & MASK, 31), _rotl((z1 + z3 + x5) & MASK, 40),
            _rotl((z2 + z4 + x0) & MASK, 50), _rotl((z6 + x4) & MASK, 59)]


def _ls2(y: list) -> list:
    y0, y1, y2, y3, y4, y5, y6, y7 = y
    z1, z2 = (y0 + y1) & MASK, (y2 + y5) & MASK
    z6 = (z1 + z2) & MASK
    z3 = (y3 + y4) & MASK
    z5 = (z1 + z3) & MASK
    z4 = (y6 + y7) & MASK
    z8 = (z3 + z4) & MASK
    z7 = (z2 + z4) & MASK
    return [((~A & MASK) + z6 + y7) & MASK, _rotl((z5 + y6) & MASK, 10), _rotl((z6 + y3) & MASK, 19),
            _rotl((z8 + y2) & MASK, 29), _rotl((z5 + y5) & MASK, 36), _rotl((z7 + y4) & MASK, 44),
            _rotl((z7 + y1) & MASK, 48), _rotl((z8 + y0) & MASK, 55)]


def _q(x: list, y: list) -> list:
    """One quasigroup e-transformation of two eight-word rows."""
    s, t = _ls1(x), _ls2(y)
    z1, z5, z8 = s[0] ^ s[4], t[0] ^ t[1], t[6] ^ t[7]
    z3, z7, z4, z6, z2 = s[2] ^ s[3], t[3] ^ t[4], s[5] ^ s[6], t[2] ^ t[5], s[1] ^ s[7]
    r = [0] * 8
    r[0] = ((z1 ^ s[1]) + (z5 ^ t[5])) & MASK
    r[1] = ((z1 ^ s[7]) + (t[2] ^ z8)) & MASK
    r[7] = ((z3 ^ s[5]) + (t[4] ^ z8)) & MASK
    r[3] = ((z3 ^ s[4]) + (t[0] ^ z7)) & MASK
    r[5] = ((s[3] ^ z4) + (z7 ^ t[6])) & MASK
    r[6] = ((s[2] ^ z4) + (z6 ^ t[7])) & MASK
    r[4] = ((s[0] ^ z2) + (t[1] ^ z6)) & MASK
    r[2] = ((z2 ^ s[6]) + (z5 ^ t[3])) & MASK
    return r


def _block(pipe: list, d: list) -> list:
    """The double pipe after one 16-word block: four rows of e-transformations, then the tweak's feed-forward."""
    p = _q(d[15:7:-1], d[0:8])
    q = _q(p, d[8:16])
    p = _q(pipe[8:16], p)
    q = _q(p, q)
    p = _q(p, pipe[0:8])
    q = _q(q, p)
    p = _q(d[7::-1], p)
    q = _q(p, q)
    return [pipe[i] ^ d[8 + i] ^ p[i] for i in range(8)] + [pipe[8 + i] ^ d[i] ^ q[i] for i in range(8)]


def _run(pipe: list, data: bytes) -> list:
    for at in range(0, len(data), BLOCK):
        pipe = _block(pipe, list(struct.unpack("<16Q", data[at:at + BLOCK])))
    return pipe


def _finish(pipe: list, tail: bytes, total_bits: int) -> bytes:
    """The last block or two: the bytes left, a one bit, zeros, the length in bits as the last word."""
    pad = bytearray(tail) + b"\x80"
    size = BLOCK if len(tail) < 120 else 2 * BLOCK
    pad += bytes(size - 8 - len(pad))
    pad += struct.pack("<Q", total_bits & MASK)
    return struct.pack("<8Q", *_run(pipe, bytes(pad))[8:16])


def hash512(data: bytes) -> bytes:
    """Edon-R-512 of `data`: 64 bytes."""
    whole = len(data) - len(data) % BLOCK
    return _finish(_run(list(IV), data[:whole]), data[whole:], 8 * len(data))


def zfs_checksum(salt: bytes, data: bytes) -> bytes:
    """ZFS's edonr: Edon-R-512 over a salt block (the salt's digest, then that digest's) and the data; 32 bytes."""
    first = hash512(salt)
    salt_block = first + hash512(first)
    pipe = _run(list(IV), salt_block)
    whole = len(data) - len(data) % BLOCK
    return _finish(_run(pipe, data[:whole]), data[whole:], 8 * (BLOCK + len(data)))[:32]
