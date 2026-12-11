"""Skein-512 (the Skein 1.3 specification: Threefish-512 in UBI chaining), in Python: ZFS's `skein` checksum is
Skein-512 with 256 bits out, keyed by the pool's 32-byte checksum salt (Skein_512_InitExt with the salt as its key).
No library holds it here, so it is written out, and checked against tank11's real blocks (the owner's choice: no new
dependency, 2026-12-11)."""

import struct

MASK = (1 << 64) - 1
C240 = 0x1BD11BDAA9FC1A22
ROTATIONS = ((46, 36, 19, 37), (33, 27, 14, 42), (17, 49, 36, 39), (44, 9, 54, 56),
             (39, 30, 34, 24), (13, 50, 10, 17), (25, 29, 39, 43), (8, 35, 56, 22))
PERMUTE = (2, 1, 4, 7, 6, 5, 0, 3)
T_KEY, T_CFG, T_MSG, T_OUT = 0, 4, 48, 63
FIRST, FINAL = 1 << 62, 1 << 63
BLOCK = 64


def _rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & MASK


def threefish(key: list, tweak: tuple, plain: list) -> list:
    """Threefish-512: 72 rounds, a subkey added every four."""
    k = key + [C240 ^ key[0] ^ key[1] ^ key[2] ^ key[3] ^ key[4] ^ key[5] ^ key[6] ^ key[7]]
    t = [tweak[0], tweak[1], tweak[0] ^ tweak[1]]
    v = list(plain)
    for d in range(72):
        if d % 4 == 0:
            s = d // 4
            for i in range(8):
                v[i] = (v[i] + k[(s + i) % 9]) & MASK
            v[5] = (v[5] + t[s % 3]) & MASK
            v[6] = (v[6] + t[(s + 1) % 3]) & MASK
            v[7] = (v[7] + s) & MASK
        r = ROTATIONS[d % 8]
        for j in range(4):
            a, b = v[2 * j], v[2 * j + 1]
            a = (a + b) & MASK
            b = _rotl(b, r[j]) ^ a
            v[2 * j], v[2 * j + 1] = a, b
        v = [v[PERMUTE[i]] for i in range(8)]
    s = 18
    return [(v[i] + k[(s + i) % 9]) & MASK for i in range(5)] + [
        (v[5] + k[(s + 5) % 9] + t[s % 3]) & MASK, (v[6] + k[(s + 6) % 9] + t[(s + 1) % 3]) & MASK,
        (v[7] + k[(s + 7) % 9] + s) & MASK]


def _ubi(chain: list, message: bytes, kind: int) -> list:
    """UBI: the message in 64-byte blocks, each tweak giving the bytes so far, the type, and first and final."""
    blocks = [message[i:i + BLOCK] for i in range(0, len(message), BLOCK)] or [b""]
    done = 0
    for n, block in enumerate(blocks):
        done += len(block)
        words = list(struct.unpack("<8Q", block.ljust(BLOCK, b"\0")))
        high = (kind << 56) | (FIRST if n == 0 else 0) | (FINAL if n == len(blocks) - 1 else 0)
        out = threefish(chain, (done & MASK, high | (done >> 64)), words)
        chain = [o ^ w for o, w in zip(out, words)]
    return chain


def skein512(data: bytes, out_bits: int = 256, key: bytes = b"") -> bytes:
    """Skein-512 of `data`, `out_bits` long (at most 512), keyed when `key` is given."""
    chain = [0] * 8
    if key:
        chain = _ubi(chain, key, T_KEY)
    config = struct.pack("<4sHHQB", b"SHA3", 1, 0, out_bits, 0).ljust(32, b"\0")
    chain = _ubi(chain, config, T_CFG)
    chain = _ubi(chain, data, T_MSG)
    out = _ubi(chain, bytes(8), T_OUT)
    return struct.pack("<8Q", *out)[:out_bits // 8]
