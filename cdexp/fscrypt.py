"""File-based encryption of ext4 and F2FS (fscrypt, as Android uses it) as it looks without the key: no name, link target or contents
is decrypted here. Linux then shows each name as a no-key name (fs/crypto/fname.c's fscrypt_nokey_name): base64url, without padding, of
the name's hash in its folder and the encrypted name, or of its first 149 bytes and a SHA-256 of the rest when it is longer. A name of
fewer than 16 bytes is not an encrypted one. In ext4 the hash is the folder's htree hash (fs/ext4/hash.c, as the superblock's seed and
version have it), 0 in a folder that is not listed through it; where the folder ignores case as well, it is kept beside each name.

Written from the kernel's documentation and, for what that leaves out, its source (GPL-2.0, read for reference only), and checked with
volumes that Linux wrote and listed (tests/fixtures/fscrypt-ext4.json)."""

from __future__ import annotations

import base64
import hashlib
import struct

NOKEY_BYTES = 149                           # the encrypted name's bytes kept whole, up to this
SHORTEST = 16                               # of an encrypted name (FSCRYPT_FNAME_MIN_MSG_LEN)
MASK = 0xFFFFFFFF
CONTENTS = "encrypted (fscrypt): its contents are given as they are stored, encrypted, and so are their hashes"
NAMES = "encrypted (fscrypt): the names in it are as Linux shows them without the key"
TARGET = "encrypted (fscrypt): its target is as Linux shows it without the key"


def note(kind: str) -> str:
    """What is said of an encrypted entry of this kind."""
    return {"dir": NAMES, "symlink": TARGET}.get(kind, CONTENTS)


def volume_said(count: int) -> str:
    return (f"{count} file(s), folder(s) and link(s) are encrypted (fscrypt, as Android uses it): the names in encrypted folders and the targets "
            f"of encrypted links are as Linux shows them without the key, and contents are given as they are stored, encrypted. A search "
            f"finds nothing in them, and their hashes are not those of the files")


def nokey_name(name: bytes, major: int, minor: int = 0) -> str:
    """An encrypted name as Linux shows it without the key."""
    body = struct.pack("<II", major, minor) + name[:NOKEY_BYTES]
    if len(name) > NOKEY_BYTES:
        body += hashlib.sha256(name[NOKEY_BYTES:]).digest()
    return base64.urlsafe_b64encode(body).rstrip(b"=").decode()


def nokey_target(stored: bytes) -> str:
    """A link's: its length, then the encrypted target (fscrypt_symlink_data)."""
    length = struct.unpack_from("<H", stored)[0] if len(stored) >= 2 else 0
    return nokey_name(stored[2:2 + length], 0)


def _words(piece: bytes, left: int, count: int, signed: bool) -> list[int]:
    """str2hashbuf: `count` words of the name's next bytes, padded with its length that is left."""
    pad = (left | left << 8) & MASK
    pad |= pad << 16 & MASK
    words, value = [], pad
    for i, byte in enumerate(piece[:count * 4]):
        value = ((byte - 256 if signed and byte > 127 else byte) + (value << 8)) & MASK
        if i % 4 == 3:
            words.append(value)
            value = pad
    if len(words) < count:
        words.append(value)
    return words + [pad] * (count - len(words))


def _half_md4(state: list[int], words: list[int]) -> None:
    a, b, c, d = state
    for mix, add, order, shifts in (
            (lambda x, y, z: z ^ (x & (y ^ z)), 0, (0, 1, 2, 3, 4, 5, 6, 7), (3, 7, 11, 19)),
            (lambda x, y, z: (x & y) + ((x ^ y) & z), 0x5A827999, (1, 3, 5, 7, 0, 2, 4, 6), (3, 5, 9, 13)),
            (lambda x, y, z: x ^ y ^ z, 0x6ED9EBA1, (3, 7, 2, 6, 1, 5, 0, 4), (3, 9, 11, 15))):
        for i, word in enumerate(order):
            value, shift = (a + mix(b, c, d) + words[word] + add) & MASK, shifts[i % 4]
            a, b, c, d = d, (value << shift | value >> 32 - shift) & MASK, b, c
    for i, value in enumerate((a, b, c, d)):
        state[i] = (state[i] + value) & MASK


def _tea(state: list[int], words: list[int]) -> None:
    (x, y), total, (a, b, c, d) = state[:2], 0, words
    for _ in range(16):
        total = (total + 0x9E3779B9) & MASK
        x = (x + (((y << 4) + a) ^ (y + total) ^ ((y >> 5) + b))) & MASK
        y = (y + (((x << 4) + c) ^ (x + total) ^ ((x >> 5) + d))) & MASK
    state[0], state[1] = (state[0] + x) & MASK, (state[1] + y) & MASK


def _first_hash(name: bytes, signed: bool) -> int:
    now, before = 0x12A3FE2D, 0x37ABE8F9
    for byte in name:
        value = (before + (now ^ (byte - 256 if signed and byte > 127 else byte) * 7152373)) & MASK
        now, before = (value - 0x7FFFFFFF) & MASK if value & 0x80000000 else value, now
    return now << 1 & MASK


def ext_hash(name: bytes, version: int, seed: bytes) -> tuple[int, int] | None:
    """The (major, minor) htree hash of a name: version 0 the first one, 1 half MD4, 2 TEA, 3 to 5 the same with
    unsigned characters. None for another."""
    if version not in range(6):
        return None
    if version in (0, 3):
        return _first_hash(name, version == 0), 0
    state = list(struct.unpack("<4I", seed[:16])) if any(seed[:16]) else [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    md4, signed = version in (1, 4), version < 3
    step = 32 if md4 else 16
    for at in range(0, len(name), step):
        (_half_md4 if md4 else _tea)(state, _words(name[at:at + step], len(name) - at, step // 4, signed))
    major, minor = (state[1], state[2]) if md4 else (state[0], state[1])
    major &= ~1
    return (0xFFFFFFFC if major == 0xFFFFFFFE else major), minor
