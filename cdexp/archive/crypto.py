"""Decrypting archive members with a password the investigator supplies (`cdexp unlock -v 0 --password-file`).

- zip "traditional" encryption (ZipCrypto, PKWARE APPNOTE 6.1): a stream cipher keyed by the password and a
  12-byte header; its last byte checks the password (1 in 256 wrong passwords pass that check, and are then
  caught by the member's CRC-32).
- WinZip AES (AE-1 and AE-2, method 99): PBKDF2-HMAC-SHA1 (1,000 rounds) gives an AES key, an HMAC-SHA1 key and
  a 2-byte password check; the data is AES in counter mode with a little-endian counter from 1, followed by 10
  bytes of HMAC-SHA1 over the encrypted data.
- 7z AES-256: the key is SHA-256 over 2^N rounds of (salt, password in UTF-16LE, round number); the data is
  AES-256-CBC with the IV from the coder's properties. 7z has no password check: a wrong password shows as data
  that does not decompress or a CRC-32 that does not match.

Each is a seekable view of the plaintext, so decompression (stream.Decompressed) reads through it as it reads a
stored archive's bytes. AES-CTR and AES-CBC decrypt any block on its own; ZipCrypto keeps its state every 1 MiB.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import struct
from .stream import ArchiveError

def _aes():
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:   # pragma: no cover (cryptography is a dependency)
        raise ArchiveError("decryption needs the cryptography package") from None
    return Cipher, algorithms, modes


class _Window(io.RawIOBase):
    """Base for the plaintext views: `size` bytes, read through `_read_at`."""

    size = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = offset if whence == io.SEEK_SET else self.pos + offset if whence == io.SEEK_CUR else self.size + offset
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), max(0, self.size - self.pos))
        if want <= 0:
            return 0
        data = self._read_at(self.pos, want)
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)


# -- ZipCrypto ---------------------------------------------------------------------------------------------

def _crc_byte(crc: int, b: int) -> int:
    return (crc >> 8) ^ _TABLE[(crc ^ b) & 0xFF]


_TABLE = []
for _n in range(256):
    _c = _n
    for _ in range(8):
        _c = (_c >> 1) ^ 0xEDB88320 if _c & 1 else _c >> 1
    _TABLE.append(_c)


class _Keys:
    __slots__ = ("k0", "k1", "k2")

    def __init__(self, password: bytes):
        self.k0, self.k1, self.k2 = 0x12345678, 0x23456789, 0x34567890
        for b in password:
            self.update(b)

    def update(self, b: int) -> None:
        self.k0 = _crc_byte(self.k0, b)
        self.k1 = ((self.k1 + (self.k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        self.k2 = _crc_byte(self.k2, (self.k1 >> 24) & 0xFF)

    def decrypt(self, data: bytes) -> bytes:
        out = bytearray(len(data))
        k0, k1, k2, table = self.k0, self.k1, self.k2, _TABLE
        for i, c in enumerate(data):
            t = (k2 | 2) & 0xFFFF
            p = c ^ (((t * (t ^ 1)) >> 8) & 0xFF)
            out[i] = p
            k0 = (k0 >> 8) ^ table[(k0 ^ p) & 0xFF]
            k1 = ((k1 + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
            k2 = (k2 >> 8) ^ table[(k2 ^ (k1 >> 24)) & 0xFF]
        self.k0, self.k1, self.k2 = k0, k1, k2
        return bytes(out)

    def copy(self) -> "_Keys":
        clone = _Keys.__new__(_Keys)
        clone.k0, clone.k1, clone.k2 = self.k0, self.k1, self.k2
        return clone


class ZipCryptoStream(_Window):
    """The plaintext of a ZipCrypto-encrypted member's data (after its 12-byte header)."""

    STEP = 1 << 20

    def __init__(self, fh, start: int, length: int, password: bytes, check: int):
        self.fh, self.start, self.size, self.pos = fh, start + 12, length - 12, 0
        fh.seek(start)
        header = fh.read(12)
        keys = _Keys(password)
        plain = keys.decrypt(header)
        if plain[11] != check:
            raise ArchiveError("wrong password (the ZipCrypto check byte does not match)")
        self._points = [(0, keys)]   # (plaintext offset, key state there)

    def _read_at(self, offset: int, n: int) -> bytes:
        at, keys = max((p for p in self._points if p[0] <= offset), key=lambda p: p[0])
        keys = keys.copy()
        while at < offset:   # decrypt (and discard) up to the offset, keeping a state every STEP bytes
            step = min(offset - at, self.STEP - at % self.STEP)
            self.fh.seek(self.start + at)
            keys.decrypt(self.fh.read(step))
            at += step
            if at % self.STEP == 0 and all(p[0] != at for p in self._points):
                self._points.append((at, keys.copy()))
        self.fh.seek(self.start + offset)
        return keys.decrypt(self.fh.read(n))


# -- WinZip AES ----------------------------------------------------------------------------------------------

class WinZipAesStream(_Window):
    """The plaintext of a WinZip AES member: salt, password check, AES-CTR data, 10-byte HMAC-SHA1."""

    def __init__(self, fh, start: int, length: int, password: bytes, strength: int):
        key_len = {1: 16, 2: 24, 3: 32}.get(strength)
        if key_len is None:
            raise ArchiveError(f"unknown WinZip AES strength {strength}")
        salt_len = key_len // 2
        fh.seek(start)
        salt = fh.read(salt_len)
        verifier = fh.read(2)
        derived = hashlib.pbkdf2_hmac("sha1", password, salt, 1000, 2 * key_len + 2)
        if derived[-2:] != verifier:
            raise ArchiveError("wrong password (the WinZip AES password check does not match)")
        self.key, self.mac_key = derived[:key_len], derived[key_len:2 * key_len]
        self.fh, self.start, self.pos = fh, start + salt_len + 2, 0
        self.size = length - salt_len - 2 - 10
        self.mac_at = self.start + self.size

    def _read_at(self, offset: int, n: int) -> bytes:
        Cipher, algorithms, modes = _aes()
        first = offset // 16
        self.fh.seek(self.start + first * 16)
        data = self.fh.read((offset - first * 16) + n)
        # WinZip's CTR counter is little-endian; `cryptography`'s CTR mode counts big-endian. So the keystream is
        # made here: each counter block encrypted on its own with the raw AES block function (ECB of one block
        # per counter value, which is what CTR is), then XORed with the ciphertext.
        encryptor = Cipher(algorithms.AES(self.key), modes.ECB()).encryptor()
        blocks = -(-len(data) // 16)
        keystream = encryptor.update(b"".join(((first + 1 + i) & ((1 << 128) - 1)).to_bytes(16, "little")
                                              for i in range(blocks)))[:len(data)]
        plain = (int.from_bytes(data, "big") ^ int.from_bytes(keystream, "big")).to_bytes(len(data), "big")
        return plain[offset - first * 16:]

    def authentic(self) -> bool:
        """The HMAC-SHA1 over all the encrypted data matches the 10 bytes after it."""
        mac = hmac.new(self.mac_key, digestmod=hashlib.sha1)
        self.fh.seek(self.start)
        left = self.size
        while left > 0:
            block = self.fh.read(min(1 << 20, left))
            if not block:
                return False
            mac.update(block)
            left -= len(block)
        self.fh.seek(self.mac_at)
        return hmac.compare_digest(mac.digest()[:10], self.fh.read(10))


# -- 7z AES-256 -------------------------------------------------------------------------------------------

def seven_zip_key(props: bytes, password: str) -> tuple[bytes, bytes]:
    """(AES-256 key, IV) from a 7z AES coder's properties and the password."""
    if not props:
        raise ArchiveError("7z AES coder without properties")
    b0 = props[0]
    cycles = b0 & 0x3F
    salt_len = iv_len = 0
    at = 1
    if b0 & 0xC0:
        b1 = props[1]
        salt_len = ((b0 >> 7) & 1) + (b1 >> 4)
        iv_len = ((b0 >> 6) & 1) + (b1 & 0x0F)
        at = 2
    salt = props[at:at + salt_len]
    iv = props[at + salt_len:at + salt_len + iv_len].ljust(16, b"\0")
    secret = password.encode("utf-16-le")
    if cycles == 0x3F:
        key = (salt + secret).ljust(32, b"\0")[:32]
    else:
        if cycles > 24:
            raise ArchiveError(f"7z AES key derivation with 2^{cycles} rounds is refused (too slow to try)")
        h = hashlib.sha256()
        unit = salt + secret
        for i in range(1 << cycles):
            h.update(unit + i.to_bytes(8, "little"))
        key = h.digest()
    return key, iv


class CbcStream(_Window):
    """AES-CBC plaintext of `length` bytes of ciphertext at `start` (each block needs only the one before it)."""

    def __init__(self, fh, start: int, length: int, key: bytes, iv: bytes):
        self.fh, self.start, self.size, self.pos = fh, start, length - length % 16, 0
        self.key, self.iv = key, iv

    def _read_at(self, offset: int, n: int) -> bytes:
        Cipher, algorithms, modes = _aes()
        first = offset // 16
        last = min(-(-(offset + n) // 16), self.size // 16)
        if first > 0:
            self.fh.seek(self.start + (first - 1) * 16)
            iv = self.fh.read(16)
        else:
            iv = self.iv
            self.fh.seek(self.start)
        data = self.fh.read((last - first) * 16)
        plain = Cipher(algorithms.AES(self.key), modes.CBC(iv)).decryptor().update(data)
        return plain[offset - first * 16:offset - first * 16 + n]


# -- RAR ------------------------------------------------------------------------------------------------------

def rar5_keys(password: str, salt: bytes, count: int) -> tuple[bytes, bytes, bytes]:
    """RAR 5 (RARLAB's RAR 5.0 format description): PBKDF2-HMAC-SHA256 of the UTF-8 password gives the AES-256 key
    (2^count rounds), the key for checksums made into MACs (2^count + 16 rounds) and the password check (2^count +
    32 rounds, its 32 bytes folded to 8 by XOR)."""
    if count > 24:
        raise ArchiveError(f"RAR 5 key derivation with 2^{count} rounds is refused (too slow to try)")
    secret = password.encode("utf-8")
    rounds = 1 << count
    key = hashlib.pbkdf2_hmac("sha256", secret, salt, rounds)
    hash_key = hashlib.pbkdf2_hmac("sha256", secret, salt, rounds + 16)
    value = hashlib.pbkdf2_hmac("sha256", secret, salt, rounds + 32)
    check = bytearray(8)
    for i, b in enumerate(value):
        check[i % 8] ^= b
    return key, hash_key, bytes(check)


def rar5_check_ok(check_record: bytes, check: bytes) -> bool:
    """The 12-byte password check of a RAR 5 encryption record: 8 bytes of check, then the first 4 bytes of their
    SHA-256 (which says the record itself is intact)."""
    if len(check_record) < 12 or hashlib.sha256(check_record[:8]).digest()[:4] != check_record[8:12]:
        return True   # damaged record: cannot tell, so do not refuse the password on it
    return hmac.compare_digest(check_record[:8], check)


def rar5_mac_crc(hash_key: bytes, crc: int) -> int:
    """A CRC-32 as RAR 5 stores it when checksums are made into MACs (encryption flag 0x02)."""
    digest = hmac.new(hash_key, crc.to_bytes(4, "little"), hashlib.sha256).digest()
    out = 0
    for i, b in enumerate(digest):
        out ^= b << ((i & 3) * 8)
    return out


def _rar3_corrupt(data: bytearray, at: int) -> None:
    """RAR 3's SHA-1 writes its expanded message words back into the input block it hashed (from unrar's
    sha1_process_rar29): passwords long enough for the input to span a whole block depend on it."""
    words = list(struct.unpack_from(">16L", data, at))
    for t in range(16, 80):
        tmp = words[(t - 3) & 15] ^ words[(t - 8) & 15] ^ words[(t - 14) & 15] ^ words[(t - 16) & 15]
        words[t & 15] = ((tmp << 1) | (tmp >> 31)) & 0xFFFFFFFF
    struct.pack_into("<16L", data, at, *words)


def rar3_key(password: str, salt: bytes) -> tuple[bytes, bytes]:
    """RAR 3/4 (AES-128): SHA-1 over 2^18 rounds of (password in UTF-16LE, salt, round number in 3 bytes); the IV
    takes one byte of the running digest every 2^14 rounds; the key is the final digest's first 16 bytes, each
    32-bit word in little-endian order."""
    seed = bytearray(password.encode("utf-16-le") + salt)
    h = hashlib.sha1()
    total = 0
    iv = bytearray()
    for i in range(16):
        for j in range(0x4000):
            n = i * 0x4000 + j
            position = total & 63
            h.update(bytes(seed))
            if len(seed) > 64:   # the input spanned whole blocks: RAR's SHA-1 altered them (see _rar3_corrupt)
                at = 64 - position
                while at + 64 <= len(seed):
                    _rar3_corrupt(seed, at)
                    at += 64
            total += len(seed)
            h.update(n.to_bytes(3, "little"))
            total += 3
            if j == 0:
                iv.append(h.copy().digest()[19])
    digest = h.digest()
    key = b"".join(digest[k:k + 4][::-1] for k in range(0, 16, 4))
    return key, bytes(iv)


def cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    Cipher, algorithms, modes = _aes()
    data = data[:len(data) - len(data) % 16]
    return Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor().update(data)
