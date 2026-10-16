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
    cycles, salt, iv = seven_zip_params(props)
    return seven_zip_derive(cycles, salt, password), iv


def seven_zip_params(props: bytes) -> tuple[int, bytes, bytes]:
    """(log2 of the key-derivation rounds, salt, IV) of a 7z AES coder. The key depends only on the rounds, the
    salt and the password; each folder has its own IV, so the key can be derived once for all of them."""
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
    if cycles != 0x3F and cycles > 24:
        raise ArchiveError(f"7z AES key derivation with 2^{cycles} rounds is refused (too slow to try)")
    return cycles, salt, iv


def seven_zip_derive(cycles: int, salt: bytes, password: str) -> bytes:
    """The AES-256 key: SHA-256 over 2^cycles copies of salt + UTF-16LE password + a 64-bit counter (7-Zip's
    7zAes.cpp); cycles 0x3F means no hashing."""
    secret = password.encode("utf-16-le")
    if cycles == 0x3F:
        return (salt + secret).ljust(32, b"\0")[:32]
    h = hashlib.sha256()
    unit = salt + secret
    for i in range(1 << cycles):
        h.update(unit + i.to_bytes(8, "little"))
    return h.digest()


class CbcStream(_Window):
    """AES-CBC plaintext of `length` bytes of ciphertext at `start` (each block needs only the one before it)."""

    def __init__(self, fh, start: int, length: int, key: bytes, iv: bytes):
        self.fh, self.start, self.size, self.pos = fh, start, length - length % 16, 0
        self.key, self.iv = key, iv

    def _read_at(self, offset: int, n: int) -> bytes:
        Cipher, algorithms, modes = _aes()
        first = offset // 16
        last = min(-(-(offset + n) // 16), -(-self.size // 16))   # the size may end inside a block (padding)
        if first > 0:
            self.fh.seek(self.start + (first - 1) * 16)
            iv = self.fh.read(16)
        else:
            iv = self.iv
            self.fh.seek(self.start)
        data = self.fh.read((last - first) * 16)
        plain = Cipher(algorithms.AES(self.key), modes.CBC(iv)).decryptor().update(data)
        return plain[offset - first * 16:offset - first * 16 + n]


# -- PKWARE strong encryption (zip flag bit 6) -----------------------------------------------------------------
#
# APPNOTE 6.3.10 section 7.2: the member data starts with a decryption header (IV, algorithm, key length, flags,
# the random data encrypted with a master key, then a verification block). Keys come from SHA-1 through
# CryptDeriveKey, which APPNOTE leaves undefined; 7-Zip (ZipStrong.cpp) and Microsoft's CryptDeriveKey
# documentation give it for AES keys: SHA-1 of the digest XORed into 64 bytes of 0x36, then of 0x5C, concatenated
# and cut to the key length. Master key = DeriveKey(SHA-1(password)); the random data decrypts with it and the IV
# (PKCS#7 padded: a wrong password shows here); file key = DeriveKey(SHA-1(IV + random data)); the verification
# block (its last 4 bytes the CRC-32 of the rest) and then the file data are one AES-CBC stream under the file
# key, the data padded to the block. Checked on SecureZIP archives (AES-128, -192, -256, stored and deflated).

STRONG_AES = {0x660E: 128, 0x660F: 192, 0x6610: 256}
STRONG_NAMES = {0x6601: "DES", 0x6602: "RC2", 0x6603: "3DES-168", 0x6609: "3DES-112", 0x660E: "AES-128",
                0x660F: "AES-192", 0x6610: "AES-256", 0x6702: "RC2", 0x6720: "Blowfish", 0x6721: "Twofish",
                0x6801: "RC4"}


def _derive_key(digest: bytes, size: int) -> bytes:
    def half(fill: int) -> bytes:
        block = bytearray([fill] * 64)
        for i, b in enumerate(digest):
            block[i] ^= b
        return hashlib.sha1(bytes(block)).digest()

    return (half(0x36) + half(0x5C))[:size]


def strong_header(fh, start: int, packed: int) -> dict:
    """The decryption header at the start of a strongly encrypted member's data."""
    fh.seek(start)
    head = fh.read(min(packed, 4096))
    iv_size, = struct.unpack_from("<H", head, 0)
    iv = head[2:2 + iv_size]
    size, = struct.unpack_from("<I", head, 2 + iv_size)
    p = 6 + iv_size
    fmt, alg, bits, flags, erd_size = struct.unpack_from("<HHHHH", head, p)
    erd = head[p + 10:p + 10 + erd_size]
    q = p + 10 + erd_size
    reserved1, = struct.unpack_from("<I", head, q)
    q += 4
    if reserved1:
        raise ArchiveError("PKWARE strong encryption for a list of recipients (certificates) is not decrypted")
    v_size, = struct.unpack_from("<H", head, q)
    v_data = head[q + 2:q + 2 + v_size]
    data_at = start + p + size
    if data_at != start + q + 2 + v_size or len(v_data) != v_size:
        raise ArchiveError("PKWARE strong encryption: a decryption header this reader does not understand")
    return {"iv": iv, "format": fmt, "alg": alg, "bits": bits, "flags": flags, "erd": erd, "verify": v_data,
            "data_at": data_at, "data_size": start + packed - data_at,
            "name": STRONG_NAMES.get(alg, f"algorithm {alg:#06x}")}


def strong_stream(fh, start: int, packed: int, password: bytes):
    """(plaintext stream of the member's data, header) for PKWARE strong encryption with AES and a password."""
    header = strong_header(fh, start, packed)
    if header["alg"] not in STRONG_AES:
        raise ArchiveError(f"PKWARE strong encryption with {header['name']} is not decrypted (AES is)")
    if header["flags"] & 0x4000:
        raise ArchiveError("PKWARE strong encryption whose random data is under 3DES is not decrypted")
    if header["flags"] & 0x0002 and not header["flags"] & 0x0001:
        raise ArchiveError("PKWARE strong encryption with certificates only is not decrypted (a password is)")
    if len(header["iv"]) != 16:
        raise ArchiveError("PKWARE strong encryption without a stored 16-byte IV is not decrypted")
    size = header["bits"] // 8
    iv = header["iv"]
    Cipher, algorithms, modes = _aes()
    master = _derive_key(hashlib.sha1(password).digest(), size)
    random_data = Cipher(algorithms.AES(master), modes.CBC(iv)).decryptor().update(header["erd"])
    pad = random_data[-1] if random_data else 0
    if not 1 <= pad <= 16 or random_data[-pad:] != bytes([pad]) * pad:
        raise ArchiveError("wrong password (the decrypted random data's padding is not valid)")
    file_key = _derive_key(hashlib.sha1(iv + random_data[:-pad]).digest(), size)
    verify = Cipher(algorithms.AES(file_key), modes.CBC(iv)).decryptor().update(header["verify"])
    import zlib

    if len(verify) < 4 or struct.unpack_from("<I", verify, len(verify) - 4)[0] != zlib.crc32(verify[:-4]):
        raise ArchiveError("wrong password, or damaged (the verification block's CRC-32 does not match)")
    # the file data continues the CBC stream: its first block chains from the verification block's last
    stream = CbcStream(fh, header["data_at"], header["data_size"], file_key, header["verify"][-16:])
    if stream.size:
        last = stream._read_at(stream.size - 16, 16)
        if not 1 <= last[-1] <= 16:
            raise ArchiveError("PKWARE strong encryption: the data's padding is not valid")
        stream.size -= last[-1]
    return stream, header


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
