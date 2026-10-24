"""Apple's encrypted disk images: DMGs, sparse images and sparse bundles made with `hdiutil create -encryption`.

The format ("encrcdsa", version 2) was described by Weinmann and Appelbaum (VileFault, 2006) and in vfdecrypt; what
follows was checked on images hdiutil made on macOS 27 (tests/fixtures/make-dmg-encrypted.sh), each decrypted disk
against the image as macOS attaches it.

- A 4 KiB-aligned header: at 8 the version (2), at 0x14 the data cipher (0x80000001: AES), at 0x18 its key size in
  bits (128 or 256), at 0x34 the block size (512), at 0x38 the data's length and at 0x40 where it starts (both 64
  bits), at 0x48 the number of key entries, each (type, offset, length) from 0x4C, 20 bytes apiece. Type 1 is a
  passphrase.
- A passphrase entry: PBKDF2 (103) with HMAC-SHA1, its iteration count at 8, salt length at 12, salt from 16; the
  wrapping IV's length at 48, the IV from 52; then the wrapping key's size in bits (192), cipher (0x80000001: AES;
  older images are said to use 3DES, 17, which is refused until one is seen), padding (7: PKCS#7), mode (6: CBC),
  and the wrapped key's length at 100, the key from 104. Unwrapped it is the data key, a 20-byte HMAC-SHA1 key and
  "CKIE" with a NUL, which tells a right passphrase from a wrong one.
- A certificate entry (type 2, hdiutil create -certificate): at 0 a 4-byte length (20) and the SHA-1 of the
  certificate's RSA public key (its PKCS#1 DER), at 36 the algorithm (42: CDSA's RSA) and padding (10: PKCS#1), at 48
  the wrapped key's length, the key from 52: the same data key and "CKIE" a passphrase entry unwraps to, encrypted to
  the certificate's key (RSA PKCS#1 v1.5). The private key opens it (checked on images hdiutil made with a
  certificate, tests/fixtures/make-dmg-certificate.sh).
- The data: AES-CBC per block, block n's IV the first 16 bytes of HMAC-SHA1(HMAC key, n as 32 bits big-endian). In a
  DMG or sparse image the whole image file is encrypted (the decrypted data is the UDIF or sparse image file, or,
  for a read-write image, the disk itself). In a sparse bundle the header is the `token` file and each band file is
  encrypted on its own, its blocks numbered from 0 (numbering them by their place in the disk decrypts band 0 only);
  a band never written reads as zeros, as it does unencrypted.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import struct
import threading

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from . import seeking

SIGNATURE = b"encrcdsa"
HEADER = 0x4C
AES = 0x80000001
DES3 = 17
PBKDF2 = 103
PASSPHRASE = 1
CERTIFICATE = 2
CSSM_ALGID_RSA, CSSM_PADDING_PKCS1 = 42, 10
MAX_ENTRIES = 64
MAX_ITERATIONS = 10_000_000      # hdiutil uses about 300,000 to 500,000; a crafted count must not stall the open
MAX_TOTAL_ITERATIONS = 20_000_000   # all passphrase entries together, per password tried (about 6 s of PBKDF2)
BLOCKS = (512, 1024, 2048, 4096)   # hdiutil writes 512; others refused until seen (1 MiB blocks would fetch 1 MiB a read)
MAX_HEADER = 1 << 20
IMAGE_LABEL = "image"            # the label a saved image password goes under (`cdexp unlock DISK -v image`)


class AppleCryptError(Exception):
    pass


class WrongPassword(AppleCryptError):
    """The image is readable, but the password unwraps none of its passphrase key entries."""


class ImageLocked(SystemExit):
    """An encrypted image opened without a (right) password. A SystemExit, as other refusals in `open_any` are;
    `header` is the encryption header, for `cdexp unlock` to check a password against."""

    def __init__(self, message: str, header: bytes):
        super().__init__(message)
        self.header = header


def is_encrypted(head: bytes) -> bool:
    return head[:8] == SIGNATURE


def describe_header(head: bytes) -> str:
    try:
        bits, = struct.unpack_from(">I", head, 0x18)
        return f"AES-{bits}"
    except struct.error:
        return "AES"


class AppleCipher:
    """The data key of an encrypted image, unwrapped with a passphrase; decrypts blocks by number."""

    def __init__(self, head: bytes, password: str | None, private_key: bytes | None = None):
        if len(head) < HEADER or not is_encrypted(head):
            raise AppleCryptError("no encrypted image header (encrcdsa)")
        version, = struct.unpack_from(">I", head, 8)
        cipher, bits = struct.unpack_from(">II", head, 0x14)
        self.block, = struct.unpack_from(">I", head, 0x34)
        self.data_length, self.data_offset = struct.unpack_from(">QQ", head, 0x38)
        count, = struct.unpack_from(">I", head, 0x48)
        if version != 2:
            raise AppleCryptError(f"encrypted image version {version}: only version 2 (as hdiutil writes) is read")
        if cipher != AES or bits not in (128, 256):
            raise AppleCryptError(f"encrypted image cipher 0x{cipher:08x} with {bits}-bit keys: only AES-128 and "
                                  f"AES-256 are read")
        if self.block not in BLOCKS or not 0 < count <= MAX_ENTRIES:
            raise AppleCryptError(f"encrypted image with {self.block}-byte blocks and {count} key entries")
        self.bits = bits
        self.opened_by = "certificate" if private_key is not None else "password"
        if private_key is not None:
            keys = self._by_certificate(head, count, private_key, bits)
            self._key, self._mac = keys
            self._lock = threading.Lock()
            return
        entries, spent = [], 0   # each distinct passphrase entry once; their PBKDF2 work bounded together, up front
        for k in range(count):
            if HEADER + 20 * (k + 1) > len(head):
                break
            kind, offset, length = struct.unpack_from(">IQQ", head, HEADER + 20 * k)
            if kind != PASSPHRASE or (offset, length) in [(o, n) for o, n, _ in entries]:
                continue
            entry = head[offset:offset + length] if offset + length <= len(head) else b""
            iterations = struct.unpack_from(">I", entry, 8)[0] if len(entry) >= 12 else 0
            if iterations <= MAX_ITERATIONS:   # more than that: _unwrap refuses the entry by itself
                spent += iterations
            entries.append((offset, length, entry))
        if spent > MAX_TOTAL_ITERATIONS:
            raise AppleCryptError(f"passphrase key entries asking for more than {MAX_TOTAL_ITERATIONS} PBKDF2 "
                                  f"iterations in all: not what hdiutil writes")
        problem = None
        for _, _, entry in entries:
            try:
                keys = _unwrap(entry, password, bits)
            except AppleCryptError as exc:
                problem = problem or exc
                continue
            if keys is not None:
                self._key, self._mac = keys
                self._lock = threading.Lock()
                return
        if problem is not None:
            raise problem
        if not entries:
            raise AppleCryptError("no passphrase key entry (the image opens with a certificate or key only)")
        raise WrongPassword("the password does not unlock this image")

    @staticmethod
    def _by_certificate(head: bytes, count: int, private_key: bytes, bits: int) -> tuple[bytes, bytes]:
        """(data key, HMAC key) from the certificate entry the private key's public key is named in."""
        import hashlib as _hashlib

        from cryptography.hazmat.primitives.asymmetric import padding as _padding
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        from .keyfiles import KeyFileError, rsa_private_key

        try:
            key = rsa_private_key(private_key)
        except KeyFileError as exc:
            raise AppleCryptError(str(exc)) from None
        mine = _hashlib.sha1(key.public_key().public_bytes(Encoding.DER, PublicFormat.PKCS1)).digest()
        certificates = 0
        for k in range(count):
            if HEADER + 20 * (k + 1) > len(head):
                break
            kind, offset, length = struct.unpack_from(">IQQ", head, HEADER + 20 * k)
            if kind != CERTIFICATE:
                continue
            certificates += 1
            entry = head[offset:offset + length] if offset + length <= len(head) else b""
            if len(entry) < 52:
                raise AppleCryptError("a certificate key entry shorter than its fields")
            id_length, = struct.unpack_from(">I", entry, 0)
            algorithm, pad, _, wrapped_length = struct.unpack_from(">4I", entry, 36)
            if id_length != 20 or algorithm != CSSM_ALGID_RSA or pad != CSSM_PADDING_PKCS1 \
                    or not 0 < wrapped_length <= len(entry) - 52:
                raise AppleCryptError(f"a certificate key entry with algorithm {algorithm}, padding {pad}: not one "
                                      f"hdiutil writes")
            if entry[4:24] != mine:
                continue                    # wrapped to another certificate
            try:
                plain = key.decrypt(entry[52:52 + wrapped_length], _padding.PKCS1v15())
            except ValueError:
                raise WrongPassword("the private key does not unwrap its certificate key entry") from None
            size = bits // 8
            if plain[size + 20:] not in (b"CKIE", b"CKIE\0"):
                raise WrongPassword("the private key does not unwrap its certificate key entry")
            return plain[:size], plain[size:size + 20]
        if not certificates:
            raise WrongPassword("the image has no certificate key entry: its password opens it")
        raise WrongPassword("the private key matches none of the image's certificate key entries")

    def iv(self, n: int) -> bytes:
        return hmac.new(self._mac, struct.pack(">I", n), hashlib.sha1).digest()[:16]

    def decrypt(self, first: int, data: bytes) -> bytes:
        """Blocks `first`, `first` + 1, ... of `data` (whole blocks), decrypted."""
        if first + len(data) // self.block - 1 > 0xFFFFFFFF:   # the last block's number must fit in 32 bits
            raise AppleCryptError("block number past 32 bits")
        out = bytearray(len(data))
        for i in range(0, len(data), self.block):
            dec = Cipher(algorithms.AES(self._key), modes.CBC(self.iv(first + i // self.block))).decryptor()
            out[i:i + self.block] = dec.update(data[i:i + self.block]) + dec.finalize()
        return bytes(out)


def _unwrap(entry: bytes, password: str, bits: int) -> tuple[bytes, bytes] | None:
    """(data key, HMAC key) from a passphrase entry, or None for a wrong password."""
    if len(entry) < 104:
        raise AppleCryptError("a passphrase key entry shorter than its fields")
    kdf, _prng, iterations, salt_length = struct.unpack_from(">4I", entry, 0)
    iv_length, = struct.unpack_from(">I", entry, 48)
    wrap_bits, wrap_cipher, padding, mode, wrapped_length = struct.unpack_from(">5I", entry, 84)
    if kdf != PBKDF2 or not 0 < iterations <= MAX_ITERATIONS or not 0 < salt_length <= 32 or iv_length > 32:
        raise AppleCryptError(f"a passphrase key entry with key derivation {kdf}, {iterations} iterations, a "
                              f"{salt_length}-byte salt: not one hdiutil writes")
    if wrap_cipher == DES3:
        raise AppleCryptError("a passphrase key entry wrapped with 3DES (older images): not seen yet, so not read")
    if wrap_cipher != AES or wrap_bits not in (128, 192, 256) or padding != 7 or mode != 6 \
            or not 0 < wrapped_length <= len(entry) - 104 or wrapped_length % 16:
        raise AppleCryptError(f"a passphrase key entry wrapped with cipher 0x{wrap_cipher:08x} ({wrap_bits} bits, "
                              f"padding {padding}, mode {mode}): not one hdiutil writes")
    salt = entry[16:16 + salt_length]
    derived = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), salt, iterations, wrap_bits // 8)
    dec = Cipher(algorithms.AES(derived), modes.CBC(entry[52:68])).decryptor()
    plain = dec.update(entry[104:104 + wrapped_length]) + dec.finalize()
    pad = plain[-1]
    if not 0 < pad <= 16 or plain[-pad:] != bytes([pad]) * pad:
        return None
    plain = plain[:-pad]
    size = bits // 8
    if plain[size + 20:] not in (b"CKIE", b"CKIE\0"):   # hdiutil writes it as a C string, with its NUL
        return None
    return plain[:size], plain[size:size + 20]


def read_header(fh) -> bytes:
    """An image's encryption header with its key entries: everything before the data (hdiutil puts the data at
    0x1DE00), at most 1 MiB."""
    fh.seek(0)
    head = fh.read(HEADER)
    if not is_encrypted(head) or len(head) < HEADER:   # a short one: AppleCipher refuses it
        return head
    _, data_offset = struct.unpack_from(">QQ", head, 0x38)
    fh.seek(0)
    return fh.read(max(HEADER, min(data_offset, MAX_HEADER)))


class EncryptedImage(io.RawIOBase):
    """The decrypted data of an encrypted DMG or sparse image file, as a seekable file object."""

    def __init__(self, fh, cipher: AppleCipher):
        self.fh, self.cipher = fh, cipher
        fh.seek(0, io.SEEK_END)
        end = fh.tell()
        if cipher.data_offset > end:
            raise AppleCryptError(f"encrypted data starts at {cipher.data_offset}, past the end of the file ({end})")
        stored = (end - cipher.data_offset) // cipher.block * cipher.block
        self.size = min(cipher.data_length, stored)
        self.pos = 0
        self.cache_path = getattr(fh, "cache_path", None)
        self.allocated = None
        self._lock = threading.Lock()

    @property
    def stats(self):
        return getattr(self.fh, "stats", None)

    def describe(self) -> str:
        return f"Apple disk image, encrypted (AES-{self.cipher.bits})"

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), max(0, self.size - self.pos))
        if want <= 0:
            return 0
        block = self.cipher.block
        first, last = self.pos // block, (self.pos + want - 1) // block
        with self._lock:
            self.fh.seek(self.cipher.data_offset + first * block)
            raw = self.fh.read((last - first + 1) * block)
        whole = len(raw) // block * block
        plain = self.cipher.decrypt(first, raw[:whole])
        start = self.pos - first * block
        data = plain[start:start + want]
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)

    def prefetch_ranges(self, ranges, progress=None) -> int:
        prefetch = getattr(self.fh, "prefetch_ranges", None)
        if prefetch is None:
            return 0
        block, base = self.cipher.block, self.cipher.data_offset
        wanted = [(base + offset // block * block, -(-(offset % block + length) // block) * block)
                  for offset, length in ranges if length > 0]
        return prefetch(wanted, progress) if wanted else 0

    def close(self):
        try:
            self.fh.close()
        finally:
            super().close()
