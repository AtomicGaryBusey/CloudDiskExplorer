"""AD1, the AccessData logical image FTK Imager writes ("custom content image": chosen files and folders, no file
system around them), read as its files: Ad1Image over the stream its segments hold (Ad1Stream), which an encrypted
image (ADCRYPT) decrypts first.

Written from real FTK Imager 8.3.0.27 output (AD1 version 4) and 3.1.1.8 output (version 3, the image name at
offset 48 rather than 92; times UTC there too) (tests/fixtures/ad1-sets: a folder of known files, plain, split and
encrypted), with dissect.evidence's ad1 and adcrypt modules (AGPL-3.0, a dev dependency) as a description and a
cross-check, not code: see docs/forensics/parser-sources.md, "AD1".

A segment file (.ad1, .ad2, ...) is a 512-byte header ("ADSEGMENTEDFILE\\0"; the segment number, from 1, and the
count; the fragment size chosen, header included, which every segment but the last fills: 1,500 MB by default)
and data: the segments' data joined is one stream, whose offset 0 is the
logical image header ("ADLOGICALIMAGE\\0\\0": version 3 or 4, the zlib chunk size, the offset of the first entry and
the image's name, the folder or "Custom Content Image([Multi])"). An entry is the offsets of its next sibling, its
first child, its first metadata item and its chunk table, its size, its type (0 file, 2 deleted, 5 folder) and its
name; a chunk table is a count n and n + 1 offsets (each chunk zlib-compressed, the last offset where the last
chunk ends). A metadata item is the next one's offset, a category, a type and a value as text: times as
YYYYMMDDTHHMMSS[.ffffff], in UTC as FTK Imager 8.3 writes them (checked against the clock of the machine that wrote
them), the size, and the MD5 and SHA-1 of the file's data, which check-archive compares.

An encrypted image starts with a 512-byte ADCRYPT header: the cipher (AES-128, -192 or -256), a hash (SHA-256 or
-512), PBKDF2's round count, a salt and the data key encrypted, with its HMAC. The password is hashed with that hash,
PBKDF2 (HMAC-SHA1, as FTK Imager uses it) turns it and the salt into the key that decrypts the data key (AES-CTR,
its counter from 0), the HMAC checking it first, so a wrong password is said as one. Each segment file is then
AES-CTR with a little-endian 128-bit counter: the segment's index (from 0) times 2^64, plus the 16-byte block
number within the segment, counted after the ADCRYPT header in the first.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import struct
import threading
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import bulkhash
from . import seeking
from .names import file_name
from .unread import answered

SEGMENT = b"ADSEGMENTEDFILE\x00"
LOGICAL = b"ADLOGICALIMAGE\x00\x00"
ADCRYPT = b"ADCRYPT\x00"
SEGMENT_HEADER = 512
CRYPT_HEADER = 512
MAX_NAME = 32768                # an entry's name, in bytes
MAX_META = 4096                 # one kept metadata item's value (a time is 22 bytes, a SHA-1 40)
MAX_META_ITEMS = 4096           # metadata items of one entry
MAX_PATH = 32768                # characters of one entry's path, from the image's top
MAX_PATHS = 64 << 20            # characters of all entries' paths together
MAX_ENTRIES = 10_000_000
MAX_DEPTH = 4096
MAX_CHUNK = 64 << 20            # the zlib chunk size an image may give
MAX_SEGMENTS = 100_000
MAX_PBKDF2 = 10_000_000         # rounds a crafted header may ask for, per password tried
TYPES = {0: "file", 1: "file", 2: "deleted", 5: "dir"}
TIMES = {0x7: "atime", 0x8: "btime", 0x9: "mtime", 0xA002: "ctime"}     # accessed, created, modified, MFT changed
HASHES = {0x5001: "md5", 0x5002: "sha1"}
KEPT = set(TIMES) | set(HASHES) | {0x2, 0x3}       # the metadata read: times, hashes, the class and the size
CIPHERS = {1: 16, 2: 24, 3: 32}                     # AES-128, -192, -256: key bytes
DIGESTS = {1: "sha256", 2: "sha512"}


class Ad1Error(Exception):
    pass


class Ad1Locked(Ad1Error, SystemExit):
    """An encrypted AD1 with no password, or a wrong one: a SystemExit too, so the command line says why, and a
    caller that asks for the password (the GUI) can tell it apart (as aff4.Aff4Locked)."""

    def __init__(self, *args):
        super().__init__(*args)
        self.code = args[0] if args else 1      # Exception.__init__ comes first in the MRO: SystemExit's never runs


@answered()
def kind_of(fh) -> str | None:
    """"ad1" for an AD1 segment file, "adcrypt" for an encrypted one, else None."""
    try:
        fh.seek(0)
        head = fh.read(16)
    except OSError:
        return None
    if head == SEGMENT:
        return "ad1"
    if head[:8] == ADCRYPT:
        return "adcrypt"
    return None


def segment_header(raw: bytes) -> tuple[int, int, int]:
    """(segment number, segment count, segment size with its header) from a segment's first 512 bytes."""
    if len(raw) < 44 or raw[:16] != SEGMENT:
        raise Ad1Error("not an AD1 segment (no ADSEGMENTEDFILE header)")
    number, count, size = struct.unpack_from("<IIQ", raw, 24)
    return number, count, size


def segment_names(first: str, count: int) -> list[str]:
    """X.ad1 -> X.ad1 .. X.adN, the extension's case kept."""
    stem, dot, ext = first.rpartition(".")
    if not dot or ext.lower() != "ad1":
        raise Ad1Error(f"the first segment of a set of {count} is named X.ad1, not {file_name(first)!r}")
    letters = ext[:2]
    return [f"{stem}.{letters}{n}" for n in range(1, count + 1)]


# -- ADCRYPT ---------------------------------------------------------------------------------------------------

@dataclass
class CryptHeader:
    key_bytes: int
    digest: str
    rounds: int
    salt: bytes
    wrapped: bytes
    check: bytes


def crypt_header(raw: bytes) -> CryptHeader:
    if raw[:8] != ADCRYPT:
        raise Ad1Error("no ADCRYPT header")
    version, size = struct.unpack_from("<II", raw, 8)
    if version != 1 or size != CRYPT_HEADER:
        raise Ad1Error(f"ADCRYPT version {version}, header of {size} bytes: only version 1, 512 bytes, is read")
    algo, digest, rounds, salt_len, key_len, hmac_len = struct.unpack_from("<IIIIII", raw, 24)
    if algo not in CIPHERS or digest not in DIGESTS:
        raise Ad1Error(f"ADCRYPT cipher {algo}, hash {digest}: not one FTK Imager writes")
    if not 0 < rounds <= MAX_PBKDF2 or 48 + salt_len + key_len + hmac_len > size or key_len != CIPHERS[algo]:
        raise Ad1Error("an ADCRYPT header whose sizes do not fit (rounds, salt, key or HMAC)")
    at = 48
    salt, wrapped, check = raw[at:at + salt_len], raw[at + salt_len:at + salt_len + key_len], \
        raw[at + salt_len + key_len:at + salt_len + key_len + hmac_len]
    return CryptHeader(key_len, DIGESTS[digest], rounds, salt, wrapped, check)


def _keystream(key: bytes, first_block: int, blocks: int) -> bytes:
    """AES-CTR's keystream with a little-endian 128-bit counter (cryptography's CTR counts big-endian)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    counters = b"".join(((first_block + i) & ((1 << 128) - 1)).to_bytes(16, "little") for i in range(blocks))
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(counters) + encryptor.finalize()


def unwrap_key(header: CryptHeader, password: str | bytes | None = None, private_key=None) -> bytes:
    """The data key, from the password, or (an image encrypted to a certificate) the certificate's RSA private key
    (keyfiles.rsa_private_key), which decrypts the salt (PKCS#1 v1.5), the password then empty; Ad1Locked when the
    result does not check against the header's HMAC."""
    if private_key is not None:
        from cryptography.hazmat.primitives.asymmetric import padding

        if len(header.salt) * 8 != private_key.key_size:
            raise Ad1Locked(f"this image was not encrypted to a {private_key.key_size}-bit key (its wrapped salt is "
                            f"{len(header.salt)} bytes)")
        try:
            salt = private_key.decrypt(header.salt, padding.PKCS1v15())
        except ValueError:
            raise Ad1Locked("the private key does not unlock this AD-encrypted image (not the certificate it "
                            "was encrypted to)") from None
        hashed = b""
    else:
        if password is None:
            raise Ad1Locked("an image FTK Imager encrypted (AD encryption, ADCRYPT: an AD1, E01 or SMART image): its "
                            "password (or its certificate's private key) is needed (`cdexp unlock DISK -v image` asks "
                            "for the password; --keyfile gives the key)")
        secret = password.encode("utf-8") if isinstance(password, str) else password
        hashed, salt = hashlib.new(header.digest, secret).digest(), header.salt
    derived = hashlib.pbkdf2_hmac("sha1", hashed, salt, header.rounds, header.key_bytes)
    if not hmac.compare_digest(hmac.digest(derived, header.wrapped, header.digest), header.check):
        raise Ad1Locked("the " + ("private key" if private_key is not None else "password") + " does not unlock this "
                        "AD-encrypted image (its key check fails)")
    stream = _keystream(derived, 0, -(-len(header.wrapped) // 16))
    return bytes(a ^ b for a, b in zip(header.wrapped, stream))


def first_segment_header(fh, key: bytes | None) -> bytes:
    """The first segment's own 512-byte header, decrypted when `key` is given."""
    fh.seek(CRYPT_HEADER if key is not None else 0)
    raw = fh.read(SEGMENT_HEADER)
    if key is None:
        return raw
    return bytes(a ^ b for a, b in zip(raw, _keystream(key, 0, SEGMENT_HEADER // 16)))


class AdCryptFile(io.RawIOBase):
    """One file of a set FTK Imager encrypted with AD encryption (ADCRYPT), decrypted: an AD1 segment, or an E01 or
    SMART segment (FTK Imager's command line encrypts those too). `index` is its place in the set, from 0: only the
    first has the 512-byte ADCRYPT header, and each is AES-CTR with the index in the counter's high 64 bits."""

    def __init__(self, fh, key: bytes, index: int):
        self.fh, self.key, self.index = fh, key, index
        self.skip = CRYPT_HEADER if index == 0 else 0
        self.lock = threading.Lock()
        fh.seek(0, io.SEEK_END)
        self.size = max(0, fh.tell() - self.skip)
        self.pos = 0
        self.cache_path = getattr(fh, "cache_path", None)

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
        n = min(len(buffer), max(0, self.size - self.pos))
        if not n:
            return 0
        start = self.pos - self.pos % 16
        with self.lock:
            self.fh.seek(self.skip + start)
            data = self.fh.read(self.pos + n - start)
        stream = _keystream(self.key, (self.index << 64) | (start // 16), -(-len(data) // 16))
        plain = bytes(a ^ b for a, b in zip(data, stream))[self.pos - start:]
        buffer[:len(plain)] = plain
        self.pos += len(plain)
        return len(plain)

    def close(self):
        try:
            self.fh.close()
        finally:
            super().close()


# -- the stream the segments hold -----------------------------------------------------------------------------

class Ad1Stream(io.RawIOBase):
    """The segments' data joined, decrypted when `key` is given: offset 0 is the logical image header. `segments`
    are open files, first to last, each checked (its number, the count, its size)."""

    def __init__(self, segments: list, key: bytes | None = None, names: list[str] | None = None):
        if not segments:
            raise Ad1Error("no segments")
        if len(segments) > MAX_SEGMENTS:
            raise Ad1Error(f"more than {MAX_SEGMENTS} segments")
        self.segments, self.key, self.names = segments, key, names or []
        self.lock = threading.Lock()
        self.starts, self.lengths = [], []
        total = 0
        for index, fh in enumerate(segments):
            fh.seek(0, io.SEEK_END)
            file_size = fh.tell()
            plain = file_size - (CRYPT_HEADER if key is not None and index == 0 else 0)
            number, count, size = segment_header(self._raw(index, 0, SEGMENT_HEADER))
            if number != index + 1 or count != len(segments):
                raise Ad1Error(f"segment {index + 1} of {len(segments)} says it is segment {number} of {count}")
            if size < SEGMENT_HEADER or plain > size or (index + 1 < len(segments) and plain != size):
                raise Ad1Error(f"segment {index + 1} holds {plain} bytes; its header says {size}")
            self.starts.append(total)
            self.lengths.append(plain - SEGMENT_HEADER)
            total += plain - SEGMENT_HEADER
        self.size = total
        self.pos = 0
        self.allocated = None                    # the disk layer's: no allocation map (all of it is the image's)
        self.cache_path = getattr(segments[0], "cache_path", None)

    @property
    def stats(self):
        return getattr(self.segments[0], "stats", None)

    def describe(self) -> str:
        return (f"AD1 (FTK Imager), {len(self.segments)} segment{'s' if len(self.segments) > 1 else ''}"
                + (", encrypted (ADCRYPT), unlocked" if self.key is not None else ""))

    def _raw(self, index: int, offset: int, length: int) -> bytes:
        """Bytes of segment `index`, decrypted, at `offset` counted from where its own AD1 header starts."""
        fh = self.segments[index]
        skip = CRYPT_HEADER if self.key is not None and index == 0 else 0
        if self.key is None:
            with self.lock:
                fh.seek(skip + offset)
                return fh.read(length)
        start = offset - offset % 16
        with self.lock:
            fh.seek(skip + start)
            data = fh.read(offset + length - start)
        stream = _keystream(self.key, (index << 64) | (start // 16), -(-len(data) // 16))
        plain = bytes(a ^ b for a, b in zip(data, stream))
        return plain[offset - start:]

    def read_at(self, offset: int, length: int) -> bytes:
        if offset < 0 or length < 0 or offset + length > self.size:
            raise Ad1Error(f"{length} bytes at {offset}: past the end of the image's {self.size}")
        out = []
        index = max(0, next((i for i in range(len(self.starts) - 1, -1, -1) if self.starts[i] <= offset), 0))
        while length > 0:
            inside = offset - self.starts[index]
            n = min(length, self.lengths[index] - inside)
            data = self._raw(index, SEGMENT_HEADER + inside, n)
            if len(data) < n:
                raise Ad1Error(f"segment {index + 1} ends early")
            out.append(data)
            offset, length, index = offset + n, length - n, index + 1
        return b"".join(out)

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
        n = min(len(buffer), max(0, self.size - self.pos))
        data = self.read_at(self.pos, n) if n else b""
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)

    def close(self):
        try:
            for fh in self.segments:
                fh.close()
        finally:
            super().close()


# -- the logical image ------------------------------------------------------------------------------------------

@dataclass
class Entry:
    offset: int
    name: str
    kind: str                       # file, dir or deleted
    size: int
    path: list = field(default_factory=list)       # the names above it, from the image's top
    meta: dict = field(default_factory=dict)       # metadata type -> value (text)
    chunks: int = 0                 # the chunk table's offset, 0 for none


def parse_time(text: str | None) -> int | None:
    """ns since 1970 of an AD1 time (YYYYMMDDTHHMMSS[.ffffff], UTC), or None."""
    if not text:
        return None
    whole, _, fraction = text.partition(".")
    try:
        when = datetime.strptime(whole, "%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    if fraction and not fraction.isdigit():
        return None
    return int(when.timestamp()) * 1_000_000_000 + int((fraction or "0")[:9].ljust(9, "0"))


class Ad1Image:
    """The files and folders of an AD1 stream (Ad1Stream, or any seekable file whose offset 0 is its logical image
    header)."""

    def __init__(self, stream):
        self.stream = stream
        stream.seek(0, io.SEEK_END)
        self.size = stream.tell()
        head = self._at(0, 52)
        if head[:16] != LOGICAL:
            raise Ad1Error("no AD1 logical image header (ADLOGICALIMAGE)")
        self.version, _, self.chunk_size, _, self.first, name_len = struct.unpack_from("<IIIQQI", head, 16)
        if self.version not in (3, 4):
            raise Ad1Error(f"AD1 logical image version {self.version}: only 3 and 4 are read")
        if not 0 < self.chunk_size <= MAX_CHUNK or name_len > MAX_NAME:
            raise Ad1Error(f"a chunk size of {self.chunk_size} or a name of {name_len} bytes: not an image's")
        name_at = 92 if self.version >= 4 else 48
        self.name = self._at(name_at, name_len).decode("utf-8", "replace")
        self.entries = self._walk()

    def _at(self, offset: int, length: int) -> bytes:
        if offset < 0 or length < 0 or offset + length > self.size:
            raise Ad1Error(f"{length} bytes at {offset}: past the end of the image ({self.size} bytes)")
        self.stream.seek(offset)
        data = self.stream.read(length)
        if len(data) < length:
            raise Ad1Error(f"the image ends early at {offset}")
        return data

    def _entry(self, offset: int, path: list) -> tuple[Entry, int, int]:
        fixed = self._at(offset, 48)
        following, child, meta, chunks, size, kind, name_len = struct.unpack_from("<QQQQQII", fixed)
        if name_len > MAX_NAME:
            raise Ad1Error(f"an entry at {offset} with a name of {name_len} bytes")
        name = self._at(offset + 48, name_len).decode("utf-8", "replace")
        entry = Entry(offset, name, TYPES.get(kind, f"type {kind}"), size, path, self._meta(meta), chunks)
        return entry, following, child

    def _meta(self, offset: int) -> dict:
        """The kept metadata (KEPT) of one entry. An item is read once in the whole image: a chain that loops, or
        one shared by two entries (each re-read for every entry, millions of times), is an error (automated
        security review); so is an item kept whose value is longer than MAX_META."""
        found, count = {}, 0
        while offset:
            if offset in self._meta_seen:
                raise Ad1Error(f"the metadata item at {offset} is reached twice: a loop, or shared by two entries")
            count += 1
            if count > MAX_META_ITEMS:
                raise Ad1Error(f"an entry's metadata runs past {MAX_META_ITEMS} items")
            self._meta_seen.add(offset)
            following, _category, kind, length = struct.unpack_from("<QIII", self._at(offset, 20))
            if kind in KEPT and kind not in found:
                if length > MAX_META:
                    raise Ad1Error(f"a metadata item at {offset} of {length} bytes")
                found[kind] = self._at(offset + 20, length).decode("utf-8", "replace")
            offset = following
        return found

    def _walk(self) -> list[Entry]:
        """Every entry, parents before children, siblings in the image's order; a loop, a repeated offset or a
        depth past MAX_DEPTH is an error, not followed."""
        out, seen, total = [], set(), 0
        self._meta_seen: set = set()
        stack = [(self.first, [], len(self.name))]  # (first sibling's offset, the path above, its length)
        while stack:
            offset, path, above = stack.pop()
            siblings = []
            while offset:
                if offset in seen:
                    raise Ad1Error(f"the entry at {offset} is reached twice: the image's entries loop")
                if len(seen) >= MAX_ENTRIES:
                    raise Ad1Error(f"more than {MAX_ENTRIES} entries")
                seen.add(offset)
                entry, following, child = self._entry(offset, path)
                length = above + 1 + len(entry.name)
                total += length
                if length > MAX_PATH or total > MAX_PATHS:
                    raise Ad1Error(f"paths longer than {MAX_PATH} characters, or {MAX_PATHS} in all (automated "
                                   f"security review): {entry.name[:80]!r}")
                siblings.append((entry, child, length))
                offset = following
            for entry, _, _ in siblings:
                out.append(entry)
            for entry, child, length in reversed(siblings):
                if child:
                    if len(path) >= MAX_DEPTH:
                        raise Ad1Error(f"folders nested deeper than {MAX_DEPTH}")
                    stack.append((child, path + [entry.name], length))
        return out

    def chunk_offsets(self, entry: Entry) -> list[int]:
        """The n + 1 offsets of the entry's chunks (the last where the last chunk ends), checked against its size."""
        if not entry.size:
            return []
        if not entry.chunks:
            raise Ad1Error(f"{entry.name}: {entry.size} bytes but no chunk table")
        count, = struct.unpack("<Q", self._at(entry.chunks, 8))
        wanted = -(-entry.size // self.chunk_size)
        if count != wanted:
            raise Ad1Error(f"{entry.name}: {count} chunks for {entry.size} bytes in chunks of {self.chunk_size}")
        offsets = list(struct.unpack(f"<{count + 1}Q", self._at(entry.chunks + 8, 8 * (count + 1))))
        if any(b <= a for a, b in zip(offsets, offsets[1:])) or offsets[-1] > self.size:
            raise Ad1Error(f"{entry.name}: its chunk offsets are out of order or past the image")
        # zlib's worst case for a chunk is a little over its size; a longer one would be read whole into memory
        # for a chunk_size's worth of data (automated security review)
        longest = self.chunk_size + self.chunk_size // 8 + 1024
        if any(b - a > longest for a, b in zip(offsets, offsets[1:])):
            raise Ad1Error(f"{entry.name}: a compressed chunk longer than {longest} bytes, more than zlib makes of "
                           f"{self.chunk_size}")
        return offsets

    def chunk(self, entry: Entry, offsets: list[int], number: int) -> bytes:
        """Chunk `number` of the entry, decompressed: chunk_size bytes, the last what is left."""
        want = min(self.chunk_size, entry.size - number * self.chunk_size)
        raw = self._at(offsets[number], offsets[number + 1] - offsets[number])
        try:
            inflater = zlib.decompressobj()
            data = inflater.decompress(raw, want)
        except zlib.error as exc:
            raise Ad1Error(f"{entry.name}: chunk {number} does not decompress ({exc})") from None
        if len(data) != want or inflater.unconsumed_tail:
            raise Ad1Error(f"{entry.name}: chunk {number} decompresses to {len(data)}"
                           f"{' or more' if inflater.unconsumed_tail else ''} bytes, not {want}")
        if not inflater.eof:   # the zlib truncation audit (2026-10-24): the stream ends, its Adler-32 checked
            raise Ad1Error(f"{entry.name}: chunk {number} is cut short: its compressed stream does not end")
        return data

    def describe(self) -> str:
        files = sum(1 for e in self.entries if e.kind == "file")
        folders = sum(1 for e in self.entries if e.kind == "dir")
        return (f"AD1 logical image version {self.version} of {self.name!r}: {files} files, {folders} folders, "
                f"{self.chunk_size >> 10} KiB zlib chunks")


class Ad1File(io.RawIOBase):
    """One entry's data as a seekable file, a chunk decompressed at a time."""

    def __init__(self, image: Ad1Image, entry: Entry):
        self.image, self.entry, self.size, self.pos = image, entry, entry.size, 0
        self.offsets = image.chunk_offsets(entry)
        self._cached = (-1, b"")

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
        done = 0
        while done < want:
            number, inside = divmod(self.pos, self.image.chunk_size)
            if self._cached[0] != number:
                self._cached = (number, self.image.chunk(self.entry, self.offsets, number))
            data = self._cached[1][inside:inside + want - done]
            buffer[done:done + len(data)] = data
            done += len(data)
            self.pos += len(data)
        return done


def verify(image: Ad1Image, entry: Entry) -> tuple[bool | None, str]:
    """The entry's data against the MD5 and SHA-1 the image records: (True, ...) when every recorded hash matches,
    (False, why) when one does not, (None, why) when none is recorded."""
    recorded = {name: entry.meta[code].strip().lower() for code, name in HASHES.items() if entry.meta.get(code)}
    if not recorded:
        return None, "no hash recorded"
    # SHA-256 and SHA-384 from the same read: the format records only the collision-broken MD5 and SHA-1, so a
    # legacy file gains modern hashes when first checked (the owner's go-ahead on SHA-384 beside SHA-256, 2026-12-11)
    digests = {name: bulkhash.new(name, usedforsecurity=False) for name in [*recorded, "sha256", "sha384"]}
    reader = Ad1File(image, entry)
    while chunk := reader.read(1 << 20):
        for digest in digests.values():
            digest.update(chunk)
    modern = f"; computed now: SHA-256 {digests['sha256'].hexdigest()}, SHA-384 {digests['sha384'].hexdigest()}"
    wrong = [f"{name} {digests[name].hexdigest()}, recorded {value}" for name, value in recorded.items()
             if digests[name].hexdigest() != value]
    if wrong:
        return False, "; ".join(wrong) + modern
    return True, "matches the recorded " + " and ".join(name.upper().replace("SHA1", "SHA-1") for name in recorded) + modern
