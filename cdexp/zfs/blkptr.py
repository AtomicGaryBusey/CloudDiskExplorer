"""ZFS block pointers: where a block is, how big, its checksum and its compression; and reading one.

A block pointer (blkptr_t, 128 bytes) holds three DVAs (each a vdev, an offset in 512-byte sectors past the vdev's
first 4 MiB of labels and boot area, and an allocated size), a property word (logical and physical size, compression,
checksum, type, level, byte order, embedded, encrypted, dedup), the births and the fill count, and a 256-bit
checksum. An embedded pointer holds the block's (compressed) data itself in its other words, up to 112 bytes.

The checksum of each copy read is checked before it is decompressed: fletcher4 (the default), SHA-256, SHA-512
(ZFS's name for SHA-512/256), and BLAKE3, Skein and Edon-R (keyed by the pool's checksum salt: blake3.py, skein.py,
edonr.py); a checksum this reader does not compute is said, not passed over silently. A copy
whose checksum does not hold is passed over for the next DVA (a ditto copy); when none holds, BlockError.

Decompression: LZ4 (ZFS writes a 4-byte big-endian length before the LZ4 block), zstd (a 4-byte big-endian length
and a 4-byte version and level before the frame, which OpenZFS writes magicless: ZSTD_f_zstd1_magicless), gzip-1 to 9 (a zlib stream), LZJB and ZLE (written here: their
formats are a few lines each), and none. Every output is cut at the block's logical size, so a crafted stream cannot
give more than the pointer says.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass

VDEV_DATA_START = 4 << 20       # VDEV_LABEL_START_SIZE: two labels and the boot area
MAX_BLOCK = 16 << 20            # the largest ZFS block (recordsize up to 16 MiB)

CHECKSUMS = {0: "inherit", 1: "on", 2: "off", 3: "label", 4: "gang header", 5: "zilog", 6: "fletcher2",
             7: "fletcher4", 8: "sha256", 9: "zilog2", 10: "noparity", 11: "sha512", 12: "skein", 13: "edonr",
             14: "blake3"}
COMPRESSIONS = {0: "inherit", 1: "on", 2: "off", 3: "lzjb", 4: "empty", 5: "gzip-1", 6: "gzip-2", 7: "gzip-3",
                8: "gzip-4", 9: "gzip-5", 10: "gzip-6", 11: "gzip-7", 12: "gzip-8", 13: "gzip-9", 14: "zle",
                15: "lz4", 16: "zstd"}


class BlockError(ValueError):
    pass


@dataclass
class Dva:
    vdev: int
    offset: int         # bytes past the vdev's first 4 MiB
    asize: int          # allocated bytes
    gang: bool


@dataclass
class BlockPointer:
    raw: bytes
    dvas: list
    lsize: int
    psize: int
    compression: int
    checksum: int
    type: int
    level: int
    little: bool        # the block's byte order
    embedded: bool
    encrypted: bool
    dedup: bool
    birth: int
    fill: int
    cksum: tuple

    @property
    def ciphertext(self) -> bool:
        """A level-0 block of an encrypted type with the crypt bit: its stored bytes are ciphertext."""
        return self.encrypted and self.level == 0 and not self.embedded and _encrypted_type(self.type)

    @property
    def hole(self) -> bool:
        """OpenZFS's BP_IS_HOLE: not embedded, and DVA 0's two words zero (whatever the others hold, which are then
        never read). The one definition here and in crypt._bp_auth, so a pointer cannot be a hole to the MAC tree and
        data to the reader (the commit review of e2d015f8)."""
        return not self.embedded and self.raw[0:16] == bytes(16)


def parse(raw: bytes, order: str = "little") -> BlockPointer:
    """A blkptr_t (128 bytes, in the byte order of the structure that holds it)."""
    if len(raw) < 128:
        raise BlockError("a block pointer is 128 bytes")
    words = struct.unpack(("<" if order == "little" else ">") + "16Q", raw[:128])
    prop = words[6]
    embedded = bool(prop >> 39 & 1)
    little = bool(prop >> 63 & 1)
    if embedded:
        lsize = (prop & 0x1FFFFFF) + 1
        psize = (prop >> 25 & 0x7F) + 1
        return BlockPointer(raw, [], lsize, psize, prop >> 32 & 0x7F, 0, prop >> 48 & 0xFF, prop >> 56 & 0x1F,
                            little, True, False, False, words[10], 0, ())
    dvas = []
    for i in range(3):
        w0, w1 = words[2 * i], words[2 * i + 1]
        dvas.append(Dva(w0 >> 32, (w1 & ((1 << 63) - 1)) << 9, (w0 & 0xFFFFFF) << 9, bool(w1 >> 63)))
    kind, level, crypt = prop >> 48 & 0xFF, prop >> 56 & 0x1F, bool(prop >> 61 & 1)
    if crypt and level == 0 and _encrypted_type(kind):
        dvas = dvas[:2]         # the third DVA's words are the block's salt and IV (crypt.params)
    if raw[0:16] == bytes(16):
        dvas = []               # a hole: no copy of it is read (BlockPointer.hole)
    return BlockPointer(raw, [d for d in dvas if d.asize], ((prop & 0xFFFF) + 1) << 9, ((prop >> 16 & 0xFFFF) + 1) << 9,
                        prop >> 32 & 0x7F, prop >> 40 & 0xFF, kind, level, little, False,
                        crypt, bool(prop >> 62 & 1), words[10], words[11], tuple(words[12:16]))


def _encrypted_type(kind: int) -> bool:
    from .crypt import is_encrypted_type

    return is_encrypted_type(kind)


def fletcher4(data: bytes, little: bool) -> tuple:
    mask = (1 << 64) - 1
    a = b = c = d = 0
    for (w,) in struct.iter_unpack("<I" if little else ">I", data[:len(data) - len(data) % 4]):
        a = (a + w) & mask
        b = (b + a) & mask
        c = (c + b) & mask
        d = (d + c) & mask
    return a, b, c, d


def _sha256_words(data: bytes) -> tuple:
    return struct.unpack(">4Q", hashlib.sha256(data).digest())


def _sha512_words(data: bytes, little: bool) -> tuple:
    """ZFS's "sha512" checksum is SHA-512/256 (FIPS 180-4's truncation, with its own initial values). Its digest bytes
    are kept as they are, read as words in the pool's byte order: unlike SHA-256, which ZFS writes as big-endian
    words whatever the order (an older implementation's, kept for compatibility)."""
    return struct.unpack("<4Q" if little else ">4Q", hashlib.new("sha512_256", data).digest())


MAX_SALTED = 32 << 20          # bytes hashed per pool by the salted checksums written in Python (BLAKE3 about 1.5 MiB/s,
#                                Skein 0.7): a crafted pool marking every block so costs under a minute before the
#                                rest is read unverified, and said
SALTED = {12: "skein", 13: "edonr", 14: "blake3"}


class Salt:
    """A pool's checksum salt (org.illumos:checksum_salt), and how many bytes its salted checksums written in Python
    may still hash: past MAX_SALTED, such blocks are read unverified, and each says why (the commit review of
    7500b3d4)."""

    def __init__(self, key: bytes):
        self.key = key
        self.left = MAX_SALTED

    def spend(self, size: int) -> bool:
        if size > self.left:
            return False
        self.left -= size
        return True


def verify(bp: BlockPointer, data: bytes, salt: "Salt | bytes | None" = None) -> bool | None:
    """True or False for a checksum this reader computes; None for one it does not (said by the caller). `salt`: the
    pool's checksum salt (org.illumos:checksum_salt), which keys BLAKE3 (and Skein and Edon-R): without it a block
    checksummed by one is not checked."""
    # with the crypt bit (but not on an object set, which keeps its MACs inside itself), checksum words 2 and 3 are a
    # MAC: a cryptographic checksum keeps its first two words, a fletcher one folds its last two into them (XOR)
    crypt = bp.encrypted and bp.type != 11
    if bp.checksum == 7 or bp.checksum == 1:
        a, b, c, d = fletcher4(data, bp.little)
        return (a ^ c, b ^ d) == bp.cksum[:2] if crypt else (a, b, c, d) == bp.cksum
    if bp.checksum in (8, 11):
        words = _sha256_words(data) if bp.checksum == 8 else _sha512_words(data, bp.little)
        return words[:2 if crypt else 4] == bp.cksum[:2 if crypt else 4]
    key = salt.key if isinstance(salt, Salt) else salt
    if bp.checksum in SALTED and key is not None and len(key) == 32:
        # BLAKE3 keyed by the salt, or Skein-512-256 keyed by it (Skein_512_InitExt); ZFS keeps their 32 bytes as
        # they are, words in the pool's byte order (as SHA-512's): both checked on tank11's real blocks
        if isinstance(salt, Salt) and not salt.spend(len(data)):
            return None
        if bp.checksum == 14:
            from .blake3 import keyed_hash

            digest = keyed_hash(key, data)
        elif bp.checksum == 13:
            from .edonr import zfs_checksum

            digest = zfs_checksum(key, data)
        else:
            from .skein import skein512

            digest = skein512(data, 256, key)
        words = struct.unpack("<4Q" if bp.little else ">4Q", digest)
        return words[:2 if crypt else 4] == bp.cksum[:2 if crypt else 4]
    if bp.checksum == 2:
        return True
    return None


def lzjb(src: bytes, size: int) -> bytes:
    out = bytearray()
    i, n = 0, len(src)
    copymap, mask = 0, 1 << 7          # so that the first shift reaches 1 << 8 and reads the first map byte
    while len(out) < size and i < n:
        mask <<= 1
        if mask == 1 << 8:
            mask = 1
            copymap = src[i]
            i += 1
            if i >= n:
                break
        if copymap & mask:
            if i + 2 > n:
                raise BlockError("LZJB: a match runs past the stream")
            mlen = (src[i] >> 2) + 3
            offset = ((src[i] << 8) | src[i + 1]) & 0x3FF
            i += 2
            start = len(out) - offset
            if start < 0 or offset == 0:
                raise BlockError("LZJB: a match before the start")
            for k in range(mlen):
                if len(out) >= size:
                    break
                out.append(out[start + k])
        else:
            out.append(src[i])
            i += 1
    return bytes(out[:size])


def zle(src: bytes, size: int, level: int = 64) -> bytes:
    """Zero-length encoding: a byte below `level` means that many plus one literal bytes follow; else that byte
    less `level`, plus one, zeros."""
    out = bytearray()
    i, n = 0, len(src)
    while i < n and len(out) < size:
        b = src[i]
        i += 1
        if b < level:
            out += src[i:i + b + 1]
            i += b + 1
        else:
            out += bytes(b - level + 1)
    return bytes(out[:size])


ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


def _zstd_standard(frame: bytes, size: int) -> bytes:
    """A magicless zstd frame (as OpenZFS writes it) through Python 3.14's compression.zstd, with its magic put back in
    front, read up to `size` bytes. The zstandard package was imported bare, with no fallback, while every other zstd
    reader falls back to 3.14's own and doctor says the package is not needed there: a ZFS zstd block raised
    ModuleNotFoundError past BlockError (the engineering review's D-703). Before 3.14 without it, said as a BlockError."""
    try:
        from compression import zstd
    except ImportError:
        raise BlockError("zstd: needs the zstandard package (pip install zstandard), or Python 3.14") from None
    try:
        return bytes(zstd.ZstdDecompressor().decompress(ZSTD_MAGIC + frame, max_length=size))[:size]
    except zstd.ZstdError as exc:
        raise BlockError(f"zstd: {exc}") from None


def decompress(bp: BlockPointer, data: bytes) -> bytes:
    method, size = bp.compression, bp.lsize
    if size > MAX_BLOCK:
        raise BlockError(f"a logical size of {size} bytes (at most {MAX_BLOCK})")
    if method in (0, 2) or (method == 1 and len(data) >= size and bp.psize == bp.lsize):
        return bytes(data[:size])
    if method == 15 or method == 1:
        from ..erofs import ErofsError, lz4_block

        if len(data) < 4:
            raise BlockError("LZ4: shorter than its length word")
        length = int.from_bytes(data[:4], "big")
        try:                # the shared decoder raises its own error: a crafted block must stay a BlockError, or it
            # escapes every caller's handling and ends a walk (the commit review of 19b5d5bb)
            return lz4_block(data[4:4 + length], size)[:size]
        except ErofsError as exc:
            raise BlockError(f"LZ4: {exc}") from None
    if 5 <= method <= 13:
        try:
            return zlib.decompressobj().decompress(data, size)[:size]
        except zlib.error as exc:
            raise BlockError(f"gzip: {exc}") from None
    if method == 16:
        if len(data) < 8:
            raise BlockError("zstd: shorter than its header")
        import io

        length = int.from_bytes(data[:4], "big")
        try:
            import zstandard
        except ImportError:
            return _zstd_standard(data[8:8 + length], size)
        try:                # read up to the logical size only: a crafted frame cannot expand past it (the commit
            # review of c6e67d1f: decompressing whole, then cutting, let a small frame take any amount of memory)
            with zstandard.ZstdDecompressor(format=zstandard.FORMAT_ZSTD1_MAGICLESS).stream_reader(
                    io.BytesIO(data[8:8 + length])) as reader:
                out = bytearray()
                while len(out) < size:
                    piece = reader.read(size - len(out))
                    if not piece:
                        break
                    out += piece
        except zstandard.ZstdError as exc:
            raise BlockError(f"zstd: {exc}") from None
        return bytes(out)
    if method == 3:
        return lzjb(data, size)
    if method == 14:
        return zle(data, size)
    if method == 4:
        return bytes(size)
    raise BlockError(f"compression {COMPRESSIONS.get(method, method)} is not read")


def _embedded_payload(bp: BlockPointer) -> bytes:
    raw = bp.raw
    return (raw[0:48] + raw[56:80] + raw[88:128])[:bp.psize]


def _plain(bp: BlockPointer, data: bytes, key) -> bytes:
    if key is not None and bp.encrypted and bp.level == 0 and not bp.ciphertext and bp.type != 11:
        import hmac

        from .crypt import block_hmac       # an authenticated block (the ZPL master node): its HMAC, then as stored
        if not hmac.compare_digest(block_hmac(key, data), bp.raw[112:128]):
            raise BlockError("an authenticated block's MAC does not hold (damaged, or not this dataset's)")
    if not bp.ciphertext:
        return data
    from .crypt import decrypt

    return decrypt(key, bp.raw, bp.little, bp.type, data)


GANG_HEADER = 512          # zio_gbh_phys_t: three block pointers, filler, an embedded SHA-256 trailer
MAX_GANG_DEPTH = 8
MAX_GANG_HEADERS = 65_536   # per top-level read: a 16 MiB block in 512-byte pieces needs about 16,000
MAX_GANG_BYTES = 4 * (16 << 20)     # bytes gang children may give one top-level read, all levels together


GANG_UNVERIFIED = ("a gang block's header checksum is not verified (its verifier does not match OpenZFS's as this "
                   "reader builds it); the gang block's own checksum over its children's bytes is")


def _gang(read_at, bp: BlockPointer, dva, problems, key, depth: int, budget: dict | None = None) -> bytes | None:
    """A gang block's physical bytes: its header (at the DVA; it must end with the embedded-checksum magic), then its
    children (each read as stored, itself perhaps a gang) joined; the caller checks those bytes against the gang
    block's own checksum, as any block's. The header's own SHA-256 is not verified: the verifier OpenZFS documents
    (the DVA's vdev and offset, the physical birth) does not reproduce it on tank9, so that is said, not assumed.
    None when this copy cannot be read (the caller tries the next DVA)."""
    if key is not None or bp.encrypted:
        raise BlockError("a gang block in a dataset with native encryption: not read yet")
    if depth >= MAX_GANG_DEPTH:
        raise BlockError(f"gang blocks nested {depth} deep")
    # one budget for the whole top-level read (the commit review of a70810ed: the depth alone let a crafted tree of
    # three copies and three children a level ask for millions of headers, or headers point at each other)
    budget = budget if budget is not None else {"headers": 0, "seen": set(), "bytes": 0}
    place = (dva.vdev, dva.offset)
    if place in budget["seen"]:
        raise BlockError("a gang header reached twice in one block (a loop, or headers that share)")
    budget["seen"].add(place)
    budget["headers"] += 1
    if budget["headers"] > MAX_GANG_HEADERS:
        raise BlockError(f"more than {MAX_GANG_HEADERS} gang headers in one block")
    reader = read_at.for_vdev(dva.vdev) if hasattr(read_at, "for_vdev") else read_at if dva.vdev == 0 else None
    if reader is None:
        return None
    header = reader(VDEV_DATA_START + dva.offset, GANG_HEADER)
    order = "little" if bp.little else "big"
    if len(header) < GANG_HEADER or int.from_bytes(header[-40:-32], order) != 0x0210DA7AB10C7A11:
        return None
    if problems is not None and GANG_UNVERIFIED not in problems:
        problems.append(GANG_UNVERIFIED)
    out = bytearray()
    for i in range(3):
        if len(out) >= bp.psize:
            break                       # the parent has all the bytes it can use
        child = parse(header[128 * i:128 * i + 128], order)
        if child.hole:
            continue
        # OpenZFS writes a gang's children as stored pieces: no compression, so their sizes agree, and checksummed
        # (the commit review of 805e3edf: a compressed child could give a block's worth for a few stored bytes)
        if child.embedded or child.compression not in (0, 2) or child.lsize != child.psize or child.checksum == 2:
            raise BlockError("a gang child that is compressed, embedded or unchecksummed (OpenZFS writes none)")
        budget["bytes"] += child.psize
        if budget["bytes"] > MAX_GANG_BYTES:
            raise BlockError(f"gang children of more than {MAX_GANG_BYTES >> 20} MiB in one block")
        out += read(read_at, child, problems, None, depth + 1, budget)
    return bytes(out)


def read(read_at, bp: BlockPointer, problems: list | None = None, key=None, _depth: int = 0,
         _budget: dict | None = None, salt: bytes | None = None) -> bytes:
    """The block's logical bytes: an embedded pointer's own data, or the first DVA whose copy's checksum holds,
    decompressed. `read_at(offset, length)` reads the vdev (one vdev here: Z-4 adds the rest).

    With `key` (a dataset with native encryption), a level-0 block of an encrypted type must be ciphertext: one
    without the crypt bit, or embedded, which OpenZFS never writes there, is refused, so plaintext put in place of a
    file's block is not taken for the dataset's own (the commit review of 2d0155af)."""
    if key is not None and bp.level == 0 and _encrypted_type(bp.type) and (bp.embedded or not bp.encrypted):
        raise BlockError("a block of an encrypted type that is not encrypted, in a dataset with native encryption: "
                         "refused (OpenZFS never writes one)")
    if bp.embedded:
        return decompress(bp, _embedded_payload(bp))
    if bp.hole:
        return bytes(min(bp.lsize, MAX_BLOCK))
    if bp.ciphertext and key is None:
        raise BlockError("the block is encrypted (native encryption): its dataset's key is not given")
    if bp.psize > MAX_BLOCK:
        raise BlockError(f"a physical size of {bp.psize} bytes")
    unverified = None
    away = []
    for dva in bp.dvas:
        if dva.gang:            # its bytes are its children's, under its header: checked below as one block's
            if _budget is None:
                _budget = {"headers": 0, "seen": set(), "bytes": 0}
            data = _gang(read_at, bp, dva, problems, key, _depth, _budget)
            if data is None or len(data) < bp.psize:
                continue
            data = data[:bp.psize]
            ok = verify(bp, data, salt)
            if ok:
                return decompress(bp, _plain(bp, data, key))
            if ok is None and unverified is None:
                unverified = data
            continue
        # a pool of several top-level vdevs: read_at.for_vdev(N) reads vdev N, or is None for one not given (a ditto
        # copy on another vdev may still hold the block); a single vdev's read_at reads vdev 0 only
        reader = read_at.for_vdev(dva.vdev) if hasattr(read_at, "for_vdev") else read_at if dva.vdev == 0 else None
        if reader is None:
            away.append(dva.vdev)
            continue
        data = reader(VDEV_DATA_START + dva.offset, bp.psize)
        if len(data) < bp.psize:
            continue
        ok = verify(bp, data, salt)
        if ok:
            return decompress(bp, _plain(bp, data, key))
        if ok is None and unverified is None:
            unverified = data
    if unverified is not None:
        if problems is not None and bp.checksum in SALTED and isinstance(salt, Salt) and salt.left < bp.psize:
            problems.append(f"a block's {SALTED[bp.checksum]} checksum not checked: more than {MAX_SALTED >> 20} "
                            f"MiB hashed by BLAKE3, Skein and Edon-R in this pool (they are slow here): read unverified")
        elif problems is not None:
            problems.append(f"a block's {CHECKSUMS.get(bp.checksum, bp.checksum)} checksum is not computed here: "
                            f"read unverified")
        return decompress(bp, _plain(bp, unverified, key))
    if away and len(away) == len(bp.dvas):
        raise BlockError(f"every copy of the block is on a vdev not given ({', '.join(map(str, sorted(set(away))))})")
    raise BlockError(f"no copy of the block (of {len(bp.dvas)}) has a checksum that holds"
                     + (f"; {len(away)} on vdevs not given" if away else ""))
