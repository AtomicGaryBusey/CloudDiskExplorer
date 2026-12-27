"""Apple disk images (DMG, UDIF): random access to the disk inside, decompressing only what is read.

A UDIF image ends with a 512-byte "koly" trailer pointing to an XML property list. Its "blkx" entries
("mish" tables) map runs of 512-byte disk sectors to chunks of the data fork: stored raw, zero-filled,
or compressed with ADC, zlib, bzip2, LZFSE or LZMA. A read finds the chunks it overlaps, fetches them
(through RemoteDisk's cache and batched prefetch when the image is remote), decompresses them, and keeps
the most recent ones. The disk inside then has its own partition map (GPT or Apple Partition Map) and
file systems (HFS+, APFS, FAT, ...), opened as usual.

A segmented image (`hdiutil segment`: X.dmg, X.002.dmgpart, ...) is read as one: each segment ends with its own
koly trailer (its number, the count, and a segment ID all share), and the first's property list gives chunk offsets
into the segments' data forks taken end to end. Its parts are found beside the first (segment_names), only when
its trailer says there are more than one. Sparse images and bundles are applesparse.py's.

Not yet: encrypted images ("encrcdsa", AEA); these raise UdifError with a reason.
"""

from __future__ import annotations

import base64
import bz2
import errno
import io
import lzma
import struct
import threading
import zlib
from bisect import bisect_right
from collections import OrderedDict
from dataclasses import dataclass

from . import neverread, plists
from .blob import RemoteError
from .unread import answered

SECTOR = 512
KOLY = 512
MAX_SEGMENTS = 9999
ZERO, RAW, IGNORE = 0x00000000, 0x00000001, 0x00000002
ADC, ZLIB, BZIP2, LZFSE, LZMA = 0x80000004, 0x80000005, 0x80000006, 0x80000007, 0x80000008
COMMENT, END = 0x7FFFFFFE, 0xFFFFFFFF
NAMES = {ZERO: "zero", RAW: "raw", IGNORE: "ignored", ADC: "ADC", ZLIB: "zlib", BZIP2: "bzip2", LZFSE: "LZFSE",
         LZMA: "LZMA"}


class UdifError(Exception):
    pass


class UdifReadError(UdifError, OSError):
    """A chunk that cannot be read, met while the disk is."""


@dataclass
class Chunk:
    sector: int          # first disk sector
    sectors: int
    kind: int
    offset: int          # in the image file
    length: int          # compressed length


CRC32 = 2                # a checksum's type: the one hdiutil writes


@dataclass
class Table:
    """One blkx table: a partition's chunks in the order written, and the checksum stored of them (type, value)."""
    name: str
    sector: int
    sectors: int
    chunks: list[Chunk]
    stored: tuple[int, int]


def _stored(raw: bytes, at: int) -> tuple[int, int]:
    """(type, value) of a checksum as the trailer and the tables keep it: a type, a size in bits, and its bytes."""
    kind, bits, value = struct.unpack_from(">III", raw, at)
    return kind if bits == 32 else -1 if kind == CRC32 else kind, value


def crc32_of_zeros(crc: int, count: int) -> int:
    """zlib.crc32(bytes(count), crc) with nothing built: a zero chunk's length is the image's to say. One zero bit is a
    linear step of the CRC's register, so `count` bytes are that step squared and multiplied."""
    def times(matrix, vector):
        out = 0
        for row in matrix:
            if vector & 1:
                out ^= row
            vector >>= 1
            if not vector:
                break
        return out

    register, step = crc ^ 0xFFFFFFFF, [0xEDB88320] + [1 << n for n in range(31)]
    for _ in range(3):                      # one bit, squared three times: one byte
        step = [times(step, row) for row in step]
    while count:
        if count & 1:
            register = times(step, register)
        count >>= 1
        if count:
            step = [times(step, row) for row in step]
    return register ^ 0xFFFFFFFF


@answered()
def is_udif(fh) -> bool:
    try:
        fh.seek(0, io.SEEK_END)
        size = fh.tell()
        if size < KOLY:
            return False
        fh.seek(size - KOLY)
        if fh.read(4) != b"koly":
            return False
        from .archive.tail import foreign_trailer

        return foreign_trailer(fh) is None      # not a disk whose last file is a DMG
    except RemoteError:
        raise                 # the source did not answer: not a "no" (an E01 was opened as a raw disk)
    except OSError:
        return False


def segment_count(fh) -> int:
    """How many segments the UDIF image `fh` ends with says there are (1 for an image in one file)."""
    try:
        fh.seek(0, io.SEEK_END)
        end = fh.tell()
        fh.seek(end - KOLY)
        koly = fh.read(KOLY)
    except RemoteError:
        raise                 # the source did not answer: not a "no" (an E01 was opened as a raw disk)
    except OSError:
        return 1
    if len(koly) < KOLY or koly[:4] != b"koly":
        return 1
    return max(1, struct.unpack_from(">I", koly, 0x3C)[0])


def segment_names(source: str, count: int) -> list[str] | None:
    """The parts of a segmented image whose first segment is `source` (X.dmg): X.002.dmgpart to X.NNN.dmgpart, as
    hdiutil segment names them, beside it; None when `source` is not named X.dmg."""
    from .parts import sibling, _split_name

    _, name = _split_name(source)
    name = name.split("?", 1)[0]
    if not name.lower().endswith(".dmg") or not 1 < count <= MAX_SEGMENTS:
        return None
    stem = name[:-4]
    return [source] + [sibling(source, f"{stem}.{n:03d}.dmgpart") for n in range(2, count + 1)]


def _segments(fh, count: int):
    """(the first segment's trailer, the data fork pieces, each piece's stored checksum) of a segmented image open as a set of its parts (a
    ConcatDisk): each part ends with a koly trailer naming it segment n of `count`, all with one segment ID; each
    part's data fork, at its own offsets, continues the one before."""
    from .parts import boundaries_of

    bounds = boundaries_of(fh)
    if not bounds or len(bounds) != count:
        found = len(bounds) if bounds else 1
        raise UdifError(f"a segmented DMG of {count} segments, {found} found: its .dmgpart files must be beside it "
                        f"(X.002.dmgpart ...)")
    first, pieces, stored, ident, position = None, [], [], None, 0
    for n, (start, size) in enumerate(bounds, 1):
        if size < KOLY:
            raise UdifError(f"segment {n} is too short for a trailer")
        fh.seek(start + size - KOLY)
        koly = fh.read(KOLY)
        if koly[:4] != b"koly":
            raise UdifError(f"segment {n} has no UDIF trailer (koly)")
        fork, fork_length = struct.unpack_from(">QQ", koly, 0x18)
        segment, segments = struct.unpack_from(">II", koly, 0x38)
        if (segment, segments) != (n, count) or (ident is not None and koly[0x40:0x50] != ident):
            raise UdifError(f"part {n} of the set is segment {segment} of {segments}"
                            + (", of another image (its segment ID differs)" if (segment, segments) == (n, count)
                               else f", not {n} of {count}"))
        if fork + fork_length > size - KOLY:
            raise UdifError(f"segment {n}'s data fork runs past its trailer")
        ident = koly[0x40:0x50]
        first = first or koly
        pieces.append((position, start + fork, fork_length))
        stored.append(_stored(koly, 0x50))
        position += fork_length
    return first, pieces, stored


def encrypted_reason(fh) -> str | None:
    fh.seek(0)
    head = fh.read(8)
    if head[:8] == b"encrcdsa":
        return "an encrypted DMG (encrcdsa, AES): unlock it with `cdexp unlock DISK -v image`"
    if head[:4] == b"AEA1":
        return "an Apple Encrypted Archive (AEA): not supported yet"
    return None


def adc_decompress(data: bytes, size: int) -> bytes:
    """Apple Data Compression: literal runs and 2- or 3-byte back-references (LZ77)."""
    out = bytearray()
    i = 0
    while i < len(data) and len(out) < size:
        b = data[i]
        if b & 0x80:                       # literal run
            n = (b & 0x7F) + 1
            out += data[i + 1:i + 1 + n]
            i += 1 + n
            continue
        # a reference cut off by the chunk's end is damage, said as such: it raised IndexError (the engineering
        # review's D-521)
        if i + (3 if b & 0x40 else 2) > len(data):
            raise UdifError("an ADC chunk ends inside a back-reference")
        if b & 0x40:                       # 3 bytes: length 4-67, offset 1-65536
            n = (b & 0x3F) + 4
            back = (data[i + 1] << 8 | data[i + 2]) + 1
            i += 3
        else:                              # 2 bytes: length 3-18, offset 1-1024
            n = ((b >> 2) & 0x0F) + 3
            back = ((b & 0x03) << 8 | data[i + 1]) + 1
            i += 2
        if back > len(out):
            raise UdifError("ADC back-reference before the start of the chunk")
        for _ in range(n):               # byte by byte: the reference may overlap what it writes
            out.append(out[-back])
    return bytes(out[:size])


MAX_CHUNK = 64 << 20  # hdiutil writes chunks of 1 MiB or less; a larger claim is refused


def _lzfse_raw_size(data: bytes) -> int:
    """The decompressed size an LZFSE stream declares, from its block headers (layouts from Apple's lzfse,
    BSD-3-Clause: lzfse_internal.h), so a stream can be refused before it is decompressed."""
    total, pos = 0, 0
    while pos + 4 <= len(data):
        if data[pos:pos + 4] == b"bvx$":  # the end marker: magic only
            return total
        if pos + 8 > len(data):
            break
        start = pos
        magic, raw = struct.unpack_from("<4sI", data, pos)
        # each header's fields within the data before they are read: a cut-off one raised struct.error (D-521)
        if pos + {b"bvxn": 12, b"bvx1": 28, b"bvx2": 32}.get(magic, 8) > len(data):
            raise UdifError("an LZFSE block header cut short")
        if magic == b"bvx-":
            pos += 8 + raw
        elif magic == b"bvxn":
            payload, = struct.unpack_from("<I", data, pos + 8)
            pos += 12 + payload
        elif magic == b"bvx1":
            literal, lmd = struct.unpack_from("<II", data, pos + 20)
            pos += 772 + literal + lmd
        elif magic == b"bvx2":
            v0, v1, v2 = struct.unpack_from("<QQQ", data, pos + 8)
            header = v2 & 0xFFFFFFFF
            literal, lmd = (v0 >> 20) & 0xFFFFF, (v1 >> 40) & 0xFFFFF
            pos += header + literal + lmd
        else:
            raise UdifError("not an LZFSE stream")
        if pos <= start:   # a crafted bvx2 header of size 0 with nothing in it would loop here forever
            raise UdifError("an LZFSE block that does not advance")
        total += raw
    raise UdifError("LZFSE stream without its end marker")


def _decompress(kind: int, data: bytes, size: int) -> bytes:
    """Decompress one chunk, never producing more than its declared size: a hostile image could hold a
    small chunk that expands to gigabytes (a decompression bomb)."""
    if size > MAX_CHUNK:
        raise UdifError(f"a chunk of {size} bytes is larger than any hdiutil writes; refused")
    if kind in (ZLIB, BZIP2, LZMA):
        engine = (zlib.decompressobj() if kind == ZLIB else bz2.BZ2Decompressor() if kind == BZIP2
                  else lzma.LZMADecompressor())
        try:
            out = engine.decompress(data, size)
        except (zlib.error, OSError, lzma.LZMAError, EOFError) as exc:
            raise UdifError(f"a {NAMES[kind]} chunk does not decompress: {exc}") from None
        # A stream cut short (or a zlib one missing its Adler-32) gives what it has without an error: refused, never
        # read as the chunk (the zlib truncation audit, docs/findings/2026-10-24-zlib-truncation-audit.md)
        if not engine.eof:
            # more output waiting (input left over, or the decompressor not asking for more): a decompression bomb,
            # or damage; otherwise the input ran out first: the stream was cut short (or lost its Adler-32)
            if engine.unconsumed_tail if kind == ZLIB else not engine.needs_input:
                raise UdifError(f"a {NAMES[kind]} chunk decompresses to more than its {size} bytes; refused")
            raise UdifError(f"a {NAMES[kind]} chunk is cut short: its stream does not end")
        return out
    if kind == ADC:
        return adc_decompress(data, size)
    if kind == LZFSE:
        if _lzfse_raw_size(data) > size:
            raise UdifError("an LZFSE chunk declares more data than its table entry allows; refused")
        try:
            import lzfse
        except ImportError:
            # No lzfse package (it has no wheel for Windows on Arm): decoded in Python (cdexp/lzfsepy.py), the same
            # bytes about 200 times slower (56 ms for 800 KB against 0.3 ms), rather than no DMG at all
            from . import lzfsepy     # dissect.util's tables, one output buffer through the stream

            try:
                return lzfsepy.decompress(data, limit=size)
            except Exception as exc:
                raise UdifError(f"an LZFSE chunk does not decompress: {type(exc).__name__}") from None
        try:
            return lzfse.decompress(data)
        except Exception as exc:    # the native decoder's own errors, said as the chunk's (D-521)
            raise UdifError(f"an LZFSE chunk does not decompress: {type(exc).__name__}") from None
    raise UdifError(f"unknown chunk type 0x{kind:08x}")


class UdifDisk(io.RawIOBase):
    """The disk inside a UDIF image, as a seekable file object."""

    def __init__(self, fh, cache_chunks: int = 64):
        self.fh = fh
        reason = encrypted_reason(fh)
        if reason:
            raise UdifError(reason)
        fh.seek(0, io.SEEK_END)
        end = fh.tell()
        fh.seek(end - KOLY)
        koly = fh.read(KOLY)
        if koly[:4] != b"koly":
            raise UdifError("no UDIF trailer (koly)")
        data_fork, = struct.unpack_from(">Q", koly, 0x18)
        segment, segments = struct.unpack_from(">II", koly, 0x38)
        # forks: the data fork in each part, as its trailer has it: (where in fh, length, the checksum stored of it)
        # The data fork, as (where it starts in the chunk offsets, where in fh, length): one piece, or one a segment.
        self._fork: list[tuple[int, int, int]] = [(0, data_fork, end - data_fork)]
        if segments > 1 or segment > 1:
            koly, self._fork, stored = _segments(fh, segments)
            self.forks = [(at, length, kept) for (_, at, length), kept in zip(self._fork, stored)]
            data_fork = 0
        else:
            self.forks = [(data_fork, struct.unpack_from(">Q", koly, 0x20)[0], _stored(koly, 0x50))]
        self.master_stored = _stored(koly, 0x160)
        self.tables: list[Table] = []
        xml_offset, xml_length = struct.unpack_from(">QQ", koly, 0xD8)
        self.sector_count, = struct.unpack_from(">Q", koly, 0x1EC)
        if not xml_length:
            raise UdifError("no XML property list (a DMG with only a resource fork is not supported yet)")
        fh.seek(xml_offset)
        try:
            plist = plists.loads(fh.read(xml_length))
        except Exception as exc:
            raise UdifError(f"unreadable property list: {exc}") from None
        chunks: list[Chunk] = []
        self.partitions = []
        for number, entry in enumerate(plist.get("resource-fork", {}).get("blkx", []), 1):
            mish = entry.get("Data", b"")
            if isinstance(mish, str):
                mish = base64.b64decode(mish)
            count = struct.unpack_from(">I", mish, 0xC8)[0] if len(mish) >= 0xCC else 0
            if mish[:4] != b"mish" or len(mish) < 0xCC + 40 * count:
                # skipped, its part of the disk read as zeros
                raise UdifError(f"chunk table {number} ({entry.get('Name') or 'no name'}) is damaged: {len(mish)} "
                                f"bytes, starting {bytes(mish[:4])!r}, for {count} chunks")
            first, _count, data_offset = struct.unpack_from(">QQQ", mish, 8)
            self.partitions.append(entry.get("Name") or entry.get("CFName") or "")
            table = Table(self.partitions[-1], first, _count, [], _stored(mish, 0x40))
            self.tables.append(table)
            for n in range(count):
                kind, _comment, sector, sectors, offset, length = struct.unpack_from(">IIQQQQ", mish, 0xCC + 40 * n)
                if kind in (COMMENT, END) or not sectors:
                    continue
                table.chunks.append(Chunk(first + sector, sectors, kind, data_fork + data_offset + offset, length))
            chunks += table.chunks
        self._fork_starts = [piece[0] for piece in self._fork]
        if not chunks:
            raise UdifError("no blkx chunk table")
        chunks.sort(key=lambda c: c.sector)
        self.chunks = chunks
        self._starts = [c.sector for c in chunks]
        # Chunks that overlap (tables hdiutil does not write; an image made by hand can): the chunk that starts
        # later is read from where it starts, at every position, so what a sector reads as does not depend on where
        # a read began; and a scan is told all of such an image may hold data (data_ranges), never less.
        self.overlapping = any(a.sector + a.sectors > b.sector for a, b in zip(chunks, chunks[1:]))
        self.size = max(self.sector_count, chunks[-1].sector + chunks[-1].sectors) * SECTOR
        self.kinds = sorted({NAMES.get(c.kind, hex(c.kind)) for c in chunks})
        self._cache: OrderedDict[int, bytes] = OrderedDict()
        self._cache_max = cache_chunks
        self._lock = threading.Lock()
        self.pos = 0
        # what RemoteDisk-style callers look for
        self.cache_path = getattr(fh, "cache_path", None)
        self.allocated = None

    @property
    def stats(self):
        return getattr(self.fh, "stats", None)

    def describe(self) -> str:
        return f"Apple disk image (UDIF; {', '.join(self.kinds)} chunks)"

    # -- reading ------------------------------------------------------------------------------------

    def _in_file(self, offset: int, length: int) -> list[tuple[int, int]]:
        """Where `length` bytes of the data fork from `offset` are in the file(s): one range, or one per segment."""
        out = []
        while length > 0:
            i = bisect_right(self._fork_starts, offset) - 1
            if i < 0:
                break
            start, at, size = self._fork[i]
            take = min(length, start + size - offset)
            if take <= 0:
                break
            out.append((at + offset - start, take))
            offset, length = offset + take, length - take
        return out

    def _chunk_at(self, sector: int) -> int | None:
        i = bisect_right(self._starts, sector) - 1
        if i >= 0 and sector < self.chunks[i].sector + self.chunks[i].sectors:
            return i
        return None

    def _chunk_data(self, i: int) -> bytes:
        """A stored or compressed chunk's bytes (zero and ignored chunks are served without being built), kept."""
        with self._lock:
            data = self._cache.get(i)
            if data is not None:
                self._cache.move_to_end(i)
                neverread.again(self, i)
                return data
        with neverread.making(self, i):
            data = self.chunk_bytes(self.chunks[i])
        with self._lock:
            self._cache[i] = data
            while len(self._cache) > self._cache_max:
                self._cache.popitem(last=False)
        return data

    def chunk_bytes(self, c: Chunk) -> bytes:
        """The same of any chunk, not kept."""
        size = c.sectors * SECTOR
        if size > MAX_CHUNK or c.length > MAX_CHUNK + (1 << 20):   # stored as well as compressed: both are built whole
            raise UdifReadError(f"a {NAMES.get(c.kind, hex(c.kind))} chunk of {size} bytes ({c.length} stored) is larger "
                            f"than any hdiutil writes; refused (at most {MAX_CHUNK >> 20} MiB)")
        raw = b""
        for start, length in self._in_file(c.offset, c.length):   # a chunk may span two segments
            self.fh.seek(start)
            raw += self.fh.read(length)
        if len(raw) < c.length:
            raise UdifReadError(f"short read of a chunk at {c.offset}")
        try:
            data = raw if c.kind == RAW else _decompress(c.kind, raw, size)
        except UdifError as exc:
            raise UdifReadError(str(exc)) from None
        if len(data) < size:   # zero-filled before the zlib truncation audit: other bytes for a damaged chunk
            raise UdifReadError(f"a {NAMES.get(c.kind, hex(c.kind))} chunk at {c.offset} gives {len(data)} bytes, not "
                            f"the {size} its sectors need")
        return data[:size]

    def prefetch_ranges(self, ranges, progress=None) -> int:
        """Fetch the compressed chunks behind disk ranges in one batch (the underlying disk's prefetch)."""
        wanted = set()
        for offset, length in ranges:
            sector, last = offset // SECTOR, (offset + max(length, 1) - 1) // SECTOR
            i = self._chunk_at(sector)
            while i is not None and i < len(self.chunks) and self.chunks[i].sector <= last:
                wanted.add(i)
                i += 1
        raw = [piece for i in sorted(wanted) if self.chunks[i].kind not in (ZERO, IGNORE)
               for piece in self._in_file(self.chunks[i].offset, self.chunks[i].length)]
        return self.fh.prefetch_ranges(raw, progress) if raw and hasattr(self.fh, "prefetch_ranges") else 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        pos = offset if whence == io.SEEK_SET else self.pos + offset if whence == io.SEEK_CUR else self.size + offset
        if pos < 0:   # as a real file does
            raise OSError(errno.EINVAL, f"negative seek position {pos}")
        self.pos = pos
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), max(0, self.size - self.pos))
        done = 0
        while done < want:
            position = self.pos + done
            sector = position // SECTOR
            i = self._chunk_at(sector)
            if i is None:  # a gap in the tables: zeros up to the next chunk
                nxt = bisect_right(self._starts, sector)
                end = self.chunks[nxt].sector * SECTOR if nxt < len(self.chunks) else self.size
                n = min(want - done, end - position)
                buffer[done:done + n] = bytes(n)
                done += n
                continue
            c = self.chunks[i]
            inside = position - c.sector * SECTOR
            # up to where the next chunk starts, when that is inside this one (overlapping tables)
            ends = min(c.sectors, self._starts[i + 1] - c.sector if i + 1 < len(self._starts) else c.sectors) * SECTOR
            if c.kind in (ZERO, IGNORE):   # any length: hdiutil writes free space as one such chunk
                n = min(want - done, ends - inside)
                buffer[done:done + n] = bytes(n)
                done += n
                continue
            data = self._chunk_data(i)
            n = min(want - done, min(len(data), ends) - inside)
            buffer[done:done + n] = data[inside:inside + n]
            done += n
        self.pos += done
        return done

    def data_ranges(self, offset: int, length: int) -> list[tuple[int, int]]:
        """What of [offset, offset + length) may hold data (sparse.data_ranges), from the chunk tables: stored and
        compressed chunks. A zero or ignored chunk (hdiutil writes a volume's free space as one) and a gap between
        the tables read as zeros."""
        from .sparse import joined

        if self.overlapping:                    # tables that overlap: all of it may hold data (a review, 2026-12-03:
            return [(offset, length)]           # a zero chunk laid over a stored one must not hide the stored one)
        out: list[tuple[int, int]] = []
        end = min(offset + length, self.size)
        position = max(0, offset)
        while position < end:
            sector = position // SECTOR
            i = self._chunk_at(sector)
            if i is None:                       # a gap in the tables: zeros up to the next chunk
                nxt = bisect_right(self._starts, sector)
                position = min(end, self.chunks[nxt].sector * SECTOR if nxt < len(self.chunks) else self.size)
                continue
            c = self.chunks[i]
            stop = min(end, (c.sector + c.sectors) * SECTOR)
            if c.kind not in (ZERO, IGNORE):
                joined(out, position, stop - position)
            position = max(stop, position + 1)
        if offset + length > self.size:         # past the disk's end: a read there comes up short, and says so
            joined(out, max(offset, self.size), offset + length - max(offset, self.size))
        return out

    def close(self):
        try:
            self.fh.close()
        finally:
            super().close()
