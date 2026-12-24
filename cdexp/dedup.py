"""Windows Data Deduplication: the contents of a deduplicated NTFS file, rebuilt from the volume's chunk store.

Data Deduplication (Windows Server 2012 and later) cuts a file into chunks of about 32-128 KiB, keeps each distinct
chunk once in the chunk store under `System Volume Information\\Dedup\\ChunkStore\\{GUID}.ddp`, and replaces the
file's data with a reparse point (tag 0x80000013) and sparse, unallocated clusters. Reading such a file means
following the reparse data to a stream map and the stream map to the chunks:

- The reparse data names the chunk store, a stream (its ID and sequence number) and where its stream map is.
  Format 0x0201 (Windows Server 2012 R2) is a fixed layout; 0x0102 (2016) is a table of typed entries; 0x0103
  (2019 and later) nests records "FeRp", "RbRp" and "DdRp", each with a CRC-32 of its contents. All end in a
  CRC-32 of the whole.
- `Stream\\{ID}.{GENERATION}.ccc` holds the stream maps: a "Ckhr" header, then "Smap" and one 64-byte entry per
  chunk (its container, offset, the end of the chunk in the file, its stored size and digest). A redirection
  table ("Rrtl", at 0x3000) gives the current offset of a stream map that has moved. A large file has several
  streams (2016) or a stream map in several segments, each pointing back at the one before (2012 R2).
- `Data\\{ID}.{GENERATION}.ccc` holds the chunks: a "Ckhr" header, then the chunk, compressed (LZNT1, XPRESS,
  XPRESS Huffman) unless compressing did not shrink it.
- A file written to after it was optimized is "partly recalled": the 4 KiB units (512 bytes on 2012 R2) written
  since are in the file's own clusters, and a bitmap says which they are, in the reparse data (2019 and later, up to
  128 MiB) or, with one more level, in pages of `COW\\{STREAM}\\{SEQUENCE}.00.RB` (2012 R2, 2016; 2019 past 128 MiB).
  The chunk store still holds those units as they were before the write: open_file(..., before_recall=True) reads
  the file from the chunk store alone.

Everything is checked: each header's CRC-64 (the CRC-64/NVME polynomial from zero), each record's CRC-32, that the
stream map and every chunk are the ones the entry before names, and each chunk's digest, which is the first 32
bytes of its SHA-512. A file that cannot be rebuilt exactly raises DedupError; its contents are never guessed.

Layouts: Jean-Pierre André's ntfs-3g deduplication plugin (dedup.c, GPLv2+, 2016-2018) and Stefano Moioli's
ManagedDedup parser (MPL-2.0, 2026), both used as references only; github.com/smx-smx/ntfs-3g-dedup-plugin. The
SHA-512 digests, the recall bitmaps and the COW bitmap file were found on our test volumes. Checked against
volumes made by Windows Server 2012 R2, 2016, 2019, 2022 and 2025 (tests/fixtures/dedup-*.vhd.xz).
"""

from __future__ import annotations

import bisect
import io
import re
import struct
import uuid
import zlib
from collections import OrderedDict
from dataclasses import dataclass, field

from . import bulkhash
from .files import ContentsUnavailable
from .unread import unanswered

TAG = 0x80000013
STORE = "System Volume Information/Dedup/ChunkStore"
_ENTRY = struct.Struct("<IIIIIIII16sQQ")    # a stream reference: 64 bytes
_SMAP_ENTRY = struct.Struct("<IIIIQ32sII")  # a stream map entry: 64 bytes
_UNIT_SHIFT = 12                            # recall bitmaps: one bit per 4 KiB (0x0201: per 512 bytes)
_UNIT_SHIFT_0201 = 9
_BITMAP = 4096                              # a bitmap page: 4,092 bytes of bits and a CRC-32
_PAGE_UNITS = (_BITMAP - 4) * 8             # units per bitmap page
_CHUNK_CACHE = 8
_CHUNK_MAX = 1 << 20                        # a chunk's size, stored or not (Windows' are 32-128 KiB)
_DELETE_LOG_MAX = 16 << 20                  # 40 bytes per deleted stream
_SMAP_MAX = 64 << 20                        # a stream map: 64 bytes per chunk, so about a 64 TiB file at 64 KiB
_SEGMENTS_MAX = 4096                        # stream map segments per stream (16,384 chunks each seen)
REPARSE_MAX = 16 * 1024                     # MAXIMUM_REPARSE_DATA_BUFFER_SIZE
_MALFORMED = (struct.error, ValueError, IndexError, KeyError, OverflowError)


class DedupError(ContentsUnavailable):
    """The deduplicated file cannot be rebuilt exactly (when it is opened, or as a chunk is read)."""


def _crc64(data: bytes) -> int:
    from .refs.minstore import _CRC64

    crc = 0
    for b in data:
        crc = _CRC64[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFFFFFFFFFF


@dataclass
class StreamRef:
    sequence: int
    stream_id: int
    offset: int          # of the stream map's "Ckhr" in the stream file, when the file was optimized
    smap_size: int
    digest: bytes        # 16 bytes, also in the stream map's "Ckhr"
    end: int
    begin: int
    container: str | None = None   # the stream container's file name; None: the newest generation of stream_id
    segments: int = 1    # a large stream map is a chain of segments (sequence, sequence + 1, ...); smap_size is the
                         # last one's size


@dataclass
class Reparse:
    format: int
    store: str                     # the chunk store's GUID, as in its folder name
    refs: list[StreamRef]
    recall_shift: int = _UNIT_SHIFT
    recall_pages: int = 0          # 0: the bitmap holds the units; otherwise its bits name pages of COW\...RB
    recall_bitmap: bytes | None = None   # the bitmap in the reparse data (one 4 KiB page), if the file was recalled
    recall_shift_seen: tuple[int, ...] = (_UNIT_SHIFT,)   # the unit sizes seen with this format

    @property
    def partly_recalled(self) -> bool:
        """Whether the recall bitmap marks anything (not checked: _recalled() checks it when the file is read)."""
        return self.recall_bitmap is not None and any(self.recall_bitmap[:-4])


def _guid(raw: bytes) -> str:
    return "{" + str(uuid.UUID(bytes_le=raw)).upper() + "}"


def _stream_ref(raw: bytes) -> StreamRef:
    sequence, stream_id, offset, _u, segments, _cap, smap_size, _item, digest, end, begin = _ENTRY.unpack_from(raw)
    return StreamRef(sequence, stream_id, offset, smap_size, digest, end, begin, segments=segments)


def _table_0102(body: bytes) -> Reparse:
    """Format 0x0102: (format, length, count), then `count` entries of (type, size, offset from the format)."""
    if len(body) < 8:
        raise DedupError("reparse data too short")
    count = struct.unpack_from("<I", body, 4)[0]
    if 8 + 8 * count > len(body):
        raise DedupError("reparse data: entry table past its end")
    guid, refs, bitmap, small = None, [], None, []
    for i in range(count):
        kind, size, offset = struct.unpack_from("<IHH", body, 8 + 8 * i)
        if kind == 0 and size == 0:
            continue
        if offset + size > len(body):
            raise DedupError("reparse data: entry past its end")
        value = body[offset:offset + size]
        if kind == 9 and size == 16:
            guid = value
        elif kind == 8 and size == _BITMAP and zlib.crc32(value[:-4]) == struct.unpack_from("<I", value, size - 4)[0]:
            bitmap = value   # the recall bitmap; 4,096 bytes of stream references would fail this CRC-32
        elif kind == 8 and size and size % _ENTRY.size == 0:
            # One stream reference, or several for a large file (2016 split a 3 GiB file into three of 1 GiB).
            refs.extend(_stream_ref(value[i:i + _ENTRY.size]) for i in range(0, size, _ENTRY.size))
        elif kind == 3 and size == 4:
            small.append(struct.unpack_from("<I", value)[0])
    if guid is None or not refs:
        raise DedupError("reparse data without a chunk store or a stream")
    shift, pages = (small + [_UNIT_SHIFT, 0])[:2]
    return Reparse(0x0102, _guid(guid), refs, shift, pages, bitmap)


_HEAD_0201 = struct.Struct("<HHIQII16sII8s")   # format, length, 0; size; recall (?, pages); store; ?, ?; time
_ENTRY_0201 = struct.Struct("<IIIIIIII32s")      # a stream reference: as 0x0102's, with a 32-byte digest instead
                                                 # of the digest, end and begin


def _fixed_0201(body: bytes) -> Reparse:
    """Format 0x0201 (Windows Server 2012 R2): a fixed header, one stream reference, and, if the file was written to
    after it was optimized, a 4 KiB first-level recall bitmap. The file's data is one stream from 0 to its size. The
    digest is the one at 0x38 in the stream map's header (32 bytes there too). The recall bitmap counts 512-byte
    units: a 4 KiB write at 3 MiB marked bits 6144-6151 on our test volume."""
    if len(body) not in (_HEAD_0201.size + _ENTRY_0201.size, _HEAD_0201.size + _ENTRY_0201.size + _BITMAP):
        raise DedupError(f"reparse data format 0x0201: {len(body)} bytes, a layout not seen yet")
    _fmt, length, _zero, size, _recall, pages, guid, _a, _b, _time = _HEAD_0201.unpack_from(body)
    if length != len(body) + 4:
        raise DedupError("reparse data: length field does not match")
    bitmap = body[-_BITMAP:] if len(body) > _HEAD_0201.size + _ENTRY_0201.size else None
    # Seen: no bitmap and both recall fields zero, or a bitmap naming `pages` pages of the COW file (1 and 2 seen).
    if (bitmap is None) != (pages == 0):
        raise DedupError(f"reparse data format 0x0201: {pages} recall bitmap pages "
                         f"{'without' if bitmap is None else 'with'} a bitmap, a layout not seen yet")
    sequence, stream_id, offset, _u, segments, _cap, smap_size, _item, digest = _ENTRY_0201.unpack_from(body,
                                                                                                 _HEAD_0201.size)
    ref = StreamRef(sequence, stream_id, offset, smap_size, digest[:16], size, 0, segments=segments)
    return Reparse(0x0201, _guid(guid), [ref], _UNIT_SHIFT_0201, pages, bitmap, (_UNIT_SHIFT_0201,))


def _record(blob: bytes, magic: bytes) -> list[tuple[int, bytes]]:
    """A 0x0103 record: magic, CRC-32 of the rest; size, entry count; entries of (type, size, offset)."""
    if len(blob) < 16 or blob[:4] != magic:
        raise DedupError(f"reparse data: no {magic.decode()} record")
    if zlib.crc32(blob[8:]) != struct.unpack_from("<I", blob, 4)[0]:
        raise DedupError(f"reparse data: {magic.decode()} record fails its CRC-32")
    count = struct.unpack_from("<H", blob, 14)[0]
    out = []
    for i in range(count):
        if 16 + 8 * i + 8 > len(blob):
            raise DedupError("reparse data: entry table past its end")
        kind, size, offset = struct.unpack_from("<HHI", blob, 16 + 8 * i)
        if kind == 0 and size == 0:
            break
        if offset + size > len(blob):
            raise DedupError("reparse data: entry past its end")
        out.append((kind, blob[offset:offset + size]))
    return out


def _records_0103(body: bytes) -> Reparse:
    file = _record(body, b"FeRp")
    if len(file) < 9 or file[2][0] != 12 or file[7][1][:4] != b"RbRp" or file[8][1][:4] != b"DdRp":
        raise DedupError("reparse data: unexpected FeRp record")
    recall = _record(file[7][1], b"RbRp")
    dedup = _record(file[8][1], b"DdRp")
    if len(dedup) < 3 or not dedup[2][1] or len(dedup[2][1]) % _ENTRY.size or len(recall) < 3:
        raise DedupError("reparse data: unexpected RbRp or DdRp record")
    if len(file[2][1]) != 16 or any(len(recall[i][1]) != 4 for i in (1, 2)):
        raise DedupError("reparse data: unexpected FeRp or RbRp entry")
    shift, pages = (struct.unpack_from("<I", recall[i][1])[0] for i in (1, 2))
    if pages > 1:   # seen: 0, the bitmap holds the units; 1, its bits name pages of the COW file (2019)
        raise DedupError(f"reparse data format 0x0103 with recall value {pages}: not seen yet")
    bitmap = next((value for kind, value in recall[5:] if kind == 13 and len(value) == _BITMAP), None)
    refs = [_stream_ref(dedup[2][1][i:i + _ENTRY.size]) for i in range(0, len(dedup[2][1]), _ENTRY.size)]
    return Reparse(0x0103, _guid(file[2][1]), refs, shift, pages, bitmap)


def parse_reparse(value: bytes) -> Reparse:
    """The reparse point of a deduplicated file (tag, length, reserved, then the data)."""
    try:
        return _parse_reparse(value)
    except _MALFORMED as exc:
        raise DedupError(f"reparse data malformed ({type(exc).__name__})") from None


def _parse_reparse(value: bytes) -> Reparse:
    if len(value) < 16 or len(value) > REPARSE_MAX:
        raise DedupError("reparse data too short")
    tag, length = struct.unpack_from("<IH", value)
    if tag != TAG or 8 + length > len(value) or length < 8:
        raise DedupError("not a deduplication reparse point")
    data = value[8:8 + length]
    if zlib.crc32(data[:-4]) != struct.unpack_from("<I", data, length - 4)[0]:
        raise DedupError("reparse data fails its CRC-32")
    fmt = struct.unpack_from("<H", data)[0]
    if fmt == 0x0102:
        parsed = _table_0102(data[:-4])
    elif fmt == 0x0103:
        parsed = _records_0103(data[4:-4])
    elif fmt == 0x0201:
        parsed = _fixed_0201(data[:-4])
    else:
        raise DedupError(f"reparse data format {fmt:#06x}: not supported (no sample of it to check against)")
    if parsed.recall_shift not in parsed.recall_shift_seen:
        raise DedupError(f"recall unit 2^{parsed.recall_shift}: not supported (not seen with format {fmt:#06x})")
    return parsed


@dataclass
class _Chunk:
    container: tuple[int, int]
    offset: int
    end: int             # in the file, after this chunk
    size: int            # as stored
    sequence: int
    digest: bytes


@dataclass
class StoredStream:
    """A stream map found in a stream container: one file's contents, as they were when it was optimized."""
    container: str       # the stream container's file name, {ID}.{GENERATION}.ccc
    stream_id: int
    sequence: int
    offset: int          # of its "Ckhr" header
    smap_size: int
    digest: bytes        # 16 bytes; a file's reparse point names its stream by this and the sequence number
    size: int            # the file's size: where its last chunk ends
    chunks: int
    segments: int = 1    # a large stream map is a chain of segments; smap_size is then the last one's size


@dataclass
class ChunkStore:
    """One chunk store of a volume: its stream and data containers, opened as they are needed."""
    fs: object
    guid: str
    _files: dict = field(default_factory=dict)
    _redirects: dict = field(default_factory=dict)   # stream container -> {sequence: offset}, read once
    _chunks: OrderedDict = field(default_factory=OrderedDict)

    @property
    def path(self) -> str:
        return f"{STORE}/{self.guid}.ddp"

    def _open(self, path: str):
        if path not in self._files:
            try:
                self._files[path] = self.fs.mft.get(path).open()
            except Exception as exc:
                raise DedupError(f"chunk store file {path.split('/', 4)[-1]} not readable: {exc}") from None
        return self._files[path]

    def _read(self, path: str, offset: int, size: int) -> bytes:
        fh = self._open(path)
        fh.seek(offset)
        data = fh.read(size)
        if len(data) != size:
            raise DedupError(f"chunk store file {path.split('/', 4)[-1]} ends at {offset + len(data)}")
        return data

    def _container(self, folder: str, prefix: str) -> str:
        try:
            names = list(self.fs.mft.get(f"{self.path}/{folder}").listdir().keys())
        except Exception:
            raise DedupError(f"chunk store {self.guid} not found on this volume") from None
        found = sorted(n for n in names if n.lower().startswith(prefix) and n.lower().endswith(".ccc")
                       and n.count(".") == 2)
        if not found:
            raise DedupError(f"chunk store container {folder}\\{prefix}*.ccc not found")
        return f"{self.path}/{folder}/{found[-1]}"  # the newest generation

    def _header(self, path: str, offset: int, kind: int, sequence: int, size: int | None) -> int:
        """Check a "Ckhr" header; returns its length. `size` None: any stream map size (the header's own)."""
        head = self._read(path, offset, 0x30)
        length = 0x30 + struct.unpack_from("<H", head, 0x12)[0]
        if length > 0x200:
            raise DedupError("chunk header too long")
        head = self._read(path, offset, length)
        magic, _version, seq, data_size, chunk_type = struct.unpack_from("<4sIIIH", head)
        if size is None and 8 <= data_size <= _SMAP_MAX and (data_size - 8) % _SMAP_ENTRY.size == 0:
            size = data_size
        if magic != b"Ckhr" or chunk_type != kind or seq != sequence or data_size != size:
            raise DedupError(f"no chunk {sequence} at {offset:#x} in {path.split('/')[-1]}")
        if _crc64(head[:-8]) != struct.unpack_from("<Q", head, length - 8)[0]:
            raise DedupError(f"chunk {sequence} header in {path.split('/')[-1]} fails its CRC-64")
        return length

    def _redirected(self, path: str, sequence: int) -> int | None:
        """The offset the redirection table gives for a stream map that has moved (the table read once)."""
        if path not in self._redirects:
            table: dict[int, int] = {}
            head = self._read(path, 0x3000, 0x20)
            count, item = struct.unpack_from("<II", head, 8)
            if head[:4] == b"Rrtl" and _crc64(head[:0x18]) == struct.unpack_from("<Q", head, 0x18)[0] and \
                    item == 8 and count <= 1 << 20:
                raw = self._read(path, 0x3020, 8 * count)
                for i in range(count):
                    seq, offset = struct.unpack_from("<II", raw, 8 * i)
                    table.setdefault(seq, offset)
            self._redirects[path] = table
        return self._redirects[path].get(sequence)

    def _segment(self, path: str, offset: int | None, sequence: int, size: int | None,
                 back: tuple[int, int, int] | None, digest: bytes, after: int) -> tuple[int, int, int]:
        """One segment of a stream map: (offset, header length, size). The first segment is where the reference
        says; a later one starts at the next 4 KiB boundary after the segment before (as Windows wrote them), or
        right after it; either may have been moved (the redirection table). A later one must point back at the
        one before: its header holds the previous segment's sequence number, stream ID and offset at 0x28, where a
        first segment has zeros. At most three places are tried."""
        candidates = [offset] if offset is not None else list(dict.fromkeys([(after + 0xFFF) & ~0xFFF, after]))
        redirected = self._redirected(path, sequence)
        if redirected is not None and redirected not in candidates:
            candidates.append(redirected)
        another = False
        for at in candidates:
            try:
                length = self._header(path, at, 2, sequence, size)
            except DedupError:
                continue
            head = self._read(path, at, length)
            if struct.unpack_from("<III", head, 0x28) != (back or (0, 0, 0)) or head[0x38:0x48] != digest:
                another = True
                continue
            return at, length, struct.unpack_from("<I", head, 12)[0]
        if another:
            raise DedupError(f"stream map {sequence} is not the one the file names")
        if offset is not None:
            raise DedupError(f"no chunk {sequence} at {offset:#x} in {path.split('/')[-1]}")
        raise DedupError(f"stream map segment {sequence} not found after {after:#x} in {path.split('/')[-1]}")

    def stream_map(self, ref: StreamRef) -> list[_Chunk]:
        path = (f"{self.path}/Stream/{ref.container}" if ref.container
                else self._container("Stream", f"{ref.stream_id:08x}."))
        if not 1 <= ref.segments <= _SEGMENTS_MAX:
            raise DedupError(f"stream map {ref.sequence}: {ref.segments} segments")
        chunks, previous, total = [], ref.begin, 0
        offset, back, after = ref.offset, None, 0
        for k in range(ref.segments):
            sequence, last = ref.sequence + k, k == ref.segments - 1
            offset, length, size = self._segment(path, offset, sequence, ref.smap_size if last else None, back,
                                                 ref.digest, after)
            total += size
            if total > _SMAP_MAX:   # the whole chain, not each segment: a crafted chain could name thousands
                raise DedupError(f"stream map {ref.sequence}: over {_SMAP_MAX} bytes in its segments")
            smap = self._read(path, offset + length, size)
            if smap[:4] != b"Smap":
                raise DedupError(f"stream map {sequence}: no Smap")
            for i in range((size - 8) // _SMAP_ENTRY.size):
                seq, cid, data_offset, generation, end, digest, stored, _u = _SMAP_ENTRY.unpack_from(smap, 8 + 64 * i)
                if end <= previous or end > ref.end or stored > end - previous or end - previous > _CHUNK_MAX:
                    raise DedupError(f"stream map {sequence}: entry {i} out of order")
                chunks.append(_Chunk((cid, generation), data_offset, end, stored, seq, digest))
                previous = end
            back, after = (sequence, ref.stream_id, offset), offset + length + size
            offset = None
        if previous != ref.end:
            raise DedupError(f"stream map {ref.sequence} ends at {previous}, not {ref.end}")
        return chunks


    def stored_streams(self) -> list[StoredStream]:
        """Every stream map in the store's stream containers, whether a file still names it or not. Deleting or
        rewriting a deduplicated file leaves its stream map (and its chunks) in the store until garbage collection
        runs. Found by their "Ckhr" headers (type 2, CRC-64 checked) and read whole; the chunks are not read."""
        try:
            names = sorted(self.fs.mft.get(f"{self.path}/Stream").listdir().keys())
        except Exception:
            raise DedupError(f"chunk store {self.guid} not found on this volume") from None
        found = []
        for name in names:
            match = _CONTAINER.fullmatch(name)
            if not match:
                continue
            stream_id, generation = int(match[1], 16), int(match[2], 16)
            name = f"{stream_id:08x}.{generation:08x}.ccc"   # rebuilt from the numbers: nothing else from the name
            path = f"{self.path}/Stream/{name}"
            segments = {}   # (sequence, offset) -> (size, digest, back pointer, end, chunks)
            for offset in self._magic_offsets(path, b"Ckhr"):
                try:
                    head = self._read(path, offset, 0x30)
                    sequence, smap_size, kind = struct.unpack_from("<IIH", head, 8)
                    if kind != 2 or not 8 <= smap_size <= _SMAP_MAX:
                        continue
                    length = self._header(path, offset, 2, sequence, smap_size)
                    head = self._read(path, offset, length)
                    smap = self._read(path, offset + length, smap_size)
                except (DedupError, struct.error):
                    continue
                if smap[:4] != b"Smap" or (smap_size - 8) % _SMAP_ENTRY.size:
                    continue
                count = (smap_size - 8) // _SMAP_ENTRY.size
                end = _SMAP_ENTRY.unpack_from(smap, 8 + 64 * (count - 1))[4] if count else 0
                segments[(sequence, offset)] = (smap_size, head[0x38:0x48], struct.unpack_from("<III", head, 0x28),
                                                end, count)
            # A stream is a first segment (no back pointer) and the segments that follow it, each pointing back at
            # the one before; a segment nothing leads to is listed on its own (it cannot be rebuilt).
            following = {(back[0], back[2]): key for key, (*_, back, _end, _count) in segments.items()
                         if back != (0, 0, 0) and back[1] == stream_id}
            reached = set()
            for key, (smap_size, digest, back, end, count) in sorted(segments.items()):
                if back != (0, 0, 0):
                    continue
                chain = [key]
                total = smap_size
                while following.get(chain[-1]) is not None and len(chain) < _SEGMENTS_MAX:
                    nxt = following[chain[-1]]
                    total += segments[nxt][0]
                    if segments[nxt][1] != digest or nxt[0] != chain[-1][0] + 1 or total > _SMAP_MAX:
                        break
                    chain.append(nxt)
                reached.update(chain)
                last = segments[chain[-1]]
                found.append(StoredStream(name, stream_id, key[0], key[1], last[0], digest, last[3],
                                          sum(segments[k][4] for k in chain), len(chain)))
            for key, (smap_size, digest, back, end, count) in sorted(segments.items()):
                if key not in reached and back != (0, 0, 0):
                    found.append(StoredStream(name, stream_id, key[0], key[1], smap_size, digest, end, count))
        return found

    def deleted_streams(self) -> set[tuple[int, int, bytes]]:
        """The streams Windows logged as deleted, (stream ID, sequence number, digest), from the delete logs in the
        stream folder ({ID}.{N}.delete.log): garbage collection removes them, and their chunks no other stream uses,
        on its next run. A log is "Dlog", a version, the stream ID and a CRC-32 of those 12 bytes, then 40-byte
        entries: sequence number, digest, 16 bytes of zeros, a CRC-32 of the 36 bytes before. Entries that fail
        their CRC-32 are left out."""
        try:
            names = list(self.fs.mft.get(f"{self.path}/Stream").listdir().keys())
        except Exception as exc:
            if unanswered(exc):
                raise
            return set()
        deleted = set()
        for name in names:
            if not name.lower().endswith(".delete.log"):
                continue
            try:
                fh = self._open(f"{self.path}/Stream/{name}")
                fh.seek(0)
                data = fh.read(_DELETE_LOG_MAX + 1)
            except DedupError as exc:
                if unanswered(exc):
                    raise
                continue
            if len(data) < 16 or len(data) > _DELETE_LOG_MAX or data[:4] != b"Dlog" \
                    or zlib.crc32(data[:12]) != struct.unpack_from("<I", data, 12)[0]:
                continue
            stream_id = struct.unpack_from("<I", data, 8)[0]
            for offset in range(16, len(data) - 39, 40):
                entry = data[offset:offset + 40]
                if zlib.crc32(entry[:36]) == struct.unpack_from("<I", entry, 36)[0]:
                    deleted.add((stream_id, struct.unpack_from("<I", entry)[0], entry[4:20]))
        return deleted

    def _magic_offsets(self, path: str, magic: bytes):
        """Offsets of `magic` in a chunk store file, read 4 MiB at a time."""
        fh = self._open(path)
        fh.seek(0)
        base, tail = 0, b""
        while True:
            block = fh.read(4 << 20)
            if not block:
                return
            data = tail + block
            start = base - len(tail)
            pos = data.find(magic)
            while pos >= 0:
                yield start + pos
                pos = data.find(magic, pos + 1)
            tail = data[-(len(magic) - 1):]
            base += len(block)

    def open_stream(self, stored: StoredStream) -> DedupFile:
        """The contents a stream map describes, rebuilt from its chunks: a file as it was when it was optimized."""
        ref = StreamRef(stored.sequence, stored.stream_id, stored.offset, stored.smap_size, stored.digest,
                        stored.size, 0, stored.container, stored.segments)
        try:
            return DedupFile(self, Reparse(0, self.guid, [ref]), stored.size, None)
        except _MALFORMED as exc:
            raise DedupError(f"chunk store malformed ({type(exc).__name__})") from None

    def chunk(self, chunk: _Chunk, plain_size: int) -> bytes:
        key = (chunk.container, chunk.offset)
        if key in self._chunks:
            self._chunks.move_to_end(key)
            return self._chunks[key]
        path = f"{self.path}/Data/{chunk.container[0]:08x}.{chunk.container[1]:08x}.ccc"
        length = self._header(path, chunk.offset, 1, chunk.sequence, chunk.size)
        method = struct.unpack_from("<I", self._read(path, chunk.offset + 0x20, 4))[0]
        if self._read(path, chunk.offset + 0x28, 32) != chunk.digest:
            raise DedupError(f"chunk {chunk.sequence} is not the one the stream map names")
        stored = self._read(path, chunk.offset + length, chunk.size)
        if chunk.size == plain_size:
            data = stored
        else:
            data = _decompress(method, stored, plain_size)
        if bulkhash.sha512(data).digest()[:32] != chunk.digest:
            raise DedupError(f"chunk {chunk.sequence} fails its SHA-512 digest")
        self._chunks[key] = data
        while len(self._chunks) > _CHUNK_CACHE:
            self._chunks.popitem(last=False)
        return data

    def recall_slot(self, ref: StreamRef, slot: int, format: int = 0x0102) -> bytes:
        """A page of a recall bitmap kept in the chunk store (Windows Server 2012 R2 and later):
        COW\\{STREAM}\\{SEQUENCE}.00.RB of the file's first stream is two copies of a "RkBm" header (slots 0 and 1:
        the stream and the sequence number, in the other order with format 0x0103), then two slots per bitmap page
        (page p in slots 2 + 2p and 3 + 2p); the reparse data's bitmap names the current one. Its CRC-32 is checked
        by _page()."""
        path = f"{self.path}/COW/{ref.stream_id:08x}/{ref.sequence:08x}.00.RB"
        head = self._read(path, 0, 16)
        names = (ref.sequence, ref.stream_id) if format == 0x0103 else (ref.stream_id, ref.sequence)
        if head[:4] != b"RkBm" or struct.unpack_from("<II", head, 8) != names:
            raise DedupError("recall bitmap file does not belong to this file")
        data = self._read(path, slot * _BITMAP, _BITMAP)
        if len(data) != _BITMAP:
            raise DedupError(f"recall bitmap slot {slot} is past the end of its file")
        return data


def _decompress(method: int, data: bytes, size: int) -> bytes:
    from . import xpress

    try:
        if method == 2:
            out = xpress.decompress_plain(data, size)
        elif method == 3:
            out = xpress.decompress(data, size)
        elif method == 1:
            out = _lznt1(data, size)
        else:
            raise DedupError(f"chunk compression method {method}: not known")
    except _MALFORMED as exc:
        raise DedupError(f"chunk does not decompress: {exc}") from None
    if len(out) != size:
        raise DedupError(f"chunk decompresses to {len(out)} bytes, not {size}")
    return out


def _lznt1(data: bytes, size: int) -> bytes:
    """LZNT1, one 4 KiB block at a time (dissect's decoder has no output limit): stops past `size` bytes."""
    from dissect.util.compression import lznt1

    out, pos = bytearray(), 0
    while pos + 2 <= len(data) and len(out) <= size:
        header = struct.unpack_from("<H", data, pos)[0]
        if header == 0:
            break
        block = data[pos:pos + 2 + (header & 0xFFF) + 1]
        out += lznt1.decompress(block)[:4096]
        pos += len(block)
    return bytes(out)


def _page(page: bytes) -> int:
    """A recall bitmap page's bits, as an integer (bit u is unit u of the page); its CRC-32 is checked."""
    if zlib.crc32(page[:-4]) != struct.unpack_from("<I", page, len(page) - 4)[0]:
        raise DedupError("recall bitmap fails its CRC-32")
    return int.from_bytes(page[:-4], "little")


def _runs(bits: int):
    """(first bit, length) of each run of set bits, lowest first."""
    while bits:
        start = (bits & -bits).bit_length() - 1
        rest = bits >> start
        length = (rest ^ (rest + 1)).bit_length() - 1
        yield start, length
        bits &= ~(((1 << length) - 1) << start)


class DedupFile(io.RawIOBase):
    """A deduplicated file's contents: chunks from the store, and recalled units from the file itself."""

    def __init__(self, store: ChunkStore, reparse: Reparse, size: int, local, before_recall: bool = False):
        self.store, self.size, self.local, self._pos = store, size, local, 0
        self.shift = reparse.recall_shift
        self.chunks: list[_Chunk] = []
        starts = []
        for ref in sorted(reparse.refs, key=lambda r: r.begin):
            if ref.begin != (self.chunks[-1].end if self.chunks else 0):
                raise DedupError(f"a gap in the file's streams at {ref.begin}")
            for chunk in store.stream_map(ref):
                starts.append(self.chunks[-1].end if self.chunks else 0)
                self.chunks.append(chunk)
        if (self.chunks[-1].end if self.chunks else 0) != size:
            raise DedupError(f"the streams cover {self.chunks[-1].end if self.chunks else 0} bytes, the file {size}")
        self._starts = starts
        self._ends = [c.end for c in self.chunks]
        # The recalled units, kept as the bitmap's pages ({page: its bits}): a page is at most 4 KiB, and there are
        # no more pages than the file has units for, so a crafted bitmap costs no more than the file's own size.
        # Before recall: the file as the chunk store has it, the units written since optimization as they were.
        self._pages: dict[int, int] = {} if before_recall else self._recalled(reparse)

    def _recalled(self, reparse: Reparse) -> dict[int, int]:
        """The recall bitmap's pages (units of 4 KiB, or 512 bytes with format 0x0201)."""
        if reparse.recall_bitmap is None:
            if reparse.recall_pages:
                raise DedupError("partly recalled, but the reparse data has no recall bitmap")
            return {}
        top = _page(reparse.recall_bitmap)
        units = (self.size + (1 << self.shift) - 1) >> self.shift
        if reparse.recall_pages == 0:
            pages = {0: top} if top else {}
        else:
            # Bit b of the reparse data's bitmap: page b // 2 of the bitmap is current in slot b + 2 of the COW file.
            # (recall_pages is not a page count: 2016 gave 1 with two pages; 2012 R2 gave 1 and 2 with one and two.)
            pages = {}
            for bit, length in _runs(top):
                for b in range(bit, bit + length):
                    page = b // 2
                    if page * _PAGE_UNITS >= units:   # refused before its slot is read
                        raise DedupError("recall bitmap marks units past the end of the file")
                    if page in pages:
                        raise DedupError("the recall bitmap names two current copies of one page")
                    pages[page] = _page(self.store.recall_slot(reparse.refs[0], b + 2, reparse.format))
        for page, bits in pages.items():
            if page * _PAGE_UNITS + bits.bit_length() > units:
                raise DedupError("recall bitmap marks units past the end of the file")
        return {page: bits for page, bits in pages.items() if bits}

    @property
    def recalled(self) -> list[int]:
        """The recalled units, by number (a list as long as the units written: for small results and tests)."""
        return [page * _PAGE_UNITS + start + i for page in sorted(self._pages)
                for start, length in _runs(self._pages[page]) for i in range(length)]

    @recalled.setter
    def recalled(self, units) -> None:
        pages: dict[int, int] = {}
        for unit in units:
            pages[unit // _PAGE_UNITS] = pages.get(unit // _PAGE_UNITS, 0) | 1 << (unit % _PAGE_UNITS)
        self._pages = pages

    def _unit_runs(self):
        """(first unit, end unit) of each run of recalled units, runs that cross a page boundary joined."""
        pending = None
        for page in sorted(self._pages):
            for start, length in _runs(self._pages[page]):
                first = page * _PAGE_UNITS + start
                if pending and pending[1] == first:
                    pending = (pending[0], first + length)
                    continue
                if pending:
                    yield pending
                pending = (first, first + length)
        if pending:
            yield pending

    def recalled_ranges(self, limit: int | None = None) -> list[tuple[int, int]]:
        """The recalled units as (start, end) byte ranges, adjacent units joined; the last ends at the file's size.
        With `limit`, only the first that many."""
        ranges = []
        for first, end in self._unit_runs():
            if limit is not None and len(ranges) >= limit:
                break
            ranges.append((first << self.shift, min(self.size, end << self.shift)))
        return ranges

    def recalled_summary(self) -> tuple[int, int]:
        """(bytes, ranges) recalled, counted from the bitmap's pages without listing them."""
        total = runs = 0
        for page, bits in self._pages.items():
            total += bin(bits).count("1")
            runs += bin(bits & ~(bits << 1)).count("1")   # the first bit of each run
            if bits & 1 and self._pages.get(page - 1, 0) >> (_PAGE_UNITS - 1) & 1:
                runs -= 1                                  # a run that crosses into this page
        size = total << self.shift
        last = (self.size - 1) >> self.shift
        if self._pages.get(last // _PAGE_UNITS, 0) >> (last % _PAGE_UNITS) & 1:
            size -= ((last + 1) << self.shift) - self.size  # the last unit ends at the file's size
        return size, runs

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        from . import seeking

        self._pos = seeking.position(self._pos, self.size, offset, whence)
        return self._pos

    def _from_store(self, start: int, end: int) -> bytes:
        out = bytearray()
        index = bisect.bisect_right(self._ends, start)
        while start < end:
            chunk = self.chunks[index]
            begin = self._starts[index]
            data = self.store.chunk(chunk, chunk.end - begin)
            take = min(end, chunk.end) - start
            out += data[start - begin:start - begin + take]
            start += take
            index += 1
        return bytes(out)

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self._pos
        start, end = self._pos, min(self.size, self._pos + n)
        if start >= end:
            return b""
        try:
            data = bytearray(self._from_store(start, end))
        except _MALFORMED as exc:
            raise DedupError(f"chunk store malformed ({type(exc).__name__})") from None
        unit = 1 << self.shift
        low, high = start >> self.shift, (end - 1) >> self.shift
        for page in range(low // _PAGE_UNITS, high // _PAGE_UNITS + 1):
            bits = self._pages.get(page)
            if not bits:
                continue
            base = page * _PAGE_UNITS
            a, b = max(low - base, 0), min(high - base, _PAGE_UNITS - 1)
            for run, length in _runs((bits >> a) & ((1 << (b - a + 1)) - 1)):
                first = base + a + run
                lo, hi = max(start, first * unit), min(end, (first + length) * unit)
                self.local.seek(lo)
                piece = self.local.read(hi - lo)
                if len(piece) != hi - lo:
                    raise DedupError(f"recalled data at {lo} not readable")
                data[lo - start:hi - start] = piece
        self._pos = end
        return bytes(data)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)


_CONTAINER = re.compile(r"^([0-9A-Fa-f]{8})\.([0-9A-Fa-f]{8})\.ccc$")   # {ID}.{GENERATION}.ccc
_GUID_FOLDER = re.compile(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}\.ddp$")


def chunk_stores(fs) -> list[ChunkStore]:
    """The volume's chunk stores (usually one), by their folders under System Volume Information\\Dedup."""
    try:
        names = fs.mft.get(STORE).listdir().keys()
    except Exception:
        return []
    stores = fs.__dict__.setdefault("_cdexp_dedup_stores", {})
    return [stores.setdefault(name[:-4].upper(), ChunkStore(fs, name[:-4].upper()))
            for name in sorted(names) if _GUID_FOLDER.fullmatch(name)]


def open_file(fs, record, value: bytes, size: int, before_recall: bool = False) -> DedupFile:
    """The contents of a deduplicated file, from its MFT record and reparse point value; with `before_recall`, as
    they were before the file was last written to (refused if it was not written to since it was optimized)."""
    reparse = parse_reparse(value)
    if before_recall and not reparse.partly_recalled:
        raise DedupError("not written to since it was optimized: no earlier contents in the chunk store")
    stores = fs.__dict__.setdefault("_cdexp_dedup_stores", {})
    store = stores.get(reparse.store)
    if store is None:
        store = stores[reparse.store] = ChunkStore(fs, reparse.store)
    try:
        return DedupFile(store, reparse, size, record.open(), before_recall)
    except _MALFORMED as exc:
        raise DedupError(f"chunk store malformed ({type(exc).__name__})") from None
