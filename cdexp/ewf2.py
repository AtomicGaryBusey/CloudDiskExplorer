"""EnCase 7's EWF2 images (Ex01): the disk inside a set of .Ex01, .Ex02, ... segment files.

Written from Joachim Metz's "Expert Witness Compression Format 2 (EWF2)" documentation (libyal/libewf,
documentation/Expert Witness Compression Format 2 (EWF2).asciidoc, GFDL 1.3), checked against images libewf
20260924's `ewfacquire -f encase7-v2` writes.

A segment file is a 32-byte header ("EVF2\\x0d\\x0a\\x81\\x00", version 2.1, the compression method, the segment number,
the set's GUID) and sections, each followed by a 64-byte descriptor: its type, data flags, the offset of the previous
section's descriptor, the data size (which comes before the descriptor, padding included), and an Adler-32 of the
descriptor. They are read from the end of the file back. The sections used here:

    1 device information    a compressed UTF-16 serialized object: the drive's serial, model, label, sector count
                            (ts), bytes per sector (bp), drive type (dt), physical or not
    2 case data             the same form: description (nm), case and evidence numbers, examiner, notes, the
                            acquiring application and OS, target time (tt, UTC), chunk count (tb), sectors per chunk
                            (sb), compression (cp)
    3 sector data           the chunks
    4 sector table          a 32-byte header (first chunk, count, Adler-32) and 16-byte entries: the chunk's offset in
                            the file, its stored size, its flags (compressed, followed by an Adler-32, pattern fill: the
                            offset field is the 8 bytes the chunk repeats), then an Adler-32 of the entries
    5 error table           sectors the acquisition could not read (zeros in the image)
    8, 9 MD5, SHA-1 hash    of the media, each with an Adler-32
    13, 15 next, done       the end of a segment file, and of the last one

Chunks are checked as EWF-E01's are: a compressed one is a zlib stream with its own Adler-32, a stored one ends with an
Adler-32. Encrypted images (a section's ENCRYPTED flag, EnCase's encryption keys section) and BZip2 compression are
refused by name, and so are logical evidence files (Lx01).
"""

from __future__ import annotations

import io
import re
import struct
import threading
import uuid
import zlib
from collections import OrderedDict
from dataclasses import dataclass

from . import bounded, neverread
from .ewf import (CACHE_BYTES, MAX_CHUNK, MAX_HEADER, MAX_SECTIONS, MAX_SEGMENTS, Chunk, EwfDisk, EwfError,
                  EwfReadError, Evidence, Media, UnreadRanges, _adler, _read, _short)

MAGIC = b"EVF2\x0d\x0a\x81\x00"
LOGICAL = b"LEF2\x0d\x0a\x81\x00"
FILE_HEADER = 32
DESCRIPTOR = 64
SECTION_NAMES = {1: "device information", 2: "case data", 3: "sector data", 4: "sector table", 5: "error table",
                 6: "session table", 7: "increment data", 8: "MD5 hash", 9: "SHA-1 hash", 10: "restart data",
                 11: "encryption keys", 12: "memory extents table", 13: "next", 14: "final information", 15: "done",
                 16: "analytical data"}
ENCRYPTED = 0x02
COMPRESSED, CHECKSUMMED, PATTERN = 0x01, 0x02, 0x04
MAX_TABLE_ENTRIES = 1 << 24
DRIVE_TYPES = {"f": 0x01, "r": 0x00, "c": 0x03, "m": 0x10, "l": 0x0E, "a": 0x10, "p": 0x10}
DRIVE_NAMES = {"a": "RAM disk", "p": "PALM"}
DEVICE_FIELDS = {"sn": "serial number", "md": "model", "lb": "device label"}
CASE_FIELDS = {"nm": "description", "cn": "case number", "en": "evidence number", "ex": "examiner", "nt": "notes",
               "av": "acquired with", "os": "acquired on", "tt": "acquired", "at": "system time"}


# -- segment file names ------------------------------------------------------------------------------------------

def segment_extension(number: int, first: str = "Ex") -> str:
    """The extension of segment `number` (1-based): Ex01..Ex99, then ExAA..ExZZ, EyAA.., EzZZ (libewf's naming).
    `first` keeps the case of the first file's extension."""
    if number < 100:
        return f"{first}{number:02d}"
    n = number - 100
    second, rest = divmod(n, 26 * 26)
    if second > 2:
        raise EwfError(f"segment {number} has no file name in the Ex01 naming")
    letters = chr(ord("A") + rest // 26) + chr(ord("A") + rest % 26)
    middle = chr(ord(first[1].lower()) + second)
    return first[0] + (middle if first[1].islower() else middle.upper()) + (letters if first[0].isupper()
                                                                            else letters.lower())


def segment_names(source: str) -> list[str] | None:
    """The file names after the first of a set whose first segment is `source` (X.Ex01); None if it is not one."""
    from .parts import _split_name

    _, name = _split_name(source)
    m = re.fullmatch(r"(.+)\.([Ee][Xx])01", name)
    if not m:
        return None
    return [f"{m[1]}.{segment_extension(n, m[2])}" for n in range(2, min(MAX_SEGMENTS, 99 + 3 * 26 * 26) + 1)]


# -- sections ----------------------------------------------------------------------------------------------------

@dataclass
class Section:
    kind: int
    flags: int
    descriptor: int     # its offset in the segment file
    data: int           # where its data starts
    size: int           # of its data, padding included
    padding: int

    @property
    def name(self) -> str:
        return SECTION_NAMES.get(self.kind, f"section type {self.kind:#x}")


def _sections(fh, size: int, number: int) -> list[Section]:
    """The sections of one segment file, first to last, read back from the descriptor at its end; each checked."""
    out = []
    at = size - DESCRIPTOR
    seen = set()
    while True:
        if len(out) >= MAX_SECTIONS:
            raise EwfError(f"segment {number}: more than {MAX_SECTIONS} sections")
        if at < FILE_HEADER or at in seen:
            raise EwfError(f"segment {number}: a section descriptor's previous offset ({at}) is not in the file")
        seen.add(at)
        raw = _read(fh, at, DESCRIPTOR, "section descriptor")
        if _adler(raw[:60]) != struct.unpack_from("<I", raw, 60)[0]:
            raise EwfError(f"segment {number}: the section descriptor at {at} fails its checksum")
        kind, flags, previous, length, _, padding = struct.unpack_from("<IIQQII", raw, 0)
        if length > at - FILE_HEADER or padding > length:
            raise EwfError(f"segment {number}: the section at {at} declares {length} bytes of data, more than come "
                           f"before it")
        out.append(Section(kind, flags, at, at - length, length, padding))
        if previous == 0:
            break
        if previous >= at:
            raise EwfError(f"segment {number}: the section at {at} names a previous section after it ({previous})")
        at = previous
    out.reverse()
    if out[0].data != FILE_HEADER:
        raise EwfError(f"segment {number}: the first section does not start after the file header")
    return out


def _object(fh, section: Section, compression: int) -> dict:
    """A device information or case data section's serialized object: its "main" object's tags and values."""
    if section.flags & ENCRYPTED:
        raise EwfError("an encrypted EWF2 image: not read")
    raw = _read(fh, section.data, min(section.size, MAX_HEADER), section.name)
    if compression == 1:
        engine = zlib.decompressobj()
        try:
            raw = engine.decompress(raw, MAX_HEADER + 1)
        except zlib.error as exc:
            raise EwfError(f"the {section.name} does not decompress: {exc}") from None
        if len(raw) > MAX_HEADER:
            raise EwfError(f"the {section.name} decompresses to more than {MAX_HEADER >> 20} MiB; refused")
        if not engine.eof:   # the zlib truncation audit (2026-10-24): geometry read from part of the object
            raise EwfError(f"the {section.name} is cut short: its compressed stream does not end")
    text = raw.decode("utf-16", "replace").replace("\r\n", "\n")
    lines = text.split("\n")
    try:
        at = next(i for i, line in enumerate(lines) if line.strip() == "main")
    except StopIteration:
        return {}
    if at + 2 >= len(lines):
        return {}
    unescape = str.maketrans({"\x01": "\n", "\x02": "\r", "\x03": "\t"})
    keys, values = lines[at + 1].split("\t"), lines[at + 2].split("\t")
    return {k.strip(): v.translate(unescape).strip() for k, v in zip(keys, values)}


def _number(values: dict, key: str, what: str, high: int) -> int | None:
    value = values.get(key, "")
    if not value:
        return None
    if not value.isdigit() or int(value) > high:
        raise EwfError(f"the {what} gives {key} = {value!r}")
    return int(value)


def _hash(fh, section: Section, length: int) -> str | None:
    if section.size < length + 4:
        return None
    data = _read(fh, section.data, length + 4, section.name)
    if section.flags & ENCRYPTED or _adler(data[:length]) != struct.unpack_from("<I", data, length)[0]:
        return None
    return data[:length].hex() if any(data[:length]) else None


def _error_table(fh, section: Section, unread: UnreadRanges) -> None:
    if section.size < 32:
        raise EwfError(f"the error table is too small ({section.size} bytes)")
    head = _read(fh, section.data, 20, "error table header")
    count, = struct.unpack_from("<I", head, 0)
    if _adler(head[:16]) != struct.unpack_from("<I", head, 16)[0]:
        raise EwfError("the error table's header fails its checksum")
    if count > MAX_TABLE_ENTRIES or 32 + count * 16 + 4 > section.size:
        raise EwfError(f"the error table lists {count} ranges in {section.size} bytes")
    unread.room(count)
    raw = _read(fh, section.data + 32, count * 16 + 4, "error table entries")
    if _adler(raw[:-4]) != struct.unpack_from("<I", raw, count * 16)[0]:
        raise EwfError("the error table's entries fail their checksum")
    unread.found.update(struct.unpack_from("<QI", raw, 16 * n) for n in range(count))


@dataclass
class Chunk2(Chunk):
    checksummed: bool = False
    pattern: bytes | None = None        # pattern fill: the 8 bytes the chunk repeats


def _table(fh, section: Section, number: int, size: int) -> tuple[int, list[Chunk2]]:
    """(first chunk number, chunks) of a sector table section."""
    if section.flags & ENCRYPTED:
        raise EwfError("an encrypted EWF2 image: not read")
    if section.size < 32:
        raise EwfError(f"segment {number}: the sector table at {section.descriptor} is too small")
    head = _read(fh, section.data, 20, "sector table header")
    first, count = struct.unpack_from("<QI", head, 0)
    if _adler(head[:16]) != struct.unpack_from("<I", head, 16)[0]:
        raise EwfError(f"segment {number}: the sector table at {section.descriptor} fails its header checksum")
    if count > MAX_TABLE_ENTRIES or 32 + count * 16 + 4 > section.size:
        raise EwfError(f"segment {number}: a sector table lists {count} chunks in {section.size} bytes")
    raw = _read(fh, section.data + 32, count * 16 + 4, "sector table entries")
    if _adler(raw[:-4]) != struct.unpack_from("<I", raw, count * 16)[0]:
        raise EwfError(f"segment {number}: the sector table at {section.descriptor} fails its entries' checksum")
    chunks = []
    for n in range(count):
        offset, stored, flags = struct.unpack_from("<QII", raw, 16 * n)
        if flags & PATTERN and flags & COMPRESSED:
            chunks.append(Chunk2(number - 1, 0, 0, True, pattern=raw[16 * n:16 * n + 8]))
            continue
        if offset < FILE_HEADER or offset + stored > size or not stored:
            raise EwfError(f"segment {number}: chunk {first + n} lies outside the file ({offset}, {stored} bytes)")
        chunks.append(Chunk2(number - 1, offset, offset + stored, bool(flags & COMPRESSED),
                             checksummed=bool(flags & CHECKSUMMED)))
    return first, chunks


# -- the disk ----------------------------------------------------------------------------------------------------

class Ewf2Disk(EwfDisk):
    """The disk inside an EWF2 (Ex01) segment set, as a seekable file object. `segments` are open file objects, in
    order; `names` say where each came from."""

    def __init__(self, segments: list, names: list[str]):
        self.segments, self.names = segments, names
        if not segments:
            raise EwfError("no segment files")
        device, case, md5, sha1, errors = {}, {}, None, None, UnreadRanges()
        chunks: dict[int, Chunk2] = {}
        guid = None
        compression = None
        for index, fh in enumerate(segments):
            number = index + 1
            fh.seek(0, io.SEEK_END)
            size = fh.tell()
            head = _read(fh, 0, FILE_HEADER, "file header")
            if head[:8] == LOGICAL:
                raise EwfError("a logical evidence file (Lx01): it holds files, not a disk; not supported yet")
            if head[:8] != MAGIC:
                raise EwfError(f"{_short(names[index])} is not an EWF2 (Ex01) segment file")
            if head[8] != 2:
                raise EwfError(f"{_short(names[index])} is EWF2 version {head[8]}.{head[9]}: this reads 2.x")
            method, stored_number = struct.unpack_from("<HI", head, 10)
            if method == 2:
                raise EwfError("an EWF2 image compressed with BZip2: not read (EnCase writes zlib)")
            if method not in (0, 1):
                raise EwfError(f"an EWF2 image with compression method {method}: not read")
            compression = method if compression is None else compression
            raw_guid = head[16:32]          # libewf writes zeros; EnCase a GUID shared by the set's files
            if index == 0:
                first_guid = raw_guid
                guid = str(uuid.UUID(bytes_le=raw_guid)) if any(raw_guid) else None
            elif raw_guid != first_guid:
                raise EwfError(f"{_short(names[index])} belongs to another image (set GUID "
                               f"{uuid.UUID(bytes_le=raw_guid)}, not {uuid.UUID(bytes_le=first_guid)})")
            if stored_number != number:
                raise EwfError(f"{_short(names[index])} is segment {stored_number} of its set, not {number}: a "
                               f"segment is missing or out of order")
            sections = _sections(fh, size, number)
            for section in sections:
                kind = section.kind
                if kind == 11 or (section.flags & ENCRYPTED and kind in (1, 2, 3, 4)):
                    raise EwfError("an encrypted EWF2 image: not read")
                if kind == 1 and not device:
                    device = _object(fh, section, method)
                elif kind == 2 and not case:
                    case = _object(fh, section, method)
                elif kind == 4:
                    first, found = _table(fh, section, number, size)
                    for n, chunk in enumerate(found):
                        chunks.setdefault(first + n, chunk)
                elif kind == 5:
                    _error_table(fh, section, errors)
                elif kind == 8:
                    md5 = _hash(fh, section, 16) or md5
                elif kind == 9:
                    sha1 = _hash(fh, section, 20) or sha1
            if sections[-1].kind == 15:
                if index != len(segments) - 1:
                    raise EwfError(f"segment {number} ends the set, but {len(segments) - number} more were given")
                break
            if sections[-1].kind != 13:
                raise EwfError(f"segment {number} ends with a {sections[-1].name} section, not next or done: cut "
                               f"short?")
        else:
            raise EwfError(f"the last segment given ({_short(names[-1])}) is not the end of the set: segment "
                           f"{len(segments) + 1} is missing")
        if not device and not case:
            raise EwfError("no device information or case data section: not a disk image this reader understands")
        bytes_per_sector = _number(device, "bp", "device information", 65536) or 512
        sectors = _number(device, "ts", "device information", 1 << 56)
        per_chunk = _number(case, "sb", "case data", 32768) or 64
        if bytes_per_sector not in (512, 1024, 2048, 4096) or not 1 <= per_chunk <= 32768:
            raise EwfError(f"the image declares {per_chunk} sectors of {bytes_per_sector} bytes per chunk")
        if sectors is None:
            raise EwfError("the device information gives no sector count (ts)")
        drive = device.get("dt", "")
        if drive == "l":
            raise EwfError("a logical evidence file: it holds files, not a disk; not supported yet")
        media = Media(DRIVE_TYPES.get(drive, 0x01), _number(case, "tb", "case data", 1 << 40) or len(chunks),
                      per_chunk, bytes_per_sector, sectors, 0x01 if device.get("ph") == "1" else 0x00,
                      compression or 0, guid)
        details = {DEVICE_FIELDS[k]: v for k, v in device.items() if k in DEVICE_FIELDS and v}
        for key, label in CASE_FIELDS.items():
            value = case.get(key, "")
            if not value:
                continue
            if key in ("tt", "at") and re.fullmatch("[0-9]{1,20}", value):     # else shown as it is written
                value = bounded.utc_text(int(value), "%Y-%m-%d %H:%M:%S UTC")
            details[label] = value
        if drive in DRIVE_NAMES:
            details["drive type"] = DRIVE_NAMES[drive]
        self.chunk_size = media.chunk_size
        if self.chunk_size > MAX_CHUNK:
            raise EwfError(f"chunks of {self.chunk_size} bytes are larger than the format allows")
        self.size = sectors * bytes_per_sector
        needed = -(-self.size // self.chunk_size)
        missing = next((i for i in range(needed) if i not in chunks), None)
        if missing is not None:
            raise EwfError(f"the sector tables list no chunk {missing}; the media needs {needed}")
        self.chunks = [chunks[i] for i in range(needed)]
        from .ewf import for_media

        errors = sorted(errors.found)
        self.evidence = Evidence(len(segments), media, for_media(details, media.media_type), md5, sha1, errors, 0)
        self._error_starts = [first for first, _ in errors]
        self._cache: OrderedDict[int, bytes] = OrderedDict()
        self._cached = 0
        self._lock = threading.Lock()
        self._io_locks = [threading.Lock() for _ in segments]     # see EwfDisk.__init__
        self.pos = 0
        self.cache_path = getattr(segments[0], "cache_path", None)
        self.allocated = None

    def data_ranges(self, offset: int, length: int) -> list[tuple[int, int]]:
        """What of [offset, offset + length) may hold data (sparse.data_ranges): every chunk but those the image
        keeps as a pattern of zeros (EnCase writes an all-zero chunk as the 8 bytes it repeats, with no data in the
        file). A chunk of any other pattern, stored or compressed, may hold data. An EWF 1 image (E01) stores every
        chunk, so it has nothing to leave out and gives its whole range."""
        from .sparse import joined

        out: list[tuple[int, int]] = []
        end = min(offset + length, self.size)
        position = max(0, offset)
        while position < end:
            i, inside = divmod(position, self.chunk_size)
            take = min(end - position, self.chunk_size - inside)
            chunk = self.chunks[i] if i < len(self.chunks) else None
            if chunk is None or chunk.pattern is None or any(chunk.pattern):
                joined(out, position, take)
            position += take
        if offset + length > self.size:         # past the disk's end: a read there comes up short, and says so
            joined(out, max(offset, self.size), offset + length - max(offset, self.size))
        return out

    def describe(self) -> str:
        return super().describe().replace("EnCase image (EWF-E01,", "EnCase image (EWF2 Ex01,", 1)

    def chunk_data(self, i: int) -> bytes:
        c = self.chunks[i]
        want = min(self.chunk_size, self.size - i * self.chunk_size)
        if c.pattern is not None:
            return (c.pattern * (want // 8 + 1))[:want]
        if c.compressed or c.checksummed:
            return super().chunk_data(i)
        # neither compressed nor followed by a checksum: the bytes as stored
        with self._lock:
            data = self._cache.get(i)
            if data is not None:
                neverread.again(self, i)
                return data
        where = f"chunk {i} (segment {c.segment + 1}, offset {c.offset})"
        if c.end - c.offset < want:
            raise EwfReadError(f"{where}: {c.end - c.offset} bytes stored for {want}")
        with neverread.making(self, i):
            data = self._segment_read(c.segment, c.offset, want, where)
        with self._lock:
            if i not in self._cache:
                self._cache[i] = data
                self._cached += len(data)
                while self._cached > CACHE_BYTES and len(self._cache) > 1:
                    _, old = self._cache.popitem(last=False)
                    self._cached -= len(old)
        return data
