"""Windows event logs (EVTX, Vista on): every record of a .evtx file, with what the file header does and does not
account for.

A .evtx file is a 4096-byte file header ("ElfFile", the number of chunks in use, the next record number, a dirty flag
and a CRC32 of its first 120 bytes) and then 64 KiB chunks ("ElfChnk"). Each chunk has its own header (its first and
last record numbers, where its free space starts, a CRC32 of its records and a CRC32 of its header) and its records:
binary XML, with templates and names kept in the chunk. Windows writes a chunk's records before the file header, so
a log that was not closed cleanly (the dirty flag set) can hold chunks and records the file header does not count yet.

A record's binary XML is decoded by binxml.py, on dissect.eventlog's reader of elements (Fox-IT, AGPL-3.0-or-later),
most value types by this module's own readers. dissect's reader of whole logs checks no checksum, skips a torn record silently, loses the rest of a chunk
at the first record it cannot decode, and stops at the end of the last whole chunk, so this module goes through the
chunks and their records itself: it checks both checksums of each chunk, says which of the records its header counts
were not read, marks records the file header does not account for, and reads a trailing partial chunk (a truncated
copy) as far as its records go. A damaged chunk or record is reported, never raised.

Read from the evidence as bytes; nothing here writes.
"""

from __future__ import annotations

import datetime
import hashlib
import itertools
import math
import re
import struct
import uuid
import zlib
from dataclasses import dataclass, field

from . import ansi

FILE_MAGIC = b"ElfFile\x00"
CHUNK_MAGIC = b"ElfChnk\x00"
CHUNK_SIZE = 0x10000
CHUNK_HEADER = 512
RECORD_MAGIC = 0x2A2A
RECORD_SIGNATURE = b"\x2a\x2a\x00\x00"
MAX_EVTX = 1 << 30          # a log larger than this is not read (Windows' own default maximum is 20 MB to 1 GB)
DIRTY, FULL = 1, 2
LEVELS = {0: "LogAlways", 1: "Critical", 2: "Error", 3: "Warning", 4: "Information", 5: "Verbose"}


DIRTY_NOTE = ("the file header is marked dirty: the log was not closed cleanly, so it may not count the newest chunks "
              "and records")
BEYOND_NOTE = "record(s) the file header does not account for"       # more was read than the header counts, not less


LEFT_NOTE = "record(s) found past the end of a chunk's records"      # an earlier use's, not the log's own


CODE_PAGE_NOTE = "ANSI string(s) are not UTF-8 and are read as"     # read, if not surely right
EARLIER_USE = ("left from an earlier use of the chunk; its time and record number may be another's, which Windows began "
               "to write over it")
NEWER = "its number is after every other record's of the log, so the chunk's header may be behind"


def read_in_part(notes: list[str]) -> bool:
    """Whether read()'s notes say something of the log was not read, or not soundly. A header behind its chunks (the
    log of a machine imaged while it ran) is no such thing: the records past it were read. Nor is what an earlier use
    of a chunk left in it, nor a text's code page."""
    return any(note != DIRTY_NOTE and not any(said in note for said in (BEYOND_NOTE, LEFT_NOTE, CODE_PAGE_NOTE))
               for note in notes)


@dataclass
class Record:
    record: int | None
    time_created: datetime.datetime | None
    event_id: int | None
    level: int | None
    provider: str | None
    channel: str | None
    computer: str | None
    user_sid: str | None
    data: dict
    chunk: int
    recovered: str | None = None    # why the file header does not account for it, if it does not
    number: int | None = None       # the record header's own number, which the file header counts (see read)
    left: bool = False              # left past the end of its chunk's records by an earlier use of the chunk
    written: int = -1               # the FILETIME in its record header; -1: not known (an .evt log's)


@dataclass
class Header:
    chunks: int = 0                 # chunks the file header says are in use
    next_record: int = 0
    dirty: bool = False
    full: bool = False
    problems: list[str] = field(default_factory=list)


# the words of a chunk's note when a record in it could not be decoded: counted into a job's
# summary.chunks_not_decoded (gui/analysis.py), so keep them as they are
UNDECODED_MARK = "a record could not be decoded"

def _value(value):
    """A decoded value as plain JSON: times as ISO text (binary data is hex text already, see _binary)."""
    if isinstance(value, FileTime):           # every 100 ns of a FILETIME, as Windows shows it
        return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.ns // 100 % 10_000_000:07d}Z"
    if isinstance(value, datetime.datetime):
        return value.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if isinstance(value, (list, tuple)):
        return [_value(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _value(v) for k, v in value.items()}
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)                   # nan, inf: JSON has no number for them, and `data` is JSON
    if value is None or isinstance(value, (bool, float)):
        return value
    if isinstance(value, int):
        return int(value)
    return str(value)


def _int(value):
    value = _value(value)
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return None
    return value if isinstance(value, int) else None


def read_header(data: bytes) -> Header:
    """The file header, and what is wrong with it (never raises)."""
    header = Header()
    if len(data) < 128 or data[:8] != FILE_MAGIC:
        header.problems.append("no EVTX file header (ElfFile) at the start")
        return header
    _first, last, header.next_record, _size, minor, major, _block, header.chunks = struct.unpack_from("<QQQIHHHH",
                                                                                                    data, 8)
    flags, checksum = struct.unpack_from("<II", data, 120)
    header.dirty, header.full = bool(flags & DIRTY), bool(flags & FULL)
    if zlib.crc32(data[:120]) != checksum:
        header.problems.append("the file header fails its checksum")
    if header.dirty:
        header.problems.append(DIRTY_NOTE)
    if (major, minor) not in ((3, 1), (3, 2)):
        header.problems.append(f"unknown EVTX version {major}.{minor}")
    return header


def _record_at(chunk: bytes, offset: int) -> tuple[int, int] | None:
    """(size, record header number) of the record at `offset`, None where there is none whole: its closing size copy
    must be its size."""
    if offset + 28 > len(chunk):
        return None
    magic, size, number = struct.unpack_from("<IIQ", chunk, offset)
    if magic != RECORD_MAGIC or size < 28 or offset + size > len(chunk) or \
            struct.unpack_from("<I", chunk, offset + size - 4)[0] != size:
        return None
    return size, number


def _records(chunk: bytes, end: int, gaps: list):
    """(offset, size, record header number) of each whole record of a chunk, chained from its header by size. Where
    the chain breaks, the next whole record is looked for, and the bytes passed over before `end` (its free space) go
    in `gaps`, (from, to). In the free space too: the newest record seldom ends where an older one begins, and older ones were
    lost without a word there (50 in one chunk of a public test log)."""
    offset = CHUNK_HEADER
    while offset + 28 <= len(chunk):
        found = _record_at(chunk, offset)
        if found is None:
            after = offset
            while found is None and after >= 0:
                after = chunk.find(RECORD_SIGNATURE, after + 1)
                found = _record_at(chunk, after) if after >= 0 else None
            if 0 <= after < end:
                gaps.append((offset, after))
            elif chunk[offset:end].strip(b"\0"):
                gaps.append((offset, end))
            if found is None:
                return
            offset = after
        yield offset, *found
        offset += found[0]


class FileTime(datetime.datetime):
    """A FILETIME value from a record: a datetime exact to its microsecond (cut, not rounded), with every 100 ns of
    it kept in `ns` (ns since 1970)."""

    ns: int


_TEXT_TIME = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?(?:Z|\+00:00)")


def _text_time(text) -> FileTime | None:
    """The time of a forwarded event: a collector keeps the record it was sent, where the time is text
    (2019-11-08T23:20:54.670500400Z), up to the nanosecond. None for any other text."""
    found = _TEXT_TIME.fullmatch(text) if isinstance(text, str) else None
    if not found:
        return None
    nanos = int((found[2] or "").ljust(9, "0"))
    try:
        when = datetime.datetime.fromisoformat(found[1]).replace(tzinfo=datetime.timezone.utc)
    except ValueError:          # a month 13
        return None
    out = FileTime(when.year, when.month, when.day, when.hour, when.minute, when.second, nanos // 1000, tzinfo=datetime.timezone.utc)
    out.ns = (when - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)) // datetime.timedelta(seconds=1) * 10**9 + nanos
    return out


def _filetime(raw: int) -> datetime.datetime | None:
    try:
        return _FILETIME_1601 + datetime.timedelta(microseconds=raw // 10)
    except OverflowError:
        return None


PAST_9999 = "past the year 9999: FILETIME "
_FILETIME_1601 = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)


def _exact_filetime(stream):
    """dissect.eventlog's FILETIME reader, without its float: dissect.util's wintimestamp gives 1 µs too little for
    many present-day times (2 of 5 TimeCreated values in dissect's own test log, 8 of 20 in a Windows 11 one), and
    drops the 100 ns digit."""
    raw, = struct.unpack("<Q", stream.read(8))
    when = _filetime(raw)
    if when is None:
        return f"{PAST_9999}{raw}"          # as 0x7fffffffffffffff, "never", is (Windows shows year 0828 for it)
    out = FileTime(when.year, when.month, when.day, when.hour, when.minute, when.second, when.microsecond,
                   tzinfo=datetime.timezone.utc)
    out.ns = (raw - FILETIME_EPOCH) * 100
    return out


def _guid(stream) -> str:
    """A GUID as Windows writes it: its first three parts are little-endian numbers (dissect.eventlog reads all 16
    bytes in order, so each GUID in an event's data came out as another one)."""
    return f"{{{str(uuid.UUID(bytes_le=stream.read(16))).upper()}}}"


def _binary(stream) -> str:
    """Binary data as hex text: dissect.eventlog gives it as bytes, as it does an ANSI string, and the two could then
    not be told apart (the string "Verb" was shown as 56657262)."""
    return stream.read().hex()


def _systemtime(stream) -> str:
    """A SYSTEMTIME's own fields as written, as Windows shows them, with no zone worked out: dissect.eventlog makes a
    datetime with no zone, which was then taken for the examiner's own local time and moved to UTC. The fields are
    not checked: zeros or a month 13 (which Windows shows as 1601-01-01) made dissect lose the rest of the chunk."""
    year, month, _weekday, day, hour, minute, second, ms = struct.unpack("<8H", stream.read(16))
    return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}.{ms:03d}0000Z"


def _sid(stream) -> str:
    """A SID as Windows writes it, its whole 48-bit authority (dissect.eventlog takes only the last byte of it): in
    hex from 2^32 on."""
    revision, count = struct.unpack("<BB", stream.read(2))
    authority = int.from_bytes(stream.read(6), "big")
    parts = struct.unpack(f"<{count}I", stream.read(4 * count))
    return "-".join(["S", str(revision), str(authority) if authority < 1 << 32 else f"{authority:#x}", *map(str, parts)])


def _boolean(stream) -> int:
    """A BOOL is four bytes: dissect.eventlog reads one, so an array of them had four values for each."""
    raw = stream.read(4)
    if not raw:
        raise EOFError("no BOOL")
    return int.from_bytes(raw, "little")


def _use_own_readers() -> None:
    """Put this module's readers in dissect.eventlog's table of value readers (once; cdexp is its only user here)."""
    from dissect.eventlog import bxml

    bxml.TYPE_READERS.update({bxml.BxmlType.FILETIME: _exact_filetime, bxml.BxmlType.GUID: _guid,
                              bxml.BxmlType.BINARY: _binary, bxml.BxmlType.SYSTEMTIME: _systemtime,
                              bxml.BxmlType.SID: _sid, bxml.BxmlType.BOOL: _boolean})


def read(data: bytes, problems: list[str]):
    """Every record that can be decoded, chunk by chunk, as Records. What is damaged or not accounted for goes in
    `problems`, one line each, and reading carries on."""
    header = read_header(data)
    problems.extend(header.problems)
    if data[:8] != FILE_MAGIC and data[4096:4104] != CHUNK_MAGIC:
        return
    whole, partial = divmod(max(0, len(data) - 4096), CHUNK_SIZE)
    if header.chunks > whole + (1 if partial else 0):
        problems.append(f"the file header counts {header.chunks} chunk(s), but the file ends at byte {len(data)}, "
                        f"in or before chunk {whole}: it is cut short")
    chunks, mended = whole + (1 if partial else 0), {}
    for number in range(chunks):            # first, as Left compares each chunk with every other
        start = 4096 + number * CHUNK_SIZE
        if data[start:start + 8] == CHUNK_MAGIC:
            continue
        chunk = bytes(data[start:start + CHUNK_SIZE])
        if chunk.strip(b"\0") and (whole_again := _with_header(chunk)):
            if not mended:
                data = bytearray(data)      # one copy, whatever the log's size
            data[start:start + CHUNK_SIZE], mended[number] = whole_again
    beyond_records, left = 0, Left(data)
    for number in range(chunks):
        start = 4096 + number * CHUNK_SIZE
        chunk = bytes(data[start:start + CHUNK_SIZE])
        short = len(chunk) < CHUNK_SIZE
        if chunk[:8] != CHUNK_MAGIC:
            if chunk.strip(b"\x00"):
                problems.append(f"chunk {number} (offset {start}): no chunk header (ElfChnk) and no whole record; not read")
            elif number < header.chunks:
                problems.append(f"chunk {number} (offset {start}): all zeros, though the file header counts it; its "
                                f"records are lost")
            continue
        if number in mended:
            problems.append(f"chunk {number} (offset {start}): {mended[number]}")
        if short:
            problems.append(f"chunk {number} (offset {start}): only {len(chunk)} of {CHUNK_SIZE} bytes (the file is "
                            f"cut short); its records are read as far as they go")
            chunk = chunk + bytes(CHUNK_SIZE - len(chunk))
        for rec in chunk_records(chunk, number, f"chunk {number} (offset {start})", problems, short, left):
            if rec.recovered:
                pass                        # past the end of its chunk's records: no number of the header's is its own
            elif number >= header.chunks:
                rec.recovered = f"chunk {number}: past the {header.chunks} chunk(s) the file header counts"
            elif header.next_record and (rec.number if rec.number is not None else rec.record) is not None and \
                    (rec.number if rec.number is not None else rec.record) >= header.next_record:
                rec.recovered = (f"record header number at or past the file header's next ({header.next_record})"
                                 if rec.number is not None else
                                 f"record number (EventRecordID; its header's not paired) at or past the file "
                                 f"header's next ({header.next_record})")
            if rec.left:
                left.held.append(rec)
                continue
            beyond_records += bool(rec.recovered)
            yield rec
    yield from left.rest()
    if beyond_records:
        problems.append(f"{beyond_records} {BEYOND_NOTE} (recovered from chunks "
                        f"written after it was last flushed); each says why in `recovered`")
    left.tell(problems)


FILETIME_EPOCH = 116_444_736_000_000_000        # 1601 to 1970, in 100 ns


def _written_ns(filetime: int) -> int | None:
    """A record header's written time (a FILETIME) as ns since 1970; None for 0 or a time outside 1601 to 9999."""
    if not 0 < filetime < 2_650_467_744_000_000_000:
        return None
    return (filetime - FILETIME_EPOCH) * 100


def record_range(read_at, size: int, problems: list[str], progress=lambda done, of: None) -> dict:
    """The oldest and newest record of a log, from its headers alone: the file header, each chunk's 512-byte header
    and the headers of the chunk's first record (24 bytes after it) and of its last record. No record is decoded. `read_at(offset, length)` reads the file.

    A chunk counts when its signature is there and its header passes its checksum; every chunk the file's size
    holds is looked at, not only those the file header counts (a log not closed cleanly does not count its newest).
    The oldest record is the lowest first record number among the chunks, the newest the highest last: a log that
    wrapped keeps them in any order. Each number is the record header's own; where a chunk header names another,
    that is said. Times are the record headers' written times, ns since 1970. The record headers are not checked
    against the records' data or the chunk's records checksum (neither is read): a crafted log can give other
    numbers here than a full read, which takes EventRecordID from each record's data."""
    whole, rest = divmod(max(0, size - 4096), CHUNK_SIZE)
    need = CHUNK_HEADER + 24
    # a last chunk the file is cut inside is looked at too, as the full read does (the adversarial review of
    # 2026-11-12: it was skipped in silence, so a log a byte short read as empty)
    out = {"oldest_record": None, "oldest_written": None, "newest_record": None, "newest_written": None,
           "chunks": whole + (rest >= need), "chunks_with_records": 0, "header_chunks": None,
           "next_record": None, "dirty": None}
    # why the numbers may not be the log's, as names (the MCP server matched the notes' words; its list of
    # 2026-12-19, item 6): set where each is found, beside the note that says it
    doubt: list = []
    out["doubt"] = None
    header = read_header(read_at(0, 128))
    problems.extend(header.problems)
    if header.problems == ["no EVTX file header (ElfFile) at the start"]:
        doubt.append("no_file_header")
    if not header.problems or header.problems != ["no EVTX file header (ElfFile) at the start"]:
        out["next_record"], out["dirty"], out["header_chunks"] = header.next_record, header.dirty, header.chunks
    if rest:
        doubt.append("cut_short")
        problems.append(f"the file is cut short: its last chunk has only {rest} of {CHUNK_SIZE} bytes" +
                        ("" if rest >= need else ", too few for its header: not looked at") +
                        "; records at the chunk's end are missing, so the newest record may be one of them")
    if out["header_chunks"] is not None and out["header_chunks"] > whole + bool(rest):
        if "cut_short" not in doubt:
            doubt.append("cut_short")
        problems.append(f"the file header counts {out['header_chunks']} chunk(s) and the file's size holds "
                        f"{whole + bool(rest)}: the file is cut short, and the records of the missing chunks are "
                        f"not in these numbers")
    oldest = newest = None      # (record number, written FILETIME), each from a record's own header
    claimed = None              # the highest last record number a chunk header names with no record header there
    unsound = differs = lost = gone = 0
    for number in range(out["chunks"]):
        if number % 256 == 0:
            progress(number, out["chunks"])
        at = 4096 + number * CHUNK_SIZE
        data = read_at(at, need)
        if data[:8] != CHUNK_MAGIC:
            gone += number < (out["header_chunks"] or 0)
            continue            # never used, or cleared
        if len(data) < need or not header_sound(data[:CHUNK_HEADER]):
            unsound += 1
            continue
        first_id, last_id = struct.unpack_from("<QQ", data, 24)
        last_at = struct.unpack_from("<I", data, 44)[0]
        magic, _size, record, written = struct.unpack_from("<IIQQ", data, CHUNK_HEADER)
        if magic != RECORD_MAGIC:
            continue            # a chunk with no record in it
        out["chunks_with_records"] += 1
        differs += record != first_id
        if oldest is None or record < oldest[0]:
            oldest = (record, written)
        # The newest is chosen by each chunk's last record's own header, as the oldest is by its first's: by the
        # chunk header's number, one forged header (its checksum recomputed) hid every later record (the same
        # review). A chunk header's number is used only when no chunk has a record header to give
        tail = read_at(at + last_at, 24) if CHUNK_HEADER <= last_at <= CHUNK_SIZE - 24 else b""
        magic, _size, last, last_written = struct.unpack_from("<IIQQ", tail) if len(tail) == 24 else (0, 0, 0, 0)
        if magic != RECORD_MAGIC:
            lost += 1
            claimed = last_id if claimed is None else max(claimed, last_id)
            last, last_written = record, written        # its first record, at the least
        else:
            differs += last != last_id
        if newest is None or last > newest[0]:
            newest = (last, last_written)
    if gone:
        doubt.append("chunk_header_missing")
        problems.append(f"{gone} of the {out['header_chunks']} chunk(s) the file header counts have no chunk header "
                        f"(zeroed or written over): not counted, so the oldest or newest record may be one of theirs")
    if unsound:
        doubt.append("chunk_checksum_failed")
        problems.append(f"{unsound} chunk(s) whose header fails its checksum: not counted")
    stale = False
    if oldest is not None:
        out["oldest_record"], out["oldest_written"] = oldest[0], _written_ns(oldest[1])
        out["newest_record"], out["newest_written"] = newest[0], _written_ns(newest[1])
        stale = out["next_record"] is not None and newest[0] >= out["next_record"]
        if lost:
            doubt.append("last_record_header_missing")
            problems.append(f"{lost} chunk(s) have no record header where their header says their last record is "
                            f"(the highest number such a header names is {claimed}, not confirmed by any record): "
                            f"their first records are counted, so the newest record may be a later one than given")
    # what a reader of the row would take wrongly (the MCP server's check on the Data Leakage PC, 2026-11-12)
    if stale:
        problems.append(f"next_record ({out['next_record']}) is the file header's and is stale: the log holds "
                        f"records up to {out['newest_record']}, which the header does not account for (written "
                        f"after it was last flushed)")
    if out["oldest_written"] is not None and out["newest_written"] is not None \
            and out["oldest_written"] > out["newest_written"]:
        problems.append("the oldest record by number was written after the newest: the records are not in time "
                        "order (the clock was set back, or records were written late), so these two times do not "
                        "bound the log's times")
    if differs:
        problems.append(f"{differs} chunk header(s) name a first or last record number other than the record's own "
                        f"header does: the record headers' numbers are given")
    out["doubt"] = " ".join(doubt) or None
    return out


def _with_header(chunk: bytes) -> tuple[bytes, str] | None:
    """A chunk whose header lost its signature, made readable, and what was done; None where it holds no whole record. Its
    records do not need its header: each has its own. Where the header is sound but for its signature, that is put back.
    Else only where the records end is set: before the first that is not numbered after the one before it, which an earlier
    use of the chunk left (see Left)."""
    restored = CHUNK_MAGIC + chunk[8:]
    if header_sound(restored):
        return restored, "its header has lost its signature (ElfChnk) and is sound otherwise; its records are read"
    end, newest, found = CHUNK_HEADER, -1, 0
    for offset, size, number in _records(chunk, len(chunk), []):
        if number <= newest:
            break
        end, newest, found = offset + size, number, found + 1
    if not found:
        return None
    return (CHUNK_MAGIC + bytes(40) + struct.pack("<I", end) + bytes(CHUNK_HEADER - 52) + chunk[CHUNK_HEADER:],
            f"no chunk header (ElfChnk): {found} whole record(s) found in it by their own headers, up to the first not "
            f"numbered after the one before it; how many it held is not known")


def header_sound(chunk: bytes) -> bool:
    """Whether a 64 KiB chunk's header passes its checksum."""
    return chunk[:8] == CHUNK_MAGIC and len(chunk) >= CHUNK_HEADER and \
        zlib.crc32(chunk[:120] + chunk[128:CHUNK_HEADER]) == struct.unpack_from("<I", chunk, 124)[0]


def _distrust(reader, at: int, end: int) -> None:
    """Let nothing be read of the chunk's bytes from `at` to `end`, for the records that use what they hold."""
    for held in (reader.templates, getattr(reader, "names", {})):       # those read already, by their offsets
        for offset in [offset for offset in held if at <= offset < end]:
            del held[offset]
    reader.stream.seek(at)
    reader.stream.write(b"\xff" * (end - at))    # a name read from here is longer than the chunk, which is an error


def _after_failed(reader, chunk: bytes, checked: int) -> bool:
    """Set the chunk's `reader` to go on after the record it could not decode; False where it cannot.

    A record's header gives its size, and the next is only read where that leads to another header whose closing size
    copy agrees, as always. A record also uses templates and names that earlier ones hold, though, and what the
    failed one holds may be the damaged part: a record that needs any of it is not decoded, rather than decoded
    with field names that may be wrong. `checked` is up to where the chunk's records pass their checksum: a failed
    record in that part is as Windows wrote it (cdexp cannot read it), so its templates and names stand."""
    at = reader.data_offset - 24
    if at < CHUNK_HEADER:
        return False
    magic, size = struct.unpack_from("<II", chunk, at)
    end = at + size
    if magic != RECORD_MAGIC or size < 28 or end > len(chunk):
        return False
    if end > checked:
        _distrust(reader, at, end)
    reader.stream.seek(end)
    return True


def _length(value) -> int:
    """How much text a value is, for what a record's may be together."""
    return len(value) + sum(len(v) for v in value if isinstance(v, str)) if isinstance(value, list) else \
        len(value) if isinstance(value, str) else 0


class _Names(dict):
    """An event's values by name. A name used again gets _1, _2 and so on, passing over a name already taken: an
    event's own "a_1" beside two values named "a" would otherwise replace one of them."""

    def put(self, name: str, value) -> None:
        self.text += len(name) + _length(value)
        if self.text > 10_000:
            self.count()
        if name in self:
            number = self._again.get(name, 0) + 1
            while f"{name}_{number}" in self:
                number += 1
            self._again[name] = number
            name = f"{name}_{number}"
        self[name] = value

    def __init__(self, reader) -> None:
        super().__init__()
        self._again: dict[str, int] = {}
        self.reader = reader                # which counts what is given ...
        self.nodes = self.text = 0          # ... told of it now and then, by count()

    def named(self, length: int) -> None:
        """Count a name of this length, before it is put together."""
        self.text += length
        if self.text > 10_000:
            self.count()

    def count(self) -> None:
        nodes, text, self.nodes, self.text = self.nodes, self.text, 0, 0
        self.reader.spend(nodes, text)


def _collect(node, values: list, path: list, out: _Names, group: tuple[str, int] | None = None) -> None:
    """Every value under `node` (an element, a template's use or a value; `values` are those of the template it is in)
    into `out`: a <Data Name="x"> by its Name, any other by its path below EventData or UserData ("EventXML_Param"),
    an attribute as ELEMENT_ATTRIBUTE. `group` is the <ComplexData Name="x"> it is in, by its Name, and the length of the path to
    that: what it holds is x, and the elements in it x_NAME."""
    from . import binxml

    out.nodes += 1
    if out.nodes > 1000:
        out.count()
    if isinstance(node, binxml.Value):
        node = _given_value(node, values)
    if isinstance(node, binxml.Instance):
        node, values = node.element, node.values
    if isinstance(node, binxml.Fragment):
        for part in node:
            _collect(part, [], path, out, group)
    elif isinstance(node, binxml.BxmlTag):
        if path and node.name == "ComplexData" and (named := _own_name(node, values, out)):
            out.named(len(group[0]) if group else 0)
            group = (f"{group[0]}_{named}" if group else named, len(path) + 1)
        for text, pieces in itertools.groupby(node.children, lambda child: isinstance(child, str)):
            for child in ["".join(pieces)] if text else pieces:     # a text with an entity in it is in pieces
                _collect(child, values, [*path, node], out, group)
        for key, parts in node.attributes.items():
            if key != "Name" or node.name not in ("Data", "ComplexData"):
                for value in _attribute(parts, values, out):
                    out.put(f"{node.name}_{key}", value)
    elif not path:
        out.put("Event", node)              # text straight under the root element
    else:
        tag = path[-1]
        name = _own_name(tag, values, out) if tag.name == "Data" else None
        if not name:
            out.named(sum(len(t.name) for t in path))
            name = "_".join(t.name for t in path[group[1] if group else 1:]) or ("" if group else tag.name)
        if group and name:
            out.named(len(group[0]) + len(name) + 1)
        out.put(f"{group[0]}_{name}" if group and name else group[0] if group else name, node)


def _own_name(tag, values: list, out: _Names) -> str | None:
    """What the Name attribute of an element says, or None without one. Each part is counted before they are put together: a name can be
    thousands of uses of one long value (the commit security review of 258dd2a3)."""
    parts = []
    for value in _attribute(tag.attributes["Name"], values, out) if "Name" in tag.attributes else ():
        if isinstance(value, list):
            out.named(_length(value) * 32)              # (a time's text, its quotes, a comma and a space)
        elif isinstance(value, str):
            out.named(len(value) + 1)
        elif value is not None:
            out.named(len(str(_value(value))) + 1)      # a number or a time: short
        if value is not None:
            parts.append(str(_value(value)))
    return "".join(parts) if parts else None


def _attribute(parts: list, values: list, names: _Names) -> list:
    """The values an attribute is made of, nearly always one: its literal text, or a value; "" for none. Each part is counted in `names`
    first, a null one as well."""
    from . import binxml

    names.nodes += len(parts)
    if names.nodes > 1000:
        names.count()
    out = []
    for text, group in itertools.groupby(parts, lambda part: isinstance(part, str)):
        out += ["".join(group)] if text else [_given_value(part, values) for part in group]
    if any(isinstance(value, (binxml.Fragment, binxml.Instance)) for value in out):
        raise ValueError("XML in an attribute")
    return out or [""]


def _given_value(node, values: list):
    """`node`, or where it is a value's place in a template, that value."""
    from . import binxml

    if not isinstance(node, binxml.Value):
        return node
    if node.number >= len(values):          # (Windows leaves such an event out, with no word)
        raise ValueError("a template's value the record does not have")
    return values[node.number]


def _fields(event, reader) -> tuple[_Names, _Names]:
    """(the <System> element's values, the event's own) of a record's tree. They are kept apart: an event's own value
    may be named as a system field is (Version, Task, EventID, Level, Security_ID)."""
    from . import binxml

    system, data = _Names(reader), _Names(reader)
    root, values = (event.element, event.values) if isinstance(event, binxml.Instance) else (event, [])
    seen = False
    for child in root.children:
        child = _given_value(child, values)
        for part in child if isinstance(child, binxml.Fragment) else [child]:
            name = getattr(part.element if isinstance(part, binxml.Instance) else part, "name", None)
            if name == "System" and not seen:
                seen = True
                _collect(part, values if part is child else [], [], system)
            else:           # RenderingInfo's Message, Level and so on are the writer's words: named as such
                _collect(part, values if part is child else [], [root] if name == "RenderingInfo" else [], data)
    system.count()
    data.count()
    return system, data


def _first_of(numbers) -> str:
    numbers = list(numbers)
    return ", ".join(map(str, numbers[:10])) + (f" and {len(numbers) - 10} more" if len(numbers) > 10 else "")


class Left:
    """Whole records past the end of a chunk's records (where its header says its free space starts). Windows writes a
    chunk over the one before it in memory, so an exported log can hold there the last records of the chunk before,
    byte for byte, a second time (in 9 of 141 logs exported on Windows 11): those are counted and left out. Any other
    is given, and says where it is from.

    One is no record at all, and is left out too: where the next record does not fit in the chunk, Windows can have
    written that one's time and EventRecordID over the old bytes before it starts a new chunk with it. The old
    record's message then has the new one's time (seen in one of the 141 logs)."""

    def __init__(self, log: bytes = b"") -> None:
        self._log, self._own = log, None
        self.copies = self.given = self.mixed = 0
        self.guessed = 0                    # ANSI strings of the log that are not UTF-8
        self.lost: list = []                # (record header number, its FILETIME) of those that could not be decoded
        self.highest = self.latest = -1     # the log's own highest record header number, and newest FILETIME in one
        # each chunk's first record header number: a chunk's records go on only with one that starts no other
        self.starts = {struct.unpack_from("<Q", log, at + CHUNK_HEADER + 8)[0]
                       for at in range(4096, len(log) - CHUNK_HEADER - 28, CHUNK_SIZE)
                       if log[at:at + 8] == CHUNK_MAGIC and _end(log[at:at + CHUNK_HEADER]) > CHUNK_HEADER
                       and log[at + CHUNK_HEADER:at + CHUNK_HEADER + 4] == RECORD_SIGNATURE}
        self.firsts: set = set()            # (EventRecordID, time) of each chunk's first own record
        self.held: list = []

    def own(self, number: int, written: int) -> None:
        self.highest, self.latest = max(self.highest, number), max(self.latest, written)

    def newer(self, number: int, written: int) -> bool:
        """Whether a record is the log's newest, which its chunk's header does not count yet, and no earlier use's: by its number
        and its time. A new log numbers from 1, and another's leftovers have higher numbers: by the number alone 52 records of
        up to nine days before a log's first were called its newest."""
        return number > self.highest and written >= self.latest      # two records can be of one 100 ns

    def rest(self):
        """The records held back until every chunk was read: those that are not one mixed with a chunk's first."""
        for rec in self.held:
            if (rec.record, rec.time_created) in self.firsts:
                self.given -= 1
                self.mixed += 1
                continue
            if self.newer(rec.number, rec.written):
                rec.recovered = rec.recovered.replace(EARLIER_USE, NEWER)
            yield rec

    def is_copy(self, offset: int, record: bytes) -> bool:
        """Whether the log's own records have this one, at the same place in a chunk."""
        if self._own is None:
            self._own = set()
            for start in range(4096, len(self._log), CHUNK_SIZE):
                chunk = self._log[start:start + CHUNK_SIZE]
                if chunk[:8] == CHUNK_MAGIC and len(chunk) >= CHUNK_HEADER:
                    self._own.update((at, hashlib.sha256(chunk[at:at + size]).digest())
                                     for at, size, _ in _records(chunk, _end(chunk), []) if at < _end(chunk))
        return (offset, hashlib.sha256(record).digest()) in self._own

    def tell(self, problems: list[str]) -> None:
        if self.guessed:
            problems.append(f"{self.guessed} {CODE_PAGE_NOTE} {', '.join(ansi.page().how())}. A log does not record their code page, so where the "
                            f"program that wrote one used another, its letters past plain ASCII are others")
        newer = [n for n, written in self.lost if self.newer(n, written)]
        if newer:
            problems.append(f"{len(newer)} record(s) past the end of a chunk's records, numbered after every other "
                            f"record of the log, could not be decoded: record header number {_first_of(newer)}")
        lost = len(self.lost) - len(newer)
        found = self.copies + self.given + lost + self.mixed
        # (no time where the header's is plainly none: one of a real log said 1617)
        times = sorted(time for n, written in self.lost if not self.newer(n, written)
                       and (time := _filetime(written)) is not None and 2000 <= time.year < 2100)
        when = f"; those were written {times[0]:%Y-%m-%d %H:%M:%S} to {times[-1]:%Y-%m-%d %H:%M:%S} UTC by their headers" if times else ""
        if found:
            problems.append(f"{found} {LEFT_NOTE}: {self.copies} are copies of records the log has, left out; "
                            f"{self.mixed} have the time and number of a record the log has written over another's "
                            f"data, left out; {self.given} are given, and say so in `recovered`; {lost} could "
                            f"not be decoded (what they need was written over){when}")


def _end(chunk: bytes) -> int:
    """Where a chunk's records end, by its header; its own end where that is no offset in it."""
    free, = struct.unpack_from("<I", chunk, 48)
    return free if CHUNK_HEADER <= free <= CHUNK_SIZE else CHUNK_SIZE


def _counted(chunk: bytes, known: set[int]) -> tuple[int, int] | None:
    """The first and last number of the records that a chunk's header counts, of the numbers their own headers have (`known`:
    those found). The header has two such pairs: the records' places in the file, and their EventRecordIDs. In a new log they
    are the same. In one that was cleared, or of a Windows installed from a prepared image, they are not, and a record's
    header has its EventRecordID; in one that was exported (wevtutil epl) it has its place. So the pair is taken that holds
    more of those found. None where neither can be right."""
    pairs = [pair for pair in (struct.unpack_from("<QQ", chunk, 24), struct.unpack_from("<QQ", chunk, 8))
             if pair[0] <= pair[1] < pair[0] + CHUNK_SIZE // 28]
    return max(pairs, key=lambda pair: sum(pair[0] <= n <= pair[1] for n in known), default=None)


def chunk_records(chunk: bytes, number: int, where: str, problems: list[str], short: bool = False,
                  left: Left | None = None):
    """The records of one 64 KiB chunk, checked against its two checksums; what fails goes in `problems`. A record
    that cannot be decoded, or whose header is written over, loses no other record but those that need what it holds
    (see _after_failed). What is found past the end of the chunk's records is counted in `left`."""
    from . import binxml

    _use_own_readers()

    free, records_crc = struct.unpack_from("<II", chunk, 48)
    sound = header_sound(chunk)
    if not sound:
        problems.append(f"{where}: its header fails its checksum")
    checked = free if CHUNK_HEADER <= free <= CHUNK_SIZE and zlib.crc32(chunk[CHUNK_HEADER:free]) == records_crc else 0
    if not short and CHUNK_HEADER <= free <= CHUNK_SIZE and not checked:
        problems.append(f"{where}: its records fail their checksum")
    end, own_left = _end(chunk), left is None
    left = left or Left()
    reader, gaps, failed, why, read = binxml.Reader(chunk), [], [], None, set()
    newest, told, behind = None, 0, 0       # `behind`: of those failed, the ones the chunk's header does not count
    ended = CHUNK_HEADER                    # where the last record ended: one that goes on from it begins there
    for offset, size, header_number in _records(chunk, end, gaps):
        written, = struct.unpack_from("<Q", chunk, offset + 16)
        if offset >= end:
            if left.is_copy(offset, chunk[offset:offset + size]):
                left.copies += 1
                continue
            unread, guessed = reader.unread, reader.guessed
            follows = newest is not None and offset == ended and header_number == newest + 1 and header_number not in left.starts
            newest, ended = header_number if follows else None, offset + size
            try:
                rec = _record(reader.record(offset, size, checked=True), number, reader)
            except Exception as exc:
                reader.unread, reader.guessed = unread, guessed
                if follows:                 # a record of the log's own, so its loss is said as one
                    left.own(header_number, written)
                    failed.append(header_number)
                    why = why or type(exc).__name__
                    _after_failed(reader, chunk, checked)
                    behind += 1
                else:
                    left.lost.append((header_number, written))
                continue
            rec.number, rec.left, rec.written = header_number, not follows, written
            rec.recovered = f"past the end of its chunk's records (byte {end} of it): " + (
                "it follows on from them, so the chunk's header may be behind" if follows else
                EARLIER_USE)
            if follows:
                left.own(header_number, written)
            left.given += rec.left
            yield rec
            continue
        for gap in gaps[told:]:
            if gap[1] > checked:            # as a record that cannot be decoded: its template may be the damaged part
                _distrust(reader, *gap)
        told = len(gaps)
        newest, ended = header_number, offset + size
        left.own(header_number, written)
        try:
            rec = _record(reader.record(offset, size), number, reader)
        except Exception as exc:
            failed.append(header_number)
            why = why or type(exc).__name__
            _after_failed(reader, chunk, checked)
            continue
        # an exported log (wevtutil epl) numbers its record headers from 1 and keeps the live log's EventRecordID in
        # the data (seen on Windows 11), and the file header counts the headers
        rec.number, rec.written = header_number, written
        if not read:
            left.firsts.add((rec.record, rec.time_created))
        read.add(header_number)
        yield rec
    if failed:
        # (said of this chunk alone: "the chunk's later records are not read" was taken for the rest of the log)
        problems.append(f"{where}: {UNDECODED_MARK} ({why}); {len(failed)} not decoded in this one 64 KiB chunk (record "
                        f"header number {_first_of(failed)}): that one, and any after it that use its template or names "
                        f"or are damaged too. The chunk's other records are read, and the log's other chunks are")
    if reader.unread:
        problems.append(f"{where}: {reader.unread} value(s) could not be read as their type: each is given as "
                        f"<not read: ...> with its bytes")
    if gaps:
        problems.append(f"{where}: no whole record in " + _first_of(f"bytes {a} to {b}" for a, b in gaps) +
                        " of it, inside its records: what was there is lost")
    # The chunk header's own count, which holds when a record's header is gone too (a chunk of 65,024 bytes of records
    # holds 2,322 of the smallest). A header behind its records names fewer than were read, which is no loss
    if sound and (counted := _counted(chunk, read.union(failed))):
        first, last = counted
        lost = [n for n in range(first, last + 1) if n not in read]
        if len(lost) > len(failed) - behind:
            problems.append(f"{where}: its header counts records {first} to {last}, and {len(lost)} of them are not "
                            f"read: {_first_of(lost)}")
    left.guessed += reader.guessed
    if own_left:
        left.tell(problems)


def carve(read_at, offsets, problems: list[str], max_chunks: int = 100_000):
    """Records of the chunks at volume `offsets` (where a chunk header was found in free space), read with
    `read_at(offset, length)`. A chunk counts only when its header passes its checksum: the signature alone is often
    a fragment. Each record's `chunk` is the volume offset and `recovered` says where it was carved from."""
    taken = bad = 0
    for offset in offsets:
        if taken >= max_chunks:
            problems.append(f"more than {max_chunks} chunks carved: the rest not read")
            return
        chunk = read_at(offset, CHUNK_SIZE)
        if not header_sound(chunk):
            bad += 1
            continue
        taken += 1
        short = len(chunk) < CHUNK_SIZE
        chunk = chunk + bytes(CHUNK_SIZE - len(chunk))
        for rec in chunk_records(chunk, offset, f"the chunk carved at volume byte {offset}", problems, short):
            rec.recovered = f"carved from free space: a chunk at volume byte {offset}" + (
                f"; {rec.recovered}" if rec.recovered else "")
            yield rec
    if bad:
        problems.append(f"{bad} chunk signature(s) in free space whose header fails its checksum: fragments, not read")


def _record(event, chunk: int, reader) -> Record:
    system, own = _fields(event, reader)
    get = system.get
    when = get("TimeCreated_SystemTime")
    if when is None:
        raise ValueError("no time")         # every record has one: its System element is damaged
    if not isinstance(when, datetime.datetime):
        when = _text_time(when) or when
    if not isinstance(when, datetime.datetime):         # past the year 9999, or a text: Windows gives such an event
        own.put("TimeCreated_SystemTime", when)
        when = None
    data = {k: v for k, v in ((k, _value(v)) for k, v in own.items()) if v is not None}
    sid = _value(get("Security_UserID"))
    return Record(record=_int(get("EventRecordID")),
                  time_created=when, event_id=_int(get("EventID")),
                  level=_int(get("Level")), provider=_value(get("Provider_Name")) or None,
                  channel=_value(get("Channel")) or None, computer=_value(get("Computer")) or None,
                  user_sid=sid or None, data=data, chunk=chunk)


# -- drivers' I/O error log packets ----------------------------------------------------------------------------------

MAJOR_FUNCTIONS = {0x00: "IRP_MJ_CREATE", 0x02: "IRP_MJ_CLOSE", 0x03: "IRP_MJ_READ", 0x04: "IRP_MJ_WRITE",
                   0x0E: "IRP_MJ_DEVICE_CONTROL", 0x0F: "IRP_MJ_INTERNAL_DEVICE_CONTROL", 0x16: "IRP_MJ_POWER",
                   0x1B: "IRP_MJ_PNP"}
IOCTLS = {0x2C05C: "IOCTL_CDROM_EXCLUSIVE_ACCESS"}
SEVERITIES = ("success", "informational", "warning", "error")      # an NTSTATUS-style code's top two bits
STATUSES = {0xC0000001: "STATUS_UNSUCCESSFUL", 0xC0000010: "STATUS_INVALID_DEVICE_REQUEST",
            0xC000009C: "STATUS_DEVICE_DATA_ERROR", 0xC0000185: "STATUS_IO_DEVICE_ERROR", 0x80000011: "STATUS_DEVICE_BUSY",
            0xC00000B5: "STATUS_IO_TIMEOUT", 0xC000000E: "STATUS_NO_SUCH_DEVICE"}


def decode(record: Record) -> str | None:
    """What an event's data says, in words, where its layout is known: a driver's I/O error log packet (io_packet), an
    event whose strings are known (_STRINGS: Windows NT to XP's .evt records keep their insertion strings in a list),
    or one whose named fields are (_FIELDS: an EVTX record's EventData)."""
    said = io_packet(record)
    if said is not None:
        return said
    key = ((record.provider or "").lower(), record.event_id)
    data = record.data if isinstance(record.data, dict) else {}
    strings = data.get("Data")
    try:
        if key in _STRINGS and isinstance(strings, list):
            return _STRINGS[key]([str(s) for s in strings])
        if key in _FIELDS:
            return _FIELDS[key]({k: v for k, v in data.items() if isinstance(k, str)})
    except (IndexError, KeyError, ValueError, TypeError):
        return None
    return None


def _dhcp_1007(strings: list[str]) -> str | None:
    """Windows 2000 to XP's Dhcp 1007: "Your computer has automatically configured the IP address for the Network Card
    with network address %1. The IP address being used is %2." (the cdexp MCP server's round 37)."""
    mac, address = strings[0].strip(), strings[1].strip()
    if not re.fullmatch(r"[0-9A-Fa-f]{12}", mac):
        return None
    shown = ":".join(mac[i:i + 2] for i in range(0, 12, 2)).upper()
    apipa = " (169.254.0.0/16: an address the card gave itself, as Windows does when no DHCP server answers; " \
            "APIPA)" if address.startswith("169.254.") else ""
    # (the event names the card by its MAC address only: no adapter name or GUID is in it, so which adapter it was
    # comes from elsewhere, e.g. the registry's network cards or Tcpip 4201 by time; the MCP server's round r1113)
    # its vendor, as a BSSID's is given (the MCP server's round r1218), or why none is named
    from . import macaddr

    info = macaddr.describe(mac) or {}
    vendor = (f" (vendor {info['vendor']}, by {info['vendor_from']})" if info.get("vendor") else
              f" (no vendor named: {info.get('vendor_from')})")
    return (f"the network card with MAC address {shown}{vendor} configured its IP address itself: {address}{apipa}. "
            f"The event names no adapter, only that MAC address")




def time_peers(source: str) -> tuple[str, str, str, str, str] | None:
    """(name, peer mode, flags, this machine's address, the server's) of W32Time's time source as XP writes it,
    "time.windows.com (ntp.m|0x1|192.168.1.111:123->207.46.130.100:123)"; None for any other form."""
    source = source.strip()
    # split by hand, not with a regular expression: the string is the evidence's, and a pattern with two groups that
    # can both hold "-" and ">" backtracks quadratically over a long crafted one (the commit security review)
    name, _, rest = source.partition(" (")
    parts = rest[:-1].split("|") if len(source) <= 512 and rest.endswith(")") else []
    if not name or len(parts) != 3 or "->" not in parts[2] or any(c in name for c in " (") or ")" in rest[:-1]:
        return None
    how, flags, peers = parts
    local, _, remote = peers.partition("->")
    return name, how, flags, local.strip(), remote.strip()


def _time_source(source: str) -> str:
    """W32Time's time source in words: the name, and the addresses (this machine's, then the server's) where it has
    them."""
    found = time_peers(source)
    if found is None:
        return source.strip()
    name, how, flags, local, remote = found
    return f"{name} (this machine {local}, the server {remote}; W32Time's peer mode and flags: {how}, {flags})"


def _w32time_35(strings: list[str]) -> str | None:
    """W32Time 35, Windows 2000 to XP: "The time service is now synchronizing the system time with the time source
    %1." (the cdexp MCP server's eval runs of 2026-11-04, the CFReDS Hacking Case's SysEvent.Evt)."""
    return f"the time service began setting the clock from the time source {_time_source(strings[0])}"


def _tcpip_4201(strings: list[str]) -> str | None:
    """Tcpip 4201, Windows 2000 to XP: "The system detected that network adapter %2 was connected to the network, and
    has initiated normal operation over the network adapter." %2 is the adapter's device, \\DEVICE\\TCPIP_{GUID}, whose
    GUID names the adapter in the registry (`network`)."""
    device = strings[1].strip()
    prefix = "\\DEVICE\\TCPIP_"    # outside the f-string: a backslash inside one is a syntax error before Python 3.12
    if not device.upper().startswith(prefix):
        return None
    return f"network adapter {device[len(prefix):]} connected to the network ({device})"


def tcpip_device(record: Record) -> str | None:
    """A Tcpip 4201 record's adapter, \\DEVICE\\TCPIP_{GUID}, or None."""
    data = record.data if isinstance(record.data, dict) else {}
    strings = data.get("Data")
    if not isinstance(strings, list) or len(strings) < 2:
        return None
    device = str(strings[1]).strip()[:200]
    return device if device.upper().startswith("\\DEVICE\\TCPIP_") else None


def _workstation_3260(strings: list[str]) -> str | None:
    """Workstation 3260, Windows 2000 to XP: "This computer has been successfully joined to %1 '%2'.", %1 "domain" or
    "workgroup" (the Hacking Case: ["workgroup", "EVIL"])."""
    kind, name = strings[0].strip(), strings[1].strip()
    if kind.lower() not in ("domain", "workgroup"):
        return None
    return f"this computer joined the {kind.lower()} {name}"


def _eventlog_6011(strings: list[str]) -> str | None:
    """EventLog 6011: "The NetBIOS name and DNS host name of this machine have been changed from %1 to %2." (the
    Hacking Case: from MACHINENAME, the name Windows' setup gave it, to N-1A9ODN6ZXK4LQ)."""
    return f"the computer's name was changed from {strings[0].strip()} to {strings[1].strip()}"


_STRINGS = {("dhcp", 1007): _dhcp_1007, ("tcpip", 4201): _tcpip_4201, ("w32time", 35): _w32time_35, ("workstation", 3260): _workstation_3260,
            ("eventlog", 6011): _eventlog_6011}

# -- Security logons, Vista and later (Microsoft-Windows-Security-Auditing; the field names are Microsoft's schema,
# learn.microsoft.com/windows/security/threat-protection/auditing/event-4624 and its siblings) --------------------

LOGON_TYPES = {0: "system (the System account alone, as when Windows starts)", 2: "interactive (at the keyboard)", 3: "network (a share, or another network service)",
               4: "batch (a scheduled task)", 5: "service", 7: "unlock", 8: "network, password sent in clear text",
               9: "new credentials (runas /netonly)", 10: "remote interactive (Remote Desktop)",
               11: "cached interactive (domain credentials cached on this machine)",
               12: "cached remote interactive", 13: "cached unlock"}
LOGON_FAILURES = {0xC000005E: "no logon server could be reached", 0xC0000064: "no such user name", 0xC000006A: "wrong password",
                  0xC000006D: "bad user name or authentication information", 0xC000006E: "an account restriction",
                  0xC000006F: "outside the account's logon hours", 0xC0000070: "not from this workstation",
                  0xC0000071: "the password has expired", 0xC0000072: "the account is disabled",
                  0xC0000133: "the clock here and the domain controller's are too far apart",
                  0xC000015B: "this logon type is not granted to the account",
                  0xC000018A: "the computer has no trust secret for the domain",
                  0xC000018C: "the trust between the domains failed", 0xC000018D: "the trust between the computer and its domain failed",
                  0xC0000192: "the Netlogon service was not started", 0xC0000193: "the account has expired",
                  0xC0000224: "the password must be changed first", 0xC0000234: "the account is locked out",
                  0xC0000413: "an authentication firewall does not let the account sign in to this computer"}


def _given(value) -> str | None:
    """A field's value, None where Windows writes none ("-", empty)."""
    text = "" if value is None else str(value).strip()
    return None if text in ("", "-") else text


def _account(fields: dict, prefix: str) -> str | None:
    user, domain = _given(fields.get(f"{prefix}UserName")), _given(fields.get(f"{prefix}DomainName"))
    return None if user is None else f"{domain}\\{user}" if domain else user


def _logon_type(fields: dict) -> str | None:
    value = _given(fields.get("LogonType"))
    if value is None:
        return None
    number = int(value, 0)
    return f"logon type {number}, {LOGON_TYPES[number]}" if number in LOGON_TYPES else f"logon type {number}"


def _source(fields: dict) -> str | None:
    address, port = _given(fields.get("IpAddress")), _given(fields.get("IpPort"))
    workstation = _given(fields.get("WorkstationName"))
    parts = []
    if address is not None:
        parts.append(f"from {address}" + (f" port {port}" if port not in (None, "0") else ""))
    if workstation is not None:
        parts.append(f"workstation {workstation}")
    return ", ".join(parts) or None


def _logon_id(fields: dict) -> str | None:
    value = _given(fields.get("TargetLogonId"))
    return None if value is None else f"logon ID {value}"


LOGON_EVENTS = (4624, 4625, 4634, 4647, 4648)


def header_time(record: Record) -> int | None:
    """The time in the record's header, ns since 1970, where it is not the one the event has: Windows writes one time in both (so in all
    52,872 records of the logs of two Windows systems). None where they are the same, or the log has no such time."""
    if record.written < 0:
        return None
    ns, own = (record.written - FILETIME_EPOCH) * 100, getattr(record.time_created, "ns", None)
    return None if own is not None and ns == own // 100 * 100 else ns


def logon_fields(record: Record) -> dict:
    """A Security log logon event's account (DOMAIN\\user: the one logged on, off or failed; for 4648 the account
    whose credentials were used), logon type (number and words) and source address, as columns of their own (the
    MCP server's round r1219: a filter on decoded's text took out every 4624, as each names SYSTEM somewhere). All
    None for any other event."""
    empty = {"account": None, "logon_type": None, "logon_address": None}
    if (record.provider or "").lower() != SECURITY or record.event_id not in LOGON_EVENTS:
        return empty
    data = record.data if isinstance(record.data, dict) else {}
    fields = {k: v for k, v in data.items() if isinstance(k, str)}
    try:
        kind = _logon_type(fields)
    except (ValueError, TypeError):
        kind = None
    return {"account": _account(fields, "Target"), "logon_type": kind, "logon_address": _given(fields.get("IpAddress"))}


def _logon_session(record: Record | None) -> dict | None:
    """A Security 4624's fields, or None for any other record."""
    if record is None or record.event_id != 4624 or (record.provider or "").lower() != SECURITY:
        return None
    return {k: v for k, v in record.data.items() if isinstance(k, str)} if isinstance(record.data, dict) else None


LINKED_WITHIN = datetime.timedelta(seconds=2)       # two sessions of one logon: 12 to 38 microseconds apart where seen


def second_of_logon(record: Record, before: Record | None) -> bool:
    """Whether `record` is the second 4624 of the logon whose first is `before`, the record read just before it. The
    next record number and the same account, logon type and process, with a logon ID of its own; then each naming the
    other (TargetLinkedLogonId, Windows 10 and later), or, where neither has that field, the very same time. Strict,
    as the fields are the log's and a log can be edited: one record naming another is not a pair (the commit security
    review). Seen so for all 12 pairs of a real Windows 7 log, and for no other two logons in it."""
    fields, first = _logon_session(record), _logon_session(before)
    if fields is None or first is None or None in (record.record, before.record, record.time_created,
                                                   before.time_created) or record.record != before.record + 1:
        return False
    own, other = _given(fields.get("TargetLogonId")), _given(first.get("TargetLogonId"))
    if own is None or other is None or own == other or not all(
            _given(fields.get(name)) is not None and fields.get(name) == first.get(name)
            for name in ("TargetUserName", "TargetDomainName", "LogonType", "ProcessId")):
        return False
    names, named = _given(fields.get("TargetLinkedLogonId")), _given(first.get("TargetLinkedLogonId"))
    if names is None and named is None:
        return record.time_created == before.time_created
    return names == other and named == own and abs(record.time_created - before.time_created) <= LINKED_WITHIN


def linked_logon(record: Record, before: Record | None, after: Record | None) -> str | None:
    """For a 4624 that is one of the two records of one logon, the other one: Windows can give one logon two
    sessions, one elevated and one not (an administrator's, for one), and logs each (the MCP server's round r1224: every logon was there twice, and
    nothing said why). Windows 10 and later name the other session (TargetLinkedLogonId, "0x0" for none); before
    that it is told from the records beside it, and said to be. `before` or `after`: the record that
    makes the pair with it, as with_linked_logon found (second_of_logon)."""
    fields = _logon_session(record)
    if fields is None:
        return None
    named = _given(fields.get("TargetLinkedLogonId"))
    if named is not None:
        try:
            if int(named, 0) == 0:
                return None
        except ValueError:
            return None
        beside = next((r.record for r in (before, after) if (f := _logon_session(r)) is not None
                       and _given(f.get("TargetLogonId")) == named and r.record is not None), None)
        kind = {"%%1842": "; this one is elevated", "%%1843": "; this one is not elevated"}.get(
            _given(fields.get("ElevatedToken")), "")
        return f"logon ID {named}" + (f", record {beside}" if beside is not None else "") + \
            f" (named by this record's TargetLinkedLogonId{kind})"
    for other in (before, after):
        if other is not None:
            return (f"logon ID {_given(other.data.get('TargetLogonId'))}, record {other.record} (likely: the next "
                    f"record, with the same time, account, type and process)")
    return None


def with_linked_logon(records):
    """(record, linked_logon of it, "first" or "second" of a matched pair or None) of each record, in order, holding
    one back to see the one after it. A record is in one pair at most: three alike in a row are a pair and another."""
    before = held = None
    second = False
    for record in itertools.chain(records, [None]):
        if held is not None:
            follows = not second and record is not None and second_of_logon(record, held)
            yield held, linked_logon(held, before if second else None, record if follows else None), \
                "second" if second else "first" if follows else None
            second = follows
        before, held = held, record


def _security_4624(fields: dict) -> str | None:
    """4624: an account was successfully logged on."""
    who = _account(fields, "Target")
    if who is None:
        return None
    process = _given(fields.get("ProcessName"))
    return "; ".join(filter(None, [f"{who} logged on", _logon_type(fields), _source(fields),
                                   f"by {process}" if process else None, _logon_id(fields)]))


def _security_4625(fields: dict) -> str | None:
    """4625: an account failed to log on. Status, or SubStatus where it says more, is the reason."""
    who = _account(fields, "Target") or "an account (no name given)"
    status, sub = (_given(fields.get(name)) for name in ("Status", "SubStatus"))
    code = int(sub, 0) if sub is not None and int(sub, 0) else int(status, 0) if status is not None else 0
    reason = f"{LOGON_FAILURES.get(code, 'status')} ({code:#010x})" if code else None
    return "; ".join(filter(None, [f"{who} failed to log on", reason, _logon_type(fields), _source(fields)]))


def _security_4634(fields: dict) -> str | None:
    """4634: an account was logged off (its TargetLogonId pairs it with its 4624)."""
    who = _account(fields, "Target")
    return None if who is None else "; ".join(filter(None, [f"{who} logged off", _logon_type(fields),
                                                           _logon_id(fields)]))


def _security_4647(fields: dict) -> str | None:
    """4647: the user began logging off (an interactive logoff they asked for)."""
    who = _account(fields, "Target")
    return None if who is None else "; ".join(filter(None, [f"{who} logged off (asked to)", _logon_id(fields)]))


def _security_4648(fields: dict) -> str | None:
    """4648: a logon was attempted with explicit credentials (runas, a mapped drive with another account)."""
    who, as_whom = _account(fields, "Subject"), _account(fields, "Target")
    if as_whom is None:
        return None
    server, process = _given(fields.get("TargetServerName")), _given(fields.get("ProcessName"))
    return "; ".join(filter(None, [f"{who or 'an account'} used the credentials of {as_whom}",
                                   f"for {server}" if server else None, _source(fields),
                                   f"by {process}" if process else None]))


def _defender_threat(fields: dict, what: str) -> str | None:
    """Defender's detection events, from their EventData's named fields: the threat, its severity and category, what
    found it (Real-Time Protection, a scan), the path as Defender writes it (with its "file:_" prefix, several joined
    by ";"), who and which process, the action, and the error where the code is not 0. The MCP server's round r1203.
    Checked on the Africa DFIR CTF 2021 Windows 10 image's Defender/Operational log (Trojan:JS/CoinHive.A detected,
    1116, and quarantined, 1117, by Real-Time Protection), whose field names are Microsoft's documented ones."""
    threat = _given(fields.get("Threat Name"))
    if threat is None:
        return None
    kind = ", ".join(filter(None, [_given(fields.get("Severity Name")), _given(fields.get("Category Name"))]))
    action, error = _given(fields.get("Action Name")), _given(fields.get("Error Description"))
    code = _given(fields.get("Error Code"))
    if code is not None and code.lower() in ("0x00000000", "0x0", "0"):
        error = None                    # "The operation completed successfully.": no error
    user, process = _given(fields.get("Detection User")), _given(fields.get("Process Name"))
    path, source = _given(fields.get("Path")), _given(fields.get("Source Name"))
    return "; ".join(filter(None, [
        f"{what} {threat}" + (f" ({kind})" if kind else ""), f"by {source}" if source else None,
        f"path {path}" if path else None,
        f"user {user}" if user else None, f"process {process}" if process and process != "Unknown" else None,
        f"action {action}" if action and action != "Not Applicable" else None,
        f"error {error}" + (f" ({code})" if code else "") if error and what != "detected" else None]))


def _defender_5007(fields: dict) -> str | None:
    """5007: Defender's configuration changed; the registry value before and after, as Defender writes them."""
    old, new = _given(fields.get("Old Value")), _given(fields.get("New Value"))
    if old is None and new is None:
        return None
    return f"Defender's configuration changed: {old or '(none)'} -> {new or '(none)'}"


SECURITY = "microsoft-windows-security-auditing"
DEFENDER = "microsoft-windows-windows defender"
_FIELDS = {(SECURITY, 4624): _security_4624, (SECURITY, 4625): _security_4625, (SECURITY, 4634): _security_4634,
           (SECURITY, 4647): _security_4647, (SECURITY, 4648): _security_4648,
           (DEFENDER, 1116): lambda f: _defender_threat(f, "detected"),
           (DEFENDER, 1117): lambda f: _defender_threat(f, "acted on"),
           (DEFENDER, 1118): lambda f: _defender_threat(f, "action failed (non-critical) on"),
           (DEFENDER, 1119): lambda f: _defender_threat(f, "action failed (critical) on"),
           (DEFENDER, 5007): _defender_5007}


def io_packet(record: Record) -> str | None:
    """A driver event's binary data, when it is the IO_ERROR_LOG_PACKET the driver logged (its error code's low word
    is the event ID): the request, the control code, the final status and the dump data, in words. CD-ROM 133 with
    IOCTL_CDROM_EXCLUSIVE_ACCESS names the caller that asked for the drive alone (burning programs do, while they
    write), which the event's own text does not."""
    raw = record.data.get("Binary") if isinstance(record.data, dict) else None
    try:
        data = bytes.fromhex(raw) if isinstance(raw, str) else None
    except ValueError:
        return None
    if not data or len(data) < 0x28:
        return None
    major, _retry, dump_size, _strings, _offset, _category = struct.unpack_from("<BBHHHH", data, 0)
    error, _unique, status, _sequence, ioctl = struct.unpack_from("<IIIII", data, 0x0C)
    if record.event_id is None or error & 0xFFFF != record.event_id:
        return None
    dump = data[0x28:0x28 + min(dump_size, len(data) - 0x28)]
    head = dump.split(b"\0", 1)[0]
    # text only when it is plain ASCII: a binary dump (Serial 2's port address, 78 fe ...) read as text gave 'x\ufffd'
    caller = head.decode("ascii") if len(head) >= 2 and all(0x20 <= b < 0x7F for b in head) else None
    if not (major or ioctl or status or dump.strip(b"\0")):
        # Nothing past the event's own code: a driver that logs an event (Tcpip 4201's "adapter connected", Win32k
        # 240) fills a packet and leaves the rest zero, and IRP_MJ_CREATE (0) and status 0 are those zeros, not a
        # request (the cdexp MCP server's eval round r1104, on the Hacking Case's SysEvent.Evt)
        return None
    parts = []
    if major or ioctl:                      # 0 alone is the zero default, not IRP_MJ_CREATE
        parts.append(MAJOR_FUNCTIONS.get(major, f"major function {major:#x}"))
    if ioctl:
        parts.append(f"{IOCTLS.get(ioctl, 'control code')} ({ioctl:#x})")
    parts.append(f"final status {status:#x}" + (f" ({STATUSES[status]})" if status in STATUSES else ""))
    said = f"the driver's event packet (IO_ERROR_LOG_PACKET, {SEVERITIES[error >> 30]}): " + ", ".join(parts)
    if ioctl == 0x2C05C and caller is not None:
        # The caller name is the friendly name the locking program gives (CDROM_EXCLUSIVE_LOCK; IMAPI2 takes the lock
        # for its writes under the name set with put_ClientName). "Windows" names no other program, as Windows' own
        # burning would, but the documentation does not say which name Explorer gives, and any program can give any
        # name: an inference, said as one (the cdexp MCP server's round 28 asked for "Windows' own disc burning").
        whose = (" (a name the locking program chooses; \"Windows\" names no other program, as Windows' own disc "
                 "burning through IMAPI2 would: an inference)" if caller.strip().lower() == "windows" else
                 " (the friendly name the locking program gives)")
        said = (f"exclusive access to the drive asked for by the caller named {caller!r}{whose} "
                f"(IOCTL_CDROM_EXCLUSIVE_ACCESS; burning programs take it while they write); " + said)
    elif caller is not None:
        said += f"; dump data {caller!r}"
    elif dump.strip(b"\0"):
        said += f"; dump data (binary) {dump[:16].hex()}" + ("..." if len(dump) > 16 else "")
    return said
