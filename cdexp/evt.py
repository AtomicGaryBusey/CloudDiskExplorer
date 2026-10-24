"""Windows NT to XP and Server 2003 event logs (.evt): the records, as evtx.Record rows.

Written from Microsoft's EVENTLOGRECORD documentation (winnt.h) and Joachim Metz's description of the format
(libevt, "Windows Event Log (EVT) format"), used as descriptions only. A file is a 48-byte header ("LfLe"), then a
circular buffer of records: the header's start and end offsets bound the live ones, oldest first, and a record that
reaches the end of the file goes on after the header. Each record starts with its length and "LfLe" and ends with
its length again. An end-of-file record (0x11111111 0x22222222 0x33333333 0x44444444) follows the newest; when the
header is marked dirty (the log was not closed cleanly), the offsets are taken from that record instead.

Records the live range does not include (dropped as the log wrapped, or written after a header that was never
updated) stay in the file until they are written over; whole ones are recovered, and marked so.
"""

from __future__ import annotations

import datetime
import struct

from .evtx import Record

HEADER = 0x30
SIGNATURE = b"LfLe"
RECORD = struct.Struct("<II IIIIHHHHIIIIII")   # 56 bytes: EVENTLOGRECORD up to DataOffset
EOF_MARK = struct.pack("<IIIII", 0x28, 0x11111111, 0x22222222, 0x33333333, 0x44444444)
MAX_RECORD = 0x80000            # Windows allows 0x7FFFF bytes of strings and data in one record
MAX_RECORDS = 2_000_000
DIRTY, WRAPPED = 0x1, 0x2
TYPES = {0: "Success", 1: "Error", 2: "Warning", 4: "Information", 8: "Audit Success", 16: "Audit Failure"}
LEVELS = {1: 2, 2: 3, 4: 4, 0: 4, 8: 0, 16: 0}  # as evtx's levels: error 2, warning 3, information 4, audits 0
CHANNELS = {"appevent": "Application", "secevent": "Security", "sysevent": "System"}


def is_evt(data: bytes) -> bool:
    return len(data) >= HEADER and data[4:8] == SIGNATURE and struct.unpack_from("<I", data, 0)[0] == HEADER


def channel_of(name: str) -> str:
    stem = name.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    return CHANNELS.get(stem.lower(), stem)


def _sid(raw: bytes) -> str | None:
    if len(raw) < 8 or raw[0] != 1 or len(raw) < 8 + 4 * raw[1]:
        return None
    authority = int.from_bytes(raw[2:8], "big")
    subs = struct.unpack_from(f"<{raw[1]}I", raw, 8)
    return "S-1-" + "-".join(map(str, (authority, *subs)))


def _utf16z(raw: bytes, at: int, end: int) -> tuple[str, int]:
    """The NUL-terminated UTF-16LE string at `at`, and the offset after its NUL."""
    i = at
    while i + 1 < end and raw[i:i + 2] != b"\0\0":
        i += 2
    return raw[at:i].decode("utf-16-le", "replace"), i + 2


def decode(raw: bytes, channel: str, offset: int, recovered: str | None = None) -> Record | None:
    """One record's bytes (its whole length, unwrapped) as a Record, or None when they are not one."""
    if len(raw) < RECORD.size + 4:
        return None
    (length, sig, number, generated, written, event_id, kind, strings, category, _flags, _closing, string_at,
     sid_length, sid_at, data_length, data_at) = RECORD.unpack_from(raw)
    if sig != 0x654C664C or length != len(raw) or struct.unpack_from("<I", raw, length - 4)[0] != length:
        return None
    body = length - 4
    source, after = _utf16z(raw, RECORD.size, body)
    computer, _ = _utf16z(raw, after, body)
    texts, at = [], string_at
    for _ in range(strings):
        if not RECORD.size <= at < body:
            break
        text, at = _utf16z(raw, at, body)
        texts.append(text)
    data: dict = {"Data": texts}
    if data_length and RECORD.size <= data_at and data_at + data_length <= body:
        data["Binary"] = raw[data_at:data_at + data_length].hex()
    data["EventType"] = TYPES.get(kind, f"type {kind}")
    data["Category"] = category
    data["TimeWritten"] = datetime.datetime.fromtimestamp(written, datetime.timezone.utc).isoformat()
    if event_id >> 16:      # Event Viewer shows the low word; the rest is the severity, customer and facility bits
        data["EventIdentifier"] = f"{event_id:#010x}"
    sid = _sid(raw[sid_at:sid_at + sid_length]) if sid_length and RECORD.size <= sid_at \
        and sid_at + sid_length <= body else None
    return Record(record=number, time_created=datetime.datetime.fromtimestamp(generated, datetime.timezone.utc),
                  event_id=event_id & 0xFFFF, level=LEVELS.get(kind), provider=source or None, channel=channel,
                  computer=computer or None, user_sid=sid, data=data, chunk=offset, recovered=recovered)


def read(data: bytes, problems: list[str], channel: str = ""):
    """Every record in a .evt file's contents: the live ones in the order logged, then whole records outside the live
    range (recovered). Problems (a dirty header, a damaged record) are appended to `problems`."""
    if not is_evt(data):
        problems.append("not an EVT event log (no LfLe header)")
        return
    size = len(data)
    start, end, current, oldest, _max, flags = struct.unpack_from("<IIIIII", data, 0x10)
    if flags & DIRTY:
        found = data.find(EOF_MARK, HEADER)
        if found >= 0 and found + 0x28 <= size:
            start, end, current, oldest = struct.unpack_from("<IIII", data, found + 20)
            problems.append("the header is marked dirty (the log was not closed cleanly): the live records are "
                            "bounded by its end-of-file record instead")
        else:
            problems.append("the header is marked dirty and no end-of-file record was found: its offsets are used")

    def take(at: int, n: int) -> bytes:
        """`n` bytes from `at`, going on after the header at the end of the file (the circular buffer)."""
        out = data[at:at + n]
        if len(out) < n:
            out += data[HEADER:HEADER + n - len(out)]
        return out

    live: set[tuple[int, int]] = set()
    starts: set[int] = set()
    pos, count, walked = start, 0, 0
    if HEADER <= start < size and HEADER <= end <= size:
        while pos != end and count < MAX_RECORDS:
            if walked > size - HEADER:  # once round the buffer without reaching the end offset: lengths are wrong
                problems.append(f"the live records do not end at the header's end offset ({end}): read once round")
                break
            if size - pos < 4:          # too little room left for a length: the next record is after the header
                walked += size - pos
                pos = HEADER
                continue
            head = take(pos, 8)
            if head == EOF_MARK[:8]:
                break
            length = struct.unpack_from("<I", head)[0]
            if not RECORD.size + 4 <= length <= MAX_RECORD or head[4:8] != SIGNATURE:
                problems.append(f"no record where one should start (byte {pos}): the live records stop there")
                break
            record = decode(take(pos, length), channel, pos)
            if record is None:
                problems.append(f"a damaged record at byte {pos}: the live records stop there")
                break
            starts.add(pos)
            live.add((record.record, int(record.time_created.timestamp())))
            count += 1
            yield record
            pos += length
            walked += length
            if pos >= size:
                pos = HEADER + (pos - size)
    elif start or end:
        problems.append(f"the header's live range ({start} to {end}) is outside the file: no live records read")
    if count >= MAX_RECORDS:
        problems.append(f"more than {MAX_RECORDS} records: the rest not read")
        return
    # Whole records outside the live range: each begins with its length and "LfLe" and ends with its length. A
    # candidate is copied and decoded only when its two lengths agree, never when it starts inside a record already
    # taken, and the bytes decoded are capped at twice the file's size, so crafted overlaps cannot multiply the work.
    budget = 2 * size + MAX_RECORD
    covered = HEADER                  # the end of the last record taken here
    at = data.find(SIGNATURE, HEADER + 4)
    while at >= 0 and count < MAX_RECORDS:
        begin = at - 4
        if begin >= covered and begin not in starts:
            length = struct.unpack_from("<I", data, begin)[0]
            if RECORD.size + 4 <= length <= MAX_RECORD and begin + length <= size \
                    and struct.unpack_from("<I", data, begin + length - 4)[0] == length:
                if budget < length:
                    problems.append("more overlapping record candidates than a log holds: the search for recovered "
                                    "records stopped")
                    return
                budget -= length
                record = decode(data[begin:begin + length], channel, begin,
                                "outside the log's live records: dropped as it wrapped, or not yet counted")
                if record is not None:
                    covered = begin + length
                    key = (record.record, int(record.time_created.timestamp()))
                    if key not in live:
                        live.add(key)
                        count += 1
                        yield record
                    at = data.find(SIGNATURE, covered + 4)
                    continue
        at = data.find(SIGNATURE, at + 4)
