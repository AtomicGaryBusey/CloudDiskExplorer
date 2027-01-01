"""macOS Biome: the event streams macOS keeps of what was used and when (Biome replaced KnowledgeC's app usage from
macOS 14; on a macOS 27.0.1 VM, knowledgeC.db held 34 rows, the backlight and a few app activities). Each stream is a
folder, STREAM/local/ (and local/tombstone/ for segments retired), of SEGB segment files named by their creation in
microseconds; a user's in ~/Library/Biome/streams/restricted, the machine's in /private/var/db/biome/streams/restricted.

The SEGB layouts follow Alex Caithness's description (ccl-segb, CCL Forensics, MIT): no code is copied.

- Version 2 (macOS 14 and later; the VM's): a 32-byte header, "SEGB", the trailer's entry count (i32), the segment's
  creation (a Cocoa time: seconds from 2001-01-01, double). Records follow from byte 32, each a u32 CRC-32 of its
  payload, an i32, and the payload, 4-byte aligned. At the file's end, a trailer of 16-byte entries: the record's end
  (from byte 32), its state (1 written, 3 deleted, 4 empty) and when it was written (Cocoa time).
- Version 1 (macOS 13 and earlier; no sample here: read as described, not checked on a real file): a 56-byte header
  whose u32 at 0 is where the records end and whose last 4 bytes are "SEGB"; records from 56, each with a 32-byte
  header (length i32, state i32, two Cocoa times, CRC-32 of the payload, i32), 8-byte aligned.

A deleted record (state 3) keeps its place, and its bytes were cleared to zeros (four of four on the VM, so their
CRC no longer matches). Each payload is a protobuf message of the stream's own type, with no schema on disk. It is decoded generically (field
number: value) for every stream; for the streams below, whose fields were read against what the VM did, the
meaningful ones are named (an app's bundle ID, a time, a URL):

- App.InFocus (a user's): 4 when (Cocoa), 6 the app's bundle ID, 3 1 when it came into focus and 0 when it left,
  9 and 10 its version and build. Each app's "came" is followed by its "left" at the same moment the next app's came.
- _DKEvent.App.InFocus (the machine's): 2 and 3 the focus's start and end, 4.3 the bundle ID: the same intervals.
- App.WebUsage: 2 when, 4 the URL, 5 its domain, 6 the browser's bundle ID, 3 a state, named from what the VM
  showed (inferred, not documented): 3 "active" when a page loads or the browser comes back into focus (each load
  within 0.15 s of the visit in Safari's History.db), 1 "left" when the next page's 3 begins, 2 "inactive" when the
  browser leaves focus (three of the four 2s within 10 ms of App.InFocus's "left focus"; the fourth with no focus
  change).
- _DKEvent.Safari.History: 2 when, 4.3 the URL, 6.2 the browser: Safari's own History.db has the same visits.
- App.MenuItem: 1 the app's bundle ID, 3 the menu item's title; the time is the record's.
"""

from __future__ import annotations

import json
import struct
import zlib

COCOA_EPOCH = 978_307_200          # 2001-01-01 in Unix seconds
MAGIC = b"SEGB"
MAX_SEGMENT = 64 << 20
MAX_RECORDS = 1_000_000
MAX_DEPTH = 16
STATES = {1: "written", 3: "deleted", 4: "empty"}
ROOTS = ("/Library/Biome/streams/", "/private/var/db/biome/streams/")


def cocoa_ns(value) -> int | None:
    """A Cocoa time (seconds from 2001, a double) in ns since 1970; None outside 1990-2100."""
    if not isinstance(value, float) or not -347_000_000 < value < 3_124_000_000:
        return None
    return round((value + COCOA_EPOCH) * 1_000_000) * 1000     # a double holds about 0.1 µs at these dates


# -- SEGB -------------------------------------------------------------------------------------------

def records(data: bytes, notes: list):
    """(index, state, written (Cocoa seconds), crc_ok, payload) of each record of a SEGB segment, v1 or v2."""
    if len(data) >= 56 and data[52:56] == MAGIC and data[:4] != MAGIC:
        yield from _v1(data, notes)
    elif data[:4] == MAGIC and len(data) >= 32:
        yield from _v2(data, notes)
    else:
        notes.append("not a SEGB segment")


def _v2(data: bytes, notes: list):
    count, = struct.unpack_from("<i", data, 4)
    if not 0 <= count <= min(MAX_RECORDS, (len(data) - 32) // 16):
        notes.append(f"a trailer of {count} entries does not fit the segment")
        return
    trailer = []
    for k in range(count):
        end, state, written = struct.unpack_from("<iid", data, len(data) - 16 * (count - k))
        if state in STATES and 0 <= end <= len(data) - 16 * count - 32:
            trailer.append((end, k, state, written))
    trailer.sort()
    pos, previous = 32, None
    for end, k, state, written in trailer:
        if state == 4:
            continue
        if previous is not None and end == previous[0]:    # the same record again, as later marked
            yield k, STATES[state], written, previous[1], previous[2]
            continue
        if end + 32 - pos < 8:
            continue
        raw = data[pos:end + 32]
        crc, = struct.unpack_from("<I", raw)
        payload = bytes(raw[8:])
        previous = (end, zlib.crc32(payload) == crc, payload)
        yield k, STATES[state], written, previous[1], payload
        pos = end + 32 + (-end % 4)


def _v1(data: bytes, notes: list):
    end_of_data = min(struct.unpack_from("<I", data)[0], len(data))
    pos, k = 56, 0
    while pos + 32 <= end_of_data and k < MAX_RECORDS:
        length, state, written, _second, crc, _ = struct.unpack_from("<iiddIi", data, pos)
        if length < 0 or pos + 32 + length > end_of_data:
            notes.append(f"a record at {pos} runs past the data's end: the rest not read")
            return
        payload = bytes(data[pos + 32:pos + 32 + length])
        yield k, STATES.get(state, f"state {state}"), written, zlib.crc32(payload) == crc, payload
        k += 1
        pos += 32 + length
        pos += -pos % 8


# -- protobuf, without a schema --------------------------------------------------------------------

def _varint(b: bytes, i: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        if i >= len(b) or shift > 63:
            raise ValueError("varint runs past the message")
        byte = b[i]
        i += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, i


def decode(b: bytes, depth: int = 0) -> list:
    """[(field, value), ...] of a protobuf message: an int, a float (fixed64 as a double, fixed32 as a float), text
    (printable UTF-8), a nested message, or hex. ValueError where the bytes are not one."""
    out, i = [], 0
    while i < len(b):
        key, i = _varint(b, i)
        field, wire = key >> 3, key & 7
        if field == 0:
            raise ValueError("field 0")
        if wire == 0:
            value, i = _varint(b, i)
        elif wire == 1:
            if i + 8 > len(b):
                raise ValueError("fixed64 runs past the message")
            value = struct.unpack_from("<d", b, i)[0]
            i += 8
        elif wire == 5:
            if i + 4 > len(b):
                raise ValueError("fixed32 runs past the message")
            value = struct.unpack_from("<f", b, i)[0]
            i += 4
        elif wire == 2:
            n, i = _varint(b, i)
            if i + n > len(b):
                raise ValueError("length runs past the message")
            value = _bytes(b[i:i + n], depth)
            i += n
        else:
            raise ValueError(f"wire type {wire}")
        out.append((field, value))
    return out


def _is_text(text: str) -> bool:
    """Printable, with tabs and line breaks allowed past its first character: a string holding a line break came out
    as hex (the engineering review's D-407). Not as its first, where a nested message's first tag (0x0A, field 1
    length-delimited) would be, so a submessage is not taken for text the more readily."""
    return all(c.isprintable() or (i and c in "\t\r\n") for i, c in enumerate(text))


def _bytes(raw: bytes, depth: int):
    try:
        text = raw.decode("utf-8")
        if _is_text(text):
            return text
    except UnicodeDecodeError:
        pass
    if raw and depth < MAX_DEPTH:
        try:
            return decode(raw, depth + 1)
        except ValueError:
            pass
    return raw.hex()


def get(fields: list, *path: int):
    """The first value at a path of field numbers (into nested messages), or None."""
    value = fields
    for number in path:
        if not isinstance(value, list):
            return None
        value = next((v for f, v in value if f == number), None)
    return value


def as_json(fields) -> str:
    def plain(value):
        if isinstance(value, list):
            return [[f, plain(v)] for f, v in value]
        if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
            return str(value)
        return value
    return json.dumps(plain(fields), ensure_ascii=False, separators=(",", ":"))


# -- the streams read by name -----------------------------------------------------------------------

def _text(value):
    return value if isinstance(value, str) else None


def _in_focus(f):
    came = get(f, 3)
    return {"time": cocoa_ns(get(f, 4)), "app": _text(get(f, 6)),
            "event": {1: "came into focus", 0: "left focus"}.get(came, None if came is None else f"state {came}"),
            "detail": " ".join(filter(None, [_text(get(f, 9)), f"({get(f, 10)})" if _text(get(f, 10)) else None]))
            or None}


def _dk_in_focus(f):
    return {"time": cocoa_ns(get(f, 2)), "end": cocoa_ns(get(f, 3)), "app": _text(get(f, 4, 3)),
            "event": "in focus", "detail": None}


def _web_usage(f):
    state = get(f, 3)
    event = {3: "active", 2: "inactive", 1: "left"}.get(state, None if state is None else f"state {state}")
    return {"time": cocoa_ns(get(f, 2)), "app": _text(get(f, 6)), "event": event,
            "detail": _text(get(f, 4)) or _text(get(f, 5))}


def _safari_history(f):
    return {"time": cocoa_ns(get(f, 2)), "end": cocoa_ns(get(f, 3)), "app": _text(get(f, 6, 2)), "event": "visit",
            "detail": _text(get(f, 4, 3))}


def _menu_item(f):
    return {"app": _text(get(f, 1)), "event": "menu item", "detail": _text(get(f, 3))}


KNOWN = {"App.InFocus": _in_focus, "_DKEvent.App.InFocus": _dk_in_focus, "App.WebUsage": _web_usage,
         "_DKEvent.Safari.History": _safari_history, "App.MenuItem": _menu_item}


def place(path: str) -> tuple[str, str, str, bool, str | None] | None:
    """(stream, owner: "system" or the user's folder name, the streams root, in a tombstone, the other device it is of) of a segment
    file's path, or None where it is not one: ROOT/(restricted|public)/STREAM/local/[tombstone/]FILE, or remote/DEVICE/ for
    local/: what another device of the same account sent."""
    for root in ROOTS:
        at = path.find(root)
        if at < 0:
            continue
        parts = path[at + len(root):].split("/")
        device = parts.pop(3) if len(parts) > 4 and parts[2] == "remote" else None
        if len(parts) not in (4, 5) or parts[2] != ("local" if device is None else "remote") or (len(parts) == 5 and parts[3] != "tombstone"):
            return None
        head = path[:at].removeprefix("/System/Volumes/Data")   # a merged view's second copy (D-420)
        owner = "system" if root.startswith("/private") else \
            (head.split("/")[2] if head.startswith("/Users/") and head.count("/") == 2 else head or "?")
        return parts[1], owner, parts[0], len(parts) == 5, device
    return None


def events(data: bytes, stream: str, notes: list):
    """One dict per record of a segment: index, state, written (ns), crc_ok, time, end, app, event, detail, fields."""
    named = KNOWN.get(stream)
    for k, state, written, crc_ok, payload in records(data, notes):
        row = {"record": k, "state": state, "written": cocoa_ns(written), "crc_ok": crc_ok, "time": None,
               "end": None, "app": None, "event": None, "detail": None}
        if payload and not any(payload):     # a deleted record: its bytes cleared (all four seen on the VM)
            row.update(fields=None, detail=f"(its {len(payload)} bytes cleared: zeros)")
            yield row
            continue
        try:
            fields = decode(payload)
        except ValueError as exc:
            row["fields"] = None
            row["detail"] = f"(not a protobuf message: {exc}; {len(payload)} bytes)"
            yield row
            continue
        if named is not None:
            row.update(named(fields))
        row["fields"] = as_json(fields)
        yield row
