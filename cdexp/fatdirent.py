"""FAT directory entries decoded from raw bytes at any offset (the MCP server's eval round 7: carving), with no file
system needed: a cluster of unallocated space, a carved image, a damaged volume's directory.

Every 32-byte slot is decoded, whatever its state: live, deleted (0xE5), or unused (first byte 0, which ends a live
directory, though carved data past it may still be an old entry). Long-name entries are tied to the 8.3 entry after them
by their checksum, as fatdeleted.recover_name does (a deleted entry's lost first character recovered from the long
name). An 8.3 slot that breaks FAT's rules (attribute bits FAT does not define, a character no 8.3 name may hold, a date
or time out of range) is still decoded and shown, with why it is implausible: nothing is left out on the bytes' say.
Runs of all-zero slots are one row. Times are the writer's wall clock (FAT records no zone)."""

from __future__ import annotations

import struct

from .fatdeleted import ATTR_DIRECTORY, ATTR_LONG_NAME, ATTR_VOLUME_ID, DELETED, MAX_DIRECTORY, _short_text, recover_name

MAX_BYTES = MAX_DIRECTORY       # 65536 slots: FAT's own limit for one directory
SLOT = 32
ATTRIBUTE_LETTERS = ((0x01, "R"), (0x02, "H"), (0x04, "S"), (0x08, "V"), (0x10, "D"), (0x20, "A"))
# Characters an 8.3 name may not hold (besides control characters): Microsoft's FAT specification, 6.1
FORBIDDEN = set(b'"*+,./:;<=>?[\\]|')


class FatEntryError(ValueError):
    pass


def _attributes(value: int) -> str:
    return "".join(letter if value & bit else "-" for bit, letter in ATTRIBUTE_LETTERS)


def _date(value: int) -> tuple[str | None, str | None]:
    """(YYYY-MM-DD, why not) of a FAT date; (None, None) for 0, which means none."""
    if not value:
        return None, None
    year, month, day = 1980 + (value >> 9), (value >> 5) & 0xF, value & 0x1F
    if not 1 <= month <= 12 or not 1 <= day <= 31:
        return None, f"date field {value:#06x} is no date (month {month}, day {day})"
    return f"{year:04d}-{month:02d}-{day:02d}", None


def _time(value: int, tenths: int = 0) -> tuple[str | None, str | None]:
    hours, minutes, seconds = value >> 11, (value >> 5) & 0x3F, (value & 0x1F) * 2 + tenths // 100
    hundredths = tenths % 100
    if hours > 23 or minutes > 59 or seconds > 59 or tenths > 199:
        return None, f"time field {value:#06x} (+{tenths}) is no time"
    return f"{hours:02d}:{minutes:02d}:{seconds:02d}" + (f".{hundredths:02d}" if hundredths else ""), None


def _stamp(date: int, time: int | None, tenths: int, why: list, what: str) -> str | None:
    day, bad = _date(date)
    if bad:
        why.append(f"{what}: {bad}")
    if day is None:
        return None
    if time is None:
        return day
    clock, bad = _time(time, tenths)
    if bad:
        why.append(f"{what}: {bad}")
        return day
    return f"{day}T{clock}"


def _single(name: bytes, lost: bool, encoding: str) -> bytes:
    """The bytes of a name that are a letter of their own. The second byte of a Chinese, Japanese or Korean one can be that of a backslash or a bar. `lost`:
    the name's first byte is not known."""
    two = lambda pair: len(pair) == 2 and len(pair.decode(encoding, "replace")) == 1      # noqa: E731
    at, out = 0, bytearray()
    if lost:
        at = 2 if any(two(bytes([lead]) + name[1:2]) for lead in range(0x81, 0xFF)) and name[1] in FORBIDDEN else 1
    while at < len(name):
        if two(name[at:at + 2]):
            at += 2
            continue
        out.append(name[at])
        at += 1
    return bytes(out)


def _implausible(slot: bytes, state: str, encoding: str) -> list[str]:
    why = []
    attributes = slot[11]
    if attributes & 0xC0:
        why.append(f"attribute bits {attributes & 0xC0:#04x} FAT does not define")
    name = slot[:11]
    if name in (b".          ", b"..         "):
        name = b"DOT" + name[3:]                                 # "." and "..": the one place a dot is a name
    first = 1 if state != "live" or slot[0] == 0x05 else 0      # a deleted entry's first byte is the marker
    bad = sorted({c for c in _single(name[:8], bool(first), encoding) + _single(name[8:], False, encoding) if c < 0x20 or c in FORBIDDEN})
    if bad:
        why.append("the 8.3 name holds " + ", ".join(f"{c:#04x}" for c in bad) + ", which no 8.3 name may")
    if name[first:8].startswith(b" ") and state == "live":
        why.append("the 8.3 name begins with a space")
    if attributes & ATTR_DIRECTORY and struct.unpack_from("<I", slot, 28)[0]:
        why.append("a directory with a size (FAT keeps a directory's size 0)")
    return why


def decode(data: bytes, offset: int = 0, encoding: str = "cp437") -> list[dict]:
    """Each 32-byte slot of `data` (read from byte `offset`) as a row; FatEntryError past MAX_BYTES (a read that
    large is a cluster run, not a directory: decode it in pieces)."""
    if len(data) > MAX_BYTES:
        raise FatEntryError(f"at most {MAX_BYTES} bytes (65536 entries, FAT's limit for one directory) are decoded at "
                            f"a time; {len(data)} were given: decode them in pieces")
    rows: list[dict] = []
    pieces: list[tuple[int, bytes]] = []          # long-name slots waiting for their 8.3 entry
    zeros_from = None

    def flush_zeros(end):
        nonlocal zeros_from
        if zeros_from is not None:
            rows.append({"offset": offset + zeros_from, "state": "empty", "slots": (end - zeros_from) // SLOT})
            zeros_from = None

    def flush_pieces():
        """Long-name slots no 8.3 entry claimed: their text, as found."""
        if pieces:
            text = "".join(_piece_text(slot) for _, slot in reversed(pieces))
            rows.append({"offset": offset + pieces[0][0], "state": "long name only", "slots": len(pieces),
                         "long_name": text.split("\x00", 1)[0].rstrip("￿"),
                         "note": "long-name entries with no 8.3 entry after them that their checksum matches"})
            pieces.clear()

    whole = len(data) - len(data) % SLOT
    for position in range(0, whole, SLOT):
        slot = data[position:position + SLOT]
        if slot == bytes(SLOT):
            flush_pieces()
            if zeros_from is None:
                zeros_from = position
            continue
        flush_zeros(position)
        state = "deleted" if slot[0] == DELETED else "unused" if slot[0] == 0 else "live"
        if slot[11] == ATTR_LONG_NAME:
            if pieces and slot[13] != pieces[-1][1][13]:
                flush_pieces()                    # another name's pieces (a different checksum)
            pieces.append((position, slot))
            continue
        row = _entry(slot, state, offset + position, encoding)
        if slot[:2] in (b". ", b".."):
            flush_pieces()
            row["note"] = "the directory's own \".\" or \"..\" entry: its first cluster is the directory's (\".\") " \
                          "or its parent's (\"..\", 0 for the root)"
            rows.append(row)
            continue
        # An unused slot (first byte 0) has lost its first character as a deleted one has (0 overwrote it)
        name = recover_name(slot, [s for _, s in pieces], kept=state == "live", encoding=encoding)
        if name["long_name"] is None:
            flush_pieces()                        # not this entry's (or none): shown on their own
        else:
            row["long_name_slots"] = len(pieces)
            pieces.clear()
        row.update({"long_name": name["long_name"], "long_name_status": name["long_name_status"]})
        if state != "live":
            # (with its first byte put back: of a letter of two bytes, the second alone is another one)
            lead = name.get("first_byte") or (name["first_char"] or "?").encode(encoding, "replace")[:1]
            row["short_name"] = _shown(lead + slot[1:11], slot[12], row["kind"], encoding)
            row["first_char"] = name["first_char_status"]
        rows.append(row)
    flush_pieces()
    flush_zeros(whole)
    if len(data) % SLOT:
        rows.append({"offset": offset + whole, "state": "partial", "slots": 0,
                     "note": f"{len(data) % SLOT} byte(s) at the end: less than one entry"})
    return rows


def _piece_text(slot: bytes) -> str:
    raw = slot[1:11] + slot[14:26] + slot[28:32]
    return raw.decode("utf-16-le", "replace")


def _shown(name11: bytes, case_bits: int, kind: str, encoding: str) -> str:
    # A volume label is 11 characters with no name and extension in it: shown whole, as volume_info and Windows show
    # it ("IAMAN $_@", not "IAMAN $_.@"; the cdexp MCP server's round r1109), and no case bits apply
    return name11.decode(encoding, "replace").rstrip(" ") if kind == "volume label" else _short_text(name11, case_bits, encoding)


def _entry(slot: bytes, state: str, at: int, encoding: str) -> dict:
    attributes = slot[11]
    hi, = struct.unpack_from("<H", slot, 20)
    lo, size = struct.unpack_from("<HI", slot, 26)
    tenths, created_time, created_date, accessed_date = struct.unpack_from("<BHHH", slot, 13)
    written_time, written_date = struct.unpack_from("<HH", slot, 22)
    name11 = (b"\xe5" + slot[1:11]) if slot[0] == 0x05 else slot[:11]
    why = _implausible(slot, state, encoding)
    kind = "volume label" if attributes & ATTR_VOLUME_ID and not attributes & ATTR_DIRECTORY else \
        "directory" if attributes & ATTR_DIRECTORY else "file"
    row = {"offset": at, "state": state, "kind": kind, "short_name": _shown(name11, slot[12], kind, encoding),
           "attributes": _attributes(attributes), "first_cluster": (hi << 16) | lo, "size": size,
           "created": _stamp(created_date, created_time, tenths, why, "created"),
           "modified": _stamp(written_date, written_time, 0, why, "modified"),
           "accessed": _stamp(accessed_date, None, 0, why, "accessed")}
    if state == "deleted" and not hi and lo:
        row["cluster_note"] = ("the high 16 bits are 0: on FAT32 Windows clears them when it deletes, so the first "
                               "cluster may be this plus a multiple of 65536")
    row["plausible"] = not why
    if why:
        row["implausible"] = "; ".join(why)
    return row


def as_text(rows: list[dict]) -> list[str]:
    """One line per row, for `read --fat-entries`."""
    lines = []
    for r in rows:
        if r["state"] in ("empty", "partial", "long name only"):
            extra = f"  {r['long_name']!r}" if r.get("long_name") is not None else ""
            lines.append(f"{r['offset']:>14}  {r['state']}" + (f" ({r['slots']} slots)" if r["slots"] else "")
                         + extra + (f"  ({r['note']})" if r.get("note") and r["state"] != "empty" else ""))
            continue
        flags = [] if r["plausible"] else [f"IMPLAUSIBLE: {r['implausible']}"]
        if r.get("cluster_note"):
            flags.append("cluster high bits cleared?")
        if r.get("long_name") and r.get("long_name_status", "").startswith("checksum matched;"):
            flags.append("long name may be cut")
        lines.append(f"{r['offset']:>14}  {r['state']:<7} {r['attributes']}  {r['first_cluster']:>10}  "
                     f"{r['size']:>10}  {r['modified'] or '-':<19}  {r['created'] or '-':<22}  {r['short_name']!r}"
                     + (f"  {r['long_name']!r}" if r.get("long_name") else "") + (f"  [{'; '.join(flags)}]" if flags else ""))
    return lines
