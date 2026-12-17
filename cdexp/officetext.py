"""The text of an Excel 97-2003 workbook (.xls) and a PowerPoint 97-2003 presentation (.ppt), for doc-meta's
text_preview, from Microsoft's [MS-XLS] and [MS-PPT] specifications. (Word's .doc is wordtext.py.)

**.xls.** The Workbook stream is a run of BIFF8 records: a 16-bit type, a 16-bit size, the data (at most 8224
bytes). A workbook's cell text is kept once, in the shared string table: record SST (0x00FC), which holds the total
and the unique count (two 32-bit numbers) and then the strings, and goes on in CONTINUE records (0x003C) when it is
longer than one record. Each string ([MS-XLS] 2.5.293, XLUnicodeRichExtendedString) is a 16-bit character count, a
flags byte (0x01: two bytes a character, UTF-16LE, else one byte, the low byte of each; 0x04: an extended run
follows, its 32-bit size before the characters; 0x08: formatting runs follow, their 16-bit count before the
characters), the characters, then 4 bytes for each formatting run and the extended run. A string's characters can
cross into a CONTINUE record, which then begins with a new flags byte, for the rest of that string alone ([MS-XLS]
2.4.58). A FILEPASS record (0x002F) before the table means the workbook is encrypted. The strings are given in the
table's order, which is the order they were first typed, not the cells' order; numbers and formula results are in
the cells, not the table, and are not read. BIFF5 and earlier (Excel 95) keep text in the cells and are not read.

**.ppt.** The "PowerPoint Document" stream is a tree of records: an 8-byte header (a 16-bit version and instance,
a 16-bit type, a 32-bit length), and a container (version 0xF) holds records in its data. Text is in TextCharsAtom
(0x0FA0, UTF-16LE) and TextBytesAtom (0x0FA8, one byte a character). CString records (0x0FBA: comments' authors and text, header and
footer text, names) are not body text and are not read. A master's text (the MainMasterContainer, 0x03F8, the
master's SlideListWithTextContainer, 0x0FF0 with instance 1, the handout master, 0x0FC9, and the notes master, a
NotesContainer, 0x03F0, whose NotesAtom names no slide) is the placeholders' prompt text ("Click to edit
Master title style"), which no slide shows: it is given after the rest, marked, never left out, since the
container a record sits in is the file's own word. 0x0D ends a paragraph and 0x0B is a line break. The
stream keeps earlier versions of edited slides after the first save (each save appends), so text removed from the
presentation can still be there: it is given too, in the stream's order.

Every size comes from the evidence: each is checked against the stream, the records looked at are bounded, and the
text is cut at MAX_CHARS.
"""

from __future__ import annotations

import struct

MAX_CHARS = 64 * 1024           # characters given at most: far more than a preview needs
MAX_RECORDS = 2_000_000         # records of a stream looked at
SST, CONTINUE, FILEPASS, BOF = 0x00FC, 0x003C, 0x002F, 0x0809
TEXT_CHARS, TEXT_BYTES = 0x0FA0, 0x0FA8
MAIN_MASTER, SLIDE_LIST_WITH_TEXT = 0x03F8, 0x0FF0
NOTES, NOTES_ATOM, HANDOUT = 0x03F0, 0x03F1, 0x0FC9
MASTER_MARK = "[text in a master, which slides do not show:]"


def _is_notes_master(stream: bytes, at: int) -> bool:
    """Whether the NotesContainer at `at` is the notes master and not a slide's notes: its NotesAtom, the first
    record in it, names no slide (0) or names a master (an identifier from 0x80000000 up; slides' are below). The
    notes master holds the same prompts as the main master ("Click to edit Master text styles"), and a real deck
    had them first in its preview, unmarked (the cdexp MCP server's round r1113: the Data Leakage case's
    winter_storm.amr, whose notes master names 0x80000003). A slide's notes are the presentation's text."""
    if at + 20 > len(stream):
        return False
    _version, kind, size = struct.unpack_from("<HHI", stream, at + 8)
    if kind != NOTES_ATOM or size < 4:
        return False
    slide = struct.unpack_from("<I", stream, at + 16)[0]
    return slide == 0 or slide >= 0x80000000


class OfficeTextError(ValueError):
    """A workbook or presentation whose text cannot be read: encrypted, too old, or damaged (the message says)."""


def _records(stream: bytes):
    """(type, data offset, size) of each BIFF record of a Workbook stream, until one runs past its end."""
    at, count = 0, 0
    while at + 4 <= len(stream) and count < MAX_RECORDS:
        kind, size = struct.unpack_from("<HH", stream, at)
        if at + 4 + size > len(stream):
            return
        yield kind, at + 4, size
        at += 4 + size
        count += 1


def xls_text(stream: bytes) -> str | None:
    """A workbook's shared strings, one a line, in the table's order; None when it has none."""
    if len(stream) < 8 or struct.unpack_from("<H", stream, 0)[0] != BOF:
        raise OfficeTextError("not an Excel 97-2003 workbook (no BOF record at the start of its Workbook stream)")
    version = struct.unpack_from("<H", stream, 4)[0]
    if version != 0x0600:
        raise OfficeTextError(f"an Excel 95 or earlier workbook (BIFF version 0x{version:04x}): its text is in its "
                              f"cells and is not read")
    parts: list[tuple[int, int]] = []           # the SST and its CONTINUE records: (data offset, size)
    in_sst = False
    for kind, at, size in _records(stream):
        if kind == FILEPASS and not parts:
            raise OfficeTextError("the workbook is encrypted (a FILEPASS record): its text is not read")
        if kind == SST:
            parts, in_sst = [(at, size)], True
        elif kind == CONTINUE and in_sst:
            parts.append((at, size))
        elif in_sst:
            break
    if not parts:
        return None
    first_at, first_size = parts[0]
    if first_size < 8:
        raise OfficeTextError("the shared string table is cut short")
    unique = struct.unpack_from("<I", stream, first_at + 4)[0]
    part, pos, end = 0, first_at + 8, first_at + first_size     # where in which record the reading is

    def advance() -> bool:
        """To the next record of the table; False when there is none."""
        nonlocal part, pos, end
        if part + 1 >= len(parts):
            return False
        part += 1
        pos, end = parts[part][0], parts[part][0] + parts[part][1]
        return True

    def take(count: int) -> bytes | None:
        """`count` bytes that do not cross a record's end (a string's fixed fields never do)."""
        nonlocal pos
        if pos >= end and not advance():
            return None
        if pos + count > end:
            return None
        data = stream[pos:pos + count]
        pos += count
        return data

    def skip(count: int) -> bool:
        nonlocal pos
        while count > 0:
            if pos >= end and not advance():
                return False
            step = min(count, end - pos)
            pos += step
            count -= step
        return True

    out, total = [], 0
    for _ in range(min(unique, MAX_RECORDS)):
        head = take(3)
        if head is None:
            break
        chars, flags = struct.unpack("<HB", head)
        runs = ext = 0
        if flags & 0x08:
            data = take(2)
            if data is None:
                break
            runs = struct.unpack("<H", data)[0]
        if flags & 0x04:
            data = take(4)
            if data is None:
                break
            ext = struct.unpack("<I", data)[0]
        wide, pieces, left = bool(flags & 0x01), [], chars
        while left > 0:
            if pos >= end:
                if not advance() or pos >= end:
                    left = -1
                    break
                wide = bool(stream[pos] & 0x01)     # a CONTINUE begins with the flags for the rest of this string
                pos += 1
            width = 2 if wide else 1
            count = min(left, (end - pos) // width)
            if count <= 0:
                if end - pos:                       # an odd byte at a record's end: damage
                    left = -1
                    break
                continue
            data = stream[pos:pos + count * width]
            pieces.append(data.decode("utf-16-le", "replace") if wide else data.decode("latin-1"))
            pos += count * width
            left -= count
        if left < 0 or not skip(4 * runs) or not skip(ext):
            if pieces:
                out.append(" ".join("".join(c for c in "".join(pieces) if c >= " " or c in "\t\n\r").split()))
            break
        # control characters are not text (an escape sequence in a cell would reach a terminal): dropped, as in
        # a presentation's text (the adversarial review of 2026-11-12)
        text = " ".join("".join(c for c in "".join(pieces) if c >= " " or c in "\t\n\r").split())
        if text:
            out.append(text)
            total += len(text)
            if total >= MAX_CHARS:
                break
    return "\n".join(out)[:MAX_CHARS] or None


def ppt_text(stream: bytes) -> str | None:
    """A presentation's text atoms, in the stream's order; None when it has none."""
    at, count, out, total = 0, 0, [], 0
    held: list[str] = []            # the text found inside master containers: given last, marked
    masters: list[int] = []         # where the master containers the walk is inside end (innermost last)
    while at + 8 <= len(stream) and count < MAX_RECORDS and total < MAX_CHARS:
        version, kind, size = struct.unpack_from("<HHI", stream, at)
        count += 1
        while masters and at >= masters[-1]:
            masters.pop()
        if version & 0xF == 0xF:            # a container: its records follow its header
            # A master's text is its placeholders' ("Click to edit Master title style"), which no slide shows: the
            # main master (MainMasterContainer), and the master's list of text in the document (a
            # SlideListWithTextContainer of instance 1; 0 is the slides', 2 the notes'). [MS-PPT] 2.5.3, 2.4.14.3.
            # It goes after the slides' text, not before (the MCP server's round r1112: previews began with it).
            if kind == MAIN_MASTER or kind == HANDOUT or (kind == SLIDE_LIST_WITH_TEXT and version >> 4 == 1) \
                    or (kind == NOTES and _is_notes_master(stream, at)) or masters:
                # a container inside a master ends with it at the latest: one claiming more kept the walk "in a
                # master" to the end of the stream, every later slide's text marked as the master's (the engineering
                # review's D-438)
                masters.append(min(len(stream), at + 8 + size, *masters[-1:]))
            at += 8
            continue
        if at + 8 + size > len(stream):
            break
        if kind in (TEXT_CHARS, TEXT_BYTES) and size:
            data = stream[at + 8:at + 8 + min(size, 4 * MAX_CHARS)]
            text = data.decode("utf-16-le", "replace") if kind == TEXT_CHARS else data.decode("latin-1")
            for line in text.replace("\x0b", "\r").split("\r"):
                line = " ".join("".join(c for c in line if c >= " " or c == "\t").split())
                if line:
                    # A master's text is kept, after the rest and marked: which container a record is in is the
                    # file's own word, and text left out on it could be hidden by a file that calls its slides a
                    # master (the commit security review of 2ff1dda)
                    (held if masters else out).append(line)
                    total += len(line)
        at += 8 + size
    if not count:
        raise OfficeTextError("the presentation's document stream is empty or cut short")
    if held:
        out.append(MASTER_MARK + " " + " / ".join(held))
    return "\n".join(out)[:MAX_CHARS] or None
