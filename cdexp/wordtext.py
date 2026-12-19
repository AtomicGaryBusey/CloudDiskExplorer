"""The text of a Word 97 to 2003 document (.doc), from Microsoft's [MS-DOC] specification.

A .doc is an OLE compound file. Its WordDocument stream begins with the File Information Block (FIB): at 0x0A its
flags (0x0100 fEncrypted; 0x0200 fWhichTblStm, which table stream, 1Table or 0Table, holds the tables), at 0x4C
ccpText (how many characters the main document has), and at 0x01A2 and 0x01A6 fcClx and lcbClx (where in the table
stream the Clx lies, and its size). The Clx is zero or more Prc records (0x01, a 16-bit size, data), then the Pcdt
(0x02, a 32-bit size, a PlcPcd): n + 1 character positions (CPs, 32-bit), then n piece descriptors of 8 bytes, each
with the piece's place in WordDocument at its offset 2. That place's bit 0x40000000 says the piece is stored one byte
a character (Windows-1252, at the place less the bit, halved); else two (UTF-16LE). The main document is CPs 0 to
ccpText. Fast-saved files keep their text in several pieces out of order; the pieces give it back in order.

Characters below 0x20 mark structure ([MS-DOC] 2.4.3): 0x0D a paragraph's end, 0x0B a line break, 0x0C a page or
section break, 0x07 a table cell's or row's end; 0x13, 0x14 and 0x15 a field's start, separator and end, where the
text between start and separator is the field's code (HYPERLINK "...", PAGE), not shown, and the text between
separator and end is its result, shown. 0x1E is a non-breaking hyphen, 0x1F an optional one (not shown); 0x01 and
0x08 stand for embedded and drawn objects.

Every size and offset comes from the evidence: each is checked against the streams, the pieces must run from CP 0
in increasing order, the text is cut at MAX_CHARS in all, and fields nest at most MAX_FIELD_DEPTH deep. Word 6 and 95 (nFib below 101) keep their text another way and are not read here; an encrypted document
says so.
"""

from __future__ import annotations

import struct

MAX_CHARS = 64 * 1024        # characters of the main document read at most, in all: far more than a preview needs
MAX_FIELD_DEPTH = 64         # fields inside fields; deeper is taken for damage
MAX_PIECES = 1 << 16
FIB_IDENT = 0xA5EC


class WordTextError(ValueError):
    """A .doc whose text cannot be read: encrypted, too old, or damaged (the message says which)."""


def _u16(data: bytes, at: int) -> int:
    return struct.unpack_from("<H", data, at)[0]


def _u32(data: bytes, at: int) -> int:
    return struct.unpack_from("<I", data, at)[0]


def pieces(word: bytes, tables: dict[str, bytes]) -> tuple[list[tuple[int, int, int, bool]], int]:
    """([(first CP, last CP + 1, place in WordDocument, one byte a character)], ccpText) of a .doc."""
    if len(word) < 0x1AA or _u16(word, 0) != FIB_IDENT:
        raise WordTextError("not a Word 97-2003 document (no FIB at the start of WordDocument)")
    n_fib, flags = _u16(word, 2), _u16(word, 0x0A)
    if n_fib < 101:
        raise WordTextError(f"a Word 6 or 95 document (nFib {n_fib}): its text is not read")
    if flags & 0x0100:
        raise WordTextError("the document is encrypted (fEncrypted): its text is not read")
    table = tables.get("1Table" if flags & 0x0200 else "0Table")
    if table is None:
        raise WordTextError(f"no {'1Table' if flags & 0x0200 else '0Table'} stream, which the FIB names")
    ccp_text = _u32(word, 0x4C)
    fc_clx, lcb_clx = _u32(word, 0x01A2), _u32(word, 0x01A6)
    if not lcb_clx or fc_clx + lcb_clx > len(table):
        raise WordTextError(f"the piece table (at {fc_clx}, {lcb_clx} bytes) is outside the table stream")
    clx, at = table[fc_clx:fc_clx + lcb_clx], 0
    while at < len(clx) and clx[at] == 0x01:            # Prc: formatting, skipped
        if at + 3 > len(clx):
            raise WordTextError("a Prc record of the piece table is cut short")
        at += 3 + _u16(clx, at + 1)
    if at + 5 > len(clx) or clx[at] != 0x02:
        raise WordTextError("no Pcdt in the piece table")
    lcb = _u32(clx, at + 1)
    plc = clx[at + 5:at + 5 + lcb]
    if lcb != len(plc) or (lcb - 4) % 12:
        raise WordTextError("the piece table's PlcPcd has a size no piece count gives")
    n = (lcb - 4) // 12
    if not 0 < n <= MAX_PIECES:
        raise WordTextError(f"{n} pieces")
    cps = struct.unpack_from(f"<{n + 1}I", plc, 0)
    # Pieces follow one another from CP 0: repeated or overlapping ranges would read the same text again and again
    # (the commit security review of 5a112bb: 65,536 pieces each claiming the first characters)
    if cps[0] != 0 or any(b <= a for a, b in zip(cps, cps[1:])):
        raise WordTextError("the piece table's character positions do not run from 0 in increasing order: damaged")
    found = []
    for i in range(n):
        place = _u32(plc, 4 * (n + 1) + 8 * i + 2)
        compressed = bool(place & 0x40000000)
        found.append((cps[i], cps[i + 1], (place & ~0x40000000) // 2 if compressed else place, compressed))
    return found, ccp_text


def raw_text(word: bytes, tables: dict[str, bytes], start: int = 0, stop: int | None = None) -> str:
    """The main document's characters (or, with start and stop, those CPs of the document's whole text), control
    characters and all, at most MAX_CHARS."""
    found, ccp_text = pieces(word, tables)
    stop = ccp_text if stop is None else stop
    end = min(stop, start + MAX_CHARS)
    out, total = [], 0
    for first, last, place, compressed in found:
        if first >= end or total >= end - start:
            break
        if last <= start:
            continue
        place += (max(first, start) - first) * (1 if compressed else 2)
        first = max(first, start)
        count = min(last, end, first + (end - start) - total) - first   # the cap holds in all, whatever pieces claim
        if count <= 0:
            continue
        total += count
        width = 1 if compressed else 2
        data = word[place:place + count * width]
        if len(data) < count * width:
            raise WordTextError(f"a piece (CPs {first} to {last}) runs past the end of WordDocument")
        out.append(data.decode("cp1252", "replace") if compressed else data.decode("utf-16-le", "replace"))
    return "".join(out)


def clean(text: str) -> str:
    """Text as Word shows it: paragraphs and breaks as line breaks, fields as their results, objects left out."""
    # fields: for each open field, whether its code (before its separator) is being read; in_code counts those, so
    # no character scans the stack (the commit security review of 5a112bb: nested field starts made it quadratic)
    out, fields, in_code = [], [], 0
    for c in text:
        o = ord(c)
        if o == 0x13:
            if len(fields) >= MAX_FIELD_DEPTH:
                raise WordTextError(f"fields nested more than {MAX_FIELD_DEPTH} deep: damaged")
            fields.append(True)
            in_code += 1
            continue
        if o == 0x14:
            if fields and fields[-1]:
                fields[-1] = False
                in_code -= 1
            continue
        if o == 0x15:
            if fields and fields.pop():
                in_code -= 1
            continue
        if in_code:
            continue            # a field's code: not shown
        if o in (0x0D, 0x0B, 0x0C, 0x07):
            out.append("\n")
        elif o == 0x1E:
            out.append("-")
        elif o == 0x09 or o >= 0x20:
            out.append(c)
    lines = [line.strip() for line in "".join(out).split("\n")]
    return "\n".join(line for line in lines if line)


# The other parts of a document's text, after the main text in the same stream: their character counts in the FIB
# ([MS-DOC] 2.5.4, FibRgLw97), which Word keeps beside ccpText
OTHER_PARTS = ((0x50, "footnotes"), (0x54, "headers and footers"), (0x5C, "comments"), (0x60, "endnotes"),
               (0x64, "text boxes"), (0x68, "text boxes of headers"))


def other_parts(word: bytes) -> dict:
    """{part: characters} of the parts of a .doc's text that are not its main text and hold any (each count as the
    FIB gives it, which includes the part's closing paragraph marks); {} when the stream is too short to say."""
    if len(word) < 0x6C:
        return {}
    return {name: count for offset, name in OTHER_PARTS if 0 < (count := _u32(word, offset)) < 1 << 30}


def pictures_only(word: bytes, tables: dict[str, bytes]) -> list[str]:
    """The pictures a main text with no text of its own holds (INCLUDEPICTURE fields' sources, "an embedded picture or
    object" for each 0x01 placeholder), or [] where it has text or none of those (the MCP server's round r1219:
    NGDC_blank.doc's main text is one INCLUDEPICTURE field, read as "text in a header or text box")."""
    import re as _re

    raw = raw_text(word, tables)
    if clean(raw).strip():
        return []
    found = [f"a linked picture ({m.group(1)[:200]})"
             for m in _re.finditer(r'INCLUDEPICTURE\s+"([^"\x13-\x15]{0,400})"', raw[:MAX_CHARS])][:20]
    loose = raw.count("\x01") - len(found)
    if loose > 0:
        found.append(f"{loose} embedded picture(s) or object(s)" if loose > 1 else "an embedded picture or object")
    return found


# The parts after the main text, in the order MS-DOC lays them out in one sequence of CPs (FibRgLw97: ccpFtn, ccpHdd,
# ccpMcr, ccpAtn, ccpEdn, ccpTxbx, ccpHdrTxbx), each count at this offset of the FIB
PART_ORDER = ((0x50, "footnotes"), (0x54, "headers and footers"), (0x58, None), (0x5C, "comments"),
              (0x60, "endnotes"), (0x64, "text boxes"), (0x68, "text boxes of headers"))


def part_texts(word: bytes, tables: dict[str, bytes], errors: list | None = None) -> dict[str, str]:
    """{part: its text as Word shows it} of the parts after the main text that hold any (the MCP server's round r1219:
    NGDC_blank.doc's 7 words were in such a part, and doc-meta read the main text alone). Each part's range follows
    the one before it; a count past the document's text stops the walk."""
    if len(word) < 0x6C:
        return {}
    found, ccp_text = pieces(word, tables)
    last = max((piece[1] for piece in found), default=0)        # past the pieces' last CP there is no text
    at, out = ccp_text, {}
    for offset, name in PART_ORDER:
        count = _u32(word, offset)
        if count <= 0 or count >= 1 << 30:
            continue
        if at >= last:
            if errors is not None and name is not None:
                errors.append(f"{name}: its {count} characters lie past the document's text (damaged)")
            break
        if name is not None:
            # each part on its own: a damaged one is said, the others still read (the commit security review of
            # 20335ce3: one failing part dropped them all, and doc-meta said nothing)
            try:
                said = clean(raw_text(word, tables, at, at + count))
            except (WordTextError, ValueError, struct.error) as exc:
                if errors is not None:
                    errors.append(f"{name}: not read ({exc})"[:300])
            else:
                if said.strip():
                    out[name] = said.strip()
        at += count
    return out


def text(word: bytes, tables: dict[str, bytes]) -> str | None:
    """The main document's text as Word shows it, or None when it has none."""
    return clean(raw_text(word, tables)) or None
