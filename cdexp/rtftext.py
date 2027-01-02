"""The text of an RTF document: Outlook's bodies, Sticky Notes, WordPad.

Its letters outside ASCII are bytes in the code page of their font (\\fcharset, \\cpg), else in that of the document (\\ansicpg), or are
Unicode numbers (\\u). One letter of an East Asian font is two bytes, each written as \\'hh or as it is.
"""

from __future__ import annotations

import re

from . import bounded, codepages

MAX_SOURCE = 8 << 20            # bytes of a document turned into text
MAX_FONTS = 10_000
TOKEN = re.compile(rb"\\([a-z]{1,32})(-?\d{1,10})? ?|\\'([0-9a-fA-F]{2})|\\([^a-z])|([{}])|[\r\n]+|([^\\{}\r\n]+)")
SKIP = {b"fonttbl", b"colortbl", b"stylesheet", b"info", b"pict", b"header", b"footer", b"listtable",
        b"listoverridetable", b"rsidtbl", b"generator", b"xmlnstbl", b"themedata", b"datastore", b"latentstyles"}
CHARSETS = {77: 10000, 78: 10001, 79: 10003, 80: 10008, 81: 10002, 84: 10004, 85: 10006, 86: 10081, 88: 10029, 89: 10007, 128: 932, 129: 949, 130: 1361, 134: 936, 136: 950, 161: 1253, 162: 1254, 163: 1258, 177: 1255, 178: 1256, 186: 1257, 204: 1251, 222: 874, 238: 1250,
            254: 437, 255: 850}         # \fcharsetN -> the code page; 0 (ANSI), 1 (default) and 2 (symbols) are the document's own
DOCUMENT = {b"ansi": 1252, b"mac": 10000, b"pc": 437, b"pca": 850}


ANSI = "ansi"                    # the codec of a font with \fcharset0, until its text is there to be judged (_ansi)


def _ansi(data: bytes, own: str) -> str:
    """The codec of text in a font with \fcharset0: Windows-1252, as the format has it; but that of the document where the text is plainly in it. Word
    writes a document's East Asian letters in such a font, and other programs do so in every script."""
    if own in codepages.PAIRS:
        given = codepages.paired(data, own)
        return own if given is not None and len(given) < len(data) else "cp1252"
    high, letters = sum(c >= 0x80 for c in data), sum(chr(c).isalpha() for c in data if c < 0x80)
    return own if high >= 3 and high > letters else "cp1252"


def _lines(text: str) -> str:
    from .mailstore import _lines

    return _lines(text)


def rtf_text(raw, said: list | None = None) -> str:
    """The text of a document: \\par and \\line as line breaks; font, colour and style tables, pictures, and \\* destinations dropped.
    `said` gets what is to be said of its character set, if that is a guess."""
    if isinstance(raw, str):
        raw = raw.encode("cp1252", "replace")
    raw = bytes(raw[:MAX_SOURCE])
    out: list[str] = []
    stack: list[tuple] = []
    skip, uc, pending, star = False, 1, 0, False
    own, default, font = "cp1252", None, None
    fonts = bounded.Table(MAX_FONTS)            # \fN -> its codec
    table, defined = False, None                # within the font table, and the font it is at
    unknown, guessed = None, None               # the number of the document's code page where it is none that is known; and that of text that was read without it
    held, page = bytearray(), own               # bytes of text not decoded yet, and their codec

    def done():
        if held:
            out.append(codepages.text(bytes(held), _ansi(held, own) if page == ANSI else page))
            held.clear()

    def add(data: bytes):
        nonlocal page, guessed
        codec = fonts.get(font) or own
        if codec == "cp1252" and not fonts.get(font) and not data.isascii():
            guessed = unknown
        if codec != page:
            done()
            page = codec
        held.extend(data)

    def put(text: str):
        done()
        out.append(text)

    for m in TOKEN.finditer(raw):
        word, number, hexa, symbol, brace, text = m.groups()
        if brace == b"{":
            stack.append((skip, uc, font, table))
            star = False
        elif brace == b"}":
            skip, uc, font, table = stack.pop() if stack else (False, 1, None, False)
        elif symbol == b"*":
            star = skip = True
        elif word is not None:
            value = int(number) if number else None
            if word == b"fonttbl":
                table = True
            elif word == b"f" and value is not None:
                defined = value
            elif table and word in (b"fcharset", b"cpg") and value is not None and defined is not None:
                if codec := ANSI if (word, value) == (b"fcharset", 0) else codepages.number(CHARSETS.get(value) if word == b"fcharset" else value):
                    fonts.put(defined, codec)
            if word in SKIP or star:            # \* makes the group of the control word after it one to skip
                skip = True
            star = False
            if skip:
                continue
            if word in DOCUMENT or word == b"ansicpg":
                done()                          # what came before is in the page that was the document's then
            if word in DOCUMENT:
                own = codepages.number(DOCUMENT[word]) or own
            elif word == b"ansicpg":
                known = codepages.number(value)
                own, unknown = known or own, value if known is None else None
            elif word == b"deff":
                default = font = value
            elif word == b"f":
                font = value
            elif word == b"plain":
                font = default
            elif word == b"uc" and value is not None:
                uc = max(0, min(value, 4))
            elif word in (b"par", b"line", b"row", b"sect", b"page"):
                put("\n")
            elif word in (b"tab", b"cell"):
                put("\t")
            elif word == b"u" and value is not None:
                put(chr(value % 65536))
                pending = uc
        elif skip:
            continue
        elif hexa is not None:
            if pending:
                pending -= 1
            else:
                add(bytes.fromhex(hexa.decode()))
        elif symbol is not None:
            if symbol in (b"\\", b"{", b"}"):
                add(symbol)
            elif symbol == b"~":
                put(" ")
        elif text is not None:
            if pending:
                text, pending = text[pending:], max(0, pending - len(text))
            add(text)
    done()
    if guessed is not None and said is not None:
        said.append(f"its RTF names the code page {guessed}, which is not known: its text was read as Windows-1252, which is a guess")
    # a letter past U+FFFF is two \u, each half of a pair; a half alone is no letter
    return _lines("".join(out).encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace"))
