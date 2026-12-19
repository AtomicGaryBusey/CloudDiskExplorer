"""Word 97-2003 documents' text (cdexp/wordtext.py; doc-meta's text_preview on a .doc). The cdexp MCP server's round
r1109: the Data Leakage removable media's .doc files had no preview, though OOXML documents did.

tests/fixtures/doc-textutil-table.doc was written by macOS's textutil (`textutil -convert doc`, from HTML with two
paragraphs, a 2x2 table and non-ASCII text): one UTF-16 piece, table cell and row marks. The rest is built here:
one-byte (Windows-1252) pieces stored out of order as a fast save leaves them, a Prc before the piece table, fields,
and documents whose text is not read."""

import struct
from pathlib import Path

import pytest

from cdexp import docmeta, wordtext

FIXTURE = Path(__file__).parent / "fixtures" / "doc-textutil-table.doc"


def test_a_real_doc_gives_its_text_table_and_all():
    meta = docmeta.read(FIXTURE.read_bytes())
    assert meta["text_preview"] == ("Quarterly figures, confidential. See the plan today. Cell A1 Cell A2 Cell B1 "
                                    "Cell B2 Résumé: 価格.")
    short = docmeta.read(FIXTURE.read_bytes(), 20)["text_preview"]          # doc-meta --preview 20
    assert short.startswith("Quarterly") and short.endswith("…") and len(short) <= 21


def _doc(pieces, ccp_text, flags=0x0200, n_fib=193, prc=b""):
    """(WordDocument, {table stream}) for pieces of (text, one byte a character), in WordDocument's order given, each
    placed at the CP order the list's second element gives: [(text, compressed, first CP)]."""
    word = bytearray(0x400)
    struct.pack_into("<HH", word, 0, wordtext.FIB_IDENT, n_fib)
    struct.pack_into("<H", word, 0x0A, flags)
    struct.pack_into("<I", word, 0x4C, ccp_text)
    placed = []
    for text, compressed, cp in pieces:
        at = len(word)
        word += text.encode("cp1252" if compressed else "utf-16-le")
        placed.append((cp, cp + len(text), at * 2 | 0x40000000 if compressed else at))
    placed.sort()
    cps = [first for first, _, _ in placed] + [placed[-1][1]]
    plc = struct.pack(f"<{len(cps)}I", *cps) + b"".join(struct.pack("<HIH", 0, place, 0) for _, _, place in placed)
    clx = prc + b"\x02" + struct.pack("<I", len(plc)) + plc
    table = bytes(16) + clx
    struct.pack_into("<II", word, 0x01A2, 16, len(clx))
    return bytes(word), {"1Table" if flags & 0x0200 else "0Table": table}


def test_pieces_are_read_in_character_order_whatever_their_place():
    # A fast save appends edits: the second piece of the text is stored first.
    word, tables = _doc([("world.\r", True, 6), ("Hello ", True, 0)], 13,
                        prc=b"\x01" + struct.pack("<H", 3) + b"abc")
    assert wordtext.text(word, tables) == "Hello world."
    # one byte a character is Windows-1252, two UTF-16; and the main document ends at ccpText
    word, tables = _doc([("caf\xe9 ", True, 0), ("価格\rfootnote", False, 5)], 7, flags=0)
    assert wordtext.text(word, tables) == "café 価格"


def test_fields_show_their_result_not_their_code():
    text = "See \x13 HYPERLINK \"http://example.org/\" \x14the plan\x15 and page \x13PAGE\x143\x15.\rNext\x1epart\x1f.\x01"
    word, tables = _doc([(text, True, 0)], len(text))
    assert wordtext.text(word, tables) == "See the plan and page 3.\nNext-part."


@pytest.mark.parametrize("change, message", [
    (dict(flags=0x0300), "encrypted"),
    (dict(n_fib=104 - 4), "Word 6 or 95"),
])
def test_text_it_does_not_read_is_said_to_be_such(change, message):
    word, tables = _doc([("x", True, 0)], 1, **change)
    with pytest.raises(wordtext.WordTextError, match=message):
        wordtext.text(word, tables)


def test_damaged_or_crafted_tables_are_refused_not_read_past():
    word, tables = _doc([("Hello", True, 0)], 5)
    with pytest.raises(wordtext.WordTextError, match="no 1Table stream"):
        wordtext.text(word, {})
    short = bytearray(word)
    struct.pack_into("<I", short, 0x01A6, 1 << 30)                 # lcbClx past the table stream
    with pytest.raises(wordtext.WordTextError, match="outside the table stream"):
        wordtext.text(bytes(short), tables)
    with pytest.raises(wordtext.WordTextError, match="runs past the end of WordDocument"):
        wordtext.text(word[:-3], tables)                            # the piece's bytes cut off
    with pytest.raises(wordtext.WordTextError, match="not a Word 97-2003 document"):
        wordtext.text(b"\0" * 0x400, tables)


def test_doc_meta_says_why_a_doc_has_no_preview(monkeypatch):
    def refuse(word, tables):
        raise wordtext.WordTextError("the document is encrypted (fEncrypted): its text is not read")
    monkeypatch.setattr(wordtext, "text", refuse)
    meta = docmeta.read(FIXTURE.read_bytes())
    assert "text_preview" not in meta and meta["text_note"].startswith("no text preview: the document is encrypted")



def test_crafted_piece_tables_and_fields_cost_little():
    """The commit security review of 5a112bb: pieces that repeat a range each read up to the cap (the cap was per
    piece), and nested field starts made every character scan the open fields."""
    import time

    word, tables = _doc([("abc", True, 0), ("def", True, 3)], 6)
    table = bytearray(tables["1Table"])
    at = 16 + 5                                   # the PlcPcd's CPs, after the Pcdt's type and size
    struct.pack_into("<I", table, at + 4, 0)      # the second piece starts at CP 0 again
    with pytest.raises(wordtext.WordTextError, match="increasing order"):
        wordtext.text(word, {"1Table": bytes(table)})
    deep = "\x13" * (wordtext.MAX_FIELD_DEPTH + 1)
    with pytest.raises(wordtext.WordTextError, match="nested more than"):
        wordtext.clean(deep)
    started = time.monotonic()
    many = ("\x13" * 60 + "x" * 2000 + "\x14" * 60 + "\x15" * 60) * 30
    assert wordtext.clean(many) == ""             # every character inside a field's code
    assert time.monotonic() - started < 2
    big = "y" * (wordtext.MAX_CHARS + 500)
    word, tables = _doc([(big, True, 0)], len(big))
    assert len(wordtext.raw_text(word, tables)) == wordtext.MAX_CHARS


def test_text_outside_the_main_text_and_a_picture_only_document():
    """The MCP server's round r1219 (the USB case): NGDC_blank.doc gave no preview, and its 7 words were taken to be in a
    header or text box. Its main text is one INCLUDEPICTURE field and no part holds text: doc-meta says that. A
    document that does keep text in its headers or text boxes gives it, each part named."""
    picture = '\x13 INCLUDEPICTURE "Image_0" \\* MERGEFORMAT \x14\x01\x15\r\r\r\t\t\r\r'
    word, tables = _doc([(picture, True, 0)], len(picture))
    assert wordtext.pictures_only(word, tables) == ["a linked picture (Image_0)"]
    assert wordtext.part_texts(word, tables) == {}
    word, tables = _doc([("\x01\r", True, 0)], 2)
    assert wordtext.pictures_only(word, tables) == ["an embedded picture or object"]
    word, tables = _doc([("Real text\r", True, 0)], 10)
    assert wordtext.pictures_only(word, tables) == []
    # main text empty; a header (ccpHdd at 0x54) and a text box (ccpTxbx at 0x64) hold text after it
    body, header, box = "\r", "Confidential header\r", "Box words\r"
    word, tables = _doc([(body + header + box, True, 0)], len(body))
    word = bytearray(word)
    struct.pack_into("<I", word, 0x54, len(header))
    struct.pack_into("<I", word, 0x64, len(box))
    assert wordtext.part_texts(bytes(word), tables) == {"headers and footers": "Confidential header",
                                                        "text boxes": "Box words"}
    assert wordtext.text(bytes(word), tables) is None                       # the main text alone, as before


def test_a_damaged_part_is_said_and_the_others_still_read():
    """The commit security review of 20335ce3: one part that could not be read dropped them all, and doc-meta said
    nothing. Each part is read on its own: one past the document's text is said, the ones before it kept."""
    body, header = "\r", "Confidential header\r"
    word, tables = _doc([(body + header, True, 0)], len(body))
    word = bytearray(word)
    struct.pack_into("<I", word, 0x54, len(header))
    struct.pack_into("<I", word, 0x64, 500)                   # text boxes claiming 500 characters past the text
    errors = []
    assert wordtext.part_texts(bytes(word), tables, errors) == {"headers and footers": "Confidential header"}
    assert errors == ["text boxes: its 500 characters lie past the document's text (damaged)"]
