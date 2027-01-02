"""The text of RTF in every script. What is marked Apple was read the same by `textutil` of macOS 27.3.1 on 2027-01-02."""
import struct
import types

import pytest

from test_stickynotes import snt

from cdexp import codepages, mailstore, pstcarve, rtftext, stickynotes
from cdexp.mailstore import html_text
from cdexp.rtftext import rtf_text


def _hex(text, page):
    return b"".join(b"\\'%02x" % c for c in text.encode(page))


def _rtf(body, fonts=rb"{\f0 Arial;}", head=rb"\ansi\ansicpg1252\deff0"):
    return rb"{\rtf1" + head + rb"{\fonttbl" + fonts + b"}" + body + b"}"


@pytest.mark.parametrize(("page", "text"), [(1251, "Привет"), (932, "表示ソース"), (936, "中文文件"), (949, "안녕하세요"), (950, "許功蓋"), (1253, "Ελληνικά"), (1255, "שלום"), (1256, "مرحبا"), (874, "ไทย"), (1250, "Žluťoučký")])
def test_a_document_in_its_own_code_page(page, text):
    head = rb"\ansi\ansicpg%d\deff0" % page
    assert rtf_text(_rtf(rb"\f0 " + _hex(text, f"cp{page}"), head=head)) == text
    if page != 1250:            # a font that says Windows-1252, and its text does not; in Czech the two cannot be told apart
        assert rtf_text(_rtf(rb"\f0 " + _hex(text, f"cp{page}"), rb"{\f0\fcharset0 Arial;}", head)) == text


@pytest.mark.parametrize(("charset", "text"), [(204, "Привет"), (128, "表示ソース"), (134, "中文"), (129, "안녕"), (136, "許功蓋"), (161, "Ελληνικά"), (177, "שלום"), (178, "مرحبا"), (222, "ไทย"), (238, "Žluť"), (162, "ğış"), (186, "ąžuolas")])
def test_a_font_has_its_own_character_set(charset, text):
    page = f"cp{rtftext.CHARSETS[charset]}"
    fonts = rb"{\f0\fcharset0 Arial;}{\f1\fnil\fcharset%d X;}" % charset
    assert rtf_text(_rtf(rb"\f0 caf\'e9 \f1 " + _hex(text, page) + rb"\f0  \'e9t\'e9", fonts)) == f"café {text} été"            # Apple


def test_a_western_letter_in_a_font_of_windows_1252():
    for page in (1251, 932, 936):
        assert rtf_text(_rtf(rb"\f0 caf\'e9 x", rb"\f0\fswiss\fcharset0 Helvetica;", rb"\ansi\ansicpg%d" % page)) == "café x"     # Apple
    assert rtf_text(_rtf(rb"\f0 \'e9\'e8", rb"{\f0\fcharset0 A;}", rb"\ansi\ansicpg1251")) == "éè"
    assert rtf_text(_rtf(rb"\f0 Fran\'e7a\'ees \'e9l\'e8ve", rb"{\f0\fcharset0 A;}", rb"\ansi\ansicpg1251")) == "Françaîs élève"


def test_one_letter_in_a_font_of_windows_1252_in_an_east_asian_document():
    fonts, head = rb"{\f0\fcharset0 A;}", rb"\ansi\ansicpg%d"
    assert rtf_text(_rtf(rb"\f0 " + _hex("許", "cp950"), fonts, head % 950)) == "許"
    assert rtf_text(_rtf(rb"\f0 5 \'b1 1", fonts, head % 932)) == "5 ± 1"                  # a letter of one byte in Shift JIS as well: ｱ


def test_text_before_the_document_names_its_page_is_not_in_it():
    assert rtf_text(rb"{\rtf1\ansi{\fonttbl{\f0\fcharset0 A;}}\f0 \'cf\'f0\'e8\ansicpg1251 \'cf\'f0\'e8}") == "ÏðèПри"


def test_a_letter_of_two_bytes_written_in_two_ways():
    fonts = rb"{\f0\fcharset128 MS Gothic;}"
    assert rtf_text(_rtf(b"\\f0 \\'95\\\\\\'8e\\'a6", fonts)) == "表示"                    # its second byte as an escaped \
    assert rtf_text(_rtf(b"\\f0 \\'83A\\'83\\{", fonts)) == "アボ"[:1] + b"\x83{".decode("cp932")      # as a letter of ASCII, and an escaped {
    assert rtf_text(_rtf(b"\\f0 " + "あい".encode("cp932"), fonts)) == "あい"
    assert rtf_text(_rtf(b"\\f0 \\'82\\par \\'a0", fonts)) == "\ufffd\n" + b"\xa0".decode("cp932")     # a line between: no letter


def test_the_font_goes_back_with_its_group_and_with_plain():
    fonts = rb"{\f0\fcharset204 A;}{\f1\fcharset0 B;}"
    head = rb"\ansi\ansicpg1252\deff1"
    assert rtf_text(_rtf(rb"{\f0 \'c4\'e0}\'e9", fonts, head)) == "Даé"                                           # Apple
    assert rtf_text(_rtf(rb"\f0 \'c4\'e0\plain \'e9", fonts, head)) == "Даé"                                       # LibreOffice; Apple keeps the font
    assert rtf_text(_rtf(rb"\'c4\'e0", fonts, rb"\ansi\deff0")) == "Да"


def test_letters_past_the_first_plane_are_one():
    assert rtf_text(rb"{\rtf1\ansi\uc0\u55357 \u56832 x\u-10179 \u-8704 }") == "😀x😀"                              # Apple
    half = rtf_text(rb"{\rtf1\ansi\uc1\u55357?x}")
    assert half == "\ufffdx" and half.encode()
    assert rtf_text(rb"{\rtf1\ansi\uc2\u34920\'95\'5c!}") == "表!"


@pytest.mark.parametrize(("head", "raw", "text"), [(rb"\mac", rb"caf\'8e", "café"), (rb"\pc", rb"caf\'82", "café"), (rb"\pca", rb"\'9b", "ø"), (rb"\ansi\ansicpg10007", rb"\'8f", "П"), (rb"\ansi\ansicpg99999", rb"\'e9", "é"),
                                                   (rb"\ansi\ansicpg20866", _hex("Привет", "koi8_r"), "Привет")])
def test_the_page_of_the_document(head, raw, text):
    assert rtf_text(rb"{\rtf1" + head + b" " + raw + b"}") == text


def test_what_is_no_text_is_left_out_and_a_font_table_names_no_page_outside_it():
    doc = rb"{\rtf1\ansi{\fonttbl{\f0\fcharset204 \'c0\'f0;}}{\*\generator x;}{\info{\title T}}\f0\fcharset128 \'c4\'e0}"
    assert rtf_text(doc) == "Да"
    assert rtf_text(rb"{\rtf1\ansi{\fonttbl{\f0\cpg1251 A;}}\f0 \'c4\'e0}") == "Да"


def test_many_fonts_are_bounded(monkeypatch):
    monkeypatch.setattr(rtftext, "MAX_FONTS", 2)
    fonts = b"".join(rb"{\f%d\fcharset204 A;}" % n for n in range(4))
    assert rtf_text(_rtf(rb"\f1 \'c4\f3 \'c4", fonts)) == "ДÄ"


def test_numbers_of_code_pages():
    assert {n: codepages.number(n) for n in (1252, 932, 65001, 10000, 28592, 28605, 20866, 54936, 0, -1, None, "x", 77777, 4242)} == {
        1252: "cp1252", 932: "cp932", 65001: "utf-8", 10000: "mac_roman", 28592: codepages.codec("iso-8859-2"), 28605: codepages.codec("iso-8859-15"), 20866: "koi8_r", 54936: "gb18030", 0: None, -1: None, None: None,
        "x": None, 77777: None, 4242: None}
    for name in codepages.NUMBERS.values():
        b"a".decode(name, "replace")


def test_an_html_body_in_the_code_page_that_its_message_gives():
    raw = "<p>Привет, мир</p>".encode("cp1251")
    assert html_text(raw, 1251) == "Привет, мир" and html_text("<p>表示</p>".encode("cp932"), 932) == "表示"
    assert html_text("<p>Привет</p>".encode(), 65001) == "Привет" and html_text(raw, 99999) == html_text(raw)


@pytest.mark.parametrize(("page", "raw", "guess"), [(None, b"<p>caf\xe9 attached</p>", True), (None, b"<meta charset=windows-1251><p>\xcf</p>", False), (None, b"<p>cafe</p>", False)])
def test_an_outlook_body_that_names_no_character_set_says_the_guess(page, raw, guess):
    """Read as Windows-1252 without a word."""
    live = mailstore._message(types.SimpleNamespace(plain_text_body=None, html_body=raw), "/Inbox")
    carved = pstcarve.as_messages([{"offset": 1, "how": "a block", "html": raw, "html_page": page}])[0]
    for row in (live, carved):
        assert ("it names no character set: its text was read as Windows-1252, which is a guess" in (row["note"] or "")) == guess
        assert (row.get("text_encoding"), row.get("text_encoding_basis")) == (("cp1252", "guessed") if guess else (None, None))
    assert mailstore.attachment_mentioned(live["note"], 0) == (b"attached" in raw)          # the note before it stays
    told = pstcarve.as_messages([{"offset": 1, "how": "a block", "html": raw, "html_page": 1252}])[0]
    assert "text_encoding" not in told


def _context(values):
    """A property context's heap with these (id, type, bytes or number)."""
    class Heap:
        user_root = 1
    items = {2: b""}
    for n, (ident, kind, value) in enumerate(sorted(values)):
        if isinstance(value, bytes):
            items[100 + n] = value
            value = 100 + n
        items[2] += struct.pack("<HHI", ident, kind, value)
    items[1] = bytes([pstcarve.BTH_SIGNATURE, 2, 6, 0]) + struct.pack("<I", 2)
    Heap.get = lambda self, hid: items.get(hid)
    return Heap()


def test_a_text_of_an_old_store_is_in_the_page_that_its_message_gives():
    subject = "Привет".encode("cp1251")
    read = lambda *more: pstcarve.properties(_context([(0x37, pstcarve.PT_STRING8, subject), *more]))[0x37][1]          # noqa: E731
    assert read((0x3FFD, 3, 1251)) == "Привет" and read((0x3FDE, 3, 1251)) == "Привет" and read((0x3FDE, 3, 1252), (0x3FFD, 3, 1251)) == "Привет"
    assert read() == read((0x3FFD, 3, 4242)) == "Ïðèâåò"


@pytest.mark.parametrize(("head", "fonts", "raw", "number"), [
    (rb"\ansi\ansicpg99999", rb"{\f0 A;}", rb"\'e9", 99999), (rb"\ansi\ansicpg0", rb"{\f0 A;}", rb"\f0 \'e9", 0), (rb"\ansi\ansicpg99999", rb"{\f0 A;}", b"\xe9", 99999),
    (rb"\ansi\ansicpg99999", rb"{\f0 A;}", b"cafe \\u233?", None), (rb"\ansi", rb"{\f0 A;}", rb"\'e9", None), (rb"\ansi\ansicpg1251", rb"{\f0 A;}", rb"\'e9", None),
    (rb"\mac\ansicpg99999", rb"{\f0 A;}", rb"\'8e", None), (rb"\ansi\ansicpg99999", rb"{\f0\fcharset204 A;}", rb"\f0 \'e9", None),
    (rb"\ansi\ansicpg99999", rb"{\f0\cpg1252 A;}", rb"\f0 \'e9", None),
    (rb"\ansi\ansicpg99999", rb"{\f0\fcharset1 A;}", rb"\f0 \'e9", 99999), (rb"\ansi\ansicpg99999", rb"{\f0\fcharset0 A;}", rb"\f0 \'e9", None), (rb"\ansi\ansicpg99999\ansicpg1252", rb"{\f0 A;}", rb"\'e9", None)])
def test_a_code_page_that_is_not_known_is_said(head, fonts, raw, number):
    """Only where letters were read with it: a font can give its own character set, and \\u needs none."""
    said = []
    assert rtf_text(_rtf(raw, fonts, head), said) == rtf_text(_rtf(raw, fonts, head))
    assert said == ([] if number is None else [f"its RTF names the code page {number}, which is not known: its text was read as Windows-1252, which is a guess"])


def test_a_message_and_a_sticky_note_say_it():
    raw = _rtf(rb"caf\'e9", head=rb"\ansi\ansicpg99999")
    live = mailstore._message(types.SimpleNamespace(plain_text_body=None, html_body=None, rtf_body=raw), "/Inbox")
    packed = len(raw).to_bytes(4, "little")
    carved = pstcarve.as_messages([{"offset": 1, "how": "a block", "rtf": (len(raw) + 12).to_bytes(4, "little") + packed + b"MELA" + bytes(4) + raw}], bodies=True)[0]
    assert carved["body"] == "café"
    older = _rtf(rb"old caf\'e9", head=rb"\ansi\ansicpg88888")
    notes = list(stickynotes.read_snt(snt([("a1b2", raw, "")], ["a1b2"], older), []))
    assert [row["text"] for row in notes] == ["café", "old café"]
    for row, number in ((live, 99999), (carved, 99999), (notes[0], 99999), (notes[1], 88888)):
        assert f"names the code page {number}, which is not known" in row["note"] and (row["text_encoding"], row["text_encoding_basis"]) == ("cp1252", "guessed"), row
    assert notes[1]["note"].startswith("RTF at offset ")
    (known,) = stickynotes.read_snt(snt([("a1b2", _rtf(rb"caf\'e9"), "")], ["a1b2"]), [])
    assert known["note"] is None and "text_encoding" not in known
