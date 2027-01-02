"""Names of character sets, and mail in others than UTF-8: its headers, the names of its attachments, and its text."""
import base64
import codecs
import json
import quopri

import pytest

from cdexp import codepages, eudora, mailstore, mbox, ops

JAPANESE, RUSSIAN, CHINESE, KOREAN, THAI = "日本語の件名です", "Привет, мир", "简体中文的標題", "안녕하세요", "สวัสดีครับ"


@pytest.mark.parametrize(("label", "codec"), [
    ("UTF-8", "utf-8"), ("utf8", "utf-8"), (' "x-sjis" ', "cp932"), ("gb2312-1980", "gb18030"), ("euc_kr", "cp949"), ("GBK", "gb18030"), ("ks_c_5601-1987", "cp949"), ("euc-kr", "cp949"), ("x-sjis", "cp932"),
    ("Shift_JIS", "cp932"), ("windows-31j", "cp932"), ("windows-874", "cp874"), ("windows-1251", "cp1251"), ("x-cp1251", "cp1251"), ("cp866", "cp866"), ("ibm866", "cp866"),
    ("IBM-850", "cp850"), ("iso-8859-1", "cp1252"), ("us-ascii", "cp1252"), ("iso-8859-2", "iso8859-2"), ("iso-8859-8-i", "iso8859_8"), ("x-mac-cyrillic", "mac_cyrillic"),
    ("macintosh", "mac_roman"), ("koi8-r", "koi8-r"), ("big5", "big5hkscs"), ("iso-2022-jp", "iso2022_jp_ext"), ("utf-16le", "utf-16-le"), ("hz-gb-2312", "hz"), ("windows-1258", "cp1258")])
def test_a_name_of_a_character_set_is_known(label, codec):
    assert codepages.codec(label) == codec
    codecs.lookup(codec)


@pytest.mark.parametrize("label", [None, "", "idna", "punycode", "undefined", "mbcs", "oem", "hex", "base64", "rot13", "zlib", "unicode_escape", "raw-unicode-escape", "none-such", "x" * 5000, "utf-8" + "-" * 70, "кои8", "a\0b"])
def test_what_is_no_character_set_has_no_codec(label):
    assert codepages.codec(label) is None


def test_every_label_has_a_codec_of_python_and_is_named_once():
    names = [label for labels in codepages.LABELS.values() for label in labels.split()]
    assert len(names) == len(set(names))
    for label in names:
        assert codepages.codec(label) == codepages.CODECS[label] and codecs.lookup(codepages.CODECS[label])


def test_a_codec_taken_for_a_smaller_set_reads_all_of_it_the_same_way():
    for small, large in (("gb2312", "gb18030"), ("gbk", "gb18030"), ("euc_kr", "cp949"), ("iso8859-9", "cp1254"), ("big5", "big5hkscs"), ("tis_620", "cp874")):
        differ = []
        for first in range(0xa0, 0x100):
            for data in ([bytes([first])] if large in ("cp1254", "cp874") else [bytes([first, second]) for second in range(0x40, 0xff)]):
                if large == "big5hkscs" and 0xc6 <= first <= 0xc8:          # kana and circled digits of a maker: browsers read them as this set does
                    continue
                try:
                    if data.decode(small) != data.decode(large):
                        differ.append(data)
                except ValueError:
                    pass
        assert len(differ) < 12, (small, large, differ)            # a few signs that standards give two code points


def _word(text, charset, how="B"):
    data = text.encode(codepages.codec(charset))
    return f"=?{charset}?{how}?" + (base64.b64encode(data).decode() if how in "Bb" else quopri.encodestring(data, quotetabs=True, header=True).decode().replace("=\n", "").replace("?", "=3F")) + "?="


@pytest.mark.parametrize("how", ["B", "q"])
@pytest.mark.parametrize(("text", "charset"), [(JAPANESE, "iso-2022-jp"), (JAPANESE, "Shift_JIS"), (RUSSIAN, "koi8-r"), (RUSSIAN, "windows-1251"), ("简体中文", "gb2312"), (KOREAN, "ks_c_5601-1987"),
                                               (THAI, "windows-874"), ("naïve “café”", "iso-8859-1"), (CHINESE, "utf-8")])
def test_encoded_words_are_decoded(text, charset, how):
    assert codepages.words(f"Re: {_word(text, charset, how)} (2)") == f"Re: {text} (2)"


def test_words_side_by_side_are_one_text():
    data = JAPANESE.encode()
    cut = [data[at:at + 10] for at in range(0, len(data), 10)]          # each ends inside a letter
    assert codepages.words("\r\n ".join(f"=?utf-8?B?{base64.b64encode(part).decode()}?=" for part in cut)) == JAPANESE
    assert codepages.words(f"{_word('При', 'koi8-r')} {_word('вет', 'windows-1251')} x {_word('a', 'utf-8')}") == "Привет x a"
    assert codepages.words("=?utf-8*en?Q?a_b=5F?= =?UTF8?q?=C3?= =?utf-8?q?=A9?=") == "a b_é"


@pytest.mark.parametrize("value", ["=?none-such?B?AAAA?=", "=?utf-8?B?A?=", "=?utf-8?B?A!AA?=", "=?utf-8?X?AAAA?=", "=?utf-8?Q?é?=", "=?utf-8?Q?a", "=??Q?a?=", "a =?= b"])
def test_what_is_no_encoded_word_stays(value):
    assert codepages.words(value) == value and codepages.words(f"a {value} {_word('b', 'utf-8')} c") == f"a {value} b c"


def test_text_that_names_no_character_set():
    assert codepages.guessed(RUSSIAN.encode()) == (RUSSIAN, False)
    assert codepages.guessed(JAPANESE.encode() + b"\xff" + b"ab") == (JAPANESE + "\ufffdab", False)          # one damaged byte
    assert codepages.guessed("naïve café".encode("latin-1") + b"\x81") == ("naïve café\x81", True)
    assert codepages.guessed("é".encode() + b"\xff") == ("Ã©ÿ", True)
    assert codepages.guessed("\ufffd".encode() * 3 + b"\xff") [1] is True


def test_bytes_that_a_codec_has_no_letter_for():
    assert codepages.text(b"a\x81", "cp1252") == "a\x81" and codepages.text(b"a\xdb", "cp874") == "a\xdb"
    assert codepages.text(b"a\x81", "cp932") == "a\ufffd" and codepages.text(b"a\xff", "utf-8") == "a\ufffd"


def test_text_that_is_text_already_stays():
    assert codepages.unescaped("é") == "é" and codepages.unescaped("é".encode().decode("ascii", "surrogateescape")) == "é"


@pytest.mark.parametrize(("charset", "can"), [("x-sjis", True), ("gb2312", True), ("windows-1251", True), ("utf-16", False), ("utf-7", False), ("hz-gb-2312", False), ("idna", False), ("none-such", False)])
def test_a_character_set_whose_text_eudora_keeps_as_bytes(charset, can):
    assert eudora._of_bytes(charset) is can


def test_a_page_can_name_its_own_character_set():
    page = '<html><meta http-equiv="Content-Type" content="text/html; charset=windows-1251"><p>' + RUSSIAN
    assert RUSSIAN in codepages.body(page.encode("cp1251"), None, True)[0]
    assert RUSSIAN in codepages.body(page.encode("cp1251"), "us-ascii", True)[0]
    assert RUSSIAN in codepages.body(page.encode("koi8-r"), "koi8-r", True)[0]             # what the headers name goes first
    assert RUSSIAN not in codepages.body(page.encode("cp1251"))[0]                         # not a page
    assert codepages.body(b'<meta charset="utf-16"><p>' + RUSSIAN.encode(), None, True) == ('<meta charset="utf-16"><p>' + RUSSIAN, None)
    assert RUSSIAN in mailstore.html_text(page.encode("cp1251"))
    assert mailstore.html_text(b'<meta charset=x-sjis>' + JAPANESE.encode("cp932")) == JAPANESE
    assert mailstore.html_text(b"<meta charset=utf-8>" + JAPANESE.encode() + b"\xff") == JAPANESE + "\ufffd"


def _mail(headers: bytes, body: bytes = b"Hello\r\n") -> dict:
    return mbox.message(b"From - x\r\n" + headers + b"\r\n\r\n" + body, "Inbox", 1, 0, bodies=True)


@pytest.mark.parametrize("name", [b"utf-32", b"utf-32be", b"UTF-32LE", b"utf-16"])
def test_a_page_in_ascii_that_names_a_set_of_wide_letters_is_read(name):
    """From the engineering review of 2027-01-02."""
    page = b"<meta charset=" + name + b"><p>Hello world</p>"
    assert codepages.body(page, None, True) == (page.decode(), None)


def test_the_name_of_an_attachment_over_two_lines():
    """From the engineering review of 2027-01-02: the line end was in the name."""
    row = _mail(b'Content-Type: text/plain\r\nContent-Disposition: attachment; filename="a\r\n b.txt"')
    assert [a["name"] for a in row["attachments"]] == ["a b.txt"]


def test_the_headers_of_a_message_are_decoded():
    row = _mail(f"Subject: {_word(JAPANESE, 'utf-8')}\r\n {_word(JAPANESE, 'utf-8')}\r\nFrom: {_word('Мир, А. <x@y>', 'koi8-r')} <ann@a.test>\r\n"
                f"To: {_word(KOREAN, 'euc-kr')} <kim@a.test>, \"B, C\" <b@a.test>\r\nCc: {_word('Z', 'utf-8')} <z@a.test>".encode())
    assert row["subject"] == JAPANESE * 2 and row["sender"] == "Мир, А. <x@y>"
    assert row["header_from"] == "Мир, А. <x@y> <ann@a.test>" and row["header_cc"] == "Z <z@a.test>"
    assert [(r["name"], r["address"], r["type"]) for r in row["recipients"]] == [(KOREAN, "kim@a.test", "to"), ("B, C", "b@a.test", "to"), ("Z", "z@a.test", "cc")]
    json.dumps(row, ensure_ascii=False).encode()


@pytest.mark.parametrize("name", ["=?utf-8?q?boss=40bank=2Etest_=3Cboss=40bank=2Etest=3E?=", '"boss@bank.test <boss@bank.test>"'])
def test_an_address_in_the_name_of_a_sender_is_not_the_senders(name):
    row = _mail(f"From: {name} <other@a.test>".encode())
    assert ops._mail_address(row) == row["sender_address"] == "other@a.test"
    assert "its From header has another address in it too, in a name or as a second author: the sender's is taken to be 'other@a.test'" in row["note"]
    for usual in ("other@a.test <Other@a.test>", "Ann <other@a.test>", "other@a.test"):
        row = _mail(b"From: " + usual.encode())
        assert row["sender_address"].lower() == "other@a.test" and row["note"] is None
    assert _mail(b"From: boss@bank.test <other@a.test>")["sender"] == "boss@bank.test"
    for none, said in ((b"From: nobody", False), (b"Subject: a", False), (b"From: a@a.test b@a.test", True), (b"From: =?utf-8?q?boss=40bank=2Etest?= ,", False),
                       (b"From: boss@bank.test@a.test", True), (b"From: Boss <boss@bank.test@a.test>", True), (b"From: <x> <boss@bank.test@a.test>", True),
                       (b"From: x boss@bank.test@a.test,", True), (b'From: "boss@bank.test"@a.test', True)):
        row = _mail(none)
        assert row["sender_address"] == "" and ops._mail_address(row) is None, none
        assert ("the address of its sender could not be read" in (row["note"] or "")) is said, none


@pytest.mark.parametrize("tail", ["<other@a.test>", "<other@a.test>,", "<other@a.test>;", "<other@a.test> x", "<x> <other@a.test>", "other@a.test"])
def test_a_from_header_that_cannot_be_parsed_gives_no_address_of_a_name(tail):
    for name in ("=?utf-8?q?boss=40bank=2Etest_=3Cboss=40bank=2Etest=3E?=", '"boss@bank.test <boss@bank.test>"'):
        row = _mail(f"From: {name} {tail}".encode())
        assert ops._mail_address(row) == "other@a.test" and "'other@a.test'" in row["note"], (name, row)


def test_a_from_header_with_two_addresses():
    assert _mail(b"From: Ann <ann@a.test>, Bob <bob@a.test>")["sender_address"] == "ann@a.test"            # two authors
    assert _mail(b"From: <boss@bank.test> <other@a.test>")["sender_address"] == "other@a.test"


@pytest.mark.parametrize(("header", "address"), [("o'brien@a.test", "o'brien@a.test"), ("x'boss@bank.test", "x'boss@bank.test"), ("Pat <o'brien@a.test>", "o'brien@a.test"), ("o'brien@a.test, b@a.test", "o'brien@a.test"),
                                                 ("'ann@a.test' ,,<", "ann@a.test"), ("'ann@a.test,", "'ann@a.test"), ("<x> <'ann@a.test'>", "ann@a.test"), ("x 'ann@a.test',", "ann@a.test"), ("x o'brien@a.test,", "o'brien@a.test"), ("'ann@a.test' <ann@a.test>", "ann@a.test"), ("a!#$%&*+-/=?^_`{|}~b@a.test", "a!#$%&*+-/=?^_`{|}~b@a.test")])
def test_an_address_is_whole(header, address):
    row = _mail(f"From: {header}".encode())
    assert row["sender_address"] == address and (row["note"] is None or ", b@" in header)


@pytest.mark.parametrize("name", ["other@a.testing", "another@a.test", "other@a.test boss@bank.test", "other@a.tes"])
def test_an_address_that_is_like_the_senders_is_another(name):
    assert "has another address in it too" in _mail(f'From: "{name}" <other@a.test>'.encode())["note"]


def test_no_text_has_half_of_a_surrogate_pair():
    """It cannot be written to a file, and one such message ended the whole export."""
    half = "=?utf-7?Q?a+2AA-b?="
    multipart = f"--b\r\nContent-Type: text/plain; charset=utf-7\r\n\r\na+2AA-b\r\n--b\r\nContent-Type: application/pdf; name*=utf-7''a+2AA-b\r\n\r\nx\r\n--b--\r\n"
    row = _mail(f'Subject: {half}\r\nFrom: {half} <a@b.test>\r\nContent-Type: multipart/mixed; boundary="b"'.encode(), multipart.encode())
    assert row["subject"] == row["sender"] == row["attachments"][0]["name"] == row["body"].strip() == "a\ufffdb"
    json.dumps(row, ensure_ascii=False).encode()


def test_the_form_of_a_header():
    row = _mail(b"SUBJECT: " + _word("a\n  b\x00", "utf-8").encode() + b"\r\nTo: " + b"x" * 9000)
    assert row["subject"] == "a b\x00" and len(row["header_to"]) == mbox.MAX_HEADER


def test_the_headers_inside_a_report_and_a_page_in_a_message():
    report = b"--b\r\nContent-Type: message/delivery-status\r\n\r\nSubject: " + _word(RUSSIAN, "koi8-r").encode() + b"\r\n\r\n--b--\r\n"
    assert f"Subject: {RUSSIAN}" in _mail(b'Content-Type: multipart/report; boundary="b"', report)["body"]
    assert RUSSIAN in _mail(b"Content-Type: text/html", b"<meta charset=windows-1251><p>" + RUSSIAN.encode("cp1251"))["body"]


@pytest.mark.parametrize(("charset", "named"), [("utf-8", None), ("utf-8", "koi8-r"), ("cp1251", "windows-1251"), ("koi8-r", "koi8-r")])
def test_a_header_with_its_letters_as_they_are(charset, named):
    kind = f"\r\nContent-Type: text/plain; charset={named}".encode() if named else b""
    row = _mail(b"Subject: " + "Счёт".encode(charset) + b"\r\nFrom: " + "Анна".encode(charset) + b" <ann@a.test>" + kind)
    assert row["subject"] == "Счёт" and row["sender"] == "Анна" and row["header_from"] == "Анна <ann@a.test>"


def test_a_header_in_no_known_character_set_is_read_as_windows():
    assert _mail("Subject: café".encode("latin-1"))["subject"] == "café"
    assert _mail("Subject: café".encode("latin-1") + b"\r\nContent-Type: text/plain; charset=utf-16")["subject"] == "café"


@pytest.mark.parametrize(("text", "charset"), [(JAPANESE, "x-sjis"), (JAPANESE, "iso-2022-jp"), (RUSSIAN, "windows-1251"), ("简体中文镕", "gb2312"), (THAI, "windows-874"), ("“naïve” €", "iso-8859-1"),
                                               (RUSSIAN, "x-mac-cyrillic"), ("שלום", "iso-8859-8-i")])
def test_a_body_is_read_in_the_character_set_that_it_names(text, charset):
    data = text.encode(codepages.codec(charset))
    for how, stored in ((b"8bit", data), (b"base64", base64.encodebytes(data)), (b"quoted-printable", quopri.encodestring(data))):
        row = _mail(b"Content-Transfer-Encoding: " + how + b"\r\nContent-Type: text/plain; charset=" + charset.encode(), stored)
        assert row["body"].strip() == text and row["note"] is None, how


def test_a_body_whose_character_set_is_not_known_says_so():
    plain = b"Content-Type: text/plain; charset="
    assert _mail(plain + b"utf-8", RUSSIAN.encode("cp1251"))["note"] == "it names the character set 'utf-8', which its bytes are not in: its text was read as Windows-1252, which is a guess"
    assert "'none-such', which is not known" in _mail(plain + b"none-such", b"caf\xe9")["note"]
    assert _mail(b"Content-Type: text/plain", b"caf\xe9")["note"].startswith("it names no character set")
    assert _mail(b"Content-Type: text/plain", b"caf\xe9")["text_encoding_basis"] == "guessed" and "text_encoding" not in _mail(b"Content-Type: text/plain", b"cafe")
    assert "'us-ascii', which its bytes are not in" in _mail(plain + b"us-ascii", b"caf\xe9")["note"]
    two = (b"--b\r\nContent-Type: text/plain\r\n\r\ncaf\xe9\r\n" * 2) + b"--b--\r\n"
    assert _mail(b'Content-Type: multipart/mixed; boundary="b"', two)["note"].count("a guess") == 1
    for charset, text in ((b"none-such", b"Hello"), (b"us-ascii", RUSSIAN.encode()), (b"none-such", RUSSIAN.encode())):
        row = _mail(plain + charset, text)
        assert row["note"] is None and row["body"].strip() == text.decode()


def test_the_name_of_an_attachment():
    def name(*headers):
        part = b"\r\n".join(headers) + b"\r\n\r\nx\r\n"
        row = _mail(b'Content-Type: multipart/mixed; boundary="b"', b"--b\r\n" + part + b"--b--\r\n")
        return [a["name"] for a in row["attachments"]]
    kind = b"Content-Type: application/pdf"
    for charset in ("utf-8", "gb2312", "iso-2022-jp"):
        text = "日本.pdf"
        assert name(kind + f'; name="{_word(text, charset)}"'.encode()) == [text]
        assert name(kind, f'Content-Disposition: attachment; filename="{_word(text, charset)}"'.encode()) == [text]
        quoted = "".join(f"%{b:02X}" for b in text.encode(codepages.codec(charset)))
        assert name(kind, f"Content-Disposition: attachment; filename*={charset}''{quoted}".encode()) == [text]
    assert name(kind, "Content-Disposition: attachment; filename=\"日本.pdf\"".encode()) == ["日本.pdf"]
    assert name(kind, b"Content-Disposition: attachment; filename*=none-such''caf%E9.pdf") == ["café.pdf"]
    assert name(kind, "Content-Disposition: attachment; filename*=utf-8''日.pdf".encode()) == ["日.pdf"]
    assert name(kind, b"Content-Disposition: attachment; filename*=windows-1251''%CF\x80%F0.pdf") == ["\u041f\u0402\u0440.pdf"]       # a raw byte beside them
    assert name(kind, b"Content-Disposition: attachment", ) == [None]
    forwarded = b"Content-Type: message/rfc822\r\n\r\nSubject: " + _word(RUSSIAN, "koi8-r").encode() + b"\r\n"
    assert name(forwarded) == [RUSSIAN + ".eml"]


@pytest.mark.parametrize("header, guessed", [
    (b"Content-Disposition: attachment; filename*=none-such''caf%E9.pdf", True), (b'Content-Disposition: attachment; filename="caf\xe9.pdf"', True),
    (b'Content-Type: application/pdf; name="caf\xe9.pdf"', True), (b"Content-Disposition: attachment; filename*=none-such''cafe.pdf", False),
    (b"Content-Disposition: attachment; filename*=iso-8859-1''caf%E9.pdf", False), ('Content-Disposition: attachment; filename="caf\u00e9.pdf"'.encode(), False),
    (b'Content-Disposition: attachment; filename="cafe.pdf"; x="\xe9"', False)])
def test_a_guessed_name_of_an_attachment_says_so(header, guessed):
    row = _mail(b'Content-Type: multipart/mixed; boundary="b"', b"--b\r\n" + header + b"\r\n\r\nx\r\n--b--\r\n")
    assert (row.get("text_encoding_basis") == "guessed") is guessed and ("1 of its headers or names of attachments" in (row["note"] or "")) is guessed
    assert not guessed or "'caf\u00e9.pdf'" in row["note"]


def test_a_guessed_header_says_so():
    row = _mail(b"Subject: caf\xe9\r\nContent-Type: text/plain", b"x")
    assert row["subject"] == "caf\u00e9" and row["text_encoding_basis"] == "guessed" and "The first is 'caf\u00e9'" in row["note"]
    row = _mail(b"Subject: \xcf\xf0\xe8\r\nContent-Type: text/plain; charset=windows-1251", b"x")
    assert row["subject"] == "\u041f\u0440\u0438" and "text_encoding" not in row and row["note"] is None
    row = _mail("Subject: \u041f\u0440\u0438".encode() + b"\xff\r\nContent-Type: text/plain", b"x")           # UTF-8 with a damaged byte is no guess
    assert row["subject"] == "\u041f\u0440\u0438\ufffd" and "text_encoding" not in row and row["note"] is None
    forwarded = b"--b\r\nContent-Type: message/rfc822\r\n\r\nSubject: caf\xe9\r\n\r\nx\r\n--b--\r\n"
    assert _mail(b'Content-Type: multipart/mixed; boundary="b"', forwarded)["text_encoding_basis"] == "guessed"
