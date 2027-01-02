"""How the GUI's file viewer reads text (frontend/src/text.ts), run as it is by Node. Skipped where Node cannot run TypeScript."""

import base64
import json
import shutil
import subprocess
from pathlib import Path

import pytest

MODULE = Path(__file__).resolve().parent.parent / "frontend" / "src" / "text.ts"
RUN = """
import { readFileSync } from "node:fs";
const { decodeText, ENCODINGS, DOS, rulesText, unseen, withCodes, readAs } = await import(process.argv[1]);
const asked = JSON.parse(readFileSync(0, "utf-8"));
console.log(JSON.stringify(asked.map(([data, cut, chosen, system, source, basis]) => chosen === "row" ? readAs(system) : chosen === "unseen" ? [unseen(system), withCodes(system)] : chosen === "rules" ? rulesText(new Uint8Array(Buffer.from(data, "base64"))) : decodeText(new Uint8Array(Buffer.from(data, "base64")), cut, chosen, system, source, basis))
  .concat(ENCODINGS.map(([id]) => DOS[id] ? id : new TextDecoder(id).encoding))));
"""


def _node(asked: list) -> list:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is not installed")
    version = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=60).stdout
    if tuple(int(part) for part in version.strip().lstrip("v").split(".")[:2]) < (22, 18):
        pytest.skip(f"Node {version.strip()} does not run TypeScript")
    data = json.dumps([[base64.b64encode(raw).decode(), cut, chosen, *system] for raw, cut, chosen, *system in asked])
    done = subprocess.run([node, "--input-type=module", "-e", RUN, MODULE.as_uri()], input=data, capture_output=True, text=True,
                          encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_text_is_read_in_the_encoding_that_its_bytes_tell_or_that_was_chosen():
    latin, korean = "Report of 3 May:\r\n\tcafé", "안녕하세요, 보고서"
    cases = [
        (latin.encode(), False, "", latin, "UTF-8"),
        (latin.encode("utf-8-sig"), False, "", latin, "UTF-8 (with a byte order mark)"),
        (b"\xff\xfe" + korean.encode("utf-16-le"), False, "", korean, "UTF-16 LE (with a byte order mark)"),
        (b"\xfe\xff" + korean.encode("utf-16-be"), False, "", korean, "UTF-16 BE (with a byte order mark)"),
        (latin.encode("cp1252"), False, "", latin, "Windows-1252, a guess (not valid UTF-8)"),
        (latin.encode("utf-16-le"), False, "", latin, "UTF-16 LE (no byte order mark: told from its zero bytes)"),
        (latin.encode("utf-16-be"), False, "", latin, "UTF-16 BE (no byte order mark: told from its zero bytes)"),
        (korean.encode("utf-16-le"), False, "utf-16le", korean, "UTF-16 LE, as chosen"),
        ("Привет".encode("cp1251"), False, "windows-1251", "Привет", "Windows-1251 (Cyrillic), as chosen"),
        (b"", False, "", "", "UTF-8"),
        # numbers of two bytes, and text with zeros in it, are not taken for UTF-16
        (bytes((1, 0, 2, 0, 3, 0)), False, "", "\x01\0\x02\0\x03\0", "UTF-8"),
        (b"a\0\0b", False, "", "a\0\0b", "UTF-8"),
        # cut at the viewer's limit, in the middle of a character: what is there is still UTF-8
        ("éé".encode()[:-1], True, "", "é", "UTF-8"),
        ("éé".encode()[:-1], False, "", "Ã©Ã", "Windows-1252, a guess (not valid UTF-8)"),
        (latin.encode("utf-16-le")[:-1], True, "", latin[:-1], "UTF-16 LE (no byte order mark: told from its zero bytes)"),
    ]
    answers = _node([case[:3] for case in cases] + [(b"ab\xff", False, "utf-8")])
    for (raw, cut, chosen, text, encoding), answer in zip(cases, answers):
        assert answer == {"text": text, "encoding": encoding}, (raw, cut, chosen)
    wrong = answers[len(cases)]
    assert wrong["text"] == "ab\ufffd" and "some of its bytes are not valid" in wrong["encoding"]
    names = answers[len(cases) + 1:]
    assert len(names) == len(set(names)) == 42                  # each is one that the browser knows, and another


def test_every_encoding_reads_as_python_does():
    """All 42, and the code pages of DOS at every byte: their tables are written out in text.ts."""
    words = {"windows-1257": "Ąžuolas", "windows-1258": "đơn", "windows-874": "สวัสดี", "koi8-u": "Їжак", "iso-8859-2": "Łódź", "iso-8859-15": "10 € œuf",
             "iso-8859-3": "Ħal", "iso-8859-4": "Ģirts", "iso-8859-5": "Привет", "iso-8859-6": "سلام", "iso-8859-7": "Καλημέρα", "iso-8859-8": "שלום", "iso-8859-10": "Þórður",
             "iso-8859-13": "Ąžuolas", "iso-8859-14": "Ŵyn", "iso-8859-16": "Țară",
             "macintosh": "Œuvre", "x-mac-cyrillic": "Привет", "iso-2022-jp": "日本語"}
    codec = {"windows-874": "cp874", "macintosh": "mac_roman", "x-mac-cyrillic": "mac_cyrillic"}
    pages = ("cp437", "cp850", "cp852", "cp737", "cp857", "cp862")
    every = bytes(range(256))
    answers = _node([(word.encode(codec.get(name, name)), False, name) for name, word in words.items()] + [(every, False, page) for page in pages])
    assert [answer["text"] for answer in answers[:len(words)]] == list(words.values())
    assert [answer["text"] for answer in answers[len(words):][:len(pages)]] == [every.decode(page, "replace") for page in pages]
    assert all(answer["encoding"].endswith(", as chosen") for answer in answers[:len(words)])
    assert ["not valid" in answer["encoding"] for answer in answers[len(words):][:len(pages)]] == [False] * 4 + [True, False]       # 857 has three bytes with no letter


def test_utf_16_with_no_mark_in_other_scripts():
    texts = ["Привет, мир!\r\nОтчёт — 3 мая", "Καλημέρα κόσμε", "שלום עולם", "مرحبا بالعالم", "สวัสดีชาวโลก", "नमस्ते दुनिया"]
    answers = _node([(text.encode(codec), False, "") for text in texts for codec in ("utf-16-le", "utf-16-be")])
    for at, text in enumerate(texts):
        for answer, name in zip(answers[at * 2:at * 2 + 2], ("UTF-16 LE", "UTF-16 BE")):
            assert answer == {"text": text, "encoding": f"{name} (no byte order mark: a guess from its letters)"}
    # not text: numbers of two bytes, a control character in it, letters without an owner; and a text of UTF-8 stays one
    other = [b"".join(bytes((n, 4)) for n in range(0x10, 0x18)) + bytes((1, 0)), b"\x78\x03" * 8, "Привет".encode("utf-16-le")[:6],
             "Ж—————”“…".encode("utf-16-le")]                       # one letter among signs
    assert all("UTF-16" not in answer["encoding"] for answer in _node([(raw, False, "") for raw in other])[:len(other)])
    # a table with tabs and a column of numbers are usual text, though a tab and a line's end are the first bytes of scripts of India
    usual = [b"1\t0\t1\t1\t0\t2\t", b"0\n2\n3\n5\n8\n9\n", b"1\r2\r3\r4\r5\r", b"a\tb\t" * 100]
    assert [answer["encoding"] for answer in _node([(raw, False, "") for raw in usual])[:len(usual)]] == ["UTF-8"] * 4
    japanese = _node([("日本語のテキスト".encode("utf-16-le"), False, "")])[0]
    assert "UTF-16" not in japanese["encoding"]


def test_the_code_page_of_the_disks_own_system():
    russian, japanese = "Привет", "議事録"
    asked = [(russian.encode("cp1251"), False, "", "cp1251", "/SYSTEM"), (japanese.encode("cp932")[:-1], True, "", "cp932", "/SYSTEM"), (russian.encode("koi8-r"), False, "", "koi8-r"),
             ("機密".encode("big5hkscs"), False, "", "big5hkscs"), (b"\xff\xff", False, "", "cp932", "/SYSTEM"), (b"\xe9", False, "", "kz1048", "/etc/locale.conf"), (russian.encode(), False, "", "cp1251"), (russian.encode("cp1251"), False, "koi8-r", "cp1251")]
    answers = _node(asked)[:len(asked)]
    said = "as /SYSTEM on this disk says (not valid UTF-8)"
    assert answers[0] == {"text": russian, "encoding": f"Windows-1251 (Cyrillic), {said}"}
    assert answers[1] == {"text": "議事", "encoding": f"Shift_JIS (Japanese), {said}"} and answers[2]["text"] == russian and answers[3]["text"] == "機密"
    # the character set that the disk names, and that was not used, is not passed over in silence
    assert answers[4]["encoding"] == "Windows-1252, a guess (not valid UTF-8, and not valid in cp932, which /SYSTEM on this disk names)"
    assert answers[5]["encoding"] == "Windows-1252, a guess (not valid UTF-8, and cdexp's viewer cannot read kz1048, which /etc/locale.conf on this disk names)"
    assert answers[6] == {"text": russian, "encoding": "UTF-8"} and answers[7]["encoding"] == "KOI8-R (Russian), as chosen"


def test_names_from_right_to_left_keep_their_place_and_their_extension():
    """In the list, the tree, the results and the properties: each name of a path by itself, its extension on the right as Windows shows it."""
    source = {name: (MODULE.parent / f"{name}.tsx").read_text(encoding="utf-8") for name in ("PathText", "FileGrid", "ExplorerTree", "ResultsView", "PropertiesPane", "FileViewer")}
    assert '<bdi key={i} dir="ltr">' in source["PathText"] and "parts.length - MANY" in source["PathText"]
    assert all('<bdi dir="ltr">{displayName(e' in source[name] for name in ("FileGrid", "ExplorerTree"))
    assert all("<PathText path=" in source[name] for name in ("FileGrid", "ResultsView", "PropertiesPane")) and 'unicodeBidi: "plaintext"' in source["FileViewer"]


def test_a_rules_file_is_read_as_the_command_reads_it():
    from cdexp import yarascan

    rule = 'rule a { strings: $a = "Секрет" condition: $a }'
    files = [rule.encode(), rule.encode("utf-8-sig"), b"\xff\xfe" + rule.encode("utf-16-le"), b"\xfe\xff" + rule.encode("utf-16-be"), rule.encode("cp1251"),
             b"rule a { strings: $a = /ab\xc3\xa9+z/ condition: $a } // \xe9", b"\xef\xbb\xbfrule a { condition: true } // \xe9\xef\xbb\xbf", b'"ab\\\xe9cd" "ab\\\\\xe9cd" \\\\\\\xe9 \\\xe9\xe9', b"\xe3\x81a\xff\xed\xa0\x80\xf0\x9f\x98\x80"]
    texts = _node([(raw, False, "rules") for raw in files])[:len(files)]
    assert texts[:4] == [rule] * 4 and texts == [yarascan.source(raw) for raw in files] and '"\\xd1\\xe5' in texts[4]
    assert "/ab\u00e9+z/" in texts[5] and texts[6] == "rule a { condition: true } // \\xe9\ufeff"
    assert texts[7] == '"ab\\\ufffdcd" "ab\\\\\\xe9cd" \\\\\\\ufffd \\\ufffd\\xe9'          # after an odd number of backslashes it would be four other characters


def test_every_character_set_of_a_linux_locale_is_read_or_named():
    """What unixtext takes from a locale and the viewer's table does not have was read as Windows-1252, and nothing said that the disk names another."""
    from cdexp import unixtext

    sets = [f"iso8859-{n}" for n in (2, 3, 4, 5, 6, 7, 8, 10, 13, 14, 15, 16)]
    assert all(unixtext.LOCALES.fullmatch(name) for name in sets)
    letters = {name: next(chr(c) for c in range(0xC0, 0x3000) if chr(c).isalpha() and len(chr(c).encode(name, "ignore")) == 1) for name in sets}
    answers = _node([(letters[name].encode(name), False, "", name, "/etc/locale.conf") for name in sets])[:len(sets)]
    assert [answer["text"] for answer in answers] == list(letters.values())
    assert all("as /etc/locale.conf on this disk says" in answer["encoding"] for answer in answers)


def test_what_cannot_be_seen_or_turns_the_text_round_is_counted_and_named():
    texts = ["invoice\u202efdp.exe", "a\u200bb\u200b\u009b", "\u200f500;200", "plain\ttext\r\n\x0c", "Привет, שלום, سلام", "می\u200cخواهم क्\u200dष \U0001f468\u200d\U0001f469", "admin\u200d", "x" + "".join(map(chr, range(1, 8))),
             "\U000e0041"]
    said = _node([(b"", False, "unseen", text) for text in texts])[:len(texts)]
    start = "in this text cannot be seen, or can change the order in which the text is drawn:"
    assert said[0] == [f"1 character {start} U+202E.", "invoice\u27e8U+202E\u27e9fdp.exe"]
    assert said[1] == [f"3 characters {start} U+200B (2 times), U+009B.", "a\u27e8U+200B\u27e9b\u27e8U+200B\u27e9\u27e8U+009B\u27e9"]
    assert said[2][1] == "\u27e8U+200F\u27e9500;200"
    assert [answer for answer in said[3:6]] == [["", text] for text in texts[3:6]]           # usual text in any script has none
    assert said[6][1] == "admin\u27e8U+200D\u27e9" and said[7][0].endswith("U+0001, U+0002, U+0003, U+0004, U+0005 and others.") and "U+E0041" in said[8][0]


def test_the_viewer_shows_a_name_as_the_lists_do():
    """A file named invoice, U+202E, fdp.exe had a title that ended in .pdf."""
    source = (MODULE.parent / "FileViewer.tsx").read_text(encoding="utf-8")
    assert '<DialogTitle><bdi dir="ltr">{displayName(name)}</bdi></DialogTitle>' in source
    folder = (MODULE.parent / "FolderView.tsx").read_text(encoding="utf-8")
    assert all("Downloading ${entry.name}" not in text and "of ${entry.name}" not in text for text in (source, folder))


def test_damaged_utf_16_and_many_backslashes_in_a_rules_file():
    from cdexp import yarascan

    many = [b"\\" * n + b"\xe9" for n in (999, 1000, 1001, 1002)]
    assert _node([(raw, False, "rules") for raw in many])[:4] == [yarascan.source(raw) for raw in many]
    with pytest.raises(AssertionError, match="TypeError|encoded data"):
        _node([(b"\xff\xfe" + b"\x00\xd8a\0", False, "rules")])
    with pytest.raises(yarascan.RulesError, match="a.yar: the UTF-16 is damaged at byte 6"):
        yarascan.source(b"\xff\xfea\0b\0\x00\xd8a\0", "a.yar")


def test_a_row_says_in_what_its_old_text_was_read():
    rows = [({"text_encoding": "cp1251", "text_encoding_basis": "system"}, "cp1251, as the system says"), ({"text_encoding": "cp932", "text_encoding_basis": "guessed"}, "cp932, a guess"),
            ({"text_encoding": "cp866", "text_encoding_basis": "chosen"}, "cp866, as chosen"), ({"text_encoding": "cp932", "text_encoding_basis": "copy"}, "cp932, a guess, from another file"),
            ({"text_encoding": "cp1251"}, "cp1251"), ({"text_encoding": "cp1251", "text_encoding_basis": "constructor"}, "cp1251, constructor"), ({"note": "x"}, ""), ({"text_encoding": None}, "")]
    assert _node([(b"", False, "row", row) for row, _ in rows])[:len(rows)] == [said for _, said in rows]


def test_a_character_set_from_elsewhere_is_a_guess():
    raw = "Привет".encode("cp1251")
    one, two = _node([(raw, False, "", "cp1251", "/SYSTEM on volume 1", "copy"), (raw, False, "", "cp1251", "/SYSTEM", "system")])[:2]
    assert one == {"text": "Привет", "encoding": "Windows-1251 (Cyrillic), a guess: /SYSTEM on volume 1 on this disk says so (not valid UTF-8)"}
    assert two == {"text": "Привет", "encoding": "Windows-1251 (Cyrillic), as /SYSTEM on this disk says (not valid UTF-8)"}
