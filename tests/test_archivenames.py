"""Names in archives that say no character set: zip without the UTF-8 flag, CAB, and RAR 4 without its Unicode part. Real text in the code pages of Windows."""
import io
import struct
import zipfile

import pytest

from cdexp import codepages
from cdexp.archive.cab import CabFS
from cdexp.archive.zip import ZipFS
from test_archives import _indexed

GUESS = "its name says no character set"


def _zip(names, host=0, flag=0, attributes=0x20):
    """A zip whose names are these bytes, as a program of Windows writes them: no UTF-8 flag."""
    out = io.BytesIO()
    marks = [f"N{n:03}".ljust(len(raw), "x")[:max(len(raw), 4)] for n, raw in enumerate(names)]
    assert all(len(raw) >= 4 for raw in names)
    with zipfile.ZipFile(out, "w") as z:
        for mark in marks:
            info = zipfile.ZipInfo(mark)
            info.create_system, info.external_attr = host, attributes
            z.writestr(info, b"data")
    data = out.getvalue()
    for mark, raw in zip(marks, names):
        assert data.count(mark.encode()) == 2
        data = data.replace(mark.encode(), raw)
    return data


def _names(data):
    fs = ZipFS(io.BytesIO(data))
    return {m.path: (m.kind, m.info.get("note")) for m in fs.entries()}


def test_a_japanese_zip_has_its_names_and_no_folder_that_is_not_there():
    """表 ends in the byte of a backslash: the file was listed as Äª.txt in a folder ò."""
    got = _names(_zip([t.encode("cp932") for t in ("表示.txt", "ひらがな.txt", "報告/予定表.xls", "folder\\表\\ソース.c", "テスト表")]))
    assert set(got) == {"/表示.txt", "/ひらがな.txt", "/報告", "/報告/予定表.xls", "/folder", "/folder/表", "/folder/表/ソース.c", "/テスト表"}
    assert all("Shift JIS (cp932)" in note and "a guess" in note for path, (kind, note) in got.items() if kind == "file") and got["/テスト表"][0] == "file"


@pytest.mark.parametrize(("text", "page"), [("表示.txt", "cp932"), ("功能介绍.txt", "cp950"), ("報告許可.txt", "cp950"), ("測試許可.doc", "cp950")])
def test_half_a_letter_is_no_end_of_a_folder_where_the_character_set_is_not_known(text, page):
    raw = text.encode(page, "ignore")
    assert b"\\" in raw
    got = _names(_zip([raw]))
    assert list(got) == ["/" + raw.decode("cp437")] and "half of a letter" in got["/" + raw.decode("cp437")][1] and "read as cp437" in got["/" + raw.decode("cp437")][1]


def test_the_bytes_of_a_guessed_name_are_shown():
    fs = ZipFS(io.BytesIO(_zip(["表.txt".encode("cp932"), b"plain.txt"])))
    shown = [dict(fs.details(m)).get("name's bytes") for m in fs.entries() if m.kind == "file"]
    assert shown == ["95 5c 2e 74 78 74", None]


def test_an_end_of_a_folder_beside_half_a_letter_is_still_one():
    raw = b"dir\\" + "表示\\説明表示.txt".encode("cp932")
    got = [path for path, (kind, _) in _names(_zip([raw])).items() if kind == "file"]
    assert got == ["/dir/" + "表示".encode("cp932").decode("cp437") + "/" + "説明表示.txt".encode("cp932").decode("cp437")]


@pytest.mark.parametrize(("raw", "path", "half"), [
    (b"\x93\xfax\x82\\menu.txt", "/ô·xé/menu.txt", False),           # the letter of two bytes stands apart
    ("中文\\x.txt".encode("gbk"), "/" + "中文".encode("gbk").decode("cp437") + "/x.txt", False), ("ｱ1表示.txt".encode("cp932"), "/" + "ｱ1表示.txt".encode("cp932").decode("cp437"), True)])
def test_where_a_backslash_ends_a_folder(raw, path, half):
    got = {p: note for p, (kind, note) in _names(_zip([raw])).items() if kind == "file"}
    assert list(got) == [path] and ("half of a letter" in got[path]) is half


def test_in_a_zip_from_unix_no_backslash_ends_a_folder():
    raw = "表示\\x表示.txt".encode("cp932")
    assert list(_names(_zip([raw], host=3, attributes=0o100644 << 16))) == ["/" + raw.decode("cp437")]


def test_a_damaged_name_that_says_utf_8_is_not_guessed_at():
    data = _python_zip("日本.txt").replace("日本".encode(), b"\x93\xfa\x96\x7bxx")
    assert [(m.path, m.info.get("note")) for m in ZipFS(io.BytesIO(data)).entries()] == [("/\\x93\\xfa\\x96{xx.txt", None)]


@pytest.mark.parametrize("text", ["café\\menu.txt", "Année\\été.txt", "Übung\\Über.txt", "añoñ\\x.txt", "château.txt", "pâté\\âge.txt", "ÇÉÖÜ\\Å.txt"])
def test_western_names_keep_their_folders(text):
    got = [path for path, (kind, note) in _names(_zip([text.encode("cp437")])).items() if kind == "file"]
    assert got == ["/" + text.replace("\\", "/")]


RUSSIAN = ["Вода.txt", "Договор", "Вова и Ваня", "Гагарин", "ГОСТ 2.105", "Ведомость за год.xls", "ВВЕДЕНИЕ", "Виды на жительство", "Генеральный план", "Гвоздь", "ВГВГ"]


def test_russian_names_are_not_taken_for_japanese():
    got = _names(_zip([t.encode("cp866").ljust(4, b"_") for t in RUSSIAN]))
    assert all("read as cp437" in note for _, note in got.values())


@pytest.mark.parametrize("text", ["안녕하세요.txt", "보고서 최종.hwp", "中文文件名.txt", "会议记录.doc", "Ελληνικά.txt", "ไทย.txt", "שלום.txt"])
def test_other_scripts_are_a_guess_and_are_not_taken_for_japanese(text):
    page = next(p for p in ("cp949", "gbk", "cp737", "cp874", "cp862") if text == text.encode(p, "replace").decode(p))
    assert ["read as cp437" in note for _, note in _names(_zip([text.encode(page)])).values()] == [True]


def test_a_name_that_says_its_character_set_is_not_guessed_at():
    got = _names(_zip(["日本.txt".encode(), b"plain.txt"]))
    assert got["/日本.txt"][1] == "name in UTF-8 without the UTF-8 flag" and got["/plain.txt"][1] is None
    got = ZipFS(io.BytesIO(_python_zip("表示.txt"))).entries()
    assert [(m.path, m.info.get("note")) for m in got] == [("/表示.txt", None)]


def _python_zip(name):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr(name, b"x")
    return out.getvalue()


def test_a_file_whose_name_ends_in_half_a_letter_is_a_file():
    got = _names(_zip(["テスト表".encode("cp932"), "フォルダ\\".encode("cp932")]))
    assert got["/テスト表"][0] == "file" and got["/フォルダ"][0] == "dir"
    got = _names(_zip(["試験表".encode("cp932")]))
    assert [kind for kind, _ in got.values()] == ["file"]
    assert [kind for kind, _ in _names(_zip(["試験表".encode("cp932")], attributes=0x10)).values()] == ["dir"]


def _cab(names, attributes=0x20):
    files = b"".join(struct.pack("<IIHHHH", 1, n, 0, 0x5A21, 0, attributes) + raw + b"\0" for n, raw in enumerate(names))
    at = 36 + 8
    data = b"".join(b"x" for _ in names)
    block = struct.pack("<IHH", 0, len(data), len(data)) + data
    head = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0, at + len(files) + len(block), 0, at, 0, 3, 1, 1, len(names), 0, 0, 0)
    return head + struct.pack("<IHH", at + len(files), 1, 0) + files + block


def test_the_names_of_a_cabinet():
    fs = CabFS(io.BytesIO(_cab(["データ\\表示.txt".encode("cp932"), b"setup.exe"])))
    got = {m.path: m.info.get("note") or "" for m in fs.entries() if m.kind == "file"}
    assert set(got) == {"/データ/表示.txt", "/setup.exe"} and "Shift JIS" in got["/データ/表示.txt"] and GUESS not in got["/setup.exe"]
    got = [m for m in CabFS(io.BytesIO(_cab(["Größe\\Maß.txt".encode("cp1252"), b"a\x81b.txt"]))).entries() if m.kind == "file"]
    assert [m.path for m in got] == ["/Größe/Maß.txt", "/a\x81b.txt"] and "read as cp1252" in got[0].info["note"]       # no byte is lost


def test_what_was_said_of_a_file_already_stays():
    note, = [m.info["note"] for m in CabFS(io.BytesIO(_cab(["カナ.exe".encode("cp932")], 0x60))).entries()]
    assert note.startswith("marked to run after extraction") and GUESS in note


def test_names_are_read_together_and_in_order():
    assert codepages.names([], []) == []
    got = codepages.names([(b"\x95\\\x8e\xa6", "cp437"), ("カナ".encode("cp932"), "cp437")], [True, True])
    assert [g[0] for g in got] == ["表示", "カナ"]
    got = codepages.names([("カナ".encode("cp932"), "cp437"), (b"\xff\xff", "cp437")], [False, False])         # one is no Shift JIS: not all are
    assert all("read as cp437" in g[2] for g in got)


def test_the_index_has_the_names(tmp_path):
    path = tmp_path / "a.zip"
    path.write_bytes(_zip(["日本語/表示.txt".encode("cp932"), "メモ帳.txt".encode("cp932")]))
    _, _, index = _indexed(path, tmp_path)
    assert {r["path"] for r in index.db.execute("SELECT path FROM entries WHERE kind = 'file'")} == {"/日本語/表示.txt", "/メモ帳.txt"}


def test_the_rows_of_check_archive_say_in_what_a_name_was_read():
    from cdexp.archive.check import check

    def marks(fs):
        return [(r["path"], r["status"], r.get("text_encoding"), r.get("text_encoding_basis")) for r in check(fs)]

    data = _zip([t.encode("cp932") for t in ("表示.txt", "ひらがな.txt")] + [b"plain.txt"])
    assert marks(ZipFS(io.BytesIO(data))) == [("/表示.txt", "ok", "cp932", "guessed"), ("/ひらがな.txt", "ok", "cp932", "guessed"), ("/plain.txt", "ok", None, None)]
    chosen = ZipFS(io.BytesIO(_zip(["Отчёт.txt".encode("cp866")])))
    assert marks(chosen)[0][2:] == ("cp437", "guessed")
    chosen.read_names_as("cp866")
    assert marks(chosen) == [("/Отчёт.txt", "ok", "cp866", "chosen")]
