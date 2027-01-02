"""Texts that are not in Unicode are read in the code page of the disk's own Windows, and the result says which (cdexp/ansi.py)."""

import struct
import types

import pytest

import hivewriter as hw
from cdexp import account, ansi, cli, dbx, files, ops, pstcarve, recyclebin, shellitems, winsearch
from cdexp.index import Index

HIVE = "/Windows/System32/config/SYSTEM"
BIN = "/RECYCLER/S-1-5-21-1-2-3-1001/INFO2"


def _system(page):
    root = hw.Key("SYSTEM")
    root.key("Select").value("Current", hw.REG_DWORD, 1)
    if page:
        root.key("ControlSet001").key("Control").key("Nls").key("CodePage").value("ACP", hw.REG_SZ, page)
    return hw.hive(root)


def _info2(path: bytes) -> bytes:
    record = bytearray(280)
    record[:len(path)] = path
    struct.pack_into("<IIQI", record, 260, 1, 2, 132_000_000_000_000_000, 4096)
    return struct.pack("<5I", 5, 0, 0, 280, 0) + bytes(record)


def _index(folder, contents):
    folder.mkdir()
    rows, dirs = [], {"/"}
    for path in contents:
        parts = path.split("/")
        dirs |= {"/".join(parts[:i]) for i in range(2, len(parts))}
    for d in sorted(dirs):
        rows.append((d, (d.rsplit("/", 1)[0] or "/") if d != "/" else None, d.rsplit("/", 1)[-1], "dir", 0, len(rows) + 5, 0))
    for path, data in contents.items():
        rows.append((path, path.rsplit("/", 1)[0], path.rsplit("/", 1)[1], "file", len(data), len(rows) + 5, 0))
    index = Index(folder / "i")
    index._reset()
    index._insert(rows)
    index._finish({})
    return index


def _session(tmp_path, monkeypatch, contents, other=None):
    """A session over made-up files. `other`: those of another indexed volume of its disk."""
    everything = {**contents, **(other or {})}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([everything[row["path"]]]))
    volume = types.SimpleNamespace(fs_type="ntfs", label="0")
    session = types.SimpleNamespace(index=_index(tmp_path / "one", contents), case_insensitive=True, disk=None, volume=volume)
    session.other_indexes = lambda: iter([lambda: ("1", volume, None, _index(tmp_path / "two", other))] if other else [])
    session.code_pages = lambda: cli.Session.code_pages(session)
    return session


def _deleted(session):
    result = ops.run_recycle_bin(session, types.SimpleNamespace(path=None, verbose=0), lambda *a: None)
    return [row["original_path"] for row in result.rows], result


@pytest.mark.parametrize(("page", "codec", "name"), [
    ("1251", "cp1251", "Счёт.doc"), ("932", "cp932", "議事録.doc"), ("1250", "cp1250", "žluť.doc"), ("65001", "utf-8", "Счёт.doc")])
def test_the_page_of_the_windows_on_the_volume(tmp_path, monkeypatch, page, codec, name):
    session = _session(tmp_path, monkeypatch, {BIN: _info2(b"C:\\" + name.encode(codec)), HIVE: _system(page)})
    rows, result = _deleted(session)
    assert rows == ["C:\\" + name]
    assert result.summary["old_texts"] == {"texts": 1, "encoding": codec, "basis": "system", "source": HIVE}
    said, = [note for note in result.notes if note.startswith(ansi.SAID)]
    assert f"1 read as {codec}, the ANSI code page of the Windows of {HIVE}" in said
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([_info2(b"C:\\" + name.encode(codec))] if row["path"] == BIN else 1 / 0))
    assert _deleted(session)[0] == rows                 # kept in the index: the hive is not read again


def test_the_page_of_the_windows_on_another_volume(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {BIN: _info2("D:\\Счёт".encode("cp1251"))}, {HIVE: _system("1251")})
    rows, result = _deleted(session)
    assert rows == ["D:\\Счёт"] and result.summary["old_texts"]["source"] == f"{HIVE} on volume 1"


COPY = "/Users/a/System32/config/SYSTEM"


def test_a_copy_of_a_hive_is_a_guess_and_comes_after_every_windows(tmp_path, monkeypatch):
    """The commit security review: anyone who can write a file can put a hive in a folder of that name."""
    session = _session(tmp_path, monkeypatch, {BIN: _info2("D:\\Счёт".encode("cp1251")), COPY: _system("1251")})
    rows, result = _deleted(session)
    assert rows == ["D:\\Счёт"] and result.summary["old_texts"]["basis"] == "copy"
    assert any("which is a guess" in note and COPY in note for note in result.notes)
    (tmp_path / "b").mkdir()
    session = _session(tmp_path / "b", monkeypatch, {BIN: _info2("D:\\žluť".encode("cp1250")), COPY: _system("1251")}, {HIVE: _system("1250")})
    rows, result = _deleted(session)
    assert rows == ["D:\\žluť"] and result.summary["old_texts"] == {"texts": 1, "encoding": "cp1250", "basis": "system", "source": f"{HIVE} on volume 1"}
    (tmp_path / "c").mkdir()
    session = _session(tmp_path / "c", monkeypatch, {BIN: _info2("D:\\Счёт".encode("cp1251")), COPY: _system("1251")}, {"/b" + COPY: _system("1250")})
    assert _deleted(session)[0] == ["D:\\Счёт"]                           # of two copies, the volume's own


@pytest.mark.parametrize("hive", [None, _system(None), _system("99999"), _system("1200"), _system("437"), b"no hive"])
def test_with_no_page_it_is_a_guess(tmp_path, monkeypatch, hive):
    session = _session(tmp_path, monkeypatch, {BIN: _info2("C:\\été".encode("cp1252")), **({HIVE: hive} if hive else {})})
    rows, result = _deleted(session)
    assert rows == ["C:\\été"] and result.summary["old_texts"] == {"texts": 1, "encoding": "cp1252", "basis": "guessed", "source": None}
    assert any("read as cp1252, which is a guess" in note for note in result.notes)
    assert (ansi.META in session.index.meta()) == (hive != b"no hive")      # one that could not be read is asked again


def test_plain_text_looks_up_nothing_and_says_nothing(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {BIN: _info2(b"C:\\a.doc")})
    session.code_pages = lambda: 1 / 0
    rows, result = _deleted(session)
    assert rows == ["C:\\a.doc"] and "old_texts" not in result.summary and not any(note.startswith(ansi.SAID) for note in result.notes)


def test_of_two_disks_neither_page_is_taken():
    one, two = (types.SimpleNamespace(code_pages=lambda page=page: {"ansi": page, "source": "/x", "basis": "system"}) for page in (1251, 1250))
    assert ansi.Page([one]).text(b"\xd1") == "С" and ansi.Page([one, two]).text(b"\xd1") == "Ñ"
    assert ansi.text(b"\xd1") == "Ñ"                    # in no analysis


def test_an_analysis_inside_another_has_its_page():
    run = account.Account(stops=True)
    run.page = ansi.Page([types.SimpleNamespace(code_pages=lambda: {"ansi": 1251, "source": "/x", "basis": "system"})])
    with account.use(account.Account(outer=run)):
        assert ansi.text(b"\xd1") == "С" and recyclebin.parse_info2(_info2(b"\xd1"))[0].original_path == "С"
    assert run.page.texts == 2


def test_an_encoded_subject_of_an_outlook_express_list(monkeypatch):
    data = b"=?koi8-r?B?89ij1A==?=\0=?utf-8?Q?M=C3=BCller?=\0"
    texts, calls = dbx._Texts(data), []
    props = {0x08: ("at", 0, len(data)), 0x0D: ("at", data.index(b"\0") + 1, len(data))}
    monkeypatch.setattr(dbx.codepages, "words", lambda value, words=dbx.codepages.words: calls.append(value) or words(value))
    for _ in range(3):
        row = dbx._row(data, "Inbox", 0, props, False, False, {"budget": 1, "skipped": 0}, texts)
        assert (row["subject"], row["sender"]) == ("Сьёт", "Müller")
    assert len(calls) == 2                              # records can name one text many times: it is decoded once (the commit security review)


def test_every_reader_of_such_text_asks_for_the_page():
    """An analysis that gives rows as they are read tells twice: the note stands once, with the last number."""
    run = account.Account(stops=True)
    run.page = ansi.Page([types.SimpleNamespace(code_pages=lambda: {"ansi": 1251, "source": "/x", "basis": "system"})])
    with account.use(run):
        assert winsearch.text(winsearch.scrambled(b"\x01\xd1")) == pstcarve._decode(pstcarve.PT_STRING8, b"\xd1") == shellitems.ansi(b"\xd1") == "С"
        result = types.SimpleNamespace(summary={}, notes=["another"])
        run.tell(result)
        shellitems.ansi(b"\xd1")
        run.tell(result)
    assert result.summary["old_texts"]["texts"] == 4 and [note.partition(" read")[0] for note in result.notes] == ["another", ansi.SAID + "4"]


def test_of_several_other_volumes_the_first_windows_is_taken(monkeypatch):
    pages = {"0": None, "1": {"ansi": 1253, "source": "/c", "basis": "copy"}, "2": {"ansi": 1250, "source": "/s", "basis": "system"},
             "3": {"ansi": 1251, "source": "/s", "basis": "system"}}
    monkeypatch.setattr(ansi, "of_volume", lambda volume, disk, index: pages[volume])
    closed = []
    others = [lambda label=label: (label, label, None, types.SimpleNamespace(db=types.SimpleNamespace(close=lambda: closed.append(label)))) for label in "123"]
    session = types.SimpleNamespace(volume="0", disk=None, index=None, other_indexes=lambda: iter([lambda: 1 / 0, *others]))
    assert cli.Session.code_pages(session) == {"ansi": 1250, "source": "/s on volume 2", "basis": "system"} and closed == ["1", "2"]
