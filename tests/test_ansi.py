"""Texts that are not in Unicode are read in the code page of the disk's own Windows, and the result says which (cdexp/ansi.py)."""

import json
import struct
import types

import pytest

import hivewriter as hw
from cdexp import account, ansi, cli, dbx, files, ops, pstcarve, recyclebin, shellitems, winsearch
from cdexp.index import Index
from test_gui import env, server, vol_url             # noqa: F401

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
    assert result.summary["old_texts"] == {"texts": 1, "encoding": codec, "basis": "system", "source": HIVE, "rows": 1}
    said, = [note for note in result.notes if note.startswith(ansi.SAID)]
    assert f"1 read as {codec}, the ANSI code page of the Windows of {HIVE}" in said
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([_info2(b"C:\\" + name.encode(codec))] if row["path"] == BIN else 1 / 0))
    assert _deleted(session)[0] == rows                 # kept in the index: the hive is not read again


def test_the_page_of_the_windows_on_another_volume(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {BIN: _info2("D:\\Счёт".encode("cp1251"))}, {HIVE: _system("1251")})
    rows, result = _deleted(session)
    assert rows == ["D:\\Счёт"] and (result.summary["old_texts"]["source"], result.summary["old_texts"]["basis"]) == (f"{HIVE} on volume 1", "copy")
    assert any(f"which is a guess: it is that of the Windows of {HIVE} on volume 1, which can be another computer's" in note for note in result.notes)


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
    assert rows == ["D:\\žluť"] and result.summary["old_texts"] == {"texts": 1, "encoding": "cp1250", "basis": "copy", "source": f"{HIVE} on volume 1", "rows": 1}
    (tmp_path / "c").mkdir()
    session = _session(tmp_path / "c", monkeypatch, {BIN: _info2("D:\\Счёт".encode("cp1251")), COPY: _system("1251")}, {"/b" + COPY: _system("1250")})
    assert _deleted(session)[0] == ["D:\\Счёт"]                           # of two copies, the volume's own


@pytest.mark.parametrize("hive", [None, _system(None), _system("99999"), _system("1200"), _system("437"), b"no hive"])
def test_with_no_page_it_is_a_guess(tmp_path, monkeypatch, hive):
    session = _session(tmp_path, monkeypatch, {BIN: _info2("C:\\été".encode("cp1252")), **({HIVE: hive} if hive else {})})
    rows, result = _deleted(session)
    assert rows == ["C:\\été"] and result.summary["old_texts"] == {"texts": 1, "encoding": "cp1252", "basis": "guessed", "source": None, "rows": 1}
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
    assert cli.Session.code_pages(session) == {"ansi": 1250, "source": "/s on volume 2", "basis": "copy", "volume": "2"} and closed == ["1", "2"]


def _registry(data: bytes, pages=None) -> str | None:
    from cdexp import registry

    root = hw.Key("ROOT")
    root.values.append(("v", 1, data))
    with ansi.reading(lambda: pages):
        value, = registry.key_json(registry.open_hive(hw.hive(root))[0], "")["values"]
    assert not value.get("note") or value["data_hex"] == data.hex()
    return value.get("note")


RU = {"ansi": 1251, "source": HIVE, "basis": "system"}


@pytest.mark.parametrize(("data", "pages", "said"), [
    ("Иван".encode("cp1251") + b"\0", RU, "'Иван' (read as cp1251, the code page of the disk's Windows)"),          # nine bytes: no UTF-16
    ("Иванов1".encode("cp1251") + b"\0", RU, "'Иванов1' (read as cp1251, "),                                     # eight, and private letters as UTF-16
    ("C:\\Отчёт.doc".encode("cp1251") + b"\0", {**RU, "basis": "copy"}, "(read as cp1251, a guess)"),
    ("議事録".encode("cp932") + b"\0", {**RU, "ansi": 932}, "'議事録' (read as cp932, "),
    (b"M\xfcller\0", None, "'Müller' (read as Windows-1252)")])
def test_8_bit_text_in_the_registry(data, pages, said):
    assert "may be 8-bit text, not UTF-16: " in _registry(data, pages) and said in _registry(data, pages)


@pytest.mark.parametrize(("data", "pages"), [
    ("Иван".encode("cp1251") + b"\0", None), ("議事録を開く".encode("utf-16-le") + b"\0\0", RU), ("語説A".encode("utf-16-le"), RU),
    (b"\x98\x98\x98\x98\0", RU), ("«»—…".encode("cp1251") + b"\0", RU)])
def test_what_is_no_8_bit_text_in_the_registry_gets_no_note(data, pages):
    """No page is known; UTF-16 with its end and without; bytes that the page has not; no letters."""
    from cdexp import hivecells

    assert _registry(data, pages) is None
    with ansi.reading(lambda: pages):
        assert hivecells.eight_bit(1, data) is None


def test_reg_and_the_api_know_the_page(monkeypatch, capsys):
    import threading
    import weakref

    from cdexp import registry
    from cdexp.gui import server

    root = hw.Key("ROOT")
    root.values.append(("v", 1, "Иван".encode("cp1251") + b"\0"))
    raw, row = hw.hive(root), {"path": "/S", "kind": "file", "size": 4096, "ref": 5, "deleted": 0, "name": "S"}
    index = types.SimpleNamespace(lookup=lambda path: row, lookup_all=lambda *a, **k: [row], children=lambda *a, **k: [], meta=lambda: {})
    monkeypatch.setattr(files, "stream", lambda *a, **k: iter([raw]))
    monkeypatch.setattr(registry, "log_entries", lambda *a, **k: ([], []))
    session = types.SimpleNamespace(entry=lambda path: row, volume=None, disk=None, index=index, case_insensitive=True, close=lambda: None, code_pages=lambda: RU)
    monkeypatch.setattr(cli, "Session", lambda args: session)
    cli.cmd_reg(types.SimpleNamespace(hive="/S", key="", segments=None, json=True, apply_unordered_logs=False))
    assert "'Иван' (read as cp1251" in json.loads(capsys.readouterr().out)["values"][0]["note"]
    disk = type("DiskState", (), {})()
    state = types.SimpleNamespace(fs_lock=threading.RLock(), index_lock=threading.Lock(), disk_state=disk, require_index=lambda: index, code_pages=lambda: RU)
    app = server.App.__new__(server.App)
    app.volume, app.lock = lambda name, label: state, threading.Lock()
    app._hives = {("d", "0", "/S", 5, False, False): (weakref.ref(disk), *registry.open_hive(raw))}
    assert "'Иван' (read as cp1251" in app.registry_key("d", "0", {"hive": "/S"})["values"][0]["note"]
    assert ansi.page().found() is None


def test_the_gui_looks_the_page_up(server, tmp_path):                                # noqa: F811
    from test_nameencoding import _fat

    server.json("POST", "/api/disks", {"name": "f", "url": str(_fat(tmp_path, b"A       TXT"))}, expect=201)
    label = server.json("GET", "/api/disks/f")["volumes"][0]["label"]
    job = server.json("POST", vol_url("f", label, "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    state = server.app.volume("f", label)
    assert state.code_pages() is None and ansi.META in state.require_index().meta()


def _marks(rows):
    return [(row.get("text_encoding"), row.get("text_encoding_basis")) for row in rows]


def test_a_row_says_in_which_character_set_its_old_text_was_read(tmp_path, monkeypatch):
    """Each row of its own, in a list or read as asked for; a row of Unicode or plain text has no mark."""
    session = _session(tmp_path, monkeypatch, {HIVE: _system("1251"), BIN: _info2("D:\\Счёт 1.doc".encode("cp1251"))})
    result = ops.run_recycle_bin(session, types.SimpleNamespace(path=None, verbose=0), lambda *a: None)
    rows = list(result.rows)
    assert _marks(rows) == [("cp1251", "system")] and json.loads("".join(result.render("json", rows)))["text_encoding"] == "cp1251"

    def run(session, lazy):
        old = ansi.text("Москва".encode("cp1251"))
        made = [{"a": None, "b": {"c": [f"({old.upper()[:0]}{old}, 1)"]}}, {"a": "Ёлка, Осло", "b": 7}, {"a": "plain", "b": None}]
        return ops.Result("x", [], iter(made) if lazy else made, {})
    for lazy in (True, False):
        result = account.analysis(run)(session, lazy)
        assert _marks(result.rows) == [("cp1251", "system"), (None, None), (None, None)] and result.summary["old_texts"]["rows"] == 1


@pytest.mark.parametrize(("hive", "basis"), [(None, "guessed"), (COPY, "copy")])
def test_a_guess_is_called_one_in_the_row(tmp_path, monkeypatch, hive, basis):
    contents = {BIN: _info2(b"D:\\\xe9t\xe9")} | ({hive: _system("1252")} if hive else {})
    result = ops.run_recycle_bin(_session(tmp_path, monkeypatch, contents), types.SimpleNamespace(path=None, verbose=0), lambda *a: None)
    assert _marks(result.rows) == [("cp1252", basis)]


def test_the_words_that_mark_rows_have_a_limit_and_it_is_said(monkeypatch):
    monkeypatch.setattr(ansi, "MAX_WORDS", 2)
    monkeypatch.setattr(ansi, "MAX_WORD", 8)
    page = ansi.Page(())
    assert page.heard("été à", "cp1252", "guessed") == "été à" and page.of_rows("cp1252") == {"rows": 0}
    assert page.marked({"a": "l'été"})["text_encoding_basis"] == "guessed" and "text_encoding" not in page.marked({"a": "étés"})
    page.heard("où", "cp1252", "guessed")
    assert "text_encoding" not in page.marked({"a": "où"}) and page.of_rows("cp1252") == {"rows": 1, "rows_not_whole": True}
    page = ansi.Page(())
    page.heard("é" * 9, "cp1252", "guessed")
    assert page.of_rows("cp1252") == {"rows": 0, "rows_not_whole": True}
    deep = value = []
    for _ in range(5000):
        value.append([])
        value = value[0]
    page.heard("é", "cp1252", "guessed")
    assert page.marked({"a": deep}) == {"a": deep}          # no end of the stack


def test_a_row_with_such_a_field_of_its_own_keeps_it():
    page = ansi.Page(())
    page.heard("é", "cp1252", "guessed")
    assert page.marked({"a": "é", "text_encoding": "koi8-r"}) == {"a": "é", "text_encoding": "koi8-r"}


def test_the_rows_of_mail_have_the_address_of_the_sender(tmp_path, monkeypatch):
    """`sender` can be a name that is written as somebody else's address (the MCP server's report, 2027-01-02: the address was read, and no row had it)."""
    senders = ["Ann <ann@a.test>", '"boss@bank.test" <other@a.test>', "Nobody"]
    box = "".join(f"From - Sat Jan  2 00:00:0{n} 2027\nFrom: {who}\nSubject: {n}\n\nx\n\n" for n, who in enumerate(senders)).encode()
    result = ops.run_mail(_session(tmp_path, monkeypatch, {"/home/ann/mail.mbox": box}), types.SimpleNamespace(path=None), lambda *a: None)
    assert [(r["sender"], r["sender_address"]) for r in result.rows] == [("Ann", "ann@a.test"), ("boss@bank.test", "other@a.test"), ("Nobody", "")]
    columns = [name for name, _ in result.columns]
    assert columns[columns.index("from") + 1] == "sender_address"


OLD = "/Windows.old/Windows/System32/config/SYSTEM"


def test_a_windows_old_alone_is_a_guess(tmp_path, monkeypatch):
    """Every account can make a folder at the top of a volume (the engineering review of 2027-01-02)."""
    _, result = _deleted(_session(tmp_path, monkeypatch, {BIN: _info2(b"D:\\x\xf7"), OLD: _system("1251")}))
    assert result.summary["old_texts"]["basis"] == "copy" and any("which is a guess: it is that of /Windows.old" in n and "is not the Windows in use" in n for n in result.notes)
    (tmp_path / "b").mkdir()
    _, result = _deleted(_session(tmp_path / "b", monkeypatch, {BIN: _info2(b"D:\\x\xf7"), OLD: _system("1251"), HIVE: _system("1250")}))
    assert (result.summary["old_texts"]["basis"], result.summary["old_texts"]["encoding"]) == ("system", "cp1250")


def test_the_letters_of_the_words_have_a_limit_too(monkeypatch):
    monkeypatch.setattr(ansi, "MAX_LETTERS", 10)
    page = ansi.Page(())
    for word in ("Отчёт", "Отчёт", "Отчёт", "Счета", "ж"):
        page.heard(word, "cp1251", "system")
    assert set(page.words) == {"Отчёт", "Счета"} and page.of_rows("cp1251")["rows_not_whole"] is True


@pytest.mark.parametrize("first", [0, 1])
def test_a_word_read_in_two_character_sets_has_the_less_certain_one(first):
    """A row was marked with the one that came last, and the count of the other was short without a word."""
    page, both = ansi.Page(()), [("cp1251", "system"), ("koi8-r", "copy")]
    for codec, basis in (both[first], both[1 - first]):
        page.heard("Отчёт", codec, basis)
    assert page.marked({"x": "Отчёт"}) == {"x": "Отчёт", "text_encoding": "koi8-r", "text_encoding_basis": "copy"}
    assert page.of_rows("cp1251") == {"rows": 0, "rows_not_whole": True}


def test_one_list_at_many_places_of_a_row_is_looked_at_once():
    held = ["a"]
    for _ in range(14):
        held = [held, held]
    assert list(ansi._texts({"x": held, "y": "b"})) == ["a", "b"]
