"""SQLite databases made to be read without end (cdexp/sqlitefix.py), and real ones, which must read as SQLite reads them."""

from __future__ import annotations

import io
import random
import sqlite3
import struct
import time

import pytest

from cdexp import browsers, linuxlogs, sqlitefix

PAGE = 4096


def _database(rows, page=PAGE, extra=()):
    db = sqlite3.connect(":memory:")
    db.execute(f"PRAGMA page_size={page}")
    db.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT)")
    db.executemany("INSERT INTO urls VALUES(?,?)", rows)
    for sql in extra:
        db.execute(sql)
    db.commit()
    raw = bytearray(db.serialize())
    db.close()
    return raw


def _read(raw):
    notes: list[str] = []
    return browsers._rows(browsers.open_database(bytes(raw), None, notes), "urls", notes, ("id", "url")), notes


def _at(number):
    return (number - 1) * PAGE


def _over(raw, letter):
    """The pages that a value of one letter runs over into, in its own order (made one after another)."""
    return [n for n in range(3, len(raw) // PAGE + 1) if raw[_at(n) + 4:_at(n) + 5] == letter]


@pytest.mark.parametrize("page", [512, 4096, 65536])
def test_real_databases_read_as_sqlite_reads_them(page):
    rand = random.Random(page)
    rows = [(n * 3, "".join(rand.choices("abc", k=rand.choice([0, 5, page // 4, page, page * 5 + 3])))) for n in range(1, 400)]
    raw = _database(rows, page, ["DELETE FROM urls WHERE id % 7 = 0", "INSERT INTO urls SELECT id + 5000, url || 'x' FROM urls WHERE id < 300"])
    db = sqlite3.connect(":memory:")
    db.deserialize(bytes(raw))
    expected = db.execute("SELECT id, url FROM urls ORDER BY id").fetchall()
    db.close()
    got, notes = _read(raw)
    assert [(r["id"], r["url"]) for r in got] == expected and notes == []


@pytest.mark.parametrize("last", [True, False], ids=["the last page", "a middle page"])
def test_a_page_that_names_itself_does_not_read_without_end(last):
    """dissect followed it for ever, with the memory growing (the commit security review of 0f65f69a)."""
    raw = _database([(1, "x" * 20000), (2, "later")])
    pages = _over(raw, b"x")
    own = pages[-1] if last else pages[1]
    raw[_at(own):_at(own) + 4] = struct.pack(">I", own)
    rows, notes = _read(raw)
    if last:            # SQLite too reads by the size, and not what the last page names
        assert [(r["id"], len(r["url"])) for r in rows] == [(1, 20000), (2, 5)] and notes == []
    else:
        assert rows == [] and len(notes) == 1 and "is used twice" in notes[0]


def test_two_values_do_not_share_their_pages():
    raw = _database([(1, "x" * 16950), (2, "y" * 16950)])
    first, second = _over(raw, b"x")[0], _over(raw, b"y")[0]
    root = next(n for n in range(2, 4) if raw[_at(n)] == 13)
    page = raw[_at(root):_at(root) + PAGE]
    raw[_at(root):_at(root) + PAGE] = page.replace(struct.pack(">I", second), struct.pack(">I", first))
    rows, notes = _read(raw)
    assert len(rows) == 1 and "is used twice" in notes[0]


def _inner(children):
    """An inner page of a table's tree over `children`."""
    page = bytearray(PAGE)
    cells = [struct.pack(">I", child) + b"\x01" for child in children[:-1]]
    page[0:12] = struct.pack(">BHHHBI", 5, 0, len(cells), PAGE - 5 * len(cells), 0, children[-1])
    for n, cell in enumerate(cells):
        at = PAGE - 5 * (n + 1)
        page[at:at + 5] = cell
        page[12 + 2 * n:14 + 2 * n] = struct.pack(">H", at)
    return page


def test_a_tree_with_each_page_twice_below_the_one_before_ends():
    """Forty such levels are 2**40 leaves, and no level leads back to itself."""
    raw = _database([(1, "one")])
    root = next(n for n in range(2, 4) if raw[_at(n)] == 13)
    leaf, count = bytes(raw[_at(root):_at(root) + PAGE]), len(raw) // PAGE
    levels = 40
    raw[_at(root):_at(root) + PAGE] = _inner([count + 1, count + 1])
    for n in range(1, levels):
        raw += _inner([count + n + 1, count + n + 1])
    raw += bytearray(leaf)
    raw[28:32] = struct.pack(">I", len(raw) // PAGE)
    began = time.process_time()
    rows, notes = _read(raw)
    assert [r["id"] for r in rows] == [1] and "loops" in notes[0] and time.process_time() - began < 10


def test_the_cells_of_a_page_hold_no_more_than_the_page():
    """A thousand places of one page's list can name the same cell: each gave its bytes again."""
    raw = _database([(1, "z" * 2000)])
    root = next(n for n in range(2, 4) if raw[_at(n)] == 13)
    cell = raw[_at(root) + 8:_at(root) + 10]
    raw[_at(root) + 3:_at(root) + 5] = struct.pack(">H", 900)
    raw[_at(root) + 8:_at(root) + 8 + 1800] = bytes(cell) * 900
    rows, notes = _read(raw)
    assert len(rows) == 2 and "its cells hold more than the page does" in notes[0]


def _logged(path, commits):
    """A database of 200 rows and its write-ahead log of `commits` commits, as (database, log, SQLite's own rows)."""
    db = sqlite3.connect(path)
    for sql in ("PRAGMA page_size=512", "PRAGMA journal_mode=WAL", "PRAGMA wal_autocheckpoint=0", "PRAGMA synchronous=OFF",
                "CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT)"):
        db.execute(sql).fetchall()
    db.executemany("INSERT INTO urls VALUES(?,?)", ((n, "a" * 300) for n in range(200)))
    db.commit()
    db.execute("PRAGMA wal_checkpoint(RESTART)").fetchall()
    for n in range(commits):
        db.execute("UPDATE urls SET url = ? WHERE id = ?", (f"{n} " + "b" * (n % 300), n * 7 % 150))
        db.commit()
    raw, log = path.read_bytes(), path.with_name(path.name + "-wal").read_bytes()
    rows = db.execute("SELECT id, url FROM urls ORDER BY id").fetchall()
    db.close()
    return raw, log, rows


def test_a_log_of_many_commits_gives_the_newest_of_each_page(tmp_path, monkeypatch):
    from dissect.database.sqlite3 import wal as module

    raw, log, expected = _logged(tmp_path / "one.db", 500)
    asked = []
    get = module.Commit.get
    monkeypatch.setattr(module.Commit, "get", lambda self, *args: asked.append(1) or get(self, *args), raising=False)
    notes: list[str] = []
    rows = browsers._rows(browsers.open_database(raw, log, notes), "urls", notes, ("id", "url"))
    assert [(r["id"], r["url"]) for r in rows] == expected
    assert len(notes) == 1 and "500 commit(s)" in notes[0] and asked == []


def test_lastlog2_is_read_by_the_same_rules():
    db = sqlite3.connect(":memory:")
    db.execute(f"PRAGMA page_size={PAGE}")
    db.execute("CREATE TABLE Lastlog2(Name TEXT PRIMARY KEY, Time INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT)")
    db.execute("INSERT INTO Lastlog2 VALUES('ann', 5, 'tty1', ?, 'sshd')", ("x" * 20000,))
    db.commit()
    raw = bytearray(db.serialize())
    db.close()
    own = _over(raw, b"x")[1]
    raw[_at(own):_at(own) + 4] = struct.pack(">I", own)
    told: list[str] = []
    began = time.process_time()
    list(linuxlogs.read_lastlog2(bytes(raw), told))
    assert time.process_time() - began < 10


def _head_of_millions(raw, before=2):
    """The record with a text of 200,000 letters says that its head is nearly all of it: as many columns."""
    at = raw.index(b"\x98\xb5\x0d") - before          # that text's number in the record's head, and where the head begins
    raw[at:at + 3] = b"\x8c\x9a\x00"
    return raw


def test_a_record_of_a_million_fields_is_refused_and_said():
    got, notes = _read(_head_of_millions(_database([(1, "x"), (2, "y" * 200_000)])))
    assert [r["url"] for r in got] == ["x"] and "more columns than SQLite takes" in notes[0]


def test_a_tables_width_costs_nothing_and_takes_no_row_away():
    """Each row was given with all columns that the table declares: with ten thousand, one of 7 bytes took 200 KB (the commit security review
    of f2ba8365). To refuse such a table would let one that adds columns to it hide it (that of de78d843)."""
    raw = _database([(n, "x") for n in range(1, 2001)], extra=[f"ALTER TABLE urls ADD COLUMN c{n} INTEGER DEFAULT 7" for n in range(500)])
    got, notes = _read(raw)
    assert got == [{"id": n, "url": "x"} for n in range(1, 2001)] and notes == []
    assert browsers._rows(browsers.open_database(bytes(raw), None, []), "urls", [], ("c499", "gone"), most=2) == [{"c499": 7}] * 2


@pytest.mark.parametrize("sql", ["CREATE TABLE aaa(x -- " + "y" * 70_000 + "\n)", "no SQL (", "CREATE TABLE aaa(x DEFAULT " + "(" * 100_000 + "\n" + ")" * 100_000 + ")",
                                 "CREATE TABLE aaa" + "(" * 200_000, "CREATE TABLE aaa(x, PRIMARY KEY " + ")" * 200_000 + "(" * 200_000 + ")"],
                         ids=["long", "none", "slow", "brackets", "a key of brackets"])
def test_one_strange_definition_hides_no_other_table(sql):
    """It ended the list of tables: a history of Chrome's gave no row, and the note said that it had no such tables (the commit security review of de78d843)."""
    db = sqlite3.connect(":memory:")
    db.executescript("CREATE TABLE aaa(x); CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER);"
                     "CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, transition INTEGER);"
                     "INSERT INTO aaa VALUES(1); INSERT INTO urls VALUES(1,'https://example.org/','t',1,0,13370000000000000); INSERT INTO visits VALUES(1,1,13370000000000000,0,0);"
                     "PRAGMA writable_schema=ON;")
    db.execute("UPDATE sqlite_master SET sql = ? WHERE name = 'aaa'", (sql,))
    db.commit()
    raw, notes = db.serialize(), []
    db.close()
    opened, begin = browsers.open_database(raw, None, notes), time.monotonic()
    assert browsers.family(opened, notes) == "chromium" and notes == []
    assert [event.url for event in browsers._chromium(opened, notes, {"visit"})] == ["https://example.org/"] and notes == []
    browsers._rows(opened, "aaa", notes, ("x",))
    assert time.monotonic() - begin < 10 and len(notes) == ("-- y" not in sql)      # (a comment harms nothing)


def test_a_definition_that_cannot_be_read_is_told_after_the_others():
    db = sqlite3.connect(":memory:")
    db.executescript("CREATE TABLE aaa(x); CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT); INSERT INTO urls VALUES(1, 'x'); PRAGMA writable_schema=ON;")
    db.execute("UPDATE sqlite_master SET sql = ? WHERE name = 'aaa'", ("y" * 200_000,))
    db.commit()
    raw = _head_of_millions(bytearray(db.serialize()), before=5)      # (its size, then type, name, table and page)
    db.close()
    opened, notes = browsers.open_database(bytes(raw), None, []), []
    assert sqlitefix.table_names(opened)[0] == {"urls"} and browsers.family(opened, notes) is None and "not read whole" in notes[0]
    assert browsers._rows(opened, "urls", notes, ("url",)) == [{"url": "x"}] and len(notes) == 1
    assert browsers._rows(opened, "visits", notes, ("id",)) == [] and "more columns than SQLite takes" in notes[1]


def test_every_column_that_a_reader_uses_is_one_it_asks_for():
    """A name that is not in the list given to _rows would be None in each row, with no word of it."""
    import inspect
    import re

    from cdexp import filezilla, quarantine, tcc, winsearch

    for reader, others in ((browsers._chromium, set()), (browsers._firefox, {"state", "endTime", "fileSize", "downloads/destinationFileURI", "downloads/metaData"}),
                           (browsers._safari, set()), (quarantine.events, set()), (tcc.read, set()), (filezilla.queue, set()), (winsearch.read_sqlite, set())):
        source = inspect.getsource(reader)
        asked = {name for group in re.findall(r"\(\s*(\"\w+\"(?:,\s*\"\w+\")+)\s*\)", source) for name in re.findall(r"\w+", group)}
        used = set(re.findall(r"\.get\(\"([^\"]+)\"", source)) - others
        assert used and used <= asked, (reader.__name__, used - asked)


def test_each_reader_opens_its_database_by_it(monkeypatch):
    """Once one reader has put the rules in, they hold for all in this process: that the others do so too is seen by the call."""
    from cdexp import winsearch

    calls, opened = [], sqlitefix.opened
    monkeypatch.setattr(sqlitefix, "opened", lambda fh, wal=None: calls.append(1) or opened(fh, wal))
    raw = bytes(_database([(1, "a")]))
    browsers.open_database(raw, None, [])
    assert len(calls) == 1
    list(linuxlogs.read_lastlog2(raw, []))
    assert len(calls) == 2
    with pytest.raises(ValueError):
        list(winsearch.read_sqlite(io.BytesIO(raw), []))
    assert len(calls) == 3


def test_every_reader_goes_through_it():
    """A new use of dissect's SQLite3 would bring the endless reading back."""
    from pathlib import Path

    import cdexp

    using = {path.name for path in Path(cdexp.__file__).parent.rglob("*.py") if "import SQLite3" in path.read_text(encoding="utf-8")}
    assert using == {"sqlitefix.py"}
    assert sqlitefix.opened(io.BytesIO(bytes(_database([(1, "a")])))).table("urls") is not None
