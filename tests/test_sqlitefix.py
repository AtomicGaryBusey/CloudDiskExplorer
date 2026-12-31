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
    return browsers._rows(browsers.open_database(bytes(raw), None, notes), "urls", notes), notes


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
    rows = browsers._rows(browsers.open_database(raw, log, notes), "urls", notes)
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
