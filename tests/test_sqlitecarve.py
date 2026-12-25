"""SQLite records from a database's pages and its -wal, live and deleted (cdexp/sqlitecarve.py), on databases
SQLite itself writes here. The real check was Google Drive's snapshot.db on the Data Leakage PC: deleted at sign-out
and written over, its -wal still held the deleted cloud_entry, local_entry and mapping rows."""

import contextlib
import random
import shutil
import sqlite3
import struct
from collections import Counter

import pytest
from workcount import at_most

from cdexp import sqlitecarve, validation

SCHEMA = ("CREATE TABLE local_entry (inode_number INTEGER, filename TEXT, modified INTEGER, checksum TEXT, "
          "size INTEGER, PRIMARY KEY (inode_number))")


def _db(path, wal=False):
    db = sqlite3.connect(path, isolation_level=None)
    db.execute("PRAGMA page_size = 1024")
    db.execute("PRAGMA secure_delete = OFF")      # as most builds (Google Drive's) have it; some zero deleted rows
    if wal:
        db.execute("PRAGMA journal_mode = WAL")
        db.execute("PRAGMA wal_autocheckpoint = 0")
    db.execute(SCHEMA)
    return db


def _rows(records, table="local_entry"):
    return {(r.values["inode_number"], r.values["filename"], r.state) for r in records if r.table == table}


def test_live_and_deleted_rows_of_a_database_file(tmp_path):
    db = _db(tmp_path / "s.db")
    for i, name in enumerate(["happy_holiday.jpg", "plan.xlsx", "notes.txt"], 1):
        db.execute("INSERT INTO local_entry VALUES (?, ?, ?, ?, ?)", (1125899906846942 + i, name, 1422636560.5,
                                                                      "2c4553f99533d85adb104b3a5c38521a", 100 * i))
    db.execute("DELETE FROM local_entry WHERE filename = 'plan.xlsx'")
    db.close()
    notes = []
    tables, records = sqlitecarve.read((tmp_path / "s.db").read_bytes(), None, "s.db", notes)
    assert [t.name for t in tables] == ["local_entry"] and tables[0].alias == 0
    rows = _rows(records)
    assert (1125899906846943, "happy_holiday.jpg", "live") in rows and (1125899906846945, "notes.txt", "live") in rows
    deleted = [r for r in records if r.values.get("filename") == "plan.xlsx"]
    assert len(deleted) == 1 and deleted[0].state == "deleted" and deleted[0].values["size"] == 200
    assert notes == []


def test_a_database_written_over_is_read_from_its_wal(tmp_path):
    db = _db(tmp_path / "s.db", wal=True)
    db.execute("INSERT INTO local_entry VALUES (7, 'do_u_wanna_build_a_snow_man.mp3', 1422636560.55, 'ab', 6844294)")
    db.execute("INSERT INTO local_entry VALUES (8, 'happy_holiday.jpg', 1422563714.52, 'cd', 440517)")
    db.execute("DELETE FROM local_entry")                       # sign-out empties the table
    shutil.copy(tmp_path / "s.db-wal", tmp_path / "copy-wal")   # before close checkpoints it away
    db.close()
    notes = []
    tables, records = sqlitecarve.read(b"\x17\x00\x00\x00SCCA" + bytes(4096), (tmp_path / "copy-wal").read_bytes(),
                                       "s.db", notes)
    assert "only its -wal is read" in notes[0] and [t.name for t in tables] == ["local_entry"]
    names = {r.values["filename"]: r for r in records}
    assert set(names) == {"do_u_wanna_build_a_snow_man.mp3", "happy_holiday.jpg"}
    assert names["happy_holiday.jpg"].values["size"] == 440517 and "frame" in names["happy_holiday.jpg"].where


def test_an_older_copy_of_a_page_in_the_wal(tmp_path):
    db = _db(tmp_path / "s.db", wal=True)
    db.execute("INSERT INTO local_entry VALUES (1, 'first.txt', 1, 'aa', 1)")
    db.execute("UPDATE local_entry SET filename = 'renamed.txt' WHERE inode_number = 1")
    shutil.copy(tmp_path / "s.db-wal", tmp_path / "copy-wal")
    shutil.copy(tmp_path / "s.db", tmp_path / "copy.db")
    db.close()
    _, records = sqlitecarve.read((tmp_path / "copy.db").read_bytes(), (tmp_path / "copy-wal").read_bytes(), "s.db", [])
    states = {r.values["filename"]: r.state for r in records if r.table == "local_entry"}
    assert states == {"renamed.txt": "live", "first.txt": "older copy"}


def test_a_dropped_tables_rows_on_the_freelist(tmp_path, record_property):
    db = sqlite3.connect(tmp_path / "s.db", isolation_level=None)
    db.execute("PRAGMA page_size = 1024")
    db.execute("PRAGMA secure_delete = OFF")
    db.execute("CREATE TABLE cloud_entry (doc_id TEXT, filename TEXT, size INTEGER, PRIMARY KEY (doc_id))")
    db.execute("CREATE TABLE keep (x TEXT)")
    for i in range(40):
        db.execute("INSERT INTO cloud_entry VALUES (?, ?, ?)", (f"0Bz0ye6gXtiZa{i:015d}", f"file {i}.jpg", i))
    db.execute("DROP TABLE cloud_entry")
    db.close()
    _, records = sqlitecarve.read((tmp_path / "s.db").read_bytes(), None, "s.db", [])
    found = {r.values["filename"] for r in records if r.table == "cloud_entry"}
    validation.record(record_property, "a dropped table's rows recovered against the rows inserted",
                      {f"file {i}.jpg" for i in range(40)}, found)
    assert len(found) >= 30 and all(r.state == "deleted" for r in records if r.table == "cloud_entry")


def test_no_false_rows_from_numbers_alone(tmp_path):
    db = sqlite3.connect(tmp_path / "s.db", isolation_level=None)
    db.execute("CREATE TABLE rel (child INTEGER, parent INTEGER)")
    db.execute("CREATE TABLE junk (data BLOB)")
    db.execute("INSERT INTO junk VALUES (?)", (bytes(range(256)) * 8,))
    db.close()
    _, records = sqlitecarve.read((tmp_path / "s.db").read_bytes(), None, "s.db", [])
    assert not [r for r in records if r.table == "rel"]


@pytest.mark.parametrize("sql, columns, alias", [
    (SCHEMA, ["inode_number", "filename", "modified", "checksum", "size"], 0),
    ("CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, x)", ["id", "x"], 0),
    ("CREATE TABLE u (id INT, PRIMARY KEY (id))", ["id"], None),                    # INT: not the rowid
    ("CREATE TABLE \"w x\" (a TEXT, b TEXT, UNIQUE (a, b))", ["a", "b"], None),
])
def test_create_table_columns_and_the_rowid_alias(sql, columns, alias):
    table = sqlitecarve.parse_create(sql)
    assert (table.columns, table.alias) == (columns, alias)
    assert sqlitecarve.parse_create("CREATE TABLE v (a) WITHOUT ROWID") is None


@pytest.mark.parametrize("seed", range(30))
def test_damaged_databases_do_not_raise(tmp_path, seed):
    db = _db(tmp_path / "s.db", wal=True)
    for i in range(30):
        db.execute("INSERT INTO local_entry VALUES (?, ?, 1, 'x', 2)", (i, f"name {i}"))
    shutil.copy(tmp_path / "s.db-wal", tmp_path / "copy-wal")
    db.close()
    rnd = random.Random(seed)
    data, wal = bytearray((tmp_path / "s.db").read_bytes()), bytearray((tmp_path / "copy-wal").read_bytes())
    for buf in (data, wal):
        for _ in range(rnd.randrange(1, 60)):
            buf[rnd.randrange(len(buf))] = rnd.randrange(256)
    sqlitecarve.read(bytes(data), bytes(wal), "s.db", [])


def test_carving_is_bounded(tmp_path, monkeypatch):
    db = _db(tmp_path / "s.db")
    for i in range(200):              # file IDs as large as NTFS references: the 4 bytes a deleted cell loses are
        db.execute("INSERT INTO local_entry VALUES (?, ?, 1, 'x', 2)",      # inside its rowid, not its header
                   (1125899906846942 + i, f"name {i}"))
    db.execute("DELETE FROM local_entry WHERE inode_number % 2 = 1")     # in free space between live cells
    db.close()
    data = (tmp_path / "s.db").read_bytes()
    _, everything = sqlitecarve.read(data, None, "s.db", [])
    monkeypatch.setattr(sqlitecarve, "MAX_CARVED", 2048)
    notes = []
    _, records = sqlitecarve.read(data, None, "s.db", notes)
    deleted = lambda rs: [r for r in rs if r.state == "deleted"]        # noqa: E731
    # 91 of the 100 deleted rows come back here; the cap stops the search early
    assert len(deleted(everything)) >= 90 and len(deleted(records)) < len(deleted(everything))
    assert any("was not searched" in n for n in notes)
    monkeypatch.setattr(sqlitecarve, "MAX_TABLES", 0)
    notes = []
    sqlitecarve.read((tmp_path / "s.db").read_bytes(), None, "s.db", notes)
    assert any("rows of the 0 with the most columns" in n for n in notes)


def test_a_deleted_cell_with_a_small_rowid_is_read_from_its_freeblock(tmp_path):
    """A freed cell's first 4 bytes become a freeblock header. With a 1-byte rowid they are the payload length, the
    rowid, the header's length and the first serial type: here the first column is the rowid alias (NULL in the
    record), so the rest is read; the rowid is lost and said so. It had been the limit, until the black-box tests
    (tests/blackbox, finding 3) showed every deleted row but the last one written was lost."""
    db = _db(tmp_path / "s.db")
    for i in range(1, 6):
        db.execute("INSERT INTO local_entry VALUES (?, ?, 1, 'x', 2)", (i, f"name {i}"))
    db.execute("DELETE FROM local_entry WHERE inode_number IN (2, 3)")
    db.close()
    _, records = sqlitecarve.read((tmp_path / "s.db").read_bytes(), None, "s.db", [])
    deleted = {r.values["filename"]: r for r in records if r.state == "deleted"}
    assert set(deleted) == {"name 2", "name 3"} and len(records) == 5
    assert all(r.rowid is None and r.values["inode_number"] is None and "rowid is lost" in r.notes[0]
               for r in deleted.values())
    assert deleted["name 3"].values["size"] == 2


# -- the commit security review of 8ef887f ---------------------------------------------------------------------------

import struct as _struct
import time


def test_create_table_parsing_does_not_backtrack():
    hostile = "CREATE TABLE t (" + "a)" * 20000 + " " * 20000 + "x"
    # a clock: backtracking is inside one match. This takes well under 0.1 s; with a backtracking pattern, about 9 s
    start = time.perf_counter()
    assert sqlitecarve.parse_create(hostile) is None
    assert sqlitecarve.parse_create("CREATE TABLE t (a TEXT, b INTEGER)  , ").columns == ["a", "b"]
    assert time.perf_counter() - start < 3


def test_the_schema_search_is_bounded(monkeypatch):
    page = b"CREATE TABLE " * 315 + bytes(1)                     # never closed: each scan ran to the page's end
    data = sqlitecarve.HEADER + _struct.pack(">H", 4096) + bytes(82) + bytes(4096 - 100)
    data += page.ljust(4096, b"\x01") * 60
    with at_most(90_000_000, sqlitecarve):        # a count, not a time: 60 pages, each name of each found once
        sqlitecarve.read(data, None, "s.db", [])


def test_the_tree_walk_follows_each_page_once(monkeypatch):
    size, roots = 4096, 120                  # one-byte varints below: rowids and keys under 128
    pages = {}
    master = bytearray(size)          # page 1: a table-leaf page of sqlite_master records, each table rooted at page 2
    cells, content = [], size
    for i in range(roots):
        sql = f"CREATE TABLE t{i} (a TEXT)".encode()
        record = bytes([6, 23, 21, 21, 1, 13 + 2 * len(sql)]) + b"table" + b"t%03d" % i + b"t%03d" % i + b"\x02" + sql
        cell = bytes([len(record), i + 1]) + record
        if content - len(cell) < 108 + 2 * (len(cells) + 1):
            break
        content -= len(cell)
        master[content:content + len(cell)] = cell
        cells.append(content)
    master[:100] = sqlitecarve.HEADER + _struct.pack(">H", size) + bytes(82)
    _struct.pack_into(">BHHHB", master, 100, 0x0D, 0, len(cells), content, 0)
    for k, at in enumerate(cells):
        _struct.pack_into(">H", master, 108 + 2 * k, at)
    pages[1] = bytes(master)
    interior = bytearray(size)        # page 2: an interior page whose children are pages 3..300, all leaves
    children = list(range(3, 300))
    _struct.pack_into(">BHHHBI", interior, 0, 0x05, 0, len(children) - 1, 12, 0, children[-1])
    for k, child in enumerate(children[:-1]):
        at = size - 8 * (k + 1)
        _struct.pack_into(">IB", interior, at, child, k % 128)
        _struct.pack_into(">H", interior, 12 + 2 * k, at)
    pages[2] = bytes(interior)
    for child in children:
        pages[child] = bytes([0x0D]) + bytes(size - 1)
    data = b"".join(pages.get(n, bytes(size)) for n in range(1, 301))
    calls = []
    real = _struct.unpack_from
    monkeypatch.setattr(sqlitecarve.struct, "unpack_from", lambda *a: calls.append(1) or real(*a))
    sqlitecarve.read(data, None, "s.db", [])
    assert len(cells) > 20 and len(calls) < 20 * len(children)     # the shared tree read once, not once per root


def test_the_command_reads_a_database_and_its_wal(tmp_path, monkeypatch):
    """`cdexp sqlite` (round 23's "a generic SQLite row reader"): a database file and the -wal beside it, from the
    volume's index, each record with its table, rowid, state and values."""
    import json
    import types

    from cdexp import files, ops
    from cdexp.index import Index

    db = _db(tmp_path / "s.db", wal=True)
    db.execute("INSERT INTO local_entry VALUES (1125899906846942, 'plan.mp3', 1, 'ab', 7)")
    db.execute("INSERT INTO local_entry VALUES (1125899906846943, 'notes.txt', 2, 'cd', 8)")
    db.execute("DELETE FROM local_entry WHERE filename = 'notes.txt'")
    shutil.copy(tmp_path / "s.db-wal", tmp_path / "copy-wal")
    shutil.copy(tmp_path / "s.db", tmp_path / "copy.db")
    db.close()
    contents = {"/data/s.db": (tmp_path / "copy.db").read_bytes(), "/data/s.db-wal": (tmp_path / "copy-wal").read_bytes()}
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 1, 0), ("/data", "/", "data", "dir", 0, 2, 0)]
               + [(p, "/data", p.rsplit("/", 1)[1], "file", len(d), 3 + n, 0) for n, (p, d) in enumerate(contents.items())])
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=ix, case_insensitive=False, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ext", label="0"))
    result = ops.run_sqlite(session, types.SimpleNamespace(path=["/data/s.db"], table=["local_entry"], state=None),
                            lambda m: None)
    rows = {json.loads(r["values"])["filename"]: r for r in result.rows}
    assert rows["plan.mp3"]["state"] == "live" and rows["plan.mp3"]["rowid"] == 1125899906846942
    assert rows["notes.txt"]["state"] in ("older copy", "deleted") and "frame" in rows["notes.txt"]["where"]
    assert any("tables local_entry; -wal read" in n for n in result.notes)
    live = ops.run_sqlite(session, types.SimpleNamespace(path=["/data/s.db"], table=None, state=["live"]),
                          lambda m: None)
    assert [json.loads(r["values"])["filename"] for r in live.rows] == ["plan.mp3"]
    with pytest.raises(SystemExit, match="not found"):
        ops.run_sqlite(session, types.SimpleNamespace(path=["/nope.db"], table=None, state=None), lambda m: None)


def test_the_api_and_cli_take_sqlite():
    from cdexp import cli
    from cdexp.gui import analysis, server

    opts = analysis.Analyses._options("sqlite", {"path": "/x.db", "table": ["t"], "state": ["deleted"]})
    assert (opts.path, opts.table, opts.state) == (["/x.db"], ["t"], ["deleted"])
    assert "sqlite" in server.FEATURES
    args = cli.build_parser().parse_args(["sqlite", "d", "/x.db", "--state", "older copy"])
    assert args.func is cli.cmd_sqlite and args.state == ["older copy"]


def test_table_constraints_are_not_columns():
    """UNIQUE(x) and CHECK(x > 0) as constraints, written without a space, were read as columns, so a table's
    records matched with one column too many; a column whose name begins like one (unique_id) is still a column."""
    table = sqlitecarve.parse_create("CREATE TABLE t(id INTEGER PRIMARY KEY, x BLOB, unique_id TEXT, check_n INT, "
                                     "UNIQUE(x), CHECK(check_n>0), CONSTRAINT c FOREIGN KEY(x) REFERENCES u(y))")
    assert table.columns == ["id", "x", "unique_id", "check_n"]


def test_no_table_found_says_why(tmp_path):
    """The MCP server's round r1110b, item 3: a 28 KB FileZilla queue.sqlite3 gave "tables none found" and nothing
    more, so an empty database and one this reader did not parse read alike. The note gives the pages, how many are
    zeros, the schema records found, and a CREATE TABLE it did not read."""
    import sqlite3

    empty = tmp_path / "empty.sqlite3"
    made = sqlite3.connect(empty)
    made.execute("PRAGMA user_version = 1")
    made.commit()
    made.close()
    notes = []
    tables, _ = sqlitecarve.read(empty.read_bytes(), None, "empty.sqlite3", notes)
    assert not tables and any("no table found" in n and "page(s) by its header" in n and "schema records: none" in n
                              and "no schema at all" in n for n in notes)
    odd = tmp_path / "odd.sqlite3"
    con = sqlite3.connect(odd)
    con.execute("CREATE VIEW v AS SELECT 1")
    con.commit()
    con.close()
    notes = []
    tables, _ = sqlitecarve.read(odd.read_bytes(), None, "odd.sqlite3", notes)
    said = next(n for n in notes if "no table found" in n)
    assert "schema records: 1 view" in said and "0 of 1 page(s) all zeros" in said
    notes = []
    sqlitecarve.read(b"", None, "gone.sqlite3", notes)
    assert any("the file is empty" in n for n in notes)


def test_commas_and_parentheses_in_comments_and_quotes_split_no_column():
    """The adversarial review of 2026-11-12 (older than the round): a comment or a quoted text holding a comma made
    columns named "--", "unique" or "please", and every carved row of such a table was misaligned. Each case is
    what SQLite itself gives for the statement."""
    import sqlite3

    for sql in ("CREATE TABLE t (id INTEGER PRIMARY KEY, -- the row id, unique\n name TEXT, -- who, check spelling\n"
                " note TEXT)",
                "CREATE TABLE t (id INTEGER, state TEXT DEFAULT 'new, unique', note TEXT)",
                "CREATE TABLE t (id INTEGER /* key, primary */, name TEXT)",
                'CREATE TABLE t ("first name" TEXT, "check, please" TEXT, z INT)',
                "CREATE TABLE t (a TEXT CHECK (a IN ('x,y', '(z)')), [b c] INT, `d` REAL)"):
        con = sqlite3.connect(":memory:")
        con.execute(sql)
        want = [row[1] for row in con.execute("PRAGMA table_info(t)")]
        con.close()
        assert sqlitecarve.parse_create(sql).columns == want, sql


def test_the_no_table_note_is_not_sized_by_the_evidence(tmp_path):
    """The same review: a schema record's type is the evidence's text, and 5,000 distinct long ones made a note of
    megabytes. Types are cut, and only a few distinct ones are named."""
    import sqlite3

    path = tmp_path / "many.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA writable_schema = ON")
    for n in range(300):
        con.execute("INSERT INTO sqlite_master (type, name, tbl_name, rootpage, sql) VALUES (?, ?, ?, 0, NULL)",
                    (f"kind{n:04d}" + "x" * 900, f"n{n}", f"n{n}"))
    con.commit()
    con.close()
    notes = []
    tables, _ = sqlitecarve.read(path.read_bytes(), None, "many.db", notes)
    said = next(n for n in notes if "no table found" in n)
    assert not tables and len(said) < 2000 and "(other types)" in said


def test_quoted_names_as_sqlite_reads_them():
    """The second adversarial review of 2026-11-12: an empty quoted column name was dropped, shifting every column
    after it, and a doubled quote inside a name cut it."""
    import sqlite3

    for sql in ('CREATE TABLE t (a INT, "" TEXT, b INT)', 'CREATE TABLE t ("a""b" INT, `e``f` TEXT, c INT)',
                "CREATE TABLE t (a TEXT DEFAULT 'it''s, here', b INT)"):
        con = sqlite3.connect(":memory:")
        con.execute(sql)
        want = [row[1] for row in con.execute("PRAGMA table_info(t)")]
        con.close()
        assert sqlitecarve.parse_create(sql).columns == want, sql


def test_a_live_row_whose_value_runs_onto_an_overflow_page_is_kept_and_cut(tmp_path):
    """The engineering review's D-401 (2026-12-15): a live row whose text ran onto an overflow page was dropped whole,
    with no note, though the module says such a value is cut at the page's end and the record says so. The record's
    end was the whole payload's, not the part on the page, so the next column read the overflow page's number and
    beyond. Now: the value is cut where the page's part ends, the columns after it are None and named in the note,
    and the rows after it on the page are read too."""
    db = sqlite3.connect(tmp_path / "u.db", isolation_level=None)
    db.execute("PRAGMA page_size = 4096")
    db.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT)")
    for i, url in enumerate(["http://one.example/", "http://two.example/" + "x" * 5000, "http://three.example/"], 1):
        db.execute("INSERT INTO urls VALUES (?, ?, ?)", (i, url, f"title {i}"))
    db.close()
    notes = []
    _, records = sqlitecarve.read((tmp_path / "u.db").read_bytes(), None, "u.db", notes)
    live = {r.values["id"]: r for r in records if r.table == "urls" and r.state == "live"}
    assert sorted(live) == [1, 2, 3]
    two = live[2]
    full = "http://two.example/" + "x" * 5000
    # the page's part of the value and nothing past it (the overflow page's number, the next cell)
    assert full.startswith(two.values["url"]) and 100 < len(two.values["url"]) < len(full)   # 934 bytes here
    assert two.values["title"] is None
    said = "; ".join(two.notes)
    assert "url cut at the page's end" in said and "title not read: on overflow pages" in said
    assert live[3].values == {"id": 3, "url": "http://three.example/", "title": "title 3"} and not live[3].notes


def test_no_alignment_at_the_overflow_boundary_drops_a_live_row(tmp_path):
    """The reviewer's follow-up to D-401 (2026-12-15): a column starting exactly where the page's part of an overflowing
    cell ends (nothing of it on the page), or an integer straddling that end, still dropped the whole row. Every
    alignment across the boundary keeps the row: its id, the columns whole on the page as they were, the rest None
    and named in the note."""
    def live(schema, row):
        path = tmp_path / "x.db"
        path.unlink(missing_ok=True)
        db = sqlite3.connect(path, isolation_level=None)
        db.execute("PRAGMA page_size = 4096")
        db.execute(schema)
        db.execute(f"INSERT INTO t VALUES ({', '.join('?' * len(row))})", row)
        db.close()
        _, records = sqlitecarve.read(path.read_bytes(), None, "x.db", [])
        return [r for r in records if r.table == "t" and r.state == "live"]

    (edge,) = live("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b TEXT)", (1, "A" * 906, "B" * 4092))
    assert (edge.values["id"], edge.values["a"], edge.values["b"]) == (1, "A" * 906, None)
    assert any("b not read: on overflow pages" in n for n in edge.notes)
    number = 0x1122334455667788
    for alen in range(880, 920):
        (row,) = live("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, c INTEGER, b TEXT)",
                      (1, "A" * alen, number, "B" * (4990 - alen)))
        assert row.values["id"] == 1 and row.values["a"] and ("A" * alen).startswith(row.values["a"]), alen
        b = row.values["b"]
        assert row.values["c"] in (number, None) and (b is None or ("B" * (4990 - alen)).startswith(b)), alen
        assert row.values["c"] is not None or any("c" in n and "not read" in n for n in row.notes), alen


def test_a_utf16_database_is_read_in_its_own_encoding(tmp_path):
    """The MCP server's round r1220 (the Windows 10 case): FileZilla's queue.sqlite3 is UTF-16LE; its schema read as
    UTF-8 was rejected as control characters and the file said "no schema at all". The header's text encoding is
    used (UTF-16LE and UTF-16BE), and said."""
    import sqlite3

    from cdexp import sqlitecarve

    for pragma, said in (("UTF-16le", "UTF-16LE"), ("UTF-16be", "UTF-16BE")):
        path = tmp_path / f"{pragma}.db"
        db = sqlite3.connect(path)
        db.execute(f"PRAGMA encoding = '{pragma}'")
        db.execute("CREATE TABLE servers (id INTEGER PRIMARY KEY, host TEXT, user TEXT)")
        db.execute("INSERT INTO servers (host, user) VALUES ('ftp.example.com', 'jdoe')")
        db.commit()
        db.close()
        notes: list = []
        tables, records = sqlitecarve.read(path.read_bytes(), None, "queue.sqlite3", notes)
        assert [t.name for t in tables] == ["servers"], notes
        assert [(r.values["host"], r.values["user"]) for r in records if r.state == "live"] == [("ftp.example.com", "jdoe")]
        assert f"queue.sqlite3: its text is {said}, as its header says" in notes
    assert sqlitecarve.TEXT_ENCODING.get() == "utf-8"          # set for that read only


def _deleted_beside_free_space(tmp_path, rows: int, last_size_off_by: int = 0) -> tuple[bytes, list]:
    """A database whose last `rows` rows were deleted, last first, as SQLite 3.40.1 leaves it: each cell, joined to the
    page's unallocated space, has a freeblock header (0, its size) over its first four bytes. SQLite 3.51.0 writes no
    header there, so the bytes are put in here: the two versions' pages differ in nothing else (compared 2026-12-21)."""
    db = sqlite3.connect(tmp_path / "last.db", isolation_level=None)
    db.execute("PRAGMA secure_delete = OFF")
    db.execute("CREATE TABLE people (id INTEGER PRIMARY KEY, name TEXT, note TEXT)")
    for i in range(1, 6):
        db.execute("INSERT INTO people VALUES (?, ?, ?)", (i, f"person-{i}", f"the note of person {i} " + "x" * i))
    data = (tmp_path / "last.db").read_bytes()
    size = int.from_bytes(data[16:18], "big")
    page = data[size:2 * size]
    cells = [int.from_bytes(page[8 + 2 * k:10 + 2 * k], "big") for k in range(5)]      # each row's cell, the last lowest
    for i in range(5, 5 - rows, -1):
        db.execute("DELETE FROM people WHERE id = ?", (i,))
    db.close()
    data = bytearray((tmp_path / "last.db").read_bytes())
    for k in range(4, 4 - rows, -1):
        length = cells[k - 1] - cells[k] + (last_size_off_by if k == 4 else 0)
        data[size + cells[k]:size + cells[k] + 4] = b"\0\0" + length.to_bytes(2, "big")
    return bytes(data), [f"person-{i}" for i in range(5, 5 - rows, -1)]


@pytest.mark.parametrize("rows", [1, 2, 4])
def test_rows_deleted_beside_the_pages_free_space_are_recovered(tmp_path, rows):
    """Found building the Linux package (2026-12-21): a row deleted beside a page's unallocated space joins it, and
    SQLite 3.40.1 first writes a freeblock header over its first four bytes. On no freeblock chain, and with its own
    header broken, it was lost: the last row written, the likeliest to matter."""
    data, deleted = _deleted_beside_free_space(tmp_path, rows)
    _, records = sqlitecarve.read(data, None, "last.db", [])
    found = [r for r in records if r.table == "people"]
    assert [r.values["name"] for r in found if r.state == "deleted"] == deleted
    assert [r.values["name"] for r in found if r.state == "live"] == [f"person-{i}" for i in range(1, 6 - rows)]
    last = next(r for r in found if r.state == "deleted")
    assert last.values["note"].startswith("the note of person 5 ") and last.values["id"] is None and last.rowid is None
    assert any("its rowid is lost" in n for n in last.notes)


@pytest.mark.parametrize("off", [5, 20])
def test_a_size_that_does_not_fit_the_record_is_no_freeblock_header(tmp_path, off):
    """In unallocated space no chain names the freeblock, so the size in its header has to be the record's, or be made
    up by the next freed cell's own header: four bytes that only look like a header make no row. The row after it,
    whose size does fit, is read."""
    data, _ = _deleted_beside_free_space(tmp_path, 2, last_size_off_by=off)
    _, records = sqlitecarve.read(data, None, "last.db", [])
    assert [r.values["name"] for r in records if r.table == "people" and r.state == "deleted"] == ["person-4"]


def test_a_file_made_of_freeblock_headers_is_bounded_and_says_so(tmp_path, monkeypatch):
    """Found with the rows above: each table was tried in full at each byte that could be a freeblock header, so a
    64 KiB page of them took 22 s, and 32 MiB of free space are carved. The tries are counted for the whole file."""
    data, deleted = _deleted_beside_free_space(tmp_path, 1)
    size = int.from_bytes(data[16:18], "big")
    page = b"\x0d" + bytes(7) + (b"\0\0\0\x40" + b"\x01\x1d\x1d\x1d" * 2) * (size // 12)      # typed as a row, and none
    hostile = bytearray(data[:2 * size] + page[:size] * 30)
    hostile[28:32] = (32).to_bytes(4, "big")                                                   # the header's page count
    monkeypatch.setattr(sqlitecarve, "MAX_HEADER_TRIES", 3000)
    decoded, real = [], sqlitecarve._decode_body
    monkeypatch.setattr(sqlitecarve, "_decode_body", lambda *a, **k: decoded.append(1) or real(*a, **k))
    notes = []
    _, records = sqlitecarve.read(bytes(hostile), None, "last.db", notes)
    assert any("after 3000 tries" in n for n in notes)
    assert len(decoded) < 3000 // sqlitecarve.DECODE_COST + 30         # each full decode is charged (30: the file's own rows)
    assert deleted[0] in {r.values.get("name") for r in records if r.state == "deleted"}       # found before the limit
    notes = []
    sqlitecarve.read(data, None, "last.db", notes)
    assert not any("tries" in n for n in notes)                                                # not said of a plain file


def test_a_freed_row_partly_written_over_is_not_said_to_go_on_elsewhere(tmp_path):
    """Its note said "cut at the page's end" and "on overflow pages, which are not followed": the rest is on no page.
    A later row was written over it, and an examiner should not go looking."""
    db = sqlite3.connect(tmp_path / "s.db", isolation_level=None)
    db.execute("PRAGMA secure_delete = OFF")
    db.execute("CREATE TABLE people (id INTEGER PRIMARY KEY, note TEXT, name TEXT)")
    for i in (1, 2, 3):
        db.execute("INSERT INTO people VALUES (?, ?, ?)", (i, f"the long note of person {i} " + "x" * 60, f"person-{i}"))
    db.execute("DELETE FROM people WHERE id = 2")
    db.execute("INSERT INTO people VALUES (9, 'short', 'later')")       # taken from the end of the freed cell
    db.close()
    _, records = sqlitecarve.read((tmp_path / "s.db").read_bytes(), None, "s.db", [])
    row = next(r for r in records if r.table == "people" and r.state == "deleted")
    said = "; ".join(row.notes)
    assert row.values["note"].startswith("the long note of person 2") and row.values["name"] is None
    assert "note cut where its freed space ends" in said and "name not read: written over since" in said
    assert "overflow" not in said and "page's end" not in said


def test_a_table_not_read_is_named_not_listed_as_read(tmp_path):
    """The MCP server's round r1225: 0 rows and no reason. A WITHOUT ROWID table was listed among the tables read, as a
    search of the page found its CREATE TABLE with the ending cut off, and none of its rows was given or missed. Such
    tables are read since; one whose key is in a form not parsed (here a column twice, by two collations) is named."""
    import sqlite3

    for encoding in ("UTF-8", "UTF-16le"):
        path = tmp_path / f"{encoding}.db"
        con = sqlite3.connect(path)
        con.execute(f"PRAGMA encoding = '{encoding}'")
        con.execute("CREATE TABLE kept (a TEXT, b TEXT, PRIMARY KEY (a, a COLLATE NOCASE)) WITHOUT ROWID")
        con.execute("INSERT INTO kept VALUES ('one', 'two')")
        con.execute("CREATE TABLE plain (note TEXT DEFAULT 'x) WITHOUT ROWID')")
        con.execute("INSERT INTO plain VALUES ('three')")
        con.commit()
        con.close()
        notes: list = []
        tables, records = sqlitecarve.read(path.read_bytes(), None, "a.db", notes)
        assert [t.name for t in tables] == ["plain"] and [r.table for r in records] == ["plain"], (encoding, notes)
        said = [n for n in notes if "not read" in n]
        assert len(said) == 1 and "'kept': a WITHOUT ROWID table" in said[0], notes


def test_no_rows_say_why(tmp_path, monkeypatch):
    """--table ignores case, as SQLite's names do; a name the database lacks, a table with no record and a filter that
    left everything out are each said."""
    import sqlite3
    import types

    from cdexp import files, ops
    from cdexp.index import Index

    con = sqlite3.connect(tmp_path / "s.db")
    con.execute("CREATE TABLE Urls (url TEXT)")
    con.execute("CREATE TABLE vacant (url TEXT, x INT)")
    con.execute("INSERT INTO Urls VALUES ('http://a.example/')")
    con.commit()
    con.close()
    data = (tmp_path / "s.db").read_bytes()
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 1, 0), ("/s.db", "/", "s.db", "file", len(data), 2, 0)])
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([data]))
    session = types.SimpleNamespace(index=ix, case_insensitive=False, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ext", label="0"))

    def run(table=None, state=None):
        result = ops.run_sqlite(session, types.SimpleNamespace(path=["/s.db"], table=table, state=state), lambda m: None)
        return len(list(result.rows)), " / ".join(result.notes)
    count, said = run()
    assert count == 1 and "no record, live or deleted, found of 'vacant'" in said and "asked for" not in said
    count, said = run(["URLS"])
    assert count == 1 and "no table read" not in said and "no record, live" not in said
    count, said = run(["visits"])
    assert count == 0 and "no table read here is named 'visits'" in said
    assert "1 record(s) read, none of them of the table asked for" in said
    count, said = run(None, ["deleted"])
    assert count == 0 and "1 record(s) read, none of them of the state asked for" in said


def test_no_rows_says_whether_a_database_is_empty_or_was_not_read(tmp_path, monkeypatch):
    """0 rows read alike for a database with no record, a file that is none, and one damaged: three facts in a report."""
    import sqlite3
    import types

    from cdexp import files, ops
    from cdexp.index import Index

    def made(name, *statements):
        con = sqlite3.connect(tmp_path / name)
        con.execute("PRAGMA page_size = 512")
        for one in statements:
            con.execute(one)
        con.commit()
        con.close()
        return (tmp_path / name).read_bytes()
    wide = made("wide.db", "PRAGMA encoding = 'UTF-16le'", "CREATE TABLE t (a TEXT)", "CREATE TABLE u (a TEXT)")
    vacant = made("vacant.db", "CREATE TABLE t (a TEXT, b INT)", "CREATE TABLE w (a TEXT PRIMARY KEY, b) WITHOUT ROWID")
    no_table = made("none.db", "CREATE TABLE t (a TEXT)", "DROP TABLE t", "VACUUM")
    full = made("full.db", "CREATE TABLE t (a TEXT, b INT)", "INSERT INTO t VALUES ('one', 1)")
    damaged = bytearray(full)
    damaged[512:] = bytes(len(full) - 512)                      # the table's only page zeroed
    schema = bytearray(vacant)
    schema[100] = 0x77
    contents = {"/vacant.db": vacant, "/wide.db": wide, "/wide-cut.db": wide[:1024], "/none.db": no_table, "/full.db": full, "/damaged.db": bytes(damaged),
                "/cut.db": full[:512], "/schema.db": bytes(schema), "/text.db": b"some other file, not a database",
                "/zero.db": b"", "/lost.db": b"", "/broken.db": None, "/two.db": full, "/two.db-wal": None}
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 1, 0)]
               + [(p, "/", p[1:], "file", 700 if p == "/lost.db" else len(d or b"x"), 2 + n, 0)
                  if d != b"" or p == "/lost.db" else (p, "/", p[1:], "file", 0, 2 + n, 0)
                  for n, (p, d) in enumerate(contents.items())])
    ix._finish({})

    def stream(volume, disk, row, **_):
        if contents[row["path"]] is None:
            raise OSError("bad sector")
        return iter([contents[row["path"]]])
    monkeypatch.setattr(files, "stream", stream)
    session = types.SimpleNamespace(index=ix, case_insensitive=False, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ext", label="0"))

    def run(*paths, **options):
        result = ops.run_sqlite(session, types.SimpleNamespace(path=list(paths), **{"table": None, "state": None, **options}),
                                lambda m: None)
        count = len(list(result.rows))
        assert (count == 0) == ("no_rows" in result.summary) == result.notes[0].startswith("0 rows: ")
        return result.summary.get("no_rows"), " / ".join(result.notes)
    for path, what, words in (
            ("/vacant.db", "empty", "its 2 table(s) hold no record"),
            ("/wide.db", "empty", "its 2 table(s) hold no record"),
            ("/wide-cut.db", "not read", "1 page(s) of them are missing or damaged"), ("/none.db", "empty", "it has no table"),
            ("/zero.db", "empty", "the file holds 0 bytes"),
            ("/lost.db", "not read", "none of the file's 700 bytes could be read"),
            ("/text.db", "not read", "does not begin with SQLite's header (its first bytes are 736f6d65"),
            ("/damaged.db", "not read", "1 page(s) of them are missing or damaged"),
            ("/cut.db", "not read", "1 page(s) of them are missing or damaged"),
            ("/schema.db", "not read", "the list of its tables could not be read whole"),
            ("/broken.db", "not read", "bad sector")):
        got, said = run(path)
        assert got == what and words in said, (path, got, said)
    assert run("/full.db", table=["other"])[0] == "left out"
    # several: one that cannot be read, or is not there, stops no other and is said; and an empty one hides neither
    assert run("/vacant.db", "/text.db")[0] == "not read"
    got, said = run("/broken.db", "/full.db", "/nope.db")
    assert got is None and "/broken.db: not read: bad sector" in said and "not found: /nope.db" in said
    assert run("/vacant.db", "/nope.db")[0] == "not found"
    got, said = run("/two.db")                                  # its -wal not readable: the file's rows are given
    assert got is None and "its -wal not read, so the newest records may be missing: bad sector" in said
    ix.db.execute("INSERT OR REPLACE INTO meta VALUES ('unreadable_paths', '{\"/shut\": \"damaged\"}')")
    with pytest.raises(SystemExit, match="could not be read"):
        run("/shut/a.db")


def _checksums(data, before, order):
    """The -wal's checksum, as the format's description gives it."""
    one, two = before
    for a, b in struct.iter_unpack(order + "II", data):
        one = (one + a + two) % 2 ** 32
        two = (two + b + one) % 2 ** 32
    return one, two


def _sealed(wal: bytes, magic: int | None = None) -> bytes:
    """`wal` with the checksums of its header and of the frames with the header's salts made again (as an edit that means
    to be believed would), in the byte order of `magic`."""
    if len(wal) < 32 or wal[:3] != b"\x37\x7f\x06":
        return wal
    out = bytearray(wal)
    if magic is not None:
        out[:4] = struct.pack(">I", magic)
    order, size = "<" if out[3] == 0x82 else ">", struct.unpack(">I", out[8:12])[0]
    before = _checksums(out[:24], (0, 0), order)
    out[24:32] = struct.pack(">II", *before)
    at = 32
    while size >= 512 and at + 24 + size <= len(out) and out[at + 8:at + 16] == out[16:24]:
        before = _checksums(out[at + 24:at + 24 + size], _checksums(out[at:at + 8], before, order), order)
        out[at + 16:at + 24] = struct.pack(">II", *before)
        at += 24 + size
    return bytes(out)


def _vacant(tmp_path, *statements) -> bytes:
    import sqlite3

    path = tmp_path / f"v{len(list(tmp_path.iterdir()))}.db"
    con = sqlite3.connect(path)
    for one in ("PRAGMA page_size = 512", *statements):
        con.execute(one)
    con.commit()
    con.close()
    return path.read_bytes()


def test_empty_is_not_said_when_a_wal_was_passed_by(tmp_path):
    """The commit review of a9d4a388: a -wal with no frame this reader takes, or with bytes after the last one, was
    passed by, and the database called empty."""
    data = _vacant(tmp_path, "CREATE TABLE t (a TEXT)")
    head = _sealed(struct.pack(">IIII", 0x377F0682, 3007000, 512, 0) + b"SALTSALT" + bytes(8))
    before = b"SALSSALU"                        # the first salt one lower

    def frame(salt=b"SALTSALT"):
        return struct.pack(">II", 2, 2) + salt + bytes(8) + data[512:1024]

    def why(file, wal):
        return sqlitecarve.why_no_records(file, wal and _sealed(wal))
    for wal in (None, b"", bytes(4000), head, head + frame(), head + frame() + bytes(2000), head + frame(before),
                head + frame() + frame(before)):
        assert why(data, wal)[0] == "empty", wal and len(wal)
    assert "emptied" not in why(data, None)[1]
    cell = bytearray(frame())
    cell[24:24 + 512] = data[512:1024][:3] + b"\0\1" + data[517:1024]      # an earlier copy with a cell, then none
    what, said = why(data, head + bytes(cell) + frame())
    assert what == "not read" and "1 page(s) had an earlier copy with cells in it" in said
    cell[8:16] = before
    what, said = why(data, head + frame() + bytes(cell))                    # and one left from before a restart
    assert what == "not read" and "1 frame(s) of its -wal, left from before or never committed, hold bytes" in said
    # a frame left is harmless only where it is shown to be: zeros, or a leaf SQLite made with nothing in it
    leaf = data[512:1024]

    def left(page, number=2, salt=before):
        return head + frame() + struct.pack(">II", number, 2) + salt + bytes(8) + page
    for page in (bytes(512), leaf, leaf[:5] + struct.pack(">H", 480) + leaf[7:]):
        assert why(data, left(page))[0] == "empty"
    broken = bytearray(_sealed(left(bytes([5]) + leaf[1:], salt=b"SALTSALT")))
    broken[-512 - 1] ^= 1                                                    # of this run, its checksum not holding
    assert sqlitecarve.why_no_records(data, bytes(broken))[0] == "not read"
    for number, page in ((2, bytes([5]) + leaf[1:]), (2, bytes([2]) + leaf[1:]), (2, b"\0\0\0\7" + b"text of a long value" * 24 + bytes(28)),
                         (2, leaf[:-9] + b"left here"), (2, leaf[:1] + b"\1" + leaf[2:]), (2, leaf[:5] + b"\0\x20" + leaf[7:]),
                         (1, data[:512]), (9, bytes([5]) + leaf[1:])):
        assert len(page) == 512
        what, said = why(data, left(page, number))
        assert what == "not read" and "1 frame(s) of its -wal, left from before or never committed" in said, page[:8]
    what, said = why(b"", head + frame(before))
    assert what == "not read" and "1 frame(s) of its -wal are of the database as it was before" in said
    residue = data[:-9] + b"left here"
    assert why(residue, None)[0] == "empty" and "1 free or emptied page(s) hold bytes" in why(residue, None)[1]
    for wal, words in ((b"x" * 600, "does not begin with a -wal's header"),
                       (head[:8] + struct.pack(">I", 500) + head[12:] + frame(), "the page size it gives, 500"),
                       (head + frame() + b"left", "1 frame(s), and not the 4 bytes after them, less than a whole frame"),
                       (head + frame(b"TALTSALX"), "0 frame(s), and not the 536 bytes after them, which do not carry"),
                       (head + frame() + frame(b"TALTSALT"), "1 frame(s), and not the 536 bytes after them, which do not"),
                       # one first salt with two second ones; a run older than the one after it; a page numbered 0
                       (head + frame(before) + frame(b"SALSSALV"), "1 frame(s), and not"),
                       (head + frame(b"SALRSALX") + frame(before), "1 frame(s), and not"),
                       (head + frame(before) + bytes(8) + frame(before)[8:], "1 frame(s), and not")):
        for file in (data, b""):                # with the file gone, too
            what, said = why(file, wal)
            assert what == "not read" and (words in said or not file), said


def test_empty_is_not_said_of_a_database_whose_list_was_edited(tmp_path):
    """The same review: the list of tables is the evidence's to edit. A table without its root page, or left off the list,
    has pages that belong to no table."""
    why = sqlitecarve.why_no_records
    full = _vacant(tmp_path, "CREATE TABLE t (a TEXT)", "INSERT INTO t VALUES ('one')")
    unlisted = bytearray(full)
    unlisted[103:105] = b"\0\0"                             # no record on the list
    assert why(bytes(unlisted), None) == ("not read", "1 page(s) belong to no table")
    at = full.index(b"table" + b"tt") + 7                    # type, name, tbl_name, then rootpage
    assert full[at] == 2
    rootless = bytearray(_vacant(tmp_path, "CREATE TABLE t (a TEXT)"))
    rootless[at] = 0
    assert why(bytes(rootless), None) == (
        "not read", "1 record(s) in the list of its tables name no page where the table begins")
    twice = bytearray(_vacant(tmp_path, "CREATE TABLE t (a TEXT)", "CREATE TABLE u (a TEXT)"))
    twice[twice.index(b"table" + b"uu") + 7] = 2             # two tables on one page
    assert why(bytes(twice), None)[0] == "not read"
    assert why(full[:512] + _vacant(tmp_path, "CREATE TABLE t (a TEXT)")[512:] + b"more", None) == (
        "not read", "4 bytes after its last page read")
    # What SQLite itself leaves is no reason: free pages, said; and the maps of a database that vacuums itself
    many = [f"INSERT INTO t VALUES ('{'x' * 300}{n}')" for n in range(300)]
    what, said = why(_vacant(tmp_path, "CREATE TABLE t (a TEXT)", *many, "DROP TABLE t"), None)
    assert what == "empty" and "free or emptied page(s) hold bytes left there" in said
    held = [f"CREATE TABLE t{n} (a TEXT PRIMARY KEY)" for n in range(120)]
    assert why(_vacant(tmp_path, "PRAGMA auto_vacuum = 1", *held), None)[0] == "empty"


def test_every_tree_taken_up_is_charged(tmp_path, monkeypatch):
    data = _vacant(tmp_path, "PRAGMA page_size = 65536", *(f"CREATE TABLE t{n} (a TEXT)" for n in range(120)))
    assert sqlitecarve.why_no_records(data, None)[0] == "empty"
    monkeypatch.setattr(sqlitecarve, "MAX_TREE_STEPS", 60)
    what, said = sqlitecarve.why_no_records(data, None)
    assert what == "not read" and "more pages than this reader follows" in said


def test_a_tree_of_pages_that_name_each_other_is_bounded(monkeypatch):
    """The same review: pages were pushed without regard to those seen, and passing by one was not charged."""
    size, count = 512, 60

    def interior(number, names):
        page = bytearray(size)
        base = 100 if number == 1 else 0
        page[base:base + 12] = struct.pack(">BHHHBI", 5, 0, len(names), 0, 0, names[0])
        for k, name in enumerate(names):
            struct.pack_into(">H", page, base + 12 + 2 * k, size - 4 * (k + 1))
            struct.pack_into(">I", page, size - 4 * (k + 1), name)
        return page
    pages = [interior(n, [k % count + 1 for k in range(n, n + 50)]) for n in range(1, count + 1)]
    pages[0][:100] = sqlitecarve.HEADER + struct.pack(">H", size) + bytes(82)
    data = b"".join(pages)
    what, said = sqlitecarve.why_no_records(data, None)
    assert what == "not read" and "could not be read whole" in said
    monkeypatch.setattr(sqlitecarve, "MAX_TREE_STEPS", 500)      # each of the 60 names 51: spent after some ten
    what, said = sqlitecarve.why_no_records(data, None)
    assert what == "not read" and "more pages than this reader follows" in said
    one = bytes(interior(1, [2]))                                # an empty table read whole, with the budget just spent
    monkeypatch.setattr(sqlitecarve, "MAX_TREE_STEPS", 1)
    # every child named is charged (without that, 7500 is enough), and none is put off twice (with that, 9500 is not)
    for budget, words in ((7500, "more pages than this reader follows"), (9500, "could not be read whole")):
        monkeypatch.setattr(sqlitecarve, "MAX_TREE_STEPS", budget)
        assert words in sqlitecarve.why_no_records(data, None)[1], budget
    data = sqlitecarve.HEADER + struct.pack(">H", size) + bytes(82) + one[100:]
    assert sqlitecarve.why_no_records(data, None)[0] == "not read"


def test_a_cell_in_use_is_not_carved_for_deleted_rows(tmp_path):
    """A schema record in use was carved: a piece of another table's CREATE TABLE text came back as a deleted row of a
    table with one text column. A damaged cell is still carved."""
    import sqlite3

    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE kept (a TEXT PRIMARY KEY, b TEXT) WITHOUT ROWID")
    con.execute("CREATE TABLE plain (note TEXT)")
    con.execute("INSERT INTO plain VALUES ('three')")
    con.commit()
    con.close()
    _, records = sqlitecarve.read(path.read_bytes(), None, "a.db", [])
    assert [(r.state, r.values) for r in records] == [("live", {"note": "three"})]
    # the check itself: a whole record, one whose length does not add up, one whose header runs past the cell
    whole = bytes((2, 19)) + b"one"
    assert sqlitecarve._whole_record(whole, 0, 5, 5)
    assert not sqlitecarve._whole_record(whole, 0, 6, 5) and not sqlitecarve._whole_record(whole, 0, 5, 1)
    assert not sqlitecarve._whole_record(b"", 0, 5, 5) and not sqlitecarve._whole_record(bytes((0, 19)), 0, 5, 5)


def _leaf(cells: dict, content: int, freeblock: tuple | None = None, size: int = 4096) -> bytes:
    """A table-leaf page: `cells` (offset -> bytes) in its pointer array, a freeblock (offset, bytes) on its chain."""
    page = bytearray(size)
    page[0:8] = struct.pack(">BHHHB", 0x0D, freeblock[0] if freeblock else 0, len(cells), content, 0)
    for n, (at, raw) in enumerate(cells.items()):
        struct.pack_into(">H", page, 8 + 2 * n, at)
        page[at:at + len(raw)] = raw
    if freeblock:
        at, raw = freeblock
        page[at:at + len(raw)] = raw
    return bytes(page)


def test_a_crafted_cell_hides_no_deleted_row(monkeypatch):
    """The commit security review of dca6589b: the bytes that say a cell is in use are the evidence's. A cell laid over
    a freeblock, over another cell or outside the content area is still searched, one passed by that is no plain
    schema record is told of, and the work is bounded by the page's size."""

    notes = sqlitecarve.Table("notes", ["a", "b"], ["text", "text"])
    gone = bytes((3, 13 + 2 * 12, 13 + 2 * 12)) + b"deleted text" + b"second value"       # a two-column record
    cell = bytes((30 + len(gone), 1)) + bytes((2, 12 + 2 * (28 + len(gone)))) + bytes(28) + gone       # inside a blob
    carved = lambda page, told: [r[0] for r in sqlitecarve.page_records(      # noqa: E731
        page, 5, [notes], passed_by=told)]
    row = {"a": "deleted text", "b": "second value"}
    told: list = []
    assert carved(_leaf({3000: cell}, 3000), told) == [] and told == [(5, len(cell), None)]       # in use: said, not given
    told = []
    assert carved(_leaf({3000: cell}, 3500), told) == [row] and not told           # outside the content area
    inner = 3000 + cell.index(gone)
    block = struct.pack(">HH", 0, len(gone) + 8) + bytes(4) + gone                  # a freeblock under the cell
    page = bytearray(_leaf({3000: cell}, 3000))
    struct.pack_into(">H", page, 1, inner - 8)
    page[inner - 8:inner - 8 + len(block)] = block
    told = []
    assert row in carved(bytes(page), told) and not told
    # a schema record is passed by without a word only on sqlite_master's own pages, and only as SQLite writes one
    def schema(kind: bytes, sql: bytes) -> bytes:
        body = kind + b"n" + b"n" + b"\x02" + sql
        size = 13 + 2 * len(sql)
        header = bytes((13 + 2 * len(kind), 15, 15, 1)) + (bytes((size,)) if size < 128 else
                                                          bytes((0x80 | size >> 7, size & 0x7F)))
        record = bytes((len(header) + 1,)) + header + body
        return bytes((len(record), 1)) + record

    def told_of(raw: bytes, own_page: bool) -> int:
        told: list = []
        list(sqlitecarve.page_records(_leaf({3000: raw}, 3000), 1 + 4, [notes], passed_by=told, schema_page=own_page))
        return len(told)
    good = schema(b"table", b"CREATE TABLE n(a)")
    assert told_of(good, True) == 0 and told_of(good, False) == 1
    assert told_of(schema(b"thing", b"CREATE TABLE n(a)"), True) == 1
    assert told_of(schema(b"table", b"deleted text here"), True) == 1
    assert told_of(schema(b"table", b"CREATE TABLE n(a)" + b"\x03%%"), True) == 1
    # headers that fail only at their end, one from each byte: a page's bytes of them are read, not pointers x headers
    page = bytearray(65536)
    page[0:8] = struct.pack(">BHHHB", 0x0D, 0, 20000, 45000, 0)
    for n in range(20000):
        struct.pack_into(">H", page, 8 + 2 * n, 45000 + n)
    page[45000:] = b"\x7f\x08\x08\x08" * ((65536 - 45000) // 4)
    read = [0]
    real = sqlitecarve.varint

    def counting(data, at):
        read[0] += 1
        return real(data, at)
    monkeypatch.setattr(sqlitecarve, "varint", counting)
    checks: list = []
    whole = sqlitecarve._whole_record
    monkeypatch.setattr(sqlitecarve, "_whole_record", lambda *a: checks.append(read[0]) or whole(*a))
    list(sqlitecarve.page_records(bytes(page), 5, [notes], passed_by=[]))
    assert checks and checks[-1] - checks[0] <= len(page) + 200, (len(checks), checks[-1] - checks[0])


def test_a_row_in_use_is_its_own_tables_and_none_is_lost(tmp_path):
    """Found 2026-12-23: rows in use were given to the first table they fitted. With two tables of the same columns the
    rows of `received` came back as rows of `sent`, and rows written before ALTER TABLE ADD COLUMN, or with a type the
    column does not declare, were not given at all. Against SQLite's own answer."""
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA secure_delete = OFF")
    con.execute("CREATE TABLE sent (id INTEGER PRIMARY KEY, who TEXT, body TEXT)")
    con.execute("CREATE TABLE received (id INTEGER PRIMARY KEY AUTOINCREMENT, who TEXT, body TEXT)")
    con.execute("CREATE TABLE grown (id INTEGER PRIMARY KEY, a TEXT)")
    con.execute("CREATE TABLE odd (id INTEGER PRIMARY KEY, n INTEGER, t TEXT)")
    con.executemany("INSERT INTO sent (who, body) VALUES (?, ?)", [(f"s{n}", "out" * 50) for n in range(300)])
    con.executemany("INSERT INTO received (who, body) VALUES (?, ?)", [(f"r{n}", "in" * 70) for n in range(400)])
    con.executemany("INSERT INTO grown (a) VALUES (?)", [(f"old{n}",) for n in range(5)])
    con.execute("ALTER TABLE grown ADD COLUMN b TEXT DEFAULT 'later'")
    con.execute("INSERT INTO grown (a, b) VALUES ('new', 'x')")
    con.executemany("INSERT INTO odd (n, t) VALUES (?, ?)", [("words", b"\x01\xff"), (1, "a\x02b"), (2, "plain")])
    con.commit()
    truth = {t: con.execute(f"SELECT * FROM {t} ORDER BY id").fetchall() for t in ("sent", "received", "odd")}
    con.execute("DELETE FROM received WHERE id = 200")
    con.commit()
    con.close()
    notes: list = []
    _, records = sqlitecarve.read(path.read_bytes(), None, "a.db", notes)

    def rows(table, state="live"):
        return sorted(tuple(r.values.values()) for r in records if r.table == table and r.state == state)
    assert rows("sent") == truth["sent"] and rows("odd") == truth["odd"]
    assert rows("received") == [r for r in truth["received"] if r[0] != 200]
    gone = [r for r in records if r.state == "deleted" and r.values.get("who") == "r199"]
    assert [r.table for r in gone] == ["received"]                  # a deleted row on a table's page: that table first
    grown = [r for r in records if r.table == "grown"]
    assert [r.values["a"] for r in grown] == ["old0", "old1", "old2", "old3", "old4", "new"]
    assert grown[0].values["b"] is None and "written before the column was added" in grown[0].notes[0]
    assert grown[-1].values["b"] == "x" and not grown[-1].notes
    assert rows("sqlite_sequence") == [("received", 400)]            # SQLite's own, as any other table


def test_a_row_on_no_tables_page_says_its_table_is_a_guess(tmp_path):
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA secure_delete = OFF")
    con.execute("CREATE TABLE sent (id INTEGER PRIMARY KEY, who TEXT, body TEXT)")
    con.execute("CREATE TABLE received (id INTEGER PRIMARY KEY, who TEXT, body TEXT)")
    con.executemany("INSERT INTO received (who, body) VALUES (?, ?)", [(f"r{n}", "in" * 70) for n in range(400)])
    con.commit()
    con.execute("DELETE FROM received")
    con.commit()
    con.close()
    _, records = sqlitecarve.read(path.read_bytes(), None, "a.db", [])
    freed = [r for r in records if r.state == "deleted" and any("told by its columns alone" in n for n in r.notes)]
    assert len(freed) > 300 and all("'received'" in r.notes[-1] or "'sent'" in r.notes[-1] for r in freed)


def test_an_earlier_copy_of_a_page_is_not_taken_for_its_present_owners(tmp_path):
    """The commit security review of b63cdeb0: a page a dropped table had, used again by a wider one. Its earlier copy
    in the -wal holds the dropped table's rows, which the present owner's extra columns also let in."""
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode = WAL")
    con.execute("PRAGMA wal_autocheckpoint = 0")
    con.execute("PRAGMA secure_delete = OFF")
    con.execute("CREATE TABLE secrets (id INTEGER PRIMARY KEY, who TEXT)")
    con.execute("CREATE TABLE twin (id INTEGER PRIMARY KEY, who TEXT)")
    con.execute("INSERT INTO secrets (who) VALUES ('the dropped row')")
    con.commit()
    con.execute("DROP TABLE secrets")
    con.commit()
    con.execute("CREATE TABLE wide (id INTEGER PRIMARY KEY, who TEXT, more TEXT)")
    con.execute("INSERT INTO wide (who, more) VALUES ('new', 'x')")
    con.commit()
    data, wal = path.read_bytes(), (tmp_path / "a.db-wal").read_bytes()
    con.close()
    _, records = sqlitecarve.read(data, wal, "a.db", [])
    old, = [r for r in records if r.values.get("who") == "the dropped row"]
    assert old.state == "older copy" and old.table in ("secrets", "twin")
    assert any("told by its columns alone" in n for n in old.notes)
    assert [r.table for r in records if r.values.get("who") == "new"] == ["wide"]


def test_a_crafted_schema_and_short_rows_are_bounded(tmp_path, monkeypatch):
    parsed = []
    real = sqlitecarve.parse_create
    monkeypatch.setattr(sqlitecarve, "parse_create", lambda sql: parsed.append(sql) or real(sql))
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    names = [f"c{n}_" + "x" * 90 for n in range(20)]
    con.execute("CREATE TABLE t (a TEXT)")
    con.executemany("INSERT INTO t VALUES (?)", [(f"v{n}",) for n in range(50)])
    for name in names:
        con.execute(f"ALTER TABLE t ADD COLUMN {name} TEXT")
    con.commit()
    con.close()
    _, records = sqlitecarve.read(path.read_bytes(), None, "a.db", [])
    assert len(records) == 50 and len(parsed) == len(set(parsed)) and parsed      # each text once
    assert "and 15 more" in records[0].notes[0] and len(records[0].notes[0]) < 600
    assert records[0].notes[0] is records[49].notes[0]
    monkeypatch.setattr(sqlitecarve, "MAX_VALUES", 21 * 10)
    notes: list = []
    _, records = sqlitecarve.read(path.read_bytes(), None, "a.db", notes)
    assert len(records) == 10 and any("210 values: the rest are not read" in n for n in notes)
    # one cell named many times over is read once
    cell = bytes((6, 1, 2, 19)) + b"one!"
    page = bytearray(4096)
    page[0:8] = struct.pack(">BHHHB", 0x0D, 0, 500, 3000, 0)
    for n in range(500):
        struct.pack_into(">H", page, 8 + 2 * n, 3000)
    page[3000:3000 + len(cell)] = cell
    table = sqlitecarve.Table("t", ["a"], ["text"])
    assert sum(1 for r in sqlitecarve.page_records(bytes(page), 5, [table]) if r[3]) == 1


def test_google_drives_rows_of_another_type_are_listed_and_said(tmp_path):
    """A BLOB for a file's name in local_entry ended the listing of the whole folder, its log's events with it."""
    from cdexp import gdrive

    path = tmp_path / "snapshot.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE local_entry (inode_number INTEGER, filename TEXT, modified INTEGER, checksum TEXT, size INTEGER)")
    con.execute("INSERT INTO local_entry VALUES (7, ?, 'soon', 5.5, ?)", (b"a\xff.txt", 1e300))
    con.execute("INSERT INTO local_entry VALUES (8, 'b.txt', 1427000000, 'c', 9)")
    con.commit()
    con.close()
    rows = list(gdrive.database_rows("snapshot.db", path.read_bytes(), None, []))
    odd, plain = sorted(rows, key=lambda r: r["ino"])
    assert odd["name"] == odd["path"] == "a\ufffd.txt" and odd["size"] is None and odd["modified"] is None
    assert "filename is not text here (a bytes)" in odd["note"] and "size is not a whole number here" in odd["note"]
    assert plain["name"] == "b.txt" and plain["size"] == 9 and plain["note"] is None


def test_an_earlier_copy_whose_present_owner_has_the_same_columns_is_said_to_be_a_guess(tmp_path):
    """The page of a dropped table, used again by a table of the same columns: the earlier copy's row fits the present
    owner, but may be the dropped table's, or that of any other table with those columns."""
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode = WAL")
    con.execute("PRAGMA wal_autocheckpoint = 0")
    con.execute("PRAGMA secure_delete = OFF")
    con.execute("CREATE TABLE twin (id INTEGER PRIMARY KEY, who TEXT)")
    con.execute("CREATE TABLE before (id INTEGER PRIMARY KEY, who TEXT)")
    con.execute("INSERT INTO before (who) VALUES ('the dropped row')")
    con.commit()
    page = con.execute("SELECT rootpage FROM sqlite_master WHERE name = 'before'").fetchone()[0]
    con.execute("DROP TABLE before")
    con.commit()
    con.execute("CREATE TABLE after (id INTEGER PRIMARY KEY, who TEXT)")
    con.execute("INSERT INTO after (who) VALUES ('new')")
    con.commit()
    assert con.execute("SELECT rootpage FROM sqlite_master WHERE name = 'after'").fetchone()[0] == page   # used again
    data, wal = path.read_bytes(), (tmp_path / "a.db-wal").read_bytes()
    con.close()
    _, records = sqlitecarve.read(data, wal, "a.db", [])
    old, = [r for r in records if r.values.get("who") == "the dropped row"]
    assert old.state == "older copy" and any("told by its columns alone" in n and "'twin'" in n for n in old.notes)
    new, = [r for r in records if r.values.get("who") == "new"]
    assert new.table == "after" and not new.notes                   # the page as it is now: no guess


def test_free_space_cannot_spend_the_schema_budget_of_the_tables_in_use(tmp_path, monkeypatch):
    """The commit security review of 7ee44318: schema texts left in free space used up the parsing budget, and the
    table in use was then not read."""
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA secure_delete = OFF")
    con.execute("CREATE TABLE kept (id INTEGER PRIMARY KEY, who TEXT)")
    con.execute("INSERT INTO kept (who) VALUES ('here')")
    for n in range(40):
        con.execute(f"CREATE TABLE junk{n} (a TEXT, b TEXT, c{n} TEXT)")
    con.commit()
    for n in range(40):
        con.execute(f"DROP TABLE junk{n}")
    con.commit()
    con.close()
    data = path.read_bytes()
    real, spent = sqlitecarve.parse_create, []
    monkeypatch.setattr(sqlitecarve, "parse_create", lambda sql: spent.append(sql) or real(sql))
    monkeypatch.setattr(sqlitecarve, "_create_texts", lambda page, budget: iter([f"CREATE TABLE j{n} (a TEXT)" for n in range(40)]))
    # the first pass finds `kept` first on its page; make the free space's texts spend the budget before it
    order = sqlitecarve.page_records

    def junk_first(page, number, tables, **kw):
        if tables == [sqlitecarve.MASTER] and kw.get("budget") != [0]:
            yield {"type": "table", "name": "j", "sql": "CREATE TABLE j (" + "a" * 900 + " TEXT)"}, None, None, False, 0, []
        yield from order(page, number, tables, **kw)
    monkeypatch.setattr(sqlitecarve, "page_records", junk_first)
    monkeypatch.setattr(sqlitecarve, "MAX_SCHEMA_BYTES", 900)
    notes: list = []
    _, records = sqlitecarve.read(data, None, "a.db", notes)
    assert [r.values["who"] for r in records if r.table == "kept" and r.state == "live"] == ["here"]
    assert not any("though in use" in n for n in notes)
    monkeypatch.setattr(sqlitecarve, "MAX_SCHEMA_BYTES", 60)            # not enough for the table in use itself: named
    notes = []
    _, records = sqlitecarve.read(data, None, "a.db", notes)
    assert not [r for r in records if r.state == "live"]
    assert any("too much schema text: not read, though in use: 'kept'" in n for n in notes)


def test_google_drives_cloud_rows_hold_no_bytes(tmp_path):
    import json

    from cdexp import gdrive

    path = tmp_path / "snapshot.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE cloud_entry (doc_id TEXT, filename TEXT, modified INTEGER, created INTEGER, size INTEGER, "
                "checksum TEXT, shared INTEGER, removed INTEGER, resource_type TEXT, acl_role INTEGER)")
    con.execute("INSERT INTO cloud_entry VALUES (?, 'a', ?, 1, 2, ?, ?, 'yes', 'file', ?)",
                (b"id\xff", 2**62, b"c", b"\x01", b"\x02"))
    con.commit()
    con.close()
    row, = gdrive.database_rows("snapshot.db", path.read_bytes(), None, [])
    json.dumps(row)
    assert row["doc_id"] == "id\ufffd" and row["shared"] is None and row["removed"] is None and row["name"] == "a"
    for said in ("shared is not a whole number here", "removed is not a whole number here", "acl_role is bytes here"):
        assert said in row["note"]
    from cdexp import ops  # noqa: F401 - imports the analyses in their order
    from cdexp.analyses import winapps

    winapps._ns_text(row["modified"])                               # a time out of range ends nothing


def _agrees(path, wal=False, tables=None):
    """The rows in use this reader gives of each table, against SQLite's own answer (of the file as it is now)."""
    data = path.read_bytes()
    log = path.with_name(path.name + "-wal")
    notes: list = []
    _, records = sqlitecarve.read(data, log.read_bytes() if wal else None, "a.db", notes)
    with contextlib.closing(sqlite3.connect(path)) as con:
        return _compared(con, records, notes, tables)


def _shown(values) -> str:
    """A row to compare: SQLite keeps a whole REAL as an integer, and this reader gives what is kept."""
    return repr(tuple(int(v) if isinstance(v, float) and v.is_integer() else v for v in values))


def _compared(con, records, notes, tables):
    for table in tables or [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]:
        cursor = con.execute(f'SELECT * FROM "{table}"')
        names = [d[0] for d in cursor.description]
        truth = Counter(_shown(row) for row in cursor)
        got = Counter()
        for r in records:
            if r.table == table and r.state == "live":
                cut = [n for n in r.notes if "cut at" in n or "on overflow pages" in n]
                got[_shown(r.values[n] for n in names) if not cut else f"cut {r.values[names[0]]!r}"[:40]] += 1
        whole = Counter({k: v for k, v in got.items() if not k.startswith("cut ")})
        assert not whole - truth, (table, list((whole - truth))[:3], notes)
        assert sum(got.values()) == sum(truth.values()), (table, sum(got.values()), sum(truth.values()), notes)
    return records, notes


def test_without_rowid_tables_are_read_as_sqlite_reads_them(tmp_path):
    """Keys of every shape, page sizes, encodings, rows on interior pages, values past their page, and a -wal."""
    rng = random.Random(1225)
    interior = cut = 0
    new_in_log = 0                                          # databases whose encoding is named in the -wal alone
    for case in range(60):
        path = tmp_path / f"{case}.db"
        con = sqlite3.connect(path)
        con.execute(f"PRAGMA page_size = {rng.choice((512, 1024, 4096))}")
        con.execute(f"PRAGMA encoding = '{rng.choice(('UTF-8', 'UTF-16le', 'UTF-16be'))}'")
        wal = case % 3 == 0
        if wal:
            con.execute("PRAGMA journal_mode = WAL")
            con.execute("PRAGMA wal_autocheckpoint = 0")
        columns = [f"c{n}" for n in range(rng.randint(2, 7))]
        kinds = [rng.choice(("TEXT", "INTEGER", "BLOB", "REAL", "")) for _ in columns]
        key = rng.sample(columns, rng.randint(1, len(columns)))
        spelt = [rng.choice((k, k.upper(), f'"{k}"', f"[{k}]")) + rng.choice(("", " DESC", " ASC", " COLLATE BINARY"))
                 for k in key]
        if len(key) == 1 and rng.random() < 0.5:
            body = ", ".join(f"{c} {k}" + (" NOT NULL PRIMARY KEY" if c == key[0] else "") for c, k in zip(columns, kinds))
        else:
            body = ", ".join(f"{c} {k}" for c, k in zip(columns, kinds)) + rng.choice((", ", ", CONSTRAINT pk ")) \
                + f"PRIMARY KEY ({', '.join(spelt)})"
        con.execute(f"CREATE TABLE t ({body}) WITHOUT ROWID")
        con.execute("CREATE INDEX i ON t (c1)")             # its pages have the same types, and are no rows
        con.execute("CREATE TABLE plain (id INTEGER PRIMARY KEY, x TEXT)")

        def value(rng=rng):
            return rng.choice((rng.randint(-2**40, 2**40), rng.random(), "w" * rng.choice((3, 30, 900)) + str(rng.random()),
                               rng.randbytes(9), rng.choice((None, 0, 1))))
        for n in range(rng.choice((3, 60, 400))):
            row = [value() if c not in key else f"{n}-{rng.random()}" if c == key[0] else n for c in columns]
            con.execute(f"INSERT INTO t VALUES ({', '.join('?' * len(row))})", row)
            con.execute("INSERT INTO plain (x) VALUES (?)", (str(n),))
        con.commit()
        con.execute(f"DELETE FROM t WHERE {columns[0]} LIKE '%7'")
        con.execute("ALTER TABLE t ADD COLUMN later TEXT")
        con.commit()
        keep = path.with_name("copy.db")
        keep.write_bytes(path.read_bytes())
        if wal:
            keep.with_name("copy.db-wal").write_bytes(path.with_name(path.name + "-wal").read_bytes())
        con.close()
        before = keep.read_bytes()
        new_in_log += wal and before[56:60] == bytes(4)
        records, notes = _agrees(keep, wal, ["t", "plain"])
        assert not any("could not be read" in n for n in notes)
        rows = [r for r in records if r.table == "t" and r.state == "live"]
        assert all(list(r.values) == columns + ["later"] for r in rows)         # in the order declared
        assert all(r.rowid is None for r in rows)
        cut += sum(1 for r in rows if any("cut at" in n for n in r.notes))
        interior += len(rows) == 0 or len({r.where for r in rows}) > 3
        for old in keep.parent.glob("copy.db*"):
            old.unlink()
    assert interior > 10 and cut > 10 and new_in_log > 3                       # the cases meant were met


def test_an_earlier_copy_of_a_without_rowid_page_is_read_as_a_guess(tmp_path):
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode = WAL")
    con.execute("PRAGMA wal_autocheckpoint = 0")
    con.execute("CREATE TABLE t (b INTEGER, a TEXT PRIMARY KEY) WITHOUT ROWID")
    con.execute("INSERT INTO t VALUES (1, 'gone')")
    con.commit()
    con.execute("DELETE FROM t")
    con.execute("INSERT INTO t VALUES (2, 'here')")
    con.commit()
    data, wal = path.read_bytes(), (tmp_path / "a.db-wal").read_bytes()
    con.close()
    notes: list = []
    _, records = sqlitecarve.read(data, wal, "a.db", notes)
    assert [(r.state, r.values) for r in records] == [("older copy", {"b": 1, "a": "gone"}), ("live", {"b": 2, "a": "here"})]
    assert "may be another's" in records[0].notes[0] and not records[1].notes
    assert any("a deleted row of a WITHOUT ROWID table may be missed" in n and "'t'" in n for n in notes)


def test_a_without_rowid_cell_that_cannot_be_read_is_counted(tmp_path):
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE t (a TEXT PRIMARY KEY, b TEXT) WITHOUT ROWID")
    con.executemany("INSERT INTO t VALUES (?, 'x')", [("one",), ("two",)])
    con.commit()
    page, size = con.execute("SELECT rootpage FROM sqlite_master").fetchone()[0], con.execute("PRAGMA page_size").fetchone()[0]
    con.close()
    data = bytearray(path.read_bytes())
    base = (page - 1) * size
    cell = struct.unpack_from(">H", data, base + 8)[0]
    data[base + cell + 1] = 0x7F                            # a header longer than its table's could be
    notes: list = []
    _, records = sqlitecarve.read(bytes(data), None, "a.db", notes)
    assert [r.values["a"] for r in records] == ["two"]
    assert any("1 row(s) in use of WITHOUT ROWID tables could not be read" in n for n in notes)


def test_every_way_to_declare_a_table_is_read_as_sqlite_reads_it(tmp_path):
    """Found 2026-12-23: a column SQLite works out (VIRTUAL) is not in the row, and the columns after it got each
    other's values; `INTEGER PRIMARY KEY DESC` is not the rowid; a key with NOT NULL before it, a constraint's name or
    another case is, and its value was null."""
    body = "a TEXT, b TEXT"
    for n, declared in enumerate((
            "id INTEGER PRIMARY KEY, a TEXT, up TEXT GENERATED ALWAYS AS (upper(a)) VIRTUAL, b TEXT",
            "id INTEGER PRIMARY KEY, a TEXT, up TEXT AS (upper(a)), b TEXT",
            "id INTEGER PRIMARY KEY, a TEXT, up TEXT AS (upper(a)) STORED, b TEXT",
            "id INTEGER PRIMARY KEY, a TEXT DEFAULT ' AS (x) ', b TEXT DEFAULT 'PRIMARY KEY'",
            f"id INTEGER PRIMARY KEY DESC, {body}", f"id INTEGER NOT NULL PRIMARY KEY, {body}",
            f"id INTEGER, {body}, CONSTRAINT pk PRIMARY KEY (id)", f"id INTEGER, {body}, PRIMARY KEY (ID)",
            f'"id" INTEGER, {body}, CONSTRAINT "the key" PRIMARY KEY ([id] DESC)', f"id INT PRIMARY KEY, {body}",
            f"id INTEGER, {body}, PRIMARY KEY (id, a)", f"id INTEGER(8) PRIMARY KEY, {body}")):
        path = tmp_path / f"{n}.db"
        con = sqlite3.connect(path)
        con.execute(f"CREATE TABLE t ({declared})")
        con.executemany("INSERT INTO t (id, a, b) VALUES (?, ?, ?)", [(5, "x", "y"), (9, "p", "q")])
        con.commit()
        con.close()
        _, records = sqlitecarve.read(path.read_bytes(), None, "a.db", [])
        got = [(r.values["id"], r.values["a"], r.values["b"]) for r in records if r.state == "live"]
        assert sorted(got) == [(5, "x", "y"), (9, "p", "q")], declared
        assert ("up" in records[0].values) == ("STORED" in declared) and not records[0].notes, declared


def test_a_table_whose_statement_goes_on_past_its_page_is_read(tmp_path):
    for rowid in ("", " WITHOUT ROWID"):
        path = tmp_path / f"long{len(rowid)}.db"
        con = sqlite3.connect(path)
        con.execute("PRAGMA page_size = 512")
        columns = ", ".join(f"a_long_column_name_{n} TEXT" for n in range(60))
        con.execute(f"CREATE TABLE t (id TEXT PRIMARY KEY, {columns}){rowid}")
        con.execute("INSERT INTO t (id, a_long_column_name_59) VALUES ('one', 'last')")
        con.commit()
        con.close()
        notes: list = []
        _, records = sqlitecarve.read(path.read_bytes(), None, "a.db", notes)
        row, = [r for r in records if r.table == "t" and r.state == "live"]
        assert row.values["id"] == "one" and row.values["a_long_column_name_59"] == "last" and len(row.values) == 61
        assert not any("not read" in n for n in notes), notes


def test_a_new_without_rowid_table_does_not_hide_an_earlier_table_of_its_name(tmp_path):
    """The commit security review of f371a424: the earlier table's schema was dropped, and its deleted rows with it."""
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA secure_delete = OFF")
    con.execute("CREATE TABLE filler (x TEXT)")
    con.execute("CREATE TABLE secrets (id INTEGER PRIMARY KEY, who TEXT, body TEXT)")
    con.executemany("INSERT INTO secrets (who, body) VALUES (?, ?)", [(f"who {n}", "words " * 30) for n in range(200)])
    con.commit()
    con.execute("DROP TABLE secrets")
    con.execute("CREATE TABLE secrets (k TEXT PRIMARY KEY) WITHOUT ROWID")
    con.execute("INSERT INTO secrets VALUES ('new')")
    con.commit()
    con.close()
    data = path.read_bytes()
    if b"CREATE TABLE secrets (id" not in data:             # some builds write over the old schema record: put it in the
        text = b"CREATE TABLE secrets (id INTEGER PRIMARY KEY, who TEXT, body TEXT)"        # free space of page 1
        data = data[:1000] + text + data[1000 + len(text):]
    _, records = sqlitecarve.read(data, None, "a.db", [])
    gone = [r for r in records if r.table == "secrets" and r.state == "deleted" and str(r.values.get("who")).startswith("who")]
    assert len(gone) > 100 and all("of an earlier table of this name" in "; ".join(r.notes) for r in gone)
    new, = [r for r in records if r.values.get("k") == "new"]
    assert new.state == "live" and not new.notes


def test_a_wal_does_not_change_the_databases_encoding(tmp_path):
    """The commit security review of f371a424: a -wal whose page 1 names another encoding made every text unreadable."""
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE t (a TEXT)")
    con.execute("INSERT INTO t VALUES ('words')")
    con.commit()
    con.execute("PRAGMA journal_mode = WAL")
    con.execute("PRAGMA wal_autocheckpoint = 0")
    con.execute("CREATE TABLE u (a TEXT)")
    con.commit()
    data, wal = path.read_bytes(), bytearray((tmp_path / "a.db-wal").read_bytes())
    con.close()
    at = wal.find(sqlitecarve.HEADER)
    wal[at + 56:at + 60] = struct.pack(">I", 2)
    notes: list = []
    _, records = sqlitecarve.read(data, _sealed(bytes(wal)), "a.db", notes)
    assert [r.values for r in records if r.state == "live"] == [{"a": "words"}]
    assert any("names another text encoding (utf-16-le)" in n for n in notes)
    # with its checksum not made again, SQLite takes none of the -wal's frames, and nor is its page 1 asked
    notes = []
    _, records = sqlitecarve.read(data, bytes(wal), "a.db", notes)
    assert [r.values for r in records if r.state == "live"] == [{"a": "words"}]
    assert not any("names another text encoding" in n for n in notes) and any("SQLite does not use" in n for n in notes)


def test_crafted_schema_rows_and_index_cells_are_bounded(monkeypatch):
    # cells laid over each other, each saying it fills the page
    size, count = 4096, 1000
    page = bytearray(b"\x07" * size)
    page[0:8] = struct.pack(">BHHHB", 0x0D, 0, count, 3000, 0)
    for n in range(count):
        at = 2100 + n
        struct.pack_into(">H", page, 8 + 2 * n, at)
    page[2100:3200] = b"\x07" * 1100
    left = [1000]
    tried = []
    real = sqlitecarve._decode
    monkeypatch.setattr(sqlitecarve, "_decode", lambda *a, **kw: tried.append(1) or real(*a, **kw))
    list(sqlitecarve._schema_rows({5: bytes(page)}, 5, [1000], left))
    assert left[0] <= 0 and 0 < len(tried) < 30
    tried.clear()
    page[0] = 0x0A
    page[2100:3200] = b"\x86\x00" * 550                   # payloads of 768 bytes and more
    missed = [0]
    table = sqlitecarve.parse_create("CREATE TABLE t (a TEXT PRIMARY KEY, b TEXT) WITHOUT ROWID", True)
    list(sqlitecarve.index_records(bytes(page), table, True, missed))
    assert len(tried) < 100 and missed[0] == count


def test_google_drives_times_with_a_fraction_are_read(tmp_path):
    """The MCP server, 2026-12-23: a `modified` of 1422636560.5520115 seconds, as the client writes some, was refused as
    no whole number, and the row's time lost."""
    from cdexp import gdrive

    path = tmp_path / "snapshot.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE local_entry (inode_number INTEGER, filename TEXT, modified INTEGER, checksum TEXT, size INTEGER)")
    con.executemany("INSERT INTO local_entry VALUES (?, 'a', ?, 'c', 9)",
                    [(1, 1422636560.5520115), (2, 1422636560), (3, "soon"), (4, b"\x01"), (5, None)])
    con.commit()
    con.close()
    rows = sorted(gdrive.database_rows("snapshot.db", path.read_bytes(), None, []), key=lambda r: r["ino"])
    assert abs(rows[0]["modified"] - 1422636560552011500) < 1000 and rows[0]["note"] is None
    assert rows[1]["modified"] == 1422636560 * 10**9 and rows[1]["note"] is None
    assert [r["modified"] for r in rows[2:]] == [None] * 3 and rows[4]["note"] is None
    assert all("modified is not a time here" in r["note"] for r in rows[2:4])


def test_the_same_row_in_two_tables_of_one_name_is_given_twice(tmp_path):
    """The commit security review of ade15d17: a deleted row of an earlier table merged with the same row in use now."""
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode = WAL")
    con.execute("PRAGMA wal_autocheckpoint = 0")
    con.execute("CREATE TABLE t (a TEXT PRIMARY KEY, b TEXT)")
    con.execute("INSERT INTO t VALUES ('same', 'row')")
    con.commit()
    con.execute("DROP TABLE t")
    con.execute("CREATE TABLE t (a TEXT PRIMARY KEY, b TEXT) WITHOUT ROWID")
    con.execute("INSERT INTO t VALUES ('same', 'row')")
    con.commit()
    data, wal = path.read_bytes(), (tmp_path / "a.db-wal").read_bytes()
    con.close()
    _, records = sqlitecarve.read(data, wal, "a.db", [])
    rows = sorted((r for r in records if r.values == {"a": "same", "b": "row"}), key=lambda r: r.state)
    assert [r.state for r in rows] == ["live", "older copy"] and rows[1].rowid == 1 and rows[0].rowid is None
    assert not rows[0].notes and "of an earlier table of this name" in "; ".join(rows[1].notes)


def test_a_tables_name_changed_by_hand_hides_nothing(tmp_path):
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE secrets (id INTEGER PRIMARY KEY, who TEXT)")
    con.execute("CREATE TABLE listed (a TEXT PRIMARY KEY) WITHOUT ROWID")
    con.execute("INSERT INTO secrets (who) VALUES ('here')")
    con.execute("INSERT INTO listed VALUES ('too')")
    con.commit()
    con.close()
    data = path.read_bytes()
    for old, new in ((b"tablesecretssecrets", b"tablesqlite_secrets"), (b"tablelistedlisted", b"tableothers" + b"listed")):
        assert data.count(old) == 1 and len(old) == len(new)
        data = data.replace(old, new)
    notes: list = []
    _, records = sqlitecarve.read(data, None, "a.db", notes)
    assert sorted(str(r.values) for r in records) == ["{'a': 'too'}", "{'id': 1, 'who': 'here'}"]
    said = next(n for n in notes if "differs from its statement's" in n)
    assert "'sqlite_' is 'secrets'" in said and "'others' is 'listed'" in said


@pytest.mark.parametrize("written, used, stale", [("UTF-16le", "utf-16-le", 1), ("UTF-16le", "utf-16-le", 3),
                                                  ("UTF-16be", "utf-16-be", 2), ("UTF-8", "utf-8", 2)])
def test_a_stale_header_is_not_followed_over_the_schemas_own_encoding(tmp_path, written, used, stale):
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute(f"PRAGMA encoding = '{written}'")
    con.execute("PRAGMA journal_mode = WAL")
    con.execute("PRAGMA wal_autocheckpoint = 0")
    con.execute("CREATE TABLE t (a TEXT)")
    con.execute("INSERT INTO t VALUES ('words')")
    con.commit()
    data, wal = bytearray(path.read_bytes()), (tmp_path / "a.db-wal").read_bytes()
    con.close()
    data[56:60] = struct.pack(">I", stale)                  # another database's page 1, say
    notes: list = []
    _, records = sqlitecarve.read(bytes(data), wal, "a.db", notes)
    assert [r.values for r in records if r.state == "live"] == [{"a": "words"}]
    assert any(f"read as {used}, in which its schema reads (1 record(s))" in n for n in notes)


def test_a_statement_that_calls_itself_sqlites_own_hides_nothing(tmp_path):
    """The commit security review of 2e97980d: the statement's name, too, is the evidence's to forge."""
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE secrets_of_x (id INTEGER PRIMARY KEY AUTOINCREMENT, who TEXT)")
    con.execute("INSERT INTO secrets_of_x (who) VALUES ('here')")
    con.commit()
    con.close()
    data = path.read_bytes()
    both = data.replace(b"secrets_of_x", b"sqlite_other")                               # both names, none of SQLite's
    statement = data.replace(b"CREATE TABLE secrets_of_x (", b"CREATE TABLE sqlite_stat1 (")    # the statement alone
    for forged, called in ((both, "sqlite_other"), (statement, "secrets_of_x")):
        notes: list = []
        _, records = sqlitecarve.read(forged, None, "a.db", notes)
        assert [(r.table, r.values) for r in records if r.state == "live" and r.table != "sqlite_sequence"] == [
            (called, {"id": 1, "who": "here"})]
    assert any("'secrets_of_x' is 'sqlite_stat1' in its CREATE TABLE" in n for n in notes)


def test_no_name_keeps_a_tables_rows_out(tmp_path):
    """The commit security review of 245a6e8b: SQLite's own tables were passed by, by name, so a table given such a name
    in both places, and one dropped after it, were too."""
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA secure_delete = OFF")
    con.execute("CREATE TABLE secretsinuse (id INTEGER PRIMARY KEY, who TEXT, body TEXT)")
    con.execute("CREATE TABLE wasthe_other (id INTEGER PRIMARY KEY, who TEXT, body TEXT, more TEXT)")
    con.executemany("INSERT INTO secretsinuse (who, body) VALUES (?, 'in use')", [(f"u{n}",) for n in range(5)])
    con.executemany("INSERT INTO wasthe_other (who, body, more) VALUES (?, ?, 'x')", [(f"g{n}", "words " * 30) for n in range(200)])
    con.commit()
    con.close()
    data = path.read_bytes().replace(b"secretsinuse", b"sqlite_stat1").replace(b"wasthe_other", b"sqlite_other")
    path.write_bytes(data)
    _, records = sqlitecarve.read(data, None, "a.db", [])
    assert Counter((r.table, r.state) for r in records) == {("sqlite_stat1", "live"): 5, ("sqlite_other", "live"): 200}
    # and with the second one's pages reached by no table: its schema record's root page is set to none
    record = data.find(b"tablesqlite_othersqlite_other")
    root = record + len(b"tablesqlite_othersqlite_other")
    dropped = data[:root] + b"\x7f" + data[root + 1:]
    _, records = sqlitecarve.read(dropped, None, "a.db", [])
    assert sum(1 for r in records if r.table == "sqlite_other" and r.state == "deleted") == 200


def test_pages_no_schema_reaches_do_not_choose_the_encoding(tmp_path):
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA encoding = 'UTF-16le'")
    con.execute("CREATE TABLE t (a TEXT)")
    con.execute("INSERT INTO t VALUES ('words')")
    con.commit()
    con.close()
    other = tmp_path / "b.db"
    con = sqlite3.connect(other)
    for n in range(20):
        con.execute(f"CREATE TABLE junk{n} (a TEXT)")
    con.commit()
    con.close()
    junk = other.read_bytes()[:4096]
    head = 8 + 2 * 20                                       # a leaf full of UTF-8 schema records, reached by nothing:
    page = junk[100:100 + head] + junk[head:]               # its header first, its cells where they were
    assert len(list(sqlitecarve._schema_rows({9: page}, 9, [1000], [1 << 20]))) == 20
    data = path.read_bytes() + page
    assert sqlitecarve._schema_fits(data, sqlitecarve.WalParts(), "utf-16-le") == 1
    assert sqlitecarve._schema_fits(data, sqlitecarve.WalParts(), "utf-8") == 0


def test_tables_not_looked_for_in_free_space_are_named(tmp_path):
    """The commit security review of d111d0c9: name and columns are the evidence's too, so what they leave out is said."""
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, a TEXT)")
    con.commit()
    con.close()
    data = path.read_bytes()
    said = "deleted rows of sqlite_sequence, by name and columns SQLite's own, are looked for on pages in use"
    root = data.find(b"tablesqlite_sequencesqlite_sequence") + len(b"tablesqlite_sequencesqlite_sequence")
    dropped = data[:103] + bytes(2) + data[105:]            # no schema record in use: its text is left in free space
    lower = dropped.replace(b"CREATE TABLE sqlite_sequence", b"create table sqlite_sequence")
    text_alone = dropped.replace(b"tablesqlite_sequencesqlite_sequence", b"\xff" * 35)        # its record is no record
    assert lower != dropped != text_alone
    # in use; reached by no table; dropped; dropped, as only its record tells; dropped, as only its text tells
    for held in (data, data[:root] + b"\x7f" + data[root + 1:], dropped, lower, text_alone):
        notes: list = []
        sqlitecarve.read(held, None, "a.db", notes)
        assert sum(said in n for n in notes) == 1, notes


@pytest.mark.parametrize("alias", [True, False])
def test_a_deleted_row_from_before_a_column_was_added_is_found(tmp_path, alias):
    """A deleted row was looked for with all its table's columns, so those written before ALTER TABLE ADD COLUMN, which
    SQLite does not rewrite, were lost: on their table's page, and on a page no table has any more."""
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA secure_delete = OFF")
    key = "INTEGER PRIMARY KEY" if alias else "INTEGER"
    con.execute(f"CREATE TABLE seen (id {key}, who TEXT, body TEXT)")
    con.execute(f"CREATE TABLE gone (id {key}, who TEXT, body TEXT)")
    con.execute("CREATE TABLE numbers (a INTEGER, b INTEGER)")
    rows = [(n, f"who {n}", f"the message {n} " * 4) for n in range(1, 301)]
    con.executemany("INSERT INTO seen VALUES (?, ?, ?)", rows[:20])
    con.executemany("INSERT INTO gone VALUES (?, ?, ?)", rows[20:])
    for table in ("seen", "gone"):
        con.execute(f"ALTER TABLE {table} ADD COLUMN later TEXT DEFAULT 'since'")
        con.execute(f"ALTER TABLE {table} ADD COLUMN more INTEGER")
    con.commit()
    con.execute("DELETE FROM seen WHERE id IN (3, 9, 14)")
    con.execute("DELETE FROM gone")
    con.commit()
    con.close()
    _, records = sqlitecarve.read(path.read_bytes(), None, "a.db", [])
    found = {r.values["who"]: r for r in records if r.state == "deleted"}
    # where the first column is no rowid alias, SQLite's freeblock header is over its type: such a row is not read
    mine = [found[f"who {n}"] for n in (3, 9, 14)] if alias else []
    assert all(r.table == "seen" and r.values["body"].startswith("the message") for r in mine)
    assert all("later, more not in the row" in "; ".join(r.notes) and r.values["later"] is None for r in mine)
    assert len(mine) == (3 if alias else 0)
    freed = [r for r in records if r.state == "deleted" and int(r.values["who"].split()[1]) > 20]
    assert len(freed) > 200 and all(r.values["body"].startswith("the message") for r in freed)
    assert all("its table is a guess" in "; ".join(r.notes) for r in freed if r.where != freed[0].where)
    live = [r for r in records if r.table == "seen" and r.state == "live"]
    assert len(live) == 17


def test_a_schema_record_is_no_row_from_before_a_column_was_added(tmp_path):
    """Seen on real Chrome databases while this was written: sqlite_autoindex records came back as rows of autofill."""
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA secure_delete = OFF")
    con.execute("CREATE TABLE autofill (name TEXT, value TEXT, value_lower TEXT, created INTEGER, used TEXT, count INTEGER)")
    for n in range(60):
        con.execute(f"CREATE TABLE other{n} (a TEXT UNIQUE, b TEXT)")
    con.commit()
    con.execute("INSERT INTO other1 VALUES ('x', 'y')")
    for n in range(20, 60):
        con.execute(f"DROP TABLE other{n}")                 # schema records in free space, and on pages set free
    con.commit()
    con.close()
    _, records = sqlitecarve.read(path.read_bytes(), None, "a.db", [])
    assert [r.values for r in records if r.table == "autofill"] == []


def test_deleted_rows_of_a_grown_table_are_found_and_few_are_wrong(tmp_path):
    rng = random.Random(5)
    deleted = found = wrong = 0
    for case in range(25):
        path = tmp_path / f"{case}.db"
        con = sqlite3.connect(path)
        con.execute("PRAGMA secure_delete = OFF")
        con.execute(f"PRAGMA page_size = {rng.choice((1024, 4096))}")
        con.execute("CREATE TABLE a (id INTEGER PRIMARY KEY, who TEXT, n INTEGER, body TEXT)")
        con.execute("CREATE TABLE z (id INTEGER PRIMARY KEY, t TEXT, u TEXT)")
        written = set()
        for most, column in ((300, "x TEXT"), (50, "y INTEGER"), (20, None)):
            for _ in range(rng.randint(5, most)):
                row = (f"who{rng.random()}", rng.randint(0, 10**6), "b" * rng.randint(3, 90))
                con.execute("INSERT INTO a (who, n, body) VALUES (?, ?, ?)", row)
                written.add(row)
            if column:
                con.execute(f"ALTER TABLE a ADD COLUMN {column}")
        con.commit()
        deleted += con.execute(f"DELETE FROM a WHERE id % {rng.choice((1, 2, 5))} = 0").rowcount
        con.commit()
        con.close()
        _, records = sqlitecarve.read(path.read_bytes(), None, "a.db", [])
        gone = [r for r in records if r.state == "deleted"]
        assert not [r for r in gone if r.table == "z"]              # nothing was ever written to it
        right = {row for r in gone if (row := (r.values["who"], r.values["n"], r.values["body"])) in written}
        found += len(right)
        wrong += sum(1 for r in gone if (r.values["who"], r.values["n"], r.values["body"]) not in written)
    assert deleted > 1500 and found > 0.95 * deleted and wrong < 0.01 * deleted, (deleted, found, wrong)


def test_a_cell_pointer_at_a_pages_end_ends_nothing():
    """The commit security review of f8629521: a cell whose lengths end at the page's end was read past it."""
    table = sqlitecarve.Table("t", ["a", "b"], ["text", "text"])
    whole = bytes((6, 1, 2, 19)) + b"one!"
    for back in (1, 2, 3):
        page = _leaf({3000: bytes((10, 1, 3, 19, 21)) + b"onefour", 4096 - back: bytes(back)}, 3000)
        assert [r[0] for r in sqlitecarve.page_records(page, 5, [table]) if r[3]] == [{"a": "one", "b": "four"}]
    assert sqlitecarve._serial_count(whole, len(whole), 5) is None


def test_the_searches_for_deleted_rows_do_not_starve_each_other(tmp_path, monkeypatch):
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA secure_delete = OFF")
    con.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, who TEXT, body TEXT)")
    con.executemany("INSERT INTO t (who, body) VALUES (?, ?)", [(f"who {n}", "words " * 9) for n in range(300)])
    con.execute("ALTER TABLE t ADD COLUMN later TEXT")
    con.executemany("INSERT INTO t (who, body, later) VALUES (?, ?, 'x')", [(f"new {n}", "words " * 9) for n in range(300)])
    con.commit()
    con.execute("DELETE FROM t")
    con.commit()
    con.close()

    def count(notes):
        _, records = sqlitecarve.read(path.read_bytes(), None, "a.db", notes)
        kinds = Counter(r.values["who"][:3] for r in records if r.values.get("who") and r.state == "deleted")
        return kinds["who"], kinds["new"]
    who, new = count([])
    assert who > 200 and new > 200
    monkeypatch.setattr(sqlitecarve, "MAX_OLDER_DECODES", 5)
    notes: list = []
    fewer, same = count(notes)
    assert fewer < who and same == new and any("after 5 tries, rows with fewer values" in n for n in notes)
    monkeypatch.undo()
    # tables the types rule out cost nothing
    numbers = [sqlitecarve.Table(f"n{n}", ["a", "b", "c"], ["integer", "text", "integer"]) for n in range(50)]
    left = [3]
    row = bytes((3, 19, 21)) + b"onefour"
    held = sqlitecarve.Table("t", ["a", "b", "c"], ["text", "text", "text"])
    assert sqlitecarve._older_row(row, 0, 2, [*numbers, held], len(row), held, left)[0] is held and left == [2]


def test_a_freed_older_row_counts_against_its_own_budget():
    """A deleted cell, whole, on its table's page, a value short: found, at the cost of one decode of its own."""
    own = sqlitecarve.Table("t", ["a", "b", "c"], ["text", "text", "text"])
    page = _leaf({}, 4096)
    page = page[:3000] + bytes((10, 7, 3, 19, 21)) + b"onefour" + page[3012:]
    older, tries = [5], [100_000]
    rows = list(sqlitecarve.page_records(page, 5, [own], tries=tries, owner=("t", own), older=older))
    assert [(r[0], r[2], r[3]) for r in rows] == [({"a": "one", "b": "four", "c": None}, 7, False)]
    assert older == [4]


def _without_rowid(tmp_path, body, rows, *then, name="a.db"):
    """(records, notes) of a database with one WITHOUT ROWID table `t`, an indexed table beside it, and what was done."""
    path = tmp_path / name
    con = sqlite3.connect(path)
    con.execute("PRAGMA page_size = 4096")
    con.execute("PRAGMA secure_delete = OFF")
    con.execute(f"CREATE TABLE t ({body}) WITHOUT ROWID")
    con.execute("CREATE TABLE other (x TEXT, y INTEGER)")
    con.execute("CREATE INDEX by_x ON other (x)")
    con.execute("INSERT INTO other VALUES ('indexed text', 77)")
    con.executemany(f"INSERT INTO t VALUES ({','.join('?' * len(rows[0]))})", rows)
    con.commit()
    for statement in then:
        con.execute(statement)
    con.commit()
    con.close()
    notes: list = []
    _, records = sqlitecarve.read(path.read_bytes(), None, name, notes)
    return [r for r in records if r.table == "t"], notes


def test_deleted_rows_of_a_without_rowid_table(tmp_path):
    """SQLite writes four bytes over a freed cell: in such a table the lengths and the types of the first two values.
    A row is read by the size its freed space has, and what that leaves open is said, not guessed."""
    rows = [(f"key {k}", 1700000000 + k, f"text of {k}") for k in range(1, 7)]
    found, _ = _without_rowid(tmp_path, "k TEXT PRIMARY KEY, n INTEGER, v TEXT", rows, "DELETE FROM t WHERE k = 'key 3'")
    gone = [r for r in found if r.state == "deleted"]
    assert len(gone) == 1 and gone[0].values["v"] == "text of 3" and gone[0].rowid is None, found
    assert "wrote over the types" in gone[0].notes[0]
    assert "k 'key 3', n 1700000003" in "; ".join(gone[0].notes) or gone[0].values == {"k": "key 3", "n": 1700000003, "v": "text of 3"}
    # two texts: only what they are together is known
    found, _ = _without_rowid(tmp_path, "a TEXT PRIMARY KEY, b TEXT, c INTEGER", [(f"left{k}", f"right{k}", 500 + k) for k in range(6)],
                              "DELETE FROM t WHERE a = 'left3'", name="b.db")
    gone = [r for r in found if r.state == "deleted"]
    assert [r.values for r in gone] == [{"a": None, "b": None, "c": 503}]
    assert "a and then b are together 'left3right3'" in gone[0].notes[1]
    # a type of two bytes, its first half lost: the other half tells the length, so nothing is open
    long = [(f"{k}" + "x" * 90, "y" * 80 + f"{k}") for k in range(6)]
    found, _ = _without_rowid(tmp_path, "a TEXT PRIMARY KEY, b TEXT", long, f"DELETE FROM t WHERE a = '{long[3][0]}'", name="c.db")
    assert [tuple(r.values.values()) for r in found if r.state == "deleted"] == [long[3]]
    # a key of one byte and a text of 64 or more: a whole type and half of the next are lost
    mixed = [(k, "z" * 70 + str(k)) for k in range(40, 46)]
    found, _ = _without_rowid(tmp_path, "a INTEGER PRIMARY KEY, b TEXT", mixed, "DELETE FROM t WHERE a = 43", name="d.db")
    assert [tuple(r.values.values()) for r in found if r.state == "deleted"] == [mixed[3]]


def test_rows_of_a_dropped_or_emptied_without_rowid_table(tmp_path):
    """Its pages are free now: the rows are whole, told by their columns alone. The pages of an index in use, whose
    entries look the same, are not searched."""
    rows = [(f"key {k}", k) for k in range(1, 400)]
    body = "k TEXT PRIMARY KEY, n INTEGER"
    found, notes = _without_rowid(tmp_path, body, rows, "DROP TABLE t")
    assert {tuple(r.values.values()) for r in found} == set(rows) and {r.state for r in found} == {"deleted"}
    assert all("may be an entry of an index" in "; ".join(r.notes) for r in found)
    assert any("WITHOUT ROWID tables dropped since" in n and "'t'" in n for n in notes)
    found, _ = _without_rowid(tmp_path, body, rows, "DELETE FROM t", name="b.db")
    assert {tuple(r.values.values()) for r in found} >= set(rows[1:]) and ("indexed text", 1) not in \
        {tuple(r.values.values()) for r in found}


def test_a_cut_copy_of_a_row_in_use_is_not_a_deleted_one(tmp_path):
    """A page split leaves copies of the rows it moved, partly written over: they were given as deleted rows."""
    rows = [(f"key {k:03}", "word " * 12 + str(k)) for k in range(60)]
    found, _ = _without_rowid(tmp_path, "k TEXT PRIMARY KEY, v TEXT", rows[::2] + rows[1::2])
    assert sorted(tuple(r.values.values()) for r in found if r.state == "live") == sorted(rows)
    assert [r for r in found if r.state != "live"] == []


def test_a_row_inside_a_long_value_is_not_said_to_be_on_a_free_page(tmp_path):
    """The commit security review of 22147afd: bytes a person can put in a message (a blob on overflow pages) that look
    like a row were given as a deleted row "on a page nothing uses now"."""
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA page_size = 4096")
    con.execute("PRAGMA secure_delete = OFF")
    con.execute("CREATE TABLE t (k TEXT PRIMARY KEY, n INTEGER) WITHOUT ROWID")
    con.execute("CREATE TABLE gone (k TEXT PRIMARY KEY, n INTEGER, z TEXT) WITHOUT ROWID")
    con.execute("INSERT INTO gone VALUES ('real', 5, 'z')")
    con.execute("CREATE TABLE messages (body BLOB)")
    forged = bytes([3 + 6 + 1, 3, 13 + 2 * 6, 1]) + b"forged" + bytes([7])
    con.execute("INSERT INTO messages VALUES (?)", (b"\xff" * 9000 + forged + b"\xff" * 9000,))
    con.execute("DROP TABLE gone")
    con.commit()
    con.close()
    notes: list = []
    _, records = sqlitecarve.read(path.read_bytes(), None, "a.db", notes)
    by = {r.values.get("k"): "; ".join(r.notes) for r in records if r.table in ("t", "gone")}
    assert "perhaps part of a long value in use" in by["forged"] and "SQLite has as free" not in by["forged"], (by, notes)
    assert "on a page SQLite has as free" in by["real"]
    # deleted, the long value's pages are free ones too: no less doubt
    con = sqlite3.connect(path)
    con.execute("PRAGMA secure_delete = OFF")
    con.execute("DELETE FROM messages")
    con.commit()
    con.close()
    _, records = sqlitecarve.read(path.read_bytes(), None, "a.db", [])
    said = ["; ".join(r.notes) for r in records if r.values.get("k") == "forged"]
    assert len(said) == 1 and "as free, perhaps part of a long value deleted since" in said[0]


def test_a_partly_overwritten_row_is_a_copy_only_when_all_that_is_left_agrees():
    """The commit security review of 22147afd: a row was left out, with no word, when its first whole columns were as in
    a row in use, so an edited one's earlier text was hidden."""
    table = sqlitecarve.parse_create("CREATE TABLE t (chat TEXT, id INTEGER, body TEXT, PRIMARY KEY (chat, id)) WITHOUT ROWID", True)
    assert table.key == 2
    now = {"chat": "c", "id": 1, "body": "nothing happened"}
    def same(whole, types=(15, 9, 13 + 2 * 16), **values):
        return sqlitecarve._same_as_known(dict(now, **values), whole, list(types), table, now,
                                          [sqlitecarve._types_of(now[c]) for c in table.columns])
    assert same(["chat", "id"], body="nothing ha") and same(["chat", "id"], body="nothing\ufffd") and same(["chat"], id=None, body=None)
    assert not same(["chat", "id"], body="meet me at") and not same(["chat", "id"], id=2, body="nothing ha")
    # of the next review: a value nothing is left of still has its type here, and a text's tells its length
    assert not same(["chat", "id"], types=(15, 9, 13 + 2 * 17), body="nothing ha")
    assert not same(["chat"], types=(15, 8, 13 + 2 * 16), id=0, body=None)
    for value, serial in ((None, 0), (0, 8), (1, 9), (1, 1), (127, 1), (128, 2), (-129, 2), (1 << 40, 5), (1 << 50, 6), (1.5, 7),
                          (b"ab", 16), ("ab", 17), ("\u00e9", 17)):
        assert serial in sqlitecarve._types_of(value) and serial + 18 not in sqlitecarve._types_of(value), (value, serial)


def test_a_long_list_of_free_pages_does_not_stop_the_search():
    """The commit security review of a9d66cf7: the list shared its budget with the walk of the indexes in use."""
    first, trunk = bytearray(4096), bytearray(4096)
    struct.pack_into(">I", first, 32, 2)
    struct.pack_into(">II", trunk, 0, 2, 1022)                  # names itself as the next, and pages there are not
    struct.pack_into(">1022I", trunk, 8, *range(3, 1025))
    steps = [5000]
    assert sqlitecarve._free_pages({1: bytes(first), 2: bytes(trunk), 3: bytes(4096)}, steps) == {2, 3}
    assert steps == [5000 - 1023]


def test_without_rowid_tables_past_the_cap_are_told_of(tmp_path, monkeypatch):
    """The commit security review of 22147afd: many tables, in use or dropped, kept others from being looked for with no
    word. Each kind has half of the cap, and the rest are counted."""
    monkeypatch.setattr(sqlitecarve, "MAX_TABLES", 4)
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA page_size = 4096")
    con.execute("PRAGMA secure_delete = OFF")
    con.execute("CREATE TABLE secret (k TEXT PRIMARY KEY, a INTEGER, b INTEGER, c TEXT) WITHOUT ROWID")
    con.execute("INSERT INTO secret VALUES ('found', 5, 6, 'too')")
    for k in range(7):
        con.execute(f"CREATE TABLE filler{k} (k TEXT PRIMARY KEY, n INTEGER) WITHOUT ROWID")
    con.commit()
    con.execute("DROP TABLE secret")
    con.commit()
    con.close()
    notes: list = []
    _, records = sqlitecarve.read(path.read_bytes(), None, "a.db", notes)
    assert [r.values["k"] for r in records if r.table == "secret"] == ["found"], notes
    assert any("4 more WITHOUT ROWID table(s), in use or dropped" in n for n in notes), notes


def test_long_column_names_are_not_repeated_in_every_cut_rows_note():
    long = "c" * 4000
    table = sqlitecarve.Table("t", [long + str(k) for k in range(40)], ["text"] * 40, declared=[])
    page = b"abc" + bytes(200)
    _, _, notes = sqlitecarve._decode_body(page, [13 + 2 * 50] * 40, 0, table, 3, overflow=True, freed=True)
    assert sum(map(len, notes)) < 3000 and "and 19 more not read" in notes[1]


def test_cut_copies_of_one_key_are_compared_within_the_budget(tmp_path, monkeypatch):
    """The commit security review of 7aa90692: each cut row was compared with every known row of its key's first value,
    and each time a known row's long text was encoded again, charged for the whole columns alone."""
    asked = []
    real = sqlitecarve._types_of
    monkeypatch.setattr(sqlitecarve, "_types_of", lambda value: asked.append(1) or real(value))
    body = "chat TEXT, n INTEGER, body TEXT, PRIMARY KEY (chat, n)"
    rows = [("one", k, "word " * 20 + str(k)) for k in range(400)]
    found, notes = _without_rowid(tmp_path, body, rows[::2] + rows[1::2])
    assert sorted(r.values["n"] for r in found if r.state == "live") == list(range(400))
    assert any("partly overwritten row(s)" in n for n in notes), notes          # so there were cut rows to compare
    assert 0 < len(asked) <= 3 * 400                        # once for each known row's column, however many cut ones
    monkeypatch.setattr(sqlitecarve, "MAX_HEADER_TRIES", 500)
    _, notes = _without_rowid(tmp_path, body, rows[::2] + rows[1::2], name="b.db")
    assert any("WITHOUT ROWID tables reached its limit" in n for n in notes)


@pytest.fixture(autouse=True)
def _closed():
    yield
    while _Logged.open:
        _Logged.open.pop().close()


class _Logged:
    """A database SQLite writes in WAL mode, with every state it committed, and copies of its files as they are."""

    open: list = []

    def __init__(self, folder, name="a.db", cache=2000):
        self.path = folder / name
        self.con = sqlite3.connect(self.path, isolation_level=None)
        self.open.append(self.con)
        for pragma in ("page_size = 512", "journal_mode = WAL", "wal_autocheckpoint = 0", "secure_delete = ON",
                       f"cache_size = {cache}", "cache_spill = 1"):
            self.con.execute("PRAGMA " + pragma).fetchall()
        self.states = [set()]

    def run(self, *statements):
        for one in statements:
            self.con.execute(one)
        self.states.append(self.now())
        return self

    def now(self):
        return set(self.con.execute("SELECT id, a FROM t"))

    def restart(self):
        assert self.con.execute("PRAGMA wal_checkpoint(RESTART)").fetchone()[0] == 0

    def files(self):
        return self.path.read_bytes(), self.path.with_name(self.path.name + "-wal").read_bytes()


def _by_state(data, wal, notes=None):
    found: dict = {}
    for r in sqlitecarve.read(data, wal, "a.db", [] if notes is None else notes)[1]:
        if r.table == "t":
            found.setdefault(r.state, []).append(((r.rowid, r.values["a"]), r))
    return {state: dict(rows) for state, rows in found.items()}


def _as_sqlite_reads(folder, data, wal):
    """The rows SQLite itself gives of these files."""
    folder.mkdir()
    (folder / "a.db").write_bytes(data)
    (folder / "a.db-wal").write_bytes(wal)
    con = sqlite3.connect(folder / "a.db")
    try:
        return set(con.execute("SELECT id, a FROM t"))
    except sqlite3.OperationalError as exc:
        assert "no such table" in str(exc)
        return set()
    finally:
        con.close()


def _restarted(folder):
    """(the files, the -wal as it was before its restart, the states): rows deleted and changed, all in the file, with
    nothing left of them there (secure_delete), then the log started again with one small transaction."""
    db = _Logged(folder)
    db.run("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)")
    db.run(*(f"INSERT INTO t VALUES ({n}, 'first {n} {'x' * 60}')" for n in range(1, 13)))
    db.run("DELETE FROM t WHERE id IN (3, 4)", "UPDATE t SET a = 'changed 9' WHERE id = 9")
    before = db.files()[1]
    db.restart()
    db.run("INSERT INTO t VALUES (50, 'after the restart')")
    return db, before


def test_frames_from_before_a_restart_are_read_as_older(tmp_path):
    """What SQLite had committed and since deleted is given, marked as from before the restart; what is live is what SQLite
    gives, and no more."""
    db, before = _restarted(tmp_path)
    data, wal = db.files()
    notes: list = []
    found = _by_state(data, wal, notes)
    assert set(found["live"]) == db.now() == _as_sqlite_reads(tmp_path / "copy", data, wal)
    gone = set().union(*db.states) - db.now()
    assert {(3, f"first 3 {'x' * 60}"), (4, f"first 4 {'x' * 60}"), (9, f"first 9 {'x' * 60}")} == gone
    assert set(found["older copy"]) == gone and "deleted" not in found
    for _, r in found["older copy"].items():
        assert r.where.startswith("frame ") and "from before the -wal was last started again (1 time(s) since)" in r.notes
    assert not any("restart" in " ".join(r.notes) or "started again" in " ".join(r.notes) for r in found["live"].values())
    assert any("read as older, never as live" in n and "(1 time(s) since)" in n for n in notes)
    # each frame is the one the log held before, at its place
    parts, was = sqlitecarve.wal_parts(wal), sqlitecarve.wal_parts(before)
    assert parts.unread is None and not was.left and len(parts.frames) + len(parts.left) == len(was.frames)
    held = {n: (number, page) for n, number, page in was.frames}
    assert parts.left and all(held[one.frame] == (one.number, one.page) for one in parts.left)
    # the first of them runs on from a frame written over, the others from the one before
    unchecked = [one.frame for one in parts.left if any("checksum does not follow" in s for s in one.said)]
    assert unchecked == [parts.left[0].frame] and not any("no commit" in s for one in parts.left for s in one.said)
    # the file gone: the rows of the log's own frames, and nothing live that only an earlier run holds
    alone = _by_state(None, wal)
    assert set(alone.get("live", {})) <= db.now() and gone <= {k for rows in alone.values() for k in rows}


def test_each_restart_back_is_counted(tmp_path):
    db = _Logged(tmp_path)
    db.run("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)")
    db.run(*(f"INSERT INTO t VALUES ({n}, 'one {n} {'x' * 90}')" for n in range(1, 30)))
    db.run("DELETE FROM t WHERE id < 25")
    db.restart()
    db.run(*(f"INSERT INTO t VALUES ({n}, 'two {n} {'x' * 90}')" for n in range(40, 48)))
    db.run("DELETE FROM t WHERE id >= 40")
    db.restart()
    db.run("INSERT INTO t VALUES (90, 'three')")
    data, wal = db.files()
    parts = sqlitecarve.wal_parts(wal)
    back = [one.restarts for one in parts.left]
    assert back == sorted(back) and set(back) == {1, 2} and parts.unread is None
    found = _by_state(data, wal)
    assert set(found["live"]) == db.now()
    older = {k: " ".join(r.notes) for state in ("older copy", "deleted") for k, r in found.get(state, {}).items()}
    assert set(older) <= set().union(*db.states) - db.now()
    assert all("(1 time(s) since)" in said for (_, a), said in older.items() if a.startswith("two")) and any(
        a.startswith("two") for _, a in older)
    assert all("(2 time(s) since)" in said for (_, a), said in older.items() if a.startswith("one 2 ")) and any(
        a.startswith("one") for _, a in older)


def test_a_transaction_rolled_back_is_not_live(tmp_path):
    """Its frames have the log's own salts, and were taken for the newest copies of their pages."""
    db = _Logged(tmp_path, cache=2)
    db.run("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)")
    db.run(*(f"INSERT INTO t VALUES ({n}, 'kept {n} {'x' * 90}')" for n in range(1, 60)))
    db.con.execute("BEGIN")
    db.con.execute("UPDATE t SET a = 'never ' || id")
    db.con.execute("ROLLBACK")
    for after in (0, 1):            # as it was rolled back, and with a transaction written over its first frames
        if after:
            db.run("INSERT INTO t VALUES (99, 'next')")
        data, wal = db.files()
        found = _by_state(data, wal)
        assert set(found["live"]) == db.now() == _as_sqlite_reads(tmp_path / f"copy{after}", data, wal)
        never = [r for state in found for (_, a), r in found[state].items() if a.startswith("never")]
        assert never and all(r.state != "live" and "may never have been in the database" in " ".join(r.notes) for r in never)
        assert not any(one.restarts for one in sqlitecarve.wal_parts(wal).left)


def test_checksums_in_either_byte_order_and_a_frame_that_does_not_hold(tmp_path):
    db = _Logged(tmp_path)
    db.run("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)")
    for n in range(1, 8):
        db.run(f"INSERT INTO t VALUES ({n}, 'row {n}')")
    data, wal = db.files()
    assert _sealed(wal) == wal                                  # the tests' own checksum is SQLite's
    other = _sealed(wal, 0x377F0683)
    assert other[:4] != wal[:4] and set(_by_state(data, other)["live"]) == db.now() == _as_sqlite_reads(
        tmp_path / "other", data, other)
    # one byte changed: SQLite uses the frames before it only
    size = 24 + 512
    for n, at in enumerate((32 + 5 * size + 24 + 500, 32 + 5 * size + 3, 32 + 5 * size + 16, 26)):
        changed = bytearray(wal)
        changed[at] ^= 1
        rows = _as_sqlite_reads(tmp_path / f"changed{n}", data, bytes(changed))
        found = _by_state(data, bytes(changed))
        assert set(found.get("live", {})) == rows and rows < db.now(), n
        assert db.now() <= {k for rows in found.values() for k in rows}, n         # and none of what is there is lost
    # an end cut off within a transaction
    cut = wal[:32 + 5 * size + 100]
    notes: list = []
    assert set(_by_state(data, cut, notes)["live"]) == _as_sqlite_reads(tmp_path / "cut", data, cut)
    assert any("its -wal was only partly read" in n and "less than a whole frame" in n for n in notes)   # rows, and said


def test_a_wal_whose_header_is_lost_has_its_frames_read(tmp_path):
    """Its 32 bytes gone, nothing of a -wal was read. The frames are found by their checksums, and are never live: SQLite
    uses none of such a log."""
    db = _Logged(tmp_path)
    db.run("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)")
    for n in range(1, 30):
        db.run(f"INSERT INTO t VALUES ({n}, 'row {n} {'x' * 60}')")
    data, wal = db.files()
    whole, step = sqlitecarve.wal_parts(wal), 24 + 512
    assert whole.unread is None and not whole.left and len(whole.frames) > 20
    held = {n: (number, page) for n, number, page in whole.frames}
    for lost, skipped in ((4, 0), (32, 0), (512, 1), (4096, 8)):
        for size in (512, None, 4096):                          # the database's page size known, not known, or wrong
            bad = b"\xAA" * lost + wal[lost:]
            parts = sqlitecarve.wal_parts(bad, size)
            assert not parts.frames and {one.frame: (one.number, one.page) for one in parts.left} == {
                n: v for n, v in held.items() if n >= skipped}, (lost, size)
            assert "header is damaged, so SQLite uses none of it" in parts.unread and "pages of 512 bytes" in parts.unread
            assert (f"after {skipped} that could not be told" in parts.unread) == bool(skipped)
        notes: list = []
        found = _by_state(data, bad, notes)
        assert set(found.get("live", {})) == _as_sqlite_reads(tmp_path / f"copy{lost}", data, bad) < db.now()
        assert db.now() <= {k for rows in found.values() for k in rows}
        assert any("header is damaged" in n and "can be newer than the file's" in n for n in notes)
    # the other byte order; and the size the header gives, or its salts, damaged alone
    assert len(sqlitecarve.wal_parts(b"\0" * 32 + _sealed(wal, 0x377F0683)[32:]).left) == len(held)
    for at in (10, 18, 22):
        bad = wal[:at] + bytes([wal[at] ^ 0x5A]) + wal[at + 1:]
        assert len(sqlitecarve.wal_parts(bad, 512).left) == len(held), at
    # one frame alone, or frames that do not follow, are not taken for a log
    for other in (b"\xAA" * 32 + wal[32:32 + step], b"\xAA" * 32 + (wal[32:32 + step] * 9), b"x" * 90_000):
        parts = sqlitecarve.wal_parts(other, 512)
        assert not parts.left and not parts.frames and "was not read" in parts.unread


def test_rows_given_with_a_wal_read_in_part_say_so(tmp_path):
    db, _ = _restarted(tmp_path)
    data, wal = db.files()
    parts = sqlitecarve.wal_parts(wal)
    changed = bytearray(wal)
    at = 32 + parts.left[-1].frame * (24 + 512) + 8
    changed[at:at + 4] = struct.pack(">I", struct.unpack(">I", wal[at:at + 4])[0] + 1)       # its run's mark changed
    notes: list = []
    assert set(_by_state(data, bytes(changed), notes)["live"]) == db.now()
    assert any(f"not the {24 + 512} bytes after them, which do not carry the marks" in n for n in notes)
    notes = []
    _by_state(data, wal, notes)
    assert not any("partly read" in n for n in notes)


def test_what_a_wal_kept_takes_no_place_of_what_is_there(tmp_path, monkeypatch):
    """The rows of the database now come first, whatever limit is reached."""
    db, _ = _restarted(tmp_path)
    monkeypatch.setattr(sqlitecarve, "MAX_RECORDS", len(db.now()))
    found = _by_state(*db.files())
    assert set(found) == {"live"} and set(found["live"]) == db.now()


@pytest.mark.parametrize("seed", range(6))
def test_live_is_what_sqlite_gives_whatever_was_done(tmp_path, seed):
    """Transactions committed and rolled back, checkpoints of each kind: live is SQLite's own answer, and nothing else is
    given as committed that never was."""
    import random

    pick = random.Random(seed)
    db, never, last = _Logged(tmp_path, cache=pick.choice((2, 5, 2000))), set(), 0
    db.run("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)")
    for step in range(40):
        db.con.execute("BEGIN")
        during = set()
        for _ in range(pick.randrange(1, 25)):
            last += 1
            some = pick.randrange(1, last + 1)
            db.con.execute(*pick.choice((
                ("INSERT INTO t VALUES (?, ?)", (last, f"new {last} {'y' * pick.randrange(120)}")),
                ("DELETE FROM t WHERE id = ?", (some,)),
                ("UPDATE t SET a = ? WHERE id = ?", (f"set {last} {'z' * pick.randrange(120)}", some)))))
            during |= db.now()
        if pick.random() < 0.3:
            never |= during
            db.con.execute("ROLLBACK")
        else:
            db.con.execute("COMMIT")
            db.states.append(during)            # a page can be logged as it was in the middle of a transaction
        if pick.random() < 0.2:
            db.con.execute(f"PRAGMA wal_checkpoint({pick.choice(('PASSIVE', 'FULL', 'RESTART', 'TRUNCATE'))})").fetchall()
        if step % 8 == 7:
            data, wal = db.files()
            assert sqlitecarve.wal_parts(wal).unread is None        # every frame SQLite wrote is told
            found = _by_state(data, wal)
            assert set(found.get("live", {})) == db.now() == _as_sqlite_reads(tmp_path / f"copy{step}", data, wal)
            committed = set().union(*db.states)
            for key, r in found.get("older copy", {}).items():
                assert key in committed or key in never and "may never have been" in " ".join(r.notes), (key, r)


def test_rows_of_the_database_now_are_given_as_without_what_the_log_kept(tmp_path):
    """The same rows, states and places: what is from before a restart is only added."""
    db = _Logged(tmp_path)
    db.con.execute("PRAGMA secure_delete = OFF")
    db.run("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)")
    db.run(*(f"INSERT INTO t VALUES ({n}, 'row {n} {'x' * 60}')" for n in range(1, 40)))
    db.run(*(f"DELETE FROM t WHERE id = {n}" for n in range(1, 40, 3)))
    db.restart()
    db.run("INSERT INTO t VALUES (70, 'after')")
    data, wal = db.files()
    parts = sqlitecarve.wal_parts(wal)
    assert parts.left

    def rows(log):
        return [(r.values["a"], r.rowid, r.state, r.where, tuple(r.notes)) for r in sqlitecarve.read(data, log, "a.db", [])[1]]
    now, both = rows(wal[:32 + len(parts.frames) * (24 + 512)]), rows(wal)
    assert any(state == "deleted" for _, _, state, _, _ in now) and both[:len(now)] == now
    assert all("started again" in " ".join(notes) for *_, notes in both[len(now):])


def _in_both(folder, table="t (id INTEGER PRIMARY KEY, a TEXT)"):
    """Rows in a committed frame from before a restart and in one of a transaction rolled back since, deleted then, and no
    longer in the file."""
    db = _Logged(folder, cache=2)
    db.run(f"CREATE TABLE {table}")
    db.run(*(f"INSERT INTO t VALUES ({n}, 'kept {n} {'x' * 90}')" for n in range(1, 60)))
    db.restart()
    db.con.execute("BEGIN")
    db.con.execute("UPDATE t SET a = 'never ' || id WHERE id % 4 = 0")
    db.con.execute("ROLLBACK")
    db.run("DELETE FROM t WHERE id > 50")
    assert db.con.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()[0] == 0
    return db


@pytest.mark.parametrize("turned", (False, True))
def test_a_row_also_rolled_back_is_told_as_the_committed_one(tmp_path, monkeypatch, turned):
    db = _in_both(tmp_path)
    data, wal = db.files()
    parts = sqlitecarve.wal_parts(wal)
    text = f"kept 53 {'x' * 90}".encode()
    assert text not in data and not any(text in page for _, _, page in parts.frames)
    holding = [(one.committed, one.restarts) for one in parts.left if text in one.page]
    assert set(holding) == {(True, 1), (False, 0)}
    if turned:                      # whatever order they are taken in
        monkeypatch.setattr(sqlitecarve, "sorted", lambda items, key=None: list(reversed(sorted(items, key=key)))
                            if isinstance(items, range) else sorted(items, key=key), raising=False)
    r = _by_state(data, wal)["older copy"][53, text.decode()]
    frame = next(one for one in parts.left if r.where.startswith(f"frame {one.frame} of"))
    assert frame.committed and text in frame.page and not any("may never" in n or "does not use" in n for n in r.notes)
    assert any("started again (1 time(s) since)" in n for n in r.notes)


def test_rows_of_a_without_rowid_table_say_where_they_are_from(tmp_path):
    db = _in_both(tmp_path, "t (id INTEGER PRIMARY KEY, a TEXT) WITHOUT ROWID")
    data, wal = db.files()
    parts = sqlitecarve.wal_parts(wal)
    left = {f"frame {one.frame} of a.db-wal (page {one.number})": one for one in parts.left}
    records = sqlitecarve.read(data, wal, "a.db", [])[1]
    from_left = [r for r in records if r.where in left]
    assert from_left and all(set(left[r.where].said) <= set(r.notes) for r in from_left)
    assert {r.values["id"] for r in records if r.state == "live"} == {n for n, _ in db.now()}
    # its transaction wrote frames of its own again: they have no salts and no checksum until a commit
    unmarked = [one for one in parts.left if not any(wal[32 + one.frame * 536 + 8:32 + one.frame * 536 + 24])]
    assert unmarked and not any(one.committed for one in unmarked) and parts.unread is None
    assert parts.left[-1].restarts == 1 and parts.left[-1].committed        # and what follows them is read on
    assert any(b"never " in one.page for one in unmarked)


def test_nothing_is_live_that_only_an_earlier_run_of_the_wal_holds(tmp_path):
    """The file gone: the schema is in the log's newest frames, and names a page only an older one holds."""
    db, _ = _restarted(tmp_path)
    db.run("CREATE TABLE u (a)")
    wal = db.files()[1]
    parts = sqlitecarve.wal_parts(wal)
    assert 1 in {number for _, number, _ in parts.frames}
    now = {number for _, number, _ in parts.frames}
    lone = {f"frame {one.frame} of" for one in parts.left if one.number not in now}
    records = [r for r in sqlitecarve.read(None, wal, "a.db", [])[1] if r.where.rsplit(" a.db-wal", 1)[0] in lone]
    assert records and all(r.state != "live" for r in records)


def test_frames_after_an_unmarked_one_are_read_on():
    """A long transaction rolled back, then a shorter one that wrote its own frames again: marks of one run, on both
    sides of frames with none."""
    head = struct.pack(">IIIIII", 0x377F0682, 3007000, 512, 0, 7, 8) + bytes(8)

    def frame(marks, commit=0):
        return struct.pack(">II", 2, commit) + marks + bytes(8) + b"p" * 512
    marks = struct.pack(">II", 7, 8)
    parts = sqlitecarve.wal_parts(_sealed(head + frame(marks, 2)) + frame(bytes(8)) + frame(marks) + frame(struct.pack(">II", 6, 9)))
    assert len(parts.frames) == 1 and [one.restarts for one in parts.left] == [0, 0, 1] and parts.unread is None


def _matches_sqlite(data, wal, folder, notes=None):
    """Every table's rows in use, by rowid and values, against SQLite's own; the records of all states."""
    folder.mkdir()
    (folder / "a.db").write_bytes(data)
    if wal:
        (folder / "a.db-wal").write_bytes(wal)
    records = sqlitecarve.read(data, wal, "a.db", [] if notes is None else notes)[1]
    con = sqlite3.connect(folder / "a.db")
    con.text_factory = lambda raw: raw.decode("utf-8", "replace")
    names = [n for n, in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
    for name in names:
        unique = "NULL" if "WITHOUT ROWID" in con.execute("SELECT sql FROM sqlite_master WHERE name = ?", (name,)).fetchone()[0] \
            else "rowid"
        own = sorted(con.execute(f'SELECT {unique}, * FROM "{name}"'), key=repr)
        assert sorted(((r.rowid, *r.values.values()) for r in records if r.table == name and r.state == "live"), key=repr) == own, name
    con.close()
    assert {r.table for r in records if r.state == "live"} <= set(names)
    return records


def _wiping(path, wipes=True):
    """A connection whose SQLite wipes what it deletes, or does not: that is a choice of who built it (Apple's does, and
    most of Linux's do not), so a test that depends on it says which."""
    con = sqlite3.connect(path)
    con.execute(f"PRAGMA secure_delete = {'ON' if wipes else 'OFF'}")
    return con


def _of_512(path, *statements, wipes=True):
    con = _wiping(path, wipes)
    con.execute("PRAGMA page_size = 512")
    for one in statements:
        con.execute(one)
    con.commit()
    con.close()
    return path.read_bytes()


@pytest.mark.parametrize("ending", ("", " WITHOUT ROWID"))
def test_a_row_whose_column_types_go_on_on_an_overflow_page(tmp_path, ending):
    """A cell keeps as few as 39 bytes of a long row on a page of 512, and 40 columns' types take more: the row was
    given by nobody, with no word of it."""
    names = [f"c{n}" for n in range(40)]
    making = f"CREATE TABLE wide (id INTEGER PRIMARY KEY, {', '.join(names)}){ending}"
    rows = [f"INSERT INTO wide VALUES ({n}, {', '.join([repr('v' * width)] * 40)})" for n, width in enumerate(range(1, 40))]
    data = _of_512(tmp_path / "a.db", making, *rows, "CREATE TABLE small (a)", "INSERT INTO small VALUES (1)")
    gone = sum(varint_length > local for varint_length, local in _headers_and_local_parts(data))
    assert gone >= 1                                                 # such rows are there
    for r in _all_wide_given(data, tmp_path / "copy", 39):
        assert r.values["id"] in range(39)


def _headers_and_local_parts(data):
    for number, page in sqlitecarve.database_pages(data):
        index = page[0] in (0x02, 0x0A)
        if number == 1 or page[0] not in (0x0D, 0x0A, 0x02):
            continue
        for pointer in sqlitecarve._pointers(page, 12 if page[0] == 0x02 else 8):
            payload, at = sqlitecarve.varint(page, pointer + (4 if page[0] == 0x02 else 0))
            at = at if index else sqlitecarve.varint(page, at)[1]
            yield sqlitecarve.varint(page, at)[0], sqlitecarve._local_size(payload, len(page), index=index)


def _all_wide_given(data, folder, count):
    """The rows in use of `wide`: each is there, whole or with a note that it is cut."""
    records = [r for r in sqlitecarve.read(data, None, "a.db", [])[1] if r.table == "wide" and r.state == "live"]
    assert len(records) == count and {r.values["id"] for r in records} == set(range(count))
    folder.mkdir()
    (folder / "a.db").write_bytes(data)
    con = sqlite3.connect(folder / "a.db")
    own = {row[0]: row[1:] for row in con.execute("SELECT * FROM wide")}
    con.close()
    for r in records:
        for mine, theirs in zip(list(r.values.values())[1:], own[r.values["id"]]):
            assert mine == theirs or r.notes and (mine is None or theirs.startswith(mine))
    assert any(not r.notes and tuple(r.values.values())[1:] == own[r.values["id"]] and len(own[r.values["id"]][0]) > 8
               for r in records)                                     # those read from their overflow pages: whole
    return records


def test_a_row_in_use_that_cannot_be_read_is_told(tmp_path):
    """Its overflow page gone: the table and the rowid are said."""
    names = [f"c{n}" for n in range(40)]
    data = bytearray(_of_512(tmp_path / "a.db", f"CREATE TABLE wide (id INTEGER PRIMARY KEY, {', '.join(names)})",
                             f"INSERT INTO wide VALUES (7, {', '.join([repr('v' * 12)] * 40)})",
                             "INSERT INTO wide (id, c0) VALUES (8, 'short')"))
    pages = dict(sqlitecarve.database_pages(bytes(data)))
    for number, page in pages.items():
        if number > 1 and page[0] == 0x0D:
            for pointer in sqlitecarve._pointers(page, 8):
                payload, at = sqlitecarve.varint(page, pointer)
                rowid, at = sqlitecarve.varint(page, at)
                local = sqlitecarve._local_size(payload, 512)
                if rowid == 7 and sqlitecarve.varint(page, at)[0] > local:
                    data[(number - 1) * 512 + at + local:(number - 1) * 512 + at + local + 4] = struct.pack(">I", 9999)
    notes: list = []
    records = sqlitecarve.read(bytes(data), None, "a.db", notes)[1]
    assert [r.rowid for r in records if r.state == "live"] == [8]
    assert any("1 row(s) in use could not be read" in n and "'wide': 1 (rowid 7)" in n for n in notes), notes


def test_chains_of_overflow_pages_are_bounded(monkeypatch, tmp_path):
    data = _of_512(tmp_path / "a.db", f"CREATE TABLE wide (id INTEGER PRIMARY KEY, {', '.join(f'c{n}' for n in range(40))})",
                   *(f"INSERT INTO wide VALUES ({n}, {', '.join([repr('v' * 12)] * 40)})" for n in range(30)))
    whole = [r for r in sqlitecarve.read(data, None, "a.db", [])[1] if r.state == "live"]
    monkeypatch.setattr(sqlitecarve, "MAX_FOLLOWED", 2048)
    notes: list = []
    few = [r for r in sqlitecarve.read(data, None, "a.db", notes)[1] if r.state == "live"]
    assert len(whole) == 30 > len(few) and any("more than 2048 bytes of overflow pages" in n for n in notes)
    # a chain that goes round ends
    follow = sqlitecarve._follower({5: struct.pack(">I", 5) + bytes(508)}, [1 << 20])
    assert len(follow(5, 10_000, 512)) == 508


def test_rows_alike_but_for_the_rowid_are_each_given(tmp_path):
    """A table with no key of its own can hold a row twice: the second was taken for a copy of the first."""
    db = _Logged(tmp_path)
    db.run("CREATE TABLE t (id, a TEXT)", "INSERT INTO t VALUES (1, 'twin'), (1, 'twin'), (2, 'one'), (1, 'twin')")
    db.restart()
    db.run("INSERT INTO t VALUES (1, 'twin')", "INSERT INTO t VALUES (3, 'gone')", "INSERT INTO t VALUES (3, 'gone')")
    db.run("DELETE FROM t WHERE id = 3")
    data, wal = db.files()
    records = _matches_sqlite(data, wal, tmp_path / "copy")
    assert sum(r.values["a"] == "twin" and r.state == "live" for r in records) == 4
    assert sorted(r.rowid for r in records if r.values["a"] == "gone" and r.state == "older copy") == [6, 7]
    # an older copy of a row in use, as it is now, is still not given again
    assert sum(r.values["a"] == "twin" for r in records) == 4


def test_a_deleted_row_with_no_rowid_left_is_one_of_those_alike(tmp_path):
    """Its header partly written over: it may be a copy of any row with its values, and hides none of them."""
    found = []
    real = sqlitecarve.page_records

    def with_one_carved(page, number, *args, **more):
        rows = list(real(page, number, *args, **more))
        mine = [r for r in rows if r[1].name == "t"]
        yield from ([(dict(mine[0][0]), mine[0][1], None, False, 99, [])] if mine else [])      # found before the others
        yield from rows
        yield from ([(dict(mine[0][0]), mine[0][1], None, False, 101, [])] if mine else [])
        found.extend(mine)
    data = _of_512(tmp_path / "a.db", "CREATE TABLE t (id, a TEXT)", "INSERT INTO t VALUES (1, 'twin'), (1, 'twin')")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(sqlitecarve, "page_records", with_one_carved)
        records = sqlitecarve.read(data, None, "a.db", [])[1]
    assert found and sorted((r.rowid, r.state) for r in records if r.table == "t") == [(1, "live"), (2, "live")]


@pytest.mark.parametrize("wipes", (True, False))
def test_the_schemas_own_records_are_no_rows_of_a_table(tmp_path, wipes):
    """sqlite_master has five columns: its records of indexes came back as live rows of a table of five."""
    tables = ["CREATE TABLE five (id TEXT PRIMARY KEY, b TEXT, c TEXT, d INTEGER, e INTEGER)", "INSERT INTO five VALUES ('r','s','t',1,2)",
              *(f"CREATE TABLE t{n} (a TEXT PRIMARY KEY, b TEXT UNIQUE, c TEXT)" for n in range(20))]
    data = _of_512(tmp_path / "a.db", *tables, wipes=wipes)
    records = [r for r in _matches_sqlite(data, None, tmp_path / "copy") if r.table == "five"]
    assert [r.values["id"] for r in records if r.state == "live"] == ["r"]
    left = [r for r in records if r.state != "live"]                # copies left where the list was moved
    assert bool(left) != wipes and all(any("one of sqlite_master" in n for n in r.notes) for r in left)
    # nor an earlier copy's in the -wal, nor a dropped table's
    db = _Logged(tmp_path, "b.db")
    db.run("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)", *tables, "PRAGMA secure_delete = OFF")
    db.run("DROP TABLE t7", "DROP TABLE t19", "CREATE TABLE late (a TEXT PRIMARY KEY)")
    data, wal = db.files()
    records = _matches_sqlite(data, wal, tmp_path / "copy2")
    like = [r for r in records if r.table == "five" and r.values["id"] in ("index", "table")]
    assert like and all(r.state != "live" and any("one of sqlite_master" in n for n in r.notes) for r in like)
    assert not any("sqlite_master" in n for r in records if r not in like for n in r.notes)


def test_a_deleted_record_of_the_schema_says_what_it_may_be():
    table = sqlitecarve.parse_create("CREATE TABLE five (id TEXT, b TEXT, c TEXT, d INTEGER, e INTEGER)")

    def carved(kind):
        texts = [kind, "sqlite_autoindex_a_1", "a"]
        record = bytes([6, *(13 + 2 * len(t) for t in texts), 1, 0]) + "".join(texts).encode() + b"\x05"
        page = bytes(200) + bytes([len(record), 3]) + record + bytes(100)
        (values, _, _, live, _, notes), = sqlitecarve.page_records(page, 9, [table])
        assert not live and values["id"] == kind
        return notes
    assert any("one of sqlite_master" in n for n in carved("index")) and not carved("inbox")


def test_bytes_a_database_keeps_at_its_pages_ends(tmp_path):
    """The header's byte 20: a page's cells end before them, and what a cell keeps on its page is counted so."""
    path = tmp_path / "a.db"
    _of_512(path, "CREATE TABLE x (a)", "DROP TABLE x")
    changed = bytearray(path.read_bytes())
    changed = changed[:512]
    changed[20], changed[28:32], changed[32:40], changed[105:107] = 32, struct.pack(">I", 1), bytes(8), struct.pack(">H", 480)
    path.write_bytes(bytes(changed))
    con = _wiping(path)
    con.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b TEXT)")
    for n in range(1, 60):
        con.execute("INSERT INTO t VALUES (?, ?, 'after')", (n, f"{n} " + "x" * (n * 9)))
    con.commit()
    assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    own = dict(con.execute("SELECT id, a FROM t"))
    con.close()
    data = path.read_bytes()
    assert data[20] == 32
    notes: list = []
    live = {r.rowid: r for r in sqlitecarve.read(data, None, "a.db", notes)[1] if r.state == "live"}
    assert set(live) == set(own)
    for n, r in live.items():
        assert r.values["a"] == own[n] or r.notes and own[n].startswith(r.values["a"])
    # no row in use lies in them, long or short
    assert any("they are zeros on every page in use" in n for n in notes)
    assert not any("kept for no record" in n for r in live.values() for n in r.notes)
    # the same through a -wal
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode = WAL")
    con.execute("UPDATE t SET a = 'new ' || a")
    con.commit()
    wal = path.with_name("a.db-wal").read_bytes()
    own = dict(con.execute("SELECT id, a FROM t"))
    con.close()
    live = {r.rowid: r for r in sqlitecarve.read(data, wal, "a.db", [])[1] if r.state == "live"}
    assert set(live) == set(own) and all(own[n].startswith(r.values["a"]) for n, r in live.items())


def test_a_header_one_byte_longer_than_its_pages_part_goes_on_there():
    for length, ends in ((39, True), (40, False)):
        assert sqlitecarve._header_ends(bytes([length]) + bytes(60), 0, 39, 500) is ends
    assert sqlitecarve._header_ends(bytes([40]) + bytes(60), 0, 50, 50)         # nothing of it is on another page


def test_a_file_cut_short_in_its_header_is_read_from_its_wal(tmp_path):
    """The commit security review of 85728b7c: a header of 16 to 21 bytes and a good -wal ended the file's analysis."""
    db = _Logged(tmp_path)
    db.run("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)", "INSERT INTO t VALUES (1, 'one')")
    data, wal = db.files()
    for size in (16, 17, 18, 20, 21, 60, 99, 100, 101, 511):
        assert set(_by_state(data[:size], wal)["live"]) == {(1, "one")}, size
        assert sqlitecarve.why_no_records(data[:size], wal)[0] == "not read"
        assert sqlitecarve.why_no_records(data[:size], None)[0] == "not read"
        sqlitecarve.read(data[:size], None, "a.db", [])


def _keeping_32(path, *statements):
    """A database SQLite writes with 32 bytes kept at the end of every page of 512."""
    data = bytearray(_of_512(path, "CREATE TABLE x (a)", "DROP TABLE x")[:512])
    data[20], data[28:32], data[32:40], data[105:107] = 32, struct.pack(">I", 1), bytes(8), struct.pack(">H", 480)
    path.write_bytes(bytes(data))
    con = _wiping(path)
    for one in statements:
        con.execute(one)
    con.commit()
    assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    con.close()
    return bytearray(path.read_bytes())


@pytest.mark.parametrize("claim", (12, 32, 200, 255))
def test_no_row_is_hidden_by_the_byte_that_keeps_pages_ends(tmp_path, claim):
    """The commit security review of 85728b7c: the header's byte 20, edited, cut that much off every page."""
    db = _Logged(tmp_path)
    db.con.execute("PRAGMA secure_delete = OFF")
    db.con.execute("PRAGMA page_size = 4096")
    db.con.execute("PRAGMA journal_mode = DELETE")
    db.con.execute("VACUUM")
    db.con.execute("PRAGMA journal_mode = WAL")
    db.run("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)",
           *(f"INSERT INTO t VALUES ({n}, 'row {n} {'x' * n}')" for n in range(1, 150)),
           *(f"INSERT INTO t VALUES ({n}, 'long {n} {'yz' * (n * 20)}')" for n in range(200, 215)))
    db.restart()
    db.run("UPDATE t SET a = 'new ' || a WHERE id > 140", "CREATE TABLE late (a)")
    data, wal = db.files()
    assert struct.unpack(">H", data[16:18])[0] == 4096
    before = [(r.rowid, r.state, r.where, tuple(r.values.items())) for r in sqlitecarve.read(data, wal, "a.db", [])[1]]
    changed = bytearray(data)
    changed[20] = claim
    in_log = bytearray(wal)
    for frame, number, _ in sqlitecarve.wal_parts(wal).frames:
        if number == 1:
            in_log[32 + frame * (24 + 4096) + 24 + 20] = claim
    for file, log in ((changed, wal), (data, _sealed(bytes(in_log))), (changed, _sealed(bytes(in_log)))):
        notes: list = []
        after = [(r.rowid, r.state, r.where, tuple(r.values.items())) for r in sqlitecarve.read(bytes(file), log, "a.db", notes)[1]]
        assert after == before
        # the -wal's page 1 is the newest: where it says 0, nothing is said to be kept
        assert (log is wal) != any(f"the last {claim} byte(s) of every page are kept" in n and "they are not zeros" in n for n in notes)


def test_more_kept_than_sqlite_takes_is_not_followed(tmp_path):
    data = bytearray(_of_512(tmp_path / "a.db", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)", "INSERT INTO t VALUES (1, 'one')"))
    data[20] = 33
    notes: list = []
    assert set(_by_state(bytes(data), None, notes)["live"]) == {(1, "one")} and any("the last 33 byte(s)" in n for n in notes)


def test_what_is_kept_at_pages_ends_is_searched_and_told(tmp_path):
    data = _keeping_32(tmp_path / "a.db", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)",
                       *(f"INSERT INTO t VALUES ({n}, 'row {n} {'x' * n}')" for n in range(1, 60)))
    notes: list = []
    plain = _by_state(bytes(data), None, notes)
    assert len(plain["live"]) == 59 and any(
        "the last 32 byte(s) of every page are kept" in n and "they are zeros" in n for n in notes)
    # a row put there: a payload's length, a rowid, the types, the values
    text = b"put aside here"
    cell = bytes([3 + len(text), 77, 3, 0, 13 + 2 * len(text)]) + text
    data[4 * 512 - 32:4 * 512 - 32 + len(cell)] = cell
    notes = []
    found = _by_state(bytes(data), None, notes)
    assert found["live"].keys() == plain["live"].keys()
    r = found["deleted"][77, text.decode()]
    assert r.where == "page 4 of a.db" and any("in the last 32 bytes of its page" in n for n in r.notes)
    assert any("on 1 page(s) in use they are not zeros" in n for n in notes)
    # a cell in use there is read, and says so
    number = next(n for n, page in sqlitecarve.database_pages(bytes(data)) if n > 1 and page[0] == 0x0D and n != 4)
    page = data[(number - 1) * 512:number * 512]
    pointer = max(sqlitecarve._pointers(page, 8))
    payload, at = sqlitecarve.varint(page, pointer)
    end = sqlitecarve.varint(page, at)[1] + payload
    assert end == 480
    page[pointer + 32:512], first = page[pointer:480], page.index(struct.pack(">H", pointer), 8)
    page[first:first + 2] = struct.pack(">H", pointer + 32)
    data[(number - 1) * 512:number * 512] = page
    notes = []
    live = _by_state(bytes(data), None, notes)["live"]
    assert live.keys() == plain["live"].keys()
    assert sum(any("in the last 32 bytes" in n for n in r.notes) for r in live.values()) == 1


def test_empty_is_not_said_with_bytes_at_pages_ends(tmp_path):
    data = _keeping_32(tmp_path / "a.db", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)")
    assert sqlitecarve.why_no_records(bytes(data), None)[0] == "empty"
    data[1000] = 1
    what, said = sqlitecarve.why_no_records(bytes(data), None)
    assert what == "not read" and "at pages' ends are not zeros on 1 page(s)" in said


def test_deleted_rows_beside_a_long_one_are_still_found(tmp_path):
    """What is read from a row's overflow pages takes no room on its own page."""
    names = ", ".join(f"c{n}{' TEXT' * (not n)}" for n in range(40))
    con = sqlite3.connect(tmp_path / "a.db")
    for one in ("PRAGMA page_size = 512", "PRAGMA secure_delete = OFF", f"CREATE TABLE wide (id INTEGER PRIMARY KEY, {names})",
                f"INSERT INTO wide VALUES (20001, 'first', {', '.join(['1'] * 39)})",
                f"INSERT INTO wide VALUES (20002, 'second', {', '.join(['1'] * 39)})",
                f"INSERT INTO wide VALUES (20003, {', '.join([repr('v' * 12)] * 40)})", "DELETE FROM wide WHERE id = 20001"):
        con.execute(one)
    con.commit()
    con.close()
    records = sqlitecarve.read((tmp_path / "a.db").read_bytes(), None, "a.db", [])[1]
    assert sorted((r.values["c0"], r.state) for r in records if r.table == "wide") == [
        ("first", "deleted"), ("second", "live"), ("v" * 12, "live")]


@pytest.mark.parametrize("ending", ("", " WITHOUT ROWID"))
def test_long_rows_with_bytes_kept_at_pages_ends(tmp_path, ending):
    """Their division between the cell and its overflow pages is counted without them, and so are the overflow pages."""
    names = [f"c{n}" for n in range(40)]
    data = _keeping_32(tmp_path / "a.db", f"CREATE TABLE wide (id INTEGER PRIMARY KEY, {', '.join(names)}){ending}",
                       *(f"INSERT INTO wide VALUES ({n}, {', '.join([repr('v' * width)] * 40)})" for n, width in enumerate(range(1, 40))))
    _all_wide_given(bytes(data), tmp_path / "copy", 39)


def test_the_newest_first_page_says_what_is_kept(tmp_path):
    """The -wal's, where it has one in use; else the file's; else one left in the -wal."""
    page = sqlitecarve.HEADER + struct.pack(">H", 512) + bytes(2)
    def first(kept):
        return page + bytes([kept]) + bytes(491)
    parts = sqlitecarve.WalParts(frames=[(1, 1, first(5)), (2, 1, first(6)), (3, 2, first(7))],
                                 left=[sqlitecarve.LeftFrame(4, 1, first(8), 1, True, [])])
    assert sqlitecarve._claimed(first(9), parts) == 6
    parts.frames.clear()
    assert [sqlitecarve._claimed(data, parts) for data in (first(9), None, first(9)[:50], b"other")] == [9, 8, 8, 8]


def _edited_schema(path, *statements, tables=("CREATE TABLE x (one)", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)"), rows=12, wipes=True):
    """A database of 512-byte pages, its list of tables then changed by `statements`."""
    _of_512(path, *tables, *(f"INSERT INTO t VALUES ({n}, 'row {n}')" for n in range(1, rows + 1)), wipes=wipes)
    con = _wiping(path, wipes)
    con.execute("PRAGMA writable_schema = ON")
    for one in statements:
        con.execute(one)
    con.commit()
    con.close()
    return bytearray(path.read_bytes())


def _root_of(data, table):
    return next(v["rootpage"] for n, p in sqlitecarve.database_pages(bytes(data))
                for v, *_ in sqlitecarve.page_records(p, n, [sqlitecarve.MASTER], header_offset=100 if n == 1 else 0)
                if v["name"] == table)


@pytest.mark.parametrize("wipes", (True, False))
@pytest.mark.parametrize("listed", (True, False))
def test_rows_on_a_page_hung_under_the_schemas_are_given(tmp_path, listed, wipes):
    """Only sqlite_master's own records are left out there, one that goes on on an overflow page too."""
    many = [f"CREATE TABLE other{n} (c{n} TEXT, {', '.join(f'long_name_{k}' for k in range(n * 8))} last)" for n in range(9)]
    path = tmp_path / "a.db"
    data = _edited_schema(path, *([] if listed else ["UPDATE sqlite_master SET rootpage = 0 WHERE name = 't'"]), tables=(
        "CREATE TABLE five (type TEXT, name TEXT, tbl TEXT, root INTEGER, sql TEXT)",
        "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)", *many), wipes=wipes)
    leaf = next(n for n, p in sqlitecarve.database_pages(bytes(data)) if n > 1 and p[0] == 0x0D and b"row 12" in p)
    assert data[100] == 0x05                                    # the list takes more pages than one
    count, content = struct.unpack_from(">HH", data, 103)
    data[content - 5:content] = struct.pack(">I", leaf) + b"\x7f"
    struct.pack_into(">HH", data, 103, count + 1, content - 5)
    struct.pack_into(">H", data, 112 + 2 * count, content - 5)
    notes: list = []
    records = sqlitecarve.read(bytes(data), None, "a.db", notes)[1]
    rows = {r.values["a"]: r for r in records if r.table == "t"}
    assert rows.keys() == {f"row {n}" for n in range(1, 13)}
    assert all(r.state == "live" and sqlitecarve.SCHEMAS_PAGE in r.notes for r in rows.values())
    left = [r for r in records if r.table == "five"]                # copies left where the list was moved, some of them cut
    assert bool(left) != wipes and all(r.state == "deleted" and any("one of sqlite_master" in n for n in r.notes) for r in left)
    assert any("of more than one table" in n and "root page of 't'" in n for n in notes) == listed


def test_rows_of_a_page_that_two_tables_name_are_given(tmp_path):
    """The first listed has it: its rows are that one's only as far as they fit it."""
    path = tmp_path / "a.db"
    plain = _edited_schema(path)
    path.unlink()
    data = _edited_schema(path, f"UPDATE sqlite_master SET rootpage = {_root_of(plain, 't')} WHERE name = 'x'")
    notes: list = []
    rows = {r.values["a"]: r for r in sqlitecarve.read(bytes(data), None, "a.db", notes)[1] if r.table == "t"}
    assert rows.keys() == {f"row {n}" for n in range(1, 13)}
    assert all(r.state == "live" and any("a page of 'x', which is in the b-tree of another table too" in n for n in r.notes)
               for r in rows.values())
    assert any("root page of 't'" in n for n in notes) and not any("could not be read" in n for n in notes)
    # nothing of it is said of a database as SQLite writes it
    notes = []
    assert not [r for r in sqlitecarve.read(bytes(plain), None, "a.db", notes)[1] if r.notes]
    assert not any("more than one table" in n or "by their first byte" in n for n in notes)


def test_rows_of_a_page_whose_table_is_not_read_are_given(tmp_path):
    path = tmp_path / "a.db"
    plain = _edited_schema(path)
    path.unlink()
    data = _edited_schema(path, f"UPDATE sqlite_master SET rootpage = {_root_of(plain, 't')}, sql = 'CREATE TABLE x (' WHERE name = 'x'",
                          "UPDATE sqlite_master SET rootpage = 0 WHERE name = 't'")
    rows = {r.values["a"]: r for r in sqlitecarve.read(bytes(data), None, "a.db", [])[1] if r.table == "t"}
    assert rows.keys() == {f"row {n}" for n in range(1, 13)}
    assert all(any("whose statement is not read here" in n for n in r.notes) for r in rows.values())


@pytest.mark.parametrize("kind", (0x0A, 0x02, 0x05))
@pytest.mark.parametrize("in_tree", (True, False))
def test_a_tables_page_that_says_it_holds_no_rows_is_searched(tmp_path, kind, in_tree):
    data = _edited_schema(tmp_path / "a.db", rows=150)
    root = _root_of(data, "t")
    assert data[(root - 1) * 512] == 0x05
    leaf = next(n for n, p in sqlitecarve.database_pages(bytes(data)) if p[0] == 0x0D and b"row 77" in p)
    before = _by_state(bytes(data), None)["live"].keys()
    data[(leaf - 1) * 512] = kind
    if not in_tree:                                             # its parent names another page in its place
        at = data.index(struct.pack(">I", leaf), (root - 1) * 512, root * 512)
        data[at:at + 4] = struct.pack(">I", next(n for n, p in sqlitecarve.database_pages(bytes(data)) if p[0] == 0x0D and n > 1))
    notes: list = []
    after = _by_state(bytes(data), None, notes)
    assert after["deleted"].keys() and after["live"].keys() | after["deleted"].keys() == before
    assert any(f"are by their first byte none that holds a table's rows" in n and f"(page(s) {leaf})" in n for n in notes)


def test_the_last_child_of_an_interior_page_is_no_cell():
    """Its number was read as two of a leaf's cell pointers: such pages of real databases were said to be mislabelled."""
    page = bytearray(512)
    page[0], page[3:5], page[8:12] = 0x05, struct.pack(">H", 2), struct.pack(">I", 300)
    page[300:312] = bytes([10, 1, 3, 0, 13 + 2 * 7]) + b"a value"           # what lies there reads as a row
    page[12:16] = struct.pack(">HH", 400, 410)
    assert not sqlitecarve._mislabelled(bytes(page), 0, {300}) and sqlitecarve._mislabelled(bytes(page), 0, {299})
    page[12:14] = struct.pack(">H", 300)
    assert sqlitecarve._mislabelled(bytes(page), 0, {300})
    # page 1 has its count of cells after the file's header
    first = bytearray(sqlitecarve.HEADER + bytes(496))
    first[100], first[112:114], first[300:312] = 0x05, struct.pack(">H", 300), page[300:312]
    assert not sqlitecarve._mislabelled(bytes(first), 100, {0})
    first[104] = 1
    assert sqlitecarve._mislabelled(bytes(first), 100, {0})


def test_an_indexs_pages_are_not_searched_for_rows(tmp_path):
    """Its entries (a text and a number) look like rows of a table of a text and a number."""
    data = _of_512(tmp_path / "a.db", "CREATE TABLE w (a TEXT, n INTEGER)", "CREATE INDEX i ON w (a)",
                   *(f"INSERT INTO w VALUES ('text number {n}', NULL)" for n in range(200)))
    kinds = Counter(page[0] for n, page in sqlitecarve.database_pages(data) if n > 1)
    assert kinds[0x02] and kinds[0x0A] and kinds[0x05]
    notes: list = []
    records = sqlitecarve.read(data, None, "a.db", notes)[1]
    assert Counter(r.state for r in records) == {"live": 200} and not any("first byte" in n for n in notes)


def test_what_a_cell_claims_past_its_last_value_is_searched(tmp_path):
    """A row in use whose length says more than its values take: what lies between is no value of it."""
    data = bytearray(_of_512(tmp_path / "a.db", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)",
                             f"INSERT INTO t VALUES (1, '{'y' * 50}')"))
    at = data.find(b"y" * 50)
    assert data[at - 1] == 13 + 2 * 50
    data[at - 1] = 13 + 2 * 5
    hidden = bytes([12, 7, 3, 0, 13 + 2 * 9]) + b"in hiding"
    data[at + 10:at + 10 + len(hidden)] = hidden
    states = _by_state(bytes(data), None)
    assert states["live"].keys() == {(1, "yyyyy")} and states["deleted"].keys() == {(7, "in hiding")}


@pytest.mark.parametrize("number", (2, 30))
def test_a_number_in_a_rows_text_does_not_tell_how_it_is_divided(tmp_path, number):
    """Neither one of a page that is not there (fewer than the file has times 512 bytes) nor one of a page that is no part
    of the row's chain."""
    con = sqlite3.connect(tmp_path / "a.db")
    con.execute("PRAGMA page_size = 4096")
    con.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, a BLOB)")
    for n in range(4):
        con.execute("INSERT INTO t VALUES (?, ?)", (n, b"z" * n + struct.pack(">I", number) * 2600))
    con.commit()
    con.close()
    data = bytearray((tmp_path / "a.db").read_bytes())
    assert 14 <= len(data) // 4096 < 30 < len(data) // 512

    def read():
        return [(r.rowid, r.state, r.values["a"]) for r in sqlitecarve.read(bytes(data), None, "a.db", [])[1] if r.state == "live"]
    before = read()
    assert len(before) == 4
    data[20] = 12
    assert read() == before


def test_the_pages_an_overflow_number_may_name():
    """The file's by its own page size and those of the -wal's frames in effect, none of what the -wal has left over."""
    first = sqlitecarve.HEADER + struct.pack(">H", 512) + bytes(2) + bytes([12]) + bytes(491)
    parts = sqlitecarve.WalParts(frames=[(1, 9, struct.pack(">I", 3) + bytes(508))],
                                 left=[sqlitecarve.LeftFrame(2, 7, bytes(512), 1, True, [])])
    token = sqlitecarve._keeping(first + struct.pack(">I", 9) + bytes(508) + bytes(512), parts)
    try:
        kept = sqlitecarve.KEPT.get()
        assert [kept.following(n) for n in (0, 1, 2, 3, 4, 7, 9)] == [None, None, 9, 0, None, None, 3]
        assert kept.chain(2, 3 * 496, 500) and not kept.chain(2, 2 * 496, 500) and not kept.chain(2, 4 * 496, 500)
        kept.left[0] = 2
        assert not kept.chain(2, 3 * 496, 500)
    finally:
        sqlitecarve.KEPT.reset(token)


def test_a_claim_sqlite_does_not_take_divides_no_row_whose_chain_is_lost(tmp_path):
    data = bytearray(_of_512(tmp_path / "a.db", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)",
                             *(f"INSERT INTO t VALUES ({n}, '{'abcdefghij' * 200}')" for n in range(3))))
    del data[2 * 512:]                                          # its overflow pages
    before = _by_state(bytes(data), None)["live"].keys()
    data[20] = 100
    assert len(before) == 3 and _by_state(bytes(data), None)["live"].keys() == before


def test_the_check_of_how_rows_are_divided_ends(tmp_path, monkeypatch):
    data = bytearray(_of_512(tmp_path / "a.db", "CREATE TABLE t (id INTEGER PRIMARY KEY, a BLOB)", *(
        f"INSERT INTO t VALUES ({n}, x'{'00' * n}{'00000002' * 900}')" for n in range(40))))
    data[20] = 12
    monkeypatch.setattr(sqlitecarve, "MAX_TREE_STEPS", 10)
    notes: list = []
    sqlitecarve.read(bytes(data), None, "a.db", notes)
    assert any("no longer checked after 10 overflow pages" in n for n in notes)


def test_a_row_in_use_that_ends_in_the_kept_bytes_says_so(tmp_path):
    """Its page is not cut short by the header's byte 20, which is the evidence's: the row is given, and told of."""
    data = bytearray(_of_512(tmp_path / "a.db", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)",
                             *(f"INSERT INTO t VALUES ({n}, 'row {n}')" for n in range(1, 9))))
    data[20] = 32
    rows = {r.values["id"]: r.notes for r in sqlitecarve.read(bytes(data), None, "a.db", [])[1] if r.state == "live"}
    assert set(rows) == set(range(1, 9))
    said = {n for n, notes in rows.items() if any("in the last 32 bytes of its page" in x for x in notes)}
    assert said == {1, 2, 3, 4}                                     # cells are laid from the page's end, 9 bytes each


def test_a_row_that_fits_another_table_than_its_pages_is_not_given_as_the_others(tmp_path):
    """The page is t's by its tree: a cell of it that t's statement does not fit is counted, not called a row of u."""
    data = _edited_schema(tmp_path / "a.db", "UPDATE sqlite_master SET sql = 'CREATE TABLE t (a)' WHERE name = 't'",
                          tables=("CREATE TABLE u (one, two)", "CREATE TABLE t (id, a TEXT)"))
    notes: list = []
    records = sqlitecarve.read(bytes(data), None, "a.db", notes)[1]
    assert not [r for r in records if r.table == "u"]
    assert any("12 row(s) in use could not be read" in n for n in notes), notes


def test_what_a_long_rows_column_types_look_like_is_no_deleted_row(tmp_path):
    """The types that a cell keeps on its page are the live row's, whatever they would read as by themselves."""
    long = ["'" + "v" * 42 + "'", "x'" + "00" * 43 + "'", "'" + "v" * 43 + "'", "x'" + "00" * 44 + "'"]
    # 14 numbers, then types 3, 17, 17, "abcd", which read as a row of small; just long enough to go on on another page
    values = [*["7"] * 14, "70000", "'ab'", "'cd'", *long, *["7"] * 22, "'" + "e" * 219 + "'"]
    data = _of_512(tmp_path / "a.db", "CREATE TABLE small (a TEXT, b TEXT)", "INSERT INTO small VALUES ('ef', 'gh')",
                   f"CREATE TABLE wide ({', '.join(f'c{n}' for n in range(len(values)))})",
                   f"INSERT INTO wide VALUES ({', '.join(values)})")
    assert any(types > local for types, local in _headers_and_local_parts(data))           # they go on on an overflow page
    records = sqlitecarve.read(data, None, "a.db", [])[1]
    assert sorted((r.table, r.state) for r in records if r.table != "sqlite_master") == [("small", "live"), ("wide", "live")]


def test_an_indexs_cell_that_could_be_a_tables_too_is_the_indexs():
    """Read as an index's: (0x030000, 'hello'). Read as a table's: row 3, a text of 5 bytes and a number."""
    def page(cell):
        head = bytes([0x0A]) + struct.pack(">HHHB", 0, 1, 512 - len(cell), 0) + struct.pack(">H", 512 - len(cell))
        return head + bytes(512 - len(head) - len(cell)) + cell
    assert not sqlitecarve._mislabelled(page(bytes([11, 3, 3, 23, 3, 0, 0]) + b"hello" + bytes(4)), 0, range(1, 3))
    assert sqlitecarve._mislabelled(page(bytes([7, 1, 2, 23]) + b"hello"), 0, range(1, 3))


def test_an_overflow_number_past_the_files_pages_leads_nowhere():
    kept = sqlitecarve.Kept(size=12, data=bytes(3 * 4096), page=4096, count=3)
    assert [kept.following(n) for n in (3, 4, 24)] == [0, None, None]


def test_which_rows_may_be_of_the_list_of_tables():
    seven = sqlitecarve.parse_create("CREATE TABLE seven (a, b, c, d, e, f, g)")
    record = dict(zip("abcde", ("table", "t", "t", 2, "CREATE TABLE t (")))

    def said(**changed):
        return bool(sqlitecarve._perhaps_schema({**record, "f": None, "g": None, **changed}, seven))
    assert said() and said(a="index", e=None) and said(a=None)          # cut in its statement, and its type written over
    assert not said(g="a value")                                        # a row of all its table's columns
    assert not said(a="chair") and not said(a=None, e=None) and not said(e="CREATED by hand")
