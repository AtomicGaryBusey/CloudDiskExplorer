"""SQLite records, live and deleted (requirements sqlite-1 to sqlite-5; cli.md "sqlite").

The databases are made here with Python's sqlite3 (secure_delete off, as SQLite's own default is) and placed in a
zip (cli.md "Archives": an archive opens as volume 0). cli.md "sqlite": "PATH: the database file (its -wal beside
it is read too)"; one row per record with `file`, `table`, `rowid`, `state` (live, older copy, deleted),
`where`, `values` (a JSON object, blobs in hex), `note`.
"""

import csv
import io
import json
import random

import pytest

import bb_builders as b


def rows_of(r):
    assert r.returncode == 0, r
    return list(csv.DictReader(io.StringIO(r.out))) if r.out.strip() else []


def values_text(row) -> str:
    return row["values"]


def sqlite(cdexp, z, *paths, extra=()):
    return cdexp("sqlite", "--format", "csv", *extra, z, *paths)


@pytest.mark.parametrize("delete", [
    pytest.param((5,), id="last-inserted"),
    pytest.param((3,), id="middle"),
    pytest.param((1, 2, 3), id="three-adjacent"),
    pytest.param((1, 3), id="two-apart"),
])
def test_live_and_deleted_rows(cdexp, tmp_path, delete):
    """sqlite-1: "Read live rows and a deleted row": "the live rows as live, the deleted one as deleted with
    its values". cli.md "sqlite": deleted records are "carved from a page's free space". Four placements of the
    deleted rows in their page: the last one inserted (next to the page's unallocated space), the middle one (a
    freeblock), three neighbours (one merged freeblock: the second and third keep their cell headers intact) and
    two apart (two freeblocks). The values checked are the name and the note; the first four bytes of a freeblock
    (where the id's place in the record header is) are SQLite's, so the id is not asked for."""
    db = tmp_path / "people.db"
    truth = b.db_with_deleted_rows(db, delete)
    z = b.make_zip(tmp_path / "s.zip", {"data/people.db": db.read_bytes()})
    rows = rows_of(sqlite(cdexp, z, "/data/people.db"))
    live = [r for r in rows if r["state"] == "live"]
    assert sorted(int(r["rowid"]) for r in live) == [r[0] for r in truth["live"]]
    assert all(r["table"] == "people" for r in live)
    for r in live:
        vals = json.loads(r["values"])
        want = [t for t in truth["live"] if t[0] == int(r["rowid"])][0]
        assert want[1] in vals.values() and want[2] in vals.values(), vals
    missing = []
    for _, name, note in truth["deleted"]:
        hit = [r for r in rows if r["state"] == "deleted" and note in json.loads(r["values"]).values()]
        if not (hit and name in json.loads(hit[0]["values"]).values()):
            missing.append(name)
    assert not missing, (missing, rows)
    for _, _, note in truth["deleted"]:
        assert not any(r["state"] == "live" and note in r["values"] for r in rows)


def test_rows_only_the_wal_holds_and_an_older_copy(cdexp, tmp_path):
    """sqlite-2: "the rows only the -wal holds; the older copy marked 'older copy'". The database was copied
    while open: its -wal holds a row the main file does not, and an update of another row (its earlier value in
    an earlier version of the page)."""
    made = b.db_with_wal(tmp_path / "log.db")
    z = b.make_zip(tmp_path / "w.zip", {"db/log.db": made["db"].read_bytes(),
                                        "db/log.db-wal": made["wal"].read_bytes()})
    rows = rows_of(sqlite(cdexp, z, "/db/log.db"))
    live = [r for r in rows if r["state"] == "live"]
    assert any("WAL-ONLY-ROW-MARKER" in r["values"] for r in live), rows
    assert any("NEW-VALUE-AFTER-UPDATE" in r["values"] and r["rowid"] == "2" for r in live), rows
    assert not any("OLD-VALUE-BEFORE-UPDATE" in r["values"] for r in live)
    older = [r for r in rows if r["state"] == "older copy"]
    assert any("OLD-VALUE-BEFORE-UPDATE" in r["values"] for r in older), rows
    assert {r["state"] for r in rows} <= {"live", "older copy", "deleted"}


def test_without_the_wal_the_update_is_not_seen(cdexp, tmp_path):
    """The same database without its -wal: the rows only the -wal holds are not there (a check that the test
    above rests on the -wal)."""
    made = b.db_with_wal(tmp_path / "log.db")
    z = b.make_zip(tmp_path / "w.zip", {"db/log.db": made["db"].read_bytes()})
    rows = rows_of(sqlite(cdexp, z, "/db/log.db"))
    assert not any("WAL-ONLY-ROW-MARKER" in r["values"] for r in rows)
    assert any("OLD-VALUE-BEFORE-UPDATE" in r["values"] and r["state"] == "live" for r in rows)


def test_a_database_written_over_is_read_from_its_wal(cdexp, tmp_path):
    """cli.md "sqlite": "A database whose file was written over is read from its -wal alone." Every change of
    this database is in its -wal; the main file is overwritten with zeros."""
    made = b.db_only_in_wal(tmp_path / "n.db")
    size = made["db"].stat().st_size
    z = b.make_zip(tmp_path / "o.zip", {"n.db": b"\0" * max(size, 4096), "n.db-wal": made["wal"].read_bytes()})
    r = sqlite(cdexp, z, "/n.db")
    rows = rows_of(r)
    found = {i for i in range(1, 4) if any(f"WAL-ALONE-ROW-{i}" in row["values"] for row in rows)}
    assert found == {1, 2, 3}, r


def test_a_dropped_tables_rows_from_the_freelist(cdexp, tmp_path):
    """sqlite-3: "at least 30 of the 40 rows, every one marked deleted"."""
    db = tmp_path / "drop.db"
    markers = b.db_with_dropped_table(db)
    z = b.make_zip(tmp_path / "d.zip", {"drop.db": db.read_bytes()})
    rows = rows_of(sqlite(cdexp, z, "/drop.db"))
    hits = {}
    for r in rows:
        for m in markers:
            if m in r["values"]:
                hits.setdefault(m, set()).add(r["state"])
    assert len(hits) >= 30, (len(hits), sorted(hits))
    assert all(states == {"deleted"} for states in hits.values()), hits
    assert any(r["state"] == "live" and "kept row" in r["values"] for r in rows)


def test_no_false_rows_from_patterned_bytes(cdexp, tmp_path):
    """sqlite-4: "no row of the integer table from a page of patterned bytes". The free space holds a dropped
    table's blobs of bytes shaped like records of three small integers; every row attributed to `nums` must be
    one of the three inserted."""
    db = tmp_path / "nums.db"
    live = b.db_with_patterned_free_space(db)
    z = b.make_zip(tmp_path / "n.zip", {"nums.db": db.read_bytes()})
    rows = rows_of(sqlite(cdexp, z, "/nums.db"))
    nums = [r for r in rows if r["table"] == "nums"]
    seen = []
    for r in nums:
        vals = list(json.loads(r["values"]).values())
        seen.append(tuple(vals))
    assert sorted(set(seen)) == sorted(live), nums
    assert all(r["state"] == "live" for r in nums), nums


def test_table_and_state_filters(cdexp, tmp_path):
    """cli.md "sqlite": `--table NAME` (repeatable) and `--state` (repeatable) keep only those records."""
    db = tmp_path / "people.db"
    b.db_with_deleted_rows(db, (5,))
    z = b.make_zip(tmp_path / "s.zip", {"people.db": db.read_bytes()})
    only_deleted = rows_of(sqlite(cdexp, z, "/people.db", extra=("--state", "deleted")))
    assert only_deleted and all(r["state"] == "deleted" for r in only_deleted)
    only_live = rows_of(sqlite(cdexp, z, "/people.db", extra=("--state", "live", "--table", "people")))
    assert len(only_live) == 4 and all(r["table"] == "people" and r["state"] == "live" for r in only_live)


def test_damaged_databases_do_not_raise(cdexp, tmp_path):
    """sqlite-5: "no exception on randomly damaged pages". Ten copies of a database, each with 64 random bytes
    written over random places past the 100-byte header (seeded), are read in one command: status 0, no
    traceback, no `cdexp: error` (cli.md "Exit status": an unexpected error is status 2)."""
    db = tmp_path / "people.db"
    b.db_with_deleted_row(db)
    b.db_with_dropped_table(tmp_path / "drop.db")
    members = {}
    for seed in range(10):
        src = (db if seed % 2 else tmp_path / "drop.db").read_bytes()
        data = bytearray(src)
        rnd = random.Random(seed)
        for _ in range(64):
            data[rnd.randrange(100, len(data))] = rnd.randrange(256)
        members[f"dmg/d{seed}.db"] = bytes(data)
    z = b.make_zip(tmp_path / "dmg.zip", members)
    r = sqlite(cdexp, z, *[f"/{m}" for m in members])
    assert r.returncode == 0, r
    assert "Traceback" not in r.err and "cdexp: error" not in r.err
