"""Windows Search's index (cdexp/winsearch.py; `cdexp search-index`). Values are built here as Windows Search keeps
them; an ESE database cannot be written here, so the table is an object shaped as dissect.database's. The real check
was the Data Leakage PC's Windows.edb (Windows 7) and the Africa DFIR 2021 Windows 10 desktop's: every item's size
and modified time the same as the file's own (docs/research-log.md)."""

import io
import struct
import types

import pytest

from cdexp import files, ops, winsearch
from test_execution import _xpress_huffman

FT = 130716123838556228                  # 2015-03-23T19:26:23.855Z
NS = (FT - winsearch.FILETIME_EPOCH) * 100


def value(kind: int, payload: bytes) -> bytes:
    """A System_Search_AutoSummary value: its type byte and payload, scrambled (the XOR is its own inverse)."""
    return winsearch.scrambled(bytes([kind]) + payload)


def runs(text: str) -> bytes:
    """UTF-16 as [count][high byte][count low bytes] runs."""
    out, i = bytearray(), 0
    while i < len(text):
        high = ord(text[i]) >> 8
        j = i
        while j < len(text) and ord(text[j]) >> 8 == high and j - i < 255:
            j += 1
        out += bytes([j - i, high]) + bytes(ord(c) & 0xFF for c in text[i:j])
        i = j
    return bytes(out)


def test_every_kind_of_indexed_text():
    assert winsearch.text(value(1, "Umm\x85 done".encode("latin-1"))) == "Umm\u2026 done"      # Windows-1252
    assert winsearch.text(value(0, runs("It\u2019s a test"))) == "It\u2019s a test"
    plain = b"No problem. U can deliver it." * 3
    assert winsearch.text(value(3, struct.pack("<H", len(plain)) + _xpress_huffman(plain))) == plain.decode()
    wide = runs("Caf\u00e9 \u2013 a longer text that compresses " * 4)
    assert winsearch.text(value(2, struct.pack("<H", len(wide)) + _xpress_huffman(wide))).startswith("Caf\u00e9 \u2013")
    assert winsearch.text(value(4, "narrow".encode())) == "narrow"
    assert winsearch.text("Windows 10 keeps it plain") == "Windows 10 keeps it plain"
    with pytest.raises(ValueError, match="unknown"):
        winsearch.text(value(8, b"x"))


@pytest.mark.parametrize("text", ["\u041f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440", "\u5317\u4eac\u6d4b\u8bd5", "ok \U0001f600 done"])
def test_text_kept_as_runs_reads_in_every_script(text):
    """A character past U+FFFF is two UTF-16 units, given one by one: they came out as two halves, which are no text
    (writing them as UTF-8 fails)."""
    units = "".join(map(chr, struct.unpack(f"<{len(text.encode('utf-16-le')) // 2}H", text.encode("utf-16-le"))))
    assert winsearch.text(value(0, runs(units))) == text


def test_dates_and_sizes_in_either_byte_order():
    assert winsearch.filetime(struct.pack(">Q", FT)) == NS
    assert winsearch.filetime(struct.pack("<Q", FT), "<") == NS
    assert winsearch.filetime(b"\0" * 8) is None


class Column:
    def __init__(self, name):
        self.name = name


class Record(dict):
    def get(self, name, default=None):
        return dict.get(self, name, default)


class Table:
    def __init__(self, columns, records):
        self.columns = [Column(c) for c in columns]
        self._records = records

    def records(self):
        return iter(self._records)


def _fake_ese(monkeypatch, tables):
    import dissect.database.ese as ese

    class FakeESE:
        def __init__(self, fh):
            pass

        def table(self, name):
            return tables[name]
    monkeypatch.setattr(ese, "ESE", FakeESE)


HEADER = bytes(4) + b"\xef\xcd\xab\x89" + bytes(0x2C) + struct.pack("<I", 2) + bytes(64)   # dirty


def test_windows_7_and_10_layouts(monkeypatch):
    win7 = Table(["DocID", "System_Search_Store", "System_ItemPathDisplay", "System_Size", "System_DateModified",
                  "System_Message_FromName", "System_Message_FromAddress", "System_Search_AutoSummary"],
                 [Record(DocID=7, System_Search_Store="mapi15", System_ItemPathDisplay="/box/Inbox/RE: x",
                         System_Size=struct.pack(">Q", 4096), System_DateModified=struct.pack(">Q", FT),
                         System_Message_FromName=["spy"], System_Message_FromAddress=["spy@example.org"],
                         System_Search_AutoSummary=value(1, b"No problem."))])
    _fake_ese(monkeypatch, {"SystemIndex_0A": win7})
    notes = []
    (row,) = list(winsearch.read(io.BytesIO(HEADER), notes))
    assert (row["doc_id"], row["store"], row["size"], row["modified"], row["text"]) == (7, "mapi15", 4096, NS,
                                                                                         "No problem.")
    assert row["from_name"] == "spy" and "not shut down cleanly" in notes[0]
    win10 = Table(["WorkID", "4637-System_Search_Store", "4447-System_ItemPathDisplay", "13F-System_Size",
                   "15F-System_DateModified", "4625-System_Search_AutoSummary"],
                  [Record(WorkID=1, **{"4637-System_Search_Store": "file", "4447-System_ItemPathDisplay": "C:\\a.txt",
                                       "13F-System_Size": struct.pack("<Q", 504),
                                       "15F-System_DateModified": struct.pack("<Q", FT),
                                       "4625-System_Search_AutoSummary": "plain text"})])
    _fake_ese(monkeypatch, {"SystemIndex_PropertyStore": win10})
    (row,) = list(winsearch.read(io.BytesIO(HEADER), []))
    assert (row["doc_id"], row["path"], row["size"], row["modified"], row["text"]) == (1, "C:\\a.txt", 504, NS,
                                                                                       "plain text")
    with pytest.raises(ValueError, match="not an ESE"):
        list(winsearch.read(io.BytesIO(b"\0" * 64), []))


def test_the_command_filters_by_store_and_grep(tmp_path, monkeypatch):
    from cdexp.index import Index

    path = winsearch.DEFAULT
    parts = path.strip("/").split("/")
    rows = [("/", None, "", "dir", 0, 5, 0)]
    for n in range(1, len(parts)):
        rows.append(("/" + "/".join(parts[:n]), "/" + "/".join(parts[:n - 1]) if n > 1 else "/", parts[n - 1], "dir",
                     0, 10 + n, 0))
    rows.append((path, path.rsplit("/", 1)[0], parts[-1], "file", len(HEADER), 99, 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    table = Table(["DocID", "System_Search_Store", "System_ItemPathDisplay", "System_Subject",
                   "System_Search_AutoSummary"],
                  [Record(DocID=1, System_Search_Store="file", System_ItemPathDisplay="C:\\notes.txt"),
                   Record(DocID=2, System_Search_Store="mapi15", System_ItemPathDisplay="/box/Inbox/Hi",
                          System_Subject="Hi", System_Search_AutoSummary=value(1, b"Deliver the storage devices."))])
    _fake_ese(monkeypatch, {"SystemIndex_0A": table})
    monkeypatch.setattr(files, "open_entry", lambda volume, row: (io.BytesIO(HEADER), None, None))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, matcher=lambda regex: regex, volume=None)
    run = lambda **kw: ops.run_search_index(session, types.SimpleNamespace(path=None, **kw), lambda m: None)
    result = run(stores=["MAPI15"], grep="storage", text=True)
    (row,) = list(result.rows)
    assert row["path"] == "/box/Inbox/Hi" and row["text"] == "Deliver the storage devices." and row["text_length"] == 28
    assert result.summary == {"databases": 1, "items": 2, "shown": 1}
    assert [r["text"] for r in run(stores=None, grep=None, text=False).rows] == [None, None]     # --text only


def test_the_api_and_the_cli_take_it():
    from cdexp import cli
    from cdexp.gui import analysis, server
    from cdexp.gui.state import ApiError

    opts = analysis.Analyses._options("search-index", {"path": "/x.edb", "stores": ["mapi15"], "grep": "a", "text": True})
    assert (opts.path, opts.stores, opts.grep, opts.text) == (["/x.edb"], ["mapi15"], "a", True)
    for bad in ({"grep": "("}, {"text": "yes"}, {"stores": "mapi15"}):
        with pytest.raises(ApiError):
            analysis.Analyses._options("search-index", bad)
    assert "search-index" in server.FEATURES
    args = cli.build_parser().parse_args(["search-index", "d", "--store", "mapi15", "--grep", "x", "--text"])
    assert (args.func, args.stores, args.text) == (cli.cmd_search_index, ["mapi15"], True)


def test_on_volume_says_which_indexed_files_the_volume_no_longer_holds():
    """The cdexp MCP server's round 31: deleted files the index still knows. on_volume is looked up by the item's URL
    (its path on the volume: `path` is the display path, whose names Windows localizes), and only on this volume's
    drive: D:'s paths, none of them here, get None rather than "no"."""
    import types

    from cdexp import ops

    on_disk = {"/users/a/kept.txt": [{"deleted": 0}], "/users/a/gone-but-listed.txt": [{"deleted": 1}]}
    index = types.SimpleNamespace(lookup_all=lambda path, case_insensitive=True: on_disk.get(path.lower(), []))
    placed = ops._OnVolume(types.SimpleNamespace(index=index, case_insensitive=True))

    def item(url, store="file", path="shown"):
        return {"store": store, "url": url, "path": path}
    rows = []
    for row in (item("file:D:/elsewhere.txt"), item("file:C:/Users/a/missing.txt"),
                item("file:C:/Users/a/kept.txt", path="C:\\\\Users\\\\a\\\\Localized Name.txt"),
                item("file:C:/Users/a/gone-but-listed.txt"), item("mapi15://x", store="mapi15")):
        rows.extend(placed.feed(row))
    rows.extend(placed.finish())
    assert [(r["url"], r["on_volume"]) for r in rows] == [
        ("file:D:/elsewhere.txt", None), ("file:C:/Users/a/missing.txt", "missing"), ("file:C:/Users/a/kept.txt", "live"),
        ("file:C:/Users/a/gone-but-listed.txt", "deleted"), ("mapi15://x", None)]
    assert placed.counts == {"missing": 1, "live": 1, "deleted": 1}   # the words spotlight and installs use too


def test_a_drive_letter_decided_at_the_waiting_cap_is_said(monkeypatch):
    """Rows wait for their drive letter at most MAX_UNPLACED_ROWS of them; past that the letter is taken as another
    drive's. A C: path found after that would have made C: this volume's, so the letter decided early is counted
    (limit cap-search-unplaced); at the end of the run, deciding is not early."""
    import types

    from cdexp import ops

    monkeypatch.setattr(ops, "MAX_UNPLACED_ROWS", 2)
    on_disk = {"/kept.txt": [{"deleted": 0}]}
    index = types.SimpleNamespace(lookup_all=lambda path, case_insensitive=True: on_disk.get(path.lower(), []))
    placed = ops._OnVolume(types.SimpleNamespace(index=index, case_insensitive=True))
    rows = []
    for n in range(4):
        rows.extend(placed.feed({"store": "file", "url": f"file:C:/missing-{n}.txt", "path": "x"}))
    rows.extend(placed.feed({"store": "file", "url": "file:C:/kept.txt", "path": "x"}))
    rows.extend(placed.finish())
    assert [r["on_volume"] for r in rows] == [None, None, None, None, "live"]    # decided before kept.txt came
    assert placed.early == {"C": 4}
    late = ops._OnVolume(types.SimpleNamespace(index=index, case_insensitive=True))
    list(late.feed({"store": "file", "url": "file:D:/a.txt", "path": "x"}))
    list(late.finish())
    assert late.early == {}


def _windows_db(path, without_rowid=True):
    """A Windows 11 Windows.db in the shape Stroz Friedberg's sidr, dissect.target and SQLECmd read: each item's
    properties as (WorkId, ColumnId, Value) rows, text as SQLite text, dates and sizes as little-endian bytes."""
    import sqlite3

    con = sqlite3.connect(path)
    con.execute("CREATE TABLE SystemIndex_1_PropertyStore_Metadata (Id INTEGER PRIMARY KEY, UniqueKey TEXT, "
                "Name TEXT, StorageType INTEGER)")
    con.execute("CREATE TABLE SystemIndex_1_PropertyStore (WorkId INTEGER NOT NULL, ColumnId INTEGER NOT NULL, "
                "Value BLOB, PRIMARY KEY (WorkId, ColumnId))" + (" WITHOUT ROWID" if without_rowid else ""))
    names = {1: "System.Search.Store", 2: "System.ItemPathDisplay", 3: "System.Size", 4: "System.DateModified",
             5: "System.Search.AutoSummary", 6: "System.Subject", 7: "System.IsDeleted", 8: "System.Unknown.Thing",
             9: "Microsoft.IE.VisitCount"}
    con.executemany("INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES (?, ?, ?, 31)",
                    [(i, f"{i}-{n.replace('.', '_')}", n) for i, n in names.items()])
    modified = (1_700_000_000 * 10_000_000 + winsearch.FILETIME_EPOCH).to_bytes(8, "little")
    con.executemany("INSERT INTO SystemIndex_1_PropertyStore VALUES (?, ?, ?)", [
        (7, 1, "file"), (7, 2, "C:\\Users\\alice\\plan.docx"), (7, 3, (2048).to_bytes(8, "little")),
        (7, 4, modified), (7, 5, "Deliver the storage devices."), (7, 8, b"\x01\x02"),
        (9, 1, "mapi16"), (9, 2, "/Outlook/Inbox/Hi"), (9, 6, "Hi".encode("utf-8")), (9, 7, b"\x01\x00"),
        (9, 9, (3).to_bytes(4, "little"))])
    con.commit()
    con.close()


@pytest.mark.parametrize("without_rowid", [True, False])
def test_windows_11s_sqlite_index(tmp_path, without_rowid):
    """Windows 11 keeps the index in Windows.db (SQLite), not Windows.edb: an item per WorkId, its properties named by
    the metadata table (the TODO since round 23, 2026-10-23)."""
    db = tmp_path / "Windows.db"
    _windows_db(db, without_rowid)
    notes: list = []
    with open(db, "rb") as fh:
        items = list(winsearch.read_sqlite(fh, notes))
    first, second = items
    assert (first["doc_id"], first["store"], first["path"], first["size"]) == (
        7, "file", "C:\\Users\\alice\\plan.docx", 2048)
    assert first["modified"] == 1_700_000_000 * 10**9 and first["text"] == "Deliver the storage devices."
    assert (second["store"], second["subject"], second["deleted"], second["text"]) == ("mapi16", "Hi", True, None)
    assert second["ie_visit_count"] == 3                              # 4 little-endian bytes
    assert notes == []
    with open(db, "rb") as fh:
        assert [i["text"] for i in winsearch.read_sqlite(fh, [], with_text=False)] == [None, None]


def test_the_index_of_each_account_is_read(tmp_path, monkeypatch):
    """The Windows audit of 2027-01-01: Server 2019 and later keep one index for each account in its profile, which was not read."""
    from cdexp.index import Index

    db = tmp_path / "Windows.db"
    _windows_db(db)
    apps = "/Users/%s/AppData/Roaming/Microsoft/Search/Data/Applications/%s/%s"
    mine, his = apps % ("ann", "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1001.db"), apps % ("bob", "S-1-5-21-1-2-3-1002", "S-1-5-21-1-2-3-1002.edb")
    others = [apps % ("kim", "S-1-5-21-1-2-3-1003", "S-1-5-21-1-2-3-1004.db"), "/Backup/S-1-5-21-1-2-3-1001.db", apps % ("old", "S-1-5-9", "S-1-5-9.db")]
    ix = Index(tmp_path / "i")
    ix._reset()
    made = {"/": ("/", None, "", "dir", 0, 5, 0)}
    for path in [mine, his, *others]:
        parts = path.strip("/").split("/")
        for n in range(1, len(parts) + 1):
            at = "/" + "/".join(parts[:n])
            last = n == len(parts)
            made.setdefault(at, (at, "/" + "/".join(parts[:n - 1]) if n > 1 else "/", parts[n - 1], "file" if last else "dir",
                                 db.stat().st_size if last else 0, 10 + len(made), 0))
    ix._insert(list(made.values()))
    ix._finish({})
    ix.db.execute("UPDATE entries SET deleted = 1 WHERE path = ?", (others[2],))
    monkeypatch.setattr(files, "open_entry", lambda volume, row: (io.BytesIO(db.read_bytes()), None, None))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, matcher=lambda regex: regex, volume=None)

    def run(path=None):
        result = ops.run_search_index(session, types.SimpleNamespace(path=path), lambda m: None)
        return {row["database"] for row in result.rows}, result

    databases, result = run()
    assert databases == {mine, his} and not any(n.startswith("not found:") for n in result.notes)
    assert run(["/Users/ann"])[0] == {mine} and run(["/Backup"])[0] == {others[1]}         # a folder that is named: by the file's name
    monkeypatch.setattr(winsearch, "MAX_ACCOUNTS", 1)
    databases, result = run()
    assert databases == {mine} and "more than 1 accounts have an index of their own: the rest are not read" in result.notes
    from cdexp.analyses import mail
    assert mail._index_there(session) == mine
    monkeypatch.setattr(winsearch, "MAX_ACCOUNTS", 256)
    assert mail._indexed_messages(session, lambda m: None)["path"] == f"{mine}, {his}"


def test_the_command_reads_windows_db_where_windows_edb_is_not(tmp_path, monkeypatch):
    from cdexp.index import Index

    db = tmp_path / "Windows.db"
    _windows_db(db)
    path = winsearch.DEFAULT_SQLITE
    parts = path.strip("/").split("/")
    rows = [("/", None, "", "dir", 0, 5, 0)]
    for n in range(1, len(parts)):
        rows.append(("/" + "/".join(parts[:n]), "/" + "/".join(parts[:n - 1]) if n > 1 else "/", parts[n - 1], "dir",
                     0, 10 + n, 0))
    rows.append((path, path.rsplit("/", 1)[0], parts[-1], "file", db.stat().st_size, 99, 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "open_entry", lambda volume, row: (io.BytesIO(db.read_bytes()), None, None))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, matcher=lambda regex: regex, volume=None)
    result = ops.run_search_index(session, types.SimpleNamespace(path=None, grep="storage", text=True), lambda m: None)
    (row,) = list(result.rows)
    assert row["database"] == path and row["path"] == "C:\\Users\\alice\\plan.docx" and row["size"] == 2048
    assert row["text"] == "Deliver the storage devices."
    assert result.summary["databases"] == 1 and result.summary["items"] == 2
    assert not any(n.startswith("not found:") for n in result.notes)       # Windows.edb absent: expected on 11


def test_an_item_only_in_the_write_ahead_log_is_read(tmp_path, monkeypatch):
    """Windows.db-wal holds changes not yet written into Windows.db (the VM seen 2026-12-13 kept one beside it):
    applied when it is there."""
    import shutil
    import sqlite3

    from cdexp.index import Index

    live = tmp_path / "live.db"
    _windows_db(live)
    con = sqlite3.connect(live)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute("INSERT INTO SystemIndex_1_PropertyStore VALUES (11, 2, 'C:\\only-in-the-wal.txt')")
    con.commit()
    copy = {"db": (tmp_path / "live.db").read_bytes(), "wal": (tmp_path / "live.db-wal").read_bytes()}
    con.close()
    shutil.rmtree(tmp_path / "unused", ignore_errors=True)
    path = winsearch.DEFAULT_SQLITE
    parts = path.strip("/").split("/")
    rows = [("/", None, "", "dir", 0, 5, 0)]
    for n in range(1, len(parts)):
        rows.append(("/" + "/".join(parts[:n]), "/" + "/".join(parts[:n - 1]) if n > 1 else "/", parts[n - 1], "dir",
                     0, 10 + n, 0))
    rows.append((path, path.rsplit("/", 1)[0], parts[-1], "file", len(copy["db"]), 99, 0))
    rows.append((path + "-wal", path.rsplit("/", 1)[0], parts[-1] + "-wal", "file", len(copy["wal"]), 100, 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "open_entry", lambda volume, row: (
        io.BytesIO(copy["wal"] if row["path"].endswith("-wal") else copy["db"]), None, None))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, matcher=lambda regex: regex, volume=None)
    result = ops.run_search_index(session, types.SimpleNamespace(path=None), lambda m: None)
    assert "C:\\only-in-the-wal.txt" in [r["path"] for r in result.rows]
    assert any("its write-ahead log" in n and "applied" in n for n in result.notes)
    # a damaged one is left out, said, and the database still read (the commit security review of 136dee47)
    for damaged, why in ((b"\x00" * 64, "no 0x377f0682 header"),
                         (struct.pack(">III", 0x377F0682, 3007000, 1000) + bytes(52), "page size 1000")):
        copy["wal"] = damaged
        result = ops.run_search_index(session, types.SimpleNamespace(path=None), lambda m: None)
        paths = [r["path"] for r in result.rows]
        assert "C:\\Users\\alice\\plan.docx" in paths and "C:\\only-in-the-wal.txt" not in paths
        assert any("write-ahead log not applied" in n and why in n for n in result.notes)
    # a header that passes and frames that do not: read again without it
    import dissect.database.sqlite3 as dsq

    copy["wal"] = struct.pack(">III", 0x377F0682, 3007000, 4096) + bytes(52)
    real = winsearch.read_sqlite

    def failing(fh, notes, with_text=True, wal=None):
        if wal is not None:
            raise ValueError("a damaged frame")
        yield from real(fh, notes, with_text)
    monkeypatch.setattr(winsearch, "read_sqlite", failing)
    monkeypatch.setattr(dsq, "WAL", lambda fh: object())
    result = ops.run_search_index(session, types.SimpleNamespace(path=None), lambda m: None)
    assert "C:\\Users\\alice\\plan.docx" in [r["path"] for r in result.rows]
    assert any("read with its write-ahead log failed (a damaged frame): read again without it" in n
               for n in result.notes)


def test_a_first_record_without_a_workid_does_not_end_the_read(tmp_path):
    """The engineering review's D-437 (2026-12-15): read_sqlite began its first item only when a record's WorkId
    differed from None, so a first record whose WorkId is NULL (a crafted or damaged Windows.db) began none, and
    filling it raised, ending the read of the whole file. That record is an item of its own (no doc_id), and the
    rest are read."""
    import sqlite3

    db = tmp_path / "Windows.db"
    _windows_db(db, without_rowid=False)
    con = sqlite3.connect(db)
    con.execute("ALTER TABLE SystemIndex_1_PropertyStore RENAME TO old")
    con.execute("CREATE TABLE SystemIndex_1_PropertyStore (WorkId INTEGER, ColumnId INTEGER, Value BLOB)")
    con.execute("INSERT INTO SystemIndex_1_PropertyStore VALUES (NULL, 2, 'C:\\no-workid.txt')")
    con.execute("INSERT INTO SystemIndex_1_PropertyStore SELECT * FROM old ORDER BY WorkId, ColumnId")
    con.execute("DROP TABLE old")
    con.commit()
    con.close()
    with open(db, "rb") as fh:
        items = list(winsearch.read_sqlite(fh, []))
    assert [(i["doc_id"], i["path"]) for i in items] == [
        (None, "C:\\no-workid.txt"), (7, "C:\\Users\\alice\\plan.docx"), (9, "/Outlook/Inbox/Hi")]
