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
    session = types.SimpleNamespace(index=ix, case_insensitive=True, volume=None)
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
