"""macOS FSEvents (cdexp/fsevents.py; `cdexp fsevents`). Records in the form a macOS 27.0.1 VM wrote them, with the
flags, node IDs and event IDs it gave the changes in /Users/Shared/fsetest (the names checked against Apple's
FSEvents API replaying the same history)."""

import gzip
import struct
import types

import pytest

from cdexp import files, fsevents, ops

from test_execution import _index


def _record(path: bytes, event_id: int, flags: int, node: int | None, version: bytes) -> bytes:
    tail = b"" if version == b"1SLD" else struct.pack("<Q", node) + (b"\0" * 4 if version == b"3SLD" else b"")
    return path + b"\0" + struct.pack("<QI", event_id, flags) + tail


def _page(records: list, version: bytes = b"3SLD") -> bytes:
    body = b"".join(_record(*r, version) for r in records)
    return version + struct.pack("<II", 0x7DF6A4B1, 12 + len(body)) + body


VM = [(b"Users/Shared/fsetest/created.txt", 1363988, 0x00800019, 147029),
      (b"Users/Shared/fsetest/renamed.txt", 1363989, 0x00800008, 147029),
      (b"Users/Shared/fsetest/deleted.txt", 1363998, 0x00800013, 147030),
      (b"Users/Shared/fsetest/link", 1364019, 0x00400001, 147032),
      (b"Users/Shared/fsetest", 1364025, 0x01000084, 147028),
      (b"Users/Shared/fsetest/hard.txt", 1364028, 0x00900003, 147031),
      (b"Users/Shared/fsetest/perm.txt", 1364031, 0x00904711, 147031),
      (b"Users/Shared/fsetest/sub", 1364045, 0x01000082, 147036),
      ("Users/Shared/fsetest/café.txt".encode(), 1364051, 0x00800011, 147037),
      (b"", 1362842, 0x06000000, 0)]
SHUTDOWN = [(b".fseventsd/sl-compat", 1364109, 0x01000000, None), (b"", 1364110, 0x21000000, None)]


def test_flags_and_kinds():
    assert fsevents.flag_names(0x00800019) == ["created", "renamed", "modified"]
    assert fsevents.flag_names(0x00904711) == ["created", "modified", "mode-or-owner", "xattr-modified",
                                               "xattr-removed", "cloned"]
    assert fsevents.flag_names(0x01000082) == ["created", "removed"]           # 0x80: a folder's creation
    assert fsevents.flag_names(0x06000000) == ["mount-or-unmount"]
    assert fsevents.flag_names(0x21000000) == ["0x20000000"]                   # not named: shown as the bit
    assert fsevents.kind(0x00800019) == "file" and fsevents.kind(0x01000084) == "folder"
    assert fsevents.kind(0x00400001) == "symlink" and fsevents.kind(0x00900003) == "file (hard link)"
    assert fsevents.kind(0x06000000) is None


def test_records_of_each_version():
    data = _page(VM) + _page(SHUTDOWN, b"1SLD")
    notes = []
    got = list(fsevents.records(data, notes))
    assert notes == [] and len(got) == len(VM) + 2
    assert got[0] == {"version": "3SLD", "path": b"Users/Shared/fsetest/created.txt", "event_id": 1363988,
                      "flags": 0x00800019, "node": 147029}
    assert got[-1] == {"version": "1SLD", "path": b"", "event_id": 1364110, "flags": 0x21000000, "node": None}
    two = list(fsevents.records(_page(VM[:1], b"2SLD"), notes))
    assert two[0]["node"] == 147029 and two[0]["version"] == "2SLD"
    assert fsevents.path_text(got[8]["path"]) == "/Users/Shared/fsetest/café.txt" and fsevents.path_text(b"") == "/"


def test_damage_is_noted_not_fatal():
    data = _page(VM)
    notes = []
    assert len(list(fsevents.records(data[:-5], notes))) == len(VM) - 1
    assert "past the data's end" in notes[0] and "cut short" in notes[1]
    notes = []
    assert len(list(fsevents.records(data + b"XXXX" + b"\0" * 20, notes))) == len(VM)
    assert "no page header" in notes[0]
    notes = []
    raw = gzip.compress(data) + gzip.compress(_page(SHUTDOWN, b"1SLD"))
    assert fsevents.decompress(raw, notes) == data + _page(SHUTDOWN, b"1SLD") and notes == []
    cut = fsevents.decompress(raw[:40], notes)
    assert data.startswith(cut) and notes == [f"gzip data ends early, after {len(cut)} bytes"]
    notes = []
    assert fsevents.decompress(raw[:10] + b"\x07" * 30, notes) == b"" and "damaged" in notes[0]


def test_decompression_is_bounded(monkeypatch):
    monkeypatch.setattr(fsevents, "MAX_DATA", 1000)
    notes = []
    assert len(fsevents.decompress(gzip.compress(b"\0" * 100_000), notes)) == 1000
    assert "decompressed past 1000" in notes[0]


def test_gzip_members_are_bounded():
    notes = []
    one = gzip.compress(b"x")
    assert fsevents.decompress(one * 100_000, notes) == b"x" * fsevents.MAX_MEMBERS
    assert notes == [f"more than {fsevents.MAX_MEMBERS} gzip members: the rest not read"]


def test_renames_pair_adjacent_records_of_one_node():
    found = list(fsevents.records(_page(VM), []))
    assert fsevents.renames(found) == {1363988: 1363989, 1363989: 1363988}
    other = [dict(found[0]), dict(found[1], node=1)]
    assert fsevents.renames(other) == {}


def _session(tmp_path, monkeypatch, contents, times):
    index = _index(tmp_path, contents)
    for path, mtime in times.items():
        index.db.execute("UPDATE entries SET mtime = ? WHERE path = ?", (mtime, path))
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    return types.SimpleNamespace(index=index, case_insensitive=True, disk=None,
                                 volume=types.SimpleNamespace(fs_type="apfs", label="1:apfs4"))


def test_the_fsevents_command(tmp_path, monkeypatch):
    first, second = "/.fseventsd/0000000000149fe5", "/.fseventsd/000000000014d08c"
    third = "/.fseventsd/000000000014d08d"
    contents = {first: gzip.compress(_page([(b"Library/x", 1351681, 0x00800011, 5)])),
                second: gzip.compress(_page(VM)), third: gzip.compress(_page(SHUTDOWN, b"1SLD")),
                "/.fseventsd/fseventsd-uuid": b"9B6230CE-A652-488F-956C-6C96EA8DFDBA",
                "/.fseventsd/junk": b"not a page file"}
    session = _session(tmp_path, monkeypatch, contents,
                       {first: 1_793_442_779_600_881_669, second: 1_793_481_550_772_965_312,
                        third: 1_793_481_550_773_236_427})
    result = ops.run_fsevents(session, types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    assert [r["event_id"] for r in rows] == sorted(r["event_id"] for r in rows) and len(rows) == len(VM) + 3
    assert result.summary == {"page_files": 3, "records": len(VM) + 3, "shown": len(VM) + 3, "renames_paired": 1,
                              "pages_1SLD": 2, "pages_3SLD": len(VM) + 1}
    created = next(r for r in rows if r["event_id"] == 1363988)
    assert created == {"event_id": 1363988, "path": "/Users/Shared/fsetest/created.txt",
                       "flags": "created, renamed, modified", "kind": "file", "node": 147029,
                       "rename_pair": "/Users/Shared/fsetest/renamed.txt",
                       "previous_page_written": "2026-10-31T10:32:59.600881669Z",
                       "page_written": "2026-10-31T21:19:10.772965312Z", "page_file": "000000000014d08c",
                       "flags_hex": "00800019", "version": "3SLD"}
    assert rows[0]["previous_page_written"] is None
    assert any("9B6230CE-A652-488F-956C-6C96EA8DFDBA" in n for n in result.notes)
    removed = list(ops.run_fsevents(session, types.SimpleNamespace(flags=["removed"], grep="FSETEST"),
                                    lambda m: None).rows)
    assert [r["path"] for r in removed] == ["/Users/Shared/fsetest/deleted.txt", "/Users/Shared/fsetest/hard.txt",
                                            "/Users/Shared/fsetest/sub"]
    with pytest.raises(ValueError, match="no such flag"):
        ops.run_fsevents(session, types.SimpleNamespace(flags=["deleted"]), lambda m: None)


def test_unprintable_path_bytes_are_escaped(tmp_path, monkeypatch):
    page = "/.fseventsd/0000000000000003"
    session = _session(tmp_path, monkeypatch, {page: gzip.compress(_page([(b"a\x1b\xff", 2, 0x00800001, 9)]))}, {})
    row = next(iter(ops.run_fsevents(session, types.SimpleNamespace(), lambda m: None).rows))
    assert row["path"] == "/a\\x1b\\uDCFF"


def test_cli_and_gui_registration():
    from cdexp import cli
    from cdexp.gui import analysis, server

    args = cli.build_parser().parse_args(["fsevents", "--flag", "removed", "--flag", "renamed", "--grep", "x", "d"])
    assert args.func is cli.cmd_fsevents and args.flags == ["removed", "renamed"] and args.grep == "x"
    assert analysis.KINDS["fsevents"][0] is None and "fsevents" in server.FEATURES
    opts = analysis.Analyses._options("fsevents", {"flags": ["removed"], "path": "/.fseventsd"})
    assert opts.flags == ["removed"] and opts.path == "/.fseventsd"
    with pytest.raises(Exception, match="unknown value"):
        analysis.Analyses._options("fsevents", {"flags": ["deleted"]})


def test_a_volume_with_no_page_files_says_so_as_the_run_starts(tmp_path, monkeypatch):
    """The MCP server's round r1203: agents ran fsevents to learn a volume had no page files. It is said in the run's
    first progress message (an API job's message while it runs), and first among the result's notes."""
    session = _session(tmp_path, monkeypatch, {"/Users/x/a.txt": b"x"}, {})
    said = []
    result = ops.run_fsevents(session, types.SimpleNamespace(), said.append)
    assert said and said[0].startswith("no FSEvents page files in /.fseventsd: there is no such folder on this volume "
                                       "(each volume macOS mounts keeps its own")
    assert list(result.rows) == [] and result.notes[0] == "0 rows: " + said[0]
    assert result.summary["no_rows"] == "not found"


def test_no_rows_says_which_of_four_reasons(tmp_path, monkeypatch):
    """0 rows meant the same words for a volume with no history, one not readable and one read and empty."""
    import json

    page, second = "/.fseventsd/0000000000000003", "/.fseventsd/0000000000000009"
    good = gzip.compress(_page([(b"a", 2, 0x00800001, 9)]))

    def run(contents, options=None, change=None):
        where = tmp_path / str(len(list(tmp_path.iterdir())))
        where.mkdir()
        session = _session(where, monkeypatch, contents, {})
        if change:
            session.index.db.execute(*change)
        result = ops.run_fsevents(session, types.SimpleNamespace(**options or {}), lambda m: None)
        assert not list(result.rows) and result.notes[0].startswith("0 rows: ")
        return result.summary["no_rows"], result.notes[0]
    # the folder there with no page file; its deleted ones told of
    what, said = run({"/.fseventsd/fseventsd-uuid": b"X"})
    assert what == "not found" and "the folder is there and holds fseventsd-uuid;" in said and "deleted" not in said
    what, said = run({"/.fseventsd/fseventsd-uuid": b"X", page: good},
                     change=("UPDATE entries SET deleted = 1 WHERE path = ?", (page,)))
    assert what == "not found" and "1 deleted page file(s) are listed there" in said
    # the folder itself there as a deleted one, with its page files or without: not "no such folder"
    for change, words in (("UPDATE entries SET deleted = 1 WHERE path LIKE '/.fseventsd%'", "; 1 deleted page file(s) are listed in it"),
                          ("UPDATE entries SET deleted = 1, name = 'x' || name WHERE path LIKE '/.fseventsd%'",
                           ", with no page file in it")):
        what, said = run({page: good}, change=(change,))
        assert what == "not found" and "the folder was deleted, and is listed as a deleted one only" + words in said
        assert "no such folder" not in said
    # the folder, or one above it, not readable when the index was made
    for folder in ("/.fseventsd", "/"):
        what, said = run({"/x/a": b"x"}, change=("INSERT OR REPLACE INTO meta VALUES ('unreadable_paths', ?)",
                                                 (json.dumps({folder: "damaged node"}),)))
        assert what == "not read" and "damaged node" in said and "is not known" in said
    # page files there and damaged, one of them empty all the same
    what, said = run({page: b"not gzip", second: gzip.compress(_page([]))})
    assert what == "not read" and "0 not read, 1 damaged or cut short, 1 read whole and empty" in said
    what, said = run({page: good}, change=("UPDATE entries SET size = ? WHERE path = ?", (1 << 40, page)))
    assert what == "not read" and "1 not read, 0 damaged" in said
    # read whole, and empty; and read, with every record outside what was asked
    assert run({page: gzip.compress(_page([]))})[0] == "empty"
    what, said = run({page: good}, {"grep": "nothing like it"})
    assert what == "left out" and "1 FSEvents record(s) read" in said


def test_rows_have_no_reason_for_none(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {"/.fseventsd/0000000000000003": gzip.compress(
        _page([(b"a", 2, 0x00800001, 9)]))}, {})
    result = ops.run_fsevents(session, types.SimpleNamespace(), lambda m: None)
    assert len(list(result.rows)) == 1 and "no_rows" not in result.summary
