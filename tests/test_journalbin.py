"""journal's `recycled` column (cdexp/journalbin.py): what a rename or a delete has to do with a Recycle Bin."""

import struct
import types

import pytest

from cdexp import files, journal, journalbin, ops, recyclebin

BASE = 1_793_000_000                                    # 2026-10-26T07:33:20Z
CLOSE = 0x80000000
CREATE, DELETE, OLD, NEW = 0x100, 0x200, 0x1000, 0x2000
DOCS, BIN = "/Users/a/Documents", "/$Recycle.Bin/S-1-5-21-1-2-3-1001"
docs, binned = (30, 1), (31, 1)


def rec(reason, ref, parent, name, second, attributes=0):
    return journal.Record(second, (BASE + second) * 10**9, reason, ref, parent, name, attributes, 0, 0, 2)


def i_file(path, second) -> bytes:
    """A $I file, version 2 (Windows 10's), for `path` recycled at `second`."""
    filetime = (BASE + second + 11644473600) * 10_000_000
    return struct.pack("<QQQI", 2, 5, filetime, len(path) + 1) + (path + "\0").encode("utf-16-le")


def run(monkeypatch, records, bin_files=None, held=None, folders=((31, 0),), sizes=None, header=(1, 1), **given):
    """The journal's rows over `records`, in a volume whose bin has these record files {name: bytes, or an exception}."""
    live = [(30, DOCS), (31, BIN), (33, "/$Recycle.Bin"), (11, "/$Extend"), (28, "/$Extend/$Deleted")]
    rows = [{"path": f"{BIN}/{name.lstrip('-')}", "name": name.lstrip("-"), "size": (sizes or {}).get(name, len(data) if data else 0),
             "deleted": name.startswith("-"), "_data": data} for name, data in (bin_files or {}).items()]

    def execute(sql, *a):
        if "$I%" in sql:
            return iter(rows)
        if "ref, deleted" in sql:
            return iter(folders if a[0][0] == BIN else [])
        if "parent_path" in sql:
            return iter([(BIN,)] if a else [("/$Recycle.Bin",), ("/Users",)])
        return [(p,) for p in (held or {}).get(a[0][0], [])] if "ref = ?" in sql else live

    def stream(volume, disk, row):
        if row["_data"] is None:
            raise OSError("unreadable")
        return iter([row["_data"]])
    monkeypatch.setattr(journal, "read", lambda volume, disk, log, counts: iter(records))
    monkeypatch.setattr(files, "stream", stream)

    def get(at):
        sequence, flags = header if at == 31 else (1, 1)
        return types.SimpleNamespace(header=types.SimpleNamespace(SequenceNumber=sequence, Flags=flags))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs", fs=types.SimpleNamespace(
        mft=types.SimpleNamespace(get=get))), disk=None,
        index=types.SimpleNamespace(db=types.SimpleNamespace(execute=execute)))
    opts = types.SimpleNamespace(**{**dict(rules=None, ref=None, name=None, reason=None, since=None, until=None,
                                           summary=False, lifecycles=False, under=None), **given})
    result = ops.run_journal(session, opts, lambda m: None)
    return list(result.rows), result


def recycle(ref, name, item, second, attributes=0):
    return [rec(OLD, ref, docs, name, second, attributes), rec(NEW, ref, binned, item, second, attributes),
            rec(NEW | CLOSE, ref, binned, item, second, attributes)]


def test_a_move_into_the_bin_and_the_delete_from_it(monkeypatch):
    """The first rename says it is one; the later FILE_DELETE, under the bin's name, says when and from where the file
    was deleted. The files of a recycled folder have no record of the move: their folder's says it."""
    folder = journal.DIRECTORY
    records = [*recycle((40, 1), "plan.txt", "$RAAAAAA.txt", 5), *recycle((50, 1), "old", "$RBBBBBB", 6, folder),
               rec(DELETE | CLOSE, (40, 1), binned, "$RAAAAAA.txt", 90),
               rec(DELETE | CLOSE, (51, 1), (50, 1), "a.txt", 90), rec(DELETE | CLOSE, (50, 1), binned, "$RBBBBBB", 90, folder),
               rec(DELETE | CLOSE, (60, 1), docs, "plain.txt", 91),
               rec(DELETE | CLOSE, (61, 1), binned, "$IAAAAAA.txt", 91)]
    rows, result = run(monkeypatch, records)
    said = {(r["file"], r["reasons"][0]): r["recycled"] for r in rows}
    assert said["40-1", "RENAME_OLD_NAME"] is None
    assert said["40-1", "RENAME_NEW_NAME"] == f"moved into the Recycle Bin from {DOCS}/plan.txt: the journal's rename of it"
    assert said["40-1", "FILE_DELETE"] == (
        f"deleted from the Recycle Bin, not from where it was kept: it was moved into the bin from {DOCS}/plan.txt at "
        f"2026-10-26T07:33:25.0000000Z (the journal's rename)")
    assert said["51-1", "FILE_DELETE"].endswith(
        f"the folder it lay in ($RBBBBBB) was moved into the bin from {DOCS}/old at 2026-10-26T07:33:26.0000000Z (the "
        f"journal's rename), so it was {DOCS}/old/a.txt")
    assert said["50-1", "FILE_DELETE"].count(f"{DOCS}/old") == 1
    assert said["60-1", "FILE_DELETE"] is None and said["61-1", "FILE_DELETE"] is None      # the bin's own $I file
    assert result.summary["moved_to_bin"] == 2
    csv = "".join(result.renderers["csv"](rows, {}))
    assert csv.splitlines()[0].endswith(",recycled") and "moved into the Recycle Bin from" in csv


def test_a_list_of_deletes_says_the_moves_are_not_in_it(monkeypatch):
    """--reason FILE_DELETE alone gave a download's placeholder of the same name and not the file the user recycled."""
    records = [rec(DELETE | CLOSE, (39, 1), docs, "list.txt", 1), *recycle((40, 1), "list.txt", "$RAAAAAA.txt", 142)]
    rows, result = run(monkeypatch, records, reason=["FILE_DELETE"])
    assert [r["file"] for r in rows] == ["39-1"] and rows[0]["recycled"] is None
    assert any(n.startswith("1 file(s) or folder(s) were moved into a Recycle Bin") for n in result.notes)
    for reason in (None, ["FILE_DELETE", "RENAME_NEW_NAME"], ["FILE_CREATE"]):
        _, result = run(monkeypatch, records, reason=reason)
        assert not any("were moved into a Recycle Bin" in n for n in result.notes)
        assert result.summary["moved_to_bin"] == 1


def test_moves_are_counted_once_each_and_not_those_inside_or_out_of_the_bin(monkeypatch):
    records = [*recycle((40, 1), "a.txt", "$RAAAAAA.txt", 5),
               rec(OLD, (40, 1), binned, "$RAAAAAA.txt", 6), rec(NEW | CLOSE, (40, 1), docs, "a.txt", 6),      # restored
               *recycle((40, 1), "a.txt", "$RCCCCCC.txt", 7),
               rec(OLD, (40, 1), binned, "$RCCCCCC.txt", 8), rec(NEW | CLOSE, (40, 1), binned, "$RDDDDDD.txt", 8)]
    rows, result = run(monkeypatch, records)
    assert result.summary["moved_to_bin"] == 2
    said = [r["recycled"] for r in rows if "RENAME_NEW_NAME" in r["reasons"]]
    assert [bool(s) for s in said] == [True, True, False, True, True, False]


def test_the_bins_own_record_says_it_where_the_journal_no_longer_has_the_move(monkeypatch):
    records = [rec(DELETE | CLOSE, (40, 1), binned, "$RAAAAAA.txt", 90), rec(DELETE | CLOSE, (41, 1), binned, "$RNOREC1.txt", 90),
               rec(OLD, (50, 1), docs, "x", 1, journal.DIRECTORY), rec(DELETE | CLOSE, (51, 1), (50, 1), "in.txt", 91),
               rec(DELETE | CLOSE, (50, 1), binned, "$RBBBBBB", 92, journal.DIRECTORY)]
    rows, _ = run(monkeypatch, records, {"$IAAAAAA.txt": i_file("C:\\Users\\a\\plan.txt", -500),
                                         "-$IAAAAAA.txt": i_file("C:\\an older one", -900),
                                         "-$IBBBBBB": i_file("D:\\old", -400)})
    said = {r["file"]: r["recycled"] for r in rows if "FILE_DELETE" in r["reasons"]}
    assert said["40-1"] == ("deleted from the Recycle Bin, not from where it was kept: it was moved into the bin from "
                            "C:\\Users\\a\\plan.txt at 2026-10-26T07:25:00.0000000Z, by the bin's own record "
                            f"{BIN}/$IAAAAAA.txt; the journal does not have the move")
    assert said["41-1"].endswith("no record of the bin's that was read says where it was before")
    assert "from D:\\old at" in said["51-1"] and "(itself deleted), so it was D:\\old\\in.txt;" in said["51-1"]


def near(monkeypatch, delete=60, renamed=False, made=False, path="C:\\users\\A\\documents\\Plan.txt", **more):
    records = [rec(DELETE | CLOSE, (40, 1), docs, "plan.txt", delete)]
    if made:
        records.insert(0, rec(CREATE | CLOSE, (77, 1), binned, "$RAAAAAA.txt", 1))
    if renamed:             # the bin's item is another file, renamed there after this one's delete
        records += recycle((88, 1), "plan.txt", "$RAAAAAA.txt", delete + 2)
    rows, result = run(monkeypatch, records, {"$IAAAAAA.txt": i_file(path, 0)}, **more)
    return next(r for r in rows if r["file"] == "40-1"), result


def test_a_delete_with_no_rename_beside_a_bin_record_of_its_path_is_perhaps_a_move(monkeypatch):
    row, _ = near(monkeypatch)
    assert row["recycled"].startswith("perhaps a move into the Recycle Bin, not certain: the bin's record")
    assert "60 s before this delete" in row["recycled"] and "Another file of the same path may be" in row["recycled"]
    assert "a file made under it" not in row["recycled"]
    assert "a file made under it (77-1), as a copy" in near(monkeypatch, made=True)[0]["recycled"]
    assert "3 s after this delete" in near(monkeypatch, delete=-3)[0]["recycled"]
    for nothing in (dict(delete=61), dict(delete=-61), dict(renamed=True), dict(path="C:\\Users\\a\\Plan.txt")):
        assert near(monkeypatch, **nothing)[0]["recycled"] is None, nothing
    (life, *_), _ = run(monkeypatch, [rec(DELETE | CLOSE, (40, 1), docs, "plan.txt", 3)],
                        {"$IAAAAAA.txt": i_file("C:\\Users\\a\\Documents\\plan.txt", 0)}, lifecycles=True)
    assert life["deleted_as"].startswith("deleted; perhaps a move into the Recycle Bin, not certain")


def test_what_could_not_be_read_is_said(monkeypatch):
    gone = [rec(DELETE | CLOSE, (40, 1), binned, "$RAAAAAA.txt", 90)]
    rows, result = run(monkeypatch, gone, {"$IAAAAAA.txt": None, "$IBBBBBB.txt": b"junk"})
    assert rows[0]["recycled"].startswith("deleted from inside the Recycle Bin;")
    assert any("2 of the Recycle Bin's record files" in n for n in result.notes)
    monkeypatch.setattr(journalbin, "MAX_RECORD_FILES", 1)
    _, result = run(monkeypatch, gone, {"$IAAAAAA.txt": i_file("C:\\a", 0), "$IBBBBBB.txt": i_file("C:\\b", 0)})
    assert any("past the first 1" in n for n in result.notes)

    def broken():
        raise OSError("no index")
    moves = journalbin.Moves(broken, None, None, lambda path: None, str)
    assert moves.said(gone[0], "/a.txt", None, {}) is None and "could not be read" in moves.notes[0]


ELSEWHERE = (32, 1)


@pytest.mark.parametrize("parent", [ELSEWHERE, (31, 9)], ids=["another folder", "an earlier folder of the bin's segment"])
def test_a_namesake_outside_the_bin_hides_nothing(monkeypatch, parent):
    """Review, 2026-12-23: names were kept without their folder, so a file anywhere given the item's name (which any user
    can do) took away the row's "perhaps a move into the Recycle Bin"."""
    decoy = [rec(OLD, (90, 1), docs, "x", 1), rec(NEW | CLOSE, (90, 1), parent, "$RAAAAAA.txt", 1),
             rec(CREATE | CLOSE, (91, 1), parent, "$RAAAAAA.txt", 2)]
    rows, _ = run(monkeypatch, [*decoy, rec(DELETE | CLOSE, (40, 1), docs, "plan.txt", 60)],
                  {"$IAAAAAA.txt": i_file("C:\\Users\\a\\Documents\\plan.txt", 0)})
    said = next(r for r in rows if r["file"] == "40-1")["recycled"]
    assert said.startswith("perhaps a move") and f"no rename to its name there, {BIN}/$RAAAAAA.txt" in said
    assert "a file made under it" not in said


def test_names_outside_the_bin_do_not_use_up_the_limit(monkeypatch):
    monkeypatch.setattr(journalbin, "MAX_NAMES", 1)
    decoys = [rec(NEW | CLOSE, (90 + n, 1), ELSEWHERE, f"$RDECOY{n}", 1) for n in range(5)]
    rows, _ = run(monkeypatch, [*decoys, rec(DELETE | CLOSE, (40, 1), docs, "plan.txt", 3)],
                  {"$IAAAAAA.txt": i_file("C:\\Users\\a\\Documents\\plan.txt", 0)})
    assert "the journal has no rename to its name there" in next(r for r in rows if r["file"] == "40-1")["recycled"]


def test_the_row_says_where_a_limit_leaves_it_untold(monkeypatch):
    monkeypatch.setattr(journalbin, "MAX_NAMES", 0)
    said = near(monkeypatch, renamed=True)[0]["recycled"]
    assert said.startswith("perhaps") and "cannot be told: it has more than 0 names in the bin" in said
    rows, _ = run(monkeypatch, [*recycle((41, 1), "q", "$RQQQQQQ", 1), rec(DELETE | CLOSE, (40, 1), binned, "$RAAAAAA.txt", 90)])
    assert "cannot be told: it has more than 0 names" in rows[-1]["recycled"]
    assert "the journal does not have the move" not in rows[-1]["recycled"]


def test_a_bin_folder_the_index_cannot_place_is_said(monkeypatch):
    assert "the index does not have that folder's own record" in near(monkeypatch, folders=())[0]["recycled"]
    rows, _ = run(monkeypatch, [rec(DELETE | CLOSE, (40, 1), binned, "$RAAAAAA.txt", 90)], folders=())
    assert "does not have that folder" in rows[0]["recycled"] and "does not have the move" not in rows[0]["recycled"]


@pytest.mark.parametrize("header,sequence,said", [
    ((2, 0), 1, None), ((1, 0), 1, None),               # freed: its number is one more than its records', or the same
    ((1, 0), 0xFFFF, None),                             # and 1 comes after 0xFFFF
    ((5, 0), 1, "the journal has no rename to its name there"),         # another folder's, long before
    ((2, 1), 1, "may belong to another folder that had the same MFT segment"),      # another file's now: not known
    ((None, 0), 1, "may belong to another folder that had the same MFT segment"),
], ids=["one more", "same", "wrapped", "earlier folder", "reused", "unreadable"])
def test_a_deleted_bin_folders_sequence_comes_from_its_mft_record(monkeypatch, header, sequence, said):
    """Review, 2026-12-23: any folder that had a deleted bin folder's segment counted as it, and hid the row."""
    there = (31, sequence)
    records = [rec(DELETE | CLOSE, (40, 1), docs, "plan.txt", 60), rec(NEW | CLOSE, (88, 1), there, "$RAAAAAA.txt", 62)]
    rows, _ = run(monkeypatch, records, {"$IAAAAAA.txt": i_file("C:\\Users\\a\\Documents\\plan.txt", 0)},
                  folders=((31, 1),), header=header)
    row = next(r for r in rows if r["file"] == "40-1")["recycled"]
    assert row is None if said is None else row.startswith("perhaps") and said in row


def test_a_rename_perhaps_of_another_folder_is_not_called_missing(monkeypatch):
    rows, _ = run(monkeypatch, [rec(CREATE | CLOSE, binned, (33, 1), BIN.rsplit("/", 1)[1], 0, journal.DIRECTORY),
                                rec(NEW | CLOSE, (40, 1), binned, "$RAAAAAA.txt", 1),
                                rec(DELETE | CLOSE, (40, 1), binned, "$RAAAAAA.txt", 90)], folders=((31, 1),), header=(2, 1))
    assert "may belong to another folder" in rows[-1]["recycled"] and "does not have the move" not in rows[-1]["recycled"]


def test_records_of_one_path_past_those_looked_at_are_said(monkeypatch):
    """64 items renamed into the bin (other files), and one past them that was not looked at."""
    monkeypatch.setattr(journalbin, "NEAR_ITEMS", 2)
    names = ["$RAAAAAA.txt", "$RBBBBBB.txt", "$RCCCCCC.txt"]
    records = [r for n, name in enumerate(names[:2]) for r in recycle((70 + n, 1), "plan.txt", name, 1)]
    for count, expected in ((2, None), (3, "not known whether this was a move into the Recycle Bin: 1 more")):
        rows, _ = run(monkeypatch, [*records, rec(DELETE | CLOSE, (40, 1), docs, "plan.txt", 3)],
                      {n.replace("$R", "$I"): i_file("C:\\Users\\a\\Documents\\plan.txt", 0) for n in names[:count]})
        said = next(r for r in rows if r["file"] == "40-1")["recycled"]
        assert said is None if expected is None else said.startswith(expected)


def test_a_rename_with_no_old_name_is_not_called_missing(monkeypatch):
    """The journal begins between the rename's two records."""
    rows, _ = run(monkeypatch, [rec(NEW | CLOSE, (40, 1), binned, "$RAAAAAA.txt", 1),
                                rec(DELETE | CLOSE, (40, 1), binned, "$RAAAAAA.txt", 90)])
    assert "the journal has a rename to its name in the bin, but not where from" in rows[-1]["recycled"]


def test_record_files_are_read_within_bounds_whatever_size_the_disk_gives(monkeypatch):
    """Review, 2026-12-23: the size check trusted the size the disk states."""
    pulled = []

    def endless(row):
        while True:
            pulled.append(1)
            assert len(pulled) < 5000, "read on past the limit"
            yield b"x" * 1024
    reader = recyclebin.Reader(endless)
    with pytest.raises(ValueError, match="more than 65536 bytes, though the disk gives 544"):
        reader.read({"name": "$IAAAAAA.txt", "size": 544})
    assert len(pulled) == 65
    with pytest.raises(ValueError, match="larger than any such file"):
        reader.read({"name": "$IAAAAAA.txt", "size": 70_000})
    monkeypatch.setattr(recyclebin, "MAX_INFO2", 200 * 1024)            # INFO2's own limit
    with pytest.raises(ValueError, match="more than 204800 bytes"):
        reader.read({"name": "INFO2", "size": 0})
    assert reader.used == (65 + 201) * 1024                             # what failed was read too
    with pytest.raises(recyclebin.PastBudget):
        recyclebin.Reader(endless, 10 * 1024).read({"name": "$IAAAAAA.txt", "size": 0})


def test_all_record_files_together_have_a_limit_and_a_note_says_what_it_left(monkeypatch):
    real = recyclebin.Reader
    monkeypatch.setattr(recyclebin, "Reader", lambda stream: real(stream, 100))
    rows, result = run(monkeypatch, [rec(DELETE | CLOSE, (40, 1), binned, f"${'R'}AAAAAA.txt", 90),
                                     rec(DELETE | CLOSE, (41, 1), binned, "$RCCCCCC.txt", 90)],
                       {f"$I{c * 6}.txt": i_file(f"C:\\{c}.txt", 0) for c in "ABCD"})
    assert "C:\\A.txt" in rows[0]["recycled"] and "no record of the bin's that was read" in rows[1]["recycled"]
    assert any(n.startswith("recycled: 2 of the Recycle Bin's record files (INFO2, $I) were not read") for n in result.notes)


def test_the_bins_records_are_read_only_when_needed(monkeypatch):
    def never():
        raise AssertionError("read")
    moves = journalbin.Moves(never, None, None, lambda path: None, str)
    assert moves.said(rec(CREATE, (1, 1), docs, "a", 1), "/a", None, {}) is None and moves._items is None


@pytest.mark.parametrize("path,same", [("C:\\Users\\A\\x.TXT", "/users/a/x.txt"), ("\\\\srv\\share\\x", "/srv/share/x"),
                                       (None, "/"), ("D:/a", "/a")])
def test_a_records_path_is_compared_without_its_drive(path, same):
    assert journalbin.same_path(path) == same


def test_path_now_of_a_junction(monkeypatch):
    """The index lists a junction or a symbolic link as its own kind: on two real Windows 7 volumes 336 records of files
    still there had no path_now."""
    rows, _ = run(monkeypatch, [rec(0x100000, (66, 1), docs, "My Music", 1)], held={66: [f"{DOCS}/My Music"]})
    assert rows[0]["path_now"] == f"{DOCS}/My Music"


def test_many_records_of_one_path_cost_a_delete_little(monkeypatch):
    """Crafted: a bin of 3,000 records of one path, and 3,000 deletes of it, hours apart from them and beside them."""
    import time
    entry = i_file("C:\\Users\\a\\Documents\\plan.txt", 0)
    looked = []
    real = journalbin.cli._time_full
    monkeypatch.setattr(journalbin.cli, "_time_full", lambda *a, **k: looked.append(1) or real(*a, **k))
    began = time.monotonic()
    rows, _ = run(monkeypatch, [rec(DELETE | CLOSE, (100 + n, 1), docs, "plan.txt", n * 3) for n in range(3000)],
                  {f"$I{n:06}.txt": entry for n in range(3000)})
    said = [r["recycled"] for r in rows if r["recycled"]]
    assert sum(s.startswith("perhaps") for s in said) == 21 and time.monotonic() - began < 30
    # a little later than 60 s after those looked at, one not looked at may still be nearer: said, not left out
    assert all(s.startswith("not known whether") for s in said[21:]) and len(said) < 60
