"""recycle-bin's `folder_was_empty` (cdexp/binfolders.py): was a recycled folder, empty now or gone, empty when it was
deleted. Real check, 2026-12-23: the four recycled folders of the CFReDS Data Leakage PC's volume, with their $I sizes
taken as 0 and no shadow copies, were each found not empty by the journal alone (2, 4, 6 and 3 files), as the sizes say."""

import io
import struct
import types

import pytest

from cdexp import binfolders, files, indexslack, journal, logfile, ops, recyclebin
from cdexp.index import Index

NS = 10**9
T = 1_793_000_000
CLOSE = 0x80000000
CREATE, DELETE, OLD, NEW, LINK = 0x100, 0x200, 0x1000, 0x2000, 0x10000
SID = "S-1-5-21-1-2-3-1001"
BIN = f"/$Recycle.Bin/{SID}"
FOLDER = (50, 3)
WANTED = "$RAAAAAA"


def rec(reason, ref, parent, name, second=20, attributes=0):
    return journal.Record(second, (T + second) * NS, reason, ref, parent, name, attributes, 0, 0, 2)


def own(reason, parent, name, second=20):
    return rec(reason, FOLDER, parent, name, second, journal.DIRECTORY)


MOVE = [own(OLD, (80, 1), "work", 10), own(NEW, (71, 1), WANTED, 10), own(NEW | CLOSE, (71, 1), WANTED, 10)]
PURGE = [own(DELETE | CLOSE, (71, 1), WANTED, 90)]


def told(records, live=False, deleted_ns=(T + 10) * NS, gone=lambda parent: False):
    folder = binfolders.Folder((71, WANTED.lower()), WANTED.lower(), deleted_ns)
    binfolders.follow(records, {FOLDER: folder}, gone)
    return folder.said(live)


def child(reason, name="a.txt", ref=(60, 1), second=50, parent=FOLDER):
    return rec(reason, ref, parent, name, second)


def test_a_file_that_left_it_after_the_move_was_in_it():
    for reason in (DELETE | CLOSE, OLD):
        empty, basis = told([*MOVE, child(reason), *PURGE])
        assert empty is False and "1 file(s) or folder(s)" in basis and basis.endswith("not put there after: a.txt")
    _, basis = told([*MOVE, *(child(DELETE | CLOSE, f"f{n}", (60 + n, 1)) for n in range(5)), *PURGE])
    assert "has 5 file(s)" in basis and basis.endswith("f0, f1, f2 and 2 more")
    # deleted with its reasons gathered since it was changed: one file, once
    assert "has 1 file(s)" in told([*MOVE, child(DELETE), child(DELETE | CLOSE), *PURGE])[1]


def test_nothing_that_left_it_means_it_was_empty():
    assert told([*MOVE, *PURGE]) == (True, "the change journal has its move into the bin and its deletion there, which "
                                           "takes an empty folder, and nothing taken out of it between")
    empty, basis = told(MOVE, live=True)
    assert empty is True and basis.startswith("it is empty now")
    assert told(MOVE)[0] is None and "but not its deletion" in told(MOVE)[1]       # gone, and no record of when


@pytest.mark.parametrize("records", [
    [child(CREATE), child(CREATE | DELETE | CLOSE)],                    # made in the bin and deleted there
    [child(NEW), child(DELETE | CLOSE)],                                # moved into it there
    [child(CREATE | DELETE | CLOSE)],                                   # made and deleted: its last record only
    [child(DELETE | CLOSE, parent=(50, 2))],                            # an earlier folder of the same MFT segment
], ids=["made", "moved in", "gathered", "earlier folder"])
def test_what_was_not_in_it_at_the_move_does_not_count(records):
    assert told([*MOVE, *records, *PURGE])[0] is True


def test_what_left_before_the_move_does_not_count():
    assert told([child(CREATE | CLOSE, second=5), child(DELETE | CLOSE, second=6), *MOVE, *PURGE])[0] is True
    # with the folder recycled, restored and recycled again, the last move is the one
    back = [own(OLD, (71, 1), WANTED, 30), own(NEW | CLOSE, (80, 1), "work", 30)]
    again = [own(OLD, (80, 1), "work", 40), own(NEW | CLOSE, (71, 1), WANTED, 40)]
    assert told([*MOVE, *back, child(DELETE | CLOSE, second=35), *again, *PURGE])[0] is True
    empty, basis = told([*MOVE, *back, child(DELETE | CLOSE, second=35)])
    assert empty is None and "moved out of the bin again" in basis


def test_a_journal_that_begins_after_the_move_can_say_no_but_not_yes():
    assert told([child(DELETE | CLOSE), *PURGE])[0] is False
    assert told([child(DELETE | CLOSE, second=10), *PURGE])[0] is None          # not after the bin's own time
    assert told([child(DELETE | CLOSE), *PURGE], deleted_ns=None)[0] is None
    empty, basis = told(PURGE)
    assert empty is None and "does not have its move" in basis


def test_a_hard_link_leaves_it_untold():
    empty, basis = told([*MOVE, child(LINK | CLOSE), *PURGE])
    assert empty is None and "hard link" in basis
    assert told([*MOVE, child(LINK | CLOSE), child(DELETE | CLOSE, "b", (61, 1)), *PURGE])[0] is False


def test_files_past_the_limit_on_all_folders_leave_it_untold():
    """Review, 2026-12-23: the limit was one for each folder, with none for all. And a file that came into the folder but
    was not kept must not count, when it leaves, as one that was in it."""
    other = (51, 3)

    def two(limit, records):
        room = binfolders.Room(limit)
        folders = {FOLDER: binfolders.Folder((71, WANTED.lower()), WANTED.lower(), None, room=room),
                   other: binfolders.Folder((71, "$rbbbbbb"), "$rbbbbbb", None, room=room)}
        binfolders.follow(records, folders)
        return folders[FOLDER].said(False), folders[other].said(False)
    moves = [*MOVE, rec(NEW | CLOSE, other, (71, 1), "$RBBBBBB", 10)]
    purge = [*PURGE, rec(DELETE | CLOSE, other, (71, 1), "$RBBBBBB", 90)]
    comes = [child(CREATE, "n1", (60, 1)), child(CREATE, "n2", (61, 1), parent=other)]
    leaves = [child(DELETE | CLOSE, "n2", (61, 1), parent=other)]
    assert [e for e, _ in two(2, [*moves, *comes, *leaves, *purge])] == [True, True]
    (one, _), (more, basis) = two(1, [*moves, *comes, *leaves, *purge])
    assert one is True and more is None and "more files came and went" in basis
    empty, basis = two(1, [*moves, *(child(DELETE | CLOSE, f"o{n}", (62 + n, 1)) for n in range(3)), *purge])[0]
    assert empty is False and "has at least 1 file(s)" in basis


def test_windows_10_deletes_by_a_rename_into_extend_deleted():
    away = [own(OLD, (71, 1), WANTED, 90), own(NEW | CLOSE, (28, 1), "0032000000", 90),
            rec(DELETE | CLOSE, FOLDER, (28, 1), "0032000000", 91, journal.DIRECTORY)]
    assert told([*MOVE, *away], gone=lambda parent: parent[0] == 28)[0] is True
    assert told([*MOVE, *away])[0] is None                              # to any other folder: moved out of the bin


def op(redo, record, parent=None, name="", namespace=1):
    return logfile.Operation(1, 1, redo, "", record=record, parent=parent, name=name, namespace=namespace)


KEY = (50, WANTED.lower())
INTO = op("AddIndexEntryAllocation", 50, 71, WANTED)
OUT, ADDED = op("DeleteIndexEntryRoot", 60, 50, "a.txt"), op("AddIndexEntryRoot", 60, 50, "a.txt")


@pytest.mark.parametrize("operations,names", [
    ([INTO, op("DeleteIndexEntryRoot", 60, 50, "A~1.TXT", 2), OUT], ["a.txt"]),
    ([INTO, OUT, OUT], ["a.txt"]),
    ([OUT, INTO], None), ([OUT], None), ([INTO, ADDED, OUT], None),
    ([INTO, op("DeleteIndexEntryRoot", 60, 51, "a.txt")], None),
    ([INTO, op("DeallocateFileRecordSegment", 50), OUT], None),             # the segment is another file's after
    ([INTO, OUT, ADDED], None),                                             # moved within the index: still in it
    ([INTO, OUT, INTO], ["a.txt"]),                                         # the folder's entry again, not a new move
    ([INTO, OUT, op("DeleteIndexEntryAllocation", 50, 71, WANTED), INTO], None),
    ([INTO, op("DeleteIndexEntryAllocation", 50, 71, WANTED), op("AddIndexEntryRoot", 50, 80, "work"), OUT], None),
], ids=["taken out", "twice", "before", "no move", "added after", "another folder", "freed", "entry moved", "listed twice",
        "moved again", "moved out"])
def test_logfile_names_what_was_taken_out_after_the_move(operations, names):
    assert binfolders.taken_out(operations).get(KEY) == names


def test_logfile_is_gone_over_once_for_all_folders_and_within_a_limit():
    """Review, 2026-12-23: one pass was made for each bin record, whose number whoever writes the disk chooses."""
    passes = []

    def operations():
        passes.append(1)
        for n in range(50):
            yield op("AddIndexEntryAllocation", 100 + n, 71, f"$R{n:06}")
            yield op("DeleteIndexEntryRoot", 1000 + n, 100 + n, f"f{n}")
    found = binfolders.taken_out(operations())
    assert len(found) == 50 and found[149, "$r000049"] == ["f49"] and passes == [1]
    assert len(binfolders.taken_out(operations(), binfolders.Room(20))) == 10
    # a file that came in past the limit does not count as one that was in it
    assert binfolders.taken_out([INTO, ADDED, OUT], binfolders.Room(1)) == {}


def i_file(path, size):
    return struct.pack("<QQQI", 2, size, (T + 10 + 11644473600) * 10_000_000, len(path) + 1) + (path + "\0").encode("utf-16-le")


def listed(tmp_path, monkeypatch, records=(), size=0, extra=(), operations=(), fs_type="ntfs", slack=(), notes=None, log_bytes=b"", missing=(), summary=None):
    """The one row for a folder recycled as $RAAAAAA, from an index with `extra` rows beside its $I file."""
    data = i_file("C:\\work", size)
    rows = [("/", None, "", "dir", 0, 5, 0), ("/$Recycle.Bin", "/", "$Recycle.Bin", "dir", 0, 70, 0),
            (BIN, "/$Recycle.Bin", SID, "dir", 0, 71, 0), ("/$Extend/$Deleted", "/$Extend", "$Deleted", "dir", 0, 28, 0),
            (f"{BIN}/$IAAAAAA", BIN, "$IAAAAAA", "file", len(data), 100, 0), *extra]
    index = Index(tmp_path / "i")
    index._reset()
    index._insert(rows)
    index._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([data]))
    monkeypatch.setattr(logfile, "read", lambda fh: logfile.Log((2, 0), 0, 4096, [], broken=int(bool(missing)), missing=list(missing)))
    monkeypatch.setattr(logfile, "operations", lambda *a: list(operations))
    monkeypatch.setattr(indexslack, "scan_directory", slack if callable(slack) else lambda fs, ref, limit: list(slack))
    reads = []

    def read(volume, disk, log, counts):
        reads.append(1)
        if records is None:
            raise OSError("no journal")
        return iter(records)
    monkeypatch.setattr(journal, "read", read)
    def get(at):
        return types.SimpleNamespace(header=types.SimpleNamespace(SequenceNumber=3 if at == 50 else 1, Flags=1),
                                     open=lambda: io.BytesIO(log_bytes))
    fs = types.SimpleNamespace(cluster_size=4096, _record_size=1024, mft=types.SimpleNamespace(get=get))
    session = types.SimpleNamespace(index=index, case_insensitive=True, disk=None, volume=types.SimpleNamespace(
        fs_type=fs_type, label="0", fs=fs))
    result = ops.run_recycle_bin(session, types.SimpleNamespace(), lambda m: None)
    (row,) = result.rows
    if notes is not None:
        notes += result.notes
    if summary is not None:
        summary.update(result.summary)
    return row, len(reads)


def test_records_not_read_again_are_said(tmp_path, monkeypatch):
    monkeypatch.setattr(recyclebin, "MAX_RECORD_BYTES", 0)
    real = recyclebin.Reader
    monkeypatch.setattr(recyclebin, "Reader", lambda stream: real(stream, 0))
    notes = []
    row, _ = listed(tmp_path, monkeypatch, [child(DELETE | CLOSE), *PURGE], notes=notes)
    assert row["folder_was_empty"].startswith("cannot be told") and any("were not read again" in n for n in notes)


LIVE = (f"{BIN}/{WANTED}", BIN, WANTED, "dir", 0, 50, 0)


def test_the_rows_say_it(tmp_path, monkeypatch):
    row, _ = listed(tmp_path, monkeypatch, [*MOVE, child(DELETE | CLOSE), *PURGE])
    assert row["folder_was_empty"].startswith("no: the change journal has 1 file(s)") and row["purged"] is True
    assert listed(tmp_path, monkeypatch, [*MOVE, *PURGE])[0]["folder_was_empty"].startswith("yes: the change journal")
    assert listed(tmp_path, monkeypatch, MOVE, extra=[LIVE])[0]["folder_was_empty"].startswith("yes: it is empty now")
    row, _ = listed(tmp_path, monkeypatch, MOVE, extra=[LIVE, (f"{BIN}/{WANTED}/a", f"{BIN}/{WANTED}", "a", "file", 0, 61, 0)])
    assert row["folder_was_empty"] == "no: it holds 1 file(s) or folder(s) now"


def test_the_records_size_is_enough_and_costs_no_second_pass(tmp_path, monkeypatch):
    row, reads = listed(tmp_path, monkeypatch, [*MOVE, *PURGE], size=8)
    assert row["folder_was_empty"] == "no: its $I record gives 8 bytes, the size of everything in it" and reads == 1
    assert listed(tmp_path, monkeypatch, [*MOVE, *PURGE])[1] == 2


def test_an_item_that_is_a_file_or_not_known_to_be_a_folder_has_none(tmp_path, monkeypatch):
    file = (f"{BIN}/{WANTED}", BIN, WANTED, "file", 0, 50, 0)
    assert listed(tmp_path, monkeypatch, [], extra=[file])[0]["folder_was_empty"] is None
    assert listed(tmp_path, monkeypatch, [])[0]["folder_was_empty"] is None
    gone = [rec(DELETE | CLOSE, FOLDER, (71, 1), WANTED, 90)]                   # a file by its attributes
    assert listed(tmp_path, monkeypatch, gone)[0]["folder_was_empty"] is None


def test_where_nothing_tells_it_says_so_with_what_there_is(tmp_path, monkeypatch):
    said = listed(tmp_path, monkeypatch, PURGE)[0]["folder_was_empty"]
    assert said.startswith("cannot be told: its $I record gives 0 bytes, so it was empty or held only empty files")
    assert "does not have its move into the bin" in said and "$LogFile shows nothing" in said
    assert "the change journal could not be read" in listed(tmp_path, monkeypatch, None, extra=[LIVE])[0]["folder_was_empty"]
    out = [op("AddIndexEntryAllocation", 50, 71, WANTED), op("DeleteIndexEntryRoot", 60, 50, "a.txt")]
    assert listed(tmp_path, monkeypatch, PURGE, operations=out)[0]["folder_was_empty"].startswith("no: $LogFile has a.txt")
    # names it once held, with no time: said, and no answer made of them
    old = (f"{BIN}/{WANTED}/old.txt", f"{BIN}/{WANTED}", "old.txt", "file", 0, 61, 1)
    hits = [types.SimpleNamespace(name=n, parent_seq=seq, namespace=ns)
            for n, seq, ns in (("in-slack", 3, 1), ("of an earlier folder", 2, 1), ("IN-SLA~1", 3, 2))]
    said = listed(tmp_path, monkeypatch, [], extra=[LIVE, old], slack=hits)[0]["folder_was_empty"]
    assert said.startswith("cannot be told:") and "it held old.txt, in-slack at some time" in said
    # FAT has no journal and no $LogFile: not named
    said = listed(tmp_path, monkeypatch, None, extra=[LIVE], fs_type="fat")[0]["folder_was_empty"]
    assert said.startswith("cannot be told:") and "journal" not in said and "$LogFile" not in said


def test_logfile_past_its_limit_is_not_read_and_the_row_says_so(tmp_path, monkeypatch):
    from cdexp.analyses import recovery

    monkeypatch.setattr(recovery, "MAX_LOGFILE", 1 << 20)
    out = [INTO, OUT]
    notes = []
    assert "$LogFile has a.txt" in listed(tmp_path, monkeypatch, PURGE, operations=out,
                                          log_bytes=bytes(1 << 20))[0]["folder_was_empty"]
    said = listed(tmp_path, monkeypatch, PURGE, operations=out, log_bytes=bytes((1 << 20) + 1),
                  notes=notes, summary=(summary := {}))[0]["folder_was_empty"]
    assert summary["log_damage"] == logfile.NOT_READ
    assert said.startswith("cannot be told") and "$LogFile was not read: it is larger than 1 MiB" in said
    assert "shows nothing" not in said and any(n.startswith("$LogFile was not read") for n in notes)


def test_a_damaged_logfile_does_not_say_that_nothing_was_added_after(tmp_path, monkeypatch):
    notes = []
    said = listed(tmp_path, monkeypatch, PURGE, operations=[INTO, OUT], missing=[(1, 3)], notes=notes, summary=(summary := {}))[0]["folder_was_empty"]
    assert summary["log_damage"]["broken_pages"] == 1 and summary["log_damage"]["not_read"] is False
    assert said.startswith("cannot be told") and "$LogFile has a.txt taken out" in said and "an add after that can be" in said
    assert any("1 log page(s) of the $LogFile are damaged" in n for n in notes)
    # what is missing is older than the folder's name in the bin (LSN 1 here): it can hold no add of that name after it
    said = listed(tmp_path, monkeypatch, PURGE, operations=[INTO, OUT], missing=[(0, 2)])[0]["folder_was_empty"]
    assert said.startswith("no: $LogFile has a.txt taken out") and said.endswith("not added after")
    listed(tmp_path, monkeypatch, PURGE, operations=[INTO, OUT], summary=(summary := {}))
    assert summary["log_damage"] is None
    listed(tmp_path, monkeypatch, [*MOVE, *PURGE], summary=(summary := {}))          # the journal answers: the log is not read
    assert "log_damage" not in summary
    said = listed(tmp_path, monkeypatch, PURGE, missing=[(1, 3)])[0]["folder_was_empty"]
    assert "shows nothing taken out of it after, though not all of the log can be read" in said


def test_folders_past_the_limit_are_not_followed_and_the_row_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(binfolders, "MAX_FOLDERS", 0)
    notes = []
    said = listed(tmp_path, monkeypatch, [*MOVE, *PURGE], notes=notes)[0]["folder_was_empty"]
    assert said.startswith("cannot be told") and "being past the first 0 recycled folders" in said
    assert any("for 1 more it says it cannot be told" in n for n in notes)


def test_only_folders_a_bin_record_names_are_followed(tmp_path, monkeypatch):
    seen = []
    real = binfolders.follow
    monkeypatch.setattr(binfolders, "follow", lambda records, wanted, gone: seen.append(set(wanted)) or real(records, wanted, gone))
    others = [rec(NEW | CLOSE, (200 + n, 1), (71, 1), f"$RX{n}", 5, journal.DIRECTORY) for n in range(5)]
    listed(tmp_path, monkeypatch, [*others, *MOVE, *PURGE])
    assert seen == [{FOLDER}]


def test_a_folder_of_an_earlier_folder_of_the_bins_segment_is_not_the_item(tmp_path, monkeypatch):
    stray = [rec(NEW | CLOSE, (66, 1), (71, 9), WANTED, 95, journal.DIRECTORY)]
    assert listed(tmp_path, monkeypatch, [*MOVE, *PURGE, *stray])[0]["folder_was_empty"].startswith("yes")


def test_the_index_slack_is_looked_at_within_limits(tmp_path, monkeypatch):
    limits = []

    def scan(fs, ref, limit):
        limits.append((limit.bytes, limit.hits))
        limit.stopped, limit.read = True, 7
        return []
    said = listed(tmp_path, monkeypatch, [], extra=[LIVE], slack=scan)[0]["folder_was_empty"]
    assert limits == [(4 << 20, 1000)] and "not all of the names in its index's slack" in said


def test_a_scan_of_a_directory_stops_at_its_limits():
    """The bytes are not read past the limit, and the hits kept are no more than it says."""
    def entry(n, parent=50):
        name = f"file{n:03}"
        time_ = (T + 11644473600) * 10_000_000
        key = struct.pack("<QQQQQQQIIBB", parent | 3 << 48, *[time_] * 4, 8, 5, 0, 0, len(name), 1) + name.encode("utf-16-le")
        return (struct.pack("<QHHI", 60 + n | 1 << 48, 16 + len(key) + 7 & ~7, len(key), 0) + key).ljust(16 + len(key) + 7 & ~7, b"\0")
    block = (bytes(0x40) + b"".join(entry(n) for n in range(20))).ljust(4096, b"\0")
    asked = []

    class Stream:
        def __init__(self, data):
            self.data = data

        def read(self, n=-1):
            asked.append(n)
            return self.data if n < 0 else self.data[:n]
    streams = {"INDEX_ALLOCATION": block * 8, "INDEX_ROOT": struct.pack("<III", 0, 0, 4096) + bytes(4), "BITMAP": b"\0"}
    record = types.SimpleNamespace(open=lambda name, kind: Stream(streams[kind.name]))
    fs = types.SimpleNamespace(cluster_size=4096, mft=types.SimpleNamespace(get=lambda at: record))
    every = indexslack.scan_directory(fs, 50)
    assert len(every) == 20 and every[0].copies == 8
    asked.clear()
    limit = indexslack.Limit(2 * 4096, 1000)
    hits = indexslack.scan_directory(fs, 50, limit=limit)
    assert (len(hits), hits[0].copies, limit.stopped, limit.read) == (20, 2, True, 8192) and asked[0] == 8193
    limit = indexslack.Limit(1 << 20, 5)
    assert len(indexslack.scan_directory(fs, 50, limit=limit)) == 5 and limit.stopped
    limit = indexslack.Limit(8 * 4096, 20)
    assert len(indexslack.scan_directory(fs, 50, limit=limit)) == 20 and not limit.stopped


def test_a_record_file_is_read_no_further_than_its_kinds_limit():
    pulled = []
    pieces = (pulled.append(1) or b"x" * 1024 for _ in range(500))
    with pytest.raises(ValueError, match="more than 65536 bytes"):
        recyclebin.within(pieces, recyclebin.MAX_I_FILE)
    assert len(pulled) == 65 and recyclebin.within([b"a", b"b"], 2) == b"ab"


def test_an_item_windows_10_purged_is_not_called_restored(tmp_path, monkeypatch):
    """It is deleted by a rename into $Extend\\$Deleted first, which read "renamed out of the bin ...: restored, or
    moved out", with purged false."""
    away = [own(OLD, (71, 1), WANTED, 90), own(NEW | CLOSE, (28, 1), "0032000000", 90)]
    row, _ = listed(tmp_path, monkeypatch, [*MOVE, *away])
    assert row["purged"] is True and row["removed_how"].startswith("purged: the change journal's rename of it into /$Extend")
    assert row["removed"].startswith("2026-10-26T07:34:50")


def test_a_file_not_kept_is_not_one_that_was_in_it_once_there_is_room_again():
    room = binfolders.Room(0)
    folder = binfolders.Folder((71, WANTED.lower()), WANTED.lower(), None, room=room)
    folder.begin()
    folder.child((60, 1), "a.txt", CREATE, None)
    room.free = 5                       # another folder, recycled again, gave its own back
    folder.child((60, 1), "a.txt", DELETE | CLOSE, None)
    assert folder.said(True)[0] is None


def test_a_journal_that_nobody_read_whole_gives_no_firm_answer(tmp_path, monkeypatch):
    """Of the journals on sectors the image's acquisition could not read (2026-12-28): what they do not show, such as the
    deletion of a file from the folder, or its adding, can have been there."""
    from cdexp import ops as _ops

    lost = "the change journal was not read whole: of it, 512 of its 4096 bytes"
    monkeypatch.setattr(_ops, "change_journal_lost", lambda session: [lost])
    for records, extra, basis in (([*MOVE, *PURGE], [], "takes an empty folder"), (MOVE, [LIVE], "it is empty now")):
        notes = []
        said = listed(tmp_path, monkeypatch, records, extra=extra, notes=notes)[0]["folder_was_empty"]
        assert said.startswith("cannot be told: ") and basis in said
        assert "but not all of the change journal was read when the image was made" in said and notes.count(lost) == 1
    monkeypatch.setattr(_ops, "change_journal_lost", lambda session: [])
    lost = "$LogFile was not read whole: of it, 512 of its 4096 bytes"
    monkeypatch.setattr(_ops, "journal_file_lost", lambda session, what, *where: [lost] if what == "$LogFile" else [])
    notes = []
    said = listed(tmp_path, monkeypatch, PURGE, operations=[INTO, OUT], notes=notes)[0]["folder_was_empty"]
    assert said.startswith("cannot be told: ") and "an add after that can be among what is missing from the log (some of it was " in said
    assert notes.count(lost) == 1
