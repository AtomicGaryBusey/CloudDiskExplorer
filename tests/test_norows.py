"""Why an analysis gives no row (cdexp/norows.py): not read, left out, not found or empty, said one way by all of them, and
never "empty" while something of what was looked for, or a folder that may hold it, was not read."""

import io
import json
import sqlite3
import struct
import types
import zipfile

import pytest

from cdexp import cli, files, norows, ops
from cdexp.gui.analysis import KINDS
from cdexp.index import Index
from cdexp.norows import Looked

# each analysis, and a file of the kind it reads
READS = {
    "quarantine": "/Users/a/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
    "tcc": "/Library/Application Support/com.apple.TCC/TCC.db", "biome": "/private/var/db/biome/streams/public/App.InFocus/local/1",
    "installs": "/Library/Receipts/InstallHistory.plist",
    "recent": "/Users/a/Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.RecentDocuments.sfl3",
    "ds-store": "/Users/a/.DS_Store", "spotlight": "/.Spotlight-V100/Store-V2/X/store.db",
    "forte-agent": "/Agent/Data/AGENT.INI", "jumplists":
    "/Users/a/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/1b4dd67f29cb1962.automaticDestinations-ms",
    "shellbags": "/Users/a/NTUSER.DAT", "explorer": "/Users/a/NTUSER.DAT", "mail": "/m/outlook.pst",
    "browser-history": "/Users/a/AppData/Local/Google/Chrome/User Data/Default/History",
    "ps-history": "/Users/a/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
    "google-drive": "/Users/a/AppData/Local/Google/Drive/user_default/snapshot.db",
    "sticky-notes": "/Users/a/AppData/Roaming/Microsoft/Sticky Notes/StickyNotes.snt", "pcap": "/c/a.pcap",
    "prefetch": "/Windows/Prefetch/A.EXE-00000001.pf", "evtx": "/Windows/System32/winevt/Logs/System.evtx",
    "srum": "/Windows/System32/sru/SRUDB.dat",
    "search-index": "/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb",
    "tasks": "/Windows/System32/config/SOFTWARE", "execution": "/Windows/System32/config/SYSTEM",
    "launched": "/Windows/System32/config/SYSTEM", "logins": "/var/log/wtmp",
    "recycle-bin": "/$Recycle.Bin/S-1-5-21-1-2-3-1001/$IABCDEF.txt",
    "text-logs": "/var/log/syslog", "systemd-journal": "/var/log/journal/0123456789abcdef0123456789abcdef/system.journal",
    "packages": "/var/lib/dpkg/status"}
KINDS_SAID = [*READS, "lnk", "burns", "exif", "doc-meta", "persistence", "webapps", "crypto-inventory"]


def _session(tmp_path, monkeypatch, contents, unread=None, streams=None):
    """A volume of `contents` ({path: bytes, or None for one no byte of can be read}); `unread` {folder: why} for the
    folders the index could not list."""
    folders = {"/"}
    for path in contents:
        while path := path.rsplit("/", 1)[0]:
            folders.add(path)
    where = tmp_path / str(len(list(tmp_path.iterdir())))
    ix = Index(where)
    ix._reset()
    ix._insert([(p, (p.rsplit("/", 1)[0] or "/") if p != "/" else None, p.rsplit("/", 1)[1], "dir", 0, 10 + n, 0)
                for n, p in enumerate(sorted(folders))]
               + [(p, p.rsplit("/", 1)[0] or "/", p.rsplit("/", 1)[1], "file", len(d) if d is not None else 4096, 1000 + n, 0)
                  for n, (p, d) in enumerate(contents.items())])
    ix._finish({})
    if unread:
        ix.db.execute("INSERT OR REPLACE INTO meta VALUES ('unreadable_paths', ?)", (json.dumps(unread),))
        ix.db.execute("INSERT OR REPLACE INTO meta VALUES ('unreadable_dirs', ?)", (str(len(unread)),))
    for path, held in (streams or {}).items():
        ix.db.execute("UPDATE entries SET streams = ? WHERE path = ?", (json.dumps({k: len(v) for k, v in held.items()}), path))

    def stream(volume, disk, row, ads=None, **_):
        data = contents[row["path"]] if ads is None else streams[row["path"]][ads]
        if data is None:
            raise OSError("bad sector")
        return iter([data])

    def open_entry(volume, row, *_):
        raise OSError("bad sector")
    monkeypatch.setattr(files, "stream", stream)
    monkeypatch.setattr(files, "open_entry", open_entry)
    monkeypatch.setattr(files, "prefetch_entries", lambda *_, **__: None)
    monkeypatch.setattr(ops, "run_journal", _no_journal)
    return types.SimpleNamespace(index=ix, case_insensitive=True, disk=None, zone=lambda: None, matcher=lambda regex: regex,
                                 volume=types.SimpleNamespace(fs_type="ntfs", label="0"))


def _no_journal(*_):
    raise SystemExit("this volume has no change journal")


def _run(session, kind, **options):
    run = getattr(ops, "run_" + kind.replace("-", "_"))
    result = run(session, types.SimpleNamespace(**{"path": None, **KINDS[kind][1], **options}), lambda m: None)
    rows = list(result.rows)
    assert (not rows) == ("no_rows" in result.summary) == result.notes[0].startswith("0 rows: "), result.notes[:2]
    return result.summary.get("no_rows"), result.notes[0]


def _result(session, kind, **options):
    result = getattr(ops, "run_" + kind.replace("-", "_"))(
        session, types.SimpleNamespace(**{"path": None, **KINDS[kind][1], **options}), lambda m: None)
    return result, list(result.rows)


@pytest.mark.parametrize("kind", KINDS_SAID)
def test_a_volume_with_nothing_of_the_kind(kind, tmp_path, monkeypatch):
    what, said = _run(_session(tmp_path, monkeypatch, {"/x/other.bin": b"x"}), kind)
    if kind == "burns":             # its journal cannot be read here
        assert what == "not read" and "this volume has no change journal" in said and "System.evtx" in said
    else:
        assert what == "not found", said


@pytest.mark.parametrize("kind", KINDS_SAID)
def test_a_folder_not_listed_may_hold_it(kind, tmp_path, monkeypatch):
    """The whole volume's root, and a folder in or above the places an analysis looks in."""
    session = _session(tmp_path, monkeypatch, {"/x/other.bin": b"x"}, {"/": "damaged index"})
    what, said = _run(session, kind)
    assert what == "not read" and "damaged index" in said


@pytest.mark.parametrize("kind", READS)
def test_a_file_not_read_is_never_empty(kind, tmp_path, monkeypatch):
    what, said = _run(_session(tmp_path, monkeypatch, {READS[kind]: None}), kind)
    assert what == "not read", said
    assert "bad sector" in said and "no record in them" not in said


def test_the_places_looked_in(tmp_path, monkeypatch):
    """An unreadable folder counts where the analysis looked, any case, above or below: not elsewhere."""
    def run(folder, kind="evtx", **options):
        return _run(_session(tmp_path, monkeypatch, {"/x/other.bin": b"x"}, {folder: "damaged index"}), kind, **options)[0]
    assert run("/Users") == run("/Windows/System32/winevt/Logs2") == "not found"
    assert run("/windows") == run("/Windows/System32/WINEVT/logs") == run("/Windows/System32/winevt/Logs/sub") == "not read"
    assert run("/Users/b", "lnk") == run("/any", "ds-store") == "not read"            # looked for on the whole volume
    assert run("/any", "ds-store", under="/Users") == "not found" and run("/Users/a", "ds-store", under="/users") == "not read"
    # one whose name was not kept can be anywhere
    session = _session(tmp_path, monkeypatch, {"/x/a": b"x"})
    session.index.db.execute("INSERT OR REPLACE INTO meta VALUES ('unreadable_dirs', '3')")
    what, said = _run(session, "evtx")
    assert what == "not read" and "3 folder(s) could not be read" in said


def _database(tmp_path, *statements):
    path = tmp_path / f"db{len(list(tmp_path.iterdir()))}"
    db = sqlite3.connect(path)
    for statement in statements:
        db.execute(statement)
    db.commit()
    db.close()
    return path.read_bytes()


def test_read_whole_and_empty(tmp_path, monkeypatch):
    empty_db = _database(tmp_path, "CREATE TABLE LSQuarantineEvent (LSQuarantineEventIdentifier TEXT)",
                         "CREATE TABLE access (service TEXT, client TEXT)")
    pcap = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for kind, data in (("quarantine", empty_db), ("tcc", empty_db), ("ps-history", b""), ("mail", b""), ("pcap", pcap),
                       ("quarantine", b""), ("forte-agent", b"")):
        session = _session(tmp_path, monkeypatch, {READS[kind]: data})
        what, said = _run(session, kind)
        assert what == "empty" and "1 read, and no record in them" in said, (kind, said)
        session = _session(tmp_path, monkeypatch, {READS[kind]: data}, {"/": "damaged index"})
        assert _run(session, kind)[0] == "not read", kind           # another may be in the folder that was not listed
    # one of two not read
    history = READS["ps-history"]
    what, said = _run(_session(tmp_path, monkeypatch, {history: b"", history.replace("/a/", "/b/"): None}), "ps-history")
    assert what == "not read" and "2 found" in said and "/Users/b/" in said
    # a capture cut in its header, or with packets of a link type that is not read, holds what was not read
    for data in (pcap[:20], pcap + bytes(7), pcap[:20] + struct.pack("<I", 147) + struct.pack("<IIII", 1, 0, 4, 4) + b"abcd"):
        assert _run(_session(tmp_path, monkeypatch, {READS["pcap"]: data}), "pcap")[0] == "not read"
    # with no extension, and its first bytes not read: it may be one
    what, said = _run(_session(tmp_path, monkeypatch, {"/c/capture": None}), "pcap")
    assert what == "not read" and "/c/capture" in said


def test_left_out_by_what_was_asked_for(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {"/ProgramData/a.lnk": b"x", READS["prefetch"]: b"x", READS["biome"]: b"x",
                                               READS["browser-history"]: _database(tmp_path, "CREATE TABLE urls (id INTEGER)",
                                                                                   "CREATE TABLE visits (id INTEGER)")})
    what, said = _run(session, "lnk")
    assert what == "left out" and "1 not read" in said and "--all" in said
    what, said = _run(session, "prefetch", names=["other*"])
    assert what == "left out" and "1 not read" in said
    assert _run(session, "prefetch", names=["other*"], list_only=True)[0] == "left out"
    assert _run(session, "biome", streams=["Safari.History"])[0] == "left out"
    what, said = _run(session, "browser-history", kinds=["download"])
    assert what == "left out" and "only download" in said
    assert _run(session, "browser-history")[0] == "empty"
    # a file marked, and no download
    marked = {"/a.txt": {"com.apple.quarantine": b"0082;5a5a5a5a;TextEdit;"}}
    session = _session(tmp_path, monkeypatch, {"/a.txt": b"x"}, streams=marked)
    what, said = _run(session, "quarantine")
    assert what == "left out" and "--all" in said and "1 record(s)" in said
    assert _run(session, "quarantine", all=True) [0] is None


def test_execution_says_which_hives_are_missing(tmp_path, monkeypatch):
    what, said = _run(_session(tmp_path, monkeypatch, {"/x/a": b"x"}), "execution")
    assert what == "not found"
    for words in ("NTUSER.DAT hives (userassist): none found", "SYSTEM hives (shimcache): none found", "SYSTEM hives (bam)",
                  "Amcache.hve (amcache): none found", "RecentFileCache.bcf (recentfilecache): none found"):
        assert words in said
    result = ops.run_execution(_session(tmp_path, monkeypatch, {"/x/a": b"x"}), types.SimpleNamespace(sources=["bam"]),
                               lambda m: None)
    assert not list(result.rows) and "no SYSTEM hives found on this volume: no bam read" in result.notes


def test_a_hive_without_the_key_was_read(tmp_path, monkeypatch):
    """A SYSTEM hive with no BAM key (Windows before 10) is read whole; one with a value that cannot be read is not."""
    from cdexp import execution

    session = _session(tmp_path, monkeypatch, {READS["execution"]: b"x"})
    monkeypatch.setattr(execution, "load", lambda *_: (types.SimpleNamespace(), {}))
    monkeypatch.setattr("cdexp.registry.lookup_notes", lambda *_: [])
    for note, what in (("no BAM key in ControlSet001", "empty"), ("S-1-5: value 'x' cannot be read", "not read")):
        monkeypatch.setattr(execution, "bam", lambda hive, note=note: ([], [note]))
        assert _run(session, "execution", sources=["bam"])[0] == what


def test_launched_joins_its_sources_reasons(tmp_path, monkeypatch):
    def source(rows, **summary):
        return lambda *_: types.SimpleNamespace(rows=iter(rows), notes=[f"0 rows: {summary.get('why')}", "SYSTEM not read: x"],
                                                summary=summary)

    def run(execution, prefetch, jumplists):
        for name, made in (("execution", execution), ("prefetch", prefetch), ("jumplists", jumplists)):
            monkeypatch.setattr(ops, "run_" + name, made)
        return _run(session, "launched")
    session = _session(tmp_path, monkeypatch, {"/x/a": b"x"})
    none = source([], no_rows="not found", why="nothing here")
    assert run(none, none, none) == ("not found", "0 rows: execution: nothing here; prefetch: nothing here; jumplists: nothing here")
    what, said = run(source([], no_rows="empty", why="read"), none, source([], no_rows="not read", why="bad sector"))
    assert what == "not read" and "jumplists: bad sector" in said
    shortcut = {"source": "userassist", "path": "a.lnk", "run_count": 1, "time": None, "user": None}
    what, said = run(source([shortcut], problems=0), none, none)
    assert what == "left out" and "1 entry(ies) read that name no .exe file: userassist 1" in said
    assert run(source([shortcut], problems=2), none, none)[0] == "not read"
    monkeypatch.setattr(ops, "run_execution", _no_journal)
    assert _run(session, "launched")[0] == "not read"


def test_burns_with_a_journal_read(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {"/x/a": b"x"})
    monkeypatch.setattr(ops, "run_journal", lambda *_: types.SimpleNamespace(rows=iter(())))
    what, said = _run(session, "burns")
    assert what == "not found" and "in the time it still covers" in said and "System.evtx's cdrom events: " in said
    session = _session(tmp_path, monkeypatch, {READS["evtx"]: None})
    monkeypatch.setattr(ops, "run_journal", lambda *_: types.SimpleNamespace(rows=iter(())))
    assert _run(session, "burns")[0] == "not read"


def test_the_first_reason_and_the_words(tmp_path, monkeypatch):
    def said(*looked, session=None):
        result = types.SimpleNamespace(rows=iter(()), summary={}, notes=["others"])
        session = session or _session(tmp_path, monkeypatch, {"/x/a": b"x"})
        assert norows.explained(session, result, lambda: list(looked)) is result and list(result.rows) == []
        assert result.notes[1:] == ["others"]
        return result.summary["no_rows"], result.notes[0]
    assert said(Looked("logs", 1), Looked("hives")) == ("not found", "0 rows: logs: 1 read, and no record in them; hives: none found")
    assert said(Looked("logs", 1), Looked("hives", 1, passed=3))[0] == "left out"
    assert said(Looked("logs", 3, [f"t{n}" for n in range(9)], passed=2), Looked("hives", 1, passed=3)) == (
        "not read", "0 rows: logs: 3 found, not all of it read, or not surely whole: t0; t1; t2; t3; t4 and more; logs: 3 read, "
                    "and 2 record(s) in them, none of them what was asked for; hives: 1 read, and 3 record(s) in them, none of "
                    "them what was asked for")
    assert said(Looked("tables", 1, uncounted=True, asked="only network"))[0] == "left out"
    assert said(Looked("logs", missing=["/no/such"])) == ("not found", "0 rows: not found: /no/such")
    assert said()[0] == "not read"                          # with no reason known, it is not called empty
    # rows given: no reason, and the rows as they were
    result = types.SimpleNamespace(rows=iter([{"a": 1}, {"a": 2}]), summary={}, notes=[])
    norows.explained(None, result, lambda: 1 / 0)
    assert list(result.rows) == [{"a": 1}, {"a": 2}] and not result.summary and not result.notes


def test_what_leaves_nothing_unread():
    """By the reader's own first words; a name from the evidence that copies them is kept."""
    harmless = ["write-ahead log applied: 3 committed frame(s)", "empty file", "no BAM key in ControlSet001"]
    kept = ["no such key: value 'x' cannot be read", "no history tables could be read", "empty files", "damaged",
            "/a/empty file: not opened"]
    assert norows.trouble_of(harmless + kept) == kept


def test_login_records_and_a_bin_with_none(tmp_path, monkeypatch):
    """An emptied btmp and Windows XP's INFO2 with its header alone are read whole, and hold nothing; --remote leaves out
    what is there."""
    from cdexp import linuxlogs

    session = _session(tmp_path, monkeypatch, {"/var/log/btmp": b"", "/var/log/wtmp": b""})
    assert _run(session, "logins") == ("empty", "0 rows: login record files (utmp, wtmp, btmp, lastlog, lastlog2): 2 read, "
                                                "and no record in them")
    session = _session(tmp_path, monkeypatch, {"/var/log/wtmp": linuxlogs.UTMP.pack(
        7, 900, b"tty1", b"1", b"alice", b"", 0, 0, 0, 1700000000, 5, bytes(16))})
    assert _run(session, "logins")[0] is None
    what, said = _run(session, "logins", remote=True)
    assert what == "left out" and "1 record(s) in them, none of them what was asked for (--remote" in said
    assert _run(_session(tmp_path, monkeypatch, {"/a": b"x"}, {"/Users": "damaged"}), "logins")[0] == "not found"
    session = _session(tmp_path, monkeypatch, {"/RECYCLER/S-1-5-21-1/INFO2": struct.pack("<5I", 5, 0, 0, 800, 0)})
    assert _run(session, "recycle-bin")[0] == "empty"


def test_a_shadow_copy_that_does_not_open_may_hold_a_bins_records(tmp_path, monkeypatch):
    """It was passed over with no word."""
    from cdexp import disk

    def opened(*_):
        raise OSError("bad store")
    session = _session(tmp_path, monkeypatch, {"/x/a": b"x"})
    session.volume.fh = None
    monkeypatch.setattr(disk, "shadow_copies", lambda fh: [(1, None, None)])
    monkeypatch.setattr(disk, "get_volume", opened)
    what, said = _run(session, "recycle-bin")
    assert what == "not read" and "shadow copy 0@vss1" in said and "bad store" in said


def test_the_folders_asked_for():
    assert norows.asked_places("\\Users") == ["/Users"] and norows.asked_places(["/a", "/b"]) == ["/a", "/b"]
    assert norows.asked_places(None) is norows.asked_places("/Users/*") is norows.asked_places([]) is None


def test_a_folder_not_read_elsewhere_is_not_told(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {"/a/b": b"x"}, {"/Users": "damaged node"})
    session._index, session.disk_name = session.index, "web01"
    for path, told in (("/a", False), ("/Users/x", True)):
        result = ops.run_doc_meta(session, types.SimpleNamespace(**{**KINDS["doc-meta"][1], "path": [path]}), lambda message: None)
        assert not list(result.rows) and result.summary["no_rows"] == ("not read" if told else "not found")
        result = ops.run_grep(session, types.SimpleNamespace(**{**KINDS["grep"][1], "text": ["none"], "under": path}),
                              lambda message: None)
        assert not list(result.rows) and result.summary["no_rows"] == ("not read" if told else "empty")
    with pytest.raises(SystemExit, match=r"not found: /Users/a.logarchive \(.*/Users.*damaged node"):
        ops.run_unified_log(session, types.SimpleNamespace(**{**KINDS["unified-log"][1], "path": "/Users/a.logarchive"}),
                            lambda message: None)


SEARCHES = [("grep", {"text": ["needle"]}), ("yara", {"rules_text": 'rule r { strings: $a = "needle" condition: $a }'})]


@pytest.mark.parametrize("kind,asked", SEARCHES)
def test_a_search_with_no_match(kind, asked, tmp_path, monkeypatch):
    """Files searched whole are "empty" of it only where no file was skipped, unreadable or in a folder not listed."""
    if kind == "yara":
        pytest.importorskip("yara_x")

    def run(contents, unread=None, **more):
        return _run(_session(tmp_path, monkeypatch, contents, unread), kind, **asked, **more)
    whole = {"/x/a.txt": b"hay", "/x/b.txt": b"more hay"}
    what, said = run(whole)
    assert what == "empty" and "2 file(s) searched to their end, and no match in them" in said
    assert run({**whole, "/x/c.txt": b"a needle"})[0] is None
    what, said = run({**whole, "/x/c.txt": None})
    assert what == "not read" and "/x/c.txt: " in said and "bad sector" in said and "2 file(s) searched" in said
    for more in ({"max_size": 3}, {"max_bytes": 3}):
        what, said = run(whole, **more)
        assert what == "left out" and "1 file(s) not searched" in said and "1 file(s) searched to their end" in said
    assert run(whole, name="*.log")[0] == run(whole, under="/y")[0] == "not found"
    what, said = run(whole, {"/z": "damaged index"})
    assert what == "not read" and "damaged index" in said
    assert run(whole, {"/z": "damaged index"}, under="x")[0] == "empty"         # not a folder that was looked in


def test_exif_says_which_files_it_did_not_look_into(tmp_path, monkeypatch):
    from cdexp.account import NOT_READ

    monkeypatch.setattr(files, "file_type", lambda volume, row: {"file_type": NOT_READ if row["name"] == "odd" else "text"})
    what, said = _run(_session(tmp_path, monkeypatch, {"/x/clip.avi": b"RIFF"}), "exif")
    assert what == "not read" and "/x/clip.avi: a video format that exif does not read" in said
    session = _session(tmp_path, monkeypatch, {"/x/note": b"abc", "/y/odd": b"abc"})
    what, said = _run(session, "exif", path=["/x"])
    assert what == "not found" and "1 other file(s) read for their type" in said
    what, said = _run(session, "exif", path=["/y"])
    assert what == "not read" and "/y/odd" in said and "whether it is an image is not known" in said
    what, said = _run(session, "exif", path=["/none"])
    assert what == "not found" and "/none" in said
    assert _run(_session(tmp_path, monkeypatch, {"/x/a.jpg": None}), "exif")[0] is None     # a row says that it was not read


def test_a_filter_that_leaves_every_log_line_out(tmp_path, monkeypatch):
    line = b"Oct  5 13:06:38 web01 sshd[411]: Failed password for root from 192.0.2.7 port 4022 ssh2\n"
    logs = {"/var/log/auth.log": line * 3}

    def run(contents=logs, **more):
        return _run(_session(tmp_path, monkeypatch, contents), "text-logs", **more)
    assert run()[0] is run(grep="root")[0] is None
    what, said = run(grep="nobody")
    assert what == "left out" and "1 read, and 3 record(s) in them" in said and "--grep" in said
    what, said = run(address="192.0.2.8")
    assert what == "left out" and "3 record(s)" in said and "login records: " in said       # which it looks in too
    assert run({"/var/log/syslog": b""})[0] == "empty"
    what, said = run({**logs, "/var/log/syslog": None}, grep="nobody")
    assert what == "not read" and "/var/log/syslog: not read: bad sector" in said and "3 record(s)" in said
    what, said = run({"/srv/app.txt": line}, path=["/srv"])
    assert what == "not found" and "live files with a log's name" in said


def test_documents_that_were_not_looked_into(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {"/x/plan": b"text", "/x/b": b"text"})
    what, said = _run(session, "doc-meta", path=["/x"])
    assert what == "not found" and "2 other file(s) there, which --by-content reads" in said
    gone = OSError("no answer")
    monkeypatch.setattr("cdexp.analyses.content.unanswered", lambda exc: True)
    monkeypatch.setattr(files, "open_entry", lambda *_: (_ for _ in ()).throw(gone))
    what, said = _run(session, "doc-meta", path=["/x"], by_content=True)
    assert what == "not read" and "/x/plan: " in said and "whether it is a document is not known" in said


@pytest.mark.parametrize("kind", ["doc-meta", "exif"])
def test_a_damaged_file_that_may_be_one_is_named(tmp_path, monkeypatch, kind):
    session = _session(tmp_path, monkeypatch, {"/x/plan": b"text", "/x/other": b"plain text"})

    def open_entry(volume, row):
        if row["path"] == "/x/plan":
            raise ValueError("bad sector")
        return io.BytesIO(b"plain text"), None, None
    monkeypatch.setattr(files, "open_entry", open_entry)
    result = getattr(ops, "run_" + kind.replace("-", "_"))(
        session, types.SimpleNamespace(**{**KINDS[kind][1], "path": ["/x"], "by_content": True}), lambda message: None)
    assert list(result.rows) == [] and result.summary["no_rows"] == "not read"
    note, = [n for n in result.notes if "their first bytes could not be read" in n]
    assert note.startswith("1 file(s) without ") and "/x/plan (bad sector)" in note and "/x/other" not in note


def test_a_log_past_the_limits_is_not_read_whole(tmp_path, monkeypatch):
    from cdexp import textlogs

    monkeypatch.setattr(textlogs, "MAX_LINES", 3)
    monkeypatch.setattr(textlogs, "MAX_LINE", 60)
    short, long = b"Oct  5 13:06:38 web01 a: b\n", b"Oct  5 13:06:38 web01 a: " + b"c" * 60 + b"needle\n"
    for log, why in ((short * 3 + b"needle\n", "4 lines, of which the first 3 are read"),
                     (short + long, "1 line(s) longer than 60 characters")):
        what, said = _run(_session(tmp_path, monkeypatch, {"/var/log/syslog": log}), "text-logs", grep="needle")
        assert what == "not read" and "/var/log/syslog: not read whole: " + why in said
    what, said = _run(_session(tmp_path, monkeypatch, {"/var/log/syslog": short * 3}), "text-logs", grep="needle")
    assert what == "left out"


def test_a_reader_that_marked_no_remark_leaves_nothing_empty():
    from cdexp.unread import Notes

    notes = Notes(["/a: not read"])
    notes.remark("checked: /b")
    more = Notes()
    more.remark("checked: /c")
    more.append("cut")
    notes.extend(more)
    notes.extend(n for n in ["from elsewhere"])
    assert notes == ["/a: not read", "checked: /b", "checked: /c", "cut", "from elsewhere"]
    assert notes.troubles() == ["/a: not read", "cut", "from elsewhere"]


@pytest.mark.parametrize("kind,path,system", [
    ("webapps", "/etc/apache2/apache2.conf", {}), ("crypto-inventory", "/etc/ssl/certs/web01.pem", {}),
    ("persistence", "/etc/crontab", {}), ("persistence", "/private/etc/crontab", {"/Library/LaunchDaemons/x/y": b"x"}),
    ("persistence", "/private/var/db/com.apple.xpc.launchd/disabled.plist", {"/Library/LaunchDaemons/x/y": b"x"})])
def test_one_with_notes_of_its_own_tells_a_file_not_read(kind, path, system, tmp_path, monkeypatch):
    what, said = _run(_session(tmp_path, monkeypatch, {path: None, **system}), kind)
    assert what == "not read" and path in said and "bad sector" in said
    if kind != "crypto-inventory":
        what, said = _run(_session(tmp_path, monkeypatch, {path: b"", **system}), kind)
        assert what != "not read", said


def test_a_unified_log_with_no_event_shown(tmp_path, monkeypatch):
    from cdexp import unifiedlog

    root = "/private/var/db/diagnostics"
    event = {"time": None, "kind": "log", "level": "Default", "process": "/bin/a", "subsystem": None, "message": "said"}
    given, lost, told = [event], [], []

    def events(data, boots, strings, notes, window=None):
        notes.extend(told)
        strings.missing.update(lost)
        yield from given
    monkeypatch.setattr(unifiedlog, "events", events)

    def run(contents=b"x", **more):
        return _run(_session(tmp_path, monkeypatch, {f"{root}/Persist/1.tracev3": contents}), "unified-log", **more)
    assert run()[0] is None and run(grep="said")[0] is None
    what, said = run(grep="other")
    assert what == "left out" and "1 read, and 1 record(s) in them" in said
    what, said = run(after="2026-01-01")
    assert what == "not read" and "1 event(s) otherwise as asked for have no time" in said
    assert run(after="2026-01-01", process="other")[0] == "left out"
    # beside events that are in the window too
    given.append({**event, "time": 1_800_000_000_000_000_000})
    session = _session(tmp_path, monkeypatch, {f"{root}/Persist/1.tracev3": b"x"})
    result = ops.run_unified_log(session, types.SimpleNamespace(**{**KINDS["unified-log"][1], "after": "2026-01-01"}), lambda m: None)
    assert len(list(result.rows)) == 1 and result.summary["without_time"] == 1
    assert any(n.startswith("1 event(s) otherwise as asked for have no time") for n in result.notes)
    given.pop()
    lost.append("uuidtext A")
    what, said = run(grep="other")
    assert what == "not read" and "--grep could not look in those messages" in said
    assert run(process="other")[0] == "left out"                # which needs no message's text
    lost.clear()
    told.append("a chunkset at 16 not read")
    assert run(process="other")[0] == "not read"
    told.clear()
    given.clear()
    assert run()[0] == "empty" and run(None)[0] == "not read"


BELOW = "/uploads/auto/C%3A"


@pytest.mark.parametrize("kind, path", [
    ("prefetch", "/Windows/Prefetch/A.EXE-00000000.pf"), ("srum", "/Windows/System32/sru/SRUDB.dat"),
    ("evtx", "/Windows/System32/winevt/Logs/System.evtx"), ("tasks", "/Windows/System32/Tasks/evil"),
    ("linuxaudit", "/var/log/audit/audit.log"), ("logins", "/var/log/wtmp")])
def test_what_is_in_the_folder_of_a_system_is_not_said_to_be_missing(tmp_path, monkeypatch, kind, path):
    """A collection's zip has the system in a folder: "not found" and "none found" were said of what is in it (2027-01-01)."""
    sign = "/Windows/System32/config/DEFAULT" if path.startswith("/Windows") else "/etc/passwd"
    found = {BELOW + sign: b"", BELOW + path: b"x"}
    session = _session(tmp_path, monkeypatch, found)
    what, said = _run(session, kind)
    assert what == "not read" and BELOW in said, said
    session = _session(tmp_path, monkeypatch, {"/work" + path: b"x"})      # a folder that holds no system: as before
    assert BELOW not in _run(session, kind)[1]


def test_which_folders_hold_a_system(tmp_path, monkeypatch):
    def below(paths, mac=False):
        return norows.systems_below(_session(tmp_path, monkeypatch, dict.fromkeys(paths, b"x")).index, mac)
    assert below(["/C/Windows/System32/config/SAM", "/L/etc/passwd", "/M/Library/LaunchDaemons/a.plist"]) == [
        ("Windows", "/C"), ("Linux", "/L"), ("macOS", "/M")]
    # a file `config`, and a folder `passwd`, are no sign of one; nor is a system at the root
    assert below(["/C/Windows/System32/config", "/L/etc/passwd/a", "/Windows/System32/config/SAM", "/etc/passwd"]) == []
    # a Mac's own /private and /System, and what Xcode's simulators hold
    own = ["/private/etc/passwd", "/System/Library/LaunchDaemons/a.plist", "/System/Volumes/Data/private/etc/passwd"]
    assert below(own) == below(own, True) == []
    assert below([*own, "/sim/System/Library/LaunchDaemons/a.plist", "/w/Windows/System32/config/SAM"], True) == [("Windows", "/w")]


@pytest.mark.parametrize("view", ["accounts", "network", "system", "timezone"])
def test_the_system_views_say_that_a_linux_in_a_folder_is_not_read(tmp_path, monkeypatch, capsys, view):
    from test_cli import run

    monkeypatch.setattr("cdexp.cli.CONFIG", tmp_path / "config")
    monkeypatch.setattr("cdexp.cli.CACHE", tmp_path / "cache")
    archive = tmp_path / "c.zip"
    with zipfile.ZipFile(archive, "w") as made:
        made.writestr("auto/etc/passwd", "root:x:0:0::/root:/bin/sh\n")
    said = str(run(capsys, view, str(archive)))
    assert "only for Linux and macOS" in said and "Linux in /auto" in said
    assert '"system_in_folder": "' in str(run(capsys, view, str(archive), "--json"))


def test_no_number_of_made_up_folders_hides_a_system(tmp_path, monkeypatch):
    """With a limit of 100 systems, as many empty Windows folders took a Linux out of sight (the commit security review, 2027-01-01)."""
    paths = [f"/a{n:03}/Windows/System32/config/x" for n in range(150)] + ["/z/etc/passwd", "/z/var/log/wtmp", "/z/var/log/WTMP.1"]
    index = _session(tmp_path, monkeypatch, dict.fromkeys(paths, b"x")).index
    below = norows.systems_below(index)
    assert len(below) == 151 and "Linux in /z" in norows.said_below(below) and "and more" in norows.said_below(below)
    assert "Linux in /z" in norows.unix_below(index)
    assert norows.here_below(index, "/var/log/wtmp", below) == "/z/var/log/wtmp" and norows.here_below(index, "VAR/log/wtmp/", below)
    assert norows.here_below(index, "/log/wtmp", below) is None is norows.here_below(index, "/", below)


OLD = {"prefetch": "/Windows/Prefetch/A.EXE-00000001.pf", "srum": "/Windows/System32/sru/SRUDB.dat",
       "evtx": "/Windows/System32/winevt/Logs/System.evtx", "search-index": READS["search-index"], "jumplists": READS["jumplists"],
       "shellbags": "/Users/a/NTUSER.DAT", "explorer": "/Users/a/NTUSER.DAT", "sticky-notes": READS["sticky-notes"], "google-drive": READS["google-drive"]}


@pytest.mark.parametrize("kind", OLD)
def test_an_older_installation_that_is_not_read_is_said(tmp_path, monkeypatch, kind):
    """The audit of 2027-01-01: these read the usual place alone, with no word of Windows.old, beside rows or with none."""
    old = "/Windows.old" + OLD[kind]
    what, said = _run(_session(tmp_path, monkeypatch, {old: b"x"}), kind)
    assert what == "not read" and (old in said or old.rpartition("/")[0] in said or "/Windows.old/Windows/Prefetch" in said), said
    # beside what was read
    result, rows = _result(_session(tmp_path, monkeypatch, {old: b"x", OLD[kind]: b"x"}), kind)
    told = [n for n in result.notes if "not the usual place" in n]
    assert len(told) == 1 and "/Windows.old/" in told[0] and result.summary["elsewhere"] == 1
    # no word of it where a path was given, nor where there is none
    result, _ = _result(_session(tmp_path, monkeypatch, {old: b"x", OLD[kind]: b"x"}), kind, path=[OLD[kind]])
    assert "elsewhere" not in result.summary
    result, _ = _result(_session(tmp_path, monkeypatch, {OLD[kind]: b"x"}), kind)
    assert "elsewhere" not in result.summary and not any("not the usual place" in n for n in result.notes)


def test_where_the_usual_places_are_not(tmp_path, monkeypatch):
    from cdexp.analyses.records import EVTX_ENDS, EVTX_USUAL, EVTX_WIDE

    paths = ["/Windows/System32/config/SysEvent.Evt", "/Windows.old/Windows/System32/config/SYSTEM", "/WINNT/system32/config/AppEvent.Evt"]
    session = _session(tmp_path, monkeypatch, dict.fromkeys(paths, b"x"))
    assert norows.elsewhere(session, types.SimpleNamespace(), "event logs", EVTX_USUAL, [paths[0]], EVTX_WIDE, EVTX_ENDS)[0] == ["/WINNT/system32/config/AppEvent.Evt"]
    many = [f"/c/{n}/Windows/System32/winevt/Logs/{m}.evtx" for n in range(5) for m in range(3)]
    found, said = norows.elsewhere(_session(tmp_path, monkeypatch, dict.fromkeys(many, b"x")), types.SimpleNamespace(), "event logs", EVTX_USUAL, ())
    assert len(found) == 15 and "/c/2/Windows/System32/winevt/Logs and 2 more: not read" in said


def test_what_is_elsewhere_is_a_note_beside_rows(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {"/a": b""})
    for rows, notes in (([{"a": 1}], ["there"]), ([], ["0 rows: n: none found; there"])):
        result = types.SimpleNamespace(rows=iter(rows), notes=[], summary={})
        assert list(norows.explained(session, result, lambda: [Looked("n")], beside=lambda: (["/p/q"], "there")).rows) == rows
        assert result.notes == notes and result.summary["elsewhere"] == 1


def _bcf(path):
    return b"\xfe\xff\xee\xff\x11\x22\x00\x00" + bytes(12) + len(path).to_bytes(4, "little") + path.encode("utf-16-le") + b"\x00\x00"


def test_runs_of_two_installations_are_said_to_be(tmp_path, monkeypatch):
    """The audit of 2027-01-01: execution lists, and launched adds up, what two installations recorded, with no word of it."""
    here, old = "/Windows/AppCompat/Programs/RecentFileCache.bcf", "/Windows.old/Windows/AppCompat/Programs/RecentFileCache.bcf"
    one, two = _bcf("c:\\a\\one.exe"), _bcf("c:\\a\\two.exe")
    for kind, words in (("execution", "the rows are of 2 Windows installations"), ("launched", "are added together here: /, /Windows.old")):
        result, rows = _result(_session(tmp_path, monkeypatch, {here: one, old: two}), kind)
        assert len(rows) == 2 and result.summary["installations"] == ["/", "/Windows.old"]
        assert any(words in n for n in result.notes), result.notes
        result, rows = _result(_session(tmp_path, monkeypatch, {here: one}), kind)
        assert len(rows) == 1 and "installations" not in result.summary


def test_launched_says_what_its_sources_did_not_read(tmp_path, monkeypatch):
    contents = {"/Windows/AppCompat/Programs/RecentFileCache.bcf": _bcf("c:\\a\\one.exe"), "/Windows/Prefetch/A.EXE-1.pf": b"x",
                "/Windows.old/Windows/Prefetch/B.EXE-2.pf": b"x", "/Windows.old" + READS["jumplists"]: b"x", READS["jumplists"]: b"x"}
    result, _ = _result(_session(tmp_path, monkeypatch, contents), "launched")
    told = [n.split(":")[0] for n in result.notes if norows.NOT_USUAL in n]
    assert "prefetch" in told and ("jumplists" in told or any("jumplists" in n and "Windows.old" in n for n in result.notes)), result.notes


def test_clock_changes_says_which_logs_it_leaves(tmp_path, monkeypatch):
    log = "/Windows.old/Windows/System32/winevt/Logs/System.evtx"
    result, _ = _result(_session(tmp_path, monkeypatch, {log: b"x", "/Windows/System32/winevt/Logs/System.evtx": b"x"}), "clock-changes")
    assert result.summary["elsewhere"] == 1 and any(log in n and "`evtx` reads them" in n for n in result.notes)


@pytest.mark.parametrize("paths,folders", [
    (["/Windows/System32/config/SYSTEM", "/Users/a/NTUSER.DAT", "/Windows/appcompat/Programs/Amcache.hve"], ["/"]),
    (["/WINNT/System32/config/SYSTEM", "/Documents and Settings/a/NTUSER.DAT"], ["/"]),
    (["/Windows/System32/config/SYSTEM", "/WINNT/system32/config/SYSTEM", "/Users/a/NTUSER.DAT"], ["/Windows", "/WINNT"]),
    (["/WINDOWS/system32/config/SYSTEM", "/Windows/appcompat/Programs/Amcache.hve"], ["/"]),
    (["/Users/a/NTUSER.DAT", "/Windows.old/Users/a/NTUSER.DAT"], ["/", "/Windows.old"]),
    (["/Users/bob/case/Windows/System32/config/SYSTEM"], ["/Users/bob/case"]), (["/C/Windows/appcompat/Programs/Amcache.hve"], ["/C"]),
    (["/Windows/System32/config/SYSTEM", "/Users/bob/copy/RecentFileCache.bcf"], ["/", "/Users/bob/copy"]),
    (["/x\ny/Windows/AppCompat/Programs/Amcache.hve"], ["/x\ny"]), (["/Amcache.hve"], ["/"])])
def test_the_installations_that_files_are_of(paths, folders):
    assert norows.installations(paths) == folders


def test_no_other_reason_hides_a_copy(tmp_path, monkeypatch):
    """The security review of 7275e23d: a folder that could not be listed beside it, or a decoy of a system in a folder, took the note away."""
    result, _ = _result(_session(tmp_path, monkeypatch, {"/Windows.old/Users/a/NTUSER.DAT": b"x", "/Windows.old/Users/a/Pictures/a": b""},
                                 unread={"/Windows.old/Users/a/Pictures": "damaged"}), "explorer")
    assert "/Windows.old/Users/a/NTUSER.DAT" in result.notes[0]
    decoy = {"/A/Windows/System32/config/x": b"", "/A/Windows/Prefetch/A.pf": b"", "/Windows.old/Windows/Prefetch/EVIL.pf": b""}
    result, _ = _result(_session(tmp_path, monkeypatch, decoy), "prefetch")
    assert "/Windows.old/Windows/Prefetch/EVIL.pf" in result.notes[0] and result.summary["elsewhere"] == 2
    here = {"/Windows/AppCompat/Programs/RecentFileCache.bcf": _bcf("c:\\a.exe"), "/Windows.old/Windows/System32/config/x": b""}
    result, rows = _result(_session(tmp_path, monkeypatch, {**here, "/Windows.old/Windows/Prefetch/A.pf": b""}), "launched")
    assert rows and any(n.startswith("prefetch: ") and "/Windows.old/Windows/Prefetch/A.pf" in n for n in result.notes)


def test_names_made_to_hide_a_copy(tmp_path, monkeypatch):
    """The same review: a line end in a folder's name, a second folder of one name in another case, and a folder named as the file."""
    odd = {"/Win\ndows.old/Windows/Prefetch/B.pf": b"", "/Windows/Prefetch/A.pf": b"", "/WINDOWS/Prefetch/C.pf": b""}
    session = _session(tmp_path, monkeypatch, odd)
    result, _ = _result(session, "prefetch")
    read = {r["path"] for r in session.index.walk(session.index.lookup_all("/Windows/Prefetch", case_insensitive=True)[0]["path"]) if r["kind"] == "file"}
    assert len(read) == 1 and result.summary["elsewhere"] == 2
    assert all(cli._printable(path) in " ".join(result.notes) for path in set(odd) - read)
    result, _ = _result(_session(tmp_path, monkeypatch, {"/c/Windows/System32/sru/SRUDB.dat/x": b""}), "srum")
    assert "elsewhere" not in result.summary
    # a file that --name leaves out was looked at, and the other hive of an account is none that explorer reads
    result, _ = _result(_session(tmp_path, monkeypatch, {"/Windows/Prefetch/A.EXE-1.pf": b""}), "prefetch", names=["B.EXE"])
    assert "elsewhere" not in result.summary
    result, _ = _result(_session(tmp_path, monkeypatch, {"/Users/a/AppData/Local/Microsoft/Windows/UsrClass.dat": b""}), "explorer")
    assert "elsewhere" not in result.summary


def test_a_deep_made_up_path_costs_no_more_than_its_length(tmp_path, monkeypatch):
    """A pattern with two open ends took a time that grows with the square of the length."""
    import time

    from cdexp.analyses import records, winexec

    deep = {f"/x{'/windows/system32/config' * 1200}/{n}.txt": b"" for n in range(40)} | {f"/x{'/windows/prefetch' * 1700}/{n}.txt": b"" for n in range(40)}
    session = _session(tmp_path, monkeypatch, deep)
    began = time.process_time()
    assert norows.elsewhere(session, None, "x", records.EVTX_USUAL, (), records.EVTX_WIDE, records.EVTX_ENDS) is None
    assert norows.elsewhere(session, None, "x", winexec.PREFETCH_FILES, (), ends=(".pf",)) is None
    assert time.process_time() - began < 1
