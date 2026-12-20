"""Google Drive's desktop client (cdexp/gdrive.py; `cdexp google-drive`). Log lines in the forms Google Drive
1.20 writes; databases SQLite writes here. The real check was the Data Leakage PC: two files uploaded, shared and
deleted on 2015-03-23, the client signed out on the 25th, its databases deleted and written over, their -wal files
still holding the deleted rows."""

import pathlib
import shutil
import sqlite3
import types

from cdexp import files, gdrive, ops
from cdexp.index import Index

LOG = r"""2015-03-23 16:02:51,002 -0400 INFO pid=2576 1224:MainThread      logging:1612 Google Drive (build 1.20.8672.3137)
2015-03-23 16:05:32,279 -0400 INFO pid=2576 2828:LaunchThreads   common.service.user:64 Initializing User instance with new credentials. someone@example.org
2015-03-23 16:32:35,072 -0400 INFO pid=2576 4004:LocalWatcher    common.aggregator:114 --------> Received event RawEvent(CREATE, path=u'\\\\?\\C:\\Users\\u\\Google Drive\\plan.mp3', time=1427142755.072, is_dir=False, ino=1125899906846942L, size=6844294L)
2015-03-23 16:32:35,072 -0400 INFO pid=2576 4004:LocalWatcher    common.change_buffer:1017 Adding event to change buffer: RawEvent(CREATE, path=u'\\\\?\\C:\\Users\\u\\Google Drive\\plan.mp3', time=1427142755.072)
2015-03-23 16:32:45,415 -0400 INFO pid=2576 608:Worker-2        common.persistence.snapshot_sqlite:248 Updating cloud entry doc_id=0Bz0ye6gXtiZaVl8yVU5mWHlGbWc, filename=plan.mp3
2015-03-23 16:32:45,415 -0400 INFO pid=2576 608:Worker-2        common.persistence.snapshot_sqlite:225 Updating local entry inode=1125899906846942, filename=plan.mp3, modified=1422636560.55, checksum=2c4553f99533d85adb104b3a5c38521a, size=6844294
2015-03-23 16:32:45,415 -0400 INFO pid=2576 608:Worker-2        common.workers:199 Worker successfully completed [ImmutableChange(Direction.UPLOAD, Action.CREATE, ino=4503599627374809, path=u'\\\\?\\C:\\Users\\u\\Google Drive', name=u'a.jpg', parent_ino=844424930207017, affects_gdoc=False), ImmutableChange(Direction.UPLOAD, Action.CREATE, ino=1125899906846942, path=u'\\\\?\\C:\\Users\\u\\Google Drive', name=u'plan.mp3', parent_ino=844424930207017)]
2015-03-23 16:34:07,861 -0400 INFO pid=2576 1224:MainThread      common.contextmenu_action_controller:187 Share Google document: C:\Users\u\Google Drive\plan.mp3
2015-03-23 16:34:25,884 -0400 INFO pid=2576 3568:Worker-0        common.workers:199 Worker successfully completed [ImmutableChange(Direction.DOWNLOAD, Action.CHANGE_ACL, ino=1125899906846942, name=plan.mp3, rid=0Bz0ye6gXtiZaVl8yVU5mWHlGbWc, parent_ino=844424930207017)]
2015-03-23 16:42:16,964 -0400 INFO pid=2576 4004:LocalWatcher    common.aggregator:114 --------> Received event RawEvent(DELETE, path=u'\\\\?\\C:\\Users\\u\\Google Drive\\plan.mp3', time=1427143336.964, ino=1125899906846942L, parent_ino=844424930207017L)
2015-03-25 11:22:47,053 -0400 INFO pid=3164 1528:MainThread      common.sync_app:1778 Sign out remove token success: True
2015-03-25 11:22:48,878 -0400 INFO pid=3164 1528:MainThread      common.sync_app:1741 Deleting file: C:\Users\u\AppData\Local\Google\Drive\user_default\snapshot.db
FeatureSwitchSettings(
not a line of the log
"""


def test_the_log_s_events():
    events = list(gdrive.log_events(LOG, []))
    kinds = [e["event"] for e in events]
    assert kinds == ["client started", "signed in", "local create", "snapshot: cloud entry", "snapshot: local entry",
                     "upload create", "upload create", "shared", "download change_acl", "local delete", "signed out",
                     "client deleted its file"]
    assert events[1]["name"] == "someone@example.org"
    create = events[2]
    assert create["path"] == "\\\\?\\C:\\Users\\u\\Google Drive\\plan.mp3" and create["ino"] == 1125899906846942
    assert create["time"] == 1427142755072000000                       # the file system's own time, not the line's
    uploads = events[5:7]
    assert [u["name"] for u in uploads] == ["a.jpg", "plan.mp3"] and uploads[1]["ino"] == 1125899906846942
    assert uploads[1]["path"].endswith("Google Drive\\plan.mp3") and uploads[0]["time"] == 1427142765415000000
    assert events[8]["doc_id"] == "0Bz0ye6gXtiZaVl8yVU5mWHlGbWc" and events[4]["checksum"].startswith("2c4553")


def _snapshot(path, signed_out):
    db = sqlite3.connect(path, isolation_level=None)
    db.execute("PRAGMA page_size = 1024")
    db.execute("PRAGMA secure_delete = OFF")
    db.execute("PRAGMA journal_mode = WAL")
    db.execute("PRAGMA wal_autocheckpoint = 0")
    db.execute("CREATE TABLE cloud_entry (doc_id TEXT, filename TEXT, modified INTEGER, created INTEGER, acl_role "
               "INTEGER, doc_type INTEGER, removed INTEGER, size INTEGER, checksum TEXT, shared INTEGER, resource_type "
               "TEXT, PRIMARY KEY (doc_id))")
    db.execute("CREATE TABLE local_entry (inode_number INTEGER, filename TEXT, modified INTEGER, checksum TEXT, size "
               "INTEGER, PRIMARY KEY (inode_number))")
    db.execute("CREATE TABLE mapping (inode_number INTEGER, doc_id TEXT, UNIQUE (inode_number))")
    db.execute("CREATE TABLE local_relations (child_inode_number INTEGER, parent_inode_number INTEGER)")
    db.execute("INSERT INTO cloud_entry VALUES ('0Bz0ye6gXtiZaVl8yVU5mWHlGbWc', 'plan.mp3', 1422636560, 1427142765, "
               "0, 1, 0, 6844294, '2c4553f99533d85adb104b3a5c38521a', 1, 'file')")
    db.execute("INSERT INTO local_entry VALUES (844424930207017, '\\\\?\\C:\\Users\\u\\Google Drive', NULL, NULL, NULL)")
    db.execute("INSERT INTO local_entry VALUES (1125899906846942, 'plan.mp3', 1422636560.55, "
               "'2c4553f99533d85adb104b3a5c38521a', 6844294)")
    db.execute("INSERT INTO mapping VALUES (1125899906846942, '0Bz0ye6gXtiZaVl8yVU5mWHlGbWc')")
    db.execute("INSERT INTO local_relations VALUES (1125899906846942, 844424930207017)")
    if signed_out:
        for table in ("cloud_entry", "local_entry", "mapping", "local_relations"):
            db.execute(f"DELETE FROM {table}")
    shutil.copy(str(path) + "-wal", str(path) + ".wal-copy")
    shutil.copy(path, str(path) + ".copy")
    db.close()
    return pathlib.Path(str(path) + ".copy").read_bytes(), pathlib.Path(str(path) + ".wal-copy").read_bytes()


def test_snapshot_rows_live_and_after_sign_out(tmp_path):
    # After sign-out's DELETE the -wal still holds the frame where the rows were live: an older copy of the page
    # (on the Data Leakage PC that frame was reused too, and the rows were read from free space: deleted)
    for signed_out, state in ((False, "live"), (True, "older copy")):
        data, wal = _snapshot(tmp_path / f"s{signed_out}.db", signed_out)
        rows = list(gdrive.database_rows("snapshot.db", data, wal, []))
        cloud = next(r for r in rows if r["event"] == "cloud entry")
        assert (cloud["doc_id"], cloud["size"], cloud["shared"], cloud["state"]) == ("0Bz0ye6gXtiZaVl8yVU5mWHlGbWc",
                                                                                     6844294, 1, state)
        assert cloud["created"] == 1427142765 * 10**9
        local = next(r for r in rows if r["event"] == "local entry" and r["name"] == "plan.mp3")
        assert local["ino"] == 1125899906846942 and local["doc_id"] == "0Bz0ye6gXtiZaVl8yVU5mWHlGbWc"
        assert local["path"] == "\\\\?\\C:\\Users\\u\\Google Drive\\plan.mp3" and local["state"] == state


def test_settings_hide_credentials(tmp_path):
    db = sqlite3.connect(tmp_path / "c.db", isolation_level=None)
    db.execute("CREATE TABLE data (entry_key TEXT, data_key TEXT, data_value TEXT, UNIQUE (entry_key, data_key, "
               "data_value))")
    db.execute("INSERT INTO data VALUES ('local_sync_root_path', 'value', 'C:\\Users\\u\\Google Drive')")
    db.execute("INSERT INTO data VALUES ('tango_storage', 'value', 'gAJ9cQFVC0NsaWVudFRva2Vu')")
    db.close()
    rows = {r["name"]: r["value"] for r in gdrive.database_rows("sync_config.db", (tmp_path / "c.db").read_bytes(),
                                                                None, [])}
    assert rows["local_sync_root_path"] == "C:\\Users\\u\\Google Drive"
    assert "gAJ9" not in rows["tango_storage"] and rows["tango_storage"].startswith("(not shown")


def test_the_command_reads_a_deleted_account_folder(tmp_path, monkeypatch):
    data, wal = _snapshot(tmp_path / "s.db", True)
    folder = "/Users/u/AppData/Local/Google/Drive/user_default"
    contents = {folder + "/sync_log.log": LOG.encode(), folder + "/snapshot.db": b"\x17\x00\x00\x00SCCA" + bytes(1024),
                folder + "/snapshot.db-wal": wal}
    rows = [("/", None, "", "dir", 0, 1, 0)]
    parts = folder.strip("/").split("/")
    for i in range(1, len(parts) + 1):
        path = "/" + "/".join(parts[:i])
        rows.append((path, "/" + "/".join(parts[:i - 1]) if i > 1 else "/", parts[i - 1], "dir", 0, 10 + i, 0))
    for n, (path, blob) in enumerate(contents.items()):
        rows.append((path, folder, path.rsplit("/", 1)[1], "file", len(blob), 40 + n, 0 if path.endswith(".log") else 1))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0", fs=None))
    result = ops.run_google_drive(session, types.SimpleNamespace(path=None), lambda m: None)
    found = list(result.rows)
    upload = next(r for r in found if r["event"] == "upload create" and r["name"] == "plan.mp3")
    assert (upload["user"], upload["mft_entry"], upload["mft_sequence"]) == ("u", 4318, 4)
    assert upload["time"] == "2015-03-23T20:32:45.4150000Z"
    cloud = next(r for r in found if r["event"] == "cloud entry")
    assert cloud["state"] == "older copy" and cloud["doc_id"] == "0Bz0ye6gXtiZaVl8yVU5mWHlGbWc"
    assert any("deleted, read where their data still is" in n for n in result.notes)
    # as fields (the MCP server's list, 2026-12-19, item 4): deleted, and its bytes no longer SQLite's
    assert result.summary["databases_state"][folder] == {
        "snapshot.db": {"present": True, "deleted": True, "sqlite": False},
        "sync_config.db": {"present": False, "deleted": False, "sqlite": None}}
    assert result.summary["shadows"] == []                     # no shadow copies on this stand-in volume
    assert any("only its -wal is read" in n for n in result.notes)
    # every event of the folder, the log's and the databases', goes through the lost-ino match (round r1204)
    seen = []
    monkeypatch.setattr(gdrive, "match_lost_inos", lambda events: seen.append({e.get("source") for e in events}))
    list(ops.run_google_drive(session, types.SimpleNamespace(path=None), lambda m: None).rows)
    assert seen and {"sync_log.log", "snapshot.db"} <= seen[0]
    # a volume with shadow copies: the hint names them, and the summary gives them as {label, made}
    from cdexp import cli as cli_mod
    from cdexp import disk

    made = 1_427_140_800 * 10**9                                 # 2015-03-23T20:00:00Z
    monkeypatch.setattr(disk, "shadow_copies", lambda fh: [(1, made, None), (2, made + 3600 * 10**9, None)])
    session.volume = types.SimpleNamespace(fs_type="ntfs", label="0", fs=None, fh=object())
    shadowed = ops.run_google_drive(session, types.SimpleNamespace(path=None), lambda m: None)
    list(shadowed.rows)
    assert shadowed.summary["shadows"] == [{"label": "0@vss1", "made": cli_mod._time(made)},
                                           {"label": "0@vss2", "made": cli_mod._time(made + 3600 * 10**9)}]
    assert any("run google-drive on 0@vss1 (made " in n for n in shadowed.notes)


def test_the_api_and_cli_take_it():
    from cdexp import cli
    from cdexp.gui import analysis, server

    assert analysis.Analyses._options("google-drive", {"path": "/x"}).path == ["/x"]
    assert "google-drive" in server.FEATURES
    assert cli.build_parser().parse_args(["google-drive", "d"]).func is cli.cmd_google_drive


def test_deleted_databases_point_to_the_shadow_copies(tmp_path, monkeypatch):
    """The cdexp MCP server's round 26: its agent did not run google-drive on the shadow copy, where the Data Leakage
    PC's databases are live (1@vss1, made before the sign-out); the note now names it."""
    from cdexp import disk

    monkeypatch.setattr(disk, "shadow_copies", lambda fh: [(1, 1427295447 * 10**9, None)])
    data, wal = _snapshot(tmp_path / "s.db", True)
    folder = "/Users/u/AppData/Local/Google/Drive/user_default"
    contents = {folder + "/snapshot.db-wal": wal}
    rows = [("/", None, "", "dir", 0, 1, 0)]
    parts = folder.strip("/").split("/")
    for i in range(1, len(parts) + 1):
        rows.append(("/" + "/".join(parts[:i]), "/" + "/".join(parts[:i - 1]) if i > 1 else "/", parts[i - 1], "dir",
                     0, 10 + i, 0))
    rows.append((folder + "/snapshot.db-wal", folder, "snapshot.db-wal", "file", len(wal), 40, 1))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="1", fs=None, fh=object()))
    result = ops.run_google_drive(session, types.SimpleNamespace(path=None), lambda m: None)
    list(result.rows)
    assert any("run google-drive on 1@vss1 (made 2015-03-25T14:57:27" in n for n in result.notes)


def test_a_drive_for_desktop_folder_is_named_as_not_read(tmp_path):
    """Drive for desktop (DriveFS) keeps another format, not read (limit gdrive-drivefs): where its folder is on the
    volume, the run says so, and with none there it says nothing about it."""
    def run(with_drivefs):
        rows = [("/", None, "", "dir", 0, 1, 0)]
        parts = ["Users", "u", "AppData", "Local", "Google"] + (["DriveFS"] if with_drivefs else [])
        for i in range(1, len(parts) + 1):
            rows.append(("/" + "/".join(parts[:i]), "/" + "/".join(parts[:i - 1]) if i > 1 else "/", parts[i - 1],
                         "dir", 0, 10 + i, 0))
        ix = Index(tmp_path / f"i{with_drivefs}")
        ix._reset()
        ix._insert(rows)
        ix._finish({})
        session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                        volume=types.SimpleNamespace(fs_type="ntfs", label="0", fs=None))
        result = ops.run_google_drive(session, types.SimpleNamespace(path=None), lambda m: None)
        assert not list(result.rows)
        return result
    result = run(True)
    assert "Drive for desktop (DriveFS) is not read, and its folder is here: /Users/u/AppData/Local/Google/DriveFS" \
        in result.notes and result.summary["drivefs_folders"] == 1
    assert not any("DriveFS" in n for n in run(False).notes)


def test_a_deleted_local_entry_with_its_ino_lost_is_matched_by_content():
    """The MCP server's round r1204, ask 1 (the Data Leakage PC's 1@vss1, happy_holiday.jpg): a deleted local_entry
    record whose rowid was written over has no ino; the one file with its name, checksum and size elsewhere gives
    it, and the doc_id logged for that file, said as matched. Two such files: not matched, and said."""
    from cdexp import gdrive

    lost = {"event": "local entry", "name": "happy_holiday.jpg", "ino": None, "checksum": "0C77D6A2", "size": 440517,
            "state": "deleted", "note": None}
    log_local = {"event": "snapshot: local entry", "name": "happy_holiday.jpg", "ino": 4503599627374809,
                 "checksum": "0c77d6a2", "size": 440517}
    log_change = {"event": "download change_acl", "name": "happy_holiday.jpg", "ino": 4503599627374809,
                  "doc_id": "0Bz0ye6gXtiZaakx6d3R3c0JmM1U"}
    events = [lost, log_local, log_change]
    gdrive.match_lost_inos(events)
    assert (lost["ino"], lost["doc_id"]) == (4503599627374809, "0Bz0ye6gXtiZaakx6d3R3c0JmM1U")
    assert lost["note"].startswith("ino and doc_id matched, not read")
    twice = dict(lost, ino=None, doc_id=None, note=None)
    other = dict(log_local, ino=1125899906846942)
    gdrive.match_lost_inos([twice, log_local, other])
    assert twice["ino"] is None and "2 files have its name, checksum and size: not matched" in twice["note"]
    kept = dict(log_local)                                   # a row with its own ino is left as it is
    gdrive.match_lost_inos([kept, other])
    assert kept["ino"] == 4503599627374809 and "note" not in kept


def test_files_under_a_folder_named_with_path_are_read_not_dropped(tmp_path, monkeypatch):
    """The engineering review's D-425 (2026-12-15): run_google_drive kept only files matching the AppData layout, so a
    copy of an account folder elsewhere, named with --path ("or under each folder named"), was dropped without a
    word. Its own folder is the account folder now. And a non-text local name no longer raises in local_path."""
    folder = "/evidence/gdrive-copy"
    contents = {folder + "/sync_log.log": LOG.encode()}
    rows = [("/", None, "", "dir", 0, 1, 0), ("/evidence", "/", "evidence", "dir", 0, 2, 0),
            (folder, "/evidence", "gdrive-copy", "dir", 0, 3, 0)]
    for n, (path, blob) in enumerate(contents.items()):
        rows.append((path, folder, path.rsplit("/", 1)[1], "file", len(blob), 40 + n, 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0", fs=None))
    result = ops.run_google_drive(session, types.SimpleNamespace(path=[folder]), lambda m: None)
    found = list(result.rows)
    assert any(r["event"] == "upload create" and r["name"] == "plan.mp3" for r in found), found[:3]

