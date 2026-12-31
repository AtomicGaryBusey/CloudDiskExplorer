"""FileZilla's profile (cdexp/filezilla.py; `cdexp network`): the servers it connected to and saved, and its last tabs.
The MCP server's round r1219: on the Windows 10 image FileZilla's server and folders were read by hand. The shapes here
are those of FileZilla 3.53.1's files on that image (its recentservers.xml and filezilla.xml's Tab data)."""

import json
import sqlite3
import types

import pytest

from cdexp import cli, filezilla, winsys

RECENT = b"""<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.53.1" platform="windows"><RecentServers><Server><Host>192.168.1.20</Host><Port>21</Port>
<Protocol>0</Protocol><Type>0</Type><User>kali</User><Logontype>2</Logontype></Server></RecentServers></FileZilla3>"""

SITES = b"""<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3><Servers><Folder expanded="1">Work<Server><Host>sftp.example.org</Host><Port>22</Port><Protocol>1</Protocol>
<User>alice</User><Logontype>1</Logontype><Pass encoding="base64">c2VjcmV0</Pass><Name>Work SFTP</Name></Server></Folder>
<Server><Host>ftp.example.net</Host><Protocol>9</Protocol><Logontype>0</Logontype><Name>Anon</Name></Server></Servers>
</FileZilla3>"""

SETTINGS = b"""<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3><Settings><Setting name="Tab data" sensitive="1"><Tabs><Tab connected="1" selected="1">
<Host>192.168.1.20</Host><Port>21</Port><User>kali</User><RemotePath>1 0 4 home 4 kali 9 Documents</RemotePath>
<LocalPath>C:\\Users\\John Doe\\My Documents\\</LocalPath></Tab></Tabs></Setting></Settings></FileZilla3>"""


def test_servers_recent_and_saved_with_no_password_value():
    (recent,) = filezilla.servers(RECENT, "recent")
    assert {k: recent[k] for k in ("host", "port", "protocol", "user", "logon_type", "password_stored")} == {
        "host": "192.168.1.20", "port": "21", "protocol": "FTP", "user": "kali", "logon_type": "ask for password",
        "password_stored": False}
    saved, anonymous = filezilla.servers(SITES, "saved")
    assert (saved["host"], saved["protocol"], saved["folder"], saved["name"]) == (
        "sftp.example.org", "SFTP", "Work", "Work SFTP")
    assert saved["password_stored"] is True and "c2VjcmV0" not in repr(saved) and "secret" not in repr(saved)
    assert anonymous["protocol"] == "9" and anonymous["logon_type"] == "anonymous" and anonymous["folder"] is None


def test_last_tabs_and_remote_paths():
    (tab,) = filezilla.last_tabs(SETTINGS)
    assert (tab["host"], tab["connected"], tab["remote_path"], tab["local_path"]) == (
        "192.168.1.20", True, "/home/kali/Documents", "C:\\Users\\John Doe\\My Documents\\")
    assert tab["remote_path_raw"] == "1 0 4 home 4 kali 9 Documents"
    assert filezilla.remote_path("1 0 6 my dir") == "/my dir"          # a segment taken by its length, space and all
    assert filezilla.remote_path("1 0") == "/"
    for bad in ("1 0 9 short", "x", "1 0 a b", "", None):
        assert filezilla.remote_path(bad) is None, bad


@pytest.mark.parametrize("data", [b"<a>", b"not xml",
                                  b'<!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><FileZilla3>&b;</FileZilla3>'])
def test_hostile_files_are_refused_not_followed(data):
    with pytest.raises(ValueError, match="not readable XML"):
        filezilla.servers(data, "recent")
    with pytest.raises(ValueError, match="not readable XML"):
        filezilla.last_tabs(data)


def test_network_finds_each_profile_and_shows_it(monkeypatch):
    folder = "/Users/John Doe/AppData/Roaming/FileZilla"
    files = {f"{folder}/recentservers.xml": RECENT, f"{folder}/filezilla.xml": SETTINGS,
             "/elsewhere/recentservers.xml": RECENT}                       # not in a FileZilla folder: not read
    rows = [{"path": p, "kind": "file", "deleted": 0} for p in files]
    index = types.SimpleNamespace(find=lambda name: [r for r in rows if r["path"].rsplit("/", 1)[1].lower() == name])
    monkeypatch.setattr(winsys.timezone, "_read", lambda volume, disk, row, limit: files[row["path"]])
    (found,) = winsys.find_file_transfer(None, None, index)
    assert (found["system"], found["client"], found["user"], found["artifact"]) == (
        "file-transfer", "FileZilla", "John Doe", folder)
    assert [s["host"] for s in found["servers"]] == ["192.168.1.20"] and found["tabs"][0]["connected"]
    text = "\n".join(cli.network_lines(found))
    assert "recent server 192.168.1.20:21  FTP  user kali  logon ask for password" in text
    assert "last tab 192.168.1.20 (connected)  remote /home/kali/Documents" in text
    files[f"{folder}/recentservers.xml"] = b"not xml"
    (broken,) = winsys.find_file_transfer(None, None, index)
    assert broken["servers"] == [] and broken["notes"][0].startswith(f"{folder}/recentservers.xml: not read")


def _queue(tmp_path, *files, name="q.sqlite3"):
    """A queue.sqlite3 with FileZilla 3.53.1's tables, in UTF-16 as it writes them."""
    db = tmp_path / name
    con = sqlite3.connect(db)
    con.execute("PRAGMA encoding = 'UTF-16le'")
    con.executescript("""
        CREATE TABLE servers (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, host TEXT NOT NULL, port INTEGER, user TEXT,
            password TEXT, protocol INTEGER);
        CREATE TABLE files (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, server INTEGER NOT NULL, source_file TEXT,
            target_file TEXT, local_path INTEGER, remote_path INTEGER, size INTEGER, error_count INTEGER, flags INTEGER);
        CREATE TABLE local_paths (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, path TEXT NOT NULL);
        CREATE TABLE remote_paths (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, path TEXT NOT NULL);""")
    if files:
        con.execute("INSERT INTO servers VALUES (3, '192.168.1.20', 21, 'kali', 'hunter2', 0)")
        con.execute("INSERT INTO local_paths VALUES (5, 'C:\\out\\')")
        con.execute("INSERT INTO remote_paths VALUES (7, '1 0 4 home 4 kali')")
        con.executemany("INSERT INTO files (server, source_file, target_file, local_path, remote_path, size, error_count, "
                        "flags) VALUES (3, ?, NULL, 5, 7, 1234, 2, 1)", [(f,) for f in files])
    con.commit()
    con.close()
    return db


def test_an_empty_queue_is_said(tmp_path):
    """The MCP server's round r1224: FileZilla's queue was empty on the Windows 10 image, and nothing said so."""
    never = filezilla.queue(_queue(tmp_path).read_bytes())
    assert (never["transfers"], never["count"], never["ever"]) == ([], 0, None)
    assert filezilla.queue_said(never).startswith("empty: no transfer waiting. SQLite has no count of the rows ever put in it")
    db = _queue(tmp_path, "a.txt", "b.txt", name="done.sqlite3")
    con = sqlite3.connect(db)
    con.execute("DELETE FROM files")
    con.commit()
    con.close()
    done = filezilla.queue(db.read_bytes())
    assert done["count"] == 0 and "though it has held 2 " in filezilla.queue_said(done)
    for bad in (b"", b"not a database", _other(tmp_path)):
        with pytest.raises(ValueError):
            filezilla.queue(bad)


def _other(tmp_path) -> bytes:
    con = sqlite3.connect(tmp_path / "other")
    con.execute("CREATE TABLE x (y)")
    con.commit()
    con.close()
    return (tmp_path / "other").read_bytes()


def test_a_waiting_transfer_is_listed_with_no_password(tmp_path, monkeypatch):
    found = filezilla.queue(_queue(tmp_path, "plans.zip").read_bytes())
    (one,) = found["transfers"]
    assert one == {"host": "192.168.1.20", "port": "21", "protocol": "FTP", "user": "kali", "password_stored": True,
                   "source_file": "plans.zip", "target_file": None, "local_path": "C:\\out\\",
                   "remote_path": "/home/kali", "remote_path_raw": "1 0 4 home 4 kali", "size": 1234, "errors": 2, "flags": 1}
    assert "hunter2" not in repr(found) and filezilla.queue_said(found) == "1 transfer(s) waiting"
    monkeypatch.setattr(filezilla, "MAX_SERVERS", 2)
    many = filezilla.queue(_queue(tmp_path, "a", "b", "c", name="many").read_bytes())
    assert (len(many["transfers"]), many["count"]) == (2, 3) and "first 2 of 3" in many["notes"][0]


def test_network_says_what_the_queue_holds(tmp_path, monkeypatch):
    folder = "/Users/x/AppData/Roaming/FileZilla"
    files = {f"{folder}/filezilla.xml": SETTINGS, f"{folder}/queue.sqlite3": _queue(tmp_path, "plans.zip").read_bytes()}
    index = types.SimpleNamespace(find=lambda name: [{"path": p, "kind": "file", "deleted": 0} for p in files
                                                     if p.rsplit("/", 1)[1].lower() == name])
    monkeypatch.setattr(winsys.timezone, "_read", lambda volume, disk, row, limit: files[row["path"]])

    def shown():
        (found,) = winsys.find_file_transfer(None, None, index)
        return "\n".join(cli.network_lines(found))
    assert "queue (queue.sqlite3): 1 transfer(s) waiting" in shown()
    assert "plans.zip  server 192.168.1.20  remote /home/kali  local C:\\out\\  1234 bytes  2 error(s)" in shown()
    files[f"{folder}/queue.sqlite3"] = b"junk"
    assert f"note: {folder}/queue.sqlite3: not read" in shown()
    del files[f"{folder}/queue.sqlite3"]
    assert "no queue.sqlite3 here: whether transfers were waiting is not known" in shown()


def _changed(tmp_path, name, *statements) -> bytes:
    db = _queue(tmp_path, "a.txt", "b.txt", name=name)
    con = sqlite3.connect(db)
    for statement in statements:
        con.execute(statement)
    con.commit()
    con.close()
    return db.read_bytes()


def test_a_crafted_row_does_not_break_the_queue(tmp_path):
    """The commit review of the queue: a BLOB for a size broke the JSON, and one bad path lost every row."""
    found = filezilla.queue(_changed(tmp_path, "blob", "UPDATE files SET size = x'00ff', flags = 'x', error_count = 1.5 "
                                                      "WHERE source_file = 'a.txt'"))
    json.dumps(found)
    first, second = found["transfers"]
    assert (first["size"], first["flags"], first["errors"]) == (None, None, None) and second["size"] == 1234
    assert any("not a whole number" in n for n in found["notes"])
    two = chr(0xB2)                                                    # a digit to isdigit, not to int
    assert filezilla.remote_path(f"1 0 {two} ab") is None
    found = filezilla.queue(_changed(tmp_path, "path", f"UPDATE remote_paths SET path = '1 0 {two} ab'"))
    assert found["count"] == 2 and {(t["remote_path"], t["remote_path_raw"]) for t in found["transfers"]} == {
        (None, f"1 0 {two} ab")}


def test_a_row_that_fails_keeps_its_raw_values(tmp_path, monkeypatch):
    monkeypatch.setattr(filezilla, "remote_path", lambda text: 1 // 0)
    found = filezilla.queue(_queue(tmp_path, "a.txt", "b.txt").read_bytes())
    assert [(t["source_file"], t["remote_path"], t["remote_path_raw"]) for t in found["transfers"]] == [
        ("a.txt", None, "1 0 4 home 4 kali"), ("b.txt", None, "1 0 4 home 4 kali")]
    assert any("2 remote path(s) not decoded" in n for n in found["notes"])


def test_a_queue_not_read_whole_is_not_called_empty(tmp_path, monkeypatch):
    from cdexp import browsers

    data = _queue(tmp_path).read_bytes()
    rows = browsers._rows
    for broken in ("files", "sqlite_sequence"):
        def damaged(db, name, notes, only, broken=broken):
            if name == broken:
                notes.append(f"table {name}: damaged after 0 row(s) (x)")
                return []
            return rows(db, name, notes, only)
        monkeypatch.setattr(browsers, "_rows", damaged)
        found = filezilla.queue(data)
        said = filezilla.queue_said(found)
        assert found["ever"] is None and said.startswith("not read whole" if broken == "files" else "empty"), said
        assert any("damaged" in n for n in found["notes"])
    assert "the count of the rows ever put in it could not be read" in said
    monkeypatch.setattr(browsers, "_rows", rows)
    found = filezilla.queue(_changed(tmp_path, "seq", "DELETE FROM files", "DELETE FROM sqlite_sequence"))
    assert found["ever"] is None and "no count of the rows ever put in it" in filezilla.queue_said(found)
