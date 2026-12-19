"""FileZilla's profile (cdexp/filezilla.py; `cdexp network`): the servers it connected to and saved, and its last tabs.
The MCP server's round r1219: on the Windows 10 image FileZilla's server and folders were read by hand. The shapes here
are those of FileZilla 3.53.1's files on that image (its recentservers.xml and filezilla.xml's Tab data)."""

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
