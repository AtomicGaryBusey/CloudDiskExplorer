"""Explorer's most-recently-used lists (cdexp/explorermru.py; `cdexp explorer`), on a hive built here. The real
check was the Data Leakage PC: informant's one search ("secret", its key written 2015-03-23 18:40:17 UTC), the Run
dialog's \\\\10.11.11.128\\secured_drive, and DefaultToMastered 0 in a CD Burning key written 2015-03-24 20:53:16 UTC."""

import struct
import types

import hivewriter as hw
from cdexp import explorermru, files, ops, registry
from cdexp.index import Index
from test_shortcuts import file_item, root_item, volume_item

E = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"


def _mru(*slots) -> bytes:
    return struct.pack(f"<{len(slots) + 1}I", *slots, 0xFFFFFFFF)


def ntuser() -> bytes:
    root = hw.Key("NTUSER")
    microsoft = root.key("Software").key("Microsoft")
    explorer = microsoft.key("Windows").key("CurrentVersion").key("Explorer")
    explorer.key("WordWheelQuery").value("MRUListEx", hw.REG_BINARY, _mru(1, 0)) \
        .value("0", hw.REG_BINARY, "older".encode("utf-16-le") + b"\0\0") \
        .value("1", hw.REG_BINARY, "secret".encode("utf-16-le") + b"\0\0")
    explorer.key("RunMRU").value("MRUList", hw.REG_SZ, "ba").value("a", hw.REG_SZ, "cmd\\1") \
        .value("b", hw.REG_SZ, "\\\\server\\share\\1")
    lnk = file_item("PROPOS~1.LNK", "proposal.lnk", folder=False) + b"\0\0"
    docs = explorer.key("RecentDocs").value("MRUListEx", hw.REG_BINARY, _mru(0)) \
        .value("0", hw.REG_BINARY, "proposal.docx".encode("utf-16-le") + b"\0\0" + lnk)
    docs.key(".docx").value("MRUListEx", hw.REG_BINARY, _mru(0)) \
        .value("0", hw.REG_BINARY, "proposal.docx".encode("utf-16-le") + b"\0\0" + lnk)
    pidl = root_item() + volume_item("E") + file_item("SECRET", "secret") + file_item("PLAN~1.XLS", "plan.xlsx",
                                                                                      folder=False) + b"\0\0"
    dialogs = explorer.key("ComDlg32")
    dialogs.key("OpenSavePidlMRU").key("xlsx").value("MRUListEx", hw.REG_BINARY, _mru(0)).value("0", hw.REG_BINARY, pidl)
    dialogs.key("LastVisitedPidlMRU").value("MRUListEx", hw.REG_BINARY, _mru(0)) \
        .value("0", hw.REG_BINARY, "EXCEL.EXE".encode("utf-16-le") + b"\0\0" + root_item() + volume_item("E")
               + file_item("SECRET", "secret") + b"\0\0")
    explorer.key("CD Burning").value("DefaultToMastered", hw.REG_DWORD, 0) \
        .value("CD Recorder Drive", hw.REG_SZ, "\\\\?\\Volume{c9a1c044-d2d7-11e4-9dae-806e6f6e6963}\\")
    explorer.key("TypedPaths").value("url1", hw.REG_SZ, "C:\\Temp")
    microsoft.key("Internet Explorer").key("TypedURLs").value("url1", hw.REG_SZ, "http://example.org/")
    return hw.hive(root)


def test_every_list_in_its_order():
    hive, _ = registry.open_hive(ntuser())
    rows = list(explorermru.entries(hive))
    by = {}
    for r in rows:
        by.setdefault(r["list"], []).append(r)
    assert [(r["position"], r["text"]) for r in by["WordWheelQuery"]] == [(0, "secret"), (1, "older")]
    assert [r["text"] for r in by["RunMRU"]] == ["\\\\server\\share", "cmd"]
    assert [r["text"] for r in by["TypedPaths"]] == ["C:\\Temp"] and by["TypedURLs"][0]["text"] == "http://example.org/"
    docs = by["RecentDocs"]
    assert [(r["key"].rsplit("\\", 1)[-1], r["text"], r["target"]) for r in docs] == [
        ("RecentDocs", "proposal.docx", "proposal.lnk"), (".docx", "proposal.docx", "proposal.lnk")]
    (opened,) = by["OpenSavePidlMRU"]
    assert opened["text"] == "My Computer\\E:\\secret\\plan.xlsx"
    (visited,) = by["LastVisitedPidlMRU"]
    assert (visited["text"], visited["target"]) == ("EXCEL.EXE", "My Computer\\E:\\secret")
    burn = {r["value"]: r["text"] for r in by["CD Burning"]}
    assert burn["DefaultToMastered"] == "burn like a USB flash drive (Live File System)"
    assert all(r["key_written"] for r in rows)


def test_a_damaged_mru_list_does_not_raise():
    root = hw.Key("NTUSER")
    explorer = root.key("Software").key("Microsoft").key("Windows").key("CurrentVersion").key("Explorer")
    explorer.key("WordWheelQuery").value("MRUListEx", hw.REG_BINARY, b"\x05\x00").value("0", hw.REG_BINARY, b"\xff")
    explorer.key("RecentDocs").value("MRUListEx", hw.REG_BINARY, _mru(0, 7)).value("0", hw.REG_BINARY, b"\x41")
    hive, _ = registry.open_hive(hw.hive(root))
    list(explorermru.entries(hive))


def test_what_a_damaged_shell_item_loses_is_in_the_note():
    """The list's path was given and what its items said of themselves dropped: a short name for a long one, unsaid."""
    item = bytearray(file_item("SECRET~1", "Secret Plans"))
    struct.pack_into("<H", item, struct.unpack_from("<H", item, len(item) - 2)[0], 24)      # its block's size
    damaged = root_item() + bytes(item) + b"\0\0"
    root = hw.Key("NTUSER")
    explorer = root.key("Software").key("Microsoft").key("Windows").key("CurrentVersion").key("Explorer")
    named = "x".encode("utf-16-le") + b"\0\0" + damaged
    explorer.key("RecentDocs").value("MRUListEx", hw.REG_BINARY, _mru(0)).value("0", hw.REG_BINARY, named)
    dialogs = explorer.key("ComDlg32")
    dialogs.key("OpenSavePidlMRU").key("txt").value("MRUListEx", hw.REG_BINARY, _mru(0)) \
        .value("0", hw.REG_BINARY, damaged)
    dialogs.key("LastVisitedPidlMRU").value("MRUListEx", hw.REG_BINARY, _mru(0)).value("0", hw.REG_BINARY, named)
    rows = list(explorermru.entries(registry.open_hive(hw.hive(root))[0]))
    assert [r["list"] for r in rows] == ["RecentDocs", "OpenSavePidlMRU", "LastVisitedPidlMRU"]
    assert all("SECRET~1" in (r["target"] or r["text"]) and "BEEF0004" in r["note"] for r in rows)


def test_the_command_reads_every_users_hive(tmp_path, monkeypatch):
    data = ntuser()
    rows = [("/", None, "", "dir", 0, 5, 0), ("/Users", "/", "Users", "dir", 0, 6, 0),
            ("/Users/informant", "/Users", "informant", "dir", 0, 7, 0),
            ("/Users/informant/NTUSER.DAT", "/Users/informant", "NTUSER.DAT", "file", len(data), 8, 0)]
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([data]))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    result = ops.run_explorer(session, types.SimpleNamespace(path=None), lambda m: None)
    found = list(result.rows)
    search = next(r for r in found if r["list"] == "WordWheelQuery" and r["position"] == 0)
    assert (search["user"], search["text"]) == ("informant", "secret") and search["key_written"].endswith("Z")
    assert result.summary["hives"] == 1 and result.summary["entries"] == len(found)


def test_the_api_and_cli_take_it():
    from cdexp import cli
    from cdexp.gui import analysis, server

    assert analysis.Analyses._options("explorer", {"path": "/Users/x/NTUSER.DAT"}).path == ["/Users/x/NTUSER.DAT"]
    assert "explorer" in server.FEATURES
    assert cli.build_parser().parse_args(["explorer", "d"]).func is cli.cmd_explorer



def test_office_file_and_place_mru_with_their_opened_times():
    """The cdexp MCP server's round r1109 (DL PC r1): Office's File MRU was not listed, and its [T...] times were left
    for the agent to decode. Item 1 is the most recent; [T...] is a FILETIME in hex; Office 2013 on keep the lists per
    account under User MRU; Office 2007 kept the path alone."""
    root = hw.Key("NTUSER")
    office = root.key("Software").key("Microsoft").key("Office")
    word = office.key("15.0").key("Word")
    account = word.key("User MRU").key("LiveId_0123")
    account.key("File MRU").value("Item 2", hw.REG_SZ, "[F00000000][T01D06717F2C7B8C0][O00000000]*C:\\old.docx") \
        .value("Item 1", hw.REG_SZ, "[F00000001][T01D0672C2D6A3B00][O00000000]*E:\\secret\\plan.docx") \
        .value("Max Display", hw.REG_DWORD, 25)
    account.key("Place MRU").value("Item 1", hw.REG_SZ, "[F00000000][T01D0672C2D6A3B00][O00000000]*E:\\secret\\")
    office.key("12.0").key("Excel").key("File MRU").value("Item 1", hw.REG_SZ, "C:\\2007.xls")
    office.key("Common").key("File MRU").value("Item 1", hw.REG_SZ, "[T01D0672C2D6A3B00]*not a version")
    hive, _ = registry.open_hive(hw.hive(root))
    by = {}
    for r in explorermru.entries(hive):
        by.setdefault(r["list"], []).append(r)
    files_ = by["Office File MRU (Word 15.0, LiveId_0123)"]
    assert [(r["position"], r["value"], r["text"]) for r in files_] == [
        (0, "Item 1", "E:\\secret\\plan.docx"), (1, "Item 2", "C:\\old.docx")]
    from cdexp import cli
    assert cli._time_full(files_[0]["opened"]).startswith("2015-03-25T")      # 0x01D0672C2D6A3B00
    assert files_[0]["note"] == "recorded as [F00000001][T01D0672C2D6A3B00][O00000000]"
    assert by["Office Place MRU (Word 15.0, LiveId_0123)"][0]["text"] == "E:\\secret\\"
    (old,) = by["Office File MRU (Excel 12.0)"]
    assert (old["text"], old["opened"], old["note"]) == ("C:\\2007.xls", None, None)
    assert not any("Common" in name for name in by)                      # not a version's key
    assert explorermru.office_item("[T7FFFFFFFFFFFFFFF]*x") == ("x", None, "[T7FFFFFFFFFFFFFFF]")   # past 9999


def test_windows_xps_last_visited_folder_is_a_string():
    """Windows XP's LastVisitedMRU keeps the folder as a UTF-16 string after the program, not as shell items: on the
    Hacking Case it was read as items, and the colon of "C:" (0x3A) showed as an unknown item of type 0x3a. A value
    whose rest is not a clean string is still read as shell items."""
    root = hw.Key("NTUSER")
    dialogs = root.key("Software").key("Microsoft").key("Windows").key("CurrentVersion").key("Explorer") \
        .key("ComDlg32")
    folder = "C:\\Documents and Settings\\Mr. Evil\\Desktop"
    dialogs.key("LastVisitedMRU").value("MRUList", hw.REG_SZ, "ba") \
        .value("a", hw.REG_BINARY, "Explorer.EXE".encode("utf-16-le") + b"\0\0" + folder.encode("utf-16-le") + b"\0\0") \
        .value("b", hw.REG_BINARY, "notepad.exe".encode("utf-16-le") + b"\0\0" + root_item() + volume_item("E")
               + file_item("SECRET", "secret") + b"\0\0")
    hive, _ = registry.open_hive(hw.hive(root))
    rows = [r for r in explorermru.entries(hive) if r["list"] == "LastVisitedMRU"]
    assert [(r["text"], r["target"]) for r in rows] == [("notepad.exe", rows[0]["target"]), ("Explorer.EXE", folder)]
    assert rows[0]["target"].endswith("secret") and "UNKNOWN" not in rows[0]["target"]
