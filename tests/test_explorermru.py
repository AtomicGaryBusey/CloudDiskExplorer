"""Explorer's most-recently-used lists (cdexp/explorermru.py; `cdexp explorer`), on a hive built here. The real
check was the Data Leakage PC: informant's one search ("secret", its key written 2015-03-23 18:40:17 UTC), the Run
dialog's \\\\10.11.11.128\\secured_drive, and DefaultToMastered 0 in a CD Burning key written 2015-03-24 20:53:16 UTC."""

import struct
import tracemalloc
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


T0 = 130_716_000_000_000_000                # 2015-03-23, as a FILETIME


def _docs_hive(lists: dict) -> bytes:
    """An NTUSER.DAT whose RecentDocs lists ("" the one of everything) hold these: {list: (seconds after T0 its key was
    written, [names, the most recent first])}; each name's shortcut is NAME.lnk."""
    root = hw.Key("NTUSER")
    docs = root.key("Software").key("Microsoft").key("Windows").key("CurrentVersion").key("Explorer").key("RecentDocs")
    for name, (written, entries) in lists.items():
        key = docs.key(name) if name else docs
        key.written = T0 + written * 10_000_000
        key.value("MRUListEx", hw.REG_BINARY, _mru(*range(len(entries))))
        for slot, entry in enumerate(entries):
            link = file_item("X.LNK", f"{entry}.lnk", folder=False) + b"\0\0"
            key.value(str(slot), hw.REG_BINARY, entry.encode("utf-16-le") + b"\0\0" + link)
    return hw.hive(root)


def _dated(lists: dict, shortcuts: dict | None = None) -> dict:
    """{(list, position): (estimate, not before, not after, basis, note)}, the times in seconds after T0."""
    hive, _ = registry.open_hive(_docs_hive(lists))
    start = (T0 - 116_444_736_000_000_000) * 100
    after = {f"{name}.lnk": start + int(s * 1e9) for name, s in (shortcuts or {}).items()}
    seconds = lambda ns: None if ns is None else (ns - start) / 1e9
    return {(r["key"].rsplit("\\", 1)[-1] if r["key"] != explorermru.RECENT_DOCS else "", r["position"]):
            (seconds(r["used_estimate"]), seconds(r["used_not_before"]), seconds(r["used_not_after"]), r["used_basis"],
             r["note"]) for r in explorermru.entries(hive, after.get)}


LISTS = {"": (1000, ["a.txt", "b.jpg", "C.txt", "d.jpg", "e.zip"]), ".txt": (1000, ["a.txt", "C.txt"]),
         ".jpg": (600, ["b.jpg", "d.jpg"]), ".zip": (100, ["e.zip"])}


def test_recent_docs_are_dated_by_the_lists_they_are_first_in_and_bounded_between():
    """The MCP server's round r1224: only position 0 had a time. An extension's list dates its first entry, wherever
    that is in the list of everything, and the entries between two dated ones were used between them."""
    found = _dated(LISTS)
    assert found["", 0][:3] == (1000, 600, 1000) and found["", 0][3].startswith("the key's last write")
    assert found["", 1][:3] == (600, 100, 600) and found["", 1][3].startswith("the .jpg list's last write")
    assert found["", 4][:3] == (100, None, 100)
    for where in (("", 2), ("", 3), (".txt", 1), (".jpg", 1)):      # nothing dates them: bounds, no estimate
        assert found[where][:3] == (None, 100, 600) and found[where][3].startswith("bounds only"), where
    hive, _ = registry.open_hive(ntuser())                           # another list's rows are left as they were
    assert all(r["used_estimate"] is None and r["used_basis"] is None for r in explorermru.entries(hive)
               if r["list"] != "RecentDocs")


def test_a_shortcut_dates_an_entry_only_within_its_bounds():
    found = _dated(LISTS, {"C.txt": 400, "d.jpg": 5000, "b.jpg": 599})
    assert found["", 2][0] == found[".txt", 1][0] == 400 and "shortcut" in found["", 2][3]
    assert found["", 3][0] is None and "outside the bounds" in found["", 3][4]      # written since, for something else
    assert found["", 1][0] == 600                                                   # a list's own time comes first
    # A name listed twice (Windows 10's "Z:\\"): the shortcut and the list date the later use, never the earlier
    twice = {"": (900, ["z", "y.txt", "z"]), "Folder": (900, ["z"])}
    found = _dated(twice, {"z": 890})
    assert found["", 0][0] == 900 and found["", 2][0] is None and found["", 2][2] == 900
    assert found["", 2][3].startswith("bounds only") and found["", 2][4] is None
    # The list of everything written a little after the first entry's own (Windows XP, a share used): the earlier
    found = _dated({"": (900, ["share"]), "Folder": (899, ["share"])})
    assert found["", 0][0] == 899 and found["", 0][3].startswith("the Folder list's last write")


def test_lists_written_out_of_order_give_no_lower_bound():
    """A key written since for another reason (an entry removed): its time is no longer its first entry's use."""
    found = _dated({"": (1000, ["a.txt", "b.jpg", "c.zip"]), ".jpg": (300, ["b.jpg"]), ".zip": (800, ["c.zip"])})
    assert found["", 1][:3] == (300, None, 300) and "do not follow the entries' order" in found["", 1][4]
    assert found["", 2][0] is None and found["", 2][2] == 300          # used before b.jpg, whatever .zip's key says
    assert found[".zip", 0][0] is None and found[".zip", 0][2] == 300


def test_the_command_finds_the_shortcuts_beside_each_hive(tmp_path, monkeypatch):
    data = _docs_hive(LISTS)
    start = (T0 - 116_444_736_000_000_000) * 100
    recent = "/Users/u/AppData/Roaming/Microsoft/Windows/Recent"
    parts = recent.split("/")[1:]
    rows = [("/", None, "", "dir", 0, 5, 0)] + [("/" + "/".join(parts[:n + 1]), "/" + "/".join(parts[:n]), part, "dir",
                                                0, 10 + n, 0) for n, part in enumerate(parts)]
    rows += [("/Users/u/NTUSER.DAT", "/Users/u", "NTUSER.DAT", "file", len(data), 50, 0),
             (f"{recent}/C.TXT.lnk", recent, "C.TXT.lnk", "file", 9, 51, 0),
             (f"{recent}/d.jpg.lnk", recent, "d.jpg.lnk", "file", 9, 52, 1)]          # deleted: not Windows' own now
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    ix.db.execute("UPDATE entries SET mtime = ? WHERE ref IN (51, 52)", (start + 400 * 10**9,))
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([data]))
    for fs_type, estimates in (("ntfs", 8), ("fat", 6)):          # FAT's times are local: not used
        session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                        volume=types.SimpleNamespace(fs_type=fs_type, label="0"))
        result = ops.run_explorer(session, types.SimpleNamespace(path=None), lambda m: None)
        found = list(result.rows)
        assert result.summary["recent_docs"] == {"entries": 10, "estimated": estimates, "bounds_only": 10 - estimates}
        assert any("RecentDocs keeps no time" in n and ("local time" in n) == (fs_type == "fat") for n in result.notes)
    assert found[0]["used_estimate"].endswith("Z")


def _crafted(monkeypatch, lists: dict) -> bytes:
    """An NTUSER.DAT of RecentDocs lists {name: (slots in order, {slot: data})} whose equal values share one cell, as a
    crafted hive's can."""
    cells: dict = {}
    plain = hw._Bins.cell

    def cell(self, payload):
        if len(payload) < 200:
            return plain(self, payload)
        if payload not in cells:
            cells[payload] = plain(self, payload)
        return cells[payload]
    monkeypatch.setattr(hw._Bins, "cell", cell)
    root = hw.Key("NTUSER")
    docs = root.key("Software").key("Microsoft").key("Windows").key("CurrentVersion").key("Explorer").key("RecentDocs")
    for name, (order, values) in lists.items():
        key = docs.key(name) if name else docs
        key.value("MRUListEx", hw.REG_BINARY, _mru(*order))
        for slot, data in values.items():
            key.value(str(slot), hw.REG_BINARY, data)
    return hw.hive(root)


LONG = "\u4e00".encode("utf-16-le") * 8000 + b"\0\0"             # 16 KB: about the most one plain cell holds


def test_a_slot_named_again_is_given_once_and_said(monkeypatch):
    """The commit security review of 5b25c54f: MRUListEx can name one slot thousands of times, and each made a row
    with its own copy of the name."""
    hive, _ = registry.open_hive(_crafted(monkeypatch, {"": ([0, 1] + [0] * 3000, {0: LONG, 1: b"b\0\0\0"})}))
    notes = []
    rows = list(explorermru.entries(hive, None, notes))
    assert [(r["position"], r["value"]) for r in rows] == [(0, "0"), (1, "1")]
    assert len(notes) == 1 and "named more than once" in notes[0] and "RecentDocs (3000 times)" in notes[0]


def test_values_that_share_a_cell_are_charged_each_time(monkeypatch):
    """Many keys, or many values, pointing at one large cell: rows are few, their text is not."""
    monkeypatch.setattr(explorermru, "MAX_HELD", 1 << 20)
    data = _crafted(monkeypatch, {f".{n}": (range(20), dict.fromkeys(range(20), LONG)) for n in range(40)})
    assert len(data) < 1 << 17                                       # the hive itself is small
    hive, _ = registry.open_hive(data)
    notes = []
    tracemalloc.start()
    try:
        rows = list(explorermru.entries(hive, None, notes))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert 40 < len(rows) < 80 and peak < 4 << 20                    # 800 rows and 13 MB without the budget
    said = notes + registry.lookup_notes(hive)
    assert sum("320040 bytes as declared, more than the" in n for n in said) > 10
    assert len(said) < 60 and len(set(said)) == len(said)


def test_a_name_longer_than_windows_writes_is_cut_and_said(monkeypatch):
    monkeypatch.setattr(explorermru, "MAX_NAME", 300)
    link = file_item("X.LNK", "x.lnk", folder=False) + b"\0\0"
    hive, _ = registry.open_hive(_crafted(monkeypatch, {"": ([0, 1], {0: LONG + link, 1: b"b\0\0\0"})}))
    notes = []
    long, short = explorermru.entries(hive, None, notes)
    assert long["text"] == "\u4e00" * 300 and long["target"] == "x.lnk"      # what follows the name is still read
    assert long["note"].startswith("8000 characters long") and short["note"] is None
    assert notes == ["1 name(s) or path(s) longer than 300 characters are cut"]
    # an odd-placed pair of zero bytes is not the end of a UTF-16 name
    assert explorermru._Reader(hive).text(b"a\0\0\x01b\0\0\0c")[:2] == ("a\u0100b", b"c")


def _word(text: str) -> bytes:
    return text.encode("utf-16-le") + b"\0\0"


def _searches(monkeypatch, *values) -> tuple[list, list]:
    root = hw.Key("NTUSER")
    key = root.key("Software").key("Microsoft").key("Windows").key("CurrentVersion").key("Explorer").key("WordWheelQuery")
    for name, kind, data in values:
        key.value(name, kind, data)
    hive, _ = registry.open_hive(hw.hive(root))
    notes: list = []
    rows = [(r["position"], r["text"], r["note"]) for r in explorermru.entries(hive, None, notes)]
    return rows, notes + registry.lookup_notes(hive)


def test_an_order_that_names_nothing_hides_no_value(monkeypatch):
    """The commit security review of 9f5fff57: an MRUListEx with no usable slot stood in for a good MRUList, and the
    list came out empty. An order is a few bytes to empty; the values are the evidence."""
    a, b = ("a", hw.REG_BINARY, _word("first")), ("b", hw.REG_BINARY, _word("second"))
    letters = ("MRUList", hw.REG_SZ, "ba")
    for empty in (_mru(), _mru(7, 8), b"\0"):
        rows, notes = _searches(monkeypatch, a, b, letters, ("MRUListEx", hw.REG_BINARY, empty))
        assert rows == [(0, "second", None), (1, "first", None)]
        assert len(notes) == 1 and "has both MRUListEx and MRUList" in notes[0] and "MRUList's order is used" in notes[0]
    # both usable: the newer form is used, and what it leaves out is still listed
    rows, notes = _searches(monkeypatch, a, ("0", hw.REG_BINARY, _word("zero")), letters,
                            ("MRUListEx", hw.REG_BINARY, _mru(0)))
    assert rows == [(0, "zero", None), (None, "first", "MRUListEx does not name this value: its place in the list is not "
                                                       "known")] and "MRUListEx's order is used" in notes[0]
    # neither names anything, or there is none: every value, with no position
    rows, notes = _searches(monkeypatch, a, b, ("MRUListEx", hw.REG_BINARY, _mru()))
    assert [r[:2] for r in rows] == [(None, "first"), (None, "second")] and "names no value the key holds" in notes[0]
    rows, notes = _searches(monkeypatch, a)
    assert [r[:2] for r in rows] == [(None, "first")] and "nothing in the key gives the order" in rows[0][2] and not notes


def test_an_unnamed_recent_document_has_only_an_upper_bound():
    root = hw.Key("NTUSER")
    docs = root.key("Software").key("Microsoft").key("Windows").key("CurrentVersion").key("Explorer").key("RecentDocs")
    docs.written = T0
    docs.value("MRUListEx", hw.REG_BINARY, _mru(0)).value("0", hw.REG_BINARY, _word("a.txt")) \
        .value("1", hw.REG_BINARY, _word("cut.txt"))
    hive, _ = registry.open_hive(hw.hive(root))
    first, cut = explorermru.entries(hive)
    assert first["used_estimate"] == first["key_written"] and first["used_not_before"] is None
    assert (cut["position"], cut["text"], cut["used_estimate"], cut["used_not_after"]) == (
        None, "cut.txt", None, cut["key_written"])


def test_an_order_is_read_to_a_limit_and_says_so(monkeypatch):
    monkeypatch.setattr(explorermru, "MAX_ENTRIES", 5)
    one = ("0", hw.REG_BINARY, _word("one"))
    long = struct.pack("<9I", 0, *range(10, 18))
    rows, notes = _searches(monkeypatch, one, ("MRUListEx", hw.REG_BINARY, long))
    assert rows == [(0, "one", None)] and "36 bytes with no end in its first 5 slots" in notes[0]
    rows, notes = _searches(monkeypatch, one, ("MRUListEx", hw.REG_BINARY, _mru(0, 1, 2, 3, 4) + bytes(400)))
    assert rows[0][0] == 0 and not notes                         # ended in time: what follows is no part of it
    rows, notes = _searches(monkeypatch, ("a", hw.REG_BINARY, _word("one")), ("MRUList", hw.REG_SZ, "abcdefghi"))
    assert rows == [(0, "one", None)] and "MRUList is 9 characters" in notes[0]
    rows, notes = _searches(monkeypatch, ("h", hw.REG_BINARY, _word("far")), ("MRUList", hw.REG_SZ, "abcdefgh"))
    assert rows[0][:2] == (None, "far")                          # the eighth letter is past the limit: not read


def test_run_goes_by_its_letters_when_it_has_both_orders():
    root = hw.Key("NTUSER")
    key = root.key("Software").key("Microsoft").key("Windows").key("CurrentVersion").key("Explorer").key("RunMRU")
    key.value("a", hw.REG_SZ, "cmd\\1").value("1", hw.REG_SZ, "planted\\1").value("MRUList", hw.REG_SZ, "a") \
        .value("MRUListEx", hw.REG_BINARY, _mru(1))
    hive, _ = registry.open_hive(hw.hive(root))
    assert [(r["position"], r["text"]) for r in explorermru.entries(hive)] == [(0, "cmd"), (None, "planted")]


def test_notes_about_keys_are_kept_to_a_number(monkeypatch):
    monkeypatch.setattr(explorermru, "MAX_NOTES", 3)
    root = hw.Key("NTUSER")
    docs = root.key("Software").key("Microsoft").key("Windows").key("CurrentVersion").key("Explorer").key("RecentDocs")
    for n in range(5):
        docs.key("." + "x" * 400 + str(n)).value("MRUListEx", hw.REG_BINARY, _mru()) \
            .value("0", hw.REG_BINARY, _word("a"))
    hive, _ = registry.open_hive(hw.hive(root))
    notes: list = []
    assert len(list(explorermru.entries(hive, None, notes))) == 5
    assert len(notes) == 4 and notes[3] == "2 more notes like these are not listed" and all(len(n) < 400 for n in notes)


def test_what_shell_items_lost_is_said_and_bounded(monkeypatch):
    """A note says each thing a list lost: what its items could not be read for, a few and a count, and what was not read."""
    reader = explorermru._Reader(None)
    item = bytearray(file_item("SECRET~1", "Secret Plans"))
    struct.pack_into("<H", item, struct.unpack_from("<H", item, len(item) - 2)[0], 24)
    text, note = reader.items(root_item() + bytes(item) * 20 + b"\0\0")
    assert text.count("SECRET~1") == 20 and note.count("extension block") == 4 and note.endswith(" and 16 more")
    whole = root_item() + bytes(file_item("a.txt", "a.txt")) * 3 + b"\0\0"
    text, note = reader.items(whole, len(root_item()) + 4)
    assert note.startswith(f"{len(whole)} bytes of shell items, only the first {len(root_item()) + 4} read; ")
    with monkeypatch.context() as patch:
        patch.setattr(explorermru, "MAX_NAME", 5)                  # both cut and not read to its end: both are said
        assert "cut to 5; " in (note := reader.items(whole, len(whole) - 2)[1]) and "only the first" in note
    left = reader.left
    reader.items(root_item() + bytes(item) + b"\0\0")
    assert left - reader.left > 200                                # the note is charged too
    monkeypatch.setattr(explorermru.shellitems, "path_of", lambda items: 1 // 0)
    assert reader.items(whole) == (None, "its shell items could not be read (ZeroDivisionError)")


def test_half_a_surrogate_pair_in_a_name_is_escaped():
    reader = explorermru._Reader(None)
    half = "a".encode("utf-16-le") + b"\x3d\xd8" + "b.txt".encode("utf-16-le") + b"\0\0"
    assert reader.text(half)[0] == "a\\uD83Db.txt"
    assert reader.text(half[:-3])[0] == "a\\uD83Db.tx"                # an odd last byte is no character
    # in LastVisitedMRU, which must be told from shell items, it is not taken for a folder's name
    assert explorermru._folder(reader, "LastVisitedMRU", half)[0] != "a\\uD83Db.txt"
    assert explorermru._folder(reader, "LastVisitedMRU", "C:\\x".encode("utf-16-le") + b"\0\0") == ("C:\\x", None)
