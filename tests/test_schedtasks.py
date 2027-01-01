"""Scheduled tasks (cdexp/schedtasks.py; `cdexp tasks`): task files and the TaskCache registry copy, written here with
hivewriter in the layout a Windows 11 (build 26200) VM's held (schedtasks.py's docstring), and the disagreements a
crafted machine shows: a hidden task (no SD), a removed one's name left in Tree, a file changed after registration,
a file never registered."""

import hashlib
import struct
import types

import pytest

from cdexp import files, ops, registry, schedtasks
from cdexp.hivecells import Hive, KeyNode

import hivewriter as hw
from test_execution import _index

T0 = 134_000_000_000_000_000          # a FILETIME (2025-08-23)
TASK = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Date>2026-10-01T12:00:00</Date><Author>{author}</Author><URI>\\{name}</URI></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger><CalendarTrigger/></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Enabled>{enabled}</Enabled><Hidden>{hidden}</Hidden></Settings>
  <Actions Context="Author"><Exec><Command>C:\\Users\\Public\\{name}.exe</Command><Arguments>-q</Arguments></Exec>
    <ComHandler><ClassId>{{0000-1111}}</ClassId></ComHandler></Actions>
</Task>"""


def _xml(name, author="EVIL\\admin", enabled="true", hidden="false") -> bytes:
    return b"\xff\xfe" + TASK.format(name=name, author=author, enabled=enabled, hidden=hidden).encode("utf-16-le")


def _dynamic(last_run=T0, result=0):
    return struct.pack("<IQQIIQ", 3, T0 - 10 ** 12, last_run, 0, result, last_run)


FILES = {"/Windows/System32/Tasks/Updater": _xml("Updater"),
         "/Windows/System32/Tasks/Ghost": _xml("Ghost"),
         "/Windows/System32/Tasks/Edited": _xml("Edited"),
         "/Windows/System32/Tasks/Loose": _xml("Loose", enabled="false", hidden="true")}


def _software():
    root = hw.Key("SOFTWARE")
    cache = root.key("Microsoft").key("Windows NT").key("CurrentVersion").key("Schedule").key("TaskCache")
    tasks, tree = cache.key("Tasks"), cache.key("Tree")
    for guid, name, digest in (("{11111111-0000-0000-0000-000000000001}", "Updater", FILES["/Windows/System32/Tasks/Updater"]),
                               ("{11111111-0000-0000-0000-000000000002}", "Ghost", FILES["/Windows/System32/Tasks/Ghost"]),
                               ("{11111111-0000-0000-0000-000000000003}", "Edited", _xml("Edited", author="someone else"))):
        key = tasks.key(guid)
        key.value("Path", hw.REG_SZ, f"\\{name}")
        key.value("Hash", hw.REG_BINARY, hashlib.sha256(digest[2:]).digest())
        key.value("DynamicInfo", hw.REG_BINARY, _dynamic(result=0x80070002 if name == "Edited" else 0))
        entry = tree.key(name, written=T0)
        entry.value("Id", hw.REG_SZ, guid)
        entry.value("Index", hw.REG_DWORD, 3)
        if name != "Ghost":                                          # Ghost's SD deleted: hidden (Tarrask)
            entry.value("SD", hw.REG_BINARY, b"\x01\x00\x04\x80")
    gone = tree.key("Removed", written=T0)                            # its Tasks key and file are gone
    gone.value("Id", hw.REG_SZ, "{11111111-0000-0000-0000-000000000009}")
    gone.value("Index", hw.REG_DWORD, 0)
    gone.value("SD", hw.REG_BINARY, b"\x01\x00\x04\x80")
    return hw.hive(root)


def test_dynamic_info_and_the_hash():
    assert schedtasks.dynamic_info(_dynamic(result=1)) == {"stored": (T0 - 10 ** 12 - 116_444_736_000_000_000) * 100,
                                                           "last_run": (T0 - 116_444_736_000_000_000) * 100,
                                                           "last_result": 1}
    assert schedtasks.dynamic_info(b"\x03\x00") == {} and schedtasks.dynamic_info(None) == {}
    raw = _xml("x")
    assert schedtasks.xml_hash(raw) == hashlib.sha256(raw[2:]).hexdigest()


def test_the_task_file():
    task = schedtasks.parse_xml(_xml("Loose", enabled="false", hidden="true"))
    assert task["actions"] == ["C:\\Users\\Public\\Loose.exe -q", "COM {0000-1111}"]
    assert task["triggers"] == ["LogonTrigger", "CalendarTrigger"] and task["user"] == "S-1-5-18"
    assert task["enabled"] is False and task["hidden_setting"] is True and task["run_level"] == "HighestAvailable"
    assert task["author"] == "EVIL\\admin" and task["date"] == "2026-10-01T12:00:00"
    with pytest.raises(Exception):      # defusedxml: an entity is refused, not expanded
        schedtasks.parse_xml(b'<?xml version="1.0"?><!DOCTYPE t [<!ENTITY a "aaaa">]><Task>&a;</Task>')


def test_the_tasks_command(tmp_path, monkeypatch):
    contents = {**FILES, "/Windows/System32/config/SOFTWARE": _software()}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    result = ops.run_tasks(session, types.SimpleNamespace(), lambda m: None)
    rows = {r["path"]: r for r in result.rows}
    assert set(rows) == {"\\Updater", "\\Ghost", "\\Edited", "\\Loose", "\\Removed"}
    assert result.summary == {"tasks": 5, "hidden": 1, "removed": 1, "xml_changed": 1}
    updater = rows["\\Updater"]
    assert updater["note"] is None and updater["xml_changed"] is False and updater["hidden"] is False
    assert updater["actions"] == "C:\\Users\\Public\\Updater.exe -q | COM {0000-1111}"
    assert updater["last_run"].startswith("2025-") and updater["last_result"] == "0x00000000"
    assert updater["software_hive"] == "/Windows/System32/config/SOFTWARE" and updater["tree_written"].startswith("2025-")
    assert rows["\\Ghost"]["hidden"] is True and "no SD value" in rows["\\Ghost"]["note"]
    assert rows["\\Edited"]["xml_changed"] is True and rows["\\Edited"]["last_result"] == "0x80070002"
    assert "changed after the Task Scheduler stored it" in rows["\\Edited"]["note"]
    assert rows["\\Loose"]["note"] == "an XML file the Task Scheduler has not registered"
    assert rows["\\Loose"]["enabled"] is False and rows["\\Loose"]["guid"] is None
    assert "task is gone" in rows["\\Removed"]["note"] and rows["\\Removed"]["xml_file"] is None


def _tasks_of(tmp_path, monkeypatch, contents):
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    result = ops.run_tasks(session, types.SimpleNamespace(), lambda m: None)
    return list(result.rows), result


def test_each_installations_tasks_are_compared_with_its_own_files(tmp_path, monkeypatch):
    """Our audit of 2027-01-01: the registry of Windows.old was compared with today's task files, so its tasks were called changed,
    or without a file, and were given today's command."""
    today = {path: _xml("New", author="today") for path in FILES}
    old = {"/Windows.old" + path: data for path, data in FILES.items()}
    rows, _ = _tasks_of(tmp_path, monkeypatch, {
        **today, **old, "/Windows/System32/config/SOFTWARE": _software(), "/Windows.old/Windows/System32/config/SOFTWARE": _software()})
    (tmp_path / "alone").mkdir()
    alone, _ = _tasks_of(tmp_path / "alone", monkeypatch, {**FILES, "/Windows/System32/config/SOFTWARE": _software()})
    of_old = [{**r, "software_hive": None} for r in rows if r["software_hive"].startswith("/Windows.old")]
    assert of_old == [{**r, "software_hive": None} for r in alone]
    assert {r["author"] for r in rows if r["software_hive"].startswith("/Windows/") and r["xml_file"]} == {"today"}


def test_task_files_with_no_registry_beside_them_still_have_rows(tmp_path, monkeypatch):
    rows, result = _tasks_of(tmp_path, monkeypatch, {"/Windows.old" + path: data for path, data in FILES.items()})
    assert len(rows) == len(FILES) and {r["software_hive"] for r in rows} == {None}
    none, result = _tasks_of(tmp_path / "x", monkeypatch, {"/a.txt": b"x"}) if (tmp_path / "x").mkdir() is None else None
    assert none == [] and "no /Windows/System32/Tasks folder" in result.notes


def test_job_files_are_said_to_be_not_read(tmp_path, monkeypatch):
    """Our audit of 2027-01-01: At1.job of an `at` command on Windows XP had no row and no word."""
    rows, result = _tasks_of(tmp_path, monkeypatch, {"/WINDOWS/Tasks/At1.job": b"x", "/WINDOWS/Tasks/SA.DAT": b"x",
                                                     "/WINDOWS/system32/config/software": hw.hive(hw.Key("SOFTWARE"))})
    assert rows == [] and result.summary["no_rows"] == "not read"
    note, = (n for n in result.notes if ".job file(s) are not read" in n and not n.startswith("0 rows"))
    assert note.startswith("1 .job file(s)") and "/WINDOWS/Tasks/At1.job" in note


def test_deleted_job_files_are_said_to_be_deleted(tmp_path, monkeypatch):
    from cdexp.index import Index

    walk = Index.walk
    monkeypatch.setattr(Index, "walk", lambda self, path: [{**dict(r), "deleted": int(r["name"] == "At2.job")} for r in walk(self, path)])
    _, result = _tasks_of(tmp_path, monkeypatch, {"/WINDOWS/Tasks/At1.job": b"x", "/WINDOWS/Tasks/At2.job": b"x"})
    assert any(n.startswith("2 .job file(s), 1 of them deleted, are not read") for n in result.notes)


def test_very_many_job_files_are_counted_to_a_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(schedtasks, "MAX_TASKS", 20)
    _, result = _tasks_of(tmp_path, monkeypatch, {f"/Windows/Tasks/{n:02}.job": b"x" for n in range(30)})
    assert any(n.startswith("20 or more .job file(s)") and n.endswith("09.job and more") for n in result.notes)


def _tree(change=lambda tree: None):
    """(the hive's bytes, the Tree's first keys A, B and C, each with an Id)."""
    root = hw.Key("SOFTWARE")
    cache = root.key("Microsoft").key("Windows NT").key("CurrentVersion").key("Schedule").key("TaskCache")
    cache.key("Tasks")
    tree = cache.key("Tree")
    for name in "ABC":
        tree.key(name).value("Id", hw.REG_SZ, "{" + name + "}").key("Inner").value("Id", hw.REG_SZ, "{" + name + "i}")
    change(tree)
    return bytearray(hw.hive(root))


def _read(data):
    notes = []
    hive = Hive(bytes(data))
    tasks, tree = schedtasks.registry_tasks(hive, notes)
    _read.tasks = tasks
    return tree, " | ".join(registry.add_lookup_notes(notes, hive))


def _lists(data) -> tuple[int, dict]:
    """(where Tree's list of subkeys is, {key name: where its record begins in the file})."""
    at = {}
    for name in (b"Tree", b"A", b"B", b"C"):
        at[name] = next(n for n in range(4096, len(data)) if data[n:n + 2] == b"nk"
                        and data[n + 76:n + 76 + len(name)] == name
                        and struct.unpack_from("<H", data, n + 72)[0] == len(name))
    return struct.unpack_from("<I", data, at[b"Tree"] + 28)[0], at


def test_a_tree_key_that_lists_itself_is_not_followed_again():
    data = _tree()
    listed, at = _lists(data)
    for name in (b"A", b"B", b"C"):             # each lists Tree's own subkeys: 3 to the power of 33 keys to walk
        struct.pack_into("<I", data, at[name] + 28, listed)
    tree, notes = _read(data)
    assert set(tree) == {"\\a", "\\b", "\\c"}
    assert "3 key(s) under TaskCache\\Tree list themselves or a key above them" in notes


def test_a_decoy_that_names_anothers_list_does_not_take_its_entries():
    """The commit security review of 3b3b8ef6: A, read first, lists B's subkeys. They are B's all the same."""
    data = _tree()
    _, at = _lists(data)
    data[at[b"A"] + 28:at[b"A"] + 32] = data[at[b"B"] + 28:at[b"B"] + 32]
    tree, notes = _read(data)
    assert set(tree) == {"\\a", "\\a\\inner", "\\b", "\\b\\inner", "\\c", "\\c\\inner"}
    assert tree["\\b\\inner"]["id"] == "{Bi}" and "name another key as their parent" in notes and not tree.whole


def test_a_tree_key_that_cannot_be_read_costs_what_lies_in_it():
    for change, said in ((lambda at: (at + 28, 0x20), "key 'B': a subkey list cannot be read"),
                         (lambda at: (at + 20, 0), "key 'B': its record counts no subkeys, but names a list of them")):
        data = _tree()
        _, at = _lists(data)
        struct.pack_into("<I", data, *change(at[b"B"]))
        tree, notes = _read(data)
        assert set(tree) == {"\\a", "\\a\\inner", "\\b", "\\c", "\\c\\inner"} and not tree.whole
        assert said in notes and "no TaskCache" not in notes
        # a task below it: not said to be in sight, as nobody can tell
        row, = [r for r in schedtasks.combine({}, {"\\b\\inner": {"guid": "{Bi}", "path": "\\B\\Inner"}}, tree)
                if r["path"] == "\\B\\Inner"]
        assert row["hidden"] is None and "whether it is hidden is not known" in row["note"]


def test_the_first_of_two_tree_keys_of_one_path_is_read():
    """The same review: a second key of the path, with an SD, was read over the first, which has none."""
    def change(tree):
        tree.key("Twin").value("Id", hw.REG_SZ, "{1}")
        tree.key("TWIN").value("Id", hw.REG_SZ, "{2}").value("SD", hw.REG_BINARY, b"\x01\x00\x04\x80")
    tree, notes = _read(_tree(change))
    assert tree["\\twin"]["id"] == "{1}" and "1 key(s) under TaskCache\\Tree have the path of one before them" in notes
    lone, = [r for r in schedtasks.combine({}, {"\\lone": {"guid": "{1}", "path": "\\Lone"}}, tree) if r["path"] == "\\Lone"]
    assert lone["hidden"] is False and "it has no Tree entry" in lone["note"]
    row, = [r for r in schedtasks.combine({}, {}, tree) if r["path"] == "\\Twin"]
    assert row["hidden"] is True and "2 Tree entries have this path (Ids {1}, {2}), 1 of them with no SD value" in row["note"]


def _padded(before: int, **first):
    """A hive with the task Evil, whose keys have `before` other values before their own; `first`: keys named before it."""
    root = hw.Key("SOFTWARE")
    cache = root.key("Microsoft").key("Windows NT").key("CurrentVersion").key("Schedule").key("TaskCache")
    tasks, tree = cache.key("Tasks"), cache.key("Tree")
    for name, count in first.items():
        for key in (tasks.key(name), tree.key(name)):
            for n in range(count):
                key.value(f"pad{n}", hw.REG_DWORD, n)
    task, entry = tasks.key("{1}"), tree.key("Evil")
    for key in (task, entry):
        for n in range(before):
            key.value(f"pad{n}", hw.REG_DWORD, n)
        key.value("big", hw.REG_BINARY, bytes(15000))
    task.value("Path", hw.REG_SZ, "\\Evil")
    entry.value("Id", hw.REG_SZ, "{1}")
    return hw.hive(root)


def _row(xml, tree, path):
    row, = [r for r in schedtasks.combine(xml, _read.tasks, tree) if r["path"] == path]
    return row


def test_no_other_value_takes_the_place_of_a_task_keys_own():
    """The review of c8b13982: a thousand values, or one large one, before Id and Path left the task out unsaid."""
    tree, notes = _read(_padded(1200))
    row = _row({}, tree, "\\Evil")
    assert row["hidden"] is True and row["guid"] == "{1}" and tree.whole and _read.tasks.whole and not notes


def test_a_key_full_of_values_costs_no_other_key_its_reading(monkeypatch):
    """The review of 6d4890a3: one key spent what there was for all, and the walk ended there."""
    monkeypatch.setattr(schedtasks, "MAX_LOOKS", 100)
    tree, notes = _read(_padded(3, Aaa=400, Bbb=30))
    row = _row({}, tree, "\\Evil")
    assert row["hidden"] is True and row["guid"] == "{1}" and tree.whole and _read.tasks.whole
    for name in ("Aaa", "Bbb"):         # said of each, on its own row too: it may be a task's
        row = _row({}, tree, f"\\{name}")
        assert row["hidden"] is None and "Id cannot be read" in row["note"] and not row["removed"]
    assert "2 key(s) in TaskCache\\Tree have more values than are looked through ('Aaa', 'Bbb')" in notes
    assert "2 key(s) in TaskCache\\Tasks have more values" in notes


def test_a_list_of_values_longer_than_the_limit_is_not_read(monkeypatch):
    monkeypatch.setattr(schedtasks, "MAX_LOOKS", 0)
    monkeypatch.setattr(schedtasks, "KEY_LOOKS", 1)
    listed, values = [], KeyNode.values
    monkeypatch.setattr(KeyNode, "values", lambda key, most=None: listed.append(key.name) or values(key, most))
    tree, notes = _read(_padded(300))
    assert not listed
    assert tree["\\evil"]["id"] is None and tree["\\evil"]["sd"] is None and "('Evil')" in notes


def test_the_paths_read_are_bounded_and_a_short_one_always_is(monkeypatch):
    monkeypatch.setattr(schedtasks, "MAX_PATHS", 0)
    _read(_software())
    assert set(_read.tasks) == {"\\updater", "\\ghost", "\\edited"}
    monkeypatch.setattr(schedtasks, "KEY_PATH", 17)     # \\Ghost has 14 bytes, \\Updater 18
    tree, notes = _read(_software())
    assert set(_read.tasks) == {"\\ghost", "\\edited"} and _read.tasks.whole
    assert "1 value(s) in TaskCache\\Tasks not read" in notes and "1 key(s) in TaskCache\\Tasks name no path" in notes
    monkeypatch.setattr(schedtasks, "MAX_PATHS", 20)    # as many as \\Updater has: what is read is charged
    monkeypatch.setattr(schedtasks, "KEY_PATH", 0)
    _read(_software())
    assert set(_read.tasks) == {"\\updater"}


def test_only_what_is_read_is_charged(monkeypatch):
    """The review of 83ea1434: a value refused, or a count its list does not have, spent what others were to be read with."""
    monkeypatch.setattr(schedtasks, "MAX_PATHS", 20000)
    monkeypatch.setattr(schedtasks, "KEY_PATH", 0)
    root = hw.Key("SOFTWARE")
    cache = root.key("Microsoft").key("Windows NT").key("CurrentVersion").key("Schedule").key("TaskCache")
    tasks = cache.key("Tasks")
    for n in range(3):
        tasks.key(f"a{n}").value("Path", hw.REG_BINARY, bytes(15000)).value("Hash", hw.REG_BINARY, bytes(15000))
        tasks.key(f"b{n}").value("Path", hw.REG_SZ, "x" * 9000)
    tasks.key("{1}").value("Path", hw.REG_SZ, "\\Evil")
    _, notes = _read(hw.hive(root))
    assert set(_read.tasks) == {"\\evil"} and "9 value(s) in TaskCache\\Tasks not read" in notes

    data = _tree()
    _, at = _lists(data)
    struct.pack_into("<I", data, at[b"A"] + 36, 0xF0000000)
    monkeypatch.setattr(schedtasks, "MAX_LOOKS", 0)
    tree, notes = _read(data)
    assert tree["\\a"]["id"] == "{A}" and tree["\\b"]["sd"] is False and "more values than" not in notes


def test_entries_that_lead_to_no_value_are_counted(monkeypatch):
    monkeypatch.setattr(schedtasks, "MAX_LOOKS", 0)
    data = bytearray(_padded(40))
    at = next(n for n in range(4100, len(data)) if data[n:n + 2] == b"nk" and data[n + 76:n + 80] == b"Evil")
    values, = struct.unpack_from("<I", data, at + 40)
    struct.pack_into("<40I", data, 4096 + values + 4, *[0x7FFFFFF0] * 40)
    reads, cell = [], Hive._cell_data
    monkeypatch.setattr(Hive, "_cell_data", lambda hive, offset, *most: reads.append(offset) or cell(hive, offset, *most))
    tree, notes = _read(data)
    assert reads.count(0x7FFFFFF0) == schedtasks.KEY_LOOKS and tree["\\evil"]["id"] is None and "('Evil')" in notes


def test_a_long_key_name_and_its_id_are_compared_whole():
    """The same review: a name cut at 100 characters never met its Id, so its task was said to be gone."""
    root = hw.Key("SOFTWARE")
    cache = root.key("Microsoft").key("Windows NT").key("CurrentVersion").key("Schedule").key("TaskCache")
    tasks, entries = cache.key("Tasks"), cache.key("Tree")
    name = "a" * 120
    tasks.key(name).value("Path", hw.REG_SZ, "\\Long")
    entries.key("Long").value("Id", hw.REG_SZ, name.upper()).value("SD", hw.REG_BINARY, b"\x01")
    entries.key("Cut").value("Id", hw.REG_SZ, name[:100]).value("SD", hw.REG_BINARY, b"\x01")
    tree, notes = _read(hw.hive(root))
    row = _row({}, tree, "\\Long")
    assert row["guid"] == name and not row["removed"] and "is gone" not in (row["note"] or "")
    assert _row({}, tree, "\\Cut")["removed"] is True


def test_a_tasks_key_with_no_path_is_said_where_its_task_is():
    """The same review: an empty Path left the Tree entry's row with no note, and made every note of the hive doubtful."""
    root = hw.Key("SOFTWARE")
    cache = root.key("Microsoft").key("Windows NT").key("CurrentVersion").key("Schedule").key("TaskCache")
    tasks, entries = cache.key("Tasks"), cache.key("Tree")
    tasks.key("{1}").value("Path", hw.REG_SZ, "")
    tasks.key("{2}").value("Path", hw.REG_SZ, "\\Other")
    tasks.key("{4}").value("Path", 7, "\\Many\0\0".encode("utf-16-le"))
    for name, guid in (("Evil", "{1}"), ("Moved", "{2}"), ("Removed", "{3}"), ("Many", "{4}")):
        entries.key(name).value("Id", hw.REG_SZ, guid).value("SD", hw.REG_BINARY, b"\x01")
    tree, notes = _read(hw.hive(root))
    assert _read.tasks.whole and "2 key(s) in TaskCache\\Tasks name no path that can be read ('{1}', '{4}')" in notes
    for name in ("Evil", "Many"):
        row = _row({}, tree, f"\\{name}")
        assert "has no path that can be read" in row["note"] and not row["removed"]
    assert "names another path (\\Other)" in _row({}, tree, "\\Moved")["note"]
    row = _row({"\\loose": ("\\Loose", b"")}, tree, "\\Removed")
    assert row["removed"] is True and "task is gone" in row["note"]
    assert "has not registered, as far as can be told: 2 of the Tasks keys" in _row({"\\loose": ("\\Loose", b"")}, tree, "\\Loose")["note"]


def test_a_value_of_a_task_key_that_cannot_be_read_is_said():
    def change(tree):
        tree.key("D").value("Id", hw.REG_SZ, "{" + "9" * 5000 + "}").value("SD", hw.REG_BINARY, bytes(9000))
        tree.key("E").value("Id", 7, "{1}\0\0".encode("utf-16-le")).value("SD", hw.REG_BINARY, bytes(9))
    tree, notes = _read(_tree(change))
    assert "2 value(s) in TaskCache\\Tree not read" in notes and "Id of 'D', type 1, 10006 bytes" in notes and tree.whole
    for name in ("D", "E"):
        row = _row({}, tree, f"\\{name}")
        assert row["hidden"] is False and "Id cannot be read" in row["note"] and "is gone" not in row["note"]


def test_a_task_key_that_lost_a_value_is_not_called_hidden():
    data = _tree(lambda tree: tree.subkeys[1].value("SD", hw.REG_BINARY, b"\x01"))
    _, at = _lists(data)
    values, = struct.unpack_from("<I", data, at[b"B"] + 40)      # its list of values: the second, SD, leads nowhere now
    struct.pack_into("<I", data, 4096 + values + 8, 0x7FFFFFF0)
    tree, notes = _read(data)
    row = _row({}, tree, "\\B")
    assert row["hidden"] is None and "not all of its values could be read" in row["note"]
    assert tree.whole                   # the key is known, and no other is in doubt


def test_what_the_limits_leave_of_the_tree_is_said(monkeypatch):
    whole, notes = _read(_tree())
    assert len(whole) == 6 and not notes
    for name, value, left in (("MAX_TREE_KEYS", 3, 3), ("MAX_TREE_TEXT", 12, 3)):
        with monkeypatch.context() as patch:
            patch.setattr(schedtasks, name, value)
            tree, notes = _read(_tree())
            assert len(tree) == left and "holds more than is read" in notes, name
    monkeypatch.setattr(schedtasks, "MAX_TREE_DEPTH", 0)
    tree, notes = _read(_tree())
    assert set(tree) == {"\\a", "\\b", "\\c"} and "3 key(s) under TaskCache\\Tree lie more than 0 deep" in notes


def test_cli_and_gui_registration():
    from cdexp import cli
    from cdexp.gui import analysis, server

    assert cli.build_parser().parse_args(["tasks", "d"]).func is cli.cmd_tasks
    assert analysis.KINDS["tasks"][0] is None and "tasks" in server.FEATURES


def test_no_task_matching_its_hash_is_not_read_as_editing(tmp_path, monkeypatch):
    """Standards item 5 (fact versus inference): the hash was checked on Windows 11 only, so a Windows that hashes its
    task files another way would show every task as edited. When none matches, a note says so."""
    contents = {**FILES, "/Windows/System32/config/SOFTWARE": _software()}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    plain = ops.run_tasks(session, types.SimpleNamespace(), lambda m: None)
    list(plain.rows)
    assert not any("may hash its task files another way" in n for n in plain.notes)    # one matches: no note
    monkeypatch.setattr(schedtasks, "xml_hash", lambda raw: "0" * 64)
    result = ops.run_tasks(session, types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    compared = sum(r["xml_changed"] is not None for r in rows)
    assert compared >= 3 and all(r["xml_changed"] for r in rows if r["xml_changed"] is not None)
    assert any(f"no task's file matches the hash the Task Scheduler stored ({compared} compared)" in n
               for n in result.notes)


def test_a_path_two_tasks_keys_name_and_a_tree_id_of_another_task_are_both_said():
    """The engineering review's D-418 (2026-12-15): a second TaskCache\\Tasks key naming a path replaced the first,
    a Tree entry pointing at another task's GUID was not flagged, and the Tree note hid the 'registered but no XML'
    and 'XML not registered' notes. These are the registry tricks (Tarrask) the command exists to show."""
    def task(guid, path):
        return {"guid": guid, "path": path, "hash": None, "stored": None, "last_run": None, "last_result": None}

    first = task("{A}", "\\Evil")
    first["others"] = [task("{B}", "\\Evil")]
    tasks = {"\\evil": first, "\\other": task("{C}", "\\Other")}
    tree = {"\\evil": {"id": "{A}", "sd": b"x", "path": "\\Evil", "written": None},
            "\\other": {"id": "{A}", "sd": b"x", "path": "\\Other", "written": None},      # names \\Evil's task
            "\\gone": {"id": "{Z}", "sd": b"x", "path": "\\Gone", "written": None}}
    xml = {"\\gone": ("\\Gone", b"<Task/>")}
    rows = schedtasks.combine(xml, tasks, tree)
    evil = [r for r in rows if r["path"] == "\\Evil"]
    assert sorted(r["guid"] for r in evil) == ["{A}", "{B}"]
    assert "2 TaskCache\\Tasks keys name this path ({A}, {B})" in evil[0]["note"]
    other = next(r for r in rows if r["path"] == "\\Other")
    assert "its Tree entry's Id ({A}) is another task's, not this path's ({C})" in other["note"]
    assert "registered, but its XML file is not in the Tasks folder" in other["note"]      # said beside it
    gone = next(r for r in rows if r["path"] == "\\Gone")
    assert "a Tree entry whose task is gone" in gone["note"] and "an XML file the Task Scheduler has not registered" \
        in gone["note"]
