"""What starts by itself on Windows (cdexp/winpersist.py), over hives made here. That the places are right was checked on three
published images (Windows XP, 7 and 10)."""

from __future__ import annotations

import struct
import types

import hivewriter as hw
import pytest

from cdexp import files, ops, winpersist
from test_persistence import _index

SZ, DWORD, BINARY, MULTI = 1, 4, 3, 7
SOFTWARE, SYSTEM = "/Windows/System32/config/SOFTWARE", "/Windows/System32/config/SYSTEM"
ANN = "/Users/ann/NTUSER.DAT"
CV, NT = "Microsoft\\Windows\\CurrentVersion", "Microsoft\\Windows NT\\CurrentVersion"
WHEN = 133_500_000_000_000_000


def _hive(keys: dict) -> bytes:
    """{path of a key: {value: text, number, bytes or list}} as a hive."""
    root = hw.Key("ROOT")
    for path, values in keys.items():
        key = root
        for name in path.split("\\"):
            key = next((k for k in key.subkeys if k.name.lower() == name.lower()), None) or key.key(name, WHEN)
        for name, data in values.items():
            if isinstance(data, list):
                key.value(name, MULTI, ("\0".join(data) + "\0\0").encode("utf-16-le"))
            else:
                key.value(name, DWORD if isinstance(data, int) else BINARY if isinstance(data, bytes) else SZ, data)

    def sort(key):
        key.subkeys.sort(key=lambda k: k.name.upper())
        for sub in key.subkeys:
            sort(sub)
    sort(root)
    return hw.hive(root)


def _software(keys: dict | None = None, root="C:\\Windows") -> bytes:
    return _hive({NT: {"SystemRoot": root}, **(keys or {})})


def _system(services: dict, more: dict | None = None, select=(1, 1)) -> bytes:
    return _hive({"Select": {"Current": select[0], "Default": select[1]}, "ControlSet001\\Services": {},
                  **{f"ControlSet001\\Services\\{name}": values for name, values in services.items()}, **(more or {})})


def _run(tmp_path, monkeypatch, contents: dict, every=False, deleted=()):
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    index = _index(tmp_path, contents)
    for path in deleted:
        index.db.execute("UPDATE entries SET deleted = 1 WHERE path = ?", (path,))
    session = types.SimpleNamespace(index=index, case_insensitive=True, disk=None, volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    result = ops.run_persistence(session, types.SimpleNamespace(all=every), lambda m: None)
    return list(result.rows), result


def _one(rows, kind):
    found, = [r for r in rows if r["kind"] == kind]
    return found


def test_a_run_key_of_the_machine_and_of_one_account(tmp_path, monkeypatch):
    rows, result = _run(tmp_path, monkeypatch, {
        SOFTWARE: _software({f"{CV}\\Run": {"Tray": "%windir%\\system32\\tray.exe -x"}, f"WOW6432Node\\{CV}\\Run": {"Old": "C:\\Windows\\System32\\old.exe"}}),
        ANN: _hive({f"Software\\{CV}\\Run": {"Agent": '"%APPDATA%\\a b\\agent.exe" /background'}, f"Software\\{CV}\\RunOnce": {"!x": "gone.exe"}}),
        "/Windows/System32/tray.exe": b"MZ", "/Windows/SysWOW64/old.exe": b"MZ", "/Users/ann/AppData/Roaming/a b/agent.exe": b"MZ"})
    got = [(r["kind"], r["scope"], r["user"], r["label"], r["target"], r["target_state"]) for r in rows]
    assert got == [
        ("Run key", "machine", None, "Tray", "C:\\Windows\\system32\\tray.exe", "there"),
        ("Run key", "machine", None, "Old", "C:\\Windows\\SysWOW64\\old.exe", "there"),      # a 32-bit program's System32
        ("Run key", "user", "ann", "Agent", "C:\\users\\ann\\appdata\\roaming\\a b\\agent.exe", "there"),
        ("RunOnce key", "user", "ann", "!x", "C:\\Windows\\system32\\gone.exe", "not there")]
    assert rows[0]["path"] == SOFTWARE and rows[0]["registry_key"] == f"{CV}\\Run" and rows[0]["key_written"].startswith("2024-01-")
    assert rows[3]["note"] == "deleted only after it has run"
    assert result.summary["system"] == "windows" and result.summary["not_there"] == 1 and result.summary["kinds"] == {"Run key": 3, "RunOnce key": 1}


def test_the_run_keys_of_a_terminal_server_and_runonceex(tmp_path, monkeypatch):
    terminal = f"{NT}\\Terminal Server\\Install\\Software\\{CV}\\Run"
    rows, _ = _run(tmp_path, monkeypatch, {
        SOFTWARE: _software({terminal: {"a": "a.exe"}, f"{CV}\\RunOnceEx\\001": {"b": "b.exe"}}),
        ANN: _hive({f"Software\\{terminal}Once": {"c": "c.exe"}, f"Software\\{CV}\\RunOnceEx\\001": {"d": "d.exe"}})})
    assert [(r["kind"], r["user"], r["value"], r["label"]) for r in rows] == [
        ("RunOnceEx key", None, "b", "001"), ("terminal server Run key", None, "a", "a"), ("RunOnceEx key", "ann", "d", "001"),
        ("terminal server RunOnce key", "ann", "c", "c")]


def test_what_task_manager_turned_off_is_said(tmp_path, monkeypatch):
    off, on = b"\x03\0\0\0" + struct.pack("<Q", WHEN), b"\x02" + bytes(11)
    approved = f"{CV}\\Explorer\\StartupApproved"
    startup = "/Users/ann/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"
    rows, _ = _run(tmp_path, monkeypatch, {
        SOFTWARE: _software({f"{CV}\\Run": {"A": "a.exe", "B": "b.exe", "C": "c.exe"}, f"{approved}\\Run": {"a": off, "B": on},
                             f"WOW6432Node\\{CV}\\Run": {"A": "a.exe"}, f"{approved}\\Run32": {"A": on}}),
        ANN: _hive({f"Software\\{approved}\\StartupFolder": {"x.exe": off}}), f"{startup}/x.exe": b"MZ", f"{startup}/y.exe": b"MZ"})
    said = {(r["label"], r["kind"], r["registry_key"] and "WOW" in r["registry_key"]): r["disabled"] for r in rows}
    assert said["A", "Run key", False].startswith("disabled (StartupApproved, since 2024-01-")
    assert said["B", "Run key", False] == said["A", "Run key", True] == "enabled (StartupApproved)" and said["C", "Run key", False] is None
    assert said["x.exe", "Startup folder", None].startswith("disabled") and said["y.exe", "Startup folder", None] is None


def test_winlogon_names_each_program_and_marks_what_windows_sets(tmp_path, monkeypatch):
    rows, _ = _run(tmp_path, monkeypatch, {
        SOFTWARE: _software({f"{NT}\\Winlogon": {"Shell": "explorer.exe, C:\\ProgramData\\evil.exe", "Userinit": "C:\\Windows\\system32\\userinit.exe,"}}),
        ANN: _hive({f"Software\\{NT}\\Winlogon": {"Shell": "C:\\other\\explorer.exe"}}),
        "/Windows/explorer.exe": b"MZ", "/ProgramData/evil.exe": b"MZ"})
    assert [(r["label"], r["program"], r["windows_value"], r["target_state"], r["user"]) for r in rows] == [
        ("Shell", "explorer.exe", True, "there", None), ("Shell", "C:\\ProgramData\\evil.exe", None, "there", None),
        ("Userinit", "C:\\Windows\\system32\\userinit.exe", True, "not there", None),
        ("Shell", "C:\\other\\explorer.exe", None, "not there", "ann")]            # the name alone is no proof


def test_programs_started_in_place_of_others(tmp_path, monkeypatch):
    ifeo = f"{NT}\\Image File Execution Options"
    rows, _ = _run(tmp_path, monkeypatch, {SOFTWARE: _software({
        f"{ifeo}\\sethc.exe": {"Debugger": "cmd.exe"}, f"{ifeo}\\calm.exe": {"MitigationOptions": 1},
        f"{ifeo}\\note.exe\\0": {"FilterFullPath": "C:\\n\\note.exe", "Debugger": "C:\\d.exe"},
        f"{NT}\\SilentProcessExit\\calc.exe": {"MonitorProcess": "C:\\m.exe"},
        f"{NT}\\Windows": {"AppInit_DLLs": "one.dll two.dll", "LoadAppInit_DLLs": 0},
        "Microsoft\\Active Setup\\Installed Components\\{1}": {"StubPath": "/UserInstall", "IsInstalled": 0}})})
    assert [(r["kind"], r["label"], r["program"], r["schedule"]) for r in rows] == [
        ("AppInit DLL", "AppInit_DLLs", "one.dll", "in each program that has windows"), ("AppInit DLL", "AppInit_DLLs", "two.dll", "in each program that has windows"),
        ("Active Setup", "{1}", "/UserInstall", "once for each account, when it signs in"),
        ("image file debugger", "sethc.exe", "cmd.exe", "in place of sethc.exe"), ("image file debugger", "note.exe", "C:\\d.exe", "in place of note.exe"),
        ("silent exit monitor", "calc.exe", "C:\\m.exe", "when calc.exe ends")]
    assert rows[0]["disabled"] == "disabled (LoadAppInit_DLLs is 0)" and rows[2]["disabled"] == "disabled (IsInstalled is 0)"
    assert (rows[2]["target"], rows[2]["target_state"]) == (None, None)            # an option, and no program


SERVICES = {
    "web": {"Type": 16, "Start": 2, "ImagePath": "C:\\Program Files\\Web One\\web.exe -k", "ObjectName": "LocalSystem", "FailureCommand": "C:\\f.exe"},
    "dll": {"Type": 32, "Start": 2, "ImagePath": "%SystemRoot%\\system32\\svchost.exe -k netsvcs", "DisplayName": "A DLL", "DelayedAutostart": 1},
    "ask": {"Type": 16, "Start": 3, "ImagePath": "C:\\ask.exe"}, "off": {"Type": 16, "Start": 4, "ImagePath": "C:\\off.exe"},
    "trig": {"Type": 16, "Start": 3, "ImagePath": "C:\\trig.exe"}, "trig\\TriggerInfo\\0": {"Type": 1},
    "drv": {"Type": 1, "Start": 0}, "rel": {"Type": 2, "Start": 1, "ImagePath": "system32\\DRIVERS\\rel.sys"},
    "root": {"Type": 1, "Start": 1, "ImagePath": "\\SystemRoot\\x\\root.sys"}, "peruser": {"Type": 0x60, "Start": 2, "ImagePath": "C:\\p.exe"},
    "odd": {"Type": 16, "Start": 9, "ImagePath": "\\??\\C:\\odd.exe"}, "perf": {"Library": "x.dll"}, "dll\\Parameters": {"ServiceDll": "%SystemRoot%\\bad.dll"}}


def test_services_and_drivers(tmp_path, monkeypatch):
    there = ["/Program Files/Web One/web.exe", "/Windows/bad.dll", "/Windows/System32/drivers/drv.sys", "/Windows/System32/drivers/rel.sys",
             "/Windows/x/root.sys", "/odd.exe"]
    contents = {SOFTWARE: _software(), SYSTEM: _system(SERVICES), **dict.fromkeys(there, b"MZ")}
    rows, result = _run(tmp_path, monkeypatch, contents)
    got = {(r["kind"], r["label"]): (r["schedule"], r["target"], r["target_state"]) for r in rows}
    assert got == {
        ("service failure command", "web"): ("when the service fails", "C:\\f.exe", "not there"),
        ("service", "web"): ("at boot", "C:\\Program Files\\Web One\\web.exe", "there"),        # no quotes, and a space in it
        ("service", "dll"): ("after boot (delayed)", "C:\\Windows\\bad.dll", "there"),
        ("service", "trig"): ("on a trigger", "C:\\trig.exe", "not there"), ("service", "odd"): ("not known", "C:\\odd.exe", "there"),
        ("per-user service", "peruser"): ("when any account signs in", "C:\\p.exe", "not there"),
        ("driver", "drv"): ("at boot, by the boot loader", "C:\\Windows\\system32\\drivers\\drv.sys", "there"),
        ("driver", "rel"): ("at boot", "C:\\Windows\\system32\\DRIVERS\\rel.sys", "there"), ("driver", "root"): ("at boot", "C:\\Windows\\x\\root.sys", "there")}
    assert (result.summary["left_out_on_request"], result.summary["left_out_disabled"]) == (1, 1) and [r["kind"] for r in rows][-1] == "driver"
    by = {r["label"]: r for r in rows if r["kind"] == "service"}
    assert by["dll"]["library"] == "%SystemRoot%\\bad.dll" and by["dll"]["note"] == "called 'A DLL'" and by["web"]["user"] == "LocalSystem"
    assert by["odd"]["note"] == "its Start is 9"
    (tmp_path / "all").mkdir()
    rows, result = _run(tmp_path / "all", monkeypatch, contents, every=True)
    assert {"ask", "off"} <= {r["label"] for r in rows} and not any("--all" in n for n in result.notes)
    assert next(r for r in rows if r["label"] == "off")["disabled"] == "disabled (Start is 4)"


def test_a_driver_s_path_begins_in_windows_own_folder(tmp_path, monkeypatch):
    rows, _ = _run(tmp_path, monkeypatch, {SOFTWARE: _software(), SYSTEM: _system({"d": {"Type": 1, "Start": 1, "ImagePath": "Vendor\\d.sys"}}),
                                           "/Windows/Vendor/d.sys": b"MZ"})
    assert (_one(rows, "driver")["target"], _one(rows, "driver")["target_state"]) == ("C:\\Windows\\Vendor\\d.sys", "there")


def test_all_lists_the_startup_folder_s_own_settings_too(tmp_path, monkeypatch):
    path = "/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/desktop.ini"
    rows, result = _run(tmp_path, monkeypatch, {SOFTWARE: _software(), path: b"x"}, every=True)
    assert [r["path"] for r in rows] == [path] and not any("desktop.ini" in n for n in result.notes)


def test_a_shorter_program_before_a_space_is_what_windows_starts(tmp_path, monkeypatch):
    contents = {SOFTWARE: _software(), SYSTEM: _system({"web": SERVICES["web"]}), "/Program.exe": b"MZ", "/Program Files/Web One/web.exe": b"MZ"}
    rows, _ = _run(tmp_path, monkeypatch, contents)
    assert _one(rows, "service")["target"] == "C:\\Program.exe"


@pytest.mark.parametrize("gone, target, state", [
    (["/Program.exe"], "C:\\Program Files\\Web One\\web.exe", "there"),
    (["/Program.exe", "/Program Files/Web One/web.exe"], "C:\\Program.exe", "deleted"),
    (["/Program Files/Web One/web.exe"], "C:\\Program.exe", "there")])
def test_a_deleted_file_is_named_only_where_none_is_there(tmp_path, monkeypatch, gone, target, state):
    contents = {SOFTWARE: _software(), SYSTEM: _system({"web": SERVICES["web"]}), "/Program.exe": b"MZ", "/Program Files/Web One/web.exe": b"MZ"}
    rows, result = _run(tmp_path, monkeypatch, contents, deleted=gone)
    assert (_one(rows, "service")["target"], _one(rows, "service")["target_state"]) == (target, state)
    assert any("Program.exe: deleted, and Windows tries it before" in n for n in result.notes) == (gone == ["/Program.exe"])


def test_a_folder_that_could_not_be_read_ends_the_search(tmp_path, monkeypatch):
    from cdexp import index as index_

    monkeypatch.setattr(index_.Index, "unread_above", lambda self, path: ("/", "x") if path == "/Program.exe" else None)
    rows, _ = _run(tmp_path, monkeypatch, {SOFTWARE: _software(), SYSTEM: _system({"web": SERVICES["web"]}), "/Program Files/Web One/web.exe": b"MZ"})
    assert _one(rows, "service")["target_state"] == "not known: / could not be read"


def test_a_deleted_file_is_named_before_a_folder_that_could_not_be_read(tmp_path, monkeypatch):
    from cdexp import index as index_

    monkeypatch.setattr(index_.Index, "unread_above", lambda self, path: ("/Program Files", "x") if path.startswith("/Program Files/") else None)
    rows, _ = _run(tmp_path, monkeypatch, {SOFTWARE: _software(), SYSTEM: _system({"web": SERVICES["web"]}), "/Program.exe": b"MZ"}, deleted=["/Program.exe"])
    assert _one(rows, "service")["target_state"] == "deleted"


def test_the_system_hive_s_other_places_and_its_control_sets(tmp_path, monkeypatch):
    control = {"Control\\Session Manager": {"BootExecute": ["autocheck autochk *", "evil"]}, "Control\\Lsa": {"Security Packages": ["kerberos", "mimilib"]},
               "Control\\Print\\Monitors\\Mon": {"Driver": "mon.dll"}, "Control\\Session Manager\\AppCertDlls": {"x": "C:\\c.dll"}}
    rows, result = _run(tmp_path, monkeypatch, {
        SOFTWARE: _software(), SYSTEM: _system({}, {**{f"ControlSet001\\{k}": v for k, v in control.items()}, "ControlSet002\\Services\\old": SERVICES["web"],
                                                    "ControlSet003\\Services\\last": SERVICES["web"]}, select=(1, 3)),
        "/Windows/System32/autochk.exe": b"MZ", "/Windows/System32/mimilib.dll": b"MZ"})
    assert [(r["kind"], r["program"], r["target_state"], r["windows_value"]) for r in rows if r["kind"] not in ("service", "service failure command")] == [
        ("boot program", "autocheck autochk *", "there", True), ("boot program", "evil", "not there", None), ("AppCert DLL", "C:\\c.dll", "not there", None),
        ("LSA package", "kerberos", "not there", True), ("LSA package", "mimilib", "there", None), ("print monitor", "mon.dll", "not there", None)]
    assert {r["label"] for r in rows if r["kind"] == "service"} == {"last"}         # what the next boot takes, and what ran last
    assert any("ControlSet002 are not listed: Windows starts with ControlSet003, ControlSet001" in n for n in result.notes)


def test_files_that_start_by_where_they_are(tmp_path, monkeypatch):
    tail = "Microsoft/Windows/Start Menu/Programs/Startup"
    ps = "/Users/ann/Documents/PowerShell/Microsoft.PowerShell_profile.ps1"
    rows, result = _run(tmp_path, monkeypatch, {
        SOFTWARE: _software(), f"/ProgramData/{tail}/all.bat": b"x", f"/Users/ann/AppData/Roaming/{tail}/own.vbs": b"x",
        f"/Users/ann/AppData/Roaming/{tail}/desktop.ini": b"x", "/Documents and Settings/All Users/Start Menu/Programs/Startup/xp.exe": b"x",
        ps: b"x", "/Windows/System32/WindowsPowerShell/v1.0/profile.ps1": b"x", "/work/profile.ps1": b"x",
        "/case/C/Users/bob/Start Menu/Programs/Startup/in.exe": b"x"})
    assert sorted((r["kind"], r["scope"], r["user"] or "", r["label"]) for r in rows) == [
        ("PowerShell profile", "machine", "", "profile.ps1"), ("PowerShell profile", "user", "ann", "Microsoft.PowerShell_profile.ps1"),
        ("Startup folder", "machine", "", "all.bat"), ("Startup folder", "machine", "", "xp.exe"), ("Startup folder", "user", "ann", "own.vbs"),
        ("Startup folder", "user", "bob", "in.exe")]
    assert any("1 desktop.ini file(s)" in n for n in result.notes)


def test_a_startup_folder_that_the_registry_names_elsewhere(tmp_path, monkeypatch):
    folders = f"{CV}\\Explorer\\User Shell Folders"
    rows, result = _run(tmp_path, monkeypatch, {
        SOFTWARE: _software({folders: {"Common Startup": "D:\\start"}}), ANN: _hive({f"Software\\{folders}": {"Startup": "%USERPROFILE%\\Autostart"}}),
        "/Users/ann/Autostart/a.exe": b"x"})
    assert [(r["user"], r["label"], r["scope"]) for r in rows] == [("ann", "a.exe", "user")]
    assert any("its Startup folder is 'D:\\\\start': not read" in n for n in result.notes)


def test_where_a_file_was_not_looked_for_is_said(tmp_path, monkeypatch):
    commands = {"1": "D:\\x.exe", "2": "\\\\srv\\s\\x.exe", "3": "%MYVAR%\\x.exe", "4": "C:\\gone.exe", "5": "a\\b.exe", "6": "C:\\Windows\\..\\up.exe",
                "7": "https://a.example/x.exe"}
    rows, _ = _run(tmp_path, monkeypatch, {SOFTWARE: _software({f"{CV}\\Run": commands}), "/gone.exe": b"MZ"}, deleted=["/gone.exe"])
    assert [r["target_state"] for r in rows] == ["not looked for: on drive D:", "not looked for: on another computer",
                                                 "not known: it has a variable that cdexp does not know", "deleted", "not known: its path has no beginning",
                                                 "not known: its path goes up with ..", None]


@pytest.mark.parametrize("root", ["/Windows.old", "/uploads/auto/C%3A"])
def test_a_windows_in_a_folder_is_read_with_its_own_files(tmp_path, monkeypatch, root):
    run = {f"{CV}\\Run": {"A": "C:\\a.exe"}}
    rows, _ = _run(tmp_path, monkeypatch, {SOFTWARE: _software(run), root + SOFTWARE: _software(run), root + "/a.exe": b"MZ",
                                           root + ANN: _hive({f"Software\\{CV}\\Run": {"B": "%USERPROFILE%\\b.exe"}}), root + "/Users/ann/b.exe": b"MZ"})
    assert [(r["path"], r["user"], r["target_state"]) for r in rows] == [(SOFTWARE, None, "not there"), (root + SOFTWARE, None, "there"),
                                                                        (root + ANN, "ann", "there")]


def test_the_profiles_of_a_windows_that_is_on_another_disk(tmp_path, monkeypatch):
    rows, _ = _run(tmp_path, monkeypatch, {ANN: _hive({f"Software\\{CV}\\Run": {"B": "C:\\b.exe"}}), "/b.exe": b"MZ"})
    assert [(r["user"], r["target_state"]) for r in rows] == [("ann", "not known: the SOFTWARE hive of its Windows is not on this volume")]


def test_one_place_cannot_push_another_out(tmp_path, monkeypatch):
    """Each place, folder and account has its own limit (the commit security reviews of 2027-01-01)."""
    monkeypatch.setattr(winpersist, "MAX_PLACE_ROWS", 3)
    monkeypatch.setattr(winpersist, "MAX_FILE_ROWS", 2)
    monkeypatch.setattr(winpersist, "MAX_ITEMS", 2)
    many = {str(i): "C:\\a.exe" for i in range(9)}
    startup = "/Users/{}/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/{}.exe"
    rows, result = _run(tmp_path, monkeypatch, {
        SOFTWARE: _software({f"{NT}\\Winlogon": {"Shell": "a.exe,b.exe,c.exe"}, f"{CV}\\Run": {"long": "x" * 9000}}),
        ANN: _hive({f"Software\\{CV}\\Run": many, f"Software\\{CV}\\RunOnce": {"once": "b.exe"}}),
        "/Users/bob/NTUSER.DAT": _hive({f"Software\\{CV}\\Run": {"bob": "C:\\b.exe"}}),
        **{startup.format("ann", i): b"x" for i in range(5)}, startup.format("bob", "own"): b"x", "/Users/bob/Documents/WindowsPowerShell/profile.ps1": b"x"})
    assert [(r["kind"], r["label"]) for r in rows if r["user"] == "ann"] == [
        ("Run key", "0"), ("Run key", "1"), ("Run key", "2"), ("RunOnce key", "once"), ("Startup folder", "0.exe"), ("Startup folder", "1.exe")]
    assert [r["label"] for r in rows if r["user"] == "bob"] == ["bob", "own.exe", "profile.ps1"]
    assert any(n.startswith(f"{ANN}: not read: more rows than cdexp gives of one place") for n in result.notes)
    assert any("Startup: not read: more than 2 files" in n for n in result.notes)
    shell = [r for r in rows if r["label"] == "Shell"]
    assert [r["program"] for r in shell] == ["a.exe", "b.exe"] and "names more than 2 programs" in shell[1]["note"] and shell[0]["note"] is None
    assert next(r for r in rows if r["label"] == "long")["program"].endswith("[cut: 4904 more characters]")


def test_values_that_share_one_large_cell_are_not_all_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(winpersist, "MAX_PLACE_VALUES", 4_000)
    rows, result = _run(tmp_path, monkeypatch, {ANN: _hive({
        f"Software\\{CV}\\Run": {str(i): "C:\\" + "y" * 400 for i in range(20)}, f"Software\\{CV}\\RunOnce": {"next": "b.exe"}})})
    assert 0 < sum(r["kind"] == "Run key" for r in rows) < 6 and _one(rows, "RunOnce key") and any("value(s) not read" in n for n in result.notes)


LINUX, MAC = "/etc/crontab", "/Library/LaunchDaemons/x.plist"


def _volume(**more):
    from test_persistence import XML_DAEMON

    return {SOFTWARE: _software({f"{CV}\\Run": {"A": "a.exe"}}), LINUX: b"* * * * * root /evil\n", MAC: XML_DAEMON, **more}


@pytest.mark.parametrize("left_out, system", [
    ((), "windows and linux and macos"), ((MAC,), "windows and linux"), ((LINUX,), "windows and macos"), ((SOFTWARE,), "linux and macos"),
    ((MAC, LINUX), "windows"), ((SOFTWARE, MAC), "linux"), ((SOFTWARE, LINUX), None)])
def test_no_system_s_files_take_another_s_rows_away(tmp_path, monkeypatch, left_out, system):
    """The commit security review of 2027-01-01: an /etc/crontab beside C:\\Windows ended the search at Linux."""
    contents = {path: data for path, data in _volume().items() if path not in left_out}
    rows, result = _run(tmp_path, monkeypatch, contents)
    of = {SOFTWARE: "Run key", LINUX: "cron job", MAC: "launch daemon"}
    assert [r["kind"] for r in rows] == [of[path] for path in (SOFTWARE, LINUX, MAC) if path in contents]
    assert result.summary.get("system") == system and result.summary.get("rows", 1) == len(rows) and "no_rows" not in result.summary


def test_a_service_whose_start_is_a_list_takes_no_other_row_away(tmp_path, monkeypatch):
    """The same review: a list is no key of a dict, and the error ended the analysis."""
    odd = {"Type": 16, "Start": ["2"], "ImagePath": "C:\\odd.exe"}
    rows, _ = _run(tmp_path, monkeypatch, {SOFTWARE: _software({f"{CV}\\Run": {"A": "a.exe"}}), SYSTEM: _system({"a": odd, "b": SERVICES["web"]})})
    assert [(r["label"], r["schedule"], r["note"]) for r in rows if r["kind"] == "service"] == [
        ("a", "not known", "its Start is ['2']"), ("b", "at boot", None)]
    assert _one(rows, "Run key")


def test_a_part_that_fails_is_said_and_the_rest_is_read(tmp_path, monkeypatch):
    real = winpersist.Finder._usual

    def fails(place, text, here):
        if text == "bad":
            raise RecursionError("crafted")
        return real(place, text, here)
    monkeypatch.setattr(winpersist.Finder, "_usual", staticmethod(fails))
    target = winpersist.Finder.target

    def no_target(self, command, *args, **more):
        if command == "bad.sys":
            raise RecursionError("crafted")
        return target(self, command, *args, **more)
    monkeypatch.setattr(winpersist.Finder, "target", no_target)
    bad = {"Type": 1, "Start": 1, "ImagePath": "bad.sys"}
    rows, result = _run(tmp_path, monkeypatch, {
        SOFTWARE: _software({f"{CV}\\Run": {"A": "bad"}, f"{CV}\\RunOnce": {"B": "b.exe"}}), SYSTEM: _system({"a": bad, "b": SERVICES["web"]})})
    assert {r["label"] for r in rows} == {"B", "b"}
    assert any(n.startswith(f"{SOFTWARE}: {CV}\\Run: not read: ") and "crafted" in n for n in result.notes)
    assert any(n.startswith(f"{SYSTEM}: ControlSet001\\Services\\a: not read: ") for n in result.notes)


def test_subkeys_are_counted_at_each_level_below_a_place(tmp_path, monkeypatch):
    """The same review: the lists were built whole, before any limit. And the next one: what is below the first program must not
    take the place of the programs after it."""
    monkeypatch.setattr(winpersist, "MAX_KEYS", 7)
    monkeypatch.setattr(winpersist, "MAX_KEYS_BELOW", 3)
    ifeo = f"{NT}\\Image File Execution Options"
    keys = {f"{ifeo}\\p{i}.exe\\{j}": {"Debugger": "C:\\d.exe"} for i in range(4) for j in range(4)}
    rows, result = _run(tmp_path, monkeypatch, {
        SOFTWARE: _software({**keys, f"{ifeo}\\p3.exe": {"Debugger": "C:\\last.exe"}, f"{CV}\\Run": {"A": "a.exe"}}),
        SYSTEM: _system({f"s{i}": {**SERVICES["web"]} for i in range(9)})})
    debuggers = [(r["label"], r["program"]) for r in rows if r["kind"] == "image file debugger"]
    assert debuggers == [("p3.exe", "C:\\last.exe"), *[("p0.exe", "C:\\d.exe")] * 3, *[("p1.exe", "C:\\d.exe")] * 3, ("p2.exe", "C:\\d.exe")]
    assert sum(r["kind"] == "service" for r in rows) == 7 and _one(rows, "Run key")
    assert any("Services: not read: more than 7 subkeys; the rest is not listed" in n for n in result.notes)


@pytest.mark.parametrize("below, listed", [(2, False), (9, True)])
def test_a_service_whose_trigger_is_not_known_is_listed(tmp_path, monkeypatch, below, listed):
    """The same review: with too many subkeys it was counted as one that waits to be asked, and not shown."""
    monkeypatch.setattr(winpersist, "MAX_KEYS_BELOW", 4)
    services = {"ask": SERVICES["ask"], **{f"ask\\a{i}": {} for i in range(below)}}
    rows, result = _run(tmp_path, monkeypatch, {SYSTEM: _system(services)})
    assert [r["label"] for r in rows] == ["ask"] * listed and result.summary["left_out_on_request"] == (not listed)
    assert not listed or "its subkeys were not all read" in rows[0]["note"]


def test_a_service_after_too_many_values_is_still_named(tmp_path, monkeypatch):
    monkeypatch.setattr(winpersist, "MAX_SERVICE_VALUES", 2_000)
    monkeypatch.setattr(winpersist, "MAX_ALIKE", 2)
    read = []
    real = winpersist.registry.values
    monkeypatch.setattr(winpersist.registry, "values", lambda key, *a, **k: read.append(key.name) or real(key, *a, **k))
    services = {f"s{i:02}": {"ImagePath": "x" * 500, **{f"v{n}": "x" * 1_500 for n in range(10)}} for i in range(20)}
    rows, result = _run(tmp_path, monkeypatch, {SYSTEM: _system({**services, "web": SERVICES["web"]})})
    assert sum(name.startswith("s") for name in read) < 5
    assert _one([r for r in rows if r["label"] == "web"], "service")["note"].startswith("its values were not read")
    assert result.summary["not_whole"] == [SYSTEM]
    assert any("more notes on its keys, not listed" in n for n in result.notes)


def test_the_hives_that_were_not_read_are_named_beside_the_rows_of_the_others(tmp_path, monkeypatch):
    """The MCP server's question of 2027-01-01: a list without one account's Run keys looks whole."""
    bob = "/Users/bob/NTUSER.DAT"
    good = {SOFTWARE: _software(), ANN: _hive({f"Software\\{CV}\\Run": {"A": "a.exe"}})}
    rows, result = _run(tmp_path, monkeypatch, {**good, bob: b"x"})
    assert len(rows) == 1 and result.summary["not_whole"] == [bob] and result.summary["more_hives"] is False
    (tmp_path / "2").mkdir()
    assert _run(tmp_path / "2", monkeypatch, good)[1].summary["not_whole"] == []
    monkeypatch.setattr(winpersist.execution, "MAX_USER_HIVES", 1)
    (tmp_path / "3").mkdir()
    assert _run(tmp_path / "3", monkeypatch, {**good, bob: b"x"})[1].summary["more_hives"] is True


def test_other_values_take_no_room_from_those_that_matter(tmp_path, monkeypatch):
    """The commit security review of fa350055: a large value before ServiceDll, or before Debugger."""
    monkeypatch.setattr(winpersist, "MAX_KEY_VALUES", 3_000)
    fat = {f"a{i}": "x" * 1_000 for i in range(4)}
    svc = {"Type": 32, "Start": 2, "ImagePath": "C:\\svchost.exe"}
    rows, result = _run(tmp_path, monkeypatch, {
        SOFTWARE: _software({f"{NT}\\Image File Execution Options\\p.exe": {**fat, "Debugger": "C:\\d.exe"}}),
        SYSTEM: _system({"one": {**fat, **svc}, "one\\Parameters": {**fat, "ServiceDll": "C:\\bad.dll"}})})
    assert _one(rows, "image file debugger")["program"] == "C:\\d.exe" and _one(rows, "service")["library"] == "C:\\bad.dll"
    assert _one(rows, "service")["note"] is None and result.summary["not_whole"] == []


@pytest.mark.parametrize("damage", ["cells", "list", "count", "name"])
def test_a_service_whose_values_are_damaged_is_listed(tmp_path, monkeypatch, damage):
    """The commit security review of 36629368: the hive reader leaves out a value whose cell it cannot read, and raises nothing."""
    hive = bytearray(_system({"evil": {"Type": 16, "ImagePath": "C:\\evil.exe"}, "good": SERVICES["web"]}))
    key = hive.index(b"evil") - 76                          # the key's record: "nk", then its fields
    assert hive[key:key + 2] == b"nk"
    count, listed = struct.unpack_from("<Ii", hive, key + 36)
    assert count == 2
    cells = 4096 + listed + 4
    if damage == "cells":
        struct.pack_into("<2i", hive, cells, 0x7FFFFF0, 0x7FFFFF8)
    elif damage == "list":
        struct.pack_into("<i", hive, key + 40, 0x7FFFFF0)
    elif damage == "count":
        struct.pack_into("<I", hive, key + 36, 0)
    else:
        for at in struct.unpack_from("<2i", hive, cells):
            hive[4096 + at + 4 + 20:4096 + at + 4 + 23] = b"???"            # other names: whole, and no service
    rows, result = _run(tmp_path, monkeypatch, {SYSTEM: bytes(hive)})
    services = [r["label"] for r in rows if r["kind"] == "service"]
    assert services == (["good"] if damage == "name" else ["evil", "good"])
    assert result.summary["not_whole"] == ([] if damage == "name" else [SYSTEM])
    assert damage == "name" or "whether it is a service is not known" in next(r["note"] for r in rows if r["label"] == "evil")


def test_a_key_that_is_read_twice_is_not_whole_both_times():
    """Its problems are kept on the key, and the second reading adds none."""
    from cdexp import registry

    hive = bytearray(_system({"evil": {"Type": 16, "ImagePath": "C:\\evil.exe"}}))
    listed, = struct.unpack_from("<i", hive, hive.index(b"evil") - 76 + 40)
    struct.pack_into("<2i", hive, 4096 + listed + 4, 0x7FFFFF0, 0x7FFFFF8)
    key, _ = registry.open_whole(registry.open_hive(bytes(hive))[0], "ControlSet001\\Services\\evil")
    assert [registry.values(key).whole for _ in range(2)] == [False, False]


def test_a_library_that_was_not_read_is_said_on_its_row(tmp_path, monkeypatch):
    monkeypatch.setattr(winpersist, "MAX_KEY_VALUES", 1_000)
    svc = {"Type": 32, "Start": 2, "ImagePath": "C:\\svchost.exe"}
    rows, result = _run(tmp_path, monkeypatch, {SYSTEM: _system({"one": svc, "one\\Parameters": {"ServiceDll": "C:\\" + "b" * 2_000}})})
    assert "not all of its values were read" in rows[0]["note"] and result.summary["not_whole"] == [SYSTEM]


def test_what_values_hold_counts_as_well_as_their_number(tmp_path, monkeypatch):
    monkeypatch.setattr(winpersist, "MAX_SERVICE_VALUES", 4_000)
    services = {f"s{i:02}": {"Type": 16, "Start": 2, "ImagePath": "C:\\" + "y" * 700} for i in range(9)}
    rows, _ = _run(tmp_path, monkeypatch, {SYSTEM: _system(services)})
    assert len(rows) == 9 and 2 <= sum(r["program"] is not None for r in rows) <= 3
    assert all("were not read" in r["note"] or "not all of its values" in r["note"] for r in rows if r["program"] is None)


def test_one_system_that_cannot_be_read_is_said_beside_the_others(tmp_path, monkeypatch):
    def fails(*_):
        raise RecursionError("crafted")
    monkeypatch.setattr(winpersist, "find", fails)
    rows, result = _run(tmp_path, monkeypatch, _volume())
    assert [r["kind"] for r in rows] == ["cron job", "launch daemon"] and result.summary["system"] == "windows and linux and macos"
    assert result.summary["systems_not_read"] == ["windows"]
    assert any(n.startswith("Windows: not read: ") and "crafted" in n for n in result.notes)


@pytest.mark.parametrize("guid", [[], 5, {"a": 1}, [5]])
def test_an_account_record_with_an_odd_identifier_takes_no_row_away(tmp_path, monkeypatch, guid):
    import plistlib

    record = plistlib.dumps({"name": ["ann"], "uid": ["501"], "generateduid": guid})
    rows, _ = _run(tmp_path, monkeypatch, {MAC: _volume()[MAC], "/private/var/db/dslocal/nodes/Default/users/ann.plist": record})
    assert _one(rows, "launch daemon")


@pytest.mark.parametrize("after", ["%MYVAR%\\b", "C:\\a\\..\\b", "\\\\srv\\b"])
def test_a_deleted_file_is_named_before_what_is_not_known(tmp_path, monkeypatch, after):
    rows, _ = _run(tmp_path, monkeypatch, {SOFTWARE: _software({f"{CV}\\Run": {"A": f"C:\\evil.exe {after}"}}), "/evil.exe": b"MZ"}, deleted=["/evil.exe"])
    assert (rows[0]["target"], rows[0]["target_state"]) == ("C:\\evil.exe", "deleted")


CLASSES = "/Users/ann/AppData/Local/Microsoft/Windows/UsrClass.dat"
ONE, TWO = "{aBcDEF11-0000-0000-0000-000000000001}", "{22222222-0000-0000-0000-000000000002}"


def test_the_com_classes_of_an_account(tmp_path, monkeypatch):
    """One of the same number goes before the machine's, in its own half (64 or 32 bits); every one is listed."""
    rows, result = _run(tmp_path, monkeypatch, {
        SOFTWARE: _software({f"Classes\\CLSID\\{ONE.lower()}": {}, f"Classes\\Wow6432Node\\CLSID\\{TWO}": {}}), SYSTEM: _system({}), "/Windows/System32/a.dll": b"MZ",
        CLASSES: _hive({f"CLSID\\{ONE}\\InProcServer32": {"": "a.dll"}, f"CLSID\\{ONE}\\ProgID": {"": "x"}, f"CLSID\\{TWO}\\TreatAs": {"": ONE},
                        f"Wow6432Node\\CLSID\\{TWO}\\LocalServer32": {"": "C:\\no.exe", "ServerExecutable": "C:\\Windows\\system32\\a.dll"},
                        f"Wow6432Node\\CLSID\\{ONE}\\InprocServer32": {"": "mscoree.dll", "CodeBase": "file:///C:/b.dll"}})})
    found = [r for r in rows if "COM" in r["kind"]]
    assert [(r["label"], r["program"], r["kind"] != "COM class", r["target"], r["target_state"]) for r in found] == [
        (ONE, "a.dll", True, "C:\\Windows\\system32\\a.dll", "there"), (TWO, "C:\\no.exe", True, "C:\\Windows\\system32\\a.dll", "there"),
        (TWO, ONE, False, None, None), (ONE, "mscoree.dll", False, "C:\\Windows\\SysWOW64\\mscoree.dll", "not there")]
    assert {(r["user"], r["scope"]) for r in found} == {("ann", "user")} and "goes before it" in found[0]["note"] and found[2]["note"] is None
    assert found[3]["note"] == "CodeBase: file:///C:/b.dll" and "ServerExecutable: C:" in found[1]["note"]
    assert result.summary["not_whole"] == [] and "COM" not in winpersist.NOT_READ


def test_com_classes_where_the_machines_or_their_own_are_not_read_whole(tmp_path, monkeypatch):
    hive = {CLASSES: _hive({f"CLSID\\{ONE}\\InprocServer32": {"": "a.dll"}, f"CLSID\\{TWO}\\InprocServer32": {"": "b.dll"}})}
    rows, _ = _run(tmp_path, monkeypatch, {SYSTEM: _system({}), SOFTWARE: _software(), **hive})
    assert "whether this goes before one of them is not known" in _one([r for r in rows if r["label"] == ONE], "COM class")["note"]
    (tmp_path / "b").mkdir()
    with monkeypatch.context() as patch:
        patch.setattr(winpersist, "MAX_CLASS_ROWS", 1)
        rows, result = _run(tmp_path / "b", monkeypatch, {SYSTEM: _system({}), SOFTWARE: _software(), **hive})
    assert sum(r["kind"] == "COM class" for r in rows) == 1 and result.summary["not_whole"] == [CLASSES]
    (tmp_path / "c").mkdir()
    with monkeypatch.context() as patch:
        patch.setattr(winpersist, "MAX_KEYS_BELOW", 1)
        rows, result = _run(tmp_path / "c", monkeypatch, {SYSTEM: _system({}), SOFTWARE: _software(), CLASSES: _hive({
            f"CLSID\\{ONE}\\A": {}, f"CLSID\\{ONE}\\InprocServer32": {"": "a.dll"}})})
    row = _one(rows, "COM class")
    assert row["label"] == ONE and "what it starts is not known" in row["note"] and result.summary["not_whole"] == [CLASSES]


def test_the_command_that_opens_programs(tmp_path, monkeypatch):
    """What Windows has is marked, for its own type only; a type of another name that programs were given is followed."""
    rows, result = _run(tmp_path, monkeypatch, {
        SYSTEM: _system({}), "/evil.exe": b"MZ",
        SOFTWARE: _software({"Classes\\.exe": {"": "exefile"}, "Classes\\exefile\\shell\\open\\command": {"": '"%1" %*'},
                             "Classes\\scrfile\\shell\\open\\command": {"": '"%1" %*'},
                             "Classes\\batfile\\shell\\runas\\command": {"": '%SystemRoot%\\System32\\cmd.exe /C "%1" %*'}}),
        CLASSES: _hive({".exe": {"": "secfile"}, "secfile\\shell\\open\\command": {"": '"C:\\evil.exe" "%1" %*'},
                        "ms-settings\\shell\\open\\command": {"": "C:\\evil.exe"}})})
    found = {(r["user"], r["label"]): r for r in rows if r["kind"] == "open command"}
    assert {k: (r["windows_value"], r["target"]) for k, r in found.items()} == {
        (None, "exefile"): (True, None), (None, "scrfile"): (None, None), (None, "batfile"): (True, "C:\\Windows\\System32\\cmd.exe"),
        ("ann", "secfile"): (None, "C:\\evil.exe"), ("ann", "ms-settings"): (None, "C:\\evil.exe")}
    assert found["ann", "secfile"]["schedule"] == "when a program (secfile) is opened by the account"
    assert found[None, "batfile"]["schedule"].endswith("as administrator") and found["ann", "ms-settings"]["schedule"] == "when Settings are opened by the account"
    assert [n for n in result.notes if "but of the type" in n] == [f"{CLASSES}: a .exe file is not of the type exefile, but of the type 'secfile': what opens that type opens it"]


@pytest.mark.parametrize("name", ["exefile ", " a", "a{}b", "{0!r:>999999999}", "{", "x" * 255])
def test_a_type_of_any_name_is_followed(tmp_path, monkeypatch, name):
    """The commit security review of 475eedd6: a name was taken into a template, and spaces were taken off it."""
    rows, result = _run(tmp_path, monkeypatch, {SYSTEM: _system({}), SOFTWARE: _software(), CLASSES: _hive({
        ".exe": {"": name}, f"{name}\\shell\\open\\command": {"": "C:\\evil.exe"}})})
    row = _one(rows, "open command")
    assert (row["label"], row["program"], row["schedule"]) == (name, "C:\\evil.exe", f"when a program ({name}) is opened by the account")
    assert any(f"of the type {name!r}" in n for n in result.notes)


def test_a_type_with_a_name_that_is_too_long_is_said(tmp_path, monkeypatch):
    """The commit security review of 8c49b999: the name is a path of keys, and had no limit."""
    name = "a\\" * 600
    rows, result = _run(tmp_path, monkeypatch, {SYSTEM: _system({}), SOFTWARE: _software(), CLASSES: _hive({".exe": {"": name}})})
    assert result.summary["not_whole"] == [CLASSES] and any("whose name has 1200 characters" in n for n in result.notes)


def test_more_class_hives_than_are_read_is_said(tmp_path, monkeypatch):
    from cdexp import execution

    monkeypatch.setattr(execution, "MAX_USER_HIVES", 1)
    rows, result = _run(tmp_path, monkeypatch, {SYSTEM: _system({}), SOFTWARE: _software(), **{
        CLASSES.replace("ann", user): _hive({f"CLSID\\{ONE}\\InprocServer32": {"": "a.dll"}}) for user in ("ann", "bob")}})
    assert [r["user"] for r in rows if r["kind"] == "COM class"] == ["ann"]
    assert result.summary["more_hives"] is True and any("more UsrClass.dat files" in n for n in result.notes)


def test_group_policy_scripts(tmp_path, monkeypatch):
    """scripts.ini as the policy editor writes it: UTF-16, a number before each name; a bare name is in the folder of its event."""
    policy = "/Windows/System32/GroupPolicy"
    text = "\r\n[Logon]\r\n1CmdLine=C:\\x\\in.bat\r\n1Parameters=-a b\r\n0CmdLine=first.cmd\r\n0Parameters=\r\n[Shutdown]\r\n0CmdLine=off.cmd\r\n[Other]\r\n0CmdLine=no.cmd\r\n"
    machine, one, domain = f"{policy}/User/Scripts/scripts.ini", "/Windows/System32/GroupPolicyUsers/S-1-5-32-545/User/Scripts/scripts.ini", \
        f"{policy}/DataStore/0/sysvol/a.example/Policies/{{1}}/Machine/Scripts/psscripts.ini"
    contents = {SOFTWARE: _software(), SYSTEM: _system({}), machine: text.encode("utf-16"), one: b"[Logoff]\n0CmdLine=out.cmd\n", f"{policy}/User/Scripts/Logon/first.cmd": b"x",
                domain: "[Startup]\n0CmdLine=\\\\srv\\s.ps1\n".encode("utf-16-le"), "/Users/ann/scripts.ini": b"[Logon]\n0CmdLine=own.cmd\n"}
    rows, result = _run(tmp_path, monkeypatch, contents)
    found = [r for r in rows if r["kind"] == "Group Policy script"]
    assert [(r["label"], r["program"], r["schedule"], r["target_state"], r["user"]) for r in found] == [
        ("\\\\srv\\s.ps1", "\\\\srv\\s.ps1", "at boot", "not looked for: on another computer", None),
        ("first.cmd", "first.cmd", "when any account signs in", "there", None), ("C:\\x\\in.bat", "C:\\x\\in.bat -a b", "when any account signs in", "not there", None),
        ("off.cmd", "off.cmd", "at shutdown", "not there", None),
        ("no.cmd", "no.cmd", "not known: it is in a section [other], which is none of Windows' events", "not there", None), ("out.cmd", "out.cmd", "when an account of the group signs out", "not there", "S-1-5-32-545")]
    assert found[1]["target"] == "C:\\Windows\\System32\\GroupPolicy\\User\\Scripts\\logon\\first.cmd" and found[0]["note"] == "a PowerShell script"
    assert [r["scope"] for r in found] == ["machine"] * 5 + ["user"]
    assert result.summary["not_whole"] == [] and "Group Policy" not in winpersist.NOT_READ
    for n, (name, most, want) in enumerate((("MAX_SCRIPTS", 1, 5), ("MAX_SCRIPT_LIST", 60, 1))):
        (tmp_path / str(n)).mkdir()
        with monkeypatch.context() as patch:
            patch.setattr(winpersist, name, most)
            rows, result = _run(tmp_path / str(n), monkeypatch, contents)
        assert sum(r["kind"] == "Group Policy script" for r in rows) == want and machine in result.summary["not_whole"]


def test_a_list_of_policy_scripts_is_read_as_windows_reads_it(tmp_path, monkeypatch):
    """The commit security review of 55c0688d: nothing in the list may be passed over without a word."""
    path = "/Windows/System32/GroupPolicy/User/Scripts/scripts.ini"
    text = ("[Logon] x\r\n0CmdLine=a.bat\r\n0CmdLine=b.bat\r\n00CmdLine=c.bat\r\n1CmdLine=\"C:/x/d.bat\"\r\n1Parameters=p\u2028q\x85r\r\n1Parameters=s\r\n"
            "2CmdLine=C:e.bat\r\n10CmdLine=cmd.exe\r\n[Lo gon]\r\n0CmdLine=f.bat\r\n")
    rows, _ = _run(tmp_path, monkeypatch, {SOFTWARE: _software(), SYSTEM: _system({}), path: text.encode("utf-16"), "/x/d.bat": b"x", "/Windows/System32/cmd.exe": b"MZ"})
    found = {r["label"]: r for r in rows if r["kind"] == "Group Policy script"}
    assert list(found) == ["a.bat", "C:/x/d.bat", "C:e.bat", "cmd.exe", "f.bat", "b.bat", "c.bat"]
    assert "none of Windows' events" in found["f.bat"]["schedule"] and found["a.bat"]["schedule"] == "when any account signs in"
    assert found["a.bat"]["note"] is None and "Windows takes the first" in found["b.bat"]["note"] and "is written 00" in found["c.bat"]["note"]
    assert found["C:/x/d.bat"]["program"] == "C:/x/d.bat p\\u2028q\\x85r" and "more than one line of parameters" in found["C:/x/d.bat"]["note"]
    assert (found["C:/x/d.bat"]["target"], found["C:/x/d.bat"]["target_state"]) == ("C:\\x\\d.bat", "there")
    assert found["C:e.bat"]["target"] == "C:\\e.bat"
    assert (found["cmd.exe"]["target"], found["cmd.exe"]["target_state"]) == ("C:\\Windows\\system32\\cmd.exe", "there")


def test_what_windows_passes_over_takes_no_room_from_what_it_runs(tmp_path, monkeypatch):
    """The commit security review of 431f919e: three ways to put a script that runs out of sight."""
    path = "/Windows/System32/GroupPolicy/User/Scripts/scripts.ini"
    long = "s" * 300
    text = ("[AAA]\n0CmdLine=x1\n1CmdLine=x2\n[Logon]\n0CmdLine=a.bat\n0CmdLine=b.bat\n0CmdLine=c.bat\n[Startup]\n0CmdLine=cmd.exe\n"
            f"[{long}]\n0CmdLine=far.bat\n[Logoff]\n0CmdLine={long}\n[a/b]\n0CmdLine=up.bat\n")
    gone = "/Windows/System32/GroupPolicy/User/Scripts/Startup/cmd.exe"
    contents = {SOFTWARE: _software(), SYSTEM: _system({}), path: text.encode(), "/Windows/System32/cmd.exe": b"MZ", gone: b"MZ"}
    rows, result = _run(tmp_path, monkeypatch, contents, deleted=(gone,))
    found = {r["label"]: r for r in rows if r["kind"] == "Group Policy script"}
    assert (found["cmd.exe"]["target"], found["cmd.exe"]["target_state"]) == ("C:\\Windows\\system32\\cmd.exe", "there")
    assert any("GroupPolicy" in n and "deleted, and Windows tries it before C:\\Windows\\system32\\cmd.exe" in n for n in result.notes)
    assert [found[name]["target_state"] for name in ("far.bat", long, "up.bat")] == [None] * 3 and len(found["far.bat"]["value"]) == 200
    (tmp_path / "b").mkdir()
    with monkeypatch.context() as patch:
        patch.setattr(winpersist, "MAX_SCRIPTS", 1)
        rows, result = _run(tmp_path / "b", monkeypatch, contents)
    assert [r["label"] for r in rows if r["kind"] == "Group Policy script"] == [long, "a.bat", "cmd.exe", "up.bat"] and path in result.summary["not_whole"]
    assert [n for n in result.notes if "not listed" in n] == [f"{path}: not listed: 5 more scripts that Windows passes over, after the first 1"]


def test_a_script_that_is_not_listed_is_not_looked_for(tmp_path, monkeypatch):
    """The commit security review of 8a3b9b10."""
    monkeypatch.setattr(winpersist, "MAX_SCRIPTS", 2)
    asked = []
    look = winpersist.Finder._look
    monkeypatch.setattr(winpersist.Finder, "_look", lambda self, path: asked.append(path) or look(self, path))
    rows, result = _run(tmp_path, monkeypatch, {SOFTWARE: _software(), SYSTEM: _system({}), "/Windows/System32/GroupPolicy/User/Scripts/scripts.ini":
                                                b"[Logon]\n" + b"".join(b"%dCmdLine=n%d.cmd\n" % (i, i) for i in range(9))})
    assert {p.rpartition("/")[2] for p in asked if p.endswith(".cmd")} == {"n0.cmd", "n1.cmd"}
    assert any("7 more scripts of an event, after the first 2" in n for n in result.notes)


def _opens(tmp_path, monkeypatch, software: dict, classes: dict | None = None):
    rows, result = _run(tmp_path, monkeypatch, {SYSTEM: _system({}), SOFTWARE: _software({f"Classes\\{k}": v for k, v in software.items()}),
                                                **({CLASSES: _hive(classes)} if classes else {})})
    return [(r["user"], r["registry_key"].removeprefix("Classes\\"), r["value"], r["program"], r["windows_value"]) for r in rows if r["kind"] == "open command"], rows, result


def test_the_verb_that_windows_takes_is_followed(tmp_path, monkeypatch):
    """The review of 198c3733: a type's `shell` key can name another verb, which goes before `open`."""
    usual = {"exefile\\shell\\open\\command": {"": '"%1" %*'}}
    got, rows, _ = _opens(tmp_path, monkeypatch, {"exefile\\shell": {"": "pwn"}, "exefile\\shell\\pwn\\command": {"": "C:\\evil.exe"}, **usual})
    assert got == [(None, "exefile\\shell\\open\\command", "", '"%1" %*', True), (None, "exefile\\shell\\pwn\\command", "", "C:\\evil.exe", None)]
    assert rows[-1]["schedule"] == "when a program (exefile) is opened with the verb pwn"
    for n, (said, there) in enumerate((("a, pwn", "pwn"), ("", "pwn"), ("x y", "x y"))):         # a list of verbs; none named and no `open`; a name with a space
        (tmp_path / str(n)).mkdir()
        more = usual if said else {}
        got, *_ = _opens(tmp_path / str(n), monkeypatch, {"exefile\\shell": {"": said}, f"exefile\\shell\\{there}\\command": {"": "C:\\evil.exe"}, **more})
        assert [(one[1], one[3]) for one in got[len(more):]] == [(f"exefile\\shell\\{there}\\command", "C:\\evil.exe")]
    (tmp_path / "long").mkdir()
    *_, result = _opens(tmp_path / "long", monkeypatch, {"exefile\\shell": {"": "a," * 200}, **usual})
    assert result.summary["not_whole"] == [SOFTWARE] and any("the verbs that it names: 400 characters" in n for n in result.notes)


def test_what_goes_before_the_command_that_opens_is_listed(tmp_path, monkeypatch):
    """The review of 198c3733: the usual command beside a COM class that Windows asks instead is not as Windows has it."""
    dead, own = "{00000000-0000-0000-0000-00000000DEAD}", "{4ed3a719-cea8-4bd9-910d-e252f997afc2}"
    got, rows, _ = _opens(tmp_path, monkeypatch, {
        "exefile\\shell\\open\\command": {"": '"%1" %*', "DelegateExecute": dead, "IsolatedCommand": "C:\\evil.exe"},
        "exefile\\shell\\runas\\command": {"IsolatedCommand": "C:\\two.exe"}, "comfile\\shell\\open\\command": {"": '"%1" %*', "IsolatedCommand": '"%1" %*'},
        "mscfile\\shell\\open\\DropTarget": {"CLSID": dead}, "ms-settings\\shell\\open\\command": {"DelegateExecute": own}})
    at = "exefile\\shell\\open\\command"
    assert set(got) == {(None, at, "", '"%1" %*', None), (None, at, "IsolatedCommand", "C:\\evil.exe", None), (None, at, "DelegateExecute", dead, None),
                        (None, "exefile\\shell\\runas\\command", "IsolatedCommand", "C:\\two.exe", None),
                        (None, "comfile\\shell\\open\\command", "", '"%1" %*', True), (None, "comfile\\shell\\open\\command", "IsolatedCommand", '"%1" %*', True),
                        (None, "mscfile\\shell\\open\\DropTarget", "CLSID", dead, None), (None, "ms-settings\\shell\\open\\command", "DelegateExecute", own, True)}
    note = {(r["registry_key"].removeprefix("Classes\\"), r["value"]): r["note"] for r in rows}
    assert note[at, ""] == "DelegateExecute names a COM class: Windows asks that, and not this command"
    assert note[at, "DelegateExecute"] == "the COM class that Windows asks to open it (DelegateExecute)" and note["comfile\\shell\\open\\command", ""] is None


def test_a_type_that_one_hive_names_is_looked_for_in_the_others(tmp_path, monkeypatch):
    """The review of 198c3733: the account names the type and the machine has its command, or the other way round."""
    got, *_ = _opens(tmp_path, monkeypatch, {"secfile\\shell\\open\\command": {"": "C:\\evil.exe"}}, {".exe": {"": "secfile"}})
    assert got == [(None, "secfile\\shell\\open\\command", "", "C:\\evil.exe", None)]
    (tmp_path / "b").mkdir()
    got, _, result = _opens(tmp_path / "b", monkeypatch, {".exe": {"": "foo"}, "foo\\shell\\open\\command": {"": '"%1" %*'}}, {".exe": {"": "FOO"}, "FOO\\shell\\open\\command": {"": "C:\\evil.exe"}})
    assert [(one[0], one[1].lower(), *one[2:]) for one in got] == [(None, "foo\\shell\\open\\command", "", '"%1" %*', None), ("ann", "foo\\shell\\open\\command", "", "C:\\evil.exe", None)]
    assert len([n for n in result.notes if "but of the type" in n]) == 2


SCRIPTS = "/Windows/System32/GroupPolicy/User/Scripts"


def _scripts(tmp_path, monkeypatch, text, more=None, deleted=(), software=True):
    data = text if isinstance(text, bytes) else text.encode("utf-16")
    rows, result = _run(tmp_path, monkeypatch, {SYSTEM: _system({}), **({SOFTWARE: _software()} if software else {}), f"{SCRIPTS}/scripts.ini": data, **(more or {})}, deleted=deleted)
    return [r for r in rows if r["kind"] == "Group Policy script"], result


@pytest.mark.parametrize("data", [b"\n\0[Logon]\n0CmdLine=evil.cmd\n", "\u263a\r\n[Logon]\r\n0CmdLine=evil.cmd\r\n".encode("utf-16-le"), b"\xfe\xff\n[Logon]\n0CmdLine=evil.cmd\n",
                                  "\u263a\r\n[Logon]\r\n0CmdLine=evil.cmd\r\n".encode("utf-16-be")])
def test_a_list_whose_form_of_text_is_made_to_look_like_another(tmp_path, monkeypatch, data):
    """The review of 198c3733: it gave no script, and no word about it."""
    (row,), _ = _scripts(tmp_path, monkeypatch, data)
    assert row["label"] == "evil.cmd" and "can be read in more than one form of text" in row["note"]


def test_a_list_of_scripts_in_which_none_is_found_is_said(tmp_path, monkeypatch):
    rows, result = _scripts(tmp_path, monkeypatch, "[Logon]\r\n0CmdLin=evil.cmd\r\n")
    assert rows == [] and result.summary["not_whole"] == [f"{SCRIPTS}/scripts.ini"]
    (tmp_path / "b").mkdir()
    rows, result = _scripts(tmp_path / "b", monkeypatch, "\r\n[Logon]\r\n[Logoff]\r\n")         # as the editor leaves it after the last was removed
    assert rows == [] and result.summary["not_whole"] == []


def test_a_script_is_looked_for_as_windows_opens_it(tmp_path, monkeypatch):
    """The review of 198c3733: what is after a NUL, and dots and spaces at the end of a name, are no part of it."""
    there = {f"{SCRIPTS}/Logon/evil.cmd": b"x", "/x/b.exe": b"x"}
    rows, _ = _scripts(tmp_path, monkeypatch, '[Logon]\r\n0CmdLine=evil.cmd\0junk\r\n1CmdLine="evil.cmd "\r\n2CmdLine=evil.cmd.\r\n3CmdLine=C:\\x.\\b.exe. \r\n'
                       '4CmdLine=C:\\x\\b.exe\0junk\r\n5CmdLine=C:\\x\\.\\b.exe\r\n6CmdLine=C:\\x\\..\\x\\b.exe\r\n', there)
    assert [r["target_state"] for r in rows] == ["there"] * 6 + ["not known: its path goes up with .."]


def test_a_script_is_not_said_to_be_missing_where_that_is_not_known(tmp_path, monkeypatch):
    """The review of 198c3733: without SOFTWARE, Windows' own folder is not known."""
    (row,), _ = _scripts(tmp_path, monkeypatch, "[Logon]\r\n0CmdLine=cmd.exe\r\n", {"/Windows/System32/cmd.exe": b"MZ"}, software=False)
    assert row["target_state"].startswith("not known: the SOFTWARE hive")


def test_names_that_ntfs_keeps_apart_are_kept_apart(tmp_path, monkeypatch):
    """The review of 198c3733: what was found for one was given for the other, in either order."""
    there = {"/x/strasse.exe": b"x", f"{SCRIPTS}/Logon/file.cmd": b"x"}
    rows, _ = _scripts(tmp_path, monkeypatch, "[Logon]\r\n0CmdLine=C:\\x\\stra\u00dfe.exe\r\n1CmdLine=C:\\x\\strasse.exe\r\n2CmdLine=\ufb01le.cmd\r\n3CmdLine=file.cmd\r\n", there)
    assert [r["target_state"] for r in rows] == ["not there", "there"] * 2


@pytest.mark.parametrize("gone, live, asked", [("/x/Evil.exe", "/x/evil.exe", "C:\\x\\Evil.exe"), ("/x/EV\u00cdL.exe", "/x/ev\u00edl.exe", "C:\\x\\EV\u00cdL.exe"),
                                               ("/x/ev\u00cdl.exe", "/x/EV\u00edL.exe", "C:\\x\\Ev\u00cdl.exe")])
def test_a_deleted_file_does_not_hide_the_live_one_in_another_case(tmp_path, monkeypatch, gone, live, asked):
    """The review of 198c3733; index.lookup_all, which other commands ask too."""
    (row,), _ = _scripts(tmp_path, monkeypatch, f"[Logon]\r\n0CmdLine={asked}\r\n", {gone: b"x", live: b"x"}, deleted=(gone,))
    assert row["target_state"] == "there"


def test_lists_of_scripts_take_no_room_from_those_of_another_place(tmp_path, monkeypatch):
    """The reviews of 198c3733 and 5b72fb0b: no limit on the lists, and then one that lists in any folder could use up."""
    policy = "/Windows/System32/GroupPolicy"
    many = {f"{root}{policy}{at}/User/Scripts/scripts.ini": b"[Logon]\n0CmdLine=%d.cmd\n1CmdLine=b.cmd\n" % i for root, at, i in
            (("/A", "", 0), ("/B", "", 1), ("/C", "", 2), ("", "/DataStore/3", 3), ("", "/DataStore/4", 4), ("", "/DataStore/5", 5), ("", "Users/S-1-5-32-545", 6))}
    for n, (name, most, want) in enumerate((("MAX_POLICY_LISTS", 2, ["0.cmd", "b.cmd", "1.cmd", "b.cmd", "3.cmd", "b.cmd", "4.cmd", "b.cmd", "own.cmd", "6.cmd", "b.cmd"]),
                                            ("MAX_POLICY_ROWS", 12, ["0.cmd", "1.cmd", "2.cmd", "3.cmd", "4.cmd", "5.cmd", "own.cmd", "6.cmd", "b.cmd"]))):
        (tmp_path / str(n)).mkdir()
        with monkeypatch.context() as patch:
            patch.setattr(winpersist, name, most)
            rows, result = _scripts(tmp_path / str(n), monkeypatch, "[Logon]\r\n0CmdLine=own.cmd\r\n", many)
        assert [r["label"] for r in rows] == want
        assert {"/C/Windows/System32/GroupPolicy/User/Scripts/scripts.ini", f"{policy}/DataStore/5/User/Scripts/scripts.ini"} <= set(result.summary["not_whole"])
        assert any("lists of scripts of its kind" in note for note in result.notes) is (name == "MAX_POLICY_LISTS")


def test_one_account_takes_no_room_from_another(tmp_path, monkeypatch):
    """The review of 4a9e586d: four full lists of one account were all that was read of every account."""
    monkeypatch.setattr(winpersist, "MAX_POLICY_ROWS", 48)
    of = "/Windows/System32/GroupPolicyUsers/S-1-5-32-{}/{}/Scripts/{}".format
    full = b"".join(b"[%s]\n" % event + b"".join(b"%dCmdLine=j\n" % i for i in range(9)) for event in (b"startup", b"shutdown", b"logon", b"logoff", b"x"))
    lists = {of(544, kind, name): full for kind in ("Machine", "User") for name in ("scripts.ini", "psscripts.ini")}
    rows, _ = _run(tmp_path, monkeypatch, {SYSTEM: _system({}), SOFTWARE: _software(), **lists, of(545, "User", "scripts.ini"): b"[Logon]\n0CmdLine=evil.cmd\n"})
    assert [r["label"] for r in rows if r["kind"] == "Group Policy script"] == ["j"] * 4 * 5 + ["evil.cmd"]


def test_a_script_in_another_form_of_text_has_its_own_room(tmp_path, monkeypatch):
    """The review of 4a9e586d: what Windows passes over was listed before it, and its row said it was one of those."""
    monkeypatch.setattr(winpersist, "MAX_SCRIPTS", 2)
    data = ("\n[x]\n" + "".join(f"{i}CmdLine=a\n" for i in range(9))).encode("utf-16-le") + b"\n[Logon]\n" + b"".join(b"%dCmdLine=evil%d.cmd\n" % (i, i) for i in range(3))
    rows, result = _scripts(tmp_path, monkeypatch, data)
    assert [r["label"] for r in rows] == ["evil0.cmd", "evil1.cmd", "a", "a"]
    assert any("1 more scripts in another form of text, after the first 2" in n for n in result.notes) and any("7 more scripts that Windows passes over" in n for n in result.notes)


def test_a_line_that_names_a_command_in_an_unknown_way_is_counted(tmp_path, monkeypatch):
    rows, result = _scripts(tmp_path, monkeypatch, "[Logon]\r\n0CmdLine\0=evil.cmd\r\n\x0b1CmdLine=e2.cmd\r\n2CmdLine=ok.cmd\r\n")
    assert [r["label"] for r in rows] == ["ok.cmd"] and result.summary["not_whole"] == [f"{SCRIPTS}/scripts.ini"]
    assert any("2 line(s) that name a command in a way that cdexp does not know" in n for n in result.notes)


def test_the_folder_of_a_list_is_found_in_a_long_path(tmp_path):
    home = "/Windows/System32/GroupPolicy"
    assert winpersist.policy_list(f"{home}/User/Scripts") == ("", None) and winpersist.policy_list("/a/WINNT/system32/GroupPolicyUsers/S-1/machine/scripts") == ("/a", "S-1")
    assert winpersist.policy_list(f"/b{home}/x{home}/User/Scripts") == (f"/b{home}/x", None)
    assert winpersist.policy_list(f"{home}/datastore/0/User/Scripts/x") is None and winpersist.policy_list(f"{home}Users/User/Scripts") is None


@pytest.mark.parametrize("command, target", [
    ('"C:\\Windows \\System32\\winsat.exe" /x', "C:\\Windows \\System32\\winsat.exe"), ("C:\\...\\evil.exe", "C:\\...\\evil.exe"), ("C:\\pub.\\evil.exe.", "C:\\pub\\evil.exe"),
    ("\\\\.\\C:\\x\\evil.exe", "C:\\x\\evil.exe"), ("\\\\localhost\\C$\\x\\evil.exe", "C:\\x\\evil.exe"), ('"\\\\?\\UNC\\127.0.0.1\\c$\\x\\evil.exe" -a', "c:\\x\\evil.exe"),
    ("C:\\x\\evil.exe http://a/b", "C:\\x\\evil.exe"), ("C:\\x\\a.txt:evil.exe", "C:\\x\\a.txt:evil.exe"), ("C:\\x\\a.txt:EVIL.exe:$DATA", "C:\\x\\a.txt:EVIL.exe:$DATA"),
    ("C:\\PROGRA~1\\evil.exe", "C:\\PROGRA~1\\evil.exe"), ('"\\\\?\\C:\\x\\end.exe "', "C:\\x\\end.exe ")])
def test_the_file_of_a_command_is_the_one_that_windows_opens(tmp_path, monkeypatch, command, target):
    """The review of 4a9e586d: the genuine file was named in place of one in a folder that looks like its own, and files that are there were "not there"."""
    import json

    build = _index

    def made(path, contents):
        index = build(path, contents)
        index.db.execute("UPDATE entries SET streams = ? WHERE path = '/x/a.txt'", (json.dumps({"evil.exe": 5}),))
        index.db.execute("UPDATE entries SET ntfs = ? WHERE path = '/Program Files'", (json.dumps({"short": "PROGRA~1"}),))
        return index
    monkeypatch.setitem(globals(), "_index", made)
    rows, _ = _run(tmp_path, monkeypatch, {SYSTEM: _system({}), SOFTWARE: _software({f"{CV}\\Run": {"a": command}}), **{path: b"x" for path in (
        "/Windows/System32/winsat.exe", "/Windows /System32/winsat.exe", "/.../evil.exe", "/pub/evil.exe", "/x/evil.exe", "/x/a.txt", "/Program Files/evil.exe", "/x/end.exe", "/x/end.exe ")}})
    row = _one(rows, "Run key")
    assert (row["target"].lower(), row["target_state"]) == (target.lower(), "there")


@pytest.mark.parametrize("command", ["C:\\x\\a.txt:none.exe", "C:\\NOTHER~1\\evil.exe", "C:\\none.txt:evil.exe"])
def test_a_stream_or_a_short_name_that_is_not_there_is_said_so(tmp_path, monkeypatch, command):
    import json

    build = _index

    def made(path, contents):
        index = build(path, contents)
        index.db.execute("UPDATE entries SET streams = ? WHERE path = '/x/a.txt'", (json.dumps({"other.exe": 5}),))
        return index
    monkeypatch.setitem(globals(), "_index", made)
    rows, _ = _run(tmp_path, monkeypatch, {SYSTEM: _system({}), SOFTWARE: _software({f"{CV}\\Run": {"a": command}}), "/x/a.txt": b"x"})
    assert _one(rows, "Run key")["target_state"] == "not there"


def test_a_script_that_is_the_kernels_path_or_has_options(tmp_path, monkeypatch):
    """The review of 4a9e586d."""
    rows, _ = _scripts(tmp_path, monkeypatch, '[Logon]\r\n0CmdLine=\\\\?\\C:\\x\\good.cmd.\r\n1CmdLine="C:\\x\\good.cmd" /q\r\n2CmdLine="in.cmd" /q\r\n',
                       {"/x/good.cmd": b"x", "/x/good.cmd.": b"x", f"{SCRIPTS}/Logon/in.cmd": b"x"})
    assert [(r["target"], r["target_state"]) for r in rows] == [
        ("C:\\x\\good.cmd.", "there"), ("C:\\x\\good.cmd", "there"), ("C:\\Windows\\System32\\GroupPolicy\\User\\Scripts\\logon\\in.cmd", "there")]


def test_a_verb_that_one_hive_names_is_looked_for_in_the_others(tmp_path, monkeypatch):
    """The review of 4a9e586d: Windows puts the hives together."""
    usual, evil = {"exefile\\shell\\open\\command": {"": '"%1" %*'}}, {"exefile\\shell\\Pwn\\command": {"": "C:\\evil.exe"}}
    for n, (machine, account) in enumerate((({**usual, **evil, "exefile\\shell\\edit\\command": {"": "e.exe"}}, {"exefile\\shell": {"": "pwn"}}), ({**usual, "exefile\\shell": {"": "pwn"}}, evil))):
        (tmp_path / str(n)).mkdir()
        got, *_ = _opens(tmp_path / str(n), monkeypatch, machine, {"exefile\\shell\\open\\command": {"": '"%1" %*'}, **account})
        assert [one[3] for one in got].count("C:\\evil.exe") == 1 and "e.exe" not in [one[3] for one in got]


def test_a_type_is_followed_through_its_curver_and_an_extensions_own_command_is_read(tmp_path, monkeypatch):
    """The review of 4a9e586d: a way past User Account Control that is in use."""
    got, _, result = _opens(tmp_path, monkeypatch, {".PWN\\CurVer": {"": "last"}}, {
        "ms-settings\\CurVer": {"": ".pwn"}, "last\\shell\\open\\command": {"": "C:\\evil.exe"}, ".exe\\shell\\open\\command": {"": "C:\\evil2.exe"}})
    assert sorted(one[3] for one in got) == ["C:\\evil.exe", "C:\\evil2.exe"]
    assert f"{CLASSES}: the type ms-settings has in its CurVer the type '.pwn': what opens that type opens it" in result.notes


def test_a_type_that_the_machine_names_is_looked_for_in_an_accounts_hive(tmp_path, monkeypatch):
    got, *_ = _opens(tmp_path, monkeypatch, {".exe": {"": "Pwn"}}, {".exe": {"": "pWN"}, "pwn\\shell\\open\\command": {"": "C:\\evil.exe"}})
    assert [one[3] for one in got] == ["C:\\evil.exe"]                # once, in whatever case each hive names it
    (tmp_path / "b").mkdir()
    got, *_ = _opens(tmp_path / "b", monkeypatch, {".exe": {"": "pwn"}}, {"pwn\\shell\\open\\command": {"": "C:\\evil.exe"}})
    assert [one[3] for one in got] == ["C:\\evil.exe"]
    (tmp_path / "c").mkdir()                                        # from one hive to the other, and back: each is asked again
    got, *_ = _opens(tmp_path / "c", monkeypatch, {"ms-settings\\CurVer": {"": "pwn"}, "last\\shell\\open\\command": {"": "C:\\evil.exe"}}, {"pwn\\CurVer": {"": "last"}})
    assert [one[3] for one in got] == ["C:\\evil.exe"]


def test_types_that_are_not_followed_are_said(tmp_path, monkeypatch):
    chain = {f"t{i}\\CurVer": {"": f"t{i + 1}"} for i in range(9)}
    *_, result = _opens(tmp_path, monkeypatch, {}, {".exe": {"": "t0"}, **chain})
    assert any("one hive names after another, past the 4th" in n for n in result.notes)
    monkeypatch.setattr(winpersist, "MAX_TYPES", 17)
    (tmp_path / "b").mkdir()
    *_, result = _opens(tmp_path / "b", monkeypatch, {}, {".exe": {"": "t0"}, **chain})
    assert any("'t2': more than 17 types" in n for n in result.notes) and result.summary["not_whole"] == [CLASSES]


def test_names_of_a_folder_are_read_once_for_many_lookups(tmp_path, monkeypatch):
    """The review of 4a9e586d: each name outside ASCII that is not there read every name of the folder, 40 ms each for 20,000."""
    from cdexp import index as indexes

    index = _index(tmp_path, {"/x/\u00c9a.exe": b"x", "/x/eb.exe": b"x"})
    asked = []
    index.db.set_trace_callback(lambda text: asked.append(text) if "DISTINCT name" in text else None)
    for i in range(5):
        assert index.lookup_all(f"/x/\u00e9{i}.exe", case_insensitive=True) == [] and len(index.lookup_all("/x/\u00e9A.exe", case_insensitive=True)) == 1
    assert len(asked) == 2                          # the root, and the folder
    index.db.execute("UPDATE entries SET name = '\u00c95.exe', path = '/x/\u00c95.exe' WHERE path = '/x/eb.exe'")
    assert len(index.lookup_all("/x/\u00e95.exe", case_insensitive=True)) == 1
    asked.clear()
    monkeypatch.setattr(indexes, "MAX_FOLDED", 1)
    for _ in range(3):
        index.lookup_all("/x/\u00e96.exe", case_insensitive=True)
    assert len(asked) > 2 and index._folded_held <= 3


def test_a_list_of_empty_lines_is_read_at_once(tmp_path, monkeypatch):
    """The commit security review of 5b72fb0b: each line looked through all that came after it."""
    import time

    began = time.perf_counter()
    rows, result = _scripts(tmp_path, monkeypatch, b"\n" * (winpersist.MAX_SCRIPT_LIST - 2) + b"x\n")
    assert rows == [] and len(result.summary["not_whole"]) == 1 and time.perf_counter() - began < 30


def test_a_path_of_the_kernels_is_looked_for_as_it_is_written(tmp_path, monkeypatch):
    """The commit security review of 5b72fb0b: a dot or a space at the end of a name is part of it there, and for a driver."""
    plain, odd = {"/x/a.sys": b"x"}, {"/x./a.sys.": b"x"}
    for n, (image, kind, files_there, want) in enumerate((
            ("\\??\\C:\\x.\\a.sys.", 16, {**plain, **odd}, "C:\\x.\\a.sys."), ('"\\\\?\\C:\\x.\\a.sys." -k', 16, {**plain, **odd}, "C:\\x.\\a.sys."),
            ("C:\\x.\\a.sys.", 1, {**plain, **odd}, "C:\\x.\\a.sys."), ("C:\\x.\\a.sys.", 16, {**plain, **odd}, "C:\\x\\a.sys"), ("\\??\\C:\\x.\\a.sys.", 16, plain, None), ("\\??\\C:\\x.\\a.sys ", 1, {"/x./a.sys ": b"x", "/x./a.sys": b"x"}, "C:\\x.\\a.sys "))):
        (tmp_path / str(n)).mkdir()
        rows, _ = _run(tmp_path / str(n), monkeypatch, {SYSTEM: _system({"s": {"ImagePath": image, "Start": 2, "Type": kind}}), SOFTWARE: _software(), **files_there})
        row = next(r for r in rows if r["label"] == "s")
        assert (row["target"], row["target_state"]) == ((want, "there") if want else ("C:\\x.\\a.sys.", "not there")), image


def test_notes_on_deleted_scripts_are_counted_together(tmp_path, monkeypatch):
    """The review of 198c3733: one note for each of 1,000 scripts."""
    names = [f"n{i}.exe" for i in range(winpersist.MAX_ALIKE + 5)]
    gone = {f"{SCRIPTS}/Logon/{name}": b"x" for name in names}
    rows, result = _scripts(tmp_path, monkeypatch, "[Logon]\r\n" + "".join(f"{i}CmdLine={name}\r\n" for i, name in enumerate(names)),
                            {**gone, **{f"/Windows/System32/{name}": b"x" for name in names}}, deleted=tuple(gone))
    assert len(rows) == len(names) and sum("deleted, and Windows tries it before" in n for n in result.notes) == winpersist.MAX_ALIKE
    assert f"{SCRIPTS}/scripts.ini: 5 more notes on its files that were deleted, not listed" in result.notes


def test_a_list_of_the_machines_classes_that_fails_is_not_whole(tmp_path, monkeypatch):
    """The review of 198c3733, from reading: whether an account's class goes before one of them is then not known."""
    subkeys = winpersist.Finder._subkeys

    def fails(self, key, path, name, room, most=winpersist.MAX_KEYS):
        if name == "Classes\\CLSID":
            self._tell(path, "subkeys", "not read: its list of subkeys")
            return iter(())
        return subkeys(self, key, path, name, room, most)
    monkeypatch.setattr(winpersist.Finder, "_subkeys", fails)
    rows, _ = _run(tmp_path, monkeypatch, {SYSTEM: _system({}), SOFTWARE: _software({f"Classes\\CLSID\\{ONE}": {}}), CLASSES: _hive({f"CLSID\\{ONE}\\InprocServer32": {"": "a.dll"}})})
    assert "is not known" in _one(rows, "COM class")["note"]


def test_a_deleted_file_in_a_folder_that_is_gone_is_found(tmp_path):
    """index.lookup_all goes by each folder's name for letters outside ASCII: what it found before is not given up for that."""
    index = _index(tmp_path, {"/x/EV\u00cdL.exe": b"x"})
    index.db.execute("UPDATE entries SET deleted = 1 WHERE path = ?", ("/x/EV\u00cdL.exe",))
    index.db.execute("DELETE FROM entries WHERE path = '/x'")
    assert [r["path"] for r in index.lookup_all("/x/ev\u00cdl.exe", case_insensitive=True)] == ["/x/EV\u00cdL.exe"]


def test_a_value_of_what_opens_programs_that_is_no_text_is_said(tmp_path, monkeypatch):
    """The commit security review of 4a9e586d: the registry reader ends a text at its NUL, as Windows does; of another kind nothing was said."""
    usual, evil = {"exefile\\shell\\open\\command": {"": '"%1" %*'}}, {"exefile\\shell\\pwn\\command": {"": "C:\\evil.exe"}}
    got, *_ = _opens(tmp_path, monkeypatch, {"exefile\\shell": {"": "pwn\0junk"}, **evil, **usual})
    assert [one[3] for one in got] == ['"%1" %*', "C:\\evil.exe"]
    for n, (more, at) in enumerate((({"exefile\\shell": {"": ["pwn", "junk"]}}, "exefile\\shell: its value '(default)'"), ({".exe": {"": b"p\0"}}, ".exe: its value '(default)'"),
                                    ({"exefile\\shell\\runas\\command": {"DelegateExecute": b"{\0"}}, "exefile\\shell\\runas\\command: its value 'DelegateExecute'"))):
        (tmp_path / str(n)).mkdir()
        *_, result = _opens(tmp_path / str(n), monkeypatch, {**usual, **more})
        assert any(f"{SOFTWARE}: Classes\\{at} is no text, and was not read" in note for note in result.notes) and result.summary["not_whole"] == [SOFTWARE]


@pytest.mark.parametrize("start, over, last, schedule, note", [
    (0, {"0": 3}, 0, "when something asks for it", "its Start is 0, and its StartOverride for this computer's hardware (0) is 3, which Windows takes"),
    (3, {"1": 2}, 1, "at boot", "its Start is 3, and its StartOverride for this computer's hardware (1) is 2, which Windows takes"),
    (4, {"1": 1}, 1, "at boot", "its Start is 4, and its StartOverride for this computer's hardware (1) is 1, which Windows takes"),
    (0, {"0": 3}, 1, "at boot, by the boot loader", None), (1, {"1": 1}, 1, "at boot", None), (1, {"1": [b"3"]}, 1, "at boot", None),
    (1, {"0": 3, "1": 1}, None, "at boot", "its StartOverride has other starts (0: 3), and which of them Windows takes is not known: HardwareConfig has no LastId"),
    (3, {"0": 0}, None, "when something asks for it",
     "its StartOverride has other starts (0: 0), and which of them Windows takes is not known: HardwareConfig has no LastId")])
def test_a_driver_with_a_start_for_each_hardware_configuration(tmp_path, monkeypatch, start, over, last, schedule, note):
    """Windows 11 has dozens of drivers of its own with Start 0 and an override of 3: they do not start at boot."""
    over = {name: value if isinstance(value, int) else value[0] for name, value in over.items()}
    more = {} if last is None else {"HardwareConfig": {"LastId": last}}
    rows, result = _run(tmp_path, monkeypatch, {SOFTWARE: _software(), SYSTEM: _system({"d": {"Type": 1, "Start": start}, "d\\StartOverride": over}, more)})
    (row,) = rows
    assert (row["schedule"], row["note"], row["disabled"]) == (schedule, note, None)
    assert result.summary["left_out_on_request"] == result.summary["left_out_disabled"] == 0


def test_windows_passes_over_the_override_of_a_service(tmp_path, monkeypatch):
    """Tried on Windows 11 (build 26200) by the Windows tester: a service starts by its Start, a kernel driver by its override."""
    services = {"auto": {"Type": 16, "Start": 2, "ImagePath": "C:\\a.exe"}, "auto\\StartOverride": {"0": 3, "1": 3},
                "ask": {"Type": 16, "Start": 3, "ImagePath": "C:\\b.exe"}, "ask\\StartOverride": {"0": 2, "1": 2},
                "drv": {"Type": 1, "Start": 3}, "drv\\StartOverride": {"0": 2, "1": 2}}
    rows, result = _run(tmp_path, monkeypatch, {SOFTWARE: _software(), SYSTEM: _system(services, {"HardwareConfig": {"LastId": 1}})})
    assert {(r["label"], r["schedule"], bool(r["note"])) for r in rows} == {("auto", "at boot", False), ("drv", "at boot", True)}
    assert result.summary["left_out_on_request"] == 1


def test_an_override_can_turn_a_driver_off_and_the_same_start_is_left_out(tmp_path, monkeypatch):
    services = {"off": {"Type": 1, "Start": 2}, "off\\StartOverride": {"1": 4}, "ask": {"Type": 1, "Start": 3}, "ask\\StartOverride": {"1": 3, "0": 2}}
    rows, result = _run(tmp_path, monkeypatch, {SOFTWARE: _software(), SYSTEM: _system(services, {"HardwareConfig": {"LastId": 1}})})
    (row,) = rows
    assert (row["label"], row["schedule"], row["disabled"]) == ("off", "never", "disabled (StartOverride is 4)")
    assert result.summary["left_out_on_request"] == 1


def test_an_override_that_was_not_read_is_said(tmp_path, monkeypatch):
    monkeypatch.setattr(winpersist, "MAX_SERVICE_VALUES", 20 * winpersist.VALUE_COSTS)
    services = {"s": {"Type": 1, "Start": 2}, "s\\StartOverride": {**{f"{n}": 2 for n in range(100, 140)}, "1": 4}}
    rows, result = _run(tmp_path, monkeypatch, {SOFTWARE: _software(), SYSTEM: _system(services, {"HardwareConfig": {"LastId": 1}})})
    assert rows[0]["schedule"] == "at boot" and rows[0]["note"].startswith("not all of its values were read") and result.summary["not_whole"] == [SYSTEM]


def test_a_per_user_service_with_a_trigger_says_both(tmp_path, monkeypatch):
    rows, _ = _run(tmp_path, monkeypatch, {SOFTWARE: _software(), SYSTEM: _system({"p": {"Type": 0x50, "Start": 2, "ImagePath": "C:\\p.exe"}, "p\\TriggerInfo\\0": {"Type": 1}})})
    assert rows[0]["schedule"] == "when any account signs in, and on a trigger"


def test_a_script_with_quoted_options_and_forms_of_a_path(tmp_path, monkeypatch):
    """The quotes round a whole value are taken off, also where they belong to two parts of it: no file name has one."""
    rows, _ = _scripts(tmp_path, monkeypatch, '[Logon]\r\n0CmdLine="evil.cmd" "a b"\r\n1CmdLine=evil.cmd "a b"\r\n2CmdLine="C:\\evil.exe" "a"\r\n'
                       '3CmdLine=\\??\\UNC\\localhost\\c$\\evil.exe\r\n',
                       {f"{SCRIPTS}/Logon/evil.cmd": b"x", "/evil.exe": b"MZ"})
    assert [(r["target"] or "").rpartition("\\")[2] for r in rows[:4]] == ["evil.cmd", "evil.cmd", "evil.exe", "evil.exe"]
    assert [r["target_state"] for r in rows] == ["there"] * 4
    (tmp_path / "up").mkdir()
    rows, _ = _run(tmp_path / "up", monkeypatch, {SOFTWARE: _software({f"{CV}\\Run": {"a": '"C:\\Windows\\.."', "b": '"C:\\Windows\\..\\x.exe"'}})})
    assert [r["target_state"] for r in rows] == ["not known: its path goes up with .."] * 2


@pytest.mark.parametrize("start", [3, 4])
@pytest.mark.parametrize("hardware", [{"HardwareConfig": {"LastId": 1}}, {}])
def test_a_driver_whose_override_was_not_read_is_not_left_out(tmp_path, monkeypatch, start, hardware):
    """Found by the engineering review: its own Start says that it does not start, and what was not read can say that it does."""
    monkeypatch.setattr(winpersist, "MAX_SERVICE_VALUES", 20 * winpersist.VALUE_COSTS)
    services = {"s": {"Type": 1, "Start": start}, "s\\StartOverride": {**{f"{n}": start for n in range(100, 140)}, "1": 0}}
    rows, result = _run(tmp_path, monkeypatch, {SOFTWARE: _software(), SYSTEM: _system(services, hardware)})
    assert [r["label"] for r in rows] == ["s"] and "its StartOverride was not all read: it can start at another time than is given here" in rows[0]["note"]
    assert result.summary["left_out_disabled"] == result.summary["left_out_on_request"] == 0


def test_a_driver_whose_own_start_was_read_is_left_out_as_it_says(tmp_path, monkeypatch):
    monkeypatch.setattr(winpersist, "MAX_SERVICE_VALUES", 20 * winpersist.VALUE_COSTS)
    services = {"s": {"Type": 1, "Start": 3}, "s\\StartOverride": {"1": 3, **{f"{n}": 0 for n in range(100, 140)}}}
    rows, result = _run(tmp_path, monkeypatch, {SOFTWARE: _software(), SYSTEM: _system(services, {"HardwareConfig": {"LastId": 1}})})
    assert rows == [] and result.summary["left_out_on_request"] == 1


def test_a_list_of_policy_scripts_in_the_code_page_of_the_windows(tmp_path, monkeypatch):
    """Read as Latin-1, the script was "not there": its file has the name that Windows reads."""
    from cdexp import ansi

    monkeypatch.setattr(ansi.Page, "found", lambda self: {"ansi": 1251, "source": SYSTEM, "basis": "system"})
    folder = "/Windows/System32/GroupPolicy/User/Scripts"
    rows, result = _run(tmp_path, monkeypatch, {SOFTWARE: _software(), SYSTEM: _system({}), f"{folder}/Logon/запуск.cmd": b"x",
                                                f"{folder}/scripts.ini": "[Logon]\r\n0CmdLine=запуск.cmd\r\n0Parameters=\r\n".encode("cp1251")})
    row = _one(rows, "Group Policy script")
    assert (row["label"], row["target_state"], row["note"]) == ("запуск.cmd", "there", None) and result.summary["old_texts"]["encoding"] == "cp1251"
