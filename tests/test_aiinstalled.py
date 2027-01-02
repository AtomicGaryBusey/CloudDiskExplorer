"""AI apps in Windows' own lists of installed programs (cdexp/aiinstalled.py, for `cdexp ai-agents`). All names are made up but those of the apps."""

import plistlib
import types

import pytest

import hivewriter as hw
from test_aiagents import _index
from test_winsys import CLASSES, _classes

from cdexp import aiagents, aiinstalled, aiplaces, files, ops, registry, timezone, winsys
from cdexp.gui import server

SOFTWARE, ANN, BOB = "/Windows/System32/config/SOFTWARE", "/Users/ann/NTUSER.DAT", "/Users/bob/NTUSER.DAT"
CURSOR = "{DBDBDBDB-BDBD-BDBD-BDBD-BDBDBDBDBDBD}}_is1"


def _hive(base, *programs):
    """A hive with Uninstall keys: (key, {value: text})."""
    root = hw.Key("ROOT")
    held = root
    for part in base.split("\\"):
        held = held.key(part)
    for key, values in programs:
        entry = held.key(key)
        for name, text in values.items():
            entry.value(name, hw.REG_SZ, text)
    return hw.hive(root)


def _run(tmp_path, monkeypatch, hives, paths=(), **more):
    def load(_volume, _disk, _index, row):
        if isinstance(held := hives[row["path"]], Exception):
            raise held
        hive, replayed = registry.open_hive(held)
        return hive, replayed, []
    monkeypatch.setattr(timezone, "load_hive", load)
    session = types.SimpleNamespace(index=_index(tmp_path, [*hives, *paths], **more), case_insensitive=True, disk=None, volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    result = ops.run_ai_agents(session, types.SimpleNamespace(), lambda _text: None)
    rows = list(result.rows)
    return [r for r in rows if r["kind"] == "installed"], result, rows


def _machine(*programs, base=winsys.UNINSTALL[0]):
    return _hive(base, *programs)


def _user(*programs):
    return _hive(winsys.USER_UNINSTALL[0], *programs)


def test_an_app_installed_for_one_account_and_for_all_is_listed_for_both(tmp_path, monkeypatch):
    place = "C:\\Users\\ann\\AppData\\Local\\Programs\\cursor\\"
    listed, result, rows = _run(tmp_path, monkeypatch, {
        SOFTWARE: _machine((CURSOR.lower(), {"DisplayName": "Cursor", "DisplayVersion": "3.1", "Publisher": "Anysphere", "InstallLocation": "C:\\Program Files\\cursor"}),
                           ("other", {"DisplayName": "Cursor Themes", "DisplayVersion": "9"})),
        ANN: _user((CURSOR, {"DisplayName": "Cursor (User)", "DisplayVersion": "3.2", "Publisher": "Anysphere", "InstallLocation": place})), BOB: _user()},
        [f"/{place[3:]}Cursor.exe".replace("\\", "/")])
    assert [(r["application"], r["user"], r["version"], r["path"], r["note"]) for r in listed] == [
        ("Cursor", None, "3.1", SOFTWARE, "installed for all accounts; listed as Cursor, by Anysphere; in C:\\Program Files\\cursor, which is not on this volume"),
        ("Cursor", "ann", "3.2", ANN, f"installed for this account alone; listed as Cursor (User), by Anysphere; in {place}")]
    assert listed[0]["state"] == "there" and listed[0]["last_written"] and listed[0]["files"] is None and listed[0]["first_written"] is None
    assert [r["kind"] for r in rows] == ["installed", "installed", "program"] and list(rows[0]) == ops.AI_AGENT_COLUMNS
    assert result.summary["installed"] == ["Cursor"] and result.summary["installed_not_read"] == [] and result.summary["kinds"] == {"installed": 2, "program": 1}
    assert result.summary["users"] == ["ann"] and any("`installed` is an entry" in note for note in result.notes)
    assert "ai-agents-installed" in server.FEATURES


def test_what_the_lists_say_of_themselves_is_told(tmp_path, monkeypatch):
    """Notes of the reader of each list: here of keys whose names differ in case alone, of which Windows uses the first."""
    def twice(base, *programs):
        root = held = hw.Key("ROOT")
        for part in base.split("\\")[:-1]:
            held = held.key(part)
        for name in (base.rpartition("\\")[2], base.rpartition("\\")[2].upper()):
            last = held.key(name)
        for key, values in programs:
            entry = last.key(key)
            for name, text in values.items():
                entry.value(name, hw.REG_SZ, text)
        return hw.hive(root)
    _, result, _ = _run(tmp_path, monkeypatch, {SOFTWARE: twice(winsys.UNINSTALL[0]), ANN: twice(winsys.USER_UNINSTALL[0])}, ["/Users/ann/.claude.json"])
    assert [sum(note.startswith(f"{path}: ") and "case" in note for note in result.notes) for path in (SOFTWARE, ANN)] == [1, 1]
    (tmp_path / "b").mkdir()
    monkeypatch.setattr(registry, "lookup_notes", lambda *hives: [f"{ANN}: said of it", "also said"])
    hives = {path: read(("update", {"Publisher": "x"})) for path, read in ((SOFTWARE, _machine), (ANN, _user))} | {(classes := CLASSES.format("ann")): _classes()}
    _, result, _ = _run(tmp_path / "b", monkeypatch, hives, ["/Users/ann/.claude.json"])
    assert sorted(note for note in result.notes if "said" in note) == sorted([
        f"{ANN}: said of it", f"{ANN}: also said", f"{SOFTWARE}: also said", f"{SOFTWARE}: {ANN}: said of it", f"{classes}: also said", f"{classes}: {ANN}: said of it"])
    assert not any("DisplayName" in note for note in result.notes)      # an update without a name is in every Windows: nothing is missing


def test_the_folder_of_an_entry_is_a_program_that_is_there(tmp_path, monkeypatch):
    """ZCode's folder for all accounts is in no place of the table: an entry names it."""
    entry = ("268ce9e6-a30b-5890-ad18-d4b3ebba5377", {"DisplayName": "ZCode 4.2.4", "InstallLocation": '"C:\\Program Files (x86)\\ZCode"'})
    _, result, _ = _run(tmp_path, monkeypatch, {SOFTWARE: _machine(entry, base=winsys.UNINSTALL[1])}, ["/Program Files (x86)/ZCode/ZCode.exe"])
    assert result.summary["with_a_program"] == ["ZCode"] and result.summary["without_a_program"] == []
    (tmp_path / "b").mkdir()
    _, result, _ = _run(tmp_path / "b", monkeypatch, {SOFTWARE: _machine(entry)})
    assert result.summary["with_a_program"] == [] and result.summary["without_a_program"] == ["ZCode"]
    assert any("no program was found of: ZCode." in note for note in result.notes)


def test_what_an_entry_is_known_by_is_said(tmp_path, monkeypatch):
    listed, *_ = _run(tmp_path, monkeypatch, {
        ANN: _user(("a", {"DisplayName": "Ollama version 0.23.2"}), ("{a2ca08b5-c756-463e-b13d-f051f4f11f0b}_is1", {"DisplayName": "Notes", "Publisher": "P"})),
        "/copies/bob/NTUSER.DAT": _user(("b", {"DisplayName": "Claude"})),
        "/Windows.old/Windows/System32/config/SOFTWARE": _machine(("c", {"DisplayName": "Qwen 2.0.3.3"}))})
    assert [(r["application"], r["user"], r["note"].split("; ", 1)[1]) for r in listed] == [
        ("Qwen", None, "listed as Qwen 2.0.3.3, by no publisher; known by its name alone, which another program can have; "
                       "its hive is not where Windows keeps its own: a copy, or an older installation's"),
        ("Ollama", "ann", "listed as Ollama version 0.23.2, by no publisher; known by its name alone, which another program can have"),
        ("Kiro", "ann", "listed as Notes, by P; known by its Uninstall key: it has another name here"),
        ("Claude Desktop", None, "listed as Claude, by no publisher; known by its name alone, which another program can have; "
                                 "its hive is not where Windows keeps an account's: a copy, or an older installation's")]


def test_packages_of_an_account_and_one_of_another_publisher(tmp_path, monkeypatch):
    store = "C:\\Program Files\\WindowsApps\\"
    full, other = "Claude_1.2.3.0_x64__pzs8sxrjxfjjc", "Claude_6.6.6.0_x64__aaaaaaaaaaaaa"
    listed, result, _ = _run(tmp_path, monkeypatch, {
        CLASSES.format("ann"): _classes((full, "Claude", store + full), ("Claudette_1.0.0.0_x64__pzs8sxrjxfjjc", "x", None)), CLASSES.format("bob"): _classes((other, "Claude", None))},
        [f"/Program Files/WindowsApps/{full}/Claude.exe"])
    assert [(r["application"], r["user"], r["version"], r["note"]) for r in listed] == [
        ("Claude Desktop", "ann", "1.2.3.0", f"a package, registered for this account; in {store}{full}"),
        ("Claude Desktop", "bob", "6.6.6.0", "a package, registered for this account; its publisher is not the one that cdexp knows for this app: aaaaaaaaaaaaa")]
    assert result.summary["with_a_program"] == ["Claude Desktop"]


def test_the_key_counts_before_the_name_and_a_deleted_folder_is_not_there(tmp_path, monkeypatch):
    own, copy = "/Windows/System32/config/DEFAULT", "/copies/UsrClass.dat"
    listed, result, _ = _run(tmp_path, monkeypatch, {
        SOFTWARE: _machine(), own: _user((CURSOR, {"DisplayName": "Claude", "InstallLocation": "C:\\gone"})),
        copy: _classes(("OpenAI.Codex_26.1_x64__2p2nqsd0c76g0", None, None))}, deleted=["/gone/a"])
    assert [(r["application"], r["user"], r["note"]) for r in listed] == [
        ("Cursor", "systemprofile", "installed for this account alone; listed as Claude, by no publisher; known by its Uninstall key: it has another name here; "
                                    "in C:\\gone, which is not on this volume"),
        ("ChatGPT", None, "a package, registered for this account; its hive is not where Windows keeps an account's: a copy, or an older installation's")]
    assert result.summary["with_a_program"] == []


def test_a_hive_that_is_not_read_is_never_taken_as_none(tmp_path, monkeypatch):
    listed, result, rows = _run(tmp_path, monkeypatch, {
        SOFTWARE: timezone.TimezoneError("not a hive"), ANN: timezone.TimezoneError("no hive"), BOB: _user(("o", {"DisplayName": "Ollama"})),
        CLASSES.format("ann"): timezone.TimezoneError("nor this")})
    assert [r["user"] for r in listed] == ["bob"]
    assert result.summary["installed_not_read"] == [SOFTWARE, ANN, CLASSES.format("ann")]
    for hive, why in ((SOFTWARE, "not a hive"), (ANN, "no hive"), (CLASSES.format("ann"), "nor this")):
        assert f"{hive}: {why}: AI apps in its list of installed programs can be missing" in result.notes
    (tmp_path / "b").mkdir()
    _, result, rows = _run(tmp_path / "b", monkeypatch, {SOFTWARE: timezone.TimezoneError("not a hive")})
    assert rows == [] and "none found" not in result.notes[0] and any("not a hive" in note for note in result.notes), result.notes


def test_a_list_that_is_cut_short_is_named(tmp_path, monkeypatch):
    monkeypatch.setattr(winsys, "MAX_PROGRAMS", 1)
    monkeypatch.setattr(winsys, "MAX_ACCOUNT_PROGRAMS", 1)
    monkeypatch.setattr(winsys, "MAX_ACCOUNT_PACKAGES", 1)
    two = [("a", {"DisplayName": "A"}), ("b", {"DisplayName": "Ollama"})]
    classes = CLASSES.format("ann")
    _, result, _ = _run(tmp_path, monkeypatch, {SOFTWARE: _machine(*two), ANN: _user(*two), BOB: _user(two[0]),
                                                classes: _classes(("A_1_x_y_z", None, None), ("B_1_x_y_z", None, None))})
    assert result.summary["installed_not_read"] == [SOFTWARE, ANN, classes]


def test_more_hives_than_are_read_are_told_of(tmp_path, monkeypatch):
    from cdexp import execution
    monkeypatch.setattr(execution, "MAX_USER_HIVES", 1)
    monkeypatch.setattr(timezone, "MAX_HIVES", 1)
    hives = {SOFTWARE: _machine(), "/b/System32/config/SOFTWARE": _machine(), ANN: _user(), BOB: _user(), CLASSES.format("ann"): _classes(), CLASSES.format("bob"): _classes()}
    _, result, _ = _run(tmp_path, monkeypatch, hives)
    for what in ("SOFTWARE", "NTUSER.DAT", "UsrClass.dat"):
        assert any(f"more {what}" in note for note in result.notes), result.notes


@pytest.mark.parametrize("name, short", [("Cursor (User)", "cursor"), ("Ollama version 0.23.2", "ollama"), ("LM Studio 0.4.32+3", "lm studio"), ("Kiro (x64) 1.6", "kiro"), ("Kiro 1.6 (User)", "kiro"),
                                         ("Claude v2", "claude"), ("Cursor Themes", "cursor themes"), ("Claude " + "1" * 400, "claude")])
def test_a_name_without_its_version(name, short):
    assert aiinstalled.plain(name) == short


def test_evidence_text_is_cut_and_escaped(tmp_path, monkeypatch):
    listed, *_ = _run(tmp_path, monkeypatch, {ANN: _user((CURSOR, {"DisplayName": "A\x1b[2J" + "n" * 900, "Publisher": "p" * 900, "InstallLocation": "C:\\" + "d" * 900}))})
    assert "\x1b" not in listed[0]["note"] and len(listed[0]["note"]) < 900


def test_the_table_is_well_formed():
    places = {app.name: app.vendor for app in aiplaces.APPS}
    for app in aiinstalled.LISTED:
        assert places.get(app.name, app.vendor) == app.vendor and (app.name in places or app.name in aiplaces.NOT_KNOWN), app.name
        assert all(name == name.strip() and aiinstalled.plain(name) == name.casefold() for name in app.names), app.name
    for table, kind in ((aiinstalled.BY_NAME, "names"), (aiinstalled.BY_KEY, "keys"), (aiinstalled.BY_PACKAGE, "packages")):
        assert len(table) == sum(len(getattr(app, kind)) for app in aiinstalled.LISTED)        # none is in the table twice


def _own(tmp_path, held: dict, **more):
    """own_versions over files with these contents: (the rows, the notes)."""
    index = _index(tmp_path, list(held), **more)
    rows, *_ = aiagents.find(index)
    notes = aiinstalled.own_versions(rows, index, lambda entry: iter([held[entry["path"]]] if isinstance(held[entry["path"]], bytes) else held[entry["path"]]))
    return {(r["path"], r["user"]): r["version"] for r in rows if r["kind"] == "program"}, notes


def _plist(value, name="CFBundleShortVersionString"):
    return plistlib.dumps({"CFBundleName": "x", name: value})


def test_the_version_that_an_app_gives_of_itself(tmp_path):
    npm = "/opt/lib/node_modules/@openai/codex"
    got, notes = _own(tmp_path, {
        "/Applications/Claude.app/Contents/Info.plist": _plist("1.2.3"), "/Users/ann/Applications/Cursor.app/Contents/Info.plist": plistlib.dumps({"CFBundleShortVersionString": " 3.1 "}, fmt=plistlib.FMT_BINARY),
        f"{npm}/package.json": b'{"name": "x", "version": "0.166.0"}', "/Users/ann/.local/bin/claude": b"never read"})
    assert got == {("/Applications/Claude.app", None): "1.2.3", ("/Users/ann/Applications/Cursor.app", "ann"): "3.1", (npm, None): "0.166.0", ("/Users/ann/.local/bin/claude", "ann"): None}
    assert notes == []


@pytest.mark.parametrize("held, why", [
    (b"\xff", "the version is not known"), (_plist(7), "it gives no CFBundleShortVersionString"), (_plist(" "), "it gives no"), (_plist("1", "other"), "it gives no"), (plistlib.dumps(["a"]), "it gives no"),
    ([b" " * (1 << 19)] * 3, "more than 1048576 bytes")])
def test_a_version_that_cannot_be_read_is_told_of(tmp_path, held, why):
    got, notes = _own(tmp_path, {"/Applications/Claude.app/Contents/Info.plist": held})
    assert list(got.values()) == [None] and len(notes) == 1 and why in notes[0] and notes[0].startswith("/Applications/Claude.app/Contents/Info.plist: "), notes


def test_json_that_is_nested_deep_ends_nothing(tmp_path):
    base = "/opt/node_modules/@openai/codex"
    got, notes = _own(tmp_path, {f"{base}/package.json": b"[" * 200_000, "/Applications/Claude.app/Contents/Info.plist": _plist("1")})
    assert got == {(base, None): None, ("/Applications/Claude.app", None): "1"} and len(notes) == 1


def test_a_deleted_version_file_is_not_read_and_a_missing_one_is_said(tmp_path):
    got, notes = _own(tmp_path, {"/Applications/Claude.app/Contents/a": b""}, deleted=["/Applications/Claude.app/Contents/Info.plist", "/Applications/Cursor.app/Contents/Info.plist"])
    assert got == {("/Applications/Claude.app", None): None, ("/Applications/Cursor.app", None): None}
    assert notes == ["/Applications/Claude.app/Contents/Info.plist: the version is not known: it is not there, or is a link"]


def test_what_is_read_for_one_app_takes_nothing_from_another(tmp_path, monkeypatch):
    monkeypatch.setattr(aiinstalled, "MAX_OWN_BYTES", 8000)
    held = {f"/p{n}/node_modules/@anthropic-ai/claude-code/package.json": b'{"version": "1"}' for n in range(4)}
    got, notes = _own(tmp_path, {**held, "/p/node_modules/@openai/codex/package.json": b'{"version": "2"}'})
    assert sorted(map(str, got.values())) == ["1", "1", "2", "None", "None"]
    assert notes == ["Claude Code: the version of 2 more is not read: 8000 bytes were read for this app"]


def test_a_file_that_is_too_large_is_not_opened(tmp_path):
    path = "/Applications/Claude.app/Contents/Info.plist"
    index = _index(tmp_path, {path: (aiinstalled.MAX_OWN + 1, 1, 1)})
    rows, *_ = aiagents.find(index)
    opened = []
    assert aiinstalled.own_versions(rows, index, opened.append) == [f"{path}: the version is not known: 1048577 bytes, more than 1048576"] and opened == []


def test_what_is_not_understood_counts_too(tmp_path, monkeypatch):
    monkeypatch.setattr(aiinstalled, "MAX_OWN_BYTES", 20_000)
    got, notes = _own(tmp_path, {f"/p{n}/node_modules/@openai/codex/package.json": b"?" * 20_000 for n in range(3)})
    assert set(got.values()) == {None} and len(notes) == 2 and notes[1] == "Codex: the version of 2 more is not read: 20000 bytes were read for this app"


def test_only_a_programs_folder_is_asked_for_its_version(tmp_path):
    got, notes = _own(tmp_path, {"/p/node_modules/x/.claude/settings.json": b"{}"})
    assert got == {} and notes == []


def test_a_long_version_is_cut(tmp_path):
    assert [len(v) for v in _own(tmp_path, {"/Applications/Claude.app/Contents/Info.plist": _plist("1" * 999)})[0].values()] == [200]


def test_the_analysis_gives_an_apps_own_version(tmp_path, monkeypatch):
    monkeypatch.setattr(files, "stream", lambda _volume, _disk, _entry: iter([_plist("4.5")]))
    rows = _run(tmp_path, monkeypatch, {}, ["/Applications/Claude.app/Contents/Info.plist"])[2]
    assert [(r["kind"], r["version"]) for r in rows] == [("program", "4.5")]


def test_microsoft_copilot_is_known_by_its_key(tmp_path, monkeypatch):
    """Windows shows it as "Copilot", a name too common to go by. Found by the Windows ARM64 session on a real Windows 11."""
    listed, _, _ = _run(tmp_path, monkeypatch, {SOFTWARE: _machine(
        ("Microsoft Copilot", {"DisplayName": "Copilot", "DisplayVersion": "1.2", "Publisher": "Microsoft Corporation"}), ("x", {"DisplayName": "Copilot"}), base=winsys.UNINSTALL[1])})
    assert [(r["application"], r["version"]) for r in listed] == [("Microsoft Copilot", "1.2")]
