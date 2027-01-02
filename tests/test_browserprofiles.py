"""`browser-profiles`: which browsers and profiles a volume has, and whose they are. All profiles are made up."""

from __future__ import annotations

import json
import types
import zipfile

import pytest
from test_aiagents import _index
from test_browsers import _session
from test_gui import env, server, vol_url  # noqa: F401

from cdexp import browserprofiles, ops

LOCAL = "/Users/ann/AppData/Local"
CHROME = f"{LOCAL}/Google/Chrome/User Data"
EDGE = f"{LOCAL}/Microsoft/Edge/User Data"
FOX = "/home/bob/.mozilla/firefox"
NS = 10**9


def _find(tmp_path, contents, deleted=()):
    data = {path: one if isinstance(one, bytes) else (one if isinstance(one, str) else json.dumps(one)).encode() for path, one in contents.items()}
    index = _index(tmp_path, {path: (len(one), 5 * NS, 7 * NS) for path, one in data.items()}, deleted=deleted)
    return browserprofiles.find(index, lambda entry: iter([data[entry["path"]][:9], data[entry["path"]][9:]]))


def _rows(tmp_path, contents, *columns, **more):
    return [tuple(row[c] for c in columns) for row in _find(tmp_path, contents, **more)[0]]


def _list(**profiles):
    return {"os_crypt": {"encrypted_key": "THE-KEY"}, "profile": {"info_cache": profiles}}


def test_a_profile_of_chrome_with_what_the_browser_wrote_of_it(tmp_path):
    found, summary, notes = _find(tmp_path, {
        f"{CHROME}/Local State": _list(Default={"name": "Work", "user_name": "ann@example.com", "active_time": 1700000000.5}), f"{CHROME}/Last Version": "130.0.1.2",
        f"{CHROME}/Default/History": "x", f"{CHROME}/Default/Login Data": "x", f"{CHROME}/Default/Network/Cookies": "x", f"{CHROME}/Default/Sessions/Tabs_1": "x",
        f"{CHROME}/Default/Preferences": {"profile": {"creation_time": "13300000000000000", "created_by_version": "110.0.0.1", "name": "old name"},
                                          "account_info": [{"email": "ann@example.com"}, {"email": "other@example.com"}, 7]}})
    assert found == [{
        "browser": "Chrome", "user": "ann", "profile": "Default", "profile_name": "Work", "signed_in": "ann@example.com, other@example.com", "version": "130.0.1.2", "made_with": "110.0.0.1",
        "state": "there", "driven_by": None, "created": (13300000000 - 11644473600) * NS, "last_used": 1700000000 * NS + NS // 2, "last_written": 7 * NS,
        "holds": ["history", "tabs", "cookies", "sign-ins", "settings"], "older_copies": [], "path": f"{CHROME}/Default", "note": None}]
    assert summary == {"browsers": {"Chrome": 1}, "users": ["ann"], "states": {"there": 1}, "driven": {}, "files_not_read": 0, "profiles_not_whole": 0} and not notes


def test_profiles_that_are_gone_are_rows(tmp_path):
    """One that the list names and that has no folder, one whose files are deleted, and one of which only Edge's older copy is left."""
    rows = _find(tmp_path, {
        f"{CHROME}/Local State": {**_list(**{"Profile 2": {"name": "Gone", "is_ephemeral": True}}), "profiles": {"profile_basenames_deleted": ["Profile 2", 5]}},
        f"{EDGE}/Snapshots/129.0.1.1/Profile 4/History": "x", f"{EDGE}/Snapshots/130.0.1.1/Profile 4/History": "x", f"{EDGE}/Snapshots/130.0.1.1/Profile 4/Preferences": "{}"},
        deleted=[f"{CHROME}/Profile 3/History"])[0]
    assert [(r["profile"], r["state"], r["profile_name"], r["older_copies"], r["note"]) for r in rows] == [
        ("Profile 2", "listed, not there", "Gone", [], "it is removed when the browser is closed (is_ephemeral); its deletion had begun (profile_basenames_deleted)"),
        ("Profile 3", "deleted", None, [], None), ("Profile 4", "only an older copy", None, ["129.0.1.1", "130.0.1.1"], None)]


def test_a_history_that_was_deleted_from_a_profile_is_said(tmp_path):
    (row,) = _find(tmp_path, {f"{CHROME}/Default/Preferences": "{}"}, deleted=[f"{CHROME}/Default/History"])[0]
    assert (row["state"], row["holds"], row["note"]) == ("there", ["settings"], "deleted, and still named in the file system: History")


@pytest.mark.parametrize(("path", "browser", "program"), [
    ("/Users/ann/Library/Caches/ms-playwright-mcp/mcp-chrome-1/Default", "Chromium-based (Playwright MCP)", "Playwright MCP"),
    ("/tmp/puppeteer_dev_chrome_profile-AbC/Default", "Chromium-based (Puppeteer)", "Puppeteer"), (f"{CHROME}/Default", "Chrome", None)])
def test_the_program_that_drives_a_profile_is_named(tmp_path, path, browser, program):
    assert _rows(tmp_path, {f"{path}/History": "x"}, "browser", "driven_by") == [(browser, program)]


@pytest.mark.parametrize(("path", "note"), [(f"{CHROME}/Guest Profile/History", "the browser's own, for guests"), (f"{CHROME}/System Profile/Preferences", "the browser's own, for its window that chooses a profile"),
                                            (f"{FOX}/Background Tasks Profiles/a.b/places.sqlite", "made by Firefox itself for its tasks")])
def test_profiles_that_no_person_made_say_so(tmp_path, path, note):
    assert _rows(tmp_path, {path: "{}"}, "note") == [(note,)]


def test_what_can_be_a_copy_of_a_persons_profile_says_so(tmp_path):
    (row,) = _find(tmp_path, {"/tmp/browser-use-chrome-1/Default/History": "x"})[0]
    assert row["driven_by"] == "browser-use" and row["note"] == "it can have begun as a copy of a person's profile"


def test_a_file_of_another_browser_does_not_hide_a_profile(tmp_path):
    rows = _rows(tmp_path, {f"{CHROME}/Local State": _list(Default={"name": "Work"}), f"{CHROME}/Default/History": "x", f"{CHROME}/Default/places.sqlite": "x",
                            f"{CHROME}/Snapshots/130.0.1.1/Default/History": "x"}, "browser", "profile_name", "holds", "older_copies")
    assert rows == [("Chrome", "Work", ["history"], ["130.0.1.1"]), ("Firefox", None, ["history and bookmarks"], [])]


def test_apps_that_are_chromium_inside_are_no_browsers(tmp_path):
    chat = "/Users/ann/AppData/Roaming/Chat"
    assert _find(tmp_path, {f"{chat}/Local State": {"os_crypt": {}}, f"{chat}/Preferences": "{}", f"{chat}/Web Data": "x", f"{chat}/Network/Cookies": "x", "/srv/History": "x"})[0] == []
    other = tmp_path / "other"
    other.mkdir()
    assert _rows(other, {f"/opt/x/prof/{name}": "x" for name in ("History", "Favicons", "Web Data")}, "browser", "path") == [("Chromium-based (x)", "/opt/x/prof")]


def test_opera_keeps_its_first_profile_beside_the_list(tmp_path):
    opera = "/Users/ann/AppData/Roaming/Opera Software/Opera Stable"
    assert _rows(tmp_path, {f"{opera}/Local State": _list(Default={"name": "One"}), f"{opera}/History": "x"}, "browser", "path", "profile_name", "state") == [("Opera", opera, "One", "there")]


def test_a_history_beside_the_list_does_not_take_the_name_of_a_profile(tmp_path):
    rows = _rows(tmp_path, {f"{CHROME}/Local State": _list(Default={"name": "Work"}), f"{CHROME}/Default/History": "x", f"{CHROME}/History": "x"}, "profile", "profile_name")
    assert rows == [("User Data", None), ("Default", "Work")]


def test_firefox_by_its_files_and_by_its_list(tmp_path):
    ini = "[Install1]\nDefault=Profiles/a.one\n[Profile0]\nName=one\nIsRelative=1\nPath=a.one\n; Path=no\n[Profile1]\nName=new\nPath=b.two\n[Profile2]\nName=lost\nPath=c.three\n"
    rows = _rows(tmp_path, {f"{FOX}/profiles.ini": ini, f"{FOX}/a.one/places.sqlite": "x", f"{FOX}/a.one/logins.db": "x", f"{FOX}/a.one/signedInUser.json": "x",
                            f"{FOX}/a.one/compatibility.ini": "[Compatibility]\nLastVersion=146.0_2026/2026\n", f"{FOX}/a.one/times.json": {"created": 1700000000123, "firstUse": 5},
                            f"{FOX}/b.two/times.json": "{}"}, "browser", "user", "profile", "profile_name", "version", "created", "state", "holds", "note")
    assert rows == [("Firefox", "bob", "a.one", "one", "146.0", 1700000000123 * 10**6, "there", ["history and bookmarks", "sign-ins", "Mozilla account"], None),
                    ("Firefox", "bob", "b.two", "new", None, None, "there", [], "none of the files that a start of Firefox makes is there"),
                    ("Firefox", "bob", "c.three", "lost", None, None, "listed, not there", [], None)]


def test_a_profile_of_firefox_in_another_place(tmp_path):
    folder = "/Users/ann/AppData/Roaming/Mozilla/Firefox"
    found, _, notes = _find(tmp_path, {f"{folder}/profiles.ini": "[Profile0]\nName=x\nIsRelative=0\nPath=C:\\Work\\fox\n[Profile1]\nIsRelative=0\nPath=\\\\server\\share\n[Profile2]\nPath=../../up\n",
                                       "/work/fox/places.sqlite": "x"})
    assert [(r["path"], r["profile_name"], r["state"]) for r in found] == [("/work/fox", "x", "there")]
    assert len(notes) == 1 and "profiles.ini: 2 of its profiles passed over, the first of them '//server/share'" in notes[0]


def test_safari_and_internet_explorer(tmp_path):
    old = "/Documents and Settings/carol/Local Settings/History/History.IE5"
    assert _rows(tmp_path, {"/Users/carol/Library/Safari/History.db": "x", "/Users/carol/Library/Safari/Bookmarks.plist": "x", f"{old}/index.dat": "x", f"{old}/MSHist01/index.dat": "x",
                            "/Windows/System32/config/systemprofile/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat": "x", "/srv/History.db": "x", "/srv/index.dat": "x"},
                 "browser", "user", "profile", "holds") == [
        ("Internet Explorer", "carol", "History.IE5", ["history"]), ("Safari", "carol", "Safari", ["history", "bookmarks"]), ("Internet Explorer", "systemprofile", "WebCache", ["history"])]


@pytest.mark.parametrize("bad", [b"[" * 90_000, b"no JSON", b"[1]", b'{"profile": 7, "account_info": {"email": 1}}', b'{"profile": {"info_cache": [1], "creation_time": true, "name": 5}}',
                                 b'{"profile": {"info_cache": {"Default": 5}, "creation_time": "99999999999999999999999"}}', b'{"profile": {"info_cache": {"Default": {"active_time": NaN, "name": "\\ud800"}}}}',
                                 b'{"profile": {"info_cache": {"Default": {"active_time": 1e300, "user_name": [1]}}}}'])
def test_a_damaged_or_crafted_file_costs_only_itself(tmp_path, bad):
    found, summary, notes = _find(tmp_path, {f"{CHROME}/Local State": bad, f"{CHROME}/Default/Preferences": bad, f"{CHROME}/Default/History": "x", f"{FOX}/a/places.sqlite": "x",
                                             f"{FOX}/a/times.json": bad, f"{FOX}/a/compatibility.ini": bad, f"{FOX}/profiles.ini": bad})
    assert [r["browser"] for r in found] == ["Chrome", "Firefox"] and [r["created"] for r in found] == [None, None] and [r["last_used"] for r in found] == [None, None]
    assert summary["files_not_read"] == (3 if bad[:1] in b"[n" else 0) == sum(": not read: " in note for note in notes)
    json.dumps(found, ensure_ascii=False).encode()          # half a surrogate pair cannot be written


def test_profiles_that_were_not_read_whole_are_counted(tmp_path):
    """Two files of one profile count once; a list that cannot be read is of no profile alone."""
    summary = _find(tmp_path, {f"{CHROME}/Local State": "bad", f"{CHROME}/Default/History": "x", f"{FOX}/a/places.sqlite": "x", f"{FOX}/a/times.json": "bad",
                               f"{FOX}/a/compatibility.ini": b"x" * (browserprofiles.MAX_INI + 1), f"{FOX}/b/places.sqlite": "x"})[1]
    assert (summary["files_not_read"], summary["profiles_not_whole"]) == (3, 1)


def test_names_in_a_list_that_are_no_folder_are_passed_over(tmp_path):
    found, _, notes = _find(tmp_path, {f"{CHROME}/Local State": _list(**{"../../x": {}, "a\\b": {}, "..": {}, "Profile 1": {}})})
    assert [r["path"] for r in found] == [f"{CHROME}/Profile 1"] and len(notes) == 1 and "Local State: 3 of its profiles passed over, the first of them '../../x'" in notes[0]


@pytest.mark.parametrize(("letters", "found"), [(255, 1), (256, 0)])
def test_a_name_longer_than_any_folders_is_passed_over(tmp_path, letters, found):
    """From the security review of the commit: a list can name a thousand profiles with megabytes of letters each."""
    rows, _, notes = _find(tmp_path, {f"{CHROME}/Local State": _list(**{"n" * letters: {}})})
    assert len(rows) == found and len(notes) == 1 - found and all(len(note) < 600 for note in notes)


@pytest.mark.parametrize(("letters", "found"), [(4096, 1), (4097, 0)])
def test_a_place_that_is_too_long_is_passed_over(tmp_path, letters, found):
    rows, _, notes = _find(tmp_path, {f"{FOX}/profiles.ini": "[Profile0]\nPath=" + "n" * (letters - len(FOX) - 1)})
    assert len(rows) == found and len(notes) == 1 - found


def test_the_limits_are_said(tmp_path, monkeypatch):
    monkeypatch.setattr(browserprofiles, "MAX_LISTED", 2)
    monkeypatch.setattr(browserprofiles, "MAX_PROFILES", 3)
    ini = "".join(f"[Profile{n}]\nPath=p{n}\n" for n in range(4))
    found, _, notes = _find(tmp_path, {f"{CHROME}/Local State": _list(a={}, b={}, c={}), f"{FOX}/profiles.ini": ini})
    assert len(found) == 3 and sorted(note.partition(": ")[2][:20] for note in notes) == ["1 of its profiles no", "more than 3", "not all of its profi"]


def test_at_the_limit_profiles_that_are_there_come_first(tmp_path, monkeypatch):
    monkeypatch.setattr(browserprofiles, "MAX_PROFILES", 1)
    assert _rows(tmp_path, {f"{FOX}/z/places.sqlite": "x"}, "profile", deleted=[f"{FOX}/a/places.sqlite"]) == [("z",)]


@pytest.mark.parametrize(("name", "words"), [("MAX_FILE", "more than 20 bytes"), ("MAX_ALL", "more than 20 bytes in all such files")])
def test_a_file_that_is_too_large_is_said(tmp_path, monkeypatch, name, words):
    monkeypatch.setattr(browserprofiles, name, 20)
    found, summary, notes = _find(tmp_path, {f"{CHROME}/Default/History": "x", f"{CHROME}/Default/Preferences": {"profile": {"name": "y" * 30}}})
    assert len(found) == 1 and summary["files_not_read"] == 1 and [note.partition(": not read: ")[2] for note in notes] == [words]


def test_a_made_up_ini_file_cannot_take_much_memory_or_give_many_notes(tmp_path):
    """From the security review of the commit: 16 MB of `[]` gave five million tables, and each name that was refused a note."""
    assert next(browserprofiles.sections(b"[a]\nx=1\n" + b"[]\n" * 1000)) == ("a", {"x": "1"})
    found, summary, notes = _find(tmp_path, {f"{FOX}/a/places.sqlite": "x", f"{FOX}/a/compatibility.ini": "[]\n" * 90_000, f"{FOX}/profiles.ini": "[]\n" * 90_000})
    assert len(found) == 1 and [note.partition(": not read: ")[2] for note in notes] == ["more than 262144 bytes"] * 2


def test_notes_lists_and_older_copies_have_limits(tmp_path, monkeypatch):
    for name, value in (("MAX_NOTES", 2), ("MAX_LISTS", 3), ("MAX_COPIES", 2)):
        monkeypatch.setattr(browserprofiles, name, value)
    found, summary, notes = _find(tmp_path, {**{f"/p{n}/profiles.ini": "[Profile0]\nPath=a\n" for n in range(5)}, **{f"/p{n}/a/places.sqlite": "x" for n in range(4)},
                                             **{f"/p{n}/a/times.json": "bad" for n in range(4)}, **{f"{EDGE}/Snapshots/{n}.0/Default/History": "x" for n in range(1, 5)}})
    assert summary["files_not_read"] == 4 and [note.partition(": ")[2][:8] or note for note in notes] == ["not read", "not read", "2 more files not read", "more tha"]
    assert any(note.startswith("2 of the lists of profiles not read") for note in notes)
    edge = next(row for row in found if row["browser"] == "Edge")
    assert edge["older_copies"] == ["1.0", "2.0"] and edge["note"] == "4 older copies, of which 2 are named"


def test_json_that_can_have_very_many_values_is_not_parsed(tmp_path, monkeypatch):
    monkeypatch.setattr("cdexp.bounded.MAX_JSON", 1)
    assert "can have more than 1 values" in _find(tmp_path, {f"{CHROME}/Default/History": "x", f"{CHROME}/Default/Preferences": {"a": 1, "b": 2}})[2][0]


def _run(session):
    return ops.run_browser_profiles(session, types.SimpleNamespace(), lambda *_: None)


def test_the_key_and_what_is_secret_are_never_read_or_shown(tmp_path, monkeypatch):
    held = {f"{CHROME}/Local State": json.dumps(_list(Default={"name": "Work\x1b[2J"})).encode(), f"{CHROME}/Default/Preferences": b"{}",
            "/tmp/puppeteer_dev_chrome_profile-1/Default/History": b"SECRET-HISTORY",
            **{f"{CHROME}/Default/{name}": b"SECRET-" + name.encode() for name in ("History", "Login Data", "Web Data", "Network/Cookies", "Cookies")},
            **{f"{FOX}/a/{name}": b"SECRET-" + name.encode() for name in ("places.sqlite", "logins.json", "cookies.sqlite", "signedInUser.json", "formhistory.sqlite")}}
    opened = []

    class Contents(dict):
        def __getitem__(self, path):
            opened.append(path)
            return super().__getitem__(path)
    session = _session(tmp_path, monkeypatch, Contents(held))
    opened.clear()
    result = _run(session)
    rows = list(result.rows)
    said = json.dumps([rows, result.summary, list(result.notes)])
    assert "SECRET" not in said and "THE-KEY" not in said and "\\u001b" not in said and "Work" in said and len(rows) == 3
    assert {path.rpartition("/")[2] for path in opened} <= {"Local State", "Preferences", "Last Version", "times.json", "compatibility.ini"}
    chrome = next(row for row in rows if row["browser"] == "Chrome")
    assert chrome["holds"] == "history; cookies; sign-ins; form entries; settings" and list(chrome) and set(chrome) == {name for name, _ in result.columns}
    assert any("`driven_by` goes by the names" in note for note in result.notes)


def test_a_volume_with_none_says_what_was_looked_for(tmp_path, monkeypatch):
    result = _run(_session(tmp_path, monkeypatch, {"/etc/hosts": b"x"}))
    assert list(result.rows) == [] and any("profiles of a browser" in note and "`limits` names the browsers" in note for note in result.notes), result.notes


def test_through_the_gui(server, tmp_path):  # noqa: F811
    with zipfile.ZipFile(tmp_path / "set.zip", "w") as held:
        held.writestr(f"{CHROME[1:]}/Default/History", "x")
        held.writestr(f"{CHROME[1:]}/Default/Preferences", "{}")
    assert "browser-profiles" in server.json("GET", "/api/info")["features"]
    server.json("POST", "/api/disks", {"name": "t", "url": str(tmp_path / "set.zip")}, expect=201)
    label = server.json("GET", "/api/disks/t")["volumes"][0]["label"]
    for action in ("index", "analysis/browser-profiles"):
        job = server.json("POST", vol_url("t", label, action), {}, expect=202)["job"]["id"]
        assert server.wait_job(job)["status"] == "done"
    assert server.json("GET", f"/api/jobs/{job}/result")["summary"]["browsers"] == {"Chrome": 1}
