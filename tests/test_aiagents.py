"""AI agents and AI apps by the places of their files (cdexp/aiagents.py, aiplaces.py; `cdexp ai-agents`). All names are made up."""

import re
import types

import pytest

from cdexp import aiagents, aiplaces, files, ops
from cdexp.aiplaces import App, Place
from cdexp.index import Index

WHEN = 1_790_000_000 * 10**9


def _index(tmp_path, paths, deleted=(), links=None):
    """An index of files: a path, or {path: (size, btime, mtime)}."""
    rows, folders, links = [("/", None, "", "dir", 0, 1, 0)], {}, links or {}
    named = dict.fromkeys(paths, (10, WHEN, WHEN)) if not isinstance(paths, dict) else paths
    for path in [*deleted, *named, *links]:
        parts = path.strip("/").split("/")
        for n in range(1, len(parts)):
            folders["/" + "/".join(parts[:n])] = path in deleted
    for path, gone in folders.items():
        rows.append((path, path.rpartition("/")[0] or "/", path.rpartition("/")[2], "dir", 0, len(rows) + 1, int(gone)))
    for path, (size, born, written) in named.items():
        rows.append((path, path.rpartition("/")[0] or "/", path.rpartition("/")[2], "file", size, len(rows) + 1, 0, born, written))
    for path in deleted:
        rows.append((path, path.rpartition("/")[0] or "/", path.rpartition("/")[2], "file", 10, len(rows) + 1, 1, WHEN, WHEN))
    for path, target in links.items():
        rows.append((path, path.rpartition("/")[0] or "/", path.rpartition("/")[2], "symlink", 0, len(rows) + 1, 0, WHEN, WHEN, None, None, None, None, target))
    index = Index(tmp_path / "i")
    index._reset()
    index._insert(rows)
    index._finish({})
    return index


def _find(tmp_path, paths, apps=aiplaces.APPS, **more):
    rows, summary, notes = aiagents.find(_index(tmp_path, paths, **more), apps)
    return [(r["application"], r["kind"], r["user"], r["path"]) for r in rows], rows, summary, notes


def _example(place: Place) -> str:
    """A file at a place of the table."""
    path = {"~": "/Users/ann", "E": "/Users/ann/AppData/Roaming/Code/User/globalStorage", "A": "/srv/work"}.get(place.path[0], "")
    path += "/" + place.path.removeprefix("~/").removeprefix("EDITORS/").removeprefix("ANYWHERE/").lstrip("/").replace("*", "1.2.3")
    return path + "a.txt" if path.endswith("/") else path


@pytest.mark.parametrize("app", aiplaces.APPS, ids=lambda app: app.name)
def test_every_place_of_the_table_is_found(tmp_path, app):
    for n, place in enumerate(app.places):
        (tmp_path / str(n)).mkdir()
        got, rows, *_ = _find(tmp_path / str(n), [_example(place)], [App(app.name, app.vendor, (place,))])
        assert [(one[0], one[1]) for one in got] == [(app.name, place.kind)], place
        assert rows[0]["files"] == 1 and rows[0]["state"] == "there" and rows[0]["note"] is None, place
        assert got[0][2] == ("ann" if place.path[0] in "~E" else None), place


def test_the_table_is_well_formed():
    kinds = set(aiplaces.__doc__.split("Kinds:")[1].split()) & {p.kind for app in aiplaces.APPS for p in app.places}
    assert kinds == {p.kind for app in aiplaces.APPS for p in app.places}
    for app in aiplaces.APPS:
        for place in app.places:
            assert set(place.seen) <= set(place.systems) <= set("wml") and place.systems, place
            assert place.path.startswith(("~/", "/", "EDITORS/", "ANYWHERE/")) and "//" not in place.path, place
            assert not re.match(r"(?:~|EDITORS|ANYWHERE)?/\*", place.path), place         # a search by name needs its beginning
        assert len(set(app.places)) == len(app.places), app.name


def test_each_account_has_its_own_rows_and_a_project_is_told_apart(tmp_path):
    got, rows, summary, _ = _find(tmp_path, [
        "/Users/ann/.claude/projects/-x/1.jsonl", "/Users/ann/.claude/projects/-y/2.jsonl", "/Users/ann/src/app/.claude/settings.json", "/home/bob/.claude/history.jsonl",
        "/root/.claude/history.jsonl", "/Windows.old/Users/old/.CLAUDE/settings.json", "/copy/NTUSER.DAT", "/copy/.claude/CLAUDE.md", "/Users/Public/.claude/a",
        "/Windows/System32/config/systemprofile/.claude/a", "/Windows/ServiceProfiles/LocalService/.claude/a"])
    notes = {(r["user"], r["path"]): r["note"] for r in rows if r["kind"] == "data"}
    assert notes == {("ann", "/Users/ann/.claude"): None, ("ann", "/Users/ann/src/app/.claude"): aiagents.NOT_AN_ACCOUNTS, ("bob", "/home/bob/.claude"): None,
                     ("root", "/root/.claude"): None, ("old", "/Windows.old/Users/old/.CLAUDE"): None, (None, "/copy/.claude"): None,
                     (None, "/Users/Public/.claude"): aiagents.NOT_AN_ACCOUNTS, ("systemprofile", "/Windows/System32/config/systemprofile/.claude"): None,
                     ("LocalService", "/Windows/ServiceProfiles/LocalService/.claude"): None}
    assert [r["files"] for r in rows if r["kind"] == "sessions"] == [2]            # one row for all of them
    assert ("Claude Code", "settings", "ann", "/Users/ann/src/app/.claude/settings*.json") in got
    assert summary["applications"] == summary["without_a_program"] == ["Claude Code"] and summary["users"] == ["LocalService", "ann", "bob", "old", "root", "systemprofile"]


@pytest.mark.parametrize("path, account", [
    ("/Users/ann", "ann"), ("/Users/ann/a/b", "ann"), ("/Users", None), ("", None), ("/root", "root"), ("/var/root/x", "root"), ("/a/b/root", None), ("/mnt/var/root", "root"), ("/Users/ann/root", "ann"),
    ("/Users/ann/old/Users/bob/x", "bob"), ("/Users/Shared/x", None), ("/config/systemprofile", "systemprofile"), ("/systemprofile", None), ("/Documents and Settings/al", "al")])
def test_the_account_of_a_folder(path, account):
    assert aiagents.account_of(path) == account


def test_a_volume_of_one_accounts_folder(tmp_path):
    got, rows, *_ = _find(tmp_path, ["/.codex/config.toml"])
    assert [(r["kind"], r["note"]) for r in rows] == [("data", None), ("settings", None)]


def test_the_versions_of_a_program(tmp_path):
    rows = _find(tmp_path, ["/Program Files/WindowsApps/Claude_1.2.3.0_x64__abc/Claude.exe", "/Users/ann/.local/share/claude/versions/2.1.9",
                            "/Users/ann/.local/share/claude/versions/2.1.10", "/Users/ann/AppData/Local/Packages/Claude_abc/LocalCache/Roaming/Claude/a"],
                 links={"/Users/ann/.local/bin/claude": "/Users/ann/.local/share/claude/versions/2.1.10"})[1]
    assert [(r["application"], r["path"].rpartition("/")[2], r["version"], r["note"]) for r in rows] == [
        ("Claude Code", "claude", "2.1.10", "a link to /Users/ann/.local/share/claude/versions/2.1.10"), ("Claude Code", "2.1.10", "2.1.10", None), ("Claude Code", "2.1.9", "2.1.9", None),
        ("Claude Desktop", "Claude_1.2.3.0_x64__abc", "1.2.3.0", None), ("Claude Desktop", "Claude", None, None)]


def test_sizes_times_and_deleted_files(tmp_path):
    rows = _find(tmp_path, {"/Users/ann/.claude/projects/-x/1.jsonl": (5, WHEN - 9, WHEN), "/Users/ann/.claude/projects/-x/2.jsonl": (7, None, WHEN + 3),
                            "/Users/ann/.claude/projects/-x/3.txt": (100, WHEN - 99, WHEN + 99)},
                 deleted=["/Users/ann/.claude/projects/-x/0.jsonl", "/Users/bob/.claude/projects/-z/1.jsonl"])[1]
    got = {(r["user"], r["kind"]): (r["state"], r["files"], r["deleted_files"], r["size"], r["first_written"], r["last_written"]) for r in rows}
    assert got == {("ann", "data"): ("there", 3, 1, 112, WHEN - 99, WHEN + 99), ("ann", "sessions"): ("there", 2, 1, 12, WHEN - 9, WHEN + 3),
                   ("bob", "data"): ("deleted", 0, 1, 0, WHEN, WHEN), ("bob", "sessions"): ("deleted", 0, 1, 0, WHEN, WHEN)}


def test_the_times_are_of_the_files_there(tmp_path):
    """Found by the engineering review: a deleted file's times widened those of the files there. Only where no file is left are they its own."""
    base = "/Users/ann/.claude/projects"
    index = _index(tmp_path, {f"{base}/-x/1.jsonl": (5, WHEN, WHEN + 1)})
    index._insert([(f"{base}/-x/0.jsonl", f"{base}/-x", "0.jsonl", "file", 9, 77, 1), (f"{base}/-y", base, "-y", "dir", 0, 78, 0),
                   (f"{base}/-y/2.jsonl", f"{base}/-y", "2.jsonl", "file", 9, 79, 1)])
    index.db.execute("UPDATE entries SET btime = ?, mtime = ? WHERE deleted = 1", (WHEN - 50, WHEN + 50))
    rows, *_ = aiagents.find(index)
    assert {(r["kind"], r["files"], r["deleted_files"], r["size"], r["first_written"], r["last_written"]) for r in rows} == {
        ("data", 1, 2, 5, WHEN, WHEN + 1), ("sessions", 1, 2, 5, WHEN, WHEN + 1)}
    index.db.execute("DELETE FROM entries WHERE name = '1.jsonl'")
    rows, *_ = aiagents.find(index)
    assert {(r["kind"], r["state"], r["first_written"], r["last_written"]) for r in rows} == {
        ("data", "there", WHEN - 50, WHEN + 50), ("sessions", "deleted", WHEN - 50, WHEN + 50)}


def test_a_pattern_whose_beginning_ends_in_z_and_an_editor_of_no_account(tmp_path):
    index = _index(tmp_path, ["/Users/ann/.fooZ1/a", "/Users/bob/.fooz2/a", "/srv/globalStorage/rooveterinaryinc.roo-cline/a"])
    rows, *_ = aiagents.find(index, [aiplaces.App("T", "V", (aiplaces.Place("data", "~/.fooZ*/"),))])
    assert [r["path"] for r in rows] == ["/Users/ann/.fooZ1", "/Users/bob/.fooz2"]
    rows, *_ = aiagents.find(index)
    assert {(r["user"], r["note"]) for r in rows} == {(None, aiagents.NOT_AN_ACCOUNTS)}


def test_a_file_in_a_folders_place_and_names_that_are_like(tmp_path):
    assert _find(tmp_path, ["/Users/ann/.claude", "/Users/ann/.claudex/a", "/Users/ann/x_claude/a", "/Users/ann/.codex/auth.json/a", "/Users/ann/claude-code/a", "/etc/x/codex"])[0] == [
        ("Codex", "data", "ann", "/Users/ann/.codex")]


def test_a_folder_that_was_deleted_and_made_again_is_listed_once(tmp_path):
    index = _index(tmp_path, ["/Users/ann/.claude/a"])
    index._insert([("/Users/ann/.claude", "/Users/ann", ".claude", "dir", 0, 99, 1)])
    rows, *_ = aiagents.find(index)
    assert [(r["state"], r["files"]) for r in rows] == [("there", 1)]
    store = "/Users/ann/AppData/Local/Packages"
    for n, folder in enumerate(("/Claude_a", "/Claude_a/LocalCache/Roaming/Claude")):            # on the way, and at the end
        (tmp_path / str(n)).mkdir()
        index = _index(tmp_path / str(n), [f"{store}/Claude_a/LocalCache/Roaming/Claude/a"])
        index._insert([(store + folder, (store + folder).rpartition("/")[0], folder.rpartition("/")[2], "dir", 0, 99, 1)])
        assert [(r["state"], r["files"]) for r in aiagents.find(index)[0]] == [("there", 1)]


def test_what_is_beside_a_folder_is_not_counted_as_in_it(tmp_path):
    rows = _find(tmp_path, {"/Users/ann/.claude/a": (1, None, WHEN), "/Users/ann/.claude-b/a": (1, WHEN, WHEN), "/Users/ann/.claude.x": (1, WHEN, WHEN), "/Users/ann/.claudex/a": (1, WHEN, WHEN)})[1]
    assert [(r["path"], r["files"], r["first_written"]) for r in rows] == [("/Users/ann/.claude", 1, WHEN)]       # with no time of creation, the time it was written


def test_names_are_compared_with_what_the_table_has(tmp_path):
    """`_` is any character to LIKE, and an extension's name is its own in the editors' folder alone."""
    assert _find(tmp_path, ["/Users/ann/.codex/threadXhistory_1.sqlite", "/Users/ann/x/saoudrizwan.claude-dev/tasks/1/api_conversation_history.json"])[0] == [
        ("Codex", "data", "ann", "/Users/ann/.codex")]


def test_a_link_in_place_of_a_folder_and_a_number_in_a_folders_name(tmp_path):
    rows = _find(tmp_path, ["/Users/ann/.openclaw-1.2.3/a"], links={"/Users/ann/.claude": "/Volumes/x/claude"})[1]
    assert [(r["path"], r["note"], r["version"]) for r in rows] == [
        ("/Users/ann/.claude", "a link to /Volumes/x/claude", None), ("/Users/ann/.openclaw-1.2.3", None, None)]


def test_limits_are_said_and_one_app_takes_nothing_from_another(tmp_path, monkeypatch):
    paths = [f"/Users/u{i}/.claude/projects/-{k}/{j}.jsonl" for i in range(4) for k in range(3) for j in range(3)] + ["/Users/ann/.codex/a"] + [
        f"/Users/ann/.local/share/claude/versions/2.1.{i}" for i in range(4)]
    for n, (name, most, said) in enumerate((("MAX_PLACES", 3, "~/.claude/ is in 3 places and 1 more"), ("MAX_MATCHES", 2, "not all counted: 2 folders and 1 more"),
                                            ("MAX_ENTRIES", 20, "not all counted: more than 20 entries of this app"))):
        (tmp_path / str(n)).mkdir()
        with monkeypatch.context() as patch:
            patch.setattr(aiagents, name, most)
            got, rows, _, notes = _find(tmp_path / str(n), paths)
        assert any(said in note for note in notes) and all(note.startswith("Claude Code: ") for note in notes), list(notes)
        assert ("Codex", "data", "ann", "/Users/ann/.codex") in got and rows[-1]["files"] == 1
        if name == "MAX_ENTRIES":
            assert [r["files"] for r in rows if r["kind"] == "data"][:2] == [9, 5]          # of 13 entries, and then of the 7 left and the one that shows there are more
        if name == "MAX_MATCHES":
            assert any("versions: 2 of ~/.local/share/claude/versions/* are listed and 2 more" in note for note in notes)


def _run(tmp_path, monkeypatch, paths, **more):
    def never(*_args, **_more):
        raise AssertionError("a file was opened")
    monkeypatch.setattr(files, "stream", never)
    session = types.SimpleNamespace(index=_index(tmp_path, paths, **more), case_insensitive=True, disk=None, volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    result = ops.run_ai_agents(session, types.SimpleNamespace(), lambda _text: None)
    return list(result.rows), result


def test_the_analysis_opens_no_file_and_says_what_it_does_not_know(tmp_path, monkeypatch):
    rows, result = _run(tmp_path, monkeypatch, ["/Users/ann/.claude/.credentials.json", "/Program Files/cursor/a"])
    assert [(r["application"], r["kind"], r["first_written"][:10]) for r in rows] == [
        ("Claude Code", "data", "2026-09-21"), ("Claude Code", "keys", "2026-09-21"), ("Cursor", "program", "2026-09-21")]
    assert result.summary["with_a_program"] == ["Cursor"] and any("no program was found of: Claude Code." in note for note in result.notes)
    assert any("no file of an app was opened but the one that gives its version" in note for note in result.notes)


def test_a_limit_of_one_folder_is_said_once(tmp_path, monkeypatch):
    monkeypatch.setattr(aiagents, "MAX_ENTRIES", 1)
    notes = aiagents.find(_index(tmp_path, [f"/Users/ann/.claude/projects/-{x}/{n}.jsonl" for x in "ab" for n in range(3)]), [
        App("T", "V", (Place("data", "~/.claude/"), Place("sessions", "~/.claude/projects/-a/*.jsonl"), Place("logs", "~/.claude/projects/-a/*.js*")))])[2]
    assert notes == ["T: /Users/ann/.claude: not all counted: more than 1 entries of this app", "T: /Users/ann/.claude/projects/-a: not all counted: more than 1 entries of this app"]


def test_what_was_not_listed_is_a_note_of_the_result(tmp_path, monkeypatch):
    monkeypatch.setattr(aiagents, "MAX_PLACES", 1)
    _rows, result = _run(tmp_path, monkeypatch, ["/Users/ann/.claude/a", "/Users/bob/.claude/a"])
    assert "Claude Code: not all listed: ~/.claude/ is in 1 places and 1 more" in result.notes


def test_a_volume_with_none_says_what_was_looked_for(tmp_path, monkeypatch):
    rows, result = _run(tmp_path, monkeypatch, ["/Users/ann/a.txt"])
    assert rows == [] and any("does not know the places of Windsurf, Kiro" in note for note in result.notes), result.notes
    assert result.summary["apps_not_known"] == list(aiplaces.NOT_KNOWN) and not any("no file was opened" in note for note in result.notes)
    (tmp_path / "2").mkdir()
    rows, result = _run(tmp_path / "2", monkeypatch, ["/Users/ann/.claude/a"])
    assert rows and any(note.startswith("cdexp does not know the places of Windsurf, Kiro") for note in result.notes)
    assert not set(aiplaces.NOT_KNOWN) & {app.name for app in aiplaces.APPS}


def test_a_deleted_program_beside_one_of_the_same_name_has_its_own_row(tmp_path):
    path = "/Users/ann/.local/share/claude/versions/2.1.9"
    assert [r["state"] for r in _find(tmp_path, [path], deleted=[path])[1]] == ["there", "deleted"]


def test_sizes_and_times_past_what_sqlite_holds(tmp_path, monkeypatch):
    """The security review of 2027-01-01: two files of 2^63 - 1 bytes ended the analysis, and so hid every row."""
    most = 2**63 - 1
    rows, _ = _run(tmp_path, monkeypatch, {"/Users/ann/.claude/projects/-x/1.jsonl": (most, 2**70, 2**70), "/Users/ann/.claude/projects/-x/2.jsonl": (most, -2**70, 5),
                                           "/Users/ann/.codex/a": (2**32 + 3, WHEN, WHEN)})
    assert [r["size"] for r in rows] == [2 * most, 2 * most, 2**32 + 3]


def test_notes_have_no_character_that_hides_or_moves_text(tmp_path, monkeypatch):
    monkeypatch.setattr(aiagents, "MAX_ENTRIES", 0)
    _, result = _run(tmp_path, monkeypatch, ["/Users/a\u202e\n/.claude/a"])
    assert any("\\u202e" in note for note in result.notes) and not set("\u202e\n") & set("".join(result.notes)), result.notes
    monkeypatch.setattr(aiagents, "find", lambda _index: ([], {"with_a_program": [], "kinds": {}, "without_a_program": []}, aiagents.Notes(["a\u202e"])))
    (tmp_path / "b").mkdir()
    _, result = _run(tmp_path / "b", monkeypatch, [])
    assert result.notes and "\u202e" not in "".join(result.notes), result.notes
