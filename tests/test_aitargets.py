"""The sets of `collect` for AI agents and their keys (cdexp/aitargets.py), and how a path finds its patterns. All names are made up."""

import fnmatch
import itertools
import time
import types

import pytest
from test_aiagents import _index

from cdexp import airules, aisettings, ops, targets
from cdexp.aiplaces import APPS

HOME = "/Users/ann"


def _session(index, fs_type="ntfs"):
    return types.SimpleNamespace(index=index, case_insensitive=fs_type in ("ntfs", "fat", "exfat", "refs"), volume=types.SimpleNamespace(fs_type=fs_type, label="0"), disk=None)


def _collect(tmp_path, paths, names=("ai-agents",), fs_type="ntfs", deleted=(), take_deleted=False):
    index = _index(tmp_path, paths, deleted=deleted)
    opts = types.SimpleNamespace(target=list(names), deleted=take_deleted, no_streams=True, max_size=0)
    _, selected, _, warning = ops.select_collect(_session(index, fs_type), opts)
    return sorted(entry["path"] for entry, _ in selected), warning


def _example(path):
    path = path.replace("EDITORS/", "~/AppData/Roaming/Code/User/globalStorage/").replace("ANYWHERE/", "/work/").replace("~/", HOME + "/")
    return path.replace("*", "one") + ("x/y" if path.endswith("/") else "")


@pytest.mark.parametrize("app", APPS, ids=lambda app: app.name)
def test_each_place_of_the_table_is_in_a_set_or_left_to_another(tmp_path, app):
    places = {_example(place.path): place.kind for place in app.places}
    got, warning = _collect(tmp_path, list(places))
    kinds = {path: kind for path, kind in places.items() if path in got}
    assert set(kinds.values()) <= set("sessions prompts copies settings steering schedule policy logs data".split()), kinds
    assert [path for path, kind in places.items() if kind not in ("program", "data", "keys") and path not in got] == []
    keys = sorted(path for path, kind in places.items() if kind == "keys")
    assert (f"{len(keys)} file(s) with sign-ins or keys" in warning) == bool(keys) and all(path in warning for path in keys[:10])
    (tmp_path / "k").mkdir()
    assert _collect(tmp_path / "k", list(places), ["ai-agents-keys"]) == (keys, "")
    (tmp_path / "b").mkdir()
    assert _collect(tmp_path / "b", list(places), ["ai-agents-keys", "ai-agents"]) == (sorted([*got, *keys]), "")


@pytest.mark.parametrize("source", [s for s in aisettings.SOURCES if not s.inside], ids=lambda s: f"{s.app} {s.tail}")
def test_each_settings_file_is_taken_in_a_project_too(tmp_path, source):
    path = "/work/app/" + source.tail.replace("*", "one")
    assert _collect(tmp_path, [path, "/work/app/other.json"])[0] == [path]


FILES = [
    "/work/CLAUDE.md", "/work/CLAUDE.local.md", "/work/sub/AGENTS.md", "/work/AGENTS.override.md", "/work/GEMINI.md", "/work/QWEN.md", "/work/.cursorrules", "/work/.windsurfrules", "/work/.clinerules", "/work/.roorules",
    "/work/.github/copilot-instructions.md", "/work/.github/prompts/a.prompt.md", "/work/.claude/rules/a/b.md", "/work/.claude/commands/a.md", "/work/.claude/agents/a.md", "/work/.claude/skills/s/SKILL.md",
    "/work/.claude/skills/s/run.sh", "/work/.cursor/rules/a.mdc", "/work/sub/.clinerules/a.md", "/work/.roo/rules-code/a.md", "/work/.kiro/steering/a.md", "/work/.opencode/agent/a.md",
    "/work/.windsurf/workflows/a.md", "/work/.agents/skills/s/SKILL.md", "/work/.trae/skills/s/run.py", "/work/AGENTS.local.md", "/work/.rules", "/work/.goosehints", f"{HOME}/Cline/Rules/b.md", f"{HOME}/Documents/Cline/Rules/a.md"]


@pytest.mark.parametrize("fs_type", ["ntfs", "ext"])
def test_the_files_that_steer_an_agent_are_taken_in_a_project_too(tmp_path, fs_type):
    """All that `ai-settings` lists, and what a skill has beside its text."""
    others = ["/work/README.md", "/work/skills/s/run.sh", "/work/.claude/notes.md", "/work/.cursor/extensions/x/README.md", "/work/.github/workflows/a.yml"]
    assert _collect(tmp_path, [*FILES, *others], fs_type=fs_type)[0] == sorted(FILES)
    assert [path for path in FILES if not airules._what(path)] == ["/work/.claude/skills/s/run.sh", "/work/.trae/skills/s/run.py"] and not any(map(airules._what, others))


@pytest.mark.parametrize("name", [".env", ".env.local", "credentials.json", "secrets.yaml", "token_cache.json", "server.pem", "server.key", "one.p12", "one.pfx", "id_rsa", "id_ed25519"])
def test_the_keys_in_a_skill_are_left_to_their_own_set(tmp_path, name):
    for at, path in enumerate([f"/work/.claude/skills/s/{name}", f"/work/.trae/skills/s/a/{name}", f"{HOME}/.codex/skills/s/{name}"]):
        (tmp_path / str(at)).mkdir()
        got, warning = _collect(tmp_path / str(at), [path, "/work/.claude/skills/s/SKILL.md", f"/work/{name}"])
        assert got == ["/work/.claude/skills/s/SKILL.md"] and warning.startswith("1 file(s) with sign-ins or keys") and path in warning
        (tmp_path / f"k{at}").mkdir()
        assert _collect(tmp_path / f"k{at}", [path, f"/work/{name}"], ["ai-agents-keys"]) == ([path], "")


@pytest.mark.parametrize("pattern, parts", [("/**/a/**/b/**/*.md", "a b c.md x"), ("/**/a/b/**/a/**", "a b"), ("/**/a*/**/b?/x/**/c", "a ab bb x c"), ("/a/**/b/**/a/b/**/b", "a b"),
                                            ("/**/{windows}/**/a/**/b", "Windows WINNT a b"), ("/**/a/{system}/**/b/**/a", "a b Windows.old"), ("/**/a/**/**/b", "a b")])
def test_a_folder_taken_where_it_first_matches_finds_the_same(pattern, parts):
    """Against a plain search of each way to part the path."""
    def found(names, rest):
        if not names:
            return not rest
        if names == ["**"]:
            return bool(rest)
        if names[0] == "**":
            return any(found(names[1:], rest[at:]) for at in range(len(rest) + 1))
        return bool(rest) and fnmatch.fnmatchcase(rest[0], names[0]) and found(names[1:], rest[1:])
    regex, _ = targets.compile_pattern(pattern, False)
    forms = [pattern.replace("{windows}", name).strip("/").split("/") for name in targets.GROUPS["{windows}"]]
    forms += [[*names[:2], *names[3:]] for names in forms if "{system}" in names] + [["Windows.old*" if name == "{system}" else name for name in names] for names in forms]
    paths = [path for length in range(1, 7) for path in itertools.product(parts.split(), repeat=length)]
    wrong = [path for path in paths if bool(regex.fullmatch("/" + "/".join(path))) != any(found(names, path) for names in forms)]
    assert wrong == [] and any(regex.fullmatch("/" + "/".join(path)) for path in paths)


@pytest.mark.parametrize("fs_type", ["archive", "iso9660", "udf", "hfs", "apfs", "ntfs", "ext", "xfs"])
def test_capitals_do_not_matter_but_on_the_file_systems_of_linux(tmp_path, fs_type):
    """Found on Windows ARM64 on 2027-01-01: in a zip of files from Windows, a set left out what was not written as its pattern."""
    paths = [f"{HOME}/APPDATA/Local/Microsoft/COPILOT/User Data/Default/History", "/WINDOWS/system32/Config/SOFTWARE", "/work/claude.md"]
    got, _ = _collect(tmp_path, paths, ["windows", "ai-agents"], fs_type)
    assert got == ([] if fs_type in ("ext", "xfs") else sorted(paths))
    index = _index(tmp_path, paths[1:2])
    session, row = _session(index, fs_type), index.lookup(paths[1])
    said = ops.collect_unmatched(session, ["windows"], [(row, "")])
    total = len(targets.TARGETS["windows"]["patterns"])
    assert f"windows: {total if fs_type in ('ext', 'xfs') else total - 1} of its {total} patterns" in said


def test_the_forms_of_a_name_in_braces_are_each_tried(monkeypatch):
    monkeypatch.setitem(targets.GROUPS, "{made}", ("a/b/c", "b"))
    regex, _ = targets.compile_pattern("/**/{made}/**/c/d", False)
    assert regex.fullmatch("/a/b/c/d") and regex.fullmatch("/a/b/c/c/d") and not regex.fullmatch("/a/c/d")


def test_a_path_of_very_many_folders_is_compared_at_once():
    """The security review's finding of 2027-01-01: it took time by the cube of its length."""
    matcher = targets.Matcher(targets.TARGETS["ai-agents"]["patterns"], True)
    began = time.monotonic()
    for path in ("/.claude/rules" * 1000 + "/x.txt", "/.claude" * 1000 + "/skills" * 1000):
        assert matcher.of(path + "/x") is not None and matcher.of(path) is not None
    assert time.monotonic() - began < 5


@pytest.mark.parametrize("path", ["/etc/github-copilot/policy.d/one.json", "/ProgramData/GitHub-Copilot/policy.d/one.json", f"{HOME}/AppData/Roaming/Code/User/profiles/one/mcp.json",
                                  f"{HOME}/.config/Code/User/globalStorage/rooveterinaryinc.roo-cline/mcp_settings.json"])
def test_a_settings_file_with_a_common_name_is_taken_at_its_places_alone(tmp_path, path):
    """The engineering review's finding of 2027-01-02: `ai-settings` read these, and the set left them out."""
    assert any(fnmatch.fnmatch(path, "*/" + source.tail) and source.inside and source.inside.lower() in path.lower() for source in aisettings.SOURCES)
    name = path.rpartition("/")[2]
    assert _collect(tmp_path, [path, f"/work/policy.d/{name}", f"/work/{name}x", f"/other/profiles/one/{name}", f"/work/settings/{name}x"])[0] == [path]


@pytest.mark.parametrize("path", ["/etc/github-copilot/policy.d/one.json", "/home/ann/.config/Code/User/profiles/one/mcp.json", "/home/ann/.claude/plugins/p/hooks/hooks.json",
                                  "/home/ann/.codex/plugins/p/hooks/hooks.json", "/home/ann/.config/Code/User/globalStorage/rooveterinaryinc.roo-cline/mcp_settings.json"])
def test_and_on_ext_where_capital_letters_count(tmp_path, path):
    """The commit's security review: a part written in small letters alone is in no path of Visual Studio Code there."""
    assert _collect(tmp_path, [path], fs_type="ext")[0] == [path]


def test_a_stream_that_is_not_there_does_not_hide_a_key(tmp_path, monkeypatch):
    monkeypatch.setitem(targets.TARGETS, "stream", {"description": "", "patterns": ["/Users/*/.codex/auth.json:nope"]})
    auth = f"{HOME}/.codex/auth.json"
    apart = []
    assert list(targets.select(_index(tmp_path, [auth]), ["ai-agents", "stream"], True, listed_streams=True, apart=apart)) == []
    assert [entry["path"] for entry in apart] == [auth]


def test_a_pattern_with_other_letters_is_compared_with_every_path():
    assert targets.Matcher(["/**/\u017fsh/id"], True).of("/Users/ann/ssh/id") == [(0, "")]


def test_what_was_written_last_to_a_database_is_taken_too(tmp_path):
    store = f"{HOME}/AppData/Roaming/Cursor/User/globalStorage/state.vscdb"
    paths = [store, store + "-wal", store + "-shm", store + ".backup", f"{HOME}/.codex/state_5.sqlite-wal", f"{HOME}/.codex/sqlite/codex.db-journal"]
    assert _collect(tmp_path, [*paths, f"{HOME}/.codex/models.json"])[0] == sorted(paths)


def test_folders_of_sessions_are_taken_whole_and_stores_of_desktop_apps(tmp_path):
    claude = f"{HOME}/Library/Application Support/Claude/"
    paths = [f"{HOME}/.claude/projects/p/s/subagents/a.jsonl", claude + "IndexedDB/x/1.ldb", claude + "Partitions/p/Local Storage/leveldb/1.log", claude + "Session Storage/1",
             f"{HOME}/AppData/Local/Microsoft/Copilot/User Data/Default/History", f"{HOME}/AppData/Local/Microsoft/Copilot/User Data/Default/History-journal"]
    left = [claude + "Cache/1", claude + "Cookies", claude + "vm_bundles/x.img", f"{HOME}/.claude/local/node", f"{HOME}/.ollama/models/blobs/x", f"{HOME}/IndexedDB/x", f"{HOME}/.vscode/extensions/rooveterinaryinc.roo-cline/settings/x"]
    assert _collect(tmp_path, [*paths, *left], fs_type="apfs")[0] == sorted(paths)


def test_a_key_is_taken_when_another_set_takes_it_and_a_deleted_one_is_named(tmp_path, monkeypatch):
    monkeypatch.setitem(targets.TARGETS, "other", {"description": "", "patterns": ["/Users/*/.codex/*"]})
    auth, grok = f"{HOME}/.codex/auth.json", f"{HOME}/.grok/auth.json"
    got, warning = _collect(tmp_path, [auth], ["ai-agents", "other"], deleted=[grok], take_deleted=True)
    assert got == [auth] and warning == f"1 file(s) with sign-ins or keys of AI apps not collected (the target ai-agents-keys takes them): {grok} (deleted)"
    (tmp_path / "b").mkdir()
    assert _collect(tmp_path / "b", [auth, grok], ["other"]) == ([auth], "")
    (tmp_path / "d").mkdir()
    assert _collect(tmp_path / "d", [auth], ["other", "ai-agents"]) == ([auth], "")
    (tmp_path / "c").mkdir()
    warning = _collect(tmp_path / "c", [f"{HOME}/.kimi-code/credentials/{n}\u202e" for n in range(12)])[1]
    assert warning.startswith("12 file(s)") and warning.endswith(", ...") and warning.count("credentials/") == 10 and "\u202e" not in warning


def test_a_file_too_large_and_a_key_are_both_told_of(tmp_path):
    index = _index(tmp_path, {f"{HOME}/.claude/history.jsonl": (50, 1, 1), f"{HOME}/.codex/auth.json": (5, 1, 1)})
    opts = types.SimpleNamespace(target=["ai-agents"], deleted=False, no_streams=True, max_size=10)
    warning = ops.select_collect(_session(index), opts)[3]
    assert "history.jsonl. 1 file(s) with sign-ins" in warning


def test_on_ext_capital_letters_count(tmp_path):
    assert _collect(tmp_path, ["/home/ann/.claude/history.jsonl", "/home/ann/.Claude/history.jsonl"], fs_type="ext")[0] == ["/home/ann/.claude/history.jsonl"]


def test_a_path_finds_the_same_patterns_as_when_each_is_tried():
    """Also with letters that a regular expression takes as equal and lower() does not."""
    paths = [_example(place.path) for app in APPS for place in app.places]
    paths += ["/Windows/System32/config/SAM", "/WINNT/system32/config/sam.log", "/Windows.old/Users/ann/NTUSER.DAT", "/$Extend/$UsnJrnl", "/home/ann/.ssh/id", "/",
              "/U\u017fers/ann/NTU\u017fER.DAT", "/U\u017fers/ann/.s\u017fh/id", "/home/ann/.\u212aimi-code/logs/x", "/Users/ann/.\u212aimi-code/logs/x", "/var/log/a/b", "/Users/\u00e9/.codex/auth.json"]
    for insensitive in (True, False):
        for name, target in targets.TARGETS.items():
            matcher = targets.Matcher(target["patterns"], insensitive)
            each = [(at, *targets.compile_pattern(pattern, insensitive)) for at, pattern in enumerate(target["patterns"])]
            for path in [*paths, *(path.upper() for path in paths)]:
                assert matcher.of(path) == [(at, stream) for at, regex, stream in each if regex.fullmatch(path)], (name, path)


def test_what_a_large_set_did_not_find_is_counted_and_not_written_out():
    said = targets.unmatched(["ai-agents", "windows"], [({"path": f"{HOME}/.claude/history.jsonl", "id": 1}, "")], True)
    count = len(targets.TARGETS["ai-agents"]["patterns"])
    assert said[0] == f"ai-agents: {count - 1} of its {count} patterns (`cdexp collect --list --verbose` shows them)" and len(said) == 2


def test_neither_set_is_taken_unasked():
    assert not any("ai-agents" in name for names in targets.DEFAULTS.values() for name in names)
