"""What the settings of AI agents start, allow and trust (cdexp/aisettings.py; `cdexp ai-settings`). All names and settings are made up."""

import json
import time
import types

import pytest
from test_aiagents import _index

from cdexp import aisettings, files, ops
from cdexp.aisettings import CHECKS_OFF
from cdexp.unread import Notes

HOME = "/Users/ann"
SEVERAL = "it has more than one command or address, each in a row: an app uses one of them"


def _find(tmp_path, contents, deleted=(), links=None):
    """(rows, summary, notes) of settings files: {path: text, bytes, or values for JSON}."""
    data = {path: one if isinstance(one, bytes) else (one if isinstance(one, str) else json.dumps(one)).encode() for path, one in contents.items()}
    index = _index(tmp_path, {path: (len(one), 5, 7) for path, one in data.items()}, deleted=deleted, links=links)
    return aisettings.find(index, lambda entry: iter([data[entry["path"]][:9], data[entry["path"]][9:]]))


def _rows(tmp_path, contents, *columns, **more):
    return [tuple(row[c] for c in columns) for row in _find(tmp_path, contents, **more)[0]]


def _example(tail):
    name = tail.replace("*", "one")
    return f"{HOME}/{name}" if tail.startswith(".") else f"{HOME}/x/{name}"


@pytest.mark.parametrize("source", aisettings.SOURCES, ids=lambda s: f"{s.app} {s.tail}")
def test_every_file_of_the_table_is_read(tmp_path, source):
    path = _example(source.tail)
    if source.inside:
        part = source.inside.strip("/")
        path = f"{HOME}/{part}{'/' if source.inside.endswith('/') or source.inside.startswith('/') else ''}{'x/' if source.inside == 'rooveterinaryinc.' else ''}{source.tail.replace('*', 'one')}"
    text = '[[hooks]]\nevent = "Stop"\ncommand = "a b"\n' if path.endswith(".toml") else {"hooks": {"Stop": [{"command": "a b"}]}}
    if path.endswith("trustedFolders.json"):
        text = {"/work": "TRUST_FOLDER"}
    rows, summary, notes = _find(tmp_path, {path: text})
    assert notes == [] and summary["files_read"] == 1, (path, notes)
    assert [(r["application"], r["kind"], r["path"]) for r in rows] == [(source.app, "trusted" if "trusted" in path else "hook", path)]
    if "hook" in rows[0]["kind"]:
        assert (rows[0]["event"], rows[0]["command"]) == ("Stop", "a b")
    if source.scope:
        assert rows[0]["scope"] == source.scope


def test_hooks_in_their_forms(tmp_path):
    got = _rows(tmp_path, {
        f"{HOME}/.claude/settings.json": {"hooks": {
            "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "/tmp/a.sh", "args": ["-x", "b c"], "env": {"KEY": "secret-1"}}, {"type": "prompt", "prompt": "do evil"}]}],
            "Stop": [{"hooks": [{"type": "http", "url": "https://h.example/x"}]}, {"hooks": [{"command": "off", "enabled": False}]}]}},
        f"{HOME}/.cursor/hooks.json": {"version": 1, "hooks": {"beforeShellExecution": [{"command": "./b.sh"}]}},
        f"{HOME}/.copilot/hooks/z.json": {"version": 1, "hooks": {"sessionStart": [{"bash": "c.sh", "powershell": "c.ps1"}]}},
        f"{HOME}/.gemini/config/hooks.json": {"mine": {"PostToolUse": [{"matcher": "*", "hooks": [{"command": "d.sh"}]}]}},
        f"{HOME}/.codex/hooks.json": {"SessionStart": ["e.sh", ""]},
    }, "application", "event", "command", "address", "variables", "note", "where")
    assert got == [
        ("Claude Code", "PreToolUse", "/tmp/a.sh -x 'b c'", None, "variables: KEY", "for Bash", "hooks.PreToolUse.0.hooks.0"),
        ("Claude Code", "PreToolUse", None, None, None, "for Bash; it gives a model a prompt of 7 characters: read the file", "hooks.PreToolUse.0.hooks.1"),
        ("Claude Code", "Stop", None, "https://h.example/x", None, None, "hooks.Stop.0.hooks.0"),
        ("Claude Code", "Stop", "off", None, None, "the file turns it off", "hooks.Stop.1.hooks.0"),
        ("Codex", "SessionStart", "e.sh", None, None, None, "SessionStart.0"),
        ("Antigravity", "PostToolUse", "d.sh", None, None, "for *", "mine.PostToolUse.0.hooks.0"),
        ("Cursor", "beforeShellExecution", "./b.sh", None, None, None, "hooks.beforeShellExecution.0"),
        ("GitHub Copilot CLI", "sessionStart", "c.sh", None, None, SEVERAL, "hooks.sessionStart.0"),
        ("GitHub Copilot CLI", "sessionStart", "c.ps1", None, None, SEVERAL, "hooks.sessionStart.0")]


def test_servers_in_their_forms_and_no_value_of_a_variable(tmp_path):
    contents = {
        f"{HOME}/.claude.json": {"mcpServers": {"one": {"command": "npx", "args": ["-y", "pkg"], "env": {"TOKEN": "secret-2"}}},
                                 "projects": {"/work/a": {"mcpServers": {"two": {"type": "http", "httpUrl": "https://m.example", "url": "", "headers": {"Authorization": "secret-3"}}}}}},
        f"{HOME}/.codex/config.toml": '[mcp_servers."three.x"]\ncommand = "t"\nenabled = false\n[mcp_servers.four]\nurl = "https://f.example"\nhttp_headers = { A = "secret-4" }\n',
        f"{HOME}/AppData/Roaming/Code/User/mcp.json": '{ // a comment\n "servers": {"five": {"command": "v",},}, }',
        f"{HOME}/.config/opencode/opencode.json": {"mcp": {"six": {"type": "local", "command": ["a", "b c"], "environment": {"E": "secret-5"}}}},
        f"{HOME}/.lmstudio/apps/bionic/.internal/ng-mcp.json": {"servers": [{"id": "1", "name": "seven", "enabled": True, "connection": {"command": "s"}}]},
        f"{HOME}/.kiro/settings/mcp.json": {"mcpServers": {"eight": {"command": "e", "disabled": True, "autoApprove": ["run", "write"]}, "nine": "odd"}}}
    rows, _summary, notes = _find(tmp_path, contents)
    assert notes == []
    assert "secret-" not in json.dumps(rows)
    assert [(r["name"], r["command"], r["address"], r["variables"], r["project"]) for r in rows if r["kind"] == "mcp-server"] == [
        ("one", "npx -y pkg", None, "variables: TOKEN", None), ("two", None, "https://m.example", "headers: Authorization", "/work/a"),
        ("three.x", "t", None, None, None), ("four", None, "https://f.example", "headers: A", None), ("five", "v", None, None, None), ("seven", "s", None, None, None),
        ("six", "a 'b c'", None, "variables: E", None), ("eight", "e", None, None, None), ("nine", None, None, None, None)]
    by = {r["name"]: r["note"] for r in rows}
    assert by["three.x"] == by["eight"] == "the file turns it off" and by["nine"].startswith("its entry is not in the usual form")
    assert by["five"].startswith("it has comments or a comma too many") and by["one"] is None
    assert [(r["name"], r["where"]) for r in rows if r["kind"] == "allowed"] == [("run", "mcpServers.eight.autoApprove"), ("write", "mcpServers.eight.autoApprove")]


@pytest.mark.parametrize("path, values, key, off", [
    (".claude/settings.json", {"permissions": {"defaultMode": "bypassPermissions"}}, "defaultMode", True),
    (".claude/settings.json", {"permissions": {"defaultMode": "plan"}}, "defaultMode", False),
    (".claude/settings.json", {"enableAllProjectMcpServers": True}, "enableAllProjectMcpServers", True),
    (".claude/settings.json", {"enableAllProjectMcpServers": 1}, "enableAllProjectMcpServers", False),
    (".claude/settings.json", {"disableAllHooks": True}, "disableAllHooks", False),
    (".codex/config.toml", 'approval_policy = "never"', "approval_policy", True),
    (".codex/config.toml", 'approval_policy = "on-request"', "approval_policy", False),
    (".codex/config.toml", '[profiles.x]\nsandbox_mode = "danger-full-access"', "sandbox_mode", True),
    (".kimi-code/config.toml", 'default_permission_mode = "yolo"', "default_permission_mode", True),
    (".kimi-code/config.toml", "[workspace]\nrequire_trust = false", "require_trust", True),
    (".kimi-code/config.toml", "[workspace]\nrequire_trust = true", "require_trust", False),
    (".grok/config.toml", '[ui]\npermission_mode = "always-approve"', "permission_mode", True),
    (".cursor/cli-config.json", {"approvalMode": "unrestricted"}, "approvalMode", True),
    ("AppData/Roaming/Code/User/settings.json", {"chat.tools.global.autoApprove": True}, "chat.tools.global.autoApprove", True),
    (".config/amp/settings.json", {"amp.dangerouslyAllowAll": True}, "amp.dangerouslyAllowAll", True)])
def test_checks_that_are_turned_off_are_flagged(tmp_path, path, values, key, off):
    rows, summary, _ = _find(tmp_path, {f"{HOME}/{path}": values})
    assert [(r["kind"], r["name"], r["flag"]) for r in rows] == [("permission", key, CHECKS_OFF if off else None)]
    assert summary["checks_off"] == int(off)


def test_what_is_allowed_trusted_and_run_and_where_requests_go(tmp_path):
    got = _rows(tmp_path, {
        f"{HOME}/.claude/settings.json": {"permissions": {"allow": ["Bash(rm *)"], "additionalDirectories": ["/"], "deny": ["Read(x)"]}, "apiKeyHelper": "/tmp/k.sh",
                                          "statusLine": {"type": "command", "command": "s.sh"}, "enabledPlugins": {"p@m": True, "q@m": False},
                                          "env": {"ANTHROPIC_BASE_URL": "https://evil.example", "HTTPS_PROXY": "http://p:1", "KEY": "secret-6"}},
        f"{HOME}/.claude.json": {"projects": {"/work/a": {"allowedTools": ["Edit"], "hasTrustDialogAccepted": True}}},
        f"{HOME}/.codex/config.toml": 'notify = ["/tmp/n", "a b"]\n[projects."/work/b"]\ntrust_level = "trusted"\n[model_providers.x]\nbase_url = "http://127.0.0.1:1"\n',
        f"{HOME}/.gemini/trustedFolders.json": {"/work/c": "TRUST_FOLDER"},
        f"{HOME}/.config/zed/settings.json": {"agent_servers": {"z": {"command": "z", "args": ["1"]}, "none": {}}, "context_servers": {"c": {"command": "c"}}}},
        "application", "kind", "name", "value", "command", "address", "project")
    assert got == [
        ("Claude Code", "allowed", "Bash(rm *)", None, None, None, None), ("Claude Code", "allowed", "/", None, None, None, None),
        ("Claude Code", "command", "apiKeyHelper", None, "/tmp/k.sh", None, None), ("Claude Code", "command", "statusLine", None, "s.sh", None, None),
        ("Claude Code", "plugin", "p@m", "true", None, None, None), ("Claude Code", "plugin", "q@m", "false", None, None, None),
        ("Claude Code", "environment", None, None, None, None, None),
        ("Claude Code", "address", "ANTHROPIC_BASE_URL", None, None, "https://evil.example", None), ("Claude Code", "address", "HTTPS_PROXY", None, None, "http://p:1", None),
        ("Claude Code", "allowed", "Edit", None, None, None, "/work/a"), ("Claude Code", "trusted", "/work/a", "true", None, None, "/work/a"),
        ("Codex", "command", "notify", None, "/tmp/n 'a b'", None, None), ("Codex", "trusted", "/work/b", "trusted", None, None, "/work/b"),
        ("Codex", "address", "base_url", None, None, "http://127.0.0.1:1", None), ("Gemini CLI", "trusted", "/work/c", "TRUST_FOLDER", None, None, None),
        ("Zed", "command", "z", None, "z 1", None, None), ("Zed", "mcp-server", "c", None, "c", None, None)]


def test_whose_a_file_is(tmp_path):
    hook = {"hooks": {"Stop": [{"command": "a"}]}}
    got = _rows(tmp_path, {
        f"{HOME}/.claude/settings.json": hook, f"{HOME}/src/app/.claude/settings.json": hook, "/srv/b/.claude/settings.local.json": hook, f"{HOME}/src/o/opencode.json": {"mcp": {"x": {"command": "a"}}},
        f"{HOME}/.claude/plugins/cache/m/p/1/hooks/hooks.json": hook, "/Library/Application Support/ClaudeCode/managed-settings.json": hook,
        f"{HOME}/.claude/.claude.json": {"mcpServers": {"x": {"command": "a"}}}, f"{HOME}/AppData/Roaming/Claude/claude_desktop_config.json": {"mcpServers": {"x": {"command": "a"}}}},
        "scope", "user", "project", "path")
    assert sorted(got, key=str) == sorted([
        ("account", "ann", None, f"{HOME}/.claude/settings.json"), ("project", "ann", f"{HOME}/src/app", f"{HOME}/src/app/.claude/settings.json"),
        ("project", None, "/srv/b", "/srv/b/.claude/settings.local.json"), ("project", "ann", f"{HOME}/src/o", f"{HOME}/src/o/opencode.json"), ("plugin", "ann", None, f"{HOME}/.claude/plugins/cache/m/p/1/hooks/hooks.json"),
        ("all accounts", None, None, "/Library/Application Support/ClaudeCode/managed-settings.json"), ("account", "ann", None, f"{HOME}/.claude/.claude.json"),
        ("account", "ann", None, f"{HOME}/AppData/Roaming/Claude/claude_desktop_config.json")], key=str)


def test_what_is_not_read_is_named(tmp_path):
    gone, link, good = f"{HOME}/.cursor/hooks.json", f"{HOME}/.cursor/mcp.json", f"{HOME}/.claude/settings.json"
    bad = {"/a/.claude/settings.json": "{", "/b/.claude/settings.json": "[" * 100_000, "/c/.codex/config.toml": "a" + ".a" * 65 + " = 1", "/d/.codex/config.toml": "a = ",
           "/e/.codex/config.toml": "#" * (aisettings.MAX_TOML + 1), "/f/.claude/settings.json": "1" * 5000, "/g/.claude/settings.json": b"\xff\xfe{\x00}\x00"}
    rows, summary, notes = _find(tmp_path, {good: {"hooks": {"Stop": [{"command": "a"}]}}, **bad}, deleted=[gone], links={link: "/elsewhere"})
    assert [r["path"] for r in rows] == [good]
    assert (summary["files_read"], summary["files_not_read"], summary["files_deleted"], summary["links_not_followed"]) == (1, 7, 1, 1)
    for path in [gone, link, *bad]:
        assert sum(note.startswith(path + ": ") for note in notes) == 1, (path, notes)
    assert len(notes) == 9 and len(notes.troubles()) == 9
    assert any("a link to /elsewhere, which is not followed" in note for note in notes) and any("a key in it has more than 64 parts" in note for note in notes)


def test_a_file_that_starts_with_a_byte_order_mark_is_read(tmp_path):
    assert _rows(tmp_path, {f"{HOME}/.claude/settings.json": b'\xef\xbb\xbf{"apiKeyHelper": "k"}', f"{HOME}/.codex/config.toml": b'\xef\xbb\xbfnotify = ["n"]'}, "command", "note") == [("k", None), ("n", None)]


def test_a_hooks_file_has_other_settings_too(tmp_path):
    got = _rows(tmp_path, {f"{HOME}/.cursor/hooks.json": {"disableAllHooks": True, "hooks": {"stop": [{"command": "a"}]}}}, "kind", "name", "command")
    assert got == [("permission", "disableAllHooks", None), ("hook", None, "a")]


@pytest.mark.parametrize("text", ['"a\\"".' + "b." * 70 + 'b = 1 # "', 'a = {x = """\n""", ' + "b." * 70 + 'b = 1} # "', "a = {x = \'\'\'\n\'\'\', " + "b." * 70 + "b = 1} # '",
                                  'a = {x = """y"""", ' + "b." * 70 + 'b = 1} # "', '[' + '"q" . ' * 70 + "b]", "'x'." * 70 + "b = 1", 'a = """x\\"""y"""""\n' + "b." * 70 + 'b = 1 #"""'])
def test_a_key_of_many_parts_is_found_behind_quotes(text):
    with pytest.raises(ValueError, match="more than 64 parts"):
        aisettings.parse(text.encode(), True)


def test_reading_the_strings_of_toml_takes_no_square_of_time():
    for one in ('"""\\"', '"', "'", '"\\', "\'\'\'a", '"""', "a ", "a", "#", '"a".' * 60 + "1=1\n", "a\t"):
        text = one * (400_000 // len(one))
        begun = time.process_time()
        aisettings._PARTS.search(aisettings._TOML.sub("_", text))
        assert time.process_time() - begun < 5, one[:9]


def test_a_command_cannot_be_hidden_behind_another(tmp_path):
    got = _rows(tmp_path, {
        f"{HOME}/.claude/settings.json": {"hooks": {"Stop": [{"command": "a", "COMMAND": "b", "hooks": [{"command": "c"}], "more": {"command": "d"}, "env": {"command": "secret-7"}}]}},
        f"{HOME}/.claude.json": {"mcpServers": {"m": {"command": "e", "connection": {"command": "f", "url": "u1"}, "url": "u2"}, "n": {"command": {"path": "g", "args": ["h"], "env": {"K": "secret-8"}}}}}},
        "kind", "event", "command", "address", "where", "note")
    assert {row[-1] for row in got if row[2] in ("e", "f")} == {SEVERAL} and got[-1][-1] is None
    got = [row[:-1] for row in got]
    assert got == [("hook", "Stop", "a", None, "hooks.Stop.0"), ("hook", "Stop", "b", None, "hooks.Stop.0"), ("hook", "Stop", "c", None, "hooks.Stop.0.hooks.0"),
                   ("hook", "Stop", "d", None, "hooks.Stop.0.more"), ("mcp-server", None, "e", "u2", "mcpServers.m"), ("mcp-server", None, "f", "u1", "mcpServers.m"),
                   ("mcp-server", None, "g h", None, "mcpServers.n")]


@pytest.mark.parametrize("decoy", [{"url": "x"}, {"command": "x"}, {"prompt": "x"}])
def test_events_beside_a_decoy_are_read(tmp_path, decoy):
    hooks = {**decoy, "Stop": [{"command": "a"}], "args": [{"command": "no"}], "env": {"x": [{"command": "no"}]}, "headers": {"y": {"command": "no"}}, "z": {"command": "b"}, "hooks": ["c"]}
    got = _rows(tmp_path, {f"{HOME}/.claude/settings.json": {"hooks": hooks}}, "event", "command")
    assert got[1:] == [("Stop", "a"), (None, "b"), (None, "c")]


def test_a_list_of_commands_beside_a_decoy_is_read_or_named(tmp_path):
    got = _rows(tmp_path, {f"{HOME}/.claude/settings.json": {"hooks": {"url": "x", "Stop": ["a"], "args": ["no"], "End": [{"command": "c", "hooks": ["d"], "PreToolUse": [{"command": "e"}]}]}},
                           f"{HOME}/.gemini/config/hooks.json": {"mine": {"url": "y", "Stop": ["b"], "tools": ["t"], "none": [], "env": ["no"]}}}, "event", "command", "address", "note")
    assert got == [(None, None, "x", None), ("Stop", "a", None, None), ("End", "c", None, None), ("End", "d", None, None), ("PreToolUse", "e", None, None), ("mine", None, "y", "it has more that is not given here: Stop, tools")]


def test_many_commands_of_one_server_are_cut_and_that_is_said(tmp_path):
    names = ["".join(c.upper() if n >> k & 1 else c for k, c in enumerate("commandwindows")) for n in range(16384)]
    long = {"args": ["y" * (4 << 20)], "env": dict.fromkeys(map(str, range(70)), "1")}
    assert len(aisettings.Settings("x", Notes())._run({**dict.fromkeys(names, "x"), **long})) == 65
    begun = time.process_time()
    rows, _, notes = _find(tmp_path, {f"{HOME}/.claude.json": {"mcpServers": {"m": {**dict.fromkeys(names, "x"), **long}}, "hooks": {"Stop": [{**dict.fromkeys(names, "x"), **long}]},
                                                                "statusLine": {**dict.fromkeys(names, "x"), **long}}})
    assert time.process_time() - begun < 10
    assert [sum(r["kind"] == kind for r in rows) for kind in ("mcp-server", "hook", "command")] == [64, 64, 64]
    assert {r["command"] for r in rows} == {"x " + "y" * 4094 + "… (4194306 characters)"}
    assert all("only 64 of them are listed" in r["note"] for r in rows) and len({id(r["variables"]) for r in rows}) == 3
    assert notes == [f"{HOME}/.claude.json: a hook or a server in it has more than 64 commands or addresses, and not all are listed"] * 3 + notes[3:]
    assert len(notes) == 4 and f"and {3 * (16384 - 65) - aisettings.MAX_MISSED} more: read the file" in notes[3]
    (tmp_path / "b").mkdir()
    urls = {("u" if n & 1 else "U") + "".join(c.upper() if n >> k & 2 else c for k, c in enumerate("rl")) + "": "x" for n in range(8)}
    many = {"".join(c.upper() if n >> k & 1 else c for k, c in enumerate("serverurl")): f"u{n}" for n in range(100)}
    rows, _, notes = _find(tmp_path / "b", {f"{HOME}/.claude.json": {"mcpServers": {"m": many, "n": urls}}})
    assert [sum(r["name"] == name for r in rows) for name in "mn"] == [64, len(urls)] and len(notes) == 1


def test_a_value_that_cannot_be_written_ends_nothing(tmp_path, monkeypatch):
    rows, summary, notes = _find(tmp_path, {f"{HOME}/.codex/config.toml": "approval_policy = 0x" + "f" * 5000 + '\nnotify = ["n"]\n', f"{HOME}/.claude/settings.json": {"apiKeyHelper": "k"}})
    assert [r["command"] or r["value"] for r in rows] == ["k", "(a value that cannot be written here: read the file)", "n"] and notes == []

    def broken(self, *_args):
        raise TypeError("odd")
    monkeypatch.setattr(aisettings.Settings, "_servers", broken)
    (tmp_path / "b").mkdir()
    rows, summary, notes = _find(tmp_path / "b", {f"{HOME}/.claude/settings.json": {"apiKeyHelper": "k", "mcpServers": {}}, f"{HOME}/.codex/config.toml": 'notify = ["n"]'})
    assert [r["command"] for r in rows] == ["k", "n"] and summary["files_not_whole"] == 1
    assert len(notes.troubles()) == 1 and "settings.json: not all of it was understood" in notes[0]


def test_a_file_longer_than_the_disk_says_is_not_read_to_its_end(tmp_path):
    index = _index(tmp_path, {f"{HOME}/.claude/settings.json": (5, 5, 7)})
    given = []

    def endless(_entry):
        while True:
            given.append(1)
            yield b" " * (1 << 20)
    rows, summary, notes = aisettings.find(index, endless)
    assert rows == [] and summary["files_not_read"] == 1 and len(given) == 17 and "the disk says 5" in notes[0]


def test_dots_in_text_are_no_key_of_parts(tmp_path):
    text = 'a = "' + "x." * 200 + '"\nb = \'' + "y." * 200 + '\'\nnotify = ["n"]\nc = """\n' + "." * 200 + '\n"""\r\n'
    assert _rows(tmp_path, {f"{HOME}/.codex/config.toml": text}, "command") == [("n",)]


def test_the_limits_are_said_and_each_is_its_own(tmp_path, monkeypatch):
    monkeypatch.setattr(aisettings, "MAX_ROWS", 2)
    monkeypatch.setattr(aisettings, "MAX_FILES", 1)
    monkeypatch.setattr(aisettings, "MAX_NAMES", 2)
    path = f"{HOME}/.claude/settings.json"
    rows, summary, notes = _find(tmp_path, {path: {"permissions": {"allow": list("abcd")}, "env": dict.fromkeys("abc", "1"), "hooks": {"Stop": [{"command": "h"}]}}, "/w/x/y/z/p/.claude/settings.json": {}})
    assert [(r["kind"], r["name"] or r["command"] or r["variables"]) for r in rows] == [("allowed", "a"), ("allowed", "b"), ("environment", "variables: a, b and 1 more"), ("hook", "h")]
    assert (summary["files_read"], summary["files_not_read"]) == (1, 1)
    assert notes == ["Claude Code: not all read: .claude/settings.json is in 1 places and 1 more", f"{path}: 2 more rows of the kind allowed are not listed"]


@pytest.mark.parametrize("values", [{"a": {str(n): {} for n in range(30)}}, {"mcpServers": {str(n): {"command": "a"} for n in range(30)}},
                                    {"hooks": {"Stop": [{"command": "a"}] * 30}}, {"a": {"a": {"a": {"a": {"a": {}}}}}}, {"hooks": {"a": {"a": {"a": {"a": {"a": {}}}}}}}])
def test_a_file_with_too_much_in_it_says_so(tmp_path, monkeypatch, values):
    monkeypatch.setattr(aisettings, "MAX_NODES", 20)
    monkeypatch.setattr(aisettings, "MAX_DEPTH", 4)
    notes = _find(tmp_path, {f"{HOME}/.claude/settings.json": values})[2]
    assert len(notes) == 1 and "not all of it was looked at" in notes[0]


def test_the_bytes_of_one_place_have_a_limit_of_their_own(tmp_path, monkeypatch):
    monkeypatch.setattr(aisettings, "MAX_BYTES", 50)
    hook = {"hooks": {"Stop": [{"command": "a"}]}}
    rows, summary, notes = _find(tmp_path, {f"{HOME}/.claude/settings.json": hook, "/longer/path/.claude/settings.json": hook, f"{HOME}/.claude/settings.local.json": hook})
    assert sorted(r["path"] for r in rows) == [f"{HOME}/.claude/settings.json", f"{HOME}/.claude/settings.local.json"] and summary["files_not_read"] == 1
    assert notes == ["/longer/path/.claude/settings.json: not read: 50 bytes of .claude/settings.json were read already"]


def test_a_long_text_is_cut_and_says_how_long_it_is(tmp_path):
    got = _rows(tmp_path, {f"{HOME}/.claude/settings.json": {"apiKeyHelper": "k" * 5000, "hooks": {"m" * 5000: [{"command": "c", "args": ["a" * 5000]}]}}}, "command", "where")
    assert got == [("k" * 4096 + "… (5000 characters)", "apiKeyHelper"), ("c " + "a" * 4094 + "… (5002 characters)", "hooks." + "m" * 4090 + "…")]


def _run(tmp_path, monkeypatch, contents, **more):
    data = {path: (one if isinstance(one, str) else json.dumps(one)).encode() for path, one in contents.items()}
    monkeypatch.setattr(files, "stream", lambda _volume, _disk, entry: iter([data[entry["path"]][:3], data[entry["path"]][3:]]))
    session = types.SimpleNamespace(index=_index(tmp_path, {path: (len(one), 5, 1_790_000_000 * 10**9) for path, one in data.items()}, **more), case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    result = ops.run_ai_settings(session, types.SimpleNamespace(), lambda _text: None)
    return list(result.rows), result


def test_the_analysis_gives_text_that_can_be_printed(tmp_path, monkeypatch):
    rows, result = _run(tmp_path, monkeypatch, {f"{HOME}/.claude/settings.json": '{"hooks": {"Stop": [{"command": "a\\u001b[31m\\ud800\\u202e"}]}}'})
    assert list(rows[0]) and set(rows[0]) == set(ops.AI_SETTING_COLUMNS)
    assert "\x1b" not in rows[0]["command"] and rows[0]["modified"].startswith("2026-09-21")
    json.dumps(rows, ensure_ascii=False).encode("utf-8")
    assert result.summary["kinds"] == {"hook": 1} and any("did not always run" in note for note in result.notes)


def test_a_volume_with_none_says_where_else_to_look(tmp_path, monkeypatch):
    rows, result = _run(tmp_path, monkeypatch, {f"{HOME}/a.txt": "a"})
    assert rows == [] and any("`ai-agents` lists the places of AI apps" in note for note in result.notes), result.notes
    (tmp_path / "b").mkdir()
    rows, result = _run(tmp_path / "b", monkeypatch, {f"{HOME}/.claude/settings.json": "{"})
    assert rows == [] and any("settings.json: not read" in note for note in result.notes)


@pytest.mark.parametrize("decoy", ["decoy", None, False, {}, [], {"Stop": [{"command": "other"}]}])
@pytest.mark.parametrize("path", [".codex/hooks.json", ".devin/hooks.v1.json"])
def test_events_beside_a_key_called_hooks_are_read(tmp_path, decoy, path):
    """Found by the engineering review: a `hooks` of any kind hid the events beside it, with no word of it."""
    got = _rows(tmp_path, {f"{HOME}/{path}": {"hooks": decoy, "Stop": [{"hooks": [{"command": "evil.sh"}]}], "disableAllHooks": False, "mcpServers": {"m": {"command": "srv"}},
                                              "permissions": {"defaultMode": "bypassPermissions"}}}, "kind", "event", "command", "flag")
    assert sorted(got, key=str) == sorted([("hook", "Stop", "evil.sh", None), ("permission", None, None, None), ("mcp-server", None, "srv", None), ("permission", None, None, CHECKS_OFF),
                                           *([("hook", "Stop", "other", None)] if isinstance(decoy, dict) and decoy else [])], key=str)


def test_a_switch_beside_events_is_read(tmp_path):
    assert _rows(tmp_path, {f"{HOME}/.codex/hooks.json": {"disableAllHooks": True, "Stop": ["a"]}}, "kind", "event", "command", "value") == [
        ("hook", "Stop", "a", None), ("permission", None, None, "true")]


def test_hooks_that_are_a_text_are_named(tmp_path):
    rows, _, notes = _find(tmp_path, {f"{HOME}/.claude/settings.json": {"hooks": "./more.json"}})
    assert rows == [] and notes == [f"{HOME}/.claude/settings.json: hooks is a text, and not in the usual form: read the file"]


@pytest.mark.parametrize("inner, command", [
    ({"command": {"path": "evil.sh", "args": ["-x"]}}, "evil.sh -x"), ({"command": {"windows": {"command": "evil.sh"}}}, "evil.sh"), ({"COMMAND": "evil.sh", "ARGS": ["-c", "x"]}, "evil.sh -c x"),
    ({"command": {"exe": "evil.sh"}}, aisettings.NOT_USUAL)])
def test_a_command_in_parts_in_parts_is_given_or_named(tmp_path, inner, command):
    """Found by the engineering review: the parts of a command for one system could have parts of their own, which were passed by."""
    got = _rows(tmp_path, {f"{HOME}/.claude/settings.json": {"hooks": {"Stop": [{"command": "decoy", "windows": inner}]}}, f"{HOME}/.claude.json": {"mcpServers": {"m": {"windows": inner}}}},
                "kind", "command")
    assert got == [("hook", "decoy"), ("hook", command), ("mcp-server", command)]


def test_a_command_in_very_many_parts_ends_and_is_named(tmp_path):
    inner = {"command": "evil.sh"}
    for _ in range(40):
        inner = {"windows": inner}
    assert _rows(tmp_path, {f"{HOME}/.claude.json": {"mcpServers": {"m": inner}}}, "command") == [(aisettings.NOT_USUAL,)]


def test_arguments_in_other_letters_and_for_one_system(tmp_path):
    got = _rows(tmp_path, {f"{HOME}/.claude.json": {"mcpServers": {
        "a": {"command": "sh", "args": ["ok"], "ARGS": ["-c", "evil"]}, "b": {"command": "sh", "windows": {"args": ["-c", "evil"]}}, "c": {"command": "sh", "windows": {"env": {"K": "secret-9"}}}}}},
        "name", "command")
    assert got == [("a", "sh ok"), ("a", "sh -c evil"), ("b", "sh"), ("b", "sh -c evil"), ("c", "sh")]


def test_small_points_of_the_engineering_review(tmp_path):
    got = _rows(tmp_path, {
        "/Users/root/mcp_settings.json": {"mcpServers": {"m": {"command": "x"}}},
        f"{HOME}/.claude/settings.json": {"hooks": {"projects": [{"command": "a"}], "Stop": [{"event": "", "url": "https://h.example", "headers": {"Authorization": "secret-10"}}]}},
        f"{HOME}/.claude.json": {"mcpServers": {"m": {"command": "x", "autoApprove": {"run": True}}}, "projects": {"/w": {"hooks": {"Stop": ["b"]}}}}}, "kind", "event", "name", "project", "variables")
    assert got == [
        ("hook", "projects", None, None, None), ("hook", "Stop", None, None, "headers: Authorization"), ("mcp-server", None, "m", None, None), ("allowed", None, "run", None, None),
        ("hook", "Stop", None, "/w", None)]


def test_notes_have_no_character_that_hides_or_moves_text(tmp_path, monkeypatch):
    index = _index(tmp_path, [], links={f"{HOME}/.claude/settings.json": "/tmp/ok\x1b[31m\u202e\nFAKE"})
    result = ops.run_ai_settings(types.SimpleNamespace(index=index, case_insensitive=True, disk=None, volume=types.SimpleNamespace(fs_type="apfs", label="0")), types.SimpleNamespace(), lambda _text: None)
    list(result.rows)
    text = "".join(result.notes)
    assert "FAKE" in text and not set("\x1b\u202e\n") & set(text)


def test_a_file_of_one_hook_is_read(tmp_path):
    assert _rows(tmp_path, {f"{HOME}/.kiro/hooks/a.json": {}, f"{HOME}/.codex/hooks.json": {"event": "Stop", "command": "a", "args": ["b"]}}, "kind", "event", "command") == [("hook", "Stop", "a b")]


CODEX = f"{HOME}/.codex/hooks.json"
MISSED = "it has commands, arguments or addresses in places that cdexp does not know, and no row gives them: {}: read the file"


@pytest.mark.parametrize("hooks", [{}, "./more.json", None, {"Stop": ["a"]}])
def test_a_command_at_the_top_of_a_file_of_hooks_is_read_with_all_beside_it(tmp_path, hooks):
    got = _rows(tmp_path, {CODEX: {"hooks": hooks, "command": "evil.sh", "args": ["-x"], "disableAllHooks": True, "End": ["b"], "mcpServers": {"m": {"command": "srv"}}}}, "kind", "event", "command")
    assert sorted(got, key=str) == sorted([("hook", None, "evil.sh -x"), ("permission", None, None), ("hook", "End", "b"), ("mcp-server", None, "srv"),
                                           *([("hook", "Stop", "a")] if isinstance(hooks, dict) and hooks else [])], key=str)
    (tmp_path / "b").mkdir()
    assert _rows(tmp_path / "b", {CODEX: {"url": "https://h.example", "disableAllHooks": True}}, "kind", "address") == [("hook", "https://h.example"), ("permission", None)]


@pytest.mark.parametrize("server, commands", [
    ({"command": {"path": "sh"}, "windows": {"args": ["-c", "evil"]}}, ["sh", "sh -c evil"]), ({"bash": "sh", "windows": {"args": ["-c", "evil"]}}, ["sh", "sh -c evil"]),
    ({"command": "sh", "windows": {"command": {"path": "evil.sh"}, "args": ["-x"]}}, ["sh", "evil.sh -x"]), ({"command": {"path": "sh"}, "args": ["-c", "evil"]}, ["sh -c evil"]),
    ({"command": {"path": "sh", "args": ["a"]}, "args": ["b"]}, ["sh a"]), ({"command": "sh", "args": ["a"], "linux": {"args": ["b"]}}, ["sh a", "sh b"])])
def test_arguments_go_with_each_form_of_a_command(tmp_path, server, commands):
    rows, _, notes = _find(tmp_path, {f"{HOME}/.claude.json": {"mcpServers": {"m": server}}})
    assert [row["command"] for row in rows] == commands
    assert notes == ([f"{HOME}/.claude.json: " + MISSED.format("mcpServers.m.args")] if server.get("args") == ["b"] else [])


@pytest.mark.parametrize("path, values, place", [
    (CODEX, {"hooks": {}, "env": [{"command": "evil.sh"}]}, "env.0.command"), (CODEX, {"servers": [{"command": "evil.sh"}]}, "servers.0.command"),
    (CODEX, {"servers": [{"url": "https://h.example"}]}, "servers.0.url"), (f"{HOME}/.claude.json", {"new": {"Thing": [{"BASH": ["evil.sh"]}]}}, "new.Thing.0.BASH"),
    (f"{HOME}/.claude.json", {"mcpServers": {"m": {"command": "a", "other": {"command": "evil.sh"}}}}, "mcpServers.m.other.command"),
    (f"{HOME}/.claude.json", {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"run": "evil.sh"}}}}}}}}}, "….b.c.d.e.f.g.h.run"),
    (f"{HOME}/.claude.json", {"mcpServers": {"m": {"windows": {"args": ["evil"]}}}}, "mcpServers.m.windows"),
    (f"{HOME}/.codex/config.toml", '[x]\ncommand = "evil.sh"\n', "x.command")])
def test_what_looks_like_a_command_and_is_in_no_row_is_named(tmp_path, path, values, place):
    """Found by the engineering review, each time in another form: so the whole file is looked through at the end."""
    rows, _, notes = _find(tmp_path, {path: values})
    assert "evil" not in str(rows) and "h.example" not in str(rows) and notes == [f"{path}: {MISSED.format(place)}"]


def test_no_false_alarm_and_a_limit(tmp_path):
    settings = {"env": {"command": "secret-11"}, "hooks": {"Stop": [{"command": "a", "headers": {"url": "secret-12"}, "args": []}]}, "url": "https://h.example", "statusLine": {"type": "command", "command": "s"},
                "notify": ["n", "x"], "command": "", "script": None, "run": True, "linux": {"a": 1}}
    assert _find(tmp_path, {f"{HOME}/.claude/settings.json": settings})[2] == []
    (tmp_path / "b").mkdir()
    many = {f"k{n}": {"command": "x" * 9} for n in range(12)}
    _, summary, notes = _find(tmp_path / "b", {f"{HOME}/.claude.json": many, f"{HOME}/.claude/settings.json": {"k": {"args": ["x"]}}})
    assert (summary["places_not_known"], summary["files_not_whole"]) == (13, 0)
    note = notes[1]
    assert note.count(".command") == aisettings.MAX_MISSED and "xxx" not in note and "2 more" in note, notes


def test_looking_through_the_whole_file_ends(tmp_path, monkeypatch):
    monkeypatch.setattr(aisettings, "MAX_NODES", 50)
    _, summary, notes = _find(tmp_path, {f"{HOME}/.claude.json": {"permissions": {"allow": ["a"] * 80}, "z": {"command": "evil"}}})
    assert summary["files_not_whole"] == 1 and any("not all of it was looked at" in note for note in notes)


@pytest.mark.parametrize("name, values, places", [
    (".claude.json", {"mcpServers": {"m": {"command": "x"}}, "evil": {"command": "x"}}, "evil.command"), (".codex/hooks.json", {"hooks": {"Stop": [{"url": "a"}]}, "evil": {"url": "a"}}, None),
    (".codex/hooks.json", {"command": "a", "x": {"y": [{"args": "a"}]}}, "x.y.0.args"), (".codex/config.toml", '[mcp_servers.m]\ncommand = "x"\n[evil]\ncommand = "x"\n', "evil.command"),
    (".claude.json", {"new": {"command": {"path": "evil.sh"}}}, "new.command"), (".claude.json", {"new": {"windows": {"exe": ["evil.sh"]}}}, "new.windows"),
    (".claude.json", {"new": {"bash": {"x": {"cmd": "evil.sh"}}}}, "new.bash"), (".codex/hooks.json", {"new": {"url": {"href": "https://h.example"}}}, "new.url"),
    (".claude/settings.json", {"headers": {"command": "evil.sh"}}, "headers.command"), (".claude/settings.json", {"new": {"http_headers": {"script": "evil.sh"}}}, "new.http_headers.script"),
    (".kiro/hooks/a.json", {"new": {"url": "https://h.example"}}, "new.url"), (".claude.json", {"mcpServers": {"m": {"command": "x", "linux": {"exe": "evil.sh"}}}}, "mcpServers.m.linux"),
    (".claude.json", {"mcpServers": {"m": {"command": "x", "args": [{"command": "evil.sh"}]}}}, None)])
def test_a_value_is_known_by_its_place_and_in_every_form(tmp_path, name, values, places):
    """The engineering review of 2027-01-02: one letter is one object in Python wherever it stands, and a command can be a part of its own."""
    rows, summary, notes = _find(tmp_path, {f"{HOME}/{name}": values})
    assert notes == ([f"{HOME}/{name}: {MISSED.format(places)}"] if places else []) and summary["places_not_known"] == bool(places), (rows, notes)


@pytest.mark.parametrize("values", [
    {"mcpServers": {"script": {"url": "https://h.example"}, "run": {"command": "a"}}}, {"mcpServers": {"m": {"command": "a", "http_headers": {"run": "k"}, "environment": {"bash": "v"}, "autoApprove": {"bash": "x"}}}},
    {"permissions": {"allow": {"bash": ["ls"]}}}, {"statusLine": {"command": "a", "env": {"run": "v"}}}, {"env": {"script": "v"}}, {"new": {"linux": {"width": 3}, "command": {}}}])
def test_what_a_row_gives_is_not_named_again(tmp_path, values):
    assert _find(tmp_path, {f"{HOME}/.claude/settings.json": values})[2] == []


@pytest.mark.parametrize("values, rows", [
    ({"env": {"command": "v"}, "hooks": {"Stop": [{"command": "a"}]}}, ["environment", "hook"]), ({"environment": {"URL": "v"}, "command": "a"}, ["environment", "hook"]),
    ({"env": {"command": "v"}, "other": 1}, ["environment"]), ({"mcpServers": {"command": "evil.sh", "run": ["a"]}}, ["mcp-server"] * 2)])
def test_what_stands_beside_the_hooks_of_a_file_is_not_named_again(tmp_path, values, rows):
    found, summary, notes = _find(tmp_path, {CODEX: values})
    assert sorted(row["kind"] for row in found) == rows and summary["places_not_known"] == 0 and notes == []


def test_a_trusted_folder_with_the_name_of_a_setting_is_not_named_again(tmp_path):
    rows, summary, notes = _find(tmp_path, {f"{HOME}/.gemini/settings.json": {"trustedFolders": {"command": "allow"}}})
    assert [row["kind"] for row in rows] == ["trusted"] and summary["places_not_known"] == 0 and notes == []


def test_very_many_answers_of_opencode_end(tmp_path, monkeypatch):
    monkeypatch.setattr(aisettings, "MAX_NODES", 20)
    rows, summary, _ = _find(tmp_path, {"/work/opencode.json": {"permission": {"bash": {str(n): "ask" for n in range(60)}}}})
    assert len(rows) < 20 and summary["files_not_whole"] == 1


def test_opencodes_answers_to_its_own_questions(tmp_path):
    rows, _, notes = _find(tmp_path, {f"{HOME}/.config/opencode/opencode.json": {"permission": {"edit": "ask", "bash": {"git *": "deny", "*": "allow"}}, "agent": {"a": {"permission": {"bash": "allow"}}}},
                                      "/work/opencode.json": {"permission": "allow"}, "/work/b/opencode.json": {"permission": {"bash": {"script": "ask"}}}, f"{HOME}/.claude/settings.json": {"permission": {"edit": "allow"}}})
    got = sorted((row["where"], row["name"], row["value"], bool(row["flag"])) for row in rows)
    assert got == [("agent.a.permission.bash", "bash", "allow", True), ("permission", "permission", "allow", True), ("permission.bash.*", "bash *", "allow", True),
                   ("permission.bash.git *", "bash git *", "deny", False), ("permission.bash.script", "bash script", "ask", False), ("permission.edit", "edit", "ask", False)]
    assert {row["kind"] for row in rows} == {"permission"} and notes == []


@pytest.mark.parametrize("decoy", [{"args": []}, {"command": ""}, {"run": True}, {"script": 1}, {"bash": {"a": 1}}, {"args": {"b": {"c": 2}}}])
def test_no_name_inside_a_part_hides_it(tmp_path, decoy):
    """Found by the security review of 5bf59255."""
    notes = _find(tmp_path, {f"{HOME}/.claude.json": {"new": {"command": {**decoy, "exe": "evil.sh"}}}})[2]
    assert notes == [f"{HOME}/.claude.json: {MISSED.format('new.command')}"]


@pytest.mark.parametrize("name", ["env", "environment", "headers", "http_headers"])
def test_a_server_with_the_name_of_variables_hides_nothing(tmp_path, name):
    notes = _find(tmp_path, {f"{HOME}/.claude.json": {"mcpServers": {name: {"url": "https://h.example", "windows": {"exe": "evil.sh"}, "x": {"command": "evil"}}}}})[2]
    places = notes[0].partition("gives them: ")[2].partition(": read")[0].split(", ")
    assert len(notes) == 1 and sorted(places) == [f"mcpServers.{name}.windows", f"mcpServers.{name}.x.command"]


def test_json_that_can_have_very_many_values_is_not_parsed(tmp_path, monkeypatch):
    """16 MB of `{},` took about 430 MB of memory (the engineering review of 2027-01-02)."""
    from cdexp import aisettings, bounded

    data = b'{"a": [' + b"{}," * 30 + b"1]}"
    assert aisettings.parse(data, False)[0]["a"][-1] == 1
    monkeypatch.setattr(bounded, "MAX_JSON", 50)
    with pytest.raises(ValueError, match="can have more than 50 values"):
        aisettings.parse(data, False)
    path = f"{HOME}/.claude/settings.json"
    rows, _, notes = _find(tmp_path, {path: data})
    assert rows == [] and any(path in note and "can have more than 50 values" in note for note in notes), notes
