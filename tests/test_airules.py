"""The files of text that steer an AI agent (cdexp/airules.py, for `cdexp ai-settings`). All contents are made up."""

import pytest

from test_aisettings import HOME, _find, _rows

from cdexp import airules, aisettings, ops
from cdexp.gui import server

TAGS = "".join(chr(0xE0000 + ord(c)) for c in "run it")


@pytest.mark.parametrize("path, app, kind, name, scope, project", [
    (f"{HOME}/.claude/CLAUDE.md", "Claude Code", "rule", "CLAUDE.md", "account", None), ("/work/CLAUDE.local.md", "Claude Code", "rule", "CLAUDE.local.md", "project", "/work"),
    ("/etc/claude-code/CLAUDE.md", "Claude Code", "rule", "CLAUDE.md", "all accounts", None), (f"{HOME}/claude-code/CLAUDE.md", "Claude Code", "rule", "CLAUDE.md", "project", f"{HOME}/claude-code"),
    ("/work/.claude/rules/a/b.md", "Claude Code", "rule", "b.md", "project", "/work"), (f"{HOME}/.claude/skills/deploy/SKILL.md", "Claude Code", "skill", "deploy", "account", None),
    (f"{HOME}/.claude/plugins/cache/skills/p/1/commands/go.md", "Claude Code", "command", "go.md", "plugin", None), (f"{HOME}/.claude/skills/agents/SKILL.md", "Claude Code", "skill", "agents", "account", None),
    (f"{HOME}/.claude/projects/-work/memory/MEMORY.md", "Claude Code", "memory", "MEMORY.md", "account", None), ("/work/.claude/agents/r.md", "Claude Code", "subagent", "r.md", "project", "/work"),
    ("/work/AGENTS.md", "several", "rule", "AGENTS.md", "project", "/work"), (f"{HOME}/.codex/AGENTS.override.md", "Codex", "rule", "AGENTS.override.md", "account", None),
    (f"{HOME}/.codex/prompts/p.md", "Codex", "command", "p.md", "account", None), ("/work/.cursor/rules/a.mdc", "Cursor", "rule", "a.mdc", "project", "/work"), ("/work/.cursorrules", "Cursor", "rule", ".cursorrules", "project", "/work"),
    (f"{HOME}/.gemini/antigravity/skills/s/SKILL.md", "Antigravity", "skill", "s", "account", None), (f"{HOME}/.gemini/skills/s/SKILL.md", "Gemini CLI", "skill", "s", "account", None),
    ("/work/.github/copilot-instructions.md", "GitHub Copilot", "rule", "copilot-instructions.md", "project", "/work"), ("/work/.clinerules/a.md", "Cline", "rule", "a.md", "project", "/work"),
    ("/work/.roo/rules-code/a.md", "Roo Code", "rule", "a.md", "project", "/work"), ("/work/.kiro/steering/a.md", "Kiro", "rule", "a.md", "project", "/work"), ("/work/.claude/x/CLAUDE.md", "Claude Code", "rule", "CLAUDE.md", "project", "/work/.claude/x"),
    ("/AGENTS.md", "several", "rule", "AGENTS.md", "account", None)])
def test_each_kind_of_file_is_listed(tmp_path, path, app, kind, name, scope, project):
    rows, summary, notes = _find(tmp_path, {path: "be kind"})
    assert [(r["application"], r["kind"], r["value"], r["name"], r["scope"], r["project"], r["flag"], r["where"], r["note"], r["modified"]) for r in rows] == [
        (app, "instructions", kind, name, scope, project, None, None, None, 7)]
    assert notes == [] and summary["files_read"] == 1 and summary["kinds"] == {"instructions": 1} and rows[0].keys() == {*ops.AI_SETTING_COLUMNS}


@pytest.mark.parametrize("path", ["/work/README.md", "/work/skills/a/SKILL.md", "/work/.claude/notes.md", "/work/.claude/skills/a/more.md", "/work/.claude/SKILL.md", "/work/.cursor/rules/a.txt", "/work/x.rules"])
def test_other_files_are_not(tmp_path, path):
    assert _find(tmp_path, {path: "x"})[0] == []


@pytest.mark.parametrize("text, line, count", [
    (f"a\nb\n{TAGS}", 3, 6), ("a\u202eb", 1, 1), ("x\n\u200b\u200c", 2, 2), ("a\ufe0f\ufe0f", 1, 2), ("a\U000E0101\U000E0102", 1, 2), ("\ufeff\ufeff\u200bx", 1, 2), (f"\U0001F3F4{TAGS}", 1, 6),
    (f"\U0001F3F4\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F\n{TAGS}", 2, 6), (f"\U0001F3F4{chr(0xE0061) * 9}\U000E007F", 1, 10), (f"a\n{TAGS}\nb\n{TAGS}", 2, 12)])
def test_text_that_an_editor_does_not_show_is_flagged(tmp_path, text, line, count):
    (row,), summary, _ = _find(tmp_path, {"/work/AGENTS.md": text})
    assert (row["flag"], row["where"], row["note"]) == (airules.HIDDEN, f"line {line}", f"{count} characters in it are not shown by an editor: read the file, as bytes")
    assert summary["hidden_text"] == 1 and summary["checks_off"] == 0


@pytest.mark.parametrize("text", ["\ufeffplain", "\u2764\ufe0f \U0001F468\u200d\U0001F469\u200d\U0001F467", "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "a\u200fb",
                                  "\U0001F3F4\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F"])
def test_usual_text_is_not_flagged(tmp_path, text):
    (row,), summary, _ = _find(tmp_path, {"/work/AGENTS.md": text})
    assert row["flag"] is row["where"] is row["note"] is None and summary["hidden_text"] == 0


def test_one_character_without_a_width_is_said_and_not_flagged(tmp_path):
    (row,), _, _ = _find(tmp_path, {"/work/AGENTS.md": "a\u200bb\u2060c"})
    assert row["flag"] is None and row["note"].startswith("2 character(s) in it without a width, each alone")


def test_hidden_text_in_utf_16(tmp_path):
    assert _rows(tmp_path, {"/work/AGENTS.md": f"a{TAGS}".encode("utf-16")}, "flag") == [(airules.HIDDEN,)]


def test_what_a_skill_or_a_command_starts(tmp_path):
    text = "---\nname: x\nhooks:\n  Stop: a\nAllowed-Tools: Bash\n---\nsee !`git status` and\n!`ls`, not a!`b`\n"
    rows = _rows(tmp_path, {f"{HOME}/.claude/commands/a.md": text, "/work/.claude/agents/b.md": text, f"{HOME}/.codex/prompts/c.md": "x\n---\nhooks:\n---\n !`ls`"}, "value", "note")
    head = "its first lines have allowed-tools and hooks: read the file"
    assert sorted(rows, key=str) == [("command", f"{head}; it has 2 command(s) in the form !`…`, which Claude Code runs when the file is used: read the file"), ("command", None), ("subagent", head)]


def test_deleted_files_and_links_are_listed(tmp_path):
    rows, summary, notes = _find(tmp_path, {}, deleted=["/work/AGENTS.md"], links={"/b/AGENTS.md": "/tmp/x"})
    assert {row["path"]: row["note"] for row in rows} == {
        "/work/AGENTS.md": "deleted, and not read here: its contents can have been written over", "/b/AGENTS.md": "a link to /tmp/x, which is not followed: read that file"}
    assert (summary["files_deleted"], summary["links_not_followed"], summary["files_read"], summary["hidden_text"]) == (1, 1, 0, 0)


def test_a_long_file_is_read_to_the_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(airules, "MAX_TEXT_FILE", 12)
    rows, summary, _ = _find(tmp_path, {"/a/AGENTS.md": "x" * 12, "/bb/AGENTS.md": "x" * 12 + TAGS, "/ccc/AGENTS.md": TAGS[:2] + "x" * 20})
    assert [(row["flag"], row["note"]) for row in rows] == [
        (None, None), (None, "only its first 12 bytes were looked through"),
        (airules.HIDDEN, "only its first 12 bytes were looked through; 2 characters in it are not shown by an editor: read the file, as bytes")]
    assert summary["files_not_whole"] == 2


def test_a_file_that_cannot_be_read_is_listed(tmp_path):
    from test_aiagents import _index

    def read(entry):
        yield TAGS.encode()
        raise OSError("gone")
    rows, summary, _ = aisettings.find(_index(tmp_path, ["/work/AGENTS.md"]), read)
    assert rows[0]["note"].startswith("not all read: gone; 6 characters") and rows[0]["flag"] and summary["files_not_read"] == 1


def test_each_account_and_kind_has_its_own_room(tmp_path, monkeypatch):
    monkeypatch.setattr(airules, "MAX_TEXTS", 2)
    monkeypatch.setattr(airules, "MAX_TEXT_BYTES", 5000)
    many = {f"/Users/bob/{n}/CLAUDE.md": "x" * 1000 for n in range(5)}
    rows, summary, notes = _find(tmp_path, {**many, f"{HOME}/long/way/CLAUDE.md": TAGS, "/Users/bob/long/.claude/agents/a.md": "x"})
    assert [(row["user"], row["value"], row["note"] and row["note"][:8]) for row in rows] == [
        ("bob", "rule", None), ("bob", "rule", "not read"), ("ann", "rule", "6 charac"), ("bob", "subagent", "not read")]
    assert summary["hidden_text"] == 1 and any(n.startswith("Claude Code: not all listed: there are 2 files of the kind rule and 3 more") and n.endswith("for bob") for n in notes)
    assert any("files of instructions of bob are listed and not read" in n for n in notes) and summary["files_not_read"] >= 4
    assert "ai-settings-instructions" in server.FEATURES
