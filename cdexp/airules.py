"""The files of text that steer an AI agent at every session, or when they are used: rules, skills, commands, subagents and memory (for `cdexp ai-settings`).

They are found by their names and folders. A row says that the file is there, and if it has text that an editor does not show: an attacker can
put an instruction in such a file that its owner does not see. What the file says is not given (docs/design/ai-agents.md)."""

from __future__ import annotations

import re
from collections import Counter

from . import bounded
from .aiagents import account_of
from .unread import words

MAX_TEXT_FILE = 1 << 20         # bytes of one file that are looked through
MAX_TEXT_BYTES = 64 << 20       # of the files of one app in one account
MAX_TEXTS = 2_000               # files of one app, kind and account

HIDDEN = "hidden text: it has characters that an editor does not show"

# a folder of an app, in an account's folder or in a project
FOLDERS = {
    ".claude": "Claude Code", ".codex": "Codex", ".agents": "several", ".cursor": "Cursor", ".gemini": "Gemini CLI", ".grok": "Grok Build", ".kimi-code": "Kimi Code",
    ".vibe": "Mistral Vibe", ".qwen": "Qwen Code", ".zcode": "ZCode", ".copilot": "GitHub Copilot CLI", ".github": "GitHub Copilot", ".opencode": "OpenCode", "opencode": "OpenCode",
    ".windsurf": "Windsurf", "windsurf": "Windsurf", ".devin": "Windsurf", ".kiro": "Kiro", ".amazonq": "Amazon Q", ".roo": "Roo Code", ".trae": "Trae", ".clinerules": "Cline",
    ".cline": "Cline", "cline": "Cline", ".continue": "Continue"}
# and the folders in it
KINDS = {"rules": "rule", "steering": "rule", "instructions": "rule", "commands": "command", "command": "command", "prompts": "command", "workflows": "command",
         "agents": "subagent", "agent": "subagent", "memory": "memory", "memories": "memory", "skills": "skill", "skill": "skill"}
NAMES = {
    "claude.md": "Claude Code", "claude.local.md": "Claude Code", "agents.md": "several", "agents.override.md": "Codex", "gemini.md": "Gemini CLI", "qwen.md": "Qwen Code",
    ".cursorrules": "Cursor", ".windsurfrules": "Windsurf", ".clinerules": "Cline", ".roorules": "Roo Code", "copilot-instructions.md": "GitHub Copilot"}
ALL_ACCOUNTS = {"claudecode", "claude-code"}            # folders of an administrator's CLAUDE.md
PLUGIN = re.compile(r"/(?:plugins|extensions|marketplaces|installed-plugins)/", re.I)

# a flag of England, Scotland or Wales is written with the same characters as hidden text
_FLAG = re.compile("\U0001F3F4[\U000E0030-\U000E0039\U000E0061-\U000E007A]{3,6}\U000E007F")
# no language and no emoji needs these, or so many of them together
_HIDES = re.compile("[\U000E0000-\U000E007F]+|[\u202a-\u202e\u2066-\u2069]+|[\u200b-\u200d\u2060-\u2064\ufeff\u180e]{2,}|[\ufe00-\ufe0f\U000E0100-\U000E01EF]{2,}")
_ALONE = re.compile("[\u200b\u2060-\u2064\ufeff\u180e\U000E0100-\U000E01EF]")
_HEAD = re.compile(r"---[ \t]*\r?\n(.*?)^---[ \t]*\r?$", re.S | re.M)
_IN_HEAD = re.compile(r"^(allowed-tools|hooks)[ \t]*:", re.M | re.I)
_RUN = re.compile(r"(?:^|(?<=\s))!`[^`\n]+`")


def _what(path: str) -> tuple[str, str, int] | None:
    """(the app, the kind of file, how many names of the path are before the app's own part)."""
    parts = path.split("/")
    low = [part.lower() for part in parts]
    name = low[-1]
    at = next((i for i in range(len(low) - 2, -1, -1) if low[i] in FOLDERS), None)
    if name in NAMES:
        return NAMES[name], "rule", at if at is not None and at == len(low) - 2 else len(low) - 1
    if at is None or not name.endswith((".md", ".mdc")):
        return None
    inside = [KINDS[part.partition("-")[0] if part.startswith("rules-") else part] for part in low[at + 1:-1] if part in KINDS or part.startswith("rules-")]
    if name == "skill.md":
        kind = "skill" if "skill" in inside else None
    else:
        kind = inside[-1] if inside else "rule" if low[at] == ".clinerules" else None
        kind = None if kind == "skill" else kind         # a file that a skill has beside its own
    if kind is None:
        return None
    return "Antigravity" if low[at] == ".gemini" and low[at + 1].startswith("antigravity") else FOLDERS[low[at]], kind, at


def hidden(text: str) -> tuple[str | None, int | None, str | None]:
    """(the flag, the line of the first hidden text, a note)."""
    text = text.removeprefix("\ufeff")
    plain = _FLAG.sub(lambda m: " " * len(m[0]), text)
    count, first = 0, None
    for found in _HIDES.finditer(plain):
        count += len(found[0])
        first = found.start() if first is None else first
    if count:
        return HIDDEN, text.count("\n", 0, first) + 1, f"{count} characters in it are not shown by an editor: read the file, as bytes"
    alone = sum(1 for _ in _ALONE.finditer(plain))
    return None, None, f"{alone} character(s) in it without a width, each alone: a text that was copied often has some" if alone else None


def _said(app: str, kind: str, text: str) -> list[str]:
    """What a file starts or allows, by its form."""
    said = []
    head = _HEAD.match(text.removeprefix("\ufeff"))
    if head and (names := sorted({m[1].lower() for m in _IN_HEAD.finditer(head[1])})):
        said.append(f"its first lines have {' and '.join(names)}: read the file")
    if app == "Claude Code" and kind in ("command", "skill") and (runs := sum(1 for _ in _RUN.finditer(text))):
        said.append(f"it has {runs} command(s) in the form !`…`, which Claude Code runs when the file is used: read the file")
    return said


def _decoded(data: bytes) -> str:
    return data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")


def find(index, read, finder, notes) -> tuple[list[dict], Counter]:
    """(a row for each file, counts). `read(entry)` gives a file in pieces, `finder` is aiagents.Finder."""
    places: dict = {}
    for entry_id, path in index.db.execute(
            "SELECT id, path FROM entries WHERE kind IN ('file', 'symlink') AND (name LIKE '%.md' OR name LIKE '%.mdc' OR name LIKE '.%rules') ORDER BY deleted, length(path), path"):
        if what := _what(path):
            app, kind, at = what
            places.setdefault((app, kind, account_of(path)), bounded.Capped(MAX_TEXTS)).add((entry_id, at))
    rows, count, used, unread = [], Counter(), Counter(), Counter()
    for (app, kind, user), found in places.items():
        if found.more():
            notes.append(f"{app}: not all listed: there are {len(found)} files of the kind {kind}{found.more()}" + (f", for {user}" if user else ""))
            count["not_read"] += found.dropped
        for entry_id, at in found:
            entry = index.db.execute("SELECT * FROM entries WHERE id = ?", (entry_id,)).fetchone()
            path, said, flag, line = entry["path"], [], None, None
            if entry["deleted"]:
                count["deleted"] += 1
                said.append("deleted, and not read here: its contents can have been written over")
            elif entry["kind"] == "symlink":
                count["links"] += 1
                said.append(f"a link to {(entry['link'] or '?')[:500]}, which is not followed: read that file")
            elif used[app, user] >= MAX_TEXT_BYTES:
                unread[app, user] += 1
                said.append("not read")
            else:
                used[app, user] += 4096         # what opening one costs, however small it is
                data, more = bytearray(), False
                try:
                    for piece in read(entry):
                        used[app, user] += len(piece)
                        data += piece[:MAX_TEXT_FILE + 1 - len(data)]
                        if more := len(data) > MAX_TEXT_FILE:
                            break
                except (Exception, RecursionError) as exc:
                    count["not_read"] += 1
                    said.append(f"not all read: {words(exc)[:200]}")
                else:
                    count["read"] += 1
                    count["not_whole"] += more
                    if more:
                        said.append(f"only its first {MAX_TEXT_FILE} bytes were looked through")
                text = _decoded(bytes(data))
                flag, line, note = hidden(text)
                said += [note] if note else []
                said += _said(app, kind, text)
                count["hidden"] += flag is not None
            parts = path.split("/")
            base = "/".join(parts[:at])
            scope = ("plugin" if PLUGIN.search(path) else "all accounts" if user is None and parts[at - 1].lower() in ALL_ACCOUNTS else
                     "account" if finder._home(base) else "project")
            rows.append({"application": app, "kind": "instructions", "user": user, "scope": scope, "project": (base or "/") if scope == "project" else None, "event": None,
                         "name": parts[-2] if kind == "skill" else parts[-1], "command": None, "address": None, "variables": None, "value": kind, "flag": flag, "path": path,
                         "where": f"line {line}" if line else None, "modified": entry["mtime"], "note": "; ".join(said) or None})
    for (app, user), number in unread.items():
        count["not_read"] += number
        notes.append(f"{app}: {number} files of instructions{f' of {user}' if user else ''} are listed and not read: {MAX_TEXT_BYTES} bytes of them were read already")
    return rows, count
