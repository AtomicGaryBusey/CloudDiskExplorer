"""The files of text that steer an AI agent at every session, or when they are used: rules, skills, commands, subagents and memory (for `cdexp ai-settings`).

They are found by their names and folders. A row says that the file is there, and if it has text that an editor does not show: an attacker can
put an instruction in such a file that its owner does not see. What the file says is not given (docs/design/ai-agents.md)."""

from __future__ import annotations

import re
from collections import Counter

from . import bounded
from .aiagents import account_of
from .hiddentext import HIDDEN, hidden
from .unread import words

MAX_TEXT_FILE = 1 << 20         # bytes of one file that are looked through
MAX_TEXT_BYTES = 64 << 20       # of the files of one app in one account
MAX_TEXTS = 2_000               # files of one app, kind and account
MAX_ALL_TEXTS = 20_000          # and of all of them
MAX_ALL_BYTES = 512 << 20
MAX_GROUPS = 2_000              # apps, kinds and accounts

# a folder of an app, in an account's folder or in a project
FOLDERS = {
    ".claude": "Claude Code", ".codex": "Codex", ".agents": "several", ".cursor": "Cursor", ".gemini": "Gemini CLI", ".grok": "Grok Build", ".kimi-code": "Kimi Code",
    ".vibe": "Mistral Vibe", ".qwen": "Qwen Code", ".zcode": "ZCode", ".copilot": "GitHub Copilot CLI", ".github": "GitHub Copilot", ".opencode": "OpenCode", "opencode": "OpenCode",
    ".windsurf": "Windsurf", "windsurf": "Windsurf", ".devin": "Windsurf", ".kiro": "Kiro", ".amazonq": "Amazon Q", ".roo": "Roo Code", ".trae": "Trae", ".clinerules": "Cline",
    ".cline": "Cline", "cline": "Cline", ".continue": "Continue"}
# and the folders in it
KINDS = {"rules": "rule", "steering": "rule", "instructions": "rule", "commands": "command", "command": "command", "prompts": "command", "workflows": "command",
         "agents": "subagent", "agent": "subagent", "memory": "memory", "memories": "memory", "skills": "skill", "skill": "skill"}
WRITTEN = {                     # as the apps write them: `collect` goes by it on ext
    "CLAUDE.md": "Claude Code", "CLAUDE.local.md": "Claude Code", "AGENTS.md": "several", "AGENTS.override.md": "Codex", "GEMINI.md": "Gemini CLI", "QWEN.md": "Qwen Code",
    ".cursorrules": "Cursor", ".windsurfrules": "Windsurf", ".clinerules": "Cline", ".roorules": "Roo Code", ".rules": "Zed", ".goosehints": "Goose", "copilot-instructions.md": "GitHub Copilot"}
NAMES = {name.lower(): app for name, app in WRITTEN.items()}
OWN = {"claude": "Claude Code", "agents": "several", "gemini": "Gemini CLI", "qwen": "Qwen Code"}      # and with a word more in the name, as AGENTS.local.md
# a folder whose name is a usual word is the app's only where the app has it
INSIDE = {"opencode": {".config", "etc", "programdata", "roaming", "local", "application support"}, "windsurf": {".codeium", "etc", "programdata", "application support"}}
ALL_ACCOUNTS = {"claudecode", "claude-code"}            # folders of an administrator's CLAUDE.md
PLUGINS = {"plugins", "extensions", "marketplaces", "installed-plugins"}

_HEAD = re.compile(r"\s*---[ \t]*\r?\n(.*?)^(?:---|\.\.\.)[ \t]*\r?$", re.S | re.M)
_IN_HEAD = re.compile(r"^(allowed-tools|hooks)[ \t]*:", re.M | re.I)
_RUN = re.compile(r"!`[^`\n]+`")                 # whatever is before it: which characters can be there is the app's to say


_WORDS = re.compile(rb"[a-z ]{2}")              # usual in a text of single bytes, and in no text of UTF-16
_CHANCE = re.compile(rb"\xc2[\x80-\x9f\xad]|\xcd\x8f|\xd8\x9c")      # a letter of UTF-16 can have these two bytes, as some of Korean
_LOW = bytes(n for n in range(32) if n != 10) + b"\x7f"


def patterns() -> list[str]:
    """The patterns of `collect` for these files. Of a skill all is taken: its programs are beside its text."""
    found = [f"/**/{name}" for name in WRITTEN] + ["/**/CLAUDE.*.md", "/**/AGENTS.*.md", "/**/GEMINI.*.md", "/**/QWEN.*.md", "/**/.clinerules/**/*.md", "/**/Cline/Rules/**/*.md"]
    for folder in FOLDERS:
        for name, kind in KINDS.items():
            found += [f"/**/{folder}/**/{name}/**"] if kind == "skill" else [f"/**/{folder}/**/{name}/**/*.md", f"/**/{folder}/**/{name}/**/*.mdc"]
        found.append(f"/**/{folder}/**/rules-*/**/*.md")
    return found


def _what(path: str) -> tuple[str, str, int] | None:
    """(the app, the kind of file, how many names of the path are before the app's own part)."""
    parts = path.split("/")
    low = [part.lower() for part in parts]
    name, last = low[-1], len(low) - 1
    if name in NAMES:
        return NAMES[name], "rule", last - 1 if low[last - 1] in FOLDERS else last
    if not name.endswith((".md", ".mdc")):
        return None
    own = name.split(".")
    if len(own) == 3 and own[0] in OWN and own[2] == "md":
        return OWN[own[0]], "rule", last - 1 if low[last - 1] in FOLDERS else last
    for at in range(last - 2, max(last - 5, -1), -1):           # OpenClaw's folder of work can have a whole project in it: only its own files
        if low[at].startswith(".openclaw") and low[at + 1].startswith("workspace"):
            kind = "rule" if at == last - 2 else "memory" if low[at + 2:last] == ["memory"] else "skill" if low[at + 2] == "skills" and name == "skill.md" else None
            if kind:
                return "OpenClaw", kind, at
    skill, kinds, plugin = False, [], False
    for at in range(last - 1, -1, -1):          # each folder of an app: a folder with such a name inside another must not hide what is there
        part = low[at]
        if part in FOLDERS and (part not in INSIDE or low[at - 1] in INSIDE[part]) and (part != "cline" or low[at + 1] in ("rules", "workflows")):
            # the folder of a plugin can have any name, so there the last one counts. With `skill` alone it is a file that a skill has beside its own
            kind = "skill" if skill and name == "skill.md" else kinds[0 if plugin else -1] if kinds else "rule" if part == ".clinerules" else None
            if kind:
                return "Antigravity" if part == ".gemini" and low[at + 1].startswith("antigravity") else FOLDERS[part], kind, at
        plugin |= part in PLUGINS
        if kind := KINDS.get("rules" if part.startswith("rules-") else part):
            skill |= kind == "skill"
            kinds += [kind] if kind != "skill" else []
    return None


def _said(path: str, text: str) -> list[str]:
    """What a file starts or allows, by its form. It does not go by the kind in the row: a folder can have a name that two kinds or two apps have."""
    said, text = [], text.removeprefix("\ufeff")
    head = _HEAD.match(text)
    if head and (names := sorted({m[1].lower() for m in _IN_HEAD.finditer(head[1])})):
        said.append(f"its first lines have {' and '.join(names)}: read the file")
    if "/.claude/" in path.lower() and (runs := sum(1 for _ in _RUN.finditer(text))):
        said.append(f"it has {runs} command(s) in the form !`…`, which Claude Code runs when such a file is used as a command or a skill: read the file")
    return said


def _decoded(data: bytes) -> list[str]:
    """The text, as UTF-8, and as UTF-16 where it has that mark: another program can pass over the mark. Half of the bytes of such a text
    look like control characters, so the first reading is then without them."""
    if data[:2] not in (b"\xff\xfe", b"\xfe\xff"):
        return [data.decode("utf-8", "replace")]
    try:
        plain = b"\0" not in data and bool(data[2:].decode("utf-8"))
    except UnicodeDecodeError:
        plain = False
    # a false mark before a text in single bytes: its control characters are real. One part of the file can be so, and the next not
    parts = [data[2:]] if plain else [part if len(_WORDS.findall(part)) * 5 > len(part) else _CHANCE.sub(b"", part.translate(None, _LOW)) for part in (data[at:at + 64] for at in range(2, len(data), 64))]
    return [b"".join(parts).decode("utf-8", "replace"), data.decode("utf-16", "replace")]


def find(index, read, finder, notes) -> tuple[list[dict], Counter]:
    """(a row for each file, counts). `read(entry)` gives a file in pieces, `finder` is aiagents.Finder."""
    places, past = bounded.Table(MAX_GROUPS), 0
    for entry_id, path in index.db.execute(
            "SELECT id, path FROM entries WHERE kind IN ('file', 'symlink') AND (name LIKE '%.md' OR name LIKE '%.mdc' OR name LIKE '.%rules' OR name LIKE '.goosehints') ORDER BY deleted, length(path), path"):
        if what := _what(path):
            app, kind, at = what
            key = app, kind, account_of(path)
            if key in places or places.put(key, bounded.Capped(MAX_TEXTS)):
                places[key].add((entry_id, at))
            else:
                past += 1
    left = MAX_ALL_TEXTS
    rows, count, used, unread = [], Counter(), Counter(), Counter()
    for (app, kind, user), found in places.items():
        if found.more():
            notes.append(f"{app}: not all listed: there are {len(found)} files of the kind {kind}{found.more()}" + (f", for {user}" if user else ""))
            count["not_read"] += found.dropped
        for entry_id, at in found:
            if not left:
                past += 1
                continue
            left -= 1
            entry = index.db.execute("SELECT * FROM entries WHERE id = ?", (entry_id,)).fetchone()
            path, said, flag, line = entry["path"], [], None, None
            if entry["deleted"]:
                count["deleted"] += 1
                said.append("deleted, and not read here: its contents can have been written over")
            elif entry["kind"] == "symlink":
                count["links"] += 1
                said.append(f"a link to {(entry['link'] or '?')[:500]}, which is not followed: read that file")
            elif used[app, user] >= MAX_TEXT_BYTES or used.total() >= MAX_ALL_BYTES:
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
                texts = _decoded(bytes(data))
                flag, line, note = max(map(hidden, texts), key=lambda one: (one[0] is not None, one[2] is not None))
                said += [note] if note else []
                said += dict.fromkeys(one for text in texts for one in _said(path, text))
                count["hidden"] += flag is not None
            parts = path.split("/")
            base = "/".join(parts[:at])
            low = [part.lower() for part in parts[:-1]]          # below a folder of an app or an editor: a project can be in a folder with such a name too
            inside = next((n for n, part in enumerate(low) if part[:1] == "." or part in FOLDERS), len(low))
            scope = ("plugin" if PLUGINS.intersection(low[inside:]) else "all accounts" if user is None and parts[at - 1].lower() in ALL_ACCOUNTS else
                     "account" if finder._home(base) else "project")
            rows.append({"application": app, "kind": "instructions", "user": user, "scope": scope, "project": (base or "/") if scope == "project" else None, "event": None,
                         "name": parts[-2] if kind == "skill" else parts[-1], "command": None, "address": None, "variables": None, "value": kind, "flag": flag, "path": path,
                         "where": f"line {line}" if line else None, "modified": entry["mtime"], "note": "; ".join(said) or None})
    if past:
        count["not_read"] += past
        notes.append(f"{past} files of instructions are not listed: there are too many, or in too many accounts")
    for (app, user), number in unread.items():
        count["not_read"] += number
        notes.append(f"{app}: {number} files of instructions{f' of {user}' if user else ''} are listed and not read: {MAX_TEXT_BYTES} bytes of them, or {MAX_ALL_BYTES} of all, were read already")
    return rows, count
