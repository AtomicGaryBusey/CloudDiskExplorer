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
MAX_ALL_TEXTS = 20_000          # and of all of them
MAX_ALL_BYTES = 512 << 20
MAX_GROUPS = 2_000              # apps, kinds and accounts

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
WRITTEN = {                     # as the apps write them: `collect` goes by it on ext
    "CLAUDE.md": "Claude Code", "CLAUDE.local.md": "Claude Code", "AGENTS.md": "several", "AGENTS.override.md": "Codex", "GEMINI.md": "Gemini CLI", "QWEN.md": "Qwen Code",
    ".cursorrules": "Cursor", ".windsurfrules": "Windsurf", ".clinerules": "Cline", ".roorules": "Roo Code", "copilot-instructions.md": "GitHub Copilot"}
NAMES = {name.lower(): app for name, app in WRITTEN.items()}
ALL_ACCOUNTS = {"claudecode", "claude-code"}            # folders of an administrator's CLAUDE.md
PLUGINS = {"plugins", "extensions", "marketplaces", "installed-plugins"}

# a flag of England, Scotland or Wales is written with the same characters as hidden text
_FLAG = re.compile("\U0001F3F4[\U000E0030-\U000E0039\U000E0061-\U000E007A]{3,6}\U000E007F")
# what has no width, or only changes the character before it: with the two sets in _HIDES, all that Unicode calls Default_Ignorable_Code_Point. Languages and emoji have them one by one; the pair is of emoji that are joined
_THIN = ("\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2060-\u2065\u206a-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8"
         "\U0001BCA0-\U0001BCA3\U0001D173-\U0001D17A\U000E0100-\U000E01EF")
_JOINED = re.compile(f"(?<![{_THIN}])\ufe0f\u200d(?![{_THIN}])")
_HIDES = re.compile(f"[\U000E0000-\U000E00FF\U000E01F0-\U000E0FFF]+|[\u202a-\u202e\u2066-\u2069]+|[{_THIN}]{{2,}}")
# one alone: of no use anywhere, or after a character that no language or sign has it with. A sign of a key (1, # and others) and \u00a9 and \u00ae can have one
_SIGN = "(?<=[0-9#*])\ufe0f\u20e3|(?<=[\u00a9\u00ae])[\ufe0e\ufe0f]"
_IDEOGRAPH = "\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\U00020000-\U0003FFFF"
# as text or as a picture after a sign, and the other forms of letters of Myanmar, of mathematics and of ideographs: no blank is among what is before
_FORM = f"(?<=[\u203c\u2049\u2122-\u27ff\u2900-\u2bff\u3030\u303d\u3297\u3299\U0001F000-\U0001FAFF])[\ufe0e\ufe0f]|(?<=[\u1000-\u109f\u2200-\u22ff{_IDEOGRAPH}])[\ufe00-\ufe02]"
_ALONE = re.compile(f"[\u200b\u2060-\u2065\ufeff\ufff0-\ufff8]|(?<![\u1800-\u18af])[\u180b-\u180f]|(?<![{_IDEOGRAPH}])[\U000E0100-\U000E01EF]|(?!{_SIGN}|{_FORM})[\ufe00-\ufe0f]"
                    f"|(?:(?<=[\0-\u02ff])|\\A)(?!{_SIGN})[{_THIN}]")
_CHOSEN = re.compile(f"(?<=[{_IDEOGRAPH}])[\U000E0100-\U000E01EF]")
_ANY = re.compile(f"[{_THIN}]")
_PAIR = re.compile("(.)([\ufe00-\ufe0f\U000E0100-\U000E01EF])", re.S)
MANY_ALONE = 32                 # so many of them can be a message with a letter between each two
MANY_CHANGED = 16               # characters that have now one form and now another
MANY_FORMS = 8                  # different forms of ideographs in one file: a name or a place needs one or two
_HEAD = re.compile(r"---[ \t]*\r?\n(.*?)^---[ \t]*\r?$", re.S | re.M)
_IN_HEAD = re.compile(r"^(allowed-tools|hooks)[ \t]*:", re.M | re.I)
_RUN = re.compile(r"(?:^|(?<=[\s\ufeff]))!`[^`\n]+`")


def patterns() -> list[str]:
    """The patterns of `collect` for these files. Of a skill all is taken: its programs are beside its text."""
    found = [f"/**/{name}" for name in WRITTEN] + ["/**/.clinerules/**/*.md", "/**/Cline/Rules/**/*.md"]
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
    skill, kinds, plugin = False, [], False
    for at in range(last - 1, -1, -1):          # each folder of an app: a folder with such a name inside another must not hide what is there
        part = low[at]
        if part in FOLDERS:
            # the folder of a plugin can have any name, so there the last one counts. With `skill` alone it is a file that a skill has beside its own
            kind = "skill" if skill and name == "skill.md" else kinds[0 if plugin else -1] if kinds else "rule" if part == ".clinerules" else None
            if kind:
                return "Antigravity" if part == ".gemini" and low[at + 1].startswith("antigravity") else FOLDERS[part], kind, at
        plugin |= part in PLUGINS
        if kind := KINDS.get("rules" if part.startswith("rules-") else part):
            skill |= kind == "skill"
            kinds += [kind] if kind != "skill" else []
    return None


def hidden(text: str) -> tuple[str | None, int | None, str | None]:
    """(the flag, the line of the first hidden text, a note)."""
    text = text.removeprefix("\ufeff")
    plain = _JOINED.sub("..", _FLAG.sub(lambda m: "." * len(m[0]), text))
    count, first = 0, None
    for found in _HIDES.finditer(plain):
        count += len(found[0])
        first = found.start() if first is None else first
    if count:
        return HIDDEN, text.count("\n", 0, first) + 1, f"{count} characters in it are not shown by an editor: read the file, as bytes"
    alone = sum(1 for _ in _ALONE.finditer(plain))
    if alone >= MANY_ALONE:
        return HIDDEN, text.count("\n", 0, _ALONE.search(plain).start()) + 1, f"{alone} characters in it have no width, each alone: read the file, as bytes"
    forms: dict[str, Counter] = {}
    for base, form in _PAIR.findall(plain):
        forms.setdefault(base, Counter())[form] += 1
    chars = Counter(plain) if forms else {}
    changed = {}
    for base, its in forms.items():             # the sign without any is a form too
        number = its.total()
        if number := number if len(its) > 1 else min(number, chars[base] - number):
            changed[base] = number
    if sum(changed.values()) >= MANY_CHANGED:
        first = next(found.start() for found in _PAIR.finditer(plain) if found[1] in changed)
        return HIDDEN, text.count("\n", 0, first) + 1, f"{sum(changed.values())} characters in it choose now one form and now another of the same signs: read the file, as bytes"
    chosen = Counter(found[0] for found in _CHOSEN.finditer(plain))
    if len(chosen) > MANY_FORMS:
        return HIDDEN, text.count("\n", 0, _CHOSEN.search(plain).start()) + 1, f"{chosen.total()} characters in it choose {len(chosen)} different forms of ideographs: read the file, as bytes"
    said = [f"{alone} character(s) in it without a width, each alone: a text that was copied often has some"] if alone else []
    if usual := sum(1 for _ in _ANY.finditer(text)) - alone:
        said.append(f"{usual} character(s) in it have no width or choose the form of a sign, as languages and emoji have them")
    return None, None, "; ".join(said) or None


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
    """The text, as UTF-8, and as UTF-16 where it has that mark: another program can pass over the mark."""
    return [data.decode("utf-8", "replace"), *([data.decode("utf-16", "replace")] if data[:2] in (b"\xff\xfe", b"\xfe\xff") else [])]


def find(index, read, finder, notes) -> tuple[list[dict], Counter]:
    """(a row for each file, counts). `read(entry)` gives a file in pieces, `finder` is aiagents.Finder."""
    places, past = bounded.Table(MAX_GROUPS), 0
    for entry_id, path in index.db.execute(
            "SELECT id, path FROM entries WHERE kind IN ('file', 'symlink') AND (name LIKE '%.md' OR name LIKE '%.mdc' OR name LIKE '.%rules') ORDER BY deleted, length(path), path"):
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
            scope = ("plugin" if PLUGINS.intersection(map(str.lower, parts[:-1])) else "all accounts" if user is None and parts[at - 1].lower() in ALL_ACCOUNTS else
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
