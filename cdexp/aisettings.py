"""What the settings of AI agents start, allow and trust (`cdexp ai-settings`): hooks and other commands that an app runs by itself, MCP
servers, permission checks that are turned off, what is allowed without a question, trusted folders, and addresses that requests are sent to.

Each can start a program or steer an agent at every session, so each is a place of persistence, for a person who attacks with these tools or
through them. Rows have what the file says. That a hook is there does not say that it ran.

A command and an address are given as they are written. Of variables and headers only the names are, as their values are often keys. A prompt
in a hook is text for a model: a row says how long it is, and not what it says (docs/design/ai-agents.md)."""

from __future__ import annotations

import json
import re
import shlex
import tomllib
from collections import Counter
from typing import NamedTuple

from . import bounded, files
from .aiagents import Finder, account_of, like
from .unread import Notes, words

MAX_FILE = 16 << 20             # `.claude.json` of a busy account has some megabytes
MAX_TOML = 1 << 20              # the TOML reader is slow
MAX_FILES = 2_000               # files of one place of the table
MAX_BYTES = 256 << 20           # read for one place of the table
MAX_NODES = 1_000_000           # values of one file looked at
MAX_ROWS = 5_000                # of one file, for each kind: thousands of allowed commands must not push out a hook
MAX_DEPTH = 64
MAX_TEXT = 4_096                # characters of a command, a name or a value
MAX_NAMES = 64                  # variables named in a row

ALL, PROJECT = "all accounts", "project"


class Source(NamedTuple):
    app: str
    tail: str                   # the end of the path: `/` between names, `*` in the last one
    scope: str | None = None    # None: an account's or a project's, by the folder that it is in
    inside: str | None = None   # a part that the path must have, for a file with a common name


S = Source
SOURCES = (
    S("Claude Code", ".claude/settings.json"), S("Claude Code", ".claude/settings.local.json"), S("Claude Code", ".claude.json"),
    S("Claude Code", "ClaudeCode/managed-settings.json", ALL), S("Claude Code", "claude-code/managed-settings.json", ALL),
    S("Claude Code", "managed-settings.d/*.json", ALL), S("Claude Code", "ClaudeCode/managed-mcp.json", ALL), S("Claude Code", "claude-code/managed-mcp.json", ALL),
    S("Claude Code", "hooks/hooks.json", None, "/.claude/plugins/"),
    S("several", ".mcp.json"), S("several", ".agents/mcp.json"),
    S("Claude Desktop", "claude_desktop_config.json"),
    S("Codex", ".codex/config.toml"), S("Codex", ".codex/*.config.toml"), S("Codex", ".codex/hooks.json"), S("Codex", "hooks/hooks.json", None, "/.codex/plugins/"),
    *(S("Codex", f"{folder}/{name}.toml", ALL) for folder in ("etc/codex", "OpenAI/Codex") for name in ("config", "requirements", "managed_config")),
    S("Gemini CLI", ".gemini/settings.json"), S("Gemini CLI", ".gemini/trustedFolders.json"),
    S("Antigravity", ".gemini/antigravity-cli/settings.json"), S("Antigravity", ".gemini/antigravity-cli/hooks.json"),
    S("Antigravity", ".gemini/config/hooks.json"), S("Antigravity", ".gemini/config/mcp_config.json"), S("Antigravity", ".agents/hooks.json"),
    S("Cursor", ".cursor/mcp.json"), S("Cursor", ".cursor/hooks.json"), S("Cursor", ".cursor/cli-config.json"), S("Cursor", ".cursor/permissions.json"),
    S("Cursor", ".cursor/cli.json"), S("Cursor", "Cursor/hooks.json", ALL), S("Cursor", "etc/cursor/hooks.json", ALL),
    S("Cursor", "Cursor/User/settings.json"),
    S("Grok Build", ".grok/config.toml"), S("Grok Build", ".grok/managed_config.toml"), S("Grok Build", ".grok/hooks.json"), S("Grok Build", ".grok/hooks/*.json"),
    S("Grok Build", "etc/grok/managed_config.toml", ALL),
    S("Kimi Code", ".kimi-code/config.toml"), S("Kimi Code", ".kimi-code/mcp.json"),
    S("Mistral Vibe", ".vibe/config.toml"), S("Mistral Vibe", ".vibe/hooks.toml"),
    S("Qwen Code", ".qwen/settings.json"), S("Qwen Code", "QwenCode/settings.json", ALL), S("Qwen Code", "qwen-code/settings.json", ALL),
    S("ZCode", ".zcode/config.json"), S("ZCode", ".zcode/cli/config.json"),
    S("Muse Code", ".config/muse/settings.json"),
    S("GitHub Copilot CLI", ".copilot/mcp-config.json"), S("GitHub Copilot CLI", ".copilot/settings.json"), S("GitHub Copilot CLI", ".copilot/config.json"),
    S("GitHub Copilot CLI", ".copilot/hooks/*.json"), S("GitHub Copilot CLI", ".github/hooks/*.json"), S("GitHub Copilot CLI", ".github/mcp.json"),
    S("GitHub Copilot CLI", "github-copilot/managed-settings.json", ALL), S("GitHub Copilot CLI", "GitHubCopilot/managed-settings.json", ALL),
    S("GitHub Copilot CLI", "policy.d/*.json", ALL, "copilot/"),
    S("Visual Studio Code", "Code/User/mcp.json"), S("Visual Studio Code", "Code/User/settings.json"), S("Visual Studio Code", ".vscode/mcp.json"),
    S("Visual Studio Code", ".vscode/settings.json"), S("Visual Studio Code", "profiles/*/mcp.json", None, "/code/user/"),
    S("LM Studio", ".lmstudio/mcp.json"), S("Bionic", ".lmstudio/apps/bionic/.internal/ng-mcp.json"),
    S("Cline", "cline_mcp_settings.json"), S("Roo Code", "mcp_settings.json", None, "roo"), S("Roo Code", ".roo/mcp.json"),
    S("OpenCode", ".config/opencode/opencode.json"), S("OpenCode", ".config/opencode/opencode.jsonc"), S("OpenCode", "opencode.json", PROJECT), S("OpenCode", "opencode.jsonc", PROJECT),
    S("Windsurf", "windsurf/mcp_config.json"), S("Windsurf", "windsurf/hooks.json"), S("Windsurf", ".windsurf/hooks.json"),
    S("Windsurf", "devin/config.json"), S("Windsurf", ".devin/hooks.v1.json"), S("Windsurf", ".devin/mcp_config.json"),
    S("Kiro", ".kiro/settings/mcp.json"), S("Kiro", ".kiro/hooks/*.json"),
    S("Amazon Q", ".aws/amazonq/mcp.json"), S("Amazon Q", ".amazonq/mcp.json"),
    S("Amp", ".config/amp/settings.json"), S("Amp", ".amp/settings.json"), S("Trae", ".trae/mcp.json"), S("Zed", "zed/settings.json"), S("Zed", ".zed/settings.json"))

SERVERS = {"mcpservers", "mcp_servers", "context_servers"}
SERVERS_IN_MCP_FILE = {"servers"}                           # of VS Code's `mcp.json` and Bionic's `ng-mcp.json`
COMMANDS = ("command", "bash", "powershell", "windows", "linux", "osx", "macos", "commandwindows", "run", "script")
RUNS = {"statusline", "apikeyhelper", "awsauthrefresh", "awscredentialexport", "gcpauthrefresh", "otelheadershelper", "filesuggestion", "notify"}      # an app's own commands
ADDRESS = re.compile(r"(?:^|[._-])(?:base_?url|endpoint|api_?base|https?_?proxy|all_?proxy)$", re.I)
ALLOW = {"permissions.allow", "allowedtools", "permissions.additionaldirectories", "tools.allowed", "allowed_directories", "chat.tools.terminal.autoapprove", "autoapprove", "alwaysallow"}
TRUST = {"trustedfolders", "trustedworkspaces", "trusted_folders", "hastrustdialogaccepted", "trust_level"}
# a setting, and its values that let an agent act without a question; None: the setting is listed and not flagged
CHECKS = {
    "permissions.defaultmode": {"bypasspermissions"}, "skipdangerousmodepermissionprompt": {True}, "enableallprojectmcpservers": {True},
    "disableallhooks": set(), "approval_policy": {"never", "auto-approve"}, "sandbox_mode": {"danger-full-access"}, "approvalmode": {"unrestricted", "yolo"},
    "toolpermission": {"always-proceed"}, "permission_mode": {"always-approve", "bypasspermissions"}, "default_permission_mode": {"yolo", "auto"},
    "defaultpermissionmode": {"bypasspermissions", "allow-all"}, "require_trust": {False}, "bypass_tool_permissions": {True}, "enable_auto_approve": {True},
    "chat.tools.global.autoapprove": {True}, "amp.dangerouslyallowall": {True}, "dangerouslyallowall": {True}, "sandbox.mode": {"disabled", "off"},
    "allownonworkspaceaccess": {True}, "sandbox.enabled": {False}, "security.foldertrust.enabled": {False}}
CHECKS_OFF = "asks less: with this an agent can act without a question, or outside its limits"

_TOKEN = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"?|//[^\n]*|/\*(?:.*?\*/|.*)', re.S)
_COMMA = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"?|,(?=\s*[}\]])', re.S)

_QUOTED = re.compile(r"""\"[^"]*\"|'[^']*'|\.{2,}""")         # what a dot in a line of TOML can be in, other than a key of parts


def parse(data: bytes, toml: bool) -> tuple[object, str | None]:
    """(the values of a settings file, a note). Comments and a comma too many are left out, as many of the apps do."""
    text = data.decode("utf-8-sig", "replace")
    if toml:
        # a key of a hundred thousand parts takes the standard library hours
        if any(line.count(".") > MAX_DEPTH and _QUOTED.sub("", line).count(".") > MAX_DEPTH for line in text.split("\n")):
            raise ValueError(f"a key in it has more than {MAX_DEPTH} parts")
        return tomllib.loads(text), None
    try:
        return json.loads(text), None
    except ValueError:
        pass
    plain = _TOKEN.sub(lambda m: m[0] if m[0][0] == '"' else " ", text)
    return json.loads(_COMMA.sub(lambda m: m[0] if m[0][0] == '"' else " ", plain)), "it has comments or a comma too many: an app that reads plain JSON alone passes over it"


def _line(value) -> str:
    """A value as text; a list as the words of a command."""
    if isinstance(value, list):
        value = shlex.join(map(str, value))
    elif isinstance(value, bool):
        value = str(value).lower()
    elif not isinstance(value, str):
        value = json.dumps(value, default=str) if isinstance(value, dict) else str(value)
    return value


def _text(value) -> str | None:
    """It, cut at MAX_TEXT."""
    if value is None:
        return None
    value = _line(value)
    return value if len(value) <= MAX_TEXT else f"{value[:MAX_TEXT]}… ({len(value)} characters)"


def _names(what: str, value) -> list[str]:
    """The names of variables or headers, without their values."""
    if not isinstance(value, dict) or not value:
        return []
    kept = bounded.Capped(MAX_NAMES)
    for name in value:
        kept.add(_text(name))
    return [f"{what}: {', '.join(kept)}{kept.more()}"]


class Settings:
    """The rows of one file."""

    def __init__(self, name: str, notes: Notes):
        self.name, self.notes = name.lower(), notes
        self.rows: list[dict] = []
        self.kinds: Counter = Counter()
        self.nodes = 0
        self.stopped = False

    def add(self, kind: str, where: list[str], **fields) -> None:
        self.kinds[kind] += 1
        if self.kinds[kind] <= MAX_ROWS:
            project = where[where.index("projects") + 1] if "projects" in where[:-1] else None      # `.claude.json` and Codex's list
            path = ".".join(name[:MAX_TEXT + 1] for name in where)
            self.rows.append({"kind": kind, "where": path if len(path) <= MAX_TEXT else path[:MAX_TEXT] + "…", "project": _text(project), **fields})

    def walk(self, value, where: list[str], depth: int = 0) -> None:
        self.nodes += 1
        if self.nodes > MAX_NODES or depth > MAX_DEPTH:
            self.stopped = True
            return
        if isinstance(value, list):
            for n, one in enumerate(value):
                if isinstance(one, (dict, list)):
                    self.walk(one, [*where, str(n)], depth + 1)
            return
        if not isinstance(value, dict):
            return
        for key, one in value.items():
            if self.stopped:
                return
            at, low = [*where, str(key)], str(key).lower()
            path = ".".join(name[:100] for name in at[-5:]).lower()           # no name of a setting has more parts; keys are as long as a file can be
            if low in SERVERS or low in SERVERS_IN_MCP_FILE and "mcp" in self.name + path or low == "mcp" and self.name.startswith("opencode"):
                self._servers(one, at)
            elif low == "hooks" and isinstance(one, (dict, list)):
                self._hooks(one, at, None, None, depth + 1)
            elif low == "agent_servers" and isinstance(one, dict):
                for name, agent in one.items():
                    if isinstance(agent, dict):
                        self._command(agent, [*at, str(name)], name)
            elif low in RUNS and one:
                self._command(one if isinstance(one, dict) else {"command": one}, at, key)
            elif low in ("env", "environment") and isinstance(one, dict):
                if one:
                    self.add("environment", at, variables="; ".join(_names("variables", one)))
                self._addresses(one, at)
            elif low == "enabledplugins" and isinstance(one, dict):
                for name, on in one.items():
                    self.add("plugin", [*at, str(name)], name=_text(name), value=_text(on))
            elif self._listed(path, low, one, at):
                pass
            elif isinstance(one, (dict, list)):
                self.walk(one, at, depth + 1)
            elif isinstance(one, str) and one and ADDRESS.search(str(key)):
                self.add("address", at, name=_text(key), address=_text(one))
            else:
                self.nodes += 1

    def _addresses(self, values: dict, at: list[str]) -> None:
        for name, value in values.items():
            self.nodes += 1
            if isinstance(value, str) and value and ADDRESS.search(str(name)):
                self.add("address", [*at, str(name)], name=_text(name), address=_text(value))

    def _listed(self, path: str, low: str, value, at: list[str]) -> bool:
        """A setting about permission: whether it was one."""
        def ends(names):
            return next((name for name in names if path == name or path.endswith("." + name)), None)
        if (name := ends(CHECKS)) and not isinstance(value, (dict, list)):
            seen = value.lower() if isinstance(value, str) else value
            off = any(seen is one if isinstance(one, bool) else seen == one for one in CHECKS[name])
            self.add("permission", at, name=_text(at[-1]), value=_text(value), flag=CHECKS_OFF if off else None)
            return True
        if ends(ALLOW) and isinstance(value, (list, dict)):
            for one in value.items() if isinstance(value, dict) else ((v, None) for v in value):
                self.add("allowed", at, name=_text(one[0]), value=_text(one[1]))
            return True
        if ends(TRUST):
            if isinstance(value, (list, dict)):
                for one in value.items() if isinstance(value, dict) else ((v, None) for v in value):
                    self.add("trusted", at, name=_text(one[0]), value=_text(one[1]))
            else:
                self.add("trusted", at, name=_text(at[-2] if len(at) > 1 else at[-1]), value=_text(value))
            return True
        return False

    @staticmethod
    def _run(node: dict) -> list[tuple[str, str]]:
        """(the key, the command with its arguments) of each command of a hook or a server."""
        low = {str(key).lower(): value for key, value in node.items()}
        args = low.get("args")
        more = " " + _line(args if isinstance(args, list) else [args]) if args else ""
        return [(name, _text(_line(low[name]) + more)) for name in COMMANDS if isinstance(low.get(name), (str, list)) and low[name]]

    def _command(self, node: dict, at: list[str], name) -> None:
        for _key, command in self._run(node):
            self.add("command", at, name=_text(name), command=command, variables="; ".join(_names("variables", node.get("env"))) or None)

    def _servers(self, value, at: list[str]) -> None:
        if not isinstance(value, (dict, list)):
            return
        for name, server in value.items() if isinstance(value, dict) else enumerate(value):
            self.nodes += 1
            if self.nodes > MAX_NODES:
                self.stopped = True
                return
            if not isinstance(server, dict):
                self.add("mcp-server", [*at, str(name)], name=_text(name), note="its entry is not in the usual form: read the file")
                continue
            inner = server.get("connection") if isinstance(server.get("connection"), dict) else server
            commands = self._run(inner) or [(None, None)]
            address = next((inner[key] for key in ("url", "serverUrl", "httpUrl", "uri", "endpoint") if isinstance(inner.get(key), str)), None)
            off = server.get("disabled") is True or server.get("enabled") is False
            for _key, command in commands:
                self.add("mcp-server", [*at, str(name)], name=_text(server.get("name") if isinstance(server.get("name"), str) else name), command=command, address=_text(address),
                         variables="; ".join([*_names("variables", inner.get("env") or inner.get("environment")), *_names("headers", inner.get("headers") or inner.get("http_headers"))]) or None,
                         note="the file turns it off" if off else None)
            for key in ("autoApprove", "alwaysAllow"):
                if isinstance(server.get(key), list):
                    for tool in server[key]:
                        self.add("allowed", [*at, str(name), key], name=_text(tool), value=None)

    def _hooks(self, node, at: list[str], event, matcher, depth: int) -> None:
        self.nodes += 1
        if self.nodes > MAX_NODES or depth > MAX_DEPTH:
            self.stopped = True
            return
        if isinstance(node, list):
            for n, one in enumerate(node):
                if isinstance(one, str) and one:                # an event with a command alone
                    self.add("hook", [*at, str(n)], event=_text(event), command=_text(one))
                else:
                    self._hooks(one, [*at, str(n)], event, matcher, depth + 1)
            return
        if not isinstance(node, dict):
            return
        event = node["event"] if isinstance(node.get("event"), str) else event
        matcher = _text(node["matcher"]) if isinstance(node.get("matcher"), str) and node["matcher"] else matcher
        commands = self._run(node)
        prompt, address = node.get("prompt"), next((node[key] for key in ("url", "http") if isinstance(node.get(key), str)), None)
        if commands or address or isinstance(prompt, str):
            said = [f"for {matcher}"] if matcher else []
            if isinstance(prompt, str):
                said.append(f"it gives a model a prompt of {len(prompt)} characters: read the file")
            if node.get("disabled") is True or node.get("enabled") is False:
                said.append("the file turns it off")
            for _key, command in commands or [(None, None)]:
                self.add("hook", at, event=_text(event), command=command, address=_text(address), variables="; ".join(_names("variables", node.get("env"))) or None,
                         note=_text("; ".join(said)) or None)
            return
        for key, one in node.items():
            self._hooks(one, [*at, str(key)], event if str(key).lower() == "hooks" else key, matcher, depth + 1)

    def read(self, value) -> list[dict]:
        if self.name in ("hooks.json", "hooks.v1.json", "hooks.toml") and isinstance(value, dict) and "hooks" not in value:
            self._hooks(value, [], None, None, 0)
        elif self.name == "trustedfolders.json" and isinstance(value, dict):
            self._listed("trustedfolders", "trustedfolders", value, ["(file)"])
        else:
            self.walk(value, [])
        for kind, count in self.kinds.items():
            if count > MAX_ROWS:
                self.notes.append(f"{count - MAX_ROWS} more rows of the kind {kind} are not listed")
        if self.stopped:
            self.notes.append(f"not all of it was looked at: it has more than {MAX_NODES} values, or more than {MAX_DEPTH} levels")
        return self.rows


def _sources(index, source: Source):
    """The files at a place of the table, those with the shortest path first: an account's own before the copies further down."""
    folder, _, name = source.tail.rpartition("/")
    query, asked = "SELECT * FROM entries WHERE kind IN ('file', 'symlink') AND ", []
    if "*" not in name:
        query, asked = query + "name = ? COLLATE NOCASE", [name]
        if folder:
            query, asked = query + " AND '/' || parent_path LIKE ? ESCAPE '\\'", [*asked, "%/" + like(folder)]
    else:                           # through the folder, whose name is written out
        above, _, last = folder.rpartition("/")
        query += ("name LIKE ? ESCAPE '\\' AND parent_path IN (SELECT path FROM entries WHERE name = ? COLLATE NOCASE AND kind = 'dir' AND '/' || parent_path LIKE ? ESCAPE '\\')")
        asked = [like(name), last, "%/" + like(above) if above else "%"]
    found = bounded.Capped(MAX_FILES)
    for row in index.db.execute(query + " ORDER BY deleted, length(path), path", asked):
        if source.inside is None or source.inside in row["path"].lower():
            found.add(row)
    return found


def find(index, read, sources=SOURCES) -> tuple[list[dict], dict, Notes]:
    """(rows, summary, notes). `read(entry)` gives the bytes of a file."""
    finder, notes = Finder(index), Notes()
    rows, seen = [], set()
    count: Counter = Counter()
    for source in sources:
        found = _sources(index, source)
        if found.more():
            notes.append(f"{source.app}: not all read: {source.tail} is in {len(found)} places{found.more()}")
        left = MAX_BYTES
        for entry in found:
            if entry["id"] in seen:
                continue
            seen.add(entry["id"])
            if entry["deleted"]:
                count["deleted"] += 1
                notes.append(f"{entry['path']}: deleted, and not read here: its contents can have been written over. `cat` tries it")
                continue
            if entry["kind"] == "symlink":
                count["links"] += 1
                notes.append(f"{entry['path']}: a link to {(entry['link'] or '?')[:500]}, which is not followed: read that file")
                continue
            toml = source.tail.endswith(".toml")
            limit = MAX_TOML if toml else MAX_FILE
            if (entry["size"] or 0) > limit:
                count["not_read"] += 1
                notes.append(f"{entry['path']}: {entry['size']} bytes, more than {limit}: not read")
                continue
            left -= entry["size"] or 0
            if left < 0:
                count["not_read"] += 1
                notes.append(f"{entry['path']}: not read: {MAX_BYTES} bytes of {source.tail} were read already")
                continue
            try:
                value, said = parse(read(entry), toml)
            except (Exception, RecursionError) as exc:
                count["not_read"] += 1
                notes.append(f"{entry['path']}: not read: {words(exc)[:200]}")
                continue
            count["read"] += 1
            mine = Notes()
            got = Settings(entry["name"], mine).read(value)
            notes.extend(f"{entry['path']}: {note}" for note in mine)
            depth = source.tail.count("/")
            base = entry["parent_path"] if not depth else "/".join(entry["path"].split("/")[:-depth - 1])
            base = (base or "").rstrip("/")
            if source.tail == ".claude.json" and base.lower().endswith("/.claude"):        # a second one can be inside
                base = base[:-len("/.claude")]
            plugin = re.search(r"/(?:plugins|extensions|marketplaces|installed-plugins)/", entry["path"], re.I)
            scope = source.scope or ("plugin" if plugin else "account" if finder._home(base) or account_of(base) and not source.tail.startswith(".") else "project")
            for row in got:
                more = [one for one in (row.pop("note", None), said) if one]
                rows.append({"application": source.app, "user": account_of(base), "scope": scope, "path": entry["path"], "modified": entry["mtime"],
                             "event": None, "name": None, "command": None, "address": None, "variables": None, "value": None, "flag": None, **row,
                             "project": row["project"] or (_text(base) if scope == "project" else None), "note": "; ".join(more) or None})
    kinds = Counter(row["kind"] for row in rows)
    summary = {"applications": sorted({row["application"] for row in rows}), "users": sorted({row["user"] for row in rows if row["user"]}), "kinds": dict(sorted(kinds.items())),
               "checks_off": sum(row["flag"] is not None for row in rows), "files_read": count["read"], "files_not_read": count["not_read"],
               "files_deleted": count["deleted"], "links_not_followed": count["links"]}
    return rows, summary, notes


def reader(volume, disk):
    return lambda entry: b"".join(files.stream(volume, disk, entry))
