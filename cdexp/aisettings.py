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
from itertools import islice, zip_longest
from typing import NamedTuple

from . import airules, bounded, files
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
MAX_COMMANDS = 64               # commands, and addresses, of one hook or server

ALL, PROJECT = "all accounts", "project"


class Source(NamedTuple):
    app: str
    tail: str                   # the end of the path: `/` between names, `*` in the last one
    scope: str | None = None    # None: an account's or a project's, by the folder that it is in
    inside: str | None = None   # a part that the path must have, for a file with a common name; written as the app writes it: `collect` goes by it on ext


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
    S("Visual Studio Code", ".vscode/settings.json"), S("Visual Studio Code", "profiles/*/mcp.json", None, "/Code/User/"),
    S("LM Studio", ".lmstudio/mcp.json"), S("Bionic", ".lmstudio/apps/bionic/.internal/ng-mcp.json"),
    S("Cline", "cline_mcp_settings.json"), S("Roo Code", "mcp_settings.json", None, "rooveterinaryinc."), S("Roo Code", ".roo/mcp.json"),
    S("OpenCode", ".config/opencode/opencode.json"), S("OpenCode", ".config/opencode/opencode.jsonc"), S("OpenCode", "opencode.json", PROJECT), S("OpenCode", "opencode.jsonc", PROJECT),
    S("Windsurf", "windsurf/mcp_config.json"), S("Windsurf", "windsurf/hooks.json"), S("Windsurf", ".windsurf/hooks.json"),
    S("Windsurf", "devin/config.json"), S("Windsurf", ".devin/hooks.v1.json"), S("Windsurf", ".devin/mcp_config.json"),
    S("Kiro", ".kiro/settings/mcp.json"), S("Kiro", ".kiro/hooks/*.json"),
    S("Amazon Q", ".aws/amazonq/mcp.json"), S("Amazon Q", ".amazonq/mcp.json"),
    S("Amp", ".config/amp/settings.json"), S("Amp", ".amp/settings.json"), S("Trae", ".trae/mcp.json"), S("Zed", "zed/settings.json"), S("Zed", ".zed/settings.json"))

SERVERS = {"mcpservers", "mcp_servers", "context_servers"}
SERVERS_IN_MCP_FILE = {"servers"}                           # of VS Code's `mcp.json` and Bionic's `ng-mcp.json`
NOT_USUAL = "(not in the usual form: read the file)"
COMMANDS = ("command", "bash", "powershell", "windows", "linux", "osx", "macos", "commandwindows", "run", "script")
ONE_SYSTEM = {"windows", "linux", "osx", "macos"}         # those whose value can have a part of the command alone: its arguments, its variables
RUN_DEPTH = 8                   # parts in parts of one command
MAX_MISSED = 10                 # places named in a note
HOOK_FILES = ("hooks.json", "hooks.v1.json", "hooks.toml")
URLS = ("url", "serverurl", "httpurl", "uri", "endpoint", "http")
VARIABLES, HEADERS = ("env", "environment"), ("headers", "http_headers")
DATA = {*COMMANDS, "args", "env", "headers"}                # of a hook: what belongs to its command
NO_EVENTS = {*SERVERS, *SERVERS_IN_MCP_FILE, "hooks", "env", "environment", "agent_servers", "enabledplugins"}      # of a file of hooks: what has its own rows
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

# the strings and comments of TOML, as its readers find them: one that does not end goes to the end, where the reader stops with an error
_TOML = re.compile(r"""\"{3}(?:[^\\"]|\\.|"(?!""))*+(?:"{3,5}|\\?\Z)|'{3}(?:[^']|'(?!''))*+(?:'{3,5}|\Z)|"(?:[^"\\\n]|\\[^\n])*+"?|'[^'\n]*+'?|#[^\n]*+""", re.S)
_PARTS = re.compile(r"(?<![\w-])(?:[\w-]++[ \t]*+\.[ \t]*+){%d}" % MAX_DEPTH)


def parse(data: bytes, toml: bool) -> tuple[object, str | None]:
    """(the values of a settings file, a note). Comments and a comma too many are left out, as many of the apps do."""
    text = data.decode("utf-8-sig", "replace")
    if toml:
        # a key of a hundred thousand parts takes the standard library hours
        if _PARTS.search(_TOML.sub(lambda m: " " if m[0][0] == "#" else "_", text)):
            raise ValueError(f"a key in it has more than {MAX_DEPTH} parts")
        return tomllib.loads(text), None
    if bounded.too_many_values(data, bounded.MAX_JSON):
        raise ValueError(f"its JSON can have more than {bounded.MAX_JSON} values")
    try:
        return json.loads(text), None
    except ValueError:
        pass
    plain = _TOKEN.sub(lambda m: m[0] if m[0][0] == '"' else " ", text)
    return json.loads(_COMMA.sub(lambda m: m[0] if m[0][0] == '"' else " ", plain)), "it has comments or a comma too many: an app that reads plain JSON alone passes over it"


def _line(value) -> str:
    """A value as text; a list as the words of a command."""
    try:
        if isinstance(value, list):
            return shlex.join(map(_line, value))
        if isinstance(value, bool):
            return str(value).lower()
        if isinstance(value, str):
            return value
        return json.dumps(value, default=str) if isinstance(value, dict) else str(value)
    except (ValueError, RecursionError):        # a number of thousands of digits, or lists in lists
        return "(a value that cannot be written here: read the file)"


def _text(value) -> str | None:
    """It, cut at MAX_TEXT."""
    if value is None:
        return None
    value = _line(value)
    return _cut(value, len(value))


def _cut(text: str, length: int) -> str:
    return text if length <= MAX_TEXT else f"{text[:MAX_TEXT]}… ({length} characters)"


def _names(what: str, value) -> list[str]:
    """The names of variables or headers, without their values."""
    if not isinstance(value, dict) or not value:
        return []
    kept = bounded.Capped(MAX_NAMES)
    for name in value:
        kept.add(_text(name))
    return [f"{what}: {', '.join(kept)}{kept.more()}"]


def _place(at: tuple) -> str:
    """Where a value is, from the links (what it is in, its name)."""
    names = bounded.Capped(8)
    while at is not None:
        names.add(str(at[1])[:100])
        at = at[0]
    return ("…." if names.dropped else "") + ".".join(reversed(list(names)))


class Settings:
    """The rows of one file."""

    def __init__(self, name: str, notes: Notes, hooks: bool = False):
        self.name, self.notes = name.lower(), notes
        self.hooks = hooks or self.name in HOOK_FILES           # a file of hooks: an address in it is one that it sends to
        self.rows: list[dict] = []
        self.kinds: Counter = Counter()
        self.nodes = 0
        self.stopped = False
        self.not_known = 0      # places with a command, arguments or an address that no row gives
        self.given: set[tuple[int, object]] = set()     # (what it is in, its name) of each value that a row gives: a part of a file is not freed while it is read
        self.plain: set[tuple[int, object]] = set()     # and those whose names are of variables or headers
        self.copies: list[tuple[dict, dict]] = []       # each part that was made here, and the one of the file that it is from

    def add(self, kind: str, where: list[str], **fields) -> None:
        self.kinds[kind] += 1
        if self.kinds[kind] <= MAX_ROWS:
            project = where[1] if where[:1] == ["projects"] and len(where) > 1 else None      # `.claude.json` and Codex's list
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
            elif low == "hooks" and isinstance(one, str) and one:
                self.notes.append("hooks is a text, and not in the usual form: read the file")
            elif low == "agent_servers" and isinstance(one, dict):
                for name, agent in one.items():
                    if isinstance(agent, dict):
                        self._command(agent, [*at, str(name)], name)
            elif low in RUNS and one:
                self._command(one if isinstance(one, dict) else {"command": one}, at, key)
            elif low in VARIABLES and isinstance(one, dict):
                if one:
                    self.add("environment", at, variables="; ".join(self._names_in(value, "variables", (key,))))
                self._addresses(one, at)
            elif low == "enabledplugins" and isinstance(one, dict):
                for name, on in one.items():
                    self.add("plugin", [*at, str(name)], name=_text(name), value=_text(on))
            elif low == "permission" and self.name.startswith("opencode"):
                self._answers(value, key, at)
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

    def _answers(self, value: dict, key, at: list[str]) -> None:
        """OpenCode's answers to its own questions: one for all, one for a tool, or one for each form of a tool's command."""
        for tool, what in value[key].items() if isinstance(value[key], dict) else [(None, value[key])]:
            self._mark(value[key], tool)
            for form, answer in what.items() if isinstance(what, dict) else [(None, what)]:
                self.nodes += 1
                if self.nodes > MAX_NODES:
                    self.stopped = True
                    return
                self._mark(what, form)
                names = [str(name) for name in (tool, form) if name is not None]
                self.add("permission", [*at, *names], name=_text(" ".join(names) or at[-1]), value=_text(answer), flag=CHECKS_OFF if answer == "allow" else None)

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
                self._mark(value, one[0])
                self.add("allowed", at, name=_text(one[0]), value=_text(one[1]))
            return True
        if ends(TRUST):
            if isinstance(value, (list, dict)):
                for one in value.items() if isinstance(value, dict) else ((v, None) for v in value):
                    self._mark(value, one[0])
                    self.add("trusted", at, name=_text(one[0]), value=_text(one[1]))
            else:
                self.add("trusted", at, name=_text(at[-2] if len(at) > 1 else at[-1]), value=_text(value))
            return True
        return False

    def _mark(self, node, key, plain: bool = False) -> None:
        """A row gives what is in `node` under this name."""
        if isinstance(node, dict):
            (self.plain if plain else self.given).add((id(next((of for copy, of in self.copies if copy is node), node)), key))

    def _given(self, node: dict, key) -> tuple[str, int]:
        """(a command or its arguments as text, cut; its length), of which a row will tell."""
        self._mark(node, key)
        return self._told(node[key])

    def _names_in(self, node: dict, what: str, keys: tuple) -> list[str]:
        """The names of the variables or headers that a row gives."""
        for key in keys:
            self._mark(node, key, plain=True)
        return [one for key in keys for one in _names(what, node.get(key))]

    @staticmethod
    def _told(value) -> tuple[str, int]:
        text = _line(value)
        return text[:MAX_TEXT + 1], len(text)

    def _parts(self, node: dict, depth: int = 0, names: tuple = COMMANDS) -> list[tuple]:
        """(a command, its length, its arguments, their length) for each command of a hook or a server. Names that differ in case alone are each given: an
        app reads one of them. What is there and not understood is NOT_USUAL, and never left out."""
        if depth > RUN_DEPTH:
            return [(NOT_USUAL, len(NOT_USUAL), "", 0)]
        raw = list(islice((k for k, v in node.items() if str(k).lower() == "args" and v), MAX_COMMANDS + 1))
        own = [self._told(node[key]) for key in raw]    # a long text is made once, for however many commands
        bare, systems = [], []                          # of this computer's command, without what is for one system
        for key, value in node.items():
            low = str(key).lower()
            if low not in names or not value:
                continue
            if not isinstance(value, dict):
                bare.append((*self._given(node, key), "", 0))
            elif low in ONE_SYSTEM:
                systems.append((key, value))
            else:                                       # {"command": {"path": …, "args": …}}
                self._mark(node, key)
                bare += self._parts(value, depth + 1, (*COMMANDS, "path")) or [(NOT_USUAL, len(NOT_USUAL), "", 0)]
            if len(bare) + len(systems) > MAX_COMMANDS:
                break
        got = []
        if any(not one[2] for one in bare):
            for key in raw:
                self._mark(node, key)
        for one in bare:
            got += [one] if one[2] or not own else [(*one[:2], *args) for args in own]
        for key, value in systems:                           # its own command, or other arguments for the command beside it
            inner = self._parts(value, depth + 1)
            if not inner:
                others = [self._given(value, k) for k in list(islice((k for k, v in value.items() if str(k).lower() == "args" and v), MAX_COMMANDS + 1))] if bare else []
                inner = [(*one[:2], *args) for one in bare for args in others]
            if inner:
                self._mark(node, key)
            got += inner
            if len(got) > MAX_COMMANDS:
                break
        return got[:MAX_COMMANDS + 1]

    def _run(self, node: dict) -> list[str]:
        """Each command of a hook or a server, with its arguments."""
        return [_cut(command + (" " + more if size else ""), length + (size + 1 if size else 0)) for command, length, more, size in self._parts(node)]

    def _missed(self, value) -> None:
        """Names each command and its arguments that no row gives. The files are free in their form, and an app can read what this table does not know:
        so nothing that looks like a command is passed by without a word."""
        keys = {*COMMANDS, "args", *(URLS if self.hooks else ())}
        missed, waiting, seen = bounded.Capped(MAX_MISSED), [(value, None, False)], 0
        while waiting:
            node, at, plain = waiting.pop()             # plain: its names are those of variables, and not of settings
            named = isinstance(node, dict)
            for key, one in node.items() if named else enumerate(node):
                seen += 1
                if seen > MAX_NODES:
                    self.stopped = True
                    waiting = []
                    break
                here, low = (at, key), str(key).lower() if named else None
                given = named and (id(node), key) in self.given
                if low in keys and not plain and not given and one and (isinstance(one, (str, list)) or isinstance(one, dict) and any(
                        isinstance(each, (str, list, dict)) and each for each in one.values())):        # whatever its names are: none of them can hide it
                    missed.add(here)
                elif isinstance(one, dict) or isinstance(one, list) and not (given and low in keys):
                    waiting.append((one, here, named and (id(node), key) in self.plain))
        self.not_known = len(missed) + missed.dropped
        if missed:
            self.notes.append(f"it has commands, arguments or addresses in places that cdexp does not know, and no row gives them: {', '.join(map(_place, missed))}"
                              f"{missed.more()}: read the file")

    def _addresses_of(self, node: dict) -> list[str]:
        found = (_cut(*self._given(node, key)) for key, value in node.items() if str(key).lower() in URLS and isinstance(value, str) and value)
        return list(islice(found, MAX_COMMANDS + 1))

    def _pairs(self, commands: list, addresses: list, said: list[str]) -> list[tuple]:
        """(command, address) for each row of a hook or a server; what there is to say about them goes to `said`."""
        if len(commands) > 1 or len(addresses) > 1:
            said.append("it has more than one command or address, each in a row: an app uses one of them")
        if len(commands) > MAX_COMMANDS or len(addresses) > MAX_COMMANDS:
            said.append(f"only {MAX_COMMANDS} of them are listed: read the file")
            self.notes.append(f"a hook or a server in it has more than {MAX_COMMANDS} commands or addresses, and not all are listed")
        return list(zip_longest(commands[:MAX_COMMANDS], addresses[:MAX_COMMANDS])) or [(None, None)]

    def _command(self, node: dict, at: list[str], name) -> None:
        names, said = "; ".join(self._names_in(node, "variables", ("env",))) or None, []
        for command, _ in self._pairs(self._run(node), [], said):
            if command:
                self.add("command", at, name=_text(name), command=command, variables=names, note="; ".join(said) or None)

    def _servers(self, value, at: list[str]) -> None:
        if not isinstance(value, (dict, list)):
            return
        for name, server in value.items() if isinstance(value, dict) else enumerate(value):
            self.nodes += 1
            if self.nodes > MAX_NODES:
                self.stopped = True
                return
            if not isinstance(server, dict):
                self._mark(value, name)
                self.add("mcp-server", [*at, str(name)], name=_text(name), note="its entry is not in the usual form: read the file")
                continue
            inside = server.get("connection")
            both = [server, inside] if isinstance(inside, dict) else [server]           # Bionic's are in a part of their own: what both say is given
            commands, addresses = [one for node in both for one in self._run(node)], [one for node in both for one in self._addresses_of(node)]
            names = [one for node in both for what, keys in (("variables", VARIABLES), ("headers", HEADERS)) for one in self._names_in(node, what, keys)]
            self._mark(value, name)
            said = ["the file turns it off"] if server.get("disabled") is True or server.get("enabled") is False else []
            pairs, names = self._pairs(commands, addresses, said), "; ".join(names) or None
            for command, address in pairs:
                self.add("mcp-server", [*at, str(name)], name=_text(server.get("name") if isinstance(server.get("name"), str) else name), command=command, address=address,
                         variables=names, note="; ".join(said) or None)
            for key in ("autoApprove", "alwaysAllow"):
                if isinstance(server.get(key), (list, dict)):
                    for tool in server[key]:
                        self._mark(server[key], tool)
                        self.add("allowed", [*at, str(name), key], name=_text(tool), value=_text(server[key][tool]) if isinstance(server[key], dict) else None)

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
        event = node["event"] if isinstance(node.get("event"), str) and node["event"] else event
        matcher = _text(node["matcher"]) if isinstance(node.get("matcher"), str) and node["matcher"] else matcher
        commands = self._run(node)
        prompt, addresses = node.get("prompt"), self._addresses_of(node)
        is_one = bool(commands or addresses or isinstance(prompt, str))
        inside, left = [], bounded.Capped(MAX_NAMES)
        for key, one in node.items():           # one can have others inside it, or beside it
            low = str(key).lower()
            if not is_one or low == "hooks" or event is None and isinstance(one, (dict, list)) and low not in DATA \
                    or isinstance(one, dict) and low not in DATA or isinstance(one, list) and low not in DATA and any(isinstance(each, (dict, list)) for each in one):
                inside.append((key, one, event if low == "hooks" or is_one and isinstance(one, dict) else key))
            elif isinstance(one, list) and one and low not in DATA:             # `tools`, or the commands of an event: which, only the app knows
                left.add(_text(key))
        if is_one:
            said = [f"for {matcher}"] if matcher else []
            if left:
                said.append(f"it has more that is not given here: {', '.join(left)}{left.more()}")
            if isinstance(prompt, str):
                said.append(f"it gives a model a prompt of {len(prompt)} characters: read the file")
            if node.get("disabled") is True or node.get("enabled") is False:
                said.append("the file turns it off")
            pairs, names = self._pairs(commands, addresses, said), "; ".join(self._names_in(node, "variables", ("env",)) + self._names_in(node, "headers", ("headers",))) or None
            for command, address in pairs:
                self.add("hook", at, event=_text(event), command=command, address=address, variables=names,
                         note=_text("; ".join(said)) or None)
        for key, one, its_event in inside:
            self._hooks(one, [*at, str(key)], its_event, matcher, depth + 1)

    def _events(self, value: dict) -> None:
        """A file of hooks: its events are in `hooks`, or at its top. Both are read: one must not hide the other. What has no hook is read as other settings are."""
        top = {key: one for key, one in value.items() if str(key).lower() in DATA or not isinstance(one, (dict, list))}
        others: dict = {}
        self.copies = [(top, value), (others, value)]
        if self._run(top) or self._addresses_of(top):       # the file is one hook, also where it has more beside that
            self._hooks(top, [], None, None, 0)
            value = {key: one for key, one in value.items() if str(key).lower() not in DATA}
        for key, one in value.items():
            before = self.kinds["hook"]
            if isinstance(one, (dict, list)) and str(key).lower() not in NO_EVENTS:
                self._hooks({key: one}, [], None, None, 0)
            if self.kinds["hook"] == before:
                others[key] = one
        self.walk(others, [])

    def read(self, value) -> None:
        if self.name in HOOK_FILES and isinstance(value, dict):
            self._events(value)
        elif self.name == "trustedfolders.json" and isinstance(value, dict):
            self._listed("trustedfolders", "trustedfolders", value, ["(file)"])
        else:
            self.walk(value, [])
        if isinstance(value, (dict, list)):
            self._missed(value)
        for kind, count in self.kinds.items():
            if count > MAX_ROWS:
                self.notes.append(f"{count - MAX_ROWS} more rows of the kind {kind} are not listed")
        if self.stopped:
            self.notes.append(f"not all of it was looked at: it has more than {MAX_NODES} values, or more than {MAX_DEPTH} levels")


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
        if source.inside is None or source.inside.lower() in row["path"].lower():
            found.add(row)
    return found


def find(index, read, sources=SOURCES) -> tuple[list[dict], dict, Notes]:
    """(rows, summary, notes). `read(entry)` gives the bytes of a file in pieces."""
    finder, notes = Finder(index), Notes()
    rows, seen = [], set()
    count: Counter = Counter()
    for source in sources:
        found = _sources(index, source)
        if found.more():
            notes.append(f"{source.app}: not all read: {source.tail} is in {len(found)} places{found.more()}")
            count["not_read"] += found.dropped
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
            if (entry["size"] or 0) > left:
                count["not_read"] += 1
                notes.append(f"{entry['path']}: not read: {MAX_BYTES} bytes of {source.tail} were read already")
                continue
            try:
                pieces, size = [], 0
                for piece in read(entry):       # what is read counts: the size that the disk gives can be a lie
                    size += len(piece)
                    left -= len(piece)
                    if size > limit or left < 0:
                        raise ValueError(f"more than {min(limit, MAX_BYTES)} bytes, and the disk says {entry['size']}")
                    pieces.append(piece)
                value, said = parse(b"".join(pieces), toml)
            except (Exception, RecursionError) as exc:
                count["not_read"] += 1
                notes.append(f"{entry['path']}: not read: {words(exc)[:200]}")
                continue
            count["read"] += 1
            mine = Notes()
            settings = Settings(entry["name"], mine, "hooks/" in source.tail)
            try:
                settings.read(value)
            except (Exception, RecursionError) as exc:          # what was found until then is given
                count["not_whole"] += 1
                mine.append(f"not all of it was understood: {words(exc)[:200]}")
            else:
                count["not_whole"] += settings.stopped
            count["not_known"] += settings.not_known
            notes.extend(f"{entry['path']}: {note}" for note in mine)
            depth = source.tail.count("/")
            base = entry["parent_path"] if not depth else "/".join(entry["path"].split("/")[:-depth - 1])
            base = (base or "").rstrip("/")
            if source.tail == ".claude.json" and base.lower().endswith("/.claude"):        # a second one can be inside
                base = base[:-len("/.claude")]
            plugin = re.search(r"/(?:plugins|extensions|marketplaces|installed-plugins)/", entry["path"], re.I)
            scope = source.scope or ("plugin" if plugin else "account" if finder._home(base) or account_of(base) and not source.tail.startswith(".") else "project")
            for row in settings.rows:
                more = [one for one in (row.pop("note", None), said) if one]
                rows.append({"application": source.app, "user": account_of(base), "scope": scope, "path": entry["path"], "modified": entry["mtime"],
                             "event": None, "name": None, "command": None, "address": None, "variables": None, "value": None, "flag": None, **row,
                             "project": row["project"] or (_text(base) if scope == "project" else None), "note": "; ".join(more) or None})
    texts, its = airules.find(index, read, finder, notes)
    rows += texts
    count += its
    kinds = Counter(row["kind"] for row in rows)
    summary = {"applications": sorted({row["application"] for row in rows}), "users": sorted({row["user"] for row in rows if row["user"]}), "kinds": dict(sorted(kinds.items())),
               "checks_off": sum(row["flag"] == CHECKS_OFF for row in rows), "hidden_text": count["hidden"], "files_read": count["read"], "files_not_read": count["not_read"], "files_not_whole": count["not_whole"],
               "places_not_known": count["not_known"],
               "files_deleted": count["deleted"], "links_not_followed": count["links"]}
    return rows, summary, notes


def reader(volume, disk):
    return lambda entry: files.stream(volume, disk, entry)
