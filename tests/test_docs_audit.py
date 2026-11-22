"""The docs against the code: every CLI command and option in the CLI guide, every GUI API route in its reference,
and every relative link in the tracked Markdown files.

From the Windows session's doc audit of 2026-11-10 (its read-only script, made a test on the owner's word). Each check
has a case that breaks it on purpose, so it is known to be able to fail.

- Files are read as UTF-8 text (on Windows, open() would read cp1252), so CRLF is "\\n" on every platform.
- Links are checked against `git ls-files`, with exact case: macOS and Windows file systems ignore case, Linux and
  GitHub do not, so a link to docs/Platforms.md would pass on the first two and 404 on the others.
- argparse has no public way to list a parser's options or subparsers: `_actions` is private, but stable from Python
  3.10 to 3.14.
"""

from __future__ import annotations

import argparse
import ast
import os
import re
import subprocess
from pathlib import Path

import pytest

from cdexp import cli

ROOT = Path(__file__).resolve().parent.parent
GUIDE = "docs/user-guide/cli.md"
API = "docs/reference/gui-api.md"


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


# -- the CLI guide ------------------------------------------------------------------------------------------------

def commands(parser, prefix=()):
    """(command path, its parser) for every command and subcommand."""
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, sub in action.choices.items():
                yield prefix + (name,), sub
                yield from commands(sub, prefix + (name,))


def sections(guide: str) -> dict[str, str]:
    """Each heading's title (without backticks) to its text, up to the next heading."""
    marks = [(m.start(), m.group(1).strip().strip("`")) for m in re.finditer(r"^#{2,4} (.+)$", guide, re.M)]
    found = {}
    for (start, title), (end, _) in zip(marks, marks[1:] + [(len(guide), "")]):
        found.setdefault(title, guide[start:end])
    return found


def cli_gaps(guide: str) -> tuple[list[str], list[str]]:
    """(commands the guide never names, options missing from their command's section). An option is looked for in
    the command's own section, or its top-level command's, and in the whole guide only for a command with neither;
    any of its spellings counts (`-i` for --ignore-case)."""
    parts = sections(guide)
    no_command, no_option = [], []
    for path, sub in commands(cli.build_parser("cdexp")):
        name = " ".join(path)
        if not (re.search(r"cdexp\s+" + re.escape(name) + r"(?![\w-])", guide) or f"`{name}`" in guide
                or name in parts):
            no_command.append(name)
        text = parts.get(name) or parts.get(path[0]) or guide
        for action in sub._actions:
            if isinstance(action, argparse._HelpAction) or not action.option_strings:
                continue
            if not any(re.search(r"(?<![\w-])" + re.escape(o) + r"(?![\w-])", text) for o in action.option_strings):
                no_option.append(f"{name}: {'/'.join(action.option_strings)}")
    return no_command, no_option


def test_the_cli_guide_names_every_command_and_option_in_its_section():
    no_command, no_option = cli_gaps(read(GUIDE))
    assert not no_command, f"commands {GUIDE} never names: {no_command}"
    assert not no_option, f"options missing from their command's section of {GUIDE}: {no_option}"


def test_the_cli_check_can_fail():
    guide = read(GUIDE)
    section = sections(guide)["ls"]
    broken = guide.replace(section, re.sub(r"--times(?![\w-])", "--tymes", section))
    assert "ls: --times" in cli_gaps(broken)[1]
    assert "text-logs" in cli_gaps(re.sub(r"text-logs", "text-lags", guide))[0]


# -- the GUI API reference ----------------------------------------------------------------------------------------

def routes() -> list[tuple[str, list[str | None]]]:
    """(method, path segments, None where the route takes a value) of every `match` route in the GUI server, with an
    alternation ("accounts" | "network" ...) given as one route per choice."""
    tree = ast.parse(read("cdexp/gui/server.py"))

    def choices(p):
        if isinstance(p, ast.MatchValue) and isinstance(p.value, ast.Constant):
            return [p.value.value]
        if isinstance(p, ast.MatchAs) and p.pattern is not None:
            return choices(p.pattern)
        if isinstance(p, ast.MatchOr):
            return [c for q in p.patterns for c in choices(q)]
        return [None]

    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.match_case) and isinstance(node.pattern, ast.MatchSequence):
            options = [choices(p) for p in node.pattern.patterns]
            if not options or options[0][0] not in ("GET", "POST", "DELETE", "PUT", "PATCH", "HEAD"):
                continue
            combos = [[]]
            for option in options:
                combos = [c + [o] for c in combos for o in option]
            found.extend((c[0], c[1:]) for c in combos)
    return found


def api_gaps(doc: str) -> list[str]:
    """Routes with no line naming their method and their whole path (`{name}` for a value). A table row that names
    siblings by their tail (`storage-keys` after `/api/azure/storage-key`) counts for them."""
    lines = doc.splitlines()
    missing = []
    for method, segs in routes():
        whole = re.compile("/api/" + "/".join(r"\{[^}/]+\}" if s is None else re.escape(s) for s in segs)
                           + r"(?![\w/-])")
        tail = re.compile("`" + "/".join(r"\{[^}/]+\}" if s is None else re.escape(s) for s in segs[1:]) + "`")
        parent = f"/api/{segs[0]}" if segs else "/api"
        if not any(method in line and (whole.search(line) or len(segs) > 1 and parent in line and tail.search(line))
                   for line in lines):
            missing.append(f"{method} /api/" + "/".join("{}" if s is None else s for s in segs))
    return missing


def test_the_api_reference_names_every_route():
    assert len(routes()) >= 60
    missing = api_gaps(read(API))
    assert not missing, f"routes {API} does not name: {missing}"


def test_the_api_check_can_fail():
    doc = read(API)
    assert "GET /api/jobs" in api_gaps(re.sub(r"/api/jobs(?![\w/-])", "/api/jobz", doc))
    assert "GET /api/disks/{}/volumes/{}/usb" in api_gaps(doc.replace("{label}/usb", "{label}/usbx"))


# -- relative links -----------------------------------------------------------------------------------------------

def tracked() -> list[str]:
    """The repository's tracked files, with "/" separators, as UTF-8 (-z: no octal quoting of other names)."""
    try:
        out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("not a git checkout")
    return [f for f in out.decode("utf-8").split("\0") if f]


LINK = re.compile(r"\]\(<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\)")


def broken_links(texts: dict[str, str], files: set[str]) -> list[str]:
    folders = {f.rsplit("/", i)[0] for f in files for i in range(1, f.count("/") + 1)}
    bad = []
    for name, text in texts.items():
        text = re.sub(r"(```|~~~).*?\1", "", text, flags=re.S)      # code blocks are not links
        for target in LINK.findall(text):
            if re.match(r"[A-Za-z][A-Za-z0-9+.-]*:", target) or target.startswith(("#", "/")):
                continue
            path = target.split("#")[0].split("?")[0].replace("%20", " ")
            if not path:
                continue
            rel = os.path.normpath(os.path.join(os.path.dirname(name), path)).replace(os.sep, "/")
            if rel not in files and rel.rstrip("/") not in folders:
                bad.append(f"{name}: {target}")
    return bad


def test_relative_links_name_tracked_files_in_their_exact_case():
    files = tracked()
    docs = [f for f in files if f.endswith(".md") and not f.startswith(("tests/fixtures/", "frontend/node_modules/"))]
    bad = broken_links({f: read(f) for f in docs}, set(files))
    assert not bad, f"broken relative links: {bad}"


def test_the_link_check_can_fail():
    files = set(tracked())
    assert broken_links({"README.md": "see [it](docs/platforms.md)"}, files) == []
    assert broken_links({"README.md": "see [it](docs/Platforms.md)"}, files) == ["README.md: docs/Platforms.md"]
    assert broken_links({"docs/a.md": "[x](../nope.md#top)"}, files) == ["docs/a.md: ../nope.md#top"]


def test_the_documented_index_schema_is_the_current_one():
    """cli.md named schema 9 while the index was at 20 (black-box finding 2): the number stated is the code's."""
    import re
    from pathlib import Path

    from cdexp import index

    text = (Path(__file__).resolve().parent.parent / "docs" / "user-guide" / "cli.md").read_text(encoding="utf-8")
    stated = re.findall(r"has the current schema version \((\d+)", text)
    assert stated == [index.SCHEMA_VERSION]
