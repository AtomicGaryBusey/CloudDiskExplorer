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


def test_every_feature_flag_has_a_row_in_the_api_reference():
    from cdexp.gui.server import FEATURES
    table = read(API).split("#### Feature flags", 1)[1].split("\n### ", 1)[0]
    rows = set(re.findall(r"(?m)^\| `([a-z0-9][a-z0-9-]*)` \|", table))
    assert not set(FEATURES) - rows, f"flags with no row in {API}: {sorted(set(FEATURES) - rows)}"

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


INDEX = "docs/README.md"
UNLISTED = ("docs/upstream/issue-drafts/", "docs/upstream/security-reviews/")   # the index names these folders instead


def not_in_index(index: str, files: set[str]) -> list[str]:
    """The Markdown pages under docs/ that the index has no link to, but for the folders it names as a whole."""
    linked = {os.path.normpath(os.path.join("docs", target.split("#")[0])).replace(os.sep, "/")
              for target in re.findall(r"\]\(([^)\s]+)\)", index) if "://" not in target}
    return sorted(f for f in files if f.startswith("docs/") and f.endswith(".md") and f != INDEX
                  and not f.startswith(UNLISTED) and f not in linked)


def test_the_index_of_the_docs_lists_every_page():
    """The documentation review of 2026-12-30: 100 pages were not in it, the release and stable build pages among them."""
    index = read(INDEX)
    assert not (left := not_in_index(index, set(tracked()))), f"add to {INDEX}: {left}"
    assert all(folder.removeprefix("docs/") in index for folder in UNLISTED)
    assert "(docs/README.md)" in read("README.md")


def test_the_index_check_can_fail():
    files = {"docs/README.md", "docs/a.md", "docs/b/c.md", "docs/upstream/issue-drafts/x.md", "docs/a.txt", "README.md"}
    assert not_in_index("[a](a.md#part) [c](b/c.md)", files) == []
    assert not_in_index("[a](a.md), and b/c.md without a link", files) == ["docs/b/c.md"]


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


PYTHON_CLAIM_DOCS = ("README.md", "CONTRIBUTING.md", "docs/user-guide", "docs/platforms.md", "docs/testing.md",
                     "frontend/README.md")
# what cdexp needs ("It needs Python 3.11 to 3.14", "You need Python ..."), not what a version does ("on Python 3.14
# or later, zstd is ...")
PYTHON_CLAIM = re.compile(r"(?:[Nn]eeds?|[Rr]equires?|[Ss]upports?) Python (3\.\d+) (?:or later|or newer|and later|to (3\.\d+))")


def python_claims(text: str) -> list[tuple[str, str | None]]:
    """Each "Python 3.N or later" (None for no upper end) or "Python 3.N to 3.M" a text makes."""
    return [(m.group(1), m.group(2)) for m in PYTHON_CLAIM.finditer(text)]


def test_every_python_range_the_docs_state_is_pyprojects():
    # 2026-12-14: cde84f0c dropped Python 3.10 but CONTRIBUTING still said "3.10 or later" (found by the claims audit),
    # and README had said "3.11 or later" with 3.15 refused. The range a reader is told is requires-python's.
    spec = re.search(r'^requires-python = "([^"]+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M).group(1)
    low = "3." + re.search(r">=\s*3\.(\d+)", spec).group(1)
    high = re.search(r"<\s*3\.(\d+)", spec)
    last = f"3.{int(high.group(1)) - 1}" if high else None
    wrong = []
    for name in PYTHON_CLAIM_DOCS:
        for path in sorted((ROOT / name).rglob("*.md")) if (ROOT / name).is_dir() else [ROOT / name]:
            for first, upto in python_claims(path.read_text(encoding="utf-8")):
                if (first, upto) != (low, last):
                    wrong.append(f"{path.relative_to(ROOT)}: Python {first}" + (f" to {upto}" if upto else " or later"))
    assert not wrong, f"requires-python is {spec!r} (Python {low} to {last}): " + "; ".join(wrong)


def test_python_claims_are_found_in_their_forms():
    assert python_claims("It needs Python 3.10 or later; you need Python 3.11 to 3.14") == [("3.10", None),
                                                                                           ("3.11", "3.14")]
    assert python_claims("On Python 3.14 or later, zstd is the standard library's") == []


def test_no_install_hint_names_a_package_index_project():
    # The claims audit (2026-12-14): 13 error messages and 5 doc lines said `pip install "CloudDiskExplorer[EXTRA]"`,
    # though cdexp is not on PyPI (README, "Install"). The name was free there, so a hint like that installs whatever
    # someone later publishes under it. Every hint is the checkout's own extra: pip install -e ".[EXTRA]".
    tracked = subprocess.run(["git", "ls-files", "*.py", "*.md", "*.ts", "*.tsx", "*.json"], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout.splitlines()
    # a project name, not a file (a built wheel, dist/clouddiskexplorer-...whl, is a path)
    hint = re.compile(r"pip install[^\n`]{0,20}(?<![/\w.-])[\"']?(?:CloudDiskExplorer|clouddiskexplorer|cdexp)\b(?!-\d)")
    skip = ("CHANGELOG.md", "docs/design/", "tests/test_docs_audit.py")
    found = [f"{name}:{n}" for name in tracked if not name.startswith(skip)
             for n, line in enumerate((ROOT / name).read_text(encoding="utf-8", errors="replace").splitlines(), 1)
             if hint.search(line)]
    assert not found, "an install hint naming a package index project: " + ", ".join(found)


def test_the_cli_guides_extras_table_lists_every_extra():
    # The claims audit (2026-12-14): cli.md's table listed aws, apple, zstd and gzip; README named yara, mail and
    # postgres too. The table has every extra pyproject.toml defines except the test tools (dev).
    import tomllib

    extras = set(tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
                 ["optional-dependencies"]) - {"dev"}
    text = (ROOT / "docs" / "user-guide" / "cli.md").read_text(encoding="utf-8")
    table = text[text.index("| Extra | Installs | Needed for |"):]
    table = table[:table.index("\n\n")]
    rows = {m.group(1) for m in re.finditer(r"^\| `([\w-]+)` \|", table, re.M)}
    assert rows == extras


# docs/platforms.md's Windows on Arm claims against the locks. A lock line is "name==version ; marker \" and then its
# hashes. The marker is copied from pyproject.toml, so the locks show which packages were left out on Windows on Arm
# (a decision), not whether PyPI has a wheel there: a hash names no file, so that stays a per-release check.
LOCK_PIN = re.compile(r"^([A-Za-z0-9_.-]+)==(\S+?)\s*(?:;\s*(.*?))?\s*\\?$")
LEFT_OUT_ON_ARM = "platform_machine != 'ARM64'"
LOCKS = ("requirements.lock", "requirements-test.lock")
# the versions the platforms table states for locked wheels (checked on the same line of the table)
DOCUMENTED_PINS = {"awscrt": "0.38.0", "lzfse": "0.4.2.post1", "indexed-gzip": "1.10.3", "psycopg-binary": "3.3.9",
                   "yara-x": "1.24.0", "libpff-python": "20261030", "zstandard": "0.25.0",
                   "libfshfs-python": "20260922", "cryptography": "51.0.0"}


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def lock_pins(lock):
    # name -> (version, marker, number of hashes)
    pins = {}
    lines = (ROOT / lock).read_text(encoding="utf-8").splitlines()
    for n, line in enumerate(lines):
        m = LOCK_PIN.match(line)
        if m:
            hashes = 0
            for follow in lines[n + 1:]:
                if not follow.lstrip().startswith("--hash=sha256:"):
                    break
                hashes += 1
            pins[norm(m[1])] = (m[2], m[3] or "", hashes)
    return pins


def test_windows_on_arm_gaps_in_the_platforms_table_match_the_locks():
    import tomllib

    text = (ROOT / "docs" / "platforms.md").read_text(encoding="utf-8")
    line = next(x for x in text.splitlines() if "No `win_arm64` wheel for" in x)
    documented = {norm(n) for n in re.findall(r"`([^`]+)`", line) if n != "win_arm64"}

    for lock in LOCKS:
        left_out = {name for name, (_, marker, _) in lock_pins(lock).items() if LEFT_OUT_ON_ARM in marker}
        assert left_out == documented, (f"{lock}: the marker leaves out {sorted(left_out)}, "
                                        f"the table says {sorted(documented)}")

    # pyproject.toml's markers say the same: psycopg[binary] is psycopg-binary in the lock
    extras = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["optional-dependencies"]
    from_pyproject = set()
    for deps in extras.values():
        for dep in deps:
            req, _, marker = dep.partition(";")
            name = re.match(r"\s*([A-Za-z0-9_.-]+)(\[(\w+)\])?", req)
            if LEFT_OUT_ON_ARM in marker:
                # boto3[crt] pulls in awscrt, psycopg[binary] is psycopg-binary
                from_pyproject.add(norm({"crt": "awscrt", "binary": "psycopg-binary"}.get(name[3], name[1])))
    assert from_pyproject == documented, f"pyproject.toml's markers leave out {sorted(from_pyproject)}"

    # the table says [aws] and [postgres] install plain boto3 and psycopg in its place: no marker on those
    for lock in LOCKS:
        pins = lock_pins(lock)
        assert pins["boto3"][1] == "" and pins["psycopg"][1] == "", f"{lock}: boto3 or psycopg has a marker"


def test_locked_versions_named_in_the_platforms_table_are_the_locked_ones():
    text = (ROOT / "docs" / "platforms.md").read_text(encoding="utf-8").splitlines()
    pins = lock_pins("requirements.lock")
    for name, version in DOCUMENTED_PINS.items():
        assert pins[name][0] == version, f"requirements.lock pins {name} {pins[name][0]}, the table says {version}"
        assert any(name in x and version in x for x in text), f"docs/platforms.md does not give {name} {version}"
    # every locked package has hashes, so a wheels-only install can check what it fetched
    for lock in LOCKS:
        assert all(hashes for _, _, hashes in lock_pins(lock).values()), f"{lock}: a pin has no hashes"


EXAMPLE_LANGS = ("", "sh", "bash", "shell", "console", "powershell", "ps1", "pwsh", "cmd", "bat")
EXAMPLE_START = re.compile(r"^(?:\$ |PS> |> )?(?:cdexp|\.?v(?:env)?[/\\](?:bin|Scripts)[/\\]cdexp(?:\.exe)?|CloudDiskExplorer) ")
# a syntax summary, not a command: [optional], A|B alternatives, (groups), ..., <PLACEHOLDERS>
EXAMPLE_SUMMARY = re.compile(r"[\[\]()…]|\.\.\.|\S\|\S|<[A-Za-z]|\b(?:NAME|DISK|TEXT)\b")
EXAMPLE_PLACEHOLDER = re.compile(r"(?!)")          # none: every line of a shell block is a command
PIPED = re.compile(r"^.*\|\s*cdexp ")               # another program's output piped into cdexp
SHELL_OPERATORS = re.compile(r"\s(?:\|\|?|&&|>>?|<|2>&1|2>)\s.*$")


def examples_in(text: str) -> list[tuple[int, str]]:
    """(line, command) of each cdexp command in a Markdown text's code blocks, continuation lines joined, syntax
    summaries left out."""
    found = []
    fence, joined, start = None, "", 0
    for n, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("```"):
            fence = None if fence is not None else stripped[3:].strip()
            continue
        if fence is None or fence not in EXAMPLE_LANGS:
            continue
        # a comment goes first: one that ends in ` took the next line, an example of its own, into this command
        stripped = re.sub(r"\s#.*$", "", stripped).rstrip()
        if joined:
            joined += " " + stripped
        elif EXAMPLE_START.match(stripped) or PIPED.search(stripped):
            joined, start = re.sub(r"^(?:\$ |PS> |> )", "", PIPED.sub("cdexp ", stripped)), n
        else:
            continue
        if joined.endswith(("\\", "`", "^")):
            joined = joined[:-1].rstrip()
            continue
        command, joined = joined, ""
        command = SHELL_OPERATORS.sub("", command)            # what the shell does with the output
        # in a block with no language, [optional], A|B and NAME are a usage summary; in a shell block,
        # "..." stands for a value in a command that is meant to be typed
        summary = EXAMPLE_SUMMARY if fence == "" else EXAMPLE_PLACEHOLDER
        if not summary.search(command):
            found.append((start, command))
    return found


def doc_examples() -> list[tuple[str, int, str]]:
    """Every cdexp command in a code block of a tracked Markdown file (CHANGELOG and TODO, which are history,
    aside): (file, line, command)."""
    return [(str(Path(name)), line, command)
            for name in tracked() if name.endswith(".md") and name not in ("CHANGELOG.md", "TODO.md")
            for line, command in examples_in(read(name))]


def test_a_comment_that_ends_like_a_continuation_takes_no_line():
    text = "```sh\ncdexp info a   # as `cdexp info`\ncdexp info b\ncdexp ls a \\\n    /x   # the root's\n```\n"
    assert examples_in(text) == [(2, "cdexp info a"), (3, "cdexp info b"), (4, "cdexp ls a /x")]


def test_every_command_example_in_the_docs_parses():
    # The claims audit (2026-12-14): none of the ~310 examples in README and the user guide was ever run or parsed.
    # Each runnable one is parsed by cdexp's own parser (no disk is opened): a renamed command or option, or a wrong
    # argument, fails here. Found at once: cli.md's `cdexp volumes`, a command cdexp never had.
    import contextlib
    import io
    import shlex

    examples = doc_examples()
    parser = cli.build_parser("cdexp")
    assert len(examples) > 150, "the examples are no longer found: the extractor needs a look"
    wrong = []
    for doc, line, command in examples:
        try:
            argv = shlex.split(command, posix=True)[1:]
        except ValueError as exc:
            wrong.append(f"{doc}:{line}: {command} ({exc})")
            continue
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                parser.parse_args(argv)
        except SystemExit as exc:
            if exc.code:
                wrong.append(f"{doc}:{line}: {command}\n    {err.getvalue().strip().splitlines()[-1]}")
    assert not wrong, "examples cdexp's parser refuses:\n" + "\n".join(wrong)


def test_no_message_cdexp_prints_names_a_datasets_answer():
    # The MCP server's round r1215 (2026-12-14): forte-agent's note said its inference agreed "with a published answer
    # for that machine", in every Hacking Case transcript since r1212, and an agent flagged it. What cdexp prints, to
    # a person or an agent, says what the evidence shows, never that a dataset's answer key agrees. Comments and
    # docstrings may cite where a reading was checked; string literals that reach output may not.
    answer = re.compile(r"published answer|answer key|answer sheet|expected answer|CFReDS'?s? answers?", re.I)
    found = []
    for path in sorted((ROOT / "cdexp").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docstrings = {id(node.body[0].value) for node in ast.walk(tree)
                      if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                      and node.body and isinstance(node.body[0], ast.Expr)
                      and isinstance(node.body[0].value, ast.Constant)}
        for node in ast.walk(tree):
            if (isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings
                    and answer.search(node.value)):
                found.append(f"{path.relative_to(ROOT)}:{node.lineno}")
    assert not found, "output text naming a dataset's answer: " + ", ".join(found)


def test_the_upstream_issues_are_in_order():
    """By project, A to Z, then by the issue's number (the owner's request of 2027-01-01)."""
    rows = [line for line in (ROOT / "UPSTREAM_ISSUES.md").read_text(encoding="utf-8").splitlines() if line.startswith("| [")]
    keys = [(re.match(r"\| \[([^\]]+)", row).group(1).lower(), int(re.search(r"\[#(\d+)\]", row).group(1))) for row in rows]
    assert len(rows) >= 38 and keys == sorted(keys) and len(set(keys)) == len(keys)
    day = r"\d{4}-\d\d-\d\d"                             # and each says when the issue was opened
    undated = [row[:80] for row in rows if not re.match(rf"Open since {day}|Opened {day}, closed {day}", row.split(" | ")[3])]
    assert not undated
