"""Numbered, signed releases (standards plan workstream A3): which validated functions a release changed, its
notes, its manifest, its checksums and their signature, and the checks that bind a release folder to its tag.
tools/release.py drives it; docs/releasing.md is the procedure.

A practitioner validates a release, not a commit, and under ANAB AR 3125 7.2.2.2 (note) a lab must be able to tell
from a release's notes which functions it changed. So the notes do not rely on anyone's memory of what changed: each
validated function's tests are run with their code recorded (validation.run's code_map: every Python function,
method, class body and module they started, and every library they ran). A function is changed when a definition
its tests ran differs from the last release, on either side of the diff (so deleted code counts, through the last
release's own code map), when its tests now reach different code, when a library it ran is locked differently, or
when its own test files changed. Without the last release's code map, every function is "unknown", never
"unchanged". Changed code that no validated function's tests ran is listed on its own.

What it cannot see: code a test runs in a subprocess, and a change outside Python (a fixture, the GUI's
JavaScript). The notes list those files.
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import stat
import subprocess
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

VERSION = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)")
TAG_PREFIX = "v"
NAMESPACE = "file"                         # ssh-keygen -Y's namespace for the checksum file's signature
PRINCIPAL = "cdexp-release"                # the signer's name in release/allowed_signers
SUMS = "SHA256SUMS"
# The post-quantum signature beside the SSH one (the owner's decisions of 2026-12-11): ML-DSA-87 (FIPS 204) over the
# SHA256SUMS bytes with this context string, in SHA256SUMS.mldsa; its key in release/pq-signers.json, which names
# the first version that must carry it (earlier releases are checked on Ed25519 alone, and said so)
PQ_SUFFIX = ".mldsa"
PQ_CONTEXT = b"cdexp-release-v1"
PQ_SIGNERS_FORMAT = "cdexp-pq-signers/1"
MANIFEST = "release.json"
SCHEMA = 1
NOTES = "RELEASE-NOTES.md"
CODE_MAP = "functions-code.json"
LOCKS = ("requirements.lock", "requirements-test.lock", "requirements-build.lock")
LEGACY_LOCKS = LOCKS[:2]                   # 0.1.0 had no build lock
BINDING = "Release-SHA256SUMS"             # the signed tag's trailer: the digest of the release's SHA256SUMS
DIST = "clouddiskexplorer"
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
HEX40 = re.compile(r"[0-9a-f]{40}")


def parse_version(text: str) -> tuple[int, int, int]:
    found = VERSION.fullmatch(text)
    if not found:
        raise ValueError(f"not a release number (MAJOR.MINOR.PATCH): {text!r}")
    return tuple(int(x) for x in found.groups())


def git(root: Path, *args: str) -> str:
    # git's output is UTF-8 (paths, messages): not read in the locale's encoding, cp1252 on Windows
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True, encoding="utf-8",
                          errors="surrogateescape").stdout


def git_bytes(root: Path, *args: str) -> bytes:
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True).stdout


def release_tags(root: Path) -> list[str]:
    """The release tags (vMAJOR.MINOR.PATCH), oldest first."""
    tags = [t for t in git(root, "tag", "--list", f"{TAG_PREFIX}*").split()
            if VERSION.fullmatch(t[len(TAG_PREFIX):])]
    return sorted(tags, key=lambda t: parse_version(t[len(TAG_PREFIX):]))


def previous_tag(root: Path, version: str) -> str | None:
    """The newest release tag older than version, or None for the first release. Only a name: build authenticates
    it (its signature, its folder, and that it is an ancestor of the release commit) before using it."""
    mine = parse_version(version)
    older = [t for t in release_tags(root) if parse_version(t[len(TAG_PREFIX):]) < mine]
    return older[-1] if older else None


# -- what changed ------------------------------------------------------------------------------------------------

def changed_ranges(root: Path, base: str, head: str, paths: tuple[str, ...] = ("cdexp",)) -> dict[str, dict]:
    """{Python file: {"old": [(first, last)] on base's side or None, "new": the same on head's side or None}}: None
    when the file is not there on that side. A pure insertion or deletion is the two lines either side of it on
    the other side, so the definition around it is still found."""
    out: dict[str, dict] = {}
    diff = git(root, "diff", "--no-color", "--no-ext-diff", "-U0", "--no-renames", f"{base}..{head}", "--", *paths)
    old = new = None
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            old = new = None
        elif line.startswith("--- "):
            name = line[4:]
            old = None if name == "/dev/null" else name[2:] if name.startswith("a/") else name
        elif line.startswith("+++ "):
            name = line[4:]
            new = None if name == "/dev/null" else name[2:] if name.startswith("b/") else name
            key = new or old
            if key is not None and key.endswith(".py"):
                out[key] = {"old": [] if old else None, "new": [] if new else None}
            else:
                old = new = None
        elif (old or new) and (hunk := HUNK.match(line)):
            key = new or old
            if key not in out:
                continue
            for side, start, count in (("old", hunk.group(1), hunk.group(2)), ("new", hunk.group(3), hunk.group(4))):
                if out[key][side] is None:
                    continue
                start, count = int(start), int(count) if count is not None else 1
                out[key][side].append((max(start, 1), start + 1) if count == 0 else (start, start + count - 1))
    return out


def changed_lines(root: Path, base: str, head: str, paths: tuple[str, ...] = ("cdexp",)) -> dict[str, list]:
    """{file at head: [(first, last)] changed on head's side}; a file gone at head maps to None."""
    return {f: sides["new"] for f, sides in changed_ranges(root, base, head, paths).items()}


def side(ranges: dict[str, dict], which: str) -> dict[str, list]:
    """One side ("old" or "new") of changed_ranges, for changed_definitions at that side's revision. On the new
    side a file gone at head stays, as None (removed); on the old side a file added since is left out, since there
    is nothing of it there to have run."""
    return {f: s[which] for f, s in ranges.items() if s[which] is not None or which == "new"}


def changed_files(root: Path, base: str, head: str) -> list[str]:
    """Every path the diff changes (added, deleted or modified), for the files the notes cannot attribute."""
    return [p for p in git(root, "diff", "--no-renames", "--name-only", f"{base}..{head}").splitlines() if p]


@dataclass
class Definition:
    first: int          # a code object's co_firstlineno: the first decorator's line, else the def or class line
    last: int
    name: str           # its qualified name (co_qualname)


def definitions(source: str) -> list[Definition]:
    """Every function, method and class in a module, with its qualified name as Python gives it."""
    out: list[Definition] = []

    def walk(node, prefix: str):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                first = min([child.lineno] + [d.lineno for d in child.decorator_list])
                name = f"{prefix}{child.name}"
                out.append(Definition(first, child.end_lineno or child.lineno, name))
                inner = f"{name}.<locals>." if not isinstance(child, ast.ClassDef) else f"{name}."
                walk(child, inner)
            else:
                walk(child, prefix)

    walk(ast.parse(source), "")
    return out


def changed_definitions(root: Path, rev: str, lines: dict[str, list]) -> dict[str, dict]:
    """{file: {"definitions": {(first line, name)}, "module": bool, "removed": bool}}: the definitions at rev around
    each changed range (every enclosing one), and whether a change lies outside every definition (module level:
    constants, imports). A file with no ranges on this side (None) is not at rev."""
    out = {}
    for file, ranges in lines.items():
        if ranges is None:
            out[file] = {"definitions": set(), "module": True, "removed": True}
            continue
        try:
            source = git(root, "show", f"{rev}:{file}")
            defs = definitions(source)
        except (subprocess.CalledProcessError, SyntaxError, ValueError):
            out[file] = {"definitions": set(), "module": True, "removed": False}
            continue
        touched, module = set(), False
        for first, last in ranges:
            around = [d for d in defs if d.first <= last and first <= d.last]
            inside = [d for d in around if d.first <= first and last <= d.last]
            touched.update((d.first, d.name) for d in around)
            if not inside:
                module = True                       # some of the change is outside every definition
        out[file] = {"definitions": touched, "module": module, "removed": False}
    return out


def identities(root: Path, rev: str, files) -> dict[str, dict[int, str]]:
    """{file: {first line: qualified name}} at rev, for naming a traced code object by its first line. Python 3.10
    has no co_qualname, so its traces name a method `read`, not `Reader.read`: matching is by line, never name."""
    out = {}
    for file in files:
        try:
            out[file] = {d.first: d.name for d in definitions(git(root, "show", f"{rev}:{file}"))}
        except (subprocess.CalledProcessError, SyntaxError, ValueError):
            out[file] = {}
    return out


def _package_of(file: str) -> str:
    package = file[:-3].replace("/", ".")
    return package[:-len(".__init__")] if package.endswith(".__init__") else package.rpartition(".")[0]


def _names(node, package: str) -> set[str]:
    """The dotted names one import statement imports (`from pkg import module` gives pkg.module too)."""
    if isinstance(node, ast.Import):
        return {alias.name for alias in node.names}
    base = node.module or ""
    if node.level:
        parts = package.split(".") if package else []
        parts = parts[:len(parts) - (node.level - 1)] if node.level > 1 else parts
        base = ".".join(parts + ([base] if base else []))
    return {base} | {f"{base}.{alias.name}" for alias in node.names}


def _module_level_imports(source: str, file: str) -> set[str]:
    """The modules a file imports at module level (run when it is imported: not inside a def), as dotted names."""
    package, found = _package_of(file), set()

    def walk(node):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue                        # runs when called, not when the module is imported
            if isinstance(child, (ast.Import, ast.ImportFrom)):
                found.update(_names(child, package))
            walk(child)

    walk(ast.parse(source))
    return found


def _imports_in_functions(source: str, file: str, first_lines: set[int]) -> set[str]:
    """The modules the functions of a file that start at `first_lines` (a code object's co_firstlineno: the first
    decorator's line, else the def's) import in their own bodies, as dotted names: what they imported when they
    ran. A def nested in one is its own code object, with its own first line, so it is not looked into here."""
    package, found = _package_of(file), set()

    def body(node):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            if isinstance(child, (ast.Import, ast.ImportFrom)):
                found.update(_names(child, package))
            body(child)

    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and \
                min([node.lineno] + [d.lineno for d in node.decorator_list]) in first_lines:
            body(node)
    return found


class _Imports:
    """The repository's .py files at rev, and which of them a module name is (tests' own helpers included)."""

    def __init__(self, root: Path, rev: str):
        self.root, self.rev = root, rev
        self.tracked = {line for line in git(root, "ls-tree", "-r", "--name-only", "--full-tree", rev).splitlines()
                        if line.endswith(".py")}
        self.direct: dict[str, set[str]] = {}
        self.sources: dict[str, str | None] = {}

    def source(self, file: str) -> str | None:
        if file not in self.sources:
            try:
                self.sources[file] = git(self.root, "show", f"{self.rev}:{file}") if file in self.tracked else None
            except subprocess.CalledProcessError:
                self.sources[file] = None
        return self.sources[file]

    def files_of(self, name: str) -> set[str]:
        out = set()
        for prefix in ("", "tests/"):
            path = prefix + name.replace(".", "/")
            for candidate in (path + ".py", path + "/__init__.py"):
                if candidate in self.tracked:
                    out.add(candidate)
        parts = name.split(".")
        for i in range(1, len(parts)):          # the packages above it run their __init__ first
            init = "/".join(parts[:i]) + "/__init__.py"
            if init in self.tracked:
                out.add(init)
        return out

    def imports_of(self, file: str) -> set[str]:
        if file not in self.direct:
            try:
                text = self.source(file)
                names = _module_level_imports(text, file) if text is not None else set()
            except (SyntaxError, ValueError):
                names = set()
            self.direct[file] = {f for name in names for f in self.files_of(name)} - {file}
        return self.direct[file]

    def closure(self, starts) -> set[str]:
        """The files `starts` import at module level, directly or through them (not the starts themselves)."""
        seen, todo = set(), list(starts)
        while todo:
            for found in self.imports_of(todo.pop()):
                if found not in seen:
                    seen.add(found)
                    todo.append(found)
        return seen


def module_imports(root: Path, rev: str, starts) -> dict[str, set[str]]:
    """{start file: the repository's .py files it imports at module level, directly or through them} at rev: the
    files whose module-level code a test file runs as it is imported, before any test (so before the code map's
    tracer). A name is a file when rev has NAME.py or NAME/__init__.py, at the root or under tests/ (the tests'
    own helpers, imported as top-level modules); a package's __init__.py comes with each of its modules."""
    imports = _Imports(root, rev)
    return {start: imports.closure([start]) for start in starts}


def function_imports(root: Path, rev: str, code_map: dict | None) -> dict[str, set[str]]:
    """{function id: the files the code its tests ran imports inside its own bodies, with what those import at
    module level} at rev. A module imported in a function runs its module-level code at the first such import in
    the process, which may be under another test, or before the tracer: so a constants-only change to it counts
    against each function whose traced code imports it, though none of its own code ran in their tests."""
    imports = _Imports(root, rev)
    out = {}
    for fid, entry in (code_map or {}).get("functions", {}).items():
        lazy: set[str] = set()
        for file, items in entry.get("code", {}).items():
            text = imports.source(file)
            if text is None:
                continue
            try:
                names = _imports_in_functions(text, file, {line for line, _ in items})
            except (SyntaxError, ValueError):
                continue
            lazy |= {f for name in names for f in imports.files_of(name)}
        out[fid] = (lazy | imports.closure(lazy)) - set(entry.get("code", {}))
    return out


def imported_by_function(code_map: dict | None, imports: dict[str, set[str]],
                         lazy: dict[str, set[str]] | None = None) -> dict[str, set[str]]:
    """{function id: the files its test files import at module level (module_imports of its test_files), and those
    its traced code imports in its functions' bodies (function_imports)}."""
    return {fid: set().union(*(imports.get(t, set()) for t in entry.get("test_files", [])),
                             (lazy or {}).get(fid, set()))
            for fid, entry in (code_map or {}).get("functions", {}).items()}


# -- the locks ---------------------------------------------------------------------------------------------------

REQUIREMENT = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;\\]+)\s*(?:;\s*(.*?))?\s*\\?$")
HASH = re.compile(r"--hash=(sha256:[0-9a-f]{64})")


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def lock_entries(text: str) -> dict[str, dict[str, dict]]:
    """{normalized name: {environment marker ("" for none): {"version", "hashes"}}} from a hashed requirements lock
    (uv pip compile --universal --generate-hashes). A universal lock can name a package more than once, under
    different markers (pillow 12 for Python < 3.11, 13 for later), and each entry is kept. A line it does not
    understand is a ValueError: an unread lock must not read as an unchanged one."""
    found: dict[str, dict[str, dict]] = {}
    current = None
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            current = None if not raw.startswith(" ") else current
            continue
        if raw[:1].isspace():
            hashes = HASH.findall(line)
            if current is None or not (hashes or line.startswith("#")):
                raise ValueError(f"lock line {number} is not understood: {line[:80]!r}")
            current["hashes"] = tuple(sorted(set(current["hashes"]) | set(hashes)))
            continue
        m = REQUIREMENT.fullmatch(line)
        if m is None:
            raise ValueError(f"lock line {number} is not understood: {line[:80]!r}")
        marker = " ".join((m.group(3) or "").split())
        current = {"version": m.group(2), "hashes": tuple(sorted(HASH.findall(line)))}
        found.setdefault(normalize(m.group(1)), {})[marker] = current
    return found


def locked_versions(text: str) -> dict[str, str]:
    """{normalized name: version}, for display only: several entries under markers are joined with " / "."""
    return {name: " / ".join(sorted({e["version"] for e in entries.values()}))
            for name, entries in lock_entries(text).items()}


def library_changes(old_text: str | None, new_text: str) -> dict[str, str]:
    """{normalized name: how it changed} between two locks, every entry compared whole (version, marker and
    hashes). old_text None (no previous lock) gives {}: the caller marks the comparison unknown."""
    if old_text is None:
        return {}
    old, new = lock_entries(old_text), lock_entries(new_text)
    out = {}
    for name in sorted(set(old) | set(new)):
        a, b = old.get(name, {}), new.get(name, {})
        if a == b:
            continue
        if not a or not b:
            out[name] = f"{name} {_versions(a) or '(none)'} -> {_versions(b) or '(removed)'}"
            continue
        parts = []
        for marker in sorted(set(a) | set(b)):
            x, y = a.get(marker), b.get(marker)
            if x == y:
                continue
            where = f" [{marker}]" if marker else ""
            if x and y and x["version"] == y["version"]:
                parts.append(f"{x['version']}{where}: hashes changed")
            else:
                parts.append(f"{x['version'] if x else '(none)'} -> {y['version'] if y else '(removed)'}{where}")
        out[name] = f"{name} " + "; ".join(parts)
    return out


def _versions(entries: dict[str, dict]) -> str:
    return " / ".join(sorted({e["version"] for e in entries.values()}))


# -- which functions changed -------------------------------------------------------------------------------------

@dataclass
class FunctionChange:
    id: str
    name: str
    definitions: list[str] = field(default_factory=list)    # "file: name" of each changed definition its tests ran
    modules: list[str] = field(default_factory=list)         # files whose module-level code changed, that it ran
    libraries: list[str] = field(default_factory=list)       # how each library it ran changed in the lock
    reach: list[str] = field(default_factory=list)           # code its tests ran before and not now, or now only
    tests: list[str] = field(default_factory=list)           # its own test files that changed
    status: str | None = None                                # "new", "unknown", or None (judged by the lists)
    why: str = ""

    @property
    def changed(self) -> bool:
        return bool(self.definitions or self.modules or self.libraries or self.reach or self.tests)

    @property
    def verdict(self) -> str:
        """"yes", "no", "new" or "unknown": what the notes' Changed column says."""
        if self.status == "new":
            return "new"
        if self.changed:
            return "yes"
        return self.status or "no"


def _ran(code_map: dict | None, fid: str) -> dict[str, set[int]]:
    entry = (code_map or {}).get("functions", {}).get(fid)
    return {} if entry is None else {f: {line for line, _ in items} for f, items in entry["code"].items()}


def _touch(change: FunctionChange, ran: dict[str, set[int]], changes: dict[str, dict], attributed: set,
           imported: set[str] | frozenset = frozenset()) -> None:
    for file, what in sorted(changes.items()):
        lines = ran.get(file)
        if not lines:
            # a file none of its code ran in the tests, but that they import: its module-level code (constants)
            # ran as they were imported, before the tracer (module_imports)
            if what["module"] and file in imported and file not in change.modules:
                change.modules.append(file)
                attributed.add(file)
            continue
        for first, name in sorted(what["definitions"]):
            if first in lines:
                label = f"{file}: {name}"
                if label not in change.definitions:
                    change.definitions.append(label)
                attributed.add(label)
        if what["module"] and file not in change.modules:
            change.modules.append(file)
            attributed.add(file)


def functions_changed(code_map: dict, changes: dict[str, dict], libraries: dict[str, str] | None,
                      names: dict[str, str], *, old_map: dict | None = None, old_changes: dict | None = None,
                      old_names: dict | None = None, new_names: dict | None = None,
                      changed_tests: set[str] | frozenset = frozenset(), baseline: bool = True,
                      imported: dict[str, set[str]] | None = None, old_imported: dict[str, set[str]] | None = None
                      ) -> tuple[list[FunctionChange], dict]:
    """(each validated function's changes, what no function's tests ran: {"definitions", "modules", "libraries",
    "removed functions"}).

    code_map and changes are the new release's code map and changed definitions (at head); old_map and old_changes
    the previous release's, at its commit, so code deleted since, and libraries no longer run, still count against
    the functions that ran them. Definitions are matched by file and first line (a code object's co_firstlineno),
    not by name. old_names and new_names ({file: {first line: name}}, identities()) name what a function reached on
    each side, to find code reached before and not now. baseline False (no previous code map to compare with)
    makes every function "unknown". imported and old_imported ({function id: files}, imported_by_function) give
    the files each function's tests import at module level, on each side: a module-level change there counts
    against the function, though none of the file's code ran under the tracer."""
    result = []
    attributed: set[str] = set()
    ran_libraries: set[str] = set()
    libraries = libraries or {}
    old_ids = set((old_map or {}).get("functions", {}))
    for fid, entry in code_map["functions"].items():
        change = FunctionChange(fid, names.get(fid, fid))
        new_ran = _ran(code_map, fid)
        _touch(change, new_ran, changes, attributed, (imported or {}).get(fid, frozenset()))
        own = {normalize(d) for d in entry["libraries"]}
        if old_map is not None and fid in old_ids:
            old_ran = _ran(old_map, fid)
            _touch(change, old_ran, old_changes or {}, attributed, (old_imported or {}).get(fid, frozenset()))
            own |= {normalize(d) for d in old_map["functions"][fid]["libraries"]}
            before = _reached(old_map["functions"][fid], old_names or {})
            now = _reached(entry, new_names or {})
            labelled = set(change.definitions)
            change.reach += [f"no longer runs `{x}`" for x in sorted(before - now) if x not in labelled]
            change.reach += [f"now runs `{x}`" for x in sorted(now - before) if x not in labelled]
            olds = {normalize(d) for d in old_map["functions"][fid]["libraries"]}
            news = {normalize(d) for d in entry["libraries"]}
            change.reach += [f"no longer runs the library {d}" for d in sorted(olds - news) if d not in libraries]
            change.reach += [f"now runs the library {d}" for d in sorted(news - olds) if d not in libraries]
        elif old_map is not None:
            change.status, change.why = "new", "no report in the previous release"
        if not baseline:
            change.status, change.why = "unknown", "the previous release's code map was not compared"
        for dist in sorted(own):
            ran_libraries.add(dist)
            if dist in libraries:
                change.libraries.append(libraries[dist])
        change.tests = sorted(f for f in entry.get("test_files", []) if f in changed_tests)
        result.append(change)
    outside = {"definitions": [], "modules": [], "libraries": [], "removed functions": []}
    for changeset in (changes, old_changes or {}):
        for file, what in sorted(changeset.items()):
            for _, name in sorted(what["definitions"]):
                label = f"{file}: {name}"
                if label not in attributed and label not in outside["definitions"]:
                    outside["definitions"].append(label)
            entry = file + (" (removed)" if what["removed"] else "")
            if what["module"] and file not in attributed and entry not in outside["modules"]:
                outside["modules"].append(entry)
    outside["libraries"] = [text for dist, text in sorted(libraries.items()) if dist not in ran_libraries]
    outside["removed functions"] = sorted(old_ids - set(code_map["functions"]))
    return result, outside


def _reached(entry: dict, names: dict[str, dict[int, str]]) -> set[str]:
    """What a function's tests ran, as "file: qualified name", the name taken from the source by first line."""
    out = set()
    for file, items in entry["code"].items():
        for line, name in items:
            out.add(f"{file}: {names.get(file, {}).get(line, name)}")
    return out


# -- notes -------------------------------------------------------------------------------------------------------

def changelog_section(changelog: str, version: str) -> str:
    """The CHANGELOG's section for version (from its `## VERSION` heading to the next `## `), without the
    heading; ValueError if there is none."""
    lines = changelog.splitlines()
    start = next((i for i, line in enumerate(lines) if re.match(rf"^## {re.escape(version)}(\s|$)", line)), None)
    if start is None:
        raise ValueError(f"CHANGELOG.md has no '## {version} (DATE)' section")
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    return "\n".join(lines[start + 1:end]).strip() + "\n"


def headings(section: str) -> list[str]:
    return [line[4:].strip() for line in section.splitlines() if line.startswith("### ")]


UNSEEN = ("The functions changed are found from the code their validation tests ran (every Python function, method, "
          "class body and module), on both this release and the previous one. Not seen that way: code a test runs "
          "in a subprocess, and changes outside cdexp's Python code (test fixtures, shared test code, the GUI's "
          "JavaScript); those files are listed above, and the Changes section describes every change in words. "
          "Module-level code (constants, tables, imports) runs once, at import, before the tests start: a change "
          "there counts against a function only when its tests ran some other code of that file, and is otherwise "
          "listed above as code no function's tests ran, though a function may still read it. A function marked "
          "\"no\" ran no changed code in these tests: that is evidence for a laboratory's own review, not proof that "
          "its behaviour is the same.")


def notes(version: str, date: str, commit: str, previous: str | None, section: str, changes: list[FunctionChange],
          outside: dict, verdicts: dict[str, str], not_covered: list[tuple[str, str]], *, signed: bool = False,
          other_files: list[str] | tuple = ()) -> str:
    """The release notes. signed False (no key given): an unsigned candidate, and the notes say so rather than
    name a tag or a signature that does not exist."""
    where = f"from commit `{commit}`"
    if signed:
        state = f"{where}, tag `{TAG_PREFIX}{version}`, signed by the release key."
    else:
        state = f"{where}. **Unsigned candidate**: no tag and no signature were made; it is not a release."
    out = [f"# CloudDiskExplorer {version}", "",
           f"Built {date}, {state} "
           + (f"Changes since `{previous}`." if previous else "The first numbered release."), ""]
    out += ["## Validated functions changed", ""]
    if previous is None:
        out += ["The first release: every function is new. Each function's validation report is in `validation/`, and "
                f"the code its tests ran is in `{CODE_MAP}`, the base the next release is compared with.", ""]
    else:
        out += ["A lab accredited to ISO/IEC 17025 must assess each function marked changed (or unknown) before "
                "using this release for it in casework (ANAB AR 3125 7.2.2.2, note).", "",
                "| Function | Changed | Validation on this release |", "|---|---|---|"]
        for c in changes:
            mark = {"yes": "**yes**", "unknown": "**unknown**", "new": "**new**"}.get(c.verdict, c.verdict)
            out.append(f"| {c.name} (`{c.id}`) | {mark} | {verdicts.get(c.id, '')} |")
        out.append("")
        for c in changes:
            if c.verdict == "no":
                continue
            out += [f"### {c.name} (`{c.id}`)", ""]
            if c.status in ("new", "unknown"):
                out.append(f"- {c.verdict}: {c.why}")
            out += [f"- code: `{d}`" for d in c.definitions]
            out += [f"- module-level code of `{m}`" for m in c.modules]
            out += [f"- library: {lib}" for lib in c.libraries]
            out += [f"- {r}" for r in c.reach]
            out += [f"- its tests changed: `{t}`" for t in c.tests]
            out.append("")
        if outside.get("removed functions"):
            out += ["### Validated functions removed", ""]
            out += [f"- `{f}`" for f in outside["removed functions"]] + [""]
        out += ["### Changed code that no validated function's tests ran", ""]
        listed = ([f"- code: `{d}`" for d in outside["definitions"]] + [f"- module-level code of `{m}`" for m in
                  outside["modules"]] + [f"- library: {lib}" for lib in outside["libraries"]])
        out += (listed or ["None."]) + [""]
        out += ["### Changed files not attributed to a function", ""]
        out += [f"- `{f}`" for f in other_files] or ["None."]
        out.append("")
    out += [UNSEEN, ""]
    if previous is None:
        out += ["| Function | Validation on this release |", "|---|---|"]
        out += [f"| `{fid}` | {verdict} |" for fid, verdict in verdicts.items()]
        out.append("")
    out += ["Functions with no validation report yet, whose changes are not tracked by function:", ""]
    out += [f"- {name}" for name, _ in not_covered] + [""]
    out += ["## Changes", "", section.strip(), ""]
    files = f"Listed with their SHA-256 in `{SUMS}`"
    if signed:
        files += (f", which the release key signs in `{SUMS}.sig`; the tag carries that list's own SHA-256 "
                  f"(`{BINDING}`), so the tag names this exact set of files. docs/releasing.md says how to check them.")
    else:
        files += "; not signed."
    out += ["## Files", "", files, ""]
    return "\n".join(out)


def tag_message(version: str, previous: str | None, section: str, changes: list[FunctionChange],
                sums_digest: str) -> str:
    lines = [f"CloudDiskExplorer {version}", ""]
    if previous is None:
        lines.append("The first numbered release.")
    else:
        changed = [c.id for c in changes if c.verdict == "yes"]
        lines.append(f"Validated functions changed since {previous}: {', '.join(changed) if changed else 'none'}.")
        for verdict in ("new", "unknown"):
            these = [c.id for c in changes if c.verdict == verdict]
            if these:
                lines.append(f"Validated functions {verdict}: {', '.join(these)}.")
    lines += ["", "Changes:"] + [f"- {h}" for h in headings(section)]
    lines += ["", f"{BINDING}: {sums_digest}"]
    return "\n".join(lines) + "\n"


# -- the manifest ------------------------------------------------------------------------------------------------

def manifest(version: str, commit: str, previous: str | None, previous_commit: str | None, functions: list[str],
             environment: dict, signed: bool) -> dict:
    return {"schema": SCHEMA, "version": version, "tag": f"{TAG_PREFIX}{version}", "commit": commit,
            "previous": previous, "previous_commit": previous_commit, "functions": sorted(functions),
            "signed": signed, "environment": environment}


def required_files(version: str, functions: list[str], legacy: bool = False) -> set[str]:
    """The files a release folder must hold, besides the two dist files and SHA256SUMS(.sig)."""
    files = {NOTES, CODE_MAP, "validation/index.json", "validation/pytest.log",
             *(LEGACY_LOCKS if legacy else LOCKS)}
    files |= {f"validation/validation-{f}.{suffix}" for f in functions for suffix in ("json", "md")}
    if not legacy:
        files.add(MANIFEST)
    return files


# -- checksums and signatures ------------------------------------------------------------------------------------

def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def write_sums(folder: Path) -> Path:
    """SHA256SUMS over every file in folder (subfolders included) but itself and its signature, in shasum's form."""
    lines = []
    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        rel = path.relative_to(folder).as_posix()
        if rel in (SUMS, SUMS + ".sig"):
            continue
        lines.append(f"{sha256(path)}  {rel}")
    target = folder / SUMS
    target.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))    # shasum's form on every platform: \n only
    return target


def _canonical(rel: str) -> bool:
    """A plain relative POSIX path: no backslash, drive, empty, "." or ".." part, nothing absolute."""
    if not rel or "\\" in rel or rel.startswith("/") or re.match(r"^[A-Za-z]:", rel) or "\0" in rel:
        return False
    parts = rel.split("/")
    return all(p not in ("", ".", "..") for p in parts) and PurePosixPath(rel).as_posix() == rel


def _is_link(status) -> bool:
    """Whether an lstat result is of a link: a symbolic link, or on Windows any reparse point. A junction there is
    a folder to lstat (its mode is a directory's, and is_symlink says no), yet it leads elsewhere as a symbolic
    link does: taken for a folder, a release's files could be read from outside it (found 2026-12-03, when the
    tests first made junctions)."""
    return stat.S_ISLNK(status.st_mode) or bool(
        getattr(status, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _regular(folder: Path, rel: str) -> str | None:
    """None when rel is a regular file under folder with no symbolic link or junction on the way; else what it is."""
    path = folder
    for i, part in enumerate(rel.split("/")):
        path = path / part
        try:
            status = path.lstat()
            mode = status.st_mode
        except FileNotFoundError:
            return "missing"
        except OSError as e:
            return f"unreadable ({e.strerror})"
        if _is_link(status):
            return "a symbolic link"
        last = i == len(rel.split("/")) - 1
        if last and not stat.S_ISREG(mode):
            return "not a regular file"
        if not last and not stat.S_ISDIR(mode):
            return "missing"
    return None


def read_sums(folder: Path) -> tuple[dict[str, str], list[str]]:
    """({path: SHA-256}, problems) from folder's SHA256SUMS: every line a checksum of a canonical relative path,
    each path once."""
    listed, problems = {}, []
    try:
        text = (folder / SUMS).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        return {}, [f"{SUMS}: unreadable ({e})"]
    for line in text.splitlines():
        digest, _, rel = line.partition("  ")
        if not re.fullmatch(r"[0-9a-f]{64}", digest) or not _canonical(rel):
            problems.append(f"not a checksum line: {line[:80]!r}")
        elif rel in listed or rel in (SUMS, SUMS + ".sig"):
            problems.append(f"{rel}: listed twice" if rel in listed else f"{rel}: lists itself")
        else:
            listed[rel] = digest
    return listed, problems


def _linked(path: Path) -> bool:
    try:
        return _is_link(path.lstat())
    except OSError:
        return False


def check_sums(folder: Path) -> list[str]:
    """Problems with folder's files against its SHA256SUMS ([] when every file matches, none is unlisted, and none
    is a link or anything but a regular file)."""
    listed, problems = read_sums(folder)
    for rel, digest in listed.items():
        what = _regular(folder, rel)
        if what is not None:
            problems.append(f"{rel}: {what}")
        elif sha256(folder / rel) != digest:
            problems.append(f"{rel}: SHA-256 differs")
    for path in sorted(folder.rglob("*")):
        rel = path.relative_to(folder).as_posix()
        if rel in listed or rel in (SUMS, SUMS + ".sig", SUMS + PQ_SUFFIX):
            if rel in (SUMS, SUMS + ".sig", SUMS + PQ_SUFFIX) and _linked(path):
                problems.append(f"{rel}: a symbolic link")
            continue
        if _linked(path):
            problems.append(f"{rel}: a symbolic link, not in {SUMS}")
        elif path.is_file():
            problems.append(f"{rel}: not in {SUMS}")
        elif not path.is_dir():
            problems.append(f"{rel}: not a regular file")
    return problems


def sign(file: Path, key: Path, env: dict | None = None) -> Path:
    """file's SSH signature (file.sig), by ssh-keygen -Y sign. key is a private key file, or the public key when
    the private one is held by the ssh-agent env names (as releases do: it is never written to disk)."""
    subprocess.run(["ssh-keygen", "-Y", "sign", "-q", "-f", str(key), "-n", NAMESPACE, str(file)], check=True,
                   capture_output=True, env=env)
    return file.with_name(file.name + ".sig")


def verify_signature(file: Path, allowed_signers: Path, principal: str = PRINCIPAL) -> tuple[bool, str]:
    """(good, ssh-keygen's message): file's .sig against allowed_signers."""
    try:
        with open(file, "rb") as data:
            done = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed_signers), "-I", principal, "-n",
                                   NAMESPACE, "-s", str(file) + ".sig"], stdin=data, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace")
    except OSError as e:
        return False, str(e)
    return done.returncode == 0, (done.stdout + done.stderr).strip()


def pq_fingerprint(public: bytes) -> str:
    import base64

    return "ml-dsa-87:SHA256:" + base64.b64encode(hashlib.sha256(public).digest()).decode().rstrip("=")


def pq_sign(file: Path, seed: bytes) -> Path:
    """file's ML-DSA-87 signature (file.mldsa) by the key of this 32-byte seed, with PQ_CONTEXT."""
    from cryptography.hazmat.primitives.asymmetric import mldsa

    out = file.with_name(file.name + PQ_SUFFIX)
    out.write_bytes(mldsa.MLDSA87PrivateKey.from_seed_bytes(seed).sign(file.read_bytes(), PQ_CONTEXT))
    return out


def pq_signers(path: Path) -> dict:
    """{"required_from": version, "keys": [public key bytes], "fingerprints": [...]} of a pq-signers file."""
    import base64

    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("format") != PQ_SIGNERS_FORMAT:
        raise ValueError(f"{path}: not a {PQ_SIGNERS_FORMAT} file")
    # one list, each signer's key checked against that same signer's fingerprint: the keys were filtered by principal
    # too and the signers not, so another principal's ML-DSA signer listed first moved the pairing and a good file was
    # refused (the engineering review's D-209)
    signers = [s for s in data.get("signers") or []
               if s.get("algorithm") == "ml-dsa-87" and s.get("principal") == PRINCIPAL]
    keys = [base64.b64decode(s["public_key"], validate=True) for s in signers]
    for s, key in zip(signers, keys):
        if s.get("fingerprint") != pq_fingerprint(key):
            raise ValueError(f"{path}: a signer's fingerprint is not its key's")
    required = str(data.get("required_from") or "")
    parse_version(required)
    return {"required_from": required, "keys": keys, "fingerprints": [pq_fingerprint(k) for k in keys]}


def pq_verify(file: Path, signers: dict) -> tuple[bool, str]:
    """(good, what) of file.mldsa against the pq signers' keys."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import mldsa

    try:
        signature = file.with_name(file.name + PQ_SUFFIX).read_bytes()
        data = file.read_bytes()
    except OSError as e:
        return False, str(e)
    for key in signers["keys"]:
        try:
            mldsa.MLDSA87PublicKey.from_public_bytes(key).verify(signature, data, PQ_CONTEXT)
            return True, f"good ML-DSA-87 signature by {pq_fingerprint(key)}"
        except (InvalidSignature, ValueError):
            continue
    return False, "no trusted ML-DSA-87 key made this signature"


def fingerprints(allowed_signers: Path) -> list[str]:
    """The SHA-256 fingerprint of each key an allowed_signers file names, as `ssh-keygen -l` prints it."""
    out = []
    for line in allowed_signers.read_text(encoding="utf-8").splitlines():
        found = re.search(r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-\S+|sk-\S+)\s+([A-Za-z0-9+/=]+)", line)
        if found and not line.lstrip().startswith("#"):
            done = subprocess.run(["ssh-keygen", "-l", "-f", "-"], input=f"{found.group(1)} {found.group(2)}\n",
                                  capture_output=True, text=True, encoding="utf-8", errors="replace")
            fields = done.stdout.split()
            out.append(f"{fields[1]} ({fields[-1].strip('()')})" if done.returncode == 0 and len(fields) > 2
                       else f"unreadable key: {found.group(1)}")
    return out


# -- the tag -----------------------------------------------------------------------------------------------------

def tag_problems(repo: Path, tag: str, commit: str, allowed_signers: Path, sums_digest: str | None) -> list[str]:
    """Problems with tag: it must be an annotated tag object signed by a key allowed_signers names, peel to commit,
    and (sums_digest given) carry the release's SHA256SUMS digest in its signed message. The tag object is resolved
    once, by its id, so the object verified is the object read."""
    try:
        oid = git(repo, "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}").strip()
    except subprocess.CalledProcessError:
        return [f"tag {tag}: not in the repository"]
    if git(repo, "cat-file", "-t", oid).strip() != "tag":
        return [f"tag {tag}: a lightweight tag, not a signed tag object"]
    problems = []
    body = git_bytes(repo, "cat-file", "tag", oid)
    payload, signature, why = split_tag(body)
    if why:
        return [f"tag {tag}: {why}"]
    good, said = verify_bytes(payload, signature, allowed_signers, "git")
    if not good:
        problems.append(f"tag {tag}: {said[-500:] or 'not a good signature by ' + PRINCIPAL}")
    body = body.decode("utf-8", "replace")
    peeled = git(repo, "rev-parse", f"{oid}^{{commit}}").strip()
    if peeled != commit:
        problems.append(f"tag {tag} is on commit {peeled}, but the release names {commit}")
    if sums_digest is not None:
        named = re.findall(rf"^{BINDING}: ([0-9a-f]{{64}})$", body, re.M)
        if named != [sums_digest]:
            problems.append(f"tag {tag} names SHA256SUMS {named or 'not at all'}, but this folder's is {sums_digest}")
    return problems


# git's signature markers (gpg-interface.c): the signature starts at the first line that begins with any of them
SIGNATURE_MARKERS = (b"-----BEGIN PGP SIGNATURE-----", b"-----BEGIN PGP MESSAGE-----",
                     b"-----BEGIN SIGNED MESSAGE-----", b"-----BEGIN SSH SIGNATURE-----")


def split_tag(body: bytes) -> tuple[bytes, bytes, str | None]:
    """(signed payload, signature, None) of a tag object, split as git splits it: at the first line beginning with
    any of git's signature markers. The third item says why the tag is refused instead: a carriage return
    anywhere, no signature, a first signature that is not SSH, or another marker after it. The signature is then
    checked by ssh-keygen itself (verify_bytes), not by git, whose verifier depends on the block it finds."""
    if b"\r" in body:
        return b"", b"", "a carriage return in the tag object"
    starts = [i for i, line in enumerate(body.split(b"\n")) if line.startswith(SIGNATURE_MARKERS)]
    if not starts:
        return b"", b"", "not signed"
    lines = body.split(b"\n")
    first = lines[starts[0]]
    if first != SIGNATURE_MARKERS[3] or len(starts) != 1:
        return b"", b"", f"not signed with one SSH signature (it begins {first[:40].decode(errors='replace')!r})"
    cut = sum(len(line) + 1 for line in lines[:starts[0]])
    return body[:cut], body[cut:], None


def verify_bytes(payload: bytes, signature: bytes, allowed_signers: Path, namespace: str,
                 principal: str = PRINCIPAL) -> tuple[bool, str]:
    """(good, ssh-keygen's message): signature over payload, for principal in namespace, by a key allowed_signers
    names for it. ssh-keygen enforces the principal and namespace itself."""
    import tempfile

    with tempfile.TemporaryDirectory() as folder:
        sig = Path(folder) / "signature"
        sig.write_bytes(signature)
        done = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed_signers), "-I", principal, "-n",
                               namespace, "-s", str(sig)], input=payload, capture_output=True)
    return done.returncode == 0, (done.stdout + done.stderr).decode("utf-8", "replace").strip()


def sign_and_tag(repo: Path, sums: Path, tag: str, commit: str, message: str, signing_key: Path,
                 allowed_signers: Path, env: dict | None = None) -> None:
    """Sign SHA256SUMS and check the signature, then make the signed tag and check it (its signature, its commit,
    its SHA256SUMS digest). The tag is made only after the signature checks, and a tag this call made that does
    not check is deleted again, so a failure leaves no tag to block a retry. Raises RuntimeError on any failure.
    signing_key: a private key file, or the public key when env names an ssh-agent that holds the private one."""
    try:
        sign(sums, signing_key, env)
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"signing {SUMS} failed: {(e.stderr or b'').decode(errors='replace').strip()}") from None
    good, said = verify_signature(sums, allowed_signers)
    if not good:
        raise RuntimeError(f"the signature does not verify: {said}")
    made = subprocess.run(["git", "-c", "gpg.format=ssh", "-c", f"user.signingkey={signing_key}", "tag", "-s", tag,
                           "-F", "-", commit], cwd=repo, env=env, input=message, text=True, capture_output=True,
                          encoding="utf-8", errors="replace")
    if made.returncode != 0:
        raise RuntimeError(f"git tag failed: {made.stderr.strip()}")
    problems = tag_problems(repo, tag, commit, allowed_signers, sha256(sums))
    if problems:
        subprocess.run(["git", "tag", "-d", tag], cwd=repo, capture_output=True)
        raise RuntimeError("the new tag does not check, so it was deleted: " + "; ".join(problems))


STABLE_TAG = re.compile(r"stable-\d{8}[a-z]?")


def sign_stable_tag(repo: Path, tag: str, commit: str, message: str, signing_key: Path, allowed_signers: Path,
                    env: dict | None = None) -> None:
    """A named stable build's tag (docs/stable-builds.md): an annotated tag `stable-YYYYMMDD[a-z]` on `commit`, signed
    with the release key and checked (its signature, its commit) before this returns; a tag this call made that does
    not check is deleted again. Raises RuntimeError. signing_key and env as sign_and_tag's."""
    if not STABLE_TAG.fullmatch(tag):
        raise RuntimeError(f"{tag!r} is not a stable build's name (stable-YYYYMMDD, a letter after it for a second)")
    made = subprocess.run(["git", "-c", "gpg.format=ssh", "-c", f"user.signingkey={signing_key}", "tag", "-s", tag,
                           "-F", "-", commit], cwd=repo, env=env, input=message, text=True, capture_output=True,
                          encoding="utf-8", errors="replace")
    if made.returncode != 0:
        raise RuntimeError(f"git tag failed: {made.stderr.strip()}")
    full = git(repo, "rev-parse", f"{commit}^{{commit}}").strip()
    problems = tag_problems(repo, tag, full, allowed_signers, None)
    if problems:
        subprocess.run(["git", "tag", "-d", tag], cwd=repo, capture_output=True)
        raise RuntimeError("the new tag does not check, so it was deleted: " + "; ".join(problems))


# -- the release folder ------------------------------------------------------------------------------------------

def verdicts(index: dict) -> dict[str, str]:
    return {r["function"]: r["verdict"] for r in index["reports"] if r["file"].endswith(".json")}


def load_json(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


ACCEPTED = ("met:", "partly met:")


def validation_problems(folder: Path, expected: list[str], code_map: dict | None) -> list[str]:
    """Problems with folder's validation/: pytest exited 0, each expected function has exactly one JSON and one
    Markdown report, no other function has one, each report is the file the index hashes, each verdict is "met"
    or "partly met", and the code map traced code for each function."""
    try:
        index = load_json(folder / "validation" / "index.json")
    except (OSError, ValueError) as e:
        return [f"validation/index.json: unreadable ({e})"]
    problems = []
    if index.get("pytest_exit_status") != 0:
        problems.append(f"validation: pytest exit status {index.get('pytest_exit_status')}, not 0")
    seen: dict[tuple[str, str], int] = {}
    for report in index.get("reports", []):
        fid, name = report.get("function"), report.get("file", "")
        suffix = name.rsplit(".", 1)[-1]
        seen[(fid, suffix)] = seen.get((fid, suffix), 0) + 1
        if name != f"validation-{fid}.{suffix}" or suffix not in ("json", "md"):
            problems.append(f"validation: an unexpected report name {name!r}")
            continue
        path = folder / "validation" / name
        if _regular(folder, f"validation/{name}") is not None:
            problems.append(f"validation/{name}: missing")
        elif sha256(path) != report.get("sha256"):
            problems.append(f"validation/{name}: not the report index.json hashes")
        if not str(report.get("verdict", "")).startswith(ACCEPTED):
            problems.append(f"validation: {fid}: {report.get('verdict')!r}")
    for key, count in sorted(seen.items(), key=str):
        if count > 1:
            problems.append(f"validation: {key[0]} has {count} {key[1]} reports")
    ids = {fid for fid, _ in seen}
    for fid in sorted(set(expected) - ids):
        problems.append(f"validation: no report for {fid}")
    for fid in sorted(ids - set(expected)):
        problems.append(f"validation: a report for {fid}, which is not a function of this release")
    for fid in sorted(set(expected)):
        if {(fid, "json"), (fid, "md")} - set(seen) and fid in ids:
            problems.append(f"validation: {fid} lacks its JSON or Markdown report")
    if code_map is not None:
        functions = code_map.get("functions", {})
        if set(functions) != set(expected):
            problems.append(f"{CODE_MAP}: functions {sorted(functions)} are not {sorted(expected)}")
        for fid in sorted(set(functions) & set(expected)):
            if not functions[fid].get("code"):
                problems.append(f"{CODE_MAP}: {fid} has no traced code")
    return problems


def dist_problems(folder: Path, version: str, commit: str, repo: Path) -> list[str]:
    """The wheel and the sdist, which nothing here runs: exactly one of each, named for version.

    The wheel holds only cdexp/ (every file the commit's own, by git blob id, plus the build stamp, which must name
    commit, clean) and its dist-info's METADATA, WHEEL, RECORD, entry_points.txt and licenses/: nothing else (no
    .pth, no .data/, no other top-level name, no name twice). Its entry points are pyproject's [project.scripts] at
    commit; RECORD gives every member's hash; METADATA says version. The sdist is the commit's tracked files
    exactly, plus PKG-INFO saying version, with no link or special file. cdexp/__init__.py at commit must say
    version too: it is what `cdexp --version` and every output stamp report."""
    dist = folder / "dist"
    wheels, sdists = sorted(dist.glob("*.whl")), sorted(dist.glob("*.tar.gz"))
    others = sorted(p.name for p in dist.iterdir() if p not in (*wheels, *sdists)) if dist.is_dir() else []
    problems = [f"dist/{n}: not a wheel or an sdist" for n in others]
    if len(wheels) != 1 or len(sdists) != 1:
        return problems + [f"dist: {len(wheels)} wheels and {len(sdists)} sdists, not one of each"]
    wheel, sdist = wheels[0], sdists[0]
    if wheel.name != f"{DIST}-{version}-py3-none-any.whl":
        problems.append(f"dist/{wheel.name}: not the wheel of {version}")
    if sdist.name != f"{DIST}-{version}.tar.gz":
        problems.append(f"dist/{sdist.name}: not the sdist of {version}")
    try:
        blobs = _blobs_at(repo, commit)
    except subprocess.CalledProcessError:
        return problems + [f"commit {commit}: not in the repository"]
    problems += _version_problems(repo, commit, version)
    problems += [f"dist/{wheel.name}: {p}" for p in _wheel_problems(wheel, version, commit, blobs, repo)]
    problems += [f"dist/{sdist.name}: {p}" for p in _sdist_problems(sdist, version, blobs)]
    return problems


STAMP = "cdexp/_build.json"       # the wheel build hook's record of the commit (hatch_build.py): not in an sdist


def _wheel_members(path: Path) -> dict[str, bytes]:
    import zipfile

    with zipfile.ZipFile(path) as z:
        return {i.filename: z.read(i) for i in z.infolist() if not i.is_dir()}


def wheel_differences(release: Path, rebuilt: Path) -> list[str]:
    """What differs between the release's wheel (built from the tree) and one built again from its sdist: every
    member byte for byte, except the build stamp only the tree's build can write (STAMP), and its line in RECORD."""
    ours, theirs = _wheel_members(release), _wheel_members(rebuilt)

    def without_stamp(members):
        out = {}
        for name, data in members.items():
            if name == STAMP:
                continue
            if name.endswith(".dist-info/RECORD"):
                data = b"".join(line for line in data.splitlines(keepends=True)
                                if not line.startswith(STAMP.encode() + b","))
            out[name] = data
        return out

    ours, theirs = without_stamp(ours), without_stamp(theirs)
    problems = [f"{n}: only in the release's wheel" for n in sorted(set(ours) - set(theirs))]
    problems += [f"{n}: only in the wheel built from the sdist" for n in sorted(set(theirs) - set(ours))]
    problems += [f"{n}: differs" for n in sorted(set(ours) & set(theirs)) if ours[n] != theirs[n]]
    return problems


def rebuild_problems(sdist: Path, wheel: Path, build) -> list[str]:
    """Whether the sdist builds the wheel the release ships: unpack it into a new folder, build a wheel there with
    `build(source folder, out folder)` (the release's pinned backend), and compare (wheel_differences). A user who
    installs from the sdist gets the same files, the build stamp apart."""
    import tarfile
    import tempfile

    with tempfile.TemporaryDirectory(prefix="cdexp-sdist-") as work:
        work = Path(work)
        with tarfile.open(sdist) as tar:
            members = [m for m in tar.getmembers() if m.isfile() or m.isdir()]   # _sdist_problems refused the rest
            if hasattr(tarfile, "data_filter"):     # 3.10.12 and later: refuse links and paths out of the folder
                tar.extractall(work / "src", members=members, filter="data")
            else:
                tar.extractall(work / "src", members=members)
        roots = [p for p in (work / "src").iterdir() if p.is_dir()]
        if len(roots) != 1:
            return [f"{sdist.name}: {len(roots)} top-level folders, not one"]
        out = work / "out"
        out.mkdir()
        try:
            build(roots[0], out)
        except Exception as exc:                # said, not passed over: the release stops on it
            return [f"{sdist.name}: building a wheel from it failed: {exc}"]
        built = sorted(out.glob("*.whl"))
        if len(built) != 1:
            return [f"{sdist.name}: building it gave {len(built)} wheels, not one"]
        if built[0].name != wheel.name:
            return [f"{sdist.name}: it builds {built[0].name}, not {wheel.name}"]
        return [f"{sdist.name} rebuilt: {p}" for p in wheel_differences(wheel, built[0])]


def _blobs_at(repo: Path, commit: str) -> dict[str, str]:
    """{path: git blob id} of every file the commit tracks (git ls-tree: nothing is checked out or read whole)."""
    out = {}
    for line in git(repo, "ls-tree", "-r", "-z", "--full-tree", commit).split("\0"):
        if line:
            meta, path = line.split("\t", 1)
            mode, kind, oid = meta.split()
            out[path] = oid if kind == "blob" and mode in ("100644", "100755") else f"({mode} {kind})"
    return out


def _blob_id(data: bytes) -> str:
    """git's own name for a file's bytes (SHA-1 over "blob LENGTH\\0" and the bytes): compared with ls-tree's."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def _version_problems(repo: Path, commit: str, version: str) -> list[str]:
    try:
        init = git(repo, "show", f"{commit}:cdexp/__init__.py")
    except subprocess.CalledProcessError:
        return ["cdexp/__init__.py: not in the commit"]
    said = re.search(r'^__version__ = "([^"]+)"', init, re.M)
    if said is None or said.group(1) != version:
        return [f"cdexp/__init__.py at the commit says {said.group(1) if said else 'no version'}, not {version}: "
                "the installed package reports that version"]
    return []


WHEEL_FILE = re.compile(rb"Wheel-Version: 1\.0\nGenerator: hatchling \d+(\.\d+)*\nRoot-Is-Purelib: true\n"
                        rb"Tag: py3-none-any\n\n?")
# METADATA headers that say nothing about what installing the wheel fetches or runs; every other header is either
# compared with pyproject (Name, Version, Requires-Python, Requires-Dist, Provides-Extra) or refused
DESCRIPTIVE = {"metadata-version", "summary", "description", "description-content-type", "keywords", "home-page",
               "download-url", "author", "author-email", "maintainer", "maintainer-email", "license",
               "license-expression", "license-file", "classifier", "project-url", "platform", "supported-platform"}


def metadata_problems(raw: bytes, pyproject: str, version: str) -> list[str]:
    """The wheel's METADATA against pyproject.toml at the commit: the same name, version, Python range, extras and
    dependencies (compared as parsed requirements: names, specifiers, extras and markers, an extra's own marker
    joined with its `extra == "name"`), no direct URL, and no header outside DESCRIPTIVE beside those. Needs
    `packaging` (and `tomli` before Python 3.11), which the test lock holds; without them it refuses."""
    import email.parser

    try:
        from packaging.markers import Marker
        from packaging.requirements import InvalidRequirement, Requirement
        from packaging.specifiers import SpecifierSet
        from packaging.utils import canonicalize_name
        try:
            import tomllib
        except ImportError:                                  # Python 3.10
            import tomli as tomllib
    except ImportError as e:
        return [f"cannot be checked: {e.name} is not installed (it is in requirements-test.lock)"]
    try:
        project = tomllib.loads(pyproject)["project"]
    except (ValueError, KeyError) as e:
        return [f"pyproject.toml at the commit has no [project] to compare with ({e})"]
    meta = email.parser.BytesParser().parsebytes(raw, headersonly=True)
    problems = [f"the header {k!r} is not one this check knows" for k in sorted({k.lower() for k in meta.keys()})
                if k not in DESCRIPTIVE | {"name", "version", "requires-python", "requires-dist", "provides-extra"}]
    if canonicalize_name(meta.get("Name", "")) != canonicalize_name(project.get("name", "")):
        problems.append(f"Name {meta.get('Name')!r} is not pyproject's {project.get('name')!r}")
    if meta.get_all("Version") != [version]:
        problems.append(f"Version {meta.get_all('Version')} is not {version}")
    try:
        if SpecifierSet(meta.get("Requires-Python", "")) != SpecifierSet(project.get("requires-python", "")):
            problems.append(f"Requires-Python {meta.get('Requires-Python')!r} is not pyproject's")
    except ValueError:
        problems.append(f"Requires-Python {meta.get('Requires-Python')!r} is not a version range")
    optional = project.get("optional-dependencies", {})
    extras = {canonicalize_name(e) for e in meta.get_all("Provides-Extra", [])}
    if extras != {canonicalize_name(e) for e in optional} or len(extras) != len(meta.get_all("Provides-Extra", [])):
        problems.append(f"Provides-Extra {sorted(extras)} is not pyproject's {sorted(optional)}")

    def key(req: Requirement) -> tuple:
        return (canonicalize_name(req.name), str(req.specifier), tuple(sorted(req.extras)),
                str(req.marker) if req.marker else "")

    try:
        expected = [key(Requirement(d)) for d in project.get("dependencies", [])]
        for extra, deps in optional.items():
            for d in deps:
                req = Requirement(d)
                own = f"({req.marker}) and " if req.marker else ""
                req.marker = Marker(f'{own}extra == "{canonicalize_name(extra)}"')
                expected.append(key(req))
        found = []
        for line in meta.get_all("Requires-Dist", []):
            req = Requirement(line)
            if req.url:
                problems.append(f"Requires-Dist {line!r} names a direct URL")
            found.append(key(req))
    except InvalidRequirement as e:
        return problems + [f"a requirement does not parse ({e})"]
    for k in sorted(set(found) - set(expected)):
        problems.append(f"Requires-Dist {k[0]}{k[1]} ({k[3] or 'always'}) is not in pyproject")
    for k in sorted(set(expected) - set(found)):
        problems.append(f"pyproject's {k[0]}{k[1]} ({k[3] or 'always'}) is not in Requires-Dist")
    if len(found) != len(set(found)):
        problems.append("Requires-Dist names a requirement twice")
    return problems


def entry_points_text(scripts: dict[str, str]) -> bytes:
    """entry_points.txt as hatchling writes it from [project.scripts]: one section, the scripts in order."""
    if not scripts:
        return b""
    return ("[console_scripts]\n" + "".join(f"{n} = {v}\n" for n, v in scripts.items())).encode("utf-8")


def _scripts_at(repo: Path, commit: str) -> dict[str, str]:
    """pyproject.toml's [project.scripts] at commit, {name: "module:function"}."""
    text = git(repo, "show", f"{commit}:pyproject.toml")
    found = re.search(r"^\[project\.scripts\]\n(.*?)(?=^\[|\Z)", text, re.M | re.S)
    return dict(re.findall(r'^([A-Za-z0-9_.-]+)\s*=\s*"([^"]+)"', found.group(1), re.M)) if found else {}


def _wheel_problems(wheel: Path, version: str, commit: str, blobs: dict[str, str], repo: Path) -> list[str]:
    import base64
    import csv

    info = f"{DIST}-{version}.dist-info/"
    allowed = {info + n for n in ("METADATA", "WHEEL", "RECORD", "entry_points.txt")}
    problems = []
    try:
        z = zipfile.ZipFile(wheel)
    except (OSError, zipfile.BadZipFile) as e:
        return [f"unreadable ({e})"]
    with z:
        seen, data = set(), {}
        for name in (i.filename for i in z.infolist()):
            if name in seen:
                problems.append(f"{name}: in the wheel twice")
                continue
            seen.add(name)
            if name.endswith("/") and _canonical(name[:-1]):
                continue
            if not _canonical(name):
                problems.append(f"{name!r}: not a plain relative path")
            elif not (name.startswith("cdexp/") or name in allowed or name.startswith(info + "licenses/")):
                problems.append(f"{name}: not a file this package's wheel holds")
            else:
                data[name] = z.read(name)
    stamp_bytes = data.get("cdexp/_build.json")
    try:
        stamp = json.loads(stamp_bytes) if stamp_bytes is not None else None
    except ValueError:
        stamp = None
    if stamp != {"commit": commit, "dirty": False}:
        problems.append(f"its build stamp is {stamp}, not commit {commit}, clean")
    package = {n: b for n, b in data.items() if n.startswith("cdexp/") and n != "cdexp/_build.json"}
    problems += _compare(package, {n: oid for n, oid in blobs.items() if n.startswith("cdexp/")})
    for name in sorted(allowed - set(data)):
        problems.append(f"{name}: missing")
    try:
        project = git(repo, "show", f"{commit}:pyproject.toml")
    except subprocess.CalledProcessError:
        project = ""
    problems += [f"{info}METADATA: {p}" for p in metadata_problems(data.get(info + "METADATA", b""), project,
                                                                   version)]
    if not WHEEL_FILE.fullmatch(data.get(info + "WHEEL", b"")):
        problems.append(f"{info}WHEEL is not hatchling's, for a pure-Python py3-none-any wheel")
    # byte for byte the text hatchling writes from pyproject's [project.scripts], so no installer can read more
    # into it than this check did
    expected = entry_points_text(_scripts_at(repo, commit))
    if data.get(info + "entry_points.txt") not in (expected, expected + b"\n"):
        problems.append(f"{info}entry_points.txt is not pyproject's [project.scripts] at the commit, exactly")
    record = data.get(info + "RECORD")
    if record is not None:
        rows = {r[0]: r[1] for r in csv.reader(io.StringIO(record.decode("utf-8", "replace"))) if r}
        for name, body in sorted(data.items()):
            if name == info + "RECORD":
                continue
            digest = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(body).digest()).rstrip(b"=").decode()
            if rows.get(name) != digest:
                problems.append(f"{name}: RECORD does not give its hash")
        problems += [f"{n}: in RECORD, not in the wheel" for n in sorted(set(rows) - set(data))]
    return problems[:30] + ([f"and {len(problems) - 30} more"] if len(problems) > 30 else [])


def _sdist_problems(sdist: Path, version: str, blobs: dict[str, str]) -> list[str]:
    """Member by member, one at a time: the sdist is large (the tests' fixtures)."""
    prefix = f"{DIST}-{version}/"
    problems, found, meta = [], {}, None
    try:
        with tarfile.open(sdist, "r:gz") as t:
            for m in t:
                if m.isdir() and _canonical(m.name.rstrip("/")):
                    continue
                if not m.isfile() or not m.name.startswith(prefix) or not _canonical(m.name):
                    problems.append(f"{m.name!r}: a link, special file or path outside {prefix}")
                    continue
                rel = m.name[len(prefix):]
                if rel in found or (rel == "PKG-INFO" and meta is not None):
                    problems.append(f"{rel}: in the sdist twice")
                    continue
                body = t.extractfile(m).read()
                if rel == "PKG-INFO":
                    meta = body.decode("utf-8", "replace")
                else:
                    found[rel] = _blob_id(body)
    except (OSError, tarfile.TarError, EOFError) as e:
        return [f"unreadable ({e})"]
    if not re.search(rf"^Version: {re.escape(version)}$", meta or "", re.M):
        problems.append(f"its PKG-INFO does not say Version: {version}")
    return problems + _compare_ids(found, blobs)


def _compare(shipped: dict[str, bytes], tree: dict[str, str]) -> list[str]:
    return _compare_ids({n: _blob_id(b) for n, b in shipped.items()}, tree)


def _compare_ids(shipped: dict[str, str], tree: dict[str, str]) -> list[str]:
    problems = [f"{n}: not in the commit" for n in sorted(set(shipped) - set(tree))]
    problems += [f"{n}: missing (in the commit)" for n in sorted(set(tree) - set(shipped))]
    problems += [f"{n}: differs from the commit" for n in sorted(set(shipped) & set(tree)) if shipped[n] != tree[n]]
    return problems[:20] + ([f"and {len(problems) - 20} more"] if len(problems) > 20 else [])


@dataclass
class Checked:
    """What verify_folder found: the release's version, commit and format, and every problem."""
    problems: list[str]
    version: str | None = None
    commit: str | None = None
    legacy: bool = False
    manifest: dict | None = None
    notes: list[str] = field(default_factory=list)      # what a legacy release gets wrong, that does not fail it


def verify_folder(folder: Path, repo: Path, allowed_signers: Path, pq_signers_path: Path | None = None) -> Checked:
    """Check a release folder against the repository: the signature over SHA256SUMS first (nothing else in the
    folder is read before it checks), then every file against SHA256SUMS, the files a release must hold, the
    manifest, the signed tag (on the manifest's commit, naming this SHA256SUMS), the wheel and sdist (stamped with
    and built from that commit), the locks (the commit's own), and the validation reports. Nothing in the folder
    is run.

    A folder with no release.json is the legacy format of 0.1.0: its commit is read from the signed notes, and its
    tag names the commit but not the file set (it has no Release-SHA256SUMS), which the result's legacy says."""
    folder = Path(folder)
    sums = folder / SUMS
    for name in (SUMS, SUMS + ".sig"):
        what = _regular(folder, name)
        if what is not None:
            return Checked([f"{name}: {what}"])
    good, said = verify_signature(sums, allowed_signers)
    if not good:
        return Checked([f"{SUMS}.sig: {said}"])
    # the ML-DSA-87 signature, checked as the SSH one is, before anything else in the folder is read; whether one
    # was required is known only from the signed manifest's version, checked below
    pq_path = Path(pq_signers_path) if pq_signers_path else Path(allowed_signers).with_name("pq-signers.json")
    try:
        pq = pq_signers(pq_path)
    except (OSError, ValueError, KeyError, TypeError) as e:
        return Checked([f"{pq_path.name}: {e}"])
    has_pq = (folder / (SUMS + PQ_SUFFIX)).exists()
    if has_pq:
        what = _regular(folder, SUMS + PQ_SUFFIX)
        if what is not None:
            return Checked([f"{SUMS}{PQ_SUFFIX}: {what}"])
        good, said = pq_verify(sums, pq)
        if not good:
            return Checked([f"{SUMS}{PQ_SUFFIX}: {said}"])
    problems = check_sums(folder)
    if problems:
        return Checked(problems)
    listed, _ = read_sums(folder)
    legacy = MANIFEST not in listed
    result = Checked([], legacy=legacy)
    try:
        if legacy:
            text = (folder / NOTES).read_text(encoding="utf-8")
            title = re.match(rf"# CloudDiskExplorer ({VERSION.pattern})\n", text)
            commit = re.search(r"from commit `([0-9a-f]{40})`", text)
            if title is None or commit is None:
                return Checked([f"{NOTES}: no version and commit in the legacy form"], legacy=True)
            result.version, result.commit = title.group(1), commit.group(1)
            functions = sorted(verdicts(load_json(folder / "validation" / "index.json")))
        else:
            data = load_json(folder / MANIFEST)
            result.manifest = data
            if (data.get("schema") != SCHEMA or not isinstance(data.get("version"), str)
                    or not VERSION.fullmatch(data["version"]) or data.get("tag") != f"{TAG_PREFIX}{data['version']}"
                    or not HEX40.fullmatch(str(data.get("commit"))) or data.get("signed") is not True
                    or not isinstance(data.get("functions"), list)):
                return Checked([f"{MANIFEST}: not a signed release manifest of schema {SCHEMA}"], manifest=data)
            result.version, result.commit, functions = data["version"], data["commit"], data["functions"]
        code_map = load_json(folder / CODE_MAP) if (folder / CODE_MAP).is_file() else None
    except (OSError, ValueError, KeyError, TypeError) as e:
        result.problems.append(f"the release's own files are unreadable: {e}")
        return result
    if has_pq:
        result.notes.append(f"{SUMS}{PQ_SUFFIX}: a good ML-DSA-87 signature (post-quantum) beside the Ed25519 one")
    elif parse_version(result.version) >= parse_version(pq["required_from"]):
        result.problems.append(f"{SUMS}{PQ_SUFFIX}: missing: a release from {pq['required_from']} on carries an "
                               f"ML-DSA-87 signature beside the Ed25519 one")
    else:
        result.notes.append(f"made before ML-DSA-87 signatures ({pq['required_from']}): checked on Ed25519 alone")
    have = set(listed)
    need = required_files(result.version, functions, legacy)
    result.problems += [f"{n}: missing (a release must hold it)" for n in sorted(need - have)]
    extra = {n for n in have - need if not n.startswith("dist/")}
    result.problems += [f"{n}: not a file a release holds" for n in sorted(extra)]
    tag = f"{TAG_PREFIX}{result.version}"
    result.problems += tag_problems(repo, tag, result.commit, allowed_signers, None if legacy else sha256(sums))
    if not _exists(repo, result.commit):
        result.problems.append(f"commit {result.commit}: not in the repository")
        return result
    found = dist_problems(folder, result.version, result.commit, repo)
    if legacy:                          # 0.1.0's package reports 0.1.0.dev0: wrong, known, and not a forgery
        result.notes += [p for p in found if p.startswith("cdexp/__init__.py at the commit says")]
    result.problems += [p for p in found if p not in result.notes]
    for name in (LEGACY_LOCKS if legacy else LOCKS):
        try:
            committed = git_bytes(repo, "show", f"{result.commit}:{name}")
        except subprocess.CalledProcessError:
            result.problems.append(f"{name}: not in commit {result.commit}")
            continue
        if (folder / name).is_file() and (folder / name).read_bytes() != committed:
            result.problems.append(f"{name}: not the lock in commit {result.commit}")
    result.problems += validation_problems(folder, functions, code_map)
    return result


def _exists(repo: Path, rev: str) -> bool:
    return subprocess.run(["git", "cat-file", "-e", f"{rev}^{{commit}}"], cwd=repo, capture_output=True).returncode == 0
