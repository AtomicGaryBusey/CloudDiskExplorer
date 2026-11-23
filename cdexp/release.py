"""Numbered, signed releases (standards plan workstream A3): which validated functions a release changed, its
notes, its checksums and their signature. tools/release.py drives it; docs/releasing.md is the procedure.

A practitioner validates a release, not a commit, and under ANAB AR 3125 7.2.2.2 (note) a lab must be able to tell
from a release's notes which functions it changed. So the notes do not rely on anyone's memory of what changed: each
validated function's tests are run with their code recorded (validation.run's code_map: every Python function,
method, class body and module they started, and every library they ran), and a function is changed when a
definition its tests ran differs from the last release, or a library its tests ran is at another version. Changed
code that no validated function's tests ran is listed on its own, so nothing is left out of the notes.

What it cannot see: code a test runs in a subprocess, and a change outside Python (a fixture, the GUI's
JavaScript). The notes say so.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

VERSION = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
TAG_PREFIX = "v"
NAMESPACE = "file"                         # ssh-keygen -Y's namespace for the checksum file's signature
PRINCIPAL = "cdexp-release"                # the signer's name in release/allowed_signers
SUMS = "SHA256SUMS"
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def parse_version(text: str) -> tuple[int, int, int]:
    found = VERSION.match(text)
    if not found:
        raise ValueError(f"not a release number (MAJOR.MINOR.PATCH): {text!r}")
    return tuple(int(x) for x in found.groups())


def git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True).stdout


def release_tags(root: Path) -> list[str]:
    """The release tags (vMAJOR.MINOR.PATCH), oldest first."""
    tags = [t for t in git(root, "tag", "--list", f"{TAG_PREFIX}*").split() if VERSION.match(t[len(TAG_PREFIX):])]
    return sorted(tags, key=lambda t: parse_version(t[len(TAG_PREFIX):]))


def previous_tag(root: Path, version: str) -> str | None:
    """The newest release tag older than version, or None for the first release."""
    mine = parse_version(version)
    older = [t for t in release_tags(root) if parse_version(t[len(TAG_PREFIX):]) < mine]
    return older[-1] if older else None


# -- what changed ------------------------------------------------------------------------------------------------

def changed_lines(root: Path, base: str, head: str, paths: tuple[str, ...] = ("cdexp",)) -> dict[str, list]:
    """{file at head: [(first, last) line ranges changed, on head's side]} for Python files; a pure deletion is the
    two lines either side of it, so the definition around it is still found. A file gone at head maps to None."""
    out: dict[str, list] = {}
    diff = git(root, "diff", "--no-color", "--no-ext-diff", "-U0", "--no-renames", f"{base}..{head}", "--", *paths)
    current = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            name = line[4:]
            current = None if name == "/dev/null" else name[2:] if name.startswith("b/") else name
            if current is not None and current.endswith(".py"):
                out[current] = []
            else:
                current = None
        elif line.startswith("--- ") and line[4:].startswith("a/"):
            old = line[6:]
            if old.endswith(".py"):
                out.setdefault(old, None)           # replaced below if the file is still there at head
        elif current is not None:
            hunk = HUNK.match(line)
            if hunk:
                start = int(hunk.group(3))
                count = int(hunk.group(4)) if hunk.group(4) is not None else 1
                if count == 0:          # a deletion after line `start`: the lines on both sides of it
                    out[current].append((max(start, 1), start + 1))
                else:
                    out[current].append((start, start + count - 1))
    return out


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


def changed_definitions(root: Path, head: str, lines: dict[str, list]) -> dict[str, dict]:
    """{file: {"definitions": {(first line, name)}, "module": bool, "removed": bool}}: the definitions at head
    around each changed range (every enclosing one), and whether a change lies outside every definition (module
    level: constants, imports)."""
    out = {}
    for file, ranges in lines.items():
        if ranges is None:
            out[file] = {"definitions": set(), "module": True, "removed": True}
            continue
        try:
            source = git(root, "show", f"{head}:{file}")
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


def locked_versions(text: str) -> dict[str, str]:
    """{normalized distribution name: version} from a requirements lock (name==version lines)."""
    found = {}
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;\\]+)", line.strip())
        if m:
            found[normalize(m.group(1))] = m.group(2)
    return found


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass
class FunctionChange:
    id: str
    name: str
    definitions: list[str] = field(default_factory=list)    # "file: name" of each changed definition its tests ran
    modules: list[str] = field(default_factory=list)         # files whose module-level code changed, that it ran
    libraries: list[str] = field(default_factory=list)       # "dist old -> new"

    @property
    def changed(self) -> bool:
        return bool(self.definitions or self.modules or self.libraries)


def functions_changed(code_map: dict, changes: dict[str, dict], old_lock: dict[str, str] | None,
                      new_lock: dict[str, str], names: dict[str, str]) -> tuple[list[FunctionChange], dict]:
    """(each validated function's changes, the changed code no validated function's tests ran:
    {"definitions": [...], "modules": [...], "libraries": [...]})."""
    result = []
    ran_any: set[tuple[str, int, str]] = set()
    ran_files: set[str] = set()
    ran_libraries: set[str] = set()
    library_changes = {}
    if old_lock is not None:
        for dist in sorted(set(old_lock) | set(new_lock)):
            if old_lock.get(dist) != new_lock.get(dist):
                library_changes[dist] = f"{dist} {old_lock.get(dist, '(none)')} -> {new_lock.get(dist, '(removed)')}"
    for fid, ran in code_map["functions"].items():
        change = FunctionChange(fid, names.get(fid, fid))
        code = {file: {(line, name) for line, name in items} for file, items in ran["code"].items()}
        for file, what in sorted(changes.items()):
            mine = code.get(file)
            if not mine:
                continue
            ran_files.add(file)
            for first, name in sorted(what["definitions"] & mine):
                change.definitions.append(f"{file}: {name}")
                ran_any.add((file, first, name))
            if what["module"]:
                change.modules.append(file)
        for dist in ran["libraries"]:
            key = normalize(dist)
            ran_libraries.add(key)
            if key in library_changes:
                change.libraries.append(library_changes[key])
        result.append(change)
    outside = {"definitions": [], "modules": [], "libraries": []}
    for file, what in sorted(changes.items()):
        for first, name in sorted(what["definitions"]):
            if (file, first, name) not in ran_any:
                outside["definitions"].append(f"{file}: {name}")
        if what["module"] and file not in ran_files:
            outside["modules"].append(file + (" (removed)" if what["removed"] else ""))
    outside["libraries"] = [text for dist, text in sorted(library_changes.items()) if dist not in ran_libraries]
    return result, outside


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
          "class body and module), compared with the previous release. Not seen that way: code a test runs in a "
          "subprocess, and changes outside Python (test fixtures, the GUI's JavaScript); the Changes section "
          "below lists those changes too.")


def notes(version: str, date: str, commit: str, previous: str | None, section: str, changes: list[FunctionChange],
          outside: dict, verdicts: dict[str, str], not_covered: list[tuple[str, str]]) -> str:
    out = [f"# CloudDiskExplorer {version}", "",
           f"Released {date}, from commit `{commit}`, tag `{TAG_PREFIX}{version}` (signed). "
           + (f"Changes since `{previous}`." if previous else "The first numbered release."), ""]
    out += ["## Validated functions changed", ""]
    if previous is None:
        out += ["The first release: every function is new. Each function's validation report is in `validation/`, and "
                "the code its tests ran is in `functions-code.json`, the base the next release is compared with.", ""]
    else:
        out += ["A lab accredited to ISO/IEC 17025 must assess each function marked changed before using this release "
                "for it in casework (ANAB AR 3125 7.2.2.2, note).", "",
                "| Function | Changed | Validation on this release |", "|---|---|---|"]
        for c in changes:
            out.append(f"| {c.name} (`{c.id}`) | {'**yes**' if c.changed else 'no'} | {verdicts.get(c.id, '')} |")
        out.append("")
        for c in changes:
            if not c.changed:
                continue
            out += [f"### {c.name} (`{c.id}`)", ""]
            out += [f"- code: `{d}`" for d in c.definitions]
            out += [f"- module-level code of `{m}`" for m in c.modules]
            out += [f"- library: {lib}" for lib in c.libraries]
            out.append("")
        out += ["### Changed code that no validated function's tests ran", ""]
        listed = ([f"- code: `{d}`" for d in outside["definitions"]] + [f"- module-level code of `{m}`" for m in
                  outside["modules"]] + [f"- library: {lib}" for lib in outside["libraries"]])
        out += (listed or ["None."]) + [""]
    out += [UNSEEN, ""]
    if previous is None:
        out += ["| Function | Validation on this release |", "|---|---|"]
        out += [f"| `{fid}` | {verdict} |" for fid, verdict in verdicts.items()]
        out.append("")
    out += ["Functions with no validation report yet, whose changes are not tracked by function:", ""]
    out += [f"- {name}" for name, _ in not_covered] + [""]
    out += ["## Changes", "", section.strip(), ""]
    out += ["## Files", "",
            f"Listed with their SHA-256 in `{SUMS}`, signed in `{SUMS}.sig` by the release key in "
            "`release/allowed_signers` (docs/releasing.md says how to check them).", ""]
    return "\n".join(out)


def tag_message(version: str, previous: str | None, section: str, changes: list[FunctionChange]) -> str:
    lines = [f"CloudDiskExplorer {version}", ""]
    if previous is None:
        lines.append("The first numbered release.")
    else:
        changed = [c.id for c in changes if c.changed]
        lines.append(f"Validated functions changed since {previous}: {', '.join(changed) if changed else 'none'}.")
    lines += ["", "Changes:"] + [f"- {h}" for h in headings(section)]
    return "\n".join(lines) + "\n"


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
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target


def check_sums(folder: Path) -> list[str]:
    """Problems with folder's files against its SHA256SUMS ([] when every file matches and none is unlisted)."""
    problems, listed = [], set()
    for line in (folder / SUMS).read_text(encoding="utf-8").splitlines():
        digest, _, rel = line.partition("  ")
        if not re.fullmatch(r"[0-9a-f]{64}", digest) or not rel or rel.startswith("/") or ".." in Path(rel).parts:
            problems.append(f"not a checksum line: {line[:80]!r}")
            continue
        listed.add(rel)
        path = folder / rel
        if not path.is_file():
            problems.append(f"{rel}: missing")
        elif sha256(path) != digest:
            problems.append(f"{rel}: SHA-256 differs")
    for path in folder.rglob("*"):
        rel = path.relative_to(folder).as_posix()
        if path.is_file() and rel not in listed and rel not in (SUMS, SUMS + ".sig"):
            problems.append(f"{rel}: not in {SUMS}")
    return problems


def sign(file: Path, key: Path, env: dict | None = None) -> Path:
    """file's SSH signature (file.sig), by ssh-keygen -Y sign. key is a private key file, or the public key when
    the private one is held by the ssh-agent env names (as releases do: it is never written to disk)."""
    subprocess.run(["ssh-keygen", "-Y", "sign", "-q", "-f", str(key), "-n", NAMESPACE, str(file)], check=True,
                   capture_output=True, env=env)
    return file.with_name(file.name + ".sig")


def verify_signature(file: Path, allowed_signers: Path, principal: str = PRINCIPAL) -> tuple[bool, str]:
    """(good, ssh-keygen's message): file's .sig against allowed_signers."""
    with open(file, "rb") as data:
        done = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed_signers), "-I", principal, "-n",
                               NAMESPACE, "-s", str(file) + ".sig"], stdin=data, capture_output=True, text=True)
    return done.returncode == 0, (done.stdout + done.stderr).strip()


def verdicts(index: dict) -> dict[str, str]:
    return {r["function"]: r["verdict"] for r in index["reports"] if r["file"].endswith(".json")}


def load_json(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))
