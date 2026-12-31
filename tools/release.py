"""Make, sign and check a numbered release of CloudDiskExplorer. docs/releasing.md is the procedure.

    python tools/release.py prepare VERSION          set the version, date the CHANGELOG section, write the locks
    (commit that as "Release VERSION")
    python tools/release.py build VERSION --out DIR --previous PREVIOUS_DIR [--key op://Agents/ITEM]
                                                     validate in a clean environment from the locks, build with a
                                                     hash-locked backend, test the wheel, write the notes, manifest
                                                     and checksums, sign them, make the signed tag, check it all,
                                                     and only then move the folder to DIR
    python tools/release.py verify DIR [--signers FILE]
                                                     check a release folder: signature, files, tag, wheel, locks,
                                                     validation
    python tools/release.py rebuild DIR --out OUT    build its wheel and sdist again from its commit; keep them only if
                                                     they are the release's byte for byte
    python tools/release.py next VERSION             open the next development version after VERSION

The signing key's private half never touches disk: `build` loads it from 1Password (op-agents) into an ssh-agent of
its own, which it stops when done. Without --key it makes an unsigned candidate: no signature and no tag, and its
notes say so.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cdexp import release as R  # noqa: E402

from cdexp.winpath import remove_tree     # folders removed by their long-path form on Windows

LOCK, TEST_LOCK, BUILD_LOCK = R.LOCKS
SIGNERS = ROOT / "release" / "allowed_signers"
PUBLIC_KEY = ROOT / "release" / "release-key.pub"
PQ_SIGNERS = ROOT / "release" / "pq-signers.json"
PQ_KEY = "op://Agents/cdexp-release-mldsa/password"     # the ML-DSA-87 key's 32-byte seed, base64 (owner, 2026-12-11)
# runtime extras in the lock; "dev" (the test tools) only in the test lock
EXTRAS = ("aws", "apple", "yara", "mail", "zstd", "gzip", "postgres")
LOCK_PYTHON = "3.11"                                   # the oldest Python pyproject allows


def run(*args, cwd=ROOT, env=None, capture=False, given=None) -> str:
    done = subprocess.run([str(a) for a in args], cwd=cwd, env=env, check=False, text=True, encoding="utf-8", errors="replace",
                          capture_output=capture, input=given)
    if done.returncode != 0:
        detail = (done.stderr or done.stdout or "")[-3000:] if capture else ""
        raise SystemExit(f"failed ({done.returncode}): {' '.join(map(str, args))}\n{detail}")
    return done.stdout if capture else ""


def clean_tree() -> None:
    if R.git(ROOT, "status", "--porcelain", "--untracked-files=no").strip():
        raise SystemExit("the working tree has uncommitted changes to tracked files")


def pyproject_version() -> str:
    found = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M)
    return found.group(1)


def set_version(version: str) -> None:
    """In pyproject.toml (the distribution's version) and cdexp/__init__.py (what cdexp reports and stamps)."""
    for name, pattern, line in (("pyproject.toml", r'^version = "[^"]+"', f'version = "{version}"'),
                                ("cdexp/__init__.py", r'^__version__ = "[^"]+"', f'__version__ = "{version}"')):
        path = ROOT / name
        text = path.read_text(encoding="utf-8")
        changed, count = re.subn(pattern, line, text, count=1, flags=re.M)
        if count != 1:
            raise SystemExit(f"{name} has no version line to set")
        path.write_text(changed, encoding="utf-8")


def build_requires() -> list[str]:
    """pyproject's [build-system] requires: what the wheel and sdist are built with, locked in BUILD_LOCK."""
    import tomllib

    with open(ROOT / "pyproject.toml", "rb") as f:
        return list(tomllib.load(f)["build-system"]["requires"])


def compile_locks() -> None:
    common = ["uv", "pip", "compile", "--universal", "--generate-hashes", "--quiet", "--python-version", LOCK_PYTHON,
              "--no-header"]
    run(*common, "pyproject.toml", *[x for e in EXTRAS for x in ("--extra", e)], "-o", LOCK)
    run(*common, "pyproject.toml", *[x for e in (*EXTRAS, "dev") for x in ("--extra", e)], "-c", LOCK, "-o",
        TEST_LOCK)
    # on stdin: the lock names the file it was made from, and a temporary one's path is this computer's own
    run(*common, "-", "-o", BUILD_LOCK, given="\n".join(build_requires()) + "\n")


def prepare(version: str) -> None:
    R.parse_version(version)
    clean_tree()
    if f"{R.TAG_PREFIX}{version}" in R.release_tags(ROOT):
        raise SystemExit(f"{R.TAG_PREFIX}{version} exists")
    previous = R.previous_tag(ROOT, version)
    if previous and R.release_tags(ROOT)[-1] != previous:
        raise SystemExit(f"{version} is not newer than every release ({R.release_tags(ROOT)[-1]})")
    if not SIGNERS.is_file():
        raise SystemExit(f"{SIGNERS.relative_to(ROOT)} is missing: the release key's public half goes there first")
    changelog = ROOT / "CHANGELOG.md"
    text = changelog.read_text(encoding="utf-8")
    sys.path.insert(0, str(ROOT / "tools"))
    import changelog as generated     # tools/changelog.py: the section's newest entries, from the commit messages

    if generated.BEGIN.search(text):
        text = generated.render(text)
    heading = re.search(r"^## Unreleased.*$", text, re.M)
    if heading is None:
        raise SystemExit("CHANGELOG.md has no '## Unreleased' section")
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    changelog.write_text(text[:heading.start()] + f"## {version} ({today})" + text[heading.end():], encoding="utf-8")
    set_version(version)
    compile_locks()
    print(f"prepared {version}: review the diff, run the full test suite, then `git add {' '.join(R.LOCKS)}` and "
          f"commit everything as \"Release {version}\"")


def next_version(version: str) -> None:
    major, minor, patch = R.parse_version(version)
    dev = f"{major}.{minor}.{patch + 1}.dev0"
    changelog = ROOT / "CHANGELOG.md"
    text = changelog.read_text(encoding="utf-8")
    first = re.search(r"^## ", text, re.M)
    head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], check=True, capture_output=True,
                          text=True, encoding="utf-8", errors="replace").stdout.strip()            # the release commit: the next block's commits follow it
    changelog.write_text(text[:first.start()] + f"## Unreleased ({dev})\n\n<!-- commits since {head} -->\n"
                         f"<!-- end of commits -->\n\n" + text[first.start():],
                         encoding="utf-8")
    set_version(dev)
    print(f"opened {dev}: commit it")


class Agent:
    """An ssh-agent of our own holding the release key from 1Password, stopped on exit."""

    def __init__(self, reference: str):
        # a socket path must be short (about 100 bytes): a folder of its own under /tmp, private to this user
        base = "/tmp" if os.name != "nt" and os.path.isdir("/tmp") else None
        self.folder = Path(tempfile.mkdtemp(prefix="cdexp-agent-", dir=base))
        self.reference, self.socket, self.pid = reference, self.folder / "s", None

    def __enter__(self) -> dict:
        out = run("ssh-agent", "-a", self.socket, "-s", capture=True)
        self.pid = re.search(r"SSH_AGENT_PID=(\d+)", out).group(1)
        env = {**os.environ, "SSH_AUTH_SOCK": str(self.socket), "SSH_AGENT_PID": self.pid}
        reader = subprocess.Popen(["op-agents", "read", f"{self.reference}/private key?ssh-format=openssh"],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        added = subprocess.run(["ssh-add", "-q", "-"], stdin=reader.stdout, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
        reader.stdout.close()
        if reader.wait() != 0 or added.returncode != 0:
            self.__exit__()
            raise SystemExit("could not load the release key from 1Password into the agent")
        held = run("ssh-add", "-L", env=env, capture=True).split()[:2]
        if held != PUBLIC_KEY.read_text(encoding="utf-8").split()[:2]:
            self.__exit__()
            raise SystemExit("the key in 1Password is not release/release-key.pub")
        return env

    def __exit__(self, *_):
        if self.pid:
            subprocess.run(["kill", self.pid], check=False)
            self.pid = None
        remove_tree(self.folder)


def baseline(version: str, head: str, previous: str | None, previous_dir: Path | None,
             without_previous: bool) -> tuple[str | None, dict | None]:
    """(the previous release's commit, its code map) once both are authenticated: its folder checks in full
    (verify_folder), it is the folder of the previous tag, and that tag's commit is an ancestor of head. Without a
    folder (--without-previous), the tag alone is checked, and the code map is None: every function is unknown."""
    if previous is None:
        if previous_dir is not None:
            raise SystemExit(f"{version} is the first release: there is no previous folder to give")
        return None, None
    if previous_dir is None:
        if not without_previous:
            raise SystemExit(f"give --previous DIR, the release folder of {previous} (the base the functions are "
                             "compared with), or --without-previous to mark every function unknown")
        commit = R.git(ROOT, "rev-parse", f"refs/tags/{previous}^{{commit}}").strip()
        problems = R.tag_problems(ROOT, previous, commit, SIGNERS, None)
        code_map = None
    else:
        checked = R.verify_folder(previous_dir, ROOT, SIGNERS)
        problems = list(checked.problems)
        if f"{R.TAG_PREFIX}{checked.version}" != previous:
            problems.append(f"{previous_dir} is the folder of {checked.version}, not of {previous}")
        commit = checked.commit
        code_map = R.load_json(previous_dir / R.CODE_MAP) if not problems else None
    if not problems and subprocess.run(["git", "merge-base", "--is-ancestor", commit, head], cwd=ROOT).returncode:
        problems.append(f"{previous} ({commit[:12]}) is not an ancestor of the release commit")
    if problems:
        raise SystemExit("the previous release does not check:\n  " + "\n  ".join(problems))
    return commit, code_map


def other_files(paths: list[str]) -> list[str]:
    """Changed files the attribution cannot see that bear on behaviour or on the evidence: everything but cdexp's
    Python files and the prose (docs/, top-level Markdown)."""
    return [p for p in paths if not (p.startswith("cdexp/") and p.endswith(".py"))
            and not p.startswith("docs/") and not ("/" not in p and p.endswith(".md"))]


def environment(tree: Path) -> dict:
    def said(*args) -> str:
        done = subprocess.run(list(args), capture_output=True, text=True, encoding="utf-8", errors="replace")
        return (done.stdout or done.stderr).strip().splitlines()[0] if done.returncode == 0 else "unknown"

    built_with = R.locked_versions((tree / BUILD_LOCK).read_text(encoding="utf-8"))
    return {"python": platform.python_version(), "implementation": platform.python_implementation(),
            "platform": platform.platform(), "uv": said("uv", "--version"), "git": said("git", "--version"),
            "build_backend": {d: built_with[d] for d in sorted(built_with)}}


def pq_seed(reference: str) -> bytes:
    """The ML-DSA-87 release key's seed from 1Password, read into memory only (never written to disk)."""
    import base64

    done = subprocess.run(["op-agents", "read", reference], capture_output=True, text=True, encoding="utf-8",
                          errors="replace")
    if done.returncode != 0:
        raise SystemExit(f"the ML-DSA-87 release key was not read from {reference}")
    seed = base64.b64decode(done.stdout.strip())
    if len(seed) != 32:
        raise SystemExit(f"{reference}: not a 32-byte ML-DSA seed")
    return seed


def build(version: str, out: Path, key: str | None, previous_dir: Path | None, without_previous: bool,
          pq_key: str = PQ_KEY) -> None:
    R.parse_version(version)
    clean_tree()
    if pyproject_version() != version:
        raise SystemExit(f"pyproject.toml says {pyproject_version()}: run prepare and commit it first")
    problems = R._version_problems(ROOT, "HEAD", version)
    if problems:
        raise SystemExit(problems[0] + ": run prepare and commit it first")
    head = R.git(ROOT, "rev-parse", "HEAD").strip()
    tag = f"{R.TAG_PREFIX}{version}"
    if tag in R.release_tags(ROOT):
        raise SystemExit(f"{tag} exists")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    section = R.changelog_section(changelog, version)
    date = re.search(rf"^## {re.escape(version)} \((\d{{4}}-\d{{2}}-\d{{2}})\)", changelog, re.M)
    if date is None:
        raise SystemExit(f"CHANGELOG.md's '## {version}' heading has no (YYYY-MM-DD) date")
    out = out.resolve()
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise SystemExit(f"{out} is not an empty folder")
    if not (ROOT / BUILD_LOCK).is_file():
        raise SystemExit(f"{BUILD_LOCK} is missing: run prepare, which writes it")
    previous = R.previous_tag(ROOT, version)
    previous_commit, old_map = baseline(version, head, previous, previous_dir and previous_dir.resolve(),
                                        without_previous)
    work = Path(tempfile.mkdtemp(prefix="cdexp-release-"))
    tree, venv, stage = work / "tree", work / "venv", work / "release"
    stage.mkdir()
    made_tag = False
    try:
        # the release commit, alone: a worktree of it, and an environment made from its locks only
        run("git", "worktree", "add", "--detach", tree, head)
        run("uv", "venv", "--quiet", "--python", f"{sys.version_info.major}.{sys.version_info.minor}", venv)
        python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        run("uv", "pip", "sync", "--quiet", "--python", python, "--require-hashes", tree / TEST_LOCK)
        run("uv", "pip", "install", "--quiet", "--python", python, "--no-deps", "--build-constraints",
            tree / BUILD_LOCK, "-e", tree)
        print(f"validating {head[:12]} in a clean environment from {TEST_LOCK}")
        script = ("import sys, json; from pathlib import Path; from cdexp import validation as v; "
                  "i = v.run(None, Path(sys.argv[1]), temp=Path(sys.argv[2]), code_map=Path(sys.argv[3])); "
                  "print(json.dumps({'functions': {f.id: f.name for f in v.FUNCTIONS}, "
                  "'not_covered': [list(x) for x in v.NOT_COVERED]}))")
        said = json.loads(run(python, "-c", script, stage / "validation", work, stage / R.CODE_MAP, cwd=tree,
                              capture=True).strip().splitlines()[-1])
        names, not_covered = said["functions"], [tuple(x) for x in said["not_covered"]]
        code_map = R.load_json(stage / R.CODE_MAP)
        problems = R.validation_problems(stage, sorted(names), code_map)
        if problems:
            log = (stage / "validation" / "pytest.log").read_text(encoding="utf-8", errors="replace")
            raise SystemExit("validation does not pass:\n  " + "\n  ".join(problems)
                             + "\nthe end of pytest.log:\n" + log[-4000:])
        index = R.load_json(stage / "validation" / "index.json")
        verdicts = R.verdicts(index)
        # built with the backend BUILD_LOCK pins, by hash; the wheel from the tree, not from the sdist: only there
        # does the build hook see the commit it stamps
        for kind in ("--sdist", "--wheel"):
            run("uv", "build", "--quiet", kind, "--out-dir", stage / "dist", "--build-constraints", tree / BUILD_LOCK,
                "--require-hashes", cwd=tree)
        (stage / "dist" / ".gitignore").unlink(missing_ok=True)
        for name in R.LOCKS:
            shutil.copy2(tree / name, stage / name)
        problems = R.dist_problems(stage, version, head, ROOT)
        if problems:
            raise SystemExit("the built files are not the release commit's:\n  " + "\n  ".join(problems))
        # the sdist builds the same wheel, with the same pinned backend (the build stamp apart)

        def from_sdist(source: Path, into: Path) -> None:
            run("uv", "build", "--quiet", "--wheel", "--out-dir", into, "--build-constraints", tree / BUILD_LOCK,
                "--require-hashes", cwd=source)

        problems = R.rebuild_problems(next((stage / "dist").glob("*.tar.gz")), next((stage / "dist").glob("*.whl")),
                                      from_sdist)
        if problems:
            raise SystemExit("the sdist does not build the release's wheel:\n  " + "\n  ".join(problems))
        test_wheel(work, tree, stage, version, head)
        # what changed since the last release
        if previous:
            ranges = R.changed_ranges(ROOT, previous_commit, head)
            new_changes = R.changed_definitions(ROOT, head, R.side(ranges, "new"))
            old_changes = R.changed_definitions(ROOT, previous_commit, R.side(ranges, "old"))
            try:
                old_lock = R.git(ROOT, "show", f"{previous_commit}:{LOCK}")
            except subprocess.CalledProcessError:
                raise SystemExit(f"{previous} has no {LOCK}: the libraries cannot be compared") from None
            libraries = R.library_changes(old_lock, (tree / LOCK).read_text(encoding="utf-8"))
            paths = R.changed_files(ROOT, previous_commit, head)
            new_names = R.identities(ROOT, head, code_map_files(code_map))
            old_names = R.identities(ROOT, previous_commit, code_map_files(old_map)) if old_map else {}
            # what each function's tests import at module level, and its traced code inside its functions:
            # module-level code that ran at import, before the tracer or under another test
            tests_now = {t for e in code_map["functions"].values() for t in e.get("test_files", [])}
            imported = R.imported_by_function(code_map, R.module_imports(ROOT, head, tests_now),
                                              R.function_imports(ROOT, head, code_map))
            old_imported = None
            if old_map:
                tests_then = {t for e in old_map["functions"].values() for t in e.get("test_files", [])}
                old_imported = R.imported_by_function(old_map, R.module_imports(ROOT, previous_commit, tests_then),
                                                      R.function_imports(ROOT, previous_commit, old_map))
            found, outside = R.functions_changed(
                code_map, new_changes, libraries, names, old_map=old_map, old_changes=old_changes,
                old_names=old_names, new_names=new_names, changed_tests={p for p in paths if p.startswith("tests/")},
                baseline=old_map is not None, imported=imported, old_imported=old_imported)
            unattributed = other_files(paths)
        else:
            found, outside, unattributed = [], {}, []
        signed = key is not None
        (stage / R.NOTES).write_text(
            R.notes(version, date.group(1), head, previous, section, found, outside, verdicts, not_covered,
                    signed=signed, other_files=unattributed), encoding="utf-8", newline="\n")
        manifest = R.manifest(version, head, previous, previous_commit, sorted(names), environment(tree), signed)
        (stage / R.MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
        sums = R.write_sums(stage)
        if not signed:
            problems = R.check_sums(stage)
            if problems:
                raise SystemExit("the folder does not check:\n  " + "\n  ".join(problems))
            promote(stage, out)
            print(f"built {out}: an unsigned candidate (no --key): no signature and no tag")
            return
        message = R.tag_message(version, previous, section, found, R.sha256(sums))
        with Agent(key) as env:
            try:
                R.sign_and_tag(ROOT, sums, tag, head, message, PUBLIC_KEY, SIGNERS, env)
            except RuntimeError as e:
                raise SystemExit(str(e)) from None
        made_tag = True
        R.pq_sign(sums, pq_seed(pq_key))           # SHA256SUMS.mldsa: required from 0.1.1 (release/pq-signers.json)
        checked = R.verify_folder(stage, ROOT, SIGNERS, PQ_SIGNERS)
        if checked.problems:
            raise SystemExit("the signed release does not check:\n  " + "\n  ".join(checked.problems))
        promote(stage, out)
        made_tag = False
        print(f"built and signed {out}; tag {tag} made (not pushed)")
    finally:
        if made_tag:                         # made here, and the folder did not check: no release is left behind
            subprocess.run(["git", "tag", "-d", tag], cwd=ROOT, capture_output=True)
            print(f"deleted the tag {tag} this build made")
        if tree.exists():
            subprocess.run(["git", "worktree", "remove", "--force", str(tree)], cwd=ROOT, check=False)
        remove_tree(work)


def code_map_files(code_map: dict) -> set[str]:
    return {f for entry in code_map["functions"].values() for f in entry["code"]}


def test_wheel(work: Path, tree: Path, stage: Path, version: str, head: str) -> None:
    """Install the built wheel (not the tree) in a new environment from the runtime lock, and ask it its version:
    it must name the release commit."""
    venv = work / "wheel-venv"
    run("uv", "venv", "--quiet", "--python", f"{sys.version_info.major}.{sys.version_info.minor}", venv)
    python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    run("uv", "pip", "sync", "--quiet", "--python", python, "--require-hashes", tree / LOCK)
    wheel = next((stage / "dist").glob("*.whl"))
    run("uv", "pip", "install", "--quiet", "--python", python, "--no-deps", wheel)
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
    said = run(python, "-I", "-m", "cdexp", "--version", cwd=work, env=env, capture=True).strip()
    if f"{version}+g{head[:8]}" not in said:
        raise SystemExit(f"the installed wheel says {said!r}, not {version}+g{head[:8]}")


def promote(stage: Path, out: Path) -> None:
    """Move the finished folder to out: a build that stops earlier leaves out as it was."""
    if out.exists():
        out.rmdir()
    out.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(stage), str(out))


def verify(folder: Path, signers: Path, pq_signers: Path | None = None) -> int:
    print(f"signers: {signers}")
    for line in R.fingerprints(signers):
        print(f"  key {line}")
    pq_signers = pq_signers or signers.with_name("pq-signers.json")
    print(f"post-quantum signers: {pq_signers}")
    try:
        for line in R.pq_signers(pq_signers)["fingerprints"]:
            print(f"  key {line}")
    except (OSError, ValueError) as e:
        print(f"  not read: {e}")
    print("  (compare with the fingerprint published in docs/releasing.md and on the owner's GitHub and Forgejo "
          "signing keys)")
    checked = R.verify_folder(folder.resolve(), ROOT, signers, pq_signers)
    state = "good" if not checked.problems else "NOT good"
    print(f"{folder}: {state}" + (f" ({checked.version}, commit {checked.commit})" if checked.version else ""))
    if checked.legacy and checked.version:
        print("  legacy format (0.1.0): the tag names the commit, but not this set of files (no "
              f"{R.BINDING}); every file is still checked against the signed {R.SUMS} and the commit")
    for p in checked.notes:
        print("  note: " + p)
    for p in checked.problems:
        print("  " + p)
    return 1 if checked.problems else 0


def rebuild(folder: Path, out: Path, signers: Path) -> int:
    """Build a signed release's wheel and sdist again from its commit, with its locked backend, and put them in `out`
    only if both are the release's byte for byte. The release is checked in full first (verify), so what is compared
    with is what the release key signed. .github/workflows/attest-release.yml runs this on GitHub's machine: a second
    build, made elsewhere, that GitHub then attests."""
    folder = folder.resolve()
    if verify(folder, signers) != 0:
        raise SystemExit(f"{folder} does not verify: not rebuilt")
    if not (folder / "release.json").is_file():
        raise SystemExit("this release names no build lock (0.1.0): it cannot be rebuilt as it was")
    commit = R.load_json(folder / "release.json")["commit"]
    released = {p.name: p for p in sorted((folder / "dist").iterdir())}
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"{out} is not empty")
    with tempfile.TemporaryDirectory(prefix="cdexp-rebuild-") as work:
        tree, dist = Path(work) / "tree", Path(work) / "dist"
        run("git", "worktree", "add", "--quiet", "--detach", tree, commit)
        try:
            for kind in ("--sdist", "--wheel"):
                run("uv", "build", "--quiet", kind, "--out-dir", dist, "--build-constraints", tree / BUILD_LOCK,
                    "--require-hashes", cwd=tree)
        finally:
            run("git", "worktree", "remove", "--force", tree)
        (dist / ".gitignore").unlink(missing_ok=True)
        built = {p.name: p for p in sorted(dist.iterdir())}
        if set(built) != set(released):
            raise SystemExit(f"the rebuild made {', '.join(built)}; the release has {', '.join(released)}")
        different = [name for name in built if R.sha256(built[name]) != R.sha256(released[name])]
        if different:
            raise SystemExit(f"rebuilt from {commit}, not the same bytes as the release's: {', '.join(different)}")
        out.mkdir(parents=True, exist_ok=True)
        for name in built:
            shutil.copyfile(built[name], out / name)
            print(f"{name}: rebuilt from {commit[:12]}, the same bytes (SHA-256 {R.sha256(out / name)})")
    return 0


def page_body(folder: Path, version: str, archive: Path) -> str:
    """A release page's text: the release line, the table of the validated functions, what is known to be wrong, then
    where the rest is. A GitHub release body has at most 125,000 characters: the whole notes run past it, and from
    0.1.1 the lists of changed code under the table do too."""
    notes = (folder / "RELEASE-NOTES.md").read_text(encoding="utf-8")
    before, _, changes = notes.partition("\n## Changes")
    head, lists, _ = before.partition("\n### ")
    head = head.rstrip() + ("\n\nThe changed code of each function is listed in `RELEASE-NOTES.md`." if lists else "")
    if (known := changes.partition("\n### Known in this release\n")[2]):
        head += "\n\n## Known in this release\n\n" + known.partition("\n### ")[0].partition("\n<!--")[0].strip()
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    return (head + "\n\n## The release files\n\n"
            f"- `RELEASE-NOTES.md`: the whole notes, every change in words.\n"
            f"- `{archive.name}` (SHA-256 `{digest}`): the release folder as built, every file `SHA256SUMS` lists "
            f"with the validation reports. Check it with `python tools/release.py verify FOLDER --signers FILE` from a "
            f"checkout (docs/releasing.md, \"Checking a release yourself\").\n"
            f"- The wheel, the sdist, `SHA256SUMS`, `SHA256SUMS.sig` (signed with the Ed25519 release key) and, from "
            f"0.1.1, `SHA256SUMS.mldsa` (its ML-DSA-87 signature, post-quantum).\n")


def publish(version: str, folder: Path, signers: Path, forgejo_token: str | None) -> int:
    """The release page of a built, verified and pushed tag, on GitHub (gh) and on Forgejo (its API, with a token
    from 1Password). Refuses a folder that does not verify, a tag not on the remote, and a page that exists."""
    import tarfile
    import urllib.error
    import urllib.parse
    import urllib.request

    folder = folder.resolve()
    if verify(folder, signers) != 0:
        raise SystemExit(f"{folder} does not verify: not published")
    tag = R.TAG_PREFIX + version
    for remote in ("origin", "hobby"):
        if not run("git", "ls-remote", remote, f"refs/tags/{tag}", capture=True).strip():
            raise SystemExit(f"{tag} is not on {remote}: push the tag first")
    with tempfile.TemporaryDirectory() as work:
        archive = Path(work) / f"clouddiskexplorer-{version}-release.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(folder, arcname=f"clouddiskexplorer-{version}-release")
        body = Path(work) / "body.md"
        body.write_text(page_body(folder, version, archive), encoding="utf-8")
        assets = [*(folder / "dist").glob("*"), folder / "SHA256SUMS", folder / "SHA256SUMS.sig",
                  *[f for f in [folder / "SHA256SUMS.mldsa"] if f.is_file()], folder / "RELEASE-NOTES.md", archive]
        title = f"CloudDiskExplorer {version}"
        if subprocess.run(["gh", "release", "view", tag], cwd=ROOT, capture_output=True).returncode == 0:
            print(f"GitHub: {tag} already has a page; left as it is")
        else:
            run("gh", "release", "create", tag, "--verify-tag", "--title", title, "--notes-file", str(body),
                *map(str, assets))
            print(f"GitHub: {tag} published")
        if forgejo_token is None:
            print("Forgejo: not published (no --forgejo-token)")
            return 0
        token = run("op-agents", "read", forgejo_token, capture=True).strip()
        base = run("git", "remote", "get-url", "hobby", capture=True).strip().removesuffix(".git")
        host, _, repo = base.partition("://")[2].partition("/")
        api = f"https://{host}/api/v1/repos/{repo}/releases"

        def call(url, data=None, kind="application/json", method="GET"):
            request = urllib.request.Request(url, data=data, method=method,
                                             headers={"Authorization": f"token {token}", "Content-Type": kind,
                                                      "Accept": "application/json"})
            with urllib.request.urlopen(request, timeout=300) as response:
                return json.loads(response.read() or b"null")

        try:
            existing = call(f"{api}/tags/{tag}")
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
            existing = None
        if existing:
            print(f"Forgejo: {tag} already has a page; left as it is")
            return 0
        made = call(api, json.dumps({"tag_name": tag, "name": title, "body": body.read_text(encoding="utf-8"),
                                     "draft": False, "prerelease": False}).encode(), method="POST")
        for asset in assets:
            call(f"{api}/{made['id']}/assets?name={urllib.parse.quote(asset.name)}", asset.read_bytes(),
                 "application/octet-stream", "POST")
        print(f"Forgejo: {tag} published ({len(assets)} files)")
    return 0


def stable(tag: str, commit: str | None, key: str | None, verify_only: bool, signers: Path) -> int:
    """Name a stable build, or check one. The record in docs/stable-builds.md is written first, by hand: the tag's
    message points to it."""
    if verify_only:
        try:
            peeled = run("git", "rev-parse", f"refs/tags/{tag}^{{commit}}", capture=True).strip()
        except subprocess.CalledProcessError:
            print(f"tag {tag}: not in the repository")
            return 1
        problems = R.tag_problems(ROOT, tag, peeled, signers, None)
        print("\n".join(problems) if problems else f"{tag}: a good signature by {R.PRINCIPAL}, on {peeled}")
        return 1 if problems else 0
    if not commit or not key:
        raise SystemExit("stable TAG COMMIT --key op://VAULT/ITEM (or --verify TAG)")
    record = (ROOT / "docs" / "stable-builds.md").read_text(encoding="utf-8")
    if f"### {tag}:" not in record:
        raise SystemExit(f"docs/stable-builds.md has no record of {tag}: write it first (what passed, on which platform)")
    message = f"{tag}\n\nA named stable build: its record is in docs/stable-builds.md.\n"
    with Agent(key) as env:
        try:
            R.sign_stable_tag(ROOT, tag, commit, message, PUBLIC_KEY, signers, env)
        except RuntimeError as e:
            raise SystemExit(str(e)) from None
    print(f"{tag} made and checked; push it: git push origin {tag} && git push hobby {tag}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("prepare").add_argument("version")
    b = sub.add_parser("build")
    b.add_argument("version")
    b.add_argument("--out", type=Path, required=True)
    b.add_argument("--key", help="the release key's 1Password item, op://VAULT/ITEM")
    b.add_argument("--pq-key", default=PQ_KEY, help="the ML-DSA-87 release key's seed, op://VAULT/ITEM/FIELD")
    b.add_argument("--previous", type=Path, help="the previous release's folder: the base the functions are "
                   "compared with (checked in full first)")
    b.add_argument("--without-previous", action="store_true",
                   help="no previous folder: every function's change is marked unknown")
    v = sub.add_parser("verify")
    v.add_argument("folder", type=Path)
    v.add_argument("--signers", type=Path, default=SIGNERS,
                   help="an allowed_signers file you trust (default: this checkout's release/allowed_signers)")
    v.add_argument("--pq-signers", type=Path,
                   help="a pq-signers.json you trust (default: the one beside --signers)")
    rb = sub.add_parser("rebuild", help="build a release's wheel and sdist again from its commit, and keep them only "
                                        "if they are the release's byte for byte")
    rb.add_argument("folder", type=Path)
    rb.add_argument("--out", type=Path, required=True)
    rb.add_argument("--signers", type=Path, default=SIGNERS)
    sub.add_parser("next").add_argument("version")
    pub = sub.add_parser("publish", help="the release page of a built, verified and pushed tag, on GitHub and Forgejo")
    pub.add_argument("version")
    pub.add_argument("--dir", type=Path, required=True, help="the release's folder (as build wrote it)")
    pub.add_argument("--signers", type=Path, default=SIGNERS)
    pub.add_argument("--forgejo-token", help="a Forgejo API token's 1Password reference, op://VAULT/ITEM/FIELD")
    st = sub.add_parser("stable", help="name a stable build: a signed tag stable-YYYYMMDD on a commit both tier-1 "
                                       "platforms passed (docs/stable-builds.md); or --verify one")
    st.add_argument("tag")
    st.add_argument("commit", nargs="?")
    st.add_argument("--key", help="the release key's 1Password item, op://VAULT/ITEM")
    st.add_argument("--verify", action="store_true", help="check an existing tag's signature and commit")
    st.add_argument("--signers", type=Path, default=SIGNERS)
    args = parser.parse_args()
    if args.command == "stable":
        return stable(args.tag, args.commit, args.key, args.verify, args.signers.resolve())
    if args.command == "prepare":
        prepare(args.version)
    elif args.command == "build":
        build(args.version, args.out, args.key, args.previous, args.without_previous, args.pq_key)
    elif args.command == "verify":
        return verify(args.folder, args.signers.resolve(), args.pq_signers.resolve() if args.pq_signers else None)
    elif args.command == "rebuild":
        return rebuild(args.folder, args.out, args.signers.resolve())
    elif args.command == "publish":
        return publish(args.version, args.dir, args.signers.resolve(), args.forgejo_token)
    else:
        next_version(args.version)
    return 0


if __name__ == "__main__":
    sys.exit(main())
