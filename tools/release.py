"""Make, sign and check a numbered release of CloudDiskExplorer. docs/releasing.md is the procedure.

    python tools/release.py prepare VERSION          set the version, date the CHANGELOG section, write the locks
    (commit that as "Release VERSION")
    python tools/release.py build VERSION --out DIR [--key op://Agents/ITEM]
                                                     validate in a clean environment from the locks, build, write
                                                     the notes and checksums, sign them, make the signed tag
    python tools/release.py verify DIR               check a release folder's checksums, signature and tag
    python tools/release.py next VERSION             open the next development version after VERSION

The signing key's private half never touches disk: `build` loads it from 1Password (op-agents) into an ssh-agent of
its own, which it stops when done. Without --key it makes everything but the signature and the tag.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cdexp import release as R  # noqa: E402

LOCK, TEST_LOCK = "requirements.lock", "requirements-test.lock"
SIGNERS = ROOT / "release" / "allowed_signers"
PUBLIC_KEY = ROOT / "release" / "release-key.pub"
# runtime extras in the lock; "dev" (the test tools) only in the test lock
EXTRAS = ("aws", "apple", "yara", "mail", "zstd", "gzip", "postgres")
LOCK_PYTHON = "3.10"                                   # the oldest Python pyproject allows


def run(*args, cwd=ROOT, env=None, capture=False) -> str:
    done = subprocess.run([str(a) for a in args], cwd=cwd, env=env, check=False, text=True,
                          capture_output=capture)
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
    path = ROOT / "pyproject.toml"
    text = path.read_text(encoding="utf-8")
    path.write_text(re.sub(r'^version = "[^"]+"', f'version = "{version}"', text, count=1, flags=re.M),
                    encoding="utf-8")


def compile_locks() -> None:
    common = ["uv", "pip", "compile", "pyproject.toml", "--universal", "--generate-hashes", "--quiet",
              "--python-version", LOCK_PYTHON, "--no-header"]
    run(*common, *[x for e in EXTRAS for x in ("--extra", e)], "-o", LOCK)
    run(*common, *[x for e in (*EXTRAS, "dev") for x in ("--extra", e)], "-c", LOCK, "-o", TEST_LOCK)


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
    heading = re.search(r"^## Unreleased.*$", text, re.M)
    if heading is None:
        raise SystemExit("CHANGELOG.md has no '## Unreleased' section")
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    changelog.write_text(text[:heading.start()] + f"## {version} ({today})" + text[heading.end():], encoding="utf-8")
    set_version(version)
    compile_locks()
    print(f"prepared {version}: review the diff, run the full test suite, then `git add {LOCK} {TEST_LOCK}` and "
          f"commit everything as \"Release {version}\"")


def next_version(version: str) -> None:
    major, minor, patch = R.parse_version(version)
    dev = f"{major}.{minor}.{patch + 1}.dev0"
    changelog = ROOT / "CHANGELOG.md"
    text = changelog.read_text(encoding="utf-8")
    first = re.search(r"^## ", text, re.M)
    changelog.write_text(text[:first.start()] + f"## Unreleased ({dev})\n\n" + text[first.start():],
                         encoding="utf-8")
    set_version(dev)
    print(f"opened {dev}: commit it")


class Agent:
    """An ssh-agent of our own holding the release key from 1Password, stopped on exit."""

    def __init__(self, reference: str, work: Path | None = None):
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
        added = subprocess.run(["ssh-add", "-q", "-"], stdin=reader.stdout, env=env, capture_output=True, text=True)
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
        shutil.rmtree(self.folder, ignore_errors=True)


def build(version: str, out: Path, key: str | None) -> None:
    R.parse_version(version)
    clean_tree()
    if pyproject_version() != version:
        raise SystemExit(f"pyproject.toml says {pyproject_version()}: run prepare and commit it first")
    head = R.git(ROOT, "rev-parse", "HEAD").strip()
    if f"{R.TAG_PREFIX}{version}" in R.release_tags(ROOT):
        raise SystemExit(f"{R.TAG_PREFIX}{version} exists")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    section = R.changelog_section(changelog, version)
    date = re.search(rf"^## {re.escape(version)} \((\d{{4}}-\d{{2}}-\d{{2}})\)", changelog, re.M)
    if date is None:
        raise SystemExit(f"CHANGELOG.md's '## {version}' heading has no (YYYY-MM-DD) date")
    out = out.resolve()
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"{out} is not empty")
    out.mkdir(parents=True, exist_ok=True)
    previous = R.previous_tag(ROOT, version)
    work = Path(tempfile.mkdtemp(prefix="cdexp-release-"))
    tree, venv = work / "tree", work / "venv"
    try:
        # the release commit, alone: a worktree of it, and an environment made from its locks only
        run("git", "worktree", "add", "--detach", tree, head)
        run("uv", "venv", "--quiet", "--python", f"{sys.version_info.major}.{sys.version_info.minor}", venv)
        python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        run("uv", "pip", "sync", "--quiet", "--python", python, "--require-hashes", tree / TEST_LOCK)
        run("uv", "pip", "install", "--quiet", "--python", python, "--no-deps", "-e", tree)
        print(f"validating {head[:12]} in a clean environment from {TEST_LOCK}")
        script = ("import sys, json; from pathlib import Path; from cdexp import validation as v; "
                  "i = v.run(None, Path(sys.argv[1]), temp=Path(sys.argv[2]), code_map=Path(sys.argv[3])); "
                  "print(json.dumps(i['pytest_exit_status']))")
        run(python, "-c", script, out / "validation", work, out / "functions-code.json", cwd=tree)
        index = R.load_json(out / "validation" / "index.json")
        verdicts = R.verdicts(index)
        failed = {f: v for f, v in verdicts.items() if v.startswith("not met")}
        if failed:
            raise SystemExit(f"validation failed: {failed}; see {out / 'validation' / 'pytest.log'}")
        # the wheel from the tree, not from the sdist: only there does the build hook see the commit it stamps
        run("uv", "build", "--quiet", "--sdist", "--out-dir", out / "dist", cwd=tree)
        run("uv", "build", "--quiet", "--wheel", "--out-dir", out / "dist", cwd=tree)
        (out / "dist" / ".gitignore").unlink(missing_ok=True)
        check_wheel(out / "dist", head)
        for name in (LOCK, TEST_LOCK):
            shutil.copy2(tree / name, out / name)
        # what changed since the last release
        code_map = R.load_json(out / "functions-code.json")
        from cdexp import validation

        names = {f.id: f.name for f in validation.FUNCTIONS}
        if previous:
            lines = R.changed_lines(ROOT, previous, head)
            changes = R.changed_definitions(ROOT, head, lines)
            try:
                old_lock = R.locked_versions(R.git(ROOT, "show", f"{previous}:{LOCK}"))
            except subprocess.CalledProcessError:
                old_lock = {}
            found, outside = R.functions_changed(code_map, changes, old_lock,
                                                 R.locked_versions((tree / LOCK).read_text(encoding="utf-8")), names)
        else:
            found, outside = [], {"definitions": [], "modules": [], "libraries": []}
        (out / "RELEASE-NOTES.md").write_text(
            R.notes(version, date.group(1), head, previous, section, found, outside, verdicts,
                    validation.NOT_COVERED), encoding="utf-8")
        message = R.tag_message(version, previous, section, found)
        sums = R.write_sums(out)
        if key is None:
            print(f"built {out} (unsigned: no --key); no tag made")
            return
        with Agent(key, work) as env:
            R.sign(sums, PUBLIC_KEY, env)
            tag =subprocess.run(["git", "-c", "gpg.format=ssh", "-c", f"user.signingkey={PUBLIC_KEY}", "tag", "-s",
                                  f"{R.TAG_PREFIX}{version}", "-F", "-", head], cwd=ROOT, env=env, input=message,
                                 text=True, capture_output=True)
            if tag.returncode != 0:
                raise SystemExit(f"git tag failed: {tag.stderr.strip()}")
        good, said = R.verify_signature(sums, SIGNERS)
        if not good:
            raise SystemExit(f"the signature does not verify: {said}")
        print(f"built and signed {out}; tag {R.TAG_PREFIX}{version} made (not pushed)")
    finally:
        if tree.exists():
            subprocess.run(["git", "worktree", "remove", "--force", str(tree)], cwd=ROOT, check=False)
        shutil.rmtree(work, ignore_errors=True)


def check_wheel(dist: Path, head: str) -> None:
    """The wheel must name the release commit, clean: what `cdexp --version` and every output stamp."""
    import zipfile

    wheels = list(dist.glob("*.whl"))
    if len(wheels) != 1:
        raise SystemExit(f"expected one wheel in {dist}, found {len(wheels)}")
    with zipfile.ZipFile(wheels[0]) as z:
        try:
            stamp = json.loads(z.read("cdexp/_build.json"))
        except KeyError:
            raise SystemExit("the wheel has no cdexp/_build.json: it would not name its commit") from None
    if stamp != {"commit": head, "dirty": False}:
        raise SystemExit(f"the wheel's build stamp is {stamp}, not the release commit {head}, clean")


def verify(folder: Path) -> int:
    folder = folder.resolve()
    problems = R.check_sums(folder)
    good, said = R.verify_signature(folder / R.SUMS, SIGNERS)
    if not good:
        problems.append(f"{R.SUMS}.sig: {said}")
    title = (folder / "RELEASE-NOTES.md").read_text(encoding="utf-8").splitlines()[0]
    version = title.rsplit(" ", 1)[-1]
    tag = f"{R.TAG_PREFIX}{version}"
    done = subprocess.run(["git", "-c", f"gpg.ssh.allowedSignersFile={SIGNERS}", "tag", "-v", tag], cwd=ROOT,
                          capture_output=True, text=True)
    if done.returncode != 0:
        problems.append(f"tag {tag}: {(done.stderr or done.stdout).strip()[-500:]}")
    print(f"{folder}: {'good' if not problems else 'NOT good'}")
    for p in problems:
        print("  " + p)
    return 1 if problems else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("prepare").add_argument("version")
    b = sub.add_parser("build")
    b.add_argument("version")
    b.add_argument("--out", type=Path, required=True)
    b.add_argument("--key", help="the release key's 1Password item, op://VAULT/ITEM")
    sub.add_parser("verify").add_argument("folder", type=Path)
    sub.add_parser("next").add_argument("version")
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(args.version)
    elif args.command == "build":
        build(args.version, args.out, args.key)
    elif args.command == "verify":
        return verify(args.folder)
    else:
        next_version(args.version)
    return 0


if __name__ == "__main__":
    sys.exit(main())
