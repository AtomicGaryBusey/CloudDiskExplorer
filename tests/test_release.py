"""Releases (cdexp/release.py, tools/release.py): which validated functions a change touches, the notes, the checksums
and their SSH signature."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from cdexp import release as R
from cdexp import validation

ROOT = Path(__file__).resolve().parent.parent


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True).stdout


def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "test")
    _git(repo, "config", "commit.gpgsign", "false")
    _commit(repo, files, "one")
    return repo


def _commit(repo: Path, files: dict[str, str | None], message: str) -> str:
    for name, text in files.items():
        path = repo / name
        if text is None:
            path.unlink()
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD").strip()


SOURCE = '''\
import functools
LIMIT = 10


def plain(x):
    return x + 1


@functools.cache
def cached(x):
    def inner(y):
        return y * 2
    return inner(x)


class Reader:
    size = 4

    def read(self):
        return self.size

    @property
    def name(self):
        return "r"
'''


def test_definitions_name_each_code_object_as_python_does():
    """Each definition's first line and qualified name are its code object's co_firstlineno and co_qualname: the
    names the tracer records are matched against them."""
    code = compile(SOURCE, "m.py", "exec")
    seen = set()

    def walk(c):
        for const in c.co_consts:
            if hasattr(const, "co_code"):
                seen.add((const.co_firstlineno, getattr(const, "co_qualname", const.co_name)))
                walk(const)

    walk(code)
    found = {(d.first, d.name) for d in R.definitions(SOURCE)}
    assert found == seen
    assert (9, "cached") in found                     # the decorator's line, as co_firstlineno gives it
    assert (11, "cached.<locals>.inner") in found


def test_a_change_is_placed_in_every_definition_around_it(tmp_path):
    repo = _repo(tmp_path, {"cdexp/m.py": SOURCE, "cdexp/gone.py": "X = 1\n", "cdexp/same.py": "Y = 1\n"})
    base = _git(repo, "rev-parse", "HEAD").strip()
    changed = (SOURCE.replace("return y * 2", "return y * 3")             # inside inner, inside cached
               .replace("LIMIT = 10", "LIMIT = 11")                      # module level
               .replace("    size = 4\n", ""))                        # a deletion inside Reader
    head = _commit(repo, {"cdexp/m.py": changed, "cdexp/gone.py": None}, "two")
    lines = R.changed_lines(repo, base, head)
    assert lines["cdexp/gone.py"] is None and "cdexp/same.py" not in lines
    what = R.changed_definitions(repo, head, lines)
    ranges = R.changed_ranges(repo, head, _commit(repo, {"cdexp/new.py": "N = 1\n"}, "added"))
    assert R.side(ranges, "new") == {"cdexp/new.py": [(1, 1)]} and R.side(ranges, "old") == {}
    assert what["cdexp/m.py"]["module"] is True
    assert {name for _, name in what["cdexp/m.py"]["definitions"]} == {"cached", "cached.<locals>.inner", "Reader"}
    assert what["cdexp/gone.py"] == {"definitions": set(), "module": True, "removed": True}


def test_only_the_functions_whose_tests_ran_changed_code_are_marked(tmp_path):
    repo = _repo(tmp_path, {"cdexp/m.py": SOURCE})
    base = _git(repo, "rev-parse", "HEAD").strip()
    head = _commit(repo, {"cdexp/m.py": SOURCE.replace("return x + 1", "return x + 2")}, "two")
    changes = R.changed_definitions(repo, head, R.changed_lines(repo, base, head))
    code_map = {"functions": {
        "a": {"code": {"cdexp/m.py": [[5, "plain"]]}, "libraries": {"dissect.ntfs": "3.16"}},
        "b": {"code": {"cdexp/m.py": [[9, "cached"]]}, "libraries": {"dissect.fat": "3.13"}},
        "c": {"code": {}, "libraries": {}}}}
    old = _lock({"dissect-ntfs": "3.16", "dissect-fat": "3.12", "requests": "2.0"})
    new = _lock({"dissect-ntfs": "3.16", "dissect-fat": "3.13", "requests": "2.1"})
    found, outside = R.functions_changed(code_map, changes, R.library_changes(old, new), {"a": "A", "b": "B", "c": "C"})
    by = {c.id: c for c in found}
    assert by["a"].definitions == ["cdexp/m.py: plain"] and not by["a"].libraries
    assert by["b"].definitions == [] and by["b"].libraries == ["dissect-fat 3.12 -> 3.13"]
    assert not by["c"].changed and by["c"].verdict == "no"
    assert outside == {"definitions": [], "modules": [], "libraries": ["requests 2.0 -> 2.1"],
                       "removed functions": []}


def test_changed_code_no_function_ran_is_listed_on_its_own(tmp_path):
    repo = _repo(tmp_path, {"cdexp/m.py": SOURCE, "cdexp/other.py": "Z = 1\n\n\ndef f():\n    return Z\n"})
    base = _git(repo, "rev-parse", "HEAD").strip()
    head = _commit(repo, {"cdexp/other.py": "Z = 2\n\n\ndef f():\n    return Z + 1\n"}, "two")
    changes = R.changed_definitions(repo, head, R.changed_lines(repo, base, head))
    code_map = {"functions": {"a": {"code": {"cdexp/m.py": [[5, "plain"]]}, "libraries": {}}}}
    found, outside = R.functions_changed(code_map, changes, {}, {})
    assert not found[0].changed
    assert outside["definitions"] == ["cdexp/other.py: f"] and outside["modules"] == ["cdexp/other.py"]


def _lock(versions: dict[str, str], digest: str = "a") -> str:
    """A lock in uv's hashed form, one entry per package."""
    return "".join(f"{name}=={version} \\\n    --hash=sha256:{digest * 64}\n    # via x\n"
                   for name, version in versions.items())


H1, H2 = "1" * 64, "2" * 64


def test_locked_versions_read_uv_s_hashed_lock():
    text = (f"dissect-ntfs==3.16 \\\n    --hash=sha256:{H1}\n"
            f"boto3[crt]==1.40.1 ; python_full_version >= '3.10' \\\n    --hash=sha256:{H2}\n"
            f"    # via cloud-disk-explorer\nTzdata==2025.2\n")
    assert R.locked_versions(text) == {"dissect-ntfs": "3.16", "boto3": "1.40.1", "tzdata": "2025.2"}


def test_a_lock_keeps_each_entry_under_its_marker():
    """uv's universal lock names a package once per marker (pillow 12 for Python < 3.11, 13 for later): each entry
    is kept and compared whole, so a change to the one for older Pythons, or to a hash alone, is seen."""
    old = (f"pillow==12.3.0 ; python_full_version < '3.11' \\\n    --hash=sha256:{H1}\n"
           f"pillow==13.0.0 ; python_full_version >= '3.11' \\\n    --hash=sha256:{H2}\n"
           f"pycparser==3.12 \\\n    --hash=sha256:{H1}\n")
    entries = R.lock_entries(old)
    assert set(entries["pillow"]) == {"python_full_version < '3.11'", "python_full_version >= '3.11'"}
    older = old.replace("pillow==12.3.0", "pillow==12.2.0")
    assert R.library_changes(old, older) == {"pillow": "pillow 12.3.0 -> 12.2.0 [python_full_version < '3.11']"}
    rehashed = old.replace(f"pycparser==3.12 \\\n    --hash=sha256:{H1}", f"pycparser==3.12 \\\n    --hash=sha256:{H2}")
    assert R.library_changes(old, rehashed) == {"pycparser": "pycparser 3.12: hashes changed"}
    assert R.library_changes(old, old) == {}
    assert R.library_changes(None, old) == {}


def test_a_lock_line_it_does_not_understand_is_refused():
    with pytest.raises(ValueError):
        R.lock_entries("--index-url https://example.invalid/simple\n")
    with pytest.raises(ValueError):
        R.lock_entries("foo>=1.0\n")


def test_changelog_section_and_tag_message():
    log = "# Changelog\n\n## 0.2.0 (2027-01-02)\n\n### New thing\nText.\n\n### Fix\nMore.\n\n## 0.1.0 (2026-11-23)\n\nOld.\n"
    section = R.changelog_section(log, "0.2.0")
    assert "Old." not in section and R.headings(section) == ["New thing", "Fix"]
    with pytest.raises(ValueError):
        R.changelog_section(log, "0.3.0")
    change = R.FunctionChange("grep", "Search", definitions=["cdexp/grep.py: run"])
    message = R.tag_message("0.2.0", "v0.1.0", section, [change, R.FunctionChange("ewf", "EWF")], "f" * 64)
    assert "changed since v0.1.0: grep." in message and "- New thing" in message
    assert message.endswith(f"\n{R.BINDING}: {'f' * 64}\n")


def test_notes_mark_the_changed_functions_and_the_code_outside_them():
    change = R.FunctionChange("grep", "Search", definitions=["cdexp/grep.py: run"],
                              libraries=["dissect-util 3.24 -> 3.25"])
    text = R.notes("0.2.0", "2027-01-02", "a" * 40, "v0.1.0", "### New\n", [change, R.FunctionChange("ewf", "EWF")],
                   {"definitions": ["cdexp/x.py: f"], "modules": [], "libraries": []},
                   {"grep": "met", "ewf": "met"}, [("Carving", "no report")], signed=True)
    assert "| Search (`grep`) | **yes** | met |" in text and "| EWF (`ewf`) | no | met |" in text
    assert "- code: `cdexp/grep.py: run`" in text and "- library: dissect-util 3.24 -> 3.25" in text
    assert "- code: `cdexp/x.py: f`" in text and "- Carving" in text and "ANAB AR 3125" in text
    first = R.notes("0.1.0", "2026-11-23", "a" * 40, None, "### New\n", [], {}, {"grep": "met"}, [])
    assert "The first numbered release." in first and "| `grep` | met |" in first


def test_checksums_find_a_changed_missing_or_unlisted_file(tmp_path):
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "a.whl").write_bytes(b"wheel")
    (tmp_path / "notes.md").write_text("notes", encoding="utf-8")
    R.write_sums(tmp_path)
    assert R.check_sums(tmp_path) == []
    (tmp_path / "dist" / "a.whl").write_bytes(b"wheeL")
    (tmp_path / "extra.txt").write_text("x", encoding="utf-8")
    (tmp_path / "notes.md").unlink()
    problems = R.check_sums(tmp_path)
    assert "dist/a.whl: SHA-256 differs" in problems and "notes.md: missing" in problems
    assert "extra.txt: not in SHA256SUMS" in problems


def test_a_checksum_line_naming_a_file_outside_the_folder_is_refused(tmp_path):
    (tmp_path / "SHA256SUMS").write_text(f"{'0' * 64}  ../outside\n{'0' * 64}  /etc/passwd\n", encoding="utf-8")
    assert all(p.startswith("not a checksum line") for p in R.check_sums(tmp_path))


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="needs ssh-keygen")
def test_a_signature_verifies_and_a_changed_file_does_not(tmp_path):
    key = tmp_path / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", str(key)], check=True)
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"{R.PRINCIPAL} namespaces=\"file\" {(tmp_path / 'key.pub').read_text(encoding='utf-8')}", encoding="utf-8")
    sums = tmp_path / "SHA256SUMS"
    sums.write_text(f"{'0' * 64}  a\n", encoding="utf-8")
    R.sign(sums, key)
    good, _ = R.verify_signature(sums, signers)
    assert good
    sums.write_text(f"{'1' * 64}  a\n", encoding="utf-8")
    good, said = R.verify_signature(sums, signers)
    assert not good, said
    other = tmp_path / "other"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "x", "-f", str(other)], check=True)
    R.sign(sums, other)                               # signed, but by a key the signers file does not name
    assert not R.verify_signature(sums, signers)[0]


def test_the_tracer_records_the_code_a_test_runs(tmp_path):
    from cdexp import grep

    tracer = validation._CodeTracer()
    tracer.start()
    try:
        tracer.begin("tests/test_x.py::test_one")
        R.definitions("def f():\n    pass\n")
        tracer.end()
        R.parse_version("1.2.3")                      # outside a test: not recorded
    finally:
        tracer.stop()
    summary = tracer.summary()
    ran = {(f, n) for f, _, n in summary["tests"]["tests/test_x.py::test_one"]["code"]}
    assert ("cdexp/release.py", "definitions") in ran and ("cdexp/release.py", "parse_version") not in ran
    assert not any(f == "cdexp/validation.py" for f, _ in ran)
    assert grep is not None


def test_the_release_signers_file_names_the_committed_public_key():
    signers = (ROOT / "release" / "allowed_signers").read_text(encoding="utf-8").split()
    public = (ROOT / "release" / "release-key.pub").read_text(encoding="utf-8").split()
    assert signers[0] == R.PRINCIPAL and 'namespaces="file,git"' in signers
    assert signers[-2:] == public[:2] or signers[2:4] == public[:2]


@pytest.mark.parametrize("command, says", [([], "prepare"), (["build"], "--previous"), (["verify"], "--signers")])
def test_the_release_tool_parses(command, says):
    done = subprocess.run([sys.executable, str(ROOT / "tools" / "release.py"), *command, "--help"],
                          capture_output=True, text=True)
    assert done.returncode == 0 and says in done.stdout


# -- a whole release folder, signed with a throwaway key ----------------------------------------------------------

needs_ssh = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="needs ssh-keygen")
LOCK = _lock({"dissect-util": "3.24"})


def _key(tmp_path: Path, name: str) -> tuple[Path, Path]:
    """(a throwaway private key, an allowed_signers file naming it for files and tags)."""
    key = tmp_path / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)], check=True)
    signers = tmp_path / f"{name}.signers"
    signers.write_text(f"{R.PRINCIPAL} namespaces=\"file,git\" {key.with_name(name + '.pub').read_text(encoding='utf-8')}", encoding="utf-8")
    _pq_key(tmp_path)
    return key, signers


def _pq_key(folder: Path, required_from: str = "0.1.1") -> bytes:
    """A throwaway ML-DSA-87 key: its seed (kept beside, for the tests only) and a pq-signers.json naming it."""
    import base64
    import json

    from cryptography.hazmat.primitives.asymmetric import mldsa

    if (folder / "pq.seed").exists():
        return (folder / "pq.seed").read_bytes()
    key = mldsa.MLDSA87PrivateKey.generate()
    public = key.public_key().public_bytes_raw()
    (folder / "pq.seed").write_bytes(key.private_bytes_raw())
    (folder / "pq-signers.json").write_text(json.dumps({
        "format": R.PQ_SIGNERS_FORMAT, "required_from": required_from, "signers": [{
            "principal": R.PRINCIPAL, "algorithm": "ml-dsa-87", "public_key": base64.b64encode(public).decode(),
            "fingerprint": R.pq_fingerprint(public)}]}), encoding="utf-8")
    return key.private_bytes_raw()


def _folder(tmp_path: Path, repo: Path, commit: str, name: str = "bundle", *, legacy: bool = False,
            stamp: dict | None = None, notes_extra: str = "", drop: str | None = None,
            wheel_extra: dict | None = None, points: str | None = None, sdist_extra: dict | None = None) -> Path:
    """A release folder of 1.0.0 for commit, as build makes it: the wheel holds the commit's cdexp/ and a
    dist-info, the sdist every file the commit tracks."""
    import base64
    import hashlib
    import io
    import json
    import tarfile
    import zipfile

    folder = tmp_path / name
    (folder / "dist").mkdir(parents=True)
    (folder / "validation").mkdir()
    tracked = {n: _git(repo, "show", f"{commit}:{n}").encode()
               for n in _git(repo, "ls-tree", "-r", "--name-only", commit).split()}
    info = "clouddiskexplorer-1.0.0.dist-info/"
    members = {n: b for n, b in tracked.items() if n.startswith("cdexp/")}
    members["cdexp/_build.json"] = json.dumps(stamp or {"commit": commit, "dirty": False}).encode()
    members[info + "METADATA"] = METADATA.encode()
    members[info + "WHEEL"] = WHEEL.encode()
    members[info + "entry_points.txt"] = (points if points is not None
                                          else "[console_scripts]\ncdexp = cdexp.cli:main\n").encode()
    members[info + "licenses/LICENSE"] = b"licence"
    members.update(wheel_extra or {})
    record = "".join(f"{n},sha256={base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b'=').decode()},"
                     f"{len(b)}\n" for n, b in members.items()) + f"{info}RECORD,,\n"
    members[info + "RECORD"] = record.encode()
    with zipfile.ZipFile(folder / "dist" / "clouddiskexplorer-1.0.0-py3-none-any.whl", "w") as z:
        for n, b in members.items():
            z.writestr(n, b)
    with tarfile.open(folder / "dist" / "clouddiskexplorer-1.0.0.tar.gz", "w:gz") as t:
        for n, b in {"PKG-INFO": b"Metadata-Version: 2.4\nName: clouddiskexplorer\nVersion: 1.0.0\n",
                     **tracked, **(sdist_extra or {})}.items():
            entry = tarfile.TarInfo(f"clouddiskexplorer-1.0.0/{n}")
            entry.size = len(b)
            t.addfile(entry, io.BytesIO(b))
    for lock in (R.LEGACY_LOCKS if legacy else R.LOCKS):
        # the lock's exact bytes: write_text would make its newlines CRLF on Windows, and release.py compares bytes
        # with `git show` (Windows 11 ARM64, 2026-12-02: six release checks failed so)
        (folder / lock).write_bytes(subprocess.run(["git", "show", f"{commit}:{lock}"], cwd=repo, check=True,
                                                   capture_output=True).stdout)
    reports = []
    for suffix in ("json", "md"):
        path = folder / "validation" / f"validation-f1.{suffix}"
        path.write_text(f"report {suffix}", encoding="utf-8")
        reports.append({"function": "f1", "file": path.name, "sha256": R.sha256(path), "verdict": "met: every"})
    (folder / "validation" / "index.json").write_text(json.dumps({"pytest_exit_status": 0, "reports": reports}), encoding="utf-8")
    (folder / "validation" / "pytest.log").write_text("passed", encoding="utf-8")
    (folder / R.CODE_MAP).write_text(json.dumps({"functions": {"f1": {"code": {"cdexp/m.py": [[5, "plain"]]},
                                                                       "libraries": {}}}}), encoding="utf-8")
    (folder / R.NOTES).write_text(R.notes("1.0.0", "2026-11-24", commit, None, "### A\n", [], {}, {"f1": "met"}, [],
                                          signed=True) + notes_extra, encoding="utf-8")
    if not legacy:
        (folder / R.MANIFEST).write_text(json.dumps(R.manifest("1.0.0", commit, None, None, ["f1"], {}, True)), encoding="utf-8")
    if drop:
        (folder / drop).unlink()
    R.write_sums(folder)
    return folder


PYPROJECT = ('[project]\nname = "clouddiskexplorer"\nrequires-python = ">=3.10"\ndependencies = ["dissect-util>=3"]\n\n'
             '[project.optional-dependencies]\naws = ["boto3>=1.34 ; python_version >= \'3.10\'"]\n\n'
             '[project.scripts]\ncdexp = "cdexp.cli:main"\n')
METADATA = ("Metadata-Version: 2.4\nName: clouddiskexplorer\nVersion: 1.0.0\nSummary: s\nRequires-Python: >=3.10\n"
            "Requires-Dist: dissect-util>=3\nProvides-Extra: aws\n"
            "Requires-Dist: boto3>=1.34; (python_version >= '3.10') and extra == 'aws'\n\nThe description.\n")
WHEEL = "Wheel-Version: 1.0\nGenerator: hatchling 1.33.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"


def _released(tmp_path: Path, *, tag_on: str | None = None, legacy: bool = False, version: str = "1.0.0", **kw):
    """(repo, folder, signers, key, commit): a folder of commit A signed, and v1.0.0 made on tag_on (A)."""
    repo = _repo(tmp_path, {"cdexp/m.py": SOURCE, "cdexp/__init__.py": f'__version__ = "{version}"\n',
                            "pyproject.toml": PYPROJECT,
                            **{lock: LOCK for lock in R.LOCKS}})
    commit = _git(repo, "rev-parse", "HEAD").strip()
    other = _commit(repo, {"cdexp/m.py": SOURCE + "\nX = 1\n"}, "two")
    key, signers = _key(tmp_path, "release")
    folder = _folder(tmp_path, repo, commit, legacy=legacy, **kw)
    sums = folder / R.SUMS
    on = {"A": commit, "B": other}[tag_on or "A"]
    R.pq_sign(sums, _pq_key(tmp_path))
    if legacy:                      # 0.1.0's tags: signed, but with no Release-SHA256SUMS line
        R.sign(sums, key)
        subprocess.run(["git", "-c", "gpg.format=ssh", "-c", f"user.signingkey={key}", "tag", "-s", "v1.0.0", "-m",
                        "CloudDiskExplorer 1.0.0", on], cwd=repo, check=True, capture_output=True)
    else:
        R.sign_and_tag(repo, sums, "v1.0.0", on, R.tag_message("1.0.0", None, "", [], R.sha256(sums)), key, signers)
    return repo, folder, signers, key, commit


@needs_ssh
def test_a_complete_signed_release_folder_checks(tmp_path):
    repo, folder, signers, _, commit = _released(tmp_path)
    checked = R.verify_folder(folder, repo, signers)
    assert checked.problems == [] and checked.commit == commit and not checked.legacy


@needs_ssh
def test_a_folder_and_a_tag_on_different_commits_do_not_check(tmp_path):
    """Both signatures are good, but the tag is on another commit than the folder names (CDE-01)."""
    repo, folder, signers, _, commit = _released(tmp_path, tag_on="B")
    problems = R.verify_folder(folder, repo, signers).problems
    assert len(problems) == 1 and "is on commit" in problems[0] and commit in problems[0]


@needs_ssh
def test_another_signed_file_set_of_the_same_commit_does_not_check(tmp_path):
    """A second folder of the same commit, signed by the same key, is not the one the tag names."""
    repo, _, signers, key, commit = _released(tmp_path)
    second = _folder(tmp_path, repo, commit, "second", notes_extra="\nanother build\n")
    R.sign(second / R.SUMS, key)
    R.pq_sign(second / R.SUMS, _pq_key(tmp_path))
    problems = R.verify_folder(second, repo, signers).problems
    assert len(problems) == 1 and "names SHA256SUMS" in problems[0]


@needs_ssh
@pytest.mark.parametrize("drop", ["validation/pytest.log", "requirements-build.lock", R.CODE_MAP])
def test_a_signed_folder_missing_a_required_file_does_not_check(tmp_path, drop):
    repo, folder, signers, _, _ = _released(tmp_path, drop=drop)
    assert f"{drop}: missing (a release must hold it)" in R.verify_folder(folder, repo, signers).problems


@needs_ssh
def test_a_wheel_stamped_dirty_does_not_check(tmp_path):
    repo, folder, signers, _, commit = _released(tmp_path, stamp=None)
    good = R.verify_folder(folder, repo, signers).problems
    assert good == []
    dirty = _folder(tmp_path, repo, commit, "dirty", stamp={"commit": commit, "dirty": True})
    R.sign(dirty / R.SUMS, tmp_path / "release")
    problems = R.verify_folder(dirty, repo, signers).problems
    assert any("build stamp" in p for p in problems)


@needs_ssh
def test_a_folder_signed_by_another_key_is_not_read_further(tmp_path):
    repo, folder, _, _, _ = _released(tmp_path)
    _, stranger = _key(tmp_path, "stranger")
    problems = R.verify_folder(folder, repo, stranger).problems
    assert len(problems) == 1 and problems[0].startswith(f"{R.SUMS}.sig:")


@needs_ssh
def test_a_legacy_folder_checks_with_its_commit_from_the_notes(tmp_path):
    """0.1.0's format: no release.json, no build lock, a tag without the SHA256SUMS line."""
    repo, folder, signers, _, commit = _released(tmp_path, legacy=True)
    checked = R.verify_folder(folder, repo, signers)
    assert checked.problems == [] and checked.legacy and checked.commit == commit


@needs_ssh
def test_a_signature_that_does_not_check_leaves_no_tag(tmp_path):
    """sign_and_tag checks the signature before it tags, so a retry is not blocked by a tag (CDE-11)."""
    repo = _repo(tmp_path, {"cdexp/m.py": SOURCE})
    commit = _git(repo, "rev-parse", "HEAD").strip()
    key, _ = _key(tmp_path, "release")
    _, stranger = _key(tmp_path, "stranger")
    sums = tmp_path / R.SUMS
    sums.write_text(f"{'0' * 64}  a\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="does not verify"):
        R.sign_and_tag(repo, sums, "v1.0.0", commit, "m\n", key, stranger)
    assert _git(repo, "tag", "--list").strip() == ""


@needs_ssh
def test_a_lightweight_tag_does_not_check(tmp_path):
    repo, folder, signers, _, commit = _released(tmp_path)
    _git(repo, "tag", "-d", "v1.0.0")
    _git(repo, "tag", "v1.0.0", commit)
    assert any("lightweight" in p for p in R.verify_folder(folder, repo, signers).problems)


def test_unsigned_notes_claim_no_tag_or_signature():
    text = R.notes("1.0.0", "2026-11-24", "a" * 40, None, "### A\n", [], {}, {"f1": "met"}, [])
    assert "Unsigned candidate" in text and "signed" not in text.replace("Unsigned", "").replace("not signed", "")
    assert "SHA256SUMS.sig" not in text and "tag `v1.0.0`" not in text


# -- the checksum list ---------------------------------------------------------------------------------------------

def test_a_checksum_list_with_a_duplicate_backslash_or_drive_path_is_refused(tmp_path):
    (tmp_path / "a").write_text("x", encoding="utf-8")
    digest = R.sha256(tmp_path / "a")
    (tmp_path / R.SUMS).write_text(f"{digest}  a\n{digest}  a\n{digest}  b\\\\c\n{digest}  C:x\n{digest}  ./a\n", encoding="utf-8")
    problems = R.check_sums(tmp_path)
    assert "a: listed twice" in problems
    assert sum(p.startswith("not a checksum line") for p in problems) == 3


def test_a_listed_symbolic_link_is_refused_even_when_its_target_matches(tmp_path):
    import portable

    outside = tmp_path / "outside"
    outside.write_text("synthetic", encoding="utf-8")
    folder = tmp_path / "bundle"
    (folder / "sub").mkdir(parents=True)
    # skipped only where Windows refuses a link to a file (no Developer Mode): it was skipped on every Windows
    # machine, the one with Developer Mode on included (Windows 11 ARM64, 2026-12-03)
    portable.symlink(folder / "link", outside)
    portable.symlink(folder / "dir", folder / "sub", directory=True)
    (folder / "sub" / "f").write_text("f", encoding="utf-8")
    (folder / R.SUMS).write_text(f"{R.sha256(outside)}  link\n{R.sha256(folder / 'sub' / 'f')}  dir/f\n"
                                 f"{R.sha256(folder / 'sub' / 'f')}  sub/f\n", encoding="utf-8")
    problems = R.check_sums(folder)
    assert "link: a symbolic link" in problems and "dir/f: a symbolic link" in problems


# -- the validation gate ------------------------------------------------------------------------------------------

def _validation(tmp_path: Path, status=0, reports=(("f1", "met: x"), ("f2", "partly met: y"))) -> Path:
    import json

    (tmp_path / "validation").mkdir()
    rows = []
    for fid, verdict in reports:
        for suffix in ("json", "md"):
            path = tmp_path / "validation" / f"validation-{fid}.{suffix}"
            path.write_text(fid + verdict, encoding="utf-8")
            rows.append({"function": fid, "file": path.name, "sha256": R.sha256(path), "verdict": verdict})
    (tmp_path / "validation" / "index.json").write_text(json.dumps({"pytest_exit_status": status, "reports": rows}), encoding="utf-8")
    return tmp_path


CODE = {"functions": {"f1": {"code": {"cdexp/m.py": [[5, "plain"]]}}, "f2": {"code": {"cdexp/m.py": [[9, "x"]]}}}}


def test_the_validation_gate_takes_met_and_partly_met(tmp_path):
    assert R.validation_problems(_validation(tmp_path), ["f1", "f2"], CODE) == []


@pytest.mark.parametrize("case, expect", [
    ({"status": 1}, "pytest exit status 1"),
    ({"reports": (("f1", "met: x"),)}, "no report for f2"),
    ({"reports": (("f1", "met: x"), ("f2", "not met: R1 failed"))}, "'not met: R1 failed'"),
    ({"reports": (("f1", "met: x"), ("f2", "not tested"))}, "'not tested'"),
    ({"reports": (("f1", "met: x"), ("f2", "met: y"), ("f3", "met: z"))}, "a report for f3"),
    ({"reports": (("f1", "met: x"), ("f1", "met: x"), ("f2", "met: y"))}, "f1 has 2 json reports"),
])
def test_the_validation_gate_fails_closed(tmp_path, case, expect):
    problems = R.validation_problems(_validation(tmp_path, **case), ["f1", "f2"], CODE)
    assert any(expect in p for p in problems), problems


def test_the_validation_gate_needs_traced_code_and_the_hashed_report(tmp_path):
    folder = _validation(tmp_path)
    (folder / "validation" / "validation-f1.md").write_text("edited", encoding="utf-8")
    empty = {"functions": {"f1": {"code": {}}, "f2": CODE["functions"]["f2"]}}
    problems = R.validation_problems(folder, ["f1", "f2"], empty)
    assert "validation/validation-f1.md: not the report index.json hashes" in problems
    assert f"{R.CODE_MAP}: f1 has no traced code" in problems


# -- attribution across both sides of the diff -------------------------------------------------------------------

HELPER = '''\
def helper(x):
    return x * 2


TABLE = {"double": helper}


def run(name, x):
    return TABLE[name](x)
'''


def test_a_deleted_definition_counts_against_the_function_that_ran_it(tmp_path):
    """The previous release's code map ran helper, now deleted: only the old side of the diff, against the old map,
    can see that (CDE-02). The new map no longer has it at all."""
    repo = _repo(tmp_path, {"cdexp/h.py": HELPER})
    base = _git(repo, "rev-parse", "HEAD").strip()
    head = _commit(repo, {"cdexp/h.py": HELPER.replace('def helper(x):\n    return x * 2\n\n\n', '')
                          .replace('{"double": helper}', '{"double": lambda x: x * 2}')}, "two")
    ranges = R.changed_ranges(repo, base, head)
    new = R.changed_definitions(repo, head, R.side(ranges, "new"))
    old = R.changed_definitions(repo, base, R.side(ranges, "old"))
    assert {n for _, n in old["cdexp/h.py"]["definitions"]} == {"helper"}
    old_map = {"functions": {"f": {"code": {"cdexp/h.py": [[1, "helper"], [9, "run"]]}, "libraries": {}}}}
    new_map = {"functions": {"f": {"code": {"cdexp/h.py": [[5, "run"]]}, "libraries": {}}}}
    found, outside = R.functions_changed(new_map, new, {}, {}, old_map=old_map, old_changes=old,
                                         old_names=R.identities(repo, base, ["cdexp/h.py"]),
                                         new_names=R.identities(repo, head, ["cdexp/h.py"]))
    assert "cdexp/h.py: helper" in found[0].definitions and found[0].verdict == "yes"
    assert outside["definitions"] == []


def test_code_no_longer_reached_is_a_change(tmp_path):
    """Nothing the function ran changed, but its tests reach different code: changed, not "no"."""
    repo = _repo(tmp_path, {"cdexp/m.py": SOURCE})
    rev = _git(repo, "rev-parse", "HEAD").strip()
    names = R.identities(repo, rev, ["cdexp/m.py"])
    before = {"functions": {"f": {"code": {"cdexp/m.py": [[5, "plain"], [9, "cached"]]}, "libraries": {"a": "1"}}}}
    now = {"functions": {"f": {"code": {"cdexp/m.py": [[5, "plain"]]}, "libraries": {}}}}
    found, _ = R.functions_changed(now, {}, {}, {}, old_map=before, old_changes={}, old_names=names, new_names=names)
    assert found[0].reach == ["no longer runs `cdexp/m.py: cached`", "no longer runs the library a"]


def test_python_3_10_traces_are_matched_by_line_not_name(tmp_path):
    """Python 3.10 has no co_qualname: its tracer names Reader.read `read`. Matching by first line still finds it,
    and the notes name it as the source does (CDE-12)."""
    repo = _repo(tmp_path, {"cdexp/m.py": SOURCE})
    base = _git(repo, "rev-parse", "HEAD").strip()
    head = _commit(repo, {"cdexp/m.py": SOURCE.replace("return self.size", "return self.size + 1")}, "two")
    changes = R.changed_definitions(repo, head, R.changed_lines(repo, base, head))
    read = next(d.first for d in R.definitions(SOURCE) if d.name == "Reader.read")
    code_map = {"functions": {"f": {"code": {"cdexp/m.py": [[read, "read"]]}, "libraries": {}}}}
    found, _ = R.functions_changed(code_map, changes, {}, {})
    assert found[0].definitions == ["cdexp/m.py: Reader.read"]


def test_new_removed_and_unknown_functions_and_changed_tests():
    now = {"functions": {"f": {"code": {}, "libraries": {}, "test_files": ["tests/test_f.py"]},
                         "g": {"code": {}, "libraries": {}}}}
    before = {"functions": {"f": {"code": {}, "libraries": {}}, "gone": {"code": {}, "libraries": {}}}}
    found, outside = R.functions_changed(now, {}, {}, {}, old_map=before, old_changes={},
                                         changed_tests={"tests/test_f.py"})
    by = {c.id: c for c in found}
    assert by["f"].verdict == "yes" and by["f"].tests == ["tests/test_f.py"]
    assert by["g"].verdict == "new" and outside["removed functions"] == ["gone"]
    unknown, _ = R.functions_changed(now, {}, {}, {}, baseline=False)
    assert {c.verdict for c in unknown} == {"unknown"}
    text = R.notes("1.1.0", "2026-12-01", "b" * 40, "v1.0.0", "### A\n", found, outside, {}, [], signed=True,
                   other_files=["tests/fixtures/x.bin"])
    assert "| g (`g`) | **new** |" in text and "- `gone`" in text and "- `tests/fixtures/x.bin`" in text


def test_the_code_map_names_each_function_s_test_files():
    """A release marks a function changed when one of its own test files changed, so the map records them."""
    req = validation.Requirement("R1", "r", "e", ("tests/test_a.py::test_one", "tests/blackbox/test_b.py::test_two"))
    function = validation.Function("f", "F", "c", "s", "n", "d", (req,))
    traced = {"tests": {"tests/test_a.py::test_one": {"code": [["cdexp/m.py", 5, "plain"]], "libraries": ["x"]},
                        "tests/test_other.py::test_three": {"code": [["cdexp/o.py", 1, "o"]], "libraries": []}},
              "versions": {"x": "1.0"}}
    mapped = validation.code_by_function([function], {}, traced)["f"]
    assert mapped == {"code": {"cdexp/m.py": [(5, "plain")]}, "libraries": {"x": "1.0"},
                      "test_files": ["tests/blackbox/test_b.py", "tests/test_a.py"]}


@needs_ssh
@pytest.mark.parametrize("kw, expect", [
    ({"wheel_extra": {"evil.pth": b"import os"}}, "evil.pth: not a file this package's wheel holds"),
    ({"wheel_extra": {"clouddiskexplorer-1.0.0.data/scripts/x": b"#!"}}, "not a file this package's wheel holds"),
    ({"wheel_extra": {"cdexp/extra.py": b"X = 1\n"}}, "cdexp/extra.py: not in the commit"),
    ({"points": "[console_scripts]\ncdexp = other:main\n"}, "entry_points.txt is not pyproject's"),
    ({"points": "[console_scripts]\ncdexp = cdexp.cli:main\n[gui_scripts]\nx = y:z\n"}, "entry_points.txt is not"),
    ({"points": "[console_scripts]\ncdexp = cdexp.cli:main\n [gui_scripts]\nx = y:z\n"}, "entry_points.txt is not"),
    ({"points": "[console_scripts]\ncdexp=cdexp.cli:main\n"}, "entry_points.txt is not"),
    ({"sdist_extra": {"setup.py": b"import os"}}, "setup.py: not in the commit"),
    ({"wheel_extra": {"clouddiskexplorer-1.0.0.dist-info/METADATA": METADATA.replace(
        "Provides-Extra: aws\n", "Provides-Extra: aws\nRequires-Dist: requests>=2\n").encode()}},
     "Requires-Dist requests>=2 (always) is not in pyproject"),
    ({"wheel_extra": {"clouddiskexplorer-1.0.0.dist-info/METADATA": METADATA.replace(
        "Requires-Dist: dissect-util>=3", "Requires-Dist: dissect-util @ https://example.invalid/u.whl").encode()}},
     "names a direct URL"),
    ({"wheel_extra": {"clouddiskexplorer-1.0.0.dist-info/METADATA": METADATA.replace(
        " and extra == 'aws'", "").replace("; (python_version", "; python_version").replace("3.10')", "3.10'").encode()}},
     "is not in pyproject"),
    ({"wheel_extra": {"clouddiskexplorer-1.0.0.dist-info/METADATA": METADATA.replace(
        "Summary: s\n", "Summary: s\nRequires-External: libfoo\n").encode()}}, "'requires-external' is not one"),
    ({"wheel_extra": {"clouddiskexplorer-1.0.0.dist-info/WHEEL": WHEEL.replace(
        "py3-none-any", "cp313-cp313-macosx_14_0_arm64").encode()}}, "WHEEL is not hatchling's"),
])
def test_a_wheel_or_sdist_holding_more_than_the_commit_does_not_check(tmp_path, kw, expect):
    """Everything in the wheel is allowed by name or is the commit's own; the sdist is the commit's tracked files."""
    repo, folder, signers, _, _ = _released(tmp_path, **kw)
    problems = R.verify_folder(folder, repo, signers).problems
    assert any(expect in p for p in problems), problems


@needs_ssh
def test_a_package_reporting_another_version_does_not_check(tmp_path):
    """cdexp/__init__.py is what an installed cdexp reports and stamps; 0.1.0 said 0.1.0.dev0."""
    repo, folder, signers, _, _ = _released(tmp_path, version="1.0.0.dev0")
    problems = R.verify_folder(folder, repo, signers).problems
    assert problems == ["cdexp/__init__.py at the commit says 1.0.0.dev0, not 1.0.0: the installed package reports "
                        "that version"]
    (tmp_path / "legacy").mkdir()
    repo, folder, signers, _, _ = _released(tmp_path / "legacy", legacy=True, version="1.0.0.dev0")
    checked = R.verify_folder(folder, repo, signers)
    told = [n for n in checked.notes if R.PQ_SUFFIX not in n]          # besides the ML-DSA signature's own note
    assert checked.problems == [] and told == problems     # 0.1.0 is told, not failed


def _tag_object(repo: Path, body: bytes) -> None:
    oid = subprocess.run(["git", "hash-object", "-t", "tag", "-w", "--literally", "--stdin"], cwd=repo, input=body,
                         capture_output=True, check=True).stdout.decode().strip()
    _git(repo, "update-ref", "refs/tags/v1.0.0", oid)


@needs_ssh
@pytest.mark.parametrize("block, expect", [
    (b"-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n", "not signed with one SSH signature"),
    (b"-----BEGIN PGP SIGNATURE----- trailing\n\nAAAA\n-----END PGP SIGNATURE-----\n", "not signed with one SSH"),
    (b"-----BEGIN SIGNED MESSAGE-----\nAAAA\n", "not signed with one SSH signature"),
    (b"", "not signed"),
])
def test_a_tag_not_signed_with_ssh_is_refused_before_anything_checks_it(tmp_path, block, expect):
    """git picks the verifier from the first line that begins with any of its markers (not anchored at the end):
    an OpenPGP block would be checked against the examiner's own GPG keyring. Only one SSH signature counts."""
    repo, _, signers, _, commit = _released(tmp_path)
    _tag_object(repo, f"object {commit}\ntype commit\ntag v1.0.0\ntagger t <t@example.invalid> 1700000000 +0000\n"
                f"\nm\n".encode() + block)
    problems = R.tag_problems(repo, "v1.0.0", commit, signers, None)
    assert len(problems) == 1 and expect in problems[0], problems


@needs_ssh
def test_a_good_ssh_tag_with_a_second_block_or_a_carriage_return_is_refused(tmp_path):
    repo, _, signers, _, commit = _released(tmp_path)
    oid = _git(repo, "rev-parse", "refs/tags/v1.0.0").strip()
    body = subprocess.run(["git", "cat-file", "tag", oid], cwd=repo, capture_output=True, check=True).stdout
    assert R.tag_problems(repo, "v1.0.0", commit, signers, None) == []
    _tag_object(repo, body + b"-----BEGIN PGP SIGNATURE-----\nAAAA\n")
    assert "one SSH signature" in R.tag_problems(repo, "v1.0.0", commit, signers, None)[0]
    _tag_object(repo, body.replace(b"\n\n", b"\r\n\n", 1))
    assert R.tag_problems(repo, "v1.0.0", commit, signers, None) == ["tag v1.0.0: a carriage return in the tag object"]


@needs_ssh
def test_a_tag_signed_by_the_key_under_another_name_is_refused(tmp_path):
    """ssh-keygen enforces the principal: the same key, named for someone else in the signers file, does not do."""
    repo, _, signers, _, commit = _released(tmp_path)
    other = tmp_path / "other.signers"
    other.write_text(signers.read_text(encoding="utf-8").replace(R.PRINCIPAL, "someone-else", 1), encoding="utf-8")
    problems = R.tag_problems(repo, "v1.0.0", commit, other, None)
    assert len(problems) == 1 and problems[0].startswith("tag v1.0.0:")


def test_the_package_reports_the_version_pyproject_gives():
    """prepare sets both; 0.1.0 shipped with only pyproject set, so its package reported 0.1.0.dev0."""
    import re

    import cdexp

    said = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M).group(1)
    assert cdexp.__version__ == said


def test_a_constant_a_functions_tests_only_import_is_attributed_to_it(tmp_path):
    """TODO's standards item 10 left: module-level code runs as the tests are collected, before the code map's
    tracer, so a constants-only change to a file whose functions no test ran was listed, not attributed. Now a
    function's tests' module-level imports (module_imports, transitively, tests' own helpers included) carry it;
    an import inside a def does not (cli.py imports nearly everything that way)."""
    repo = _repo(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/limits.py": "MAX = 10\n",
        "pkg/reader.py": "from .limits import MAX\n\ndef read():\n    return MAX\n",
        "pkg/lazy.py": "def go():\n    from . import other\n    return other.X\n",
        "pkg/other.py": "X = 1\n",
        "tests/helper.py": "from pkg import reader\n",
        "tests/test_a.py": "import helper\n\ndef test_a():\n    pass\n",
        "tests/test_b.py": "from pkg import lazy\n\ndef test_b():\n    pass\n",
    })
    before = _git(repo, "rev-parse", "HEAD").strip()
    head = _commit(repo, {"pkg/limits.py": "MAX = 20\n", "pkg/other.py": "X = 2\n"}, "constants")
    found = R.module_imports(repo, head, ["tests/test_a.py", "tests/test_b.py"])
    assert found["tests/test_a.py"] == {"tests/helper.py", "pkg/__init__.py", "pkg/reader.py", "pkg/limits.py"}
    assert found["tests/test_b.py"] == {"pkg/__init__.py", "pkg/lazy.py"}          # not other.py: imported in a def
    code_map = {"functions": {"a": {"code": {}, "libraries": {}, "test_files": ["tests/test_a.py"]},
                              "b": {"code": {}, "libraries": {}, "test_files": ["tests/test_b.py"]}}}
    changes = R.changed_definitions(repo, head, R.side(R.changed_ranges(repo, before, head, ("pkg",)), "new"))
    assert changes["pkg/limits.py"]["module"] and not changes["pkg/limits.py"]["definitions"]
    plain, outside = R.functions_changed(code_map, changes, {}, {"a": "A", "b": "B"}, baseline=False)
    assert not any(c.modules for c in plain) and set(outside["modules"]) == {"pkg/limits.py", "pkg/other.py"}
    imported = R.imported_by_function(code_map, found)
    traced, outside = R.functions_changed(code_map, changes, {}, {"a": "A", "b": "B"}, baseline=False,
                                          imported=imported)
    assert {c.id: c.modules for c in traced} == {"a": ["pkg/limits.py"], "b": []}
    assert outside["modules"] == ["pkg/other.py"]


def _wheel(path: Path, members: dict[str, bytes]) -> Path:
    import zipfile

    with zipfile.ZipFile(path, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    return path


def test_the_sdist_must_build_the_wheel_the_release_ships(tmp_path):
    """TODO's standards item 10 left: whether an sdist rebuilds to the same wheel. Only the build stamp (and its
    RECORD line) may differ: a build from the sdist has no .git to stamp from (hatch_build.py)."""
    import tarfile

    base = {"cdexp/__init__.py": b"x = 1\n", "d.dist-info/METADATA": b"Name: clouddiskexplorer\n"}
    record = b"cdexp/__init__.py,sha256=a,6\n"
    release = _wheel(tmp_path / "r.whl", {**base, R.STAMP: b"{}", "d.dist-info/RECORD":
                                          record + R.STAMP.encode() + b",sha256=b,2\n"})
    same = _wheel(tmp_path / "s.whl", {**base, "d.dist-info/RECORD": record})
    assert R.wheel_differences(release, same) == []
    other = _wheel(tmp_path / "o.whl", {**base, "cdexp/__init__.py": b"x = 2\n", "cdexp/extra.py": b"",
                                        "d.dist-info/RECORD": record})
    assert R.wheel_differences(release, other) == ["cdexp/extra.py: only in the wheel built from the sdist",
                                                   "cdexp/__init__.py: differs"]

    sdist = tmp_path / "pkg-1.0.tar.gz"
    src = tmp_path / "pkg-1.0"
    src.mkdir()
    (src / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
    with tarfile.open(sdist, "w:gz") as tar:
        tar.add(src, arcname="pkg-1.0")
    seen = []

    def build_as(wheel):
        def build(source, out):
            seen.append((source / "pyproject.toml").is_file())
            shutil.copy(wheel, out / release.name)
        return build

    assert R.rebuild_problems(sdist, release, build_as(same)) == [] and seen == [True]
    assert R.rebuild_problems(sdist, release, build_as(other)) == [
        "pkg-1.0.tar.gz rebuilt: cdexp/extra.py: only in the wheel built from the sdist",
        "pkg-1.0.tar.gz rebuilt: cdexp/__init__.py: differs"]

    def broken(source, out):
        raise RuntimeError("no backend")

    assert R.rebuild_problems(sdist, release, broken) == ["pkg-1.0.tar.gz: building a wheel from it failed: no backend"]


def test_a_constant_imported_inside_a_function_that_ran_is_attributed_to_it(tmp_path):
    """Self-serve item 7: a module imported inside a function runs its module-level code at the first such import
    in the process (under another test, or before the tracer), so a constants-only change to it was listed as no
    function's. Now the imports in the bodies of the functions a function's tests ran (function_imports), and what
    those import at module level, carry it; a function whose tests did not run that body does not get it."""
    repo = _repo(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/lazy.py": "import functools\n\n\n@functools.lru_cache\ndef go():\n    from . import other\n    return other.X\n"
                       "\n\ndef idle():\n    from . import unused\n    return unused.Y\n",
        "pkg/other.py": "from .deeper import Z\nX = Z\n",
        "pkg/deeper.py": "Z = 1\n",
        "pkg/unused.py": "Y = 1\n",
        "tests/test_b.py": "from pkg import lazy\n\ndef test_b():\n    lazy.go()\n",
    })
    before = _git(repo, "rev-parse", "HEAD").strip()
    head = _commit(repo, {"pkg/deeper.py": "Z = 2\n", "pkg/unused.py": "Y = 2\n"}, "constants")
    code_map = {"functions": {"b": {"code": {"pkg/lazy.py": [[4, "go"]]}, "libraries": {},
                                    "test_files": ["tests/test_b.py"]}}}
    lazy = R.function_imports(repo, head, code_map)
    assert lazy == {"b": {"pkg/other.py", "pkg/deeper.py", "pkg/__init__.py"}}
    changes = R.changed_definitions(repo, head, R.side(R.changed_ranges(repo, before, head, ("pkg",)), "new"))
    imported = R.imported_by_function(code_map, R.module_imports(repo, head, ["tests/test_b.py"]), lazy)
    found, outside = R.functions_changed(code_map, changes, {}, {"b": "B"}, baseline=False, imported=imported)
    assert {c.id: c.modules for c in found} == {"b": ["pkg/deeper.py"]}
    assert outside["modules"] == ["pkg/unused.py"]               # idle() did not run: its import is not followed


def test_a_release_page_is_the_table_and_what_is_known_with_where_the_rest_is(tmp_path):
    """tools/release.py publish: the whole notes run past a GitHub release body's 125,000 characters, so the page is
    their release line, the table of validated functions and what is known to be wrong, then the release files (the archive
    by its SHA-256). The lists of changed code under the table went past the limit too (0.1.1: GitHub refused the page)."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("release_tool", Path(__file__).parents[1] / "tools" / "release.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    (tmp_path / "RELEASE-NOTES.md").write_text("# CloudDiskExplorer 9.9.9\n\nReleased.\n\n## Validated functions "
                                               "changed\n\n| f | met |\n\n### f\n\n" + "- code: `y`\n" * 20_000
                                               + "\n## Changes\n\n### Known in this release\n\n- A fault.\n\n"
                                               "<!-- marker -->\n\n### A change\n\n" + "x" * 200_000,
                                               encoding="utf-8")
    archive = tmp_path / "release.tar.gz"
    archive.write_bytes(b"archive")
    body = tool.page_body(tmp_path, "9.9.9", archive)
    assert body.startswith("# CloudDiskExplorer 9.9.9") and "| f | met |" in body and "x" * 100 not in body and "code: `y`" not in body
    assert "## Known in this release\n\n- A fault.\n\n## The release files" in body and "marker" not in body
    assert "is listed in `RELEASE-NOTES.md`" in body
    assert hashlib.sha256(b"archive").hexdigest() in body and len(body) < 125_000


def test_the_locks_name_no_folder_of_the_computer_that_made_them(monkeypatch):
    """uv writes the name of its input into the lock: that of the build's own was a temporary file's, with a path that is
    this computer's (found 2026-12-29 in a rehearsal; no release had it)."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("release_tool", Path(__file__).parents[1] / "tools" / "release.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    ran = []
    monkeypatch.setattr(tool, "run", lambda *args, **more: ran.append(([str(a) for a in args], more)) or "")
    tool.compile_locks()
    assert [args[-1] for args, _ in ran] == list(R.LOCKS)
    assert not [a for args, _ in ran for a in args if "/" in a or "\\" in a]
    given = ran[-1][1]["given"]
    assert "-" in ran[-1][0] and given == "".join(f"{one}\n" for one in tool.build_requires())


def test_what_is_given_to_a_program_reaches_it():
    import importlib.util

    spec = importlib.util.spec_from_file_location("release_tool", Path(__file__).parents[1] / "tools" / "release.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    assert tool.run(sys.executable, "-c", "print(input())", capture=True, given="hatchling==1\n").strip() == "hatchling==1"


def test_a_junction_in_a_release_folder_is_a_link_not_a_folder(tmp_path):
    """On Windows a junction is a folder to lstat and is_symlink says no, yet it leads out of the folder as a
    symbolic link does: check_sums took `dir/f` through one for a file of the release (2026-12-03). Any reparse
    point is a link. The stat is checked here on every platform; on Windows a real junction is made too."""
    import stat
    import types

    assert R._is_link(types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_file_attributes=0x410))
    assert not R._is_link(types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_file_attributes=0x10))
    assert not R._is_link(types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600))
    assert R._is_link(types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777))
    if sys.platform != "win32":
        return
    import _winapi

    folder = tmp_path / "bundle"
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere" / "f").write_text("f", encoding="utf-8")
    folder.mkdir()
    _winapi.CreateJunction(str(tmp_path / "elsewhere"), str(folder / "dir"))
    (folder / R.SUMS).write_text(f"{R.sha256(tmp_path / 'elsewhere' / 'f')}  dir/f\n", encoding="utf-8")
    assert "dir/f: a symbolic link" in R.check_sums(folder)


@needs_ssh
def test_a_stable_builds_tag_is_signed_checked_and_named_by_the_rule(tmp_path):
    """Named stable builds (docs/stable-builds.md; the owner's decision of 2026-12-04 to sign them with the release
    key): the tag is made signed and checked; one a stranger's key signed is deleted again; a name that is not
    stable-YYYYMMDD is refused before anything is made."""
    repo = _repo(tmp_path, {"cdexp/m.py": SOURCE})
    commit = _git(repo, "rev-parse", "HEAD").strip()
    key, signers = _key(tmp_path, "release")
    _, stranger = _key(tmp_path, "stranger")
    R.sign_stable_tag(repo, "stable-20261204", commit[:8], "stable-20261204\n", key, signers)
    assert R.tag_problems(repo, "stable-20261204", commit, signers, None) == []
    assert any("signature" in p.lower() or "principal" in p.lower() or "sign" in p.lower()
               for p in R.tag_problems(repo, "stable-20261204", commit, stranger, None))    # not theirs
    with pytest.raises(RuntimeError, match="does not check, so it was deleted"):
        R.sign_stable_tag(repo, "stable-20261204b", commit, "m\n", key, stranger)
    assert _git(repo, "tag", "--list").split() == ["stable-20261204"]
    for bad in ("stable-2026", "v1.0.0", "stable-20261204-x", "mcp-stable-20261204"):
        with pytest.raises(RuntimeError, match="is not a stable build's name"):
            R.sign_stable_tag(repo, bad, commit, "m\n", key, signers)


@needs_ssh
def test_a_release_carries_an_ml_dsa_signature_from_the_version_its_signers_file_names(tmp_path):
    """The owner's decisions (2026-12-11): an ML-DSA-87 signature over SHA256SUMS beside the Ed25519 one, required
    from the version release/pq-signers.json names; earlier releases check on Ed25519 alone, and say so. A missing,
    changed or untrusted ML-DSA signature fails; so does a missing pq-signers file (no fall back to Ed25519 alone)."""
    import json

    repo, folder, signers, _, _ = _released(tmp_path)
    checked = R.verify_folder(folder, repo, signers)
    assert checked.problems == [] and any("good ML-DSA-87 signature" in n for n in checked.notes)
    pq = folder / (R.SUMS + R.PQ_SUFFIX)
    good = pq.read_bytes()
    pq.write_bytes(good[:-1] + bytes([good[-1] ^ 1]))
    assert R.verify_folder(folder, repo, signers).problems == [
        f"{R.SUMS}{R.PQ_SUFFIX}: no trusted ML-DSA-87 key made this signature"]
    pq.unlink()
    assert R.verify_folder(folder, repo, signers).problems == [
        f"{R.SUMS}{R.PQ_SUFFIX}: missing: a release from 0.1.1 on carries an ML-DSA-87 signature beside the Ed25519 one"]
    data = json.loads((tmp_path / "pq-signers.json").read_text(encoding="utf-8"))
    data["required_from"] = "2.0.0"                                    # a release before that version
    (tmp_path / "pq-signers.json").write_text(json.dumps(data), encoding="utf-8")
    checked = R.verify_folder(folder, repo, signers)
    assert checked.problems == [] and any("checked on Ed25519 alone" in n for n in checked.notes)
    (tmp_path / "pq-signers.json").unlink()
    assert R.verify_folder(folder, repo, signers).problems[0].startswith("pq-signers.json:")


def test_the_repositorys_pq_signers_file_names_the_release_key():
    """release/pq-signers.json: the ML-DSA-87 release key made 2026-12-11 (its private half in 1Password), required
    from 0.1.1; its fingerprint is the one docs/releasing.md publishes."""
    found = R.pq_signers(ROOT / "release" / "pq-signers.json")
    assert found["required_from"] == "0.1.1" and len(found["keys"]) == 1
    assert found["fingerprints"] == ["ml-dsa-87:SHA256:mIgShOyvZubl6MAMr49tGZSiZP3Nfo7J+OyLj32LVtE"]
    assert found["fingerprints"][0] in (ROOT / "docs" / "releasing.md").read_text(encoding="utf-8")


def test_another_principals_ml_dsa_signer_listed_first_does_not_move_the_pairing(tmp_path):
    """The engineering review's D-209 (2026-12-15): pq_signers filtered the keys by algorithm and principal, and the
    signers they were checked against by algorithm only, so another principal's ML-DSA-87 signer listed first paired
    each key with the wrong fingerprint and a good file was refused. Closed either way (the fingerprints returned are
    recomputed from the keys); now the good file reads, and only the release principal's key is taken."""
    import json as _json

    real = _json.loads((ROOT / "release" / "pq-signers.json").read_text(encoding="utf-8"))
    ours = next(s for s in real["signers"] if s["principal"] == R.PRINCIPAL)
    other = {**ours, "principal": "someone-else", "fingerprint": "ml-dsa-87:SHA256:another"}
    path = tmp_path / "pq-signers.json"
    path.write_text(_json.dumps({**real, "signers": [other, ours]}), encoding="utf-8")
    found = R.pq_signers(path)
    assert found["fingerprints"] == [ours["fingerprint"]] and len(found["keys"]) == 1


def test_the_build_hook_removes_its_record_folder_once_the_wheel_is_written(monkeypatch):
    """The engineering review's D-705: the wheel hook wrote _build.json into tempfile.mkdtemp() and never removed it,
    one folder per build. finalize removes it once the wheel is written."""
    import importlib.util
    import sys
    import types
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    base = type("BuildHookInterface", (), {})
    for name in ("hatchling", "hatchling.builders", "hatchling.builders.hooks", "hatchling.builders.hooks.plugin"):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    interface = types.ModuleType("hatchling.builders.hooks.plugin.interface")
    interface.BuildHookInterface = base
    monkeypatch.setitem(sys.modules, "hatchling.builders.hooks.plugin.interface", interface)
    spec = importlib.util.spec_from_file_location("hatch_build_under_test", root / "hatch_build.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    from cdexp import about

    monkeypatch.setattr(about, "commit", lambda: "0" * 40)
    hook = module.CustomBuildHook()
    hook.target_name, hook.root = "wheel", str(root)
    data = {"force_include": {}}
    hook.initialize("1.0", data)
    (written,) = data["force_include"]
    assert Path(written).is_file() and Path(written).name == "_build.json"
    hook.finalize("1.0", data, "dist/x.whl")
    assert not Path(written).parent.exists()
