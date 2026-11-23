"""Releases (cdexp/release.py, tools/release.py): which validated functions a change touches, the notes, the checksums
and their SSH signature."""

from __future__ import annotations

import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from cdexp import release as R, validation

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
    old = {"dissect-ntfs": "3.16", "dissect-fat": "3.12", "requests": "2.0"}
    new = {"dissect-ntfs": "3.16", "dissect-fat": "3.13", "requests": "2.1"}
    found, outside = R.functions_changed(code_map, changes, old, new, {"a": "A", "b": "B", "c": "C"})
    by = {c.id: c for c in found}
    assert by["a"].definitions == ["cdexp/m.py: plain"] and not by["a"].libraries
    assert by["b"].definitions == [] and by["b"].libraries == ["dissect-fat 3.12 -> 3.13"]
    assert not by["c"].changed
    assert outside == {"definitions": [], "modules": [], "libraries": ["requests 2.0 -> 2.1"]}


def test_changed_code_no_function_ran_is_listed_on_its_own(tmp_path):
    repo = _repo(tmp_path, {"cdexp/m.py": SOURCE, "cdexp/other.py": "Z = 1\n\n\ndef f():\n    return Z\n"})
    base = _git(repo, "rev-parse", "HEAD").strip()
    head = _commit(repo, {"cdexp/other.py": "Z = 2\n\n\ndef f():\n    return Z + 1\n"}, "two")
    changes = R.changed_definitions(repo, head, R.changed_lines(repo, base, head))
    code_map = {"functions": {"a": {"code": {"cdexp/m.py": [[5, "plain"]]}, "libraries": {}}}}
    found, outside = R.functions_changed(code_map, changes, {}, {}, {})
    assert not found[0].changed
    assert outside["definitions"] == ["cdexp/other.py: f"] and outside["modules"] == ["cdexp/other.py"]


def test_locked_versions_read_uv_s_hashed_lock():
    text = ("dissect-ntfs==3.16 \\\n    --hash=sha256:abc\n"
            "boto3[crt]==1.40.1 ; python_full_version >= '3.10' \\\n    --hash=sha256:def\n"
            "    # via cloud-disk-explorer\nTzdata==2025.2\n")
    assert R.locked_versions(text) == {"dissect-ntfs": "3.16", "boto3": "1.40.1", "tzdata": "2025.2"}


def test_changelog_section_and_tag_message():
    log = "# Changelog\n\n## 0.2.0 (2027-01-02)\n\n### New thing\nText.\n\n### Fix\nMore.\n\n## 0.1.0 (2026-11-23)\n\nOld.\n"
    section = R.changelog_section(log, "0.2.0")
    assert "Old." not in section and R.headings(section) == ["New thing", "Fix"]
    with pytest.raises(ValueError):
        R.changelog_section(log, "0.3.0")
    change = R.FunctionChange("grep", "Search", definitions=["cdexp/grep.py: run"])
    message = R.tag_message("0.2.0", "v0.1.0", section, [change, R.FunctionChange("ewf", "EWF")])
    assert "changed since v0.1.0: grep." in message and "- New thing" in message


def test_notes_mark_the_changed_functions_and_the_code_outside_them():
    change = R.FunctionChange("grep", "Search", definitions=["cdexp/grep.py: run"],
                              libraries=["dissect-util 3.24 -> 3.25"])
    text = R.notes("0.2.0", "2027-01-02", "a" * 40, "v0.1.0", "### New\n", [change, R.FunctionChange("ewf", "EWF")],
                   {"definitions": ["cdexp/x.py: f"], "modules": [], "libraries": []},
                   {"grep": "met", "ewf": "met"}, [("Carving", "no report")])
    assert "| Search (`grep`) | **yes** | met |" in text and "| EWF (`ewf`) | no | met |" in text
    assert "- code: `cdexp/grep.py: run`" in text and "- library: dissect-util 3.24 -> 3.25" in text
    assert "- code: `cdexp/x.py: f`" in text and "- Carving" in text and "ANAB AR 3125" in text
    first = R.notes("0.1.0", "2026-11-23", "a" * 40, None, "### New\n", [], {}, {"grep": "met"}, [])
    assert "The first numbered release." in first and "| `grep` | met |" in first


def test_checksums_find_a_changed_missing_or_unlisted_file(tmp_path):
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "a.whl").write_bytes(b"wheel")
    (tmp_path / "notes.md").write_text("notes")
    R.write_sums(tmp_path)
    assert R.check_sums(tmp_path) == []
    (tmp_path / "dist" / "a.whl").write_bytes(b"wheeL")
    (tmp_path / "extra.txt").write_text("x")
    (tmp_path / "notes.md").unlink()
    problems = R.check_sums(tmp_path)
    assert "dist/a.whl: SHA-256 differs" in problems and "notes.md: missing" in problems
    assert "extra.txt: not in SHA256SUMS" in problems


def test_a_checksum_line_naming_a_file_outside_the_folder_is_refused(tmp_path):
    (tmp_path / "SHA256SUMS").write_text(f"{'0' * 64}  ../outside\n{'0' * 64}  /etc/passwd\n")
    assert all(p.startswith("not a checksum line") for p in R.check_sums(tmp_path))


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="needs ssh-keygen")
def test_a_signature_verifies_and_a_changed_file_does_not(tmp_path):
    key = tmp_path / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", str(key)], check=True)
    signers = tmp_path / "allowed_signers"
    signers.write_text(f"{R.PRINCIPAL} namespaces=\"file\" {(tmp_path / 'key.pub').read_text()}")
    sums = tmp_path / "SHA256SUMS"
    sums.write_text(f"{'0' * 64}  a\n")
    R.sign(sums, key)
    good, _ = R.verify_signature(sums, signers)
    assert good
    sums.write_text(f"{'1' * 64}  a\n")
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
    signers = (ROOT / "release" / "allowed_signers").read_text().split()
    public = (ROOT / "release" / "release-key.pub").read_text().split()
    assert signers[0] == R.PRINCIPAL and 'namespaces="file,git"' in signers
    assert signers[-2:] == public[:2] or signers[2:4] == public[:2]


def test_the_release_tool_parses():
    done = subprocess.run([sys.executable, str(ROOT / "tools" / "release.py"), "--help"], capture_output=True,
                          text=True)
    assert done.returncode == 0 and "prepare" in done.stdout
