"""cdexp/build.py: the exact build, and the outputs it is stamped on (index, analysis --output files, --version)."""

import hashlib
import json
import shutil
import subprocess

import pytest

from cdexp import __version__, build, winpath


@pytest.fixture
def fresh(monkeypatch):
    """build's caches emptied before and after, so each test sees the state it sets."""
    for f in (build._built, build.dirty, build.libraries):
        f.cache_clear()
    yield monkeypatch
    for f in (build._built, build.dirty, build.libraries):
        f.cache_clear()


@pytest.mark.parametrize("state, suffix", [(False, ""), (True, ".dirty"), (None, ".unknown-tree")])
def test_version_names_the_commit_and_the_tree(fresh, state, suffix):
    fresh.setattr(build, "COMMIT", "0123456789abcdef" * 2 + "01234567")
    fresh.setattr(build, "checkout_dirty", lambda root: state)
    assert build.version() == f"{__version__}+g01234567{suffix}"
    assert build.stamp()["dirty"] is state and build.stamp()["commit"].startswith("01234567")


def test_no_commit_known_gives_the_plain_version(fresh, tmp_path):
    fresh.setattr(build, "COMMIT", None)
    fresh.setattr(build, "BUILD_FILE", tmp_path / "missing.json")
    assert build.version() == __version__ and build.commit() is None and build.dirty() is None


def test_an_installed_wheel_reads_its_build_file(fresh, tmp_path):
    record = tmp_path / "_build.json"
    record.write_text(json.dumps({"commit": "ab" * 20, "dirty": False}), encoding="utf-8")
    fresh.setattr(build, "COMMIT", None)
    fresh.setattr(build, "BUILD_FILE", record)
    assert build.version() == f"{__version__}+gabababab"
    record.write_text("not json", encoding="utf-8")
    build._built.cache_clear()
    build.dirty.cache_clear()
    assert build.version() == __version__


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_checkout_dirty_counts_tracked_changes_only(tmp_path):
    def git(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)
    git("init", "-q")
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    git("add", "a.py")
    git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "one")
    assert build.checkout_dirty(tmp_path) is False
    (tmp_path / "scratch.txt").write_text("untracked\n", encoding="utf-8")
    assert build.checkout_dirty(tmp_path) is False       # an untracked file beside the code changes nothing run
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")
    assert build.checkout_dirty(tmp_path) is True
    assert build.checkout_dirty(tmp_path / "nowhere") is None    # git fails: unknown, not clean


def test_libraries_are_the_parsers_not_the_test_tools():
    found = build.libraries()
    assert any(name.startswith("dissect.") for name in found)
    assert "pytest" not in found and "playwright" not in found


def test_version_option_prints_the_exact_build(capsys):
    from cdexp import cli

    with pytest.raises(SystemExit) as stop:
        cli.build_parser().parse_args(["--version"])
    assert stop.value.code == 0
    assert capsys.readouterr().out.strip() == f"Cloud Disk Explorer {build.version()}"


def test_an_output_file_gets_its_provenance(tmp_path):
    from cdexp import cli

    out = tmp_path / "rows.csv"
    out.write_text("a,b\n1,2\n", encoding="utf-8")
    side = cli.write_provenance(out, "journal", "csv")
    record = json.loads(side.read_text(encoding="utf-8"))
    assert side.name == "rows.csv.provenance.json"
    assert record["sha256"] == hashlib.sha256(out.read_bytes()).hexdigest() and record["size"] == out.stat().st_size
    assert record["analysis"] == "journal" and record["format"] == "csv" and record["written_at"].endswith("Z")
    assert record["build"]["version"] == build.version() and record["build"]["libraries"]
    assert cli.write_provenance(tmp_path / "not-there", "journal", "csv") is None   # e.g. a pipe given as --output


def test_emit_writes_the_provenance_beside_its_output(tmp_path):
    from cdexp import cli, ops

    result = ops.Result("example", [("a", "A")], [{"a": 1}], {"csv": lambda rows, summary: iter(["a\n1\n"])})
    out = tmp_path / "x.csv"
    cli._emit(result, "csv", str(out))
    record = json.loads((tmp_path / "x.csv.provenance.json").read_text(encoding="utf-8"))
    # the file's own bytes, the byte-order mark a CSV file starts with (for Excel, 2026-12-14) included
    assert record["analysis"] == "example" and record["sha256"] == hashlib.sha256(b"\xef\xbb\xbfa\n1\n").hexdigest()


def test_an_analysis_output_names_the_disk_and_volume_it_read(tmp_path, monkeypatch, capsys, fat_image):
    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    cli.main(["add", "t", str(fat_image)])
    out = tmp_path / "timeline.txt"
    cli.main(["timeline", "t", "-o", str(out)])
    capsys.readouterr()
    record = json.loads((tmp_path / "timeline.txt.provenance.json").read_text(encoding="utf-8"))
    assert record["read_from"] and record["read_from"][0]["disk"] == "t"
    assert record["read_from"][0]["fs_type"] == "fat" and record["read_from"][0]["volume"]


def test_an_index_names_the_build_that_made_it(tmp_path):
    from cdexp.index import Index

    index = Index(tmp_path / "i.sqlite")
    index._finish({})
    meta = index.meta()
    assert meta["tool_version"] == build.version()
    assert json.loads(meta["tool_libraries"]) == build.libraries()


def test_a_slow_git_is_stopped_within_seconds_and_the_tree_called_unknown(tmp_path, monkeypatch):
    """A cdexp stopped while `git status` ran left git running after it, up to the old 20 s limit (seen on Windows 11
    ARM64, 2026-12-03). A git that hangs is stopped at GIT_SECONDS and the tree is unknown, not waited for."""
    import sys
    import time

    # the stand-in is put in as git is started, not as a script named git: on Windows cmd.exe runs one, and the Python it
    # starts holds the pipe after cmd.exe is stopped (so does the git that Git for Windows' cmd\git.exe starts, which
    # this does not test). All else of the call, its limit included, is as given
    started, run = [], subprocess.run
    monkeypatch.setattr(winpath, "program", lambda name: name)

    def slow(command, **options):
        started.append(command[0])
        return run([sys.executable, "-c", "import time; time.sleep(30)"], **options)
    monkeypatch.setattr(subprocess, "run", slow)
    # a clock: a real timeout on a real child process is what is tested
    began = time.monotonic()
    assert build.checkout_dirty(tmp_path) is None and started == ["git"]
    assert time.monotonic() - began < build.GIT_SECONDS + 3 and build.GIT_SECONDS <= 5
