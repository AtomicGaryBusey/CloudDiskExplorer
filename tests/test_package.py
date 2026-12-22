"""tools/package.py, the packaged builds (docs/strategy/packaged-builds.md): what goes in is pinned, the launcher runs
only the Python beside it, and a package holds no trace of the computer it was built on. The whole build, with the
black-box tests run against its result, is the tool's own check (python tools/package.py macos --out DIR)."""

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def package():
    spec = importlib.util.spec_from_file_location("package_tool", ROOT / "tools" / "package.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _pins(tmp_path, data: bytes, digest: str) -> Path:
    (tmp_path / "source").mkdir()
    (tmp_path / "source" / "python+1.tar.gz").write_bytes(data)
    pins = tmp_path / "pins.json"
    pins.write_text(json.dumps({"source": (tmp_path / "source").as_uri() + "/",
                                "files": {"t": {"file": "python+1.tar.gz", "sha256": digest}}}), encoding="utf-8")
    return pins


def test_the_interpreter_is_the_pinned_one_or_none(package, tmp_path):
    good = b"the pinned interpreter"
    pins = _pins(tmp_path, good, hashlib.sha256(good).hexdigest())
    kept = package.interpreter("t", tmp_path / "d", pins)
    assert kept.read_bytes() == good
    kept.write_bytes(b"changed since")                 # a kept download is checked again each time, and not kept
    with pytest.raises(SystemExit, match="not the pinned"):
        package.interpreter("t", tmp_path / "d", pins)
    assert not kept.exists()
    with pytest.raises(SystemExit, match="pins no Python for plan9"):
        package.interpreter("plan9", tmp_path / "d", pins)


def test_the_repositorys_pins_are_whole(package):
    pinned = json.loads(package.PINS.read_text(encoding="utf-8"))
    assert pinned["source"].startswith("https://github.com/astral-sh/python-build-standalone/releases/download/")
    for target, entry in pinned["files"].items():
        assert re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]), target
        assert entry["file"].startswith(f"cpython-{pinned['python']}+"), target


@pytest.mark.skipif(sys.platform == "win32", reason="the launcher is a Unix shell script")
def test_the_launcher_runs_the_python_beside_it_through_any_link(package, tmp_path):
    """Started by a link to a link, from another folder, with a space in the path: the package's own Python gets -I
    and the arguments as they were given."""
    home = tmp_path / "a folder" / "cdexp"
    (home / "bin").mkdir(parents=True)
    (home / "python" / "bin").mkdir(parents=True)
    fake = home / "python" / "bin" / "python3"
    fake.write_text('#!/bin/sh\nprintf "%s\\n" "$0" "$@"\n', encoding="utf-8")
    launcher = home / "bin" / "cdexp"
    launcher.write_text(package.LAUNCHER.format(name="cdexp", run=package.LAUNCHERS["cdexp"]), encoding="utf-8")
    fake.chmod(0o755)
    launcher.chmod(0o755)
    (tmp_path / "one").symlink_to("a folder/cdexp/bin/cdexp")
    (tmp_path / "two").symlink_to(tmp_path / "one")
    said = subprocess.run([str(tmp_path / "two"), "ls", "a b", "*"], cwd="/", capture_output=True, text=True, check=True)
    assert said.stdout.splitlines() == [str(fake.resolve()), "-I", "-m", "cdexp", "ls", "a b", "*"]


@pytest.mark.skipif(sys.platform == "win32", reason="Unix modes and links")
def test_a_package_with_a_leak_or_an_open_file_is_refused(package, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    (home / "fine.py").write_text("print('/opt/clouddiskexplorer')\n", encoding="utf-8")
    (home / "inner").symlink_to("fine.py")
    assert package.problems(home) == []
    (home / "built.pyc").write_bytes(b"\0" + str(home).encode() + b"\0")
    (home / "out").symlink_to("/etc/hosts")
    (home / "gone").symlink_to("nothing")
    (home / "open").write_text("x", encoding="utf-8")
    os.chmod(home / "open", 0o666)
    found = "\n".join(package.problems(home))
    assert "built.pyc: holds this computer's path" in found and "open: mode 666" in found
    assert "out: a link that leads out" in found and "gone: a link that leads out" in found
    assert "fine.py" not in found and "inner" not in found


def test_the_wheels_own_stamp_says_what_it_is(package, tmp_path):
    import zipfile

    wheel = tmp_path / "w.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        z.writestr("clouddiskexplorer-9.8.7.dist-info/METADATA", "Name: CloudDiskExplorer\nVersion: 9.8.7\n")
        z.writestr("cdexp/_build.json", '{"commit": "abc", "dirty": true}')
    assert package.wheel_commit(wheel) == ("9.8.7", {"commit": "abc", "dirty": True})
    if sys.platform == "darwin":           # changes not committed are not packaged unless asked
        with pytest.raises(SystemExit, match="not from a clean commit"):
            package.macos(tmp_path / "out", wheel, False)


def test_the_guide_for_defenders_names_what_the_package_installs(package):
    guide = (ROOT / "docs" / "detecting-cdexp.md").read_text(encoding="utf-8")
    assert f"`{package.INSTALL}`" in guide and f"`/etc/paths.d/{package.FOLDER}`" in guide and package.IDENTIFIER in guide
