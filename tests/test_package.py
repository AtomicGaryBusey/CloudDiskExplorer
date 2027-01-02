"""tools/package.py, the packaged builds (docs/strategy/packaged-builds.md): what goes in is pinned, the launcher runs
only the Python beside it, and a package holds no trace of the computer it was built on. The whole build, with the
black-box tests run against its result, is the tool's own check (python tools/package.py macos --out DIR)."""

import hashlib
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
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
    assert set(pinned["files"]) == {"macos-arm64", "linux-x86_64", "linux-aarch64", "windows-arm64", "windows-x64"}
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


@pytest.mark.skipif(sys.platform == "win32", reason="the launcher is a Unix shell script")
def test_the_launcher_takes_out_what_makes_openssl_load_code(package, tmp_path):
    """Unless its user asks for it; the certificates' place loads no code, and stays."""
    (tmp_path / "bin").mkdir()
    (tmp_path / "python" / "bin").mkdir(parents=True)
    fake, launcher = tmp_path / "python" / "bin" / "python3", tmp_path / "bin" / "cdexp"
    fake.write_text("#!/bin/sh\nenv\n", encoding="utf-8")
    launcher.write_text(package.LAUNCHER.format(name="cdexp", run=package.LAUNCHERS["cdexp"]), encoding="utf-8")
    fake.chmod(0o755)
    launcher.chmod(0o755)
    given = {"OPENSSL_CONF": "/a", "OPENSSL_CONF_INCLUDE": "/b", "OPENSSL_MODULES": "/c", "OPENSSL_ENGINES": "/d", "SSL_CERT_FILE": "/e"}
    for keep, stays in (({}, {"SSL_CERT_FILE"}), ({"CDEXP_KEEP_OPENSSL_CONF": "0"}, {"SSL_CERT_FILE"}),
                        ({"CDEXP_KEEP_OPENSSL_CONF": "1"}, set(given))):
        done = subprocess.run([str(launcher)], env={"PATH": os.environ["PATH"], **given, **keep}, capture_output=True, text=True, check=True)
        assert {line.split("=")[0] for line in done.stdout.splitlines()} & set(given) == stays, (keep, done.stderr)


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


@pytest.mark.skipif(sys.platform == "win32", reason="Unix modes and links")
def test_a_persons_home_folder_is_refused_and_a_build_machines_is_not(package, tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    (home / "list.json").write_bytes(b"/Users/runner/x /home/runner/x /root/x /Users/someone/x")
    for user, found in (("/Users/someone", ["list.json"]), ("/Users/runner", []), ("/home/runner", []), ("/root", []),
                        ("/Users/some", [])):
        monkeypatch.setattr(package.Path, "home", classmethod(lambda cls, user=user: cls(user)))
        assert [line.split(":")[0] for line in package.problems(home)] == found, user
    (home / "here.so").write_bytes(str(package.ROOT).encode())      # the repository's folder is, on any machine
    assert [line.split(":")[0] for line in package.problems(home)] == ["here.so"]


def test_the_wheels_own_stamp_says_what_it_is(package, tmp_path):
    import zipfile

    wheel = tmp_path / "w.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        z.writestr("clouddiskexplorer-9.8.7.dist-info/METADATA", "Name: CloudDiskExplorer\nVersion: 9.8.7\n")
        z.writestr("cdexp/_build.json", '{"commit": "abc", "dirty": true}')
    assert package.wheel_commit(wheel) == ("9.8.7", {"commit": "abc", "dirty": True})
    with pytest.raises(SystemExit, match="not from a clean commit"):       # not packaged unless asked
        package.prepared(tmp_path / "work", tmp_path / "home", "t", wheel, False)


def test_an_archive_names_no_one_and_is_the_same_each_time(package, tmp_path):
    import tarfile

    home = tmp_path / "home"
    (home / "bin").mkdir(parents=True)
    (home / "bin" / "cdexp").write_text("#!/bin/sh\n", encoding="utf-8")
    (home / "bin" / "cdexp").chmod(0o700)
    (home / "LICENSE").write_text("AGPL", encoding="utf-8")
    package.archive(home, "cdexp-1", tmp_path / "a.tar.gz")
    os.utime(home / "LICENSE", (1, 1))
    package.archive(home, "cdexp-1", tmp_path / "b.tar.gz")
    assert (tmp_path / "a.tar.gz").read_bytes() == (tmp_path / "b.tar.gz").read_bytes()
    with tarfile.open(tmp_path / "a.tar.gz") as tar:
        members = {m.name: m for m in tar}
    assert list(members) == ["cdexp-1", "cdexp-1/LICENSE", "cdexp-1/bin", "cdexp-1/bin/cdexp"]
    assert {(m.uid, m.gid, m.uname, m.mtime) for m in members.values()} == {(0, 0, "root", 0)}
    if sys.platform != "win32":
        assert members["cdexp-1/bin/cdexp"].mode == 0o755 and members["cdexp-1/LICENSE"].mode == 0o644


def test_the_guide_for_defenders_names_what_the_package_installs(package):
    guide = (ROOT / "docs" / "detecting-cdexp.md").read_text(encoding="utf-8")
    assert f"`{package.INSTALL}`" in guide and f"`/etc/paths.d/{package.FOLDER}`" in guide and package.IDENTIFIER in guide


def test_the_libraries_are_the_builds_for_the_oldest_system_named(package):
    """Left to itself uv takes the builds for the machine it runs on: an archive made on Debian 12 failed on Ubuntu
    20.04 (2026-12-21)."""
    assert package.built_for("linux-aarch64") == ["--python-platform", "aarch64-manylinux_2_28"]
    assert package.built_for("linux-x86_64") == ["--python-platform", "x86_64-manylinux_2_28"]
    assert package.built_for("macos-arm64") == ["--python-platform", "aarch64-apple-darwin"]


@pytest.mark.skipif(sys.platform != "darwin", reason="reads Mach-O files with macOS's otool")
def test_a_library_that_needs_a_later_macos_is_named(package, tmp_path):
    import platform
    import shutil

    shutil.copyfile("/bin/ls", tmp_path / "tool")
    (tmp_path / "text").write_text("minos 99.0\n", encoding="utf-8")
    arch = "arm64e" if platform.machine() == "arm64" else "x86_64"
    assert [line.split(":")[0] for line in package.needs_newer(tmp_path, arch, "10.0")] == ["tool"]
    assert package.needs_newer(tmp_path, arch, "99.0") == []


@pytest.mark.skipif(sys.platform == "win32", reason="Unix modes and links")
def test_the_baseline_reaches_the_installer(package, tmp_path, monkeypatch):
    """The whole assembly, its interpreter a stand-in and the programs it runs recorded: the locked libraries are
    installed by hash, as wheels only, for the target's oldest system, and what cdexp never uses is taken out."""
    import io
    import tarfile

    made = tmp_path / "python.tar.gz"
    with tarfile.open(made, "w:gz") as tar:
        for name in ("python/bin/python3", "python/bin/pip3", "python/lib/python3.13/os.py",
                     "python/lib/python3.13/tkinter/__init__.py", "python/lib/python3.13/EXTERNALLY-MANAGED"):
            info = tarfile.TarInfo(name)
            info.size, info.mode = 1, 0o755
            tar.addfile(info, io.BytesIO(b"\n"))
    monkeypatch.setattr(package, "interpreter", lambda target: made)
    calls = []
    monkeypatch.setattr(package, "run", lambda *a, **k: calls.append(([str(x) for x in a], k)) or "")
    home = tmp_path / "home"
    package.assemble(home, "linux-aarch64", tmp_path / "cdexp.whl")
    locked = next(a for a, _ in calls if "-r" in a)
    assert locked[locked.index("--python-platform") + 1] == "aarch64-manylinux_2_28"
    assert "--require-hashes" in locked and locked[locked.index("--only-binary") + 1] == ":all:"
    wheel = next(a for a, _ in calls if a[-1].endswith("cdexp.whl"))
    assert "--offline" in wheel and "--no-deps" in wheel
    left = {p.relative_to(home).as_posix() for p in home.rglob("*") if p.is_file()}
    assert left == {"LICENSE", "licenses/yara-x-1.24.0-LICENSE", "bin/cdexp", "bin/CloudDiskExplorer", "python/bin/python3",
                    "python/lib/python3.13/os.py"}


def test_the_listed_licences_are_whole_and_of_the_locked_version(package, tmp_path):
    """Every text the list names is here, unchanged, from the tag of its version; and the locked yara-x is the one listed."""
    listed = json.loads(package.LICENCES.read_text(encoding="utf-8"))
    parts = {name: entry for name, entry in listed.items() if name != "about"}
    assert set(parts) == {"uv", "yara-x"} and package.locked("yara-x") == parts["yara-x"]["version"]
    for name, entry in parts.items():
        assert entry["files"] and all(f"/{entry['version']}/" in f["source"].replace("/v", "/") for f in entry["files"].values()), name
    package.licence_texts(tmp_path, {name: entry["version"] for name, entry in parts.items()})
    put = {p.name: p.read_bytes() for p in (tmp_path / "licenses").iterdir()}
    assert put.keys() == {file for entry in parts.values() for file in entry["files"]}
    assert {p.name for p in (package.LICENCES.parent / "licences").iterdir()} == put.keys()
    assert b"The YARA-X Authors" in put["yara-x-1.24.0-LICENSE"] and b"Apache License" in put["uv-0.13.13-LICENSE-APACHE"]


def test_a_licence_of_another_version_or_a_changed_text_stops_the_build(package, tmp_path):
    folder = tmp_path / "release"
    (folder / "licences").mkdir(parents=True)
    good = b"Copyright\nAll rights\n"
    pins = folder / "licences.json"
    pins.write_text(json.dumps({"part": {"version": "1.2", "files": {"part-LICENSE": {
        "source": "", "sha256": hashlib.sha256(good).hexdigest()}}}}), encoding="utf-8")
    text = folder / "licences" / "part-LICENSE"

    def put(name, version="1.2"):
        (tmp_path / name).mkdir()
        package.licence_texts(tmp_path / name, {"part": version}, pins)
        return (tmp_path / name / "licenses" / "part-LICENSE").read_bytes()

    text.write_bytes(good.replace(b"\n", b"\r\n"))     # as Git can leave it on Windows: the package gets the source's own
    assert put("a") == good
    for version in ("1.2.1", "1.20", "none"):
        with pytest.raises(SystemExit, match=rf"part 1\.2, and the package would hold part {re.escape(version)}:"):
            put(f"v{version}", version)
    text.write_bytes(good + b"more")
    with pytest.raises(SystemExit, match="part-LICENSE: its SHA-256 is .*, not the pinned"):
        put("b")
    lock = tmp_path / "requirements.lock"
    lock.write_text("part-x==9 \\\n    --hash=sha256:0\npart==1.2.1 ; python_version > '3' \\\n", encoding="utf-8")
    assert package.locked("part", lock) == "1.2.1" and package.locked("part-x", lock) == "9" and package.locked("par", lock) == "none"


def test_line_ends_are_those_of_the_commit(package, tmp_path):
    """Git for Windows turns LF into CRLF unless told not to: .gitattributes tells it, and the build looks."""
    def git(*args, crlf="false"):
        subprocess.run(["git", "-c", f"core.autocrlf={crlf}", "-c", "user.name=a", "-c", "user.email=a@example.org", *map(str, args)],
                       check=True, capture_output=True)

    stored = {"a.py": b"one\ntwo\n", "b.txt": b"kept\r\nas it is\r\n", "c.bin": b"\0\r\n\n", "tests/fixtures/d.txt": b"a\r\nb\n"}
    for name, attributes in (("with", True), ("without", False)):
        source, clone = tmp_path / name, tmp_path / f"{name}-clone"
        (source / "tests" / "fixtures").mkdir(parents=True)
        for path, data in stored.items():
            (source / path).write_bytes(data)
        git("init", "-q", source)
        git("-C", source, "add", "-A")
        if attributes:
            shutil.copy(package.ROOT / ".gitattributes", source)
            git("-C", source, "add", "-A")
        git("-C", source, "commit", "-qm", "x", "--no-gpg-sign")
        git("clone", "-q", source, clone, crlf="true")
        found = {path: (clone / path).read_bytes() for path in stored}
        if attributes:
            assert found == stored
            package.as_stored(clone)
        else:
            assert found == stored | {"a.py": b"one\r\ntwo\r\n"}         # what a build there would have held
            with pytest.raises(SystemExit, match=r"1 file\(s\) have other line ends here than in the commit, as a\.py"):
                package.as_stored(clone)
    # a file that comes in later: a fixture stays as it is, a source file gets LF in the commit
    (tmp_path / "with" / "tests" / "fixtures" / "e.txt").write_bytes(b"x\r\n")
    (tmp_path / "with" / "e.py").write_bytes(b"x\r\n")
    git("-C", tmp_path / "with", "add", "-A")
    kept = {p: subprocess.run(["git", "-C", tmp_path / "with", "show", f":{p}"], check=True, capture_output=True).stdout
            for p in ("tests/fixtures/e.txt", "e.py")}
    assert kept == {"tests/fixtures/e.txt": b"x\r\n", "e.py": b"x\n"}


def test_the_version_of_uv_is_its_own_word(package, monkeypatch):
    monkeypatch.setattr(package, "run", lambda *a, **k: "uv 0.13.13 (f213d1e48 2026-12-04 aarch64-pc-windows-msvc)\n")
    assert package.uv_version() == "0.13.13"
    monkeypatch.setattr(package, "run", lambda *a, **k: "something else")
    with pytest.raises(SystemExit, match="says no version"):
        package.uv_version()


def test_the_package_does_not_say_where_or_when_it_was_built(package, tmp_path, monkeypatch):
    """The assembly, with what uv 0.13.13 leaves: beside a package it installs from a file, the file's path
    (direct_url.json) and time (uv_cache.json); in RECORD the hash of each command, whose first line is a path too."""
    import io
    import tarfile

    made = tmp_path / "python.tar.gz"
    with tarfile.open(made, "w:gz") as tar:
        info = tarfile.TarInfo("python/bin/python3")
        info.size, info.mode = 1, 0o755
        tar.addfile(info, io.BytesIO(b"\n"))
    monkeypatch.setattr(package, "interpreter", lambda target: made)
    work = tmp_path / "cdexp-package-x1"
    work.mkdir()
    home = work / "home"
    site = home / "python" / "lib" / "python3.13" / "site-packages"
    note = site / "clouddiskexplorer-1.dist-info"
    wheel = work / "wheel" / "cdexp.whl"

    def run(*args, **kwargs):
        if str(args[-1]) == str(wheel):
            note.mkdir(parents=True)
            (site / "cdexp.py").write_text("", encoding="utf-8")
            (home / "python" / "bin" / "cdexp").write_text(f"#!{home}/python/bin/python3\n", encoding="utf-8")
            (note / "direct_url.json").write_text(json.dumps({"url": wheel.as_uri(), "archive_info": {}}), encoding="utf-8")
            (note / "uv_cache.json").write_text('{"timestamp":{"secs_since_epoch":1}}', encoding="utf-8")
            (note / "RECORD").write_text("../../../bin/cdexp,sha256=changes,9\ncdexp.py,sha256=a,0\n"
                                         "clouddiskexplorer-1.dist-info/RECORD,,\nclouddiskexplorer-1.dist-info/direct_url.json,sha256=b,9\n"
                                         "clouddiskexplorer-1.dist-info/uv_cache.json,sha256=c,9\n", encoding="utf-8")
        return ""

    monkeypatch.setattr(package, "run", run)
    if sys.platform == "win32":         # where every file is open to others, by its mode
        monkeypatch.setattr(package.stat, "S_IWOTH", 0)
    package.assemble(home, "linux-aarch64", wheel)
    assert [p.name for p in note.iterdir()] == ["RECORD"]
    assert (note / "RECORD").read_bytes() == b"cdexp.py,sha256=a,0\nclouddiskexplorer-1.dist-info/RECORD,,\n"
    files = [p for p in home.rglob("*") if p.is_file()]
    assert len(files) == 7 and not [p for p in files if b"cdexp-package-x1" in p.read_bytes()]
    assert package.problems(home) == []
    # and were one left, the build stops: by its name, or by the build folder's in any file
    (note / "uv_cache.json").write_text("{}", encoding="utf-8")
    (site / "cdexp.py").write_text("# file:///tmp/cdexp-package-x1/wheel/cdexp.whl", encoding="utf-8")
    assert [Path(line.split(":")[0]).name for line in package.problems(home)] == ["cdexp.py", "uv_cache.json"]


def test_nothing_uv_writes_beside_a_library_names_the_build(package, tmp_path):
    """uv itself, so that a later version's new notes are seen."""
    import shutil
    import zipfile

    if not shutil.which("uv"):
        pytest.skip("needs uv")
    wheel = tmp_path / "said-1-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        z.writestr("said.py", "")
        z.writestr("said-1.dist-info/METADATA", "Metadata-Version: 2.1\nName: said\nVersion: 1\n")
        z.writestr("said-1.dist-info/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        z.writestr("said-1.dist-info/entry_points.txt", "[console_scripts]\nsaid = said:main\n")
        z.writestr("said-1.dist-info/RECORD", "")
    site = tmp_path / "site"
    subprocess.run(["uv", "pip", "install", "--quiet", "--offline", "--no-config", "--python", sys.executable, "--target", str(site),
                    "--no-deps", "--link-mode", "copy", str(wheel)], check=True)
    assert (site / "said-1.dist-info" / "direct_url.json").exists()
    shutil.rmtree(site / "bin")             # as prune() does
    package.forget_the_build(site)
    left = {p.relative_to(site).as_posix(): p.read_bytes() for p in site.rglob("*") if p.is_file()}
    assert set(left) - {".lock"} == {"said.py", *(f"said-1.dist-info/{n}" for n in (
        "METADATA", "WHEEL", "RECORD", "entry_points.txt", "INSTALLER", "REQUESTED"))}
    assert not [name for name, data in left.items() if tmp_path.name.encode() in data]
    assert b"bin/" not in left["said-1.dist-info/RECORD"]


def test_the_install_check_uses_the_packages_own_names_and_the_documented_removal(package):
    script = (ROOT / "tools" / "package_install_check.sh").read_text(encoding="utf-8")
    assert f"id={package.IDENTIFIER}\n" in script and f"home={package.INSTALL.as_posix()}\n" in script
    plan = " ".join((ROOT / "docs" / "strategy" / "packaged-builds.md").read_text(encoding="utf-8").split())
    assert f"sudo rm -r {package.INSTALL.as_posix()} /etc/paths.d/{package.FOLDER}" in plan
    assert f"sudo pkgutil --forget {package.IDENTIFIER}" in plan
    assert f'sudo rm -r "$home" /etc/paths.d/{package.FOLDER}\n' in script and 'sudo pkgutil --forget "$id"\n' in script


def test_the_packages_workflow_signs_and_uploads_nothing():
    text = (ROOT / ".github" / "workflows" / "packages.yml").read_text(encoding="utf-8")
    assert "permissions:\n  contents: read\n" in text and "write" not in text and "secrets." not in text
    assert "upload" not in text.split("jobs:", 1)[1] and "gh release" not in text
    used = re.findall(r"uses: (\S+)", text)
    assert used and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u) for u in used), used


@pytest.mark.skipif(sys.platform != "darwin", reason="the macOS package is made with a Mac's own tools")
def test_the_installer_does_not_name_who_built_it(package, tmp_path):
    """Its table of contents had the building account's name and group on two of its files, as pkgbuild writes them."""
    import getpass

    (tmp_path / "root" / "usr").mkdir(parents=True)
    (tmp_path / "root" / "usr" / "some.txt").write_text("some text\n" * 500, encoding="utf-8")
    package.run("pkgbuild", "--root", tmp_path / "root", "--identifier", "org.example.some", "--version", "1.0", tmp_path / "some.pkg")
    package.run("productbuild", "--synthesize", "--package", tmp_path / "some.pkg", tmp_path / "distribution.xml")
    built, made = tmp_path / "built.pkg", tmp_path / "made.pkg"
    package.run("productbuild", "--distribution", tmp_path / "distribution.xml", "--package-path", tmp_path, built)
    with pytest.raises(SystemExit, match="built.pkg: its table of contents gives the building Mac's .*user"):
        package.refuse_named(built)
    package.nameless(built, tmp_path / "contents", made)
    said = package.run("xar", "-tvf", made)
    assert getpass.getuser() not in said and "1970-01-01" in said and str(time.gmtime().tm_year) not in said
    # Apple's own tools take it, and every file in it is the same
    for name, pkg in (("a", built), ("b", made)):
        package.run("pkgutil", "--expand", pkg, tmp_path / name)
    files = [{p.relative_to(tmp_path / n).as_posix(): p.read_bytes() for p in (tmp_path / n).rglob("*") if p.is_file()} for n in "ab"]
    assert files[0] == files[1] and {"Distribution", "some.pkg/Payload", "some.pkg/Bom"} <= set(files[1])
    assert "./usr/some.txt" in package.run("pkgutil", "--payload-files", made)


@pytest.mark.parametrize("signed", [False, True])
def test_the_package_is_made_nameless_before_it_is_signed(package, monkeypatch, tmp_path, signed):
    """The whole macOS step with Apple's tools recorded: a signature is on the package as it is given out, and what
    productsign made of it is looked at too."""
    ran = []

    def run(*args, **kwargs):
        ran.append(Path(str(args[0])).name)
        if args[0] == "productbuild" and "--synthesize" in args:
            Path(args[-1]).write_text('<installer-gui-script hostArchitectures="x"></installer-gui-script>', encoding="utf-8")
        return ""
    monkeypatch.setattr(package, "run", run)
    monkeypatch.setattr(package.sys, "platform", "darwin")
    monkeypatch.setattr(package, "prepared", lambda work, home, *a: home.mkdir(parents=True) or "1.2.3")
    monkeypatch.setattr(package, "needs_newer", lambda *a: [])
    monkeypatch.setattr(package, "check", lambda *a: None)
    monkeypatch.setattr(package, "said", lambda path, home, how: path)
    monkeypatch.setattr(package, "nameless", lambda built, contents, to: (ran.append("nameless"), to.write_bytes(b"p")))
    monkeypatch.setattr(package, "refuse_named", lambda path: (ran.append("refuse_named"), path.write_bytes(b"signed")))
    signing = None
    if signed:
        signing = package.Signing.__new__(package.Signing)
        signing.installer = "B" * 40
        for name in ("confirm", "programs"):
            monkeypatch.setattr(signing, name, lambda *a: None, raising=False)
        monkeypatch.setattr(signing, "release_wheel", lambda folder: folder, raising=False)
        monkeypatch.setattr(signing, "notarize", lambda path: ran.append("notarize"), raising=False)
    made = package.macos(tmp_path / "out", None, False, signing, tmp_path if signed else None)
    assert ran == ["pkgbuild", "productbuild", "productbuild", "nameless",
                   *(["productsign", "refuse_named", "notarize"] if signed else [])]
    assert made.read_bytes() == (b"signed" if signed else b"p") and ("unsigned" in made.name) is not signed


APP, INSTALLER = "A" * 40, "B" * 40
IDENTITIES = (f'  1) {APP} "Developer ID Application: SOMEONE (TEAM123456)"\n'
              f'  2) {INSTALLER} "Developer ID Installer: SOMEONE (TEAM123456)"\n'
              f'  3) {"C" * 40} "Apple Development: someone (OTHER12345)"\n'
              f'  4) {"D" * 40} "Developer ID Installer: ANOTHER (OTHER12345)"\n')


@pytest.fixture
def commands(package, monkeypatch):
    """What the signing step would run: none of Apple's tools is run by a test."""
    ran = []
    answers = {"security": IDENTITIES, "submit": '{"id": "1-2", "status": "Accepted"}', "log": "the reason"}

    def run(*args, **kwargs):
        ran.append([str(a) for a in args])
        return next((v for k, v in answers.items() if k in ran[-1][:3]), "")

    monkeypatch.setattr(package, "run", run)
    return ran, answers


def test_signing_takes_a_developer_id_of_each_kind_from_one_team(package, commands):
    assert package.Signing(APP.lower(), INSTALLER, "p").names[0] == "Developer ID Application: SOMEONE (TEAM123456)"
    for app, installer, why in ((INSTALLER, APP, "not a valid Developer ID Application"), (APP, "C" * 40, "Apple Development"),
                                (APP, "E" * 40, "not listed"), (APP, "D" * 40, "different teams")):
        with pytest.raises(SystemExit, match=why):
            package.Signing(app, installer, "p")


def test_nothing_is_signed_without_the_owners_typed_word(package, commands, monkeypatch):
    ran, _ = commands
    signing = package.Signing(APP, INSTALLER, "p")
    signing.source = "commit c"
    ran.clear()
    monkeypatch.setattr("builtins.input", lambda *a: "1.2.3")
    with pytest.raises(SystemExit, match="there is none here"):        # as a test has none, nor an agent's shell
        signing.confirm("1.2.3")
    tty = type("Terminal", (), {"isatty": lambda self: True, "write": lambda self, s: len(s), "flush": lambda self: None})()
    monkeypatch.setattr(package.sys, "stdin", tty)
    monkeypatch.setattr(package.sys, "stdout", tty)
    monkeypatch.setattr("builtins.input", lambda *a: "yes")
    with pytest.raises(SystemExit, match="not signed"):
        signing.confirm("1.2.3")
    assert ran == []
    monkeypatch.setattr("builtins.input", lambda *a: "1.2.3")
    signing.confirm("1.2.3")
    assert ran == [["xcrun", "notarytool", "history", "--keychain-profile", "p"]]


def test_every_program_is_signed_with_the_hardened_runtime_the_python_last(package, commands, tmp_path):
    ran, _ = commands
    signing = package.Signing(APP, INSTALLER, "p")
    ran.clear()
    (tmp_path / "python" / "bin").mkdir(parents=True)
    (tmp_path / "python" / "lib").mkdir()
    wanted = [tmp_path / "python" / "lib" / f"{k:03}.so" for k in range(60)] + [tmp_path / "python" / "bin" / "python3"]
    for path in wanted:
        path.write_bytes(b"\xcf\xfa\xed\xfe")
        path.chmod(0o755)
    (tmp_path / "python" / "lib" / "text.py").write_text("x", encoding="utf-8")
    signing.programs(tmp_path)
    signed = [c for c in ran if "--sign" in c]
    assert [p for c in signed for p in c[c.index(APP) + 1:]] == [str(p) for p in wanted]
    assert all(c[:6] == ["codesign", "--force", "--options", "runtime", "--timestamp", "--sign"] for c in signed)
    assert not any("--entitlements" in c for c in signed) and sum("--verify" in c for c in ran) == len(signed) == 2


def test_a_package_apple_refuses_stops_with_its_reason(package, commands, tmp_path):
    ran, answers = commands
    signing = package.Signing(APP, INSTALLER, "p")
    signing.notarize(tmp_path / "x.pkg")
    assert [c[1] for c in ran if c[1:2] == ["stapler"]] == ["stapler", "stapler"] and ran[-1][0] == "spctl"
    ran.clear()
    answers["submit"] = 'Processing\n{"id": "1-2", "status": "Invalid"}\n'
    with pytest.raises(SystemExit, match="answered Invalid:\nthe reason"):
        signing.notarize(tmp_path / "x.pkg")
    assert not any("staple" in c for c in ran)
    answers["submit"] = "no answer"
    with pytest.raises(SystemExit, match="gave no answer"):
        signing.notarize(tmp_path / "x.pkg")


def test_only_a_verified_releases_wheel_in_its_own_checkout_is_signed(package, commands, monkeypatch, tmp_path):
    import zipfile

    from cdexp import release

    ran, answers = commands
    commit, state = "c" * 40, {"problems": []}
    monkeypatch.setattr(release, "verify_folder", lambda *a: release.Checked(state["problems"], version="1", commit=commit))
    (tmp_path / "dist").mkdir()

    def wheel(name="clouddiskexplorer-1-py3-none-any.whl", **stamp):
        with zipfile.ZipFile(tmp_path / "dist" / name, "w") as z:
            z.writestr("clouddiskexplorer-1.dist-info/METADATA", "Version: 1\n")
            z.writestr("cdexp/_build.json", json.dumps({"commit": commit, "dirty": False, **stamp}))

    head = {"rev-parse": commit + "\n", "status": ""}
    apple = package.run
    monkeypatch.setattr(package, "run", lambda *a, **k: head[a[3]] if a[0] == "git" else apple(*a, **k))
    signing = package.Signing(APP, INSTALLER, "p")
    wheel()
    good = signing.release_wheel(tmp_path)
    assert good.parent == tmp_path / "dist" and commit in signing.source and package.sha256(good) in signing.source
    for change, why in ((lambda: state.update(problems=["SHA256SUMS.sig: bad"]), "does not verify(.|\n)*sig: bad"),
                        (lambda: head.update({"rev-parse": "d" * 40}), "check out the release's commit"),
                        (lambda: head.update({"status": " M requirements.lock"}), "with nothing changed"),
                        (lambda: wheel(dirty=True), "clean build"), (lambda: wheel(dirty=None), "clean build"),
                        (lambda: wheel(commit="d" * 40), "clean build"), (lambda: wheel("other.whl"), "clean build")):
        change()
        with pytest.raises(SystemExit, match=why):
            signing.release_wheel(tmp_path)
        state["problems"] = []
        head.update({"rev-parse": commit, "status": ""})
        wheel()
    if sys.platform == "darwin":
        for wrong in ({"wheel": good, "allow_dirty": False, "released": tmp_path}, {"wheel": None, "allow_dirty": True, "released": tmp_path},
                      {"wheel": None, "allow_dirty": False}):
            with pytest.raises(SystemExit, match="only a signed release"):
                package.macos(tmp_path, signing=signing, **wrong)


def test_the_icon_files_are_of_the_products_drawings(package):
    """tools/icon/make.py makes them. Here, that they are whole and the two drawings of one icon; not that they were made again after
    a change of a drawing, as another version of rsvg-convert gives other bytes."""
    spec = importlib.util.spec_from_file_location("icon_make", package.ICON / "make.py")
    make = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(make)
    data = (package.ICON / "product.ico").read_bytes()
    assert struct.unpack_from("<3H", data) == (0, 1, len(make.SIZES))
    pictures = {}
    for n in range(len(make.SIZES)):
        width, height, _, _, _, _, size, at = struct.unpack_from("<4B2H2I", data, 6 + 16 * n)
        assert width == height and struct.unpack_from(">2I", data, at + 16) == (width or 256,) * 2
        pictures[width or 256] = data[at:at + size]
    assert tuple(pictures) == make.SIZES and make.ico(pictures) == data
    window = (package.ICON / "installer.png").read_bytes()
    held = [name for name, _ in make.chunks(window)]
    assert held[:3] == [b"IHDR", b"pHYs", b"IDAT"] and set(held[3:-1]) <= {b"IDAT"} and held[-1] == b"IEND"
    colors = set(re.findall("#[0-9A-F]{6}", (package.ICON / "icon.svg").read_text(encoding="utf-8")))
    assert colors == set(re.findall("#[0-9A-F]{6}", make.SMALL.read_text(encoding="utf-8"))) and len(colors) == 2
