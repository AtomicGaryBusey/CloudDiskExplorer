"""Build cdexp's packaged builds: one download that holds its own Python and its own locked libraries, so a user needs
no Python, venv or pip (docs/strategy/packaged-builds.md). macOS first.

    python tools/package.py macos --out DIR [--wheel FILE] [--allow-dirty]

makes, for this Mac's processor, DIR/CloudDiskExplorer-VERSION-macos-ARCH-unsigned.pkg, and checks the copy inside it
with `cdexp doctor` and the black-box tests before it is wrapped. It signs nothing and installs nothing: signing and
notarization are separate steps that only the owner starts.

What goes in is pinned: the interpreter by its SHA-256 (release/interpreters.json), every library by requirements.lock's
hashes, as wheels only. The cdexp wheel is --wheel's, a release's, or else built here from the commit checked out.

The package installs /opt/clouddiskexplorer, and one line in /etc/paths.d, which puts its bin folder on the PATH of new
terminal windows. Nothing goes in /usr/local, whose folders Homebrew owns on Intel Macs. It runs no install script.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PINS = ROOT / "release" / "interpreters.json"
DOWNLOADS = Path.home() / ".local" / "share" / "cdexp-packaging" / "downloads"
IDENTIFIER = "com.clouddiskexplorer.cdexp"          # the package's receipt: an upgrade replaces the files it lists
FOLDER = "clouddiskexplorer"
INSTALL = Path("/opt") / FOLDER
MINIMUM_MACOS = "13.0"
# What the interpreter brings and cdexp never uses: installers (a package's libraries are the locked ones and nothing
# adds to them), the Tk window toolkit, the editor, C headers and manual pages
UNUSED = ("include", "share", "lib/pkgconfig", "lib/tcl9", "lib/tcl9.0", "lib/tk9.0", "lib/itcl*", "lib/thread*",
          "lib/libtcl*", "lib/libtk*", "lib/*.tbd.in", "lib/python3.*/ensurepip", "lib/python3.*/idlelib", "lib/python3.*/tkinter",
          "lib/python3.*/turtledemo", "lib/python3.*/turtle.py", "lib/python3.*/lib-dynload/_tkinter*",
          "lib/python3.*/config-*", "lib/python3.*/site-packages/pip", "lib/python3.*/site-packages/pip-*",
          "lib/python3.*/EXTERNALLY-MANAGED")
# The launcher finds the package through the link it is started by, so a copy works from any folder. -I: the user's
# PYTHONPATH, PYTHONHOME and own site-packages, and the current folder, add nothing to what cdexp loads
LAUNCHER = """#!/bin/sh
# {name}: Cloud Disk Explorer's packaged build, run by the Python inside it
self=$0
while [ -L "$self" ]; do
    link=$(readlink "$self")
    case $link in
        /*) self=$link ;;
        *) self=$(dirname "$self")/$link ;;
    esac
done
home=$(cd "$(dirname "$self")/.." && pwd -P) || exit 1
exec "$home/python/bin/python3" -I {run} "$@"
"""
LAUNCHERS = {"cdexp": "-m cdexp", "CloudDiskExplorer": "-c 'from cdexp.cli import launcher; launcher()'"}


def run(*args, **kwargs) -> str:
    done = subprocess.run([str(a) for a in args], text=True, encoding="utf-8", errors="replace",
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kwargs)
    if done.returncode:
        raise SystemExit(f"{Path(str(args[0])).name} {' '.join(map(str, args[1:4]))} ... failed "
                         f"(exit {done.returncode}):\n{done.stdout[-4000:]}")
    return done.stdout


def sha256(path: Path) -> str:
    with open(path, "rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def interpreter(target: str, downloads: Path = DOWNLOADS, pins: Path = PINS) -> Path:
    """The pinned interpreter's archive, downloaded once. Never used, nor kept, with another SHA-256."""
    pinned = json.loads(pins.read_text(encoding="utf-8"))
    entry = pinned["files"].get(target)
    if entry is None:
        raise SystemExit(f"release/interpreters.json pins no Python for {target}")
    downloads.mkdir(parents=True, exist_ok=True)
    kept = downloads / entry["file"]
    if not kept.exists():
        url = pinned["source"] + urllib.parse.quote(entry["file"], safe="")
        with tempfile.NamedTemporaryFile(dir=downloads, delete=False) as part, urllib.request.urlopen(url, timeout=60) as got:
            shutil.copyfileobj(got, part)
        os.replace(part.name, kept)
    found = sha256(kept)
    if found != entry["sha256"]:
        kept.unlink()
        raise SystemExit(f"{entry['file']}: its SHA-256 is {found}, not the pinned {entry['sha256']}: removed")
    return kept


def wheel_commit(wheel: Path) -> tuple[str, dict]:
    """(version, build stamp) of a cdexp wheel, from the wheel itself."""
    with zipfile.ZipFile(wheel) as z:
        names = z.namelist()
        meta = next(n for n in names if re.fullmatch(r"clouddiskexplorer-[^/]+\.dist-info/METADATA", n))
        version = re.search(r"^Version: (.+)$", z.read(meta).decode(), re.M)[1].strip()
        stamp = json.loads(z.read("cdexp/_build.json")) if "cdexp/_build.json" in names else {}
    return version, stamp


def build_wheel(into: Path) -> Path:
    lock = ROOT / "requirements-build.lock"             # in a release commit; a test build has none
    pinned = ["--build-constraints", lock, "--require-hashes"] if lock.exists() else []
    run("uv", "build", "--quiet", "--wheel", "--out-dir", into, *pinned, cwd=ROOT)
    return next(into.glob("*.whl"))


def prune(python: Path) -> None:
    for pattern in UNUSED:
        for path in python.glob(pattern):
            shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()
    keep = re.compile(r"python3(\.\d+)?$")
    for tool in (python / "bin").iterdir():             # pip, idle, pydoc, and the libraries' own commands
        if not keep.fullmatch(tool.name):
            tool.unlink()


def assemble(home: Path, target: str, wheel: Path) -> None:
    """home/python (interpreter, locked libraries, cdexp), home/bin (launchers), home/LICENSE."""
    home.mkdir(parents=True)
    with tarfile.open(interpreter(target)) as tar:
        tar.extractall(home, filter="data")
    python = home / "python"
    exe = python / "bin" / "python3"
    for marker in python.glob("lib/python3.*/EXTERNALLY-MANAGED"):
        marker.unlink()
    lock = ROOT / "requirements.lock"
    run("uv", "pip", "install", "--quiet", "--python", exe, "--no-deps", "--only-binary", ":all:", "--require-hashes",
        "--link-mode", "copy", "-r", lock)
    run("uv", "pip", "install", "--quiet", "--python", exe, "--no-deps", "--offline", "--link-mode", "copy", wheel)
    prune(python)
    (home / "bin").mkdir()
    for name, how in LAUNCHERS.items():
        script = home / "bin" / name
        script.write_text(LAUNCHER.format(name=name, run=how), encoding="utf-8")
        script.chmod(0o755)
    shutil.copy2(ROOT / "LICENSE", home / "LICENSE")
    # compiled now, since a user cannot write there; with the sources' hashes, not their times, and the installed path
    for old in python.rglob("__pycache__"):
        shutil.rmtree(old)
    run(exe, "-I", "-B", "-m", "compileall", "-f", "-q", "-j", "0", "--invalidation-mode", "unchecked-hash", "-s", home, "-p", INSTALL,
        python / "lib", "-x", r"/(test|tests|lib2to3)/")


def problems(home: Path) -> list[str]:
    """What a package must not hold: a link out of it, a file others can write, this Mac's own paths."""
    out, here = [], str(ROOT).encode()
    for path in sorted(home.rglob("*")):
        rel, st = path.relative_to(home), path.lstat()
        if path.is_symlink():
            if not path.resolve().is_relative_to(home.resolve()) or not path.exists():
                out.append(f"{rel}: a link that leads out of the package, or to nothing")
        elif st.st_mode & (stat.S_IWOTH | stat.S_ISUID | stat.S_ISGID):
            out.append(f"{rel}: mode {st.st_mode & 0o7777:o}")
        elif path.is_file():
            data = path.read_bytes()
            for text in (here, str(home).encode(), str(Path.home()).encode() + b"/"):
                if text in data:
                    out.append(f"{rel}: holds this computer's path {text.decode()}")
                    break
    return out


def check(home: Path, version: str, stamp: dict, work: Path) -> None:
    """The copy in the package, run as a user runs it: from its launcher, through a link, from another folder."""
    link = work / "bin" / "cdexp"
    link.parent.mkdir()
    link.symlink_to(home / "bin" / "cdexp")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CDEXP_", "PYTHON"))}
    env |= {"CDEXP_CONFIG": str(work / "config"), "CDEXP_CACHE": str(work / "cache"), "PYTHONPATH": str(ROOT)}
    said = run(link, "--version", env=env, cwd=ROOT).strip()       # ROOT and PYTHONPATH hold another cdexp: not used
    wanted = f"{version}+g{stamp['commit'][:8]}" if stamp else version
    if wanted not in said:
        raise SystemExit(f"the packaged cdexp says {said!r}, not {wanted}")
    where = run(home / "python" / "bin" / "python3", "-I", "-c", "import cdexp; print(cdexp.__file__)", env=env, cwd=ROOT).strip()
    if not Path(where).is_relative_to(home):
        raise SystemExit(f"the packaged Python loads cdexp from {where}, not from the package")
    doctor = run(link, "doctor", env=env, cwd=work)
    print(doctor.strip().splitlines()[-1])
    print(run(sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", ROOT / "tests" / "blackbox", cwd=ROOT,
              env={**env, "CDEXP_TEST_COMMAND": str(link)}).strip().splitlines()[-1])


def macos(out: Path, wheel: Path | None, allow_dirty: bool) -> Path:
    if sys.platform != "darwin":
        raise SystemExit("the macOS package is built on a Mac")
    arch = platform.machine()
    with tempfile.TemporaryDirectory(prefix="cdexp-package-") as folder:
        work = Path(folder).resolve()
        wheel = wheel or build_wheel(work / "wheel")
        version, stamp = wheel_commit(wheel)
        if not allow_dirty and (not stamp or stamp.get("dirty")):
            raise SystemExit("the wheel is not from a clean commit: commit first, or --allow-dirty for a test")
        root = work / "root"
        home = root / INSTALL.relative_to("/")
        print(f"assembling {version} ({stamp.get('commit', 'no commit')[:8]}) for {arch}")
        assemble(home, f"macos-{arch}", wheel)
        paths = root / "private/etc/paths.d" / FOLDER           # /etc is a link to /private/etc
        paths.parent.mkdir(parents=True)
        paths.write_text(f"{INSTALL}/bin\n", encoding="utf-8")
        found = problems(home)
        if found:
            raise SystemExit("the package holds what it must not:\n  " + "\n  ".join(found[:20]))
        before = tree_digest(root)
        check(home, version, stamp, work)
        if tree_digest(root) != before:
            raise SystemExit("running the packaged cdexp changed its own files")
        component = work / "component.pkg"
        run("pkgbuild", "--root", root, "--identifier", IDENTIFIER, "--version", re.split(r"[^0-9.]", version)[0].strip("."),
            "--install-location", "/", "--ownership", "recommended", "--min-os-version", MINIMUM_MACOS, component)
        distribution = work / "distribution.xml"
        run("productbuild", "--synthesize", "--package", component, distribution)
        text = distribution.read_text(encoding="utf-8")
        text = text.replace("</installer-gui-script>", f"    <title>Cloud Disk Explorer {version}</title>\n"
                            '    <license file="LICENSE" mime-type="text/plain"/>\n</installer-gui-script>')
        text = re.sub(r'hostArchitectures="[^"]*"', f'hostArchitectures="{arch}"', text)
        distribution.write_text(text, encoding="utf-8")
        resources = work / "resources"
        resources.mkdir()
        shutil.copy2(ROOT / "LICENSE", resources / "LICENSE")
        out.mkdir(parents=True, exist_ok=True)
        package = out / f"CloudDiskExplorer-{version}-macos-{arch}-unsigned.pkg"
        run("productbuild", "--distribution", distribution, "--package-path", work, "--resources", resources, package)
        size = sum(p.lstat().st_size for p in home.rglob("*") if not p.is_dir())
    print(f"{package}: {package.stat().st_size >> 20} MB, {size >> 20} MB installed\nSHA-256 {sha256(package)}\n"
          "unsigned: for testing, not for publishing")
    return package


def tree_digest(root: Path) -> str:
    h = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        st = path.lstat()
        what = os.readlink(path) if path.is_symlink() else sha256(path) if path.is_file() else "folder"
        h.update(f"{path.relative_to(root)}\0{st.st_mode:o}\0{what}\n".encode())
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("platform", choices=["macos"])
    ap.add_argument("--out", type=Path, required=True, help="the folder the package goes in")
    ap.add_argument("--wheel", type=Path, help="a cdexp wheel, as from a release (default: built from this commit)")
    ap.add_argument("--allow-dirty", action="store_true", help="package uncommitted changes, for a test")
    args = ap.parse_args()
    macos(args.out, args.wheel, args.allow_dirty)
    return 0


if __name__ == "__main__":
    sys.exit(main())
