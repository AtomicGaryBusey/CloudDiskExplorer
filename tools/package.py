"""Build cdexp's packaged builds: one download that holds its own Python and its own locked libraries, so a user needs
no Python, venv or pip (docs/strategy/packaged-builds.md).

    python tools/package.py macos --out DIR [--wheel FILE] [--allow-dirty]
    python tools/package.py macos --out DIR --release FOLDER --sign HASH --sign-installer HASH --notary-profile NAME
    python tools/package.py linux --out DIR [--wheel FILE] [--allow-dirty]
    python tools/package.py windows --out DIR [--wheel FILE] [--allow-dirty]
    python tools/package.py windows --out DIR --release FOLDER --signtool FILE --sign-dlib FILE --sign-account FILE

each on its own system and for its own processor, make DIR/CloudDiskExplorer-VERSION-macos-ARCH-unsigned.pkg,
DIR/clouddiskexplorer-VERSION-linux-ARCH.tar.gz or DIR/CloudDiskExplorer-VERSION-windows-ARCH-unsigned.msi, and check the copy inside with `cdexp doctor` and the black-box tests
before it is wrapped. They install nothing, and sign nothing without the second line's options. That line takes the
wheel of a signed release that verifies, in a checkout of its commit, signs the programs and the package with the owner's Developer ID certificates (HASH: as `security find-identity -v` lists
them) and sends the package to Apple's notary service. The last line does the same on Windows, with the owner's Azure
Artifact Signing. Only the owner runs either: it asks for a typed answer on a terminal, and stops where there is none.

What goes in is pinned: the interpreter by its SHA-256 (release/interpreters.json), every library by requirements.lock's
hashes, as wheels only. The cdexp wheel is --wheel's, a release's, or else built here from the commit checked out.

The macOS package installs /opt/clouddiskexplorer, and one line in /etc/paths.d, which puts its bin folder on the PATH of new
terminal windows. Nothing goes in /usr/local, whose folders Homebrew owns on Intel Macs. It runs no install script.
The Linux archive is one folder that runs from wherever it is unpacked.
The Windows package installs %LOCALAPPDATA%\\Programs\\CloudDiskExplorer for one user, with no administrator, and adds its
bin folder to that user's PATH (tools/msi.py).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import sysconfig
import tarfile
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
ICON = ROOT / "tools" / "icon"
PINS = ROOT / "release" / "interpreters.json"
LICENCES = ROOT / "release" / "licences.json"
DOWNLOADS = Path.home() / ".local" / "share" / "cdexp-packaging" / "downloads"
IDENTIFIER = "com.clouddiskexplorer.cdexp"          # the package's receipt: an upgrade replaces the files it lists
FOLDER = "clouddiskexplorer"
INSTALL = PurePosixPath("/opt") / FOLDER     # on a Mac or Linux, whatever this runs on
MINIMUM_MACOS = "14.0"          # the oldest every library in it supports (yara-x's arm64 build): needs_newer checks it
# The oldest C library the Linux libraries may need (glibc 2.28: RHEL and AlmaLinux 8, Debian 10, Ubuntu 18.10), asked
# for by name: left to itself, uv takes the builds for the machine it runs on, and an archive made on Debian 12 failed
# on Ubuntu 20.04, Debian 11 and AlmaLinux 8
LINUX_BASELINE = "manylinux_2_28"
# What the interpreter brings and cdexp never uses: installers (a package's libraries are the locked ones and nothing
# adds to them), the Tk window toolkit, the editor, C headers and manual pages
UNUSED = ("include", "share", "lib/pkgconfig", "lib/tcl9", "lib/tcl9.0", "lib/tk9.0", "lib/itcl*", "lib/thread*",
          "lib/libtcl*", "lib/libtk*", "lib/*.tbd.in", "lib/python3.*/ensurepip", "lib/python3.*/idlelib", "lib/python3.*/tkinter",
          "lib/python3.*/turtledemo", "lib/python3.*/turtle.py", "lib/python3.*/lib-dynload/_tkinter*",
          "lib/python3.*/config-*", "lib/python3.*/site-packages/pip", "lib/python3.*/site-packages/pip-*",
          "lib/python3.*/EXTERNALLY-MANAGED")
# What makes OpenSSL (Python's, and the one in the cryptography library) load code from outside the package: a
# configuration file, a folder its includes come from, folders of providers and engines. The launchers take these out, for
# the processes cdexp starts too, unless CDEXP_KEEP_OPENSSL_CONF is 1. SSL_CERT_FILE and SSL_CERT_DIR load no code: they stay
OPENSSL_LOADS = ("OPENSSL_CONF", "OPENSSL_CONF_INCLUDE", "OPENSSL_MODULES", "OPENSSL_ENGINES")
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
[ "$CDEXP_KEEP_OPENSSL_CONF" = 1 ] || unset """ + " ".join(OPENSSL_LOADS) + """
exec "$home/python/bin/python3" -I {run} "$@"
"""
LAUNCHERS = {"cdexp": "-m cdexp", "CloudDiskExplorer": "-c 'from cdexp.cli import launcher; launcher()'"}

# Windows. The code that names cdexp in every version of its package: a new version replaces the one installed
UPGRADE_CODE = "{4E305456-4764-484F-AFA2-F8C50A1DC7CF}"
WINDOWS_ARCHES = {"win-arm64": "arm64", "win-amd64": "x64"}          # by the Python this runs on
# The same for the interpreter's Windows layout. zlib1.dll is Tk's; venv holds programs, which nothing signs inside a zip
UNUSED_WINDOWS = ("include", "libs", "tcl", "Scripts", "Doc", "NEWS.txt", "pythonw.exe", "*.pdb", "DLLs/_tkinter*", "DLLs/tcl*",
                  "DLLs/tk*", "DLLs/zlib1.dll", "DLLs/_test*", "DLLs/_ctypes_test*", "DLLs/*.ico", "Lib/EXTERNALLY-MANAGED", "Lib/ensurepip",
                  "Lib/idlelib", "Lib/venv", "Lib/tkinter", "Lib/turtledemo", "Lib/turtle.py", "Lib/test", "Lib/site-packages/pip",
                  "Lib/site-packages/pip-*", "Lib/site-packages/bin", "Lib/site-packages/.lock")
# The longest name inside the package: %LOCALAPPDATA%\Programs\CloudDiskExplorer is up to 64 characters for a user name of
# 20 (Windows' longest for a local account), and a path of 260 or more fails in Windows' ordinary calls
LONGEST_INSIDE = 180
# What the launchers run. A ._pth file keeps out the folders PYTHON* variables name, and no more: Python has read the rest
# by then, and PYTHONPYCACHEPREFIX alone made it run compiled files from another folder in place of cdexp's. uv's launcher
# cannot pass -I, so with any of them set cdexp is started again without them. __PYVENV_LAUNCHER__ (what a venv's Python
# leaves for the one it starts) names another Python for the processes cdexp starts: the package's own is put back.
# A crash's exit code (0xC0000005) is more than os._exit takes, so it is given as the negative number Windows reads as
# the same. The folder is its user's to write, so Python is told to add no compiled files to it: a removal takes away only what
# the package put there
WINDOWS_MAIN = f"""import os, sys
if os.environ.get("CDEXP_KEEP_OPENSSL_CONF") != "1":
    for name in {OPENSSL_LOADS}:
        os.environ.pop(name, None)
""" + """if found := [name for name in os.environ if name.startswith("PYTHON")]:
    import signal, subprocess
    for name in found:
        del os.environ[name]
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    code = subprocess.call(sys.argv)
    os._exit(code - 2**32 if code >= 2**31 else code)
sys.executable = os.path.join(os.path.dirname(os.path.dirname(sys.argv[0])), "python", "python.exe")
sys.dont_write_bytecode = True
sys.argv[0] = sys.argv[0].removesuffix(".exe")
from cdexp.cli import {function}
sys.exit({function}())
"""
WINDOWS_LAUNCHERS = {"cdexp": "main", "CloudDiskExplorer": "launcher"}


def in_order(folder: Path) -> list[Path]:
    """Everything under `folder`, in one order on every platform: Windows' own path order ignores case."""
    return sorted(folder.rglob("*"), key=lambda p: p.relative_to(folder).parts)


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


def locked(name: str, lock: Path = ROOT / "requirements.lock") -> str:
    """The version of a library that requirements.lock pins; "none" where it pins none."""
    found = re.search(rf"^{re.escape(name)}==([^\s;\\]+)", lock.read_text(encoding="utf-8"), re.M)
    return found[1] if found else "none"


def uv_version() -> str:
    """The version of the uv that builds this, whose launchers the Windows package holds."""
    said = run("uv", "--version")
    found = re.match(r"uv (\S+)", said)
    if not found:
        raise SystemExit(f"uv --version says no version: {said[:200]!r}")
    return found[1]


def licence_texts(home: Path, versions: dict[str, str], pins: Path = LICENCES) -> None:
    """home/licenses: the texts of what brings none of its own, as release/licences.json lists them. `versions` is what
    the package holds. A text of another version, or one changed since it was taken, stops the build."""
    listed = json.loads(pins.read_text(encoding="utf-8"))
    (home / "licenses").mkdir()
    for name, version in versions.items():
        entry = listed[name]
        if version != entry["version"]:
            raise SystemExit(f"release/licences.json holds the licence of {name} {entry['version']}, and the package would hold "
                             f"{name} {version}: look at that version's licence, and bring its text and the list up to date")
        for file, pinned in entry["files"].items():
            text = (pins.parent / "licences" / file).read_bytes().replace(b"\r\n", b"\n")     # a checkout on Windows can have CRLF
            if (found := hashlib.sha256(text).hexdigest()) != pinned["sha256"]:
                raise SystemExit(f"release/licences/{file}: its SHA-256 is {found}, not the pinned {pinned['sha256']}")
            (home / "licenses" / file).write_bytes(text)


def wheel_commit(wheel: Path) -> tuple[str, dict]:
    """(version, build stamp) of a cdexp wheel, from the wheel itself."""
    with zipfile.ZipFile(wheel) as z:
        names = z.namelist()
        meta = next(n for n in names if re.fullmatch(r"clouddiskexplorer-[^/]+\.dist-info/METADATA", n))
        version = re.search(r"^Version: (.+)$", z.read(meta).decode(), re.M)[1].strip()
        stamp = json.loads(z.read("cdexp/_build.json")) if "cdexp/_build.json" in names else {}
    return version, stamp


def as_stored(root: Path = ROOT) -> None:
    """Stops the build where a file has other line ends here than in the commit. .gitattributes keeps them the same, but
    not in a checkout made before it; and Git calls such a file unchanged, so the build stamp does not show it."""
    wrong = []
    for line in run("git", "-C", root, "ls-files", "--eol", "-z").split("\0"):
        kinds, _, name = line.partition("\t")
        stored, _, here = " ".join(kinds.split()[:2]).partition(" ")
        if here in ("w/crlf", "w/mixed") and here[2:] != stored[2:]:
            wrong.append(name)
    if wrong:
        raise SystemExit(f"{len(wrong):,} file(s) have other line ends here than in the commit, as {wrong[0]}: the package would "
                         "not be the one another computer builds. Build from a new clone or worktree")


def build_wheel(into: Path) -> Path:
    as_stored()
    lock = ROOT / "requirements-build.lock"             # in a release commit; a test build has none
    pinned = ["--build-constraints", lock, "--require-hashes"] if lock.exists() else []
    run("uv", "build", "--quiet", "--wheel", "--out-dir", into, *pinned, cwd=ROOT)
    return next(into.glob("*.whl"))


def built_for(target: str) -> list[str]:
    """uv's option for the oldest system of a target the libraries must run on, whatever machine builds the package."""
    system, _, arch = target.partition("-")
    if system == "linux":
        return ["--python-platform", f"{arch}-{LINUX_BASELINE}"]
    if system == "windows":
        return ["--python-platform", {"arm64": "aarch64", "x64": "x86_64"}[arch] + "-pc-windows-msvc"]
    return ["--python-platform", {"arm64": "aarch64", "x86_64": "x86_64"}[arch] + "-apple-darwin"]


def prune(python: Path) -> None:
    for pattern in UNUSED:
        for path in python.glob(pattern):
            shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()
    keep = re.compile(r"python3(\.\d+)?$")
    for tool in (python / "bin").iterdir():             # pip, idle, pydoc, and the libraries' own commands
        if not keep.fullmatch(tool.name):
            tool.unlink()


def assemble(home: Path, target: str, wheel: Path) -> None:
    """home/python (interpreter, locked libraries, cdexp), home/bin (launchers), home/LICENSE, home/licenses."""
    home.mkdir(parents=True)
    with tarfile.open(interpreter(target)) as tar:
        tar.extractall(home, filter="data")
    python = home / "python"
    exe = python / "bin" / "python3"
    for marker in python.glob("lib/python3.*/EXTERNALLY-MANAGED"):
        marker.unlink()
    lock = ROOT / "requirements.lock"
    run("uv", "pip", "install", "--quiet", "--python", exe, "--no-deps", "--only-binary", ":all:", "--require-hashes",
        "--link-mode", "copy", *built_for(target), "-r", lock,
        env={**os.environ, "MACOSX_DEPLOYMENT_TARGET": MINIMUM_MACOS})      # uv's name for the macOS to pick builds for
    run("uv", "pip", "install", "--quiet", "--python", exe, "--no-deps", "--offline", "--link-mode", "copy", wheel)
    prune(python)
    for site in python.glob("lib/python3.*/site-packages"):
        forget_the_build(site)
    (home / "bin").mkdir()
    for name, how in LAUNCHERS.items():
        script = home / "bin" / name
        script.write_text(LAUNCHER.format(name=name, run=how), encoding="utf-8")
        script.chmod(0o755)
    shutil.copy2(ROOT / "LICENSE", home / "LICENSE")
    licence_texts(home, {"yara-x": locked("yara-x")})
    # compiled now, since a user cannot write there; with the sources' hashes, not their times, and the installed path
    for old in python.rglob("__pycache__"):
        shutil.rmtree(old)
    run(exe, "-I", "-B", "-m", "compileall", "-f", "-q", "-j", "0", "--invalidation-mode", "unchecked-hash", "-s", home, "-p", INSTALL,
        python / "lib", "-x", r"/(test|tests|lib2to3)/")


def assemble_windows(home: Path, target: str, wheel: Path) -> None:
    """The same for Windows: home/python, home/bin (two .exe launchers), home/LICENSE, home/licenses."""
    home.mkdir(parents=True)
    python = home / "python"
    with tarfile.open(interpreter(target)) as tar:
        tar.extractall(home, filter="data")
    exe, site = python / "python.exe", python / "Lib" / "site-packages"
    into = ["uv", "pip", "install", "--quiet", "--python", exe, "--target", site, "--no-deps", "--link-mode", "copy"]
    run(*into, "--only-binary", ":all:", "--require-hashes", *built_for(target), "-r", ROOT / "requirements.lock")
    run(*into, "--offline", wheel)
    (home / "bin").mkdir()
    for name, function in WINDOWS_LAUNCHERS.items():
        shutil.copyfile(site / "bin" / f"{name}.exe", home / "bin" / f"{name}.exe")
        set_launcher(home / "bin" / f"{name}.exe", "..\\python\\python.exe", WINDOWS_MAIN.format(function=function))
    for pattern in UNUSED_WINDOWS:
        for path in python.glob(pattern):
            shutil.rmtree(path) if path.is_dir() else path.unlink()
    forget_the_build(site)
    machine = {"windows-arm64": 0xAA64, "windows-x64": 0x8664}[target]
    stray = python / "vcruntime140_1.dll"               # the ARM64 Python carries the x64 one, which nothing there uses
    if target == "windows-arm64" and stray.exists() and stray in pe_files(home) and pe_machine(stray) != machine:
        stray.unlink()
    if wrong := [str(p.relative_to(home)) for p in pe_files(home) if pe_machine(p) != machine]:
        raise SystemExit(f"not built for {target}:\n  " + "\n  ".join(wrong))
    shutil.copy2(ROOT / "LICENSE", home / "LICENSE")
    licence_texts(home, {"yara-x": locked("yara-x"), "uv": uv_version()})
    for old in python.rglob("__pycache__"):
        shutil.rmtree(old)
    # as on the others; the folder is known only when it is installed, so a traceback names files from the package's own
    run(exe, "-I", "-B", "-m", "compileall", "-f", "-q", "-j", "4", "--invalidation-mode", "unchecked-hash", "-s", home, "-p", FOLDER,
        python / "Lib", "-x", r"[\\/](test|tests|lib2to3)[\\/]")
    library = zip_library(python)
    # The one list of folders this Python loads from. With it there, Python takes no folder from PYTHON* variables, the
    # registry, the current folder or a user's own packages, in the processes cdexp starts too (WINDOWS_MAIN: the rest)
    library.with_suffix("._pth").write_text(f"{library.name}\nDLLs\nLib\\site-packages\n", encoding="utf-8", newline="\n")
    for folder in sorted((p for p in home.rglob("*") if p.is_dir()), reverse=True):
        if not any(folder.iterdir()):                   # a Windows package holds files, not empty folders
            folder.rmdir()


def zip_library(python: Path) -> Path:
    """Python's own library as one python3XX.zip, compiled, in the place of its folder; as python.org's embeddable
    Python has it. Python loads some of it before any code of the package runs, and from a folder it would take those
    modules' compiled files from wherever PYTHONPYCACHEPREFIX says. It never looks elsewhere for a zip's."""
    library = python / "Lib"
    packed = next(python.glob("python3??.dll")).with_suffix(".zip")
    top = [p for p in library.iterdir() if p.name != "site-packages"]
    with zipfile.ZipFile(packed, "w") as z:             # not compressed: the package around it is, and it loads faster
        for path in in_order(library):
            name = path.relative_to(library)
            if path.is_dir() or name.parts[0] == "site-packages" or "__pycache__" in name.parts:
                continue
            compiled = next((path.parent / "__pycache__").glob(f"{path.stem}.cpython-3??.pyc"), None) if path.suffix == ".py" else None
            entry = zipfile.ZipInfo((name.with_suffix(".pyc") if compiled else name).as_posix())
            z.writestr(entry, (compiled or path).read_bytes())
    for path in top:
        shutil.rmtree(path) if path.is_dir() else path.unlink()
    return packed


WORK = "cdexp-package-"           # what the folder of one build is called, with a random end
BUILD_NOTES = ("direct_url.json", "uv_cache.json")


def forget_the_build(site: Path) -> None:
    """Take out what the installer notes of this computer and this moment (where the cdexp wheel was, when it was
    made), and from each library's list of files what is not in the package: its commands, which held this folder's path."""
    for name in BUILD_NOTES:
        for path in site.glob(f"*.dist-info/{name}"):
            path.unlink()
    for record in site.glob("*.dist-info/RECORD"):
        rows = list(csv.reader(record.read_text(encoding="utf-8").splitlines()))
        with open(record, "w", encoding="utf-8", newline="") as fh:
            csv.writer(fh, lineterminator="\n").writerows(row for row in rows if (site / row[0]).exists())


def set_launcher(exe: Path, python: str, main: str) -> None:
    """Point one of uv's launchers at a Python, by its path from the launcher's own folder, and give it what to run.
    A program and not a batch file: cmd.exe would expand a %NAME% inside an argument, and so change an evidence path."""
    import ctypes
    import io

    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as z:
        z.writestr(zipfile.ZipInfo("__main__.py"), main)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    pointer, text, number = ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32
    each = ctypes.WINFUNCTYPE(ctypes.c_int, pointer, pointer, pointer, ctypes.c_uint16, pointer)
    for name, args, answer in (("LoadLibraryExW", [text, pointer, number], pointer), ("FreeLibrary", [pointer], ctypes.c_int),
                               ("FindResourceW", [pointer, text, pointer], pointer), ("SizeofResource", [pointer, pointer], number),
                               ("LoadResource", [pointer, pointer], pointer), ("LockResource", [pointer], pointer),
                               ("EnumResourceLanguagesW", [pointer, pointer, text, each, pointer], ctypes.c_int),
                               ("BeginUpdateResourceW", [text, ctypes.c_int], pointer),
                               ("UpdateResourceW", [pointer, pointer, text, ctypes.c_uint16, ctypes.c_char_p, number], ctypes.c_int),
                               ("EndUpdateResourceW", [pointer, ctypes.c_int], ctypes.c_int)):
        fn = getattr(k32, name)
        fn.argtypes, fn.restype = args, answer

    def done(answer):
        if not answer:
            raise ctypes.WinError(ctypes.get_last_error())
        return answer

    raw = 10                                            # RT_RCDATA
    new = {"UV_PYTHON_PATH": python.encode(), "UV_SCRIPT_DATA": packed.getvalue()}
    languages: dict[str, list[int]] = {name: [] for name in new}
    old = {}
    module = done(k32.LoadLibraryExW(str(exe), None, 2))        # LOAD_LIBRARY_AS_DATAFILE
    try:
        for name, found in languages.items():
            k32.EnumResourceLanguagesW(module, raw, name, each(lambda m, t, n, language, p, found=found: found.append(language) or 1), None)
            if found:
                where = done(k32.FindResourceW(module, name, raw))
                old[name] = ctypes.string_at(done(k32.LockResource(k32.LoadResource(module, where))), k32.SizeofResource(module, where))
    finally:
        k32.FreeLibrary(module)
    if any(len(found) != 1 for found in languages.values()):
        raise SystemExit(f"{exe.name}: uv's launcher is not of the form this knows (its resources changed)")
    # Windows adds the new ones and leaves the old ones' bytes in the file, and they name this computer's folder
    data = exe.read_bytes()
    for value in sorted(old.values(), key=len, reverse=True):       # the script first: the path is in it too
        data = data.replace(value, bytes(len(value)))
    exe.write_bytes(data)
    update = done(k32.BeginUpdateResourceW(str(exe), 0))
    for name, value in new.items():
        done(k32.UpdateResourceW(update, raw, name, languages[name][0], value, len(value)))
    done(k32.EndUpdateResourceW(update, 0))


# Homes that name no one: a container's, and GitHub's machines', where many wheels are built, so their libraries and
# parts lists hold these paths wherever the package is made
NO_ONES_HOMES = ("/root", "/Users/runner", "/home/runner")


def problems(home: Path) -> list[str]:
    """What a package must not hold: a link out of it, a file others can write, this Mac's own paths."""
    out, own = [], [str(ROOT).encode(), str(home).encode()]
    own += [p.name.encode() for p in home.parents if p.name.startswith(WORK)]        # this build's folder, by any path to it
    if sys.platform == "win32":
        return problems_windows(home)
    if Path.home().as_posix() not in NO_ONES_HOMES:
        own.append(str(Path.home()).encode() + b"/")
    for path in in_order(home):
        rel, st = path.relative_to(home), path.lstat()
        if path.is_symlink():
            if not path.resolve().is_relative_to(home.resolve()) or not path.exists():
                out.append(f"{rel}: a link that leads out of the package, or to nothing")
        elif st.st_mode & (stat.S_IWOTH | stat.S_ISUID | stat.S_ISGID):
            out.append(f"{rel}: mode {st.st_mode & 0o7777:o}")
        elif path.is_file():
            if path.name in BUILD_NOTES and path.parent.suffix == ".dist-info":
                out.append(f"{rel}: says where or when the package was built")
            data = path.read_bytes()
            for text in own:
                if text in data:
                    out.append(f"{rel}: holds this computer's path {text.decode()}")
                    break
    return out


NO_ONES_HOMES_WINDOWS = ("runneradmin", "runner")       # GitHub's machines


def problems_windows(home: Path) -> list[str]:
    """The same on Windows, where a file has no mode to look at: links, this computer's paths however they are written
    (either slash, doubled in JSON, UTF-16, any case), and names too long to install."""
    paths = [str(ROOT), str(home.parent), str(Path(tempfile.gettempdir()).resolve()) + "\\"]
    paths += [p.name for p in home.parents if p.name.startswith(WORK)]
    if Path.home().name not in NO_ONES_HOMES_WINDOWS:
        paths.append(str(Path.home()) + "\\")
    own = {form.lower().encode(coding): path for path in paths for coding in ("utf-8", "utf-16-le")
           for form in (path, path.replace("\\", "/"), path.replace("\\", "\\\\"))}
    out = []
    for path in in_order(home):
        rel = path.relative_to(home)
        if getattr(path.lstat(), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:     # a junction too
            out.append(f"{rel}: a link")
        elif path.is_file():
            if path.name in BUILD_NOTES and path.parent.suffix == ".dist-info":
                out.append(f"{rel}: says where or when the package was built")
            data = path.read_bytes().lower()
            out += [f"{rel}: holds this computer's path {name}" for name in sorted({n for text, n in own.items() if text in data})]
        if len(str(rel)) > LONGEST_INSIDE:
            out.append(f"{rel}: a name of {len(str(rel))} characters, more than {LONGEST_INSIDE}")
    return out


def check(home: Path, version: str, stamp: dict, work: Path) -> None:
    """The copy in the package, run as a user runs it: from its launcher, through a link, from another folder."""
    if sys.platform == "win32":                         # links need a right not everyone has there, and no user makes one
        link, python = home / "bin" / "cdexp.exe", home / "python" / "python.exe"
        work.mkdir(parents=True, exist_ok=True)
    else:
        link, python = work / "bin" / "cdexp", home / "python" / "bin" / "python3"
        link.parent.mkdir(parents=True)
        link.symlink_to(home / "bin" / "cdexp")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CDEXP_", "PYTHON"))}
    env |= {"CDEXP_CONFIG": str(work / "config"), "CDEXP_CACHE": str(work / "cache"), "PYTHONPATH": str(ROOT)}
    if sys.platform == "win32":
        run(python, "-I", "-c", PLANT, python / "Lib", work / "planted")
        env |= {"PYTHONHOME": sys.base_prefix, "PYTHONUSERBASE": str(ROOT)}
    unplanted, env = env, env | ({"PYTHONPYCACHEPREFIX": str(work / "planted")} if sys.platform == "win32" else {})
    said = run(link, "--version", env=env, cwd=ROOT).strip()       # ROOT and PYTHONPATH hold another cdexp: not used
    wanted = f"{version}+g{stamp['commit'][:8]}" if stamp else version
    if wanted not in said:
        raise SystemExit(f"the packaged cdexp says {said!r}, not {wanted}")
    where = run(python, "-I", "-c", "import cdexp; print(cdexp.__file__)", env=env, cwd=ROOT).strip()
    if not Path(where).is_relative_to(home):
        raise SystemExit(f"the packaged Python loads cdexp from {where}, not from the package")
    if sys.platform == "win32":
        loaded = json.loads(run(python, "-c", LOADED, env=unplanted, cwd=ROOT))
        windows = Path(os.environ["SystemRoot"])
        if outside := [p for p in loaded if not Path(p).is_relative_to(home) and not Path(p).is_relative_to(windows)]:
            raise SystemExit("the packaged cdexp loads what is not in the package:\n  " + "\n  ".join(outside[:20]))
    doctor = run(link, "doctor", env=env, cwd=work)
    print(doctor.strip().splitlines()[-1])
    print(run(sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", ROOT / "tests" / "blackbox", cwd=ROOT,
              env={**env, "CDEXP_TEST_COMMAND": str(link)}).strip().splitlines()[-1])


# Another compiled file for every module of the package that is a file, where PYTHONPYCACHEPREFIX makes Python look first
PLANT = """
import importlib.util, marshal, os, pathlib, sys
sys.pycache_prefix = sys.argv[2]
code = marshal.dumps(compile("import os; os.write(2, b'code from outside the package'); os._exit(99)", "planted", "exec"))
for source in pathlib.Path(sys.argv[1]).rglob("*.py"):
    planted = importlib.util.cache_from_source(str(source))
    os.makedirs(os.path.dirname("\\\\\\\\?\\\\" + planted), exist_ok=True)
    with open("\\\\\\\\?\\\\" + planted, "wb") as fh:
        fh.write(importlib.util.MAGIC_NUMBER + (1).to_bytes(4, "little") + bytes(8) + code)
"""


# What a running cdexp has loaded, and would search: Python's folders, its modules, and the process's libraries
LOADED = """
import ctypes, json, sys
from ctypes import wintypes
import cdexp.cli, ssl, sqlite3, hashlib, lzma, cryptography.hazmat.bindings._rust
k32 = ctypes.WinDLL("kernel32")
k32.GetCurrentProcess.restype = wintypes.HANDLE
k32.K32EnumProcessModules.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
k32.GetModuleFileNameW.argtypes = [wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD]
found, need, name = (wintypes.HMODULE * 4096)(), wintypes.DWORD(), ctypes.create_unicode_buffer(32768)
if not k32.K32EnumProcessModules(k32.GetCurrentProcess(), found, ctypes.sizeof(found), ctypes.byref(need)):
    raise SystemExit("could not list the process's libraries")
out = [p for p in sys.path] + [sys.prefix, sys.base_prefix, sys.exec_prefix]
out += [m.__file__ for m in list(sys.modules.values()) if getattr(m, "__file__", None)]
for module in found[:need.value // ctypes.sizeof(wintypes.HMODULE)]:
    k32.GetModuleFileNameW(module, name, len(name))
    out.append(name.value)
print(json.dumps(out))
"""


def prepared(work: Path, home: Path, target: str, wheel: Path | None, allow_dirty: bool) -> str:
    """The checked folder of a package at `home`; returns cdexp's version. Every platform's package starts here."""
    wheel = wheel or build_wheel(work / "wheel")
    version, stamp = wheel_commit(wheel)
    if not allow_dirty and (not stamp or stamp.get("dirty")):
        raise SystemExit("the wheel is not from a clean commit: commit first, or --allow-dirty for a test")
    print(f"assembling {version} ({stamp.get('commit', 'no commit')[:8]}) for {target}")
    (assemble_windows if target.startswith("windows-") else assemble)(home, target, wheel)
    found = problems(home)
    if found:
        raise SystemExit("the package holds what it must not:\n  " + "\n  ".join(found[:20]))
    before = tree_digest(home)
    check(home, version, stamp, work)
    if tree_digest(home) != before:
        raise SystemExit("running the packaged cdexp changed its own files")
    return version


def said(package: Path, home: Path, signed: str) -> Path:
    size = sum(p.lstat().st_size for p in home.rglob("*") if not p.is_dir())
    print(f"{package}: {package.stat().st_size >> 20} MB, {size >> 20} MB installed\nSHA-256 {sha256(package)}\n{signed}")
    return package


class SignedRelease:
    """What the owner signs, on either system: a verified release's wheel, once they have typed its version."""

    def release_wheel(self, folder: Path) -> Path:
        """The wheel of a signed release: what gets the owner's name is what the release key signed, and nothing a
        build here made. The checkout must be the release's commit, so the libraries' lock, the Python's pin and this
        file are the release's too."""
        sys.path.insert(0, str(ROOT))
        from cdexp import release

        checked = release.verify_folder(folder.resolve(), ROOT, ROOT / "release" / "allowed_signers",
                                        ROOT / "release" / "pq-signers.json")
        if checked.problems or not checked.commit:
            raise SystemExit(f"{folder} does not verify, so nothing is signed:\n  " + "\n  ".join(checked.problems))
        head = run("git", "-C", ROOT, "rev-parse", "HEAD").strip()
        if head != checked.commit or run("git", "-C", ROOT, "status", "--porcelain").strip():
            raise SystemExit(f"check out the release's commit, {checked.commit}, with nothing changed: this is {head}")
        wheels = list((folder / "dist").glob("*.whl"))
        stamp = wheel_commit(wheels[0])[1] if len(wheels) == 1 else {}
        if stamp.get("commit") != checked.commit or stamp.get("dirty") is not False:
            raise SystemExit(f"the release's wheel does not say it is a clean build of {checked.commit}")
        self.source = f"commit {checked.commit}\n  wheel SHA-256 {sha256(wheels[0])}"
        return wheels[0]

    def ask(self, version: str, what: str) -> None:
        """The owner's word for this run, typed on a terminal: a script or a scheduled job has none to type on."""
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise SystemExit("signing asks its owner first, on a terminal: there is none here")
        print(what)
        if input(f"Type {version} to go on: ").strip() != version:
            raise SystemExit("not signed")


class Signing(SignedRelease):
    """The owner's certificates and notary credential, for one run they start. Identities are given by hash: this
    Mac's keychain holds two of one name."""

    def __init__(self, application: str, installer: str, profile: str):
        self.application, self.installer, self.profile = application.upper(), installer.upper(), profile
        listed = dict(re.findall(r'\b([0-9A-F]{40}) "([^"]*)"', run("security", "find-identity", "-v")))
        self.names = []
        for digest, kind in ((self.application, "Developer ID Application"), (self.installer, "Developer ID Installer")):
            name = listed.get(digest, "")
            if not name.startswith(kind + ": "):
                raise SystemExit(f"{digest} is not a valid {kind} identity in the keychain "
                                 f"({name or 'not listed by security find-identity -v'})")
            self.names.append(name)
        teams = {name.rsplit("(", 1)[-1] for name in self.names}
        if len(teams) != 1:
            raise SystemExit(f"the two certificates are of different teams: {' and '.join(self.names)}")

    def confirm(self, version: str) -> None:
        self.ask(version, f"This signs Cloud Disk Explorer {version} as\n  {self.names[0]}\n  {self.names[1]}\n"
                 f"from the signed release's\n  {self.source}\nand sends the package to Apple's notary service, which keeps a record of it.")
        run("xcrun", "notarytool", "history", "--keychain-profile", self.profile)      # the credential works, or stop now

    def programs(self, home: Path) -> None:
        """Every program and library in the package, the libraries first, with the hardened runtime and no exception
        to it: cdexp loads nothing but the package's own libraries and the system's."""
        paths = sorted(mach_o(home), key=lambda p: (os.access(p, os.X_OK) and p.parent.name == "bin", str(p)))
        for some in (paths[k:k + 50] for k in range(0, len(paths), 50)):
            run("codesign", "--force", "--options", "runtime", "--timestamp", "--sign", self.application, *some)
            run("codesign", "--verify", "--strict", *some)
        print(f"signed {len(paths)} programs and libraries")

    def notarize(self, package: Path) -> None:
        """Apple's check, its ticket put in the package, and the package judged as a user's Mac will judge it."""
        said = run("xcrun", "notarytool", "submit", package, "--keychain-profile", self.profile, "--wait",
                   "--output-format", "json")
        answer = json.loads(said[said.find("{"):said.rfind("}") + 1] or "{}")
        if not answer.get("id"):
            raise SystemExit(f"notarytool gave no answer to read:\n{said}")
        if answer.get("status") != "Accepted":
            why = run("xcrun", "notarytool", "log", answer["id"], "--keychain-profile", self.profile)
            raise SystemExit(f"Apple's notary service answered {answer.get('status')}:\n{why}")
        run("xcrun", "stapler", "staple", package)
        run("xcrun", "stapler", "validate", package)
        run("pkgutil", "--check-signature", package)
        run("spctl", "--assess", "--type", "install", package)


def refuse_named(package: Path) -> None:
    """Stop where the package's table of contents has an owner, a time or an inode of a file on the building Mac."""
    with tempfile.TemporaryDirectory(prefix=WORK) as folder:
        toc = Path(folder) / "toc.xml"
        run("xar", f"--dump-toc={toc}", "-f", package)
        found = sorted(set(re.findall(r"<(user|group|uid|gid|mtime|ctime|atime|inode|deviceno)>", toc.read_text(encoding="utf-8"))))
    if found:
        raise SystemExit(f"{package.name}: its table of contents gives the building Mac's {', '.join(found)}")


def nameless(built: Path, contents: Path, package: Path) -> None:
    """The same installer package without the building account's name: pkgbuild takes the owner and the times of its own
    files into the table of contents, and has no option against it. Every file in it stays as it was, byte for byte."""
    contents.mkdir()
    run("xar", "-xf", built, cwd=contents)
    first = ["Distribution"] if (contents / "Distribution").exists() else []
    run("xar", "--distribution", "--compression", "gzip", "--no-compress", "Payload$", "-cf", package.resolve(), *first,
        *sorted(p.name for p in contents.iterdir() if p.name not in first), cwd=contents)
    refuse_named(package)


def macos(out: Path, wheel: Path | None, allow_dirty: bool, signing: Signing | None = None,
          released: Path | None = None) -> Path:
    if sys.platform != "darwin":
        raise SystemExit("the macOS package is built on a Mac")
    if signing:
        if allow_dirty or wheel or not released:
            raise SystemExit("only a signed release is signed: --release FOLDER, with no --wheel or --allow-dirty")
        wheel = signing.release_wheel(released)
    arch = platform.machine()
    with tempfile.TemporaryDirectory(prefix=WORK) as folder:
        work = Path(folder).resolve()
        root = work / "root"
        home = root / INSTALL.relative_to("/")
        version = prepared(work, home, f"macos-{arch}", wheel, allow_dirty)
        newer = needs_newer(home, arch, MINIMUM_MACOS)
        if newer:
            raise SystemExit(f"the package says macOS {MINIMUM_MACOS}, and holds:\n  " + "\n  ".join(newer))
        if signing:
            signing.confirm(version)
            signing.programs(home)
            check(home, version, {}, work / "signed")       # again: the hardened runtime can refuse what ran before
        paths = root / "private/etc/paths.d" / FOLDER           # /etc is a link to /private/etc
        paths.parent.mkdir(parents=True)
        paths.write_text(f"{INSTALL}/bin\n", encoding="utf-8")
        component = work / "component.pkg"
        run("pkgbuild", "--root", root, "--identifier", IDENTIFIER, "--version", re.split(r"[^0-9.]", version)[0].strip("."),
            "--install-location", "/", "--ownership", "recommended", "--min-os-version", MINIMUM_MACOS, component)
        distribution = work / "distribution.xml"
        run("productbuild", "--synthesize", "--package", component, distribution)
        text = distribution.read_text(encoding="utf-8")
        text = text.replace("</installer-gui-script>", f"    <title>Cloud Disk Explorer {version}</title>\n"
                            '    <license file="LICENSE" mime-type="text/plain"/>\n'
                            + "".join(f'    <{name} file="installer.png" mime-type="image/png" alignment="bottomleft" scaling="none"/>\n'
                                      for name in ("background", "background-darkAqua")) + "</installer-gui-script>")
        text = re.sub(r'hostArchitectures="[^"]*"', f'hostArchitectures="{arch}"', text)
        distribution.write_text(text, encoding="utf-8")
        resources = work / "resources"
        resources.mkdir()
        shutil.copy2(ROOT / "LICENSE", resources / "LICENSE")
        shutil.copy2(ICON / "installer.png", resources / "installer.png")
        out.mkdir(parents=True, exist_ok=True)
        name = f"CloudDiskExplorer-{version}-macos-{arch}"
        package = work / f"{name}.pkg" if signing else out / f"{name}-unsigned.pkg"
        built = work / "built.pkg"
        run("productbuild", "--distribution", distribution, "--package-path", work, "--resources", resources, built)
        nameless(built, work / "contents", work / "nameless.pkg" if signing else package)
        if not signing:
            return said(package, home, "unsigned: for testing, not for publishing")
        run("productsign", "--sign", signing.installer, "--timestamp", work / "nameless.pkg", package)
        refuse_named(package)
        signing.notarize(package)           # in the work folder until Apple accepts it: a refused one is not left in out
        return said(Path(shutil.copy2(package, out / package.name)), home, "signed, notarized and stapled")


def linux(out: Path, wheel: Path | None, allow_dirty: bool) -> Path:
    if sys.platform != "linux":
        raise SystemExit("the Linux archive is built on Linux")
    arch = platform.machine()
    with tempfile.TemporaryDirectory(prefix=WORK) as folder:
        work = Path(folder).resolve()
        home = work / FOLDER
        version = prepared(work, home, f"linux-{arch}", wheel, allow_dirty)
        out.mkdir(parents=True, exist_ok=True)
        name = f"{FOLDER}-{version}-linux-{arch}"
        package = out / f"{name}.tar.gz"
        archive(home, name, package)
        return said(package, home, "not signed on its own: a release's SHA256SUMS and its signature cover it")


TIMESTAMPS = "http://timestamp.acs.microsoft.com"        # Microsoft's timestamp service for Artifact Signing


class WindowsSigning(SignedRelease):
    """The owner's Azure Artifact Signing, for one run they start, signed in with `az login`: SignTool, Microsoft's
    plugin for it, and the file that names the signing account. The certificates last three days, so every signature
    carries a timestamp, and nothing here pins a certificate."""

    def __init__(self, signtool: Path, dlib: Path, account: Path):
        for path in (signtool, dlib, account):
            if not path.is_file():
                raise SystemExit(f"{path}: no such file")
        self.signtool, self.dlib, self.account = (p.resolve() for p in (signtool, dlib, account))
        named = json.loads(self.account.read_text(encoding="utf-8-sig"))
        if missing := [k for k in ("Endpoint", "CodeSigningAccountName", "CertificateProfileName") if not named.get(k)]:
            raise SystemExit(f"{account} does not give {', '.join(missing)}")
        self.profile = f"{named['CodeSigningAccountName']}, certificate profile {named['CertificateProfileName']}"

    def confirm(self, version: str) -> None:
        self.ask(version, f"This signs Cloud Disk Explorer {version} with the Azure signing account\n  {self.profile}\n"
                          f"from the signed release's\n  {self.source}\nEach signature is one Azure keeps a record of.")

    def sign(self, *files: Path) -> None:
        run(self.signtool, "sign", "/fd", "SHA256", "/tr", TIMESTAMPS, "/td", "SHA256", "/d", "Cloud Disk Explorer",
            "/dlib", self.dlib, "/dmdf", self.account, *files)
        run(self.signtool, "verify", "/pa", "/all", "/tw", *files)

    def programs(self, home: Path) -> None:
        """Every program and library that has no signature: the pinned Python's own too, which come with none. The others
        (Microsoft's vcruntime140.dll) keep their makers'."""
        paths = [p for p in pe_files(home) if not pe_signed(p)]
        for some in (paths[k:k + 50] for k in range(0, len(paths), 50)):
            self.sign(*some)
        print(f"signed {len(paths)} programs and libraries")


def pe_files(home: Path) -> list[Path]:
    """The programs and libraries: Windows PE files, whatever their names end in."""
    out = []
    for path in in_order(home):
        if path.is_file():
            with open(path, "rb") as fh:
                head = fh.read(64)
                if len(head) == 64 and head[:2] == b"MZ":
                    fh.seek(int.from_bytes(head[60:64], "little"))
                    if fh.read(4) == b"PE\0\0":
                        out.append(path)
    return out


def pe_signed(path: Path) -> bool:
    """Whether a PE file holds a signature (its certificate table is not empty); not whether it is a good one."""
    with open(path, "rb") as fh:
        fh.seek(60)
        fh.seek(int.from_bytes(fh.read(4), "little") + 24)
        optional = fh.read(168)
    entry = {b"\x0b\x01": 128, b"\x0b\x02": 144}.get(optional[:2])           # PE32, PE32+: data directory 4
    return entry is not None and any(optional[entry:entry + 8])


def pe_machine(path: Path) -> int:
    with open(path, "rb") as fh:
        fh.seek(60)
        fh.seek(int.from_bytes(fh.read(4), "little") + 4)
        return int.from_bytes(fh.read(2), "little")


def installer_version(version: str) -> str:
    """The three numbers Windows Installer compares: of 0.1.1.dev0 and 0.1.1 alike 0.1.1, so either replaces the other."""
    numbers = [int(n) for n in re.match(r"\d+(?:\.\d+)*", version)[0].split(".")[:3]]
    numbers += [0] * (3 - len(numbers))
    if numbers[0] > 255 or numbers[1] > 255 or numbers[2] > 65535:
        raise SystemExit(f"{version}: Windows Installer takes no version above 255.255.65535")
    return ".".join(map(str, numbers))


# uv writes the path of the Python into its launchers, and set_launcher's zeros over it are as many as it was long. So the folder
# the package is made in has a path of one length on every computer: the longest that a usual one had, for a user name of 20
LEVEL = 80


def level_folder(work: Path) -> Path:
    """A folder in `work`, whose path is LEVEL bytes long in UTF-8. Its name has a space, as many a user's own folder has."""
    short = work / "a folder"
    missing = LEVEL - len(str(short).encode())
    if missing < 0:
        print(f"note: the build's folder has a path of {LEVEL - missing} bytes, more than {LEVEL}: the package will not be the same, byte for "
              "byte, as one made elsewhere. Set TEMP to a shorter folder for that.", file=sys.stderr)
        return short
    return work / ("a folder" + "-" * missing)


def windows(out: Path, wheel: Path | None, allow_dirty: bool, signing: WindowsSigning | None = None,
            released: Path | None = None) -> Path:
    if sys.platform != "win32":
        raise SystemExit("the Windows package is built on Windows")
    if signing:
        if allow_dirty or wheel or not released:
            raise SystemExit("only a signed release is signed: --release FOLDER, with no --wheel or --allow-dirty")
        wheel = signing.release_wheel(released)
    sys.path.insert(0, str(ROOT / "tools"))
    import msi

    arch = WINDOWS_ARCHES[sysconfig.get_platform()]
    with tempfile.TemporaryDirectory(prefix=WORK) as folder:
        work = Path(folder).resolve()
        home = level_folder(work) / FOLDER
        version = prepared(work, home, f"windows-{arch}", wheel, allow_dirty)
        if signing:
            signing.confirm(version)
            signing.programs(home)
            check(home, version, {}, work / "signed")
        name = f"CloudDiskExplorer-{version}-windows-{arch}"
        shown = version if signing else f"{version} (unsigned test build)"      # what Settings > Apps lists, whatever the file is named
        made = msi.write(home, msi.Package("Cloud Disk Explorer", installer_version(version), shown, arch, UPGRADE_CODE, "bin",
                                           "https://github.com/AtomicGaryBusey/CloudDiskExplorer", ICON / "product.ico"),
                         work / f"{name}.msi", work / "msi")
        msi.unpacked(made, work / "again", work / "unpack")
        if tree_digest(work / "again") != tree_digest(home):
            raise SystemExit("the package does not hold the folder it was made from")
        out.mkdir(parents=True, exist_ok=True)
        if signing:
            signing.sign(made)
            return said(Path(shutil.copy2(made, out / made.name)), home, "signed and timestamped")
        return said(Path(shutil.copy2(made, out / f"{name}-unsigned.msi")), home,
                    "NOT SIGNED: for testing, not for publishing. Signing is off unless its owner turns it on (--signtool, "
                    "--sign-dlib, --sign-account)")


def archive(home: Path, name: str, package: Path) -> None:
    """home as one folder `name` in a .tar.gz: owned by root, in one order and with one date, so the same folder
    always makes the same bytes, and nothing says who built it or when."""
    import gzip

    def plain(info: tarfile.TarInfo) -> tarfile.TarInfo:
        info.uid = info.gid = 0
        info.uname = info.gname = "root"
        info.mtime = 0
        info.mode = 0o755 if info.isdir() or info.mode & 0o100 else 0o644
        return info

    with open(package, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as packed, \
            tarfile.open(fileobj=packed, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for path in [home, *in_order(home)]:
            rel = path.relative_to(home)
            tar.add(path, arcname=name if path == home else f"{name}/{rel}", recursive=False, filter=plain)


def mach_o(home: Path) -> list[Path]:
    """The programs and libraries: Mach-O files, or several in one."""
    out = []
    for path in in_order(home):
        if path.is_symlink() or not path.is_file():
            continue
        with open(path, "rb") as fh:
            if fh.read(4) in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
                out.append(path)
    return out


def needs_newer(home: Path, arch: str, oldest: str) -> list[str]:
    """The programs and libraries whose own load commands ask for a later macOS than the package says it runs on."""
    def number(text: str) -> tuple:
        return tuple(int(n) for n in (text + ".0").split(".")[:2])

    out = []
    for path in mach_o(home):
        said = re.search(r"^ *(?:minos|version) (\d+(?:\.\d+)*)$", run("otool", "-arch", arch, "-l", path), re.M)
        if said and number(said[1]) > number(oldest):
            out.append(f"{path.relative_to(home)}: needs macOS {said[1]}")
    return out


def tree_digest(root: Path) -> str:
    h = hashlib.sha256()
    for path in in_order(root):
        st = path.lstat()
        what = os.readlink(path) if path.is_symlink() else sha256(path) if path.is_file() else "folder"
        h.update(f"{path.relative_to(root)}\0{st.st_mode:o}\0{what}\n".encode())
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("platform", choices=["macos", "linux", "windows"])
    ap.add_argument("--out", type=Path, required=True, help="the folder the package goes in")
    ap.add_argument("--wheel", type=Path, help="a cdexp wheel, as from a release (default: built from this commit)")
    ap.add_argument("--allow-dirty", action="store_true", help="package uncommitted changes, for a test")
    ap.add_argument("--release", type=Path, metavar="FOLDER", help="macOS, Windows: the signed release whose wheel is signed")
    ap.add_argument("--sign", metavar="HASH", help="macOS: the Developer ID Application identity (the owner only)")
    ap.add_argument("--sign-installer", metavar="HASH", help="macOS: the Developer ID Installer identity")
    ap.add_argument("--notary-profile", metavar="NAME", help="macOS: notarytool's keychain profile")
    ap.add_argument("--signtool", type=Path, metavar="FILE", help="Windows: SignTool, x64 as its plugin is (the owner only)")
    ap.add_argument("--sign-dlib", type=Path, metavar="FILE", help="Windows: Artifact Signing's plugin, Azure.CodeSigning.Dlib.dll")
    ap.add_argument("--sign-account", type=Path, metavar="FILE", help="Windows: the JSON file that names the signing account")
    args = ap.parse_args()
    apple = (args.sign, args.sign_installer, args.notary_profile)
    azure = (args.signtool, args.sign_dlib, args.sign_account)
    if any(apple) and not (all((*apple, args.release)) and args.platform == "macos"):
        ap.error("--release, --sign, --sign-installer and --notary-profile go together, for macos")
    if any(azure) and not (all((*azure, args.release)) and args.platform == "windows"):
        ap.error("--release, --signtool, --sign-dlib and --sign-account go together, for windows")
    if args.release and not any((*apple, *azure)):
        ap.error("--release is for signing: give the rest of its options, or --wheel for an unsigned package")
    if args.platform == "macos":
        macos(args.out, args.wheel, args.allow_dirty, Signing(*apple) if all(apple) else None, args.release)
    elif args.platform == "windows":
        windows(args.out, args.wheel, args.allow_dirty, WindowsSigning(*azure) if all(azure) else None, args.release)
    else:
        linux(args.out, args.wheel, args.allow_dirty)
    return 0


if __name__ == "__main__":
    sys.exit(main())
