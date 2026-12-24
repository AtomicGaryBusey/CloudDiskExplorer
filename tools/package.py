"""Build cdexp's packaged builds: one download that holds its own Python and its own locked libraries, so a user needs
no Python, venv or pip (docs/strategy/packaged-builds.md).

    python tools/package.py macos --out DIR [--wheel FILE] [--allow-dirty]
    python tools/package.py macos --out DIR --release FOLDER --sign HASH --sign-installer HASH --notary-profile NAME
    python tools/package.py linux --out DIR [--wheel FILE] [--allow-dirty]

each on its own system and for its own processor, make DIR/CloudDiskExplorer-VERSION-macos-ARCH-unsigned.pkg or
DIR/clouddiskexplorer-VERSION-linux-ARCH.tar.gz, and check the copy inside with `cdexp doctor` and the black-box tests
before it is wrapped. They install nothing, and sign nothing without the second line's options. That line takes the
wheel of a signed release that verifies, in a checkout of its commit, signs the programs and the package with the owner's Developer ID certificates (HASH: as `security find-identity -v` lists
them) and sends the package to Apple's notary service. Only the owner runs it: it asks for a typed answer on a terminal,
and stops where there is none.

What goes in is pinned: the interpreter by its SHA-256 (release/interpreters.json), every library by requirements.lock's
hashes, as wheels only. The cdexp wheel is --wheel's, a release's, or else built here from the commit checked out.

The macOS package installs /opt/clouddiskexplorer, and one line in /etc/paths.d, which puts its bin folder on the PATH of new
terminal windows. Nothing goes in /usr/local, whose folders Homebrew owns on Intel Macs. It runs no install script.
The Linux archive is one folder that runs from wherever it is unpacked.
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
import tarfile
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
PINS = ROOT / "release" / "interpreters.json"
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


def built_for(target: str) -> list[str]:
    """uv's option for the oldest system of a target the libraries must run on, whatever machine builds the package."""
    system, _, arch = target.partition("-")
    if system == "linux":
        return ["--python-platform", f"{arch}-{LINUX_BASELINE}"]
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
    # compiled now, since a user cannot write there; with the sources' hashes, not their times, and the installed path
    for old in python.rglob("__pycache__"):
        shutil.rmtree(old)
    run(exe, "-I", "-B", "-m", "compileall", "-f", "-q", "-j", "0", "--invalidation-mode", "unchecked-hash", "-s", home, "-p", INSTALL,
        python / "lib", "-x", r"/(test|tests|lib2to3)/")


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


# Homes that name no one: a container's, and GitHub's machines', where many wheels are built, so their libraries and
# parts lists hold these paths wherever the package is made
NO_ONES_HOMES = ("/root", "/Users/runner", "/home/runner")


def problems(home: Path) -> list[str]:
    """What a package must not hold: a link out of it, a file others can write, this Mac's own paths."""
    out, own = [], [str(ROOT).encode(), str(home).encode()]
    own += [p.name.encode() for p in home.parents if p.name.startswith(WORK)]        # this build's folder, by any path to it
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


def check(home: Path, version: str, stamp: dict, work: Path) -> None:
    """The copy in the package, run as a user runs it: from its launcher, through a link, from another folder."""
    link = work / "bin" / "cdexp"
    link.parent.mkdir(parents=True)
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


def prepared(work: Path, home: Path, target: str, wheel: Path | None, allow_dirty: bool) -> str:
    """The checked folder of a package at `home`; returns cdexp's version. Every platform's package starts here."""
    wheel = wheel or build_wheel(work / "wheel")
    version, stamp = wheel_commit(wheel)
    if not allow_dirty and (not stamp or stamp.get("dirty")):
        raise SystemExit("the wheel is not from a clean commit: commit first, or --allow-dirty for a test")
    print(f"assembling {version} ({stamp.get('commit', 'no commit')[:8]}) for {target}")
    assemble(home, target, wheel)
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


class Signing:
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

    def confirm(self, version: str) -> None:
        """The owner's word for this run, typed on a terminal: a script or a scheduled job has none to type on."""
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise SystemExit("signing asks its owner first, on a terminal: there is none here")
        print(f"This signs Cloud Disk Explorer {version} as\n  {self.names[0]}\n  {self.names[1]}\n"
              f"from the signed release's\n  {self.source}\nand sends the package to Apple's notary service, which keeps a record of it.")
        if input(f"Type {version} to go on: ").strip() != version:
            raise SystemExit("not signed")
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
                            '    <license file="LICENSE" mime-type="text/plain"/>\n</installer-gui-script>')
        text = re.sub(r'hostArchitectures="[^"]*"', f'hostArchitectures="{arch}"', text)
        distribution.write_text(text, encoding="utf-8")
        resources = work / "resources"
        resources.mkdir()
        shutil.copy2(ROOT / "LICENSE", resources / "LICENSE")
        out.mkdir(parents=True, exist_ok=True)
        name = f"CloudDiskExplorer-{version}-macos-{arch}"
        package = work / f"{name}.pkg" if signing else out / f"{name}-unsigned.pkg"
        run("productbuild", "--distribution", distribution, "--package-path", work, "--resources", resources,
            *(("--sign", signing.installer, "--timestamp") if signing else ()), package)
        if not signing:
            return said(package, home, "unsigned: for testing, not for publishing")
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
    ap.add_argument("platform", choices=["macos", "linux"])
    ap.add_argument("--out", type=Path, required=True, help="the folder the package goes in")
    ap.add_argument("--wheel", type=Path, help="a cdexp wheel, as from a release (default: built from this commit)")
    ap.add_argument("--allow-dirty", action="store_true", help="package uncommitted changes, for a test")
    ap.add_argument("--release", type=Path, metavar="FOLDER", help="macOS: the signed release whose wheel is signed")
    ap.add_argument("--sign", metavar="HASH", help="macOS: the Developer ID Application identity (the owner only)")
    ap.add_argument("--sign-installer", metavar="HASH", help="macOS: the Developer ID Installer identity")
    ap.add_argument("--notary-profile", metavar="NAME", help="macOS: notarytool's keychain profile")
    args = ap.parse_args()
    asked = (args.sign, args.sign_installer, args.notary_profile)
    if any((*asked, args.release)) and not (all((*asked, args.release)) and args.platform == "macos"):
        ap.error("--release, --sign, --sign-installer and --notary-profile go together, for macos")
    if args.platform == "macos":
        macos(args.out, args.wheel, args.allow_dirty, Signing(*asked) if all(asked) else None, args.release)
    else:
        linux(args.out, args.wheel, args.allow_dirty)
    return 0


if __name__ == "__main__":
    sys.exit(main())
