"""Installs a Windows package on THIS computer for the user who runs it, over an older version of itself, checks the
result as they would use it, removes it, and looks for anything left behind. For a clean machine, or
one whose owner has agreed; it refuses one that already has the package.

    python tools/package_install_check_windows.py FILE.msi          says what it would change, and changes nothing
    python tools/package_install_check_windows.py FILE.msi --install "Cloud Disk Explorer"

The program's name has to be typed, and it is looked at twice, where the options are read and where Windows Installer is
started, so that no one changed line installs anything. No administrator is needed, and none is asked for. The Python
that runs it is not the package's.
"""

from __future__ import annotations

import argparse
import ctypes
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import winreg
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import msi  # noqa: E402
import package  # noqa: E402

NAME = "Cloud Disk Explorer"
HOME = Path(os.environ["LOCALAPPDATA"]) / "Programs" / NAME.replace(" ", "")
IMAGE = ROOT / "tests" / "fixtures" / "fat16-zip.img.gz"         # a FAT16 volume that holds /loot.zip
CHANGES = f"""\
On this computer, for this user only, and undone again at the end:
  - the folder {HOME} (made, replaced once, removed)
  - this user's PATH (HKEY_CURRENT_USER\\Environment): the package's bin folder added at its end, and taken out
    (Windows Installer leaves out a `;` that stood at its end, which names no folder)
  - Windows Installer's own records of an installed program: under HKEY_CURRENT_USER\\Software\\Microsoft, under
    HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData, and a copy of the package in
    {os.environ['SystemRoot']}\\Installer (written by the Windows Installer service, not by this script)
  - entries in the Application event log, which stay, and a restore point if Windows makes them for installs
  - a temporary folder for the logs, the test image, and cdexp's configuration and cache
It installs a made-up version 0.0.1 first, then the package over it, tries the older one again (which must be refused),
and removes the package. No administrator, no restart, no other program's settings."""


def fail(why: str) -> None:
    raise SystemExit(f"FAIL: {why}")


def msiexec(agreed: str | None, log: Path, *args) -> int:
    """Windows Installer with no window; its exit code. 3010 is a restart wanted, which is a failure here. Nothing else
    here starts it, and it is started only for someone who typed the program's name (`agreed`)."""
    if agreed != NAME:
        fail("Windows Installer is not started: no one agreed to it")
    done = subprocess.run([msi._system("msiexec.exe"), *map(str, args), "/qn", "/norestart", "/l*v", str(log)])
    return done.returncode


def installed() -> list[str]:
    """The product codes of every version of this program that is installed."""
    fn = ctypes.WinDLL("msi").MsiEnumRelatedProductsW
    fn.argtypes, fn.restype = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_wchar_p], ctypes.c_uint32
    out, code = [], ctypes.create_unicode_buffer(39)
    while not (answer := fn(package.UPGRADE_CODE, 0, len(out), code)):
        out.append(code.value)
    if answer != msi.NO_MORE_ITEMS:
        fail(f"Windows Installer does not say what is installed ({answer})")
    return out


def keys(root: int, path: str) -> list[str]:
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            return [winreg.EnumKey(key, k) for k in range(winreg.QueryInfoKey(key)[0])]
    except FileNotFoundError:
        return []


def environment() -> dict[str, tuple]:
    """This user's own variables as they are stored: {name: (text, its registry type)}."""
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
        rows = [winreg.EnumValue(key, k) for k in range(winreg.QueryInfoKey(key)[1])]
    return {name: (value, kind) for name, value, kind in rows}


def changed(before: dict[str, tuple], after: dict[str, tuple]) -> list[str]:
    """The variables that are not as they were. Windows Installer takes the `;` at the end of a PATH away when it takes a
    folder out (Windows 11, 2026-12-29): that names no folder, and is no change."""
    def shown(rows: dict, name: str):
        value, kind = rows.get(name, (None, None))
        return (value.removesuffix(";") if name.lower() == "path" and isinstance(value, str) else value), kind
    return sorted(name for name in before.keys() | after.keys() if shown(before, name) != shown(after, name))


def state() -> dict[str, set[str]]:
    """Every place an installed package leaves a mark, by the names in it."""
    out = {f"HKCU\\{path}": set(keys(winreg.HKEY_CURRENT_USER, path)) for path in (
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall", r"Software\Microsoft\Installer\Products",
        r"Software\Microsoft\Installer\Features", r"Software\Microsoft\Installer\UpgradeCodes")}
    users = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData"
    for n, user in enumerate(keys(winreg.HKEY_LOCAL_MACHINE, users)):
        for kind in ("Products", "Components"):
            out[f"HKLM Installer\\UserData, account {n}, {kind}"] = set(keys(winreg.HKEY_LOCAL_MACHINE, rf"{users}\{user}\{kind}"))
    cached = Path(os.environ["SystemRoot"]) / "Installer"
    out["the Windows Installer folder"] = {p.name for p in cached.iterdir() if p.suffix.lower() == ".msi"}
    out[str(HOME.parent)] = {p.name for p in HOME.parent.iterdir()} if HOME.parent.exists() else set()
    return out


def terminal_path() -> str:
    """The PATH a new terminal gets: the computer's, then the user's."""
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment") as key:
        system = winreg.QueryValueEx(key, "Path")[0]
    user = next((value for name, (value, _) in environment().items() if name.lower() == "path"), "")
    return winreg.ExpandEnvironmentStrings(f"{system};{user}")


def older(work: Path, arch: str) -> Path:
    """A made-up version 0.0.1, with a file the new one does not have."""
    home = work / "old"
    (home / "bin").mkdir(parents=True)
    (home / "bin" / "cdexp.exe").write_bytes(b"not a program")
    (home / "only-in-the-old-version" / "deep").mkdir(parents=True)
    (home / "only-in-the-old-version" / "deep" / "file.txt").write_text("old\n", encoding="ascii")
    return msi.write(home, msi.Package(NAME, "0.0.1", "0.0.1", arch, package.UPGRADE_CODE, "bin"), work / "old.msi", work / "msi")


def check(new: Path, work: Path, agreed: str | None) -> None:
    properties = msi.unpacked(new, work / "unpacked", work / "unpack")
    with msi.Database(new) as db:
        arch = "arm64" if str(db.summary()[7]).startswith("Arm64") else "x64"
    old = older(work, arch)
    before, variables = state(), environment()
    (work / "environment-before.json").write_text(json.dumps(variables), encoding="utf-8")
    image = work / "test.img"
    image.write_bytes(gzip.decompress(IMAGE.read_bytes()))

    print("== an older version, with a file the new one does not have")
    if code := msiexec(agreed, work / "1-old.log", "/i", old):
        fail(f"the older version did not install ({code}: {work / '1-old.log'})")
    if not (HOME / "only-in-the-old-version" / "deep" / "file.txt").exists():
        fail("the older version is not there")

    print("== the package, over it")
    if code := msiexec(agreed, work / "2-new.log", "/i", new):
        fail(f"the package did not install ({code}: {work / '2-new.log'})")
    if installed() != [properties["ProductCode"]]:
        fail(f"Windows lists {len(installed())} versions, not the new one alone")
    if package.tree_digest(HOME) != package.tree_digest(work / "unpacked"):
        fail("the installed files are not the package's, or one of the older version's was left")

    print("== a new terminal finds and runs it")
    env = {k: v for k, v in os.environ.items() if k.upper() != "PATH" and not k.startswith(("CDEXP_", "PYTHON"))}
    env |= {"PATH": terminal_path(), "CDEXP_CONFIG": str(work / "config"), "CDEXP_CACHE": str(work / "cache")}
    found = shutil.which("cdexp", path=env["PATH"])
    if not found or Path(found) != HOME / "bin" / "cdexp.exe":
        fail(f"a new terminal finds cdexp at {found}")
    shown = properties["ProductName"].removeprefix(f"{NAME} ").split(" (")[0]          # an unsigned build says so there
    for args, wanted in ((["--version"], re.escape(shown)), (["doctor"], r"\d+ ok"), (["ls", image, "/"], r"^loot\.zip$")):
        done = subprocess.run([found, *map(str, args)], env=env, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, encoding="utf-8", errors="replace")
        print(f"$ cdexp {args[0]}\n{done.stdout.strip()}")
        if done.returncode or not re.search(wanted, done.stdout, re.M):
            fail(f"cdexp {args[0]}: exit {done.returncode}, or not the answer expected")
    if package.tree_digest(HOME) != package.tree_digest(work / "unpacked"):
        fail("running cdexp changed the installed files")

    print("== the older version again, which the newer one refuses")
    if msiexec(agreed, work / "3-older.log", "/i", old) != 1603:
        fail("an older version was not refused")
    if installed() != [properties["ProductCode"]] or package.tree_digest(HOME) != package.tree_digest(work / "unpacked"):
        fail("the refused older version changed what is installed")

    print("== removed, as Settings > Apps does it")
    if code := msiexec(agreed, work / "4-remove.log", "/x", properties["ProductCode"]):
        fail(f"the removal failed ({code}: {work / '4-remove.log'})")
    if HOME.exists():
        fail(f"{HOME} is still there: {[str(p.relative_to(HOME)) for p in HOME.rglob('*')][:5]}")
    left = {where: sorted(names - before.get(where, set())) for where, names in state().items()}
    if left := {where: names[:5] for where, names in left.items() if names}:
        fail(f"left behind (or another program was installed meanwhile): {left}")
    if other := changed(variables, environment()):
        fail(f"this user's variables are not as they were: {other} (before: {work / 'environment-before.json'})")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("package", type=Path)
    ap.add_argument("--install", metavar="NAME", help=f'do it, if NAME is "{NAME}": without this, only say what would change')
    args = ap.parse_args()
    print(CHANGES)
    if args.install != NAME:
        print(f'Nothing was changed: --install "{NAME}" does it.')
        return 0 if args.install is None else 2
    if HOME.exists() or installed():
        fail(f"{NAME} is installed here already: not a clean computer")
    work = Path(tempfile.mkdtemp(prefix="cdexp-install-check-")).resolve()
    try:
        check(args.package.resolve(), work, args.install)
    except BaseException:
        for code in installed():                # there was none before this began
            msiexec(args.install, work / "undo.log", "/x", code)
        print(f"the logs, and this user's variables as they were: {work}", file=sys.stderr)
        raise
    shutil.rmtree(work)
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
