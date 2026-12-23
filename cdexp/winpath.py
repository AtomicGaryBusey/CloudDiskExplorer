"""Paths Windows opens whatever LongPathsEnabled says: a path of 240 UTF-16 units or more in its extended form
(`\\\\?\\`), for files, folders and SQLite databases. Elsewhere, paths as they are. Kept apart from files.py so the
index, the GUI's state and the hash sets can use it without importing the file readers."""

import ntpath
import os
import sys
from pathlib import Path
from urllib.parse import quote

LONG_PATH = 240     # Windows: CreateDirectoryW's limit is 248 characters (MAX_PATH less an 8.3 name), CreateFileW's 259


ROOT_LONG = 120     # a cache or configuration folder this deep is given extended from the start (root)



def on_windows() -> bool:
    """Whether this runs on Windows: the platform layer's answer, for code outside it (tests/test_platform_layer.py),
    read when called, so a test that sets sys.platform is followed."""
    return sys.platform == "win32"


def _attributes(path: str) -> int:
    """GetFileAttributesW: 0xFFFFFFFF where there is no such file or stream."""
    import ctypes
    from ctypes import wintypes

    ask = ctypes.WinDLL("kernel32", use_last_error=True).GetFileAttributesW
    ask.argtypes, ask.restype = [wintypes.LPCWSTR], wintypes.DWORD
    return ask(path)


def exists(path, windows: bool | None = None, attributes=_attributes) -> bool:
    """os.path.exists, for a path someone gave that may be a disk and its volume (x.vhd:1@vss2). On Windows that text
    names a stream of x.vhd, and os.stat (Python 3.12 and later, on Windows 11 24H2 and later) can say that a stream
    is there that is not, for some files and not others (the Windows x64 session, 2026-12-23): such a path counts
    only where GetFileAttributesW finds it too. `windows` and `attributes` are for the tests."""
    if not os.path.exists(path):
        return False
    if not (sys.platform == "win32" if windows is None else windows):
        return True
    return ":" not in ntpath.splitdrive(str(path))[1] or attributes(str(path)) != 0xFFFFFFFF


def _extended(path: str, abspath=os.path.abspath, limit: int = LONG_PATH) -> str:
    r"""`path` as a Windows extended-length path (`\\?\C:\...`, `\\?\UNC\server\share\...`) when it is LONG_PATH
    characters or more: Windows then opens it whatever LongPathsEnabled says (off by default). Such a path is taken
    as given, with no `/` or `..` resolved, so it is made absolute and normalised first."""
    if path.startswith("\\\\?\\"):
        return path
    full = abspath(path)         # a short relative path under a deep current folder is long too
    if len(full.encode("utf-16-le", "surrogatepass")) // 2 < limit:   # Windows counts UTF-16 units: an emoji is 2
        return path
    path = full
    if path.startswith("\\\\"):
        return "\\\\?\\UNC\\" + path[2:]
    return "\\\\?\\" + path


def roots(windows: bool | None = None, isdir=os.path.isdir) -> list[str]:
    """The tops of this computer's file trees: "/" alone, or on Windows each drive letter that is there now. A
    drive's top has no parent folder, so a folder list (the GUI's, for a case folder) offers the other drives by
    name. `windows` and `isdir` are for the tests."""
    if not (sys.platform == "win32" if windows is None else windows):
        return ["/"]
    return [f"{letter}:\\" for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ" if isdir(f"{letter}:\\")]


HIDDEN_AND_SYSTEM = 0x2 | 0x4       # FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM


def offered(entry) -> bool:
    """Whether a folder list offers this os.DirEntry: not Windows' own hidden system folders ($Recycle.Bin, System
    Volume Information, Recovery) nor a junction ("Documents and Settings", which cannot be listed). Elsewhere there
    are no such attributes and every entry is offered. An entry that cannot be asked is offered: the list names
    what is there."""
    try:
        attributes = getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0)
        junction = getattr(entry, "is_junction", lambda: False)()
    except OSError:
        return True
    return not junction and attributes & HIDDEN_AND_SYSTEM != HIDDEN_AND_SYSTEM


def io_path(path) -> Path:
    """The path to open, make or remove `path` by: on Windows, a long one in its extended form (_extended); anywhere
    else, and for a short one, `path` itself. What is shown and recorded (the manifest's `output`) stays `path`."""
    if os.name != "nt":
        return Path(path)
    return Path(_extended(str(path)))


def root(path) -> Path:
    """A folder cdexp keeps its own files under (the cache, the configuration): on Windows, one ROOT_LONG characters
    deep or more in its extended form, so every path made below it is extended too, whoever makes it (mkdir, the
    page cache, records), without each call having to remember. Folder by folder fixes kept missing one: the
    per-disk cache folder's mkdir failed under a 223-character CDEXP_CACHE (Windows 11 ARM64, 2026-12-03). A
    shallower folder, and any folder elsewhere, is returned as it is: messages then show ordinary paths."""
    if os.name != "nt":
        return Path(path)
    return Path(_extended(str(path), limit=ROOT_LONG))


def tree_path(path) -> Path:
    """The path to walk or remove a whole folder by (shutil.rmtree, os.walk, copytree): on Windows always in its
    extended form, however short. io_path extends a path only when it is long itself, which is right for opening
    one file and wrong for a walk: the paths the walk makes below a 171-character folder pass 260 characters as
    plain ones, and rmtree with ignore_errors left 28 of them behind, silently (Windows 11 ARM64, 2026-12-03)."""
    if os.name != "nt":
        return Path(path)
    return Path(_extended(str(path), limit=0))


def remove_tree(path) -> list[str]:
    """Remove a folder and everything in it, the way a clean-up should on every platform; returns what could not
    be removed (path: reason), empty when all of it went. By the folder's long-path form (tree_path), and past
    read-only files: Windows refuses to delete a file marked read-only, which git's object files are, so a plain
    rmtree with ignore_errors left the .git folders of the tests' repositories behind in each run's temporary
    folder (Windows 11 x64, 2026-12-03). A file that will not go is made writable, its folder too, and tried again."""
    import shutil
    import stat
    import sys

    left: list[str] = []

    def again(function, target, error):
        try:
            os.chmod(os.path.dirname(target) or ".", stat.S_IRWXU)
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD | (stat.S_IEXEC if os.path.isdir(target) else 0))
            function(target)
        except OSError as exc:
            left.append(f"{target}: {exc}")

    target = tree_path(path)
    if not os.path.lexists(target):
        return left
    if sys.version_info >= (3, 12):
        shutil.rmtree(target, onexc=again)
    else:                       # 3.10 and 3.11: onerror, with the exception as exc_info
        shutil.rmtree(target, onerror=lambda function, where, info: again(function, where, info[1]))
    return left


def sqlite_path(path) -> str:
    """What sqlite3.connect takes for the database file `path`: its extended form when long on Windows (SQLite's
    Windows VFS hands the name to CreateFileW, which refuses 260 characters or more otherwise: "unable to open database
    file" for an index under a deep cache, Windows 11 ARM64, 2026-12-02)."""
    return str(io_path(path))


def sqlite_uri(path, query: str) -> str:
    """A `file:` URI for sqlite3.connect(..., uri=True), with `query` (such as "mode=ro"). The path is quoted, so a
    `?`, `#` or `%` in a folder's name is not read as the URI's query or an escape; on Windows a long path is given
    in its extended form, its `?` quoted too."""
    full = str(io_path(Path(path).resolve()))
    if os.name == "nt" and full.startswith("\\\\?\\"):
        return "file:" + quote(full, safe="/\\:") + "?" + query
    return Path(full).as_uri() + "?" + query


BATCH = (".BAT", ".CMD")        # run by cmd.exe, which reads their arguments as commands


MAX_BATCH = 64 * 1024                 # bytes of a CLI's batch file read to see what it runs


def cli_command(name: str, environ=None, windows: bool | None = None) -> list[str] | None:
    """The command that runs the Azure CLI ("az") or the Google Cloud CLI ("gcloud"), with no batch file: the program
    itself where it is one, else (on Windows, where both are batch files, az.cmd and gcloud.cmd) the CLI's own Python
    entry point, found beside its batch file, as that file runs it (the Windows first-class item of 2026-12-04):

    - az: the Azure CLI's ..\\python.exe with `-IBm azure.cli`, taken only when az.cmd itself runs `azure.cli`;
    - gcloud: the Cloud SDK's bundled ..\\platform\\bundledpython\\python.exe with ..\\lib\\gcloud.py.

    None when neither is there. The batch file is read, never run: cmd.exe would read arguments as commands."""
    def look(**kw):
        return program(name, **kw) if environ is None and windows is None else program(name, environ, windows, **kw)

    found = look()
    if found is not None:
        return [found]
    script = look(scripts=True)
    return None if script is None else script_entry(name, script, environ, windows)


def script_entry(name: str, script: str, environ=None, windows: bool | None = None) -> list[str] | None:
    """The entry point a CLI's batch file (`script`, az.cmd or gcloud.cmd) runs, without the batch file (cli_command),
    or None when it is not the layout and text of the CLI's own installer. gcloud.cmd's interpreter is chosen as that
    file chooses it (the RTX ARM64 session's reading of SDK 594, 2026-12-11): CLOUDSDK_PYTHON when set, else the SDK's
    bundled Python, else the first `python` on the PATH that is not the Microsoft Store's stub (the ARM64 SDK bundles
    none); with -S, as gcloud.cmd passes it, unless CLOUDSDK_PYTHON_SITEPACKAGES is set."""
    environ = os.environ if environ is None else environ
    folder = os.path.dirname(script)
    try:
        with open(script, "rb") as fh:
            text = fh.read(MAX_BATCH).decode("utf-8", "replace")
    except OSError:
        return None
    if name == "az":
        python = os.path.normpath(os.path.join(folder, "..", "python.exe"))
        if os.path.isfile(python) and "azure.cli" in text:
            return [python, "-IBm", "azure.cli"]
    elif name == "gcloud":
        root = os.path.normpath(os.path.join(folder, ".."))
        entry = os.path.join(root, "lib", "gcloud.py")
        if not (os.path.isfile(entry) and "gcloud.py" in text):
            return None
        python = _gcloud_python(root, environ, windows)
        if python is not None:
            return [python, *([] if environ.get("CLOUDSDK_PYTHON_SITEPACKAGES") else ["-S"]), entry]
    return None


def _gcloud_python(root: str, environ, windows) -> str | None:
    """The Python gcloud.cmd would run (script_entry). A CLOUDSDK_PYTHON that is not an absolute path to a program
    file is not taken (it would be searched for, the current folder first); a PATH entry in WindowsApps is passed
    over, as the Store's python.exe there is a stub that offers to install Python."""
    chosen = (environ.get("CLOUDSDK_PYTHON") or "").strip().strip('"')
    if chosen:
        ok = os.path.isabs(chosen) and os.path.isfile(chosen) and os.path.splitext(chosen)[1].upper() not in BATCH
        return chosen if ok else None
    bundled = os.path.join(root, "platform", "bundledpython", "python.exe")
    if os.path.isfile(bundled):
        return bundled
    path = os.pathsep.join(entry for entry in (environ.get("PATH") or "").split(os.pathsep)
                           if "windowsapps" not in entry.lower())
    return program("python", {**environ, "PATH": path}, windows)


def program(name: str, environ=None, windows: bool | None = None, scripts: bool = False) -> str | None:
    """A program on the PATH, as an absolute path, or None. On Windows, never one found only in the current folder:
    shutil.which (as CreateProcess) looks there first, so a git.exe or 7z.exe in the folder cdexp was started from (an
    export of evidence) would run in place of the real one (the commit security review of doctor, 2026-12-04). A
    current folder that is itself on the PATH still counts. Callers run the path returned, never the bare name, so
    Windows' own search is not asked either. On Windows a batch file (.bat, .cmd) is returned only with `scripts`:
    run with arguments, cmd.exe reads them as commands (a `&` in one starts another), so no caller runs one (the commit
    security review of 50226834: az and gcloud are az.cmd and gcloud.cmd there)."""
    import shutil

    environ = os.environ if environ is None else environ
    windows = os.name == "nt" if windows is None else windows
    if not windows:
        found = shutil.which(name, path=environ.get("PATH"))
        return os.path.abspath(found) if found else None
    # Not shutil.which: on Windows it looks in the current folder even when given one folder to search, so a planted
    # copy there would hide the real one. Each absolute PATH entry is looked in directly, with PATHEXT's endings.
    endings = [e for e in (environ.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD").split(";") if e]
    if not scripts:
        endings = [e for e in endings if e.upper() not in BATCH]
        if os.path.splitext(name)[1].upper() in BATCH:
            return None
    names = [name] if os.path.splitext(name)[1].upper() in (e.upper() for e in endings) else \
        [name + e for e in endings]
    for folder in (environ.get("PATH") or "").split(os.pathsep):
        folder = folder.strip().strip('"')
        if not folder or not os.path.isabs(folder):
            continue                        # an empty or relative entry means the current folder: not taken
        for candidate in names:
            path = os.path.join(folder, candidate)
            if os.path.isfile(path):
                return os.path.abspath(path)
        # Windows matches a program's name whatever its case, and PATHEXT's endings are upper case while files are
        # mostly lower: where the folder itself tells case apart (a case-sensitive directory on Windows, or these
        # rules run elsewhere), the folder's own names are matched without regard to case (found by the Linux
        # ARM64 run of stable-20261204: prog.EXE was looked for, prog.exe was there)
        try:
            listed = {entry.casefold(): entry for entry in sorted(os.listdir(folder), reverse=True)}
        except OSError:
            continue
        for candidate in names:
            actual = listed.get(candidate.casefold())
            if actual and os.path.isfile(os.path.join(folder, actual)):
                return os.path.abspath(os.path.join(folder, actual))
    return None
