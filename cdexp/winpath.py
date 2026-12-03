"""Paths Windows opens whatever LongPathsEnabled says: a path of 240 UTF-16 units or more in its extended form
(`\\\\?\\`), for files, folders and SQLite databases. Elsewhere, paths as they are. Kept apart from files.py so the
index, the GUI's state and the hash sets can use it without importing the file readers."""

import os
from pathlib import Path
from urllib.parse import quote

LONG_PATH = 240     # Windows: CreateDirectoryW's limit is 248 characters (MAX_PATH less an 8.3 name), CreateFileW's 259


ROOT_LONG = 120     # a cache or configuration folder this deep is given extended from the start (root)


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
