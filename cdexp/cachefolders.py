"""The folders of the cache that hold the indexes of local images: of which image each is, and whether it can still be used.

A local image's folder is named by a hash of its files' paths, sizes and times, so an image that was moved, changed or deleted leaves its
folder behind for good: one machine had 29,671 of them. Each folder says since 2026-12-31 which files it is of (RECORD). Of an older one
only its indexes' version tells something: one of an earlier schema is never read again, as the next use of its image builds it anew."""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import stat
import time
from pathlib import Path

RECORD = "image.json"
PREFIX = "local-"
GOING = "deleting-"                         # before the name of a folder being deleted
STATES = {
    "present": "its image is there, unchanged",
    "missing": "a file of its image is not there: deleted, moved, or on a drive that is not connected now",
    "changed": "its image has another size or time now, so this index is not used again",
    "old": "made by an earlier cdexp, which did not record the image; its indexes would be built again at the next use",
    "unknown": "which image it is of is not recorded",
}
CLEARED = ("missing", "changed", "old")     # the states that can be cleared
RECENT = 3600.0                             # seconds: a folder written to since is left, as a cdexp can be at work in it


def record(folder: Path, source: str, files: list) -> None:
    """Write into `folder` which image it is of: the source as it was named, and its files as [path, size, time in ns]. Not being
    able to is no reason to stop."""
    place = Path(folder) / RECORD
    if not files or recorded(folder):
        return
    part = place.with_name(f"{RECORD}.{os.getpid()}.part")
    with contextlib.suppress(OSError):
        # (a source with an address in it can hold a secret)
        part.write_text(json.dumps({"source": None if "://" in source else source, "files": files}), encoding="utf-8")
        os.replace(part, place)


def recorded(folder: Path) -> tuple[str | None, list[tuple[str, int, int]]] | None:
    """(the source, its files) as the folder's record gives them; None where there is none that can be read."""
    try:
        said = json.loads((Path(folder) / RECORD).read_text(encoding="utf-8"))
        files = [(str(path), int(size), int(when)) for path, size, when in said["files"]]
        return said["source"] if isinstance(said["source"], str) else None, files
    except (OSError, ValueError, TypeError, KeyError):
        return None


def _state(folder: Path) -> tuple[str, str | None, list[str]]:
    """(state, source, the files that are not as they were) of a local image's folder."""
    said = recorded(folder)
    if said is None:
        return ("old" if _outdated(folder) else "unknown"), None, []
    source, files = said
    gone, other = [], []
    for path, size, when in files:
        try:
            now = os.stat(path)
        except (OSError, ValueError):
            gone.append(path)
            continue
        if (now.st_size, now.st_mtime_ns) != (size, when):
            other.append(path)
    return ("missing", source, gone) if gone else ("changed", source, other) if other else ("present", source, [])


def _outdated(folder: Path) -> bool:
    """Whether the folder has indexes, and each is of an earlier schema."""
    from .index import SCHEMA_VERSION

    indexes = sorted(folder.glob("index-*.sqlite"))
    for path in indexes:
        try:
            with contextlib.closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)) as db:
                row = db.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()
            if row is None or int(row[0]) >= int(SCHEMA_VERSION):
                return False
        except (sqlite3.Error, ValueError, TypeError):
            return False
    return bool(indexes)


def _measure(folder: str | Path) -> tuple[int, float]:
    """(the bytes of its files, when it was last written to: a file of it, or the list of names of a folder, so that a new empty folder counts)."""
    size, last = 0, 0.0
    for inside, _, names in os.walk(folder):
        with contextlib.suppress(OSError):
            last = max(last, os.lstat(inside).st_mtime)
        for name in names:
            with contextlib.suppress(OSError):
                held = os.lstat(os.path.join(inside, name))
                size, last = size + held.st_size, max(last, held.st_mtime)
    return size, last


def survey(root: Path) -> list[dict]:
    """Each local image's folder under `root`, the largest first."""
    found = []
    try:
        entries = [entry for entry in os.scandir(root) if entry.name.startswith(PREFIX) and entry.is_dir(follow_symlinks=False)]
    except FileNotFoundError:
        return []
    for entry in entries:
        size, last = _measure(entry.path)
        state, source, files = _state(Path(entry.path))
        found.append({"folder": entry.name, "state": state, "source": source, "files": files, "bytes": size, "written": last})
    return sorted(found, key=lambda row: (-row["bytes"], row["folder"]))


def totals(rows: list[dict]) -> list[dict]:
    """How many folders of a survey are of each state, and their size."""
    return [{"state": state, "meaning": meaning, "folders": sum(row["state"] == state for row in rows),
             "bytes": sum(row["bytes"] for row in rows if row["state"] == state), "can_be_cleared": state in CLEARED}
            for state, meaning in STATES.items()]


def _is_folder(path: Path) -> bool:
    """A folder itself, and no link to one: on Windows a junction is none of Python's symbolic links."""
    try:
        found = path.lstat()
    except OSError:
        return False
    return stat.S_ISDIR(found.st_mode) and not getattr(found, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT


def _half_deleted(root: Path) -> list[Path]:
    return sorted(Path(root).glob(f"{GOING}{PREFIX}*"))


def leftovers(root: Path) -> list[str]:
    """The names under `root` that are like those of folders being deleted. After clear(): what it could not remove, or what is no folder."""
    return [path.name for path in _half_deleted(root)]


def clear(root: Path, rows: list[dict], now: float | None = None) -> tuple[list[dict], list[dict]]:
    """Delete these folders of a survey; (deleted, left). Each is looked at again first: an image can be back since, or the
    folder in use. One written to within RECENT is left. A folder takes another name before it is deleted: Windows refuses that while a file in it is open, so that none
    is deleted in part. One that could not be removed whole counts as left, and leftovers() has its new name."""
    from .winpath import remove_tree

    now = time.time() if now is None else now
    gone, left = [], []
    for cut_short in _half_deleted(root):       # by a cdexp that was stopped in the middle. cdexp makes no such file or link: it stays
        if _is_folder(cut_short):
            remove_tree(cut_short)
    for row in rows:
        folder = Path(root) / row["folder"]
        again = _state(folder)[0] if _is_folder(folder) else None
        if again != row["state"] or again not in CLEARED or now - _measure(folder)[1] < RECENT:
            left.append(row)
            continue
        going = folder.with_name(GOING + folder.name)
        try:
            os.rename(folder, going)
        except OSError:
            left.append(row)
            continue
        (left if remove_tree(going) else gone).append(row)
    return gone, left
