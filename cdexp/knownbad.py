"""The files of a saved disk that a hash-set job of the GUI, or `cdexp hashset`, matched to a known-bad set, kept for the GUI.

The GUI asks before it shows or downloads such a file. In memory alone, the marks were gone with the server, and a person who opened
the disk again was shown the file with no question. One file for each saved disk, CONFIG/known-bad/DIGEST.json: for each volume the
paths and the SHA-256 of the contents that matched, with the sets' names, and how much of which index build was looked up. It has the
digest of the evidence that the disk's name stands for, as the saved keys have: a new access link for the same snapshot changes nothing,
and under a name that was given to another disk since (`cdexp add`, with no GUI running), nothing of it is taken. A disk that is open in
memory only is written nowhere, and so are its marks. Removing the disk removes them.

A file that is there and cannot be read is never taken for one that is not: the GUI then asks about every file of the disk."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import NamedTuple

from . import cli, private

COMPARED = ("no", "part", "live", "all")        # how much of a volume was looked up in a known-bad hash set, least first


class Marks(NamedTuple):
    build: str | None               # the index build that was read
    compared: str                   # COMPARED
    files: dict[str, str]           # {path: the sets that matched}
    contents: dict[str, str]        # {SHA-256: the sets that matched}


def _file(name: str) -> Path:
    return cli.CONFIG / "known-bad" / (hashlib.sha256(name.encode("utf-8", "surrogatepass")).hexdigest()[:32] + ".json")


class Unread(Exception):
    """A disk's marks are there and could not be read. `lasting`: to try again does not help."""

    def __init__(self, why: str, lasting: bool):
        super().__init__(why)
        self.lasting = lasting


class Found:
    """What the rows of a hash-set run mark: gathered while they pass, as a run is read once."""

    def __init__(self):
        self.files: dict[str, str] = {}
        self.contents: dict[str, str] = {}
        self.whole = False              # every row was seen

    def seen(self, rows):
        for row in rows:
            if row.get("verdict") == "known-bad" and row.get("path"):
                sets = str(row.get("sets") or "a known-bad hash set")
                self.files[str(row["path"])] = sets
                if row.get("sha256"):
                    self.contents[row["sha256"]] = sets
            yield row
        self.whole = True


def state(name: str) -> tuple[int, int, int] | None:
    """What tells that another process has written a disk's marks since; None where there are none."""
    try:
        held = _file(name).stat()
    except OSError:
        return None
    return held.st_mtime_ns, held.st_size, held.st_ino


def evidence(name: str) -> str | None:
    """The digest of what a saved disk's name stands for; None for a disk that is not saved, and Unread where that cannot be told now (a
    link kept in a file that is not there)."""
    if name not in cli._load_sources():
        return None
    found = cli._key_binding(name)
    if found is None:
        raise Unread("what the disk's name stands for cannot be told now", lasting=False)
    return found


def _packed(marks: Marks) -> dict:
    sets = sorted({*marks.files.values(), *marks.contents.values()})     # a few texts, and up to millions of files
    place = {text: n for n, text in enumerate(sets)}
    return {"build": marks.build, "compared": marks.compared, "sets": sets,
            "files": {path: place[text] for path, text in marks.files.items()},
            "contents": {sha256: place[text] for sha256, text in marks.contents.items()}}


def _unpacked(held: dict) -> Marks:
    sets = held["sets"]
    if held["compared"] not in COMPARED or not all(isinstance(text, str) for text in sets):
        raise ValueError("not as it was written")
    return Marks(held["build"], held["compared"], {path: sets[n] for path, n in held["files"].items()},
                 {sha256: sets[n] for sha256, n in held["contents"].items()})


def recall(name: str) -> dict[str, Marks]:
    """{volume: its marks} of a saved disk, {} where none were kept for this evidence; Unread where that is not known."""
    try:
        held = private.load(_file(name))
        if not held and isinstance(held, dict) and not _file(name).exists():
            return {}
        if held["source"] != evidence(name):
            return {}
        return {label: _unpacked(marks) for label, marks in held["volumes"].items()}
    except OSError as exc:
        raise Unread(exc.strerror or type(exc).__name__, lasting=False) from None
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        raise Unread("the file is damaged", lasting=True) from None


def keep(name: str, label: str, marks: Marks, source: str | None,
         seen: tuple[int, int, int] | None = None) -> tuple[int, int, int] | None:
    """Keep a volume's marks, with those that another GUI kept since. `source`: the evidence() that they were found in. OSError where they
    cannot be written, and Unread where those that are there cannot be read (they are not written over), or the name stands for another
    disk now. `seen`: the state() of what the caller has read. Returns the state() that it can take as read: the new one, or still `seen`
    where another process had written more since, which the caller has not read."""
    if source is None:
        return seen
    path = _file(name)
    private.mkdir(path.parent)
    with private._one_at_a_time(path.parent):           # another GUI's marks, kept between the reading and the writing, would be lost
        if source != evidence(name):
            raise Unread("the disk's name was given to another one", lasting=False)
        there, others = state(name), recall(name)
        others[label] = joined(others.get(label), marks)
        private.write_text(path, json.dumps({"source": source, "volumes": {one: _packed(held) for one, held in others.items()}}))
        return state(name) if there == seen else seen


def joined(before: Marks | None, marks: Marks) -> Marks:
    """A volume's marks, with earlier ones of it. How much was looked up is of one index build: the later one's."""
    if before is None:
        return marks
    most = max(before.compared, marks.compared, key=COMPARED.index) if before.build == marks.build else marks.compared
    return Marks(marks.build, most, {**before.files, **marks.files}, {**before.contents, **marks.contents})


def forget(name: str) -> None:
    path = _file(name)
    try:
        if path.exists():
            with private._one_at_a_time(path.parent):
                path.unlink(missing_ok=True)
    except OSError:         # (open in another program, on Windows) what is left is for this name and address only
        pass
