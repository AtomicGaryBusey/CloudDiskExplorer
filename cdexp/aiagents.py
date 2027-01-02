"""Which AI agents and AI apps a volume has, or had, and for which account (`cdexp ai-agents`), from the index alone: names, sizes and
times. No file is opened, so no text of a conversation and no key can be in a row. The places are in aiplaces.py.

A place is found by the last name in it that is written out, wherever it is: under an account's folder, in that of an older installation, or in a
copied profile. `.claude` and `.cursor` are also folders of a project, with settings that steer an agent there: a place of an account
that is in no account's folder is a row too, and its note says so."""

from __future__ import annotations

import re
from collections import Counter

from . import bounded
from .aiplaces import APPS, NOT_KNOWN, App, Place
from .unread import Notes

MAX_PLACES = 2_000              # folders that one place of the table is found in
MAX_MATCHES = 2_000             # programs, or folders on the way to a file, of one of them
MAX_ENTRIES = 5_000_000         # entries counted for one app: its own, so that one app cannot use up another's
VERSION = re.compile(r"(?<![0-9.])[0-9]{1,5}(?:\.[0-9]{1,8}){1,4}(?![0-9])")
NO_ACCOUNT = {"public", "shared", "all users", "default", "default user"}
PROFILE_FILES = ("NTUSER.DAT", ".bashrc", ".zshrc", ".profile", ".zsh_history", ".bash_history", "Library")       # of a profile that was copied
NOT_AN_ACCOUNTS = "its folder is no account's: a project's, or a copy"


def account_of(path: str) -> str | None:
    """The account whose folder a path is, or is under. The nearest one: an older installation can be in an account's folder."""
    parts = path.split("/")[1:]
    for at in range(len(parts) - 1, -1, -1):
        above = parts[at - 1].lower() if at else ""
        if above in ("users", "home", "documents and settings", "serviceprofiles") or parts[at].lower() == "root" and above in ("", "var") or (
                parts[at].lower() == "systemprofile" and above == "config"):
            return None if parts[at].lower() in NO_ACCOUNT else parts[at]
    return None


def like(pattern: str) -> str:
    """The LIKE pattern of a name with `*`."""
    return re.sub(r"([\\%_])", r"\\\1", pattern).replace("*", "%")


class Finder:
    def __init__(self, index):
        self.index = index
        self.notes = Notes()
        self.left = 0                       # entries that can still be counted for the app
        self.homes: dict[str, bool] = {}

    def _home(self, folder: str) -> bool:
        """Whether a folder is an account's: by its place, as the root of a volume (which can be one), or by what is in it."""
        if folder not in self.homes:
            self.homes[folder] = not folder or account_of(folder) not in (None, account_of(folder.rpartition("/")[0])) or any(
                self.index.lookup_all(f"{folder}/{name}", case_insensitive=True) for name in PROFILE_FILES)
        return self.homes[folder]

    def _anchors(self, app: App, place: Place):
        """(the folder before the place, the entry of the last name that is written out, the names after it) of each folder that has it."""
        parts = re.sub(r"^(?:~|EDITORS|ANYWHERE)?/", "", place.path).rstrip("/").split("/")
        if place.path.startswith("EDITORS/"):
            parts.insert(0, "globalStorage")
        count = next((i for i, part in enumerate(parts) if "*" in part), len(parts))
        fixed = parts[:max(count, 1)]
        before = "/" + "/".join(fixed[:-1]) if len(fixed) > 1 else ""
        query = "SELECT * FROM entries WHERE name "
        if count:
            query, asked = query + "= ? COLLATE NOCASE", [fixed[-1]]
        else:                               # `.openclaw*`: from the index of names, by how it begins
            start = fixed[0].partition("*")[0].lower()                  # as NOCASE compares: "Z" is before "_", and "z" after it
            query, asked = query + "COLLATE NOCASE >= ? AND name COLLATE NOCASE < ? AND name LIKE ? ESCAPE '\\'", [
                start, start[:-1] + chr(ord(start[-1]) + 1), like(fixed[0])]
        if before:
            query, asked = query + " AND parent_path LIKE ? ESCAPE '\\'", [*asked, "%" + like(before)]
        found = bounded.Capped(MAX_PLACES)
        last = None
        for row in self.index.db.execute(query + " ORDER BY path, deleted", asked):
            if row["kind"] != "dir" or row["path"] != last:         # what is under a deleted folder and a live one of the same name has one path
                found.add(row)
            last = row["path"] if row["kind"] == "dir" else None
        if found.more():
            self.notes.append(f"{app.name}: not all listed: {place.path} is in {len(found)} places{found.more()}")
        for row in found:
            yield (row["parent_path"] or "").rstrip("/")[:len((row["parent_path"] or "").rstrip("/")) - len(before)], row, parts[len(fixed):]

    def _below(self, folder: str, parts: list[str], room: bounded.Capped) -> bounded.Capped:
        """The entries at a path of names and patterns below a folder."""
        query = "SELECT * FROM entries WHERE parent_path = ? AND name LIKE ? ESCAPE '\\' ORDER BY name COLLATE NOCASE, name, deleted"
        seen = set()
        for row in self.index.db.execute(query, (folder, like(parts[0]))).fetchall():
            if row["kind"] == "dir" and row["path"] in seen:            # a deleted folder and a live one of the same name have one path
                continue
            seen.add(row["path"])
            if len(parts) == 1:
                room.add(row)
            elif row["kind"] == "dir":
                self._below(row["path"], parts[1:], room)
        return room

    def _count(self, where: str, asked: list) -> dict:
        """Files, their size and times, of the entries that a condition names: those that are there, and the deleted ones."""
        out = {"files": 0, "deleted_files": 0, "size": 0}
        seen, times = 0, {}
        # sizes are evidence: SQLite ends a sum past 2^63 with an error, so their halves are added apart
        for deleted, count, files, high, low, first, last in self.index.db.execute(
                "SELECT deleted, COUNT(*), SUM(kind != 'dir'), SUM(CASE WHEN kind = 'file' THEN size >> 32 END), "
                "SUM(CASE WHEN kind = 'file' THEN size & 4294967295 END), "
                "MIN(CASE WHEN kind != 'dir' THEN COALESCE(btime, mtime) END), MAX(CASE WHEN kind != 'dir' THEN mtime END) "
                f"FROM (SELECT deleted, kind, size, btime, mtime FROM entries WHERE {where} LIMIT ?) GROUP BY deleted", [*asked, max(self.left, 0) + 1]):
            seen += count
            out["deleted_files" if deleted else "files"] = files or 0
            out["size"] += 0 if deleted else ((high or 0) << 32) + (low or 0)
            times[bool(deleted)] = first, last
        out["times"] = [times]
        out["whole"] = seen <= self.left
        self.left -= seen
        return out

    def rows(self, app: App, place: Place):
        """A row for each folder that has the place; for a program one for each version, and for a folder one for each of its names."""
        for base, anchor, rest in self._anchors(app, place):
            notes = [NOT_AN_ACCOUNTS] if place.path.startswith("~/") and not self._home(base) or place.path.startswith("EDITORS/") and account_of(base) is None else []
            one = {"application": app.name, "vendor": app.vendor, "kind": place.kind, "user": account_of(base)}
            found = self._below(anchor["path"], rest, bounded.Capped(MAX_MATCHES)) if rest and (place.kind == "program" or place.path.endswith("/")) else None
            if found is not None and found.more():
                self.notes.append(f"{app.name}: {anchor['path']}: {len(found)} of {place.path} are listed{found.more()}")
            if not rest or found is not None:
                for row in [anchor] if not rest else found:
                    yield from self._row(one, place, row, notes)
            elif got := self._many(app, anchor["path"], rest):
                yield {**one, **got, "path": f"{anchor['path']}/{'/'.join(rest)}", "version": None, "note": "; ".join(notes) or None}

    def _many(self, app: App, folder: str, parts: list[str]) -> dict | None:
        """What a pattern names, counted together: a folder of sessions can have a hundred thousand files."""
        folders = [folder]
        if len(parts) > 1:
            found = self._below(folder, parts[:-1], bounded.Capped(MAX_MATCHES))
            if found.more():
                self.notes.append(f"{app.name}: {folder}: not all counted: {len(found)} folders{found.more()}")
            folders = sorted({row["path"] for row in found if row["kind"] == "dir"})
        got = {"files": 0, "deleted_files": 0, "size": 0, "times": []}
        for one in folders:
            count = self._count("parent_path = ? AND name LIKE ? ESCAPE '\\'", [one, like(parts[-1])])
            self._whole(app, one, count)
            for name in ("files", "deleted_files", "size", "times"):
                got[name] += count[name]
        if not got["files"] and not got["deleted_files"]:
            return None
        times = self._times(got)
        del got["times"]
        return {**got, **times, "state": "there" if got["files"] else "deleted"}

    @staticmethod
    def _times(count: dict) -> dict:
        """The first and last time of the files that are there; where none is, of the deleted ones."""
        pairs = [times[not count["files"]] for times in count["times"] if (not count["files"]) in times]
        return {"first_written": min((t for t, _ in pairs if t is not None), default=None), "last_written": max((t for _, t in pairs if t is not None), default=None)}

    def _whole(self, app: App, path: str, count: dict) -> None:
        if not count["whole"] and (said := f"{app.name}: {path}: not all counted: more than {MAX_ENTRIES} entries of this app") not in self.notes:
            self.notes.append(said)

    def _row(self, one: dict, place: Place, row, notes: list[str]):
        folder = place.path.endswith("/")
        if folder is not (row["kind"] == "dir"):
            if folder and row["kind"] != "symlink" or row["kind"] == "dir":
                return                                  # a file with a folder's name, or the other way
        if row["kind"] == "symlink" and row["link"]:
            notes = [*notes, f"a link to {row['link'][:500]}"]
        if row["kind"] == "dir":
            count = self._count("path > ? AND path < ?", [row["path"] + "/", row["path"] + "0"])        # "0" is the character after "/"
            self._whole(App(one["application"], "", ()), row["path"], count)
        else:
            count = {"files": int(not row["deleted"]), "deleted_files": int(bool(row["deleted"])), "size": row["size"] if row["kind"] == "file" and not row["deleted"] else 0,
                     "times": [{bool(row["deleted"]): (row["btime"] if row["btime"] is not None else row["mtime"], row["mtime"])}]}
        version = None
        if place.kind == "program":
            version = VERSION.search(row["name"]) or VERSION.search((row["link"] or "").rpartition("/")[2])
        yield {**one, "path": row["path"], "version": version and version[0], "files": count["files"], "deleted_files": count["deleted_files"], "size": count["size"],
               **self._times(count),
               "state": "deleted" if row["deleted"] else "there", "note": "; ".join(notes) or None}


def find(index, apps=APPS) -> tuple[list[dict], dict, Notes]:
    """(a row for each place that is there, the summary, the notes)."""
    finder = Finder(index)
    rows = []
    for app in apps:
        finder.left = MAX_ENTRIES
        for place in app.places:
            rows += finder.rows(app, place)
    here = [row for row in rows if row["state"] == "there"]
    programs = {row["application"] for row in here if row["kind"] == "program"}
    summary = {
        "applications": sorted({row["application"] for row in rows}), "with_a_program": sorted(programs),
        "without_a_program": sorted({row["application"] for row in rows} - programs), "users": sorted({row["user"] for row in rows if row["user"]}),
        "kinds": dict(sorted(Counter(row["kind"] for row in rows).items())), "apps_not_known": list(NOT_KNOWN)}
    return rows, summary, finder.notes
