"""Which browsers a volume has or had, and the profiles of each (`cdexp browser-profiles`): for which account, in which version, when it was
made and last used as the browser wrote it, which kinds of data it holds, and whether an AI agent's tool or a script made it.

A profile is found by its own files, wherever it is, and by the list that the browser keeps: `Local State` beside Chromium's profiles,
`profiles.ini` beside Firefox's. One that is listed and has no folder is a row too. Only the files that describe a profile are opened. Of cookies,
sign-ins, form entries and history the row says that the file is there: the history itself is read by `browser-history`.

`Local State` holds the key for the browser's cookies and sign-ins (`os_crypt`), which is not in a row."""

from __future__ import annotations

import json
import re
from collections import Counter

from . import bounded, browsers
from .aiagents import account_of
from .names import escape_lone_surrogates
from .unread import Notes, words

MAX_PROFILES = 5_000            # rows of one volume
MAX_LISTED = 1_000              # profiles taken from one list
MAX_LISTS = 1_000               # lists read on one volume
MAX_COPIES = 50                 # versions of older copies named for one profile
MAX_NOTES = 200                 # files that could not be read, each with a note of its own
MAX_INI = 1 << 18               # bytes of one .ini file: a real one has a few thousand
MAX_FILE = 16 << 20             # bytes of one other file that describes a profile
MAX_ALL = 512 << 20             # bytes of all of them
MAX_NAME = 255                  # letters of a folder's name, as file systems have it
MAX_PATH = 4_096                # letters of a place that a list names
SHOWN = 300                     # letters of one text of the evidence

# (what a row calls it, its place in the profile; "/" at the end: a folder)
CHROMIUM = (("history", "History"), ("tabs", "Sessions/"), ("tabs", "Sessions_Encrypted/"), ("bookmarks", "Bookmarks"), ("cookies", "Network/Cookies"), ("cookies", "Cookies"),
            ("sign-ins", "Login Data"), ("sign-ins", "Login Data For Account"), ("form entries", "Web Data"), ("extensions", "Extensions/"), ("settings", "Preferences"))
FIREFOX = (("history and bookmarks", "places.sqlite"), ("tabs", "sessionstore.jsonlz4"), ("tabs", "sessionstore-backups/"), ("cookies", "cookies.sqlite"), ("sign-ins", "logins.json"),
           ("sign-ins", "logins.db"), ("form entries", "formhistory.sqlite"), ("extensions", "extensions.json"), ("Mozilla account", "signedInUser.json"), ("settings", "prefs.js"))
SAFARI = (("history", "History.db"), ("tabs", "SafariTabs.db"), ("tabs", "RecentlyClosedTabs.plist"), ("bookmarks", "Bookmarks.plist"), ("downloads", "Downloads.plist"))
IE = (("history", "WebCacheV01.dat"), ("history", "index.dat"))
OF = {"chromium": CHROMIUM, "firefox": FIREFOX, "safari": SAFARI, "ie": IE}
MARKS = ("History", "Preferences", "Local State", "places.sqlite", "compatibility.ini", "profiles.ini", "History.db", "WebCacheV01.dat", "index.dat")
OWN = {"system profile": "the browser's own, for its window that chooses a profile", "guest profile": "the browser's own, for guests"}


def _text(value) -> str | None:
    """A text of the evidence, for a row."""
    return escape_lone_surrogates(value)[:SHOWN] if isinstance(value, str) and value.strip() else None


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _count(value) -> int | None:
    """A whole number that the file has as a number or as text."""
    if isinstance(value, str) and 0 < len(value) < 20 and value.isascii() and value.isdigit():
        return int(value)
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 1 << 63 else None


def _seconds_ns(value) -> int | None:
    """Seconds since 1970, which can have a fraction, as ns; 0 is never."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value < 1e11:      # (nor what is no number)
        return None
    return int(value * 1_000_000) * 1000


def sections(data: bytes):
    """The sections of one of Firefox's .ini files, in order, one at a time: a made-up file can have very many."""
    name, values = None, {}
    for found in re.finditer(r"[^\r\n]+", data.decode("utf-8-sig", "replace")):
        line = found[0].strip()
        if line.startswith("[") and line.endswith("]"):
            if name is not None:
                yield name, values
            name, values = line[1:-1], {}
        elif name is not None and line[:1] not in (";", "#") and "=" in line:
            key, _, value = line.partition("=")
            values.setdefault(key.strip().lower(), value.strip())
    if name is not None:
        yield name, values


class Finder:
    def __init__(self, index, read):
        self.index, self.read = index, read
        self.notes = Notes()
        self.left = MAX_ALL
        self.not_read = self.over = self.lists_over = self.not_whole = 0
        self.profiles = bounded.Table(MAX_PROFILES)         # (folder, kind): a file of another browser that was put in a profile must not hide it
        self.copies: dict[str, list[str]] = {}      # folder: the versions that its older copies are of
        self.lists: list[tuple[str, object]] = []
        self.known: dict[tuple[str, str], dict] = {}         # (folder, kind): what a list says of it

    def _add(self, folder: str, kind: str) -> bool:
        if self.profiles.put((folder, kind), None):
            return True
        self.over += 1
        return False

    def _entries(self, path: str) -> list:
        return self.index.lookup_all(path, case_insensitive=True)

    def _bytes(self, path: str, most: int | None = None) -> bytes | None:
        """What a file holds, None where none is there. One that cannot be read has a note."""
        entry = next((e for e in self._entries(path) if e["kind"] == "file" and not e["deleted"]), None)
        if entry is None:
            return None
        pieces, size, most = [], 0, MAX_FILE if most is None else most
        try:
            for piece in self.read(entry):          # what is read counts: the size that the disk gives can be a lie
                size += len(piece)
                self.left -= len(piece)
                if size > most or self.left < 0:
                    raise ValueError(f"more than {most if size > most else MAX_ALL} bytes{'' if size > most else ' in all such files'}")
                pieces.append(piece)
        except Exception as exc:
            self._failed(path, exc)
            return None
        return b"".join(pieces)

    def _failed(self, path: str, exc: BaseException) -> None:
        self.not_read += 1
        if self.not_read <= MAX_NOTES:
            self.notes.append(f"{path}: not read: {words(exc)[:200]}")

    def _json(self, path: str) -> dict:
        data = self._bytes(path)
        if data is None:
            return {}
        try:
            if bounded.too_many_values(data, bounded.MAX_JSON):
                raise ValueError(f"its JSON can have more than {bounded.MAX_JSON} values")
            found = json.loads(data)
            if not isinstance(found, dict):
                raise ValueError("its JSON is no table of names")
            return found
        except (ValueError, RecursionError) as exc:
            self._failed(path, exc)
            return {}

    # -- where the profiles are ------------------------------------------------------------------------------------

    def _in_a_profile(self, folder: str) -> bool:
        """Whether a file named History or Preferences has others of Chromium's beside it. Most apps that are Chromium inside have only some."""
        return sum(any(e["kind"] == "file" for e in self._entries(f"{folder}/{name}")) for name in ("Preferences", "Favicons", "Web Data", "Login Data", "Top Sites", "History")) >= 3

    def marks(self) -> None:
        for row in self.index.db.execute(f"SELECT path, name, parent_path, deleted FROM entries WHERE name COLLATE NOCASE IN ({', '.join('?' * len(MARKS))}) "
                                         "AND kind = 'file' ORDER BY deleted, path", MARKS):
            path, name, folder = row["path"], row["name"].lower(), (row["parent_path"] or "").rstrip("/")
            if name in ("history", "preferences"):
                if copy := browsers.snapshot_of(folder + "/History"):
                    if name == "history" and self._add(of := copy[0].rpartition("/")[0], "chromium"):
                        self.copies.setdefault(of, []).append(copy[1])
                elif browsers.browser_of(folder + "/History") or self._in_a_profile(folder):
                    self._add(folder, "chromium")
            elif name in ("local state", "profiles.ini"):
                if len(self.lists) == MAX_LISTS:
                    self.lists_over += 1
                else:
                    self.lists.append((folder, name))
            elif name in ("places.sqlite", "compatibility.ini"):
                self._add(folder, "firefox")
            elif name == "history.db":
                if browsers.browser_of(path):
                    self._add(folder, "safari")
            elif browsers.browser_of(path):             # index.dat in a folder for each day or week: one row for all
                at = folder.lower().find("/history.ie5")
                self._add(folder if at < 0 else folder[:at] + folder[at:at + 12], "ie")

    def listed(self) -> None:
        """What the browsers' own lists say."""
        for folder, name in self.lists:
            if name == "local state":
                self._local_state(folder)
            else:
                self._profiles_ini(folder)

    def _local_state(self, folder: str) -> None:
        said = self._json(f"{folder}/Local State")
        of = _dict(said.get("profile"))
        cache = _dict(of.get("info_cache"))             # an app that is Chromium inside has such a file too, without profiles
        going = _dict(said.get("profiles")).get("profile_basenames_deleted")
        going = {one for one in going if isinstance(one, str)} if isinstance(going, list) else set()
        refused = []
        for number, (name, values) in enumerate(cache.items()):
            if number >= MAX_LISTED:
                self.notes.append(f"{folder}/Local State: {len(cache) - MAX_LISTED} of its profiles not looked at: more than {MAX_LISTED}")
                break
            if name in ("", ".", "..") or "/" in name or "\\" in name or len(name) > MAX_NAME:
                refused.append(name)
                continue
            place = f"{folder}/{escape_lone_surrogates(name)}"
            # Opera keeps its first profile in the folder of the list itself
            if name == "Default" and (place, "chromium") not in self.profiles and (folder, "chromium") in self.profiles:
                place = folder
            if self._add(place, "chromium"):
                values = _dict(values)
                self.known[place, "chromium"] = {"profile_name": _text(values.get("name")), "signed_in": _text(values.get("user_name")), "last_used": _seconds_ns(values.get("active_time")),
                                     "notes": [*(["it is removed when the browser is closed (is_ephemeral)"] if values.get("is_ephemeral") is True else []),
                                               *(["its deletion had begun (profile_basenames_deleted)"] if name in going else [])]}

        self._passed_over(f"{folder}/Local State", refused, "no name of a folder")

    def _passed_over(self, path: str, refused: list[str], why: str) -> None:
        """One note for a list, however many of its names cannot be used."""
        if refused:
            self.notes.append(f"{path}: {len(refused)} of its profiles passed over, the first of them {refused[0][:SHOWN]!r}: {why}")

    def _profiles_ini(self, folder: str) -> None:
        data = self._bytes(f"{folder}/profiles.ini", MAX_INI)
        number, refused = 0, []
        for name, values in sections(data or b""):
            if not name.lower().startswith("profile") or not (place := values.get("path")):
                continue
            number += 1
            if number > MAX_LISTED:
                self.notes.append(f"{folder}/profiles.ini: not all of its profiles looked at: more than {MAX_LISTED}")
                break
            place = place.replace("\\", "/").rstrip("/")
            if values.get("isrelative", "1") != "0":
                place = f"{folder}/{place}"
            elif place[1:2] == ":":
                place = place[2:]
            if not place.startswith("/") or place.startswith("//") or ".." in place.split("/") or len(place) > MAX_PATH:
                refused.append(place)
                continue
            place = next((e["path"] for e in self._entries(place) if e["kind"] == "dir"), place)
            if self._add(place, "firefox"):
                self.known[place, "firefox"] = {"profile_name": _text(values.get("name")), "notes": []}
        self._passed_over(f"{folder}/profiles.ini", refused, "not a place on this volume that cdexp can tell")

    # -- a row for each --------------------------------------------------------------------------------------------

    def row(self, folder: str, kind: str) -> dict:
        known, before = self.known.get((folder, kind), {}), self.not_read
        notes = list(known.get("notes", ()))
        holds, gone, written = [], [], []
        for label, name in OF[kind]:
            entries = [e for e in self._entries(f"{folder}/{name.rstrip('/')}") if (e["kind"] == "dir") == name.endswith("/")]
            if here := [e for e in entries if not e["deleted"]]:
                holds.append(label)
                written += [e["mtime"] for e in here if e["kind"] == "file" and e["mtime"] is not None]
            elif entries:
                gone.append(name.rstrip("/"))
        place = [e for e in self._entries(folder or "/") if e["kind"] == "dir"]
        there = bool(holds) or any(not e["deleted"] for e in place)
        copies = sorted(set(self.copies.get(folder, []))) if kind == "chromium" else []
        state = "there" if there else "deleted" if place or gone else "only an older copy" if copies else "listed, not there"
        if gone and there:
            notes.append(f"deleted, and still named in the file system: {', '.join(gone)}")
        if len(copies) > MAX_COPIES:
            notes.append(f"{len(copies)} older copies, of which {MAX_COPIES} are named")
        row = {"browser": self._browser(folder, kind), "user": browsers.user_of(folder + "/") or account_of(folder), "profile": folder.rpartition("/")[2], "profile_name": known.get("profile_name"),
               "signed_in": known.get("signed_in"), "version": None, "made_with": None, "state": state, "driven_by": browsers.driven_by(folder + "/"), "created": None,
               "last_used": known.get("last_used"), "last_written": max(written, default=None), "holds": list(dict.fromkeys(holds)), "older_copies": copies[:MAX_COPIES], "path": folder or "/"}
        if kind == "chromium":
            self._chromium(folder, row, notes)
        elif kind == "firefox":
            self._firefox(folder, row, notes)
        self.not_whole += self.not_read > before
        if row["driven_by"] in browsers.COPIES_A_PERSON:
            notes.append("it can have begun as a copy of a person's profile")
        return {**row, "note": "; ".join(notes) or None}

    @staticmethod
    def _browser(folder: str, kind: str) -> str | None:
        if kind == "ie":
            return "Internet Explorer"
        name = {"chromium": "History", "firefox": "places.sqlite", "safari": "History.db"}[kind]
        return browsers.browser_of(f"{folder}/{name}", kind == "chromium")

    def _chromium(self, folder: str, row: dict, notes: list[str]) -> None:
        for above in (folder.rpartition("/")[0], folder):
            if version := self._bytes(f"{above}/Last Version"):
                row["version"] = _text(version[:100].decode("utf-8", "replace").strip("\0 \r\n"))
                break
        settings = self._json(f"{folder}/Preferences")
        of = _dict(settings.get("profile"))
        made = _count(of.get("creation_time"))
        row["created"] = browsers.webkit_ns(made)
        row["made_with"] = _text(of.get("created_by_version"))
        row["profile_name"] = row["profile_name"] or _text(of.get("name"))
        accounts = settings.get("account_info")
        named = [_text(_dict(one).get("email")) for one in (accounts[:20] if isinstance(accounts, list) else ())]
        row["signed_in"] = ", ".join(dict.fromkeys(one for one in [row["signed_in"], *named] if one)) or None
        if own := OWN.get(row["profile"].lower()):
            notes.append(own)

    def _firefox(self, folder: str, row: dict, notes: list[str]) -> None:
        for _, values in sections(self._bytes(f"{folder}/compatibility.ini", MAX_INI) or b""):
            row["version"] = row["version"] or _text(values.get("lastversion", "").partition("_")[0])
        times = self._json(f"{folder}/times.json")
        made = _count(times.get("created"))
        row["created"] = made * 1_000_000 if made and made < 1 << 48 else None
        if "/background tasks profiles/" in folder.lower() + "/":
            notes.append("made by Firefox itself for its tasks")
        if row["state"] == "there" and not row["holds"]:
            notes.append("none of the files that a start of Firefox makes is there")


def find(index, read) -> tuple[list[dict], dict, Notes]:
    """(a row for each profile, the summary, the notes). `read` gives the contents of an entry in pieces."""
    finder = Finder(index, read)
    finder.marks()
    finder.listed()
    rows = [finder.row(folder, kind) for folder, kind in finder.profiles]
    rows.sort(key=lambda row: (row["user"] or "", row["browser"] or "", row["path"]))
    if finder.not_read > MAX_NOTES:
        finder.notes.append(f"{finder.not_read - MAX_NOTES} more files not read")
    if finder.lists_over:
        finder.notes.append(f"{finder.lists_over} of the lists of profiles not read: more than {MAX_LISTS}")
    if finder.over:
        finder.notes.append(f"not all profiles are listed: more than {MAX_PROFILES}")
    return rows, {
        "browsers": dict(Counter(row["browser"] or "not known" for row in rows)), "users": sorted({row["user"] for row in rows if row["user"]}),
        "states": dict(Counter(row["state"] for row in rows)), "driven": dict(Counter(row["driven_by"] for row in rows if row["driven_by"])), "files_not_read": finder.not_read,
        "profiles_not_whole": finder.not_whole}, finder.notes
