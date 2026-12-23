"""Explorer's most-recently-used lists in a user's NTUSER.DAT, and its disc burning setting.

Each list is a key whose values are its entries, ordered most recent first by an MRUListEx value (32-bit slot
numbers ended by 0xFFFFFFFF) or, in older lists, an MRUList value (one letter per value); the key's last-written
time is when its most recent entry was added or moved to the front. Under Software\\Microsoft\\Windows\\
CurrentVersion\\Explorer:

- WordWheelQuery: what the user typed in Explorer's search box (Windows 7 on), each value a UTF-16 string.
- TypedPaths: what the user typed in Explorer's address bar (url1 the most recent).
- RunMRU: what the user ran from the Run dialog (each ends in "\\1").
- RecentDocs: the documents and folders the user opened, and per extension (.docx, ...); each value the name in
  UTF-16, then the shell item of the shortcut Windows made in Recent. When each was last used: `_date_recent_docs`.
- ComDlg32\\OpenSavePidlMRU (per extension, and *): the files chosen in Open and Save dialogs, each a shell item list;
  ComDlg32\\LastVisitedPidlMRU: the program, in UTF-16, then the folder it last used, as a shell item list. Windows
  XP's OpenSaveMRU and LastVisitedMRU keep plain strings.
- CD Burning: DefaultToMastered says how Windows burns a disc unless asked otherwise: 1 with a CD/DVD player
  (mastered), 0 like a USB flash drive (the Live File System); CD Recorder Drive names the writer. The key's
  last-written time is when one of its values was last written: the setting, the writer, or another.

Software\\Microsoft\\Internet Explorer\\TypedURLs (url1 the most recent) is listed too.

Microsoft Office's own lists, under Software\\Microsoft\\Office\\VERSION\\APP: File MRU (the documents opened) and
Place MRU (their folders), and from Office 2013 on the same per signed-in account under User MRU\\ACCOUNT. Each value
"Item N" (Item 1 the most recent) is the path after a "*", with fields before it in brackets: [T...] the time it was
last opened, a FILETIME in hex (UTC), given as `opened`; [F...] and [O...] flags, kept in the note as recorded. Office
2007 kept the path alone.
"""

from __future__ import annotations

import itertools
import re
import struct

from . import registry, shellitems
from .bounded import Capped
from .names import decode_utf16

EXPLORER = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"
MAX_ENTRIES = 10_000
MAX_KEYS = 512
MAX_HELD = 32 << 20           # bytes of value data read from one hive's lists (a whole NTUSER.DAT is a few MiB)
MAX_NAME = 32_767             # characters of one name or path: the longest path Windows takes
MAX_NOTES = 100               # notes about single keys kept for one hive
MAX_ITEMS = 1 << 16           # bytes of one value read as shell items
RECENT_DOCS = f"{EXPLORER}\\RecentDocs"
SAME_USE = 1_000_000_000      # ns: Windows writes a list and the shortcut of one use this close together (within 11 ms
#                               on the four Windows XP, 7 and 10 images checked)


class _Reader:
    """One hive's keys and values, bounded: many keys can point at one large value cell, and a list can name a slot
    again and again, so rows are no measure of memory (the commit security review of 5b25c54f; a 76 KiB hive of 1,200
    such rows held 20 MiB). Value data is charged to one budget for the hive, a slot is taken once a list, and a name past
    MAX_NAME is cut. `finish` says what a bound left out."""

    def __init__(self, hive):
        self.hive = hive
        self.notes = Capped(MAX_NOTES)
        self.left = MAX_HELD
        self.last: tuple | None = None        # the last key and its values: each list asks for several
        self.unread = 0                       # keys not read, the budget being spent
        self.repeated = Capped(8)             # lists that name a slot again
        self.cut = 0                          # names and paths cut

    def key(self, path: str):
        try:
            return registry.open_path(self.hive, path)
        except Exception:
            return None

    def values(self, key):
        if self.last is None or self.last[0] is not key:
            if self.left <= 0:
                self.unread += 1
                self.last = key, registry.Values()
                return self.last[1]
            try:
                found = registry.values(key, max_bytes=self.left)       # its notes: the hive's lookup_notes
            except Exception:
                found = registry.Values()
            self.left -= found.held
            self.last = key, found
        return self.last[1]

    def value(self, key, name: str):
        return self.values(key).get(name)

    def subkeys(self, key, path: str) -> list:
        found = []
        try:
            for sub in key.subkeys():
                if len(found) == MAX_KEYS:
                    self.note(path, f"more than {MAX_KEYS} subkeys, the rest not read")
                    break
                found.append(sub)
        except Exception:
            pass
        return found

    def note(self, path: str, text: str) -> None:
        self.notes.add(f"{_quoted(path)}: {text}")

    def _mru_ex(self, path: str, key) -> list[str]:
        """MRUListEx's slots: 32-bit numbers, ended by 0xFFFFFFFF."""
        raw = self.value(key, "MRUListEx")
        if not isinstance(raw, (bytes, bytearray)):
            return []
        most = 4 * (MAX_ENTRIES + 1)
        slots = [v for (v,) in struct.iter_unpack("<I", bytes(raw[:min(len(raw) // 4 * 4, most)]))]
        if 0xFFFFFFFF in slots:
            return [str(s) for s in slots[:slots.index(0xFFFFFFFF)]]
        if len(raw) > most:
            self.note(path, f"MRUListEx is {len(raw)} bytes with no end in its first {MAX_ENTRIES} slots: the rest not read")
        return [str(s) for s in slots[:MAX_ENTRIES]]

    def _mru_letters(self, path: str, key) -> list[str]:
        """MRUList's slots: one letter each."""
        letters = str(self.value(key, "MRUList") or "")
        if len(letters) > MAX_ENTRIES:
            self.note(path, f"MRUList is {len(letters)} characters: those past the first {MAX_ENTRIES} not read")
        return list(letters[:MAX_ENTRIES])

    def listed(self, path: str, key, letters_first: bool = False):
        """(position, slot, data, note) of each value of a list: in the order of MRUListEx, or of MRUList where that one
        names no value the key holds (RunMRU: the other way round, as Windows keeps that list by letters); then every
        value the order does not name, with no position, as an order is easily emptied while its values stay."""
        orders = [("MRUListEx", self._mru_ex(path, key)), ("MRUList", self._mru_letters(path, key))]
        if letters_first:
            orders.reverse()
        found = self.values(key)
        usable = [(name, order) for name, order in orders if any(slot in found for slot in order)]
        name, order = usable[0] if usable else (None, [])
        there = [n for n, _ in orders if n in found]
        if len(there) > 1:
            self.note(path, "it has both MRUListEx and MRUList, which Windows does not write together; " +
                      (f"{name}'s order is used" if name else "neither names a value the key holds"))
        elif there and not name and len(found) > 1:
            self.note(path, f"{there[0]} names no value the key holds")
        yield from self.ordered(path, key, order, f"{name} does not name this value" if name else
                                "nothing in the key gives the order of its values", ("mrulistex", "mrulist"))

    def ordered(self, path: str, key, order, unnamed: str, but: tuple = ()):
        """As `listed`, in the order given: each slot once, at its first place. `unnamed` says why another value has no
        position; `but`: values that are no entries."""
        found = self.values(key)
        seen, again = set(), 0
        for position, name in enumerate(order):
            folded = registry.fold(name)
            if folded in seen:
                again += 1
                continue
            seen.add(folded)
            raw = found.get(name)
            if raw is not None:
                yield position, name, raw, None
        if again:
            self.repeated.add(f"{_quoted(path)} ({again} times)")
        for name, raw in found.items():
            if registry.fold(name) not in seen and name.lower() not in but and raw not in ("", b""):
                yield None, name, raw, f"{unnamed}: its place in the list is not known"

    def text(self, raw) -> tuple[str | None, bytes, str | None]:
        """A UTF-16 string ended by a NUL at the start of `raw`, what follows it, and a note where it is cut."""
        raw = bytes(raw)
        end = raw.find(b"\0\0")
        while end >= 0 and end % 2:
            end = raw.find(b"\0\0", end + 1)
        name, rest = (raw, b"") if end < 0 else (raw[:end], raw[end + 2:])
        text, note = self.short(decode_utf16(name[:min(len(name) // 2, MAX_NAME) * 2]), len(name) // 2)
        return text or None, rest, note

    def short(self, text: str, whole: int | None = None) -> tuple[str, str | None]:
        """`text`, cut at MAX_NAME characters, and the note that says so; `whole`: its length before."""
        whole = len(text) if whole is None else whole
        if whole <= MAX_NAME:
            return text, None
        self.cut += 1
        return text[:MAX_NAME], f"{whole} characters long, longer than any name Windows writes: cut to {MAX_NAME}"

    def items(self, raw, most: int = MAX_ITEMS) -> tuple[str | None, str | None]:
        """The path a shell item list spells, and a note: what its items could not be read for, and where it is cut."""
        try:
            items = list(shellitems.parse_shell_item_list(bytes(raw[:most])))
            text, cut = self.short(shellitems.path_of(items) or "")
        except Exception as exc:
            return None, f"its shell items could not be read ({type(exc).__name__})"
        problems = Capped(4)            # a crafted list has many, and an item's can be long
        for item in items:
            if item.problem:
                problems.add(item.problem[:registry.MAX_QUOTED])
        unread = f"{len(raw)} bytes of shell items, only the first {most} read" if len(raw) > most else None
        note = _both(cut, unread, problems.said("; ") if len(problems) else None)
        self.left -= registry.held_bytes(text) + registry.held_bytes(note or "")   # 3 bytes can be spelled in 15 characters
        return text or None, note

    def finish(self, notes: list) -> None:
        notes.extend(self.notes)
        if self.notes.dropped:
            notes.append(f"{self.notes.dropped} more notes like these are not listed")
        if self.unread:
            notes.append(f"{self.unread} key(s) not read: what was read before them holds more than {MAX_HELD} bytes, "
                              f"which no user's lists do")
        if self.repeated.items:
            notes.append(f"a slot named more than once in one list's order, which Windows does not write; each is "
                              f"given once, at its first place: {self.repeated.said()}")
        if self.cut:
            notes.append(f"{self.cut} name(s) or path(s) longer than {MAX_NAME} characters are cut")


def _quoted(path: str) -> str:
    return path if len(path) <= registry.MAX_QUOTED else path[:registry.MAX_QUOTED] + "..."


def _both(*notes) -> str | None:
    return "; ".join(n for n in notes if n) or None


def _written(key):
    from . import registry

    try:
        return registry.key_written_ns(key)
    except Exception:
        return None


def _utf16(raw) -> bool:
    try:
        raw.decode("utf-16-le")
    except UnicodeDecodeError:
        return False
    return True


def _folder(reader, list_name: str, rest: bytes) -> tuple[str | None, str | None]:
    """The folder after the program in a LastVisited list: Windows XP's LastVisitedMRU keeps it as a UTF-16 string
    ("C:\\Documents and Settings\\Mr. Evil\\Desktop" on the Hacking Case, read as shell items before, which gave
    "<UNKNOWN ... type=0x3a>": the 0x3A was the string's colon), LastVisitedPidlMRU as a shell item list. A string
    is taken where the value has one, ended by a NUL with nothing but padding after it and no control character in
    it; else the bytes are read as shell items. With it, a note where it is cut."""
    if list_name == "LastVisitedMRU":
        text, after, note = reader.text(rest)
        if text and not after.strip(b"\x00") and not any(ord(c) < 32 for c in text) and _utf16(rest[:len(rest) - len(after)]):
            return text, note
    return reader.items(rest)


def _row(list_name, key_path, key, position, value_name, text, target=None, note=None, opened=None):
    return {"list": list_name, "key": key_path, "position": position, "value": value_name, "text": text,
            "target": target, "key_written": _written(key), "opened": opened, "note": note, "used_estimate": None,
            "used_not_before": None, "used_not_after": None, "used_basis": None}


def entries(hive, shortcut_written=None, notes: list | None = None):
    """Each entry of each list the hive holds, as a dict (list, key, position, value, text, target, key_written,
    note); what a bound left out goes to `notes`, but for what registry.lookup_notes gives of the hive."""
    count = 0
    notes = [] if notes is None else notes
    reader = _Reader(hive)

    def bounded(rows):
        nonlocal count
        for row in rows:
            count += 1
            if count > MAX_ENTRIES:
                if count == MAX_ENTRIES + 1:
                    notes.append(f"more than {MAX_ENTRIES} entries: the rest not listed")
                return
            yield row

    path = f"{EXPLORER}\\WordWheelQuery"
    key = reader.key(path)
    if key is not None:
        yield from bounded(_named(reader, "WordWheelQuery", path, key, *found) for found in reader.listed(path, key))
    for list_name, path in (("TypedPaths", f"{EXPLORER}\\TypedPaths"),
                            ("TypedURLs", "Software\\Microsoft\\Internet Explorer\\TypedURLs")):
        key = reader.key(path)
        if key is not None:
            names = [f"url{i}" for i in range(1, 51)]
            yield from bounded(_named(reader, list_name, path, key, *found) for found in reader.ordered(
                path, key, names, "it is not one of url1 to url50") if isinstance(found[2], str))
    path = f"{EXPLORER}\\RunMRU"
    key = reader.key(path)
    if key is not None:
        yield from bounded(_named(reader, "RunMRU", path, key, p, n, raw.removesuffix("\\1") if isinstance(raw, str)
                                  else raw, why) for p, n, raw, why in reader.listed(path, key, letters_first=True))
    docs = list(itertools.islice(_recent_docs(reader), MAX_ENTRIES))
    _date_recent_docs(docs, shortcut_written or (lambda name: None))
    yield from bounded(docs)
    yield from bounded(_dialogs(reader))
    yield from bounded(_office(reader))
    path = f"{EXPLORER}\\CD Burning"
    key = reader.key(path)
    if key is not None:
        mastered = reader.value(key, "DefaultToMastered")
        if isinstance(mastered, int):
            text = {1: "with a CD/DVD player (mastered)", 0: "like a USB flash drive (Live File System)"}.get(
                mastered, f"unknown ({mastered})")
            yield _row("CD Burning", path, key, None, "DefaultToMastered", f"burn {text}", None,
                       "how Windows burns a disc unless asked; key_written is when a value of the key was last written")
        drive = reader.value(key, "CD Recorder Drive")
        if isinstance(drive, str):
            yield _row("CD Burning", path, key, None, "CD Recorder Drive", drive, None, 
                       "the disc writer Windows is set to burn with (a setting, not a record that it burned)")
    reader.finish(notes)


def _named(reader, list_name, path, key, position, name, raw, why=None):
    """A row whose value is only a name: text, or UTF-16 bytes; `why`: the note it comes with."""
    text, note = (reader.text(raw)[::2] if isinstance(raw, (bytes, bytearray)) else reader.short(str(raw)))
    return _row(list_name, path, key, position, name, text, None, _both(why, note))


def _recent_docs(reader):
    base = RECENT_DOCS
    root = reader.key(base)
    if root is None:
        return
    keys = [(base, root)] + [(f"{base}\\{sub.name}", sub) for sub in reader.subkeys(root, base)]
    for path, key in keys:
        for position, name, raw, why in reader.listed(path, key):
            if not isinstance(raw, (bytes, bytearray)):
                continue
            text, rest, note = reader.text(raw)
            target, target_note = reader.items(rest, 4096) if rest else (None, None)
            yield _row("RecentDocs", path, key, position, name, text, target, _both(why, note, target_note))


def _date_recent_docs(rows: list[dict], shortcut_written) -> None:
    """When each RecentDocs entry was last used, as far as the hive and the shortcuts show it: an estimate
    (`used_estimate`) and bounds, never a recorded time, as a key keeps one last-write time and an entry none.

    A document used is moved to the front of two lists, the one of everything and its extension's (a folder's:
    Folder's), so each list's last write dates its own position 0, and through it the same entry further down the list
    of everything. That list is in the order of last use, so an entry between two dated ones was used between them.
    An upper bound holds whatever wrote a key; a lower one, only if the key was written by the use and not by an
    entry's removal, so `used_not_before` is dropped where the two disagree. `shortcut_written(name)` is when the
    shortcut an entry names was last modified, or None: Windows writes it again at each use, so it dates an entry no
    list does, where it lies within the bounds (outside them it was written for another entry's use, or by hand)."""
    lists: dict = {}
    for row in rows:
        if row["position"] is None:         # no order names it: used at or before its key's last write, no more
            row["used_not_after"] = row["key_written"]
            _estimate(row, None, shortcut_written)
        else:
            lists.setdefault(row["key"], []).append(row)

    def same(row):
        return row["text"], row["target"]

    front: dict = {}        # what is at position 0 of an extension's list -> (that list's last write, its name)
    for path, listed in lists.items():
        first = listed[0]               # position 0 only where the order names one the key holds
        if path != RECENT_DOCS and first["position"] == 0 and first["key_written"] is not None:
            front[same(first)] = max(front.get(same(first), (0, "")), (first["key_written"], path.rsplit("\\", 1)[-1]))
    everything = lists.get(RECENT_DOCS, [])
    dated, placed = [], {}
    for row in everything:
        # a name can be there twice (two folders' "Z:\\"): only the first, the later used, is the one a list dates
        dated.append(front.get(same(row)) if same(row) not in placed else None)
        placed.setdefault(same(row), row)
    older = None
    for row, known in zip(reversed(everything), reversed(dated)):
        row["used_not_before"] = older
        older = max(older or 0, known[0]) if known else older
    newer = everything[0]["key_written"] if everything else None
    for row, known in zip(everything, dated):
        if known:
            newer = min(newer, known[0]) if newer is not None else known[0]
        row["used_not_after"] = newer
        _estimate(row, known, shortcut_written if placed[same(row)] is row else lambda name: None)
    for path, listed in lists.items():
        for row in listed if path != RECENT_DOCS else ():
            whole = placed.get(same(row))
            ends = [t for t in (row["key_written"], whole and whole["used_not_after"]) if t is not None]
            row.update(used_not_after=min(ends, default=None), used_not_before=whole and whole["used_not_before"])
            _estimate(row, None, shortcut_written)


def _estimate(row: dict, known: tuple | None, shortcut_written) -> None:
    """A RecentDocs entry's estimate, its bounds set: from the lists it is first in (`known`: another list's last
    write, and its name), else from its shortcut, else none."""
    before, after = row["used_not_before"], row["used_not_after"]
    if before is not None and after is not None and before > after + SAME_USE:
        before = row["used_not_before"] = None
        _add_note(row, "the lists' last writes do not follow the entries' order here (an entry removed later, or the "
                       "clock changed), so no lower bound is given")
    first = []
    if row["position"] == 0 and row["key_written"] is not None:
        first.append((row["key_written"], "the key's last write: this is its most recent entry"))
    if known:
        first.append((known[0], f"the {known[1]} list's last write: this is its most recent entry"))
    if first:
        written, basis = min(first, key=lambda f: f[0])   # each at or after the use, so the earlier is nearer
        if after is None or written <= after + SAME_USE:
            row.update(used_estimate=written, used_basis=basis)
            return
    written = shortcut_written(row["target"]) if row["target"] else None
    if written is not None:
        if (before is None or written >= before - SAME_USE) and (after is None or written <= after + SAME_USE):
            row.update(used_estimate=written, used_basis="its shortcut in Recent was last modified then, within the "
                                                         "bounds")
            return
        _add_note(row, "its shortcut in Recent was last modified outside the bounds: not used as an estimate")
    if before is not None or after is not None:
        row["used_basis"] = "bounds only: the lists' order and their last writes"


def _add_note(row: dict, text: str) -> None:
    row["note"] = f"{row['note']}; {text}" if row["note"] else text


def _dialogs(reader):
    base = f"{EXPLORER}\\ComDlg32"
    for list_name in ("OpenSavePidlMRU", "OpenSaveMRU"):
        folder = f"{base}\\{list_name}"
        root = reader.key(folder)
        if root is None:
            continue
        for path, key in [(f"{folder}\\{sub.name}", sub) for sub in reader.subkeys(root, folder)]:
            for position, name, raw, why in reader.listed(path, key):
                text, note = reader.items(raw) if isinstance(raw, (bytes, bytearray)) else reader.short(str(raw))
                yield _row(list_name, path, key, position, name, text, None, _both(why, note))
    for list_name in ("LastVisitedPidlMRU", "LastVisitedMRU"):
        path = f"{base}\\{list_name}"
        key = reader.key(path)
        if key is None:
            continue
        for position, name, raw, why in reader.listed(path, key):
            if isinstance(raw, (bytes, bytearray)):
                program, rest, note = reader.text(raw)
                folder, folder_note = _folder(reader, list_name, rest) if rest else (None, None)
                yield _row(list_name, path, key, position, name, program, folder,
                           _both(why, note, folder_note))
            else:
                yield _named(reader, list_name, path, key, position, name, raw, why)


OFFICE = "Software\\Microsoft\\Office"
OFFICE_ITEM = re.compile(r"^((?:\[[A-Za-z][0-9A-Fa-f]{1,16}\])*)\*(.*)$", re.S)
MAX_OFFICE_ITEMS = 1000      # values "Item N" read from one list


def office_item(raw: str) -> tuple[str, int | None, str | None]:
    """(path, last opened as UTC ns or None, the bracketed fields as recorded or None) of an Office MRU value: Office
    2010 on write "[F00000000][T01D06717F2C7B8C0][O00000000]*C:\\path", Office 2007 the path alone."""
    found = OFFICE_ITEM.match(raw)
    if not found:
        return raw, None, None
    fields, path = found.group(1), found.group(2)
    opened = None
    stamp = re.search(r"\[T([0-9A-Fa-f]{16})\]", fields)
    if stamp:
        filetime = int(stamp.group(1), 16)
        if 116_444_736_000_000_000 <= filetime < 2_650_467_744_000_000_000:     # 1970 to 9999: a clock can show it
            opened = (filetime - 116_444_736_000_000_000) * 100
    return path, opened, fields or None


def _office_lists(reader):
    """(list name, key path, key) of each Office File MRU and Place MRU the hive holds."""
    root = reader.key(OFFICE)
    if root is None:
        return
    for version in reader.subkeys(root, OFFICE):
        if not re.fullmatch(r"\d+\.\d+", version.name):
            continue
        for app in reader.subkeys(version, f"{OFFICE}\\{version.name}"):
            base = f"{OFFICE}\\{version.name}\\{app.name}"
            places = [(base, app)]
            users = reader.key(f"{base}\\User MRU")
            if users is not None:
                places += [(f"{base}\\User MRU\\{u.name}", u) for u in reader.subkeys(users, f"{base}\\User MRU")]
            for where, _ in places:
                for kind in ("File MRU", "Place MRU"):
                    key = reader.key(f"{where}\\{kind}")
                    if key is not None:
                        account = where.rsplit("\\", 1)[1] if "\\User MRU\\" in where else None
                        name = f"Office {kind} ({app.name} {version.name}" + (f", {account})" if account else ")")
                        yield name, f"{where}\\{kind}", key


def _office(reader):
    """Office's File MRU and Place MRU entries, Item 1 (the most recent) at position 0."""
    for list_name, path, key in _office_lists(reader):
        found = reader.values(key)
        items = sorted((int(m.group(1)), name) for name in found
                       if (m := re.fullmatch(r"Item (\d{1,6})", name, re.I)))[:MAX_OFFICE_ITEMS]
        for number, name in items:
            raw = found.get(name)
            if not isinstance(raw, str):
                continue
            text, opened, fields = office_item(raw)
            text, note = reader.short(text)
            yield _row(list_name, path, key, number - 1, name, text, None,
                       _both(fields and f"recorded as {reader.short(fields)[0]}", note), opened)
