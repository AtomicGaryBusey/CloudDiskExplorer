"""What a change journal record has to do with a Recycle Bin (journal's `recycled` column).

Deleting a file in Explorer moves it into the bin: a rename, with no FILE_DELETE. The FILE_DELETE comes when the bin is
emptied, with the bin's own name for the file, so a list of deletions shows neither when nor from where the user deleted
it. And a namesake's delete (a download's placeholder, an earlier copy) is easily taken for it. Three bases, in falling
strength, each said in the row:

1. the journal's rename of the file, or of the folder it lay in, into the bin;
2. where the journal no longer has that rename: the bin's own record ($I, INFO2) of the item, by its name in the bin;
3. for a file deleted outside a bin with no rename: a bin record naming the same path within NEAR_SECONDS of the delete,
   whose item no rename in the journal put there. Then the item may have been copied into the bin and the original
   deleted, which is an inference and said to be one.
"""

from __future__ import annotations

import re

from . import cli, recyclebin
from .bounded import Capped, Distinct

NEAR_SECONDS = 60
NEAR_ITEMS = 64                 # bin records of one path in one such stretch looked at for a delete
MAX_RECORD_FILES = 10_000       # $I and INFO2 files read
MAX_FOLDERS = 10_000            # folders of bins; an item in one past them is said not to be placed
MAX_ITEMS = 100_000             # and the items they name
MAX_NAMES = 1_000_000           # names given in a bin (renames into it, files made in it) kept from the first pass
ITEM = re.compile(r"\$r.+|d[a-z]\d+(?:\..*)?", re.IGNORECASE)       # an item's name in a bin: $RABCDEF.txt, Dc1.txt


def same_path(windows_path: str | None) -> str:
    """A bin record's C:\\Users\\a.txt as a volume's path, for comparing: which volume had the letter is not known."""
    path = (windows_path or "").replace("\\", "/")
    return "/" + re.sub(r"^[A-Za-z]:", "", path).strip("/").casefold()


class Moves:
    """`load`: () -> the index rows of the volume's Recycle Bin record files; `folders`: () -> (segment, path, the
    sequences it can have, or None) of each folder that can hold a bin's items; `read`: a row -> its bytes, within
    bounds (recyclebin.Reader). The
    files are read once, and only when a listed record needs them."""

    def __init__(self, load, folders, read, item_of, show):
        self._load, self._list_folders, self._bytes, self._item_of, self._show = load, folders, read, item_of, show
        self._folders: dict | None = None       # a bin folder's segment -> [(its path, its sequences or None)]
        self._placed: set = set()               # the paths in it, any case
        # By the item's whole path in the bin, never by its name alone: anyone can give a file elsewhere on the volume
        # the name of one in the bin, which hid a real move (a review of 2026-12-23)
        self._renamed = Distinct(MAX_NAMES)     # paths in a bin that files were given by a rename
        # and those in a folder of such a segment that may be another one, before or after the bin's
        self._maybe = Distinct(MAX_NAMES)
        self._made = Distinct(MAX_NAMES)        # and those files were made under: .values, path -> the file
        self._items: dict | None = None         # an item's path in the bin, any case -> (record file, Item, live?)
        # (the path it had, when it was recycled in units of NEAR_SECONDS) -> [(record file, Item, its path in the bin,
        # live?)]: in units, so that a bin of one path's records costs a delete of it no more than NEAR_ITEMS looked at
        self._by_original: dict = {}
        self.notes: list = []

    def learn(self, record) -> None:
        """The first pass over the journal, every record."""
        if not record.reason & (0x100 | 0x2000) or not record.name or not ITEM.fullmatch(record.name):
            return
        for folder, sequences in self._bin_folders().get(record.parent[0], ()):
            if sequences is not None and record.parent[1] not in sequences:     # another folder of the same segment
                continue
            path = f"{folder}/{record.name}".casefold()
            if record.reason & 0x2000:              # RENAME_NEW_NAME
                (self._maybe if sequences is None else self._renamed).add(path)
            elif sequences is not None and self._made.add(path) and self._made.values[path] is None:     # FILE_CREATE
                self._made.values[path] = self._show(tuple(record.ref))

    def _bin_folders(self) -> dict:
        """The folders of the volume's bins: only names given in them are an item's."""
        if self._folders is None:
            self._folders = {}
            try:
                for segment, path, sequences in self._list_folders():
                    self._folders.setdefault(segment, []).append((path, sequences))
                    self._placed.add(path.casefold())
            except Exception as exc:            # each item of an unplaced folder then says so in its row
                self.notes.append(f"recycled: the Recycle Bin's folders could not be looked up in the index: "
                                  f"{cli._printable(str(exc))[:200]}")
        return self._folders

    def _is_placed(self, item: str) -> bool:
        self._bin_folders()             # not looked up yet where no record of the journal gives an item's name
        return item.casefold().rsplit("/", 1)[0] in self._placed

    def _no_rename(self, where: str) -> str | None:
        """What the journal says of a rename to an item's path in the bin: None where it has one."""
        path = where.casefold()
        if path in self._renamed.values:
            return None
        if path in self._maybe.values:
            return (f"the journal has a rename to its name there, {cli._printable(where)}, which may belong to another "
                    f"folder that had the same MFT segment")
        if self._renamed.dropped or self._maybe.dropped:
            return (f"whether the journal has a rename to its name there, {cli._printable(where)}, cannot be told: it has "
                    f"more than {self._renamed.limit} names in the bin, and those past them were not kept")
        if not self._is_placed(path):
            return (f"whether the journal has a rename to its name there, {cli._printable(where)}, cannot be told: the "
                    f"index does not have that folder's own record")
        return f"the journal has no rename to its name there, {cli._printable(where)}"

    def _read(self) -> None:
        self._items = {}
        unread = 0
        try:
            files = Capped(MAX_RECORD_FILES)
            for row in self._load():
                files.add(row)
            kept = 0
            for number, row in enumerate(files):
                try:
                    items, _ = recyclebin.parse_record(row["name"], self._bytes(row))
                except recyclebin.PastBudget:
                    self.notes.append(f"recycled: {len(files) - number} of the Recycle Bin's record files (INFO2, $I) were "
                                      f"not read: those before them reached the limit on all of them, "
                                      f"{recyclebin.MAX_RECORD_BYTES >> 20} MiB")
                    break
                except Exception:           # a deleted record's bytes may be another file's; damage
                    unread += 1
                    continue
                for item in items:
                    where = recyclebin.contents_name(item, row["path"])
                    if where is None or kept >= MAX_ITEMS:
                        continue
                    kept += 1
                    entry = (row["path"], item, where, not row["deleted"])
                    if entry[3] or where.casefold() not in self._items:         # a live record before a deleted one
                        self._items[where.casefold()] = entry
                    if item.deleted_ns is not None:
                        near = self._by_original.setdefault((same_path(item.original_path),
                                                             item.deleted_ns // (NEAR_SECONDS * 10**9)), Capped(NEAR_ITEMS))
                        near.add(entry)
            if files.dropped or kept >= MAX_ITEMS:
                self.notes.append(f"recycled: the Recycle Bin's record files past the first {MAX_RECORD_FILES}, or their "
                                  f"items past the first {MAX_ITEMS}, were not read")
        except Exception as exc:
            self.notes.append(f"recycled: the Recycle Bin's record files could not be read, so it rests on the "
                              f"journal's renames alone: {cli._printable(str(exc))[:200]}")
        if unread:
            self.notes.append(f"recycled: {unread} of the Recycle Bin's record files (INFO2, $I) could not be read")

    def said(self, record, path, renamed_from, origins) -> str | None:
        """`path`: the record's, or where the file was before a POSIX delete; `origins`: an item's path in a bin, any
        case -> [the path it was renamed from, when], of the records read so far."""
        path = path or ""
        item = self._item_of(path)
        if record.reason & 0x2000:
            if item is None or path != item or not renamed_from or self._item_of(renamed_from):
                return None
            return f"moved into the Recycle Bin from {cli._printable(renamed_from)}: the journal's rename of it"
        if not record.reason & 0x200:
            return None
        if item is not None:
            return self._from_bin(path, item, origins)
        return self._near(record, path)

    def _from_bin(self, path, item, origins) -> str | None:
        if not ITEM.fullmatch(item.rsplit("/", 1)[-1]):         # the bin's own files: $I records, desktop.ini
            return None
        what = "it" if path == item else f"the folder it lay in ({cli._printable(item.rsplit('/', 1)[-1])})"
        below = path[len(item):]
        origin = origins.get(item.casefold())
        if origin:
            return (f"deleted from the Recycle Bin, not from where it was kept: {what} was moved into the bin from "
                    f"{cli._printable(origin[0])} at {origin[1]} (the journal's rename)"
                    + (f", so it was {cli._printable(origin[0] + below)}" if below else ""))
        if self._items is None:
            self._read()
        found = self._items.get(item.casefold())
        if found:
            file, record_item, _, live = found
            return (f"deleted from the Recycle Bin, not from where it was kept: {what} was moved into the bin from "
                    f"{cli._printable(record_item.original_path)} at {self._when(record_item)}, by the bin's own record "
                    f"{cli._printable(file)}{'' if live else ' (itself deleted)'}"
                    + (f", so it was {cli._printable(record_item.original_path + below.replace('/', chr(92)))}" if below
                       else "") + "; " + self._no_origin(item))
        return (f"deleted from inside the Recycle Bin; {self._no_origin(item)}, and no record of the bin's that was read "
                f"says where it was before")

    def _no_origin(self, item) -> str:
        if item.casefold() in self._renamed.values:
            return "the journal has a rename to its name in the bin, but not where from, or that was not kept"
        known = not self._renamed.dropped and not self._maybe.dropped and item.casefold() not in self._maybe.values
        return "the journal does not have the move" if known and self._is_placed(item) else self._no_rename(item) or ""

    def _near(self, record, path) -> str | None:
        if record.time is None:
            return None
        if self._items is None:
            self._read()
        unit = record.time // (NEAR_SECONDS * 10**9)
        beside = [self._by_original[path.casefold(), at] for at in (unit - 1, unit, unit + 1)
                  if (path.casefold(), at) in self._by_original]
        for file, item, where, live in (entry for some in beside for entry in some):
            if abs(item.deleted_ns - record.time) > NEAR_SECONDS * 10**9:
                continue
            no_rename = self._no_rename(where)
            if no_rename is None:           # that item was renamed into the bin: another file than this
                continue
            made = self._made.values.get(where.casefold())
            seconds = (record.time - item.deleted_ns) / 1e9
            return (f"perhaps a move into the Recycle Bin, not certain: the bin's record {cli._printable(file)}"
                    f"{'' if live else ' (itself deleted)'} says this path was recycled at {self._when(item)}, "
                    f"{abs(seconds):.0f} s {'before' if seconds >= 0 else 'after'} this delete, and {no_rename}"
                    + (f", but a file made under it ({made}), as a copy into the bin would be" if made else "")
                    + ". Another file of the same path may be the one recycled")
        dropped = sum(some.dropped for some in beside)
        return (f"not known whether this was a move into the Recycle Bin: {dropped} more of the bin's records name this "
                f"path within minutes of this delete than the {NEAR_ITEMS} a minute looked at") if dropped else None

    @staticmethod
    def _when(item) -> str:
        return cli._time_full(item.deleted_ns) if item.deleted_ns is not None else "an unknown time"
