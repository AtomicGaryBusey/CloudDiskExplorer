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
MAX_ITEMS = 100_000             # and the items they name
MAX_NAMES = 1_000_000           # names given in a bin (renames into it, files made in it) kept from the first pass
ITEM = re.compile(r"\$r.+|d[a-z]\d+(?:\..*)?", re.IGNORECASE)       # an item's name in a bin: $RABCDEF.txt, Dc1.txt


def same_path(windows_path: str | None) -> str:
    """A bin record's C:\\Users\\a.txt as a volume's path, for comparing: which volume had the letter is not known."""
    path = (windows_path or "").replace("\\", "/")
    return "/" + re.sub(r"^[A-Za-z]:", "", path).strip("/").casefold()


class Moves:
    """`load`: () -> (the volume's Recycle Bin record files' index rows, a function reading one's bytes); called once,
    and only when a listed record needs them."""

    def __init__(self, load, item_of, show):
        self._load, self._item_of, self._show = load, item_of, show
        self._renamed = Distinct(MAX_NAMES)     # names files were given by a rename that are an item's in a bin
        self._made = Distinct(MAX_NAMES)        # such names of files made under them: .values, name -> the file
        self._items: dict | None = None         # an item's path in the bin, any case -> (record file, Item, live?)
        # (the path it had, when it was recycled in units of NEAR_SECONDS) -> [(record file, Item, its path in the bin,
        # live?)]: in units, so that a bin of one path's records costs a delete of it no more than NEAR_ITEMS looked at
        self._by_original: dict = {}
        self.notes: list = []

    def learn(self, record) -> None:
        """The first pass over the journal, every record."""
        if not record.reason & (0x100 | 0x2000) or not record.name or not ITEM.fullmatch(record.name):
            return
        name = record.name.casefold()
        if record.reason & 0x2000:              # RENAME_NEW_NAME
            self._renamed.add(name)
        elif self._made.add(name) and self._made.values[name] is None:         # FILE_CREATE, its first
            self._made.values[name] = self._show(tuple(record.ref))

    def _read(self) -> None:
        self._items = {}
        unread = 0
        try:
            rows, read = self._load()
            files = Capped(MAX_RECORD_FILES)
            for row in rows:
                files.add(row)
            kept = 0
            for row in files:
                try:
                    items, _ = recyclebin.parse_record(row["name"], read(row))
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
                       else "") + "; the journal does not have the move")
        return ("deleted from inside the Recycle Bin; the journal does not have its move there, and no record of the "
                "bin's says where it was before")

    def _near(self, record, path) -> str | None:
        if record.time is None or self._renamed.dropped:    # with names not kept, "no rename" could not be said
            return None
        if self._items is None:
            self._read()
        unit = record.time // (NEAR_SECONDS * 10**9)
        for file, item, where, live in (entry for at in (unit - 1, unit, unit + 1)
                                        for entry in self._by_original.get((path.casefold(), at), ())):
            if abs(item.deleted_ns - record.time) > NEAR_SECONDS * 10**9:
                continue
            name = where.rsplit("/", 1)[-1]
            if name.casefold() in self._renamed.values:        # that item was renamed into the bin: another file than this
                continue
            made = self._made.values.get(name.casefold())
            seconds = (record.time - item.deleted_ns) / 1e9
            return (f"perhaps a move into the Recycle Bin, not certain: the bin's record {cli._printable(file)}"
                    f"{'' if live else ' (itself deleted)'} says this path was recycled at {self._when(item)}, "
                    f"{abs(seconds):.0f} s {'before' if seconds >= 0 else 'after'} this delete, and the journal has no "
                    f"rename to its name there, {cli._printable(name)}"
                    + (f", but a file made under it ({made}), as a copy into the bin would be" if made else "")
                    + ". Another file of the same path may be the one recycled")
        return None

    @staticmethod
    def _when(item) -> str:
        return cli._time_full(item.deleted_ns) if item.deleted_ns is not None else "an unknown time"
