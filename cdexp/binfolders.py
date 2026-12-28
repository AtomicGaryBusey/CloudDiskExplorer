"""Was a recycled folder empty when it was deleted? What the change journal and $LogFile show of its files
(recycle-bin's `folder_was_empty`).

A folder goes into the Recycle Bin by one rename: its files go with it and get no record of their own. A $R folder that
is empty now, or gone, was therefore either empty when it was deleted, or emptied since. The records after its move tell:

- one that takes a file out of the folder (deleted, or renamed away) after the move, with none that put it there after
  the move: the file was in the folder when it was deleted.
- none that does, from the move to the folder's own FILE_DELETE (Windows deletes an empty folder only) or, for a folder
  still there and empty, to the journal's end: it was empty.

Only the journal can say the second: it has every change, in order, from the oldest record it holds. $LogFile's oldest
records are left from earlier passes of the log, with gaps between, so nothing is concluded from what it does not show.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import cli
from .journalbin import ITEM

CREATE, DELETE, OLD_NAME, NEW_NAME, LINK = 0x100, 0x200, 0x1000, 0x2000, 0x10000
MAX_FOLDERS = 10_000            # recycled folders whose files are followed
MAX_CHILDREN = 200_000          # and their files, in all of them together
NAMES_SAID = 3


def said_names(names) -> str:
    seen = list(dict.fromkeys(names))
    return ", ".join(cli._printable(name) for name in seen[:NAMES_SAID]) + (
        f" and {len(seen) - NAMES_SAID} more" if len(seen) > NAMES_SAID else "")


class Room:
    """What may still be kept, over all the folders followed."""

    def __init__(self, limit: int):
        self.free = limit

    def take(self) -> bool:
        if self.free <= 0:
            return False
        self.free -= 1
        return True


@dataclass
class Folder:
    """One folder in a bin: `key` as the caller knows it, `name` its name there, lower case."""
    key: tuple
    name: str
    deleted_ns: int | None = None           # when it was recycled, by the bin's own record
    moved: bool = False                     # its move into the bin has been seen
    deleted: bool = False                   # and its own deletion, while it lay there
    restored: bool = False
    links: bool = False                     # a hard link's name added to it or taken from it: which is not recorded
    room: Room = field(default_factory=lambda: Room(MAX_CHILDREN))              # shared by the folders of one pass
    lost: bool = False                      # a file that came into it was not kept: what leaves after may be that one
    entered: set = field(default_factory=set)
    left: dict = field(default_factory=dict)        # (file, name) in it at the move, gone since

    def begin(self) -> None:
        self.moved, self.deleted, self.restored, self.links, self.lost = True, False, False, False, False
        self.room.free += len(self.entered) + len(self.left)
        self.entered, self.left = set(), {}

    def child(self, ref, name: str, reason: int, when: int | None) -> None:
        if self.deleted or self.restored:
            return
        # before its move was seen (the journal starts later, or was off): only what is after the bin's record's time
        if not self.moved and (when is None or self.deleted_ns is None or when <= self.deleted_ns):
            return
        if reason & (DELETE | OLD_NAME):
            if ref not in self.entered and not reason & CREATE and not self.lost and (ref, name) not in self.left:
                if self.room.take():
                    self.left[ref, name] = None
                else:
                    self.lost = True
        elif reason & (CREATE | NEW_NAME) and ref not in self.entered:
            if self.room.take():
                self.entered.add(ref)
            else:
                self.lost = True
        elif reason & LINK:
            self.links = True

    def said(self, live_and_empty: bool) -> tuple[bool | None, str]:
        """(was it empty: True, False, or None where the journal cannot tell, the basis)."""
        if self.left:
            files = len({ref for ref, _ in self.left})
            return False, (f"the change journal has {'at least ' if self.lost else ''}{files} file(s) or folder(s) "
                           f"deleted from it, or moved out of it, after it was recycled, and not put there after: "
                           f"{said_names(n for _, n in self.left)}")
        if not self.moved:
            return None, "the change journal does not have its move into the bin, nor anything taken out of it since"
        if self.restored:
            return None, "the change journal has it moved out of the bin again, with nothing taken out of it before that"
        if self.links or self.lost:
            return None, ("the change journal has a hard link's name added to it or removed from it after it was "
                          "recycled, and does not say which" if self.links
                          else f"more files came and went in the recycled folders than the {MAX_CHILDREN} followed")
        if self.deleted:
            return True, ("the change journal has its move into the bin and its deletion there, which takes an empty "
                          "folder, and nothing taken out of it between")
        if live_and_empty:
            return True, ("it is empty now, and the change journal has its move into the bin and nothing taken out of it "
                          "since")
        return None, "the change journal has its move into the bin, but not its deletion, nor anything taken out of it"


def follow(records, wanted: dict, gone_folder=lambda parent: False) -> None:
    """The journal's records over `wanted`: {(segment, sequence): Folder}. `gone_folder`: whether a parent is
    $Extend\\$Deleted, where Windows 10 and later move what they delete before its FILE_DELETE."""
    leaving: set = set()            # folders renamed from their name in the bin, until the rename's other half
    for record in records:
        parent = wanted.get(tuple(record.parent))
        if parent is not None:
            parent.child(tuple(record.ref), record.name, record.reason, record.time)
        own = wanted.get(tuple(record.ref))
        if own is None:
            continue
        ref = tuple(record.ref)
        if record.reason & DELETE:
            if not own.restored:
                own.deleted = True
        elif record.reason & OLD_NAME:
            if tuple(record.parent)[0] == own.key[0] and record.name.lower() == own.name:
                leaving.add(ref)
        elif record.reason & NEW_NAME:
            if tuple(record.parent)[0] == own.key[0] and record.name.lower() == own.name:
                # the rename's two records, the second with CLOSE; the first begins it
                if not own.moved or own.restored:
                    own.begin()
            elif ref in leaving:
                leaving.discard(ref)
                own.restored = not gone_folder(record.parent)


class _Logged:
    """One folder while it has an item's name, as $LogFile shows it."""

    def __init__(self, parent: int, name: str, since: int):
        self.parent, self.name, self.since, self.lost = parent, name, since, False
        self.entered: set = set()
        self.left: dict = {}            # MFT record -> its name


class Names(list):
    """Names taken out of a folder; `since`: the LSN at which it was given its name in the bin."""

    def __init__(self, names, since: int):
        super().__init__(names)
        self.since = since


def taken_out(operations, room: Room | None = None) -> dict:
    """{(a folder's segment, an item's name in a bin, lower case): the names $LogFile shows taken out of the folder's index
    after it was given that name, and not added after}: files that were in it when it was recycled. A folder it shows
    none for says nothing. One pass, whatever number of folders is asked about.

    An entry NTFS moves within an index is a delete and an add of one name: it is no longer counted once added again, and
    a folder's own entry moved so begins the folder afresh. Both can lose a name, never make one."""
    room = room or Room(MAX_CHILDREN)
    active: dict = {}                   # segment -> _Logged
    found: dict = {}
    for op in operations:
        if op.record is None:
            continue
        if op.redo == "DeallocateFileRecordSegment":
            active.pop(op.record, None)         # the segment may be another file's after this
            continue
        adds, deletes = op.redo.startswith("AddIndexEntry"), op.redo.startswith("DeleteIndexEntry")
        if op.namespace == 2 or not (adds or deletes):          # an 8.3 name is listed beside the long one
            continue
        name = op.name.lower()
        own = active.get(op.record)
        if own is not None and (adds or own.name == name):
            if adds and (own.parent, own.name) == (op.parent, name):
                continue
            del active[op.record]               # renamed again, or moved out
        if adds and ITEM.fullmatch(name) and room.take():
            active[op.record] = found[op.record, name] = _Logged(op.parent, name, op.lsn)
        folder = active.get(op.parent)
        if folder is None:
            continue
        if adds:
            folder.left.pop(op.record, None)
            if op.record not in folder.entered:
                if room.take():
                    folder.entered.add(op.record)
                else:
                    folder.lost = True
        elif op.record not in folder.entered and not folder.lost and op.record not in folder.left and room.take():
            folder.left[op.record] = op.name
    return {key: Names(folder.left.values(), folder.since) for key, folder in found.items() if folder.left}
