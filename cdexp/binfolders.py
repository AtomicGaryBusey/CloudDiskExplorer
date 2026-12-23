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
from .bounded import Distinct

CREATE, DELETE, OLD_NAME, NEW_NAME, LINK = 0x100, 0x200, 0x1000, 0x2000, 0x10000
MAX_CHILDREN = 10_000           # files followed in one folder
NAMES_SAID = 3


def said_names(names) -> str:
    seen = list(dict.fromkeys(names))
    return ", ".join(cli._printable(name) for name in seen[:NAMES_SAID]) + (
        f" and {len(seen) - NAMES_SAID} more" if len(seen) > NAMES_SAID else "")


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
    entered: Distinct = field(default_factory=lambda: Distinct(MAX_CHILDREN))
    left: Distinct = field(default_factory=lambda: Distinct(MAX_CHILDREN))      # (file, name) in it at the move, gone since

    def begin(self) -> None:
        self.moved, self.deleted, self.restored, self.links = True, False, False, False
        self.entered, self.left = Distinct(MAX_CHILDREN), Distinct(MAX_CHILDREN)

    def child(self, ref, name: str, reason: int, when: int | None) -> None:
        if self.deleted or self.restored:
            return
        # before its move was seen (the journal starts later, or was off): only what is after the bin's record's time
        if not self.moved and (when is None or self.deleted_ns is None or when <= self.deleted_ns):
            return
        if reason & (DELETE | OLD_NAME):
            if ref not in self.entered.values and not reason & CREATE:
                self.left.add((ref, name))
        elif reason & (CREATE | NEW_NAME):
            self.entered.add(ref)
        elif reason & LINK:
            self.links = True

    def said(self, live_and_empty: bool) -> tuple[bool | None, str]:
        """(was it empty: True, False, or None where the journal cannot tell, the basis)."""
        if len(self.left):
            files = len({ref for ref, _ in self.left}) + self.left.dropped
            return False, (f"the change journal has {files} file(s) or folder(s) deleted from it, or moved out of it, after "
                           f"it was recycled, and not put there after: {said_names(n for _, n in self.left)}")
        if not self.moved:
            return None, "the change journal does not have its move into the bin, nor anything taken out of it since"
        if self.restored:
            return None, "the change journal has it moved out of the bin again, with nothing taken out of it before that"
        if self.links or self.entered.dropped:
            return None, ("the change journal has a hard link's name added to it or removed from it after it was "
                          "recycled, and does not say which" if self.links
                          else "more files came and went in it than are followed")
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


def in_logfile(operations, segment: int, name: str) -> list[str]:
    """The names $LogFile shows taken out of a folder's index after the folder was given its name in the bin, and not
    added after it: files that were in it when it was recycled. Empty: it shows none, which says nothing."""
    moved, entered, left = False, Distinct(MAX_CHILDREN), Distinct(MAX_CHILDREN)
    for op in operations:
        if op.redo.startswith("AddIndexEntry") and op.record == segment and op.name.lower() == name:
            moved, entered, left = True, Distinct(MAX_CHILDREN), Distinct(MAX_CHILDREN)
        elif moved and op.redo == "DeallocateFileRecordSegment" and op.record == segment:
            break                               # the segment may be another file's after this
        elif moved and op.parent == segment and op.record is not None:
            if op.redo.startswith("AddIndexEntry"):
                entered.add(op.record)
            elif op.redo.startswith("DeleteIndexEntry") and op.record not in entered.values and not entered.dropped and \
                    op.namespace != 2:          # not its 8.3 name, listed beside the long one
                left.add(op.name)
    return list(left)
