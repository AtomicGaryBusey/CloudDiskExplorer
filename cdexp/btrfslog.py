"""What the log tree of a Btrfs volume holds that is not in place (volinfo, and the index's problems).

fsync on Btrfs does not write the file system's trees: it puts the file's items into a log tree, one for each subvolume,
and Linux writes these in place at the next mount after a crash. At a commit (every 30 seconds) and a clean unmount
there is none. So one that is there holds the last files a program made sure of before the power went.

Counted here, against the subvolume as it lies: the names the log gives and the subvolume does not have, the files and
folders of both, and the names Linux would remove. For the last it goes, as Linux does, by the ranges of a folder's index
that the log says it holds whole (DIR_LOG_INDEX), and by the names that a logged file no longer has in a folder.
Nothing is written.
"""

from __future__ import annotations

import hashlib
import struct

from .bounded import Capped

MAX_ITEMS = 1 << 18         # items of the log, of the subvolumes held against them, and names in them, that are looked at
MAX_KEPT = 1 << 10          # names kept of each kind; the others are counted
NAME_LEN = 255              # BTRFS_NAME_LEN: a longer one is damage, or crafted
MAX_SHOWN = 5               # names given of each kind
MAX_NAME = 60               # characters of one of them
INODE_ITEM, INODE_REF, INODE_EXTREF, DIR_LOG_INDEX, DIR_INDEX, ROOT_ITEM = 1, 12, 13, 72, 96, 132
LOG = (1 << 64) - 6


class _Enough(Exception):
    pass


class _Names:
    """Names met, each counted once for its folder, and the first of them kept."""

    def __init__(self):
        self.kept = Capped(MAX_KEPT)
        self.seen: set[bytes] = set()

    def add(self, oid: int, folder: int, name: bytes) -> None:
        mark = hashlib.blake2b(struct.pack("<QQ", oid, folder) + name, digest_size=16).digest()
        if mark not in self.seen:
            self.seen.add(mark)
            self.kept.add(name)


class _Reader:
    def __init__(self, reader):
        self.fs = reader.fs
        self.left = MAX_ITEMS
        self.added, self.removed = _Names(), _Names()
        self.inodes = self.changed = 0
        self.damaged: list[str] = []

    def spend(self) -> None:
        self.left -= 1
        if self.left < 0:
            raise _Enough

    def tree(self, address: int, generation: int):
        from dissect.btrfs import btrfs as module
        from dissect.btrfs.c_btrfs import c_btrfs

        return module.BTree(self.fs, root_item=c_btrfs.btrfs_root_item(bytenr=address, generation=generation))

    def items(self, tree, *key, **how):
        cursor = tree.cursor()
        for item, data in (cursor.iter(*key, **how) if key else cursor.walk()):
            self.spend()
            yield (item.key.objectid, item.key.type, item.key.offset), bytes(data)

    def subvolumes(self) -> None:
        from .btrfs import _READ_ERRORS, _damage

        sb = self.fs.sb
        try:
            logs = [(key[2], data) for key, data in self.items(self.tree(sb.log_root, sb.generation + 1))
                    if key[:2] == (LOG, ROOT_ITEM)]
        except _READ_ERRORS as exc:
            self.damaged.append(f"its root was not read ({_damage(exc)})")
            return
        for oid, data in logs:
            try:
                generation, = struct.unpack_from("<Q", data, 160)
                address, = struct.unpack_from("<Q", data, 176)
                self.subvolume(oid, self.tree(address, generation), self.fs.open_subvolume(oid).tree)
            except _READ_ERRORS as exc:
                self.damaged.append(f"the log of subvolume {oid} was not read to its end ({_damage(exc)})")

    def subvolume(self, oid: int, log, tree) -> None:
        folders: dict[int, set] = {}                # the index numbers the log has of a folder
        ranges: list[tuple] = []
        for (inode, kind, offset), data in self.items(log):
            if kind == INODE_ITEM:
                self.inodes += 1
                self.changed += any(True for _ in self.items(tree, inode, INODE_ITEM, 0))
            elif kind in (INODE_REF, INODE_EXTREF):
                now = self.names(kind, offset, data)
                was = {name for _, old in self.items(tree, inode, kind, offset) for name in self.names(kind, offset, old)}
                for (folder, name), into in [(n, self.added) for n in now - was] + [(n, self.removed) for n in was - now]:
                    into.add(oid, folder, name)
            elif kind == DIR_INDEX:
                folders.setdefault(inode, set()).add(offset)
            elif kind == DIR_LOG_INDEX:
                ranges.append((inode, offset, *struct.unpack_from("<Q", data)))
        for folder, first, last in ranges:
            for (_, _, index), data in self.items(tree, folder, DIR_INDEX, first, ignore_offset=True):
                if index > last:
                    break
                if index not in folders.get(folder, ()):
                    length, = struct.unpack_from("<H", data, 27)
                    self.removed.add(oid, folder, _name(data, 30, length))


    def names(self, kind: int, offset: int, data: bytes) -> set:
        out = set()
        for name in _names(kind, offset, data):
            self.spend()
            out.add(name)
        return out


def _name(data: bytes, at: int, length: int) -> bytes:
    if not 0 < length <= NAME_LEN or at + length > len(data):
        raise ValueError(f"a name of {length} bytes, where Btrfs has 1 to {NAME_LEN} and {len(data) - at} are left of its item")
    return data[at:at + length]


def _names(kind: int, offset: int, data: bytes):
    """(folder, name) of each name in an INODE_REF or INODE_EXTREF item."""
    head = 10 if kind == INODE_REF else 18
    at = 0
    while at + head <= len(data):
        folder = offset if kind == INODE_REF else struct.unpack_from("<Q", data, at)[0]
        length, = struct.unpack_from("<H", data, at + head - 2)
        yield folder, _name(data, at + head, length)
        at += head + length


def pending(volume):
    """notreplayed.Pending of a Btrfs volume."""
    from .notreplayed import Pending

    if not volume.fs.fs.sb.log_root:
        return Pending()
    found, reader = Pending("pending"), _Reader(volume.fs)
    try:
        reader.subvolumes()
    except _Enough:
        found.at_least = True
    found.inodes, found.changed = reader.inodes, reader.changed
    found.added, found.removed = reader.added.kept.items, reader.removed.kept.items
    found.names_added, found.names_removed = len(reader.added.seen), len(reader.removed.seen)
    found.damaged = reader.damaged
    return found


def _some(names: list[bytes], count: int) -> str:
    from .cli import _printable

    shown = []
    for name in sorted(names)[:MAX_SHOWN]:
        text = _printable(name.decode("utf-8", errors="surrogateescape"))
        shown.append(text if len(text) <= MAX_NAME else text[:MAX_NAME] + "...")
    return ", ".join(shown) + (f", and {count - len(shown)} more" if count > len(shown) else "")


def describe(found) -> str:
    """What to say of a log tree that is there."""
    from .notreplayed import _count

    least = "at least " if found.at_least else ""
    text = ("the log tree was not replayed: the volume was not unmounted cleanly (or was in use when imaged). Linux would "
            f"write {least}{_count(found.inodes, 'file or folder', 'files and folders')} from it at its next mount: what "
            "programs made sure of (fsync) last. cdexp reads the volume as it lies")
    if found.added:
        text += f". Not listed here: {least}{_count(found.names_added, 'name')} ({_some(found.added, found.names_added)})"
    if found.removed:
        text += (f". Still listed, though deleted, renamed or moved since: {least}{_count(found.names_removed, 'name')} "
                 f"({_some(found.removed, found.names_removed)})")
    if found.changed:
        text += (f". {least.capitalize()}{_count(found.changed, 'file or folder', 'files and folders')} listed here can have "
                 "an older size, times or contents than Linux would show")
    if found.damaged:
        text += ". The figures can be too low: " + "; ".join(found.damaged[:4])
    return text
