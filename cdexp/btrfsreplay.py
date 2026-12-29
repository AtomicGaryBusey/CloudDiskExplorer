"""A Btrfs volume as Linux would show it once its log tree is replayed: LABEL@replayed (replayed.py has the other file systems).

btrfslog.py says what a log tree is. Here its items are laid over the trees of the subvolumes, in memory: every group of items
(those of one inode and one type) that the replay reads or changes is held in a table, and the volume's reader is given that
table in place of what the tree has. No block of the volume is another one: the raw bytes are as they lie.

The rules are those by which Linux goes, in its order, for each subvolume:
1. each inode the log has, with a link left: its attributes that the log does not have go; of a folder, the names in the ranges
   that the log says it holds whole and does not have go; the inode's item is written; a file's extents past its size go;
2. each name of a folder's index: added, in place of another file's name there;
3. attributes, the names by which an inode is known, and extents, each in place of what it had there;
4. the links of every inode that a name was given to or taken from are counted again. One with none left is gone.

Where Linux would refuse the mount there is no view, and none is given in part.
"""

from __future__ import annotations

import stat
import struct
from bisect import bisect_left, bisect_right, insort

from .btrfslog import DIR_INDEX, DIR_LOG_INDEX, INODE_EXTREF, INODE_ITEM, INODE_REF, LOG, ROOT_ITEM, _name, _names
from .replayed import NoReplay, Replay, _count

XATTR, DIR_ITEM, EXTENT_DATA, CSUM = 24, 84, 108, 128
CSUM_OBJECT = (1 << 64) - 10
INLINE, REGULAR, PREALLOC = 0, 1, 2
NO_HOLES = 0x200                    # s_incompat_flags
MAX_HELD = 1 << 20                  # items and names held in memory, and ...
MAX_BYTES = 256 << 20               # ... their bytes: past either there is no view
LAST = (1 << 64) - 1
GENERATION, SIZE, NBYTES, NLINK, MODE = 0, 16, 24, 40, 52       # in an inode item: u64, u64, u64, u32, u32


class BtrfsReplay(Replay):
    """What a view of a Btrfs volume was made of."""

    def __init__(self):
        super().__init__()
        self.subvolumes = self.inodes = 0
        self.gone = 0                   # logs of a subvolume that is no longer there
        self.transactions = self.blocks = None      # it has none: a log tree is not a list of transactions

    @property
    def unfinished(self) -> dict:
        return {"logged_files_and_folders": self.inodes, "logged_subvolumes": self.subvolumes}

    @property
    def note(self) -> str:
        return (f"{self.as_linux('log tree')}: {_count(self.inodes, 'inode')} of {_count(self.subvolumes, 'subvolume')} "
                f"read from the log, {self.differs} of them different in place. Linux would also give what it adds a name to or takes "
                "one from the time of that replay: here the times are those on the disk") + self.unread_said

    @property
    def short(self) -> str:
        return f"read with the log tree{self.in_part} replayed in memory by cdexp: not as the trees lie on the disk"


class Budget:
    def __init__(self, left: int, size: int = MAX_BYTES):
        self.left, self.size = left, size

    def spend(self, n: int = 1, size: int = 0) -> None:
        self.left -= n
        self.size -= size
        if self.left < 0 or self.size < 0:
            raise NoReplay(f"its log tree, and what it changes, are more than the {MAX_HELD:,} items, or the {MAX_BYTES >> 20} MiB, "
                           "that are held in memory")


class Names:
    """The names by which an inode is known: those of its INODE_REF and INODE_EXTREF items, each found without a search."""

    def __init__(self, items, budget: Budget):
        self.by_folder: dict[int, dict[bytes, tuple]] = {}      # folder -> name -> (index number, type, offset of its item)
        self.by_item: dict[tuple[int, int], dict[tuple[int, bytes], None]] = {}
        self.count, self.budget = 0, budget
        for kind, offset, data in items:
            for folder, name, index in _refs(kind, offset, data):
                self.add(folder, name, index, kind, offset)

    def has(self, folder: int, name: bytes) -> bool:
        return name in self.by_folder.get(folder, ())

    def add(self, folder: int, name: bytes, index: int, kind: int, offset: int) -> None:
        self.budget.spend(1, len(name))
        self.remove(folder, name)
        self.by_folder.setdefault(folder, {})[name] = index, kind, offset
        self.by_item.setdefault((kind, offset), {})[folder, name] = None
        self.count += 1

    def remove(self, folder: int, name: bytes) -> None:
        found = self.by_folder.get(folder, {}).pop(name, None)
        if found is not None:
            del self.by_item[found[1:]][folder, name]
            self.count -= 1

    def items(self, kind: int) -> dict[int, bytes]:
        """The items of one type as the tree has them."""
        out = {}
        for (which, offset), names in self.by_item.items():
            if which == kind and names:
                out[offset] = b"".join((struct.pack("<QH", self.by_folder[folder][name][0], len(name)) if kind == INODE_REF else
                                        struct.pack("<QQH", folder, self.by_folder[folder][name][0], len(name))) + name
                                       for folder, name in names)
        return out


class Groups:
    """The items of a subvolume's tree by (inode, type), those looked at held in memory, and changed there."""

    def __init__(self, tree, budget: Budget):
        self.tree, self.budget = tree, budget
        self.held: dict[tuple[int, int], dict[int, bytes]] = {}
        self.names: dict[int, dict[bytes, int]] = {}        # folder -> name -> its index number
        self.known: dict[int, Names] = {}
        self.starts: dict[int, list[int]] = {}              # where each extent of a file begins, rising

    def group(self, inode: int, kind: int) -> dict[int, bytes]:
        found = self.held.get((inode, kind))
        if found is None:
            found = {}
            for item, data in self.tree.cursor().iter(inode, kind, 0, ignore_offset=True):
                self.budget.spend(1, len(data))
                found[item.key.offset] = bytes(data)
            self.budget.spend()
            self.held[inode, kind] = found
        return found

    def names_of(self, inode: int) -> Names:
        found = self.known.get(inode)
        if found is None:
            found = self.known[inode] = Names([(kind, offset, data) for kind in (INODE_REF, INODE_EXTREF)
                                               for offset, data in self.group(inode, kind).items()], self.budget)
        return found

    def extents(self, inode: int) -> tuple[list[int], dict[int, bytes]]:
        items = self.group(inode, EXTENT_DATA)
        if inode not in self.starts:
            self.starts[inode] = sorted(items)
        return self.starts[inode], items

    def finish(self) -> None:
        """The names of each inode as items again."""
        for inode, names in self.known.items():
            for kind in (INODE_REF, INODE_EXTREF):
                self.held[inode, kind] = names.items(kind)

    def inode(self, inode: int) -> bytes | None:
        return self.group(inode, INODE_ITEM).get(0)

    def set_inode(self, inode: int, at: int, form: str, value: int) -> None:
        raw = bytearray(self.group(inode, INODE_ITEM)[0])
        struct.pack_into(form, raw, at, value)
        self.held[inode, INODE_ITEM][0] = bytes(raw)

    def by_name(self, folder: int) -> dict[bytes, int]:
        found = self.names.get(folder)
        if found is None:
            found = self.names[folder] = {_entry(data)[2]: index for index, data in self.group(folder, DIR_INDEX).items()}
        return found


def _entry(data: bytes) -> tuple[int, int, bytes, int]:
    """(inode or subvolume, its key's type, name, file type) of a folder's index item."""
    if len(data) < 30:
        raise ValueError(f"a folder's entry of {len(data)} bytes, where Btrfs has 30 and the name")
    target, kind = struct.unpack_from("<QB", data)
    length, = struct.unpack_from("<H", data, 27)
    return target, kind, _name(data, 30, length), data[29]


def _refs(kind: int, offset: int, data: bytes) -> list[tuple[int, bytes, int]]:
    """(folder, name, index number) of each name in an INODE_REF or INODE_EXTREF item."""
    head, out, at = (10 if kind == INODE_REF else 18), [], 0
    for folder, name in _names(kind, offset, data):
        out.append((folder, name, struct.unpack_from("<Q", data, at + head - 10)[0]))
        at += head + len(name)
    return out


def _attributes(data: bytes) -> list[tuple[bytes, bytes]]:
    """(name, whole record) of each extended attribute in an item."""
    out, at = [], 0
    while at + 30 <= len(data):
        value, length = struct.unpack_from("<HH", data, at + 25)
        end = at + 30 + length + value
        if end > len(data):
            raise ValueError("an extended attribute that goes on past its item")
        out.append((data[at + 30:at + 30 + length], data[at:end]))
        at = end
    return out


class Subvolume:
    """One subvolume, and its log laid over it."""

    def __init__(self, tree, log: dict, budget: Budget, sector: int, no_holes: bool):
        self.at, self.log = Groups(tree, budget), log
        self.sector, self.no_holes = sector, no_holes
        self.count_again: set[int] = set()
        self.extents_changed: set[int] = set()
        self.known: dict[int, Names] = {}                   # the names that the log gives an inode
        self.compared: set[tuple[int, int]] = set()         # (inode, folder) whose names were held against the log's
        self.logged = [inode for inode, kind in sorted(log) if kind == INODE_ITEM
                       and self._links(log[inode, kind].get(0, b""))]

    @staticmethod
    def _links(raw: bytes) -> int:
        if len(raw) < 160:
            raise ValueError(f"an inode item of {len(raw)} bytes, where Btrfs has 160")
        return struct.unpack_from("<I", raw, NLINK)[0]

    def replay(self) -> None:
        kept = set(self.logged)             # one logged with no link left is passed over, with all it has
        for inode in self.logged:
            self._inode(inode)
        for (folder, kind), items in sorted(self.log.items()):
            if kind == DIR_INDEX and folder in kept:
                for index, data in sorted(items.items()):
                    self._logged_name(folder, index, data)
        for (inode, kind), items in sorted(self.log.items()):
            if inode not in kept:
                continue
            for offset, data in sorted(items.items()):
                if kind == XATTR:
                    self.at.group(inode, XATTR)[offset] = data
                elif kind in (INODE_REF, INODE_EXTREF):
                    self._logged_refs(inode, kind, offset, data)
                elif kind == EXTENT_DATA:
                    self._logged_extent(inode, offset, data)
        self._count_links()
        for inode in self.extents_changed:
            if self.at.inode(inode) is not None:
                self.at.set_inode(inode, NBYTES, "<Q", sum(_held_bytes(e) for e in self.at.group(inode, EXTENT_DATA).values()))
        self.at.finish()

    # -- the first pass -------------------------------------------------------------------------------------------

    def _inode(self, inode: int) -> None:
        raw = self.log[inode, INODE_ITEM][0]
        mode, = struct.unpack_from("<I", raw, MODE)
        self._attributes_gone(inode)
        if stat.S_ISDIR(mode):
            self._names_gone(inode)
        self._write_inode(inode, raw, mode)
        if stat.S_ISREG(mode):
            size, = struct.unpack_from("<Q", self.at.inode(inode), SIZE)
            self._drop(inode, -(-size // self.sector) * self.sector, LAST)
        self.count_again.add(inode)

    def _attributes_gone(self, inode: int) -> None:
        now = self.log.get((inode, XATTR), {})
        items = self.at.group(inode, XATTR)
        for offset, data in list(items.items()):
            left = {name for name, _ in _attributes(now.get(offset, b""))}
            kept = b"".join(record for name, record in _attributes(data) if name in left)
            if kept:
                items[offset] = kept
            else:
                del items[offset]

    def _names_gone(self, folder: int) -> None:
        if self.at.inode(folder) is None:
            return
        logged = self.log.get((folder, DIR_INDEX), {})
        ranges = [(first, struct.unpack_from("<Q", data)[0]) for first, data in self.log.get((folder, DIR_LOG_INDEX), {}).items()]
        entries = self.at.group(folder, DIR_INDEX)
        order, done = sorted(entries), -1
        for first, last in sorted(ranges):
            at = bisect_left(order, max(first, done + 1))       # (each entry once, though ranges lie over each other)
            done = max(done, last)
            while at < len(order) and order[at] <= last:
                index = order[at]
                at += 1
                target, kind, name, _ = _entry(entries[index])
                if index in logged and _entry(logged[index])[2] == name:
                    continue
                if kind != INODE_ITEM or self.at.inode(target) is None:
                    raise NoReplay("the log takes away the name of a subvolume, or of an inode that is not there, "
                                   "so Linux would not mount the volume")
                self._unlink(folder, index)

    def _write_inode(self, inode: int, raw: bytes, mode: int) -> None:
        was, new = self.at.inode(inode), bytearray(raw)
        generation, size = struct.unpack_from("<Q", raw, GENERATION)[0], struct.unpack_from("<Q", raw, SIZE)[0]
        if was is not None and generation == 0:             # logged only as being there: of it, a file's size counts
            if stat.S_ISREG(mode) and stat.S_ISREG(struct.unpack_from("<I", was, MODE)[0]) and size:
                self.at.set_inode(inode, SIZE, "<Q", size)
            return
        struct.pack_into("<Q", new, NBYTES, struct.unpack_from("<Q", was, NBYTES)[0] if was is not None else 0)
        if stat.S_ISDIR(mode):                              # a folder's size is counted, a name at a time
            struct.pack_into("<Q", new, SIZE, struct.unpack_from("<Q", was, SIZE)[0] if was is not None else 0)
        self.at.group(inode, INODE_ITEM)[0] = bytes(new)

    # -- names ----------------------------------------------------------------------------------------------------

    def _in_log(self, inode: int, folder: int, name: bytes) -> bool:
        """Whether the log says that an inode has this name in this folder."""
        found = self.known.get(inode)
        if found is None:
            found = self.known[inode] = Names([(kind, offset, data) for kind in (INODE_REF, INODE_EXTREF)
                                               for offset, data in self.log.get((inode, kind), {}).items()], self.at.budget)
        return found.has(folder, name)

    def _logged_name(self, folder: int, index: int, data: bytes) -> None:
        target, kind, name, _ = _entry(data)
        if self.at.inode(folder) is None:
            raise NoReplay("the log has names of a folder that is not there")
        there = kind == INODE_ITEM and self.at.inode(target) is not None
        same = 0
        for at in (self.at.by_name(folder).get(name), index):
            entry = self.at.group(folder, DIR_INDEX).get(at)
            if entry is None or _entry(entry)[2] != name:
                continue
            if _entry(entry)[:2] == (target, kind):
                same += 1
            elif there:
                self._unlink(folder, at)
        if same == 2 or not there or self._in_log(target, folder, name):
            return                                          # (the last: its own item of names adds it, in the third pass)
        if self._link(folder, target, name, index, data) and not stat.S_ISDIR(struct.unpack_from("<I", self.at.inode(target), MODE)[0]):
            self.count_again.add(target)

    def _logged_refs(self, inode: int, kind: int, offset: int, data: bytes) -> None:
        names = _refs(kind, offset, data)
        if self.at.inode(inode) is None:
            raise NoReplay("the log has names of an inode that is not there")
        for folder, name, index in names:
            if self.at.inode(folder) is None:
                return
            entry = self.at.group(folder, DIR_INDEX).get(index)
            if self.at.by_name(folder).get(name) == index and entry is not None and _entry(entry)[:2] == (inode, INODE_ITEM):
                continue
            if inode == folder:                             # the subvolume's root, which is its own parent
                return
            if (inode, folder) not in self.compared:        # (once: the names given since are the log's)
                self.compared.add((inode, folder))
                for old, (at, _, _) in list(self.at.names_of(inode).by_folder.get(folder, {}).items()):
                    if not self._in_log(inode, folder, old):
                        self._unlink(folder, at, name=old)
            for at in (index, self.at.by_name(folder).get(name)):
                entry = self.at.group(folder, DIR_INDEX).get(at)
                if entry is not None and _entry(entry)[2] == name:
                    self._unlink(folder, at)
            self._link(folder, inode, name, index)
        now = {(folder, name) for folder, name, _ in names}
        known = self.at.names_of(inode)
        for folder, old in list(known.by_item.get((kind, offset), ())):
            if (folder, old) not in now and self.at.inode(folder) is not None:
                self._unlink(folder, known.by_folder[folder][old][0], name=old)
        for folder, name, index in names:                   # as the log has them, in the item in which it does
            known.add(folder, name, index, kind, offset)

    def _link(self, folder: int, inode: int, name: bytes, index: int, data: bytes | None = None) -> bool:
        entries, by_name = self.at.group(folder, DIR_INDEX), self.at.by_name(folder)
        if name in by_name or index in entries:
            return False
        if data is None:
            kind = _TYPES.get(stat.S_IFMT(struct.unpack_from("<I", self.at.inode(inode), MODE)[0]), 0)
            data = struct.pack("<QBQQHHB", inode, INODE_ITEM, 0, 0, 0, len(name), kind) + name
        self.at.budget.spend(1, len(data))
        entries[index], by_name[name] = data, index
        if not self.at.names_of(inode).has(folder, name):
            self.at.names_of(inode).add(folder, name, index, INODE_REF, folder)
        self._resize(folder, 2 * len(name))
        return True

    def _unlink(self, folder: int, index: int, name: bytes | None = None) -> None:
        """Take a name away, from the folder and from the inode it leads to; `name`: only if it is that one."""
        entries = self.at.group(folder, DIR_INDEX)
        if index not in entries or name is not None and _entry(entries[index])[2] != name:
            return
        by_name = self.at.by_name(folder)
        target, kind, name, _ = _entry(entries.pop(index))
        by_name.pop(name, None)
        self._resize(folder, -2 * len(name))
        if kind != INODE_ITEM:
            raise NoReplay("the log puts a file in the place of a subvolume")
        self.at.names_of(target).remove(folder, name)
        self.count_again.add(target)

    def _resize(self, folder: int, by: int) -> None:
        size, = struct.unpack_from("<Q", self.at.inode(folder), SIZE)
        self.at.set_inode(folder, SIZE, "<Q", max(0, size + by))

    def _count_links(self) -> None:
        while self.count_again:
            inode = self.count_again.pop()
            raw = self.at.inode(inode)
            if raw is None:
                continue
            links = self.at.names_of(inode).count
            if links != self._links(raw):
                self.at.set_inode(inode, NLINK, "<I", links)
            if not links and stat.S_ISDIR(struct.unpack_from("<I", raw, MODE)[0]):
                for index in list(self.at.group(inode, DIR_INDEX)):
                    self._unlink(inode, index)

    # -- contents -------------------------------------------------------------------------------------------------

    def _logged_extent(self, inode: int, start: int, data: bytes) -> None:
        if self.at.inode(inode) is None:
            raise NoReplay("the log has contents of an inode that is not there")
        length = _length(data)
        if data[20] == INLINE:
            length = -(-length // self.sector) * self.sector
        elif self.at.group(inode, EXTENT_DATA).get(start) == data:
            return
        self._drop(inode, start, start + length)
        hole = data[20] != INLINE and not struct.unpack_from("<Q", data, 21)[0]
        if not (hole and self.no_holes):
            self._put(inode, start, data)

    def _drop(self, inode: int, start: int, end: int) -> None:
        """Take a range of a file's contents away; an extent that reaches past it is cut."""
        self.extents_changed.add(inode)
        order, extents = self.at.extents(inode)
        n = max(0, bisect_right(order, start) - 1)          # the one that begins before the range can reach into it
        while n < len(order) and order[n] < end:
            at = order[n]
            data = extents[at]
            stop = at + _length(data)
            if stop <= start:
                n += 1
                continue
            if data[20] == INLINE and (at < start or end < stop):
                raise NoReplay("the log cuts contents that are kept in the tree itself, which Linux does not do")
            del extents[at], order[n]
            if data[20] == INLINE:
                continue
            if at < start:
                self._put(inode, at, data[:45] + struct.pack("<Q", start - at) + data[53:])
                n += 1
            if end < stop:
                skipped = 0 if not struct.unpack_from("<Q", data, 21)[0] else end - at
                self._put(inode, end, data[:37] + struct.pack("<QQ", struct.unpack_from("<Q", data, 37)[0] + skipped, stop - end)
                          + data[53:])
                n += 1

    def _put(self, inode: int, start: int, data: bytes) -> None:
        order, extents = self.at.extents(inode)
        self.at.budget.spend(1, len(data))
        if start not in extents:
            insort(order, start)
        extents[start] = data


_TYPES = {stat.S_IFREG: 1, stat.S_IFDIR: 2, stat.S_IFCHR: 3, stat.S_IFBLK: 4, stat.S_IFIFO: 5, stat.S_IFSOCK: 6, stat.S_IFLNK: 7}


def _length(data: bytes) -> int:
    """The bytes of the file that an extent stands for."""
    if len(data) < 21 or data[20] > PREALLOC or data[20] != INLINE and len(data) < 53:
        raise ValueError("an extent of a kind or a length that Btrfs does not have")
    return struct.unpack_from("<Q", data, 8 if data[20] == INLINE else 45)[0]


def _held_bytes(data: bytes) -> int:
    """What an extent adds to the bytes that an inode says it holds."""
    return 0 if data[20] != INLINE and not struct.unpack_from("<Q", data, 21)[0] else _length(data)


class ReplayedTree:
    """A subvolume's tree for the reader: the groups the replay held from its tables, all others from the volume."""

    def __init__(self, tree, groups: Groups):
        from dissect.btrfs.c_btrfs import c_btrfs

        self.tree, self.held, self.root_item, self.btrfs = tree, groups.held, tree.root_item, tree.btrfs
        self._item = c_btrfs.btrfs_item

    def _group(self, inode, kind):
        if kind == DIR_ITEM and (inode, DIR_INDEX) in self.held:        # the same entries, by a hash of the name
            from dissect.util.hash import crc32c

            return {(crc32c.update(1, _entry(data)[2]) ^ 0xFFFFFFFF) & 0xFFFFFFFF: data
                    for data in self.held[inode, DIR_INDEX].values()}
        return self.held.get((inode, kind))

    def _made(self, inode: int, kind: int, offset: int, data: bytes):
        item = self._item(bytes(len(self._item)))
        item.key.objectid, item.key.type, item.key.offset, item.size = inode, kind, offset, len(data)
        return item, memoryview(data)

    def find(self, objectid=None, type=None, offset=None):
        group = self._group(objectid, type)
        if group is None:
            return self.tree.find(objectid, type, offset)
        if offset is None and group:
            offset = min(group)
        if offset not in group:
            raise KeyError(f"Can't find item with key ({objectid}, {type}, {offset})")
        return self._made(objectid, type, offset, group[offset])

    def cursor(self) -> ReplayedTree:
        return self

    def iter(self, objectid=None, type=None, offset=None, ignore_offset=False):
        group = self._group(objectid, type)
        if group is None:
            yield from self.tree.cursor().iter(objectid, type, offset, ignore_offset=ignore_offset)
            return
        for at in sorted(group):
            if offset is None or at == offset or ignore_offset and at > offset:
                yield self._made(objectid, type, at, group[at])


def _log_of(tree, budget: Budget) -> dict:
    """{(inode, type): {offset: data}} of a log tree."""
    out: dict = {}
    for item, data in tree.cursor().walk():
        budget.spend(1, len(data))
        out.setdefault((item.key.objectid, item.key.type), {})[item.key.offset] = bytes(data)
    return out


def _unsound(fs) -> int:
    from .btrfs import _blocks

    return len(_blocks(fs).unsound)


def replay(reader, replayed: BtrfsReplay) -> None:
    """Lay the log trees over the trees of `reader` (a BtrfsFS that has listed nothing yet)."""
    from dissect.btrfs import btrfs as module
    from dissect.btrfs.c_btrfs import c_btrfs

    from .btrfs import CSUM_SIZES

    fs, sb = reader.fs, reader.fs.sb
    if not sb.log_root:
        raise NoReplay("the volume has no log tree: nothing is to be replayed", nothing=True)
    if fs.default_subvolume.tree is None:
        raise NoReplay("its default subvolume has no tree")
    budget, before = Budget(MAX_HELD), _unsound(fs)

    def tree(address: int, generation: int):
        return module.BTree(fs, root_item=c_btrfs.btrfs_root_item(bytenr=address, generation=generation))
    logs = _log_of(tree(sb.log_root, sb.generation + 1), budget).get((LOG, ROOT_ITEM), {})
    sums: dict[int, bytes] = {}
    size = CSUM_SIZES.get(sb.csum_type)
    trees: dict[int, ReplayedTree] = {}
    for oid, data in sorted(logs.items()):
        generation, address = struct.unpack_from("<Q", data, 160)[0], struct.unpack_from("<Q", data, 176)[0]
        log = _log_of(tree(address, generation), budget)
        try:
            own = fs.open_subvolume(oid).tree
        except KeyError:                                    # deleted since: Linux passes its log over
            replayed.gone += 1
            continue
        for start, raw in log.pop((CSUM_OBJECT, CSUM), {}).items():
            budget.spend(len(raw) // (size or 32), len(raw))
            for n in range(len(raw) // size if size else 0):
                sums[start + n * fs.sector_size] = raw[n * size:(n + 1) * size]
        one = Subvolume(own, log, budget, fs.sector_size, bool(sb.incompat_flags & NO_HOLES))
        one.replay()
        replayed.subvolumes += 1
        replayed.inodes += len(one.logged)
        replayed.differs += len(_differing(own, one.at, set(one.logged)))
        trees[oid] = ReplayedTree(own, one.at)
    if _unsound(fs) > before:
        raise NoReplay("a tree block that the replay needs is damaged in every copy, so Linux would not mount the volume")
    fs.cdexp_log_sums = sums
    _install(reader, trees)


def _differing(tree, groups: Groups, inodes: set) -> set:
    """Those of these inodes that are other ones in place, in anything that was looked at."""
    out: set = set()
    for (inode, kind), now in groups.held.items():
        if inode in inodes and inode not in out and now != {
                item.key.offset: bytes(data) for item, data in tree.cursor().iter(inode, kind, 0, ignore_offset=True)}:
            out.add(inode)
    return out


def _install(reader, trees: dict) -> None:
    """Give the reader the replayed trees, for every subvolume it opens from now on, and its root again."""
    fs = reader.fs
    opened = fs.open_subvolume

    def open_subvolume(objectid, parent=None):
        subvolume = opened(objectid, parent)
        if objectid in trees:
            subvolume.tree = trees[objectid]
        return subvolume
    fs.open_subvolume = open_subvolume
    for objectid in trees:
        for subvolume in (opened(objectid), fs.fs_tree, fs.default_subvolume):
            if subvolume.objectid == objectid:
                subvolume.inode.cache_clear()
                subvolume.resolve_path.cache_clear()
                subvolume.__dict__.pop("root", None)
                subvolume.tree = trees[objectid]
    fs.root = fs.default_subvolume.root
    reader.root_again()
