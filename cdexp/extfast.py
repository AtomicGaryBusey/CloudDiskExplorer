"""ext4's fast commits, replayed in memory over a volume whose whole transactions are replayed already (replayed.py).

A fast commit (fs/ext4/fast_commit.c of Linux 6.8, which is followed here) holds no copies of blocks. It says what was
done, in tags: this inode is now so (INODE), these blocks are its data (ADD_RANGE) or no longer are (DEL_RANGE), this
name was made (CREAT, LINK) or taken away (UNLINK). Linux does those things again at its next mount, one after the
other. So here, on blocks kept in memory.

What comes out has the names, sizes, contents, owners and modes that Linux gives. Three things are other than on a disk
that Linux has replayed, as nothing here reads them:

- where a new block of a folder or of a list of extents lies: any free block is taken, and never one twice;
- the block and inode bitmaps, the free counts and the checksums of what was changed: left as they were;
- the times that Linux sets to those of its mount, of a folder or a file that no INODE tag follows: those before.

Not followed, and no view then: a tag that gives blocks to a file that has no extents, a folder without extents that needs
a block, and a folder whose names are in its inode. No short symbolic link and no device was in a fast commit of the
volumes tried.
"""

from __future__ import annotations

import stat as statmod
import struct
from array import array
from bisect import bisect_left, bisect_right

from .bounded import Table
from .extdeleted import (EXTENT_MAGIC, EXTENTS_FL, INCOMPAT_FILETYPE, INLINE_DATA_FL, RO_METADATA_CSUM, Layout,
                         decode_inode, extents)
from .replayed import NoReplay, Overlay, _crc32c

ADD, DEL, CREAT, LINK, UNLINK, INODE, PAD, TAIL, HEAD = range(1, 10)
BLOCK_AT, GENERATION_AT = 0x28, 0x64            # i_block, i_generation
MAX_HELD = 64 << 20                             # bytes of blocks kept in memory
MAX_TAGS = 1 << 18
MAX_REGIONS = 1 << 18                           # ranges that the tags give to files
MAX_WORK = 1 << 28                              # bytes of folders and lists of blocks gone through, over all the tags
EACH = 64                                       # what an extent, or a step in the search for a free block, counts for
MAX_UNWRITTEN, MAX_WRITTEN = 32767, 32768       # blocks of one extent
MAX_BLOCK = (1 << 32) - 1                       # a file's last block has a number under it (EXT_MAX_BLOCKS)
TYPES = {statmod.S_IFREG: 1, statmod.S_IFDIR: 2, statmod.S_IFCHR: 3, statmod.S_IFBLK: 4, statmod.S_IFIFO: 5,
         statmod.S_IFSOCK: 6, statmod.S_IFLNK: 7}


def refused(what: str) -> NoReplay:
    return NoReplay(f"{what}, so Linux would not mount the volume")


def scan(log, sequence: int, inode_size: int) -> tuple[list, int]:
    """([(tag, its bytes, where the volume has it)] of the whole fast commits, how many they are): ext4_fc_replay_scan().
    `log`: replayed._Log. `sequence`: that of the transaction the journal would write next, which each names."""
    whole: list = []
    commits, tags, crc, met = 0, [], 0, 0
    names, most = range(9, 8 + 255 + 1), 4 + inode_size
    lengths = {ADD: (16,), DEL: (12,), CREAT: names, LINK: names, UNLINK: names, INODE: range(132, most + 1), HEAD: (8,)}

    def damaged(what):
        if not commits:
            raise refused(f"the first fast commit in the journal {what}")
        return whole, commits
    for number in range(log.last + 1, log.maxlen):
        raw, at = log.block(number), 0
        if number == log.last + 1 and struct.unpack_from("<H", raw)[0] != HEAD:
            break
        while at + 4 <= len(raw):
            tag, length = struct.unpack_from("<HH", raw, at)
            body = raw[at + 4:at + 4 + length]
            if len(body) < length or tag != PAD and not (length >= 8 if tag == TAIL else length in lengths.get(tag, ())):
                return damaged(f"has a tag that is none ({tag}, of {length} bytes)")
            if tag == HEAD:
                features, tid = struct.unpack("<II", body)
                if features:
                    raise refused(f"a fast commit has features that are not known ({features:#x})")
                if tid != sequence:
                    return whole, commits
            crc = _crc32c(raw[at:at + (8 if tag == TAIL else 4 + length)], crc)
            met += 1
            if met > MAX_TAGS:
                raise NoReplay(f"its fast commits have more than {MAX_TAGS} tags")
            if tag != PAD:
                tags.append((tag, body, log.blocks.place(number) + at))
            if tag == TAIL:
                if struct.unpack_from("<II", body) != (sequence, crc):
                    return damaged("has a wrong checksum")
                commits += 1
                whole += tags
                tags, crc = [], 0
            at += 4 + length
    return whole, commits


class Edited(Overlay):
    """A replayed volume with some of its blocks in memory: `held`, block -> (its bytes, the volume byte of the tag that
    changed it last)."""

    def __init__(self, base: Overlay):
        super().__init__(base, base.size, base.block_size, base.blocks, base.places)
        self.held: dict[int, list] = {}
        self._order: array | None = None

    def block(self, number: int) -> bytes:
        if number in self.held:
            return bytes(self.held[number][0])
        data = self._from_base(number * self.block_size, self.block_size)
        if len(data) != self.block_size:
            raise NoReplay(f"block {number}, which a fast commit changes, is past the end of the image")
        return data

    def change(self, number: int, at: int, data: bytes, tag: int) -> None:
        """`data` at byte `at` of a block. `tag`: where the volume has the tag that asks for it."""
        if number not in self.held:
            if (len(self.held) + 1) * self.block_size > MAX_HELD:
                raise NoReplay(f"its fast commits change more than {MAX_HELD >> 20} MiB of blocks")
            self.held[number] = [bytearray(self.block(number)), tag]
            self._order = None
        raw = self.held[number]
        raw[0][at:at + len(data)] = data
        raw[1] = tag

    def _within(self, start: int, length: int) -> array:
        """The blocks in memory of these bytes, rising."""
        if self._order is None:
            self._order = array("Q", sorted(self.held))
        if length <= 0:
            return self._order[:0]
        return self._order[bisect_left(self._order, start // self.block_size):
                           bisect_right(self._order, (start + length - 1) // self.block_size)]

    def read(self, n=-1):
        start = self._pos
        left = max(0, self.size - start)
        data = self._from_base(start, left if n is None or n < 0 else min(n, left))
        held = self._within(start, len(data))
        if held:
            data = bytearray(data)
            for number in held:
                at = number * self.block_size - start
                piece = self.held[number][0][max(0, -at):len(data) - at]
                data[max(0, at):max(0, at) + len(piece)] = piece
        self._pos = start + len(data)
        return bytes(data)

    def copies(self, start: int, length: int) -> list[tuple[int, int]]:
        """As Overlay's; for a block in memory, the byte of the tag that changed it last."""
        held = self._within(start, length)
        return sorted([c for c in self.base.copies(start, length) if c[0] not in self.held]
                      + [(number, self.held[number][1]) for number in held])


class Fast:
    """The replay. `tags`: (tag, its bytes, where the volume has it), of the whole fast commits, in their order."""

    def __init__(self, fs, base: Overlay, tags: list):
        self.view, self.tags = Edited(base), tags
        self.layout = layout = Layout(fs)
        self.sb, self.block_size, self.inode_size = fs.sb, layout.block_size, layout.inode_size
        self.changed: set = set()                       # inodes
        self.undated: set = set()                       # whose times Linux sets to its mount's
        self.budget = MAX_WORK
        self.runs: dict = {}                            # inode -> its extents, in order, laid down at the end
        self.many = 0                                   # how many these are
        self.tail = 12 if layout.ro_compat & RO_METADATA_CSUM else 0
        self.given = Table(MAX_REGIONS)                 # start -> end of the ranges the tags give to files
        for tag, body, _ in tags:
            if tag == ADD:
                _, start, count, _ = self._range(body)
                if not self.given.put(start, max(self.given.get(start, 0), start + count)):
                    raise NoReplay(f"its fast commits give more than {MAX_REGIONS} ranges of blocks to files")
        self._starts = sorted(self.given)
        reach, self._ends = 0, []
        for start in self._starts:
            reach = max(reach, self.given[start])
            self._ends.append(reach)
        self._free = layout.first_data_block

    def run(self) -> Edited:
        steps = {ADD: self.add_range, DEL: self.del_range, CREAT: self.create, LINK: self.link, UNLINK: self.unlink,
                 INODE: self.inode}
        for tag, body, place in self.tags:
            self.place = place
            if tag in steps:
                steps[tag](body)
        for number in sorted(self.changed):
            self._fill(number)
        for number in sorted(self.runs):
            self._lay(number)
        self.undated = {n for n in self.undated if self._get(n) is not None}
        return self.view

    def _spend(self, much: int) -> None:
        self.budget -= much
        if self.budget < 0:
            raise NoReplay(f"its fast commits need more than {MAX_WORK >> 20} MiB of folders and lists of blocks gone through")

    # -- inodes

    def _at(self, number: int) -> tuple[int, int]:
        """(block, byte in it) of an inode."""
        at = self.layout.inode_offset(number) if 0 < number <= self.layout.inodes_count else None
        if at is None or at + self.inode_size > self.view.size:
            raise refused(f"a fast commit names inode {number}, which the volume does not have")
        return divmod(at, self.block_size)

    def _raw(self, number: int) -> bytearray:
        block, at = self._at(number)
        return bytearray(self.view.block(block)[at:at + self.inode_size])

    def _write(self, number: int, raw) -> None:
        block, at = self._at(number)
        self.view.change(block, at, raw, self.place)
        self.changed.add(number)

    def _first(self) -> int:
        return self.sb.s_first_ino if self.sb.s_rev_level else 11

    def _get(self, number: int) -> bytearray | None:
        """ext4_iget(): the inode, or None where Linux says that there is none."""
        sb = self.sb
        special = {sb.s_usr_quota_inum, sb.s_grp_quota_inum} - {0}
        if number != 2 and number < self._first() or number in special \
                or number > self.layout.inodes_count:
            return None
        raw = self._raw(number)
        mode, = struct.unpack_from("<H", raw)
        links, = struct.unpack_from("<H", raw, 0x1A)
        return raw if links and statmod.S_IFMT(mode) in TYPES else None

    def inode(self, body: bytes) -> None:
        number, = struct.unpack_from("<I", body)
        new = body[4:]
        if number < self._first():
            raise refused(f"a fast commit changes inode {number}, which is a reserved one")
        raw = self._raw(number)
        raw[:BLOCK_AT] = new[:BLOCK_AT]
        raw[GENERATION_AT:len(new)] = new[GENERATION_AT:]
        flags, = struct.unpack_from("<I", raw, 0x20)
        if flags & EXTENTS_FL:
            if struct.unpack_from("<H", raw, BLOCK_AT)[0] != EXTENT_MAGIC:
                raw[BLOCK_AT:BLOCK_AT + 12] = struct.pack("<HHHHI", EXTENT_MAGIC, 0, 4, 0, 0)
                self._forget(number)
        else:
            self._forget(number)
            if flags & INLINE_DATA_FL:
                raw[BLOCK_AT:GENERATION_AT] = new[BLOCK_AT:GENERATION_AT]
        self._write(number, raw)
        self.undated.discard(number)
        if self._get(number) is None:
            raise refused(f"a fast commit has inode {number} as one that no file has")

    def _links(self, number: int, raw: bytearray, count: int) -> None:
        self.undated.add(number)
        struct.pack_into("<H", raw, 0x1A, count)
        if not count:                                   # ext4_evict_inode(): its blocks are given back
            self._forget(number)
            raw[4:8], raw[0x6C:0x70] = bytes(4), bytes(4)
            flags, = struct.unpack_from("<I", raw, 0x20)
            raw[BLOCK_AT:GENERATION_AT] = (struct.pack("<HHHHI", EXTENT_MAGIC, 0, 4, 0, 0) if flags & EXTENTS_FL else
                                           b"").ljust(GENERATION_AT - BLOCK_AT, b"\0")
        self._write(number, raw)

    # -- names

    @staticmethod
    def _entry(body: bytes) -> tuple[int, int, bytes]:
        parent, number = struct.unpack_from("<II", body)
        return parent, number, body[8:]

    def create(self, body: bytes) -> None:
        parent, number, name = self._entry(body)
        raw = self._get(number) if number >= self._first() else None
        if raw is None:
            raise refused(f"a fast commit names a new file, inode {number}, that is not there")
        if statmod.S_ISDIR(struct.unpack_from("<H", raw)[0]):
            if self._get(parent) is None:
                return
            self._new_folder(number, raw, parent)
        self._add_name(parent, number, name)
        raw = self._raw(number)
        self._links(number, raw, 1)

    def link(self, body: bytes) -> None:
        parent, number, name = self._entry(body)
        raw = self._get(number)
        if raw is not None and self._add_name(parent, number, name):
            count, = struct.unpack_from("<H", raw, 0x1A)
            self._links(number, self._raw(number), count + 1 & 0xFFFF)

    def unlink(self, body: bytes) -> None:
        parent, number, name = self._entry(body)
        raw = self._get(number)
        folder = self._get(parent) if raw is not None else None
        if folder is None:
            return
        found = self._find(parent, folder, name)
        if found is None:
            return
        block, at, before, inode = found
        if inode == number:                             # else the name is another file's by now
            self.undated.add(parent)
            data = self.view.block(block)
            length, = struct.unpack_from("<H", data, at + 4)
            if before is None:
                self.view.change(block, at, bytes(4), self.place)
            else:
                size = self._length(struct.unpack_from("<H", data, before + 4)[0]) + self._length(length)
                self.view.change(block, before + 4, struct.pack("<H", self._packed(size)), self.place)
        count, = struct.unpack_from("<H", raw, 0x1A)
        self._links(number, self._raw(number), count - 1)

    def _length(self, stored: int) -> int:
        """ext4_rec_len_from_disk()"""
        if self.block_size < 65536:
            return stored
        return self.block_size if stored in (0, 65535) else stored & 65532 | (stored & 3) << 16

    def _packed(self, length: int) -> int:
        return length if length < 65536 else 65535

    def _folder(self, number: int, raw: bytes):
        """(volume block, its bytes) of each block of a folder."""
        inode = decode_inode(bytes(raw), self.inode_size)
        if not statmod.S_ISDIR(inode["mode"]):
            raise refused(f"a fast commit names inode {number} as a folder, and it is none")
        if inode["flags"] & INLINE_DATA_FL:
            raise NoReplay(f"a fast commit changes folder inode {number}, whose names are in the inode itself, which is "
                           f"not followed here")
        blocks = inode["size"] // self.block_size
        for logical, start, count, _ in self._extents(number, raw):
            for block in range(start, start + max(0, min(count, blocks - logical))):
                self._spend(self.block_size)
                yield block, self.view.block(block)

    def _entries(self, data: bytes):
        """(its byte, the entry before it or None, inode, length, name) of each entry of a folder's block."""
        at, before = 0, None
        while at + 8 <= len(data):
            number, stored, size = struct.unpack_from("<IHB", data, at)
            length = self._length(stored)
            if length < 8 or length % 4 or at + length > len(data) or size + 8 > length:
                raise NoReplay("a folder that a fast commit changes is damaged")
            yield at, before, number, length, data[at + 8:at + 8 + size]
            at, before = at + length, at

    def _find(self, number: int, raw: bytes, name: bytes):
        """(block, byte, the entry before it in the block or None, inode) of a name in a folder, or None."""
        for block, data in self._folder(number, raw):
            if name in data:
                for at, before, inode, _, found in self._entries(data):
                    if inode and found == name:
                        return block, at, before, inode
        return None

    def _add_name(self, parent: int, number: int, name: bytes) -> bool:
        """ext4_add_entry(). False: the name is there already, or its folder is not."""
        folder = self._get(parent)
        if folder is None or not name:
            return False
        if self._find(parent, folder, name) is not None:
            return False
        self.undated.add(parent)
        kind = TYPES[statmod.S_IFMT(struct.unpack_from("<H", self._raw(number))[0])]
        size = struct.pack("<BB", len(name), kind) if self.layout.incompat & INCOMPAT_FILETYPE else \
            struct.pack("<H", len(name))
        need = 8 + len(name) + 3 & ~3
        for block, data in self._folder(parent, folder):
            if self._indexed(data):
                continue
            for at, _, inode, length, found in self._entries(data):
                used = 8 + len(found) + 3 & ~3 if inode else 0
                if self.tail and at == self.block_size - self.tail:
                    break
                if length - used >= need:
                    if used:
                        self.view.change(block, at + 4, struct.pack("<H", used), self.place)
                    self.view.change(block, at + used, struct.pack("<IH", number, self._packed(length - used)) + size
                                     + name, self.place)
                    return True
        block = self._append(parent, folder)
        self._empty(block)
        self.view.change(block, 0, struct.pack("<IH", number, self._packed(self.block_size - self.tail)) + size + name,
                         self.place)
        return True

    def _indexed(self, data: bytes) -> bool:
        """Whether this is a block of a folder's index: one entry, unused, over all of it; or the first, whose ".." is."""
        first = self._length(struct.unpack_from("<H", data, 4)[0])
        if first == self.block_size:
            return not struct.unpack_from("<I", data)[0] and struct.unpack_from("<H", data, 10)[0] != 0 \
                and struct.unpack_from("<H", data, 8)[0] >= struct.unpack_from("<H", data, 10)[0]
        return first == 12 and data[8:9] == b"." and data[20:22] == b".." and \
            self._length(struct.unpack_from("<H", data, 16)[0]) == self.block_size - 12

    def _empty(self, block: int) -> None:
        room = self.block_size - self.tail
        self.view.change(block, 0, struct.pack("<IHH", 0, self._packed(room), 0).ljust(room, b"\0"), self.place)
        if self.tail:
            self.view.change(block, room, struct.pack("<IHBBI", 0, 12, 0, 0xDE, 0), self.place)

    def _new_folder(self, number: int, raw: bytearray, parent: int) -> None:
        """ext4_init_new_dir()"""
        if struct.unpack_from("<I", raw, 0x20)[0] & INLINE_DATA_FL:
            raise NoReplay(f"a fast commit makes folder inode {number}, whose names are in the inode itself, which is "
                           f"not followed here")
        raw[4:8], raw[0x6C:0x70] = bytes(4), bytes(4)
        block = self._append(number, raw)
        kind = b"\2" if self.layout.incompat & INCOMPAT_FILETYPE else b"\0"
        self._empty(block)
        self.view.change(block, 0, struct.pack("<IHB", number, 12, 1) + kind + b".\0\0\0" + struct.pack(
            "<IHB", parent, self._packed(self.block_size - self.tail - 12), 2) + kind + b"..\0\0", self.place)

    def _append(self, number: int, raw: bytearray) -> int:
        """A new last block of a folder: ext4_append(), which makes none where there is one."""
        size, = struct.unpack_from("<I", raw, 4)
        logical, block = size // self.block_size, self._new_block()
        if struct.unpack_from("<I", raw, 0x20)[0] & EXTENTS_FL:
            if any(at <= logical < at + count for at, _, count, _ in self._extents(number, raw)):
                raise NoReplay(f"folder inode {number}, which a fast commit makes longer, has a block past its end already: "
                               f"that is not followed here")
            self._replace(number, raw, logical, 1, (logical, block, 1, False))
        else:
            raise NoReplay(f"a fast commit needs a new block for folder inode {number}, which has no extents: that is "
                           f"not followed here")
        struct.pack_into("<I", raw, 4, size + self.block_size)
        self._write(number, raw)
        return block

    def _fill(self, number: int) -> None:
        """A folder can have been longer than this replay needed, and an INODE tag gives it that size: its blocks without
        names are made, as a reader ends at a hole."""
        raw = self._raw(number)
        mode, = struct.unpack_from("<H", raw)
        size, flags = (struct.unpack_from("<I", raw, at)[0] for at in (4, 0x20))
        if not statmod.S_ISDIR(mode) or not flags & EXTENTS_FL or flags & INLINE_DATA_FL:
            return
        there = self._extents(number, raw)
        end = max((e[0] + e[2] for e in there), default=0)
        blocks = size // self.block_size
        if end < blocks:
            if (blocks - end) * self.block_size > MAX_HELD:
                raise NoReplay(f"folder inode {number} has {size} bytes, and blocks for {end * self.block_size} of them")
            for logical in range(end, blocks):
                block = self._new_block()
                self._replace(number, raw, logical, 1, (logical, block, 1, False))
                self._empty(block)
            self._write(number, raw)

    # -- blocks

    def _new_block(self) -> int:
        """A block that neither the volume nor a tag has in use."""
        layout = self.layout
        while self._free < layout.block_count:
            self._spend(EACH)
            self._free = block = self._past_full(self._free)
            self._free += 1
            i = bisect_right(self._starts, block) - 1
            if i >= 0 and self._ends[i] > block:
                self._free = self._ends[i]
            elif block not in self.view.held and layout.block_in_use(block) is False and not layout.classify(block)[0]:
                return block
        raise NoReplay("its fast commits need a new block, and the volume has none free")

    def _past_full(self, block: int) -> int:
        """The first block from this one on whose byte of the bitmap has a free block, or the next group's first."""
        layout = self.layout
        group, at = divmod(block - layout.first_data_block, layout.blocks_per_group)
        bitmap = layout._bitmap("block_bitmap", group) if group < len(layout.groups) else None
        if bitmap is None or at % (8 * layout.per_bit):
            return block
        rest = bitmap[at // (8 * layout.per_bit):]
        full = (len(rest) - len(rest.lstrip(b"\xff"))) * 8 * layout.per_bit
        return layout.first_data_block + group * layout.blocks_per_group + min(at + full, layout.blocks_per_group) \
            if full else block

    def _extents(self, number: int, raw: bytes) -> list[tuple[int, int, int, bool]]:
        """An inode's extents, in order. The list is not to be changed."""
        if number in self.runs:
            self._spend(EACH * (1 + len(self.runs[number])))
            return self.runs[number]
        notes: list = []

        def read(block):
            self._spend(self.block_size)
            return self.view.block(block) if block < self.layout.block_count else b""
        found = extents(decode_inode(bytes(raw), self.inode_size), read, notes)
        if notes:
            raise NoReplay(f"the list of blocks of inode {number}, which a fast commit changes, cannot be followed: "
                           f"{notes[0]}")
        self._spend(EACH * (1 + len(found)))
        return found

    def _forget(self, number: int) -> None:
        self.many -= len(self.runs.pop(number, ()))

    def _replace(self, number: int, raw: bytes, logical: int, count: int, new: tuple | None) -> None:
        """Give these blocks of a file to `new`, an extent, or to none."""
        runs = self.runs.get(number)
        if runs is None:
            runs = self._extents(number, raw)
            if any(a[0] + a[2] > b[0] for a, b in zip(runs, runs[1:])) or not all(run[2] for run in runs):
                raise NoReplay(f"the list of blocks of inode {number}, which a fast commit changes, names a block of it twice, "
                               f"or has a range of none")
            self.runs[number] = runs
            self.many += len(runs)
        first = bisect_left(runs, (logical,))
        if first and runs[first - 1][0] + runs[first - 1][2] > logical:
            first -= 1
        last = bisect_left(runs, (logical + count,), first)
        self._spend(EACH * (1 + last - first))
        piece = cut(runs[first:last], logical, count)
        if new:
            piece = sorted(piece + [new])
        self.many += len(piece) - (last - first)
        if self.many > MAX_REGIONS:
            raise NoReplay(f"the files that its fast commits change are in more than {MAX_REGIONS} ranges of blocks")
        runs[first:last] = piece

    def _range(self, body: bytes) -> tuple[int, int, int, bool]:
        """(the file's block, the volume's, how many, whether unwritten) of an ADD_RANGE tag."""
        logical, length, high, low = struct.unpack_from("<IHHI", body, 4)
        unwritten = length > MAX_WRITTEN
        length -= MAX_WRITTEN if unwritten else 0
        start = high << 32 | low
        if start + length > self.layout.block_count or logical + length > MAX_BLOCK:
            raise NoReplay(f"a fast commit names block {start + length - 1}, past the volume's or a file's end")
        return logical, start, length, unwritten

    def _file(self, number: int) -> bytearray | None:
        raw = self._get(number)
        if raw is not None and not struct.unpack_from("<I", raw, 0x20)[0] & EXTENTS_FL:
            raise NoReplay(f"a fast commit changes the blocks of inode {number}, which has no extents: that is not "
                           f"followed here")
        return raw

    def add_range(self, body: bytes) -> None:
        number, = struct.unpack_from("<I", body)
        logical, start, count, unwritten = self._range(body)
        raw = self._file(number)
        if raw is not None and count:
            self._replace(number, raw, logical, count, (logical, start, count, unwritten))
            self._write(number, raw)

    def del_range(self, body: bytes) -> None:
        number, logical, count = struct.unpack_from("<III", body)
        raw = self._file(number)
        if raw is not None and count:
            self._replace(number, raw, logical, count, None)
            self._write(number, raw)

    def _lay(self, number: int) -> None:
        """Write an inode's extents: in the inode itself where they fit, else in a tree of new blocks."""
        raw, runs = self._raw(number), self.runs[number]
        self.place = self.view.held[self._at(number)[0]][1]             # the tag that changed the inode last
        rows = [struct.pack("<IHHI", logical, count + MAX_WRITTEN * unwritten, start >> 32, start & 0xFFFFFFFF)
                for logical, start, count, unwritten in joined(runs)]
        each, depth = (self.block_size - 12) // 12, 0
        while len(rows) > 4:
            above = []
            for i in range(0, len(rows), each):
                part, block = rows[i:i + each], self._new_block()
                node = struct.pack("<HHHHI", EXTENT_MAGIC, len(part), each, depth, 0) + b"".join(part)
                self.view.change(block, 0, node.ljust(self.block_size, b"\0"), self.place)
                above.append(part[0][:4] + struct.pack("<IHH", block & 0xFFFFFFFF, block >> 32, 0))
            rows, depth = above, depth + 1
        raw[BLOCK_AT:GENERATION_AT] = (struct.pack("<HHHHI", EXTENT_MAGIC, len(rows), 4, depth, 0)
                                       + b"".join(rows)).ljust(GENERATION_AT - BLOCK_AT, b"\0")
        self._write(number, raw)


def cut(runs: list, logical: int, count: int) -> list:
    """Extents without these blocks of the file."""
    out, end = [], logical + count
    for at, start, n, unwritten in runs:
        if at + n <= logical or at >= end:
            out.append((at, start, n, unwritten))
            continue
        if at < logical:
            out.append((at, start, logical - at, unwritten))
        if at + n > end:
            out.append((end, start + end - at, at + n - end, unwritten))
    return out


def joined(runs: list) -> list:
    """Extents in order, those that go on from the one before them as one."""
    out: list = []
    for at, start, n, unwritten in sorted(runs):
        if out:
            a, s, m, u = out[-1]
            if (a + m, s + m, u) == (at, start, unwritten) and m + n <= (MAX_UNWRITTEN if u else MAX_WRITTEN):
                out[-1] = a, s, m + n, u
                continue
        out.append((at, start, n, unwritten))
    return out
