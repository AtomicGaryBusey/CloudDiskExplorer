"""A compound file ([MS-CFB]; OLE2): its storages and streams, their directory entries' times, and the bytes no
live stream holds. Read here from the header's FAT sectors and DIFAT, the directory's red-black trees and the mini
stream, for files dissect.ole cannot open (one with no mini FAT; docmeta.cfb_streams) and for what dissect.ole does
not give: free space, where a deleted stream's bytes stay until written over (Sticky Notes' deleted notes).
Raises ValueError for a damaged file."""

from __future__ import annotations

import struct
from dataclasses import dataclass

OLE_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")
MAXREGSECT = 0xFFFFFFFA            # the highest sector number; above it are FREESECT, ENDOFCHAIN, FATSECT, DIFSECT
NOSTREAM = 0xFFFFFFFF
MAX_ENTRIES = 100_000              # directory entries walked
FILETIME_EPOCH = 116_444_736_000_000_000


@dataclass
class Entry:
    sid: int
    name: str
    kind: int                      # 1 storage, 2 stream, 5 root
    left: int
    right: int
    child: int
    created: int | None            # ns since 1970, UTC; None where the entry has none
    modified: int | None
    start: int
    size: int


def _filetime(raw: bytes, at: int) -> int | None:
    value = struct.unpack_from("<Q", raw, at)[0]
    return (value - FILETIME_EPOCH) * 100 if FILETIME_EPOCH < value < 0x7FFFFFFFFFFFFFFF else None


class Compound:
    def __init__(self, data: bytes):
        if len(data) < 512 or data[:8] != OLE_MAGIC:
            raise ValueError("not an OLE compound file")
        shift, mini_shift = struct.unpack_from("<HH", data, 30)
        if shift not in (9, 12) or mini_shift != 6:
            raise ValueError(f"sector shift {shift} and mini sector shift {mini_shift} are not [MS-CFB]'s")
        self.data, self.shift = data, shift
        self.size = size = 1 << shift
        self.count = count = (len(data) - size) // size
        per = size // 4
        fat_count, dir_start = struct.unpack_from("<II", data, 0x2C)
        self.cutoff, self.mini_start, _, dif_start = struct.unpack_from("<IIII", data, 0x38)
        if fat_count > count:
            raise ValueError("the FAT is larger than the file")
        fat_sectors = [s for s in struct.unpack_from("<109I", data, 0x4C) if s <= MAXREGSECT]
        self.dif_sectors, seen = [], set()
        while dif_start <= MAXREGSECT and len(fat_sectors) < fat_count:
            if dif_start in seen:
                raise ValueError("the DIFAT loops")
            seen.add(dif_start)
            self.dif_sectors.append(dif_start)
            table = struct.unpack(f"<{per}I", self.sector(dif_start))
            fat_sectors += [s for s in table[:-1] if s <= MAXREGSECT]
            dif_start = table[-1]
        self.fat_sectors = fat_sectors[:fat_count]
        if len(set(self.fat_sectors)) != len(self.fat_sectors):
            raise ValueError("the FAT names a sector twice")
        self.fat = []                              # at most one entry per sector of the file, each sector read once
        for number in self.fat_sectors:
            self.fat.extend(struct.unpack(f"<{per}I", self.sector(number)))
        self.dir_sectors = self.chain(dir_start, self.fat, count + 1)
        self.directory = b"".join(self.sector(s) for s in self.dir_sectors)
        self.entries = min(len(self.directory) // 128, MAX_ENTRIES)
        if not self.entries:
            raise ValueError("no directory")
        self.root = self.entry(0)
        self._minifat = self._ministream = None
        self._children = None

    def sector(self, number: int) -> bytes:
        if number >= self.count:
            raise ValueError(f"sector {number} is past the end of the file")
        return self.data[self.size + number * self.size:self.size + (number + 1) * self.size]

    @staticmethod
    def chain(start: int, table, limit: int) -> list:
        out, seen = [], set()
        while start <= MAXREGSECT:
            if start >= len(table) or start in seen or len(out) >= limit:
                raise ValueError("a broken sector chain")
            seen.add(start)
            out.append(start)
            start = table[start]
        return out

    def entry(self, sid: int) -> Entry:
        raw = self.directory[sid * 128:(sid + 1) * 128]
        length = min(struct.unpack_from("<H", raw, 64)[0], 64)
        name = raw[:max(length - 2, 0)].decode("utf-16-le", "replace")
        left, right, child = struct.unpack_from("<III", raw, 68)
        start, size = struct.unpack_from("<IQ", raw, 116)
        return Entry(sid, name, raw[66], left, right, child, _filetime(raw, 100), _filetime(raw, 108), start,
                     size if self.shift == 12 else size & 0xFFFFFFFF)

    def children(self, storage: Entry) -> list[Entry]:
        """A storage's entries: a tree through left and right from its child. Every storage's are found in one walk
        of the directory from the root, each entry read once and given to the first storage that reaches it (in a
        sound file, its only one), so storages that share a tree cost no more than the directory's size."""
        if self._children is None:
            self._children, claimed, storages = {}, {0}, [self.root]
            while storages:
                parent = storages.pop()
                found, stack = [], [parent.child]
                while stack:
                    sid = stack.pop()
                    if sid >= self.entries or sid in claimed:
                        continue
                    claimed.add(sid)
                    item = self.entry(sid)
                    stack += [item.left, item.right]
                    if item.kind in (1, 2):
                        found.append(item)
                        if item.kind == 1:
                            storages.append(item)
                self._children[parent.sid] = found
        return self._children.get(storage.sid, [])

    def _mini(self):
        if self._minifat is None:                  # read once; chain() bounds both by the file's sectors
            per, minifat = self.size // 4, []
            for number in self.chain(self.mini_start, self.fat, self.count + 1):
                minifat.extend(struct.unpack(f"<{per}I", self.sector(number)))
            ministream = self.chain(self.root.start, self.fat, self.count + 1)
            self._minifat, self._ministream = minifat, ministream     # both, or neither when a chain is broken
        return self._minifat, self._ministream

    def mini_bytes(self) -> bytes:
        """The whole mini stream, live mini sectors and free alike."""
        _, ministream = self._mini()
        return b"".join(self.sector(s) for s in ministream)[:self.root.size]

    def read(self, item: Entry, limit: int) -> bytes:
        length = min(item.size, limit)
        # by the stream's own size, as MS-CFB says, not by what is read of it: a large stream read in part is in
        # the regular FAT all the same (the engineering review's D-434)
        if item.size < self.cutoff:
            minifat, ministream = self._mini()
            parts = []
            # the chain's guard is the stream's own length (chain() refuses one longer); only what is read is used
            for mini in self.chain(item.start, minifat, item.size // 64 + 2)[:length // 64 + 1]:
                at = mini * 64
                parts.append(self.sector(ministream[at // self.size])[at % self.size:at % self.size + 64]
                             if at // self.size < len(ministream) else b"")
            return b"".join(parts)[:length]
        chain = self.chain(item.start, self.fat, item.size // self.size + 2)[:length // self.size + 1]
        return b"".join(self.sector(s) for s in chain)[:length]

    def live(self) -> tuple[set, set]:
        """The sectors and mini sectors that live entries, the FAT, DIFAT and directory hold."""
        sectors = set(self.fat_sectors) | set(self.dif_sectors) | set(self.dir_sectors)
        minis: set = set()
        minifat, ministream = self._mini()
        sectors |= set(ministream) | set(self.chain(self.mini_start, self.fat, self.count + 1))
        stack = [self.root]
        while stack:                               # children() gives each entry to one storage: no repeats
            storage = stack.pop()
            for item in self.children(storage):
                if item.kind == 1:
                    stack.append(item)
                elif item.size < self.cutoff:
                    minis.update(self.chain(item.start, minifat, item.size // 64 + 2))
                else:
                    sectors.update(self.chain(item.start, self.fat, item.size // self.size + 2))
        return sectors, minis
