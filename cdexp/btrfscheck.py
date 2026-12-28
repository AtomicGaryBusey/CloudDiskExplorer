"""check-volume on Btrfs: what `btrfs scrub` checks, from an image and with nothing repaired.

Btrfs gives every block of its trees a checksum (with the block's address, the volume's ID and its generation), keeps
the checksum of each sector of the files' data in a tree of its own, and has a second copy of much of it (the DUP and
RAID1 profiles). Checked here, every copy of each, and not through the parser the volume is browsed with:

- the superblock's copies (at 64 KiB, 64 MiB and 256 GiB) against the first;
- every block of every tree the superblock and the root tree name, the log tree too: subvolumes, extents, checksums;
- with --integrity, every sector of data that has a checksum, and which file has a sector that fails.

The other commands check a block or sector as they read it, and use another copy where one is sound, so a damaged second
copy, and damage in what no file is read through, are seen here alone. Not checked: data written without checksums
(nodatacow), whose files are counted; parity and the mirror of striped profiles; space not in use.

Nothing is written.
"""

from __future__ import annotations

import bisect
import stat
import struct

from . import btrfs
from .bounded import Capped
from .damaged import MAX_FAILED, Budget, around

MAX_TREE_BLOCKS = 1 << 21   # tree blocks checked: 32 GiB of them, at the usual 16 KiB
MAX_FINDINGS = 50           # findings of one kind listed one by one; the rest counted
MAX_WRONG = 1 << 14         # runs of wrong sectors kept, to be given with their files
MAX_MATCHES = 1 << 22       # times one of them is held against a file's extent
STEP = 1 << 20              # bytes of data read at a time
PROGRESS = 1 << 12          # tree blocks, and MiB of data, between two words of progress (where a cancelled job ends)
COPIES = (1 << 16, 1 << 26, 1 << 38)            # where the superblock lies
HEADER, ITEM, POINTER, KEY = 101, 25, 33, struct.Struct("<QBQ")
INODE_ITEM, EXTENT_DATA, ROOT_ITEM = 1, 108, 132
FIRST_SUBVOLUME, LAST_SUBVOLUME, TOP_LEVEL, LOG = 256, (1 << 64) - 256, 5, (1 << 64) - 6
TREES = {1: "the root tree", 2: "the extent tree", 3: "the chunk tree", 4: "the device tree", 5: "the top-level subvolume's tree",
         7: "the checksum tree", 8: "the quota tree", 9: "the UUID tree", 10: "the free space tree",
         11: "the block group tree", (1 << 64) - 8: "a relocation tree", (1 << 64) - 9: "the data relocation tree"}


class BtrfsCheckError(Exception):
    pass


def _tree_name(tree: int) -> str:
    return TREES.get(tree) or f"subvolume {tree}'s tree"


class _Check:
    def __init__(self, fs: btrfs.BtrfsFS, fh, size: int, log, integrity: bool = False, never=lambda at, length: 0):
        self.fs, self.fh, self.size, self.log, self.integrity, self.never = fs, fh, size, log, integrity, never
        self.sb, self.logical = fs.fs.sb, fs.fs._logical_fh
        self.kind, self.sector, self.node = self.sb.csum_type, fs.fs.sector_size, self.sb.nodesize
        self.sum_size = btrfs.CSUM_SIZES.get(self.kind)
        if self.sum_size is None:
            raise BtrfsCheckError(f"checksum type {self.kind} is not known here, so nothing can be checked")
        if self.sector not in btrfs.SECTOR_SIZES or not 4096 <= self.node <= 65536 or self.node % 4096:
            raise BtrfsCheckError(f"the superblock gives sectors of {self.sector} bytes and tree blocks of {self.node}, which "
                                  "Btrfs does not have")
        self.blocks = btrfs._Blocks(self.sb)        # of its own: what is found here is not said to be of a file that is read
        self.budget, self.findings, self.listed = Budget(MAX_FAILED), [], {}
        self.seen: set[int] = set()
        self.crowded: set[int] = set()              # chunks that name more copies than there can be
        self.roots: list[tuple] = []                # (order, tree, address, generation, level, of the log)
        self.stopped = self.data_stopped = False
        self.copies = self.below = self.partial = self.unchecked = self.items = 0
        self.summed = self.data_read = self.sectors = 0
        self.wrong = Capped(MAX_WRONG)              # (address, length, why, whether a copy is sound, of the log)
        self.wrong_sectors = 0
        self.owners: dict[int, tuple] = {}          # of each run of them: (tree, inode, offset in the file or None)
        self.starts: list[int] | None = None
        self.matches = MAX_MATCHES

    def finding(self, check: str, detail: str, severity: str = "inconsistent", owner: tuple | None = None) -> None:
        n = self.listed[check] = self.listed.get(check, 0) + 1
        if n <= MAX_FINDINGS:
            row = {"check": check, "severity": severity, "detail": detail}
            if owner is not None:
                row["ref"], row["path"] = owner
            self.findings.append(row)

    # -- the superblock --

    def superblocks(self) -> int:
        """The copies of the superblock against the first: Linux writes all of them at each commit. How many there are."""
        there, first = 0, None
        for at in COPIES:
            if at + 4096 > self.size:
                break
            raw, bad = around(self.fh, at, 4096, self.budget)
            what = f"the superblock at byte {at} of the volume"
            if bad or len(raw) < 4096:
                self.finding("unread", f"{what} cannot be read, so it is not checked")
                continue
            there += 1
            if raw[64:72] != btrfs.MAGIC:
                self.finding("superblock", f"{what}: what is there is not one, by its magic")
                continue
            if raw[:self.sum_size] != btrfs._checksum(self.kind, raw[32:]):
                self.finding("superblock", f"{what}: its checksum is wrong, so it was damaged or changed after Linux wrote it")
                continue
            place, = struct.unpack_from("<Q", raw, 48)
            if place != at:
                self.finding("superblock", f"{what}: its checksum is right and it says that it belongs at byte {place}")
            if at == COPIES[0]:
                first = raw
            elif first is not None and self.same(raw) != self.same(first):
                made, now = (struct.unpack_from("<Q", r, 72)[0] for r in (raw, first))
                self.finding("superblock", f"{what} differs from the first" + (
                    f": it is of generation {made}, and the first of {now}" if made != now else ""))
        return there

    @staticmethod
    def same(raw: bytes) -> bytes:
        """What all copies have alike: not their place and checksum, nor what tells of the log tree, for which Linux writes
        the first copy alone when a file is synced."""
        return raw[32:48] + raw[56:96] + raw[112:200] + raw[201:]

    # -- copies --

    def chunk(self, address: int):
        k = bisect.bisect_right(self.logical._chunk_offsets, address) - 1
        chunk = self.logical.chunks[k] if k >= 0 else None
        return chunk if chunk is not None and address < chunk.offset + chunk.length else None

    def places(self, chunk, address: int) -> list[tuple]:
        """(stream, place in it, words for it, its byte on the volume or None) of each copy that is here."""
        from dissect.btrfs.c_btrfs import BTRFS_BLOCK_GROUP_STRIPE_MASK

        if chunk.type & BTRFS_BLOCK_GROUP_STRIPE_MASK:      # spread over devices: as it is read
            return [(self.logical, address, f"logical address {address:#x}", None)]
        out, most = [], btrfs._allowed_copies(chunk)
        if len(chunk.stripes) > most and chunk.offset not in self.crowded:
            self.crowded.add(chunk.offset)
            self.finding("pointer", f"the chunk at logical address {chunk.offset:#x} names {len(chunk.stripes)} copies, where its "
                                    f"profile has {most}: the others were not checked")
        for stripe in [stripe for stripe in chunk.stripes if stripe.fh is not None][:most]:
            at = stripe.offset + address - chunk.offset
            out.append((stripe.fh, at, f"byte {at} of the volume", at))
        return out

    # -- the trees --

    def charge(self) -> bool:
        if not self.stopped and len(self.seen) >= MAX_TREE_BLOCKS:
            self.stopped = True
            self.finding("limit", f"more than {MAX_TREE_BLOCKS} tree blocks: the rest not checked", "note")
        return not self.stopped

    def block(self, tree: str, address: int, generation: int) -> bytes | None:
        """A tree block, each copy of which is checked; the first sound one is given, None where there is none."""
        chunk = self.chunk(address)
        if chunk is None or address + self.node > chunk.offset + chunk.length:
            self.finding("pointer", f"{tree} names a block at logical address {address:#x}, where the volume has no chunk")
            return None
        sound, wrong = None, []
        for fh, at, words, _ in (places := self.places(chunk, address)):
            raw, bad = around(fh, at, self.node, self.budget)
            self.copies += 1
            why = "it cannot be read" if bad else self.blocks.wrong(raw, address, generation)
            if why is None:
                sound = raw if sound is None else sound
            else:
                wrong.append(f"the copy at {words}: {why}")
        if wrong:
            others = len(places) - len(wrong)
            self.finding("tree-block", f"a block of {tree} at logical address {address:#x}: {'; '.join(wrong)}. " + (
                "Another copy of it is sound, and is what cdexp and Linux read" if others else
                "There is no sound copy, so what lies below it was not checked"))
        return sound

    def tree(self, tree: int, address: int, generation: int, level: int, in_log: bool = False) -> None:
        name = "the log's root tree" if tree == LOG else ("the log of " if in_log else "") + _tree_name(tree)
        stack = [(address, generation, level, None)]
        while stack and not self.stopped:
            address, generation, level, first = stack.pop()
            if address in self.seen:        # subvolumes and their snapshots share blocks
                continue
            if not self.charge():
                break
            self.seen.add(address)
            if len(self.seen) % PROGRESS == 0:
                self.log(f"check-volume: {len(self.seen)} tree blocks checked")
            raw = self.block(name, address, generation)
            if raw is None:
                self.below += 1
                continue
            count, its_level = struct.unpack_from("<IB", raw, 96)
            wide = POINTER if level else ITEM
            keys = [KEY.unpack_from(raw, HEADER + n * wide) for n in range(min(count, (self.node - HEADER) // wide))]
            odd = (f"it is of level {its_level}, and level {level} was due" if its_level != level or level > btrfs.MAX_LEVEL else
                   f"it counts {count} items, more than it has room for" if len(keys) < count else
                   "it holds no items" if not keys and (level or first is not None) else
                   "its first key is not the one that leads to it" if first is not None and keys[0] != first else
                   "its keys are out of order" if any(a >= b for a, b in zip(keys, keys[1:])) else None)
            if odd:
                self.finding("pointer", f"a block of {name} at logical address {address:#x}: its checksum is right, and {odd}")
                self.below += 1
            elif level:
                stack += [(*struct.unpack_from("<QQ", raw, HEADER + n * POINTER + KEY.size), level - 1, keys[n])
                          for n in reversed(range(count))]
            else:
                self.leaf(tree, name, address, raw, keys, in_log)

    def leaf(self, tree: int, name: str, address: int, raw: bytes, keys: list, in_log: bool) -> None:
        subvolume = tree == TOP_LEVEL or FIRST_SUBVOLUME <= tree <= LAST_SUBVOLUME
        for n, (objectid, kind, offset) in enumerate(keys):
            at, size = struct.unpack_from("<II", raw, HEADER + n * ITEM + KEY.size)
            if HEADER + at + size > self.node:
                self.finding("pointer", f"a block of {name} at logical address {address:#x}: its checksum is right, and item "
                                        f"{n} lies past its end")
                continue
            data = raw[HEADER + at:HEADER + at + size]
            self.items += 1
            if kind == ROOT_ITEM and (tree == 1 or in_log and not subvolume) and size >= 239:
                self.root_item(offset if in_log else objectid, data, in_log)
            elif (objectid, kind) == (btrfs.CSUM_OBJECT, btrfs.CSUM_KEY) and (tree == btrfs.CSUM_TREE or in_log):
                self.data(offset, data, in_log)
            elif subvolume and kind == INODE_ITEM and size >= 72:
                mode, = struct.unpack_from("<I", data, 52)
                held, flags = (struct.unpack_from("<Q", data, x)[0] for x in (24, 64))
                self.unchecked += bool(stat.S_ISREG(mode) and held and flags & btrfs.NODATASUM)
            elif subvolume and kind == EXTENT_DATA and size >= 53 and data[20] in (1, 2):
                self.extent(tree, objectid, offset, data)

    def root_item(self, tree: int, data: bytes, in_log: bool) -> None:
        generation, _, address = struct.unpack_from("<QQQ", data, 160)
        refs, dropped = struct.unpack_from("<IQ", data, 216)
        if not address:
            return
        if not refs and dropped:            # a subvolume being deleted: the blocks before that key are free already
            self.partial += 1
            return
        # the checksums first, so that the files of what fails are met afterwards, on the one way through the trees
        order = 0 if tree == btrfs.CSUM_TREE else 1 if in_log else 2
        self.roots.append((order, tree, address, generation, data[238], in_log))

    # -- the data --

    def data(self, address: int, sums: bytes, in_log: bool) -> None:
        """The sectors one item of the checksum tree has the checksums of."""
        length = len(sums) // self.sum_size * self.sector
        self.summed += length
        if not self.integrity or self.data_stopped:
            return
        at, end = address, address + length
        while at < end and not self.data_stopped:
            chunk = self.chunk(at)
            if chunk is None:
                self.finding("pointer", f"the checksum tree has checksums for logical address {at:#x}, where the volume has "
                                        "no chunk")
                return
            step = min(end, chunk.offset + chunk.length, at + STEP) - at
            step -= step % self.sector
            if step <= 0:
                return
            if self.data_read > 2 * self.size:      # every copy counted: each place is named once, so this is crafted
                self.data_stopped = True
                self.finding("limit", "the checksum tree names more data than the volume can hold: the rest not checked", "note")
                return
            first = (at - address) // self.sector * self.sum_size
            copies = self.run(chunk, at, step, sums[first:first + step // self.sector * self.sum_size], in_log)
            before = self.data_read // (PROGRESS << 20)
            self.data_read += step * copies
            if self.data_read // (PROGRESS << 20) != before:
                self.log(f"check-volume: {self.data_read >> 20} MiB of files' data checked")
            at += step

    def run(self, chunk, address: int, length: int, sums: bytes, in_log: bool) -> int:
        """Check some sectors in every copy, of which it gives the number."""
        places, wrong = self.places(chunk, address), {}         # {sector: [what is wrong with each copy]}
        for fh, at, words, on_volume in places:
            raw, bad = around(fh, at, length, self.budget)
            for n in range(length // self.sector):
                place = n * self.sector
                piece = raw[place:place + self.sector]
                if any(start < at + place + self.sector and at + place < end for start, end in bad) or len(piece) < self.sector:
                    why = "cannot be read"
                elif btrfs._checksum(self.kind, piece) == sums[n * self.sum_size:(n + 1) * self.sum_size]:
                    continue
                elif on_volume is not None and self.never(on_volume + place, self.sector):
                    why = "was never read by whoever made this image"
                else:
                    why = "fails its checksum"
                wrong.setdefault(n, []).append((why, words if place == 0 else
                                                f"logical address {at + place:#x}" if on_volume is None else
                                                f"byte {on_volume + place} of the volume"))
        self.sectors += length // self.sector
        self.wrong_sectors += len(wrong)
        last = None
        for n, copies in sorted(wrong.items()):
            whys = tuple(why for why, _ in copies)
            if last is not None and last[0] == n - 1 and last[1] == whys:
                last[2][1] += self.sector
            else:
                self.wrong.add(run := [address + n * self.sector, self.sector, copies, len(places) - len(copies), in_log])
                last = [n, whys, run]
                continue
            last[0] = n
        return len(places)

    def extent(self, tree: int, inode: int, offset: int, data: bytes) -> None:
        """Whose data a run of wrong sectors is: the first file met that has it."""
        if not self.wrong.items:
            return
        if self.starts is None:
            self.wrong.items.sort(key=lambda run: run[0])
            self.starts = [run[0] for run in self.wrong.items]
        disk, held, inside, length = struct.unpack_from("<QQQQ", data, 21)
        if not disk:
            return
        compressed = data[16]
        start, end = (disk, disk + held) if compressed else (disk + inside, disk + inside + length)
        n = max(0, bisect.bisect_right(self.starts, start) - 1)
        while n < len(self.starts) and self.starts[n] < end and self.matches:
            self.matches -= 1
            address, size = self.wrong.items[n][:2]
            if address + size > start and n not in self.owners:
                self.owners[n] = (tree, inode, None if compressed else offset + max(address, start) - start)
            n += 1

    def files(self) -> None:
        """A finding for each run of wrong sectors, with the file it is in."""
        paths = {}
        if self.owners:
            wanted = {key[:2] for key in self.owners.values()}
            for entry in self.fs.entries():
                key = btrfs._walk_key(self.fs._inodes.get(entry.ref))
                if key in wanted:
                    paths.setdefault(key, (entry.ref, entry.path))
        for n, (address, size, copies, sound, in_log) in enumerate(self.wrong.items):
            count = size // self.sector
            tree, inode, at = self.owners.get(n, (None, None, None))
            where = "; ".join(f"the copy from {words} {why}" for why, words in copies)
            whose = ("no file was found that has them" if tree is None else
                     f"from byte {at} of the file" if at is not None else "in a compressed part of the file")
            if tree is not None and (tree, inode) not in paths:
                whose += f" with inode {inode} in {_tree_name(tree)}, which is not in the listing"
            self.finding("data", f"{count} sector(s) of data at logical address {address:#x}: {where}. " + (
                "Another copy is sound, and is what cdexp and Linux read" if sound else
                "There is no sound copy. Those that fail were damaged, or changed outside the file system") + f" ({whose}"
                + ("; written just before the volume was last in use" if in_log else "") + ")",
                owner=paths.get((tree, inode)))
        if self.wrong.dropped:
            self.finding("limit", f"{self.wrong.dropped} more run(s) of sectors that fail are not listed", "note")

    def run_all(self) -> tuple[list[dict], dict]:
        self.log("check-volume: checking the superblocks and the trees" + (" and all data" if self.integrity else ""))
        supers, sb = self.superblocks(), self.sb
        self.tree(3, sb.chunk_root, sb.chunk_root_generation, sb.chunk_root_level)
        self.tree(1, sb.root, sb.generation, sb.root_level)
        if sb.log_root:                     # what was synced after the last commit, and is replayed at the next mount
            self.tree(LOG, sb.log_root, sb.generation + 1, sb.log_root_level, in_log=True)
        trees = len(self.roots) + 2
        self.roots.sort(key=lambda root: root[:2], reverse=True)
        while self.roots and not self.stopped:
            self.tree(*self.roots.pop()[1:])
        self.files()
        for check, n in self.listed.items():
            if n > MAX_FINDINGS:
                self.findings.append({"check": check, "severity": "note", "detail": f"{n - MAX_FINDINGS} more finding(s) of this kind"})
        if self.below:
            self.finding("not checked", f"{self.below} tree block(s) could not be followed: what lies below them, trees and data, "
                                        "was not checked", "note")
        coverage = {"superblocks": f"{supers} copies checked",
                    "tree blocks": f"{len(self.seen)} in {trees} trees, {self.copies} copies checked"}
        if self.partial:
            coverage["subvolumes being deleted"] = f"{self.partial} partly deleted: not checked"
        if sb.log_root:
            coverage["log tree"] = "there is one: the volume was not unmounted cleanly, and what it holds is replayed at the next mount"
        coverage["data"] = (
            f"{self.sectors} sector(s) of {self.sector} bytes checked, {self.wrong_sectors} with a copy that is not right"
            if self.integrity else f"not checked (--integrity): {self.summed} bytes have a checksum")
        coverage["files without checksums"] = (f"{self.unchecked} (nodatacow or nodatasum): their data cannot be checked"
                                               if self.unchecked else "0")
        if self.budget.spent:
            coverage["reads"] = self.budget.note()
        return self.findings, coverage


def check(volume, disk, log, integrity: bool = False) -> tuple[list[dict], dict]:
    """(findings, coverage) of a volume."""
    from . import neverread

    record = neverread.recorded(disk) if volume.offset is not None else None

    def never(at: int, length: int) -> int:
        return 0 if not record else sum(size for _, size in record.within(volume.offset + at, length))

    return _Check(volume.fs, volume.fh, volume.size, log, integrity, never).run_all()
