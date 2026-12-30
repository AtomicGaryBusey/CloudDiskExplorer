"""Workaround for a dissect.xfs bug: unwritten (preallocated) extents are read as data.

Reported upstream as fox-it/dissect.xfs#55.

XFS marks extents that were allocated but never written (fallocate, preallocation by databases
and log writers) with the top bit of the extent record. Linux reads them as zeros; the blocks
still hold whatever was there before, often a deleted file's data. `INode.dataruns` ignores the
flag, so dissect returns those stale blocks as the file's contents. Found with
tests/fixtures/prealloc-xfs.img.gz (fallocate over blocks of deleted files).

`patch()` turns unwritten extents into sparse runs, which read as zeros.

It also hardens the B+tree walkers (`walk_large_tree`, `walk_small_tree` and the BTREE-format data
fork in `INode._iter_blocks`). dissect follows every pointer of every interior node without
checking the node's level, its record count against what the block holds, or blocks it has
already visited, so a few crafted blocks that point to one another fan out geometrically (or loop
forever). The checked walk requires each child's level to be one less than its parent's, the
level to be at most `MAX_LEVELS`, bb_numrecs to fit in the block, and no block to be visited twice
in one walk; a violation raises dissect.xfs `Error`, which callers count per entry.

Times: seconds are signed, and only version 3 inodes have a birth time (see `patch`).

Directories: dissect reads an extent- or B+tree-format directory in file system blocks, but directory blocks are
`sb_blocksize << sb_dirblklog` bytes (`mkfs.xfs -n size=`; Amazon Linux 2023 uses 16 KiB on 4 KiB blocks). With
larger directory blocks it looks for a one-block directory's tail in the wrong place and lists nothing (`/etc` on
Amazon Linux 2023 came out empty), and reads only the first file system block of each block of a larger
directory. It also takes "one extent" to mean "one-block directory", which is wrong when a directory block spans
several extents. `iterdir` is replaced for these formats: whole directory blocks, and the block's own magic (XDB3
or XD2B: one-block directory, with a tail; XDD3 or XD2D: data block) says which layout it has.

Allocation groups: dissect reads the superblock's copy and the inode header (AGI) at the start of a group before any
inode of it, so with one of these two sectors lost, no file of that group was read: with the root folder's group, no
file at all. Where an inode lies follows from its number and the volume's own superblock, which is all that Linux goes
by: the copy is not read here, and the AGI only by what lists the inodes through it. Of the first group the AGI is asked
for as before, as the volume is recognised by it; `without_agi` opens one that has lost it.
"""

from __future__ import annotations

import io
import stat
from functools import cached_property

from .extfix import named_otherwise, type_of

_patched = False

MAX_LEVELS = 9  # XFS_BTREE_MAXLEVELS


def patch() -> None:
    global _patched
    if _patched:
        return
    from dissect.xfs import xfs

    def dataruns(self) -> list[tuple[int | None, int]]:
        runs = []
        run_offset = 0
        expected_runs = (self.size + self.xfs.block_size - 1) // self.xfs.block_size
        for offset, block, count, unwritten in self._iter_blocks():
            if offset != run_offset:
                runs.append((None, offset - run_offset))
                run_offset = offset
            if unwritten:
                runs.append((None, count))
            else:
                # Convert filesystem blocks (AG number + block in AG) to linear blocks.
                agnum, blknum = xfs.fsb_to_bb(block, self.ag.sb.sb_agblklog)
                runs.append((agnum * self.xfs.sb.sb_agblocks + blknum, count))
            run_offset += count
        if run_offset < expected_runs:
            runs.append((None, expected_runs - run_offset))
        return runs

    from dissect.xfs.c_xfs import c_xfs
    from dissect.xfs.exceptions import Error

    def _walk(fs, block, leaf_size, magic, small, agnum, level, seen):
        if block in seen:
            raise Error(f"B+tree visits block {block} twice")
        seen.add(block)
        header = fs._sblock_s if small else fs._lblock_s
        ptr_size = 4 if small else 8
        fs.fh.seek(block * fs.block_size)
        node = header(fs.fh)
        if magic and node.bb_magic not in magic:
            raise Error(f"B+Tree node has invalid magic 0x{node.bb_magic:x}")
        if node.bb_level > MAX_LEVELS or (level is not None and node.bb_level != level):
            raise Error(f"B+tree node at block {block} has level {node.bb_level}, expected {level}")
        room = fs.block_size - len(header)
        if node.bb_level == 0:
            if node.bb_numrecs > room // leaf_size:
                raise Error(f"B+tree leaf at block {block} claims {node.bb_numrecs} records")
            buf = fs.fh.read(node.bb_numrecs * leaf_size)
            for rec_num in range(node.bb_numrecs):
                yield buf[rec_num * leaf_size : (rec_num + 1) * leaf_size]
            return
        maxrecs = room // (2 * ptr_size)
        if node.bb_numrecs > maxrecs:
            raise Error(f"B+tree node at block {block} claims {node.bb_numrecs} of {maxrecs} records")
        fs.fh.seek(maxrecs * ptr_size, 1)  # pointers start after the key area
        ptrs = (c_xfs.uint32 if small else c_xfs.uint64)[node.bb_numrecs](fs.fh)
        for ptr in ptrs:
            if small:
                child = agnum * fs.sb.sb_agblocks + ptr
            else:
                child_ag, child_blk = xfs.fsb_to_bb(ptr, fs.sb.sb_agblklog)
                child = child_ag * fs.sb.sb_agblocks + child_blk
            yield from _walk(fs, child, leaf_size, magic, small, agnum, node.bb_level - 1, seen)

    def walk_large_tree(self, block, leaf_size, magic=None, _level=None, _seen=None):
        seen = set() if _seen is None else _seen
        yield from _walk(self, block, leaf_size, magic, False, 0, _level, seen)

    def walk_small_tree(self, block, agnum, leaf_size, magic=None):
        yield from _walk(self, agnum * self.sb.sb_agblocks + block, leaf_size, magic, True, agnum, None, set())

    def group(self, fs, fh, num):
        self.xfs, self.fh, self.num = fs, fh, num
        if num:
            self.sb = fs.sb
        else:
            fh.seek(0)
            self.sb = c_xfs.xfs_sb(fh)
            if self.sb.sb_magicnum != c_xfs.XFS_SB_MAGIC:
                raise Error("Not a valid XFS filesystem (magic mismatch)")
        sb = self.sb
        self.block_size = sb.sb_blocksize
        if self.block_size == 0 or self.block_size % 512:
            raise Error("Not a valid XFS filesystem (invalid block size)")
        self._inum_bits = sb.sb_agblklog + sb.sb_inopblog
        self._inum_mask = (1 << self._inum_bits) - 1
        self._inum_max = sb.sb_agblocks * sb.sb_inopblock
        if not num and not isinstance(fs, WithoutAgi):
            self.agi

    def agi(self):
        self.fh.seek(self.sb.sb_sectsize * 2)
        header = c_xfs.xfs_agi(self.fh)
        if header.agi_magicnum != c_xfs.XFS_AGI_MAGIC:
            raise Error(f"no inode header (AGI) at the start of allocation group {self.num}")
        return header

    original_iter_blocks = xfs.INode._iter_blocks

    def _iter_blocks(self):
        if self.inode.di_format != c_xfs.xfs_dinode_fmt.XFS_DINODE_FMT_BTREE:
            yield from original_iter_blocks(self)
            return
        df = self.datafork()
        root = c_xfs.xfs_bmdr_block(df)
        maxrecs = (df.size - 4) // 16
        if root.bb_numrecs > maxrecs or not 1 <= root.bb_level <= MAX_LEVELS:
            raise Error(f"{self!r}: B+tree root claims level {root.bb_level} and {root.bb_numrecs} records")
        df.seek(4 + maxrecs * 8)
        ptrs = c_xfs.uint64[root.bb_numrecs](df)
        seen = set()  # shared by all subtrees of this root
        magic = (c_xfs.XFS_BMAP_MAGIC, c_xfs.XFS_BMAP_CRC_MAGIC)
        for ptr in ptrs:
            agnum, blknum = xfs.fsb_to_bb(ptr, self.ag.sb.sb_agblklog)
            block = agnum * self.xfs.sb.sb_agblocks + blknum
            for record in self.xfs.walk_large_tree(block, 16, magic, root.bb_level - 1, seen):
                yield xfs.parse_fsblock(record)

    original_iterdir = xfs.INode.iterdir

    def iterdir(self):
        if self.filetype != stat.S_IFDIR or self.inode.di_format not in (
                c_xfs.xfs_dinode_fmt.XFS_DINODE_FMT_EXTENTS, c_xfs.xfs_dinode_fmt.XFS_DINODE_FMT_BTREE):
            yield from original_iterdir(self)
            return
        yield from _directory_entries(self, xfs, c_xfs)

    original_parse_ts = xfs._parse_ts

    def _parse_ts(ts: int, is_bigtime: bool) -> int:
        """The seconds of a time that is not a bigtime one are signed: dissect read 1969 as 2106."""
        value = original_parse_ts(ts, is_bigtime)
        return value if is_bigtime or not ts >> 63 else value - (1 << 32) * 1_000_000_000

    crtime_ns = xfs.INode.crtime_ns.fget
    xfs._parse_ts = _parse_ts
    # inodes before version 3 have no birth time: there, dissect read the start of the data fork as one
    xfs.INode.crtime_ns = property(lambda self: crtime_ns(self) if self.inode.di_version >= 3 else None)
    xfs.INode.iterdir = iterdir
    xfs.INode.filetype = property(lambda self: type_of(self._filetype, lambda: self.inode.di_mode))
    xfs.INode.cdexp_named = lambda self: named_otherwise(self._filetype, self.inode.di_mode)
    xfs.AllocationGroup.__init__ = group
    xfs.AllocationGroup.agi = cached_property(agi)
    xfs.AllocationGroup.agi.__set_name__(xfs.AllocationGroup, "agi")
    xfs.XFS.walk_large_tree = walk_large_tree
    xfs.XFS.walk_small_tree = walk_small_tree
    xfs.INode._iter_blocks = _iter_blocks
    xfs.INode.dataruns = cached_property(dataruns)
    xfs.INode.dataruns.__set_name__(xfs.INode, "dataruns")
    _patched = True


class WithoutAgi:
    """Marks the reader that `without_agi` makes."""


def without_agi(fh):
    """The reader of a volume whose first allocation group has lost its inode header. Its root folder's inode must be there, and
    be a folder's: the superblock alone can be left from an earlier use of the disk."""
    from dissect.xfs import xfs
    from dissect.xfs.exceptions import Error

    fs = type("XFS", (WithoutAgi, xfs.XFS), {})(fh)
    if fs.root.filetype != stat.S_IFDIR:
        raise Error("its root folder's inode is not a folder's")
    return fs


def _directory_entries(node, xfs, c_xfs):
    """The entries of an extent- or B+tree-format directory, read in directory blocks (see the module docstring)."""
    fs = node.xfs
    dir_block = fs.block_size << fs.sb.sb_dirblklog
    v5 = fs.version == 5
    one_block = (c_xfs.XFS_DIR3_BLOCK_MAGIC,) if v5 else (c_xfs.XFS_DIR2_BLOCK_MAGIC,)
    data = (c_xfs.XFS_DIR3_DATA_MAGIC,) if v5 else (c_xfs.XFS_DIR2_DATA_MAGIC,)
    header_type = c_xfs.xfs_dir3_data_hdr if v5 else c_xfs.xfs_dir2_data_hdr
    entry_type = c_xfs.xfs_dir2_data_entry_ftype if fs._has_ftype else c_xfs.xfs_dir2_data_entry
    tail_size, leaf_size = len(c_xfs.xfs_dir2_block_tail), len(c_xfs.xfs_dir2_leaf_entry)
    stream = node.open()
    for number in range(node.size // dir_block):
        stream.seek(number * dir_block)
        block_data = stream.read(dir_block)
        if len(block_data) < dir_block:
            break
        block = io.BytesIO(block_data)
        header = header_type(block)
        if header.magic in one_block:
            tail = c_xfs.xfs_dir2_block_tail(io.BytesIO(block_data[-tail_size:]))
            end = dir_block - tail_size - leaf_size * tail.count
            if end < block.tell():   # a tail that claims more leaf entries than the block holds
                raise xfs.Error(f"{node!r}: directory block {number} has a bad tail (count {tail.count})")
        elif header.magic in data:
            end = dir_block
        else:
            continue   # a hole, or not a data block
        while block.tell() < end:
            at = block.tell()
            if block_data[at:at + 2] == b"\xff\xff":   # unused space: tag, length
                unused = c_xfs.xfs_dir2_data_unused(block)
                if unused.length < 8 or unused.length % 8:
                    raise xfs.Error(f"{node!r}: directory block {number} has a bad free entry at {at}")
                block.seek(at + unused.length)
                continue
            try:
                entry = entry_type(block)
            except EOFError:
                break
            misalign = block.tell() % 8
            if misalign:
                block.seek(8 - misalign, io.SEEK_CUR)
            if entry.inumber >> 48 == 0xFFFF:   # XFS_DIR2_DATA_FREE_TAG
                break
            if not entry.namelen:
                break
            ftype = xfs.FILETYPES[entry.ftype] if fs._has_ftype else None
            yield fs.get_inode(entry.inumber, entry.name.decode(errors="surrogateescape"), ftype)
