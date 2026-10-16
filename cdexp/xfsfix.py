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
"""

from __future__ import annotations

from functools import cached_property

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

    xfs.XFS.walk_large_tree = walk_large_tree
    xfs.XFS.walk_small_tree = walk_small_tree
    xfs.INode._iter_blocks = _iter_blocks
    xfs.INode.dataruns = cached_property(dataruns)
    xfs.INode.dataruns.__set_name__(xfs.INode, "dataruns")
    _patched = True
