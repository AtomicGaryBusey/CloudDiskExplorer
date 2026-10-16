"""Hardening for dissect.extfs: block maps are walked with no depth, fan-out or loop checks.

ext4 extent trees: `_parse_extents` recurses into every index entry without checking that the
child's depth is one less, that the entry count fits the node, or that a block was not visited
before. A few index blocks that all point to the same child (a DAG) fan out geometrically: three
crafted blocks give 4 * 340^3 = 157 M extents, which `INode.dataruns` collects into one list.

ext2/3 block maps: `_parse_indirect` returns one list item per block of the declared file size,
including `[0] * n` for holes, so a sparse file (or a crafted size) of a few TiB builds a list of
hundreds of millions of block numbers. Indirect blocks are not checked for reuse either.

`patch()` replaces `_parse_extents` with a checked walk (depth <= 5 and strictly decreasing,
entries <= eh_max <= what the node holds, no block visited twice) and replaces the block-map half
of `INode.dataruns` with a walk that builds merged runs directly: a hole at any level is one
sparse run, and an indirect block seen twice is an error. Work and memory are then bounded by the
number of distinct blocks the tree really uses. Violations raise dissect.extfs `Error`, which the
directory walker counts as an unreadable directory and `cat`/`cp` report as an error.
"""

from __future__ import annotations

import io

_patched = False

MAX_EXTENT_DEPTH = 5  # EXT4_MAX_EXTENT_DEPTH in the Linux kernel


def patch() -> None:
    global _patched
    if _patched:
        return
    from dissect.extfs import extfs
    from dissect.extfs.c_ext import c_ext
    from dissect.extfs.exceptions import Error

    original_dataruns = extfs.INode.dataruns

    def _parse_extents(inode, buf, _depth=None, _seen=None):
        header = c_ext.ext4_extent_header(buf)
        if header.eh_magic != 0xF30A:
            raise Error("Invalid extent_header magic")
        block_size = inode.extfs.block_size
        if _seen is None:  # the root, in the inode's 60-byte i_block
            _seen = set()
            capacity = 4
            if header.eh_depth > MAX_EXTENT_DEPTH:
                raise Error(f"Extent tree depth {header.eh_depth} exceeds {MAX_EXTENT_DEPTH}")
        else:
            capacity = (block_size - 12) // 12
            if header.eh_depth != _depth:
                raise Error(f"Extent tree node has depth {header.eh_depth}, expected {_depth}")
        if header.eh_entries > header.eh_max or header.eh_max > capacity:
            raise Error(
                f"Extent tree node claims {header.eh_entries} of {header.eh_max} entries; it holds {capacity}"
            )
        if header.eh_depth == 0:
            for _ in range(header.eh_entries):
                yield c_ext.ext4_extent(buf)
            return
        children = []
        for _ in range(header.eh_entries):
            idx = c_ext.ext4_extent_idx(buf)
            children.append((idx.ei_leaf_hi << 32) | idx.ei_leaf_lo)
        for child in children:
            if child in _seen:
                raise Error(f"Extent tree visits block {child} twice")
            _seen.add(child)
            fh = inode.extfs.fh
            fh.seek(child * block_size)
            yield from _parse_extents(inode, io.BytesIO(fh.read(block_size)), header.eh_depth - 1, _seen)

    def _block_map_runs(inode) -> list[tuple[int | None, int]]:
        block_size = inode.extfs.block_size
        per_block = block_size // 4
        i_blocks = c_ext.uint32[15](inode.inode.i_block)
        runs: list[list] = []
        seen: set[int] = set()

        def add(block: int | None, count: int) -> None:
            if runs:
                last = runs[-1]
                if block is None and last[0] is None:
                    last[1] += count
                    return
                if block is not None and last[0] is not None and last[0] + last[1] == block:
                    last[1] += count
                    return
            runs.append([block, count])

        def walk(pointer: int, level: int, wanted: int) -> int:
            span = min(wanted, per_block**level)
            if pointer == 0:  # a hole: one sparse run, whatever its level
                add(None, span)
                return span
            if level == 0:
                add(pointer, 1)
                return 1
            if pointer in seen:
                raise Error(f"Indirect block {pointer} is used twice in {inode!r}")
            seen.add(pointer)
            child_span = per_block ** (level - 1)
            fh = inode.extfs.fh
            fh.seek(pointer * block_size)
            pointers = c_ext.uint32[min(per_block, (span + child_span - 1) // child_span)](fh)
            done = 0
            for child in pointers:
                done += walk(child, level - 1, span - done)
                if done >= span:
                    break
            return done

        remaining = (inode.size + block_size - 1) // block_size
        for block in i_blocks[: min(remaining, 12)]:
            add(block or None, 1)
        remaining -= min(remaining, 12)
        for level in (1, 2, 3):
            if remaining <= 0:
                break
            remaining -= walk(i_blocks[11 + level], level, remaining)
        return [(block, count) for block, count in runs]

    def dataruns(self):
        if not self._runlist and not self.inode.i_flags & c_ext.EXT4_EXTENTS_FL:
            self._runlist = _block_map_runs(self)
        return original_dataruns(self)

    extfs._parse_extents = _parse_extents
    extfs.INode.dataruns = dataruns
    _patched = True
