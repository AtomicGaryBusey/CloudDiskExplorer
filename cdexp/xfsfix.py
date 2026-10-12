"""Workaround for a dissect.xfs bug: unwritten (preallocated) extents are read as data.

Reported upstream as fox-it/dissect.xfs#55.

XFS marks extents that were allocated but never written (fallocate, preallocation by databases
and log writers) with the top bit of the extent record. Linux reads them as zeros; the blocks
still hold whatever was there before, often a deleted file's data. `INode.dataruns` ignores the
flag, so dissect returns those stale blocks as the file's contents. Found with
tests/fixtures/prealloc-xfs.img.gz (fallocate over blocks of deleted files).

`patch()` turns unwritten extents into sparse runs, which read as zeros.
"""

from __future__ import annotations

from functools import cached_property

_patched = False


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

    xfs.INode.dataruns = cached_property(dataruns)
    xfs.INode.dataruns.__set_name__(xfs.INode, "dataruns")
    _patched = True
