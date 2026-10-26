# B+tree walkers follow pointers without level, record count or loop checks

**dissect.xfs `main`** (abac18b)

`XFS._walk_large_tree` and `_walk_small_tree` (used for an inode's B+tree extent list and for the inode B+tree) and the
B+tree root in `INode._iter_blocks` follow every pointer of every interior node. None checks:

- that a child's `bb_level` is one less than its parent's;
- that `bb_numrecs` fits in the block (or in the inode's data fork, for the root);
- that a block has not been visited already.

So a node whose pointer leads back to itself recurses until `RecursionError`, and nodes that point at one another
fan out geometrically: a crafted image can make listing one file walk the same blocks an exponential number of times.

## Reproduction

```python
import io
import struct
from types import SimpleNamespace

from dissect.xfs.c_xfs import c_xfs
from dissect.xfs.xfs import XFS

block_size = 4096
maxrecs = (block_size - 24) // 16
node = struct.pack(">IHHQQ", c_xfs.XFS_BMAP_MAGIC, 1, 1, 0, 0) + bytes(maxrecs * 8) + struct.pack(">Q", 5)
data = bytearray(block_size * 8)
data[5 * block_size : 5 * block_size + len(node)] = node  # block 5: a level 1 node whose one pointer is block 5

xfs = XFS.__new__(XFS)
xfs.fh, xfs.block_size, xfs._lblock_s = io.BytesIO(bytes(data)), block_size, c_xfs.xfs_btree_lblock
xfs.sb = SimpleNamespace(sb_agblocks=1 << 20, sb_agblklog=20)
list(xfs.walk_large_tree(5, 16, (c_xfs.XFS_BMAP_MAGIC,)))  # RecursionError
```

## Suggested fix

Check each node before reading its children (its level, its record count, and a set of blocks visited, shared by the
whole walk), and raise `Error` otherwise. A fix is staged; I can open a pull request if that is welcome.
