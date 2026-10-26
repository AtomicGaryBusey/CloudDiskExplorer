# ext4 extent trees are walked without depth, entry count or loop checks

**dissect.extfs `main`** (24cb582)

`_parse_extents` reads an extent tree node and recurses into every index entry's child block. It does not check:

- that the child's `eh_depth` is one less than its parent's (or the root's at most 5, `EXT4_MAX_EXTENT_DEPTH`);
- that `eh_entries <= eh_max`, and `eh_max` no more than the node holds (4 in the inode's 60-byte `i_block`,
  `(block_size - 12) / 12` in a block);
- that a block is not read twice.

So a node whose index entry points at its own block recurses until `RecursionError`, and index blocks that all name
one child fan out geometrically: with 4 KiB blocks, three crafted blocks give 4 x 340^3 = 157 million extents, which
`INode.dataruns` collects into one list. Linux checks each node this way (`ext4_ext_check` and
`ext4_ext_check_inode` in `fs/ext4/extents.c`) and refuses the inode otherwise.

## Reproduction

```python
import io
import struct
from types import SimpleNamespace

from dissect.extfs.extfs import _parse_extents

block_size = 1024
disk = bytearray(block_size * 8)
# block 5: an index node of depth 1 whose one entry points at block 5 again
disk[5 * block_size : 5 * block_size + 24] = struct.pack("<HHHHI", 0xF30A, 1, 84, 1, 0) + struct.pack("<IIHH", 0, 5, 0, 0)
root = struct.pack("<HHHHI", 0xF30A, 1, 4, 1, 0) + struct.pack("<IIHH", 0, 5, 0, 0)
inode = SimpleNamespace(extfs=SimpleNamespace(block_size=block_size, fh=io.BytesIO(bytes(disk))))
list(_parse_extents(inode, io.BytesIO(root)))  # RecursionError
```

## Suggested fix

Check each node as `ext4_ext_check` does, carrying the expected depth and a set of the blocks read down the walk, and
raise `Error` otherwise. A fix is staged; I can open a pull request if that is welcome.
