`_parse_extents` recursed into every index entry of an extent tree node without checking the child's depth, the entry count against the node, or blocks it had already read. A node whose index entry points at its own block recursed until `RecursionError`, and index blocks that all name one child fanned out geometrically: with 4 KiB blocks, three such blocks give 4 x 340^3 = 157 million extents, which `INode.dataruns` collected into one list.

Each node is now checked. The first two checks are those of Linux's `ext4_ext_check` (`fs/ext4/extents.c`); the third is an addition:
- the root's depth is at most `EXT4_MAX_EXTENT_DEPTH` (5), and each child's is one less than its parent's;
- `eh_entries` is at most `eh_max`, and `eh_max` at most what the node holds: 4 in the inode's 60-byte `i_block`, `(block_size - 12) / 12` in a block;
- no block is read twice in one tree.

Any other tree raises `Error`. The index entries of a node are read before its children are walked, so the node's buffer is not interleaved with the recursion.

**Testing:**
- `tests/test_extents.py::test_extent_tree` reads a two-level tree.
- `test_extent_tree_damaged` covers four index entries naming one child, a node pointing at itself, more entries than `eh_max`, `eh_max` larger than the inode's root holds, and a root of depth 6. Each fails on `main`: the node pointing at itself with `RecursionError`.
- `tox -e lint` and `tox -e py3` pass.

ext2/3 block maps (`_parse_indirect`) have related problems: one list item per block of the declared size, holes included, and indirect blocks not checked for reuse. They are left for a separate change.

Fixes #54
