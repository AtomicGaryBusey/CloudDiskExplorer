The B+tree walkers (`_walk_large_tree` for an inode's extent list, `_walk_small_tree` for the inode B+tree) and the B+tree root in `INode._iter_blocks` followed every pointer of every interior node. They did not check the node's level, its record count against what the block holds, or blocks already visited. A node pointing back at itself recursed until `RecursionError`, and nodes pointing at one another fanned out geometrically.

The two walkers become one, `_walk_tree`, which checks each node before reading its children:
- its level is the one expected, one less than its parent's;
- no node is deeper than `MAX_BTREE_LEVELS` (16, deeper than any real tree: Linux now computes each tree's maximum from the file system's geometry, and the old fixed `XFS_BTREE_MAXLEVELS` was 9);
- its records fit in the block: a leaf's records, or a node's key/pointer pairs;
- the block has not been visited in this walk.

The inode's B+tree root is checked the same way: its level is 1 to 16, and its records fit in the data fork. Its subtrees share one set of visited blocks. A violation raises `Error`. `walk_large_tree`, `walk_small_tree` and `walk_extents` keep their arguments, plus optional `level` and `seen` for the root to pass down.

**Testing:**
- `tests/test_btree.py::test_btree_walk` reads a node of level 1 with two leaves.
- `test_btree_walk_damaged` covers one child named twice, a node pointing at itself, a child at the wrong level, a leaf with more records than fit, and a node of level 17. Each fails on `main`: the node pointing at itself with `RecursionError`.
- `test_btree_file` uses a new image, `tests/_data/xfs_btree.bin.gz` (400 KB in Git LFS). It was made on Linux (Debian 12, `mkfs.xfs -b size=4096`) by writing every other 4 KiB block of a file, which gives 5,990 extents in a B+tree. The file reads with the SHA-256 Linux gives, on `main` and with this change. There was no test of a B+tree-format file before.
- `tox -e lint` and `tox -e py3` pass.

Fixes #ISSUE
