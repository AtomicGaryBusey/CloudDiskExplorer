For a file mapped by block pointers (ext2, ext3, or ext4 without extents), `INode.dataruns` built a list of every block number, 0 for a hole, then merged the list into runs. Three problems:
- **The last run kept block 0 as its start.** When a file ended in a hole, its final run was `(0, n)`, so the end of the file read the start of the volume: the superblock, on 4 KiB blocks. There was no error, and files end in a hole whenever they are extended without being written.
- **One list item per block of the declared size,** holes included, so a sparse file of 1 TiB built a list of 268 million.
- **An indirect block used twice in one map** was not noticed.
- **Holes near block 1.** A hole followed by physical block 1 was merged with it into one run starting at block 0 (`[0, 1]` became `(0, 2)`).
- **Holes in the double and triple indirect levels.** A 0 pointer there made `_parse_indirect` read block 0 (the boot block and superblock area) as a list of block pointers.

`dataruns` now builds the runs while walking the map (`_block_map_runs`, replacing `_parse_indirect`):
- the 12 direct pointers, then the single, double and triple indirect blocks;
- a 0 pointer at any level is one sparse run of the blocks it stands for, merged with the sparse run before it;
- consecutive blocks are merged as before;
- an indirect block met a second time raises `Error`.

The walk reads only the pointers the declared size needs.

**Testing:**
- `tests/test_block_map.py::test_block_map_holes` uses a new image, `tests/data/ext2_holes.bin.gz` (100 KB in Git LFS). It was made on Linux (Debian 12, `mkfs.ext2 -b 4096`), and each file is compared with the SHA-256 Linux gives:
  - one block then a hole to 160 KiB;
  - a hole then data;
  - 20 blocks, into the single indirect block, then a hole to 8 MB.

  On `main` the first reads 88 bytes of the superblock where Linux reads zeros.
- `test_block_map_sparse_file` checks that a sparse file of 1 TiB is one sparse run. On `main` it builds the full list, which takes 12 s here.
- `test_block_map_indirect_block_reused` checks that a double indirect block naming one single indirect block twice raises.
- `tox -e lint` and `tox -e py3` pass.

The extent-tree pull request ([#54](https://github.com/fox-it/dissect.extfs/issues/54)) changes the other branch of `dataruns`; the two do not overlap.

Fixes #55
