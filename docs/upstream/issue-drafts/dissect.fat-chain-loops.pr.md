`FAT.chain` followed FAT entries until an end-of-chain, bad or free value. A chain whose entries form a loop (`FAT[c] = c`, or a longer cycle) never reaches one. `DirectoryEntry.dataruns` turns the chain into a list, so reading such a file, or listing such a directory, grew memory until the process died. One changed FAT entry is enough.

`chain` now detects the cycle as it walks, with Brent's algorithm: one saved cluster, moved forward at each power of two steps, finds a loop within a few times its length in constant memory. A chain longer than the FAT has entries is also stopped. Either raises `ClusterChainLoopError`, a new error beside `BadClusterError` and `FreeClusterError`. A chain that ends is read as before.

**Testing:**
- `tests/test_fat.py::test_fat_chain_loop` builds a FAT16 table whose chain from cluster 2 loops in three ways: to itself, to an earlier cluster, and back to cluster 1000 after 2,999 clusters. Each raises. On `main` the first never returns.
- `test_fat_chain` checks that a chain ending in an end-of-chain value reads `[2, 3, 4]`, as before.
- `tox -e lint` and `tox -e py3` pass.

exFAT's `get_cluster_chain` (`exfat.py`) follows its FAT the same way, with no loop check; it is left for a separate change.

Fixes #ISSUE
