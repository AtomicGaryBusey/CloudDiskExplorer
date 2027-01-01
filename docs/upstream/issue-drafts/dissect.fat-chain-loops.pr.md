`FAT.chain` followed FAT entries until an end-of-chain, bad or free value. A chain whose entries form a loop (`FAT[c] = c`, or a longer cycle) never reaches one. `dataruns` turns the chain into a list, so reading such a file, or listing such a directory, grew memory until the process died. One changed FAT entry is enough. exFAT reads its chains with the same method since #37, so both are affected.

`chain` now detects the cycle as it walks, with Brent's algorithm: one saved cluster, moved forward at each power of two steps, finds a loop within a few times its length in constant memory. A chain longer than the FAT has entries is also stopped. Either raises `ClusterChainLoopError`, a new error beside `BadClusterError` and `FreeClusterError`. A chain that ends is read as before.

Issue #46 also reported that exFAT took a free or a bad entry for the next cluster. #37 has already changed that: the shared method raises for both.

**Testing:**
- `tests/test_base.py::test_fat_chain_loop` builds tables of 16-, 28- and 32-bit entries whose chain from cluster 2 loops in three ways: to itself, to an earlier cluster, and back to cluster 1000 after 2,999 clusters. Each raises. On `main` none of them returns.
- `tox -e lint` and `tox -e py3` pass.

Fixes #45
Fixes #46
