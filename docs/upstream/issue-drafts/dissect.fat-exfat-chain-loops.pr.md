`ExFAT.get_cluster_chain` followed the FAT until it read the end-of-chain value `0xFFFFFFFF`, so:
- **A chain that loops** was followed forever, and its list grew until memory ran out. Listing such a directory, or reading such a file, never returned.
- **A free entry (0), a bad-cluster mark (`0xFFFFFFF7`) or any value outside the cluster heap** was taken as the next cluster.

Each cluster is now checked before its FAT entry is read:
- a free entry raises `FreeClusterError` and a bad-cluster mark `BadClusterError`, as `FAT.chain` does;
- any other value outside the heap (2 to `cluster_count + 1`) raises `Error`;
- a cluster already in the chain raises `ClusterChainLoopError`, a new error beside the other two.

A chain that ends is read as before.

Not changed here: directory recursion has no cycle guard of its own, so a subdirectory entry pointing back at an ancestor's cluster still loops. That is a separate change.

This is the exFAT counterpart of the FAT cluster chain fix (`FAT.chain`, issue [#45](https://github.com/fox-it/dissect.fat/issues/45)). Both pull requests add `ClusterChainLoopError` to `exceptions.py`, identically; whichever is merged second keeps one copy.

**Testing:**
- `tests/test_exfat_chain.py::test_exfat_cluster_chain` checks that a chain ending in `0xFFFFFFFF` reads `[2, 3, 4]`, as before.
- `test_exfat_cluster_chain_damaged` covers a chain looping to itself and to an earlier cluster, and chains reaching a free entry, a bad-cluster mark and a cluster past the heap. Each raises. On `main` the loops and the free entry never return, and the other two are followed.
- The existing exFAT image tests pass. `tox -e lint` and `tox -e py3` pass.

Fixes #46
