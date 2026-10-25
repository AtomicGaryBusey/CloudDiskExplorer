`RootDirectory` parses every subdirectory as soon as it reads its entry, and nothing recorded which directories it had parsed. So:
- **A directory entry whose first cluster is the root's or an ancestor's** made the parse recurse until `RecursionError`, and the volume could not be opened.
- **Two directory entries with the same first cluster** had that directory parsed once for each.

`RootDirectory` now keeps the first clusters of the directories it has parsed, starting with the root's. A directory entry whose first cluster is among them, or outside the cluster heap (2 to `cluster_count + 1`; a directory always has a cluster there), keeps its entry with no entries of its own, and a warning is logged (`DISSECT_LOG_EXFAT`). Other directories are parsed as before. Without the heap check, a directory entry with cluster 0 was read from the bytes before the cluster heap, which can hold the same entry again.

A warning, not an exception: one bad entry should not stop the rest of the volume from being listed.

**Testing:**
- `tests/test_exfat_directory.py` changes the first cluster of the `directory` entry in `exfat.bin`:
  - `test_exfat_directory_pointing_at_root`: to the root's cluster. On `main`, opening the volume raises `RecursionError`; now `directory` has no entries, the rest of the root is listed, and the warning is logged.
  - `test_exfat_directories_sharing_a_cluster`: to the cluster of `System Volume Information`. On `main` it is parsed twice; now the first keeps its entries, `directory` has none, and the warning is logged.
  - `test_exfat_directory_outside_heap`: to 0, 1, one past the heap and `0xFFFFFFFF`. Each is kept with no entries and the warning is logged; on `main` each fails.
  - `test_exfat_directory_cluster_zero_loop`: to cluster 0, with a copy of the root directory (and that entry) in the bytes before the cluster heap, where cluster 0 is read from. On `main` it raises `RecursionError`.
  - `test_exfat_directories_unchanged`: the unchanged image logs no warning.
- `tox -e lint` and `tox -e py3` pass.

Fixes #ISSUE
