`MBR._partitions` followed each extended entry into the next extended MBR with no record of the ones already read.

- **A chain that loops.** An extended MBR linking back to itself, or to an earlier one, recursed until `RecursionError`, and `Disk` then found no partition scheme at all.
- **An empty link.** Some phones end their chain with an extended link of start 0 and size 0 (NIST CFReDS's HTC One XL and One Mini chip-offs). That led back to the first extended MBR, which is the same loop, so the disk's partitions were lost.

The changes:
- An extended entry of no sectors ends the chain, as Linux reads it (`block/partitions/msdos.c` skips an entry of no sectors). Primary entries of no sectors are listed as before.
- The extended MBRs read are kept in a set. A link to one already read is not followed. The chain stops there with a warning naming the offset, and the partitions already found are kept, as Linux does.
- At most `MAX_EXTENDED_MBRS` (256) are followed, since Linux reads at most 256 partitions of a disk; past that, a warning and the same stop. The set is shared by all the links, so extended MBRs naming several extended entries no longer fan out either.

The warnings go to a logger set up as the package's other ones (`DISSECT_LOG_MBR`, `CRITICAL` unless set).

**Testing:**
- `tests/disk/test_mbr.py::test_mbr_extended_chain` reads a chain of two extended MBRs, ended both without a link and with an empty one. It expects the partitions at sectors 1, 101 and 151 either way. On `main` the empty-link case finds no partition scheme.
- `test_mbr_extended_chain_loop` checks that an extended MBR linking to itself keeps the partitions found and warns (on `main`, `RecursionError`).
- `test_mbr_extended_chain_long` checks that a chain of 266 extended MBRs gives the partitions of the first 256, and warns.
- `tox -e lint` and `tox -e py3` pass.

Fixes #ISSUE
