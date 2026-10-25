`APM.__init__` took the field after a driver descriptor's `ER` signature as the offset of the first partition map entry. That field is the descriptor's `sbBlkSize`, the device's block size. The map starts in block 1 with one entry per block, and partitions are given in blocks of that size, so with 512-byte blocks the seek landed on the right place by chance. With any other block size, the entries after the first were read 512 bytes apart and the partitions were placed in 512-byte units. An iPod classic, with 4096-byte blocks, lost its HFS+ volume (Digital Corpora's NPS 2009 iPod160).

The changes:
- The driver descriptor is parsed as its own struct (`driver_descriptor`: `signature`, `block_size`, `block_count`, after Apple's `Block0`).
- The partition map is read from block 1, one entry per block.
- Partition offsets and sizes are in blocks of `block_size`.
- A block size that is not a power of two of at least 512 raises `DiskError`.
- Without a driver descriptor, the given sector size is used, as before. `APM.block_size` exposes the size used.

**Testing:**
- `tests/disk/test_apm.py::test_apm_block_size` builds a disk with 512- and 4096-byte blocks: a driver descriptor, two map entries and an HFS+ volume. It checks both partitions and that the volume opens. With 4096-byte blocks `main` gives `('', 0, 0)` for the second partition.
- `test_apm_invalid_block_size` checks that a block size of 1000 is refused.
- The existing `apm.bin` test is unchanged. `tox -e lint` and `tox -e py3` pass.

Fixes #ISSUE
