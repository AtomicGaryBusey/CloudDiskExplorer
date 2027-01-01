`vss.read_block` follows a chain of 16 KiB blocks (the catalog, a store's block list, range list and bitmaps) by each block's `next_offset` until it is 0. It kept no record of the blocks already read, so a block naming itself, or an earlier block of the chain, was read forever, and the joined buffer grew by 16 KiB a turn until memory ran out.

`read_block` now keeps the offsets it has read, the first included. A chain that comes back to one raises `vss.Error`, as `read_block_data` does for a block that is not a VSS block. Blocks that overlap one already read are refused too. A header needs 48 bytes, so headers placed 48 bytes apart would each give a payload of 16 KiB: about 340 times the data that the volume holds. A chain that ends is read as before.

**Testing:**
- `tests/test_vss.py::test_vss_read_block_chain_loop` gives `read_block` a chain that links to itself, one that links back to an earlier block, and two whose blocks overlap. Each raises. On `main` the loops never return.
- `test_vss_read_block_chain` checks that a chain that ends is read whole, in order.
- `tox -e lint` and `tox -e py3` pass.

#98 also adds `tests/test_vss.py`; whichever is merged second needs its tests moved into it.

Fixes #76
