`vss.read_block` follows a chain of 16 KiB blocks (the catalog, a store's block list, range list and bitmaps) by each block's `next_offset` until it is 0. It kept no record of the blocks already read, so a block naming itself, or an earlier block of the chain, was read forever, and the joined buffer grew by 16 KiB a turn until memory ran out.

`read_block` now keeps the offsets it has read, the first included. A chain that comes back to one raises `vss.Error`, as `read_block_data` does for a block that is not a VSS block. A chain that ends is read as before.

**Testing:**
- `tests/test_vss.py::test_vss_read_block_chain_loop` gives `read_block` a chain that links to itself, and one that links back to an earlier block. Both raise. On `main` the first never returns.
- `test_vss_read_block_chain` checks that a chain that ends is read whole, in order.
- `tox -e lint` and `tox -e py3` pass.

The pull requests for #67/#69, #68 and #70 also add `tests/test_vss.py`; whichever are merged after the first need their tests moved into it.

Fixes #ISSUE
