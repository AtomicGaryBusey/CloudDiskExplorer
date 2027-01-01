A 16 KiB VSS block has 16,256 bytes after its header: 677 range entries of 24 bytes, and 8 bytes over. `RangeList` read the list with `read_block`, which joins the payloads of a chain of blocks, and then read 24-byte entries across the joined bytes. So:
- a block with every slot used raised `EOFError` on its 8 spare bytes;
- every entry after the first block was 8 bytes out of step;
- reading stopped at the first empty entry.

`RangeList` now reads each block on its own, as libvshadow does (`libvshadow_store_descriptor_read_store_block_range_list`): entries from the end of the header while a whole entry fits, skipping empty ones, then the block at `next_offset`. A block offset already read raises `Error`, as a chain that loops would otherwise be followed forever. Blocks that overlap one already read are refused too. A header needs 48 bytes, so headers placed 48 bytes apart would each give a payload of 16 KiB: about 340 times the data that the volume holds. Each block's record type is checked, not only the first's. `header` is still the first block's, and a range list offset of 0 still raises `Error`.

Block lists are not affected: their 32-byte descriptors fill the payload exactly, so they are left to `read_block`.

**Testing:** `tests/test_vss_range_list.py` builds range list blocks byte for byte (header, identifier, `next_offset`) in a file-like object:
- `test_vss_range_list_every_slot_used`: the first block with all 677 slots used, alone and followed by a second block. On `main` the first raises `EOFError`, and the second reads the second block's first entry as `(0, 1000, 1001)` instead of `(1000, 1001, 1002)`.
- `test_vss_range_list_full_block` and `test_vss_range_list_chained_blocks`: an entry in a block's last slot, and entries after a gap and in a second block. On `main` only the first entry is read.
- `test_vss_range_list_chain_loops`: two blocks naming each other raise `Error`. On `main` it never returns.
- `test_vss_range_list_blocks_overlap`: a block that begins inside the first raises `Error`.
- `test_vss_range_list_offset_zero`: an offset of 0 raises `Error`, as on `main`.
- `test_vss_range_list_wrong_record_type`: a block of another type raises `Error`, as before.
- `tox -e lint` and `tox -e py3` pass.

This adds the helper `_add_to_chain`, which the pull request for #76 adds too, with the same text. Whichever is merged second keeps one copy.

Fixes #77
