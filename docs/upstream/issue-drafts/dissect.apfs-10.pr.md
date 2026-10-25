`INode.size` returned a compressed file's uncompressed size without checking `UF_COMPRESSED`, from either source:
- the `com.apple.decmpfs` attribute's header, whenever the inode had the attribute (#10);
- the inode's `uncompressed_size`, whenever `INODE_HAS_UNCOMPRESSED_SIZE` was set.

`open()` (through `is_compressed()`) reads the data stream of an inode not marked compressed, so for such a file the size and the contents disagreed: on the image in #10, 5 bytes for an empty file. macOS goes by the flag, and so does `size` now: both uncompressed sizes are taken only for a compressed inode, and otherwise the data stream's size is. For a compressed inode the decmpfs header's size now comes first, as `DecmpfsStream` takes its length from the header: on a volume where the inode's `uncompressed_size` differs from it, `size` gave the inode's.

macOS clears `INODE_HAS_UNCOMPRESSED_SIZE` when it decompresses a file: a file compressed with `ditto --hfsCompression` has `HAS_RSRC_FORK|HAS_UNCOMPRESSED_SIZE`, and after `afscexpand` only `NO_RSRC_FORK` (checked on macOS 27.0.1). So the flag on an uncompressed inode comes from a damaged or crafted volume, while a stray decmpfs attribute needs only `setxattr`.

Not changed: a compressed inode with no decmpfs attribute still reports its data stream's size, while `open()` raises `Error`. There are no contents to disagree with, and raising from `size` would stop such a file being listed.

**How to test:** `tox -e py3 -- tests/test_inode.py`.
- `test_size_of_uncompressed_inode_with_decmpfs`: a decmpfs attribute for 5 bytes on an inode not marked compressed; its size is its data stream's (0, or 11). Fails on `main`.
- `test_size_of_compressed_inode`: marked compressed, the size is the header's 5.
- `test_size_with_uncompressed_size_flag`: `INODE_HAS_UNCOMPRESSED_SIZE` with `uncompressed_size` 7: compressed, the size is the header's 5 (7 without a decmpfs attribute), and not compressed, the data stream's 11. Fails on `main`.
- A volume macOS wrote, with a compressed, an expanded and a plain copy of the same 108,894-byte file, reads all three with that size and the right contents. `tox -e lint,py3` passes. The reproduction in #10 shows it on a volume macOS wrote.

Fixes #10
