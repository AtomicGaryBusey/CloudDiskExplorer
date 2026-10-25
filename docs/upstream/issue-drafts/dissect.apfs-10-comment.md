# Comment drafted for fox-it/dissect.apfs#10 (not posted)

The same disagreement has a second source, so the pull request covers both:

`INode.size` also returns `inode.uncompressed_size` whenever `INODE_HAS_UNCOMPRESSED_SIZE` is set, again without
checking `UF_COMPRESSED`, while `open()` reads the data stream of an inode not marked compressed. macOS clears the flag
when it decompresses a file (a file compressed with `ditto --hfsCompression` has `HAS_RSRC_FORK|HAS_UNCOMPRESSED_SIZE`;
after `afscexpand`, only `NO_RSRC_FORK`, on macOS 27.0.1), so this one shows only on a damaged or crafted volume. The
fix takes both uncompressed sizes only for a compressed inode.
