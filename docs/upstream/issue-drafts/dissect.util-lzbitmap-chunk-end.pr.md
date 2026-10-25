`lzbitmap.decompress` failed on streams Apple's own encoder writes, in two ways.

**A bare `StopIteration`.** After each token the decoder read the next nibble with `next(tokens)`, with no default, to see whether a repeat count follows. A chunk whose last token has no nibble after it raised `StopIteration`, which names nothing. The repeat nibble is now read with `next(tokens, None)`, and none means the token is the chunk's last, output once. A repeat count cut off in the middle raises `ValueError`, as the decoder's other checks do.

**Output too long.** When a chunk's last token was repeated, the loop over a bitmap's 8 bits stopped at the chunk's size, but the loop over the repeats went on and appended more bytes, with no error. The chunk now ends when its size is reached.

**Damaged chunks.** These also became errors, found while reviewing this change:
- a compressed chunk smaller than its 15-byte header and 17-byte token map, which made the decoder seek back and read the same header again forever (a declared size of 0 is enough);
- a chunk cut short;
- a chunk whose tokens end before its size, which used to end short in silence;
- a match distance under 8. Of 0, it read the first byte of the output; 1 to 7 reach into the 8-byte group being written. Apple's encoder wrote no distance under 8 in about 3 million distances over 1,201 inputs, including data repeating every 1 to 16 bytes, so only a damaged or crafted stream has one.


**Testing:**
- These were checked against macOS's `libcompression` (`COMPRESSION_LZBITMAP`, called through `ctypes`). Its encoder wrote 3,000 streams of random data, text, zeros and few-valued bytes, 1 to 200,000 bytes each, and each round-tripped through Apple's decoder. With `main`, 223 raise `StopIteration` and 133 decode to the wrong data; with this change, all 3,000 decode to the original data.
- `tests/compression/test_lzbitmap.py::test_lzbitmap_decompress_apple` adds the smallest of each case found:
  - 145 zero bytes, which `main` decodes to 185;
  - 256 bytes of text whose last token stands alone, where `main` raises `StopIteration`.

  Each is checked by its length and the SHA-256 of the data given to Apple's encoder. Both fail on `main`.
- `test_lzbitmap_decompress_damaged` covers chunks of 0 and 31 bytes, one cut short, and a stream from Apple's encoder with its first distance set to 0, 3 and 7. On `main` the 0-byte chunk never returns; the others decode or raise something else.
- `tox -e lint` and `tox -e py3` pass.

Fixes #ISSUE
