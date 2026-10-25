# LZBITMAP: a bare StopIteration at the end of a chunk, and output past the chunk's size

**dissect.util `main`** (2fbbb59; also 3.24)

`lzbitmap.decompress` fails on streams Apple's own encoder writes, in two ways:

1. **A bare `StopIteration`.** After each token the decoder reads the next nibble with `next(tokens)` (no default) to see whether a repeat count follows. When a chunk's last token has no nibble after it, that raises `StopIteration`, which names nothing. A file compressed with LZBITMAP (APFS decmpfs type 13 or 14) cannot be read: first seen on a Siri voice asset (`model.espresso.shape`, 4,028 bytes) that macOS 27 wrote.
2. **Output too long.** When the last token of a chunk is repeated, the inner loop over a bitmap's 8 bits stops at the chunk's size, but the loop over the repeats does not, so more bytes are appended: 145 zero bytes decode to 185, and 70,000 to 70,016. No error.

## Checked against Apple's implementation

macOS's `libcompression` implements LZBITMAP (`COMPRESSION_LZBITMAP`, 0x702). Called through `ctypes`, its encoder wrote 3,000 streams (random data, text, zeros and few-valued bytes of 1 to 200,000 bytes; each checked with Apple's decoder). With `main`, 223 of them raise `StopIteration` and 133 decode to the wrong data.

## Reproduction

```python
from dissect.util.compression import lzbitmap

# 145 zero bytes, as Apple's encoder writes them
stream = bytes.fromhex(
    "5a424d092b0000910000170000170000170000000000000000000034ff0400fc030000000000000000000000000000060000000000"
)
print(len(lzbitmap.decompress(stream)))  # 185, not 145
```

## Suggested fix

Read the repeat nibble with `next(tokens, None)`: none means the token is the chunk's last, repeated once. Stop the chunk, not only the bitmap, when its size is reached. A cut-off repeat count is malformed (a `ValueError`, as the decoder's other checks raise). A fix is ready as a pull request.

## Damaged and crafted chunks

The same pull request makes malformed chunks errors rather than loops or part of the data: a compressed chunk smaller
than its 15-byte header and 17-byte token map (it read the same header again forever; a size of 0 is enough), one cut
short, one whose tokens end before its size, and a match distance under 8.

A distance under 8 reaches into the 8-byte group being written. Apple's encoder never writes one: over 1,201
inputs, including data repeating every 1 to 16 bytes, it wrote about 3 million distances, the smallest 8.
