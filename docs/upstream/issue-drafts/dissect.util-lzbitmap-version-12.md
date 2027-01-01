# LZBITMAP version 12 streams are refused

**dissect.util `main`** (42d7237; also 3.24)

`lzbitmap.decompress` accepts only the magic `ZBM\x09`. macOS 27 also writes streams that begin with `ZBM\x0c`, in the chunksets of its unified logs. They raise `ValueError: Not a valid LZBITMAP stream`.

The format differs in one thing. In version 9, the nibble 0xF is a repeat count. In version 12 it is a 16th token of the token map, and there are no repeat counts: each nibble stands for one group of 8 bytes. The 17-byte map has room for the 13th entry, as 13 entries of 10 bits are 130 of its 136 bits.

There is no specification that I know of. This was worked out against macOS's `libcompression`, which decodes both versions: every chunkset of a macOS 27.0.1 system's logs gives the same bytes when it is read this way.

## Reproduction

A made stream of 512 bytes ("ABCDEFGH" 64 times), which `libcompression` decodes:

```python
from dissect.util.compression import lzbitmap

stream = bytes.fromhex(
    "5a424d0c4800000002001700001700001700004142434445464748f3ffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "ffffffffff00000000000000000000000000000000060000000000"
)
lzbitmap.decompress(stream)  # ValueError: Not a valid LZBITMAP stream
```

## Suggested fix

Accept `ZBM\x0c`, build the token map with 16 entries for it, and skip the repeat count handling.

I can open a pull request with this and a test, if that is welcome.
