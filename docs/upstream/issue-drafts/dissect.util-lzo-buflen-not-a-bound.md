# Native `lzo.decompress`: `buflen` does not bound the output

**dissect.util 3.24, and `main`** (42d7237)

The docstring says `buflen` is "a buffer length in bytes [that] must be given that will fit the output", and
dissect.btrfs passes LZO's worst case for one sector there for each segment of a compressed extent, as if it bounded
what one segment can make. The native decoder passes it to `lzokay_native::decompress_all` as the expected length,
and the output grows past it:

```python
from dissect.util.compression import lzo

data = bytes([17 + 9]) + b"ABCDEFGHI" + b"\x11\x00\x00"   # one literal run of 9 bytes, then the end marker
lzo.decompress(data, False, 9)   # b'ABCDEFGHI'
lzo.decompress(data, False, 2)   # b'ABCDEFGHI': 9 bytes, though 2 was the length given
```

So nothing stops a crafted segment that decodes to far more than its consumer expects. A Btrfs LZO extent is
the example: one segment as long as the whole extent, inside a damaged or crafted image.

## Suggested fix

Either make `buflen` a bound (stop, or raise, once the output would pass it), or say in the docstring that it is
only the expected size. dissect.btrfs's `decode_extent` would then need its own bound. Cloud Disk Explorer works
around it in its Btrfs reader: it refuses a segment longer than one sector's worst case before decoding it, and
caps the extent's total at 128 KiB, `BTRFS_MAX_UNCOMPRESSED`.
