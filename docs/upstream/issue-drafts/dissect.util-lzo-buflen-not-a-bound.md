# LZO: `buflen` does not limit the output

**dissect.util `main`** (42d7237; also 3.24), the native and the Python decoder

The docstring of `lzo.decompress` says that `buflen` is "a buffer length in bytes" that "must be given that will fit the output". The output is not held to it:

```python
from dissect.util.compression import lzo

data = lzo.compress(bytes(1 << 20), header=False)            # 1 MiB of zeros, in a few KiB
print(len(lzo.decompress(data, False, 4096)))                # 1048576
```

dissect.btrfs gives the worst case of one sector as `buflen` for each segment of a compressed extent, as if it limited what one segment can make. It does not, so a crafted segment can decode to far more than a sector.

## Suggested fix

Either make `buflen` a limit, and raise when the output would pass it, or say in the docstring that it is only the expected size. In that case dissect.btrfs needs a limit of its own.
