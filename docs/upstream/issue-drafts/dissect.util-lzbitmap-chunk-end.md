# LZBITMAP: a damaged chunk can be read forever

**dissect.util `main`** (42d7237)

`lzbitmap.decompress` takes a chunk's compressed size as it is given. After it has read the 15-byte chunk header, it seeks back 15 bytes and reads that many bytes. If the size is 0, the position does not move, and the same header is read again, forever.

## Reproduction

```python
import signal

from dissect.util.compression import lzbitmap

signal.alarm(5)                                              # stop it after 5 seconds
lzbitmap.decompress(b"ZBM\x09" + (0).to_bytes(3, "little") + (100).to_bytes(3, "little") + bytes(9))
```

APFS files can be compressed with LZBITMAP, so one changed value in a file's data is enough for a reader to hang on it.

A related case: when a chunk's tokens end before its uncompressed size is reached, `next(tokens)` raises a bare `StopIteration`, which names nothing.

## Suggested fix

Raise `ValueError` for a compressed chunk smaller than its 15-byte header and 17-byte token map together, for one that is cut short, and for one whose tokens end before its size.

I can open a pull request with this and a test, if that is welcome.
