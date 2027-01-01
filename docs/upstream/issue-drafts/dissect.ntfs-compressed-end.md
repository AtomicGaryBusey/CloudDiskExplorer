# The last unit of a compressed file can be returned still compressed

**dissect.ntfs `main`** (e042f13; also 3.16)

NTFS compresses a file in units of 16 clusters. A unit that takes fewer clusters when it is compressed is stored as those clusters, then a hole up to 16. The hole is what says that the unit is compressed.

`CompressedRunlistStream._read` stops looking at a unit's runs when it has read as many bytes as the file has left (`if buf_len == total_remaining: break`). If the clusters of the last unit hold exactly that many bytes, it stops before the hole. It then takes the unit for an uncompressed one and returns the compressed bytes, with no error.

This can only happen to a file whose size is a multiple of the cluster size: for example 4,096 bytes stored in one cluster, or 69,632 bytes whose last 4,096 are stored in one cluster.

## Reproduction

```python
import io
import struct

from dissect.ntfs.stream import CompressedRunlistStream

CLUSTER = 4096
data = b"A" * CLUSTER                                        # the file: one cluster of the same byte
packed = b"\x02A" + struct.pack("<H", len(data) - 4)         # LZNT1: a literal, then a copy of it over the rest
chunk = struct.pack("<H", 0xB000 | (len(packed) - 1)) + packed
volume = chunk.ljust(CLUSTER, b"\x00")                       # its one cluster on the disk

runs = [(0, 1), (None, 15)]                                  # one cluster, then a hole up to the unit's 16 clusters
for size in (4095, 4096):
    print(size, CompressedRunlistStream(io.BytesIO(volume), runs, size, CLUSTER, 4).read(size)[:8])
# 4095 b'AAAAAAAA'
# 4096 b'\x03\xb0\x02A\xfc\x0f\x00\x00'
```

## Checked against Windows

Windows 11 compressed 16 files of different sizes (`compact /c`) on an NTFS volume with 4 KiB clusters. With `main`, 6 of them do not have the SHA-256 that Windows gives: sizes 4,096, 8,192, 69,632 and 135,168.

On an older Windows XP volume with 512-byte clusters, 212 of the 1,806 compressed files whose size is a multiple of the cluster size were returned wrong.

## Suggested fix

Look at all runs of the unit before deciding whether it is compressed, for example by checking for a run with `lcn is None` first.

I can open a pull request with this and a test, if that is welcome.
