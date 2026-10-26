# APM: the driver descriptor's block size is taken as an offset, so maps with 4096-byte blocks lose partitions

**dissect.volume `main`** (d2da189; also 3.18)

`APM.__init__` reads block 0 as a `partition_entry`. When it is a driver descriptor (`ER`), the code seeks to `reserved_1`:

```python
if self.apm.signature == b"ER":
    # We parsed the boot jump, the offset is conveniently in reserved_1 field
    fh.seek(self.apm.reserved_1)
```

The field after `ER` is the descriptor's `sbBlkSize`, the device's block size (Apple's `Block0`: `sbSig`, `sbBlkSize`, `sbBlkCount`, ...), not an offset. The partition map starts in block 1, one entry per block, and `pmPyPartStart` and `pmPartBlkCnt` are in blocks of that size. With 512-byte blocks, seeking to the block size lands on block 1, so it works by chance. With any other block size:

- the first entry is found (at byte `block_size`, block 1);
- the entries after it are read 512 bytes apart (`c_apm.partition_entry(self.fh)` back to back), not a block apart;
- every partition's offset and size are counted in 512-byte units (`self.sector_size`), not blocks.

An iPod classic uses 4096-byte blocks: on Digital Corpora's NPS 2009 iPod160 image, the HFS+ volume (entry 2) was not found.

## Reproduction

```python
import io
import struct

from dissect.volume import disk

block = 4096
data = bytearray(72 * block)
struct.pack_into(">2sHI", data, 0, b"ER", block, len(data) // block)
struct.pack_into(">2sHIII32s32s", data, 1 * block, b"PM", 0, 2, 1, 63, b"Apple", b"Apple_partition_map")
struct.pack_into(">2sHIII32s32s", data, 2 * block, b"PM", 0, 2, 64, 8, b"disk", b"Apple_HFS")
d = disk.Disk(io.BytesIO(bytes(data)))
print([(p.type, p.offset, p.size) for p in d.partitions])
```

`main` gives `[('Apple_partition_map', 512, 32256), ('', 0, 0)]`; the expected result is
`[('Apple_partition_map', 4096, 258048), ('Apple_HFS', 262144, 32768)]`.

## Suggested fix

Parse the driver descriptor as its own struct, take `block_size` from it, read entry `i` at `block_size * (1 + i)` and
place partitions in blocks of `block_size`. Without a descriptor, keep the current behaviour (the given sector size).
A fix is staged; I can open a pull request if that is welcome.
