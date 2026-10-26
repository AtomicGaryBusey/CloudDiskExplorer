# GPT: the header's entry count and size are used as given (an entry size of 0 reads one entry four billion times)

**dissect.volume `main`** (d2da189; also 3.18)

`GPT._partitions` reads `partition_table_count` entries, each at `base + n * partition_entry_size`, as the header gives
them, unchecked:

- **An entry size of 0** with a count of `0xFFFFFFFF` reads the same entry four billion times (and keeps every
  partition it finds there). On `main` this does not return.
- **An entry size that is not 128 x 2^n** (the sizes the UEFI specification allows) reads entries at the wrong spacing, and whatever lands at `first_lba != 0` is listed as a
  partition. No error.
- **A large count** (up to 2^32) reads as far as the disk goes; on an image smaller than that, a bare `EOFError`.

Linux accepts only 128-byte entries (`block/partitions/efi.c`, `is_gpt_valid`: `sizeof_partition_entry != sizeof(gpt_entry)`).

## Reproduction

```python
import struct, io
from dissect.volume.disk.schemes import GPT

data = bytearray(open("tests/_data/disk/gpt.bin", "rb").read())  # dissect.volume's own test image
struct.pack_into("<II", data, 512 + 80, 0xFFFFFFFF, 0)  # partition_table_count, partition_entry_size
GPT(io.BytesIO(bytes(data)))  # does not return
```

## Suggested fix

Refuse an entry size that is not 128 x 2^n, and an entry array larger than a few MiB (the usual array is 16 KiB), with
`DiskError`, before reading it. A fix is staged; I can open a pull request if that is welcome.
