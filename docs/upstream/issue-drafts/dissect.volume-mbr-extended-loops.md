# MBR: extended partition chains that loop recurse until RecursionError; an empty link loses the disk

**dissect.volume `main`** (d2da189; also 3.18)

`MBR._partitions` follows each extended entry (types 0x05, 0x0F, 0x85) into the next extended MBR with no record of the
ones already read:

1. **A chain that loops.** An extended MBR whose link points back to itself (start 0, relative to the first extended MBR)
   or to an earlier one recurses until `RecursionError`. `Disk` then reports "Unable to detect a valid partition
   scheme", so no partition of the disk is found. A crafted disk needs one sector to do this. Extended MBRs naming
   several extended entries are each walked once per path, so k sectors give 4^k partitions.
2. **An empty link.** Some phones end their extended chain with a type-5 link of start 0 and size 0 (NIST CFReDS's HTC
   One XL and One Mini chip-off images). Linux skips an entry of no sectors (`block/partitions/msdos.c`); dissect
   follows it to the first extended MBR again, which is case 1: the disk's partitions are lost.

## Reproduction

```python
import io
import struct

from dissect.volume import disk


def entry(type_, start, size):
    return struct.pack("<B3sB3sII", 0, b"\0" * 3, type_, b"\0" * 3, start, size)


def table(*entries):
    return bytes(446) + b"".join(entries).ljust(64, b"\0") + b"\x55\xaa"


data = bytearray(512 * 400)
data[0:512] = table(entry(0x83, 1, 99), entry(0x05, 100, 300))
data[100 * 512 : 101 * 512] = table(entry(0x83, 1, 49), entry(0x05, 50, 50))
data[150 * 512 : 151 * 512] = table(entry(0x83, 1, 49), entry(0x05, 0, 0))  # the chain ends with an empty link
disk.Disk(io.BytesIO(bytes(data)))
# DiskError: Unable to detect a valid partition scheme:
# - maximum recursion depth exceeded
# ...
```

The expected partitions are at sectors 1, 101 and 151.

## Suggested fix

Skip an extended entry of no sectors, and keep a set of the extended MBRs read: stop following the chain at one read
twice or past 256 (Linux reads at most 256 partitions of a disk), keeping the partitions already found, as Linux does.
A fix is staged; I can open a pull request if that is welcome.
