# QNX4: a file of more than one extent cannot be read

**dissect.qnxfs `main`** (b3a0f3e)

`INode4._iter_chain`, which `dataruns()`, `open()` and `iterdir()` use, fails for any QNX4 file or directory whose
data is in more than one extent, that is, whose extents continue in an extent block (`xblk`). Two problems in the
loop over the extent blocks:

1. **The signature is read by a name the structure does not have.** The check is `xblk.signature != b"IamXblk"`,
   but `c_qnx4.qnx4_xblk` names the field `xblk_signature`, so the read raises `AttributeError` on the first extent
   block.
2. **The extent count is counted down for the first extent only.** `num_extents` is decremented once, after
   `di_first_xtnt`, and not for the extents an extent block gives, so `while num_extents:` never ends by itself.
   With the name in point 1 corrected, the loop follows `xblk_next_xblk` past the last extent block: a chain ending
   in 0 seeks to block 0 − 1 and raises (`ValueError: negative seek value -512` on `BytesIO`), and a chain whose
   last block names itself loops with no end.

## How this was checked

On `main`, with the repository's own `tests/_data/qnx4.bin.gz`, giving `file.txt` a second extent in an extent block
(the test image holds no file stored in more than one place, so one is made by editing it):

```python
import gzip, io, struct
from dissect.qnxfs.qnx4 import QNX4

data = bytearray(gzip.open("tests/_data/qnx4.bin.gz").read())

# file.txt's inode entry is slot 7 of block 3. Give it a second extent, in an extent block (xblk) at block 900.
at = 3 * 512 + 7 * 64
assert data[at:at + 8] == b"file.txt"
struct.pack_into("<I", data, at + 16, 1024)          # di_size: two blocks
struct.pack_into("<I", data, at + 28, 901)           # di_xblk (block numbers count from 1)
struct.pack_into("<H", data, at + 48, 2)             # di_num_xtnts
xblk = 900 * 512
struct.pack_into("<IIB", data, xblk, 0, 0, 1)        # xblk_next_xblk, xblk_prev_xblk, xblk_num_xtnts
struct.pack_into("<II", data, xblk + 16, 52, 1)      # xblk_xtnts[0]: block 52, one block
data[xblk + 16 + 60 * 8:xblk + 16 + 60 * 8 + 8] = b"IamXblk\x00"   # xblk_signature

QNX4(io.BytesIO(bytes(data))).get("file.txt").open().read()
# AttributeError: 'qnx4_xblk' object has no attribute 'signature'
```

With `xblk.signature` changed to `xblk.xblk_signature[:7]` and nothing else, the same read raises
`ValueError: negative seek value -512`; with `xblk_next_xblk` set to the block itself (901), it does not return.

## Suggested fix

In `_iter_chain`:

- compare `xblk.xblk_signature[:7]` with `b"IamXblk"` (Linux's qnx4 compares the first 7 bytes the same way);
- take at most `min(xblk.xblk_num_xtnts, QNX4_MAX_XTNTS_PER_XBLK, num_extents)` extents from each extent block and
  subtract that from `num_extents`, so the loop ends when the count is reached;
- raise when the chain ends (`xblk_next_xblk` is 0) or comes back to an extent block already read before the count
  is reached, so a damaged chain is reported, not followed.

I can open a pull request with this and a test built the same way, if that is welcome.
