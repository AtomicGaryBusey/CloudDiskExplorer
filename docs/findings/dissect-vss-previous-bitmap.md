# Finding: dissect.volume can't read a shadow copy that has no previous bitmap

**Status:** worked around in `cdexp/vssfix.py`. Reported upstream as [fox-it/dissect.volume#67](https://github.com/fox-it/dissect.volume/issues/67).
**Affects:** dissect.volume as installed here (`vss.py`).
**Impact:** most of the oldest (or only) Volume Shadow Copy on a volume can't be read.

## Cause

`Store.previous_bitmap` always reads a `StoreBitmap` at `desc3.store_previous_bitmap_offset`. For a
store without a previous bitmap that offset is **0**, so dissect parses the volume's boot sector as
a VSS block and raises `not a valid VSS identifier (got eb52904e5446532020202000…)`, which is the
NTFS boot sector. `read_block` consults this property for every block that isn't in the store's
block list and that the store bitmap marks as in use: the blocks that held data and didn't change
after the shadow copy. On the test volume (16 GiB) that is 14,142 of 1,047,487 blocks. Blocks that
changed after the shadow copy are in the block list and read correctly, so some files (the changed
ones) read fine while every unchanged file fails. An earlier version of this note said that
nothing could be read; a re-check against dissect.volume `main` showed the narrower scope.

Simply returning `None` is not enough. `Store.read_block` then treats every unchanged block that
the store bitmap marks as in use as sparse, and returns zeros.

## Fix

When the offset is 0, return an object that is truthy and whose `in_use()` is always `False`.
`read_block` then reads blocks that weren't copied into the store from the live volume, and reads
copied blocks from the store.

## Verification

A real Windows Server 2022 volume with one shadow copy (`vssadmin create shadow`). After the
shadow copy was taken, `vss-before.txt` was rewritten and `vss-deleted.txt` was deleted. Through
Cloud Disk Explorer:

| File | Shadow copy `1@vss1` | Live volume |
|---|---|---|
| `vss-before.txt` | `version 1 (in the shadow copy)` | `version 2 (live)` |
| `vss-deleted.txt` | `deleted after the shadow copy` | (gone) |

21 files that didn't change after the shadow copy all fail without the fix, and all match the live
volume with it (re-checked against dissect.volume `main` d2da189, 2026-10-12).
