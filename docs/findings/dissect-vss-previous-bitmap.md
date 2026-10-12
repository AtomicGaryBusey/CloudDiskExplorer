# Finding: dissect.volume can't read a shadow copy that has no previous bitmap

**Status:** worked around in `azvhd/vssfix.py`. Not yet reported upstream.
**Affects:** dissect.volume as installed here (`vss.py`).
**Impact:** the oldest (or only) Volume Shadow Copy on a volume can't be read at all.

## Cause

`Store.previous_bitmap` always reads a `StoreBitmap` at `desc3.store_previous_bitmap_offset`. For a
store without a previous bitmap that offset is **0**, so dissect parses the volume's boot sector as
a VSS block and raises `not a valid VSS identifier (got eb52904e5446532020202000…)`, which is the
NTFS boot sector. Every block read of the shadow copy goes through this property, so nothing can
be read.

Simply returning `None` is not enough. `Store.read_block` then treats every unchanged block that
the store bitmap marks as in use as sparse, and returns zeros.

## Fix

When the offset is 0, return an object that is truthy and whose `in_use()` is always `False`.
`read_block` then reads blocks that weren't copied into the store from the live volume, and reads
copied blocks from the store.

## Verification

A real Windows Server 2022 volume with one shadow copy (`vssadmin create shadow`). After the
shadow copy was taken, `vss-before.txt` was rewritten and `vss-deleted.txt` was deleted. Through
azvhd:

| File | Shadow copy `1@vss1` | Live volume |
|---|---|---|
| `vss-before.txt` | `version 1 (in the shadow copy)` | `version 2 (live)` |
| `vss-deleted.txt` | `deleted after the shadow copy` | (gone) |
