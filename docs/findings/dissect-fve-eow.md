# Finding: dissect.fve misreads BitLocker Encrypt-On-Write volumes

**Status:** reported upstream as [fox-it/dissect.fve#30](https://github.com/fox-it/dissect.fve/issues/30).
Cloud Disk Explorer works around it in `azvhd/fvefix.py`.
**Affects:** dissect.fve 4.6 and `main` at the time of writing. The affected volumes are BitLocker
volumes that use **Encrypt-On-Write (EOW)**, also called used-space-only encryption. Azure Disk
Encryption uses EOW for Windows VMs.
**Impact:** silent data corruption. Parts of the volume come back wrongly decrypted, or not
decrypted at all, with no error. Any tool built on dissect.fve that reads EOW volumes in large
blocks is affected.

## Background

With EOW, BitLocker encrypts only the sectors that hold data. It records which fixed-size chunks
(2 MiB on our volume) are already encrypted in **bitmaps**, one per region of the volume.
`BitlockerStream._iter_run_state` consults the bitmap to classify each run of sectors as encrypted
(decrypt it) or plaintext (pass it through).

## How we found it

The index of an ADE-encrypted Windows Server 2022 C: drive showed **1,863 orphaned files**. An
unencrypted Server 2019 volume had 6. Orphans mean that parent MFT records are missing or wrong.
The records looked correct when we read them one at a time, but sequential large reads of the
`$MFT` returned garbage from a fixed volume offset onward.

| Read size (unmodified dissect.fve 4.6) | MFT records without a `FILE` signature (of 120,064) |
|---|---|
| 16 MiB | 22,948 |
| 1 KiB | 44 |

## Cause 1: `eow._iter_bitmap` reads the wrong bits

The function iterates bits `[start, start + count)` of a bitmap as (bit, run length) pairs. When
`start % 8` isn't 0:

- The inner loop is `range(bit_idx, min(count, remaining_bits, 8))`. The second argument is a
  *count*, but `range` treats it as an *end position*, so it can be smaller than `bit_idx`, and
  then no bits are read.
- In the mixed-byte branch, `bit_idx` is never reset to 0 for the following bytes, so their low
  bits are skipped.

Minimal case: `_iter_bitmap(bytes([0b110, 0b01010101]), 16, 5, 2)` returns no runs at all.

## Cause 2: `_iter_run_state` overruns the first chunk

When a read starts in the middle of a chunk, the first run starts at `sector`. Its length is
`bit_count * sectors_per_chunk`, which is measured from the **chunk start**. So the run extends
past the chunk end by the read's offset inside the chunk, and the next chunk's sectors get the
first chunk's state. `chunk_count` is also computed without that offset.

On our volume the `$MFT` begins 4,080 sectors into a 4,096-sector chunk. Every large read from
the start of the `$MFT` is therefore misclassified after the first chunk. Small reads that stay
inside one chunk are correct, which hides the bug.

## Workaround in Cloud Disk Explorer

`azvhd/fvefix.py` replaces `_iter_run_state` for EOW volumes when a BitLocker volume is unlocked:

- The first run's length is reduced by the offset into its chunk.
- `chunk_count` includes that offset.
- Runs stop at the next bitmap region's boundary.
- Bits are read one by one with a simple, independently tested iterator (`bitmap_runs`).

## Verification

- All 120,064 MFT slots match whether read in 16 MiB or 1 KiB blocks.
- 80 random reads (512 bytes to 9 MiB, across 40 GiB) match sector-by-sector reads.
- The index has 147,411 names and 25 orphans (it had 111,573 and 1,863 before the fix).
- Six seeded files extracted from the volume match the SHA-256 values computed on the VM.
- Unit tests (`tests/test_fvefix.py`) compare `bitmap_runs` against bit-by-bit reading for random
  bitmaps, and check run classification for every start offset and length in a synthetic layout.

## Lessons

- Silent corruption in a decryption layer looks exactly like a damaged filesystem. Watch for
  **sanity signals**, such as an unexpected number of orphans or invalid record signatures, and
  compare read paths that should agree (large and small reads).
- Test decrypting streams with reads that start inside chunks and cross chunk and region
  boundaries.
