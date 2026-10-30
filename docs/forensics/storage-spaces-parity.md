# Storage Spaces parity layout

How Cloud Disk Explorer reads a Windows Storage Spaces **parity** virtual disk, reverse-engineered from real images
(there is no public spec). Simple and mirror spaces were worked out earlier; this covers parity. Reading a parity
space with every member disk present never needs the parity itself — it is just the data units read from their
rotated columns — so the work is to find the data/parity column rotation.

## How it was derived

A single- and a dual-parity space were created on Windows (via `New-VirtualDisk -ResiliencySettingName Parity`),
each written with a *position-encoding pattern*: every 4096-byte block stamped with its own virtual block index.
Imaging the pool member disks and decoding where each virtual block physically landed gives the layout directly,
with no guessing.

**A crucial gotcha — the write journal.** Storage Spaces parity does not write data straight into parity stripes.
Writes land first in a **mirrored write journal** and are **destaged** into real parity stripes lazily. On
**Windows 11 client**, raw-written data stayed in the journal as two mirrored copies and never destaged (idle,
flush and stripe-aligned writes all failed to force it) — so a client image shows *mirror-shaped* data even for a
space Windows reports as `Parity`. On **Windows Server 2022** the same writes destaged to real single parity
(each virtual block stored once). So parity layout work must be done against **Server** images, and an acquired
parity pool that was not cleanly shut down may still have un-destaged data in its journal.

## Single parity (RAID-5, left-symmetric) — supported

Verified on a 3-column, `PhysicalDiskRedundancy=1`, 256 KiB-interleave space (Server 2022). Each physical stripe
row holds `columns - 1` data units and one rotating parity unit:

- row of a virtual unit `u`: `r = u // (columns - 1)`, position `k = u % (columns - 1)`
- parity column of row `r`: `(columns - 1) - (r mod columns)`
- data column of `(r, k)`: `(columns - (r mod columns) + k) mod columns`
- within the column's slab, the unit is at `r * interleave`; the column→disk and slab offset come from the
  SDBB slab records (`column`, `disk`, `physical`), exactly as for simple/mirror.

cdexp reads this directly (`cdexp/spaces.py`, `_locate_parity`); the reader was validated by reading the virtual
disk back and confirming every block carries its own virtual-block stamp. Reconstructing a **missing** member from
parity is not implemented — all member disks are required.

`PhysicalDiskRedundancy` is parsed from the space's metadata record (the byte after the `00 01 01 00 00` marker
is the resiliency, then four length-prefixed integers `redundancy, copies, ?, columns`).

## Dual parity (LRC) — not read yet

Dual parity (`PhysicalDiskRedundancy=2`, 7+ columns) is **refused** with a clear message. Two obstacles, both real:

1. **No clean on-disk data to reverse-engineer.** Single parity destaged to real parity stripes on Server 2022,
   but the dual-parity space did **not** — after the same writes and a 10-minute idle its members still held the
   data as journal copies (the pattern scan stayed at ~1.27× the data size, not 1×). Dual-parity destage is slower
   / differently triggered, so capturing a cleanly destaged dual-parity image needs more than an idle wait (likely
   a sustained write workload or forced journal flush).
2. **The layout is Local Reconstruction Codes (LRC), not RAID-6.** Even with clean data, the data/parity column
   placement is Microsoft's own erasure code, a larger reverse-engineering job than single parity's rotation.

cdexp detects a dual-parity space and says it is not supported yet, rather than reading it wrong.

**What a forced-destage + decode attempt found (2026-10-29), so the next one starts here:**

- On Server 2022, writing ~2 GiB to a 7-column dual-parity space (to overflow the ~1 GiB mirrored write-back cache)
  *does* force a partial destage: real LRC parity blocks appear on disk (≈175k non-data blocks for a 2 GiB write)
  and roughly 4/5 of the written data ends up stored once. So the parity is formed and reachable in principle.
- But the per-virtual-unit "which disk holds it" map is **not cleanly readable** from a position pattern. LRC uses
  **local** parity groups as well as a global parity, and a local parity over a group where only one data column is
  non-zero equals that data block — so it carries a duplicate copy of the stamp (a zero-XOR artifact). Wherever the
  space has zero (unwritten) regions, many units show on two disks and the rotation is ambiguous.
- The obvious fix — fill the **entire** space so there are no zero regions — **fails**: sustained writes saturate
  the mirrored write-back cache faster than LRC can destage, and the write aborts with *"The specified data could
  not be written to any of the copies."* So a fully-destaged, zero-free dual-parity image could not be captured
  this way on this setup (small/slow pool).

Net: single parity is a clean rotation that decodes from a position pattern; dual parity is Microsoft's LRC with
local+global groups, and both the destage behaviour and the zero-XOR artifact make it a much larger reverse-
engineering job. A future attempt needs either a way to fully destage a zero-free image (faster/larger pool, or a
different flush trigger than cache overflow) or to work the LRC(k, l, r) construction out analytically and confirm
it against the partial data.

Picking this up means first getting a fully-destaged, fully-written dual-parity image on a Server pool, then
decoding the LRC data placement the same way single parity was done.

## Reading a missing member

Not supported for any parity level. Reading uses the data units directly, so every member disk must be present; a
pool with a failed disk would need parity reconstruction, which is not implemented. cdexp says so rather than
returning zeros for the missing column.
