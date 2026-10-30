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

## Dual parity, up to 10 columns (rotating Reed-Solomon) — supported

Dual parity (`PhysicalDiskRedundancy=2`, 7+ columns) follows the **same round-robin data law** as single parity —
data unit `u` is on column `u mod columns` at physical row `u // (columns - 2)` — because each physical row holds
`columns - 2` data cells and two rotating parity cells (a P parity and a Reed-Solomon Q parity). Reading with every
member present just reads the data cells, so the parity math is never needed. cdexp reads these.

This was not obvious and took a forced-destage experiment plus the literature to pin down:

- **Capturing destaged data.** Storage Spaces parity buffers writes in a mirrored **write-back cache** and destages
  to parity lazily (default WBC 1 GiB, or 32 MiB when the pool has no journal/SSD disk — Microsoft's `New-VirtualDisk`
  reference, below). A 100 MiB write stays entirely in the WBC and never hits parity; **overflowing** the cache with
  a ~2 GiB write on Server 2022 forces a partial destage (≈175k real parity blocks appear, ~4/5 of the data stored
  once). The Windows 11 *client* does not destage parity to disk at all (it keeps mirror-journal copies).
- **Decoding it.** From the destaged region, a position pattern (every block stamped with its virtual index)
  decoded to: **data column = `unit mod 7`**, confirmed across all 48 sampled units. (Partially-written regions are
  confounded by a *zero-XOR artifact* — a parity cell whose group is all-but-one zero equals that one data cell and
  carries a duplicate stamp — so only the fully-written/destaged region decodes cleanly.)
- **Cross-checked.** That law is **algebraically identical** to the formula documented by the independent
  woffko/ms-storage-spaces-linux-project RE project (single: "left-symmetric RAID-5", `parity = C-1-(s%C)`, data
  `(parity+1+i)%C`; dual: `parity = (C-2-2s)%C`, data `(P+2+i)%C`) — both reduce to `column = u mod C`, physical
  row `s = u/(C-r)`. It also matches Microsoft's description of parity as rotating, `C-r` data + `r` parity per
  stripe, Reed-Solomon for dual.

## Dual parity with LRC, 11+ columns — supported

Microsoft's docs say dual parity "employs local reconstruction codes **at larger scales**". In a standalone pool
that is `NumberOfGroups` g > 1 — Windows' default from 11 columns (g = 2 for 11–15, 3 for 16–17). With LRC the data
units of a row are split into g consecutive groups, each with one local XOR parity, plus one global parity: **g + 1
parity units, `columns - g - 1` data units** per row. The grouping only decides *which parity covers which data* —
the data units still sit contiguously after the rotating parity block, so **the read law is unchanged**:

- data unit `u` → column `u mod columns`, physical row `u // (columns - g - 1)`.

For a 12-column space with 2 groups that is 9 data + 2 local + 1 global parity per row. Confirmed on a real Windows
Server 2022 12-column dual-parity space (`NumberOfGroups=2`) written with a position pattern in **throttled**
chunks (write 256 MiB, pause 40 s, repeat, with the members marked SSD so the write-back cache is 1 GiB) — the
throttling is what lets the cache destage instead of saturating, which a continuous fill does:

- `column = unit mod 12` held for all 48 sampled units (a clean residue → disk permutation);
- reading the stamp at `row = unit // 9` matched **667 of 667** units on the two members examined, while the plain
  dual-parity `unit // 10` matched only 9 — so the group count genuinely changes the row, and 9 is right.

**`NumberOfGroups` is read from the metadata:** it is the third of the four integers after the resiliency marker
(`redundancy, copies, groups, columns` — `2, 1, 2, 12` for that space; `1, 1, 1, 3` for a single-parity space).
cdexp uses it, so a non-default group count is honoured. If an 11+-column dual-parity space's group count cannot be
read, cdexp refuses it rather than guess, and it rejects group counts Windows would not make (groups on single
parity, or more than `columns / 2`).

The same layout is documented by the woffko project (`layout.rs`: `data_columns = columns - groups - 1`, data unit
`i` of stripe `s` in `(parity_column(s) + parity_units + i) % columns`, which reduces to `u mod columns`). Microsoft's
fault-tolerance page counts *fault domains* rather than columns — its "12 fault domains, two groups of four,
72.7%" example is the 11-fragment LRC(8, 2, 1), which is the 11-column standalone layout (8 data, groups 4+4).

## Reading a missing member

**Single parity, one missing disk: rebuilt.** In every row the data cells and their one parity cell XOR to zero,
so the missing column's cell — data or parity — is the XOR of the same row's cells on every other column. cdexp
does that on the fly for the missing column (`_ParityRebuild` in `cdexp/spaces.py`). Tested on the real Server 2022
single-parity fixture by dropping each of its three members in turn: every block of the 12 MiB pattern read back
with its own index.

**This is reconstructed evidence, and it is only as good as the parity.** Storage Spaces parity holds recent writes
in a write-back cache and destages them lazily (see above); a pool that stopped abruptly can have rows whose parity
was never updated, and the rebuilt bytes for those rows are silently wrong. cdexp cannot yet tell which rows those
are (the cache's on-disk format is not decoded), so the space's description says the column is RECONSTRUCTED from
parity and correct only where the parity was up to date. Treat files that touch it accordingly.

**Not rebuilt (refused):** two missing disks of anything; any missing disk of dual parity or LRC. One missing disk
of dual parity or LRC is still plain XOR (the P parity, or the group's local parity), but that is not yet tested
on real images; two missing disks need Reed-Solomon over GF(16).

## Sources

Storage Spaces' on-disk parity layout is not formally published by Microsoft; the reader here was derived from
first-party Windows Server 2022 images and cross-checked against the following. The data-placement *formula* is a
fact, independently arrived at here and documented by the woffko project below; no third-party code was copied.

- **woffko/ms-storage-spaces-linux-project** — `docs/storage-spaces-format.md` (GPL-2.0-or-later; not affiliated
  with Microsoft, verified against Windows 10/11 pools). An independent reverse-engineering project whose documented
  column formulas (single: left-symmetric RAID-5 `parity=C-1-(s%C)`, data `(parity+1+i)%C`; dual: `parity=(C-2-2s)%C`,
  data `(P+2+i)%C`; LRC groups for 11+ columns) match what cdexp derived. https://github.com/woffko/ms-storage-spaces-linux-project
  Used as an independent cross-check of the layout only; cdexp's implementation is its own.
- **Microsoft Learn — "Fault tolerance and storage efficiency"** (Storage Spaces): single parity ≈ RAID-5, dual
  parity = Reed-Solomon ≈ RAID-6 and "employs local reconstruction codes (LRC) at larger scales" (HDD group size 4,
  SSD 6). https://learn.microsoft.com/windows-server/storage/storage-spaces/fault-tolerance
- **Microsoft Learn — `New-VirtualDisk` / `New-StorageTier`**: `ResiliencySettingName`, `PhysicalDiskRedundancy`
  (1 single / 2 dual), `Interleave` × `NumberOfColumns` = stripe size, `NumberOfGroups` (LRC), `ParityLayout`
  (rotated), write-back-cache defaults (1 GiB, or 32 MiB without a journal disk), dual parity min 7 / max 17 columns.
  https://learn.microsoft.com/powershell/module/storage/new-virtualdisk and …/new-storagetier
- **C. Huang, H. Simitci, Y. Xu, A. Ogus, B. Calder, P. Gopalan, J. Li, S. Yekhanin, "Erasure Coding in Windows
  Azure Storage,"** USENIX ATC 2012, pp. 15–26 (Best Paper). The LRC(k, l, r) construction behind dual parity at
  scale. https://www.usenix.org/system/files/conference/atc12/atc12-final181_0.pdf
- **J. Kim, S. Lee, D. Jeong, "Digital forensic investigation methodology for Storage Space,"** Journal of Forensic
  Sciences 67(3):989–1001, 2022. DOI https://doi.org/10.1111/1556-4029.14992 (reverse-engineers the structure and
  builds a reconstruction tool; full text paywalled).
- **Kyle Song, "Windows Storage Spaces Forensics (aka. SPACEDB)"** blog series (SPACEDB metadata, slabs, recovery).
  https://kyl3song.github.io/
