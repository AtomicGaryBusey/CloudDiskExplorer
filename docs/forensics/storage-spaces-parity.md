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

**A crucial gotcha — the write-back cache.** Storage Spaces parity does not write data straight into parity
stripes. Writes go first to the space's **write-back cache**, a hidden mirrored object of the space, and reach the
parity stripes only when the cache's log needs the room (see [The write-back cache](#the-write-back-cache-spacelog)
below). An idle pool, a flush or a clean detach does not empty it. So an image can hold the newest data of a parity
space only in the cache: on the **Windows 11 client** a raw-written test pattern was found there as two mirrored
copies and none of it in parity stripes. To see the parity layout, the layout work wrote more than the cache holds,
on **Windows Server 2022**. cdexp reads the cache of Server 2022 pools (2026-10-30), so it no longer misses that data.

*Correction (2026-10-30):* this page first said the client "never destages" and that Server destaged "partially".
The mechanism was the cache's log, observed on both: data stays in the cache until the log needs the room.

## Single parity (RAID-5, left-symmetric) — supported

Verified on a 3-column, `PhysicalDiskRedundancy=1`, 256 KiB-interleave space (Server 2022). Each physical stripe
row holds `columns - 1` data units and one rotating parity unit:

- row of a virtual unit `u`: `r = u // (columns - 1)`, position `k = u % (columns - 1)`
- parity column of row `r`: `(columns - 1) - (r mod columns)`
- data column of `(r, k)`: `(columns - (r mod columns) + k) mod columns`
- within the column's slab, the unit is at `r * interleave`; the column→disk and slab offset come from the
  SDBB slab records (`column`, `disk`, `physical`), exactly as for simple/mirror.

cdexp reads this directly (`cdexp/spaces.py`, `_locate_parity`); the reader was validated by reading the virtual
disk back and confirming every block carries its own virtual-block stamp. One **missing** member is rebuilt from
parity (see [Reading a missing member](#reading-a-missing-member)).

`PhysicalDiskRedundancy` is parsed from the space's metadata record (the byte after the `00 01 01 00 00` marker
is the resiliency, then four length-prefixed integers `redundancy, copies, ?, columns`).

## Dual parity, up to 10 columns (rotating Reed-Solomon) — supported

Dual parity (`PhysicalDiskRedundancy=2`, 7+ columns) follows the **same round-robin data law** as single parity —
data unit `u` is on column `u mod columns` at physical row `u // (columns - 2)` — because each physical row holds
`columns - 2` data cells and two rotating parity cells (a P parity and a Reed-Solomon Q parity). Reading with every
member present just reads the data cells, so the parity math is never needed. cdexp reads these.

This was not obvious and took a forced-destage experiment plus the literature to pin down:

- **Capturing destaged data.** Storage Spaces parity keeps writes in a mirrored **write-back cache** (default 1 GiB,
  or 32 MiB when the pool has no journal/SSD disk — Microsoft's `New-VirtualDisk` reference, below) and writes them
  to the parity stripes only when the cache's log needs the room. A 100 MiB write stays entirely in the cache; a
  ~2 GiB write on Server 2022 pushes most of it out (≈175k real parity blocks appear, ~4/5 of the data stored once)
  and the last part stays in the cache. The same holds on the Windows 11 client.
- **Decoding it.** From the destaged region, a position pattern (every block stamped with its virtual index)
  decoded to: **data column = `unit mod 7`**, confirmed across all 48 sampled units. (Partially-written regions are
  confounded by a *zero-XOR artifact* — a parity cell whose group is all-but-one zero equals that one data cell and
  carries a duplicate stamp — so only the fully-written/destaged region decodes cleanly. Much of what did not decode
was data still in the cache, which this decoding did not read.)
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

## The write-back cache (SPACELOG)

Every parity space Windows Server 2022 makes has a write-back cache: a hidden object of the space (owner id other
than the space's own; 7 × 256 MiB, in as many copies as the space tolerates failures, on different members). Its
first GiB is a log that starts with `SPACELOG`. The second part (from 1 GiB) is another log with the next GUID and
small records; it is presumably the **parity log** of Microsoft's patent (below), and cdexp does not read it. A
mirror's side object is a different thing (`SPACEDRT`, a dirty-region table). Nothing about this format was public;
the layout below was worked out from three Server 2022 images. **Observed fields (little-endian):**

- **Every 512-byte sector ends in a u16 tag** at 0x1fe: 0x40 marks a record's first sector, 0x20 its last, plus
  low bits that were 4 throughout. The two bytes the tag replaced are kept in the record header's **saved-bytes
  array**, one u16 per sector of the record, at the offset in 0x3c (0x60). Proven on real data: Parity3's NTFS boot
  sector is in its cache, and only with the bytes put back does it end in `55 AA` and the volume open.
- **Record header**: `SPACELOG`, u32 1, u32 512, a GUID (the log's), u64 1, **u64 LSN at 0x28** (the record's
  position in sectors from the object start), u32 record sectors at 0x30, u32 header sectors at 0x34, u32 type at
  0x38 (2 = log header, 3 = record), u32 saved-bytes offset at 0x3c, u32 descriptor offset at 0x40 (= the array end,
  aligned to 8).
- **Log header** (sector 0, 8 sectors; a copy in the last 4 KiB of the log): u64 at 0xb0 = the sector where the log
  ends (the copy), u64 at 0xb8 = the first LSN (8 here), u64 at 0xc0 = a later LSN (not needed to read).
- **Data record descriptor**: LSN again, then at +0x30: u32 6, u32 data offset (= header sectors × 512), u32 data
  length, u32 **column**, u64 **byte offset within the column's slab**. So the cache holds column cells, not virtual
  ranges: a cached write replaces the bytes of that column at that offset. Records seen hold one sector up to one
  whole 256 KiB cell. The parity on the members is not updated for them.

cdexp (`WriteCache` in `cdexp/spaces.py`) reads the log from the first LSN while records follow on (magic, GUID,
LSN equal to the position, consistent tags) and lays the cached ranges over the members' data, the newest record
winning. It stops at a torn record. A record of another shape is counted and not read. A log that reached its end
(and would wrap) is read only to its end. A cache in the newer `SPCACHE` format (Windows 11 24H2, Server 2025;
documented by the woffko project) is not read yet. Each of these is said in the space's description.

**The cache's copies can differ.** Parity3's two copies hold 295 and 292 records with the pool cleanly detached.
cdexp reads every copy given and uses the one whose log runs furthest, as a replay would. It says so when they
differ.

**Validated:**
- Parity3 (Server 2022, 3-column single parity, NTFS, 42 files, `tests/fixtures/spaces-mirror.tar.xz`): 295 cached
  writes, NTFS's own among them. All 42 files match the SHA-256 values Windows recorded, with every member present
  and with each one missing. Without the cache the volume is not found at all.
- A 17-column dual-parity LRC space (Server 2022): 774 cells (194 MiB) were in the cache (3 identical copies) and on
  no member. With the cache, all 131,072 blocks of the 512 MiB written read back byte-exact, also with each tested
  member missing (d0, d2, d9). Without it they read as zeros.
- The 3-column fixture of `tests/fixtures/ss-parity` has an empty log.

The model matches Microsoft's patent US9507733B2, "Cache destaging for virtual storage devices" (Lyakhovitskiy,
Mehra; filed 2013): "the cache is maintained as a log", rows aggregated "into rows of a particular size (e.g.,
256 kb)", each assigned an incrementing LSN, destaged lowest LSN first, a persisted "log start" LSN, and a separate
parity log. The patent gives no byte layout.

## Reading a missing member

**One missing disk: rebuilt**, for single parity, dual parity and LRC. A single-parity row's data cells and its
parity cell XOR to zero. With dual parity and LRC, each local group's data cells and its XOR parity do (plain dual
parity is one group, with P as its XOR). So a missing column's data cell is the XOR of its group's other cells and
the group's parity. cdexp does that on the fly for the missing column (`_ParityRebuild` in `cdexp/spaces.py`).
Tested:
- the real Server 2022 single-parity fixture, each of its three members dropped in turn;
- the real 17-column LRC image with every column dropped in turn, identical to the all-members read;
- Parity3, files against Windows' hashes;
- crafted 7-, 12- and 17-column spaces built from the layout law in the test itself.

**This is reconstructed evidence, and it is only as good as the parity.** The parity on the members is not updated
for writes still in the write-back cache. For a missing column's own cell the cache is read first, so that case is
right. But a pool that stopped abruptly can have rows whose parity is out of date in other ways, and the rebuilt
bytes for those rows are silently wrong. So the space's description says the column is RECONSTRUCTED from parity
and correct only where the parity was up to date. Treat files that touch it accordingly.

**Not rebuilt (refused):** two missing disks of anything. That needs the Reed-Solomon global parity over GF(16),
which is not implemented.

## Sources

Storage Spaces' on-disk parity layout is not formally published by Microsoft; the reader here was derived from
first-party Windows Server 2022 images and cross-checked against the following. The data-placement *formula* is a
fact, independently arrived at here and documented by the woffko project below; no third-party code was copied.

- **woffko/ms-storage-spaces-linux-project** — `docs/storage-spaces-format.md` (GPL-2.0-or-later; not affiliated
  with Microsoft, verified against Windows 10/11 pools). An independent reverse-engineering project whose documented
  column formulas (single: left-symmetric RAID-5 `parity=C-1-(s%C)`, data `(parity+1+i)%C`; dual: `parity=(C-2-2s)%C`,
  data `(P+2+i)%C`; LRC groups for 11+ columns) match what cdexp derived. https://github.com/woffko/ms-storage-spaces-linux-project
  Used as an independent cross-check of the layout only; cdexp's implementation is its own.
- **G. Lyakhovitskiy, K. Mehra (Microsoft), "Cache destaging for virtual storage devices,"** US patent 9,507,733 B2
  (filed 2013-06-21). The write-back cache as an LSN-ordered log of 256 KiB rows, destaged lowest LSN first, with
  a persisted log start and a separate parity log. Behaviour only; no byte layout.
  https://patents.google.com/patent/US9507733B2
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
