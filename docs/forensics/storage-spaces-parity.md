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

## Extent runs: fragmented and thin spaces

A column of a parity space need not be one extent. An extent record gives a **run** of consecutive rows (a row is
256 MiB of every column, `data columns × 256 MiB` of the space) from row `virtual slab / data columns`. A fixed space
made where the pool's free space is split gets several runs, each column's on whatever disk had room. A **thin**
space gets a run for each row as it is first written, wherever there is room then.

**The stripes, and so the parity rotation, count from the first row of their run** (woffko; verified here). cdexp
(`_Run` in `cdexp/spaces.py`) treats each run as a layout of its own: unit `u` of a run is on column `u % C` at row
`u // d` of that run's extents. A missing member is rebuilt run by run, and its column may differ from run to run.
Rows no run holds read as zeros: on a thin space they were never written (the space's description gives how many rows
are allocated); on a fixed space the description says rows are missing from the metadata. Runs that overlap, that
start inside a row, whose columns' extents do not line up, or that give one column two extents of the same rows (a
moved column) are refused rather than guessed at.

**Extents belong to their owner object, not to the update that wrote them.** cdexp used to group extent records with
their space by the record's third integer, which is the sequence number of the database update that wrote it. A thin
space's later rows are written in later updates, so they belonged to no space and read as zeros. They are grouped by
their owner object now (the named space whose object it is, else the space whose other extents the owner has). On the
thin space below, that row held NTFS's `$LogFile`.

**Validated** on `tests/fixtures/spaces-runs.tar.xz` (built by `tests/fixtures/make-spaces-runs-windows.ps1`, Windows
11 build 26300, one pool of three members):
- `Frag` (fixed, 4 GiB, two runs around another space) and `Thin` (8 GiB, rows 0 and 6 allocated): all files match
  the SHA-256 Windows computed, with every member present and with each one missing.
- `RawFix` (fixed, two runs, no file system): stamped 4 KiB blocks written straight to its disk in rows 1, 2, 5 and 6
  read back as Windows read them, from the members, also with each member missing. Its second run starts at stripe
  unit 8192, not a multiple of 3: counted from the space's start, the rotation puts all 2,048 blocks of rows 5 and 6
  in the wrong place.
- `Raw` (thin, no file system): the same writes into rows Windows never allocated stay in the write-back cache only
  (32 chunks) and read back from it.

## A failed disk, a repair, and the pool configuration

When a member fails and a space is repaired onto another disk, Windows rebuilds the columns that lay on the failed
disk there. In the pool database the moved column becomes **copy 1** on the new disk, written in a later update, and
the failed disk's extents are deleted (at the repair already, not only when the disk is removed from the pool). The
write-back cache's copies on the failed disk move the same way. cdexp reads a column from whichever extent holds it.

Three things cdexp got wrong here, all found on one Windows 11 pool (below) and fixed:
- **The configuration copy.** Every member carries a copy of the pool database, and a disk the pool lost keeps the
  copy it had then. cdexp took the first member's copy, so with the pulled disk given first it read the space by the
  old layout and returned old data for everything written since, without a word. The copy with the **highest update
  sequence** (database header, offset 0x40) is current (woffko). cdexp uses it, and the space's description names a
  member that holds an older copy (a disk the pool lost or retired) or that is not in the pool's disk list (removed).
- **Hidden objects of a space.** Its write-back cache and parity journal are objects of their own, under a container
  that names the space as its **parent**; the cache's moved extents were written in a later update and so attached to
  no space, and the cache went unread. Each extent now goes to the space its owner descends from, through the parent
  each space and child-space record names (the last integer of the record's tail, in woffko's field order).
- **Object ids above 255** take two bytes. The space record's GUID and name were read at fixed offsets, so on a pool
  of more than about 255 objects a record decoded as a space with a garbage name, and a real space lost its cache.
  The fields are now read in order.

**Validated** on `tests/fixtures/spaces-moved.tar.xz` (built by `tests/fixtures/make-spaces-moved-windows.ps1`,
Windows 11 build 26300): a fixed and a thin parity space, NTFS; one member pulled while they were online, more files
written degraded, a fourth disk added, the lost one retired and both spaces repaired; two stages, the lost disk still
listed and removed. Every file matches the SHA-256 Windows computed (those written degraded included), from the
current members, with any one of them missing, and with the pulled disk given too, first or last.

## A member that missed writes

When a member drops out while a parity space is online, Windows goes on writing the space degraded, with parity for
the data the missing member should hold. **It writes nothing to the pool database while the member is away** (woffko
saw the same with mirrors): on `tests/fixtures/spaces-2025-stale.tar.xz` (Server 2025) all three members hold the same
configuration, update 2, with the same time. Neither the write-back cache nor the parity journal is on the missing
member, and the journal records the stripes written as consistent, which they are, given the parity. So nothing on
the disks says which member is stale.

Given all three members, cdexp read the stale member's cells as data: three files written while it was away read
wrong, without a warning. What does show it is the parity: those stripes (17) do not match it on the members. So:
- `check-disk` on a parity space checks every stripe against its parity (`VirtualDisk.compare_parity`: each local
  group's data cells and its XOR parity XOR to zero; the global parity of dual parity and LRC is not checked) and
  lists the stripes that do not match, with what that means: a member holds data older than the others, or a write
  was cut off. In those stripes what a read returns depends on which members are given; reading without the stale
  member rebuilds its column from the others, which is what Windows read (all files matched without it).
- A write still in the write-back cache has not touched the members, whose data and parity agree there: those stripes
  are checked too, and match (54 such on the Server 2022 fixture, none flagged).
- With a member missing, the check cannot run: a column rebuilt from parity matches by construction.

**Which member: dual parity and LRC can say.** Single parity cannot: any one cell of a stripe, rebuilt from the
others, makes it consistent. Dual parity and LRC have a second, independent check, the global (Reed-Solomon) parity
unit, so one wrong cell leaves syndromes that point at it: with an error E in data cell k of a group, the group's XOR
syndrome is E and the global syndrome is c_k·E (c_k its coefficient, over GF(16)); a wrong local parity cell leaves
only the first, a wrong global parity cell only the second. `compare_parity` decodes this per stripe and
`check-disk` names the member disk whose cell does not fit, and in how many stripes. It also gives the source to read
the space without that member (`read without: spaces:...#NAME`, the members as given, less that one; one such source
per member named, the one in the most stripes first). It changes nothing by itself: an examiner opens that source to
read what the other members hold. On the Server 2025 dual-parity and LRC spaces below, it read every file as Windows
read it.

- **The global parity code** (woffko): each logical sector of a cell is four packets of a quarter of it, packet j
  holding bit j of 4-bit symbols; c times a cell XORs input packet j into output packet i where bit i of c·x^j
  (GF(16), x^4 + x + 1) is set. LRC weights the data units of each group 1, 2, 3, ... (restarting per group).
  **Verified here**: recomputed from the data, it matches the global parity Windows wrote in every stripe of the
  17-column Server 2022 space (64 sampled, then all 4,096 by the check).
- The sector size the packets come from is not in the metadata read here: stripes sampled over the space settle it
  (512 or 4096), and every stripe is tried with both, so stale cells in the sample cannot turn the check off.
- **Plain dual parity** (7 to 10 columns) weights its data units by a table that depends on their number (woffko:
  5 units 9, 1, 8, 2, 11; 6 to 8 the first of 13, 9, 4, 1, 12, 8, 5, 2). **Verified for 5 to 8 units** on 7-, 8-,
  9- and 10-column Server 2025 spaces (every stripe consistent with it; `spaces-2025-dual8/9/10.tar.xz`: with the
  weights reversed, 5 to 8 stripes of each fail the check and every two-missing read goes wrong, so the stripes on
  the members do test them). Windows gave those spaces a write-back cache though asked for none
  (`-WriteCacheSize 0`, no error), so most of their file data was still in it.
- Tested: on the real 17-column space, one member's bytes altered in memory in 20 consecutive stripes of its column
  (members 0, 3, 7 and 16 in turn): exactly those 20 stripes flagged, and the altered member named in every one,
  whether its cell held data, a local parity or the global parity there. Crafted 7- and 12-column spaces (the global
  parity encoded in the test independently, 512- and 4096-byte sectors): every column altered in turn is named.
- **A member Windows actually left behind** (`tests/fixtures/spaces-2025-dual7.tar.xz` and `spaces-2025-lrc11.tar.xz`,
  Windows Server 2025, the stale scenario above on a 7-column dual-parity and an 11-column LRC space): every stripe
  that does not match names m1, the member that was detached (7 columns: 5 stripes, its cell data in 4 and the
  global parity in 1; 11 columns: 3 stripes, data in 2 and a local parity in 1). Without m1 every file reads as
  Windows read it; after it came back every stripe matches, and every file reads with any one member missing.
- **Their write-back caches are striped**: a three-way mirror over two columns of 256 KiB units, where single
  parity's is one column. cdexp refused such a cache at first, and when it read it, took the first slab at the
  cache's start for its header: column 1's slab is there too, so with m1's copy missing the cache went unread
  without a word and the volume was not found. The header is now read from row 0, column 0, and the cache's
  columns and interleave from its own record.

When the member came back, Windows brought it up to date at once (`returned-*`): every member set reads every file
right, and every stripe matches. No clean pool of the fixtures, Server 2022 or Windows 11, fixed, thin, split,
repaired or LRC, has a stripe that does not match.

## The write-back cache (SPACELOG)

Every parity space Windows Server 2022 makes has a write-back cache: a hidden object of the space (owner id other
than the space's own; 7 × 256 MiB, in as many copies as the space tolerates failures, on different members). Its
first GiB is a log that starts with `SPACELOG`. The second part (from 1 GiB) is another log with the next GUID and
small records: the space's **parity journal** (below, [The parity journal](#the-parity-journal)), which cdexp reads. A
mirror's side object is a different thing (`SPACEDRT`, a dirty-region table). Nothing about this format was public;
the layout below was worked out from three Server 2022 images. **Observed fields (little-endian):**

- **Every 512-byte sector ends in a u16 tag** at 0x1fe: 0x40 marks a record's first sector, 0x20 its last, plus
  low bits that were 4 throughout, and the log's lap in bits 8 and up (0x044 on lap 0, 0x144 on lap 1, 0x244,
  0x344). The two bytes the tag replaced are kept in the record header's **saved-bytes
  array**, one u16 per sector of the record, at the offset in 0x3c (0x60). Proven on real data: Parity3's NTFS boot
  sector is in its cache, and only with the bytes put back does it end in `55 AA` and the volume open.
- **Record header**: `SPACELOG`, u32 1, u32 512, a GUID (the log's), u64 1, **u64 LSN at 0x28**: its low 32 bits
  are the record's position in sectors from the object start, its high bits count the log's laps, u32 record sectors at 0x30, u32 header sectors at 0x34, u32 type at
  0x38 (2 = log header, 3 = record), u32 saved-bytes offset at 0x3c, u32 descriptor offset at 0x40 (= the array end,
  aligned to 8).
- **Log header** (sector 0, 8 sectors; a copy in the last 4 KiB of the log): u64 at 0xb0 = the sector where the log
  ends (the copy), u64 at 0xb8 = the first LSN (8 here), u64 at 0xc0 = a later LSN (not needed to read).
- **Data record descriptor**: LSN again, then at +0x30: u32 6, u32 data offset (= header sectors × 512), u32 data
  length, u32 **column**, u64 **byte offset within the column's extent**, u64 **the start of that extent run in
  the space** (bytes; 0 in a space of one run, then 2 GiB, 4 GiB, ... for a 3-column space of 1 GiB extents). So
  the cache holds column cells, not virtual ranges: a cached write replaces the bytes of that column at that offset
  of that run. Records seen hold one sector up to one
  whole 256 KiB cell. The parity on the members is not updated for them.

cdexp (`WriteCache` in `cdexp/spaces.py`) reads the log from the first LSN while records follow on (magic, GUID,
LSN equal to the lap and position, consistent tags) and lays the cached ranges over the members' data, the newest
record winning. **Where the next record would not fit before the log's end, the writer goes on at sector 8 with the
next lap** (the rest is left as it was), and so does cdexp, when the record there carries that LSN. It stops at a
torn record. A record of another shape is counted and not read; a record that crosses the log's end (not seen) stops
the reading. Each of these is said in the space's description.

**Logs that wrapped** (Windows Server 2022 on Azure, `seed-spaces-2025.ps1 -Stage logwrap` and `logwrap-small`): raw
3-column parity spaces, 64 KiB writes into distinct stripes, then the first 500 offsets written again.
- A 64 MB cache (`tests/fixtures/spaces-2022-logwrap.tar.xz`): 3,500 writes went round the log three times. The
  header's first LSN is lap 3, sector 52769; the live part runs to sector 58703 (46 records), lap 2's older records
  after it. All 3,000 offsets read back as Windows read them, 46 from the log. (Before, cdexp took that LSN for a
  position past the log's end and read nothing from it: 46 writes read as older data.)
- The default 1 GiB cache on an 11 GiB space (6 extent runs; 15 GB unpacked, so not in the suite): 20,500 writes, a
  lap and a quarter. The live part runs from lap 1, sector 105691 to sector 548838: 3,434 data records read, all
  20,000 offsets as Windows read them. Writes past the first extent run had read 8 GiB too low until the run start
  at +0x48 was read. One record of kind 0x105 (143 sectors, holding other LSNs of the log) was counted as not read;
  nothing read wrong without it. That image was lost; made again the same way (2026-11-09, research log 94), its log
  went from lap 1, sector 109819 to 548821: 3,402 data records, and all 20,000 offsets read as Windows read them.
- **Records of descriptor kind 0x105 are the log's index.** Eight in that log, one every 2,033 data records or so
  (the last is 2,032). Each holds the descriptors of the data records written since the previous index, 40 bytes
  each: kind 6, data offset, length, column, offset in the extent run, the run's start, the record's LSN, in LSN
  order. The previous index's LSN is at +0x40 (and again at +0x50, with its data offset and length at +0x58), its
  own at +0x48, the count at +0x60. The tags replace the last two bytes of its data sectors too, kept in the saved-bytes
  array, as for a data record. Only the records still in the log are named: where the log's start had passed some
  of the interval's records, the index leaves out exactly those (the newest one's 214 end at the header's first LSN).
  The log header names the newest index at 0xe8, the one before at 0xf8, and at 0xc0 the LSN after the newest
  index. So a replay could start from the newest index and read on from 0xc0; it reads the same records as reading
  every record from the first LSN, as cdexp does. cdexp checks each entry from the log's start on against the record
  it read at that LSN and says any that disagree (none here). The image is kept in the `cdexpresearch` storage
  account (container `spaces-research`, `server2022-logwrap-1g-2026-11-09.zip`, SHA-256 467c0978...fdfb9a).
- The second log (from 1 GiB) is the parity journal: see [The parity journal](#the-parity-journal). Newer Windows
uses another format for the cache, `SPCACHE` (next section).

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

## The write-back cache of newer Windows (SPCACHE)

Windows 11 24H2 and later (pool versions 28 and 29) keep the cache in a different format, which the woffko project
documented and verified ("Write-back cache (SPCACHE, LE)" in its `docs/storage-spaces-format.md`). cdexp reads it
from that description (`SpCache` in `cdexp/spaces.py`); no code was copied. In short:

- The cache is a **hidden two-way mirror** of its own (a type 6 child of a cache container), 1 GiB by default. Its
  header (`SPCACHE\0`, the owner space's GUID in mixed-endian order, a CRC-32) names a **slot area** (1024 slots of
  4 KiB, `SPSLOT`), two **checkpoint areas** (`SPCHECK`) and a **data area** of chunks.
- **A chunk is one full data stripe of the space** (data columns × interleave: 512 KiB for 3-column single parity
  with 256 KiB interleave) and is addressed by its **offset in the space**, not by column. So the cache is read
  before the space's layout is applied, and a missing member does not matter for what the cache holds.
- Each slot holds mapping entries: owner offset, cache block, state (3 = the whole chunk valid, 2 = runs of valid
  and not-valid sectors, 0 = nothing valid) and the runs. Block `0xffffffff` means the chunk was destaged. Bit 63
  of the offset marks a provisional entry, which counts only once a later entry commits it.
- **Replay**, as Windows does it: the newest valid checkpoint, then the slots from the one it names (slot 0 without
  one) while their sequence numbers keep rising. A chunk's newest entry counts, and only while its block was not
  handed to another chunk later.
- cdexp reads the slot areas of all copies given and uses the newest valid slot at each position. It says in the
  space's description how many chunks came from the cache, and names copies that differ, entries of a shape not
  seen, provisional entries never committed and cached chunks on members not given.

Two things in the pool database differ on these pools, and both kept cdexp from even taking the space for parity:

- **Space records of version 17** (byte 1 = 0x11; pool version 29, Windows 11 build 26300) have the prefix
  `01 00 01 00 00` before the resiliency, where version 16 (Server 2022) has `01 01 00 00`.
- **Extent records have a flags byte**, 0x04 on the extents of a cache or journal object, where cdexp read a
  length-prefixed integer. On Server 2022 the flags happened to be 0, which reads the same either way.

**Validated** on two first-party images from Windows 11 build 26300 (Parallels VM, pool version 29), each a 3-column
single-parity space with the default 1 GiB cache and NTFS:
- random-content files (40): 118 chunks in the cache. Every file matches the SHA-256 Windows computed, with all
  members and with each one missing;
- stamped files (35; `tests/fixtures/spaces-spcache.tar.xz`, built by `tests/fixtures/make-spcache-windows.ps1`): 46
  chunks in the cache, the same results.
Without the cache neither volume is found: NTFS's own structures are in it. Both copies of each cache were equal
after the clean detach. The crafted caches of `tests/test_spaces_cache.py` cover the replay rules these images do not
reach (checkpoints, destaging, reused blocks, provisional entries, copies that differ).

**A log that wrapped** (`tests/fixtures/spaces-2025-wrap.tar.xz`, Windows Server 2025 on Azure): 3,000 writes of one
4 KiB block into distinct chunks of a raw parity space. Each write into a chunk the cache does not hold takes a slot
and a block, so the 1,024-slot log went round twice: two checkpoints (sequences 1025 and 2050, each going on at slot
0), and every chunk but the last 102 destaged. Replayed from the newest checkpoint, all 3,000 blocks read back as
Windows read them. Each chunk was written once, so this image cannot tell the replay rules apart (ignoring the
checkpoints or the destaging entries reads the same bytes); the crafted logs of `tests/test_spaces_cache.py` do.

**Simple and mirror spaces have one too on Windows 11 build 26300** (`spaces-runs-mirror`, research log 91): an
SPCACHE cache of 1 GiB for a one-column two-way mirror (itself a two-way mirror) and 1.5 GiB for a 3-column simple
space (itself simple: 3 columns, one copy, so a missing member loses it, as it loses the space). A chunk is one data
stripe there too (256 KiB and 768 KiB), and cdexp reads it the same way. A thin space's writes into rows it has not
allocated stay in the cache: after a fill, a trim and a refill, NTFS's own boot sector and metadata were there only.

**Pools of 4 KiB-sector disks** (`spaces-spcache-4k`, research log 92, build 26300): the cache is laid out the same
(4 KiB slots, 1,024 of them; a chunk of one data stripe), and state-2 runs count 4 KiB sectors (128 to a 512 KiB
chunk). On a parity space, 12 chunks were destaged and then cached again in part; every file reads as Windows wrote
it, part from the cache and part from the members. The fixed mirror space's cache, and those of the fixed spaces of
`spaces-runs-mirror`, were never used: their logs hold only the setup slot (why is not known).

**Windows Server 2025 refuses caches on simple and
mirror spaces** (`New-VirtualDisk -WriteCacheSize` on a simple or mirror space: "Not Supported", on a
pool of three file-backed disks), and makes them with no cache by default; woffko saw an Insider build of Windows 11
give simple spaces one. Server 2025 makes **pool version 29**, as that Windows 11 build does.

## The parity journal

Before Windows writes a row of a parity space to its members, it marks the row in the space's parity journal; a
write that only reaches the write-back cache marks nothing. So after a crash, only marked rows can hold data and
parity that do not agree, and a column rebuilt from parity can be wrong only there (research log 95: four crashed
Azure VMs; every written row marked or still in the cache, the one marked row never completed being the write in
flight, and the 17 stale stripes of `spaces-2025-stale` among the marked rows). No mark was seen cleared in the
minutes before a crash; when Windows clears them is not known.

- **Server 2025 and Windows 11 (pool version 29): an object of its own** (`SPVDT`, a two-way mirror of 256 MiB). Its
  header gives at +0x38 the slot size (4 KiB) and at +0x3c the slot count (1,024), at +0x50 a region's size
  (2 GiB), at +0x58 the unit (one row: 512 KiB with 256 KiB cells over 2 data columns) and at +0x5c the regions.
  From 0x2000 a ring of slots (`SPSLOT`): +0x28 a sequence, +0x38 the region's start in the space, +0x40 a u16 kind
  and a u16 length, then the bits. Kind 1 is a plain bitmap (least significant bit first), kind 2 runs (u16 counts,
  the high bit set for marked rows), kind 3 has no bits (one u32, 0x9000) and was seen as a repair began. Windows
  writes one slot per row it marks; the newest slot of each region counts.
- **Server 2022: the second log of the write-back cache object** (from 1 GiB): SPACELOG records whose data hold one
  part per region, each a u64 region start, u32 kind, u32 length and the bits (kinds as above), 8-aligned. The
  sector tags replace the data sectors' last two bytes, kept in the header's saved-bytes array, as in a cached
  write. The newest record counts. A bit is one row (seen with 128 and 512 KiB rows); the record names no unit.

cdexp reads the journal, and where it rebuilds a column it says how many rows the journal marks.

## A pool stopped during a repair

**A repair onto a new disk** (Server 2025, `tests/fixtures/spaces-2025-repair.tar.xz`, crashed at 11%): the pool
database holds two extents for the column being moved. The lost disk's copy has its **stale marker** set to 1 (it
is 0xffffffff on every other extent seen), the new disk's copy its **flag 0x01** (being regenerated). Windows reads
neither: the column comes from parity. The stale copy missed the writes made while its disk was away, and the new
copy holds only what the repair reached (read instead, they differ from Windows' read in 141,458 and 46,530 of
1,048,576 blocks). When the repair is done, the flag is cleared and the stale record dropped. cdexp reads the column
from parity, as Windows does, and names both copies; `#NAME,copy=N` reads copy N instead. An extent marked with no
other copy of its column is read from parity too, and said.

**A member brought back** (`tests/fixtures/spaces-2025-regen.tar.xz`, crashed at 17% of its regeneration): nothing
marks its extents, and every member's database copy is the same. Read with every member, its column returns what
it held (69,223 blocks wrong, as zeros, in 1,193 rows), as for a member that missed writes (above); without it every
block reads right, and `check-disk` flags the stripes. The journal's newest slot is of kind 3, as when the repair
onto a new disk began: cdexp warns of a journal part it cannot read.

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

**Two missing disks: rebuilt for dual parity and LRC** (`_DualRebuild`). Only data cells are ever read, so only a
missing data cell is solved, x of group G, with y the other missing cell of the stripe:
- y is not in G's XOR equation (a data cell or local parity of another group, or the global parity): G's XOR, as
  for one missing disk;
- y is G's local parity (P, for plain dual parity): the global parity, D_x = c_x⁻¹ · (Q ⊕ Σ c_k·D_k over the other
  data cells);
- y is a second data cell of G: both equations, D_x = (c_x ⊕ c_y)⁻¹ · (S_Q ⊕ c_y·S_P), where S_P is G's local parity
  ⊕ its other data cells and S_Q is Q ⊕ Σ c_k·D_k over every other data cell. All over GF(16); ⊕ is XOR.

The global parity's code is over logical sectors (512 or 4096 bytes), and with two disks gone plain dual parity has
no spare equation to tell which: cdexp reads it from where the GPT header is (sector 1), before any read needs it,
and says in the space's description which it took and why (512 is assumed, and said, where there is no GPT).
Tested: the real Server 2025 7-column dual-parity and 11-column LRC spaces with every pair of members missing (21 and
55 pairs), every file as Windows hashed it; the real 17-column Server 2022 LRC space with three pairs missing, all
131,072 stamped blocks right; crafted 7- and 12-column spaces (512- and 4096-byte sectors) with every pair dropped,
byte for byte. The same caution applies: it is only as good as the parity.

**Refused:** two missing disks of single parity (one equation), three of anything, and two of plain dual parity
whose global parity's weights are not known (fewer than 5 or more than 8 data units).

A fault found on the way: the first read that needed the sector size probed the GPT through the space itself, which
moved the read position of the read that asked for it; the rest of that read then came from the wrong place (4 of 21
pairs of the 7-column space read a file wrong). The size is now settled when the space is opened, and the probe
keeps the position.

## Sources

Storage Spaces' on-disk parity layout is not formally published by Microsoft; the reader here was derived from
first-party Windows Server 2022 images and cross-checked against the following. The data-placement *formula* is a
fact, independently arrived at here and documented by the woffko project below; no third-party code was copied.

- **woffko/ms-storage-spaces-linux-project** — `docs/storage-spaces-format.md` (GPL-2.0-or-later; not affiliated
  with Microsoft, verified against Windows 10/11 pools). An independent reverse-engineering project whose documented
  column formulas (single: left-symmetric RAID-5 `parity=C-1-(s%C)`, data `(parity+1+i)%C`; dual: `parity=(C-2-2s)%C`,
  data `(P+2+i)%C`; LRC groups for 11+ columns) match what cdexp derived. https://github.com/woffko/ms-storage-spaces-linux-project
  Used as an independent cross-check of the layout, and as the description the SPCACHE reader follows (its header,
  slots, checkpoints and replay rules); cdexp's implementation is its own.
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
