# Design: ReFS support (game plan)

Status: **approved, in progress** (2026-10-13): phases 0 to 4 done; phase 5 done (VHDX, Storage Spaces mirrors, EFS) except LZ4/ZSTD compression, which Windows could not be made to write; phase 6 (ReFS 1.2) browsing, deleted entries, change journal and `check-volume` done (see [Progress](#progress)). Research notes behind it: the three papers, the web references and the
open-source parsers listed under [Sources](#sources).

## Why, and how much

ReFS is Microsoft's other server file system. On Azure it is **rare on OS disks** (booting from ReFS is only
a preview) and **uncommon but real on data disks**:

- Azure Backup Server (MABS) and DPM on Azure VMs format their Modern Backup Storage volumes as ReFS;
- backup repositories (Veeam and others) on Azure VMs;
- Storage Spaces Direct guest clusters on Azure VMs: ReFS inside Storage Spaces;
- Windows 11 and Dev Box VMs with a **Dev Drive**, which is ReFS, often in a VHDX file on the NTFS C: drive;
- Azure Local (Azure Stack HCI) defaults to ReFS, met as exported VHDX files or backups.

Backup servers are high-value targets in ransomware cases, so the volumes worth reading are exactly the ones
on ReFS. When this plan was written, Cloud Disk Explorer found no file system on a ReFS volume and said nothing
more; it now reads ReFS 1.2 and 3.x volumes with its own reader (`cdexp/refs/`).

## What exists (and why we write our own reader)

| Option | Licence | Verdict |
|---|---|---|
| `fox-it/dissect.refs` | — | An empty placeholder (one empty commit, PyPI 0.0 name reservation); dissect issue #54 "ReFS support" is open with no reply |
| **forefst** (Baptiste Bonnet) | GPL-3.0-or-later (compatible with our AGPL) | The most complete: ReFS 3.4-3.14, listing, ADS, hard links, sparse, USN, MLog, deleted-file recovery, snapshots; **its documentation is the best 3.x specification available**. But it is one 17,000-line script that opens paths, keeps global state, reads a cluster at a time with no cache, and buffers files in memory: wrong shape for HTTP range reads. No LZ4/ZSTD decoding |
| unsound/refsprogs (Erik Larsson) | GPL-2.0-or-later (cannot be combined with AGPL-3.0) | Mature C reader (ReFS 1 and 3, including the 3.12+ layout): **a reference to check our results against**, not code to use |
| libyal/libfsrefs (Joachim Metz) | LGPL-3.0; format document GFDL | Experimental, ReFS 1 only, no file data; its format document is a good reference for the basics |
| refs-forensic (Rust) | Apache-2.0 | New, metadata only |
| ARIN (paper 3), sp3p3x/ReFS-Parser, samridhx0 research | no licence | References only |

**Decision proposed: our own dissect-style reader**, `cdexp/refs/`: a class over a file-like object and an
offset, cached page reads, batched prefetch of tree levels, lazy directory iteration, and an extent stream
that handles sparse and unwritten ranges, as our NTFS, XFS and exFAT layers do. Specifications: forefst's
documentation, the Prade et al. technical report (FAU CS-2019-05), the three papers, and the libfsrefs
document; cross-checked against refsprogs and forefst output. Where forefst has a small, well-tested
algorithm (checkpoint choice, container address translation, Trash-table recovery), we may port it with its
GPL-3.0 notices kept. Built to the dissect pattern, it could later be offered to Fox-IT.

## The format, in one page (3.x)

- **Boot record**: `ReFS` at byte 3, `FSRS` at 0x10, version at 0x28 (major) and 0x29 (minor), cluster
  size (4 KiB or 64 KiB), sector count; a backup at the end of the volume. Windows **upgrades the on-disk
  version whenever it mounts a volume**, so the version shows the newest Windows that mounted it.
- **Superblock** at cluster 30 (backups at the end), pointing to **two checkpoints** written alternately;
  the valid one with the higher clock is current. A checkpoint holds the log sequence number and the
  references of 13 tables (object table 0x2, parent-child 0x3, container table 0xb, allocators 0x20-0x22,
  and others).
- **Pages** of 16 KiB (4 clusters, or 1 at 64 KiB) with a 0x50-byte header (`SUPB`, `CHKP`, `MSB+`); a page
  reference holds up to 4 cluster numbers and a CRC64 of the target.
- **Virtual addresses**: from 3.x, cluster numbers go through the **container table** (container = LCN >>
  shift; physical = container start + offset). Only the superblock, checkpoints, container table and its
  allocator use physical addresses.
- **Minstore B+ trees**: node header, rows, and a pointer array at the end that alone says which rows are
  live. **Deleted rows stay in the node** until overwritten, and copy-on-write carries them into newer
  copies of the node.
- **Files**: 128-bit IDs (directory ID + file ID; root directory 0x600, metadata 0x520, user directories
  from 0x700); the object table is the only map of where each directory table lives; a file's table sits
  in its directory's row: four FILETIME timestamps (created, modified, changed, accessed), sizes,
  attributes, and `$DATA` with its own tree of cluster runs (never resident). A moved file leaves an `ID2`
  row behind.
- **Journals**: the redo log (`MLog`, on by default; 29 operation codes, decoded by paper 3) and the USN
  change journal (off by default, USN_RECORD_V3, which our `journal` already reads).
- **Later versions**: hard links (3.5), file-level snapshots (3.7), LZ4/ZSTD compression (3.9), EFS (3.14);
  block clone (3.1) and deduplication share clusters between files through reference counts.

## Phases

| # | Phase | Delivers | Size |
|---|---|---|---|
| 0 | **Recognize ReFS** | `info`, the GUI and `check-disk` say "ReFS 3.7, 64 KiB clusters, not browsable yet" instead of "no file system"; `cat`/`cp` of the raw volume still work | 1 day |
| 1 | **Test volumes** | A `seed-refs.ps1` (like `seed-history.ps1`) run on Windows Server 2019 (ReFS 3.4), 2022 (3.7) and 2025 (3.14) VMs: a small dynamic VHDX formatted ReFS with directories, small and large files, a directory large enough to split nodes, ADS, hard links, sparse and block-cloned files, integrity streams, the USN journal on, API-set times, and deleted, renamed and moved files with a manifest of what was done. Kept small (dynamic VHDX: unwritten space is zeros). Plus forefst's four 3.14 sample images and published outputs, fetched by the tests rather than committed. **Each VM must only ever mount its own volume**, or Windows upgrades it | 2-3 days, three short-lived VMs |
| 2 | **Read path** | Boot record, superblock and checkpoint choice, container table, object table, directory tables, file tables, extents, streams (sparse, unwritten), ADS, reparse points, hard links; ReFS 3.4-3.14; integrity checks of page CRC64s | 1-2 weeks |
| 3 | **Integration** | Batched metadata prefetch (object table, then directory tables level by level) so an index build over HTTP takes seconds, the index, `ls`/`tree`/`find`/`stat`/`cat`/`cp`/`collect`/`timeline`/`diff`, the GUI (free through the index), byte-for-byte checks against refsprogs and forefst on the test volumes | 1 week |
| 4 | **Forensics** | Deleted entries from node slack and copy-on-write copies (like `index-slack`); the older checkpoint as a second view of the volume (like `@vss`); the USN journal through `journal`; an MLog timeline of file operations; shared (cloned or deduplicated) clusters marked; a `check-volume` for ReFS (boot record and superblock backups, both checkpoints, checksum failures) | 1-2 weeks |
| 5 | **Containers and codecs** | VHDX (dissect.hypervisor already reads it) for Dev Drives and Hyper-V hosts; Storage Spaces mirror layouts (S2D; today only simple spaces); LZ4/ZSTD decompression (3.9+); EFS ciphertext export as on NTFS | 1-2 weeks |

ReFS 1.x (Server 2012 and 2012 R2) is a different format; phase 6 (below) reads 1.2.

## Progress

- **Phase 1** (2026-10-13): `tests/azure/seed-refs.ps1` volumes from Server 2019 (ReFS 3.4) and Server 2025
  (ReFS 3.14, 4 KiB and 64 KiB clusters), with Windows' manifests. Server 2022 (ReFS 3.7) followed. The 3.4, 3.7 and
  3.14 4 KiB volumes are `tests/fixtures/refs-*.vhd.xz` and `refs-*.json.xz` (2.3 MB together); the 64 KiB one is not
  committed. forefst's sample images are
  large (one unpacks to 2 TB with tens of GB of real data), so they are not used in tests.
- **Phase 2, done so far**: boot record (checksum checked), superblock (three copies, newest clock),
  checkpoints (self-checksum verified, newest valid wins), direct and indirect root lists, page references
  of all three sizes, B+ tree nodes (in pages and embedded in rows), container table translation, object
  table, directory tables, embedded and split records, hard links, the ReFS 3.4 and 3.10+ attribute
  layouts, inline data, extents (written, unwritten, sparse; index levels), named streams (inline, chunked
  and extent-backed), the original ID of moved files. Every page checksum (CRC-64/NVME, SHA-256, CRC-32C) is
  recomputed and reported, never fatal. `tests/test_refs_reader.py` compares every entry, time, attribute,
  file and stream with Windows' manifest on each fixture.
- **Integrity streams**: each cluster's checksum follows its extent record and is verified on every read:
  a CRC-32C of the cluster with 4 KiB clusters, four CRC-64/NVME values (one per 16 KiB) with 64 KiB
  clusters (worked out on our volumes; forefst describes only the first). Mismatches are counted, not
  fatal (`RefsFS.data_checksums_bad`), and `check-volume --integrity` reports them.
- **`check-volume` on ReFS** (from phase 4): boot record and backup, the three superblock copies, both
  checkpoints, both copies of the container and object tables, every metadata page's checksum, and
  optionally every integrity stream. All pass on the four test volumes; a flipped byte is reported.
- **Phase 2, still open**: valid data length beyond the tests' cases, ReFS 3.9/3.10 volumes.


- **Phase 3, done so far**: the reader is wired into detection, the index (`index._build_refs`), the
  content reader (`files.RefsStream`, named streams through `file:stream`), `stat` (the Windows file ID) and
  the GUI (screenshots 40 and 41). Symbolic links and junctions show their targets (the reparse attribute,
  type 0xC0, holds the Windows REPARSE_DATA_BUFFER; a directory keeps it in its own record): all 11 links on
  the four test volumes match what Windows reported. A batched prefetch planner (`index._prefetch_refs`): the object table names
  every directory table's root page; all are fetched in one parallel batch, then their child pages level by
  level. With 50 ms per request, indexing the 2 GiB test volume over HTTP took 1.6 s instead of 2.5 s and
  downloaded 11.6 MiB instead of 35.4 MiB; the gap grows with the number of directories. Still open:
  comparisons against refsprogs and forefst output, and `collect`/
  `timeline`/`diff` checks on ReFS beyond what the index gives them.

- **Phase 4, deleted entries** (2026-10-13): node slack of directory pages (in the index) and old copy-on-write
  copies of directory tables (`index-slack --old-pages`, with `--extract`), from `cdexp/refs/history.py`.
  Every file deleted on the 2019, 2022 and 2025 4 KiB test volumes is recovered byte for byte (5 of 5 each,
  the contents of a deleted directory included); 2 of 5 on the 64 KiB volume. Renames and moves are classified
  with the file's current path.
- **Phase 4, change journal**: `journal` reads ReFS's (`Change Journal` in object 0x520; version 3 records with
  the 128-bit file IDs). Every deletion, rename and move in the four manifests is in it with its full path.
- **Phase 4, older checkpoint: not built.** The two checkpoints are consecutive on every test volume (clocks 65
  and 66 on Server 2025, and so on), so the older one shows the volume a moment earlier, not a useful second
  view. The history worth having is in old copy-on-write pages, which `index-slack --old-pages` reads.
- **Phase 4, shared clusters**: the block reference-count table (root 6) holds, per row, a range of clusters
  (key: first cluster, count) and a u16 of extra references per cluster at value+0x1C (worked out on the four
  test volumes: the non-zero entries are exactly the clusters `clone.bin` shares with `clone-src.bin`). `stat`
  and the GUI's properties show how many of a file's clusters other files also point at.
- **Phase 4, MLog timeline** (`cdexp mlog`, `cdexp/refs/mlog.py`): redo entries carry a table path (count at
  +0x08, descriptors at +0x0C) and values (+0x10, +0x14); a transaction is grouped into create, hard link,
  rename, move or delete by forefst's rules plus two of our own (a reverse-index insert is ReFS 3.4's create; a
  directory's removed, unreturned name is its delete, since 3.7+ does not log the table's destruction). On all
  four volumes every manifest action and every journal create is found.
- **Phase 4 is complete.** Phase 5 (2026-10-13): VHDX, Storage Spaces mirrors and EFS done; LZ4/ZSTD not reproducible on Windows (below).
- **Phase 6, ReFS 1.2 browsing: done (2026-10-14).** `cdexp/refs/v1.py`, from libfsrefs' format document checked
  against a Server 2012 R2 volume (`tests/fixtures/refs-2012r2.vhd.xz`, made in a nested Hyper-V guest because no
  cloud offers 2012 images: `tests/azure/refs1x/`). Found on the volume where libfsrefs differs: the CRC-64 is the
  same CRC-64/NVME as 3.x (it says ECMA-182), computed over the whole 16 KiB block (the superblock and checkpoints
  over themselves with their 24-byte self reference zeroed); a node header's key-index end is at +0x18; data runs
  are in 16 KiB units. The last two, and much else of the 1.2 layout, had been published by Nordvik et al. (2019)
  and Georges (2018), which we had not read for 1.x: see
  [findings/refs-1x-2x-prior-work.md](../findings/refs-1x-2x-prior-work.md). Every entry, ID, time, attribute, size, file and stream hash matches Windows. Then (2026-10-14) node slack
  and `--old-pages` (all five deleted files back byte for byte), the change journal (version 3 records, but with
  the directory in the low 64 bits of the 128-bit IDs, the reverse of 3.x) and `check-volume` (boot record and
  backup, three superblock copies, both checkpoints, every block's CRC-64; a bad block is a finding, as on 3.x).
  Not yet on 1.x: block reference counts. Integrity-stream data checksums were added later the same day: after
  each run, a descriptor and one CRC-64/NVME per 16 KiB unit (checked on reads and by `check-volume --integrity`;
  a changed byte is reported). ReFS 1.1 (Server 2012, Windows 8) was checked later on Willi Ballenthin's 2012 sample
  images (Windows 8 beta build 8250): every block's checksum holds, and a 74.5 MB file reads back with the SHA-256
  kernel.org publishes for it.
- **Allocation check (2026-10-14).** `check-volume` compares the allocators with every referenced cluster
  (`cdexp/refs/allocation.py`, which describes the layouts). 3.x: the medium, container and small allocators
  (roots 1, 2, 12) keep a row per range with a u16 free count and a bitmap (set bits = count minus free on every
  row); the medium allocator hands ranges to the other two and counts them used, and inside those the
  sub-allocator's bitmap counts; physical cluster numbers; a row without a bitmap is all free on 3.4, and on 3.7
  and later all allocated when its free count is 0; on 3.4 a container with no row is described by its
  container-table row (used = size: full; and a third count = size: the metadata log's reserved space), while
  3.7 and later leave those counts unset and the log's space is found by its MLog records. The older checkpoint's
  pages stay allocated until the next checkpoint (on the Dev Drive volume three of them were already free). 1.x:
  checkpoint tree 2 allocates 64 KiB clusters, tree 3 allocates 16 KiB blocks in the metadata areas (the medium
  and small allocators, as Nordvik et al. 2019 and Georges 2018 had described). On all six
  test volumes nothing in use is marked free; the only allocated data nothing points at is an earlier copy of a
  metadata page on the 2019 volume. Unexplained but on every clean 3.x volume, with no pointer to them: a record
  at cluster 35 that starts at byte 128 with the ReFS version and a time, and two clusters of type-1 MLog records
  before the log's space; reported as a baseline, not as findings.
- **The two unexplained structures, explained (2026-10-14; corrected the same day).** Cluster 35 is a backup of the
  volume information, rewritten on each mount (as formatting wrote it only until the first remount; see the entry of
  2026-10-16 below); row 0x540 of the volume-information object (0x500) names it (Prade et al.,
  FAU CS-2019-05, Table 4.22). The live record is object 0x500's row 0x520 (copy 0x501): two versions, flags, the creation time and the time
  of the last mount (Nordvik et al. 2019, Table 9; Prade et al., Table 4.21). On 1.x the same holds: row 0x520 is the live
  record and row 0x540 a data run to the backup. We first read the two times as a bracket around the
  format and, on 1.2, read the backup: our test volumes were never mounted again, so the last mount falls
  within a second of the creation and both readings fit. The survey of prior work showed the error; `check-volume`
  now reports the creation time and the last mount, compares the creation time with the backup, and notes
  when the two versions and the boot record disagree. The two type-1 MLog clusters are two copies of one record,
  identical but for two generation counters one apart, written alternately: probably the log's restart area (as
  NTFS keeps two restart pages); not decoded further. Both stay in the allocation baseline, now named.
- **Remount and upgrade watched (2026-10-16).** A volume formatted on Windows Server 2019 (3.4), remounted there,
  then mounted by Server 2025: the last-mount time follows each mount, the backup of the volume information
  (cluster 35) is rewritten on each mount, and the upgrade to 3.14 leaves the backup boot record and the backup's
  second version at 3.4, which `check-volume` reports as an upgrade (`tests/fixtures/refs-upgrade/`,
  [findings](../findings/refs-1x-2x-prior-work.md)). Nordvik et al.'s 1.2 and 3.2 images read cleanly; looking for
  their `DeletedFile.txt` showed node slack also lies past a node's data-area end, which is now read.
- **Truncated deleted files rebuilt (2026-10-16).** Windows truncates a 1.x file before deleting it: the data
  attribute's three sizes become 0 and its run rows are marked deleted, but the rows stay in the attribute's
  slack and the directory entry keeps the size. The reader rebuilds the data from them when the runs are whole
  (`_rebuilt_runs1`). Checked on Nordvik et al.'s two 1.2 images (`DeletedFile.txt`, 45 and 26 bytes, the
  text the paper reports) and both deleted files of our Server 2012 R2 volume (SHA-256 as Windows recorded)
  ([findings](../findings/refs-1x-2x-prior-work.md)).
- **ReFS 1.2 has no metadata log (2026-10-14).** Microsoft presents the redo log as a "ReFS v2" (3.x) feature
  (J.R. Tipton, SNIA SDC 2015); this is the on-disk check. libfsrefs lists the log information object (0x9) for format
  version 3 only, and its version 1 checkpoint has no field like version 3's "oldest log record". To check rather
  than assume, every block of the Server 2012 R2 volume (126,976 blocks of 16 KiB, after thousands of creates,
  deletes and renames) was accounted for:
  - Non-zero blocks: 204 live metadata blocks (every tree walked, every file record read), 4,443 blocks of file
    data (every stream's runs), the superblock and two checkpoints and the two superblock copies at the end, 111
    old copies of B+ tree blocks (`--old-pages` reads them), the Unicode upcase table (8 blocks), one block of the
    volume-information object's data, 12 blocks of freed data of the deleted and rewritten test files, and the
    boot sector and its backup. Nothing else.
  - Allocated blocks that are all zeros (from the cluster allocator, checkpoint tree 2: rows of 4,096 blocks with
    a 1,024-bit map, one bit per 64 KiB cluster, set when allocated): the unused part of the change journal's
    32 MiB (its two runs, blocks 220-1299 and 1304-2271), the unused 16 KiB blocks of clusters holding small
    files, and the reserved start of the volume. A log idle after a clean shutdown would show up here; none does.
  - The superblock (200 bytes in use) and the checkpoints (307) hold no block number beyond the checkpoints and
    the six tree roots; the 272 at +0x70 of a checkpoint is 0x110, the offset of its last tree reference.
  So on 1.2 the change journal is the record of file changes, and old metadata copies are the record of earlier
  states; `cdexp mlog` says so on a 1.x volume. Checkpoint tree 3 is a block-level allocator for the small
  metadata areas (blocks 0-180, around the two checkpoints, the end of the volume); its bitmaps' layout is not
  decoded. Not checked: a volume caught mid-write (it would take a 2012 R2 guest stopped while writing).
- **Phase 5, containers** (2026-10-13): VHDX and dynamic/differencing VHD (our own readers, `cdexp/vhdx.py`,
  `cdexp/vhd.py`) and Storage Spaces mirror spaces are done; see the changelog and
  [findings/storage-spaces.md](../findings/storage-spaces.md).
- **Phase 5, compression: not reproduced; stopped (2026-10-13/14).** Nothing Windows Server 2025 was asked to
  do compressed any data, so there are no compressed extents to decode. Tried, each reporting 0
  "compressible" and 0 compressed clusters (`VolumeTotalAllocatedCompressibleClusters`,
  `VolumeTotalCompressedClusters` in the ReFS dedup service's job record):
  - `refsutil compression X: /c /f LZ4|ZSTD /cs N`: only records the parameters ("compression is currently
    stopped");
  - `Enable-ReFSDedup -Type Compress` and a job: scans nothing (`-FullRun` and `-MinimumLastModifiedTimeHours`
    are refused for this type: "Block dedup parameters are invalid for volume compression");
  - `-Type DedupAndCompress`, dedup enabled before the files were written (change tracking starts at enable; files
    written before it are never scanned) and a full job: scans every file (and deduplicates), compresses nothing;
  - the same on 4 KiB and 64 KiB clusters, LZ4 and ZSTD, `-CompressionChunkSize 65536`, `-CompressionTuning 0` and
    `100` (`tests/azure/probe-refs-compression.ps1`);
  - a tiered volume (Storage Spaces on VHDX members marked SSD and HDD, ReFS on top) on the guess that only
    capacity-tier data is "compressible": the slow tier never filled (rotation rate 0) and the volume ran out
    of space at 78.6% fast-tier fill (`tests/azure/probe-refs-tiered.ps1`). Tier rotation may need Storage Spaces
    Direct; not tried.
  One other report of the same zeros on Server 2025 (May 2024) had no answer. Left open until a volume with
  compressed data turns up.
- **Phase 5, EFS: done.** `cipher /e` works on ReFS 3.14 (Server 2025), although Microsoft's NTFS/ReFS
  feature table lists EFS as NTFS-only. The key blobs are in an attribute row of type 0x100 named `$EFS` (a
  12-byte header, +0x04 length, +0x08 offset, then the NTFS-style EFS metadata); the ciphertext is the data
  stream, kept to whole 512-byte blocks on export. Both match Windows' raw EFS backup of the same files.
- **Changes only in the log** (found on the Dev Drive): the checkpoint's +0x70 is the log LSN it includes (on
  cleanly detached volumes, the last record's LSN plus one, on 3.4, 3.7 and 3.14); records at or past it are
  not in the browsed tree. `mlog` marks them. Replaying them is not done.
- **Dev Drive**: `Format-Volume -DevDrive` works on Server 2025 inside a VHDX (ReFS 3.14, "a trusted
  developer volume" in the ReFS mount event); the seed keeps it as `devdrive.vhdx`.

## Risks

- The format is undocumented; versions differ, and 3.12+ changed the layout again (refsprogs covers it).
- Copy-on-write history is shallow: Prade et al. recovered about the last 3 versions of an edited file.
- A test VM that mounts a volume upgrades it: fixtures must be made and detached on the matching version.
- Compression and EFS need work outside the reader (codecs, keys).

## Decisions (2026-10-13, by the owner)

1. **Scope**: ReFS 3.4 and later first; **1.x in a later phase** (Phase 6).
2. **forefst**: port a few small algorithms, keeping their GPL-3.0-or-later notices. They live in one clearly
   marked module (`cdexp/refs/forefst_port.py`) with a provenance note per function, so the rest of the reader
   stays our own work. As built, no forefst code was needed and that module was not created: the reader is
   written from forefst's documentation and other sources, and uses no forefst code (`cdexp/refs/minstore.py`).
3. **Test VMs**: approved (Windows Server 2019 and 2025 for a few hours; 2022 exists).
4. **Fox-IT**: possible later. Their CLA (section 4) requires each contribution to be the contributor's
   original creation and (section 8) third-party code to be submitted separately and marked; they also take a
   sublicensable licence (section 2), which cannot be granted for Bonnet's GPL code. Before an offer, the ported
   functions would be rewritten independently or contributed with Bonnet's agreement, and the question of
   AI-assisted code settled with Fox-IT.

Phase 6: **ReFS 1.x** (Server 2012 and 2012 R2), using libfsrefs' format document and refsprogs as references.

## Sources

- Nordvik, Georges, Toolan, Axelsson, "Reverse engineering of ReFS", *Digital Investigation* 30 (2019),
  doi:10.1016/j.diin.2019.07.004.
- Prade, Groß, Dewald, "Forensic Analysis of the Resilient File System (ReFS) Version 3.4", *FSI: Digital
  Investigation* 32 (2020) 300915 (DFRWS EU), doi:10.1016/j.fsidi.2020.300915; and its technical report
  FAU CS-2019-05.
- Lee, Park, Hwang, Lee, Lee, Jeong, "Forensic analysis of ReFS journaling", *FSI: Digital Investigation* 38
  (2021) 301136 (DFRWS APAC), doi:10.1016/j.fsidi.2021.301136.
- forefst by Baptiste Bonnet: <https://github.com/xbqt/forefst>, documentation <https://xbpt.gitlab.io/forefst/>.
- refsprogs by Erik Larsson: <https://github.com/unsound/refsprogs>.
- libfsrefs by Joachim Metz: <https://github.com/libyal/libfsrefs>.
- ReFS 1.x and 2.x prior work, surveyed and checked against our reader in
  [findings/refs-1x-2x-prior-work.md](../findings/refs-1x-2x-prior-work.md): Willi Ballenthin's 2012-2013 notes and
  sample images; Paul K. Green's 2013 Staffordshire report (lost); Henry Georges, *Resilient Filesystem* (MSc
  thesis, NTNU, 2018, hdl:11250/2502565); Nordvik's ReFS images (Mendeley Data, doi:10.17632/938fjzx8rc.1);
  Microsoft's Building Windows 8 post (S. Verma, 2012), SNIA SDC talks (A. Herron 2013, J.R. Tipton 2015) and
  patents US8224780B2, US9575678B2 and US9594798B2; [MS-FSA]/[MS-FSCC] product-behavior notes; the ReFS.bt 010
  Editor template (K. Germanov), pyrefs, FsRover and wxtla; for 2.0, the *Windows ReFS versions* tables
  (0xbadfca11, XenoPanther), D. Van Hoye (2016) and refsprogs commit 3b70199d (E. Larsson, 2025).
- Microsoft: [ReFS overview](https://learn.microsoft.com/windows-server/storage/refs/refs-overview),
  [Resilient File System (ReFS) (Windows 8 cookbook)](https://learn.microsoft.com/en-us/windows/win32/w8cookbook/resilient-file-system--refs-).
- [Wikipedia: ReFS](https://en.wikipedia.org/wiki/ReFS) (version table; partly unverified);
  [ntfs.com ReFS pages](https://www.ntfs.com/refs-basics.htm) (LSoft, a recovery-tool vendor; v1-era,
  partly inconsistent); [resilientfilesystem.co.uk](https://www.resilientfilesystem.co.uk/) (Andrew Head's
  2015 study of ReFS v1).
- Reviewed and not usable (no licence): samridhx0/ReFS-Filesystem-Research, ARIN, sp3p3x/ReFS-Parser.
