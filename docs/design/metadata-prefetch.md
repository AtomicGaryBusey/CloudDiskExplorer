# Design: batched metadata prefetch

## The principle

Reading a filesystem means following pointers: a directory points to entries, entries point to
inodes, and inodes point to blocks. Read over a network one pointer at a time, every pointer
costs a round trip. A Windows system volume has thousands of directories, which is why browsing a
remote disk naively takes minutes ([research log](../research-log.md) §3: 382,550 entries in 423 s).

Cloud Disk Explorer treats each filesystem's metadata as a graph and fetches it **level by level**. Each level is
one parallel batch. The number of round trips becomes the depth of the graph (1 to 4) instead of
the number of directories. When the batches are done, the normal parser (dissect, or our own)
walks the structures entirely from cache.

A planner is only an optimization:

- It fills the cache. It never decides what the filesystem contains.
- If it fails or misses something, the parser still reads what it needs. That costs time, but the
  result is not wrong.
- Planner exceptions are caught and logged, and indexing continues with a plain walk.

Planners need the volume's absolute offset on the disk. Partitions, linear LVM volumes, BitLocker
volumes and LUKS volumes (shifted by the LUKS data offset) have one. Striped or multi-segment LVM
volumes don't, so they get a plain walk.

## NTFS: one batch

The Master File Table is a flat array of 1 KiB records. Every file and directory has a record, and
each record's `$FILE_NAME` attribute names its parent directory.

1. Read the `$MFT`'s own data runs, from record 0.
2. Prefetch all of them in one parallel batch (126 MiB on win2019: 17 s at 7 MiB/s).
3. Parse every record with `mftfast` (0.8 s) and build the full tree in memory from parent
   references.

No directory index (`$I30`) is read at all. Results:

- win2019: 158,074 names indexed in about 20 s cold. Rebuilding from cache takes 1.9 s.
- The index also contains records that are not in use (deleted files) and orphans (entries whose
  parent record was deleted or reused, detected by comparing sequence numbers). Orphans are placed
  under `/$Orphan`.

## ext2/3/4: two batches

Inode tables sit at fixed locations, which the block group descriptors give.

1. **Inode tables.** For each group, prefetch `inodes_per_group - bg_itable_unused` inodes. Groups
   flagged `INODE_UNINIT` are skipped. With `flex_bg` these ranges merge into a few large runs.
2. **Directory blocks.** Parse each used inode from cache. For each directory, prefetch the blocks
   in its extents.

Then the walk runs from cache. On ubuntu2004 (69,221 entries) this took 27 s, against 41 s for a
plain walk with 1 MiB read-ahead. The win is smaller than for NTFS because ext4 already keeps its
metadata close together.

## XFS: level by level through the inode B+trees

XFS allocates inodes dynamically. Each allocation group (AG) has an inode B+tree (the inobt)
whose leaf records locate 64-inode chunks.

1. **AG headers.** Prefetch the first sectors of every AG (superblock, AGF, AGI). Read `agi_root`
   and `agi_level` from each AGI.
2. **inobt levels.** Fetch all AGs' root blocks in one batch, then all their children in the next
   batch, down to the leaves. The planner parses the short-form B+tree blocks itself (`IAB3` for
   v5, `IABT` for v4, big-endian). Leaf records give `startino`, the free mask and, on sparse-inode
   filesystems, the hole mask.
3. **Inode chunks.** For each record with allocated inodes, prefetch the chunk at
   `agbno = startino >> inopblog`.
4. **Extent trees.** A directory in B+tree format (very large, or fragmented) keeps its extent list in
   a B+tree whose root is in the inode. The trees of all such directories are fetched together, one
   level per batch (long-form blocks, `BMA3` for v5, `BMAP` for v4, 64-bit pointers), each block once.
5. **Directory blocks.** For each directory inode in extent or B+tree format, prefetch its extents.
   Short-form directories are stored inside the inode, so they are already cached.

RHEL 9 `/usr` (57,555 entries): 293 s with a plain walk, **17 s** with the planner.

Step 4 was measured on `tests/fixtures/make-xfs-btree-dirs.sh`: a 2 GiB volume with a directory of 3,157
names over 164 extents (one tree level) and one of 27,368 names over 845 extents (two levels), spread over the
volume. With 200 ms per request the planner took 14.1 s with step 4 and 14.9-15.9 s without it (19 tree
blocks in two batches, against about ten sequential reads). The saving is per directory: without step 4 each
B+tree-format directory costs a round trip per tree level and block cluster, with it all of them cost one
batch per level.

## FAT and exFAT

These still use a plain directory walk. The FAT table is small, but directories are cluster
chains scattered in the data area. A planner would batch directory clusters level by level. EFI
partitions are small, so this has a low priority.

## ReFS, ISO 9660, HFS+ and APFS

- **ReFS 3.x** (`index._prefetch_refs`): the object table names the root page of every directory table; all
  are fetched in one parallel batch, then their child pages level by level. ReFS 1.x has no planner yet.
  Measured in the [ReFS plan](refs-plan.md#progress) (phase 3): with 50 ms per request, a 2 GiB test volume
  indexed in 1.6 s instead of 2.5 s, with 11.6 MiB downloaded instead of 35.4 MiB.
- **ISO 9660, Joliet and HFS+** (`cdexp/planners.py`): the path table of each volume descriptor lists every
  directory's first sector (one batch, then a second for directories longer than one sector); the HFS+ volume
  header gives the extents of the catalog, extents overflow and attributes files. UDF images already read in a
  few requests and have no planner. Measured on public images over HTTPS in
  [benchmarks](../benchmarks.md#optical-and-apple-images-over-https-prefetch-planners-2026-10-14).
- **APFS** (`planners.apfs_metadata`): dissect.apfs reads the file system tree a node at a time as it lists each
  directory and looks up each inode. The planner fetches the volume's object map (a physical B-tree) one level per
  batch, then the file system tree one level per batch, mapping its virtual child pointers to blocks through the
  object map (the newest mapping not after the volume's transaction; a sealed volume's physical tree directly). It
  runs when the volume is listed, not when it is opened, and stops at 256 MiB of nodes (whatever the block size)
  and a million object map entries.
  `tests/test_dmg.py` checks that listing a volume afterwards reads no B-tree node the planner did not fetch.
  Measured in [benchmarks](../benchmarks.md#apfs-prefetch-planner-2026-10-18).

## Content prefetch

The same principle applies to file contents:

- `files.stream()` prefetches each file's extents in 64 MiB windows before it reads them.
- `files.prefetch_entries()` prefetches many files in batches of 256 MiB before a multi-file
  export. On win2016, 112 small files took 14 s instead of 80 s.

## Adding a planner

A planner is a function `(volume, disk, fs, log)` that calls `disk.prefetch_ranges([(offset,
length), ...])` one level at a time, then lets the normal builder walk. Rules:

- Use absolute disk offsets: `volume.offset` plus the filesystem-relative offset.
- Never trust on-disk values without bounds checks. Catch exceptions and fall back to a plain walk.
- Validate the planner by comparing its index with a plain walk's index (same entry count and
  paths), and measure both from a cold cache.
