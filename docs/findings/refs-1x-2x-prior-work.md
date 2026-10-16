# Finding: prior work on ReFS 1.x and 2.x, checked against our reader

Our ReFS 1.x reader (`cdexp/refs/v1.py`) was written from Joachim Metz's libfsrefs format document and checked
against a Windows Server 2012 R2 volume, with Erik Larsson's refsprogs as a reference. Earlier, the published work
we read was mostly about ReFS 3.x. On 2026-10-14 we surveyed what is published on ReFS 1.x and 2.x:

- 130 candidate sources were found by searching papers, theses, blogs and talks, code, patents and Microsoft's
  specifications. 29 were read in full or in the relevant parts.
- Each of our twelve 1.x statements was compared with each source.
- A second reader checked every match and every contradiction in the source itself, and for contradictions also
  on our test volume.

ReFS 1.x was not new ground. Several of our statements had been published years earlier, and two were wrong or too
broad. Both are now corrected in the code. This page records what was published before us, what we corrected, and
what appears to be our own.

## What was published before

- **Willi Ballenthin** (2012-2013): the first public 1.x analysis, made on the Windows 8 / Server 2012 beta. It
  covers:
  - 16 KiB metadata blocks that carry their own number;
  - file data in 64 KiB clusters;
  - the upcase table at blocks 0x64-0x6B;
  - the driver's index structures, with the flag for a deleted row.

  He also published a set of sample images (see below). The notes are kept in the
  [author's site repository](https://github.com/williballenthin/williballenthin.com).
- **Paul K. Green**, *Resilient File System (ReFS): Analysis of the File System found on Windows Server 2012*
  (Staffordshire University technical report, 2013). It is now unavailable. libfsrefs and Prade et al. cite it,
  and it named the superblock and checkpoint signatures.
- **Joachim Metz**, [libfsrefs](https://github.com/libyal/libfsrefs) and its format document (2013 onwards).
- **Henry Georges**, *Resilient Filesystem* (MSc thesis, NTNU, 2018,
  [hdl:11250/2502565](https://hdl.handle.net/11250/2502565)), with a Python tool for ReFS 1.2.
- **Rune Nordvik, Henry Georges, Fergus Toolan and Stefan Axelsson**,
  [Reverse engineering of ReFS](https://doi.org/10.1016/j.diin.2019.07.004) (Digital Investigation 30, 2019).
  - It covers ReFS 1.2 and 3.2: the superblock, checkpoint, object tree, directories, attributes, allocators,
    deleted files and metadata carving.
  - Its 1.2 and 3.2 images are on Mendeley Data ([doi:10.17632/938fjzx8rc.1](https://doi.org/10.17632/938fjzx8rc.1)).
- **Paul Prade, Tobias Groß and Andreas Dewald**, FAU technical report CS-2019-05 and
  [DFRWS EU 2020](https://doi.org/10.1016/j.fsidi.2020.300915). The work is about 3.4, but it compares it with
  1.2 throughout.
- **Microsoft**:
  - Surendra Verma, *Building the next generation file system for Windows: ReFS* (Building Windows 8 blog, 2012).
  - Andy Herron, SNIA SDC 2013 (the changes in 1.2).
  - J.R. Tipton, *ReFS v2* (SNIA SDC 2015).
  - Patents US8224780B2 (checkpoints), US9575678B2 (hierarchical allocation) and US9594798B2 (per-file integrity).
  - [MS-FSA] and [MS-FSCC] product-behavior notes.
- **Code and templates that read 1.x**:
  - pyrefs (2018, MIT);
  - Konstantin Germanov's ReFS.bt 010 Editor template (2023-2025);
  - refsprogs (GPL-2.0-or-later);
  - FsRover's GRUB module (GPL-3.0-or-later);
  - wxtla (Apache-2.0).

## Our statements, one by one

"Published" here means that a second reader found the passage in the source.

| # | Our statement (ReFS 1.2) | Verdict | Earlier source |
|---|---|---|---|
| C1 | Metadata blocks are checked with CRC-64/NVME over the whole 16 KiB block; the superblock and checkpoints check themselves with their 24-byte self reference zeroed | **Partly published.** The 64-bit checksum per page and the 24-byte reference with its checksum type were published. The algorithm is new: libfsrefs and Prade et al. call it CRC-64 ECMA-182 | Verma 2012; libfsrefs; refsprogs; ReFS.bt; for 3.x, Nordvik 2019 (whole block) and Prade 2019 (zeroed self reference) |
| C2 | A node header's key-index end is at +0x18 | **Published** | Nordvik 2019, Table 6; also Georges 2018, pyrefs, ReFS.bt, refsprogs, FsRover, wxtla. Ballenthin named the field, at an offset 4 bytes short |
| C3 | Data runs are counted in 16 KiB units | **Published** | Nordvik 2019, Tables 16-17 ("entry blocks"); Georges 2018 |
| C4 | Deleted entries survive in node slack and in old copy-on-write copies of directory pages, and the deleted files can be recovered from them | **Partly published.** Nordvik 2019 recovered a deleted file from a leftover record, and found earlier versions in old blocks. Georges 2018 saw old copies of a node. Our addition: a scan of every old page, and every deleted file of a recorded test history recovered byte for byte | Nordvik 2019, pp. 139-146; Georges 2018; Ballenthin (the deleted-row flag) |
| C5 | A USN change journal with USN_RECORD_V3 records, whose 128-bit IDs have the directory in the low 64 bits (the reverse of 3.x) | **Partly published.** [MS-FSA] and [MS-FSCC] state, with no version, that ReFS uses V3 records with the parent directory in the low 64 bits. That matches 1.2. On our 3.x volumes it is the high 64 bits. Our addition: where the 1.2 journal lives and how it is laid out | Microsoft [MS-FSA] notes 9, 41 and 48; [MS-FSCC] note 11 |
| C6 | Integrity streams: after each run, a descriptor and one CRC-64/NVME per 16 KiB | **Partly published.** The idea (checksums kept with the extents) and, for 3.4, the layout with one CRC-64 per 16 KiB at 64 KiB clusters were published. Our addition: the 1.2 layout and the algorithm | Verma 2012; US9594798B2; Prade 2019, Table 4.38 (3.4) |
| C7 | 1.2 has no metadata (redo) log | **Implied before, shown here.** Microsoft presents the redo log as a "ReFS v2" (3.x) feature. Our addition: the on-disk confirmation, every block of a 2012 R2 volume accounted for | Tipton, SDC 2015; Das, SDC 2017; Prade 2019 |
| C8 | Checkpoint tree 2 allocates 64 KiB clusters (rows of 4,096 blocks with a 1,024-bit map); tree 3 allocates 16 KiB blocks | **Published.** These are the medium and small allocators | Nordvik 2019, p. 133 and Table 18; Georges 2018, Listings A.7 and A.13 |
| C9 | The volume information holds two versions and two times that bracket the format; on 1.2 it is row 0x540's data | **Ours was wrong.** Corrected from the sources, then confirmed on a volume we remounted and upgraded. See below | Nordvik 2019, Table 9; Prade 2019, Tables 4.21-4.22; ReFS.bt; Georges 2018 |
| C10 | A backup boot record in the last sector, three superblocks, two checkpoints, six tree roots | **Partly published** | Prade 2019; Nordvik 2019; ReFS.bt; Ballenthin; Green 2013 (second-hand) |
| C11 | 64 KiB clusters, 16 KiB metadata blocks, an upcase table of 8 blocks | **Published** | Ballenthin 2012; [MS-FSCC]; Nordvik 2019 |
| C12 | Windows upgrades the boot record's version whenever it mounts a volume | **Ours was too broad.** An upgrade happens when a newer Windows mounts the volume, and it leaves traces. See below | 0xbadfca11 and XenoPanther, *Windows ReFS versions*; Georges 2018; Nordvik 2019 |

### C9 corrected: creation and last mount

The record in row 0x520 of object 0x500 (copy in 0x501 on 3.x) holds the following:

| Offset | Field |
|---|---|
| +0x80 | Two ReFS versions (major, minor, major, minor) |
| +0x84 | Flags |
| +0x90 | The creation time |
| +0xA0 | The time of the last mount |

Sources:
- Nordvik et al. (2019) give the two times this way round. Their example volume was last mounted 86 minutes
  after it was created.
- Prade et al. (2019) call the two versions the version at creation and the version at the last mount. Their
  labels for the two times are the other way round.
- Row 0x540 names a backup of the record (Prade et al.): cluster 35 on 3.x, a data run to a block on 1.x.
- The SweetScape template and Georges' tool read 1.x row 0x520 directly.

What we had wrong:
- We read row 0x540's block on 1.2. That is the backup, not the live record.
- We took the two times as a bracket around the format. Our test volumes had never been mounted again after
  formatting, so their last-mount time falls within a second of the creation time. That made the bracket reading
  look right.

#### Confirmed on a volume we remounted and upgraded (2026-10-16)

The experiment, run with `tests/azure/seed-refs-upgrade.ps1`:
1. Windows Server 2019 formatted a ReFS 3.4 volume in a VHD.
2. It detached the volume, then attached it again 2.5 minutes later.
3. The disk was then moved to Windows Server 2025, which attached the volume once.

A copy of the VHD was kept after each step (`tests/fixtures/refs-upgrade/`, with Windows' log of every step;
`tests/test_refs_upgrade.py`). The copies show:

| | After formatting | After the remount on 2019 | After the mount on 2025 |
|---|---|---|---|
| Creation time (+0x90) | 00:05:37.42 | 00:05:37.42 | 00:05:37.42 |
| Last mount (+0xA0) | 00:05:37.93 | 00:08:10.77 | 00:11:35.52 |
| Versions in row 0x520 | 3.4, 3.4 | 3.4, 3.4 | **3.14, 3.14** |
| Versions in the backup (cluster 35) | 3.4, 0.0 | 3.4, 3.4 | **3.14, 3.4** |
| Boot record, its backup | 3.4, 3.4 | 3.4, 3.4 | **3.14, 3.4** |

- **The creation time never changes.** It falls between the start and end of `Format-Volume`.
- **The last-mount time is each mount's.** On 2019 it came 0.3 s after the script attached the volume. On 2025
  it matched Windows' event of that mount to within 0.05 s (event 138: the 2025 driver could not apply the 3.4
  volume's redo log and mounted the volume without it).
- **The backup of the record is rewritten on each mount.** Only until the first remount is it as formatting
  left it: flags 0x184, second version 0.0.
- **Prade et al.'s "version at creation" is not that.** The upgrade rewrote both versions in the table to 3.14.
- **The upgrade left two traces.** The backup boot record (last sector) and the second version in the backup of
  the record still say 3.4.

`check-volume` now reports:
- the creation time, the time of the last mount and both version pairs;
- the backup's versions and last mount, and whether its creation time agrees;
- an upgrade, when any of those traces names an earlier version, as one note: "upgraded in place to ReFS 3.14
  from 3.4". Before this change, the changed backup boot record was reported as damage.

**Checked against Nordvik et al.'s own image** (`refs-v1_2.E01`, Mendeley Data):
- Our reading gives the last mount as 10:55:47.89 UTC, which the paper gives as 10:55:48.
- We read the creation time as 09:29:50.92. The paper's text says 09:29:39, but the bytes at +0x90 say 09:29:50.92,
  and the paper itself gives the root directory's creation as 09:29:51. We take 09:29:39 to be a slip in the
  paper.

Willi Ballenthin's five 2012 snapshots of one 1.1 volume keep the same two times. They were imaged in one session,
probably without a remount.

### C12 corrected: version upgrades

The *Windows ReFS versions* tables (0xbadfca11, continued by XenoPanther) say a newer Windows upgrades a 3.x
volume when it mounts it writable. They list no automatic upgrade for 1.x. Georges (2018) and Nordvik et al.
(2019) saw a 1.2 volume become 3.2 after a Windows update.

We saw a 3.4 volume become 3.14 on its first mount by Windows Server 2025. Windows rewrote the boot record's version
and the volume information's versions. It did not rewrite the backup boot record or the second version in the
backup of the volume information, so the upgrade can be detected afterwards.

## ReFS 1.1, checked on Willi Ballenthin's images

Ballenthin's 2012 sample images are nine raw images of a VirtualBox disk with a 512 MiB ReFS volume, made on the
Windows 8 / Server 2012 beta (build 8250). Five of the nine are 1 GiB disk images, and we checked those. Our reader
reads them as ReFS 1.1 without changes:
- `check-volume` finds every metadata block's CRC-64/NVME correct and the allocation clean;
- the files list;
- `linux-3.2.9.tar.bz2` (74.5 MB) reads back with the SHA-256
  [kernel.org publishes](https://cdn.kernel.org/pub/linux/kernel/v3.x/sha256sums.asc) for it.

The images have no backup boot record in the volume's last sector, which `check-volume` reports as a note. They
carry no licence, so they are not in the repository.

## Nordvik et al.'s images (Mendeley Data, CC BY 4.0)

We downloaded the four images and checked each against the SHA-256 Mendeley publishes and the MD5 recorded inside
the E01. We converted them to raw with libewf's `ewfexport`; Cloud Disk Explorer did not read E01 itself then. It does now, and reads all four directly, their MD5 and SHA-1 matching the stored ones ([research log §26](../research-log.md#26-encase-images-checked-against-images-made-elsewhere)). They are
not in the repository: the largest is 480 MB.

**`refs-v1_2.E01` and `refs-v1_2-3.E01` (ReFS 1.2, 8 GiB and 4 GiB volumes).**
- Every metadata checksum holds, and the allocation check is clean.
- `--old-pages` lists a deleted and a renamed file on each.
- The deleted file on each is `DeletedFile.txt`. Both now read back whole (2026-10-16, below).

**`DeletedFile.txt`: rebuilt from the slack of its data attribute (2026-10-16).** The paper recovered this file
by hand from `refs-v1_2.E01` and reports for `refs-v1_2-3.E01` (Fig. 20) a complete record whose data run had
been zeroed. Our first look (2026-10-16, earlier the same day) said the record's own row header on
`refs-v1_2.E01` had been overwritten. That was wrong for the copies our reader sees: two old copies of the root
directory block (blocks 0xA8C and 0xA8D, sequences 0x1C and 0x22) hold the whole row, starting exactly at the
node's data-area end. We did not look again at the spot the paper describes. What the rows show:
- The directory entry keeps the size: 45 bytes on `refs-v1_2.E01`, 26 on `refs-v1_2-3.E01`.
- The record's data attribute was truncated: its allocated size, size and valid length are 0 and its key index
  is empty. That is the "zeroed" run, and why the copy we read earlier showed 0 bytes.
- The run row is still in the attribute's slack (flag 0x4): file block 0, 4 blocks (one 64 KiB cluster), at
  volume block 0x7E040 on `refs-v1_2.E01` and 0x17C on `refs-v1_2-3.E01`.
- The data there is the file's text: "This file should be delted, also a small file" (45 bytes; the typo is in
  the image) and "This file has been deleted" (26 bytes). SHA-256 `eafadfa8…e5f787` and `31fc25c9…088b33`.

Our own Server 2012 R2 volume shows the same truncation for both deleted files: their node-slack copies have the
runs in the attribute's slack, and the bytes rebuilt from them match the SHA-256 Windows recorded before the
delete (`deleted-100k.bin` has two runs). So the reader now rebuilds such a file: runs from the attribute's
slack, size from the entry, only when the runs start at block 0, follow one another without a gap, all point
somewhere, and cover the size with no run to spare (`cdexp/refs/v1.py`, `_rebuilt_runs1`). `index-slack` marks
it `rebuilt from slack` in `data_runs`, and `stat` and the GUI say so. On `refs-v1_2-3.E01` and our volume, node
slack alone is enough; on `refs-v1_2.E01` the row is only in old pages (`--old-pages`). The runs come from
slack, which no checksum covers, and the clusters may have been reused since the delete.

Looking for this file also showed that deleting a node's last rows moves the node's data-area end back over them.
The slack walk now goes on past that end, up to the key index. That finds `MSIc9515.tmp` on `refs-v1_2.E01` and
`/gone/deleted-dir` on our own 1.2 volume in plain node slack, where before they needed a full `--old-pages`
read. Every new entry on our volume matches Windows' recorded history.

The two deleted `Pictures/Ferrari.jpg` and `Pictures/SnakeAttack.jpg` on `refs-v1_2.E01` are separate 0-byte
files (IDs 0x704:0x3 and 0x704:0x1) with the same names as the live ones (0x704:0x4 and 0x704:0x2), not
earlier copies of them: they read back empty, as recorded.

**`refs-v3_2.E01` (ReFS 3.2).** Our 3.x reader was written for 3.4 to 3.14, but it reads this volume:
- every checksum holds;
- `check-volume` reports six earlier copies of metadata pages, as notes;
- `VeraCrypt Setup 1.23.exe` (34.2 MB) reads back with the SHA-256 VeraCrypt published for that release.

**`refs-v3_2-3-fat32.E01`.** The volume was reformatted as FAT32, which is what this image records. It reads as
FAT.

## ReFS 2.x

**Which builds wrote it.** On-disk version 2.0 was a preview format:
- Windows Server 2016 Technical Preview 2 (build 10074, May 2015) and Technical Preview 3 (build 10514, August
  2015) wrote it by default.
- Windows 10 preview builds from 10061, up to but not including 10130, could write it.
- Earlier previews wrote other short-lived versions: 7.2, 9.2, 11.2, 12.2 and 22.2.
- Technical Preview 4 (build 10586, November 2015) moved to 3.0. Server 2016 itself formats 3.1.
- Sources: the two *Windows ReFS versions* tables, and Didier Van Hoye,
  [*Between Windows Server 2016 TPv3 and TPv4 we moved from ReFS version 2.0 to 3.0*](https://blog.workinghardinit.work/2016/01/13/windows-server-2016-tpv3-tpv4-moved-refs-version-2-0-3-0/)
  (2016).

**Mounting.** Van Hoye's TP3 volumes reported version 2.0 with 64 KiB clusters, and they showed as RAW on TP4. A
2015 German blog post (Icewolf) shows `fsutil` reporting 2.0 with CRC32 checksums. Released Windows does not mount
these versions.

**Not the same as "ReFS v2".** Microsoft's "ReFS v2" (Tipton, SDC 2015) is the design that ships on disk as 3.x.
Vendors' "ReFS 2.x" usually means Server 2016 volumes, which are 3.x too.

**What is known of the format.** No paper, thesis or Microsoft document describes it.
- The only technical description is Erik Larsson's refsprogs commit 3b70199d, "Add experimental support for the
  version 2.0 ReFS format" (2025). It describes 2.0 as mostly like 3.0, with v1-style allocation entries and
  extents and a different virtual-to-physical mapping row.
- No test volume is named for that support.
- Every other open reader refuses 2.0: libfsrefs, FsRover, wxtla, Prade's Sleuth Kit fork and refs-forensic.
- The 010 Editor template parses it as 3.x.

**What Cloud Disk Explorer does.** It recognizes the volume and refuses it, saying it is a 2014-2015 Windows
preview format. The same applies to the other preview versions.

**Making a sample.** Only a preview build can make one. Microsoft no longer offers these builds, and the copies on
the Internet Archive are unofficial uploads. We did not download or run any of them.

## Not reached

- Green's 2013 report is lost: its link is dead and has no archived copy.
- Paywalled or blocked:
  - Horálek et al. 2015 (IEEE);
  - Gudadhe et al. 2015;
  - the full text of Lee et al. 2021;
  - *Windows Internals*, 7th edition, part 2;
  - several blog posts.
- Read only in part:
  - the Georges thesis and Nordvik 2019: their structure and recovery sections were read, not every chapter;
  - refsprogs' 393 KB `node.c`: searched, not read through.
