# TODO

The project backlog: work considered and not done yet. Each item says where it came from. Filing anything upstream needs the
maintainer's (the project owner's) decision first.

## Upstream reports to consider

| Project | What | Evidence | Status |
|---|---|---|---|
| [ntfstool](https://github.com/thewhiteninja/ntfstool) | `usn.analyze` rules match file names case-sensitively (`RE2::FullMatch` on the UTF-8 name), but NTFS names are case-insensitive. Its own default rule `mimikatz\.exe(-([A-F0-9]{8}).pf)?` cannot match the Prefetch file Windows writes, `MIMIKATZ.EXE-1A2B3C4D.pf` (upper-case name, upper-case hash) | `Sources/Utils/usn_rules.cpp`, `USNRule::match`; `Rules/default.json`. `journal --rules` matches ignoring case (`tests/test_journal.py::test_default_rules_load`) | Kept to consider; not filed |
| [dissect.cstruct](https://github.com/fox-it/dissect.cstruct) | `Wchar._read_array` and `_read_0` decode UTF-16 strictly, so an NTFS `$FILE_NAME` holding a lone surrogate (which NTFS allows) raises `UnicodeDecodeError`, and the whole MFT record, the file's data included, cannot be read through dissect.ntfs. `surrogatepass` (or a configurable error handler) would keep such names | `tests/fixtures/make-emoji.sh` builds one; workaround `cdexp/names.py::patch_wchar` | Kept to consider; not filed |
| [dissect.fat](https://github.com/fox-it/dissect.fat) | `iterdir()` of the root yields the volume label entry; callers must check `is_volume_id()` | `tests/test_emoji.py` (`EMOJIFAT` was listed as a file) | Possibly by design; not filed |
| [dissect.ntfs](https://github.com/fox-it/dissect.ntfs), [dissect.volume](https://github.com/fox-it/dissect.volume), [dissect.xfs](https://github.com/fox-it/dissect.xfs), [dissect.util](https://github.com/fox-it/dissect.util) | Pull requests for the issues already filed (#60, #67, #55, #144; evidence on dissect.ntfs#59) | Our workarounds in `cdexp/*fix.py` | Issues filed; pull requests need Fox-IT's CLA |

## Feature candidates

From the [coverage reviews](docs/forensics/coverage-reviews.md):

| Candidate | Source |
|---|---|
| A `$LogFile` listing with operation names, per MFT record | Thakur Ashutosh's NTFS guide; ntfstool `logfile.dump` |
| `$bitlocker$` hashes of password and recovery-password protectors, for authorized offline recovery | ntfstool `bitlocker.info` |
| EFS decryption from the volume's own key material, given the user's password (DPAPI master keys, private keys) | ntfstool `efs.*` |

| ReFS support: phases 0-5 done (2026-10-13) except LZ4/ZSTD compression, which waits for a real volume with compressed data (no Windows Server 2025 setup tried would compress anything; see the plan). Phase 6 (ReFS 1.2 browsing) done 2026-10-14; node slack, `--old-pages`, the journal and `check-volume` followed; still open on 1.x: the metadata log (undocumented 1.x format), integrity-stream data checksums, ReFS 1.1 (no 2012 image to make one). Also: replaying changes that are only in the metadata log (`mlog` lists them) | [docs/design/refs-plan.md](docs/design/refs-plan.md) |

## AWS support

Done on 2026-10-12 (see [docs/design/aws.md](docs/design/aws.md)). Still open:

- Several regions and AWS Organizations accounts in one listing.
- Snapshots shared from another account (KMS key sharing).
- **Reminder, 2026-10-19:** ask the owner whether to keep the AWS test snapshot `cdexp-multifs` (1 GiB, us-east-2, made by `tests/aws/make-snapshot.py`) or delete it.

## Google Cloud support

Done on 2026-10-12 through a reader VM ([docs/design/gcp.md](docs/design/gcp.md)). Still open:

- Measure IAP's own ceiling from a faster link (from home both IAP and a direct connection ran at the
  home link's 6-7 MiB/s, so no direct mode is planned).
- Reuse the local cache when the same snapshot is opened again (the cache is keyed by the reader VM today).
- Export to Cloud Storage (`--via export`) for a stable copy.
- Test resources in the owner's test project: disk `cdexp-test-multifs` and snapshot
  `cdexp-test-multifs-snap` (1 GiB, the multi-filesystem fixture).

## Optical disc images and Apple disk images

Wanted by the owner (2026-10-13): ISO, MDF/MDS, CDI and other optical images, and DMGs, read from blob
storage like VHDs. The transport already works; the formats need parsers. Researched and prototyped over
range reads ([docs/design/optical-and-apple-images.md](docs/design/optical-and-apple-images.md)): pycdlib
(ISO 9660/Joliet/Rock Ridge/UDF), libmodi (UDIF DMG), dissect.apfs and libfsapfs (APFS), libfshfs (HFS+)
all read test images, emoji names included; a 201 MiB DMG gave up one small file for 4.1 MiB downloaded.
Plan: ISO/UDF first, then BIN/CUE and MDF/MDS (own parsers), DMG (own UDIF reader or libmodi), then NRG,
CCD, CDI.
Step 1 done (2026-10-13): ISO 9660/Joliet/Rock Ridge and UDF. Still open there: sparable partitions,
UDF named streams, a VAT image with files (burned by Windows), Rock Ridge relocated deep directories,
and real UDF 2.50 metadata-partition media (Blu-ray).
Step 2 done (2026-10-13): BIN/CUE and MDF/MDS. Still open there: real Alcohol-written MDS files,
multi-FILE cue sheets from real rips, CD-Extra (second-session data).
Step 3 done (2026-10-13): DMG with HFS+ and APFS. Still open there: encrypted DMGs and APFS volumes, sparse
images and bundles, multi-segment DMGs, resource forks/xattrs, real Mac system disks.
Step 4: NRG and CCD done (2026-10-13), and later-session data tracks (CD-Extra) for MDS and CCD. Still to
do: multi-session NRG and CUE. CDI: the owner decided (2026-10-13) to wait for a real sample (a file made
with DiscJuggler, or a freely licensed homebrew disc) and build it then, tested against real output; the
format is only partly reverse-engineered (libmirage's notes), so it is not built from those alone.

## Requested 2026-10-13: floppy images, archives over range reads, VHDX

Each row says what is done; the rest was not researched or tested yet.

| Item | To explore |
|---|---|
| **Floppy disk images** | Raw sector dumps of FAT12 floppies work (2026-10-13: 1.44 MB and 720 KB images made by macOS open as a whole-disk FAT volume, long names included; `tests/test_floppy.py`). Not tried yet: DOS 1.x floppies with no BIOS parameter block, 2.88 MB and DMF (1.68 MB) geometries, and a real dump from old media. Then the container formats: ImageDisk (`.imd`), Teledisk (`.td0`, sometimes compressed), DMF; and non-PC formats if wanted (Amiga `.adf`, Atari `.st`, Commodore `.d64`). Flux-level captures (KryoFlux, SuperCard Pro `.scp`, HxC `.hfe`) need decoding to sectors first: probably out of scope |
| **Inside archives without downloading them** (zip, rar, cab, 7z; tar and tar.gz added by the owner) | **Done 2026-10-14** ([design/archives.md](docs/design/archives.md)): zip/Zip64, tar (plain, gzip, bzip2, xz), single .gz/.bz2/.xz files, 7z, cab (MSZIP, LZX), RAR 4/5 (stored members here; compressed through bsdtar or 7-Zip), and `inner:SOURCE#[VOLUME:]PATH` for a disk image inside an archive or an archive inside a file system. Then (2026-10-14): `check-archive` (every member against its CRC-32 or checksums, zip local headers), Zstandard (`.tar.zst`, `.zst`, zip and 7z members), self-extracting 7z and RAR. Then: split sets (`.001`, split zip, RAR volumes; found from the first part or given as `parts:`) and passwords (zip ZipCrypto and WinZip AES, 7z AES with encrypted file lists) through `cdexp unlock`. Then: cabinet sets, RAR decryption (RAR 3/4 and 5, headers too; compressed members through a decrypted copy for bsdtar), LZX checked on Microsoft's 643 MB wsusscn2.cab (two decoder faults fixed). Still open: RAR 4 solid archives past their first member (bsdtar 3.7.7 cannot; a RAR-capable 7-Zip or newer libarchive could), encrypted members of RAR volume sets, PKWARE strong encryption, Quantum cabinets, zips over 4 GiB from real tools, persisting zlib states so a tar.gz reopened is not decompressed again |
| **VHDX** (in Azure or AWS blobs, and local files) | **Done 2026-10-13** (our own reader from [MS-VHDX], not dissect.hypervisor): fixed, dynamic and differencing VHDX with 512-byte and 4 KiB sectors, dynamic and differencing VHD, parents found beside the child or given as `chain:`, log replay in memory. Still open: ReFS Dev Drives in VHDX not tried on a real Dev Drive; `.avhdx` checkpoints from a real Hyper-V host; parent locators that only give `volume_path`/`absolute_win32_path` (a mapping option to a local folder) |

## Batched prefetch planners for optical and Apple file systems

Requested by the owner (2026-10-13). NTFS, ext and XFS fetch their core metadata in a few large parallel
batches before indexing ([design/metadata-prefetch.md](docs/design/metadata-prefetch.md)); the file systems
added on 2026-10-13 are walked directory by directory through the 1 MiB read-ahead cache. Planners would
mostly help large remote images (DVD and Blu-ray ISOs, DMGs of full Mac disks). Not measured yet: first
measure how many requests an index of a large remote image takes, then plan.

| File system | What a planner could batch |
|---|---|
| ISO 9660 / Joliet / Rock Ridge | The path table lists every directory's extent: fetch all directory extents in one batch before pycdlib parses them (pycdlib reads them one by one at open) |
| UDF | Directory file entries level by level (as the XFS planner does), then their directory data; on UDF 2.50+ the metadata file's extents in one batch |
| HFS+ | The catalog file's extents (from the volume header) in one batch before the walk; libfshfs then reads them from the cache |
| APFS | The object map and file-system tree nodes level by level; the B-tree node addresses are known only level by level, so batches per level |
| DMG (container) | Map each planned range to the compressed chunks behind it in one batch (UdifDisk.prefetch_ranges already does this; the planners above would feed it) |
| Raw CD (container) | Same: planned ranges map to raw sectors (CookedDisk.prefetch_ranges already maps them) |

## Research

| Question | What it would take | Source |
|---|---|---|
| Does the Azure host really use the "VhdePref" boot prefetch list that marketplace images carry? | Time first boots of VMs created from the same image with the list intact and with it zeroed (a modified copy of the 127 GiB image uploaded as a managed disk), several runs each; or ask Microsoft | [Azure's undocumented disk structures](docs/findings/azure-undocumented-disk-structures.md) |
| What reads the 16-byte identifier at 64 KiB (one constant per OS family)? | Compare with more images and publishers (other Linux distributions, older Windows images, custom images captured from a VM); look for it in Hyper-V and Azure host documentation; ask Microsoft | Same |
