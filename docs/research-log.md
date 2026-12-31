# Research log

This log records what we tried, what we measured, and what we learned while building Cloud Disk Explorer. It
keeps the dead ends and the mistakes, because they explain why the design looks the way it does.
All numbers are real measurements against real Azure disks, unless a line says otherwise.

**Test setup**

- Client: a MacBook on a home internet connection, in the US Pacific time zone. Its throughput
  varied during the work between about 0.7 MB/s and 7 MB/s, as noted below.
- Disks: managed-disk snapshots, read through read-only SAS URLs.

| Name | OS | Size | Layout | Region |
|---|---|---|---|---|
| `win2016` | Windows Server 2016 | 127 GiB | MBR (Gen1), NTFS | North Europe |
| `win2019` | Windows Server 2019 | 127 GiB | GPT (Gen2), NTFS + EFI FAT | Central US |
| `ubuntu2004` | Ubuntu 20.04 | 30 GiB | GPT, ext4 | Central US |
| `rhel9` | RHEL 9 (LVM image) | 64 GiB | GPT, LVM2 `rootvg` with five XFS LVs | Central US |
| `winade` | Windows Server 2022, Azure Disk Encryption | 127 GiB | GPT, BitLocker (Encrypt-On-Write) | Central US |
| `ubuntuade` | Ubuntu 22.04, Azure Disk Encryption | 30 GiB + 4 GiB data | LUKS2, detached header for the OS volume | Central US |

---

## 1. The premise

The goal: browse the files inside an Azure VHD from a SAS URL, without downloading the disk. The
premise for Cloud Disk Explorer:

- An Azure disk is a **fixed VHD**: a raw disk image followed by a 512-byte footer.
- A SAS URL on a page blob or a managed-disk export accepts **HTTP `Range` requests**.

So any byte of the disk can be read on demand. Everything else (partition tables, filesystems)
is a parsing problem over an abstract `read(offset, length)`.

Prior art we found: [paulmey/inspect-azure-vhd](https://github.com/paulmey/inspect-azure-vhd)
(ext2/3/4 only, archived in 2021). libguestfs with nbdkit works on Linux, but it starts a VM
appliance, and opening a SAS URL directly fails because the query string gets percent-encoded. We
found nothing for NTFS.

## 2. Spike: does it work at all?

`spike/vhdspike.py` used an HTTP range reader with a 1 MiB chunk cache, plus Fox-IT's dissect
parsers.

| Disk | `info` (footer, partitions, filesystem detection) |
|---|---|
| win2019 | 1.8 s, 11 requests |
| ubuntu2004 | 0.9 s, 5 requests |
| win2016 (another continent) | 6.6 s, 9 requests |

All partition tables (MBR and GPT) and filesystems (NTFS, FAT, ext4) were detected correctly. File
reads were correct: the SYSTEM registry hive started with `regf`, and `Security.evtx` with
`ElfFile`.

**Get Page Ranges** works on managed-disk snapshot SAS URLs. Only **7 to 8.5% of each disk had
ever been written** (for example, 9.28 GiB of 127 GiB on win2019). Unwritten pages read as zeros,
so they never need to be downloaded.

## 3. The 7-minute directory listing

A recursive walk of `/Windows` (depth 3) on win2019:

- **382,550 entries in 423 s**, 2,244 sequential requests, 2.2 GiB downloaded.
- Almost all of the time was network round trips, one dependent read after another.

The problem is latency, not bandwidth. Each directory index block can be found only after its
parent has been read.

## 4. A detour: "parallelism makes it worse" (it didn't)

We tried to prefetch the 126 MiB `$MFT` with 32 parallel requests. It looked catastrophic: about
2 MiB/s, and individual requests took 14 s or more. Concurrency sweeps showed even single streams
at 0.7 MiB/s.

Generic downloads from unrelated servers (OVH, Hetzner) were also at 0.7 to 1.2 MB/s, so the
**client's internet connection had degraded**. The laptop had slept and woken up. On a different
network:

| Concurrency | Throughput (win2019, Central US) |
|---|---|
| 1 stream, 4 MiB requests | 3.0 MiB/s |
| 8 streams, 4 MiB requests | 5.7 MiB/s |
| 16 streams, 1 MiB requests | 6.0 MiB/s (close to the ~7 MB/s line rate) |

Single 64 MiB reads reached 1.7 MB/s from North Europe (time to first byte 1.29 s) and 4.9 MB/s
from Central US (0.37 s).

Lessons:

- Always measure a baseline against unrelated hosts before you draw conclusions about Azure.
- Parallel requests fill the client's link. The published per-page-blob targets (up to 500
  requests/s and 60 MiB/s) are well above what a home connection can use.

A second mistake from the same evening: we thought a run had "hung" because it showed no output and
few connections. In fact the `$MFT` prefetch had finished in **17.3 s at 7 MiB/s**. The slow part
was the directory walk that came after it. The output was buffered through a pipe. Make progress
output unbuffered.

## 5. The breakthrough: don't walk directories, read the metadata table

Every NTFS MFT record holds its own `$FILE_NAME` attributes, and each one includes the parent
directory's reference. So the whole tree can be built from the `$MFT` alone, with no directory
traversal:

| Approach (win2019) | Coverage | Time | Requests |
|---|---|---|---|
| Directory walk | `/Windows`, 3 levels | 423 s | 2,244 sequential |
| Prefetch `$MFT`, build tree in memory | Whole volume, all depths (128,943 records, 163,568 names) | 16.5 s download + 50 s parse | 132 parallel, then **zero** |

This also exposes forensic data that a directory walk never shows: MFT records that are not in use
(deleted files) and orphans whose parent directory is gone.

**The general principle** (the user stated it first): pull each filesystem's core metadata first,
in large parallel batches, then send later reads straight to their offsets in the blob. A
filesystem's metadata is a graph. If you fetch it **one level at a time, each level as a single
parallel batch**, the number of round trips equals the depth of the graph (1 to 4) instead of the
number of directories (thousands). See [design/metadata-prefetch.md](design/metadata-prefetch.md).

## 6. ext4: same principle, smaller win

ubuntu2004 (ext4, 240 block groups):

- Batch 1: the used part of each inode table (7 ranges, 75,745 inode slots), 5.8 s.
- Batch 2: blocks of all 9,825 directories, 7.9 s.
- Walk: 69,221 entries in 11.2 s with **zero** requests. 27 s in total.
- Plain walk with 1 MiB read-ahead chunks: 41 s.

The gain is only about 1.5×, because ext4's `flex_bg` places metadata close together, so large
read-ahead chunks already capture much of it. NTFS is where the large difference is.

## 7. v0.1, and the parse becomes the bottleneck

With the prefetch, a cold NTFS index was 75 s, but only about 17 s of that was network. Profiling
showed about **400 µs per MFT record** in dissect's generic structure parser, which parses every
attribute of every record. The index needs only `$STANDARD_INFORMATION`, `$FILE_NAME` and the
unnamed `$DATA` size.

A purpose-built parser using `struct` (`cdexp/mftfast.py`) parses win2019's 123,822 records in
**0.8 s**. Validation: we compared it field by field with dissect for **all 238,734 records** of
win2019 and win2016: names, parent references, sizes, timestamps and flags. There were **zero
mismatches**. An index rebuild from cache dropped from 75 s to **1.9 s**. See
[design/fast-mft-parser.md](design/fast-mft-parser.md).

## 8. Fragmented files and the page cache

Extracting SYSTEM, SOFTWARE and Security.evtx (92.6 MB) downloaded **214 MiB** with 1 MiB chunks.
The audit log showed no duplicate requests. The overhead came from registry hives fragmented into
many small pieces, each rounded out to whole megabytes.

The fix was to **separate cache granularity from request size**:

- Pages are 64 KiB.
- Adjacent missing pages merge into requests of up to 4 MiB.
- Cold reads get 1 MiB of read-ahead.

The same extraction now downloads **102.9 MiB** and takes 26.7 s instead of 35 s. The SHA-256 of
SYSTEM (`bc2a8224…`) matched the spike's independent extraction. See
[design/remote-block-layer.md](design/remote-block-layer.md).

## 9. Many small files: batch them too

`cp -r /$Orphan --deleted` on win2016 (112 files, 17.3 MB, from North Europe) took **80 s**: one
sequential round trip per file, at about 0.7 s each across the Atlantic. Prefetching all target
files' extents in parallel batches before copying them took **14 s**, with identical hashes.

## 10. Hostile evidence: three review findings, three real bugs

Background security reviews of our own commits found:

1. **Parser robustness.** One malformed MFT record could raise an exception and abort the whole
   index, which an attacker can use as an anti-forensic trick. Now each record is parsed on its
   own, and failures are counted. A fuzz test mutates 3,000 records.
2. **Evidence confusion.** Several entries can share a path. On win2016, two **different** deleted
   DLLs share the path `/$Orphan/api-ms-win-core-memory-l1-1-0.dll` (19,256 and 19,704 bytes). `cp`
   used to silently overwrite one with the other while the manifest listed both hashes. Now
   exports never overwrite: they add a ` (deleted, ref N)` suffix. Commands warn about shared
   paths, and `@N` addresses an entry by its MFT reference.
3. **Terminal escape injection.** File names were printed raw. Now control characters are shown as
   `\xNN`. The RHEL test plants a file named `evil\x1b[31mRED\x1b[0m.txt` to verify this.

A related finding: `cp` used to join paths from the evidence directly onto the output directory, so
a crafted name could write outside it. Now every component is sanitized, and the result must stay
under the output root.

## 11. Triage collections and Azure-specific evidence

`cdexp collect` copies built-in artifact sets (the `windows`, `azure-windows`, `linux` and
`azure-linux` targets):

- win2019: 695 files, 650 MB in 53 s. Only 251 MiB was downloaded; the rest came from cache or
  unwritten pages.
- It recovered a **Run Command script**, `/Packages/Plugins/Microsoft.CPlat.Core.RunCommandWindows/1.1.9/Downloads/script0.ps1`
  (content: `Whoami`). This shows exactly what someone ran on the VM through the Azure control
  plane.
- ubuntu2004 showed that both the Custom Script extension and Run Command for Linux had been used.

See [forensics/azure-artifacts.md](forensics/azure-artifacts.md).

## 12. LVM and XFS (RHEL 9)

- dissect's LVM API is `LVM2(...).volume_group.logical_volumes` (a dict). Our first code called a
  non-existent attribute and silently found no LVs.
- For a **linear LV in one segment**, the absolute disk offset is: partition offset +
  (`pe_start` + first extent × `extent_size`) × 512. With that offset, the prefetch planners also
  work on LVM. We verified it by comparing reads at the computed offset with dissect's LV stream.
- All 10 seeded files on the root LV matched the `SHA256SUMS` recorded on the VM. They included a
  50 MB multi-extent file, a Unicode name, a hard link and the hostile escape-sequence name.

**XFS planner.** XFS has no fixed inode tables: each allocation group's inode B+tree (inobt)
locates 64-inode chunks. The planner fetches AGI headers, then each inobt level across all AGs,
then the inode chunks, then directory extents.

| RHEL `/usr` LV (57,555 entries, 4 AGs) | Time | Downloaded |
|---|---|---|
| Plain walk | 293.2 s | 251.4 MiB |
| Planner | **17.2 s** | 63.1 MiB |

While we built it, we found that `dissect.xfs` exposes `dataruns` as a **property**, but
`dissect.extfs` has it as a **method**. Our code called it as a method and swallowed the error, so
XFS directory and file prefetch were silently skipped. The planner got 65 s before the fix and
17 s after it.

## 13. BitLocker over HTTP (Azure Disk Encryption, Windows)

ADE stores the BitLocker external key (BEK, 218 bytes) as a Key Vault secret. The secret has the
tags `DiskEncryptionKeyFileName`, `MachineName`, `VolumeLabel` and `VolumeLetter`. The snapshot's
`encryptionSettingsCollection` points to that secret. With dissect.fve:

- Unlock in 5.7 s, after downloading **8.2 MiB** of a 127 GiB disk. Only ciphertext crosses the
  network.
- BitLocker maps sectors one to one, so the `$MFT` prefetch still works: it fetches ciphertext in
  bulk, and decryption is local.

Two bugs on the way:

1. **Ours:** "Not a BDE volume". dissect reads the boot sector from the stream's current position,
   and our LVM probe had left each partition stream positioned somewhere else. Fix: rewind after
   probing.
2. **dissect.fve's, and serious:** the first index of the encrypted C: drive had **1,863 orphans**,
   compared with 6 on an unencrypted Server 2019. Unmodified dissect.fve 4.6 returned **22,948 of
   120,064 MFT records without a `FILE` signature** when we read with 16 MiB blocks, and 44 when we
   read with 1 KiB blocks. There was no error. Two bugs in Encrypt-On-Write handling were the
   cause. See [findings/dissect-fve-eow.md](findings/dissect-fve-eow.md); reported as
   [fox-it/dissect.fve#30](https://github.com/fox-it/dissect.fve/issues/30).

After the workaround: 147,411 names and 25 orphans. All 6 seeded files matched the SHA-256 values
that Windows recorded, and the `Zone.Identifier` stream was intact.

While we chased that bug we also fixed a latent bug of our own. `mftfast` assumed that a stream
returns full reads. BitLocker's stream can return a short read, which would shift every segment
number after it.

## 14. Things that bit us in the Azure CLI

- `az snapshot grant-access` returns the URL as `accessSAS`. JMESPath is case-sensitive, so
  `--query accessSas` returns nothing, and there is no error.
- `az disk list` without `-g` failed in CLI 2.91 ("the following arguments are required"). We list
  disks by resource type instead.
- In zsh, `set -- $x` does not split words. The spike's first snapshot script failed for this
  reason.
- A SAS that you re-grant on a snapshot that is still active keeps the same URL path and ETag, so
  the cache stays valid.

## 15. Linux Azure Disk Encryption: the header isn't where you expect

Ubuntu 22.04 (Gen2, Standard_D2s_v3; ADE needs 8 GB of RAM to encrypt the OS disk) with a 4 GiB
data disk, `--volume-type All`. In-place OS encryption reported `EncryptionInProgress` for about
20 minutes.

After encryption, `cdexp info` showed:

- **Data disk:** a normal LUKS volume with its header in place.
- **OS disk:** the 29.6 GiB root partition had **no LUKS signature at all**. ADE had added a
  256 MiB **ext2** partition that holds the boot files and `/luks/osluksheader`, a 32 MiB
  **detached LUKS2 header**. The root partition holds only ciphertext (data offset 0, segment size
  `dynamic`, `aes-xts-plain64`).

The Key Vault secret holds the passphrase. Its tags are
`DiskEncryptionKeyFileName=LinuxPassPhraseFileName`, `MachineName` and
`DiskEncryptionKeyEncryptionAlgorithm`. With the header from one volume and the ciphertext from
another, the unlock took 0.6 s, and all seeded files on both volumes matched the VM's
`SHA256SUMS`.

Cloud Disk Explorer now finds the detached header automatically. Saved keys store a reference (`1:/luks/osluksheader`),
not the header itself.

Two bugs that this disk exposed:

- **The ext planner crashed on ext2.** It assumed ext4 group descriptors (`bg_itable_unused`,
  `bg_flags`). It also lacked the fallback that every planner should have.
- **LUKS decryption was CPU-bound.** Indexing the 29.6 GiB encrypted root took 64 s with no network
  requests at all (everything was cached). An unencrypted ext4 volume of similar size took 3 s.
  The profile ruled out a missing cache: dissect.fve only uses pycryptodome, which has no XTS mode,
  so dissect implements XTS in Python. That means 32 single-block AES calls plus Python XORs and a
  big-integer tweak update per 512-byte sector, or 19 million AES calls for one directory walk.
  `cdexp/fastcrypto.py` replaces the per-sector routine with the `cryptography` package's native
  AES-XTS. It is byte-identical to dissect's output for 128- and 256-bit keys and for 512- and
  4096-byte sectors (tests/test_fastcrypto.py). Result: the same index went from **64 s to 5.4 s**.
  BitLocker volumes use the same XTS path and benefit too.

## 16. "Possible timestomping" is mostly noise on its own

The GUI first flagged any `$STANDARD_INFORMATION` creation time earlier than the `$FILE_NAME`
creation time. On a clean Windows Server 2019 volume, that matched **145,576 of 158,073 entries
(92%)**. Setup, servicing, copies and moves rewrite `$FILE_NAME` times, and `$SI` keeps the
original time. If you require a **whole-second** `$SI` time as well (common for timestomping
tools), the count drops to **212**. The hint now uses both conditions, and its wording asks you to
check rather than asserting tampering. Treat any single heuristic like this as a lead, never as a
conclusion.

## 17. Documentation review as bug hunting

Two rounds of writing reference documentation, each checked statement by statement against the
code, found **25 real bugs**. Among them:

- **A SAS token leaked in error tracebacks.**
- **Keys didn't round-trip:** a saved ADE LUKS passphrase reloaded as the wrong value.
- **A crafted image could make a directory walk loop forever.**
- **A fix that didn't work:** `cp` filtered named deleted entries by comparing object identities
  across two separate lookups.
- **exFAT couldn't be browsed at all.**
- **Some tests guarded the wrong thing.**

Every fix now has a regression test (`tests/test_regressions.py`). Writing precise documentation
is one of the most effective reviews we've done.

## 18. Inside Azure: the network stops being the problem

A Standard_D4s_v4 VM in Central US ran `bench/cdexp_bench.py` against the same snapshots. Full
tables are in [benchmarks.md](benchmarks.md).

- **Latency:** 28–29 ms time to first byte in-region, against about 300 ms from home.
- **Throughput:** about **190–200 MiB/s from one snapshot** with 8–16 parallel 4 MiB requests,
  three times the documented 60 MiB/s target for one page blob. A single stream reached only
  33–51 MiB/s.
- **Cold index:** NTFS 6.1 s, ext4 9.3 s, XFS on LVM 6.9 s, cross-region NTFS 11.1 s.
- **Full Windows triage `collect`, cold:** 16.4 s for 695 files and 650 MB.
- **Encrypted volumes became CPU-bound.** BitLocker took 17.4 s and LUKS 141.7 s before the
  native AES-XTS change (§15), and 6.8 s and 18.0 s after it.

The quota of the Visual Studio subscription mattered for this measurement: the regional limit was
10 vCPUs, and deallocated VMs still counted against it. The Azure CLI also hid the real error
(`QuotaExceeded`) behind its own traceback.

## 19. Pressure-testing NTFS

At the user's request, we tested Cloud Disk Explorer against NTFS edge cases and traps on two sources:

- **A real Windows Server 2022 volume** seeded by `tests/azure/seed-ntfs-traps*.ps1`. Windows wrote
  the ground truth (link targets, refusals, hashes) to a manifest on the volume.
- **An ntfs-3g volume** with traps that Windows refuses to create.

Full catalog: [forensics/ntfs-edge-cases.md](forensics/ntfs-edge-cases.md). What we learned:

- **WOF files were extracted as all zeros, silently.** We added XPRESS and LZX decoders. Both match
  Windows' hashes byte for byte; the LZX decoder worked on its first run.
- **dissect.util's XPRESS Huffman decoder drops the final symbols** of a stream, which turned one
  4,096-byte chunk into 4,095 bytes.
- **A second dissect.ntfs bug drops attributes in the last 72 bytes of a full MFT record.** A file
  with 1,101 names lost its `$DATA`, and my own "no `$DATA` means empty" fallback turned that into
  1,101 silently empty files. The fallback now requires agreement from our own MFT parser.
- **Hard-link cap:** Windows refuses the 1,024th name (*"more links than the file system
  supports"*); ntfs-3g creates 1,101 without complaint.
- **`$I30` trap:** writing to `file:$I30:$INDEX_ALLOCATION` converts a file into a directory and
  destroys its data.
- **Symlinks and junctions were shown as plain files.** Reparse points are now parsed, and junction
  loops are harmless because the tree comes from the MFT.
- **Timestamps:** NTFS allows dates from 1601 to about 30828, which overflow 64-bit nanoseconds; a
  planted 9999-12-31 date crashed indexing.
- **ADE and data disks:** a data disk added after ADE was enabled gets BitLocker and its own key in
  the vault, but no ADE metadata on the disk. `unlock --keyvault` now follows the VM to its vault.
- **Seed-script quirk:** the main stream of every file that later received an alternate stream
  through PowerShell was empty according to Windows' own hashes. Cloud Disk Explorer agreed with Windows.

## 20. Storage Spaces and shadow copies

- **Storage Spaces:** we reverse-engineered the simple (striped) layout from two pooled Azure data
  disks and verified it by reading a BitLocker-protected NTFS volume through the reassembled space
  ([findings/storage-spaces.md](findings/storage-spaces.md)). Interleave verification taught a
  lesson: structural checks at aligned offsets can't tell interleaves apart, but MFT records that
  carry their own segment numbers can.
- **Volume Shadow Copies:** a third dissect bug made the only shadow copy on a volume unreadable
  ([findings/dissect-vss-previous-bitmap.md](findings/dissect-vss-previous-bitmap.md)). With it
  fixed, `LABEL@vssN` volumes show previous versions and files deleted after the shadow copy.

## 21. EFS: the logical size is not enough

Verifying EFS on a real file found a quiet data-loss bug. EFS encrypts in 512-byte blocks, so a
file's ciphertext runs past its size, and copying `size` bytes cut the last block. Windows' raw EFS
backup export confirmed the exact length: 14,848 bytes for a 14,800-byte file. Cloud Disk Explorer now keeps
whole blocks and exports the `$EFS` key blobs too
([findings/efs-ciphertext-length.md](findings/efs-ciphertext-length.md)). Lesson: "the file's
size" is not one number for encrypted or compressed files. Check what the format's own backup
or export path produces.

On a slow home link (about 0.35 MiB/s that night), the 1 MiB read-ahead made each of the seven
metadata reads during a cold volume open take about 2.4 s. Read-ahead that adapts to measured
throughput is an open idea. In-region, it doesn't matter.

## 22. Preallocated space: the other half of "file size isn't one number"

The EFS lesson led straight to two more bugs of the same kind. dissect.ntfs ignores NTFS's valid
data length, and dissect.xfs ignores the unwritten flag on extents. Both returned the stale disk
blocks under preallocated space as file contents. On a clean Server 2019, 123 files are affected,
among them the registry transaction logs. Windows' hashes (on a seeded volume) and Linux's hashes
(on Docker-built XFS and ext4 images) are the ground truth. Cloud Disk Explorer now matches both, and keeps the
stale data reachable on purpose with `cat --raw`
([findings/stale-data-in-preallocated-space.md](findings/stale-data-in-preallocated-space.md)).

## 23. exFAT, with its own reader

dissect.fat's exFAT class parses the whole tree recursively when the volume opens. It skips deleted
entries, has no loop protection, and ignores the valid data length. Rather than patch it, Cloud Disk Explorer now
reads exFAT itself (`cdexp/exfat.py`, about 300 lines from Microsoft's specification). It reads
directory entry sets lazily, verifies the set checksum before reopening an entry by offset, follows
FAT chains with loop and range checks, and reads zeros past the valid data length. It lists deleted
entry sets, and recovers contiguous deleted files from their old clusters. A Linux-built image
with 310 files (long and Unicode names, a 300-entry multi-cluster directory, interleaved fragmented
files, a file extended without writing, deleted files) matches Linux's hashes. The deleted file is
recovered byte for byte. 150 corrupted images: no hangs or crashes.

## 24. ReFS: our own reader, checked against Windows itself

Phase 1 of the [ReFS plan](design/refs-plan.md): `tests/azure/seed-refs.ps1` builds a 2 GiB ReFS volume in a
fixed VHD on a Windows Server VM, fills it with every feature the reader must handle, and writes a
manifest of what Windows sees (128-bit file IDs, all four times, attributes, SHA-256 of every file and
named stream, and a log of deletes, renames, moves and overwrites). The VHD is detached on the VM that
made it, so no other Windows version mounts (and upgrades) it, and is copied out of a disk snapshot with
Cloud Disk Explorer itself; each copy's SHA-256 matches the one Windows recorded. Volumes: Server 2019
(ReFS 3.4), Server 2022 (ReFS 3.7) and Server 2025 (ReFS 3.14, 4 KiB and 64 KiB clusters).

The reader (`cdexp/refs/minstore.py`, `cdexp/refs/fs.py`) was written from forefst's format notes and our own
observation, with no forefst code. On all four volumes it lists every entry and reads every file and stream
exactly as Windows reported them, and every metadata page's checksum matches. What we had to find out
ourselves, or confirm:

- The checkpoint's self-checksum is CRC-32C over its cluster with its **whole** self-reference zeroed, not
  just the digest (found by testing variants on the 3.14 volume; both checkpoints then verify).
- ReFS 3.7 uses the newer marker form for data but chunks inline named streams as 3.4 does.
- ReFS 3.4 and 3.7 refuse a named stream of 200 KiB ("file system limitation") but leave it behind, empty;
  3.4 stores named streams inline in 4,072-byte rows keyed by offset. 3.14 stores large ones in extents.
- A file moved on ReFS 3.4 takes its record with it (no split) and keeps its original ID at +0x88/+0x90 of
  the record; Windows reports that ID.
- Server 2025 writes checkpoint flags 0x2682, which forefst lists only for Insider builds.
- ReFS stores the directory attribute as 0x10000000; Windows reports 0x10.
- Integrity-stream checksums: a CRC-32C per 4 KiB cluster, but four CRC-64/NVME values (one per 16 KiB)
  per 64 KiB cluster; all verify on the four volumes.
- A 1 GiB volume is too small to format as ReFS (status 112, disk full) on Server 2019.
- The 64 KiB-cluster volume reads with no differences too; it is not committed.
- **The Server 2022 volume, built on a BitLocker data disk, was 99 % random-looking bytes**, yet read
  correctly, and Windows' own hash agreed. 293 of 300 sampled non-zero blocks had all-zero ciphertext on the
  Azure disk: the space was never written there, or was trimmed (likely, since the script had written
  zeros over the whole file; not proven), and BitLocker decrypts those zeros into noise. The other 7 were
  real data. The fixture has those blocks zeroed; nothing that holds file data changed.

A side lesson about the seeding itself: `Set-Content -Stream` leaves a buffered stream open when the write
fails; .NET's garbage collector later flushes it, fails again, and the unhandled exception kills
PowerShell at a random point. The seed now writes streams unbuffered and records a transcript, the error
and its line, and timestamped progress, which is how the crash was traced (Windows Error Reporting).

## 25. Two checks from the security review, on real software

- **A download that fails part way, in a real browser** (2026-10-15). A GUI server whose download sent 3 MiB
  and then raised a read error, and a control download that completed: headless Chrome reported the first as
  `canceled` with no file saved, and the second as `completed` at its full 3 MiB (the DevTools protocol's
  `Browser.downloadProgress`). Firefox could not be driven headless here (it saved neither download), so it is
  not checked; Safari was not tried.

  Again on 2026-10-18 and 2026-10-19, with `tests/gui/download_failure.py` and Playwright 1.64's engines, the
  download started from an `<a download>` on the GUI's own page:
  - Chromium 156.0.8078.4: the failed download reported as `canceled`, nothing kept; the control saved whole
    (3,145,728 bytes).
  - WebKit 27.2 (Safari's engine, not the Safari app): reported as failed ("The network connection was lost."),
    nothing kept; the control saved whole.
  - Firefox: not checked. Playwright's patched Firefox 157.0 exits at start with "Could not find profile folder" on
    macOS 27.0.1, whether started by Playwright or by hand, sandboxed or not, with the profile under `/var/folders`
    or a plain path, or given through `XRE_PROFILE_PATH`. The installed Firefox 148.0 starts with the same kind of
    profile folder, so the fault is in that build on this macOS, not in the check; Playwright cannot drive a stock
    Firefox.
  - The Safari app needs `safaridriver --enable` and Develop > Allow Remote Automation, which were not turned on.
- **GRUB 2's core.img block list, from a real install** (2026-10-15). Debian 10's official `nocloud` image
  (checked against Debian's SHA512SUMS) has GRUB 2 in a BIOS boot partition: `diskboot.img` at LBA 2048 ends
  with the block list next LBA 2049, 109 sectors, segment 0x820, and the image's `core.img` ends exactly
  1 + 109 = 110 sectors in, as `check-disk` computes. `check-disk` on that GPT disk: nothing unexplained. With
  the same `boot.img` and `core.img` laid out as `grub-install` does on an MBR disk (`core.img` at sector 1,
  the two sector pointers set to 1 and 2), `check-disk` labels 110 sectors as GRUB and reports 4 KiB hidden
  after them as unexplained. GRUB's bytes are not committed (GPL-3.0; the tests build their own).

## 26. EnCase images, checked against images made elsewhere

Until now, an E01 had to be converted with libewf's `ewfexport` before Cloud Disk Explorer could read it.
`cdexp/ewf.py` reads it directly. It was written from Joachim Metz's EWF documentation in libewf, so a reader
that agreed only with that document would prove little. Two checks against images we did not write:

- **Test images from `ewfacquire`** (2026-10-15). libewf 20140817's `ewfacquire` imaged the 1.44 MB floppy
  fixture four times: as EnCase 6 with best compression, as FTK Imager and EnCase 6 uncompressed in two
  segment files each, and as linen 6 with 4 KiB sectors and 256 KiB chunks. `ewfverify` passes on all four, and
  our reader gives the floppy back byte for byte from each, with the stored MD5 (and SHA-1, where the format
  stores one: FTK Imager's has no digest section). The commands are in `tests/fixtures/ewf/README.md`. One
  detail the formats differ on: FTK Imager's segment files carry no set GUID, so for them the set check rests
  on the segment numbers alone.
- **Nordvik et al.'s published images** (Mendeley Data, doi:10.17632/938fjzx8rc.1, CC BY 4.0), 2026-10-15. All
  four E01 files, 20 GiB of media in all, read whole through `ewf.EwfDisk` (the reader `check-image` uses), at
  about 300 MB/s: the MD5 and SHA-1 of every byte matched the ones `ewfacquire` stored in each image
  (`refs-v1_2.E01` 8 GiB, MD5 58ca97d7…; `refs-v1_2-3.E01` 4 GiB, bb661842…; `refs-v3_2.E01` 4 GiB,
  8449edba…; `refs-v3_2-3-fat32.E01` 4 GiB, d5718b44…). Earlier we had read their ReFS volumes from `ewfexport`'s raw copies
  ([findings](findings/refs-1x-2x-prior-work.md#nordvik-et-als-images-mendeley-data-cc-by-40)). The images are
  not in the repository.

Damaged and hostile images (a flipped byte in a chunk, a descriptor or a table; sections that point back at
themselves; a volume that claims more sectors than the tables list; tables that claim more entries than they
hold) are made by the tests from copies of the
fixtures, and each ends in an error, not different bytes.

## 27. ReFS 1.2: deleted files rebuilt from a truncated data attribute

**Question (2026-10-16).** Nordvik et al. recovered `DeletedFile.txt` from their ReFS 1.2 image by hand; our
reader did not. Our earlier note said the record's row header had been overwritten. Can the reader do it?

**Method.** Searched the raw volume for the name in UTF-16 and read every 1.x metadata block's rows, live and
not, with each file record's data attribute and its own slack (`all_rows1` on the embedded node).

**Result.**
- The whole row is in two old copies of the root directory block, starting at the node's data-area end. The
  "overwritten header" was a misreading.
- The record's data attribute is truncated: allocated size, size and valid length 0, no live run rows. The run
  row is still in the attribute's slack, marked deleted (flag 0x4), and the directory entry keeps the size.
- The same holds on Nordvik et al.'s second 1.2 image and for both deleted files on our own Server 2012 R2 volume.
  The bytes at the old runs are the files' contents: the texts the paper reports, and on our volume the SHA-256
  Windows recorded before the deletes.

**Change.** `Refs1FS._data` rebuilds such a file: runs from the attribute's slack, size from the entry, only when
the runs start at block 0, follow one another, all point somewhere and cover the size with no run to spare.
`index-slack` reports `data_runs` (`record` or `rebuilt from slack`), and `stat` and the GUI show a `data` line.
Tests: `tests/test_refs1x.py` (slack-only recovery against Windows' hashes; hostile runs rebuild nothing; CLI
and GUI). Details: [findings](findings/refs-1x-2x-prior-work.md).

**Not checked.** Whether 3.x truncates the same way before a delete. Our 3.x test volumes recover their deleted
files from records that still hold the runs, and Nordvik et al.'s 3.2 image has no deleted file.

## 28. The `check-times` log baseline, measured again

The `$LogFile` check was first measured with a reader that stopped at any log page beginning with the end
of the record before it. `cdexp logfile` brought a reader without that gap, which also reads the copies of
log pages before the circular area (LFS 2.0's fast pages). On 2026-10-16 we ran `check-times` again on the
same three clean Azure system volumes, and the first reader too, for comparison (the same snapshots, read
from this Mac; read access granted for the run and revoked after):

| | Server 2016 | Server 2019 | Server 2022 |
|---|---|---|---|
| Log records read, first reader | 26,966 | 63,759 | 138,999 |
| Log records read, now | 94,133 | 209,298 | 427,716 |
| Files whose creation the log holds, first reader | 25 | 520 | 457 |
| Files whose creation the log holds, now | 75 | 1,614 | 1,513 |
| Findings (both readers) | 0 | 0 | 0 |

The first reader reproduced the first measurement exactly. All three logs are LFS 1.1 (the VMs were shut down
cleanly before the snapshots); fast pages left from while they ran held 17 and 27 records on two of them. No
record was left unjoined. So the check covers about three times as many files, with no false finding.
Details: [findings](findings/ntfs-timestamps-on-real-systems.md#catching-direct-mft-writes-cdexp-check-times).

## 29. Data Deduplication, and files exported as zeros

Deduplicated files were reported as unreadable, or so we thought. Building a reader, we made test volumes on Azure
VMs with Windows Server 2016 and 2022 (`tests/azure/seed-dedup.ps1`, Windows' SHA-256 of every file after each
step), and found that Windows stores the deduplication reparse point **non-resident**. Our index read reparse tags
from resident attributes only, so it never saw these files as deduplicated, and they were exported as their sparse
`$DATA`: all zeros, with no error. The index now reads non-resident reparse points (schema 12), and reading a
file checks its MFT record for a reparse point the index does not know.

The reader follows two public, unvalidated readers (André's ntfs-3g plugin, Moioli's ManagedDedup) through the
reparse data, the stream maps and the chunks. What the test volumes added:

- **A digest per chunk:** the first 32 bytes of its SHA-512. Every chunk is checked, so a wrong decompressor or a
  damaged chunk store gives an error, not wrong bytes.
- **The header checksums** are CRC-64 with the NVMe polynomial started from zero (ReFS starts from all ones).
- **Recall bitmaps:** a file written to after optimization is part in the chunk store and part in its own clusters,
  4 KiB at a time. Server 2022 keeps the bitmap in the reparse data; 2016 keeps a second level in
  `ChunkStore\...\COW\{STREAM}\{SEQUENCE}.00.RB`. NTFS allocates 64 KiB for a 4 KiB write, so the allocation
  does not say what was recalled (taking it gave the wrong hash); the bitmap does.
- **The chunk store keeps the earlier version** of a recalled range: the partly recalled file, read from the chunk
  store alone, is the file as it was before the write (Windows' earlier hash).

Every file on both volumes matched Windows' hash. Details: [findings](findings/data-deduplication.md).

## 30. An HFS+ catalog in the extents overflow file (2026-10-19)

A volume header holds eight extents of the catalog; past them, the catalog's extents are in the extents overflow file
under file ID 4. That case is reached when the catalog grows on a volume whose free space is in small pieces. Made with
macOS only (`tests/fixtures/make-hfs-catalog-overflow.sh`): a 16 MB HFS+ volume filled with 4 KiB files, every other
one deleted, then 6,000 empty files with long names. The catalog grew to 1,159 blocks, 317 of them in the header's
eight extents and the rest in 106 overflow records (842 extents).

- libfshfs (20260922) lists all 7,826 names and reads every file as macOS does.
- cdexp's own catalog walk (the compression flags, the forks libfshfs refuses) takes the overflow path and reads all
  7,826 file records.
- The prefetch planner fetched only the header's extents. It now reads the overflow records too: indexing the volume
  over HTTP took 5 requests (8.9 MiB) instead of 10 (9.4 MiB). The difference is small here because the whole volume
  is 16 MB and the cache's reads cover most of it; a large volume was not measured.

`newfs_hfs -c c=N` (a small catalog clump), the obvious way to force this, made volumes macOS would not mount
("no mountable file systems"), whatever N; hence the fragmentation.

The APFS recovery key, the other untested path, stays untested: `fdesetup` makes a personal recovery key only for a
FileVault startup volume (as root), which a disk image is not.

## 31. VHD Sets with checkpoints, and dedup far writes, on Server 2022 and 2025 (2026-10-20)

Two Azure VMs (Standard_D2s_v3, security type Standard for nested virtualization, westus2), one each of Server 2022
and 2025, about an hour in all; deleted with their disks, network and snapshots after the files were copied out and
checked against Windows' hashes.

**Dedup.** `seed-dedup-recall.ps1` as on 2019: both versions wrote format 0x0103 with the same recall bitmap bits
(0 and 2 for `big.bin`, 40 alone for the far write in `huge.bin`'s third stream), three 1 GiB stream references and
36,867 chunks. The reader read every file and its earlier version as Windows hashed them, unchanged.

**VHD Sets.** What it took for Hyper-V to checkpoint a set outside a cluster:
- Hyper-V attaches a `.vhds` only as a shared drive, which needs the shared VHDX filter on the volume. On Server it
  comes with the Failover-Clustering feature (no cluster is made; without the feature `fltmc attach svhdxflt`
  answers "could not find the filter"). Attached to the volume, the drive is accepted.
- `Checkpoint-VM` then refuses: "one or more shareable VHDX are attached and this is not part of a checkpoint
  collection". A VM group (`New-VMGroup -GroupType VMCollectionType`) and WMI's
  `Msvm_CollectionSnapshotService.CreateSnapshot` take one: type 2 (full) is not supported (32770), type 32768
  (recovery, as backup software takes them) is. Each made a new `.avhdx` with `.rct` and `.mrt` files beside it and
  rewrote the set.

What the sets showed, and what the reader got wrong: the set header is not a single name field but a table of 28-byte
slots from 0x18 (type, offset, length, GUID). Type 7 names the current file; type 0x2003 is a snapshot, its GUID the
ID `Get-VHDSet` reports, pointing at a 4 KiB "snapshot" record. The table is used out of order (the name was in the
fourth slot after the first checkpoint, the fifth after the second), so the reader, which read the name from the
first slot, refused every set with a checkpoint. A record holds key-value items keyed by GUID: the snapshot ID, a
creation time (FILETIME; a few seconds before the seed logged each checkpoint), the `.avhdx` that holds the
snapshot, its resilient change tracking ID, and one GUID not identified. A freed record (0x40000 after the second
checkpoint) stays in the file, named by no slot.

Every step read as Windows saw it on both versions, and each snapshot's `.avhdx`, opened with its parents, read as the
disk did when that checkpoint was taken.

## 32. A Mac system disk: APFS snapshots, the system volume, FileVault (2026-10-20)

A virtual Mac in Parallels 27 on this Apple-silicon laptop, macOS 27.0.1 (26A434) installed from Apple's restore
image for virtual Macs (`VirtualMac2,1` in Apple's IPSW catalog, 26.6 GB, every file's CRC checked; the restore checks
Apple's signatures). The image was deleted after. Its disk is a plain `.hds` file inside the `.hdd`
bundle, read as a raw image: three APFS containers (iBoot system, the main one, recovery), as on a real Mac.

**Snapshots.** A setup script in the VM wrote test files and took two Time Machine local snapshots
(`tmutil localsnapshot`) with changes in between and after. Mounting a snapshot to read it is refused to the
Parallels Tools session (`System Policy: deny fs-snapshot-mount`): it needs Full Disk Access, which a Terminal was
given. cdexp lists the volume's snapshots from its snapshot metadata tree with name, transaction and creation time,
and opens each as `LABEL@snapN` (dissect.apfs's `Snapshot.open()`; the object map read is the live volume's, as the
superblock copy in a snapshot may name blocks reused since). Every test file in each snapshot and in the live volume
matched macOS's mounted reading. macOS later purged one of the two snapshots; the list read from the disk followed.

A fixture small enough to commit: Time Machine snapshots a disk image's APFS volume too, once its default exclusion is
removed (`tmutil removeexclusion -v`), though `tmutil setdestination` on a disk image failed (error 45).
`apfs-snapshots.tar.xz` (334 KB) is a 40 MB image with two snapshots made that way.

**The system volume.** The sealed system snapshot (`com.apple.os.update-...`) and the live system volume open the
same way. Hashing every file both ways: macOS inside the VM hashed 341,185 files on `/`, cdexp 311,248 in the
snapshot; the 310,958 both have match, 310,676 the first time. Before that, `/usr/lib/dyld` read empty: dissect.apfs
1.1's `FileStream._read` advances by the whole read rather than by what the extent gave, so a read crossing an extent
boundary skips data. dyld's LZVN resource fork has a chunk across its first extent boundary; Apple's own
libcompression rejected the bytes read there too, so the decoders were not at fault. Fixed upstream (7195ff5bab),
unreleased; `cdexp/apfsfix.py` reads as that commit does. The 282 other files failed on an empty B-tree node
(dissect never sets its search result there): the VM was running and decrypting the same container during that
30-minute run, a stop having been cancelled; all 282 read and matched when read again. Most likely blocks were
rewritten under the reader; not proven. The empty-node case is now "not found". cdexp's decoding is pure Python
(dissect.util's LZVN and LZFSE), about 10 MB/s (Apple's library since, section 37).

**FileVault.** Turned on with `fdesetup enable` (the account from 1Password, the recovery key to a 0600 file never
shown). Neither the account password nor the recovery key unlocks the Data volume from the disk. Its unlock records
carry flags (0x49; the volume key 0x29) and HMACs that do not verify with the documented software key, where
`diskutil`'s software-encrypted volumes have flags 0 and verify: the keys are wrapped with the (virtual) Secure
Enclave's, as Apple documents for Apple silicon and T2 Macs. cdexp now says so instead of "the password does not
unlock this APFS volume". The recovery key of a volume encrypted in software (an Intel Mac without T2) is still
untested. With FileVault turned off again (`fdesetup disable`, which decrypted the volume), the Data volume and its
snapshots read without a key, as checked above; `fdesetup` reported encryption in progress when it was turned on, so it
was most likely not encrypted before either (not read then).

## 33. A Time Machine backup disk, a Mac that lost power, clones and holes (2026-10-20)

The same virtual Mac, with a second, 20 GB virtual disk set as its Time Machine destination (Parallels takes only
plain disks for a macOS VM on Apple silicon; the expanding kind is refused). Time Machine made it a case-sensitive APFS
volume with the Backup role. One automatic backup, then a script: test files (one with an extended attribute),
backup, changes (one file rewritten, its xattr changed, one removed, one added, bytes overwritten in another), backup.
`tmutil listbackups` names each backup under `/Volumes/.timemachine/...`, but they are mounted only on demand; each is
a snapshot of the backup volume (`com.apple.TimeMachine.<time>.backup`) whose root holds one folder of that name
(`<time>.backup`), with `backup_manifest.plist`, and the copied volume inside it as `Data`. macOS's hashes were taken
by mounting each snapshot read-only (Full Disk Access).

**Reading it.** cdexp lists the three backups as `@snap1`-`@snap3` with their times; each root lists as macOS listed
it, and every test file in both script backups matches macOS's hash, xattrs included (a missing file is "not found").

**Comparing backups.** `diff` between two backups called everything removed and added (39,423 of each): every path
starts with that backup's own folder. With one such folder at each side's root, `diff` now compares from inside them,
and `--root-a`/`--root-b` name a folder on either side (a backup's `/<time>.backup/Data` against the Mac's Data volume).
Comparing a backup with the local snapshot it was copied from (`@snap5` of the Data volume, 16:54:19, against the
16:54:27 backup) then showed what Time Machine does to every copy: a `com.apple.system.Security` ACL on every file
(so backups cannot be changed by hand), its own xattrs (`com.apple.timemachine.private.directorycompletiondate` on
folders, `com.apple.finder.copy.clone.extents#N` on 44 files), new record numbers (another volume), and modification
times 768, 1,024 or 1,280 ns off on 1,024 files (multiples of 256 ns: a lossier conversion); 38,373 times were
exact. With a backup on either side these are left out (times within 2 microseconds) and the note says so; record
numbers are not compared between a folder and a whole volume. What is left: 14,133 items Time Machine excludes
(caches, `/private/var/folders`, downloaded system assets), two added, and 17 modified, all SQLite `-wal`/`-shm` files
and logs whose backup is older than the snapshot's copy, by up to 21,198 s: real differences.

**dissect.apfs bugs.** Indexing the Data snapshot reported 92 unreadable entries in a Spotlight index, and checking the
diff's files found more. Three bugs, all on files macOS made in ordinary use:

- A file's extents are keyed by its inode's `private_id`, which `INode.open` ignores, looking them up by the inode
  number: a clone (`cp -c`, and many files apps save) has a `private_id` of the original's, so it failed to open
  ("Could not find file extent for N at offset 0"): 600 of 18,196 files with data in the snapshot, 270 of 10,471 in
  the backup. Fixed upstream in a562676392 ("Small bug fixes (#8)", merged 2026-06-18, after the 1.1 release).
- The DIR_STATS_KEY extended field (type 10) is parsed as the 32-byte `j_dir_stats_val`, but it holds 8 bytes (all 92
  had `x_size` 8, flags 0x22): the inode could not be read at all. Fixed in the same upstream commit.
- A hole in a sparse file is an extent at physical block 0, and `FileStream._read` reads that block as it is: the hole
  came back as the container superblock (its checksum, then object ID 1). Not fixed upstream (main reads the same).

`cdexp/apfsfix.py` fixes all three; the index schema is now 16, so APFS indexes are rebuilt. Checked against macOS: of
the 933 snapshot files the first two bugs touched, macOS hashed 645 and all match (36 differed before the hole fix,
all Spotlight index files with holes); the other 288 are inside data vaults (`UF_DATAVAULT`, 0x80, on a parent
folder, such as `com.apple.SharedWebCredentials` under `/private/var/folders`), which not even root with Full Disk
Access may read. All 270 backup files match. `apfs-clones.tar.xz` (216 KB) is a 20 MB image macOS made on this laptop
with two clones, a clone changed in one block, and sparse files (`make-apfs-clones.sh`); on dissect.apfs 1.1 every
clone fails and the sparse file reads wrong.

**Power lost mid-write.** A script in the VM wrote files with known contents (`fN.bin`, 64 KiB, to a temporary name
then renamed), overwrote a 16-byte record per round in one file, and wrote its round to a counter, about 50 rounds a
second and never synced, until the VM was powered off (`prlctl stop --kill`) at round 1,148 or a little after. Read
with the VM off: 1,075 files, `f1` to `f1075` with no gap, every one byte-correct, no temporary file left, the counter
at 1074; the overwritten file has records up to round 1,154, all well-formed: APFS writes file data that no snapshot
or clone shares in place, while names and sizes follow the last checkpoint. macOS, booted after, saw the same: the
same 1,075 files, counter, last record and SHA-256s of the overwritten file and of all 1,075 files together. (cdexp's
two hashes were taken while the VM was booting; the folder's listing and contents had been checked with it off.)

## 34. A Mac in use: triage paths, timestamps and timestomping, deleted files (2026-10-20)

The same virtual Mac (macOS 27.0.1), FileVault off. A session of ordinary use (Safari visits and a download, Terminal
commands, a login item, Notes and Calculator), a script giving test files each common treatment and forging three,
and files deleted with known contents; then the disk read with the VM off.

**Triage paths.** A draft set of paths was checked against the Data volume. What held the session's activity:
`~/Library/Safari/History.db` (each visit), `~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`
(the download's events, from `com.apple.Safari.SandboxBroker.xpc`, with an empty URL column), the downloaded file's
own xattrs (`com.apple.quarantine`, and `com.apple.metadata:kMDItemWhereFroms` with the source URL),
`~/.zsh_history` and `~/.zsh_sessions/<id>.history`, the login item in
`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v18-<user UUID>.btm` (a keyed archive),
138 Biome files and the apps' containers. The per-user `TCC.db` was absent; two more TCC databases are under
`/private/var/containers/Data/ProtectedSystem/<UUID>/Data/Library/Application Support/com.apple.TCC/`. All of it
needed the apps to quit and the Mac to shut down cleanly: after a power cut, Safari's history, the download and the
shell commands were not on the disk, and `/.fseventsd` held only its UUID file (fseventsd most likely discards its
logs after an unclean shutdown; after a clean one there were five). The `macos` set (cdexp/targets.py) collected
2,429 files, 651 MB, in 11 s. Patterns now name an attribute after the first colon, as xattr names hold colons, and on
APFS and HFS+ an attribute is taken only from files that have it.

**Timestamps.** Each treatment on its own file, the times as `stat` gave them and the date added from Foundation
(`NSURLAddedToDirectoryDateKey`, which is the directory record's `date_added`):

| Treatment | Birth | Date added |
| --- | --- | --- |
| write, read, chmod, rename | kept | kept |
| move to another folder | kept | the move |
| `cp` | new | the copy |
| `cp -p` | the source's modified time | the copy |
| `cp -c`, `ditto` | the source's birth | the copy |
| `tar` extract | whole seconds (birth = modified) | the extraction |
| `touch -t` (modified set back) | follows modified back (whole second) | kept |
| Foundation `NSFileCreationDate` | as set (whole second) | kept |

In every forgery the change time and the date added kept the real moment. cdexp read all four times and the date
added as macOS reported them, except two access times: macOS had shown reads (Spotlight's) that were only in memory
when the power was cut. The index now takes the inode's integers; before, the times went through a float (a few
hundred ns off). On the whole Data volume in ordinary use (59,061 entries): no entry modified or changed before its
birth; one changed 28 s before it was added (`/private/var/dirs_cleaner/SH`); 10,407 files with a whole-second birth
over a minute before they were added, nearly all installed with macOS (`/System/Library/AssetsV2`, `/Library/...`), 69
under `/Users` (`.localized` templates, models unpacked from archives); the three forged files had the same pattern.
`check-times` on APFS reports the first two as inconsistent, the others as notes; in the test folder it named the
three forged files and none of the honest copies. `apfs-times.tar.xz` holds the same treatments, made on this laptop.

**Deleted files.** Nine files (100 B to 3 MB, one in a folder, one overwritten first) deleted with `rm`, the power cut
11 s later. The container held 140 checkpoint superblocks (xids 12920-13059). The four written after the deletion
opened, without the files; of the six from their life (00:32:42-50) none showed the folder (two opened the volume
but not the folder's records, four not even the volume: their blocks reused); the newest before it (00:32:41)
opened, before the folder existed; every older one examined (the last 30) was unreadable. Scanning the
container's 30.6 GiB of written blocks for file-system tree nodes (by type and checksum: 16,007) found records of the
kept file in two versions and none of the nine: no name, inode or extent. A file of known text was nowhere on the
disk. A 1 MiB marker file, its 256 blocks noted, then deleted: with the power cut 5 s after `rm` (no sync) the
deletion was undone, the file listed and intact; with `rm` then `sync`, all 256 blocks were holes in the disk image
within 2 s. APFS trims freed blocks and Parallels unmaps them (`online-compact`). A Mac's internal SSD is trimmed the
same way; whether its freed blocks then read as zeros is the drive's (not tested here). A USB disk without TRIM may
keep more. cdexp does not try to recover deleted APFS files.

## 35. Parallels Desktop .hdd bundles (2026-10-20)

A bundle is a folder: DiskDescriptor.xml and the image files it names. Written from QEMU's notes on the expanding
format (docs/interop/parallels.rst) and checked on bundles Parallels Desktop 27.0.3 made itself with prl_disk_tool,
each from a known disk: a 64 MB HFS+ disk of three files, and a 4 GB one holding a 2.4 GB file (the 64 MB disk was
not split, even with `--split-size 16M`; the 4 GB one was, at about 1.9 GB; prl_disk_tool would not create a disk
under 64 MB).

- `prl_disk_tool create --dmg` does not copy the disk: the bundle names the DMG by its absolute path (`<Type>DMG`).
  cdexp looks for it by name beside the bundle, never at that path (a descriptor could name any file).
- A plain image is the storage's sectors as they are; `convert --expanding` writes "WithoutFreeSpace" images (1 MiB
  clusters, BAT in sectors), the "in use" field reading `pd17` (QEMU lists other values); Parallels calls this type
  "Compressed". Conversion renames the files with a `.copy` infix.
- `convert --split` on the 4 GB disk gave three storages, sectors [0, 3,870,720), [3,870,720, 7,741,440) and to the
  end, in both plain and expanding form.
- Snapshots (a VM with no operating system made only to snapshot the disk twice): the disk's data moved into the image
  of the first snapshot, and the current state kept the bundle's original GUID as an empty delta ("Empty Image" bit
  set), with the second snapshot's empty delta between. No TopGUID was written: the current state is the one shot with
  no child.

Every layout (plain, expanding, DMG-based, split plain, split expanding, and the snapshot chain at each point) read
byte for byte as the source disk, and every file matched the SHA-256 macOS gave. Deltas holding a guest's writes were
not made (Parallels writes them only for a running guest); the reading through to the parent is tested with deltas
built in the tests. A bundle's identity in the index cache now includes its image files: a VM writing into its .hds
changes neither the folder's size nor its time. Sparse bundles have the same gap, not fixed yet.

## 36. The Mac as it boots: system and Data volumes merged at their firmlinks (2026-10-20)

Since macOS 10.15 a Mac's / is two volumes: the read-only system volume (booted from its sealed
`com.apple.os.update-...` snapshot) and the Data volume, joined by firmlinks. On the macOS 27 virtual Mac
(`/usr/share/firmlinks` lists 19), each firmlinked folder of the system volume carries an attribute
`com.apple.fs.firmlink` (owned by the file system, so not listed by `xattr`) naming its folder on Data from Data's
root (`Users`, `System/Library/Caches`, `usr/local`, ...), and the inode flag 0x800000. 18 were on that disk
(`/AppleInternal` is not); every one of them was empty on the system volume. The two volumes share a volume group ID
(roles System 0x1 and Data 0x40); no other volume has one.

The merged volume (`1:apfs0+apfs4`): the boot snapshot, each firmlinked folder showing Data's, and all of Data under
`/System/Volumes/Data`: 632,664 entries (system 514,409, Data 59,590, which appears twice), indexed in 90 s. Files read
the same through it as through each volume (`/bin/ls`, `/usr/lib/dyld` from the snapshot, a test file through `/Users`
and under `/System/Volumes/Data`). Inode numbers collide between the volumes, so a Data entry's carries a bit (2^62 at
a firmlink, 2^61 under `/System/Volumes/Data`); APFS's own are under 2^60. `stat` and Properties name the volume and
its inode. The GUI read it from the VM's own .hdd bundle (section 35).

That showed a GUI bug that predates the merged view: the sealed system volume's inode numbers are near 2^60 (/bin/ls:
1,152,921,500,312,607,343), past what a browser's numbers hold exactly (2^53). The browser rounded them, and the ref it
sent back for Properties or an export named nothing ("not found"). Numbers past 2^53 are now sent as text; a sweep step
run on the virtual Mac (`CDEXP_SWEEP_MAC`) fails without that and passes with it.

## 37. LZVN and LZFSE through Apple's library (2026-10-20)

The macOS 27 system volume's compressed files are all LZVN in resource forks: 129,207 files, 15.8 GiB (plus 31,731
stored in their attribute uncompressed). dissect.util decodes LZVN at 9.6 MB/s. The `lzfse` package (Apple's lzfse
reference library, already used for LZFSE DMGs) decodes LZFSE streams as they are, and LZVN only inside an LZVN block
(`bvxn`, the decompressed and payload sizes, the payload, `bvx$`); it refused /usr/lib/dyld's first chunk so wrapped.
The library requires the payload to end exactly at LZVN's end-of-stream opcode (0x06 and seven zeros), and that
chunk carries 469 bytes after it: macOS's decoder stops at the opcode, dissect.util's at the output size. Cut after the
opcode, it decodes to dissect.util's 65,536 bytes exactly.

The opcode's eight bytes can also occur in data and in what follows the end, so cdexp tries each place they occur,
from the last: a cut inside the data runs out of input, a cut past the real end leaves input over, and only the real
end gives exactly the chunk's size. One chunk (a Core Data model) had its real end ninth from the last; up to 64 are
tried, then dissect.util decodes it. On a sample of 17,784 chunks both decoders gave identical bytes; every one of the
360,621 LZVN chunks on the volume decoded through the library (15.19 GiB in 24 s, 672 MB/s; 9,836 more stored).
Reading and hashing 6,460 compressed files (803 MiB) through cdexp's file path: 88.9 s before, 8.3 s after, the same
hashes. The rest is dissect.apfs's B-tree lookups (a profile: cstruct parsing node tables of contents).

`apfs-compressed.tar.xz` holds files compressed the way afsctool writes them (the decmpfs attribute, the resource
fork, then UF_COMPRESSED), with chunks from libcompression: LZVN and LZFSE, in the attribute and in the fork, the LZVN
fork's chunks followed by bytes with a dozen copies of the end opcode. macOS read each back as written.

## 38. Faster APFS B-tree lookups (2026-10-20)

With LZVN decoded natively, reading compressed files spent most of its time looking records up. dissect.apfs searches
a B-tree from its root for every lookup and builds each node on the way again (its block, its header and its table of
contents parsed with cstruct, one object per key); its lru_cache on `_node_child` is keyed by the node object, new each
time, so it never hits. Every attribute of `c_apfs` is resolved through cstruct's own `__getattr__` (3.8 million calls
walking a 59,590-entry Data volume), and every key parsed into a cstruct struct and a fresh enum.

`cdexp/apfsfast.py` keeps nodes per container (by address and cipher, at most 16,384), reads tables of contents,
file-system keys, directory entries, inodes and their extended fields with struct into objects with the same field
names, keeps object-map lookups, and compares integers where dissect compared cstruct enums. Measured on the macOS 27
virtual Mac (seconds, before / after): walking the Data volume 8.1 / 3.1, the system volume 81 / 23 (`cdexp index` of
it: 73 / 26), reading 6,460 compressed files 10.1 / about 3.5 (3.1 to 4.1 between runs). Every entry of both volumes
(574,001 lines: path, kind, size, five times, inode, mode, link, firmlink, attribute names and sizes, and the problems
noted) was the same with and without it, and so were the SHA-256s of every 25th file (13,349 files, 1 GiB; 90 s before,
31 s after). Reading an inode and its attributes in one pass over its records was tried and dropped: 36 to 35 s, and
it went around the bounded attribute read two tests check.

The one file of that sample neither run could read uses LZBITMAP, which dissect.util's decoder fails on with a bare
StopIteration (TODO).

## 39. Shadow copies checked against libvshadow (2026-10-21)

NIST CFReDS's NPS 2011 Drug Traffic image (a Windows 7 laptop, read over HTTPS) has 18 shadow copies of its system
volume, June to October 2011. The five newest could not be opened: their boot sector read as zeros. The older ones
opened, and the oldest held 13,243 orphaned MFT records against the live volume's 543.

dissect.volume's VSS reader is a port of libvshadow, so libvshadow (its Python binding, 20260714, built in a scratch
environment) served as the reference, block by block, over the same E01. Three differences explained everything:

- **Block lists with gaps.** A store's block list is a chain of 16 KiB blocks of 32-byte descriptors, and some are
  only partly filled, with full ones after them. dissect stops at the first empty descriptor; libvshadow skips it.
  Store 9 of the image has 199,196 descriptors, and dissect used 1,617: every other block it preserved read as
  today's volume. This was the worst of the three, because nothing looks wrong: old files show new contents.
- **The newest store's bitmap, inverted.** A set bit means "not in use when the snapshot was taken"
  (libvshadow's format notes and libvshadow_store_descriptor.c). With no descriptor in any store, libvshadow
  zero-fills a block only when reading the newest store itself, and only when the bit is set (in the previous
  bitmap too, if there is one). dissect zero-filled when the bit was clear, and also for older snapshots whose
  reads fell through to the newest store: the boot sector, always in use, read as zeros.
- **Forwarded blocks filed under the wrong block.** libvshadow_block_tree_insert looks a new descriptor's original
  offset up among earlier forwarders' relative offsets and, on a match, takes the forwarder's original offset
  before filing it. dissect looked up the relative offset, took the forwarder's relative offset, and filed under
  the offset from before the change.

`cdexp/vssfix.py` replaces the three pieces. Before: 86 of 144 sampled blocks of the newest store differed from
libvshadow, and 10 to 19 of the older stores' (counts after the first fix). After: 0 of 2,280 blocks across all 18
stores (each store's sample weighted to its forwarders and overlays: up to 216,685 forwarders in one store), and
the whole `$MFT` of the oldest and newest shadow copies (82 and 85 MB) hashed the same through both readers.
Indexes of shadow copies record the reader's version (`vss_reader`), so those built before are built again.

Re-indexed, the oldest shadow copy has 6,024 orphans, all deleted records. A sample of 300 was checked against
their parent references: every parent folder's record had been reused since (a later sequence number; 180 of them
a live file now). They are real: Windows servicing files (`.cat`, `.mum`, `.manifest`) unpacked in January 2011,
whose folders were deleted, still in the MFT in June and mostly overwritten by October.

## 40. Time zones from the evidence, and the registry (2026-10-21)

The cdexp MCP server's agents, answering NIST's Hacking Case questions, could infer UTC-5 from logs but would not
name the zone without the registry. `cdexp timezone` reads it, and `cdexp reg` reads any key.

- **TimeZoneInformation is not SYSTEMTIME.** Its DaylightStart and StandardStart decode wrongly as SYSTEMTIME ("the
  second Monday of April at 00:00" for a US zone). Compared with the zone's `TZI` value in the SOFTWARE hive (which
  is a SYSTEMTIME), the same rule is stored as the kernel's TIME_FIELDS: Year, Month, Day, Hour, Minute, Second,
  Milliseconds, Weekday, the weekday last. Read that way, all four transitions of both images agree with TZI. Both
  rules fall on Sundays (weekday 0), so the weekday's position rests on the WDK's TIME_FIELDS documentation; a zone
  with a Friday rule would confirm it.
- **Biases are unsigned in the registry** (DaylightBias 4294967236 is -60) and west of UTC; cdexp reports offsets
  east of UTC.
- **Old-format logs (DIRT).** The dirty pages follow the dirty vector padded to 512 bytes: on the Drug Traffic
  laptop's SYSTEM.LOG1, all 40 logged pages matched the (clean) hive at that offset, against 8 of 40 at the fixed
  offset 1024 that regipy's recovery uses. regipy also applies an old log to a clean hive, which on the Hacking Case
  (hive sequence 181, log 180) would write older pages over newer ones.
- **New-format logs (HvLE).** On the Magnet Virtual Summit 2023 image (Windows, January 2023) the SYSTEM hive is
  dirty (sequence numbers 2805 and 2804) and its logs hold entries 3024 to 3059, every one with both Marvin32 hashes
  checking (which confirms the hash layout and the Marvin32 code; it also reproduces seven of SymCrypt's published
  test vectors). They do not continue the hive's sequence. Applied anyway, they make the hive's newest key 14 minutes
  older (17:14:46 to 17:00:40 UTC) without any parse error: they are older than the hive, which Windows evidently
  rewrote since. cdexp applies only entries that follow the hive's secondary sequence number, and reports these.
  regipy's recovery applies every entry it finds.
- **A test fixture that Windows makes is hard to get.** Copies through VSS come out clean (the Registry writer
  flushes hives for a snapshot), and a raw read of a mounted VHD a few seconds after writing showed neither the log
  entries nor the new files' MFT records. The tests use a small hive writer (tests/hivewriter.py), checked by regipy,
  and the real images above.
- **Compared with Windows itself (2026-12-31, Windows 11 x64).** What the note above calls hard can be done from inside Windows:
  write to a hive, call RegFlushKey, then read the clusters of the hive and its logs from the raw volume, by the runs that
  FSCTL_GET_RETRIEVAL_POINTERS gives. Those are the files as a power cut would leave them. RegFlushKey writes to the system: use
  it on a test machine only, never on evidence. In 12 such states cdexp gave what Windows gave: keys, times, classes, value names,
  types and data. Nine hives that the system used were equal too: 434,233 keys and 820,601 values.
- **The newest changes can be only in log entries that do not follow the hive (2026-12-31, Windows 11 build 26200).** Windows writes a
  hive's pages into its file on its own and leaves the sequence numbers as they were. The next flush starts the other log again, over
  its old entries. From then until the hive is unloaded, no entry follows the hive's secondary number. Four test hives did this each
  time. So did hives of a Windows that had run for about two hours: SOFTWARE (8010 and 8009, entries 8055 to 8057) lacked 2 keys,
  showed 2 that were gone, and had 17 old key times; SYSTEM (8612 and 8611, entries 8697 to 8705) had 3 old key times. With all entries
  applied, the names and times were Windows' own. Nothing in the base blocks says that the entries had reached the file. Until this
  day cdexp applied none of them.
  - **The rule.** The logs are newer where they bring a key written after every key of the hive. That the newest key does
    not get older is not enough: a newest key on a page that no log has is still there after a roll back. The Magnet image above fails
    the test, as it must. Only the last run of entries without a gap is applied: after its new entries, a log can still have older ones.
    Where a key that the hive counts cannot be found, before or after, nothing is applied: the lost one can be the newest.
  - **Not known:** a hive and logs copied from a running system at different moments, on a computer whose clock was set back in
    between, can pass the test and be rolled back. The note gives both times.
- **exFAT records a UTC offset per timestamp.** On the NGDC 2012 "Tracy external" drive (Washington DC, July 2012)
  383 timestamps carry +04:00, 47 carry -04:00 and 5 carry +07:00. An exFAT image made on this Mac (macOS 27.0.1, at
  UTC-07:00) explains it: macOS wrote offset byte 0x9C (+07:00) and a local time of UTC+7, so UTC comes out right but
  the zone is mirrored. The +04:00 timestamps are a Mac on Eastern daylight time, the +07:00 ones a Mac on Pacific
  daylight time. That the -04:00 ones come from a writer following the specification (Windows) is not yet checked.

Reported upstream, after running regipy master (c6de929) on the same public hives: its old-format recovery reads
pages from offset 1024 and applies a log to a clean hive, which on the Drug Traffic SYSTEM hive changed 32 sectors
and left a hive that cannot be walked (regipy#355); its new-format recovery, though it now checks sequence order and
hashes (#352), applies entries that do not continue the hive after a warning, which rolls the Magnet hive back 14
minutes (regipy#356).

Results: Hacking Case, Central Standard Time (UTC-6, UTC-5 in effect, the US rules before 2007), the published
answer; Drug Traffic, Pacific Standard Time; Magnet, Eastern Standard Time (UTC-5 in effect in January).

## 41. VMware VMDK (2026-10-21)

The cdexp MCP server opened NGDC 2012 Tracy's `VM.vmdk` with open-inner and found an empty raw disk: cdexp had no VMDK
reader, and nothing said so. VMDKs, AFF, QCOW and VDI files are now named when they cannot be read, and
`cdexp/vmdk.py` reads sparse extents from VMware's "Virtual Disk Format 5.0".

- Tracy's file is monolithicSparse, made by VMware Fusion: 12 GiB in 64 KiB grains, 512 entries a grain table. It
  opens to a 100 MB and an 11.9 GB NTFS volume and a shadow copy from 2012-06-29. libvmdk 20260714 (pyvmdk) read 203
  MiB sampled across the disk the same as cdexp (61 of them unwritten, all zeros).
- The VM's SYSTEM hive says Pacific Standard Time (UTC-7 in effect, key written 2012-06-27), though the scenario
  is set in Washington DC; five of the exFAT drive's timestamps are from a Mac on Pacific daylight time (section 40).
  That the VM was prepared on the West Coast (NPS is in Monterey) is an inference, not checked.
- The tests' writer (tests/vmdkwriter.py) made monolithicSparse and streamOptimized files that libvmdk and cdexp both
  read as the source disk; the first version put the grain tables at the wrong place, and both readers agreed it was
  wrong, which is the point of checking a writer with a second reader.
- A snapshot (delta) disk is refused: its unwritten grains are the parent's, and reading them as zeros would be
  wrong evidence with nothing to show it.

## 42. Windows accounts and network settings (2026-10-21)

The cdexp MCP server's agents asked for a decoded SAM and the adapter in use. `cdexp/winsys.py` decodes them from the
hives, with the same hive discovery and log replay as `timezone`.

- **Hacking Case (Windows XP).** Five accounts; "Mr. Evil" (RID 1003, Administrators) logged on 15 times, last
  2004-08-27 15:08:23 UTC, as CFReDS's answers say. regipy's samparse gives the same times, flags and counts. Both
  adapters (Xircom Ethernet, Compaq WL110 wireless) have `EnableDHCP` 1, no `DhcpIPAddress` and `DhcpServer`
  255.255.255.255, so no lease was recorded; the case's known address, 192.168.1.111, is from Look@LAN's
  `irunin.ini`, not the registry. The lease times there (15:30 and 15:46 UTC, after the last logon at 15:08) are
  shown with a note, not as a lease. The wireless card's interface is in ControlSet001 but not in ControlSet002
  (LastKnownGood): it was added in the last session.
- **NPS 2011 Drug Traffic (Windows 7).** IT153129 in ern.nps.edu, DHCP 172.20.105.86, one domain network profile
  first seen 2011-06-09 and last 2011-08-02 (local time).
- **Magnet Virtual Summit 2023 (Windows 10).** DESKTOP-EU4ENEM, Wi-Fi 192.168.1.19 leased 2023-01-06 16:38 UTC,
  network NETGEAR91 (gateway MAC bc:a5:11:bc:8f:4f) last connected 2023-01-06 09:37 local, which is 14:37 UTC at
  the SYSTEM hive's Eastern Standard Time (UTC-5); the lease obtained two hours later is not explained by these keys
  alone (a renewal while connected would fit, but was not checked). User "borch" (RID 1001) is a Microsoft account whose F value has no logon time
  and a logon count of 0; the raw value was checked, so this is the data, not a decoding error.
- **Value names differ in case between versions** (`Hostname` on XP, `HostName` on Windows 10; `Surname`), so the
  decoder compares value names ignoring case, as Windows does.
- Not seen on a real image yet: Windows 10's per-network subkeys under an interface (none on the Magnet image); the
  decoder reads them as the tests' hives lay them out.

## 43. Phone and tablet time zones (2026-10-21)

The owner asked for the time zone of every device, phones and tablets included. What each image held:

| Device (source) | Zone | Written | Notes |
|---|---|---|---|
| HTC Desire 626 (CFReDS chip-off) | America/New_York | 2018-04-03 13:09 UTC | settings_global.xml (text): auto_time_zone 1 |
| LG K7 (CFReDS) | America/New_York | 1970-03-31 21:55 | clock not set: 842 files dated 1970, the setup wizard's among them, in the same minute |
| Samsung Galaxy S4 (CFReDS) | America/New_York | 2018-11-14 20:56 UTC | settings.db in WAL mode: 753 frames, the database alone differs |
| Samsung Galaxy S2 (CFReDS) | America/New_York | 2000-01-01 02:55 | clock not set (the other default) |
| HTC Desire S, One XL, One Mini (CFReDS) | America/New_York | 2018-02-22, 2018-02-14, 2019-02-12 | One Mini's userdata found only after the EBR fix |
| ZTE Z970 (CFReDS) | America/New_York | 2014-12-30 08:00 UTC | found only after the GPT fix |
| Moto E (CFReDS) | America/New_York | 2015-08-19 06:56 UTC | userdata is F2FS, read since 2026-10-23 (section 73): persist.sys.timezone; settings.db: auto_time_zone 1, auto_time 1 |
| NGDC 2012 carry tablet (Android) | America/New_York | 2012-07-06 14:53 UTC | |
| NGDC 2012 Tracy's iPhone (iOS 5) | America/New_York | 2012-06-06 19:04 UTC | Settings: "New York", timezoneset true |
| NGDC 2012 carry phone | - | - | the image is its FAT SD card only: local times, no zone |
| NPS 2008 iPod classic | - | - | Preferences and clock undocumented, identical in virgin and reboot2 |

The checks behind the anomalies:

- **Three partition tables cdexp misread, each a tool bug.** (1) HTC's MBR chains end with an extended link of start
  0 and length 0; followed, it pointed back to the first EBR, so the chain was called a loop, and the One Mini's
  11.4 GB userdata and the One XL's 9.9 GB FAT32 storage were missing. Linux's msdos.c skips entries of no sectors;
  so does cdexp now. (2) The ZTE Z970's protective MBR entry starts at LBA 0; dissect.volume reads the GPT header
  where that entry starts, found the MBR, and gave up ("maybe 4K sector size"). The header is at LBA 1, where the
  UEFI specification puts it. (3) The iPod classic's sector 0 is an MBR whose first bytes look like a FAT boot sector
  (OEM "MSDOS5.0", label "iPod", both FAT sizes 0), on a disk of 4096-byte sectors; it was read as an empty
  whole-disk FAT. Its entry (type 0x0B at sector 63) holds the FAT32 volume "IPOD": Calendars, Contacts, Notes,
  Recordings, iPod_Control.
- **A stale index.** The iPod's old index (of the misread volume "0") was reused after the fix: indexes now record the
  volume's offset and are rebuilt when it moves.
- **The WAL replay** (`cdexp/sqlitewal.py`) was compared with SQLite reading the same copies itself: identical dumps
  for the S4's and the tablet's settings.db.
- Clocks not set: Android writes the property during setup; both 1970 and 2000 dates are device defaults before
  network time (on the LG K7 auto_time was 1, so the network time came later).

## 44. Volume metadata (2026-10-21)

`cdexp/volmeta.py` reads what each file system records about itself, from its specification (README credits). Each
reader was checked against a volume made by that file system's own formatter with values chosen beforehand
(`tests/fixtures/make-volmeta.sh`): `newfs_msdos -I -v` for FAT12, FAT16 and FAT32 (serial and label),
`newfs_exfat -I -v`, `newfs_udf -v`, `mke2fs -U -L -M`, `xorriso -V -publisher -p -A -sysid` (whose own
`-pvd_info` gave the same dates), and `hdiutil` for HFS+ and APFS, whose UUIDs `diskutil info` reported while
attached. All matched.

- **HFS+ Volume UUID.** HFS+ stores only a 64-bit volume ID (finderInfo[6..7]); the UUID macOS shows is an MD5 name
  UUID of those 8 bytes in the namespace B3E20F39-F292-11D6-97A4-00306543ECAC. Python's `uuid3()` gives a different
  value (it hashes the name as UTF-8 text), so the hash is computed on the raw bytes; the result matched diskutil.
- **Recorded UTC offsets.** UDF timestamps and ISO 9660 dates carry the writer's offset: `newfs_udf` on this Mac wrote
  -07:00 (its zone then), and the Windows 11 VM's UDF fixtures -07:00 as well; mkudffs on Linux wrote +00:00, xorriso
  +00:00. HFS+ keeps its creation date in local time with no offset, so it is shown as recorded.
- **FAT subtype.** Decided by the cluster count (Microsoft's rule, which every driver follows), and the boot sector's
  type string is shown beside it: the string is informational, and a tool or a person can set it to anything.
- **NTFS serial**: read from the boot sector's bytes and shown as `vol` (low 32 bits) and `fsutil` (64 bits) print
  it; not yet compared with Windows' own output on the same volume (TODO).

## 45. Deleted FAT entries (2026-10-21)

dissect.fat skips 0xE5 entries, so FAT volumes had no deleted entries at all. `cdexp/fatdeleted.py` reads them from
each directory's bytes. Windows 11 made and deleted the test volumes (`tests/fixtures/make-fat-*-windows.ps1`):

- **Windows clears FAT32's high cluster word.** The same entry before and after deletion: `A LONGD~1TXT`, cluster high
  1, low 16391, then `0xE5`, high 0, low 16391; the data stayed at cluster 81927. On volumes of more than 65535
  clusters the first cluster is then ambiguous; the file is listed with its candidates and not read. A deleted
  directory is resolved by its own `.` entry, whose 32 bits are untouched (on the same volume: candidates 16427 and
  81963, `.` says 81963).
- **Lazy writes.** The first run deleted files a moment after writing them: their clusters held zeros, the data never
  having left the cache. With `Write-VolumeCache` before deleting, the data was on the volume. Deleted files on real
  evidence can have the same gap.
- **Recursive delete.** `Remove-Item -Recurse` left the entries inside the deleted directory unmarked (first
  characters intact), only the directory's own entry 0xE5.
- **Orphans.** After deleting `Parent folder\Child folder` and creating files, Windows reused the parent's first
  cluster (cluster 4: System Volume Information's data) while `Child folder` (cluster 5) stayed free with its `.`,
  its `..` naming cluster 4 and its deleted file: what `fat-orphans` finds, with `parent` the deleted
  `/Parent folder` whose entry still names cluster 4.
- **Long names.** For a deleted entry the first character is unknown, and about two thirds of the 256 byte values can
  begin an 8.3 name, so a long-name checksum almost always matches *some* first character. The name is tied to the
  entry only when the first character the long name gives (Windows' basis name) produces the checksum; otherwise it
  is shown, flagged as possibly another entry's.
- **CFReDS Data Leakage rm#2** (a 4 GB stick reformatted with one FAT32 partition, FSInfo: 261119 of 261120
  clusters free; read over HTTP). `fat-orphans` found seven directories in free clusters: the tree the MCP server's
  agent had found by reading raw bytes (`design`, `pricing decision`, `progress`, `proposal`, `technical review`
  under cluster 3, 17 files) and a `desktop.ini`. Each file starts with its format's signature where its entry says, and the agent's check
  holds: `diary_#3p.txt` (cluster 25360, 325120 bytes) ends at disk byte 108451328, where its OLE directory ends. The
  entries inside a deleted directory keep their high 16 bits (Windows did not mark them deleted), so only 0xE5
  entries are treated as ambiguous; the first version treated all of them so and read none.
- **UDF, CFReDS Data Leakage rm#3** (a DVD±RW written by Windows, UDF 2.01, integrity open). Its ten deleted folders
  had the same times, the volume's creation time: Windows clears a deleted identifier's address to (0, 0, 0), which is
  partition block 0, the root directory's file entry (unique ID 0), and the reader took that entry's times. A deleted
  identifier with a cleared address, or one whose entry's unique ID differs from the identifier's (ECMA-167 4/14.9.20;
  the FID's ICB carries it, UDF 2.3.4.3), is now listed by name alone. The folders' contents are in earlier
  directory versions left on the disc, which the reader does not walk yet.
- macOS's msdos driver, the other writer tried, writes AppleDouble `._` files beside each file, which took the freed
  clusters in the orphan scenario; its deletions otherwise read the same way.

## 46. diff: moves and deleted entries (2026-10-21)

Checked on an NTFS volume Windows 11 changed between two images (`tests/fixtures/make-ntfs-moves-windows.ps1`):
`Move-Item` of a directory and `Rename-Item` of a file kept their MFT records, so both are matched by record (the
directory once, with its contents compared at the new place). `Copy-Item` then `Remove-Item` gives the copy a new
record and a new creation time, so only `--hash` matches it, and with `--deleted` the original is still in B as a
deleted entry, which counts as the place it left. On FAT and exFAT the index's ref is a directory entry's byte offset,
which a new file in the same slot takes: matching moves by it there would pair unrelated files, so those volumes go
by creation time and size only.

## 47. Deleted exFAT directories (2026-10-21)

The MCP server's agent found the deleted directory `NGDC letterhead` on Digital Corpora's tracy-external 2012-07-16
image and could not list it. Its first cluster, 262255, is the first cluster of `/$RECYCLE.BIN/$RIJCV9H`: moving it to
the Recycle Bin wrote a new entry set there and left the old one deleted, naming the same cluster (its `$IIJCV9H`
record names `F:\NGDC letterhead`, deleted 2012-07-10 16:23:48 UTC). macOS's exFAT driver does the same on a plain
`mv` (`tests/fixtures/make-exfat-deleted-dirs.sh`). The first walk that entered deleted directories let this deleted
entry claim cluster 262255, and the live `$RIJCV9H` was then skipped as a directory loop; deleted directories now keep
their own record of what was walked. A deleted tree is read along its contiguous run, or along the FAT chain it had,
while the allocation bitmap shows its clusters free; on the macOS-made volume the whole tree came back. A fragmented
deleted directory (read through its old FAT chain) has not been checked against a real volume yet.

## 48. Earlier UDF directory versions (2026-10-21)

CFReDS Data Leakage rm#3 is a DVD±RW Windows wrote as UDF 2.01 with a virtual partition (VAT at sector 52511, 422
entries; partition at sector 288). Its current root lists ten deleted folders whose identifiers' addresses are
cleared. A scan of every sector for File Entries (70, tag and CRC checked; 9 of them the VAT's own) found 28 directory
versions: the root's ten, and three or four of each folder's (`design` unique ID 16, `pricing decision` 19, `progress` 24, `proposal`
28, `technical review` 31). The root's versions show the sequence: the five folders made, each renamed to a short name
(`design` to `de`, ...), then all of them deleted. The folders' own versions name 17 files whose File Entries are on
the disc, with long_ad extents in the physical partition (reference 0): `winter_storm.amr` at partition block 39,
volume sector 327, where the MCP server's agent had found its data by hand. One File Entry of
`a_gift_from_you.gif` written while it was being copied names an extent "allocated but not recorded"; its later ones
name two recorded extents, which are used. Hashes of `diary_#3p.txt`, `winter_storm.amr` and the two-extent
`a_gift_from_you.gif` recovered here equal those of the same files recovered from the rm#2 stick by `fat-orphans`.
The VAT's own File Entries (file type 248) are left out.

## 49. FAT times read in the examiner's zone (2026-10-21)

The MCP server's agents saw `fat-orphans` print FAT times with a `Z` and asked for local times. Looking at why, the
index turned FAT's naive datetimes (dissect.fat returns them so: FAT records no zone) into nanoseconds with
`datetime.timestamp()`, which reads a naive datetime in the zone of the machine running the code: on this Mac
(America/Los_Angeles) a FAT time of 12:00 became 19:00Z or 20:00Z, on a UTC machine 12:00Z. The FAT test images had
been written in the same zone as the machine reading them, which hid it. Naive datetimes are now kept as wall clock
(as if UTC), the convention exFAT's offset-less times already followed; the test indexes the Windows-made FAT16 volume
under two zones and compares with the directory entry's own bytes. Every other reader already builds zone-aware
times (HFS+ treats libfshfs's naive ones as UTC, which HFS+ dates are).

## 50. Every time on two clocks (2026-10-21)

The owner asked for every time to be shown both on the clock of the machine or medium it belongs to and in UTC
(`cdexp/zoneofrecord.py`). Windows zones are applied with the rules in the SYSTEM hive's TimeZoneInformation (the nth
weekday of a month at a time, 5 the last), as Windows itself shows times, rather than mapped to a tz database name:
an XP machine kept the pre-2007 US rules, and its own clock followed them. Checked against the tz database for the
Hacking Case's Central rules around the 2004 changes (01:59 and 03:00 on 4 April, the skipped 02:30, the repeated
01:30 on 31 October) and for Sydney's daylight saving across the new year. Windows' Dynamic DST tables (per-year rules
under the SOFTWARE hive's Time Zones key) are not read yet. On the Windows-made FAT16 fixture with the zone set to
America/Los_Angeles (where the VM's clock was), keep.txt's wall-clock 11:24:32 becomes 18:24:32Z, the time the
script ran.

## 51. The Recycle Bin's records (2026-10-21)

The MCP server's agents read the Hacking Case's `INFO2` with `strings` and laid out its 800-byte records by hand.
`cdexp recycle-bin` reads them, and `$I` files, from the files themselves:

- **INFO2 (the Hacking Case, Windows XP).** A 20-byte header whose first field is 5 and fourth the record size (800),
  then four records: ANSI path (260 bytes), record number 1 to 4, drive 2 (C:), deletion FILETIME, size, UTF-16 path
  (520). The items are `Dc1.exe` to `Dc4.exe` beside it, sizes as the records say. The header's second and fifth
  fields (4 and 12,387,902) are neither the record count in any form checked nor the sum of the sizes (12,388,864),
  so they are not interpreted.
- **$I version 1 (NGDC usb-0716, Windows 7, exFAT).** 544 bytes: version, size, FILETIME, 520-byte UTF-16 path. On a
  removable drive the files sit in `$RECYCLE.BIN` itself, no SID folder: `F:\NGDCblank.doc` (48,128 bytes, as its
  `$R` file) and the folder `F:\NGDC letterhead`, deleted 2012-07-10 16:23:48 UTC.
- **$I version 2 (Windows 11, written for this: `tests/fixtures/make-recycle-bin-windows.ps1`).** Version, size,
  FILETIME, a length in characters, the path. Each deletion time is 0.01 to 0.11 s after the moment the script printed
  just before deleting; a folder's size is its contents' (8 bytes: `plan.txt`). Run as SYSTEM (`prlctl exec`), the
  shell's delete-to-bin deleted the files for good instead of recycling them (seen once; why is not established); run
  as the logged-in user it recycled them. The bin folder is then named for that user's SID, so the VHD is not a
  fixture: only its three `$I` files are, which hold no SID.

## 52. Windows XP's wireless networks (2026-10-22)

XP keeps no `NetworkList`: its wireless networks are Wireless Zero Configuration's, one key per wireless interface
under SOFTWARE's `Microsoft\WZCSVC\Parameters\Interfaces`, with the preferred list as `Static#0000`, `Static#0001`,
... and the settings last in use as `ActiveSettings`. Each is a WZC_WLAN_CONFIG (the round 8 ask of the MCP server):

- **Layout, checked on the Hacking Case.** 338 bytes, a Length field of 160, the MAC at 8 (6 bytes), the SSID length
  at 16 and the SSID at 20 (32 bytes), InfrastructureMode at 96 (0 ad hoc, 1 infrastructure, 2 automatic). The key
  fields start at 108, and at 160 there is a DPAPI blob (version 1, then DPAPI's provider GUID
  `df9d8cd0-1501-11d1-8c7a-00c04fc297eb`): `network` reads neither.
- **The SSID length matters.** The Hacking Case's `ActiveSettings` holds `SpeedStreamream` in its 32 bytes with a
  length of 11: the four bytes after the name are left over from some earlier write (which one is not
  established). Reading to the first zero would show them as part of the name.
- **Hacking Case result.** Interface {86FC0C96-...} (the Compaq WL110 card): `Static#0000` SpeedStream, MAC
  00:c0:02:b9:00:78, infrastructure, and `ActiveSettings` the same network; key written 2004-08-27 15:46:19 UTC, one
  second after the card's lease times. The MAC's OUI 00:C0:02 is Sercomm Corporation's (IEEE registry), a
  network-equipment maker, not Compaq's: that fits the MAC being the access point's (BSSID) rather than the card's,
  but no second source on this image confirms it.
- XP keeps no first or last connected times here and no gateway MAC addresses, and `network` says so.

## 53. Windows system summary (2026-10-22)

`cdexp system` on NIST's Hacking Case (SCHARDT.001, read over HTTPS) gives Microsoft Windows XP, version 5.1, build
2600, with no `CSDVersion` value: no service pack, consistent with `BuildLab` 2600.xpclient.010817-1148 (RTM). The
registered owner is Greg Schardt, organization "N/A". `InstallDate` 1092955707 is 2004-08-19 22:48:27 UTC, and
`ControlSet001\Control\Windows` `ShutdownTime` (Select\Current is 1) is 2004-08-27 15:46:33.109 UTC: both match
CFReDS's published answers (5:48:27 PM and 10:46:33 CDT). XP's `CurrentBuild` reads "1.511.1 () (Obsolete data - do
not use)", so the build comes from `CurrentBuildNumber`. Uninstall lists 13 programs with a DisplayName (Cain & Abel
v2.5 beta45, Ethereal 0.10.6, Network Stumbler 0.4.0, Look@LAN 2.50, WinPcap 3.01 alpha, Anonymizer Bar 2.0, 123 Write
All Stored Passwords, ...) and 19 subkeys without one. Install dates there are not one format (WinPcap "08/27/2004",
Microsoft's installers "20040819"), so they are kept as written.

## 54. Windows event logs (2026-10-22)

Fox-IT's EVTX parser is `dissect.eventlog` (`dissect.evtx` does not exist on PyPI); 3.11 is AGPL-3.0-or-later. Its
`Evtx` reads every whole 64 KiB chunk whatever the file header's chunk count says (good for dirty logs), but it
checks neither CRC32, skips a record whose size and trailing size copy differ without saying so, stops a chunk at the
first record it cannot decode, ignores a partial last chunk, and gives times as datetimes (microseconds: the
FILETIME's last digit is lost). cdexp drives its `ElfChnk` chunk by chunk itself: header CRC = crc32(chunk[0:120] +
chunk[128:512]), records CRC = crc32(chunk[512:free_space_offset]), file header CRC = crc32(header[0:120]), and a
walk of the record headers (0x2A2A, size) counts records that were not decoded. Zero-padding a cut-off chunk to 64
KiB lets its whole records decode, as templates are only referenced backwards within a chunk. Checked on
dissect.eventlog's own `TestLogX.evtx` (5 events Windows wrote) and on damaged, extended and truncated copies. A
Windows 11 fixture (`tests/fixtures/make-evtx-windows.ps1`, a log of its own, written and removed) is still to be
made in the test VM.

## 55. USB devices on the Data Leakage PC (2026-10-22)

`cdexp usb` on CFReDS's Data Leakage PC (Windows 7): two SanDisk Cruzer Fit sticks, 4C530012450531101593 and
4C530012550531106501 (USB 0781:5571), first installed 2015-03-23 18:31:11 and 2015-03-24 13:58:33 UTC by their
property 0064 and 0065 FILETIMEs, which Windows 7 keeps as `00000064\00000000` subkeys with a `Data` value (no 0066 or
0067). setupapi.dev.log puts their first installs at 14:31:10.593 and 09:58:32.859 local, four hours earlier: the
machine's Eastern daylight time. EMDMgmt names "Authorized USB" (5C75-4D3E) and "IAMAN $_@" twice (9E6A-5B82, then
B4D8-5399, which is the serial of rm#2's current FAT32). Its keys start with a 6-character code ending in `__`
(`JOJ___`, `TO_B__`), not a device path, so the label is read after it, whole (it may hold `_`). MountedDevices
records E: by MBR disk signature e221034c with the partition at 65536; rm#2's own first sector holds 4c 03 21 e2 at
byte 440 and its E01 records media serial 4C530012550531106501, so E:, mounted by informant (MountPoints2, last
2015-03-24 21:02:33 UTC), was rm#2. Another volume, signature e22103d8 with a partition at 16384, informant mounted at
13:38:00; it may be rm#2 before its repartitioning (its earlier FAT32 sat at 16384), but nothing here ties it to a
device, so that stays open.

## 56. Deleted files on the OSDFCon 2019 webserver, from the ext4 journal (2026-10-22)

`cdexp ext-deleted` and `ext-journal` on the OSDFCon 2019 webserver (Ubuntu 14.04, ext4 on LVM,
`lvm:VulnOSv2-vg/root`). The volume was imaged without a clean unmount: its 128 MiB journal holds 3,635
transactions (3,618 intact) from 2016-04-03 up to the acquisition, and every one from sequence 35668 onwards (the
attack day, 2019-10-05, 09:41 to 11:32) is still in the log. There are 15,551 deleted inodes (12,462 files, 2,739
symlinks, 350 directories), 24 of them deleted on the attack day. ext4 zeroed the extents of 10,752; the journal
holds an earlier copy giving the data of 1,763. For 1,737 of those, every block is free now; for 8, some or all
are in use again. Another 2,163 hold their data inline (mostly symlinks). Deleted names come back from journalled
directory blocks, live then and in rec_len slack:
- `/tmp`: `37292.c` (Exploit-DB 37292, CVE-2015-1328, the overlayfs local root), `ofs-lib.c`, `ofs-lib.so`, gcc
  temporaries, and an inline symlink to `(overlay-whiteout)` (the exploit, built at about 11:05);
- `/etc`: `.passwd.swp` (passwd edited at 11:14);
- `/root`: `.flag.txt.swx` and `.viminfo.tmp` (flag.txt edited at 11:17).

The exploit's own data is not recoverable. Its inode numbers were reused for later temporary files, so the journal's
copies of those slots are of other files, with a different generation. For the same reason a row's `names` can list
several files that held the same inode number at different times: the sequences in each name say when.

## 57. Outlook mail on the Data Leakage PC (2026-10-22)

`cdexp mail` (libpff, in a separate process) on CFReDS's Data Leakage PC: informant's
`iaman.informant@nist.gov.ost` (16 MiB, Outlook 2013 with Exchange Online) holds 14 messages, from 23 to 24 March 2015.
Inbox holds 5, all from spy (spy.conspirator@nist.gov). Sent Items holds 2 replies. Deleted Items holds 4: one
from spy and three of informant's replies, the last "Done" at 21:05 UTC on 24 March. Sync Issues holds 3. Received
mail has its transport headers, so From, To and Date are given. Sent mail has none; its recipients come from the
recipient table, as Exchange (X.500) addresses. libpff finds no orphan items in this OST.

## 58. Internet Explorer's index.dat on the Hacking Case (2026-10-22)

`browser-history` on the CFReDS Hacking Case (Windows XP, Mr. Evil): nine History.IE5 index.dat files (Mr. Evil's,
SYSTEM's, the default profiles'), 194 events. Nine other index.dat files (Content.IE5's caches, Cookies, the help
center's offline cache) are not history and are counted in a note. The layout was checked against the bytes: the
header's file size (0x1C), block count (0x24) and allocated count (0x28), and the bitmap from 0x250, whose set bits
equal the allocated count in all three files examined (230, 82 and 2,459). URL records sit in 128-byte blocks from
0x4000. Their URL offset is at 0x34, the hit count at 0x54, and the data area at 0x44/0x48. The data holds the title
as property 0x10, VT_LPWSTR, after 16 bytes: 59 of the 84 records in Mr. Evil's main file have one.

The two FILETIMEs differ by file:
- **Main file:** 0x10 and 0x08 are equal, and give the visit in UTC.
- **Daily MSHist01 files:** 0x10 is UTC and 0x08 is exactly 5 hours earlier in every record. That is local time:
  the registry's zone is Central, UTC-05:00 in daylight time.
- **Weekly MSHist012004081620040823:** 0x10 is the same for all 41 records (2004-08-25T15:25:04.795Z, when the
  file was written). 0x08 is the visit in local time: for 27 of them, 0x08 plus 5 hours is the main file's UTC
  time for the same URL. So a weekly record gets no UTC time, only its local one.

Search terms from URLs: MSN Search's "hacking" and "download rencode buddy" (2004-08-20) and Google's "who am i" and
"what is my ip" (2004-08-25).

## 59. Shell items on the Data Leakage PC: a zip that is a presentation, and a search of the USB drive (2026-10-22)

informant's shellbags (UsrClass.dat) named 49 items `<UNKNOWN ...>` or `<USERS_PROPERTY_VIEW ...>`.

- **Items inside `winter_whether_advisory.zip`** (on `D:\de` and on `E:\Secret Project Data\design`) share a
  layout whose third byte is 0x34, 0x00 or 0x1a, so it is no class type. 0x50 is always `ff ff 00 00`. 0x54 and
  0x58 are the character counts of the name and of its path inside the zip, and the two UTF-16 strings follow from
  0x5C, each ended by a NUL. 0x20 is a byte count before a UTF-16 date string, "N/A" in all three. The names are
  `ppt`, `ppt/slides` and `ppt/slideMasters`: the folders of a PowerPoint (OOXML) file. The "zip" is a presentation
  with its extension changed, and informant browsed into its slides in Explorer.
- **Library folders:** a library is named by its KNOWNFOLDERID (Microsoft's list). A folder inside one has a 2-byte
  identifier and the data signature 0x10141981; its name is property 10 of FMTID_Storage in its property store
  ("Sample Videos", "Custom Office Templates").
- **Search view:** the root of three Recent shortcuts (`secret`, `[secret_project]_proposal`,
  `[secret_project]_design_concept`) is a saved search's results view (signature 0x23A3DFD5). Its caption, "Search
  Results in Authorized USB (E:)", follows the GUID {7FDE1A1E-8B31-49A5-93B8-6BE14CFA4943}, 12 bytes of 0xFF, a zero
  and a one, as a character count and UTF-16. informant opened these files from a search of the USB drive. The
  shortcuts' link info gives the files as `E:\RM#1\Secret Project Data\...`.

Still unnamed: control panel items and the `<CDBURN>` items (a CD-burning folder on D:).

## 60. Thunderbird mail on the 2012 NGDC USB drive's VM (2026-10-22)

usb-0716 (Digital Corpora's 2012 NGDC scenario, tracy-external, 2012-07-16) holds an 8.1 GB `VM.vmdk`. Inside it,
on volume 1, Coral's Thunderbird profile keeps `Mail/pop3.live.com/Inbox` (23.5 MB), `Sent` and `Drafts`, each an
mbox beside its `.msf` index; Trash and the Local Folders are empty. `cdexp mail -v 1 inner:...#/VM.vmdk` gives 29
messages: 19 in Inbox from 2012-06-19 to 2012-07-09 (9 from Perry Patsum, perrypatsum@yahoo.com, the first with
Crazydave1.mp3 attached; 8 from m57.biz addresses; one each from Pat TeeSumTwelve and Tracy Sumtwelve), 6 sent and 4 in
Drafts. All four drafts carry X-Mozilla-Status 0x0009 (read, and 0x0008 expunged): earlier
versions of Coral's drafts to Perry ("Re: Whats going on" on 28 June, "Some good news" twice on 2 July, "Some things
for you" on 9 July), deleted when replaced or sent but still in the file, as the folder was never compacted.

## 61. Outlook Express on the Hacking Case (2026-10-22)

Mr. Evil's identity folder holds 28 `.dbx` files: Folders.dbx, Inbox, Outbox, Deleted Items, Offline and 23
newsgroups. Their layout, read off the bytes (no documentation was followed field by field):

- **Header:** the file starts with CF AD 12 FE and the class ID {6F74FDC5-...} (messages) or {6F74FDC6-...}
  (Folders.dbx), and objects start after 0x24BC, each with its own file offset first. The item count and index
  pointer that published notes place at 0xC4 and 0xE4 are zero in all four files examined.
- **Live index record:** offset, body length, a 16-bit zero, the entry count, a change counter, 4-byte entries (an
  ID with 0x80 when the 24-bit value is the property itself, else an offset into the data after the entries). In
  Deleted Items' only record: 0x00 = 2, 0x04 = 0xEAD4 (the message's first block), 0x11 = 10,139 (its size), and
  0x02 and 0x12 the created and received FILETIMEs.
- **Live message block:** offset, 0x200, the data length, then the next block's offset and up to 0x200 bytes of the
  message: 19 full blocks and one of 0x19B make the Welcome message's 10,139 bytes.
- **Freed objects:** freeing writes length + 0x14 over the zero and count, and free-list links over the following
  bytes. Rejoined, the Inbox's 22 freed blocks lose exactly 4 bytes at each join ("<font c" + "lass=",
  "<td " + "vali" + "gn"). The Inbox's three freed records are copies of the Welcome message, moved to Deleted Items.
- **Newsgroups:** alt.2600.hackerz holds 172 live and 491 freed records, the freed ones mostly older copies, as
  Outlook Express rewrites a record when its flags change. Freed entries are read in rising order from the third,
  with rising data offsets (the second entry is lost to a link). Required that way, all 491 decode to a 2004 date
  and a subject; without the offset rule one Inbox copy read eight bytes off (a year-8998 date).

Across the 27 message folders: 2,035 messages, 694 deleted or moved (their Message-IDs on no live record), 34 with
their text; three texts in alt.2600.hackerz have no record at all ("How to hack hotmail" and two replies).

## 62. A phone's folders in the Windows 10 desktop's shellbags (2026-10-22)

John Doe's UsrClass.dat (Africa DFIR CTF 2021, week 1) names a phone by a delegate item, then MTP items. The volume
item (signature 0x10312005) has four 32-bit character counts from 0x26 and UTF-16 strings from 0x36: "Internal
storage", "SID-{10001,,22687535104}", "Generic hierarchical", then 7 GUID strings. A file entry (0x07192006) has three
counts from 0x3E and strings from 0x4A: the name, the name shown, and an object ID ("Camera", "Camera",
"{608B15B9-1FD7-B73A-0000-000000000000}"). Its two FILETIMEs, at 0x1A and 0x22: in all four entries the first is the
earlier (2020-05-24 and -25, or a value near 1970, which is no time), and the second falls on 2021-04-29, the day
before the image's date. dissect.target's struct calls the first the modification time; read that way, every folder
was modified before it was created. They are read as created, then modified. That rests on this one image.

## 63. Years for the OSDFCon webserver's syslog lines (2026-10-22)

The webserver's `/var/log/syslog` and `auth.log` were never rotated: both run from 2016-04-03 to 2019-10-05, and
the classic syslog lines carry neither year nor zone. The zone is Europe/Brussels (`/etc/timezone`). Counting years
back from the files' last-write time (2019-10-05) puts every line in 2019, the April and May 2016 lines too. wtmp
records 36 boots with full UTC times (2016-04-03 to 2016-05-04, then 2019-10-05T09:41:55Z), and syslog has 37 rsyslog
start lines. Converted to Brussels time, each boot falls within seconds of a start line on the same day: the start
at "Oct  5 11:41:52" is the 2019 boot (09:41:55 UTC, 11:41:55 CEST), and the line before it, "May  4 19:37:44", the
last of 2016. syslog's lines split 18,329 in 2016 and 1,537 in 2019. auth.log has no rsyslog lines; its lines next to
a boot (systemd-logind's "New seat seat0." a second after rsyslog, sshd's "Server listening" at 11:41:55) give 711 in
2016 and 1,642 in 2019.

## 64. Renamed documents in the Data Leakage PC's shadow copy, and its disc burns (2026-10-23)

The PC's Recycle Bin is empty on the live volume; its shadow copy (`1@vss1`, made 2015-03-25 14:57:27 UTC) still
holds four `$R` folders. In them are 17 Office documents renamed to hide them (`a_gift_from_you.gif`,
`landscape.png`, `my_favorite_movies.7z`, `super_bowl.avi`, `winter_storm.amr`, `my_friends.svg`,
`new_year_calendar.one`, `my_favorite_cars.db`, `diary_#1d.txt` to `diary_#3p.txt` and others): 10 OOXML packages and
7 OLE files, every one titled "[secret_project]_..." and written by "company". Selection by extension found none of
them. Six of the seven OLE files also defeated dissect.ole 3.x: their headers give the mini FAT start as ENDOFCHAIN
with a count of 0, and every stream, SummaryInformation too, is at least the 4096-byte cutoff (padded), so the file
has no mini stream at all, which [MS-CFB] allows. dissect.ole's constructor reads the mini FAT as a chain anyway: it
starts at sector 0xFFFFFFFE, asks the FAT for that sector's entry, takes the index (past 108) to the DIFAT, finds
none, and raises "DIF ENDOFCHAIN reached before table found". The seventh file, `diary_#3d.txt`, has a one-sector
mini FAT and opens. A walk of each file's FAT, DIFAT and directory found every chain intact. cdexp's own reader
returns the same streams as dissect.ole for `diary_#3d.txt`, and reads the other six (two of them, the .avi and
.amr, take 157 and 222 FAT sectors, so their FAT goes through the DIFAT). `doc-meta --by-content` reads all 17.

NIST's answers (leakage-answers.pdf, Q32 and Q33) name System event ID 113 (cdrom) for mastered burns and time four
of them on 2015-03-24 at 15:47:47, 15:56:11, 16:24:46 and 16:41:21 local (EDT). The PC's System.evtx has no 113
records; at exactly those times (19:47:47, 19:56:11, 20:24:46, 20:41:21 UTC) it has four cdrom events with ID 133
(records 1412, 1416, 1425, 1428, `\Device\CdRom0`). The record's binary data is the driver's IO_ERROR_LOG_PACKET,
whose ErrorCode is 0x40040085: informational, facility 4 (I/O), code 133. The key's 113 does not match the image; a
search for 113 finds nothing. (The cdexp MCP server's round 19 agent searched for 113, found none, and said so.)

## 65. Deleted messages in the Data Leakage PC's OST (2026-10-23)

informant's OST (`iaman.informant@nist.gov.ost`, 16 MiB) has the header `!BDN`, client `SO`, version 36: Outlook
2013's offline store, with 4 KiB pages and blocks compressed with zlib. libpff (libpff-python 20260926) lists 14
messages and no orphan items, and this build's Python binding has no item recovery. The subject "It's me" appears
nowhere in the raw bytes, in any encoding: the blocks are compressed. 181 zlib streams start in the file, 180 of them
on a 64-byte boundary. Inflated, they are heaps-on-node ([MS-PST] 2.3.1: signature 0xEC) holding property contexts
(0xBC) or table contexts (0x7C); 174 more such heaps are stored uncompressed; the header's bCryptMethod is 0. The
property contexts with a message class are 50, 31 of them Outlook's hidden items (IPM.Configuration.*,
IPM.Microsoft.*, rules). Of the 19 others, those whose subject and creation or submit time match no live message
are four: "It's me" (IPM.Note, sender iaman, To "spy", created 2015-03-23 20:32:59, submitted 20:38:47 UTC; its
body is in a subnode the block does not lead to), "Watch out!" (from spy.conspirator@nist.gov, To "iaman",
submitted 2015-03-24 19:32:42, its whole text in the block: "USB device may be easily detected. So, try another
method."), "RE: Good job, buddy." (iaman to spy, submitted 2015-03-23 19:19:22; the live message with that
subject is spy's, at 19:20:41) and "RE: Last request" (iaman to spy, submitted 2015-03-24 13:30:10; the live one,
in Deleted Items, was submitted at 13:35:10: informant replied twice). The live "RE: It's me" quotes the original's
text. Sent messages keep their sender only as an Exchange DN; recipient rows elsewhere in the store pair each DN
with its SMTP address, which is how the recovered messages' senders are named.

## 66. The Data Leakage PC's Windows Search index (2026-10-23)

`Windows.edb` (40 MiB, ESE, page size 32 KiB, header state 2: Windows Search was running) has `SystemIndex_0A`, 378
columns, 464 records: 364 files and folders, 48 Outlook items (`mapi15`), 47 Internet Explorer history entries, 3
offline-files roots and 2 Sticky Notes. dissect.database names the columns by property. Dates are 8-byte big-endian
FILETIMEs (the index's `System_DateModified` of `Get Windows Live.url`, 2015-03-23 17:27:34, and its size, 133, are
the file's own, by `stat`). `System_Search_AutoSummary` is scrambled: XORed with bytes of `0x05000113 ^ length` and
the byte's index, as libesedb's `esedbtools/windows_search.c` does it; decoded, its first byte was 1 (98 values, 8-bit
text), 3 (9: XPRESS Huffman after a 16-bit size, then 8-bit text), 0 (5: UTF-16 in [count][high][lows] runs; a
`01 20 19` run is U+2019) and 2 (1: Huffman, then runs). The 8-bit text is Windows-1252 ("Umm….." would have a
control character as Latin-1). 113 items have text. Among the Outlook items, `Inbox/RE: Last request` from spy, sent
2015-03-24 13:33:45 UTC: "No problem. U can directly deliver storage devices that stored it.", which NIST's answers
place only here; and two `Sent Items/RE: Last request` from informant, at 13:30:10 ("Stop it! It is very hard to
transfer all data over the internet!") and 13:35:10 ("This is the last time.."), the first of which the OST keeps
only in its unused space (65). Windows 10's index (the Africa DFIR 2021 desktop, 8 MiB, 677 records) is
`SystemIndex_PropertyStore`, its columns named with the property ID in front (`4447-System_ItemPathDisplay`), its
dates and sizes little-endian (`desktop.ini`'s 504 bytes and 2021-04-25 17:57:46 as `stat` gives them) and its text
plain.

## 67. A deleted OST message's body and recipients, through stale node pages (2026-10-23)

The four messages section 65 recovers had no recipients, attachments or HTML body: those are in subnode blocks
their property block does not lead to. In the OST (version 36), each block ends with a 24-byte footer (stored size,
signature, CRC, BID, 2, inflated size, zero; libpff's format document), in 512-byte steps: a scan of every 512-byte
boundary finds 492 blocks, among them the "It's me" property block at 0x61000, BID 0x4b70 (1,050 bytes stored, 2,780
inflated, as its zlib stream gives). The node B-tree's 4 KiB pages (type 0x81 at offset 4072) are written anew on each
change, and 21 leaf-page copies remain: five of them hold the entry nid 0x2015e4, bidData 0x4b70, bidSub 0x4b36,
parent 0x21c2. Block 0x4b36 is the message's subnode list: the recipient table (0x692), an HTML body (nid 0x847f,
2,206 bytes) and two tables of node type 0x16, which [MS-PST] does not name. Its recipient table's rows are 118 bytes
(rgib[TCI_bm] is the row size; the cell-existence bitmap runs from rgib[TCI_1b]). Three of the four recovered
messages' chains are whole: "It's me" (Sent Items, by the folder ID libpff gives the live folder), "RE: Last request"
of 13:30 (Deleted Items) and "Watch out!" (Inbox), each with its recipient's SMTP address and body; "RE: Good job,
buddy." names subnode block 0x3d6e, which is gone (the search index, 66, names its attachment, space_and_earth.mp4).

## 68. Explorer's most-recently-used lists (2026-10-23)

informant's NTUSER.DAT on the Data Leakage PC, read by `explorer`: WordWheelQuery holds one search, "secret" (key
written 2015-03-23 18:40:17 UTC). RunMRU holds `\\10.11.11.128\secured_drive` (the most recent, key written 20:23:28)
and `cmd`. RecentDocs lists 15 entries, the resignation letter (.docx, then .xps) most recent at 2015-03-25
15:29:08, and "BD-RE Drive (D:) IAMAN CD" and "BD-RE Drive (D:)" among its folders. OpenSavePidlMRU has the letter's
.xps and .docx and three downloads (ccsetup504.exe, Eraser 6.2.0.2962.exe, IE11). CD Burning: DefaultToMastered 0
(burn like a USB flash drive) and a CD Recorder Drive volume GUID, the key written 2015-03-24 20:53:16; which value
was written then, the key's time cannot say.

## 69. Sticky Notes (2026-10-23)

informant's StickyNotes.snt on the Data Leakage PC is 4 KiB: a Version stream (2), a Metafile, and one note storage,
`ccbb72fb-d253-11e4-b` (the name cut at 20 characters; the Metafile holds the same 20), with streams 0 (490 bytes of
RTF, Segoe Print), 1 (10 bytes) and 3 (the text in UTF-16): "Tomorrow... / Everything will be OK...". The storage's
directory entry: created 2015-03-24 18:31:17.026, modified 18:31:17.058 UTC; the root's modified 18:31:59.463. The ID
is a version 1 UUID; its time field gives 18:30:08.691 UTC, and the Metafile holds a SYSTEMTIME of 18:30:09.566, 0.9 s
later: the note was most likely made then and saved 68 s later. The Metafile's other fields are not documented, and
not read. dissect.ole's listing of the root also showed the note's three streams there; the directory entries do not
(the root's tree holds Version, Metafile and the storage), so `cfb.Compound` walks each storage's own tree. The file
holds one RTF body, the live note's; nothing deleted. The Africa DFIR 2021 Windows 10 image has no Sticky Notes file,
so `plum.sqlite` is not read: no real one to check against.

## 70. Google Drive on the Data Leakage PC (2026-10-23)

informant's `AppData/Local/Google/Drive/user_default` holds a live sync_log.log (2,171 lines) and, deleted,
snapshot.db, sync_config.db and their -wal and -shm files. The log says why: "Sign out remove token success" at
2015-03-25 11:22:47 -0400, then "Deleting file:" for each of the six (11:22:48.878), the time the MFT gives their
change (15:22:48.85 UTC). Both databases were written over since: snapshot.db's first cluster now begins with
`SCCA` (a Prefetch file), sync_config.db's with an LNK header. Their -wal files are intact: snapshot.db-wal holds 32
frames of 1,024-byte pages (all 20 pages of the database, over 6 commits), sync_config.db-wal 4. No commit gives a
database SQLite opens: at the last the schema is empty (sign-out dropped the tables), and before it pages are
missing. Read page by page, the frames hold the rows the sign-out deleted: in page 2's frame 15, a leaf page with no
cells left, the cloud_entry row of do_u_wanna_build_a_snow_man.mp3 (doc_id 0Bz0ye6gXtiZaVl8yVU5mWHlGbWc, 6,844,294
bytes, MD5 2c4553f9..., shared 1), whose header and values are whole; happy_holiday.jpg's lost its first four bytes
to a free-block header, with its header length, and is not read, though the log names its doc_id
(0Bz0ye6gXtiZaakx6d3R3c0JmM1U). local_entry, mapping and local_relations rows tie the mp3 to file ID
1125899906846942, which is 2^50 + 4318: MFT entry 4318, sequence 4, now a Chrome cache file at sequence 17. The
sync folder's file ID, 844424930207017 (3 << 48 | 75049), is MFT entry 75049 at sequence 3, `/Users/informant/
Google Drive` today. The log's events: sign-in 20:05:32 UTC; both files created in the folder at 20:32:35, uploaded
at 20:32:45; shared from the context menu at 20:34:07 and 20:34:28; deleted at 20:42:16 and so from Drive at
20:42:20 and 20:42:22. Its SQLite library had secure_delete off; the Python build here has it on, and the tests
turn it off to write the same kind of file.

## 71. Searching an ext volume's free space over the network (2026-10-23)

The MCP server's Linux agent looked for a deleted file's string by reading the OSDFCon 2019 webserver's whole root
volume (32.8 GB) at 0.93 MB/s. That volume (an LVM logical volume, 30.5 GB, ext4, 4 KiB blocks) has 28.9 GB free by
its block bitmaps, in 3,959 runs; 197 of its block groups were never written (BLOCK_UNINIT). So reading free space
only saves 7% here: what decides the time is what the E01 stores. The 925,961 32 KiB chunks behind the free space
are stored in 293 MiB, and 902,441 of them in 128 bytes or less, which is what deflate makes of a chunk of zeros.
`free-search` read the free space in 64 MiB windows, each prefetched (the E01's chunks behind them, per segment, in
parallel): the first 512 MiB, holding most of the old data, at 1.3 to 1.7 MiB/s (archive.org's rate for chunks
stored nearly whole), the rest at up to 49 MiB/s, all of it in 798 s, the cache growing by 655 MB. `vulnosadmin`
gives 301 hits in free blocks, among them older copies of /etc/passwd and /etc/gshadow.

## 72. An earlier time zone left in a registry value's cell (2026-10-23)

The Africa DFIR 2021 Windows 10 image's SYSTEM hive says UTC (ControlSet001\Control\TimeZoneInformation, written
2021-04-30 00:17:36 UTC); the hive has one control set, its primary file and its logs say the same, and
System32/config/RegBack is empty. The cdexp MCP server's agent inferred from logs that the machine had been at
UTC-7. The hive's bytes hold one other zone name, "fic Standard Time", in TimeZoneKeyName's own data cell: a 48-byte
allocated cell that begins "UTC\0" (8 bytes) and goes on "fic Standard Time\0". Windows rewrote the value in place:
the old one was 21 characters ("Pacific Standard Time" fills the cell's 44 bytes with its terminator), the new one's
8 bytes covered its first 4. Of the installation's own zones (SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time
Zones), the names ending "fic Standard Time" are Pacific, West Pacific and Central Pacific Standard Time; only
Pacific is 21 characters. Its TZI: UTC-08:00, daylight UTC-07:00, which an April date would be in. The SYSTEM.LOG1
and .LOG2 files hold the same fragment, in their copies of that cell.

## 73. ReiserFS and F2FS images Linux wrote (2026-10-23)

No Python reader of either format with a usable licence was found (dissect.f2fs on PyPI is a 0.0 placeholder), so
both readers were written from the format descriptions, and checked on images Linux itself wrote: a Debian 12
container (aarch64 on this Mac) boots Debian's 6.1 kernel under QEMU without KVM, with a busybox initramfs that loads
the file system's module (and, for F2FS, the compressors `modprobe --show-depends` names), mounts the image mkfs
made, writes the files, prints each file's SHA-256 and link target on the console, and powers off. Building the
tools into a local image once (`cdexp-reiserfs`, `cdexp-linuxfs`) brought a run from 26 minutes to under one.
Findings: ReiserFS 3.6 read identically (305 files) at once; Linux 6.1 refuses mkreiserfs 3.6.27's 3.5 format
("invalid format found in block": the root directory item is 35 bytes for 2 entries, and a later directory check
seems to want 24 per entry; not confirmed in the kernel's source), so 3.5 needs an older kernel. F2FS read
identically (306 files, both images) once the checkpoint's checksum offset was taken from offset 164 (it had been read
from 168, elapsed_time). Damaging the checkpoint, NAT and node blocks a clean read uses (24 seeds, up to 200 bytes)
lost no entries silently: the two seeds that lost data named it. On a real phone, the CFReDS Moto E chip-off's 5 GiB
userdata (read from NIST's bucket by range requests, GET only): its /data folders list, and `timezone` reads
America/New_York, written 2015-08-19 06:56:25 UTC, with settings.db's auto_time_zone and auto_time both 1 (the
network). Indexing it over the network took 7 minutes. `f2fs-deleted` (14.5 minutes over the network) found 11,737
deleted files in older inode copies: 4,764 whose node ID is free and 6,973 whose node ID is another file's now. Most
are Android's atomic rewrites (packages.xml, package-restrictions.xml, sync and job state: each written to a new
inode and renamed over the old, so every earlier version is a deleted inode), many held whole inline in the copy (an
app's shared preferences XML among them); 31 name blocks a live file holds now, and 47 lost part of their data to
nodes since freed or reused. The newest are dated 2018-02-21, so the phone was in use until then, though its zone
setting was written in 2015.

## 74. AFF images and their E01 twins (2026-10-23)

Digital Corpora holds eight AFF files among its drive images (listing its public bucket); NPS made several of them
alongside an E01 of the same disk, which makes a byte-for-byte check possible. `ntfs1-gen0.aff` and
`ntfs1-gen1.aff` (aimage, afflib 3.2.4, a 492.6 MiB USB drive in 1,024-byte sectors) and `ipod_nano_virgin.aff`
(aimage, afflib 3.0.6, 7.4 GiB in 4,096-byte sectors, 474 pages) read identically to their E01s, and match their own
stored MD5 and SHA-256 (and SHA-1). Pages seen: zlib-compressed (argument 0x1) and all-zero (0x33: compressed, the
"maximum" bit, method 3; the data is the page's length). `ubnist1.gen0.aff` was made by afconvert from three raw
images (afflib 3.3.4: MD5 and SHA-1, no SHA-256) and opens over HTTPS. `ipod_classic_160gb_reboot1.aff` holds 60.9
GiB of a 160 GB iPod, records 163,840 bad sectors and stores no hashes. `seed1.aff` is encrypted (every segment
named `.../aes256`): refused by name, as no passphrase is published beside it.

The commit security review found two ways a small file could cost much: a missing-page list built one entry per
page of a declared size (a 2 ** 33-byte declaration in 512-byte pages took 555 MiB) and an LZMA page whose header
asks for a 1.5 GiB dictionary (a 2 GiB peak). Missing pages are ranges now, and the decoder's memory is held to the
page size plus 64 MiB.

## 75. EROFS images Linux read back (2026-10-23)

No Python reader of EROFS exists (none on PyPI). `erofs.py` was written from the format's description and checked
on four images mkfs.erofs 1.5 built from one folder (uncompressed with inline tails, LZ4HC with compact indexes,
chunk-based, and LZ4 with full indexes), each mounted read-only by Linux 6.1's erofs module under QEMU, which listed
every file's SHA-256: the four listings are identical, and so is what `erofs.py` reads. The flat and chunk-based
images read correctly at once; the compressed one did once a compact index pack's base address was read as the
block before its first head (the first head is at base + 1), which the data showed: big.bin's LZ4 stream starts at
block 1 while its pack's base is 0.

## 76. Flushing hives on a live Windows 11 (2026-10-23)

The owner asked for a live-response helper that flushes the registry before imaging (with a spoliation warning: it
writes to the system). Run as SYSTEM on a Windows 11 build 26200 test VM, two things the obvious code got wrong:
`hivelist`'s values end in a NUL, which made every path fail silently and garbled the console listing; and
`RegFlushKey` on SAM failed with "access denied" through a handle opened read-only or read and set-value, and
through a backup-privilege open, but worked through one opened with create-subkey access too (nothing is created).
With both fixed, all ten loaded hives flushed. `SYSTEM.LOG1` grew from 20,480 to 163,840 bytes while its last write
time stayed where it was: a flush shows in the logs' sizes, not in their timestamps.

## 77. ReFS 3.x truncates a file before deleting it (2026-10-23)

An open question since 1.x's truncation was found (section on deleted 1.x files): does 3.x do the same? On a
Windows 11 test VM (build 26200), a ReFS 3.14 Dev Drive in a dynamic VHDX held keep.txt, a 1 MiB big.bin and a
100-byte small.txt; the two were flushed, then deleted. The deleted big.bin's record says 0 bytes in its data stream
and still holds its 3 extents; the directory entry still says 1,048,576 bytes; the data is on disk. So 3.14 truncates
too, but unlike 1.x the runs stay in the record rather than only in slack. `cat` read nothing before (the stream's 0
bytes were believed); now the file is read with its extents and the entry's size, byte for byte (SHA-256 checked),
and `stat` says it was rebuilt. small.txt, held in its record, needed nothing. Our earlier 3.x test volumes never
showed this because the deleted records they recovered from were copies written before the truncation.

## 78. What the ReFS log holds of a file it alone knows (2026-10-23)

The Dev Drive fixture's last checkpoint predates `/dev.txt` (22 bytes; its SHA-256 recorded when it was written),
so the tree is empty and only the metadata log knows the file. Every logged entry after the checkpoint was searched
for any 22-byte run with that hash, and the 13 clusters the file's own entries could name were read: the bytes are
in none of them. The log holds the insert of its name (an empty record), the row updates in its own table and two
"update data with root" entries, none with the data. One of those row updates, a 40-byte value, holds the data
stream's size at +0x10 and valid length at +0x18: 22 and 22. Checked on the other ReFS 3.14 volumes: on the 2025
test volume the last such row matches the live size of 2,006 of the 2,008 files still there, on the EFS volume all
3; on 3.7 the one such row did not match, and 3.4 logs none. So `mlog` now reports that size on 3.14 and later, and
a replay can restore a log-only file's name, times and size but not its contents.

## 79. check-times with no log left: what the records alone say (2026-10-23)

The cdexp MCP server asked for checks that need no change journal or `$LogFile`, naming two: times before the
volume's own creation, and both copies of the times at whole seconds. Measured on the Data Leakage PC's Windows 7
system volume (80,101 live files with `$FILE_NAME` times): 78,559 have a `$SI` created time more than a day before the
`$MFT`'s own, and 14,096 a `$FILE_NAME` created time, because setup and copies keep files' times and the clock was set
back at setup. That check would flag nearly everything, so it is not made. All eight times at whole seconds: none
(all four `$FILE_NAME` times whole: none). The test volume's SetMace-style writes (one whole-second FILETIME in all
eight) are all caught by it, with or without a log. So `records` reports that, as a note.

## 80. Windows XP's .evt logs (2026-10-23)

`evtx` reads `.evt` files with its own reader (`evt.py`). Checked against dissect.eventlog 3.11's EVT reader on the
CFReDS Hacking Case's logs (read-only over HTTP): AppEvent.Evt 41 records, SysEvent.Evt 141, SecEvent.Evt none
(auditing was off), the same record numbers, IDs, sources and strings from both. None of the three has wrapped. On a
file built in the tests with a record split across the end of the buffer, ours reads the records, and
dissect.eventlog's reader did not return (stopped after minutes), so dissect is not used to read them; whether
Windows itself splits records that way was not checked on a real wrapped log, which the CFReDS images do not have.

## 81. pcap against tshark on a real capture (2026-10-23)

The CFReDS Hacking Case holds a capture with no extension, `/Documents and Settings/Mr. Evil/interception` (pcap
2.4, Ethernet, 173,372 bytes; the cdexp MCP server pointed at it). `pcap` reads 459 packets, 37 conversations and
40 HTTP requests, with 3 packets not decoded. tshark (Debian bookworm) on the same bytes: 459 frames, 35 TCP and 2
UDP conversations, 40 HTTP requests, and 456 IP frames of 459. `pcap`'s default search goes by extension, so it did
not find this one; `find --type-mismatch` did, in 5 min 21 s over HTTP, by reading every file's first bytes, which
is why the default does not.

## 82. Event log chunks in free space (2026-10-23)

`evtx --free` on the Data Leakage PC (a local EnCase image): 3,384 MiB of free space in 868 runs, searched in 174 s,
gave 11 chunks whose headers pass their checksum, holding 507 records from 2015-03-22 14:35 to 03-25 14:47 UTC:
System 181, WindowsSystemAssessmentTool/Operational 126, Bits-Client 65, Setup 36, WindowsUpdateClient 35, ReadyBoost
24, Windows Firewall 17, Security 13. Several chunks fail their records' checksum and decode one record fewer than
their record headers: written over in part. Which deleted or moved logs they came from is not worked out here.

## 83. HTTP bodies from a capture, against tshark (2026-10-24)

`pcap`'s HTTP exchanges on the CFReDS Hacking Case's `interception`: 40 requests, all paired with a response (a
100 Continue skipped), one marked incomplete (the compose page's, cut short in the capture). tshark (Debian bookworm)
`--export-objects http` gives 37 non-empty objects; 30 are bodies this gives, by SHA-256. The other 7 are pieces:
`PPIE.css` (1,452 and 1,007 bytes) and `folder.aspx` (914, 1,294 and 1,452 x 3), segment-sized, where these give the
whole bodies their Content-Length says (3,638 and 8,294). `PPIE.css`'s response arrived with its first segment after
its second, which the first version here dropped (offsets were taken from the first segment kept); they are now taken
from the earliest sequence number. The compose POST's body: `ToTextBox=rudy@hotmail.com`, `SubjectTextBox=Hey, This
is Mr Evil`, `BodyTextBox=Hi. Call me`.

## 84. EnCase L01s of the NGDC iPhone (2026-10-31)

The only public L01s found: CFReDS lists five in Digital Corpora's 2012 National Gallery DC scenario
(`extra/tracy-phone-encase/`, "extra images taken of tracy's phone using encase"); no dataset of the 271 CFReDS lists
has an Lx01. Two were read, `tracy-phone-2012-07-05-1640.L01` (6.8 MB) and `Tracy-phone-2012-07-15-1316.L01` (30
MB), kept out of the repository in `.cache/l01-ngdc` with libewf experimental 20260924's `ewfexport -f files` output
of each (its container, cdexp-libewf, no network). Both are EnCase 7.2.4.2 on Windows 7 ("LEF EnCase 7" to ewfinfo),
one segment each, 64 sectors of 4,096 bytes a chunk, deflate.

- The volume section declares 524,160 sectors and no chunk count; libewf's media size (7,710,182 and 33,088,746
  bytes) is the ltree's `rec` `tb`, which is what cdexp uses, within the chunks the tables list.
- The entry category's columns are EnCase 7's (30, `mid` first). Each entry's first line is `26<TAB>children`.
  `cid` holds 1380140370 or 1279477314 on every record: the documentation's "record type", not a time.
- No entry records a creation, access, modification or deletion time; `aq` is empty too. Only 108 and 148 entries
  record an MD5; none a SHA-1.
- 123 and 191 folders have data of their own: a block that starts `02 00 00 00 00 00 00 00`, then typed property
  records (type 0x0040, tag 0x3007, a 32-bit value 0x4FF5FBCA = 2012-07-05 20:40:42 UTC, the acquisition; then
  0x001F text records). EnCase's record properties, not decoded. ewfexport skips them; cdexp lists them as
  `[folder data]`.
- One entry is sparse with a fill byte, one sparse with its data at a duplicate offset (`du` 3474730, decimal): both
  read as ewfexport writes them.
- ewfexport writes `$` in names as `\x24` (`Parsed/$objects` is `Parsed/\x24objects` on disk); the ltree has `$`.
- ewfinfo 20260924's `-F PATH` fails on every path tried ("invalid file entry path"), so the per-entry check is
  ewfexport's bytes and `-H`'s tree.

Result: 9,219 and 13,867 files byte-identical to ewfexport's, all 732 and 936 folders present, every recorded MD5
matching. `tests/test_l01.py::test_the_real_l01s` repeats it where `.cache/l01-ngdc` holds them.

## 85. Package bills of materials against lsbom (2026-10-31)

The `.bom` beside each package receipt is Apple's BOMStore. No format document is published; bom(5) says what it
holds, and the layout was read from the files themselves with `lsbom` as the reference: a big-endian header, a block
table, named variables, and B+trees (`Paths`, `HLIndex`, `VIndex`, `Size64`). Read from the cdexp-macOS VM's disk with
the VM stopped (10 receipts) and from this Mac's own receipts (182; counts only here).

- A `Paths` leaf pair is (info, name): info is a path ID and the block of its details (type, architecture, mode with
  its file type bits, uid, gid, mtime, a 32-bit size, checksum, link length and target); name is the parent's ID and
  the name. lsbom prints depth first from `.`, each folder's children in the tree's order, and leaves out folders'
  size, time and checksum.
- `com.apple.files.data-template` keeps three records lsbom does not print: `..`, `../Data.symlink-patterns` and
  `.TemporaryItems`, top records beside `.` (parent 0). cdexp lists them and does not compare them with the volume.
- `Size64`: 7 of this Mac's BOMs hold 3 to 18 files of 4 GiB or more. Each leaf pair is a block of the 64-bit size and a
  block holding the number of the file's details block. Without it those sizes were cut to 32 bits.
- The checksum is POSIX `cksum`'s CRC: 300 of 300 installed Apple files on this Mac gave the BOM's value.

Result: every path, mode, owner, size, time, checksum and link target as lsbom gives it, in its order: 192 BOMs,
1,132,681 paths, 31,525 link targets. `tests/test_bom.py` round-trips a folder through mkbom and lsbom on macOS.
On the VM, `installs --files '*' --check` (13,450 paths, 32 s): 8,828 files the same, 58 of another size, 40 of the
same size with other contents, 23 touched only, 6 files now links, 74 files and 36 folders not found (the template's
Gatekeeper bundle among them), and `/private/etc/localtime` pointing at the zone chosen at setup.

## 86. The XFS log against xfs_logprint (2026-10-31)

XFS's log is a ring of records, each a header (big-endian) and operations; a checkpoint is one transaction of items,
each a format structure and its regions. Read as the kernel's `xfs_log_format.h` and `xfs_log_recover.c` describe it,
and checked against `xfs_logprint` (xfsprogs 6.1) on logs Linux 7.0 wrote in a Debian container:

- The format structures and an inode's core are in the writing computer's byte order (little-endian here: Docker on
  Apple silicon), told from the transaction header's magic; buffers, extents and short-form directories are
  big-endian. A buffer item's regions follow its bitmap of dirty 128-byte chunks, in order.
- `xfs_logprint -t` shows only the active log, from the tail to the head; `-s 0` replays from the first block, so
  the records before the tail (still on disk until the ring overwrites them) were compared too.
- The CRC32C covers the header, then only the extension headers the record's data needs, then the data. A record
  written short at a sync leaves stale words in the rest: counting them failed 17 of 265 records of the busy log.
  mkfs writes the first record with a CRC of 0, which the kernel takes as none.
- A transaction whose first record was overwritten has no header, so where its items begin is unknown; cdexp skips
  it, as recovery does. Reading its regions anyway made false inode copies: 3,055 rows, and names on 32 others moved
  to the wrong generation.
- `rm` unlinks; the kernel frees the inode later, in the background. In the busy log, 20 of the 43 files deleted just
  before the shutdown have a last copy with no links and no freed copy; their names are in the log as freed entries.

Result: `tests/fixtures/make-xfs-log.sh` makes a clean and a not-replayed log; every transaction, item (inode number
and fields, buffer block and length) and inode core matches `xfs_logprint -t -i -b -s 0` (128 and 140 items, 76 and
80 cores). A file made and deleted within one mount comes back with its name, size, extents and SHA-256 as recorded
before the deletion; one made before a shutdown, not on the volume, too. A busy volume (2 GiB, 240,000 files made and
many deleted, `logbsize=256k`, the 64 MiB log wrapped once, then a shutdown): 265 records, as `xfs_logprint -d`
finds them, 264 with good CRCs and one partly overwritten; the active part's 37,275 items as `xfs_logprint -t`.
`cdexp xfs-log` on it: 186,656 rows in about 8 s, 150 MB at its peak.

On a real system (2026-10-31, with the owner's OK): the RHEL 9 test VM's snapshot (`rhel9`, taken 2026-10-12 after
a clean shutdown), read through a 2-hour read-only grant that was revoked as soon as the logs were copied. Six XFS
volumes (`/boot` and five LVs), each with a 64 MiB log, none wrapped: 956 records (16, 10, 71, 14, 765 and 80), all as `xfs_logprint -d` finds
them, every CRC good except the first record of each log (mkfs's, which has none); all 72,170 inode and buffer items
and 913 other items as `xfs_logprint -t -i -b -s 0` gives them. 442 files are in the logs and no longer on the
volumes: on `rootlv`, the lock and backup files `useradd` makes in `/etc`; on `varlv`, mostly the Azure agent's
RunCommand extension (an initramfs it unpacked and deleted, its event files), 382 of them with their blocks still
free and so their data's SHA-256.

(Corrected 2026-11-03: these totals first said 1,036 records and 72,172 items, a mistake in adding up; the
per-volume counts, each checked against `xfs_logprint`, were right, and the 4a283cb commit message repeats the wrong
totals.)

Read again on 2026-11-03 (a second 2-hour grant, the owner's OK, revoked after 7 minutes) with the folder-path fix of
4a283cb, and with the code before it for comparison: the same 70,452 rows on the six volumes, and on `varlv` 1,771
of 4,325 rows with other names or folders. The deleted initramfs, which the code before put under `/var/log` (687
rows) and `/var/lib/waagent`, is now where dracut built it, in kdump's private `/tmp` (`dracut.bQOpMK/initramfs/
squash/root/usr/lib/...`). It also showed two more ways a name went to the wrong generation, both fixed:
- A freed directory entry can be older than every copy of its inode in the log: `/var/lib/waagent` kept the freed
  entry of a file `0.prv` (deleted before the log begins) whose inode number dracut's `usr/lib` folder had, so that
  folder and what was under it (705 rows) were named `/lib/waagent/0.prv/...`. A v5 entry keeps its file type when freed
  (all 247 freed entries on `rootlv` and `varlv` had a valid one); one whose type is not the inode copy's no
  longer builds a folder's path, and is shown flagged in the copy's names (the type is on the volume and can be
  edited, so it is not a reason to hide the name). A rename's old name (systemd's `.#.updatedJN1pA4`, `resolv.conf.I1J6W3`), freed in the
  same checkpoint, is the same type and is kept: no name was lost on `rootlv` or `tmplv`.
- A freed copy was not counted as a copy, so an entry logged with it went to the next file given the inode: XFS adds
  one to the generation when it frees an inode and keeps the number for the next file, so a freed copy now stands
  for the generation one less. 51 rows changed, among them free rows that had shown the next file's name (inode 688,
  freed at 1:1521, shown as the `user-data.txt` that took it at 1:1562).

Left: inode 16929025 was two regular files (an earlier `70-persistent-net.rules` in `/var/lib/waagent`, and
dracut's `libgmp.so.10.4.0.hmac`), and the log holds no copy of the first; the type cannot tell them apart, so its
rows list both names. The fixture (`make-xfs-log.sh`) now has both cases from a kernel: a file deleted and its inode
given to a symbolic link within one checkpoint, and a rename.

That run found a bug: a folder's path was looked up by its inode number alone, so the deleted initramfs folders
were named after the live folders under `/var/log/azure` that had taken their inode numbers since. A folder's path
now goes with its generation too, as a file's name does: the index's path only while the inode on the volume is
the same generation, else the folder's own names in the log. `make-xfs-log.sh` now deletes a folder with a file in
it and makes new folders, one of which XFS gives the deleted folder's number (`olddir`, then `/keep/d3`).

## 87. YARA scanning against classic YARA (2026-11-01)

`cdexp yara` runs YARA-X 1.21.0 (VirusTotal's Rust rewrite of YARA, the engine its development now goes into;
1.22 was under two weeks old). The reference is classic YARA 4.2.3, Debian's package, run in a container with
`yara -s -r` on the folder the test image was made from (`mke2fs -d`): Debian's `/usr/bin` and libraries (ELF,
arm64), its documentation, two Windows PE launchers (pip's and emscripten's), and made-up files (UTF-16 text, an
XOR-encoded and a base64-encoded marker, random bytes, a 5-byte file of known MD5). 941 files, 80 MB; 14 rules:
`nocase`, `wide`, `xor(1-255)`, `base64`, hex strings with a jump and with alternatives, a regular expression with
a match count, `@a[1]`, `uint16`/`uint8`, and the `pe`, `elf`, `hash` and `math` modules.

Result: the same 1,356 rule matches, file by file, the same match count for every one, and the same offsets for
every file with up to 20 matches. The scan took under a second. Not compared: the external variables (classic
YARA's command line sets one value for every file; cdexp's are checked by tests), rules over 1 MiB through the API
(a request's limit), and free space (not scanned yet).

## 88. JFFS2 and CramFS: dissect's readers set aside, cdexp's own (2026-11-01)

The plan was to wire `dissect.jffs` 1.6 and `dissect.cramfs` 1.1 (the owner's OK). `dissect.yaffs` and
`dissect.ubifs` turned out to be 1 KB placeholders on PyPI, not readers. On images `mkfs.jffs2` and `mkfs.cramfs`
made from one tree (`tests/fixtures/make-flashfs.sh`), both dissect readers fell short:

- dissect.cramfs: `iterdir()` takes each next entry from where the shared file handle stands, so listing without
  reading each header never ends (the first walk hung), and descending into a folder before the next entry reads
  that entry from the wrong place (a "name" with byte 0xa0); a Latin-1 name raises; big-endian images are not read.
- dissect.jffs read the pristine image right, but on images written node by node (CRCs correct, the kernel's rules
  from `fs/jffs2`): an overwritten and truncated file reads `\0\0\0\0\0\0the` instead of `hello\0\0\0X`, a
  deletion stored before the entry it deletes raises KeyError, a ZERO node reads the flash after it.

So cdexp reads both with its own readers, written from the kernel's headers and code:

- CramFS: inodes are bit fields in the writer's byte order (from the low bits on little-endian, the high bits on
  big-endian); a padded image keeps its offsets and size from the image's start, while its CRC covers the
  superblock on (512 to the size: checked on the padded image). zlib blocks are inflated whole, so a damaged one
  fails its Adler-32 (a block inflated only to 4 KiB passed a damaged byte unnoticed).
- JFFS2: the CRC is CRC-32 from 0, without the final inversion; the byte order is the first node's; data nodes are
  applied in version order, each overwriting its range, then the file cut to that node's size.

Result: the five images (JFFS2 and CramFS in both byte orders, and a padded CramFS) give every one of the tree's 20
entries with its kind, mode, owner, group and contents (SHA-256), link target, and for JFFS2 its modification time;
the CRCs check. Not checked: a JFFS2 that Linux wrote and used (rewrites, deletions, garbage collection), as Docker
Desktop's kernel has no MTD or JFFS2.

Checked on 2026-11-03 (the owner's OK for the downloads): `make-jffs2-kernel.sh` boots Alpine 3.20's linux-lts
6.6 arm64 kernel in QEMU, with a 1 MiB image as flash through block2mtd (64 KiB erase blocks). Debian bookworm's
kernel was tried first and cannot: block2mtd, mtdram, phram, nandsim, CFI and physmap are all off. The workload
rewrites a file in its middle, writes, truncates and writes past the end, leaves a hole, deletes, renames,
hard-links, makes a symbolic link, a device node and a FIFO, then writes one file 300 times with random data; after
a remount the kernel lists each entry (type, mode, owner, size, mtime, link, SHA-256). What the kernel wrote: LZO
data (it prefers LZO to zlib), a ZERO node for the hole, truncation nodes, and garbage collection (`counter.txt`'s
versions below 405 erased, a partial node rewritten, nodes copied with their versions).

- cdexp: every one of the 16 entries as the kernel lists it, and no node with a wrong CRC.
- dissect.jffs 1.6: 5 of the 13 files wrong or raising. LZO raises "Invalid header value": it calls
  `lzo.decompress(buf)`, whose `header` defaults to True; JFFS2's LZO has no header (cdexp passes False). The hole
  reads wrong (ZERO), a file whose nodes GC copied reads wrong, and the file GC rewrote raises a negative seek. The
  truncation example above (`hello\0\0\0X`) reads right here: the kernel wrote that file as one 9-byte node, as it
  writes whole pages, so that sequence came from the test writer, not the kernel.

## 89. Registry names that differ only in case, against Windows 11 (2026-11-08)

Windows never writes two subkeys, or two values, of one key whose names differ only in case; a crafted hive can,
and cdexp has to say which one Windows used. dissect.regf answered differently by reader: its `subkey()` caches by
the lower-cased name (after `Run`, `RUN` returned `Run`), and cdexp's readers took the first or the last value of
a name depending on whether they built a dict. Checked on the owner's Parallels VM (Windows 11 Pro, build 26200):
Windows wrote a hive with `reg save` (values `Path`, `PATX`, `bias`, `BIAX`; subkeys `Run`, `RUX`, in an `lf` list),
and the names were patched on the Mac to `PATH`, `BIAS` and `RUN` (in the key and in its `lf` name hint), so the
list stays sorted. `reg load` took it; the unpatched copy was the control.

- **Values:** `reg query /v` with `path`, `Path` or `PATH` gave the first's data, `first`, and `BIAS` the first's
  `0x1`. Listing the key showed both names, each with the first's data.
- **Subkeys:** `reg query` of `Run`, `RUN` and `run` all opened `Run`, even `RUN`, the second's exact name; and the
  root's listing named `K` and `Run` only (the control listed `RUX` too). Windows opens the first and hides the other.

So cdexp's analyses (`registry.open_path`, `registry.child`, `registry.values`) take the first in the key's list,
with a note naming the others; `reg` opens the one named exactly, for the examiner, with a note saying Windows opens
the first. Not checked: a list where the duplicate sorts first, `lh` lists (Windows 10 and later's other kind),
and whether Windows' own load check removed the hidden key or only left it out of the listing.

### The registry reader against the registry API (2026-12-23)

On Windows 11 (build 28000, ARM64), hives of random keys and values were written through the registry API into private
hive files (`RegLoadAppKeyW`, which needs no elevation), and the closed file was read by cdexp and, loaded again, by the
API: every key's name, class, last-write time and subkeys in order, and every value's name, type and bytes. They hold
each value type and unknown ones, sizes around 4 and 16,344 bytes and up to 100,001, every kind of subkey list, names
of control characters, NULs and half surrogate pairs, and 1.3, 1.5 and 1.6 hives. Over eight seeds (31,300 keys, 20,920
values) every raw byte and time agreed from the start; what cdexp showed of them did not (1,525 differences in the
first four seeds, none after the fixes):

- **Strings.** dissect.regf takes a string whose second byte is not 0 as 8-bit text, so `日本` was shown as `åe,g`.
  It also dropped half surrogate pairs and what follows a NUL, and ended a `REG_MULTI_SZ` at its first empty string.
- **Names.** An 8-bit name was tried as UTF-8 first (`Ã©` became `é`); one with half a surrogate pair became a Python
  bytes literal, and a class name with one ended its parent's whole listing.
- **Numbers.** An empty `REG_DWORD` was 0, and a longer one its first four bytes.
- **Upper case.** Python's table treats 244 characters differently from Windows'. For each of 1,190 pairs that either
  table joins, the kernel kept one key or two, and one value or two, exactly as `RtlUpcaseUnicodeChar` says.

**Transaction logs.** Windows loaded a hive's older primary with its newer logs, in 23 arrangements. cdexp gave the same
keys for a whole log in either file, one split over both, a damaged or missing later entry, a cut log, a primary partly
written, and a wrong base block checksum. Windows differs, and cdexp now says so, for a clean hive (it does not look at
the logs, even when they follow on) and for a dirty one whose logs start later (it applies them). It takes a zeroed base
block from the log; cdexp now does too. With no usable log it refuses a dirty hive (error 1009).

**Damage.** 2,700 copies, each damaged in one place (cut, a page zeroed, a cell's size, a pointer, a loop, a count, a
signature, a bit), were read by both. cdexp raised nothing, and refused two whose root key was gone. Where it showed
something else than the undamaged hive with no note, Windows showed the very same in all but three cases, in which a
changed offset named another record's cell as a value's data or a key's value list: Windows drops the value, cdexp shows
it. Windows also drops a key that is out of its list's order. That answers the question above: of two names equal but
for case the second is out of order, and is removed from the file as the hive is loaded (`lf` and `lh` lists alike).

A second reader's check added seven arrangements of logs beside a hive with no base block (three seeds). Windows takes
the older of two logs that follow on, whichever file holds it, and the newer one where entries between are missing;
cdexp took the first file's, and lost the older entries. It now gives the same keys in all 21. None of 63,096 keys, some
emptied through the API, had a count of 0 beside a list.

**8-bit text in string values.** Programs write it, and Windows then shows other characters. Text of 16 or more bytes
that are all printable ASCII is read as 8-bit; from 8 bytes if its length is odd. The value is then that text, with
Windows' reading in a note; of any other string value that may be 8-bit text the note gives that text, from 4 bytes.

The rule was measured twice. 77 real hives of Windows XP and 7, with 1,063,362 text values, held no 8-bit text at all,
which spoke for reading every value with a UTF-16 NUL as UTF-16. All 282 hives of four Windows images (2,740,552 values)
showed that to be wrong: Windows 10 itself stores 8-bit text, in its `PushNotifications` values, with an even length and
a UTF-16 NUL (21, 185 and 187 bytes of text and three NULs). So the end of a value does not tell, and only the length of
the text does. UTF-16 can be printable ASCII bytes by chance: of the 3,755 characters of GB 2312's first level 954 (25.4%)
are, of the 2,965 kanji of JIS level 1, 793 (26.7%), and of the 83 hiragana, 62; `用户`, `公用` and `打印机` are throughout.
Of 420,330 real Chinese and Japanese strings the rule misreads 20 when they have no NUL and 17 when they have one; the
note then has the right text. Tabs and line ends do not count as printable: they are the high bytes of Hindi, Punjabi and
Malayalam.

The hives also gave the shapes the tests hold: 1,876 `REG_SZ` with no terminator in the first 77; 94 with data after it;
`大正_大_Taisho_T`, whose first five bytes are ASCII and the sixth zero, so that "ASCII up to the first zero byte" is no
test; `InitialEraYear`, `元年`, whose bytes are `CQt^`; Winlogon's `ParseAutoexec`, `1`, its NUL and one stray byte; a text that
starts with U+200E; WBEM's list of Autorecover MOFs, whose first string is empty, so that its 26,672 bytes were shown as
an empty list; a list of a UTF-16 string and an 8-bit one, which has a note; and the default values under the SAM's
`Aliases\Members`, whose type is the count of the group numbers they hold, so that one number says `REG_SZ`.

A list of several 8-bit strings, and 8-bit text with a line break, stay as Windows shows them, with the text in the note.

Not compared: old-format (`DIRT`) logs, which this Windows does not write.

## 90. Zips over 4 GiB from real tools (2026-11-09)

The Zip64 reader had been checked on zips cdexp's tests write and on Python's `zipfile`; this checks it on what the
tools people use write. One source folder: a 4,400,000,000-byte random file (over 4 GiB stored), a 5 GiB file of
zeros (over 4 GiB only before compression), and four small files after them (their local headers past 4 GiB).
Each zip was listed by 7-Zip 26.05 and read by cdexp: `check-archive --all` (every member's CRC-32 and local header)
and each member's SHA-256 through `cat` against the source's.

| Tool | Layout | cdexp |
|---|---|---|
| Info-ZIP `zip` 3.0 (macOS 27.2) | Zip64 extra fields, sizes in the local headers | 6 of 6 members ok, every hash equal |
| macOS `ditto -c -k` | data descriptors, Zip64 descriptors; `__MACOSX` AppleDouble members | 13 of 13 ok, every hash equal |
| 7-Zip 26.05 (`7zz a -tzip`) | Zip64, NTFS times | 6 of 6 ok, every hash equal |
| .NET `ZipFile.CreateFromDirectory` (Windows 11 build 26300) | data descriptors for the large members; `\` in paths | 6 of 6 ok (paths shown with `/`), every hash equal |
| Windows' `tar.exe -a -c -f x.zip` (bsdtar, build 26300) | data descriptors, Zip64 | 6 of 6 ok, every hash equal |
| Info-ZIP `zip out.zip -` (from a pipe) | one 4.4 GB member, data descriptor | hash equal; **check-archive skipped it** (fixed) |
| Windows PowerShell 5.1 `Compress-Archive` | none: it fails with "Stream was too long" on the 4.4 GB file and leaves no zip | (nothing to read) |

The piped member: Info-ZIP records the mode of what it read, here a FIFO (`prw-rw----`), so cdexp listed it as
`other` and check-archive checked only files and links, saying `0 checked`. A member of another type that holds
data is now checked too, with a note of what it was recorded as. The other Zip64 trigger, more than 65,535
entries, was checked with 70,000 files zipped by Info-ZIP, `ditto` and 7-Zip: all 70,000 checked ok in each, the
last file's contents read back. Not checked: Explorer's own "Compress to" (not scriptable here),
and zips over 4 GiB split into parts by these tools.

## 91. Mirror and simple spaces in several runs, and their write-back caches (2026-11-09)

Research backlog SS-6: extent runs of mirror and simple spaces had been mapped by row but never checked on a real
image. `tests/fixtures/make-spaces-runs-mirror-windows.ps1` made one pool of three VHDX members on the owner's
Parallels VM (Windows 11 build 26300): MFrag (two-way mirror, fixed, 2 GiB) and SFrag (3-column simple, fixed,
6 GiB), each made after a space at the pool's start was deleted, so each column lies in two runs; MThin (two-way
mirror) and SThin (3-column simple), thin, 8 GiB, filled with 24 files of 32 MiB written in turn, emptied, trimmed
(`Optimize-Volume -ReTrim`) and refilled. Windows hashed every file after the refill.

- **Fixed spaces:** every file read as Windows wrote it, the mirror with each member missing too.
- **Thin spaces: refused** ("could not verify the layout"). Windows had given every one of these spaces a write-back
  cache, SPCACHE, which cdexp looked for on parity spaces only (`WriteCacheSize` 1 GiB for the mirrors, 1.5 GiB for
  the simple spaces; Server 2025 refuses them, and the backlog had expected only an Insider build to make one). The
  thin spaces' newest writes, NTFS's boot sector among them, were in the cache: MThin's own object holds rows 0, 5
  and 12 only (768 MiB, Windows' `AllocatedSize`), and 59 chunks are in the cache. The cache is now read for simple
  and mirror spaces as for parity; a simple space's cache is itself simple (3 columns, one copy).
- **SFrag was described as thin.** The provisioning byte was taken as the byte before the second size-like
  integer in the record; for this fixed simple space that was 1. The record walked field by field (`_object`) gives
  2, and gives the right value for every space of this pool and of `spaces-runs`; it is now used, the old guess
  only where the record does not parse.
- Get-PhysicalExtent lists a space's cache and dirty-region-table extents with the data's, all at virtual offset 0;
  only the extents owned by the space's own object are its data.

With these, all four spaces' files match, the mirrors' with each member missing (`tests/test_spaces.py`). A first
run made a 768 MiB simple space 3 GiB, so SFrag fit in the hole whole; the script now leaves a 3 GiB hole. Not seen:
a `SPACELOG` cache on a simple or mirror space (it is said NOT read if met).

## 92. Write-back caches on 4 KiB-sector pools, and chunks cached again after a destage (2026-11-09)

Research backlog SS-3: the SPCACHE reader had been checked on pools of 512-byte sectors only, and on caches whose
chunks were each written once. `tests/fixtures/make-spcache-4k-windows.ps1` made one pool of three VHDX members of
4 KiB logical and physical sectors on the owner's Parallels VM (Windows 11 build 26300, pool version 29) with P4K
(3-column single parity) and M4K (one-column two-way mirror), fixed, 4 GiB, each with Windows' default 1 GiB cache
and NTFS. In each: small files and an 8 MiB `target.bin`, then 1.25 GiB of filler (more than the cache) to push
them out, then `target.bin` overwritten in place (4 KiB at two places, 300,000 bytes at a third). Windows hashed
every file afterwards.

- **The cache's own layout is the same on 4 KiB sectors:** 4 KiB slots, 1,024 of them, the same header; the chunk
  is one data stripe (512 KiB for P4K, 256 KiB for M4K). Entries of state 2 count their runs in 4 KiB sectors (128
  of them to a 512 KiB chunk; 1,024 on 512-byte pools), which `SpCache` already took from the run total.
- **P4K:** 1,866 entries, 647 of them destaging; 12 chunks were destaged and then taken into the cache again, in
  part (state 2), some several times; 524 chunks are in the cache at the end. Every file matches Windows' hashes,
  with all members and with each one missing, so the partly valid chunks read part from the cache and part from the
  members, as the replay rules say.
- **M4K was refused** ("could not verify the layout"): the volume check of simple and mirror spaces looked for the
  GPT header at byte 512 and read its LBAs as 512-byte sectors; on this pool they are 4096. It now finds the
  header in sector 1 of either size and uses that size (parity spaces skip the check, so P4K was read already).
  With that, every M4K file matches, with each member missing too.
- **M4K's cache was never used:** both copies of its slot log hold the setup slot only, no checkpoints; every write
  went to the members. The fixed spaces of `spaces-runs-mirror` (MFrag, SFrag) show the same, where its thin ones
  and every parity space used theirs. *Unverified why:* perhaps Windows routes writes through the cache of a simple
  or mirror space only where its rows are not yet allocated; two fixed mirrors and one fixed simple space are all
  the evidence.

A cache that spans several columns, the third shape the backlog named, was seen already in 91 (SThin: 3 columns).

## 93. qcow's old AES encryption (2026-11-09)

Research backlog V-3. qemu-img 7.2.22 (Debian bookworm) still writes qcow's old AES, deprecated by QEMU: `qemu-img
convert -O qcow2 -o encrypt.format=aes,encrypt.key-secret=...`, and `-O qcow` for version 1.
`tests/fixtures/make-qcow-aes.sh` makes one image of each from the same 4 MiB disk (text, a pattern, random bytes
off a sector boundary, clusters never written) and decrypts each back with qemu-img; both equal the plain disk.

- **The cipher** (as QEMU's `crypto/block-qcow.c` sets it): AES-128-CBC by 512-byte sector, the IV the sector's
  number on the virtual disk (plain64; LUKS images number sectors by their place in the file), the key the
  password's first 16 bytes, zero-padded. cdexp reads both images as qemu-img decrypts them, also with only the
  password's first 16 characters.
- **No check of the password:** nothing in the image is derived from the key, so a wrong password reads as noise and
  cannot be refused. The image's description says so; `unlock` saves the password, and says when no file system is
  found.

## 94. The SPACELOG index records (2026-11-09)

Research backlog SS-2. A wrapped 1 GiB SPACELOG log on Windows Server 2022 had held one record of descriptor kind
0x105, counted as not read. That image was gone (its local copy deleted for room, its Azure resource group torn
down), so it was made again with the owner's OK: `seed-spaces-2025.ps1 -Stage logwrap` on a Server 2022 VM in
westus2 (a 12 GiB 3-column parity space, 20,500 writes of 64 KiB; the VM ran about 50 minutes, then was deleted).

- **The log:** first LSN lap 1, sector 109819; 3,402 data records read to sector 548821; all 20,000 offsets read as
  Windows read them back. Scanned whole, it holds 16,256 records (12,002 of lap 0 not yet overwritten), eight of
  them of kind 0x105.
- **Kind 0x105 is an index.** Each holds the descriptors of the data records written since the previous index (40
  bytes each, LSN order), and names that previous index; the tags replace its data sectors' last bytes as in a data
  record (read without putting them back, about one entry in thirteen looked wrong). Every entry matches the
  record at its LSN exactly. Full intervals list all 2,033 records; where the log's start had passed some, exactly
  those are left out: the newest index's 214 unlisted records end at the header's first LSN. The header names the
  newest index (0xe8), the one before (0xf8) and the LSN after the newest (0xc0).
- **It adds no data:** the newest index's 1,819 entries and the 1,583 records after it are the 3,402 read. cdexp
  now reads index records, checks each entry from the log's start on against the record read at that LSN, and says
  any that disagree; the description no longer warns of a record not read.

The image is archived in the `cdexpresearch` storage account, container `spaces-research`
(`server2022-logwrap-1g-2026-11-09.zip`, 27.7 MB, 15 GB unpacked).

## 95. The parity journal, and a pool stopped during a repair (2026-11-09)

Research backlog SS-1 and SS-5, with the owner's OK for Azure: four VMs in westus2 (Server 2022 and three Server
2025), about an hour each, then deleted. `seed-spaces-2025.ps1` stages `cut`, `regen` and `rebuild` write stamped
blocks to raw 4 GiB 3-column parity spaces, log each write once Windows completed it, and then crash the system (a
SYSTEM process marks itself critical and exits: a bug check, no dump). A startup task copies the members as the
crash left them, attaches them, lets Windows recover, and reads every block back. Two things went wrong on the way
and are fixed in the script: the startup task, registered seconds before the crash, was lost with the registry
(now armed when the stage starts), and after the crash `Mount-DiskImage` refused the members ("Access is denied";
diskpart attaches them).

- **Every write Windows completed was there after the crash**, on all four. cdexp read the crash images of `cut`
  (Server 2022 and 2025, two spaces each) as Windows read them after recovering, every block, with all members
  and with each one missing. No stripe failed its parity: the cut caught one write in flight per space, and it did
  not tear one.
- **The parity journal is a map of rows written to the members.** Newer pools keep it as an object of its own
  (`SPVDT`): a header (+0x38 slot size 4 KiB, +0x3c 1,024 slots, +0x50 a region of 2 GiB, +0x58 the unit, one row
  of the space, +0x5c the regions) and a ring of `SPSLOT` slots (+0x28 sequence, +0x38 the region's start, +0x40 a
  u16 kind and u16 length, then the bits: kind 1 a plain bitmap, least significant bit first, kind 2 runs of u16
  counts with the high bit for marked rows). The newest slot of each region counts. Server 2022 keeps the same bits
  as the second log of its write-back cache object (from 1 GiB): SPACELOG records whose data hold one part per
  region (u64 region start, u32 kind, u32 length, the bits; 8-aligned); the sector tags replace the data sectors'
  last bytes, kept in the header as for a cached write. The newest record counts. Its bit is one row (128 KiB on
  Parity3's 64 KiB cells, 512 KiB here); the record names no unit.
- **What it marks:** Windows writes a slot for each row it marks, before writing that row on the members (the
  slot count rose by one per row). In the four minutes before the crashes it cleared none. Every written row was
  marked or still in the write-back cache (Server 2025: 377 and 378 rows not marked, all in the cache; Server
  2022: 438 of 438), and the only marked row never logged was the write the crash cut off. On the earlier stale
  image (`spaces-2025-stale`) the 17 stripes that fail their parity are among the marked rows. So a column rebuilt
  from parity can be wrong only in marked rows; cdexp now says how many rows the journal marks when it rebuilds a
  column. *Unverified:* when Windows clears the marks (none were cleared here), and the journal of a cut that does
  tear a stripe (none did).
- **A repair, stopped at 11% (`rebuild`):** m1 away while 6,144 writes were made, m4 added, m1 retired, the space
  repaired. The pool database marks column 1's two copies: m1's (lost) with **stale marker 1** (0xffffffff on
  every other extent seen) and m4's with **flag 0x01** (being regenerated); after the repair the flag is 0 and the
  stale record gone. Windows read neither copy: rebuilt from columns 0 and 2, every block matches its read after
  the repair. cdexp refused this image ("two extents for column 1"); it now reads it so, and says which copies it
  left out. `copy=N` in the source reads copy N instead: copy 0 differs in 141,458 blocks (the writes it missed),
  copy 1 in 46,530 (what the repair had not reached).
- **A member brought back, stopped at 17% (`regen`):** no extent is marked and the database copies agree. Read with
  all three members, 69,223 blocks of m1's column read as zeros where Windows reads data, without a word; without
  m1 every block matches, and `check-disk` flags 1,868 stripes. The only sign on the disks: the journal's newest
  slot is of a **kind 3** (no bits, a u32 0x9000), written as the regeneration began, after a slot marking nearly
  every row the degraded writes touched. The same kind ended the `rebuild` journal. cdexp now warns when the journal
  holds a part of a kind it does not read. *Unverified:* what kind 3 and 0x9000 mean, one sample each.

Fixtures: `spaces-2022-cut` (Server 2022's crash image of `cut`, both spaces), `spaces-2025-regen` and
`spaces-2025-repair`. The four stage archives (members as the crash left them, then recovered) are in the
`cdexpresearch` storage account, container `spaces-research`: `server2022-cut-2026-11-09.zip`,
`server2025-cut-2026-11-09.zip`, `server2025-regen-2026-11-09.zip`, `server2025-rebuild-2026-11-09.zip`.

## 96. A mirror imaged during a repair (2026-11-09)

Research backlog SS-5's mirror half, in the Parallels Windows 11 VM (build 26300, pool version 29).
`make-spaces-mirror-repair-windows.ps1` builds a pool of three dynamic VHDX members with a fixed two-way mirror
space of 2 GiB (one column, no file system; Windows gave it a 1 GiB write-back cache), writes stamped blocks to it,
detaches m1 while the space is online, and writes all of it again degraded. A 1 GiB space was brought up to date in
under 3 seconds, too quickly to image, so a writer process keeps writing to the space while it is repaired. As soon
as the job is seen running, a VSS shadow copy of C: is taken and the members (with the writer's log as the shadow
held it) are copied from it: an image taken during the repair. No crash this time: a VHDX's log makes its file
crash-consistent, and cdexp replays that log.

- **A member brought back (`regen`, the shadow at 2%):** Windows does not write the returning disk's copy again.
  It marks m1's copy of the first 1 GiB of the space **stale (marker 2)** and builds a new copy on another
  member under a copy number of its own (**copy 2, flag 0x01**, being regenerated). The other 1 GiB had no copy on
  m1. cdexp read copy 0, the stale one, first: **262,144 blocks (all of that 1 GiB) read older data or zeros,
  without a word**, and it called the space a three-way mirror. Without m1, or with `copy=1`, every block matched
  the write log as the shadow held it. Copy 2 was already complete (`copy=2` matched too).
- **Repaired onto a new disk (`rebuild`, m1 retired and m4 added, the shadow at 24%):** the data's copies had
  moved already (the lost disk held none of them). The write-back cache's slabs had not: the lost disk's copy was
  stale (marker 2), and the copy on m4 had flags 5 (0x04, the flag of every cache extent, and 0x01). Every block
  read right with every member given, and with m1 left out; the stale cache copy came first in the read order,
  though.
- **What cdexp does now:** a mirror's copies are read in the order unmarked, being regenerated, stale. The
  description says which slabs have marked copies and which copy was read. A copy being regenerated is not
  counted as one of the space's copies. `copy=N` reads a repair's copy N where a slab has one. The write-back
  cache's copies are ordered the same way, and the description says when its repair was under way. With all
  copies marked, the copy being regenerated is read before the stale one: the stale copy missed every write made
  while its disk was away. On `regen`, without m3 (the unmarked copy) that read is right, and the stale copy is
  not. *Unverified:* which copy Windows itself reads mid-repair (its read after the repair matched, and so did
  both copies cdexp now reads); and why the marker is 2 here and 1 on Server 2025's parity repair. With one
  sample each, it may count something.
- Found on the way: a **one-column space holding no NTFS or BitLocker volume on GPT is refused** ("could not
  verify the layout"), although one column maps alike for every interleave. The tests patch the check out. Open
  in TODO.md.

Fixtures: `spaces-mirror-regen` and `spaces-mirror-rebuild` (the members as the shadow copy held them, the write
log, and the writer's log from the same shadow copy).

## 97. Files Windows removed from a shadow copy (2026-11-10)

The cdexp MCP server's round r1109: on the CFReDS 2015 Data Leakage PC (read from NIST's server), `mail` on
`1@vss1` failed on the Outlook .ost (libpff: "unsupported index node type: 0x00") and `search-index` on Windows.edb
("no SystemIndex_0A table"). The first guess, a database caught mid-write, was wrong, and so was the second worry, a
fault in cdexp's VSS reader.

- **What the records show:** on the shadow copy (made 2015-03-25 14:57:27 UTC) the .ost's MFT record 46112 is
  free, sequence 19, its LSN 375,244,519; on volume 1 today the same record is in use, sequence 18, LSN 375,462,415.
  The shadow copy's record is the older one (the lower LSN), yet freed with a higher sequence number. NTFS raises a
  record's sequence number when it frees it and never lowers it, so the freeing happened in the shadow copy only.
  Windows.edb (record 490) is the same: free with sequence 3 in the copy, in use with 2 today.
- **Why:** Windows deletes from a shadow copy, while making it, the files its writers exclude. The image's own
  SYSTEM hive names them in `ControlSet001\Control\BackupRestore\FilesNotToSnapshot` (the same in ControlSet002
  and in the shadow copy's hive): `OutlookOST` (`$UserProfile$\AppData\Local\Microsoft\Outlook\*.ost`),
  `OutlookOAB`, `OfficeODC`, `RAC`, `WUA` and `FVE`.
- **All of them:** 12 files in use on volume 1 have records free only in the shadow copy, with a sequence number one
  higher and an older LSN: the .ost, five RAC data files, and Windows Search's MSS.log, INDEX.000 to INDEX.002,
  CiST0000.000 and SystemIndex.4.gthr. Windows.edb is not among the 12 only because of the LSN condition; its record
  shows the same sequence pattern. *Unverified:* what removed Windows Search's files, which FilesNotToSnapshot does
  not name (its VSS writer's own exclusions, probably).
- **What cdexp does now:** `mail` and `search-index` give, for such a file on a shadow copy, the two records'
  sequence numbers and that they are consistent with Windows having removed it as it made the copy, and that the file
  on the volume may be readable, with the reader's own error after it (cdexp/vssexclude.py). Said as an inference:
  sequence numbers are on-disk values a crafted image can set, so no other note is left out on them (the commit
  security review). A file deleted before the snapshot and its record used again
  since has a sequence number at least as high today, so it is not taken for one.

## 98. RAR 7.23's own archives: encrypted volume sets, and RAR 7 compression (2026-11-12)

RARLAB's `rar` 7.23 for macOS (trial version, downloaded with the owner's OK) made what no free tool could: RAR 5
volume sets with encryption, and an archive in RAR 7 compression. Each was checked against the files packed and
against RARLAB's `unrar`.

- **An encrypted member in more than one volume was read wrong.** cdexp decrypted each volume's piece from its own
  header's IV, whole AES blocks only. RAR writes one CBC stream over the member's pieces: every volume's header
  repeats the first's salt and IV, and a piece ends where its volume does (61,178, 61,177 and 27,645 bytes of a
  stored 150,000-byte file: none a multiple of 16). Decrypted as one stream the stored file is byte for byte the
  original; piece by piece it is right up to the last whole block of the first volume and wrong after. Compressed
  members then failed their checksum, or their block headers. Fixed: pieces whose headers give the same key and IV
  are one stream; a piece that gives another starts anew, as before (RAR 3/4's volumes each have a salt: not
  seen, as RAR 7 does not write RAR 4).
- **The joined member's checksum came from the wrong piece.** With `-p` (the data encrypted, the names not) the
  last piece's header has the file's CRC-32 keyed into a MAC, and each earlier piece's has the plain CRC-32 of its
  own packed part. The join kept an earlier piece's as the file's, so a member in three volumes or more failed
  `check-archive` and its read. Fixed: the last piece's, in whichever form.
- **RAR 7 compression** (algorithm version 1) is written only for a dictionary over 4 GiB, and RAR cuts the
  dictionary to the data, so a sample needs more than 4 GiB of data: a sparse 4.4 GB file gave a 594 KB archive
  with `-md=4224m` (128 KiB doubled 15 times, plus one 32nd: bits 15-19 of the compression information).
  bsdtar 3.7.7 refuses it ("Declared dictionary size is not supported") and so does 7-Zip 26.05, with any memory
  limit ("Unsupported Method"); `unrar` unpacks it in 16 s. cdexp now runs `unrar` for such members when it is
  installed, allowing it the dictionary's memory only up to half the machine's (the size is the archive's word),
  and its messages name what it is and what reads it. cdexp's own decoder does not read it: libarchive's, which
  it is a port of, does not either, and unrar's source may not be used for it.

Not checked: RAR 3/4 encrypted volume sets; a RAR 7 dictionary that is a power of two (8 GiB and up needs more
memory than this machine has to pack); `unrar` on Windows and Linux.

## 99. macOS's system, accounts and network against Apple's own tools (2026-11-22)

`system`, `accounts` and `network` read only Windows' hives and a Linux root's /etc; on a Mac volume each found
nothing. Read now from macOS's own files (`cdexp/macsys.py`) and checked on the cdexp-macOS virtual Mac (macOS 27.0.1,
build 26A434): its disk read with the VM stopped, against what Apple's tools gave inside it just before (`sw_vers`,
`scutil`, `dscl`, `id`, `networksetup`, `ipconfig getpacket`, `ifconfig`, `ls -lT`, run through `prlctl exec`).

- **System:** product, version and build as `sw_vers`; computer name and local host name as `scutil` (no HostName
  set, as `scutil --get HostName` says). `.AppleSetupDone`'s birth time is when Setup Assistant finished: 18:22:58 UTC,
  as `ls -lT` gave in the VM's local time, one second after the account was made. InstallHistory.plist's first entry
  is the macOS install (17:46:25 UTC); its other entries are data and tool updates, left to `installs`.
- **Accounts:** every attribute `dscl` read for the one person's account (uid, primary group, real name, home, shell,
  GeneratedUID, the hash kinds in `authentication_authority`, SecureToken), and its creation time, last password
  change and failed login count from `accountPolicyData`, to the microsecond. The groups: `id` gave 16, of which only
  3 name the account. The rest come from its primary group (staff), from `everyone` and `localaccounts`, whose records
  name no member (opendirectoryd puts every local account in them), and from groups that nest one of those by
  GeneratedUID (`nestedgroups`: `_lpadmin` and the `com.apple.access_*` groups nest admin; `_lpoperator` nests
  `_lpadmin`; the sharepoint group nests everyone). Worked out that way, the same 16. root, checked the same way
  afterwards: the same 23 as `id root`. `ShadowHashData` (the hash) is
  never read out; only its kinds are shown.
- **Network:** both services in the current set's order, the second (`en1`) marked hidden, which is why `networksetup
  -listnetworkserviceorder` lists only the first; both MAC addresses as `networksetup -listallhardwareports`; the
  lease as `ipconfig getpacket en0` (address, router, 1,800 s), its start in UTC at the VM's boot.

Not checked, so not read at first: remembered Wi-Fi networks (the virtual Mac has no Wi-Fi, and its airport
preferences hold none). Read since from the documented key names: entry 100. macOS keeps no registry of USB devices; `usb` says so on a Mac volume.

## 100. Remembered Wi-Fi networks, without a real list to check against (2026-11-22)

macOS keeps the networks it remembers in `/Library/Preferences/com.apple.wifi.known-networks.plist` (macOS 11 and
later) and, before that and beside it, in `/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist`.
`network` reads both now (`macsys._wifi`), by the key names mac_apt's `airport_preferences` plugin reads.

- **The newer list:** a dictionary of networks keyed by `wifi.network.ssid.NAME`. Each has `SSID` (bytes),
  `SupportedSecurityTypes`, `AddReason`, the dates `AddedAt`, `UpdatedAt`, `JoinedByUserAt`, `JoinedBySystemAt` and
  `LastDiscoveredAt`, a `BSSList` of access points (`BSSID`, `LastAssociatedAt`, and a `Location` with latitude,
  longitude, accuracy and time), and `__OSSpecific__` (`ChannelHistory`, `BSSIDList` of other access points,
  `CaptiveProfile`, `TemporarilyDisabled`).
- **The older list:** `Version`, `KnownNetworks` keyed by `wifi.ssid.HEX` (version 2500 and later) or
  `wifi.ssid.<HE X>` (before), `PreferredOrder` (those keys in order), and before version 15 a `RememberedNetworks`
  array. Each network has `SSIDString`, `SecurityType`, `LastConnected`, `BSSIDHistory` (version 1900),
  `ChannelHistory` and flags. `UpdateHistory` keeps earlier versions: each item's `Previous` is the whole list as it
  was (its own `Version`, `KnownNetworks` or `RememberedNetworks`, `PreferredOrder`), archived at its `Timestamp`
  when the file was upgraded (mac_apt reads it so). Read since 2026-11-23: each earlier network is listed, marked
  `from_update_history`, with when it was archived. The VM's list has no UpdateHistory, so this is checked only
  against made-up lists.

**What was checked:**
- **The virtual Mac,** its disk read with the VM stopped. It has the older list and its `.backup` copy, and no newer
  list. The older list is version 7200, an empty `PreferredOrder`, no `KnownNetworks`. `network` reads 0 networks.
- **The tests,** made-up networks in each shape: a name that is not UTF-8 and carries an escape code (shown in hex,
  printed escaped), a key no reader knows (named), access points past the cap (counted).

**What was not checked:** a real list. This MacBook has 38 remembered networks (`networksetup
-listpreferredwirelessnetworks`), but macOS's privacy protection refuses both files to every program without Full
Disk Access, root included (`install: Operation not permitted` under sudo). The owner declined giving Terminal that
access, since Terminal starts the agents. Until a real list is read, each finding that lists networks says so (limit
`macos-wifi-unchecked`). Whether the newer list records the order `networksetup` gives is not known.

## 101. cron, at and periodic on a Mac, from macOS's own programs (2026-11-23)

`persistence` on a Mac now lists its cron jobs, at jobs and periodic scripts (`cdexp/macsched.py`). Where macOS
keeps them was read from the macOS 27.0.1 virtual Mac's own programs and launchd jobs, its disk read with the VM
stopped:

- **cron:** `/usr/sbin/cron`'s strings name `/etc/crontab` and `/usr/lib/cron` with `tabs`, and no `cron.d`.
  `/usr/lib/cron` is a link to `../../var/at`. launchd's `com.vix.cron` starts cron while `/etc/crontab` exists
  (`KeepAlive` `PathState`) or when a crontab is put in `/usr/lib/cron/tabs` (`QueueDirectories`). The crontab lines
  are read by the Linux reader's parser: `/etc/crontab`'s with a USER field, a user's crontab without one.
- **at:** `/usr/libexec/atrun`'s strings name `/usr/lib/cron/jobs/`. `/usr/bin/at` names a job `%c%5lx%8lx` and
  writes `#!/bin/sh` and `# atrun uid=%ld gid=%ld` at its top; atrun reads the same name back. The fields were read
  as FreeBSD's at uses them (the queue letter, the job number, the time to run in minutes since 1970), which the
  real Mac below confirmed. `com.apple.atrun`'s plist on the VM has `Disabled` true, so a queued job runs only where an
  override enables atrun; each at job's row says which.
- **periodic:** not on the VM (no `/usr/sbin/periodic`, `/etc/periodic` or `/etc/defaults`). It is read by the
  layout periodic(8) documents for older macOS: the scripts of `/etc/periodic/daily`, `weekly` and `monthly`, the
  `local_periodic` folders (`/usr/local/etc/periodic` by default), and `/etc/periodic.conf` and
  `periodic.conf.local`, whose settings are each a row.

**What was checked:** the VM has none of these: no `/etc/crontab`, and empty `tabs` and `jobs` folders. `persistence`
on it lists the same rows as before. The tests use made-up crontabs, at jobs, periodic scripts and a
`local_periodic` folder.

**On the VM, writing them was refused.** Through `prlctl exec`, as root: `/etc/crontab: Operation not permitted`,
`crontab: tmp/tmp.404: Operation not permitted`, `at: cannot open lockfile /usr/lib/cron/jobs/.lockfile: Operation
not permitted`. macOS's privacy protection covers these places for that agent.

**Checked on a real Mac, macOS 27.2.1 (the owner's MacBook, the same day).** `tools/mac-cron-collector`, a
one-purpose app run as root (see the correction below), made a marked test crontab (three jobs: five time fields, a
step and range form, `@reboot`) and two at jobs (queues a and c, 30 and 45 days out), copied the cron and at files
as root, and removed the test entries again. `check.py` compared cdexp's reading of the copies with Apple's tools:
- **cron:** the tab file `/private/var/at/tabs/USER` (root, mode 600) begins with three comment lines that
  `crontab -l` leaves out (`# DO NOT EDIT THIS FILE`, when it was installed, the FreeBSD crontab.c version). The three
  jobs cdexp reads from the file are those `crontab -l` lists.
- **at:** the job files `a0000101c9427a` and `c0000201c996da` (the user's own, mode `-rwx------`) are jobs 1 and 2 in
  queues a and c. The time in each name, read as minutes since 1970, is the time `atq` gives in the Mac's zone (for
  example `01c9427a` is 2026-12-23T09:30Z, the `Wed Dec 23 01:30:00 2026` `atq` printed in the Mac's own zone). Each file is what
  `at -c` prints: `#!/bin/sh`, `# atrun uid=501 gid=20`, a `# mail` line, the saved environment, then the command
  last. `.SEQ` held the last job number (`00002`), and `.lockfile` is empty: both start with a dot and are not
  listed.
- **atrun:** no launchd override on that Mac, so each at job says atrun is disabled by its plist.
- **Without Full Disk Access,** as the user, the tabs folder was refused by its mode (`Permission denied`), and the
  jobs folder could be listed.

**Not checked:** `/etc/crontab` with a USER field on a real Mac (none there, and the test did not write one), and
periodic, which macOS 27 does not have. A finding with periodic rows says so (limit `macos-periodic-unchecked`).

**Correction (2026-11-23):** Full Disk Access was not in effect for that run, so root alone read the cron and at
files. Adding the app to the list had seemed to work but added nothing, because the app was in `/private/tmp`
(entry 102). Its root step also ran through AppleScript's helper, which does not carry an app's access.

## 102. Remembered Wi-Fi networks on a real Mac (2026-11-23)

Entry 100 read the Wi-Fi lists by mac_apt's key names, with no real list to check against. This entry checks them on
the owner's MacBook, macOS 27.2.1 (build 26B131), with the owner's agreement. `tools/mac-wifi-collector` copied the
three files as root and saved `networksetup -listpreferredwirelessnetworks` beside them. `check.py` compared the two.
The copies were deleted after the comparison, and no name, address or place from them is in the repository.

**Getting the files.** Both need root and Full Disk Access in one process. That took three tries:
- **An app in `/private/tmp`.** Adding it to Full Disk Access seemed to work in System Settings, but no entry
  appeared in the list. The same app copied to `~/Applications` could be added.
- **AppleScript's `with administrator privileges`, with the app in the list.** The copy ran as root and was refused
  (`Operation not permitted`). The command runs through a helper macOS starts, and macOS judges that helper on its
  own, without the app's access.
- **`sudo -S` started by the app,** with the password from the app's own dialog on standard input. This worked: the
  app stays the program macOS checks.

**What the Mac had:**
- **The newer list:** 39 networks. 38 have keys `wifi.network.ssid.NAME`, and one is a Passpoint (Hotspot 2.0)
  profile, keyed `wifi.network.passpoint.OPERATOR`. That one has no `SSID` but has `PasspointDisplayName`,
  `PasspointDomain` and `PasspointNAIRealmList`.
- **The older list:** `PreferredOrder` empty, no `KnownNetworks`. Its `.backup` holds only `Counter`.

**Names:** cdexp reads every name `networksetup` lists, byte for byte: 38 of 38. Two of the names differ only by
trailing spaces. The first comparison stripped them and reported a mismatch, which was the check's own error. The
Passpoint profile is the one network `networksetup` does not list. cdexp now names it by its display name and domain.

**Keys that differ from mac_apt's:**
- **`Hidden`** (all 39 networks) is written in place of `HiddenNetwork`. cdexp read only `HiddenNetwork`, so "hidden"
  was never shown.
- **`CaptiveProfile`** (36) is at the top level, not in `__OSSpecific__`. Some also hold `CaptiveWebSheetLoginDate`
  and `NetworkWasCaptive`. cdexp looked only in `__OSSpecific__`, so "captive portal" was never shown.
- `__OSSpecific__` holds only `ChannelHistory`, `CollocatedGroup`, `RoamingProfileType` and `TemporarilyDisabled`.
  There was no `BSSIDList` on this Mac.

All of those are read now, with these new fields: `AutoJoinDisabled`, `Public`, `Moving` and `ManagedByMDM` (flags);
`CachedPrivateMACAddress` (26 networks; the private address this Mac used on that network, which a router's logs
would show) with `CachedPrivateMACAddressUpdatedAt`; `LastDisconnectTimestamp` and `LastDisconnectReason` (a number;
its meaning is not documented); the Passpoint fields; and each access point's `Channel` (152 of 152). The access
points also carry `ChannelFlags`, `DHCPServerID`, `IPv4NetworkSignature`, `IPv6NetworkSignature` and
`AWDLRealTimeModeTimestamp`, which are not read yet.

Still not read, and named on each network's `not read:` line: `SystemMode`, `JoinedBySystemAtWeek`,
`BrokenBackhaulState` and its time (the key is spelled `BrokenBackhaulStateUdatedAt`), `CachedNetworkID`,
`PayloadUUID`, `UserPreferredNetworkNames`, `is2GHzBssPresent`, `PrivateMACAddressEvaluatedAt`, `SeamlessSSIDList`.

**Order:** the order `networksetup` gives is not `PreferredOrder` (which is empty), and no recorded time sorts the
networks in that order (added, updated, joined by the user, last seen). Where it comes from is not known.

**Not checked:** the times, access points, places and private addresses. No Apple tool shows them, so there is
nothing to compare against. The limit `macos-wifi-unchecked` and its note now say exactly that.

**Other readers, found afterwards (2026-11-23).** General web search found none of these keys. A signed-in GitHub
code search (`gh search code`) on the key names found them in independent readers: osquery's `wifi` table, MARS
(`wifi_summary.py`, 2025-12), exhume_artefacts (`network.rs`, 2026-11) and WiFiCheck. All of them read `Hidden` and
`CaptiveProfile` from the network's own record, as found on the real Mac. They also say:
- `UserPreferredNetworkNames` maps a name to a time.
- `SeamlessSSIDList` holds SSIDs as bytes.
- `CollocatedGroup` holds other networks' keys.
- An access point's `DHCPServerID` is four bytes of an IPv4 address.

None of them says what `LastDisconnectReason`'s numbers mean. osxripper and MARS read
`/Library/Preferences/SystemConfiguration/com.apple.wifi.message-tracer.plist`: `AssociationSSIDMap`,
`InternalAssociationSSIDMap`, `RoamSSIDMap` and `FailedJoinSSIDMap` (counts keyed by `<HE X>` SSID bytes),
`LastSubmissionTimestamp` and `PendingList`. It is documented up to macOS 11, and the first collection did not copy it.

Decompiled copies of Apple's CoreWiFi framework published on GitHub include `CWFNetworkProfile`, the class behind
these records. Only its key strings were taken, about 90 that the real file did not have. Among them are
`ReceivedFromDeviceName`, `ReceivedFromDeviceAt` and `ReceivedFromDeviceID` (a network shared from another device),
`RemovedAt` and `RemovedByVersion`, `AddedByVersion`, `NetworkOfInterestHomeState` and `WorkState`,
`TotalNetworkUsage`, `LowDataMode`, the private address mode the user chose, and the Passpoint and EAP settings.

**What `network` does with them now:**
- **Keys the real Mac had** are named fields: `SystemMode`, `JoinedBySystemAtWeek`, `is2GHzBssPresent`, the
  backhaul state, `CachedNetworkID`, `PayloadUUID`, `PrivateMACAddressEvaluatedAt`, `RoamingProfileType`,
  `UserPreferredNetworkNames`, `SeamlessSSIDList` and `CollocatedGroup`, and each access point's `ChannelFlags`,
  `DHCPServerID`, `DHCPv6ServerID`, network signatures and `AWDLRealTimeModeTimestamp`.
- **The other CoreWiFi keys** are given under `more` by their own names, each as the type found. A list gives its
  first 20 items, and a dictionary gives only its key names, so no EAP setting's value is shown.
- **The older list's settings** are shown. Its private address keys are key material, so only their size is given.
- **The message tracer's counts** are shown by network (limit `macos-wifi-counts-unchecked`).

All of these share the file's allowance of items, as the access points do. A test points every network's keys at one
200,000-item list.

### The second run (2026-11-23)

The collector was rebuilt to copy the message tracer as well, and run once more on the same Mac. `check.py` printed
counts only, and the copies were deleted after it.

- **The record fields** gave the same counts as the census above, with 0 problems. None of the about 90 other
  CoreWiFi keys was present, so `more` was empty, and no key was left unread.
- **The settings:** all 13 that cdexp names were present in the older list.
- **The message tracer** was there, with 21 networks. It had only `AssociationSSIDMap`, `InternalAssociationSSIDMap`
  (the same 21 networks in both, each with a whole-number count), `LastSubmissionTimestamp` (a date) and
  `PendingList` (6 items). It had no `RoamSSIDMap` and no `FailedJoinSSIDMap`.
- **Its keys are not in the form osxripper and MARS read.** macOS 27.2.1 writes each SSID as the description of its
  bytes, `{length = N, bytes = 0x4578616d706c65}`, not `<4578616d 706c65>`. cdexp's first reader took every one as
  text, so it gave 0 of 21 names right. For more than 24 bytes, the description keeps the first 16 bytes and the
  last 8, in groups of 4, with ` ... ` between them, so the rest of the name is not in the file.
- **After the fix:** 19 keys were whole names, and 18 of them are in `networksetup`'s list. The other 2 were
  shortened, and 1 of them matches a listed name's start, end and length, compared as bytes. (One cuts a character
  that is more than one byte, so a text comparison fails.) So 2 of the 21 networks with counts are no longer in the
  Mac's remembered list. The tracer keeps counts for networks the Mac has forgotten.

**Not checked:** the counts themselves. No Apple tool shows them. The roam and failed-join maps did not occur here.

## 103. cron and at from Apple's own source (2026-11-23)

After the Wi-Fi work showed that searching GitHub code first saves a real-Mac hunt, the same search was run for
macOS's cron and at (`gh search code` on `/private/var/at/tabs`, `/usr/lib/cron/jobs`, `atrun uid=`,
`com.vix.cron` and others). Other tools that read them: Objective-See's KnockKnock, Thomas Reed's pict,
MacPersistenceChecker, rootstock, osquery's and mondoo's crontab tables, and Lynis. Each lists the tab files, or
just the folders. None reads more of them than cdexp already did.

Apple publishes the source of both: `cron` (cron-52, Paul Vixie's cron) and `system_cmds` (system_cmds-1042,
which holds `at` and `atrun`). Read for facts only, no code taken, they say:

- **crontab writes three comment lines at the top of every tab:** "DO NOT EDIT THIS FILE", then the file it installed
  and when (`# (NAME installed on TIME)`, `ctime(3)`: the Mac's local clock, with no zone), then the cron version.
  NAME is `-` for a crontab piped in, `/tmp/crontab.XXXXXXXXXX` for `crontab -e`, or the file named on the command
  line. `crontab -l` leaves these lines out, which is why research log 101 saw only the jobs.
- **A new tab is written first as `tmp/tmp.PID`** under `/usr/lib/cron`, then moved into `tabs`. One left there was
  not finished, and cron does not read it.
- **cron skips a tab whose name starts with a dot, and one named for no account** (`getpwnam`).
- **at writes a third line, `# mail LOGIN N`:** the login name (`getlogin`, else `LOGNAME`, else the uid's name), and
  whether to mail the output. atrun refuses a job without it. So a job queued with `sudo at` has uid 0 and names the
  person who typed it.
- **atrun clears the owner's execute bit when it starts a job**, and deletes past jobs whose bit is clear. A job
  file without it was started. atrun also refuses a link, a file with more than one link, and a job whose header
  uid or gid is not the file's owner.
- **Queues:** a lower-case queue runs at its time. An upper-case queue, and `b`, are batch: one at a time, once the
  load average is under 1.5.
- **`.SEQ` in the jobs folder holds the last job number at gave**, in hex (`%05lx`). Job output is kept in
  `/usr/lib/cron/spool` while the job runs, and until it is mailed.
- **Background Task Management can stop both.** With Apple's `cronBTMToggle` feature on, cron runs a job, and atrun
  a queued job, only when BTM has the `cron` subsystem enabled. Otherwise atrun marks the job as started and does
  not run it. This is the switch System Settings > General > Login Items & Extensions calls **Legacy Background
  Tasks**: "Allow command line tools to be used for automating scheduled background tasks." The pane
  (`LoginItems.appex` on macOS 27.2.1) shows it with `CronItemView` and `CronItemController`, and sets it with
  `BTMSetEnablementStatusForSubsystemAndUID`, behind the same `cronBTMToggle` flag (from its strings and its
  English `Localizable.loctable`). Where BTM keeps it: below.

**What `persistence` does with them:**
- a `crontab` row per tab: what it was installed from and when, the cron version, and whether a local account has
  its name;
- a `crontab` row for each unfinished tab in `tmp`;
- the `# mail` login on each at job, whether atrun has started it (APFS and HFS+ keep the mode), and the batch queues
  as batch;
- an `at counter` row for `.SEQ`, and an `at output` row for each file in `spool`;
- a note on the BTM switch wherever a cron or at job is listed.

The file owner is not in cdexp's index, so atrun's owner check is not made.

### Checked on a real Mac (2026-11-23)

The cron collector was rebuilt to become root through `sudo` with its own dialog, as the Wi-Fi collector does. It now
also copies `.SEQ`, `spool`, `tmp`, the allow and deny files, and BTM's store, and saves `sfltool dumpbtm`. It was run
on the same Mac, macOS 27.2.1, with Full Disk Access: `seed` (a crontab piped in, and at jobs in queues `a`, `c` and
`b`), `collect`, then `clean`, which left no crontab and no at job. `check.py` found 0 problems:

- **The tab header** names `-`, and its time, read by the Mac's own zone, is within two minutes of the tab's mtime.
- **Each at job's `# mail` line** names the login that queued it. None of the 3 had its execute bit cleared, as none
  had started. Queue `b` is read as batch, and `a` and `c` are not. macOS's `atq` gives no queue column.
- **`.SEQ`** held 5, the highest job number `atq` listed.
- **The crontab and at jobs** matched `crontab -l`, `atq` and `at -c`, as in research log 101.
- **Background Task Management:** `sfltool dumpbtm` listed 205 records of the usual types (apps, developers, legacy
  daemons and agents, login items and others), and none names cron or atrun.
- **BTM's store was not copied on the first run.** The app's Full Disk Access switch was off, and the copy gave no
  error. A second `collect`, with the switch on, copied 7 stores: `BackgroundItems-v13.btm` and `-v16.btm` (older
  formats, left from earlier macOS), a small `-v18.btm` (an index of users), and one `-v18-UUID.btm` per user.
- **The switch is in uid −2's store.** Its `userSettings` (class `BTMUserSettings`) holds `enablementStatus`
  `{BTMSubsystemCron: true}`. The stores of uid 0 and of both accounts have an empty `enablementStatus`. This
  matches Apple's source, which asks for the cron subsystem's status for `BTMGlobalDataUID`. The same settings
  hold `generation`, `backgroundAppRefreshLoadCount`, `serviceManagementLoginItemsMigrated` and
  `launchServicesItemsImported`. `persistence` now reads the switch. When it is false, it marks every cron and at
  job as off; either way, a note gives its value and the store.

**Off, checked the same day.** The owner turned Legacy Background Tasks off, and `collect` was run once more. uid −2's
store then held `{BTMSubsystemCron: false}`, and the others were still empty. So `true` and `false` are that switch
on and off. That cron and atrun then run no job comes from Apple's source; no job was watched not running.

**Not seen on this Mac:** a started job's cleared bit, job output in `spool`, and an unfinished tab in `tmp`. These
are read as Apple's source says, and checked on made-up files only.

## 104. Open questions

- The XFS planner doesn't prefetch B+tree-format directories (very large directories).
- Storage Spaces parity layouts (simple and two-way mirror spaces are read); EFS decryption with a user's key
  (backlogged); Data Deduplication's reparse format 0x0201 and volumes from other Windows versions.
- (Answered since: throughput from inside the same Azure region, in [benchmarks](benchmarks.md).)
