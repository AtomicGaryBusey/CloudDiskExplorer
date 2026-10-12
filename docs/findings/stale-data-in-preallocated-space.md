# Finding: preallocated space was read as file contents (NTFS ValidDataLength, XFS unwritten extents)

**Status:** fixed in Cloud Disk Explorer. NTFS: `files.ValidLengthStream` (Cloud Disk Explorer's own reader); the evidence was
added to the existing upstream issue
[fox-it/dissect.ntfs#59](https://github.com/fox-it/dissect.ntfs/issues/59). XFS: `cdexp/xfsfix.py`;
reported upstream as [fox-it/dissect.xfs#55](https://github.com/fox-it/dissect.xfs/issues/55).
ext4 was already correct.

## The problem

Filesystems let a program allocate space for a file before writing it. The operating system then
reads the unwritten part as **zeros**, but the disk blocks still hold whatever was there before,
often a deleted file's data.

- **NTFS** keeps a *valid data length* (VDL) for each non-resident stream. Bytes between the VDL
  and the file size read as zeros. `SetEndOfFile`, `fsutil file createnew` and many databases,
  caches and logs leave a VDL below the file size.
- **XFS** marks extents that were allocated but never written (`fallocate`, preallocation) as
  *unwritten* with the top bit of the extent record.
- **ext4** has the same concept (the high bit of `ee_len`). dissect.extfs already reads these as
  zeros.

dissect.ntfs ignores the VDL, and dissect.xfs ignores the unwritten flag. Before the fix, Cloud Disk Explorer
extracted the stale blocks as the file's contents. The results:

- **Wrong hashes.** An extracted file's SHA-256 doesn't match what Windows or Linux reports for the
  same file, so it can't be matched against known-file sets or another examiner's copy.
- **Contamination.** Data from deleted files is presented as the contents of an unrelated live
  file. A keyword hit or a carved artifact can then be attributed to the wrong file.

## How common it is

A clean Windows Server 2019 system volume has **123 files** with VDL below their size. They
include the registry transaction logs (`SOFTWARE.LOG1`, `SOFTWARE.LOG2`, `SYSTEM.LOG2`), the
Internet Explorer/Edge `WebCacheV01.dat`, font caches and ESE checkpoint files.
`FontCache-FontFace.dat` (16 MiB, VDL 2.9 MiB) had **13.7 MB of non-zero stale data** past its VDL.

The default Windows triage collection (`cdexp collect`, 695 files) on the same disk contains **55
such files**, among them the `SOFTWARE`, `SAM` and `DEFAULT` hives. In **16** of them the region past
the VDL held non-zero stale data, **5.0 MB in total**: event logs (up to 836 KB in one `.evtx`),
`Amcache.hve`, `SRUDB.dat` and its `.jrs` logs. Before the fix, all 16 were exported with hashes
that Windows would never produce. In the three event logs checked, the stale bytes contained no
EVTX chunk or record signatures, so log parsers would most likely not have misread them. The
hashes and the contamination of the content were still wrong.

## Verification

**NTFS on Windows Server 2022** (`tests/azure/seed-vdl.ps1`). The script filled free space with
random data, deleted it, then created `prealloc.bin` (`fsutil file createnew`, 8 MiB, VDL 0) and
`partial.bin` (1 MiB written, size set to 6 MiB). Windows' own SHA-256 values:

| File | Windows | Cloud Disk Explorer before | Cloud Disk Explorer now |
|---|---|---|---|
| `prealloc.bin` | `2daeb1f3…` | `7636def5…` (8,355,943 non-zero bytes of the deleted data) | `2daeb1f3…` |
| `partial.bin` | `fa4aefd4…` | `669d1f24…` | `fa4aefd4…` |

**XFS and ext4 on Linux** (`tests/fixtures/make-prealloc.sh`, `tests/test_prealloc.py`).
`fallocate` was used over blocks of deleted files, including a file with a hole, then an unwritten
extent, then data. On XFS, Cloud Disk Explorer returned the deleted files' text for all three files; it now
matches Linux. ext4 matched before and after.

## What Cloud Disk Explorer does now

- Every read (`cat`, `cp`, `collect`, GUI download and export) returns zeros past the NTFS VDL and
  for XFS unwritten extents, as the OS does. Those regions are not downloaded at all.
- The manifest notes the range: `bytes 1048576-6291456 are past the valid data length and read as
  zeros, as on Windows (the clusters there may hold older data)`.
- `stat` shows the valid data length when it is below the size.
- The stale data still has forensic value, so it stays reachable on purpose: on NTFS,
  `cdexp cat --raw` reads past the VDL as stored on disk.
