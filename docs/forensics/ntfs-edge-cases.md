# NTFS edge cases and traps

Cloud Disk Explorer was tested against NTFS volumes deliberately filled with edge cases and traps:

- **Real Windows Server 2022 volumes.** Planted with `tests/azure/seed-ntfs-traps.ps1` and
  `seed-ntfs-traps-2.ps1`. Windows itself recorded the ground truth (link targets, hard-link
  counts, refusals, SHA-256 hashes) in a manifest on the volume.
- **An ntfs-3g volume** (`tests/fixtures/make-ntfs-traps.sh`). It holds what Windows refuses to
  create, such as names that differ only in case, characters that are illegal in Win32 names, and
  more than 1,024 names for one file.
- **A third ntfs-3g volume** (`tests/fixtures/make-ntfs-meta.sh`) with metadata that the native NT
  API sets; see [the section below](#native-nt-api-metadata). Checked by `tests/test_ntfs_meta.py`.
- **A second ntfs-3g volume** (`tests/fixtures/make-ntfs-tricks.sh`) with the on-disk results of
  SEC Consult's [Pentester's Windows NTFS tricks collection](https://sec-consult.com/blog/detail/pentesters-windows-ntfs-tricks-collection/);
  see [the section below](#sec-consult-ntfs-tricks). `tests/test_ntfs_tricks.py` checks every file
  and stream against what Linux reads.

Every row below was verified. "Fixed" means Cloud Disk Explorer got it wrong at first and now handles it.

## Links and reparse points

| Case | Windows behavior | Cloud Disk Explorer |
|---|---|---|
| File symlink (absolute, relative), directory symlink, UNC target | Reparse point `IO_REPARSE_TAG_SYMLINK` | Shown as `l` with its target (`ls -l`, `stat`) — **fixed** (they were shown as plain files) |
| Junction (`mklink /J`) | Reparse point `IO_REPARSE_TAG_MOUNT_POINT` on a directory | Shown as `j` with its target — **fixed** |
| Junction to its own parent (`loop-up -> T:\links`) | Recursion trap for naive walkers | Harmless: Cloud Disk Explorer builds the tree from the MFT and never follows links |
| Symlink loop (`loop-a -> loop-b -> loop-a`), dangling symlink | | Listed with targets; never followed |
| Interix / SFU symlink (written by ntfs-3g) | A system file holding `IntxLNK\x01` and the target | Shown as a symlink; exports copy its stored bytes (never the target), with a manifest note — **fixed** |
| An ordinary file whose data starts with `IntxLNK\x01` (any user can write one) | A plain file: Interix links carry the SYSTEM attribute | A file, read and exported as one; only a file with the SYSTEM attribute is a link — **fixed** (such a file was shown as a symlink and left out of `cp -r`, `collect` and GUI exports) |
| WSL symlink (`IO_REPARSE_TAG_LX_SYMLINK`) | | Target parsed |
| WOF-compressed file (`compact /exe:xpress4k`, `/exe:lzx`, CompactOS) | Reparse point `IO_REPARSE_TAG_WOF`; the main stream is empty and sparse; the data is in `WofCompressedData` | Decompressed (XPRESS 4K/8K/16K, LZX) to bytes identical to Windows' hashes — **fixed** (they were extracted as all zeros) |
| Deduplicated file (`IO_REPARSE_TAG_DEDUP`) | The data is in the chunk store; the reparse point is non-resident | Rebuilt from the chunk store to bytes identical to Windows' hashes, or a clear error — **fixed** (the non-resident reparse point was not read, so such files were extracted as all zeros) |
| Cloud Files placeholder whose data isn't on disk | | Clear error; never zeros |

## Hard links

| Case | Windows behavior | Cloud Disk Explorer |
|---|---|---|
| 1,023 extra links to one file | The 1,024th fails: *"An attempt was made to create more links on a file than the file system supports"* | `stat` reports "1024 names for this MFT record" |
| More than 1,024 names (ntfs-3g allows 1,101) | Windows would consider this file invalid | Indexed and read correctly — **fixed**. The names spill into extension MFT records, and a [dissect.ntfs bug](../findings/dissect-ntfs-attribute-header.md) lost the file's `$DATA` |
| An in-use extension record that names a base record it does not belong to (a stale record, or a forged one) | | Merged only when the base is in use, has the sequence number the extension names, and (when its `$ATTRIBUTE_LIST` is resident) lists it; otherwise the extension adds no names to that file — **fixed** |

## Alternate data streams and the stream syntax

| Case | Cloud Disk Explorer |
|---|---|
| 50 streams on a file; a stream on a directory; a 5 MiB stream; a zero-length stream; a Unicode stream name | Listed by `ls -l`/`stat`; read with `cat PATH:STREAM`; the 5 MiB stream matches Windows' hash |
| `NAME::$DATA` (the main stream), `NAME:STREAM:$DATA` | Supported — **fixed** |
| A stream name that contains a colon (possible on ntfs-3g volumes) | Resolved by trying each colon split, against the index |
| A POSIX file name that contains a colon | The full path is tried first, so the file wins over a stream interpretation |
| `DIR:$I30:$INDEX_ALLOCATION` | Raw attribute contents (for INDX slack carving); other types such as `::$REPARSE_POINT` work too |

## `$INDEX_ALLOCATION` / `$I30` tricks

| Case | Windows behavior | Cloud Disk Explorer |
|---|---|---|
| `mkdir "X::$INDEX_ALLOCATION"` | Creates directory `X` | Normal directory |
| Writing to `file.txt:$I30:$INDEX_ALLOCATION` | **Converts the file into a directory.** The `$DATA` attribute is replaced by an `$I30` index root, so the original contents are destroyed, not hidden | Shown as a directory (which it now is); its raw `$I30` attributes are readable |

## Native NT API metadata

The [Undocumented Functions of NTDLL](http://undocumented.ntinternals.net) reference documents the
native API under the Win32 one. These calls change what an NTFS volume holds; the right column says
how Cloud Disk Explorer shows the result. Counts are from four clean Windows Server 2016, 2019 and
2022 volumes, so that a planted value stands out.

| Native call (information class or FSCTL) | On disk | Cloud Disk Explorer | Clean volumes |
|---|---|---|---|
| `NtSetInformationFile(FileBasicInformation)`: timestamps, attributes | `$STANDARD_INFORMATION` | All four times with 100 ns precision next to the `$FILE_NAME` times, and a timestomping warning; attributes | |
| `FileRenameInformation`, `FileLinkInformation`, `FileDispositionInformation` | `$FILE_NAME`, hard links, deleted records | Every name, hard-link counts, deleted and orphaned entries | |
| `FileEndOfFileInformation`, `FileAllocationInformation`, `SetFileValidData` | Size, allocation and valid data length | Zeros past the valid data length as on Windows (`cat --raw` for the clusters); file slack with `cat --slack` — **new** | |
| `FileShortNameInformation` (SetFileShortName) | A DOS-namespace `$FILE_NAME` | `stat` and Properties show the 8.3 name; `ls -l` and `find --with odd-short-name` flag one not derived from the long name — **new** | 0–3 flagged, all left by the Edge installer's renames |
| `NtSetEaFile`, `NtCreateFile` EaBuffer (`FileFullEaInformation`) | `$EA` and `$EA_INFORMATION` | Each EA decoded (name, flags, size, preview); `find --with ea` / `unusual-ea`; exported as `NAME[$EA]` — **new** (EAs were invisible) | Thousands with EAs, all Windows' own (`$CI.CATALOGHINT`, `$KERNEL.PURGE.*`); 0 unusual |
| `FSCTL_SET_OBJECT_ID`, link tracking (`FileObjectIdInformation`) | `$OBJECT_ID`, and birth IDs in `$Extend/$ObjId` | Object ID plus birth volume, object and domain IDs, with the time and MAC address in version 1 UUIDs — **new** | 6–17 |
| `NtSetSecurityObject`, creation | `$STANDARD_INFORMATION` SecurityId, `$Secure` | Owner and group SIDs, with well-known names — **new** | |
| Transactions (`NtCreateTransaction`, `CreateFileTransacted`) | `$LOGGED_UTILITY_STREAM` `$TXF_DATA` | `TxF` marker; `find --with txf` — **new**. The `$Extend/$RmMetadata` files are listed and exportable | 10–18 (the Credential Vault uses TxF) |
| `FileStreamInformation`, `FileCompressionInformation`, `FSCTL_SET_SPARSE`, `FSCTL_SET_REPARSE_POINT`, EFS | Streams, LZNT1, sparse runs, reparse points, `$EFS` | See the other sections | |
| Names that only the native API accepts (trailing dots and spaces, `<>:"\|?*`, reserved device names) | `$FILE_NAME` | Listed exactly; quoted when ambiguous; Windows-safe exports | |

Limits: EA names are classified by name only, so a user-mode program could reuse a Windows EA name
that does not start with `$KERNEL.` (and kernel-mode code can write any name). TxF is detected by
its marker only; the transaction log in `$Extend/$RmMetadata` is exported, not interpreted. The
short-name check is a heuristic.

## The MFT mirror ($MFTMirr)

Prompted by MFTparser's [$MFTMirr (MFT Mirror): What It Holds and When NTFS Uses It](https://www.mftparser.com/en/blog/mftmirr)
(May 2026). Measured on Windows Server 2016, 2019 and 2022 volumes, two of its claims don't hold
there: the mirror holds **4 records** (one 4 KiB cluster: `$MFT`, `$MFTMirr`, `$LogFile`, `$Volume`),
not 16, and it sits at **LCN 2**, near the start of the volume, not in the middle. All four mirrors
matched `$MFT` exactly.

| Case | Cloud Disk Explorer |
|---|---|
| Mirror differs from `$MFT` (corruption, a crash between the two writes, a wiper or editor that changed one copy) | Every index build compares the copies and warns; `check-times` reports which record differs and which copy is intact — **new** |
| `$MFT` record 0 broken (it locates the whole MFT) | The volume is opened through the mirror's intact copy, as Windows does at mount; `info` says so — **new** (the volume could not be opened) |
| Both copies broken | Reported as unreadable, never guessed |
| Collection | `collect -t windows` now includes `$MFTMirr` |

Tested in `tests/test_mftmirror.py` by damaging copies of an ntfs-3g volume.

## Volume structures: boot sector backup and `$BadClus`

`cdexp check-volume` (with the mirror comparison above).

| Case | Measured | Cloud Disk Explorer |
|---|---|---|
| Backup boot sector, freshly formatted volume | The volume's last sector; the boot sector's sector count leaves it out (Windows Server 2016 OS disk; ntfs-3g) | Compared — **new** |
| Backup boot sector, volume extended after formatting | The sector count covers the whole partition; the copy is the sector **just past the partition** (Server 2019 and 2022 OS disks resized by Azure) | Found there too — **new** |
| Backup boot sector on BitLocker | Past the partition, **encrypted with the volume** (Server 2022 data volume): it reads as random bytes from the disk and matches once decrypted | Read through the volume key — **new** |
| Boot sector changed (bootkit, wiper) | — | The regions that differ are named (jump, OEM ID, BPB, boot code, signature) — **new** (tested by changing the boot code) |
| Unnamed `$DATA` attribute on a directory (data most likely written by editing the MFT directly; chkdsk accepts it) | None on four Windows volumes | Shown by `stat` and the GUI, found with `find --with dir-data`, reported by `check-volume`, read with `cat 'DIR::$DATA'`, exported as `DIR[$DATA]` — **new** (was invisible; tested by adding one with a disk-editor-style MFT edit) |
| `$Extend/$Reparse` or `$Extend/$ObjId` out of step with the files (direct MFT write: a planted or retargeted junction, a file removed without NTFS, a changed object ID) | Index and files agree on all four test volumes: 46, 46, 196 and 9 reparse points, 13, 15, 4 and 1 object IDs | Every disagreement reported, both ways — **new** (tested by changing a junction's tag, freeing its record, and changing an object ID on an ntfs-3g volume) |
| Data in file system slack or volume slack | All zeros on four volumes (volume slack holds only the backup boot sector) | `check-volume` reports non-zero bytes and exports them — **new** |
| Data outside every partition | Seven Azure disks: partition tables, backup boot sectors, stale VHD footers and GPTs left by resizes, a 16-byte identifier at 64 KiB, Azure's undocumented "VhdePref" data; one unexplained sector on an ADE Linux data disk | `check-disk` names the known structures and reports the rest — **new** (tested by planting data before the first partition and after the last) |
| Clusters marked bad in `$BadClus:$Bad` | 0 on all four test volumes (no virtual disk has real bad sectors) | Reported and exportable with hashes (`--extract-bad`) — **new** (tested by marking a cluster that holds hidden data) |

## Directory index slack and MFT record slack

`cdexp index-slack`, `stat` and `cat --record-slack`.

| Case | Measured | Cloud Disk Explorer |
|---|---|---|
| Removed `$I30` entries | NTFS moves the end-of-block entry (16 bytes) down over the first stale entry's header, and a later removal can overwrite half of the next one's file reference (seen on a Server 2019 `/Users` block); the keys survive | Keys are carved by their parent reference, so entries without a header are still found; a header is trusted only if its reference is possible — **new** |
| Stale copies | 66,474 of 67,547 slack entries on a clean Server 2019 volume are copies of live entries (9,896 with older times) | Hidden unless `--all` — **new** |
| Deleted, renamed and moved files | 215 shown on that volume; all 41 long names in the journal's window confirmed by it | Listed with what the file's record says now — **new** |
| MFT record slack | 9.3% of records on a clean Server 2019 volume have some; nearly all of them hold names (a directory's index entries from before it grew out of the record) | `stat` (and the GUI) shows it; `cat --record-slack` writes it — **new** |
| Sequence numbers | NTFS raises a record's sequence number when it frees it | `stat` and the GUI show it, and say whether a deleted entry's record is free or reused — **new** |

## The change journal

`cdexp journal`.

| Case | Measured | Cloud Disk Explorer |
|---|---|---|
| Record versions | Version 2 only (551,956 records on three Windows Server volumes) | 2 and 3 read; 4 (range tracking) counted — **new** |
| Paths of files in deleted folders | The journal had wrapped: a folder's creation was gone and its files' records came before the folder's own deletion record | Two passes: directory names are learned from the whole journal first. 0 of 551,956 records without a full path — **new** |
| No journal (never turned on, or `fsutil usn deletejournal`) | The Server 2022 data volume had none | Said so, pointing to older snapshots and shadow copies |
| Rule matching | ntfstool's `usn.analyze` matches names case-sensitively, so its own Prefetch rule misses `MIMIKATZ.EXE-....pf` | The same rule format, matched ignoring case, with a `path` key — **new** |

## Timestamps

| Case | Cloud Disk Explorer |
|---|---|
| All eight MACB times (`$SI` and `$FN`) | Shown to 100 ns in `stat` and the GUI, with whole-second and whole-millisecond marks and the time pattern of Galhuber and Luh (ARES 2021) — **new** (`$FN` changed and accessed were not indexed, and `stat` showed whole seconds only) |
| `SetFileTime`-style timestomping (`/stomped.txt` in `make-ntfs-meta.sh`) | Pattern `... $SI.M < $FN.C = $SI.C`, whole-second marks, `find --with truncated-times` |
| Direct MFT write of `$SI` and `$FN` times (SetMace), emulated on a Windows-made volume | `cdexp check-times`: the `$I30` entry, the journal's `FILE_CREATE` record and the `$LogFile` creation image contradict it (each within its reach) — **new**; 0 findings on three clean volumes |
| 8.3 name's `$FILE_NAME` times differing from the long name's | Shown separately; this is normal on 0.5-3.6% of records of clean volumes, so it is not flagged |
| Years 1601 and 9999 | Stored and shown exactly (see File types and attributes) |

Baselines from clean Windows Server volumes, and what the paper's rules mean in practice:
[findings/ntfs-timestamps-on-real-systems.md](../findings/ntfs-timestamps-on-real-systems.md).

## SEC Consult NTFS tricks

The tricks in SEC Consult's collection change how Windows *names and shows* entries; on disk they
are ordinary directories, files and streams. Cloud Disk Explorer reads the MFT, so it sees them as
they are. The point is to show them clearly and to export them completely.

| # | Trick | On disk | Cloud Disk Explorer |
|---|---|---|---|
| 1 | Create a folder where only files are allowed: `mkdir "X::$INDEX_ALLOCATION"` (CVE-2018-1036) | A normal directory | Listed and exported as a directory |
| 2 | Hide a payload in a stream of a directory: `C:\Windows\Tracing:test.dll` | A named `$DATA` attribute on a directory | `ls -l` and `stat` list it; `find '*.dll'` finds it; `cp -r`, `collect` and GUI exports write it as `Tracing[test.dll]` — **fixed** (exports skipped all streams, and `find` ignored stream names) |
| 2 | Upload-filter bypass: a file named `:foo.ps1` lands at `uploadedData:foo.ps1` | A stream on the upload directory | As above — **fixed** |
| 2 | Stream names with characters Windows forbids in file names (`<b>x"y*z?\|<i>`, `..`) | Legal in stream names | Shown and read exactly; exports keep them inside the output folder (`..` becomes `__`) |
| 3 | `...`, `....` directories (made with `::$INDEX_ALLOCATION` or `mkdir "....\....\"`) that Explorer can't open and that loop PowerShell's `Get-ChildItem -Recurse` | Directories named `...` | Listed as `'...'` (quoted), browsed and exported normally; nothing loops, because the tree comes from the MFT — **fixed** (names were not marked) |
| 4 | A junction named `...` that hides its target from `dir`, chained junctions | Reparse points | Target shown (`stat`, `ls -l`); never followed |
| 5 | A stream on the root directory, `echo 123 > C:\:abc.txt`, which `dir /r` hides | A named stream on MFT record 5 | `stat /` lists it, `ls /` notes it on stderr, the GUI shows a banner, exports write `[abc.txt]` — **fixed** (the root's streams were dropped from the index) |
| 5 | A stream on `...` or on `test. .`, which `dir /r` and `streams.exe` can't see | Named streams | Listed, read and exported like any other stream |
| 5 | Directories named `. .`, `.. `, `. `, `b ` (trailing dots and spaces that Windows strips) | Directories with those names | Shown quoted (`'. .'`, `'.. '`) so they can't pass for `.` and `..`; exports on Windows rename them (`_`, with a ` (ref N)` suffix) and the manifest keeps the real name — **fixed** (names were not marked) |
| 6 | Hide a process binary: `file. .` runs, while tools show the signed `file` or `filex x` | Three files: `file`, `file. .`, `filex x` | Each listed and read separately; `'file. .'` is quoted so it stands out next to `file` |
| — | `cmd.exe` obfuscation (`^`, `""`, `%VAR:~0,-N%`, `/\/` separators, UNC paths) | Not a filesystem trick | Out of scope; such command lines are found in collected logs and scripts |

The GUI search finds stream names too (a result shows as `Tracing:test.dll`), and quotes the same
names in the grid, the tree, the breadcrumbs and the Properties pane.

## Names

| Case | Cloud Disk Explorer |
|---|---|
| `CON`, `aux`, `COM1.log`, `LPT9`, `NUL.txt`, `con.d`, trailing dot or space, leading space | Listed exactly. Exports on Windows rename them (`_CON`, `trailing_`); the manifest keeps the original |
| `<>:"\|?*` and backslash in names (ntfs-3g) | Listed exactly; exports on Windows replace them with `_` |
| U+202E (right-to-left override), ESC and other control characters | Shown escaped (`\u202e`, `\x1b`) in the CLI and the GUI |
| 255-character names; a 1,176-character path; 300-level-deep directories | Work |
| Emoji (characters past U+FFFF, two UTF-16 units each): single, ZWJ sequences (family, rainbow flag), skin tones, VS16, flags, an emoji folder, a 60-emoji name | Read, found, exported and downloaded with the exact name on ext4, XFS, NTFS, exFAT and FAT32 (`tests/test_emoji.py`). A zero-width joiner *between two emoji* is shown as is; anywhere else it is escaped (`\u200d`), like any invisible character |
| A lone UTF-16 surrogate (half an emoji; NTFS, exFAT and FAT allow any 16-bit unit) | Shown and stored as the text `\uD83D`, which no real name can contain (`\` is not allowed in these file systems); the file reads normally, and `cat '/lone-\uD83DSURRX.txt'` finds it. Before 2026-10-13 one such name stopped the whole NTFS index build, and the file could not be read (dissect.cstruct decoded the name strictly) |
| ext4/XFS names that are not UTF-8 | Shown and stored as `\xff` text; exported with `_xff` |
| `/` or NUL inside a name (no file system allows them; a crafted record can hold them) | Shown and stored as `\x2f` and `\x00`, so `Windows/System32/evil.dll` in the root stays one name in the root instead of posing as a file in `/Windows/System32`; the build warns and counts them — **fixed** |
| A path over 32,767 characters (a crafted chain of nested directories) | Listed under `/$Orphan` with a warning, so the index does not grow with the square of the depth — **fixed** |
| A stream name with a lone UTF-16 surrogate | Shown as `\uD83D` text and exported and downloaded like any stream — **fixed** (it was listed but could not be exported) |

## Case sensitivity

| Case | Cloud Disk Explorer |
|---|---|
| Case-sensitive directory (`fsutil file setCaseSensitiveInfo`) holding `a.txt` and `A.TXT` | Both listed; each opens exactly |
| ntfs-3g case triplets `a.txt`, `A.TXT`, `A.txt` | An exact match is used first. A case-insensitive fallback that matches several entries warns and lists them (`@N` picks one) |
| Two streams whose names differ only in case (`:A` and `:a`) in one record | Each opens its own `$DATA` attribute (dissect would open the first match for both); two attributes with exactly the same name are refused as ambiguous — **fixed** |

## File types and attributes

| Case | Cloud Disk Explorer |
|---|---|
| LZNT1-compressed (`compact /c`) | Correct contents (dissect decompresses them); `stat` shows `compressed` |
| Sparse 1 GiB file with 4 KiB of data at the end | Correct; sparse runs are never downloaded |
| Valid data length below the file size (`fsutil file createnew`, `SetLength`) over clusters of a deleted file | Zeros past the VDL, matching Windows' hash; a manifest note; `stat` shows the VDL; `cat --raw` shows the stale clusters — **fixed** (the deleted data was returned as file contents). See [stale-data-in-preallocated-space.md](../findings/stale-data-in-preallocated-space.md) |
| Heavily fragmented 25 MiB files (29 extents) | Hash-exact |
| EFS-encrypted (real file, encrypted with `cipher /e` by a since-deleted user) | Exported as ciphertext up to the 512-byte EFS block boundary, which matches Windows' raw EFS export byte for byte, plus the `$EFS` key blobs as `NAME[$EFS]`; both have manifest rows — **fixed** (the last partial block was cut off, and `$EFS` was not exported). See [efs-ciphertext-length.md](../findings/efs-ciphertext-length.md) |
| Timestamps in 1601 and 9999 (allowed by NTFS, beyond 64-bit nanoseconds) | Stored exactly — **fixed** (indexing crashed) |
| Deleted file whose name was reused | Both versions handled; see shared-path handling in [evidence-handling.md](evidence-handling.md) |
| Directory with 100,000 entries (multi-level B+tree index) | Indexed with the rest of the volume in 1.5 s; listed in 0.8 s |
| Volume Shadow Copy | Exposed as volume `LABEL@vssN`. The previous version of a changed file and a file deleted after the shadow copy are both readable — **fixed** (a [dissect.volume bug](../findings/dissect-vss-previous-bitmap.md) made shadows unreadable) |

## Volumes and containers

| Case | Cloud Disk Explorer |
|---|---|
| BitLocker data volume added after ADE was enabled (no ADE metadata on the disk) | `unlock --keyvault` follows the VM to its vault and tries its keys; `--vault NAME` tries every key in a vault |
| Windows Storage Spaces, simple (striped) | Reassembled from the member disks: `spaces:DISK1+DISK2#Space`. See [storage-spaces.md](../findings/storage-spaces.md) |
| Storage Spaces mirror | Reassembled with every copy kept: reads use the lowest-numbered copy present, or copy N with `spaces:DISK1+DISK2#Space,copy=N`; a mirror with one member missing is read from the other copy; `check-disk` compares the copies |
| Storage Spaces parity | Not supported; refused with the reason, never guessed |
