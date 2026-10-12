# NTFS edge cases and traps

Cloud Disk Explorer was tested against NTFS volumes deliberately filled with edge cases and traps:

- **Real Windows Server 2022 volumes.** Planted with `tests/azure/seed-ntfs-traps.ps1` and
  `seed-ntfs-traps-2.ps1`. Windows itself recorded the ground truth (link targets, hard-link
  counts, refusals, SHA-256 hashes) in a manifest on the volume.
- **An ntfs-3g volume** (`tests/fixtures/make-ntfs-traps.sh`). It holds what Windows refuses to
  create, such as names that differ only in case, characters that are illegal in Win32 names, and
  more than 1,024 names for one file.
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
| Interix / SFU symlink (written by ntfs-3g) | A system file holding `IntxLNK\x01` and the target | Shown as a symlink — **fixed** |
| WSL symlink (`IO_REPARSE_TAG_LX_SYMLINK`) | | Target parsed |
| WOF-compressed file (`compact /exe:xpress4k`, `/exe:lzx`, CompactOS) | Reparse point `IO_REPARSE_TAG_WOF`; the main stream is empty and sparse; the data is in `WofCompressedData` | Decompressed (XPRESS 4K/8K/16K, LZX) to bytes identical to Windows' hashes — **fixed** (they were extracted as all zeros) |
| Deduplicated file (`IO_REPARSE_TAG_DEDUP`) | The data is in the chunk store | Clear error; never zeros |
| Cloud Files placeholder whose data isn't on disk | | Clear error; never zeros |

## Hard links

| Case | Windows behavior | Cloud Disk Explorer |
|---|---|---|
| 1,023 extra links to one file | The 1,024th fails: *"An attempt was made to create more links on a file than the file system supports"* | `stat` reports "1024 names for this MFT record" |
| More than 1,024 names (ntfs-3g allows 1,101) | Windows would consider this file invalid | Indexed and read correctly — **fixed**. The names spill into extension MFT records, and a [dissect.ntfs bug](../findings/dissect-ntfs-attribute-header.md) lost the file's `$DATA` |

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

## Case sensitivity

| Case | Cloud Disk Explorer |
|---|---|
| Case-sensitive directory (`fsutil file setCaseSensitiveInfo`) holding `a.txt` and `A.TXT` | Both listed; each opens exactly |
| ntfs-3g case triplets `a.txt`, `A.TXT`, `A.txt` | An exact match is used first. A case-insensitive fallback that matches several entries warns and lists them (`@N` picks one) |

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
| Storage Spaces mirror or parity | Not supported yet; reported, never guessed |
