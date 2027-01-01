# Security policy and threat model

Cloud Disk Explorer reads disk images that may have been prepared by an attacker, handles credentials that grant
access to cloud disks, and runs a local web server. This page describes what Cloud Disk Explorer defends against,
how, and where the limits are. It also explains how to report a vulnerability.

- [Reporting a vulnerability](#reporting-a-vulnerability)
- [Supported versions](#supported-versions)
- [Assets and trust boundaries](#assets-and-trust-boundaries)
- [Hostile disk images](#hostile-disk-images)
- [Credentials](#credentials)
- [The local GUI server](#the-local-gui-server)
- [What Cloud Disk Explorer writes to Azure](#what-cloud-disk-explorer-writes-to-azure)
- [What Cloud Disk Explorer writes to AWS and Google Cloud](#what-cloud-disk-explorer-writes-to-aws-and-google-cloud)
- [The audit log](#the-audit-log)
- [Local data at rest](#local-data-at-rest)
- [Known limitations](#known-limitations)

## Reporting a vulnerability

**Don't report security vulnerabilities in public issues.**

Use GitHub's private vulnerability reporting: open
[Report a vulnerability](https://github.com/AtomicGaryBusey/CloudDiskExplorer/security/advisories/new) (you need a
GitHub account). Only the maintainers see the report.

Include:

- the Cloud Disk Explorer version and how you installed it,
- what an attacker controls (a crafted disk image, a web page, a local account, ...) and what they
  gain,
- steps or a proof of concept. If it needs a crafted image, describe how to build it, or attach a
  minimal synthetic image. Never send real evidence, real SAS URLs or real keys.

We will acknowledge the report, keep you informed, and credit you in the advisory unless you prefer
otherwise.

## Supported versions

Cloud Disk Explorer is in early development (0.1.1.dev0). Security fixes go into the main branch. There are no
maintained release branches yet.

## Assets and trust boundaries

| Asset | Why it matters |
|---|---|
| Integrity of extracted evidence and its manifest | Findings and court testimony depend on it |
| The source disk and snapshot in Azure, AWS or Google Cloud | Cloud Disk Explorer must not change evidence |
| SAS URLs | Anyone with one can read the disk until it expires or is revoked |
| AWS and Google Cloud sign-ins | They act in the investigator's accounts; Cloud Disk Explorer uses them but never stores them |
| This computer's key for a Google Cloud reader VM, with the reader's token | With network access to the reader (through IAP), they read the disk the reader serves |
| Encryption keys (BEK files, recovery passwords, LUKS passphrases, Key Vault secrets) and archive passwords | They decrypt the volume or the archive's members |
| The investigator's workstation | Hostile evidence must not compromise it |

| Input | Trust |
|---|---|
| Bytes read from the disk image: partition tables, LVM metadata, BitLocker and LUKS headers, filesystem structures, file names, file contents | **Untrusted.** May be crafted by an attacker. |
| HTTP responses from the storage endpoint | Trusted for integrity only as far as TLS and the SAS URL's host are. Cloud Disk Explorer checks status codes and lengths. |
| The investigator's command line, configuration and local files | Trusted |
| Requests to the GUI server | Untrusted until authenticated (other local users, other web pages in the browser) |
| Output of the `az` CLI, of `gcloud`, and of boto3 calls | Trusted (the investigator's own sign-ins) |
| Bytes of optical and Apple images (ISO 9660, UDF, raw CD sectors and their CUE/MDS/NRG/CCD descriptors, DMG chunk tables and chunks, HFS+, APFS) | **Untrusted**, like any disk image |
| Bytes of EnCase (E01) images (section descriptors, case details, chunk tables, chunks) | **Untrusted**, like any disk image |
| Bytes of VHD and VHDX images (footers, block tables, a VHDX's log, parent locators), ReFS volumes, archives (zip, tar, 7z, cab, RAR, and gzip, bzip2, xz and Zstandard streams), floppy containers (ImageDisk, Teledisk, MSA) and Amiga and Commodore disks | **Untrusted**, like any disk image |

## Hostile disk images

An attacker who expects their machine to be examined can plant structures designed to crash,
mislead or exploit the analysis tool.

### Parser faults

Partitions, LVM, BitLocker, LUKS and filesystems are parsed by Fox-IT's
[dissect](https://github.com/fox-it/dissect) libraries, and NTFS MFT records for the index by
Cloud Disk Explorer's own `mftfast.py`. Newer formats add parsers, each a place where crafted input meets
code:

| Parser | Whose | Notes |
|---|---|---|
| UDF (`udf.py`) | Ours | Checks descriptor tag checksums; directory depth limited to 256 and directories tracked against loops by their byte position on the image (two partition maps that name one block are one directory); a directory's data is read up to 256 MiB, a symbolic link's up to 1 MiB, and a VAT no larger than 4 bytes per block of the image (plus 64 KiB); at most 4096 allocation-extent continuations per file; the VAT search reads at most 256 MiB of trailing zeros and 2048 sectors. Sparable partitions and named streams are refused with a reason |
| ISO 9660, Joliet, Rock Ridge | pycdlib | A strict parser: unusual structures raise errors, which mean "not readable" for that tree |
| Raw CD sectors and CUE, MDS, NRG, CCD descriptors (`rawcd.py`) | Ours | Only select which sectors and offsets to read; an NRG chunk list over 16 MiB is refused |
| DMG chunk tables (`udif.py`) | Ours | The XML property list is parsed with Python's `plistlib`, which refuses XML entity declarations. See the decompression caps below |
| HFS+ | libfshfs (C, LGPL, "experimental") | Runs native code on hostile input, unlike the rest of Cloud Disk Explorer; it is optional (the `[apple]` extra) |
| APFS | dissect.apfs | Pure Python, like the other dissect parsers |
| VHD and VHDX (`vhd.py`, `vhdx.py`) | Ours | Block tables only select which bytes to read, and must lie inside the file; a VHDX log is replayed in memory and the image is never written (a log entry longer than the log is ignored, a zeroed range is kept as a range, not built, and sector bitmaps are read through the replayed log). A differencing disk's parent is looked for only where its relative locator points, beside the child: an absolute locator path is not followed (give the chain as `chain:CHILD+PARENT`), a local parent must be a regular file, and a chain stops at 64 disks or at a disk already in it. A parent whose ID does not match the child is refused, and so is a differencing VHDX whose locator has no `parent_linkage` |
| EnCase images, EWF-E01 (`ewf.py`) | Ours (pure Python; zlib through Python's standard library) | Every section descriptor, media record (volume, disk, data), chunk table (header and entries), `error2` list and stored chunk is checked against its Adler-32; a compressed chunk is a zlib stream with its own Adler-32, and must end inside its stored bytes and decompress to no more than a chunk. A chunk that fails is an error for reads of it (an `OSError`, so `cp` and `collect` report that file and go on), never different bytes. A damaged table is replaced by its `table2` copy and the repair is reported; when both are damaged, the image is refused. Sizes, counts and offsets the image declares are bounded by the files that hold it: at most 2^20 sections per segment file, chunks of 1 to 32,768 sectors of 512 to 4096 bytes (at most 128 MiB), chunk offsets inside their file, a header or header2 section decompressed to at most 16 MiB, at most 2^24 `error2` ranges; decompressed chunks are cached up to 256 MiB. Segment files (at most 14,971, the last name of the E01 naming) are looked for only beside the first, locally or at the same URL with the same query; each must carry the next segment number and the set's GUID (when the writer records one; FTK Imager does not), and the last must end the set. Logical evidence files (L01) and EWF2 (Ex01, Lx01) are refused by name. The case details are shown escaped |
| ReFS 1.x and 3.x (`refs/`) | Ours | Every metadata page's or block's checksum is checked and failures reported; a B+ tree or extent tree walk refuses a page reached twice. The allocation check in `check-volume` sizes the volume by the image, not by the boot record, cuts allocator rows, bitmap sizes and data runs taken from the volume to that size, merges overlapping runs, and skips an allocator table whose rows claim the volume more than twice over. `check-volume` reads each directory once and integrity streams 16 MiB at a time. The index does not read deleted files' data; recovery (`index-slack`) skips a deleted file whose size or runs do not fit in the volume, and reads larger files in chunks. Names that hold `/` or NUL are shown as `\x2f` and `\x00`, as on every file system |
| Archives: zip, tar, 7z, cab (MSZIP, LZX, Quantum), RAR (`archive/`, RAR decompression in `rardec.py`) | Ours (tar headers through Python's `tarfile`; deflate, bzip2, LZMA and xz through Python's zlib, bz2 and lzma) | Member names are kept as stored and never followed (`..` shown escaped); RAR 5 headers over 2 MiB are refused; RAR decoding stops near the member's declared size; RAR 5 keeps no more history in memory than the archive's declared dictionary and the member's declared size (at most 4 GiB, as unrar), and a block's output is passed on every 4 MiB rather than held; at most 8192 filters may wait for their data, and RAR 3/4 table and PPMd model restarts are limited by the output they produce; encrypted RAR members are decrypted 1 MiB at a time; RAR 5 key derivation may cost at most 2^28 PBKDF2 rounds per password per archive, then stops with an error. 7z AES keys are derived once per salt, and at most 2^25 SHA-256 rounds per password per archive (64 keys at 7-Zip's default). The 7z header is read or decoded up to 1 GiB (past 64 MiB, no more than 1024 times its packed size), lists at most 65,536 files plus one per byte of archive, and coders bound in a loop are refused. A tar header record (a GNU long name, a pax header) is read up to 64 MiB, and a negative member size (Python's CVE-2025-8194) is refused. The zip central directory is read 4 MiB at a time, and the end-record search looks for a directory outside the last 64 KiB at most 16 times. The directories implied by member paths may hold 64 M characters of path in all. Over a limit, the archive is an error, not a partial listing. libmspack's crafted Quantum cabinets end in an error, not a crash or hang. Zstandard is decompressed by `compression.zstd` or the `zstandard` package, and large gzip files optionally by `indexed_gzip` (native code) |
| Archive members in methods not decoded here (`archive/external.py`) | libarchive's `bsdtar` or 7-Zip, run as separate programs when installed | Native code on hostile input. Member names are passed after `--` and escaped so they cannot become options or patterns. A zip member is passed alone, as a one-entry zip made from its central directory entry, and a member whose local header differs from the central directory (encryption or method) is not passed at all. The tools run without the terminal (in a session of their own, reading the archive or nothing as input), so they cannot prompt for a password; each run has a time limit, is stopped once it writes more than the member's size, and its output must match the member's recorded CRC-32. A listing reads symbolic link targets through a tool for at most 16 members, and only from archives of 64 MiB or less Of an encrypted RAR archive only the wanted member is decrypted for the tool (in a solid archive, those it is unpacked from too), into a temporary folder that is removed after it. Before each copy cdexp looks at the free space: nothing is unpacked there that would leave less than 1 GiB free, or where the free space cannot be told. What other programs write meanwhile is not counted |
| Floppy containers: ImageDisk, Teledisk (LZW and LZHUF), MSA, DOS 1.x (`floppy.py`) | Ours | Sectors as laid out (each padded to the largest sector of its track) and decompressed output stop at 64 MiB (commits `6d0b959`, `002ef2f`); Teledisk 1.x codes are read in linear time (`f7b963f`); header text is shown escaped |
| Amiga, Commodore and Atari ST disks (`archive/retro.py`) | Ours | Recognized by exact size and structure; Amiga header checksums checked; an Amiga file that names a data block twice is refused, and hard links are resolved by the block they name; Commodore sector chains stop at a loop or a length limit. 900 randomly damaged images ended in an error, never a crash or hang |

- Filesystem detection treats any exception from the NTFS, ext, XFS, FAT and exFAT parsers as "not this
  filesystem". The other readers (ReFS, UDF, ISO 9660, HFS+, APFS, archives) catch a listed set of
  error types (for ReFS also `struct.error`, `ValueError`, `IndexError`, `KeyError` and `OSError`) and
  show the reason with the volume. An LVM parse failure is ignored.
- A partition table dissect cannot read whole (a self-referencing EBR, a stray `0xEE` or BSD entry, a GPT
  with an impossible entry array) no longer hides the partitions: the MBR's own entries are listed, each EBR
  read once, with the reason in the volume's description. EBR chains stop at 256 records or at one already
  visited, and a GPT's entries must be 128 x 2^n bytes, at most 4 MiB in all (`partfix.py`). A Volume
  Shadow Copy block chain that comes back to a block, or runs past the volume, means "no shadow copies"
  (`vssfix.py`). A Storage Spaces entry that claims more than 64 records is ignored.
- LUKS headers are checked before a key is tried (`disk.py`): a LUKS2 header size must be 16 KiB to 4 MiB
  (a power of two), there are at most 32 key slots, a slot reads at most 4 MiB of key material, PBKDF2 at
  most 2^27 iterations per key slot or digest, and Argon2 at most 4 GiB of memory, 4 GiB x 32 passes of
  memory times passes, and 16 threads. All key slots together (with the digest check after each) may cost
  at most 2^28 PBKDF2 iterations and 2 x (4 GiB x 32) of Argon2 work. A detached header file over 256 MiB
  is refused.
- `mftfast.py` bounds-checks attribute offsets and lengths against the record, rejects torn records
  (update sequence mismatch), and catches `struct.error`, `ValueError` and `IndexError` per record.
  A malformed record is skipped and counted (`corrupt_records` in the index metadata, and a warning
  naming the segment numbers). It is tested with 3000 randomly mutated records.
- `mftfast.py` merges an extension record into its base record only when the base is in use, has the
  sequence number the extension names and, when its `$ATTRIBUTE_LIST` is resident, lists it; a stale or
  forged extension cannot give another file an extra name. A file whose data starts with the Interix
  link marker is a symbolic link only if it has the SYSTEM attribute, as Interix writes it; otherwise it
  is an ordinary file. Either way its bytes are exported (`cp -r`, `collect`, GUI export): an Interix link's
  data is on the volume, so the link's own bytes are copied and its target is never followed.
- Path resolution from MFT records detects parent cycles and missing or reused parents. Such
  entries go under `/$Orphan` instead of looping. An entry whose path would be longer than 32,767
  characters (the Windows limit) also goes under `/$Orphan` (on ISO 9660, UDF, HFS+, APFS and archives it
  is left out), counted as `too_deep`, so a crafted chain of nested directories cannot make the index grow with the square of
  its depth.
- The directory walkers catch errors per directory and per entry, count unreadable directories, and
  continue. On HFS+ and APFS an unreadable directory or entry is skipped and noted too.
- The directory walk never enters the same directory twice, identified by its inode number (or,
  on FAT, which has none, by its first cluster). A crafted ext or XFS image in
  which a directory contains itself or an ancestor is indexed without looping; the repeated
  directory is skipped, counted (`directory_loops` in the index metadata) and reported with a
  warning.
- Prefetch planners only decide what to download. If the ext or XFS planner fails on bad metadata
  (for example an unexpected B+tree block), the build logs it and falls back to the plain walk. The ext
  planner checks the inode counts against the block size and the volume; the XFS planner reads each
  inode B+tree block once, at most 9 levels deep. The NTFS planner fetches `$MFT`'s data runs only up to
  the size of its `$DATA` attribute and only inside the volume (`index._mft_prefetch_ranges`), so a crafted
  record cannot make it download runs worth the whole disk, or more. A remote disk cuts prefetch ranges to its
  size and merges them before it fetches a page.
- dissect's ext, XFS and FAT readers are patched where they trust the image (`extfix.py`, `xfsfix.py`,
  `fatfix.py`): ext4 extent trees at most 5 levels deep with each child one level lower, no block
  visited twice, and ext2/3 block maps built as merged runs (a hole is one run); XFS B+trees with the
  same level, record-count and visited-block checks; FAT cluster chains with loop detection and at most
  as many clusters as the FAT has entries. A violation makes that directory unreadable, or that file an
  error. A FAT file is read from its own directory entry, its chain taken only as far as its size needs.
- A read that ends before the file's size (a cut-short image, runs past the end) is an error, not end
  of file: `cat`, `cp`, `collect` and the GUI never report or hash a partial copy as the whole file.
  A directory's unnamed `$DATA` and an `$EA` attribute are copied in chunks, an `$EFS` attribute is read
  only up to 1 MiB, and `check-volume` and `check-disk` read regions in chunks.
- NTFS stream names that differ only in case each open their own `$DATA` attribute; two attributes
  with exactly the same name are refused as ambiguous.
- File names are stored as text with undecodable bytes escaped (`\xNN`), so a name that isn't
  valid UTF-8 can't stop an index build. A lone UTF-16 surrogate (half an emoji, which NTFS, exFAT,
  FAT, Joliet and UDF accept) is stored and shown as `\uD83D` text (`names.py`); before 2026-10-13 one
  such NTFS name stopped the whole index build and made its file unreadable (dissect.cstruct decoded it
  strictly; patched to `surrogatepass`). Those file systems forbid `\`, so the escaped text cannot be
  confused with another real name there; on ext/XFS a name that really contains `\xff` text and a
  non-UTF-8 name can share a path, and both rows are kept.
- No file system allows `/` or NUL in a name, but a crafted directory entry can hold them. Joined as
  is, `Windows/System32/evil.dll` in the root would look like a file inside the real
  `/Windows/System32`. Every file system's names are therefore stored with `/` and NUL shown as `\x2f`
  and `\x00` (`names.escape_component`), so such a name stays one entry in its own directory; the index
  build warns and counts them (`escaped_names`).
- **Decompression bombs on export.** Archive members and compressed files are decompressed on demand, never
  unpacked wholesale, and nested archives are opened only when asked (`inner:`), so a 42.zip-style bomb is not
  expanded by listing it. Writing one out is bounded too: `cp`, `collect` and GUI exports check the free space every
  64 MiB written and stop that file (deleting its partial copy) before less than 1 GiB would be left. Indexing a
  `.gz`, `.bz2` or `.xz` file of unknown size decompresses it once to learn its size: memory stays bounded and
  progress is reported every GiB; a bomb costs time, and in the GUI the index job can be cancelled.
- **Decompression bombs in DMGs.** A DMG chunk could be a few kilobytes that expand to gigabytes. Since
  commit `ae3a28c`, zlib, bzip2 and LZMA chunks stop at the chunk's declared size; LZFSE streams are
  walked block by block (Apple's header layouts) and refused before decompressing if they declare more;
  a chunk declaring more than 64 MiB is refused, stored (raw) chunks included. Zero and ignored chunks
  of any length are served without being built. Encrypted DMGs are refused, not parsed.
- Cloud Disk Explorer's own decoders for WOF compression (`xpress.py`, `lzx.py`) reject over-subscribed Huffman
  codes, matches that reach before the start of the output, and truncated input. The chunk table is
  read 65,536 entries at a time, and a chunk larger than the chunk size is refused. Each chunk must
  decompress to exactly its expected size. Any failure, including an unexpected exception inside a
  decoder, becomes a `WofError` for that file; partial data is never returned.
  `tests/fuzz/fuzz_wof.py` checks this with mutated streams. Its first run found over-subscribed
  XPRESS code lengths crashing the table builder with `IndexError` (fixed). WOF chunks have no
  checksum, so some corruption still decodes to the right size with wrong contents. That can't be
  detected, which is true of any reader.
- Storage Spaces metadata (`spaces.py`) only selects which member-disk offsets to read; an
  interleave is used only if exactly one candidate passes filesystem consistency checks.
- `tests/fuzz/fuzz_filesystems.py` corrupts ext4, XFS, NTFS and GPT metadata and runs the full
  open and index pipeline with a time limit. See [docs/testing.md](docs/testing.md#fuzzing).
- Cloud Disk Explorer's own parsers and decoders are pure Python. Native code meets hostile input in a few
  places: libfshfs (C) for HFS+, `bsdtar` or 7-Zip for archive methods not decoded here, and the optional
  native decompressors `lzfse` (DMG chunks), `indexed_gzip` and `zstandard` (and Python's own zlib, bz2 and
  lzma modules). A crafted
  image can cause an exception, high CPU use, or high memory use, but no code from the image is executed.

Remaining risk: denial of service. A crafted image may make a parser slow or memory-hungry, and
Cloud Disk Explorer has no global time or memory limit. The exFAT reader limits every FAT chain to the volume's
cluster count and rejects chains that loop or leave the cluster heap.

### Path traversal and overwrites

File names come from the image and can contain `..`, `/`, `\`, NUL and control characters.
`files.safe_destination`, used by `cp`, `collect` and the GUI export:

- sanitizes every path component (control characters, `/` and `\` become `_`; `.` and `..` become
  `_` and `__`),
- refuses to write anywhere whose resolved path is outside the output directory, including through
  symbolic links already present in it,
- never reuses a path written in the same export, and never overwrites an existing file. Files are
  opened with mode `"xb"`, so even a race cannot overwrite,
- writes a directory as `NAME (dir)` when a file already holds its name (on a case-insensitive
  examiner disk, the file `/home/User` and the directory `/home/user` are one path).

A copy that fails or is interrupted part way is deleted (`cp`, `collect` and GUI exports say "the
partial copy was removed"), so nothing is left at the clean name without a manifest row. The manifest
maps each original path to the actual output file. `index-slack --extract` on ReFS writes recovered
files the same way and its manifest to a new name (`cdexp-recovered-2.csv`, ...) when one exists.

### Terminal escapes

A file name can contain escape sequences that change terminal colors, rewrite the screen, set the
window title, or on some terminals do worse. The CLI never prints a name from the evidence raw:
characters that Python's `str.isprintable()` rejects are shown as `\xNN`, `\uNNNN` or `\UNNNNNNNN`
escapes (`cli._printable`). This applies to:

- everything on stderr: every progress, warning and error line is escaped whole (`cli.log`, and the
  top-level error handler, which also removes SAS and reader tokens from it), including notes from the
  index build and from `cp`. The libraries' own log messages (dissect logs what it could not parse, often
  with a name or string from the evidence) and Python warnings go through `cli.log` too, scrubbed of tokens
  (`cli._route_library_output`); Python would otherwise print them raw,
- `ls`, `tree`, `find`, `stat` (extended attribute names too), `info` (volume labels, LVM and Storage
  Spaces names, an EnCase image's case details), `sources`, `timeline`, `collect --dry-run`, `unlock`,
- the `azure`, `aws` and `gcp` listings (names and tags come from the account under investigation),
- analysis output (`journal`, `mlog`, `index-slack`, `check-archive`, ...) written to a terminal.

CSV and JSON written to a file or a pipe keep names exactly as stored. In CSV, a text cell that
starts with `=`, `+`, `-`, `@`, a tab, a carriage return or `'` gets one `'` in front, so a spreadsheet
shows it as text instead of running it as a formula; drop the first `'` of such a cell to get the exact
value back. This applies to `journal`, `mlog`, `index-slack` (and its `--extract` manifest) and
`check-archive --csv`. JSON output is never changed. In a bodyfile, the name has control characters
escaped, and `%` and `|` written as `%25` and `%7C`, which `mactime` decodes.

One exception: a zero-width joiner *between two emoji* is part of an emoji sequence (a family, a flag)
and is shown as is; anywhere else it is escaped. Right-to-left overrides and other invisible characters
are always escaped. The GUI applies the same rule (`printable` in `frontend/src/format.ts`, the
characters `str.isprintable()` rejects), to names, link targets, stream names, owners, short names,
volume labels and descriptions. Its copy buttons copy the escaped text, which cdexp accepts typed
back; where it differs, a separate **raw** button copies the exact characters. File contents written
by `cat` are not escaped: `cat` writes bytes unchanged, so redirect it to a file rather than to your
terminal when the content is untrusted.

The GUI renders names as text through React, which escapes HTML.

### Colliding and ambiguous paths

Several entries can share a path: a deleted file and the live file that replaced it, or orphans with
the same name. An attacker could use this to hide a file behind a decoy. Cloud Disk Explorer makes ambiguity
visible rather than silently picking one:

- The CLI uses the live entry and prints a note listing the others as `@N`, which can address each
  one.
- The GUI addresses every entry by path and MFT or inode number.
- Contents are read from the entry the index row names, not found again by path: on FAT by the volume
  offset of its own directory entry, on ReFS by its path and file ID. A second entry of the same name
  never shows the first one's data.
- Exports keep colliding entries apart with ` (deleted, ref N)` or ` (ref N)` suffixes.
- `diff` keeps every live entry at a path: entries are paired by path and record number (when both
  volumes have the same file system), then by path, and any left over are reported as added or removed with "N entries share this path".

### Content of deleted files

A deleted file's clusters may have been reused. Cloud Disk Explorer reads what the metadata points to and labels
the entry deleted in listings, the GUI and the manifest. It does not claim the content is the
original.

## Credentials

### SAS URLs

A SAS URL's query string is the credential. Cloud Disk Explorer:

- stores saved URLs in `sources.json` and `sas/NAME` with mode 0600, in a configuration directory
  created with mode 0700, written through a temporary file and an atomic rename,
- can keep the URL in a separate file (`cdexp add NAME @FILE`, and always for `azure open`), so
  `sources.json` holds only the file path,
- displays URLs without their query string everywhere (`blob.redact`): `info`, `sources`, `add`,
  the manifest's `source` column, `source.json`, and the GUI,
- never writes the URL to the audit log,
- derives the cache directory name from the URL **without** its credentials: SAS, signed-URL and
  token parameters are left out, and any other query parameter (`?id=101`, which chooses what is read)
  is kept, so two URLs that differ only there never share a cache or an index,
- sends the ETag read by the first `HEAD` as `If-Match` with every range read (and with the reads of
  `preserve --sha256`), so a blob rewritten while it is read fails with HTTP 412 instead of being
  cached as a mix of two versions,
- treats a source that gives no strong ETag as not tied to one version:
  - its bytes, once read, are not given again: every read asks the source, and no page is kept in memory or on
    disk, so a read never returns bytes from before a change. The examiner can choose reuse within a session
    instead (the GUI's Settings, `--reuse-unversioned`, `CDEXP_REUSE_UNVERSIONED=1`): fast, and a change after the
    first read is then not seen,
  - a weak ETag or a modified time is compared on every read,
  - what belongs to the session (the index, and with reuse the pages) is removed at its end,
  - the source is marked weakly versioned or unversioned, with how it was read, in `info`, each command's
    messages, export manifests, provenance files and the GUI. The way of reading is each opened disk's own: a
    source opened both ways in one session has a cache folder and a record for each, and an output of that session
    names both ways,
  - `--strict-source` refuses it.

  Either way two reads may be of different versions: such a source is never one coherent image. An index built
  from it is what the source held when it was indexed, and a file system's own structures, once read, stay in
  memory while its volume is open,
- follows Get Page Ranges continuations (`NextMarker`), so a long list of written ranges is never cut
  short and the rest read as zeros; a continuation that makes no progress means "read everything",
- reads no more of an answer than was asked for (`blob.ask`): its status, length and `Content-Range` are looked at first, a longer
  one or one of another range is refused, nothing in it is unpacked, and one that comes slower than 64 KiB in 30 seconds is given up.
  Pace and length are held to where the bytes leave the socket (`paced.py`), so also for headers, interim answers and the lengths
  between chunks. A redirect's body is not read,
- lets the size that a server claims cost nothing by itself: the map of the pages kept is a file of holes until a page is stored,
  the pages of a source over 256 TiB are not kept (`audit.jsonl` says so), Azure's list of written ranges is not asked for
  over 64 TiB, and with more than 2,097,152 ranges the disk is read whole,
- follows a redirect only where it may lead: no nearer to this computer than the server that gave it (the internet, a private
  network, a link-local address such as a cloud's metadata service, this computer), never from https to http, and at most 10 times.
  Addresses are looked at before a connection is made and again once it is. No password, cookie or `.netrc` entry goes to
  another server, and a request that changes something, or asks for a timestamp, is not sent on at all. The address that
  the examiner names may be anywhere. Azure's own address for its machines (168.63.129.16), this computer's own public address
  and its own IPv6 network count as near. **Through a proxy**, which looks names up itself, a redirect to a name is followed only
  with https, where the server has to prove the name before it is asked anything, and only when this computer can look
  another server's name up; with http only to an address,
- in the CLI, reports network and HTTP errors as `blob.RemoteError`, whose message names the URL
  without its query string. The top-level error handler prints every unexpected error as one line,
  `cdexp: error: ...`, after removing URL query strings with `blob.scrub` (which also catches the
  bare `/path?...&sig=...` and `?token=` forms that `requests` uses), and never prints a raw traceback.
  With `CDEXP_DEBUG=1` the traceback is printed, scrubbed the same way. Error messages that end the
  command (`SystemExit`) are scrubbed and escaped too,
- in the GUI, removes URL query strings and SAS-like and `token` parameters from every error message
  (`gui.state.scrub`) and replaces the SAS query string (or Google Cloud reader token) of any open disk
  in every JSON response,
- never writes the URL into a key file: its `disk` field is the saved name, or the URL without its
  query string,
- never echoes the contents of a URL file given with `@`.

Avoid exposing the URL yourself: don't pass it on the command line (shell history, process list),
and prefer `@FILE`, stdin (`add NAME -`), `CDEXP_URL`, or `cdexp azure open`. Use short SAS
durations, and revoke access with `cdexp azure close` when done. A name made by `azure open`, `aws open`
or `gcp open` has state beyond its saved source (a SAS file, an access grant, a reader VM and its
token), so `remove` and `add` refuse it (the GUI answers 409 `cloud_opened`): close it with the cloud's
`close` command, which cleans up all of it.

### AWS sign-ins

Cloud Disk Explorer uses boto3 with the AWS CLI's credential chain (`--profile` or `AWS_PROFILE`,
`aws login`, SSO, environment variables). It never stores AWS credentials: `sources.json` and `aws.json`
hold only the snapshot ID, region and profile name. The EBS direct APIs return a short-lived token per
block; these stay in memory and are never written to the audit log (which records the operation, block
index, status and time), and are renewed before they expire.

### Google Cloud sign-in and the reader VM

`gcp` commands run `gcloud` with its existing sign-in; nothing is stored. Each reader VM gets a random
token (32 bytes, URL-safe):

- It is stored locally in `CONFIG/gcp/VM.json` (0600) and is **never sent**. Each request through the
  tunnel carries `X-Cdexp-Auth: NONCE MAC`, an HMAC-SHA256 made with the token over a fresh nonce, the
  method, the path and the range; the reader accepts each nonce once. Each answer carries
  `X-Cdexp-Proof`, the reader's HMAC over that nonce, the status, the length, the range and the SHA-256
  of the body, and Cloud Disk Explorer checks it before it uses a byte. So a program that holds the
  tunnel's local port instead of `gcloud` (another user of the computer, before `gcloud` binds it or
  after it exits) learns no token and cannot serve its own bytes as the evidence.
- A connection has 20 seconds in all, however slowly it sends, to bring a first request that proves the token. At most 256
  wait for that at a time, and the oldest gives way to a new one; one that has proved it is closed after 15 minutes without a
  request. So someone who may open an IAP tunnel but has no token cannot fill the VM with waiting connections. They can still
  slow it down with a flood of new ones.
- What passes is **encrypted from this computer to the reader VM** (TLS 1.3). Each reader makes a private key and a
  certificate for itself when it starts. The key stays in the VM's memory and is never sent: it is in no metadata and on no disk. The VM
  publishes the certificate as a guest attribute (`cdexp/certificate`), and this computer reads it with
  `gcloud compute instances get-guest-attributes`, under your own sign-in, never through the tunnel. The certificate must
  have the form a reader gives it and that reader's name, and the VM of that name must then still have the number of the one made here.
  Otherwise `gcp open` stops and deletes the VM and disk that it made. The
  certificate is kept, with the VM's own number, and is the only one trusted, for that reader's name
  only: no public authority, `REQUESTS_CA_BUNDLE`, proxy or first use adds another. The reader answers no plain
  HTTP, and Cloud Disk Explorer sends none. So a program that holds the tunnel's local port and passes everything on
  cannot read the evidence either. Readers started by earlier versions do not encrypt, do not check
  who reads from them, have a private key that can be read in the project, or start with the evidence attached, and are refused: close them (`gcp close`) and open them again.
- **The reader starts without the evidence.** The disk made from the snapshot is attached, read-only, only once the VM has
  started and published its certificate. Linux finds the partition to start from by its ID, and evidence made from the same
  public image has the same IDs: attached from the start, the evidence's own system could run on the reader. So Google does
  not restart the VM either, and it stays down after a kernel panic. If somebody restarts it by hand, the evidence's system may
  start there, with the token, in the project's network; it does not have the key, so nothing it sends is used. `gcp close` such a
  reader. A running reader gets another disk only after it has proved its key, this computer's certificate and the token once
  more. Someone who restarts it in the seconds between that and the attaching is not seen in time: the disk is then attached,
  read-only, to a VM that is refused a moment later, and `gcp open` says so.
- **The reader answers this computer only.** A second certificate and key are made here for each reader. The VM gets that
  certificate alone, and requires it before it reads a request. The key stays in `CONFIG/gcp/VM.json` (0600); it is in no
  metadata, address, log or command line, and `ssl` gets it from a file encrypted for that one reading.
- The token reaches the VM as **instance metadata** (`cdexp-token`). Anyone who can read the VM's metadata in the project
  (`compute.instances.get`), and any program on the VM that can ask for it, can have it. With it they can neither read from
  the reader nor pass for it. **What is left:** any program on the VM can write guest attributes, so one that runs there before
  the certificate is read could publish its own. Google gives guest attributes by the VM's name, not its number: someone who
  may delete and create VMs in the project, and who puts another in the reader's place and the first one's record back between two
  questions, is not seen. The firewall rule admits
  only Google's IAP range, and the reader itself drops connections from any other address (other VMs of
  the network included), so it also needs permission to open IAP tunnels in the project.
- The firewall rule `cdexp-allow-iap-to-reader` is reused only if it is exactly the one Cloud Disk
  Explorer makes (its description, IAP's range to tcp:8443 on VMs tagged `cdexp-reader`, nothing more);
  otherwise `gcp open` stops and asks you to check it. It is deleted only if its description says Cloud
  Disk Explorer made it.
- The reader logs requests (time, client, method, range, status, size) to its standard error, kept in the VM's systemd journal, without
  the token.

The reader VM has no external IP and no service account (so it cannot call Google Cloud APIs), runs the
block server as a throwaway systemd user that can only read block devices, in a read-only view of the file
system, and serves only devices named `evidence` or `evidence-N`. The disk made from the snapshot is
attached **read-only** (a hypervisor guarantee). Between the investigator's machine and Google the IAP
tunnel is encrypted; what is in it is encrypted besides, up to the reader VM. This has been tested in a real Google Cloud
project (2026-12-26; what was and was not shown is in [the design notes](docs/design/gcp.md)).

### Encryption keys

`cdexp unlock` verifies a key before saving it, then saves it in `keys/<hash>.json` with mode 0600
in a 0700 directory. Byte values (BEK files, LUKS key files, and a binary passphrase such as one
from Key Vault) are stored as `{"base64": ...}`; recovery passwords and typed passphrases as
strings. For Linux Azure Disk Encryption, the key file also holds a `detached_header` reference
(`"LABEL:PATH"`): the header itself is read from the disk on each unlock and never stored. Keys
are never sent anywhere. Decryption is local, and only ciphertext is downloaded or cached.
`--keyvault` reads the secret with your own `az` login.

A key file also records a hash of what the disk name stood for when the key was saved (the snapshot or
blob of an `azure open` name, the snapshot of a Google Cloud reader, otherwise the source without its
query). If the name is later added again for other evidence, the old keys are not used (a note says so)
and a new key replaces them, so a re-used name never applies another case's keys or runs the new
evidence's key derivation on its own. Key files from before this binding still load.

`--recovery-password` and `--passphrase` take the secret as a command-line argument, which other
local users can see in the process list while the command runs, and which ends up in shell history.

The GUI's **Unlock…** dialog avoids that: the key goes from a password field (or a file read in the
browser) to the local server in a token-authenticated POST body, is verified the same way, and is
saved to the same file only if it works. The server never echoes key material in responses, errors
or logs: unlock error messages are fixed text, and an unexpected exception is logged by type only.
It allows at most 5 failed unlock attempts per volume per minute (HTTP 429 after that), to slow
down guessing by anything that has obtained the session token. The count is kept in memory per
open disk, so it starts again when the server restarts or the disk is reopened (for example by
**Refresh** after its source URL changed). Key files are limited to 64 KiB and typed keys to 1024
characters.

### Files with secrets

| Path | Mode | Holds |
|---|---|---|
| `~/.config/clouddiskexplorer/` | 0700 (if Cloud Disk Explorer creates it) | Everything below |
| `sources.json` | 0600 | SAS URLs, unless saved as file references |
| `sas/NAME` | 0600 | SAS URLs from `azure open` |
| `azure.json` | 0600 | Snapshot resource IDs (they include subscription IDs) |
| `keys/*.json` | 0600 | Decryption keys, and archive passwords as given to `unlock` |
| `gcp/VM.json` | 0600 | The token and the certificate of a Google Cloud reader VM (not its private key), and this computer's certificate and private key for that reader |
| `gui/launch-*.html` | 0600 | The GUI session token, for up to 15 seconds |

Cloud Disk Explorer sets its umask to 077, so these modes also apply to anything else it creates. If you set
`CDEXP_CONFIG` to a directory that already exists, its permissions are not changed (except `gui/`).
Make sure it is private.

## The local GUI server

`cdexp gui` runs an HTTP server that other local users and every web page open in your browser can
try to reach.

| Threat | Defense |
|---|---|
| Other machines | Binds to `127.0.0.1` only |
| DNS rebinding (a web page's own host name resolving to 127.0.0.1) | `Host` must be exactly `127.0.0.1:PORT` or `localhost:PORT`; otherwise 421 |
| Cross-origin requests from web pages | No CORS headers; `OPTIONS` refused; JSON bodies must be `application/json` (forces a preflight); every API call needs the `X-Cdexp-Token` header, which a cross-origin page cannot set without CORS |
| Another local account holding connections open | A request's headers must arrive whole within 10 seconds of the server beginning to wait for them, or the connection is closed (before them nothing is checked: not the `Host`, not the token); the 10 seconds are counted from then, not from the last byte, so a byte now and then does not keep it. Each connection's own handler keeps this deadline, so it holds on every platform. A connection whose last request had the token can send another; it can wait 30 seconds before it begins it, and then has the 10 seconds. Every other connection closes after its answer. A request that says in two ways where it ends is refused, and its connection closes, so no part of one request is read as another. After the headers each socket operation has 600 seconds. At most 64 connections are served at once. When one more comes at that number, the connection that has waited longest without sending its headers is closed to make room, so silent connections cannot keep a real request out; only when all 64 are requests being answered is the newcomer closed. This keeps the server answering; it is not a limit on what a token holder may ask |
| Other local users reading the token | The token is not on any command line. The browser is opened on a 0600 launch file in a 0700 directory, deleted after 15 seconds and at exit. The token travels in the URL fragment, which is never sent to servers or in `Referer`. |
| Token leaking through URLs | The token is never accepted in a query string. Downloads use single-use tickets that expire after 60 seconds and are bound to one disk, volume, entry and stream. A `HEAD` request checks a ticket without using it up. Only `GET` and `HEAD` of the two download routes (`/api/disks/D/volumes/V/download` and `/api/jobs/J/result/download`) with a ticket skip the token check. |
| Downloads that fail part way | A file or result is sent without a length. If reading fails after the first bytes, the body is never finished (HTTP/1.1 chunked, without its last chunk) and the connection is reset, so the browser marks the download failed; nothing is appended to the file. A GUI export that fails part way deletes its partial copy. |
| Huge folders and searches | A folder is listed 10,000 entries at a time (**Load more** fetches the next page); the Explorer tree shows at most 50,000 subfolders of one folder, then a line that points to the folder view; a search stops reading once it has its limit of results. |
| Guessing unlock keys | At most 5 failed unlock attempts per volume per minute; then HTTP 429. Keys are never echoed. |
| Clickjacking, sniffing, referrer leaks | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: no-referrer`, strict Content-Security-Policy on pages |
| SAS tokens in responses | Error scrubbing and a final check of every JSON body |
| Evidence names in logs | The server does not log request paths, except in the one line it prints for an unexpected error, which is scrubbed and escaped like the CLI's output |

**Memory-only secrets.** `POST /api/disks` with `transient` keeps a disk's URL in the server's memory only, and an
unlock with `save: false` keeps the key there too, so a password manager can stay the only place they are stored:
no `sources.json` entry, no `sas/` file, no key file. Gone when the server stops or the disk is removed. While held,
`scrub()` removes the whole URL, its query and each text key from every error, job message, log line and response.
What is still written for such a disk: its cache (downloaded ciphertext or data, and a `source.json` naming the URL's
host and path without the query), its index, and the file systems found inside encrypted volumes (`volumes.json`,
no keys).

`POST .../open-inner` opens an image stored on a saved disk without saving it: it reads only what the saved disks
already give the token holder, cannot name a path or URL of its own, cannot nest (the outer disk must be saved),
writes nothing but the cache an opened disk always has, and is capped at 32 open images.

Out of scope: anyone who has the session token, and any process running as your user. The token is
equivalent to your user account for Cloud Disk Explorer's purposes: it can add disks (including `@FILE` entries
that make Cloud Disk Explorer read a file you can read, although its contents are not returned), read any indexed
disk, and export to any absolute path you can write to. `cdexp gui --no-browser` prints the token on
your terminal; keep that output private.

See [docs/reference/gui-api.md](docs/reference/gui-api.md) for the API, and
[docs/user-guide/gui.md](docs/user-guide/gui.md#security-model) for a summary.

## What Cloud Disk Explorer writes to Azure

Cloud Disk Explorer is read-only toward evidence.

| Operation | Writes to Azure | When |
|---|---|---|
| Reading a disk (all CLI file commands and the GUI) | **Nothing.** Only HTTP `HEAD` and `GET` to the SAS URL, including `GET ?comp=pagelist`. | Always |
| `cdexp azure disks` | Nothing (list and show) | |
| `cdexp unlock --keyvault`, and Key Vault in the GUI's **Unlock…** | Nothing (reads snapshot settings and one Key Vault secret) | |
| `cdexp azure open SNAPSHOT` | A read-only access grant on the snapshot (`az snapshot grant-access --access-level Read`) | Explicit command |
| `cdexp azure open DISK --snapshot` | A new incremental snapshot of the disk in its resource group, tagged `created-by=CloudDiskExplorer`, then a read-only access grant on it. **Without `--snapshot`, nothing is created.** Cloud Disk Explorer never grants access to a disk itself. | Explicit command and flag |
| `cdexp azure renew NAME` | A new read-only access grant | Explicit command |
| `cdexp azure preserve NAME --to ACCOUNT/CONTAINER[/BLOB]` | Only in the destination container named: a server-side copy of the source (never over an existing blob), its metadata (source, time, SHA-256 when computed) and `BLOB.custody.json` (a run with `--resume`, which needs `--compare`, adds `BLOB.custody.TIME.json` beside it); with `--create-container` the container; with `--legal-hold` a legal hold and with `--retention-days` an **unlocked** time-based retention policy on it. It never locks a policy. The source is only read. | Explicit command |
| `cdexp azure close NAME` | Revokes access to the snapshot | Explicit command |
| `cdexp azure close NAME --delete-snapshot` | Also deletes the snapshot, **only if Cloud Disk Explorer created it** (recorded in `azure.json`). Otherwise it refuses before changing anything. | Explicit command and flag |

These use your existing `az login` and its permissions. Azure records them in the subscription's
activity log. A snapshot is a point-in-time copy, and the source disk and its VM are not modified.
See [docs/azure/access-and-snapshots.md](docs/azure/access-and-snapshots.md).

## What Cloud Disk Explorer writes to AWS and Google Cloud

| Operation | Writes | When |
|---|---|---|
| Reading an EBS snapshot | **Nothing.** `ListSnapshotBlocks` and `GetSnapshotBlock` only | Always |
| `cdexp aws accounts`, `aws disks` | Nothing | |
| `cdexp aws open SNAPSHOT` | Nothing | Explicit command |
| `cdexp aws open VOLUME --snapshot` | A snapshot of the volume, tagged `CreatedBy=CloudDiskExplorer`. **Without `--snapshot`, nothing is created.** | Explicit command and flag |
| `cdexp aws preserve NAME` | A copy of the snapshot in the same account (`CopySnapshot`, to the same region or `--to-region`, encrypted with `--kms-key` if given), tagged `CreatedBy=CloudDiskExplorer-preserve` (so `aws close --delete-snapshot` never deletes it), `cdexp-copy-of`, `cdexp-source`, `cdexp-preserved`, `Name` and, when hashed, `cdexp-sha256`. With `--lock-days`, once the copy verifies, an EBS snapshot lock in **governance** mode, which users with the IAM permission can remove; it never sets compliance mode. The chain-of-custody record stays on this computer. The source is only read. | Explicit command |
| `cdexp aws close NAME --delete-snapshot` | Deletes the snapshot, **only if Cloud Disk Explorer created it** (recorded in `aws.json`) **and** it carries the tag | Explicit command and flag |
| `cdexp gcp projects`, `gcp disks` | Nothing | |
| `cdexp gcp open SNAPSHOT` | A disk made from the snapshot, a reader VM (or, if this machine already runs one in the zone, the disk attached to it), and the firewall rule `cdexp-allow-iap-to-reader` (IAP's range to port 8443 on VMs tagged `cdexp-reader`) if missing (a rule of that name that allows anything else stops the command); all labelled `created-by=clouddiskexplorer` (the rule by name and description) | Explicit command |
| `cdexp gcp open DISK --snapshot` | Also a snapshot of the disk, labelled | Explicit command and flag |
| Google, after `--hours` (default 8) | Deletes the reader VM (`--max-run-duration`, DELETE action), even if Cloud Disk Explorer is not running. The read-only disk stays (Google does not auto-delete read-only disks) and keeps costing until `gcp close` or `gcp cleanup` | Time limit |
| `cdexp gcp close NAME` | Deletes the reader VM and its disk (or, if other names share the reader, detaches and deletes only this disk), and the firewall rule when no reader is left and its description says Cloud Disk Explorer made it; `--delete-snapshot` also deletes a snapshot Cloud Disk Explorer took | Explicit command |
| `cdexp gcp cleanup --yes` | Deletes reader disks no VM uses, and the firewall rule when no reader is left | Explicit command and flag |
| `cdexp gcp preserve NAME --to-project PROJECT` | In the evidence project: a temporary disk made from the source snapshot (labelled `created-by=clouddiskexplorer`, `cdexp-role=preserve-temp`), deleted once it is snapshotted, and the copy, a snapshot labelled `created-by=clouddiskexplorer-preserve` (so `gcp close --delete-snapshot` never deletes it), `cdexp-copy-of`, `cdexp-source`, `cdexp-preserved` and, when hashed, `cdexp-sha256-1` and `cdexp-sha256-2`. With `--sha256` or `--compare`, also a reader VM, its disk and the firewall rule, as `gcp open` makes them, removed afterwards as `gcp close` does. Google has no snapshot lock. The chain-of-custody record stays on this computer. The source is only read. | Explicit command |

Every deletion first checks the label, tag or (for the firewall rule) description and refuses resources Cloud Disk Explorer did not make. The
source volumes and disks are never modified. Cloud audit logs (CloudTrail, Cloud Audit Logs) record these
operations.

## The audit log

Each remote disk's cache directory has an `audit.jsonl` with one line per HTTP request attempt:
time, method, status, duration, and byte range or page-range window, after a line per session naming the build.
It contains no URL or token.
Together with `source.json` (URL without query string, size, ETag, Last-Modified) and
`cdexp-manifest.csv`, it documents what was read and when. See
[docs/forensics/evidence-handling.md](docs/forensics/evidence-handling.md).

The audit log is a record kept on the examiner's machine. It is not signed or tamper-evident. If the
very first `HEAD` fails (for example with an expired SAS URL), there is no cache directory yet; the
attempts are appended to `unopened-requests.jsonl` in the cache root instead, with the URL without
its query string. The requests that look for further parts of a split set, a cabinet set or an EnCase
image's segment files beside a remote source are logged the same way.

Chain-of-custody records from `azure`, `aws` and `gcp preserve` are written to new files only
(`O_EXCL`, never through a symbolic link). When the name is taken (a resumed run), the record goes to
`X.custody.TIME.json` beside the earlier `X.custody.json`, which is never replaced.

The sampled comparison in `azure`, `aws` and `gcp preserve` (the first and last MiB and up to 16 ranges
picked from the written ranges) draws a new random seed for each run (`secrets`), so someone who can write
to the copy cannot work out in advance where the samples will look. Before, the picks followed from the
disk's size. The seed and the offsets are in the custody record, so the same check can be repeated. A
sample is still a sample: `--compare` hashes both sides whole.

## Local data at rest

The cache (`~/.cache/clouddiskexplorer`) holds downloaded disk pages (`chunks.bin`, which can include file
contents), indexes with every file name and timestamp, and the audit log. Extracted files go where
you put them. Treat all of these as evidence:

- Cloud Disk Explorer sets its umask to 077, so the cache, indexes, audit logs, saved keys and extracted files
  (including GUI exports) are created readable only by you: files 0600, directories 0700.
  Directories that already existed keep their mode. Point `CDEXP_CACHE` at a private, encrypted
  location if you can.
- For BitLocker and LUKS volumes, the cache holds ciphertext, but the index holds plaintext file
  names and metadata, and extracted files are plaintext.
- `cdexp azure close` keeps the cache. Delete it when the case allows.
- Each volume's index file is named after its label. LVM and APFS labels come from the evidence, so a
  label that is not plain letters, digits, `.` and `-` gets a hash of the whole label in the name; two
  volumes never share an index, and an index is used only if it records the label it was built for.
  Local split sets are cached by each part's absolute path, size, modification time and inode, so
  another case's parts with the same names never reuse this set's index.

## Known limitations

These are known weaknesses in the current version:

- **No global resource limits** on parsing hostile images (see [Parser faults](#parser-faults)), apart
  from the bounds listed there (partition tables, LUKS key derivation, VHD chains and the VHDX log, DMG
  chunks, E01 sections, tables and chunks, UDF depth, extents and sizes, ext, XFS, FAT and exFAT chains and trees, floppy containers and
  MSA at 64 MiB, Teledisk 1.x decoding, ReFS tree walks and the allocation check, WOF chunk tables, the
  archive limits, the time and output limits on external archive tools). A crafted RAR 5 member that
  declares a 4 GiB dictionary and size can still use about 4 GiB of memory, as unrar would.
- **Native code on hostile input**: HFS+ is parsed by libfshfs, a C library marked experimental; archive
  members in methods not decoded here go to `bsdtar` or 7-Zip; `lzfse`, `indexed_gzip` and `zstandard`
  are native when installed.
- **The Google Cloud reader's token** is readable from the VM's instance metadata by project members
  who can read instance metadata. A user who may open an IAP tunnel with `gcloud` normally can read it
  (`compute.instances.get`). The reader answers only the computer that made it, and its private key is not in the metadata, so
  that user can neither read the evidence from it nor pass for it.
- **Secrets as arguments**: `unlock --recovery-password` and `--passphrase`, and SAS URLs given
  directly as `DISK` arguments, are visible in the process list.
- **Unlock rate limit in memory**: the GUI's failed-attempt count starts again when the server
  restarts or the disk is reopened.
- **Directories that already exist** (`CDEXP_CONFIG`, `CDEXP_CACHE`, an export folder) keep their
  permissions; only what Cloud Disk Explorer creates is made private.
- **An export into a folder a caller checked** (the GUI API's `output_identity`): an export by path writes
  wherever the path leads when each file is made, creating missing folders on the way. A caller that vetted the
  folder first (the MCP server, of its private export root) could have its export land in another tree if the folder
  was renamed and replaced in between. With `output_identity` the folder must exist and be the object named; it is
  opened once, and every folder and file is made relative to it, one name at a time, with links refused (`dir_fd`
  and `O_NOFOLLOW`; on Windows, opens relative to the held handle with reparse points refused). A mismatch is
  `409 output_changed` before any work. The manifest then gives each file's place in that folder and the folder's
  identity, and the job says so when the path no longer names the folder: a record that named the path asked for
  would point at whatever was put there. What it does not do: it does not check who may write in the folder (the
  caller's job), and the `cp` command and the GUI's own exports still write by path.
