# Cloud Disk Explorer architecture

This page describes how Cloud Disk Explorer is put together: the modules, how data flows from a source (an Azure
SAS URL, an EBS snapshot, a Google Cloud reader VM, any HTTPS URL or a local image) to a file on your disk, what
Cloud Disk Explorer stores locally, and how threads share state. It describes the code as it is. For why it is
built this way, see the design notes:

- [design/remote-block-layer.md](design/remote-block-layer.md): the page cache and request strategy
- [design/metadata-prefetch.md](design/metadata-prefetch.md): prefetch planners for filesystem metadata
- [design/fast-mft-parser.md](design/fast-mft-parser.md): the NTFS MFT record parser
- [design/aws.md](design/aws.md): EBS snapshots through the EBS direct APIs
- [design/gcp.md](design/gcp.md): Google Cloud snapshots through a reader VM
- [design/optical-and-apple-images.md](design/optical-and-apple-images.md): ISO 9660, UDF, raw CD images, DMG

Measurements and experiments are in the [research log](research-log.md).

- [Overview](#overview)
- [Module map](#module-map)
- [Data flow](#data-flow)
  - [1. Source resolution](#1-source-resolution)
  - [2. The remote block layer](#2-the-remote-block-layer)
  - [3. Disk layout and volumes](#3-disk-layout-and-volumes)
  - [4. Encryption](#4-encryption)
  - [5. Filesystem parsers](#5-filesystem-parsers)
  - [6. The index](#6-the-index)
  - [7. Reading and extracting files](#7-reading-and-extracting-files)
  - [8. The CLI](#8-the-cli)
  - [9. The GUI](#9-the-gui)
  - [10. Cloud helpers: Azure, AWS, Google Cloud](#10-cloud-helpers-azure-aws-google-cloud)
- [On-disk layout](#on-disk-layout)
- [Threading](#threading)
- [Dependencies](#dependencies)

## Overview

An Azure managed disk is a fixed-size VHD: a raw disk image followed by a 512-byte footer. A
snapshot's read-only SAS URL accepts HTTP range requests, so Cloud Disk Explorer can read any byte of the disk on
demand. Cloud Disk Explorer layers a seekable file object over those range requests, with a persistent page
cache, and hands it to Fox-IT's [dissect](https://github.com/fox-it/dissect) parsers for
partitions, LVM, BitLocker, LUKS and filesystems. It builds a local SQLite index of each volume's
files, so browsing does not touch the network. File contents are fetched when you read or extract
them.

The same block layer serves the other sources: an EBS snapshot read block by block through the EBS direct
APIs (`ebs.py`), and a Google Cloud snapshot served by a short-lived reader VM through an IAP tunnel
(`gcp.py`, `gcp_reader.py`). Above it, container layers turn other image formats into a disk or a volume:
Apple disk images (`udif.py`), EnCase images (`ewf.py`), raw CD images (`rawcd.py`), and optical file systems (`optical.py` with
pycdlib for ISO 9660, Joliet and Rock Ridge; `udf.py`, our own UDF reader). HFS+ and APFS inside DMGs are
read by `apple.py` through libfshfs and dissect.apfs.

```mermaid
flowchart TD
    SAS["SAS URL / HTTPS URL / local image"] --> RD["RemoteDisk (blob.py)<br/>HEAD + ranged GET"]
    SAS --> LD["LocalDisk (blob.py)"]
    EBS["ebs://SNAPSHOT"] --> ED["EbsSnapshotDisk (ebs.py)<br/>ListSnapshotBlocks + GetSnapshotBlock"]
    GCP["gcp://PROJECT/ZONE/VM/DEVICE"] --> TUN["IAP tunnel (gcp.py)"] --> RD
    ED --> VOL
    RD --> DMG{"DMG? (udif.py)"}
    LD --> DMG
    DMG -- yes --> UD["UdifDisk<br/>chunks decompressed on demand"] --> VOL
    RD --> E01{"E01? (ewf.py)"}
    LD --> E01
    E01 -- yes --> EW["EwfDisk<br/>segments, chunk tables,<br/>chunks checked on read"] --> VOL
    RD --> VHX{"VHDX / dynamic VHD?<br/>(vhdx.py, vhd.py)"}
    LD --> VHX
    VHX -- yes --> VD["VhdxDisk / VhdDisk<br/>BAT, parents, log replay"] --> VOL
    OPT["optical:DATA+CUE/MDS/CCD"] --> CK["CookedDisk (rawcd.py)<br/>2048-byte data sectors"] --> VOL
    RD <--> PC[("Page cache<br/>chunks.bin + bitmap")]
    RD --> AU[("audit.jsonl")]
    RD --> PR[("pageranges-v2.json")]
    RD --> VOL
    LD --> VOL["volumes() (disk.py)<br/>partitions, LVM, APFS volumes,<br/>optical trees, raw CD tracks"]
    VOL --> ENC{"encrypted?"}
    ENC -- "BitLocker / LUKS" --> UNL["unlock() (disk.py)<br/>dissect.fve + fvefix.py"]
    ENC -- no --> FS
    UNL --> FS["detect_filesystem() (disk.py)<br/>dissect NTFS, ext, XFS, FAT; exFAT, UDF (own);<br/>ISO 9660 (pycdlib); HFS+, APFS"]
    FS --> IDX["build_index() (index.py)<br/>prefetch planners, mftfast.py"]
    IDX --> DB[("index-LABEL.sqlite")]
    DB --> CLI["CLI (cli.py)"]
    DB --> GUI["GUI server (gui/)"]
    FS --> FILES["files.py<br/>stream, extract, safe_destination"]
    FILES --> CLI
    FILES --> GUI
    CLI --> OUT[("output dir + cdexp-manifest.csv")]
    GUI --> OUT
```

## Module map

| Module | Responsibility | Key classes and functions |
|---|---|---|
| `cdexp/cli.py` | Command-line parsing, saved sources, keys, Azure state, output formatting, `cp`/`collect` export | `main`, `build_parser`, `Session`, `resolve_source`, `load_keys`, `save_key`, `keyvault_key`, `KeyVaultError`, `_export`, `cmd_*`, `_printable`, `_unescape`, `CACHE`, `CONFIG` |
| `cdexp/blob.py` | Read-only random access over HTTP range requests, page cache, Get Page Ranges, audit log | `RemoteDisk`, `PageStore`, `LocalDisk`, `Stats`, `RemoteError`, `redact`, `scrub` |
| `cdexp/disk.py` | VHD footer, partitions, LVM logical volumes, encryption detection (including detached LUKS headers) and unlock, filesystem detection, volume selection | `open_source`, `read_footer`, `volumes`, `get_volume`, `detect_filesystem`, `detect_encryption`, `encryption_of`, `find_detached_header`, `read_detached_header`, `resolve_key`, `unlock`, `Volume`, `SubFile`, `UnlockError`, `ADE_LUKS_HEADER` |
| `cdexp/fvefix.py` | Runtime patch for two `dissect.fve` bugs with BitLocker Encrypt-On-Write volumes | `patch`, `_iter_run_state`, `bitmap_runs` |
| `cdexp/index.py` | SQLite index schema, builders and prefetch planners per filesystem, queries | `Index`, `build_index`, `open_index`, `_build_ntfs`, `_build_ext`, `_ext_prefetch`, `_build_xfs`, `_xfs_prefetch`, `_build_walk`, `_walk`, `SCHEMA`, `SCHEMA_VERSION` |
| `cdexp/damaged.py` | Reads a table around the sectors of it that cannot be read, and says which | `around`, `exact`, `Exactly` |
| `cdexp/unnamed.py` | FAT and exFAT: clusters in use that no listed entry names, compared when the index is built and a folder can have lost its end | `Named`, `fat`, `exfat` |
| `cdexp/mftfast.py` | Minimal NTFS MFT record parser for the index | `parse_mft`, `parse_record`, `apply_fixups`, `Record`, `FileName` |
| `cdexp/files.py` | Open an index entry's data, stream it with windowed prefetch, hash it, choose safe output paths | `open_entry`, `node_runs`, `stream`, `extract`, `prefetch_entries`, `safe_destination` |
| `cdexp/targets.py` | Built-in `collect` artifact sets and pattern matching | `TARGETS`, `DEFAULTS`, `compile_pattern`, `select` |
| `cdexp/azure.py` | Azure operations through the `az` CLI | `az`, `list_resources`, `find`, `create_snapshot`, `grant_read`, `revoke`, `delete_snapshot`, `readability_warning`, `write_secret` |
| `cdexp/ebs.py` | EBS snapshots as a disk: `ListSnapshotBlocks` (written 512 KiB blocks and tokens), `GetSnapshotBlock` (SHA-256 checked), on RemoteDisk's page cache and audit log | `EbsSnapshotDisk`, `parse`, `make_source`, `client` |
| `cdexp/aws.py` | EC2 and STS through boto3 and the AWS CLI's credential chain; snapshots tagged `CreatedBy=CloudDiskExplorer` | `identity`, `resources`, `find`, `create_snapshot`, `delete_snapshot`, `wait_readable`, `readability_warning`, `AwsError` |
| `cdexp/gcp.py` | Google Cloud through `gcloud`: reader VMs (create, share, time limit, Spot), leftovers, the IAP firewall rule (reused only if it allows just what ours does, deleted only if made here) and tunnel, the reader's mutual authentication, `gcp://` sources | `gcloud`, `resources`, `customer_key`, `readability_warning`, `start_reader`, `attach_to_reader`, `stop_reader`, `release_disk`, `leftover_disks`, `Tunnel`, `ReaderAuth`, `wait_until_serving`, `open_reader`, `GcpError` |
| `cdexp/gcpmade.py` | Which Google Cloud resources this computer made, by Google's own numbers (`gcp-made.json`): the only proof a deletion takes | `asked`, `made`, `why_not`, `forget` |
| `cdexp/gcptls.py` | TLS to a reader VM: its own certificate and key, the session that trusts that certificate alone, what this computer keeps of a reader | `Reader`, `published`, `make_client`, `context`, `session`, `refused`, `turned_away`, `save`, `load`, `forget` |
| `cdexp/paced.py` | Connections whose answers have a floor to their pace and a limit to their length, all bytes of them, headers included; and which know how near the address is that they lead to | `Adapter`, `limits`, `nearness`, `nearest` |
| `cdexp/gcp_reader.py` | The block server a reader VM runs (standard library only), TLS 1.3 only: `HEAD`/`GET` with one `Range` on `/disk/NAME` (devices named `evidence`, `evidence-N`), each request authenticated with an HMAC made with the token (`X-Cdexp-Auth`, a nonce used once) and each answer with the reader's HMAC (`X-Cdexp-Proof`); connections from outside IAP's range dropped; nothing parsed | `tls_context`, `make_server`, `request_mac`, `response_mac`, `main` |
| `cdexp/optical.py` | ISO 9660, Joliet and Rock Ridge trees through pycdlib (data read from each file's extents); recognizing an image's trees from its descriptors | `recognize`, `trees`, `OpticalFS`, `RunStream`, `TREES` |
| `cdexp/isowalk.py` | A tolerant reader of ISO 9660, Joliet and Rock Ridge folders: used where pycdlib refuses a disc, and beside it to find what damage hides (`OpticalFS._looked_again`) | `IsoWalk`, `parse` |
| `cdexp/udf.py` | UDF 1.02-2.60, our own reader (ECMA-167 / OSTA UDF): file entries, all allocation descriptor types, metadata and virtual (VAT) partitions, deleted identifiers | `UdfFS`, `UdfError` |
| `cdexp/rawcd.py` | Raw CD images (2352/2448/2368-byte sectors) as 2048-byte data sectors; CUE, MDS, NRG and CCD descriptors; later-session tracks as the disc's address space | `detect`, `CookedStream`, `SessionView`, `CookedDisk`, `parse_cue`, `parse_mds`, `nrg_tracks`, `parse_ccd`, `open_optical` |
| `cdexp/vhdx.py` | VHDX ([MS-VHDX]): headers, region table, metadata, BAT with sector bitmaps, parent locators and the DataWriteGuid check, log replay into an in-memory overlay | `VhdxDisk`, `is_vhdx`, `VhdxError` |
| `cdexp/vhd.py` | Dynamic and differencing VHDs: footer and dynamic header, BAT, per-sector bitmaps, parent locators and the unique-ID check | `VhdDisk`, `sparse_type`, `VhdError` |
| `cdexp/udif.py` | Apple disk images (UDIF): the `koly` trailer and `blkx` chunk tables; chunks fetched and decompressed on demand (raw, ADC, zlib, bzip2, LZFSE, LZMA), output capped at each chunk's declared size | `UdifDisk`, `is_udif`, `encrypted_reason`, `adc_decompress`, `UdifError` |
| `cdexp/ewf.py` | EnCase images (EWF-E01): segment files found beside the first (`.E02`, ...) and checked (segment number, set GUID, the last ends the set); section descriptors, media records, chunk tables (with the `table2` fallback) and `error2` checked against their Adler-32; chunks read, checked and decompressed on demand, a damaged one an `EwfReadError` (an `OSError`); the case details (header, header2) and stored hashes (hash, digest); an L01's set read the same way, its media size and file tree from its ltree section (`l01.py`); EWF2's Lx01 refused by name | `EwfDisk`, `Evidence`, `is_ewf`, `refusal`, `discover`, `segment_names`, `parse_header`, `EwfError`, `EwfReadError` |
| `cdexp/l01.py` | EnCase logical evidence files (L01): the ltree section (its header's Adler-32 and the text's MD5 checked; UTF-16 with lone surrogates kept as `\\uXXXX`), its categories, and the entry category's pre-order tree, by column name (EnCase 5/6 and 7 orders); extents, sparse fills and duplicate data read from the media data; each entry's recorded MD5 and SHA-1 checked | `entries`, `ltree_text`, `EntryReader`, `verify`, `data_length`, `L01Error` |
| `cdexp/archive/l01fs.py` | An L01 as an archive volume (`archive:l01`, set by `disk.volumes` for an `EwfDisk` with `l01`): its entries below the root as members, a folder's own data as `[folder data]` | `L01FS` |
| `cdexp/apple.py` | HFS+ (libfshfs) and APFS (dissect.apfs, one volume per APFS volume in a container) | `HfsFS`, `ApfsFS`, `apfs_volumes`, `is_hfs`, `is_apfs_container` |
| `cdexp/names.py` | Names that are not valid Unicode: lone UTF-16 surrogates shown and stored as `\uD83D`; `/` and NUL in a name shown as `\x2f` and `\x00` on every file system; dissect.cstruct's UTF-16 decoding patched to `surrogatepass` | `escape_lone_surrogates`, `unescape_lone_surrogates`, `escape_component`, `decode_utf16`, `patch_wchar` |
| `cdexp/registry.py`, `cdexp/hivecells.py` | Registry hives: transaction log replay in memory, keys and values found by name as Windows finds them (its own upper-case table); the hive's cells on dissect.regf's structures, decoded as the registry API gives them, with what a damaged hive has lost counted | `open_hive`, `key_json`, `values`, `fold`, `lookup_notes`; `Hive`, `KeyNode`, `KeyValue`, `decode` |
| `cdexp/auditpolicy.py` | What Windows was set to write to its Security log: the `SECURITY` hive's `Policy\PolAdtEv`, both of its forms | `decode`, `of_log`, `said` |
| `cdexp/seeking.py` | The new position of a seek, refusing a negative one with `OSError(EINVAL)` as a real file does; every seekable stream in cdexp uses it (a test checks) | `position` |
| `cdexp/placement.py` | Where each saved disk lives, for the Explorer tree (Azure, AWS, Google Cloud, local, unplaced) | `of`, `record`, `from_aws`, `from_gcp`, `locate`, `place` |
| `cdexp/about.py` | The independence and trademark statement shown by `cdexp about` and the GUI's About box | `text`, `as_json` |
| `cdexp/casereport.py` | Report sections drafted from an examination record: tools and limits, FRE 902(13)/(14) certification drafts with each export re-hashed, the tool's part of an expert disclosure (`cdexp case report`) | `draft`, `markdown` |
| `cdexp/reproduce.py` | Reproducibility check: fixed commands on the test images, each output hashed; runs compared with the run's own fields (times, local paths) masked (`cdexp reproduce`) | `PROBES`, `run`, `compare` |
| `cdexp/validation.py` | Validation reports per function: requirements with their expected results and tests; `--run` runs them in a separate pytest with this module as its plugin and writes the reports (`cdexp validation`, `GET /api/validation`) | `FUNCTIONS`, `run`, `record` |
| `cdexp/limits.py` | The limitations register: known limits with how each is reported and its test; every `MAX_*` cap read from the source (`cdexp limits`, `GET /api/limits`) | `KNOWN`, `caps`, `register` |
| `cdexp/gui/__init__.py` | Registers the `gui` subcommand (imports the server lazily) | `register` |
| `cdexp/gui/server.py` | HTTP server: routing, authentication, tickets, unlock requests, static files, browser launch | `App`, `Handler`, `make_server`, `run`, `launch_browser`, `write_launch_file` |
| `cdexp/gui/state.py` | Open disks, volumes and indexes shared across request threads; unlock verification and rate limiting; error scrubbing | `Library`, `DiskState`, `VolumeState`, `DiskView`, `SharedIndex`, `ApiError`, `scrub`, `entry_json`, `resolve_entry`, `UNLOCK_FAILURES`, `UNLOCK_WINDOW` |
| `cdexp/fetchlimit.py` | A limit on the bytes that one piece of work asks its remote sources for (`diff --fetch-limit`): each request is counted before it is made |
| `cdexp/matching.py`, `cdexp/matchchild.py` | A request's regular expression matched in a process of its own with a time limit, and that process (standard library only): `re` cannot be stopped inside a match | `Limited`, `TooSlow`, `serve` |
| `cdexp/winjob.py` | Windows: a child process that ends when cdexp does, however cdexp ends (a job object) | `tie` |
| `cdexp/gui/jobs.py` | Background jobs for index builds and exports | `JobManager`, `Job`, `Cancelled` |
| `cdexp/neverread.py` | Which bytes of a file lie on sectors the image's acquisition could not read. An image reader that keeps unpacked data or tables in memory puts `making` around the reads that make them and calls `again` where it gives them from memory: without these, files read from there go unmarked | `recorded`, `of_file`, `Look`, `making`, `again` |
| `cdexp/gui/export.py` | GUI export with the same manifest as `cp` | `collect_targets`, `export`, `MANIFEST_COLUMNS` |
| `cdexp/gui/static/` | The built frontend (committed) | |
| `cdexp/gui/analysis.py` | The CLI's analyses (`ops.py`) run as GUI background jobs, their rows kept on disk for paging and saving in the CLI's formats | |
| `frontend/` | Frontend source: React, TypeScript, Vite, Fluent UI | see `frontend/README.md` |

The table above covers the main path from a source to an exported file. The other modules, in brief (each
module's docstring says more):

| Group | Modules |
|---|---|
| Sources and containers | `inner.py` (a file inside another source, as a disk), `parts.py` (split sets read as one disk), `floppy.py` (ImageDisk and Teledisk containers; DOS 1.x and Atari ST FAT floppies), `spaces.py` (Storage Spaces virtual disks), `planners.py` (batched prefetch for the optical and Apple file systems) |
| NTFS and other file system helpers | `exfat.py` (exFAT reader), `mftmirror.py` (`$MFTMirr` comparison and fallback), `mftsearch.py` (MFT records found anywhere on a volume), `ntfsfix.py`, `xfsfix.py`, `extfix.py`, `fscrypt.py` (names of encrypted ext4 and F2FS folders as Linux shows them without the key), `fatfix.py`, `vssfix.py`, `partfix.py`, `sqlitefix.py` (runtime patches for dissect bugs, and bounds where dissect trusts the image), `bothways.py` (a sector 0 that reads as a boot sector and as a table), `partsaid.py` (what a partition table names beyond that, and what is odd in it), `disklabel.py` (BSD and Sun disk labels), `ownsize.py` (a file system's own size against its volume's), `unread.py` (what a detector could not read, and why), `ntfsmeta.py` (native-API metadata), `xattrs.py` (extended attributes of ext and XFS), `appledouble.py` (what macOS keeps in `._` files where a volume has no place for it), `wof.py`, `lzx.py`, `xpress.py` (WOF-compressed files), `fastcrypto.py` (native AES-XTS for dissect.fve), `macprivacy.py` (what macOS's privacy settings refuse, and what to do) |
| Analyses | `ops.py` (shared by the CLI and the GUI), `bulkhash.py` (the hashes of much data: `hashlib`, or Windows' own on Windows ARM64), `allocation.py`, `extendcheck.py`, `volcheck.py` (`check-volume`; `btrfscheck.py` on Btrfs), `btrfslog.py` (what a Btrfs log tree holds that is not in place), `extfast.py` (ext4's fast commits, for `LABEL@replayed`), `btrfsreplay.py` (the log tree laid over the subvolumes' trees, for `LABEL@replayed`), `diskcheck.py` (`check-disk`; `check-image` is `ops.run_check_image`), `logfile.py` (the `$LogFile`, for `logfile` and `check-times`), `timecheck.py`, `timestamps.py`, `history.py` (`check-times`), `indexslack.py` (`$I30` slack), `dedup.py` (Data Deduplication), `journal.py` (the change journal; rules in `rules/`), `containers.py` (what Docker, Podman and containerd wrote of their containers) with `bolt.py` (their bolt databases), `linuxaudit.py` (the Linux audit log) |
| Cloud evidence | `preserve.py` (`azure preserve`: a server-side copy into a container the investigator names; the checks and the custody record that `aws preserve` and `gcp preserve` reuse) |
| Archives (`cdexp/archive/`) | `__init__.py` (recognition, `open_archive`), `zip.py`, `tar.py`, `sevenzip.py`, `cab.py`, `wim.py` (Windows images; `cdexp/lzms.py` decompresses the solid ones), `rar.py` and `rardec.py`, `retro.py` (Amiga ADF and RDB, Commodore disks), `stream.py` (seekable decompression), `crypto.py` (password decryption), `external.py` (bsdtar or 7-Zip for methods not decompressed here), `check.py` (`check-archive`) |
| ReFS (`cdexp/refs/`) | `__init__.py` (recognition, `open_refs`), `minstore.py` (3.x metadata layer), `fs.py` (3.x files and directories), `v1.py` (1.x reader), `history.py` (deleted and renamed entries), `mlog.py` (the redo log), `check.py` and `allocation.py` (`check-volume`) |

## Data flow

### 1. Source resolution

`cli.resolve_source(name)` turns the `DISK` argument into a URL or a path: `-` reads `CDEXP_URL`; a
saved name is looked up in `sources.json` (a value starting with `@` names a file that holds the URL
and is read on each call); otherwise an `http(s)://` string or an existing path is used as is.

`disk.open_source(source, cache_dir)` returns a `RemoteDisk` for URLs, an `EbsSnapshotDisk` for
`ebs://SNAPSHOT?region=R&profile=P`, a reader-VM disk for `gcp://PROJECT/ZONE/VM/DEVICE?snapshot=ID`
(`gcp.open_reader`: starts an IAP tunnel and reads through `RemoteDisk`; closing the disk closes the
tunnel), and a `LocalDisk` for paths. All expose the same small interface: `read`, `seek`, `tell`, `size`,
`cache_path`, `allocated`, `stats` and `prefetch_ranges`.

`cli.open_any(source)` is what the CLI and GUI call. It adds these kinds of source on top:

- `inner:SOURCE#[VOLUME:]PATH`: a file inside another source (a VHD in a zip, an ISO on an NTFS volume),
  found through that volume's index and read as a disk (`inner.py`, `_open_inner`); what it holds is then
  unwrapped like any other image.
- `parts:A+B[+...]`, or a split set found from its first part (`X.001`, `X.z01`, `X.part1.rar`, `X.swm`, cabinet
  sets): the parts joined end to end as one disk (`parts.py`, `_open_parts`).

- `spaces:A+B[#Space[,copy=N]]`: a Storage Spaces virtual disk assembled from member disks (`spaces.py`);
  members are opened through `_open_unwrapped`, so they can be VHD or VHDX files. Mirror slabs keep every
  copy; reads use the lowest-numbered one present (or copy N), and `VirtualDisk.compare_copies` feeds
  `check-disk`.
- `optical:DATA[+CUE|MDS|CCD][#TRACK]`: a raw CD image and its descriptor (`rawcd.open_optical`), returned
  as a `CookedDisk` of 2048-byte data sectors (a later-session track as a `SessionView` of the disc's
  address space).
- `chain:CHILD+PARENT[+...]`: a differencing VHD or VHDX chain given explicitly (`_open_chain`).
- A source that starts with `vhdsetv1` (a Hyper-V VHD Set) names the file that holds its disk
  (`vhdset.current_file`: the newer of its two `shdr` headers that passes its CRC-32C, then a plain `.avhdx`/`.vhdx`
  name); that file, beside the set, is opened through `_open_parent`, with its own parents if any.
- A source that starts with `vhdxfile` is wrapped in `vhdx.VhdxDisk`, one that ends in a dynamic or
  differencing VHD footer in `vhd.VhdDisk` (`_open_container`). Both read through their block allocation
  tables; a differencing disk's parent is opened from its relative locator (`_open_parent`, through
  `_parent_opener`, which knows the chain so far) and checked against the child's parent ID. An absolute
  locator is not followed, a local parent must be a regular file, and a chain stops at 64 disks
  (`MAX_CHAIN`) or at a disk already in it; a differencing VHDX without `parent_linkage` is refused. A VHDX whose header names a log is replayed into an in-memory overlay.
  The logical sector size of a VHDX (512 or 4096) is passed to the partition parser (`disk.sector_size`).
- A source that starts with `EVF\x09\x0d\x0a\xff\x00` is an EnCase image (`_open_ewf`): the other segment files
  are found beside it (`ewf.discover`, through `parts.sibling`: the same folder, or the same URL with the same
  query; the probes go through the audit log), opened with `open_source`, and wrapped in `ewf.EwfDisk`, which
  checks the set and reads chunks on demand. This check comes right after split-set discovery and before the
  VHDX, VHD and DMG checks. Inside `inner:`, only a one-segment E01 can be read. An L01 is the same set with an
  ltree: `EwfDisk.l01` holds its tree, and `disk.volumes` makes it one `archive:l01` volume before looking for
  partitions. `ewf.refusal` names EWF2's Lx01, which is refused. The image's `evidence` (case details, stored hashes, unread sectors) feeds
  `cli.evidence_lines` (`info`, the GUI's layout) and `ops.run_check_image` (`check-image`; with `--sample`,
  `imagesample.py`, which keeps its progress in the cache's `check-image/`).
- An encrypted Apple disk image (an `encrcdsa` header at its start: DMG or sparse image) is first wrapped in
  `applecrypt.EncryptedImage` with the password saved under the disk's `image` key (`cli._decrypted`); without one,
  `applecrypt.ImageLocked` (a SystemExit) carries the header for `cdexp unlock DISK -v image` to check a password
  against. An encrypted sparse bundle's header is its `token` file, and `applesparse.SparseBundleDisk` decrypts each
  band itself. `open_any(source, keys)` takes the disk's saved keys for this.
- Any source whose last 512 bytes are a UDIF `koly` trailer is wrapped in `udif.UdifDisk` (an Apple disk
  image); an Apple Encrypted Archive (`AEA1`) is refused with the reason.
- An ImageDisk (`.imd`) or Teledisk (`.td0`) floppy image is read as the sector image inside it
  (`floppy.open_container`, `_open_floppy`).

### 2. The remote block layer

`blob.RemoteDisk` is an `io.RawIOBase` over the blob.

**Opening.** One `HEAD` request gives the size (`Content-Length`), `ETag`, `Last-Modified` and
`x-ms-blob-type`. The cache identity is the first 24 hex digits of
`sha256(redacted URL | size | ETag | Last-Modified)`, where the redacted URL is the URL without its
query string, plus any query parameters that are not credentials (`blob.content_query`: SAS, signed-URL
and token parameters are left out, `?id=101` is kept). A strong ETag from the `HEAD` is sent as `If-Match`
with every later `GET`; a changed blob answers 412, and a `206` with another ETag is refused. With a cache directory, `RemoteDisk` creates `CACHE/<identity>/`, writes
`source.json` once, opens the `PageStore` and appends to `audit.jsonl`, starting with the log
lines of the requests made so far. If the `HEAD` fails, there is no identity and so no directory:
the failed attempts are appended to `CACHE/unopened-requests.jsonl`, each with a `url` key (the URL
without its query string), and the `RemoteError` is raised again.

**Get Page Ranges.** For page blobs (`x-ms-blob-type: PageBlob`), `_load_page_ranges` fetches the
written-range list with `GET ?comp=pagelist`, in parallel 1 GiB windows set by the `x-ms-range`
header, following each window's `NextMarker` continuations until the list ends, and caches it as
`pageranges-v2.json` (a `pageranges.json` from before continuations were followed is not reused). A
continuation that makes no progress, or any failure, means no list: Cloud Disk Explorer reads everything. `allocated` holds
the sorted list of `(start, end)` byte ranges.

**Pages.** The disk is divided into 64 KiB pages (`PAGE`). `get_page(n)` returns a page from, in
order:

1. an in-memory LRU of up to 4096 pages (256 MiB),
2. the persistent `PageStore` (`chunks.bin` plus the presence bitmap),
3. zeros, if the page lies entirely outside `allocated` (never written; no request),
4. the network: the page plus read-ahead of up to 1 MiB (`READAHEAD`), stopping at the next page
   already available.

**Requests.** `_ensure(pages)` claims missing pages, groups consecutive ones into runs of up to
4 MiB (`MAX_REQUEST`), and fetches each run with one ranged `GET`. Requests are made in parallel (16
workers, `DEFAULT_WORKERS`) when prefetching. Pages already being fetched by another thread are
waited for, not fetched twice (`_inflight` events). A response must be `206` with exactly the
requested length.

**Retries and errors.** Each request is tried up to 5 times, with backoff of 0.5, 1, 2 and 4
seconds, or as long as a `Retry-After` in seconds asks (at most 60). `408`, `429`, `500`, `502`, `503`
and `504` responses (those Azure's own SDKs retry) and network errors (`requests.RequestException`,
which includes a body cut short, and one slower than 64 KiB in 30 seconds) are retried. An answer longer than what was asked
for, or of another range, is refused at once (`blob.ask`, `range_refused`; `tests/test_bounded_answers.py`). Any other status of 400 or more fails at once, without
retries. A file `cp` cannot read is named on standard error, left out of the manifest and removed,
and `cp` exits 1 (`tests/test_blob.py`). Failures raise
`blob.RemoteError` (an `OSError`), whose message never contains a SAS token: it names the URL
without its query string, adds a hint for 403 (`the SAS may have expired or been revoked`) and
404 (`blob not found`) and 412 (`the blob changed since it was opened`), and passes `requests` exception
text through `blob.scrub`, then removes the URL's own query string from it whatever its parameters are
called. A ranged `GET`
that is not answered with `206` also raises `RemoteError`. Every attempt is logged to
`audit.jsonl`.

`blob.scrub(text)` replaces the query string of every `http(s)://` URL in a text with
`?<redacted>`, and also any bare query that contains `sig=` or `token=` (as in `requests` messages such
as `url: /disk.vhd?sv=...&sig=...`). `blob.redact(url)` drops a URL's query string.

**Prefetch.** `prefetch_ranges([(offset, length), ...])` cuts the byte ranges (which come from the
evidence) to the disk, merges them, converts them to pages and fetches them in parallel, at most 65,536
pages (4 GiB) per pass. The index planners and `files.py` use it to turn thousands of small reads
into a few large parallel batches.

**Read-only.** `RemoteDisk` only sends `HEAD` and `GET`. Every request carries
`x-ms-version: 2021-08-06`.

`LocalDisk` is an `io.FileIO` with the same attributes; `prefetch_ranges` does nothing.

### 3. Disk layout and volumes

`disk.read_footer` reads the last 512 bytes and checks for the `conectix` cookie. For a fixed VHD,
the usable size is the footer's current size; otherwise the whole file.

`disk.volumes(disk, detect=True)` returns a list of `Volume` objects:

- Partitions from `dissect.volume.disk.Disk`, labeled `0`, `1`, ... Each partition's data is a
  `SubFile`, a window over the disk at the partition's offset (a negative seek is refused). `partfix.patch`
  makes dissect visit each EBR once (at most 256) and refuse a GPT entry array that is not 128 x 2^n bytes
  per entry, at most 4 MiB in all. When dissect cannot read the table, `_mbr_fallback` lists the MBR's own
  entries (each EBR read once) and the reason goes into each volume's description.
- What only asks what a place holds reads through `unread.Soft`: a read that meets damage gives the bytes before it, never
  zeros, and the place and the reason are kept, so the list says what is not known. What opens a file system reads the
  disk itself, where such a read is an error. A source that does not answer (`blob.RemoteError`) is raised by both, and
  `unread.answered` raises it at the end of the listing, or of one volume's detection, where a parser on the way took it
  for "not a file system of mine": no volume is called unreadable, or left out, because of the network.
- How a run's reads of the source went, also where nothing is missing (requests, tries that failed, pages from the cache, a source
  that changed), is counted in `sourcereads.py`, one `Record` per account. A reader that makes requests of its own tells it of each.
- What the source did not give is kept per run in `account.py`: `cli.main` opens one for the command, `account.analysis`
  one for each analysis within it, and a GUI job has its own. The readers of a source tell it of each read that got no
  answer, whoever catches the error after that. It says what is missing (the note, `source_failures`, status 3) and
  ends a run whose source is gone, or gives nothing of 25 files in a row. The long waits of a GUI job
  (`blob.PATIENT_WAITS`) are for a source that is away: `Account.patient` leaves them out after three such files in a
  row, until one is read well. `unread.needed` marks what a whole result rests on: a read lost there ends the
  analysis with the source's error. Requests made ahead (`FAILED_REQUESTS.apart`) and ones made again and answered
  (`account.made_again`) are no loss.
- `gptcheck.check` checks a GPT's two CRC-32s, which dissect does not. A primary that fails, or is gone, is read from
  the backup at the end of the disk when that passes all its checks; the first partition's description says so, and
  names any entry only the damaged primary has. With nothing in sector 0 a whole GPT is still used, unless the whole
  disk holds a file system, an encrypted volume or a pool (then volume `0` says that a GPT is there).
- `partsaid.complete` adds, after those, what the table names and the list lacks (from `parttable.walk` and the GPT's
  entries): the numbers of the volumes listed before never change. It moves a BSD slice's partitions to where they are
  on the disk (`disklabel.shift` tells whether the label counts from the slice or the disk), and says what is odd about
  each. A volume with `aside` set (unused by its type, or a slice around its partitions) is not taken by `check-disk` for
  a partition in use, nor by `auto` while another holds a file system.
- `bothways.py` decides whether the entries of a sector 0 that carries a file system's name are partitions: by what
  starts where they point, whether they all fit the disk, and whether the file system it describes is there. Volume `0`
  stays the whole disk, and the partitions follow it.
- If there is no partition table, one volume `0` covers the whole disk.
- Inside each partition, or the whole disk when it has no partition table, `_lvm_volumes` reads LVM's metadata with
  `lvmread.py`. Each logical volume is labeled `lvm:VG/LV`. A linear LV in one segment on a single
  PV also gets an absolute `offset`, computed from the PV's `pe_start` and the extent number.
- Inside each partition, an APFS container (`NXSB` at byte 32) gets one more volume per APFS volume,
  labeled `LABEL:apfsN`, with `tree = "apfs:N"`. An encrypted one (FileVault) is detected without a filesystem and
  `fh.cdexp_encrypted = "apfs"`; `apply_saved_password` opens it with the password `cdexp unlock` saved
  (`apple.unlock_apfs`: the keybag's PBKDF2 iteration counts are bounded first, then dissect.apfs unwraps the key).
- An optical image (`optical.trees`: ISO 9660 `CD001`, Joliet escape sequences, Rock Ridge `SP` in the
  root record, UDF `NSR02/NSR03`) gets one volume per directory tree over the whole image, best first:
  `0`, `0:rockridge`, `0:joliet`, `0:iso9660` (or `iso`, `iso:...` next to the partitions of a hybrid ISO),
  each with its `tree`.
- With no partitions and no optical trees, a raw CD image (BIN, MDF, IMG, NRG) is recognized from its
  sector sync patterns (or an NRG's chunk list) and its data track gets the same tree volumes, read through
  a `CookedStream` (`offset` is `None`: not contiguous with the disk).
- With no partitions and no optical trees, an Amiga hard disk with a Rigid Disk Block gets one volume per
  partition (`archive.retro.rdb_partitions`), each with `tree = "archive:adf"`.
- With no partitions, no optical trees and no RDB, an archive (zip, tar, 7z, cab, rar, a single `.gz`,
  `.bz2`, `.xz` or `.zst` file, an ADF or D64 disk image) found by `archive.locate` is volume `0`, with
  `tree = "archive:FORMAT"`; a self-extracting archive's volume starts after the program in front of it.
- With `detect=True`, `detect_filesystem(fh, vol.tree)` is run on every volume. A volume that is
  recognized but cannot be read yet (a parity space, ...) gets the reason appended to its
  description (`fh.cdexp_unreadable`).

A `Volume` has `label`, `offset` (absolute, or `None`), `size`, `description`, `fh` (its file
object), `fs_type`, `fs`, `encryption` and `unlocked`. `is_contiguous` is true when `offset` is not
`None`. The prefetch planners and `files.py` need a contiguous volume to translate filesystem
offsets into disk offsets.

`disk.get_volume(disk, label, keys)` opens one volume. For `auto`, it probes every volume once,
records the result in `volumes.json` (`"ntfs"`, `"bitlocker:ntfs"`, `"luks:locked"`, `null`, ...;
remote disks only) and picks the largest usable one. It then reopens the chosen volume, unlocking
it with a saved key if needed, and updates `volumes.json`. A volume without its own BitLocker or
LUKS signature is treated as LUKS if its saved key has a `detached_header` reference.

### 4. Encryption

`detect_encryption(fh)` looks for the BitLocker signature `-FVE-FS-` at byte 3 and the LUKS magic
`LUKS\xba\xbe` at byte 0.

`unlock(vol, key)` replaces `vol.fh` with a decrypting stream:

| Type | Key | Library | Offset afterwards |
|---|---|---|---|
| BitLocker | `bek` (BEK file bytes) or `recovery_password` | `dissect.fve.bde.BDE` | Unchanged: BitLocker maps sectors one to one, so the `$MFT` prefetch still applies |
| LUKS | `passphrase` or `keyfile`, plus optionally `header` (the bytes of a detached header) | `dissect.fve.luks.LUKS`; with a detached header, the header is parsed from `header` and a `CryptStream` is built over the volume | Shifted by the data segment offset (`stream.offset`): LUKS maps sectors linearly after its header, so the planners still apply. `None` if the volume had no offset. |

Before trying a LUKS key, `unlock` checks the header's own numbers (`check_luks_header`, `check_luks_costs`): a
LUKS2 header size of 16 KiB to 4 MiB (a power of two), at most 32 key slots, a key of 1 KiB and 4 MiB of key material per slot,
PBKDF2 at most 2^27 iterations per key slot or digest, Argon2 at most 4 GiB, 4 GiB x 32 passes of memory times
passes and 16 threads, and for all slots together (with the digest check after each) at most 2^28 PBKDF2
iterations and 2 x (4 GiB x 32) of Argon2 work. A detached header is read up to `MAX_DETACHED_HEADER`
(256 MiB).

Before using BitLocker, `unlock` calls `fvefix.patch()`, which replaces
`BitlockerStream._iter_run_state` in `dissect.fve` with a version that handles Encrypt-On-Write
volumes correctly. See [findings/dissect-fve-eow.md](findings/dissect-fve-eow.md).

**Detached LUKS headers.** Azure Disk Encryption on a Linux OS disk leaves the root volume with no
LUKS header; the header (LUKS2, 32 MiB) is the file `/luks/osluksheader` (`ADE_LUKS_HEADER`) on a
256 MiB ext2 boot partition. `find_detached_header(vols)` returns `"LABEL:/luks/osluksheader"` for
the first volume of at most 2 GiB with an ext or FAT filesystem that has that file.
`encryption_of(vol, all_vols, saved_key)` is the shared detection used by the GUI (the CLI's `info`
and `unlock` use `find_detached_header` directly, with nearly the same rules): the signature from `detect_encryption`; else `luks` if the
saved key has a `detached_header`; else, for a volume over 2 GiB with no recognized filesystem,
`luks` plus `{"detached_header": ref}` if another volume holds the header. A saved key stores only
the reference; `resolve_key(vols, key)` replaces it with the header bytes (`read_detached_header`,
which checks the LUKS magic) each time the volume is unlocked.

Decryption is local. Only ciphertext is downloaded and cached. Keys are loaded from
`CONFIG/keys/` by `cli.load_keys`; byte values are stored as `{"base64": ...}`.

### 5. Filesystem parsers

`detect_filesystem(fh, tree=None)` first patches dissect (`ntfsfix.patch`; `xfsfix.patch`, which makes
dissect.xfs read unwritten extents as zeros, checks its B+tree walks for level, record count and repeated
blocks, and reads directories in whole directory blocks (`sb_blocksize << sb_dirblklog`); `extfix.patch`, which
checks ext4 extent trees and builds ext2/3 block maps as merged runs; and `fatfix.patch`, which stops a looping FAT
cluster chain, shows lower-case 8.3 names as Windows does and reads the second FAT where the first is damaged), then tries, in order, NTFS (`mftmirror.open_ntfs`: dissect.ntfs,
falling back to `$MFTMirr`'s copy of a broken `$MFT` record 0-3, as Windows does at mount; last of all, when nothing else
is recognised, `xfsfix.without_agi` for an XFS volume that lost its first inode header, and `bootcopy.py` by the copy of its boot sector that a FAT32, exFAT or NTFS volume keeps, or of its superblock that an HFS+,
UFS, QNX6, XFS or ext volume keeps; an APFS container by a checkpoint's: `apple.apfs_superblock_copy`),
`dissect.extfs.ExtFS`, `dissect.xfs.XFS`, `dissect.fat.fat.FATFS` and Cloud Disk Explorer's own `exfat.ExFAT`,
then FAT readers for floppies `FATFS` refuses (`floppy.bpbless_fat`: a DOS 1.x disk with no BIOS parameter
block; `floppy.atari_fat`: an Atari ST disk), then HFS+ (`H+`, `HX` or `BD` at byte 1024, through
`apple.HfsFS`), and returns the first that accepts the volume as `(fs_type, fs)`: `ntfs`, `ext`, `xfs`,
`fat`, `exfat` or `hfs`. Any exception from the NTFS, ext, XFS, FAT and exFAT parsers means "not this
filesystem"; HFS+ and ReFS catch their own listed error types. Last comes ReFS: `refs.open_refs` returns a browsable `refs.fs.RefsFS` for 3.x or
`refs.v1.Refs1FS` for 1.x (16 KiB metadata blocks, 1.x node and record layouts; a subclass of `RefsFS`, so the
index and export paths are shared; `refs.require_log` stops `mlog` on 1.x, saying there is no metadata log to read) (`fs_type`
`refs`), or, when the boot record says ReFS but the metadata cannot be read, `refs.RefsVolume` with the
reason (indexing it raises `RefsUnsupported`). `index._build_refs` walks the directory tables into the
index; `ref` packs the 128-bit file ID as `(directory object ID << 32) | ordinal`. `files.open_entry` reads
ReFS data and named streams through `files.RefsStream`, with physical runs for prefetch.

With `tree` set, the volume's tree decides: `archive:FORMAT` opens the archive (`archive.open_archive`), `udf` opens `udf.UdfFS` (pycdlib cannot open images without
an ISO 9660 tree), `rockridge`, `joliet` and `iso9660` open `optical.OpticalFS`, and `apfs:N` opens
`apple.ApfsFS` for the N-th volume of the container. The fs types are `archive`, `udf`, `iso9660` and `apfs`.

`ntfsfix.patch()` also calls `names.patch_wchar()`: dissect.cstruct decodes UTF-16 strictly, so one NTFS
name holding a lone surrogate made its whole MFT record (and the file's data) unreadable.

dissect reads NTFS, ext, XFS and FAT (and builds no index: the NTFS index is built from the `$MFT`
directly), plus BitLocker, LUKS, LVM and the partition tables. exFAT, UDF, ISO 9660, ReFS, the archives,
the floppy containers, the Amiga and Commodore disks, VHD, VHDX and DMG are read by Cloud Disk Explorer's
own readers; HFS+ by libfshfs and APFS by dissect.apfs.

### 6. The index

`index.build_index(volume, disk, path)` makes a SQLite file beside `path` (`NAME.new`), copied over it in one transaction when it is whole, and runs a
builder chosen by filesystem. The prefetch planners are described in
[design/metadata-prefetch.md](design/metadata-prefetch.md); a planner only changes how many requests
are made, never the resulting index (`tests/test_filesystems.py` checks this for ext and XFS).

| Builder | Filesystem | Steps |
|---|---|---|
| `_build_ntfs` | NTFS | If contiguous, prefetch `$MFT`'s data runs with `disk.prefetch_ranges`, cut to the `$DATA` attribute's size and to the volume (`_mft_prefetch_ranges`), so a crafted record cannot name runs worth the whole disk. Read the `$MFT` stream through dissect and parse it with `mftfast.parse_mft`. Resolve each record's path from its first non-DOS `$FILE_NAME`, checking that the parent record exists, is a directory and has the expected sequence number; otherwise the entry goes under `/$Orphan`. Insert one row per non-DOS name (so hard links get one row each). Records not in use are marked deleted. |
| `_build_ext` | ext2/3/4 | If contiguous, `_ext_prefetch` fetches the used part of every inode table (from the group descriptors, skipping uninitialized groups; ext2 and ext3 descriptors have no unused-inode count, so their whole table), then the blocks of every directory inode. A planner error is logged and the build falls back to the plain walk. Then walk the tree with dissect. |
| `_build_xfs` | XFS | If contiguous, `_xfs_prefetch` fetches, in batches across all allocation groups: every AGI header, then each level of every inode B+tree, then the inode chunks that hold allocated inodes, then the blocks of every extent-format directory. It parses the AGI and B+tree blocks itself with `struct`. A planner error is logged and the build falls back to the plain walk. Then walk the tree with dissect. |
| `_build_exfat` | exFAT | Walk the directories with `cdexp/exfat.py`, including deleted entry sets; `ref` is the byte offset of each entry's File directory entry. Directories are tracked by first cluster against loops. |
| `_build_walk` | FAT | Walk the tree with dissect, depth first, with no prefetch. The FAT volume label entry is skipped. |
| `_build_refs` | ReFS | If contiguous (3.x only), `_prefetch_refs` fetches the root page of every directory table listed in the object table in one parallel batch, then their child pages level by level. Then walk the directories with `cdexp/refs`; `ref` packs the 128-bit file ID. Deleted entries left in the directories' node slack are added as deleted rows. |
| `_build_optical` | ISO 9660, UDF, HFS+, APFS, archives | List the reader's `entries()` (optical.py, udf.py, apple.py, archive/): `ref` is the position in the walk (optical), the HFS+ catalog ID, the APFS inode number, or an archive member's header offset or position; `attributes` holds the ISO 9660 file flags, the UDF file characteristics, the POSIX mode, or the Windows attributes an archive records; deleted UDF identifiers are marked deleted. |

Names are stored so SQLite can hold them: ext/XFS bytes that are not UTF-8 as `\xNN` text, lone UTF-16
surrogates (NTFS, exFAT, FAT, UDF, Joliet) as `\uXXXX` text (`names.escape_lone_surrogates`). NTFS, exFAT,
FAT and UDF forbid `\` in names, so the escaped form cannot collide with a real name; on ext/XFS a name
that really contains `\xff` text and a non-UTF-8 name can share a path (both rows are kept). Every builder
also passes each name through `names.escape_component`, which shows `/` and NUL as `\x2f` and `\x00`, so a
crafted name cannot make a path that names an entry in another directory (counted in `escaped_names`). An
entry whose path would be longer than `MAX_PATH` (32,767 characters) is placed under `/$Orphan` (left out by
`_build_optical`), counted in `too_deep`, so a deep chain of directories cannot make the index grow with the
square of its depth.

`mftfast.parse_record` reads only `$STANDARD_INFORMATION` (four timestamps), `$FILE_NAME` (name,
parent reference, namespace, two timestamps) and `$DATA` (unnamed: size; named: alternate data
stream names and sizes). It applies the update sequence fixups and rejects torn records. Extension
records (from `$ATTRIBUTE_LIST`) are merged into their base record, but only when the base is in use, has
the sequence number the extension's base reference names, and (when its `$ATTRIBUTE_LIST` is resident) lists
the extension; other in-use extensions are left unmerged. A record that raises a parse
error is skipped and its segment number is reported as corrupt. Partial records left over from a
short read are carried into the next read, so segment numbers stay aligned on decrypting streams.

`_walk` (used by every builder except NTFS) walks depth first with an explicit stack, catching
errors per directory and per entry. It never descends into a directory inode it has already
entered, so a crafted directory loop cannot make it run forever; skipped loops are counted in
`directory_loops`, folders met under a second name in `folders_twice` (`_Repeats`), each logged as a warning. FAT directories, which have no inode number, are tracked by
their first cluster. A FAT entry's `ref` is the volume byte offset of its 8.3 directory entry
(`_fat_entries`), so its contents are read from that entry, not found again by name.
Timestamps: `btime` is the inode's `crtime` (ext, XFS) with no fallback, or the FAT creation time
(`ctime` in `dissect.fat`; FAT entries are recognized by their `is_directory` method); `ctime` is
the inode change time, and is not set on FAT.

Rows are inserted in batches of 5000. When the builder finishes, `Index._finish` writes metadata
including `complete = 1` and `schema = 9` (`SCHEMA_VERSION`). `Index.complete` requires both, so an interrupted build or
an older schema is rebuilt. The CLI and the GUI also use an index only if its `volume` key is the label of the
volume being opened.

Queries (`Index`): `lookup` (by exact path; the live entry first), `lookup_all` (all entries at a
path, live first; with `case_insensitive=True` it tries an exact match first, then `COLLATE NOCASE`),
`lookup_ref`, `children` (directories first, then case-insensitive name, then row ID; with `limit` and
`offset`, one page), `walk`, `find` (SQL `LIKE`
on the name, with `*` and `?` translated; a cursor in path order, so a caller can stop early) and
`timeline` (all rows). The CLI passes
`case_insensitive=True` on NTFS, FAT and exFAT.

### 7. Reading and extracting files

`files.open_entry(volume, entry, stream)` returns `(file object, extents, unit size)`:

| Filesystem | How |
|---|---|
| NTFS | `fs.mft.get(ref)`; `record.open(stream)`; extents from `record.dataruns(stream)` in clusters |
| ext, XFS | `fs.get_inode(ref)`; `node.open()`; extents from `files.node_runs(node)` in blocks (`dataruns` is a method in `dissect.extfs` and a property in `dissect.xfs`) |
| FAT | The 8.3 directory entry at the volume offset `ref`, then its cluster chain for exactly as many clusters as its size needs (a chain that loops or leaves the data area is an error); a `RunlistStream` |
| exFAT | `fs.entry_at(ref)` (falling back to a path lookup for entry sets that cross a cluster), then `ExfatStream`, which reads zeros past the valid data length; extents in sectors |
| ReFS | `fs.lookup(path, ref)` (exact case wins, and the last component must have the indexed file ID; a deleted entry from its directory's node slack), then `files.RefsStream` over the named or unnamed stream; extents from `fs.physical_runs` in clusters (none for inline data) |
| Archive | `fs.entry(ref)`, then `fs.open(member)` (decompressing, or decrypting with the saved password); extents in bytes from `fs.volume_runs`: data stored unchanged, or a member's contiguous compressed bytes |
| ISO 9660, UDF, HFS+, APFS | `fs.entry(ref)`, then `fs.open(entry)`: a `RunStream` over the file's extents (offset `None` = unrecorded or sparse, read as zeros), a UDF file's embedded data, libfshfs's reader, or dissect.apfs's; prefetch extents in 2048-byte units from the recorded runs |

`files.stream` reads in 4 MiB chunks. Before reading each 64 MiB window of a file, it prefetches the
disk ranges behind that window in parallel (contiguous volumes only). If the data ends before the file's
size, it raises `files.ShortRead` at the end, so a partial copy is never reported or hashed as the whole
file. `files.extract` writes the stream to an open file and computes MD5, SHA-1 and SHA-256 as it goes; a
directory's unnamed `$DATA` and an `$EA` attribute are streamed the same way, and `$EFS` is read only up to
1 MiB (`MAX_EFS`). `files.prefetch_entries`
prefetches many small files (up to 256 MiB each) in parallel batches before a multi-file copy.

`files.safe_destination(out_dir, entry, taken)` maps an index path to an output path. It sanitizes
each component (control characters, `/` and `\` become `_`; `.` and `..` become `_` and `__`),
adds ` (deleted, ref N)`, ` (ref N)` or a counter when the path is taken in this export or already
exists, writes a parent directory as `NAME (dir)` where a file already holds its name (a case-insensitive
examiner disk), and raises if the resolved result is outside the output directory. Callers open the
destination with mode `"xb"`, so an existing file is never overwritten, and delete it if the copy fails
part way (`cli._export`, `gui/export.py`).

### 8. The CLI

`cli.main` sets the umask to 077, parses arguments with `argparse` and calls a `cmd_*` function. It
lets `SystemExit` (one-line expected errors, exit 1; a text message is scrubbed and escaped first), `KeyboardInterrupt` (exit 130) and
`BrokenPipeError` (exit 0) through, and turns any other exception into one line,
`cdexp: error: TYPE: MESSAGE`, scrubbed with `blob.scrub` and escaped with `_printable`, with exit
status 2. With `CDEXP_DEBUG` set, it also prints the scrubbed traceback. File-level commands build a
`Session`:

```mermaid
sequenceDiagram
    participant U as cdexp ls web01 /Users
    participant S as Session
    participant D as disk.py
    participant B as RemoteDisk
    participant I as index.py
    U->>S: Session(args)
    S->>S: resolve_source("web01")
    S->>B: open_source(url, CACHE) → HEAD
    S->>D: get_volume(disk, "auto", keys)
    D->>B: read partition table, probe volumes (cached in volumes.json)
    U->>S: session.entry("/Users")
    S->>I: open_index(index-LABEL.sqlite)
    alt no complete index
        S->>I: build_index(volume, disk, path)
        I->>B: prefetch_ranges($MFT runs)
    end
    I-->>U: rows → printed with _printable()
```

`Session.index_path` is `cache_path/index-LABEL.sqlite` for remote disks, and
`CACHE/local-<hash>/index-LABEL.sqlite` for local images, where the hash covers the absolute path,
size and modification time. `:` and `/` in the label become `_`.

`Session.entry` resolves `@N` and paths (as typed, then with escapes decoded by `_unescape`;
case-insensitively on NTFS, FAT and exFAT), warning on stderr when several entries share a path.
`Session.entry_and_stream` adds NTFS `PATH:STREAM`. `cli._export` is shared by `cp` and `collect`:
prefetch, then for each target `safe_destination`, `extract`, and a manifest row. It returns the
number of failed files, and both commands exit 1 if it is not zero.

`_printable` escapes non-printable characters from the evidence (`\xNN`, `\uNNNN`, `\UNNNNNNNN`: what
`str.isprintable()` rejects) before anything is printed; `_unescape` reverses it. `log` escapes every stderr
line whole, `_out` every stdout listing line (keeping tabs), and `_emit` passes analysis output through
`_terminal` (which keeps line breaks and tabs) when stdout is a terminal; files and pipes get it unchanged.
`main` first calls `_route_library_output`, which sends the libraries' log messages (WARNING and above) and
Python warnings through `log`, scrubbed of tokens, so a name dissect quotes from the evidence is escaped too.

`cmd_unlock` detects the encryption (including a detached header through `find_detached_header`,
or `--header`), builds the key, unlocks with `resolve_key`, saves the key with `save_key` (mode
0600; the `disk` field is `_describe(disk)`, never a raw SAS URL) and writes
`"<encryption>:<fs>"` for the volume to `volumes.json`. `keyvault_key` fetches an Azure Disk
Encryption secret (base64: BEK bytes for BitLocker, the passphrase for LUKS) and raises
`KeyVaultError` with a `code` (`no_snapshot`, `no_ade`, `kek_unsupported`, `azure`); the GUI uses it
too.

### 9. The GUI

`cdexp gui` runs `gui.server.run`: a `ThreadingHTTPServer` on `127.0.0.1` serving `/api` and the
built frontend. The browser is opened on a private launch file. See
[user-guide/gui.md](user-guide/gui.md) and the [API reference](reference/gui-api.md).

Besides the Explorer, the frontend has an Azure view (`AzurePanel.tsx`), an AWS view (`AwsPanel.tsx`) and a
Google Cloud view (`GcpPanel.tsx`), each the GUI's form of the matching CLI commands through
`/api/azure/...`, `/api/aws/...` and `/api/gcp/...`; opening and closing that take minutes (snapshots,
reader VMs) run as jobs of kind `azure`, `aws` or `gcp`. The Explorer tree groups saved disks by
`placement` (Azure, AWS, Google Cloud, local, unplaced). The About box shows `about.as_json()` from
`/api/info`.

```mermaid
flowchart LR
    B["Browser<br/>(frontend/src)"] -- "X-Cdexp-Token" --> H["Handler (server.py)<br/>Host check, token, routing"]
    H --> A["App<br/>tickets, disks, index, export"]
    A --> L["Library"]
    L --> DS["DiskState<br/>one RemoteDisk/LocalDisk per name"]
    DS --> VS["VolumeState<br/>fs_lock, index_lock"]
    VS --> DV["DiskView<br/>own position"]
    VS --> SI["SharedIndex<br/>SQLite"]
    A --> JM["JobManager<br/>index + export threads"]
    JM --> VS
```

- `Library` opens each saved disk on first use and keeps it open for the life of the server.
  `forget(name)` closes it (when a disk is replaced or removed). `refresh(name)` (from
  `GET /api/disks/{disk}?refresh=1`) resolves the source again and reopens the disk if its URL
  changed and no job is using it; otherwise it drops the cached layout.
- `DiskState` holds the disk object and caches its layout (the volume list) after the first call.
  It finds the filesystem inside an encrypted volume from `volumes.json` (or, for local images, an
  in-memory record) when a key is saved; if nothing is recorded yet, it unlocks with the saved key
  once to find out. `unlock_volume` verifies a key as `cdexp unlock` does (unlock, detect the
  filesystem, `cli.save_key`), records the filesystem, invalidates the layout and the volume's
  parsed state, and rate-limits failed attempts per volume. Key Vault keys come from
  `cli.keyvault_key`, shared with `cdexp unlock --keyvault`.
- `DiskState.layout` uses `disk.encryption_of`, so detached-header LUKS volumes are found as in the
  CLI. Each volume entry has `locked`. `App.volume` refuses a locked volume without a saved key with
  HTTP 423 for every volume endpoint except unlock.
- `DiskState.unlock_volume` runs under `unlock_lock` (one attempt at a time per disk). Failed
  attempts (`bad_key` only) are kept per volume label in memory; after `UNLOCK_FAILURES` (5) within
  `UNLOCK_WINDOW` (60 s), further attempts get HTTP 429. Error messages are fixed text, so no key
  material or exception text is echoed.
- `VolumeState` opens the volume through its own `DiskView`, unlocking with the saved key (HTTP 423
  if there is none or it fails), and opens the index as a `SharedIndex`. The index path is computed with the
  CLI's `Session.index_path`, so the CLI and GUI share index files; an index is used only if it records this
  volume's label (`state.index_is_complete`).
- `ls` returns one page of a folder (`LS_LIMIT`, 10,000 entries, with `offset`), and says in
  `X-Cdexp-Truncated` whether more follow; `find` merges the name and stream queries in path order and stops
  reading after `limit` + 1 results (`FIND_LIMIT` unless asked for). The Explorer tree (`ExplorerTree.tsx`) reads every page of a folder
  until a page holds a file (folders are listed first), so it shows up to 50,000 subfolders
  (`TREE_MAX_FOLDERS`), then a line that opens the folder view.
- `DiskState.layout` includes `evidence` (`cli.evidence_lines`: an EnCase image's case details, stored
  hashes and unread sectors; empty for other sources). `check-image`, like `check-disk` and `pageranges`, is a
  disk-level analysis (`ops.run_check_image` on a `DiskView`).
- Downloads and saved results are sent without a length (`Handler._stream`): chunked to an HTTP/1.1 client,
  whose body is complete only with its final chunk. An error after the first bytes resets the connection
  (`_abort`), so the browser marks the download failed. Only `GET` and `HEAD` of the two download routes
  with a `ticket` skip the token check (`_ticket_route`).
- A connection carries the session's requests one after another (`Handler.handle_one_request`, feature `keep-alive`). One reader,
  `_Requests`, holds what has come for all of them. `parse_request` refuses a request whose end is not sure, `_headers` reads a
  body that no one read, and each request runs in a context of its own, so a context variable that one sets is not there for the
  next. State that a request keeps on the handler must be set again in `_dispatch`, and none may be kept in a `threading.local`.
- `JobManager` runs index builds and exports in daemon threads and keeps their status for
  `/api/jobs`.
- `export.export` mirrors `cli._export`, with progress, cancellation and the `gui` command value; a file
  whose copy fails or is cancelled part way is deleted.
- `state.scrub` removes URL query strings and SAS-like and `token` parameters from messages. `Handler._json`
  also replaces the query string (or a Google Cloud reader's token) of every open disk in each response body.
- `POST /api/disks` and `DELETE /api/disks/{disk}` refuse names made by a cloud `open` (409 `cloud_opened`),
  as `cdexp add` and `remove` do.

### 10. Cloud helpers: Azure, AWS, Google Cloud

`azure.py` shells out to the `az` CLI (`subprocess.run`, JSON output) and uses the user's existing
login. It lists disks and snapshots with `az resource list` and `az disk|snapshot show --ids`,
creates incremental snapshots tagged `created-by=CloudDiskExplorer`, grants and revokes read-only access, and
deletes snapshots. `write_secret` writes files with mode 0600 in a 0700 directory, through a
temporary file and an atomic rename. Only the `azure` subcommands and Key Vault unlocks (`unlock --keyvault`, and the GUI's Key Vault
option, both through `cli.keyvault_key`) call it.
See [azure/access-and-snapshots.md](azure/access-and-snapshots.md).

`preserve.py` (`azure preserve NAME --to ACCOUNT/CONTAINER[/BLOB]`) is the one command that writes data blobs:
it asks Azure Storage to copy the source with Copy Blob into a container the user names (Azure to Azure, not
through this computer), checks the copy, and uploads a chain-of-custody record beside it. It authenticates with
the signed-in identity (`az login`), never a storage account key. `cli.aws_preserve` (CopySnapshot in the
same account, an optional governance-mode lock) and `cli.gcp_preserve` (a temporary disk and a snapshot in an
evidence project) reuse its `verify`, `sha256_by_reading` and `save_custody`; their custody records stay local.
`preserve.compare` hashes sampled ranges of both sides; it picks them with a seed from `secrets`, drawn for each
run, and records the seed and the offsets in the result, so the picks cannot be known in advance and can be
repeated.

`aws.py` uses boto3 with the AWS CLI's credential chain (`--profile`, `aws login`, SSO, environment);
nothing is stored. `cli.aws_open` snapshots a volume only with `--snapshot` (tagged
`CreatedBy=CloudDiskExplorer`), waits until the EBS direct APIs see the snapshot (`aws.wait_readable`:
they lag EC2 by a minute or so) and saves `ebs://SNAPSHOT?region=R&profile=P`. `aws.json` records which
snapshots Cloud Disk Explorer made; `aws close --delete-snapshot` checks it and the tag.

`gcp.py` runs `gcloud`. Opening, closing and cleaning up readers hold `gcp.readers_held`, a lock per project on
a file in `$CDEXP_CONFIG/gcp/`, from choosing the reader until `gcp.json` is saved. `cli.gcp_open` finds the snapshot (snapshotting a disk only with `--snapshot`),
then either attaches a disk made from it, read-only, to a reader VM this machine already runs in the
zone (`attach_to_reader`, device `evidence-N`) or creates one (`start_reader`: e2-small,
Debian 12, no external IP, no service account, shielded VM, `--max-run-duration` with the DELETE action, optionally Spot),
and attaches the disk read-only as `evidence` once the VM has published its certificate: evidence with the same partition IDs
as the VM's own disk would otherwise be started in its place. The startup script fetches
`gcp_reader.py`, the token and its client's certificate from instance metadata, makes the VM's own key and certificate (`gcp.MAKE_KEY`), publishes the certificate as a guest attribute, and runs the server as a systemd `DynamicUser` in
the `disk` group with `ProtectSystem=strict` and `NoNewPrivileges`. The firewall rule
`cdexp-allow-iap-to-reader` admits only IAP's range (35.235.240.0/20) to port 8443 on VMs tagged
`cdexp-reader`; the server itself also drops connections from outside that range. A rule of that name
is reused only if it allows exactly that and carries Cloud Disk Explorer's description, and deleted only
if it carries the description. The token never travels: `gcp.ReaderAuth` signs each request with an HMAC
over a fresh nonce, the method, the path and the range (`X-Cdexp-Auth`), the reader accepts each nonce
once, and each answer must carry the reader's HMAC over the nonce, status, length, range and the body's
SHA-256 (`X-Cdexp-Proof`) before `RemoteDisk` uses it. So a program that holds the tunnel's local port
instead of `gcloud` learns no token and cannot pass off its own bytes. All of it is inside TLS 1.3: `gcp._published_certificate` gets
the reader's certificate by Google's API and checks it (`gcptls.published`); `gcptls.py` keeps it with the VM's own number, makes a certificate and key for its client, of which the VM gets the certificate alone and requires it, and makes the
sessions that trust it alone (`ReaderAuth.session`), so that program cannot read what it passes on. A failure that
shows another certificate, no TLS or changed bytes is not tried again (`gcptls.refused`); a cut connection is. `gcp.Tunnel` runs `gcloud compute start-iap-tunnel` on a free local port, retrying while
the VM boots. Everything created is labelled `created-by=clouddiskexplorer`; `gcp close` and
`gcp cleanup` delete only what Google's own number shows this computer made (`gcpmade.py`; the disk is attached read-only, which Google does not allow to
auto-delete, so a reader deleted at its time limit leaves its disk: `leftover_disks`).

## On-disk layout

### Configuration directory (`CDEXP_CONFIG`, default `~/.config/clouddiskexplorer`)

```
~/.config/clouddiskexplorer/                 0700 (when created by Cloud Disk Explorer)
├── sources.json                 0600  {name: URL | "@/path" | "/image/path" | ebs:// | gcp:// | optical: | spaces:}
├── azure.json                   0600  {name: {snapshot, created_by_cdexp, expires}}
├── aws.json                     0600  {name: {snapshot, region, profile, created_by_cdexp}}
├── gcp.json                     0600  {name: {project, zone, snapshot, vm, disk, device, created_by_cdexp, started, expires, spot}}
├── gcp/                         0700
│   └── VM.json                  0600  the reader VM's number, token and certificate, and this computer's key for it
├── placements.json              0600  where each saved disk lives (Explorer tree)
├── known-bad/                   0700
│   └── <sha256(name)[:32]>.json 0600  the disk's files that matched a known-bad hash set (knownbad.py)
├── azure-accounts.json          0600  subscription and tenant names
├── sas/                         0700
│   └── NAME                     0600  one SAS URL
├── keys/                        0700
│   └── <sha256(name)[:16]>.json 0600  {"disk": description, "binding": hash, "volumes": {label: key}}
└── gui/                         0700
    └── launch-<16 hex>.html     0600  transient (deleted after 15 s)
```

### Cache directory (`CDEXP_CACHE`, default `~/.cache/clouddiskexplorer`)

```
~/.cache/clouddiskexplorer/
├── unopened-requests.jsonl      request attempts for disks whose first HEAD failed
├── <24 hex>/                    one per remote disk (identity: redacted URL, size, ETag, Last-Modified)
│   ├── source.json
│   ├── chunks.bin
│   ├── pages-65536.map
│   ├── pageranges-v2.json       page blobs only
│   ├── volumes.json             after the first volume selection
│   ├── audit.jsonl
│   ├── index-<label>.sqlite     one per indexed volume (cli.index_file_name)
│   └── gzip-index-<offset>-<packed>.idx   seek points of a large .gz or .tar.gz (extra [gzip])
├── ebs-<snapshot ID>/           one per EBS snapshot (pages are 512 KiB EBS blocks); same files as above
├── <24 hex>/track-N-OFFSET/     an optical: data track of a remote image (index files)
├── optical-<24 hex>/            an optical: data track of a local image (index files)
└── local-<24 hex>/              one per local image (identity: absolute path, size, mtime)
    ├── image.json               which files it is of (cachefolders.py; `cdexp cache`)
    └── index-<label>.sqlite

A Google Cloud reader's cache is keyed by the snapshot's numeric ID (`gcp-snapshot:PROJECT/ID`), not by
the tunnel's local port, so reopening the snapshot through a new reader reuses it. A DMG's volumes keep
their indexes in the image's own cache directory. A plain label (letters, digits, `.`, `-`) names its index
as it is (`index-1.sqlite`); any other label gets `_` for the other characters and a hash of the whole label
(`0:apfs0` becomes `index-0_apfs0_<32 hex>.sqlite`), so labels from the evidence never share an index.
```

`cli.main` sets the umask to 077, so everything Cloud Disk Explorer creates is private: files 0600 and
directories 0700. (`chunks.bin`, `sources.json`, `sas/`, `keys/`, `azure.json` and `gui/` also
request these modes explicitly.)

| File | Format |
|---|---|
| `source.json` | `{"url": URL without query (of a disk held in memory only, the start of its SHA-256), "size": int, "etag": str, "last_modified": str, "blob_type": str}`. Written once. |
| `chunks.bin` | A sparse file the size of the disk. Page `n` is stored at offset `n × 65536`. Only downloaded pages are written. |
| `pages-65536.map` | Two bitmaps, one after the other: the pages held, then those of them stored as zeros; and a last byte, 1 once any older cache in the folder has been adopted. One bit per page, least significant bit first within each byte: page `n` is bit `n & 7` of byte `n >> 3`. A bit is set only after the page's data is written. Every process that has the disk open maps this one file into memory, and writes pages under a lock on it. A page held that reads as zeros, or short, and is not marked as zeros is read from the source again. |
| `pages-65536.bitmap` | The map to 2026-12-22, rewritten whole by each process: adopted once, its pages of zeros read again. |
| `chunks.bitmap` | Legacy v0.1 bitmap (1 MiB chunks). Converted to `pages-65536.map` when found together with a `chunk` size in `source.json`. |
| `pageranges-v2.json` | `[[start, end], ...]`: written byte ranges, `end` exclusive, sorted. |
| `volumes.json` | `{label: kind}` where `kind` is a filesystem type, `"bitlocker:<fs>"`, `"luks:<fs>"`, `"<type>:locked"`, or `null`. Written by `get_volume`, `cdexp unlock` and the GUI. `<fs>` is `None` when no filesystem was recognized inside an unlocked volume. |
| `unopened-requests.jsonl` (cache root) | Audit lines (as in `audit.jsonl`, plus `url` without query string) for disks whose first `HEAD` failed, so no cache directory exists. |
| `audit.jsonl` | One JSON object per HTTP attempt: `t`, `method`, `status`, `seconds`, and `range` or `x-ms-range`; before them, each session's line naming the build (`"event": "session"`, `build.stamp()`). No URL. Line-buffered, append-only. |
| `index-<label>.sqlite` | See below. |

### Index schema

```sql
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE entries (
    id INTEGER PRIMARY KEY,
    path TEXT NOT NULL,
    parent_path TEXT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,          -- file | dir | symlink | other
    size INTEGER,
    ref INTEGER,                 -- MFT segment or inode number
    deleted INTEGER NOT NULL DEFAULT 0,
    btime INTEGER, mtime INTEGER, ctime INTEGER, atime INTEGER,      -- ns since epoch
    fn_btime INTEGER, fn_mtime INTEGER,                              -- NTFS $FILE_NAME times
    link TEXT,
    streams TEXT,                -- JSON {name: size} of NTFS alternate data streams
    attributes INTEGER,          -- NTFS $STANDARD_INFORMATION file attributes
    reparse_tag INTEGER,         -- NTFS reparse tag (0 for an Interix symlink)
    ntfs TEXT,                   -- JSON: 8.3 short name, security ID, object ID, EA size and names, TxF
    fn_ctime INTEGER, fn_atime INTEGER                               -- NTFS $FILE_NAME times
);
CREATE INDEX entries_parent ON entries(parent_path);
CREATE INDEX entries_path ON entries(path);
CREATE INDEX entries_path_nocase ON entries(path COLLATE NOCASE);
```

`path` is not unique: several rows can share a path (a deleted NTFS record and its live
replacement, or same-named orphans). `ref` is not unique either: an NTFS file with several names
(hard links) has one row per name, all with the same `ref`. The root is the row with `path = '/'` and
`parent_path IS NULL`. NTFS orphans have `parent_path = '/$Orphan'`, and a synthetic `/$Orphan`
directory row (with `ref` NULL) is added when there are any.

The `ntfs` column records which native-API metadata an entry has, so it can be listed and searched
(`find --with`): `{"short": "PROGRA~1", "sec": 256, "object_id": "<hex>", "ea": 200, "ea_names":
["$CI.CATALOGHINT"], "txf": true, "fn_dos": [B, M, C, A]}`, each key only when present (`fn_dos`:
the 8.3 name's `$FILE_NAME` times, when they differ from the long name's). The values themselves (EA contents,
birth IDs, the owner SID) are read on demand by `ntfsmeta.details`. EA names in a non-resident
`$EA` are read during the build, after one batched prefetch of their clusters.

`meta` keys, all stored as text:

| Key | Set by | Meaning |
|---|---|---|
| `complete` | all | `1` when the build finished |
| `schema` | all | `9` (`SCHEMA_VERSION`) |
| `built_at` | all | Unix time |
| `fs_type`, `volume`, `seconds` | all | Filesystem, volume label, build duration |
| `records`, `names`, `deleted_records`, `orphans`, `corrupt_records`, `unread_records`, `lost_records`, `lost_folders` | NTFS | Counts from the MFT parse; the last four of damaged records (see `docs/user-guide/cli.md`) |
| `names`, `unreadable_dirs`, `directory_loops`, `folders_twice` | ext, XFS, FAT, exFAT, ReFS | Entries indexed, directories that raised errors, directories not entered again because their inode was already walked: inside themselves, or under a second name |
| `not_here_dirs` | as `partial_dirs` | Of `unreadable_dirs`: APFS folders marked dataless, whose files are not all on the disk (`unread.NOT_HERE`); also among `partial_dirs` |
| `unanswered_dirs`, `unanswered_paths` | as `unreadable_dirs` | Those of them the disk's source did not answer for, not damaged on the disk (`unread.NoAnswer`); `/` stands for "anywhere", where a reader does not tell what is missing (`index._Unreadable.whole_volume`) |
| `source_version`, `source_rule` | all | The version of the disk's source (`blob.source_version`; `not known` without a strong marker) and of the rule for reads with no answer: indexes are compared only where both are equal (`index._before`) |
| `escaped_names`, `too_deep` | all | Names with `/` or NUL shown as `\x2f`/`\x00`; entries whose path was over 32,767 characters |

## Threading

**CLI.** The CLI is single-threaded except inside `RemoteDisk`, which uses thread pools for
parallel fetches (`prefetch_ranges`, Get Page Ranges), and one waiting thread of `awake.py`, which holds off the computer's
idle sleep once a command or a GUI job has worked for a minute.

**`RemoteDisk`.** Safe for concurrent `get_page` and `prefetch_ranges` calls:

- `requests.Session` objects are per thread (`threading.local`).
- The memory LRU has its own lock; the `PageStore` has a lock around file I/O and the map, and
  one between processes (`proclock`) around each write; the
  statistics have a lock.
- `_inflight` maps a page to an `Event`. A thread that needs a page another thread is fetching waits
  for it rather than issuing a duplicate request.
- The file position (`seek`/`read`) is **not** thread-safe. Code that shares a disk between threads
  must use its own position, as the GUI does with `DiskView`.

**dissect parsers** are not thread-safe. Each parsed volume must be used by one thread at a time.

**GUI server.** `ThreadingHTTPServer` handles each request in a daemon thread. Shared state is
protected as follows:

| Lock | Protects | Held during |
|---|---|---|
| `App.lock` | Download tickets; starting index jobs | Ticket issue and redeem; index job start |
| `Library.lock`, per-name opening locks | The open-disk table | Lookup and insert; opening one disk does not block others |
| `DiskState.lock` | Layout cache, `VolumeState` table | Computing the layout (first call, and after a refresh or unlock) |
| `DiskState.unlock_lock` | Failed-attempt counters; one unlock at a time per disk | A whole unlock attempt, including a Key Vault request |
| `VolumeState.fs_lock` (re-entrant) | The volume's dissect objects | Opening the volume; a whole index build; a whole download; each file of an export; the export's initial prefetch |
| `VolumeState.index_lock` | The volume's `SharedIndex` (SQLite, opened with `check_same_thread=False`) | Each query; opening and closing the index |
| `JobManager.lock` | The job table | Create, list, clear |

Because `index_lock` is separate from `fs_lock`, browsing and searching continue while a download,
export or index build holds the parser. Two long operations on the **same** volume run one after the
other. Operations on different volumes or disks run in parallel, sharing the disk's page cache.

Jobs run in daemon threads, so they stop when the server process exits. Exports check for
cancellation between files.

## Dependencies

| Package | Used for |
|---|---|
| `dissect.volume` (3.18 or later, `needs.py`) | MBR, GPT, shadow copies, md RAID and DDF (patched by `mdraid.py`) |
| `dissect.ntfs`, `dissect.extfs`, `dissect.xfs`, `dissect.fat` | Filesystems |
| `dissect.fve` (4.6 or later, `needs.py`) | BitLocker and LUKS (patched by `fvefix.py` and `luksfix.py`) |
| `requests` | HTTP |
| `urllib3` (2.6 or later) | An answer's body read as it arrives (`blob.ask`: `read1`) |
| `defusedxml` | Parsing Get Page Ranges XML responses |
| `pycdlib` | ISO 9660, Joliet and Rock Ridge trees (LGPL-2.1) |
| `cryptography` | AES-XTS for BitLocker and LUKS (`fastcrypto.py`) |
| `boto3[crt]` (extra `[aws]`) | EC2, STS and the EBS direct APIs; the CRT extra for `aws login` credentials |
| `lzfse`, `libfshfs-python`, `dissect.apfs` (extra `[apple]`) | LZFSE-compressed DMG chunks, HFS+, APFS |
| `zstandard` (extra `[zstd]`) | Zstandard archives and members on Python before 3.14 |
| `indexed_gzip` (extra `[gzip]`) | Seek points for large `.gz` and `.tar.gz` files, saved in the cache |
| `pytest` (dev) | Tests |

The frontend uses React, Fluent UI React v9 and Fluent UI System Icons, built with Vite and
TypeScript. See `frontend/package.json`. The built files are committed under `cdexp/gui/static/`, so
installing Cloud Disk Explorer does not need Node.js.
