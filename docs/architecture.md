# Cloud Disk Explorer architecture

This page describes how Cloud Disk Explorer is put together: the modules, how data flows from a SAS URL to a file
on your disk, what Cloud Disk Explorer stores locally, and how threads share state. It describes the code as it
is. For why it is built this way, see the design notes:

- [design/remote-block-layer.md](design/remote-block-layer.md): the page cache and request strategy
- [design/metadata-prefetch.md](design/metadata-prefetch.md): prefetch planners for filesystem metadata
- [design/fast-mft-parser.md](design/fast-mft-parser.md): the NTFS MFT record parser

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
  - [10. Azure helpers](#10-azure-helpers)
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

```mermaid
flowchart TD
    SAS["SAS URL / local image"] --> RD["RemoteDisk (blob.py)<br/>HEAD + ranged GET"]
    SAS --> LD["LocalDisk (blob.py)"]
    RD <--> PC[("Page cache<br/>chunks.bin + bitmap")]
    RD --> AU[("audit.jsonl")]
    RD --> PR[("pageranges.json")]
    RD --> VOL
    LD --> VOL["volumes() (disk.py)<br/>partitions, LVM"]
    VOL --> ENC{"encrypted?"}
    ENC -- "BitLocker / LUKS" --> UNL["unlock() (disk.py)<br/>dissect.fve + fvefix.py"]
    ENC -- no --> FS
    UNL --> FS["detect_filesystem() (disk.py)<br/>dissect NTFS, ext, XFS, FAT, exFAT"]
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
| `cdexp/mftfast.py` | Minimal NTFS MFT record parser for the index | `parse_mft`, `parse_record`, `apply_fixups`, `Record`, `FileName` |
| `cdexp/files.py` | Open an index entry's data, stream it with windowed prefetch, hash it, choose safe output paths | `open_entry`, `node_runs`, `stream`, `extract`, `prefetch_entries`, `safe_destination` |
| `cdexp/targets.py` | Built-in `collect` artifact sets and pattern matching | `TARGETS`, `DEFAULTS`, `compile_pattern`, `select` |
| `cdexp/azure.py` | Azure operations through the `az` CLI | `az`, `list_resources`, `find`, `create_snapshot`, `grant_read`, `revoke`, `delete_snapshot`, `readability_warning`, `write_secret` |
| `cdexp/gui/__init__.py` | Registers the `gui` subcommand (imports the server lazily) | `register` |
| `cdexp/gui/server.py` | HTTP server: routing, authentication, tickets, unlock requests, static files, browser launch | `App`, `Handler`, `make_server`, `run`, `launch_browser`, `write_launch_file` |
| `cdexp/gui/state.py` | Open disks, volumes and indexes shared across request threads; unlock verification and rate limiting; error scrubbing | `Library`, `DiskState`, `VolumeState`, `DiskView`, `SharedIndex`, `ApiError`, `scrub`, `entry_json`, `resolve_entry`, `UNLOCK_FAILURES`, `UNLOCK_WINDOW` |
| `cdexp/gui/jobs.py` | Background jobs for index builds and exports | `JobManager`, `Job`, `Cancelled` |
| `cdexp/gui/export.py` | GUI export with the same manifest as `cp` | `collect_targets`, `export`, `MANIFEST_COLUMNS` |
| `cdexp/gui/static/` | The built frontend (committed) | |
| `frontend/` | Frontend source: React, TypeScript, Vite, Fluent UI | see `frontend/README.md` |

## Data flow

### 1. Source resolution

`cli.resolve_source(name)` turns the `DISK` argument into a URL or a path: `-` reads `CDEXP_URL`; a
saved name is looked up in `sources.json` (a value starting with `@` names a file that holds the URL
and is read on each call); otherwise an `http(s)://` string or an existing path is used as is.

`disk.open_source(source, cache_dir)` returns a `RemoteDisk` for URLs and a `LocalDisk` for paths.
Both expose the same small interface: `read`, `seek`, `tell`, `size`, `cache_path`, `allocated`,
`stats` and `prefetch_ranges`.

### 2. The remote block layer

`blob.RemoteDisk` is an `io.RawIOBase` over the blob.

**Opening.** One `HEAD` request gives the size (`Content-Length`), `ETag`, `Last-Modified` and
`x-ms-blob-type`. The cache identity is the first 24 hex digits of
`sha256(redacted URL | size | ETag | Last-Modified)`, where the redacted URL is the URL without its
query string. With a cache directory, `RemoteDisk` creates `CACHE/<identity>/`, writes
`source.json` once, opens the `PageStore` and appends to `audit.jsonl`, starting with the log
lines of the requests made so far. If the `HEAD` fails, there is no identity and so no directory:
the failed attempts are appended to `CACHE/unopened-requests.jsonl`, each with a `url` key (the URL
without its query string), and the `RemoteError` is raised again.

**Get Page Ranges.** For page blobs (`x-ms-blob-type: PageBlob`), `_load_page_ranges` fetches the
written-range list with `GET ?comp=pagelist`, in parallel 1 GiB windows set by the `x-ms-range`
header, and caches it as `pageranges.json`. If that fails, Cloud Disk Explorer reads everything. `allocated` holds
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
seconds. `429`, `500` and `503` responses and network errors (`requests.RequestException`) are
retried. Any other status of 400 or more fails at once, without retries. Failures raise
`blob.RemoteError` (an `OSError`), whose message never contains a SAS token: it names the URL
without its query string, adds a hint for 403 (`the SAS may have expired or been revoked`) and
404 (`blob not found`), and passes `requests` exception text through `blob.scrub`. A ranged `GET`
that is not answered with `206` also raises `RemoteError`. Every attempt is logged to
`audit.jsonl`.

`blob.scrub(text)` replaces the query string of every `http(s)://` URL in a text with
`?<redacted>`, and also any bare query that contains `sig=` (as in `requests` messages such as
`url: /disk.vhd?sv=...&sig=...`). `blob.redact(url)` drops a URL's query string.

**Prefetch.** `prefetch_ranges([(offset, length), ...])` converts byte ranges to pages and fetches
them all in parallel. The index planners and `files.py` use it to turn thousands of small reads
into a few large parallel batches.

**Read-only.** `RemoteDisk` only sends `HEAD` and `GET`. Every request carries
`x-ms-version: 2021-08-06`.

`LocalDisk` is an `io.FileIO` with the same attributes; `prefetch_ranges` does nothing.

### 3. Disk layout and volumes

`disk.read_footer` reads the last 512 bytes and checks for the `conectix` cookie. For a fixed VHD,
the usable size is the footer's current size; otherwise the whole file.

`disk.volumes(disk, detect=True)` returns a list of `Volume` objects:

- Partitions from `dissect.volume.disk.Disk`, labeled `0`, `1`, ... Each partition's data is a
  `SubFile`, a window over the disk at the partition's offset.
- If there is no partition table, one volume `0` covers the whole disk.
- Inside each partition, `_lvm_volumes` tries `dissect.volume.lvm.LVM2`. Each logical volume is
  labeled `lvm:VG/LV` and read through dissect's LV stream. A linear LV in one segment on a single
  PV also gets an absolute `offset`, computed from the PV's `pe_start` and the extent number.
- With `detect=True`, `detect_filesystem` is run on every volume.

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

`detect_filesystem(fh)` tries, in order, `dissect.ntfs.NTFS`, `dissect.extfs.ExtFS`,
`dissect.xfs.XFS`, `dissect.fat.fat.FATFS` and Cloud Disk Explorer's own `exfat.ExFAT`, and returns the first that
accepts the volume as `(fs_type, fs)`: `ntfs`, `ext`, `xfs`, `fat` or `exfat`. Any exception from a
parser means "not this filesystem".

dissect is used for everything except building the NTFS index. Reading file contents always goes
through dissect.

### 6. The index

`index.build_index(volume, disk, path)` creates the SQLite file, drops any old tables, and runs a
builder chosen by filesystem. The prefetch planners are described in
[design/metadata-prefetch.md](design/metadata-prefetch.md); a planner only changes how many requests
are made, never the resulting index (`tests/test_filesystems.py` checks this for ext and XFS).

| Builder | Filesystem | Steps |
|---|---|---|
| `_build_ntfs` | NTFS | If contiguous, prefetch every `$MFT` data run with `disk.prefetch_ranges`. Read the `$MFT` stream through dissect and parse it with `mftfast.parse_mft`. Resolve each record's path from its first non-DOS `$FILE_NAME`, checking that the parent record exists, is a directory and has the expected sequence number; otherwise the entry goes under `/$Orphan`. Insert one row per non-DOS name (so hard links get one row each). Records not in use are marked deleted. |
| `_build_ext` | ext2/3/4 | If contiguous, `_ext_prefetch` fetches the used part of every inode table (from the group descriptors, skipping uninitialized groups; ext2 and ext3 descriptors have no unused-inode count, so their whole table), then the blocks of every directory inode. A planner error is logged and the build falls back to the plain walk. Then walk the tree with dissect. |
| `_build_xfs` | XFS | If contiguous, `_xfs_prefetch` fetches, in batches across all allocation groups: every AGI header, then each level of every inode B+tree, then the inode chunks that hold allocated inodes, then the blocks of every extent-format directory. It parses the AGI and B+tree blocks itself with `struct`. A planner error is logged and the build falls back to the plain walk. Then walk the tree with dissect. |
| `_build_exfat` | exFAT | Walk the directories with `cdexp/exfat.py`, including deleted entry sets; `ref` is the byte offset of each entry's File directory entry. Directories are tracked by first cluster against loops. |
| `_build_walk` | FAT | Walk the tree with dissect, depth first, with no prefetch. |

`mftfast.parse_record` reads only `$STANDARD_INFORMATION` (four timestamps), `$FILE_NAME` (name,
parent reference, namespace, two timestamps) and `$DATA` (unnamed: size; named: alternate data
stream names and sizes). It applies the update sequence fixups and rejects torn records. Extension
records (from `$ATTRIBUTE_LIST`) are merged into their base record. A record that raises a parse
error is skipped and its segment number is reported as corrupt. Partial records left over from a
short read are carried into the next read, so segment numbers stay aligned on decrypting streams.

`_walk` (used by every builder except NTFS) walks depth first with an explicit stack, catching
errors per directory and per entry. It never descends into a directory inode it has already
entered, so a crafted directory loop cannot make it run forever; skipped loops are counted in
`directory_loops` and logged as a warning. Entries without an inode number (FAT) are not tracked.
Timestamps: `btime` is the inode's `crtime` (ext, XFS) with no fallback, or the FAT creation time
(`ctime` in `dissect.fat`; FAT entries are recognized by their `is_directory` method); `ctime` is
the inode change time, and is not set on FAT.

Rows are inserted in batches of 5000. When the builder finishes, `Index._finish` writes metadata
including `complete = 1` and `schema = 6`. `Index.complete` requires both, so an interrupted build or
an older schema is rebuilt.

Queries (`Index`): `lookup` (by exact path; the live entry first), `lookup_all` (all entries at a
path, live first; with `case_insensitive=True` it tries an exact match first, then `COLLATE NOCASE`),
`lookup_ref`, `children` (directories first, then case-insensitive name), `walk`, `find` (SQL `LIKE`
on the name, with `*` and `?` translated) and `timeline` (all rows). The CLI passes
`case_insensitive=True` on NTFS, FAT and exFAT.

### 7. Reading and extracting files

`files.open_entry(volume, entry, stream)` returns `(file object, extents, unit size)`:

| Filesystem | How |
|---|---|
| NTFS | `fs.mft.get(ref)`; `record.open(stream)`; extents from `record.dataruns(stream)` in clusters |
| ext, XFS | `fs.get_inode(ref)`; `node.open()`; extents from `files.node_runs(node)` in blocks (`dataruns` is a method in `dissect.extfs` and a property in `dissect.xfs`) |
| FAT | `fs.get(path)`; no extents |
| exFAT | `fs.entry_at(ref)` (falling back to a path lookup for entry sets that cross a cluster), then `ExfatStream`, which reads zeros past the valid data length; extents in sectors |

`files.stream` reads in 4 MiB chunks. Before reading each 64 MiB window of a file, it prefetches the
disk ranges behind that window in parallel (contiguous volumes only). `files.extract` writes the
stream to an open file and computes MD5, SHA-1 and SHA-256 as it goes. `files.prefetch_entries`
prefetches many small files (up to 256 MiB each) in parallel batches before a multi-file copy.

`files.safe_destination(out_dir, entry, taken)` maps an index path to an output path. It sanitizes
each component (control characters, `/` and `\` become `_`; `.` and `..` become `_` and `__`),
adds ` (deleted, ref N)`, ` (ref N)` or a counter when the path is taken in this export or already
exists, and raises if the resolved result is outside the output directory. Callers open the
destination with mode `"xb"`, so an existing file is never overwritten.

### 8. The CLI

`cli.main` sets the umask to 077, parses arguments with `argparse` and calls a `cmd_*` function. It
lets `SystemExit` (one-line expected errors, exit 1), `KeyboardInterrupt` (exit 130) and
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

`_printable` escapes non-printable characters from the evidence (`\xNN`, `\uNNNN`, `\UNNNNNNNN`)
before anything is printed; `_unescape` reverses it.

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
  CLI's `Session.index_path`, so the CLI and GUI share index files.
- `JobManager` runs index builds and exports in daemon threads and keeps their status for
  `/api/jobs`.
- `export.export` mirrors `cli._export`, with progress, cancellation and the `gui` command value.
- `state.scrub` removes URL query strings and SAS-like parameters from messages. `Handler._json`
  also replaces the query string of every open disk in each response body.

### 10. Azure helpers

`azure.py` shells out to the `az` CLI (`subprocess.run`, JSON output) and uses the user's existing
login. It lists disks and snapshots with `az resource list` and `az disk|snapshot show --ids`,
creates incremental snapshots tagged `created-by=CloudDiskExplorer`, grants and revokes read-only access, and
deletes snapshots. `write_secret` writes files with mode 0600 in a 0700 directory, through a
temporary file and an atomic rename. Only the `azure` subcommands and Key Vault unlocks (`unlock --keyvault`, and the GUI's Key Vault
option, both through `cli.keyvault_key`) call it.
See [azure/access-and-snapshots.md](azure/access-and-snapshots.md).

## On-disk layout

### Configuration directory (`CDEXP_CONFIG`, default `~/.config/clouddiskexplorer`)

```
~/.config/clouddiskexplorer/                 0700 (when created by Cloud Disk Explorer)
├── sources.json                 0600  {name: URL | "@/path" | "/image/path"}
├── azure.json                   0600  {name: {snapshot, created_by_cdexp, expires}}
├── sas/                         0700
│   └── NAME                     0600  one SAS URL
├── keys/                        0700
│   └── <sha256(name)[:16]>.json 0600  {"disk": description, "volumes": {label: key}}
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
│   ├── pages-65536.bitmap
│   ├── pageranges.json          page blobs only
│   ├── volumes.json             after the first volume selection
│   ├── audit.jsonl
│   └── index-<label>.sqlite     one per indexed volume
└── local-<24 hex>/              one per local image (identity: absolute path, size, mtime)
    └── index-<label>.sqlite
```

`cli.main` sets the umask to 077, so everything Cloud Disk Explorer creates is private: files 0600 and
directories 0700. (`chunks.bin`, `sources.json`, `sas/`, `keys/`, `azure.json` and `gui/` also
request these modes explicitly.)

| File | Format |
|---|---|
| `source.json` | `{"url": URL without query, "size": int, "etag": str, "last_modified": str, "blob_type": str}`. Written once. |
| `chunks.bin` | A sparse file the size of the disk. Page `n` is stored at offset `n × 65536`. Only downloaded pages are written. |
| `pages-65536.bitmap` | One bit per page, least significant bit first within each byte: page `n` is bit `n & 7` of byte `n >> 3`. A bit is set only after the page's data is written. Flushed (through a temporary file and rename) every 64 runs and on close. |
| `chunks.bitmap` | Legacy v0.1 bitmap (1 MiB chunks). Converted to `pages-65536.bitmap` when found together with a `chunk` size in `source.json`. |
| `pageranges.json` | `[[start, end], ...]`: written byte ranges, `end` exclusive, sorted. |
| `volumes.json` | `{label: kind}` where `kind` is a filesystem type, `"bitlocker:<fs>"`, `"luks:<fs>"`, `"<type>:locked"`, or `null`. Written by `get_volume`, `cdexp unlock` and the GUI. `<fs>` is `None` when no filesystem was recognized inside an unlocked volume. |
| `unopened-requests.jsonl` (cache root) | Audit lines (as in `audit.jsonl`, plus `url` without query string) for disks whose first `HEAD` failed, so no cache directory exists. |
| `audit.jsonl` | One JSON object per HTTP attempt: `t`, `method`, `status`, `seconds`, and `range` or `x-ms-range`. No URL. Line-buffered, append-only. |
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
| `schema` | all | `6` (`SCHEMA_VERSION`) |
| `built_at` | all | Unix time |
| `fs_type`, `volume`, `seconds` | all | Filesystem, volume label, build duration |
| `records`, `names`, `deleted_records`, `orphans`, `corrupt_records` | NTFS | Counts from the MFT parse |
| `names`, `unreadable_dirs`, `directory_loops` | ext, XFS, FAT, exFAT | Entries indexed, directories that raised errors, directories not entered again because their inode was already walked |

## Threading

**CLI.** The CLI is single-threaded except inside `RemoteDisk`, which uses thread pools for
parallel fetches (`prefetch_ranges`, Get Page Ranges).

**`RemoteDisk`.** Safe for concurrent `get_page` and `prefetch_ranges` calls:

- `requests.Session` objects are per thread (`threading.local`).
- The memory LRU has its own lock; the `PageStore` has a lock around file I/O and the bitmap; the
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
| `dissect.volume` | MBR, GPT and LVM2 |
| `dissect.ntfs`, `dissect.extfs`, `dissect.xfs`, `dissect.fat` | Filesystems |
| `dissect.fve` | BitLocker and LUKS (patched by `fvefix.py`) |
| `requests` | HTTP |
| `defusedxml` | Parsing Get Page Ranges XML responses |
| `pytest` (dev) | Tests |

The frontend uses React, Fluent UI React v9 and Fluent UI System Icons, built with Vite and
TypeScript. See `frontend/package.json`. The built files are committed under `cdexp/gui/static/`, so
installing Cloud Disk Explorer does not need Node.js.
