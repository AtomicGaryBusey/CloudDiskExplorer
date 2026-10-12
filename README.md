# Cloud Disk Explorer

Browse and extract files from Azure VM disks **without downloading the disk** and without
attaching it to a VM. Give it a read-only SAS URL for a disk snapshot and it reads the partition
table and filesystem over HTTPS, fetching only the parts it needs.

> Status: early development (v0.1). Command line, plus a local graphical browser (`cdexp gui`).
> Azure is the only cloud supported today. Only the bottom layer (range reads and the list of
> written blocks) is cloud-specific, so other clouds can be added later.

## Why

Forensic triage of an Azure VM usually means downloading a 127 GB disk, or attaching a copy to an
analysis VM. Cloud Disk Explorer reads the disk where it is. An Azure disk is a fixed-size VHD, which is a raw
disk image with a 512-byte footer, and a SAS URL accepts HTTP range requests. So any byte of the
disk can be read on demand.

## How it stays fast

Reading a filesystem one pointer at a time over the network costs one round trip per pointer.
That's thousands of round trips for a Windows directory tree. Cloud Disk Explorer instead fetches each
filesystem's core metadata in a few large parallel batches, then builds a local index:

| Filesystem | Prefetched first | Then |
|---|---|---|
| NTFS | the `$MFT` (one batch) | full tree from MFT records, including deleted entries |
| ext2/3/4 | inode tables, then directory blocks | full walk from the cache |
| XFS | AG inode B+trees level by level, then inode chunks and directory extents | full walk from the cache |
| FAT | (directory walk) | |
| exFAT | (directory walk, own reader) | includes deleted entry sets |

Volumes inside LVM (linear logical volumes), BitLocker and LUKS get the same planners.

Measured against real Azure disk snapshots with a cold cache, from a home connection (about
7 MB/s) and from a VM in the same Azure region ([full results](docs/benchmarks.md)):

| Disk | Entries | Downloaded | From home | In the same region |
|---|---|---|---|---|
| Windows Server 2019, 127 GB, NTFS | 158,074 | 129 MiB | ~20 s | 6.1 s |
| Windows Server 2022, ADE (BitLocker + NTFS) | 147,411 | 127 MiB | 24 s | 6.8 s |
| Ubuntu 20.04, 30 GB, ext4 | 69,221 | 64 MiB | 16–32 s | 9.3 s |
| RHEL 9 `/usr` on LVM, XFS | 57,555 | 63 MiB | 17 s | 6.9 s |
| Ubuntu 22.04, ADE (LUKS2 + ext4) | 76,107 | 112 MiB | (not remeasured) | 18.0 s |

A full Windows triage collection (695 files, 650 MB, index included) takes 16 seconds in-region.

After that, browsing is local (`ls`, `find` and `tree` take well under a second), and only file
contents are fetched. The cache is persistent, so reopening a disk costs nothing.

Other details:

- Never-written regions of the disk (usually over 90%) are skipped using Azure's Get Page Ranges API.
- Every request is recorded in an audit log next to the cache. The tool only ever sends `HEAD` and `GET`.
- Extracted files get MD5, SHA-1 and SHA-256 hashes in a CSV manifest.
- `timeline` writes a Sleuth Kit bodyfile, including NTFS `$FILE_NAME` timestamps (useful for spotting timestomping).

## Getting a SAS URL

With the Azure CLI signed in (`az login`), Cloud Disk Explorer can do it for you:

```sh
cdexp azure disks                                  # disks and snapshots, with encryption warnings
cdexp azure open web01-os --snapshot --name web01  # snapshot the disk, grant a 4h read-only SAS
cdexp azure renew web01                            # extend access
cdexp azure close web01 --delete-snapshot          # revoke, and delete the snapshot cdexp made
```

Cloud Disk Explorer never reads a disk directly. A snapshot leaves the source disk untouched, and an active
export SAS on a disk prevents its VM from starting. `--snapshot` is required before Cloud Disk Explorer
creates anything in your subscription, and `close --delete-snapshot` only deletes snapshots that
Cloud Disk Explorer created. SAS URLs are stored in `~/.config/clouddiskexplorer/sas/` with mode 0600.

To do it by hand:

```sh
az snapshot create -g RG -n evidence-snap --source DISK_ID --incremental true
az snapshot grant-access -g RG -n evidence-snap --access-level Read \
    --duration-in-seconds 14400 --query accessSAS -o tsv > disk.sas
```

## Usage

The install adds two commands: `CloudDiskExplorer` (with no arguments it opens the GUI) and `cdexp`,
a short alias used in the examples below. Anything saved by older versions (named `azvhd`) is moved
over automatically on first run.

```sh
uv pip install -e .                       # or: pip install -e .
cdexp add web01 @disk.sas                 # save the URL under a short name (file mode 0600)
cdexp info web01                          # VHD footer, partitions, filesystems, written ranges
cdexp ls web01 /Windows/System32/config -l
cdexp find web01 '*.evtx'
cdexp tree web01 /Users -d 2
cdexp cat web01 /Windows/System32/drivers/etc/hosts
cdexp stat web01 /Users/alice/Downloads/invoice.pdf  # all timestamps, MFT reference, streams
cdexp cp web01 /Windows/System32/config -r -o ./case42   # files + cdexp-manifest.csv
cdexp collect web01 -o ./case42          # triage artifact set, chosen by filesystem (see --list)
cdexp timeline web01 -o web01.body        # then: mactime -b web01.body
cdexp diff web01 web01 -a 3@vss1 -b 3     # what changed since the shadow copy (also: two snapshots)
cdexp pageranges web01
```

`-v LABEL` selects a volume (labels come from `info`). The default is the largest volume with a
recognized filesystem. Deleted NTFS entries are shown with an `x` flag, and entries whose parent
directory no longer exists are listed under `/$Orphan`.

Several entries can share a path (a deleted file and its live replacement, or orphans with the
same name). Commands then use the live entry and print a note listing the others. Any entry can
be addressed by its MFT segment or inode number as `@N` (for example, `cdexp stat web01 @115912`).
NTFS alternate data streams are listed by `ls -l` and `stat`, and read with `cat PATH:STREAM`.

### Graphical browser

`cdexp gui` opens a local web app in the style of Azure Storage Explorer:
- an Explorer tree of disks, volumes and folders;
- a sortable file grid with tabs;
- a Properties pane with every timestamp and the MFT reference;
- an Activities pane for index builds and exports.

It listens on 127.0.0.1 only and requires a per-session token, which reaches the browser through a
private launch file and never through the command line. It sends no CORS headers.

### Encrypted volumes (BitLocker, LUKS, Azure Disk Encryption)

```sh
cdexp unlock web01 -v 3 --keyvault       # ADE: fetch the key for the snapshot from Key Vault
cdexp unlock web01 -v 3 --bek KEY.BEK     # or a BEK file, --recovery-password, --passphrase, --keyfile
```

The key is verified, then saved with mode 0600. Only ciphertext crosses the network, and
decryption happens locally. On Linux ADE disks the OS volume's LUKS header is detached (it lives in
`/luks/osluksheader` on a separate boot partition); Cloud Disk Explorer finds it automatically. The GUI can unlock
volumes too (**Unlock…**). BitLocker volumes keep the fast `$MFT` prefetch, because BitLocker
maps sectors one to one. Cloud Disk Explorer includes fixes for two bugs in dissect.fve's handling of
Encrypt-On-Write volumes (used by ADE), which otherwise silently return corrupt data for part of
the volume (see `cdexp/fvefix.py`).

### Windows special cases

- **WOF/CompactOS-compressed files** are decompressed (XPRESS, LZX); other tools may silently
  extract zeros.
- **Symlinks, junctions and Interix/WSL links** are shown with their targets and never followed.
- **NTFS stream syntax:** `file::$DATA`, `file:stream:$DATA`, and raw attributes such as
  `dir:$I30:$INDEX_ALLOCATION`.
- **Volume Shadow Copies** appear as volumes `1@vss1`, ... with previous versions and deleted files.
- **Metadata Explorer never shows:** extended attributes (decoded, searchable with
  `find --with unusual-ea`, exported as `NAME[$EA]`), object and birth IDs, owners, hand-set 8.3
  names, TxF markers, and file slack (`cat --slack`).
- **Windows Storage Spaces** (simple/striped) are reassembled from their member disks:
  `cdexp add db 'spaces:DATA1+DATA2#SpaceName'`.

See [docs/forensics/ntfs-edge-cases.md](docs/forensics/ntfs-edge-cases.md) for every case tested.

### Triage collections

`cdexp collect` copies a built-in artifact set with the same hashing and manifest as `cp`. Use
`--list --verbose` to see the patterns, and `--dry-run` to see what would be copied.

| Target | Contents |
|---|---|
| `windows` | `$MFT`, `$LogFile`, `$UsnJrnl:$J`, registry hives (system and per-user), event logs, Prefetch, SRUM, Amcache, scheduled tasks, WMI repository, PowerShell history, browser history, Recycle Bin, DPAPI keys |
| `azure-windows` | Guest agent logs and goal state, extension settings and status, **scripts run through Run Command and Custom Script**, `CustomData.bin`, `unattend.xml` |
| `linux` | `/var/log`, accounts, sudoers, cron, systemd units, SSH configuration and keys, shell histories, `/tmp` |
| `azure-linux` | waagent goal state and `ovf-env.xml`, extension settings, status and downloaded scripts, cloud-init |

Windows volumes default to `windows` + `azure-windows`; Linux volumes to `linux` + `azure-linux`.

### Handling hostile evidence

- File names from the disk are never printed raw: control characters are shown as `\xNN`, so a
  crafted name can't send escape sequences to your terminal.
- `cp` sanitizes every path component, never writes outside the output directory, and never
  overwrites a file. Colliding entries get a ` (deleted, ref N)` suffix. The manifest maps each
  original path to its output file.
- Malformed MFT records are skipped and counted, rather than aborting the index. The ext, XFS,
  NTFS, GPT, WOF and Storage Spaces parsing paths are fuzzed (see [docs/testing.md](docs/testing.md#fuzzing)).
- A file whose contents can't be read correctly (deduplicated, cloud placeholder, corrupt WOF data)
  is reported as an error and never extracted as zeros. Preallocated space (NTFS valid data length,
  XFS unwritten extents) reads as zeros, as the OS shows it, never as a deleted file's leftovers. EFS-encrypted files are exported as whole
  ciphertext blocks with their `$EFS` key blobs, and flagged in the manifest.

Any command also accepts a local raw or fixed-VHD image path instead of a saved name.

## License

AGPL-3.0-or-later. Filesystem parsing is provided by Fox-IT's
[dissect](https://github.com/fox-it/dissect) libraries (AGPL-3.0).
