# Cloud Disk Explorer command-line reference

This page covers every `cdexp` subcommand and flag, the output formats, exit status, environment
variables, and where Cloud Disk Explorer keeps its files. It ends with an end-to-end investigation walkthrough.

For the graphical browser, see [gui.md](gui.md). For how Cloud Disk Explorer works internally, see
[../architecture.md](../architecture.md).

- [Installation](#installation)
- [Command summary](#command-summary)
- [Concepts](#concepts)
  - [The DISK argument](#the-disk-argument)
  - [Volume labels](#volume-labels)
  - [Optical disc and Apple disk images](#optical-disc-and-apple-disk-images)
  - [Archives](#archives)
  - [Floppy images](#floppy-images)
  - [AFF images](#aff-images)
  - [AFF4 images](#aff4-images)
  - [AD1 images](#ad1-images)
  - [EnCase images (E01)](#encase-images-e01)
  - [EnCase logical evidence files (L01)](#encase-logical-evidence-files-l01)
  - [Split sets](#split-sets)
  - [A file inside another source](#a-file-inside-another-source)
  - [Path syntax](#path-syntax)
  - [The index](#the-index)
  - [Output conventions](#output-conventions)
  - [Timestamps](#timestamps)
- [Commands](#commands)
- [Version](#version)
- [Exit status](#exit-status)
- [Environment variables](#environment-variables)
- [Files, keys and caches](#files-keys-and-caches)
- [Known issues](#known-issues)
- [Walkthrough: an end-to-end investigation](#walkthrough-an-end-to-end-investigation)

## Installation

To install Cloud Disk Explorer, do the steps on the page for your system: [Mac](install-mac.md),
[Linux](install-linux.md) or [Windows](install-windows.md). [Install](install.md) gives the Python versions and the optional
parts.

The install adds two commands that do the same thing:

- `CloudDiskExplorer`, the full name. With no arguments it opens the GUI (as `cdexp gui` does), which
  suits a desktop or Start menu shortcut.
- `cdexp`, a short alias for typing. This guide uses it in all examples.

Versions before the rename were called `azvhd` and kept their files in `~/.config/azvhd` and
`~/.cache/azvhd`. On first run, Cloud Disk Explorer moves those folders to the new names below and
updates saved names that point at SAS files. It never overwrites an existing folder.

The optional parts are:

| Extra | Installs | Needed for |
|---|---|---|
| `aws` | boto3 with its CRT (`aws login` credentials) | the `aws` subcommands and `ebs://` sources |
| `apple` | `lzfse`, `libfshfs-python`, `dissect.apfs` | LZFSE-compressed DMGs, HFS+ and APFS volumes |
| `zstd` | `zstandard` | Zstandard archives (`.tar.zst`, `.zst`, Zstandard members of zip and 7z), qcow2's zstd clusters, and F2FS's and EROFS's Zstandard clusters, on Python before 3.14 |
| `gzip` | `indexed_gzip` | Large `.tar.gz` and `.gz` files (32 MiB and up): their seek points are kept in the cache, so reopening one does not decompress it again |
| `yara` | `yara-x` (VirusTotal's YARA-X) | `cdexp yara`: YARA rules over a volume's files |
| `mail` | `libpff-python` (LGPL-3.0, run in a separate process) | Outlook PST and OST stores in `cdexp mail` |
| `postgres` | `psycopg` (with its bundled libpq where a wheel has one) | hash sets kept in PostgreSQL (`cdexp hashsets`) |

```sh
pip install -e ".[aws,apple]"
```

The `azure` subcommands and `unlock --keyvault` also need the
[Azure CLI](https://aka.ms/azure-cli) (`az`), signed in with `az login`. The `aws` subcommands use the
AWS CLI's sign-in (a profile from `aws login`, `aws sso login` or `aws configure`; the AWS CLI itself is
needed only to sign in). The `gcp` subcommands run the [Google Cloud CLI](https://cloud.google.com/sdk)
(`gcloud`), signed in with `gcloud auth login`, including its IAP tunnel. No other command uses these
tools.

**On Windows**, output that cdexp writes to a file or a pipe is UTF-8 with LF line ends, the same bytes as an
`-o FILE` output. Windows PowerShell 5.1 (`powershell.exe`, the default on Windows 11) changes it, however: `>`
writes what it receives as UTF-16 with a byte-order mark and CRLF line ends. A bodyfile or CSV made that way breaks
mactime, CSV readers and grep. Worse, it first decodes cdexp's UTF-8 with the console's code page, so **any name
outside ASCII is corrupted** (`café-日本.txt` became `caf├⌐-µùÑµ£¼.txt` under code page 437), and `| Out-File -Encoding
utf8` does not repair it. PowerShell 7.4 and later keep the bytes with `>`, but a pipe into a cmdlet (`| Out-File`,
`| Set-Content`, `| Select-String`) still decodes with the console's code page and corrupts them the same way. So on
Windows, **write output files with `-o FILE`**, in any shell: every command that writes a listing or a report has it
(`ls`, `tree`, `find`, `timeline`, `collect`, `owner`, the CSV and JSON outputs), and it writes cdexp's own bytes
with OUTPUT.provenance.json beside them. `cmd.exe`'s `>` and pipes also pass the bytes through unchanged. (Checked on
Windows 11 x64, 2026-12-14: cmd's `>`, a pipe and `-o FILE` gave the same bytes, as did PowerShell 7.7.1's `>`.)

**The examples' shell syntax.** They are written for a POSIX shell (macOS, Linux) and quote with double quotes, which
PowerShell and `cmd.exe` read the same way. On Windows:

- **In Git Bash, set `MSYS_NO_PATHCONV=1` first** (`export MSYS_NO_PATHCONV=1`). Git Bash rewrites an argument that
  starts with `/` into a Windows path, so `cdexp ls web01 /Users` asks for `C:/Program Files/Git/Users` and says it is
  not found. With the setting, give files of this computer as `C:/...`, not `/c/...`.
- **Keep the quotes around `@...` in PowerShell** (`"@115912"`, `"@web01.sas"`). Bare, `@disk.sas` is a parse error,
  and `@115912` or `@at:104861696` is **dropped without a message**: `cp ... /a.txt @115912` then copies `/a.txt`
  alone and reports success.
- In `cmd.exe` use double quotes only. It passes single quotes to cdexp as part of the word, so `find web01
  '*.evtx'` finds nothing, and does not take `#` as the start of a comment: leave the examples' comments off.
- A name holding `$`, such as `$Recycle.Bin` or `$MFT`, goes in single quotes in a POSIX shell and PowerShell (inside
  double quotes both replace `$...`), and in double quotes or none in `cmd.exe`.
- PowerShell has no `< FILE`: write `Get-Content pw.txt | cdexp unlock ... --password-stdin`, or use
  `--password-file pw.txt`. A line ending in `\` goes on in the next one: PowerShell ends such a line with a
  backtick, `cmd.exe` with `^`. The programs some examples pipe into (`less`, `plutil`, `mactime`) are not Windows'
  own, and `rm -r` there is `Remove-Item -Recurse` (PowerShell) or `rmdir /s` (cmd).

## Command summary

| Command | What it does | Needs the index |
|---|---|---|
| [`doctor`](#doctor) | Check this machine's cdexp: the Python build and its hashing speed, libraries and extras, helper programs, folders | no |
| [`about`](#about) | Show the version, the licence, and Cloud Disk Explorer's independence from Microsoft, Amazon and Google | no |
| [`add`](#add) | Save a disk source (URL, URL file, `ebs://`, `optical:`, `spaces:`, or image path) under a short name | no |
| [`sources`](#sources) | List saved names (`--tree`: grouped by tenant, subscription, resource group, ...) | no |
| [`locate`](#locate), [`place`](#place) | Record where a saved SAS URL lives in Azure | no |
| [`remove`](#remove) | Forget a saved name (cache and keys stay) | no |
| [`info`](#info) | Show the VHD footer, size, written ranges, cache path and volumes | no |
| [`pageranges`](#pageranges) | List the byte ranges of the disk that were ever written | no |
| [`zone`](#zone) | Show, set or clear a volume's zone of record (local times beside UTC; UTC beside FAT's local times) | no |
| [`hashset`](#hashset) | Files hashed (MD5, SHA-1, SHA-256, SHA-384) and looked up in hash sets: known-good ones (as NIST's NSRL) set aside, known-bad ones flagged | no |
| [`volinfo`](#volinfo) | What a volume records about itself: label, serial number, identifiers, the software that formatted or last wrote it, and when | no |
| [`index`](#index) | Build (or rebuild) the file index for a volume | builds it |
| [`ls`](#ls) | List a directory | yes |
| [`tree`](#tree) | Show a directory tree | yes |
| [`find`](#find) | Find entries by name, with `*` and `?` wildcards | yes |
| [`stat`](#stat) | Show all metadata for one entry | yes |
| [`cat`](#cat) | Write a file, or an NTFS alternate data stream, to stdout | yes |
| [`read`](#read) | Raw bytes at a byte offset of the disk or of a volume, read-only; a hex dump on a terminal | no |
| [`case`](#case) | Open a case: until it is closed, each command is logged to its examination record, each line chained to the one before by its SHA-256; set the authority; verify | no |
| [`seal`](#seal) | Make your seal key; seal an export manifest, a custody record or the case record (ML-DSA-87 and Ed25519 signatures); verify a seal offline | no |
| [`cp`](#cp) | Extract files with MD5, SHA-1, SHA-256 and SHA-384 hashes and a CSV manifest | yes |
| [`check-disk`](#check-disk) | What was written outside every partition, explained or reported | no |
| [`check-image`](#check-image) | EnCase (E01), AFF and AFF4 images, and DMGs: check every chunk or page and the stored hashes, or a sample of the chunk checksums | no |
| [`check-volume`](#check-volume) | NTFS: check `$MFTMirr`, the backup boot sector, `$BadClus`, and `$Extend/$Reparse` and `$ObjId` against the files. ReFS: check the boot record, superblocks, checkpoints, table copies, metadata pages and allocation. Also FAT, exFAT, UDF, XFS version 5 and Btrfs | yes |
| [`check-archive`](#check-archive) | Read every member of an archive and check it against the archive's CRC-32s and checksums | no |
| [`journal`](#journal) | NTFS and ReFS: list the change journal with reasons and reconstructed paths, filters, rules and a summary | yes |
| [`logfile`](#logfile) | NTFS: list the `$LogFile`: each logged operation, the MFT record it acts on, and the names and times it writes | yes |
| [`mlog`](#mlog) | ReFS 3.x: list the metadata log as a timeline of creates, renames, moves, hard links and deletes | yes |
| [`mft-search`](#mft-search) | NTFS: the MFT records that lie anywhere on a volume, for one whose `$MFT` is lost and for what is left of one from before a format | no |
| [`udf-history`](#udf-history) | UDF: files and folders earlier directory versions name that the current tree no longer reaches, with their data | yes |
| [`fat-orphans`](#fat-orphans) | FAT: deleted directories no directory names any more, found in free clusters, and what each still lists | yes |
| [`ext-deleted`](#ext-deleted) | ext2/3/4: deleted inodes from every inode table, with the names and earlier extents the journal still holds | yes |
| [`ext-journal`](#ext-journal) | ext3/4: the jbd2 journal's transactions and the blocks each logged, with inode changes and directory entries | yes |
| [`systemd-journal`](#systemd-journal) | Linux: the entries of systemd's journal files, with those no list in the file leads to | yes |
| [`index-slack`](#index-slack) | NTFS and ReFS: recover deleted, renamed and moved entries from directory index slack (`$I30` on NTFS; node slack and, with `--old-pages`, old directory pages on ReFS) | yes |
| [`check-times`](#check-times) | NTFS: cross-check timestamps against `$I30`, `$UsnJrnl` and `$LogFile` (optional; reads about as much as indexing) | yes |
| [`collect`](#collect) | Extract a built-in triage artifact set | yes |
| [`timeline`](#timeline) | Write a Sleuth Kit bodyfile of every indexed entry | yes |
| [`diff`](#diff) | Compare two volumes: files added, removed and changed | yes (both) |
| [`mail-diff`](#mail-diff) | Compare two volumes' mail message by message: added, removed, moved, deleted | yes (both) |
| [`unlock`](#unlock) | Verify and save a key for a BitLocker or LUKS volume, or the password of an archive (zip, 7z, RAR) | no |
| [`azure tenants`](#azure-tenants) | List the tenants and subscriptions your `az login` can see | no |
| [`azure blobs`](#azure-blobs) | List storage accounts, their containers, or the disk images in a container | no |
| [`azure disks`](#azure-disks) | List managed disks and snapshots | no |
| [`azure open`](#azure-open) | Grant a read-only SAS on a snapshot (optionally snapshot a disk first) and save it | no |
| [`azure renew`](#azure-renew) | Grant a new SAS for a name opened with `azure open` | no |
| [`azure preserve`](#azure-preserve) | Copy a saved disk server-side into a storage container you control, verify it, and record the chain of custody | no |
| [`azure close`](#azure-close) | Revoke the SAS, and optionally delete a snapshot that Cloud Disk Explorer created | no |
| [`aws accounts`](#aws-accounts) | Show the AWS account and identity you are signed in as | no |
| [`aws disks`](#aws-disks) | List EBS volumes and your snapshots in a region | no |
| [`aws open`](#aws-open) | Save an EBS snapshot under a name (optionally snapshot a volume first) | no |
| [`aws preserve`](#aws-preserve) | Copy a saved EBS snapshot inside your account (same or another region), verify the copy, optionally lock it in governance mode, and record the chain of custody | no |
| [`aws close`](#aws-close) | Forget it, and optionally delete a snapshot that Cloud Disk Explorer created | no |
| [`gcp projects`](#gcp-projects) | List the Google Cloud projects you can see | no |
| [`gcp disks`](#gcp-disks) | List persistent disks and snapshots in a project | no |
| [`gcp open`](#gcp-open) | Start a reader VM for a snapshot (optionally snapshot a disk first) and save it | no |
| [`gcp preserve`](#gcp-preserve) | Make a snapshot of a saved snapshot in an evidence project, check it, and record the chain of custody | no |
| [`gcp close`](#gcp-close) | Delete the reader VM and its disk, and optionally a snapshot Cloud Disk Explorer took | no |
| [`gcp cleanup`](#gcp-cleanup) | List or delete reader disks left after Google deleted their reader at its time limit | no |
| [`gui`](#gui) | Start the local graphical browser | no |

Commands that need the index build it on first use and reuse it afterwards. See
[The index](#the-index).

## Concepts

### The DISK argument

Most commands take a `DISK` argument. Cloud Disk Explorer resolves it in this order:

1. `-`: read the URL from the `CDEXP_URL` environment variable. If the variable is unset or empty,
   the command fails with `CDEXP_URL is not set`.
2. A name saved with [`add`](#add) or [`azure open`](#azure-open). If the saved value is
   `@/path/to/file`, Cloud Disk Explorer reads the URL from that file each time, so a renewed SAS is used
   automatically.
3. A string that starts with `http://` or `https://`: used as the URL. Any server that answers `HEAD`
   with a `Content-Length` and honours `Range` requests works, not only Azure blobs (for example a
   distribution's ISO on its download server). Presigned Amazon S3 URLs and signed Google Cloud Storage
   URLs work too. A presigned S3 URL names its HTTP method in the signature, so one made for `GET` refuses
   `HEAD` (HTTP 403). When `HEAD` is refused with 403, 405 or 501, Cloud Disk Explorer asks for the first
   byte with a ranged `GET` and takes the size from the total in its `Content-Range`. The audit log records
   both requests. A signed Cloud Storage URL made for `GET` answers `HEAD` as well. The signature, the access key ID and any other
   `X-Amz-*` or `X-Goog-*` query parameter never reach messages, logs or the cache's name. Save such a URL
   with `cdexp add NAME @FILE` or `-`, as for a SAS URL.
4. An existing local path: a raw disk image (including a floppy dump such as `.img`, `.ima` or `.vfd`, an
   ImageDisk `.imd` or Teledisk `.td0` file, and DOS 1.x floppies without a BIOS parameter block; see
   [Floppy images](#floppy-images)), a VHD
   (fixed, dynamic or differencing), a VHDX (see [VHD and VHDX](#vhd-and-vhdx)), or an
   optical or Apple image (ISO, UDF, BIN, MDF, IMG, NRG, DMG; see
   [Optical disc and Apple disk images](#optical-disc-and-apple-disk-images)), an EnCase image (`.E01`, with
   its `.E02`, ... beside it; see [EnCase images (E01)](#encase-images-e01)), or an archive (zip, tar,
   tar.gz/.bz2/.xz, a .gz/.bz2/.xz file, 7z, cab, RAR, WIM; see [Archives](#archives)). URLs can point at any of these too.
5. `spaces:DISK1+DISK2[+...]#NAME`: the Windows Storage Spaces virtual disk `NAME`, reassembled
   from the member disks `DISK1`, `DISK2`, ... Each member is itself a `DISK` argument, usually a
   saved name (or a VHD or VHDX). Simple, mirror and parity spaces are supported; `#NAME,copy=N` reads one copy
   of a mirror, or of a parity column a repair left in two copies. See [Storage Spaces](#storage-spaces).
6. `chain:CHILD+PARENT[+GRANDPARENT...]`: a differencing VHD or VHDX and its parents, child first, each a
   `DISK` argument. Needed only when the parents are not beside the child. See [VHD and VHDX](#vhd-and-vhdx).
   `parents:DIR[+DIR...]#CHILD` instead names folders (paths or URLs) to look for the parents in, by the file
   names their locators give, so a whole chain kept elsewhere is found without naming each disk.
7. `optical:DATA[+DESCRIPTOR][#TRACK]`: a raw CD image and its CUE sheet, MDS or CCD descriptor, each
   itself a `DISK` argument (saved name, URL or path). See
   [Optical disc and Apple disk images](#optical-disc-and-apple-disk-images).
8. `ebs://SNAPSHOT?region=REGION&profile=PROFILE`: an Amazon EBS snapshot, read through the EBS
   direct APIs. [`aws open`](#aws-open) saves such sources for you.
9. `gcp://PROJECT/ZONE/VM/DEVICE?snapshot=ID`: a Google Cloud snapshot served by a reader VM. Only
   [`gcp open`](#gcp-open) creates these, because it holds the reader's token; `add` accepts them but
   cannot make one work by itself.
10. `inner:SOURCE#[VOLUME:]PATH`: the file at `PATH` inside another `DISK` argument, opened as a disk: a disk
    image in an archive, or an archive or image on a file system. `VOLUME` picks the outer volume (default:
    `auto`). See [A file inside another source](#a-file-inside-another-source).
11. `parts:FIRST+SECOND[+...]`: a split archive or image, its parts in order, each a `DISK` argument. Rarely
    needed: a set is found from its first part (see [Split sets](#split-sets)).
12. `raw:PATH`: a local image file's own bytes as the disk, whatever container they look like (a VHD, an E01, a DMG):
    to look at the container itself, or at a disk that only looks like one.
13. `snapshot:ID#IMAGE`: a qcow2 image as it was at one of its internal snapshots. See
    [Internal snapshots of a qcow2 image](#internal-snapshots-of-a-qcow2-image).

#### A disk that starts as two things

A file system does not use all of its first bytes: ext4 leaves the first 1024 alone, Btrfs and ReiserFS the first
64 KiB. What an earlier use of the disk wrote there stays, such as the start of a tar or a CD image's descriptors at
32 KiB. On a disk with no partition table cdexp lists both, says so in volume `0`'s description, and says that it
cannot tell which of the two is the present one:

- The volume that opens (a file system, an encrypted volume, a swap area, a RAID, LVM or ZFS member) is volume `0`.
- A CD image's trees are `iso`, `iso:joliet`, ... beside it. If their folders were written over, only the description
  names them.
- An archive is `0:tar`, `0:gzip`, `0:7z`, ...; Amiga partitions are `0:rdb0`, `0:rdb1`, ...; a raw CD image is `rawcd`.
- A disc with HFS+ and ISO 9660 (made for both Macs and PCs) keeps its trees as `0`, `0:joliet`, ..., and the HFS+
  file system is `0:fs`. The same holds for a file system that cdexp only knows by its signature.
- A FAT32, exFAT or NTFS volume whose boot sector is gone, and which opens by the copy it keeps of it, can be the volume
  from before a later use. It is volume `0` all the same, and an archive over its start is beside it (`0:zip`, whole or
  cut short; `0:tar`, ...). The volume's note, which the commands show too, says both.
- An archive at the start of a CD image is `0:tar` beside the image's trees.

Without `-v`, commands never choose the volumes listed beside volume `0`.

When part of the start cannot be read and no volume is found there, the description says that it is not known whether
the disk starts with a volume too, and which bytes could not be read.

A disk can also start with the first bytes of a disk image (a VHDX, an E01, a qcow2, ...). When that image does not
open, or holds nothing cdexp knows, and the disk starts with a volume of its own, the disk is read as it is, and the
`image` line of `info` says so. When the image opens and holds a volume, it is opened, and the same line says that
`raw:PATH` opens the file as it is.

An archive or a CD image written over the start of a partitioned disk leaves the backup GPT at the disk's end. The
archive is volume `0`, and its description says how many partitions that GPT lists and where the first starts;
`-v at:OFFSET` opens one. A ZIP that is cut short there is not taken for the disk: the partitions are listed.

#### VHD and VHDX

A VHDX (it starts with `vhdxfile`) or a dynamic or differencing VHD (its footer says so, or the footer's copy at the
start where the end was cut off and the header and block table it leads to are whole, which `info` says) is opened as the disk inside it, through its block allocation table: only the blocks a read touches are fetched, and blocks never
written read as zeros. Fixed, dynamic and differencing VHDX with 512-byte or 4 KiB sectors are read; `info` and
the GUI show which (`image: VHDX, differencing, 1.00 GiB, 2 MiB blocks, 512-byte sectors, 2 parents`).

The footer and a DMG's trailer are the last 512 bytes of their file, so a disk whose last file is a VHD or a DMG can
end with one too. When what it places is not there and the disk starts with partitions or a volume of its own, the disk
is read as it is, and the `image` line of `info` names the file at its end.

A differencing disk (a Hyper-V checkpoint's `.avhdx`, a child VHD) holds only what changed; the rest comes from
its parent. The parent is looked for where the child's relative locator points: beside a local file, or beside
the child's blob in the same container, with the same SAS query. The locators come from the evidence, so an
absolute locator path is never followed, a local parent must be a regular file, and a chain stops at 64 disks
or at a disk that is already in it (the locators loop). When the relative path misses, the file name each locator
gives (relative, `absolute_win32_path`, `volume_path`, a VHD's parent name) is tried beside the child: a chain copied
flat into one folder opens as it is. Only that file name is taken from an absolute path, never the path, which names
the machine the disk came from. If the parents are in another folder, name it, or name the chain:

```sh
cdexp add vm "parents:/cases/42/vms#checkpoint.avhdx"          # look there too (each parent and grandparent)
cdexp add vm "parents:/cases/42/vms+/cases/42/old#checkpoint.avhdx"   # several folders, tried in order
cdexp add vm "parents:https://acct.blob.core.windows.net/vms/?SAS#child-blob"   # a URL's folder, its query kept
cdexp add vm "chain:checkpoint.avhdx+vm.vhdx"                  # paths, URLs or saved names, child first
cdexp add vm "chain:child-blob+parent-blob"
```

A parent found this way is checked as any other: it must be the child's parent by identity (below).

A **Hyper-V VHD Set** (`.vhds`, the shared disk of a guest cluster) holds no data itself: it names the `.avhdx` that
does, beside it (locally, or at the same URL with the same query), and that file is opened as above, with its parents
if checkpoints were taken. `info` shows `image: Hyper-V VHD Set, current file NAME.avhdx, N snapshots; VHDX, ...`
and a `snapshot:` line for each checkpoint: its ID (as `Get-VHDSet` lists it), when it was taken, and the `.avhdx`
that holds it. Open that file (with its parents beside it) to read the disk as it was at that checkpoint. Names come
from the evidence, so each must be a plain `.avhdx` or `.vhdx` file name: a path, `..` or a drive is refused. The
set's two headers are checked (CRC-32C) and the newer valid one is used; a damaged snapshot record is reported
(`snapshots: unreadable`) without stopping the set's disk from being read. Checked on sets Windows 11 made (no
checkpoints: Windows 11 cannot share a set's disk) and on sets with two checkpoints that Windows Server 2022 and 2025
made: every step and every snapshot read as Windows saw them.

A parent whose identity does not match the child's record of it (the VHDX DataWriteGuid, the VHD unique ID)
is refused: the parent was changed after the child was made, or it is another disk. A differencing VHDX whose
locator has no `parent_linkage` is refused too, even in a `chain:`, since no parent can be checked against it.

A VHDX that was not closed cleanly (copied while a VM or Windows had it attached, or from a host that
crashed) can hold metadata updates in its log that were never applied. The VHDX specification requires
replaying them before reading; Cloud Disk Explorer replays them in memory and never writes to the image
(`info` says `N log entries replayed in memory`). Data Windows had not written yet is not in the copy: such a
copy is crash-consistent at best.

A DMG (Apple disk image) is recognized by the `koly` trailer at its end, whatever its source, and the
disk inside it is opened instead. A file named `.dmg` that has no trailer and nothing known in it is said to be cut short, most likely: the
trailer tells where the disk lies, so without it the disk cannot be read. An encrypted DMG, sparse image or sparse bundle stops the command with
`an encrypted Apple disk image (AES-256): unlock it with ...`, naming the `cdexp unlock NAME -v image` command, until
its password is saved (see [unlock](#unlock)); then it opens like an unencrypted one.

Otherwise the command fails with `unknown disk 'NAME'; add it with ...`.

Saved names win over everything except `-`. If a saved name happens to match a local file name,
the saved entry is used.

> [!CAUTION]
> Passing a SAS URL directly on the command line puts the SAS token in your shell history and in
> the process list, where other local users can see it. Prefer `cdexp add NAME @FILE`,
> `cdexp add NAME -` (reads stdin), `cdexp azure open`, or `CDEXP_URL` with `-`.

#### Internal snapshots of a qcow2 image

A qcow2 image can hold earlier states of its disk (`virsh snapshot-create`, `qemu-img snapshot -c`). cdexp reads the
current state unless told otherwise. `info` lists the snapshots, one line each: the ID, the name, when it was taken (by
the host's clock), how much of the machine's memory was kept with it, and how to open it:

    cdexp info web01.qcow2
    cdexp add web01-before "snapshot:1#web01.qcow2"
    cdexp diff web01-before web01.qcow2

`IMAGE` is any `DISK` argument that leads to a qcow2 image: a path, a URL, a saved name, `inner:SOURCE#PATH`, or
`parents:DIR#IMAGE` when its backing file is elsewhere. In place of the ID a name will do when only one snapshot has it,
and `@N` is the Nth in the list. The snapshot has an index of its own. Its disk has the size that it had then.
The machine's memory is not read. Checked against qemu-img: a copy of each image taken back to each snapshot
(`tests/fixtures/make-qcow-snapshots.sh`).

### Volume labels

`cdexp info` lists the volumes on a disk. Commands that work on files take `-v LABEL` to choose
one.

| Label | Meaning |
|---|---|
| `0`, `1`, `2`, ... | A partition (MBR or GPT), numbered from 0 in the order `dissect.volume` reports them. When the first copy of a GPT is damaged or gone (its CRC-32s are checked), the partitions come from the backup copy at the end of the disk, and partition `0`'s description says so. What the table names beyond those is numbered after them: see [Odd partition tables](#odd-partition-tables). |
| `0` (description `whole disk`) | The disk has no partition table, or one that could not be read whole, or whose sector also reads as a file system's boot sector (its partitions then follow as `1`, `2`, ...), so the whole disk is treated as one volume. |
| `0:zip` | A ZIP archive near the end of a disk with no partition table, beside the volume the disk starts with: usually a file of that volume (a ZIP or an Office document in the last 64 KiB). See [Archives](#archives). |
| `iso`, `iso:TREE`, `0:fs` | On a disk with no partition table that is a CD image and a file system at once. See [A disk that starts as two things](#a-disk-that-starts-as-two-things). |
| `0:tar`, `0:gzip`, ..., `0:rdbN`, `rawcd` | An archive, an Amiga partition or a raw CD image that the first bytes of such a disk belong to, beside the volume the disk starts with. See the same section. |
| `lvm:VG/LV` | An LVM2 logical volume `LV` in volume group `VG`, found inside a partition. When a second partition has a volume of the same name (a cloned disk), that one is `lvm:VG/LV@pN`, `N` being its partition; the description says so. |
| `LABEL@vssN` | Volume Shadow Copy `N` of the NTFS volume `LABEL`, numbered from 1 (the oldest). `info` lists them. |
| `LABEL@replayed` | The ext3, ext4, XFS or Btrfs volume `LABEL` with its journal (Btrfs: log tree) replayed in memory: what Linux would show after its next mount. Listed by `info` only where that differs. See [A volume with its journal replayed](#a-volume-with-its-journal-replayed). |
| `0`, `0:rockridge`, `0:joliet`, `0:iso9660` | The directory trees of an optical image with no partition table: the richest tree (UDF, then Rock Ridge, then Joliet) is `0`, the others `0:TREE`. Joliet comes before a Rock Ridge tree that has the Rock Ridge mark but no names, as macOS's `hdiutil` writes it: that one has only the short upper-case names of ISO 9660. |
| `iso`, `iso:joliet`, ... | The same, for a hybrid ISO that also has an MBR or GPT (most Linux install media); its partitions are listed too. |
| `LABEL:apfsN` | Volume `N` inside the APFS container in partition `LABEL` (a Mac disk usually has several: Macintosh HD, Data, Preboot, Recovery, VM). The description gives its name. |
| `LABEL:md` | The Linux MD RAID1 array partition `LABEL` is a member of, read from that member alone. The description says when this member was last written: one that dropped out of the mirror holds old data, and only the others tell. |
| `LABEL:md:N`, `LABEL:md:lvm:VG/LV` | A partition or an LVM volume inside that array. |
| `lvm:VG/LV:md` | The same, where the member is itself an LVM logical volume. `md:DISK` also finds members among the logical volumes of a disk, where the disk has no other member, or none of the array named with `#NAME` (an array on the disk itself comes first where both have the name). |
| `LABEL:ldmN` | A Windows dynamic volume readable from the dynamic disk alone (simple; spanned or striped wholly on it; one side of a mirror). `N` is its place among the disk group's volumes by name; the description gives its name. The dynamic disk's own partition (`LABEL`, MBR type 0x42 or GPT's LDM data partition) is still probed: a file system found where it begins is listed, flagged as possibly only the first part of a spanned, striped or RAID-5 volume. Volumes that need other disks are named in `info`: open them with `ldm:DISK1+DISK2[#VOLUME]`; for a mirror with both disks given, `#VOLUME:N` reads side N (by default the first, and the description says which side was read). Where the disk's private header is damaged, or its first sectors are wiped, the copies at its end are used, which is said |
| `at:OFFSET`, `at:OFFSET:SIZE` | A file system the partition table does not list, at byte `OFFSET` of the disk (to its end, or for `SIZE` bytes). See [A file system at an offset](#a-file-system-at-an-offset). |
| `at:OFFSET:apfsN`, `at:OFFSET:zfsID` | A volume of the APFS container, or a dataset of the ZFS pool, at that offset (`at:OFFSET:SIZE:apfsN` with a size), numbered as in a listed partition; `@snapN` and `@txgN` follow it as there. |
| `auto` | The default. See below. |

### Odd partition tables

Everything a partition table names is listed, or named in the description of volume `0` with the reason it cannot be.
A volume keeps the number it had in earlier versions, as its index and saved key hang on it, so what those did not
list comes after the others: the partitions of a second extended partition, a BSD slice itself (the volumes before it
are its own partitions), and an entry that says it is unused but still gives a place. Where the table could not be
followed whole (an extended partition past the disk's end, a GPT with a BSD partition that holds no disklabel),
volume `0` is still the whole disk, and the partitions are `1`, `2`, ...

Sector 0 can also read both ways, as a partition table and as the boot sector of a file system on the whole disk: both
end in the same two bytes, and the file system's name is eight bytes anyone can write. Volume `0` is then the whole
disk, and the entries are listed after it when a known file system, container or extended boot record starts where one
of them says, or when every entry fits the disk, none overlaps another, and the file system sector 0 describes is not
where it says. Boot code that only happens to read as entries is not listed.

The description says what is odd about one:

| It says | What it means |
|---|---|
| `starts past the end of the disk`, `runs past the end of the disk, which holds N of its M bytes` | The image was cut short, or the table is wrong. What is there is read |
| `the file system says it is N bytes and M are here: what lay in the last K is missing` | The file system is larger than its volume by its own record: the image was cut short, the partition was made smaller, or the number is wrong. What is there is read. Not said of QNX4, JFFS2 and write-once UDF discs, which record no such size; an APFS container has a sentence of its own |
| `overlaps volume N` | Two entries give the same bytes; both are read as the table has them |
| `in a second extended partition, which fdisk ignores` | Linux reads it; `fdisk` and `sfdisk` list only the first one's |
| `listed by an extended boot record with no 55 AA signature` | Linux does not read such a record; what it lists was there once, or was put there |
| `an entry of type 0 ...`, `its type is all zeros ...` | The table marks the entry unused. `check-disk` still reports what is written there |
| `its entry starts at LBA 0 ...` | No partition can start where the table is; the volume is what the entry says |
| `it ends before it starts ...` | The volume has no size: `at:OFFSET` opens what is there |
| `partition a of the BSD slice at byte N` | One of the slice's own partitions. A disklabel does not say whether it counts from the slice's start or the disk's: the slice's description says which was taken and why, and gives the other places where a file system is there too, or where nothing confirms the choice |
| `counted in 4096-byte sectors one does: try at:OFFSET` | An MBR does not say its sector size. The volumes are listed as 512-byte sectors put them; the file systems are where 4096-byte ones do |
| `sector 0 reads both ways: as a FAT boot sector and as a partition table ...` | The partitions follow volume `0`. With `whose file system is not where it says`, the name in sector 0 is most likely all there is of that file system |
| `sector 0 also reads as a partition table, but nothing known starts where its entries do: at:N, ...` | Not settled, so not listed: `at:OFFSET` opens what is at each place |
| `(MBR, slot N) makes no sense as a partition ...` | An entry of such a sector 0 with an impossible boot flag or place; the others are listed |
| `a GPT at byte N lists M partitions, most likely from before this file system` | The file system on the whole disk is there, and so is a GPT that nothing in sector 0 points to |
| `a Sun disk label ...`, `a BSD disk label at byte 64 ...` | A table cdexp does not read as partitions; `at:OFFSET` opens what it lists |

### Parts of the image that cannot be read

A damaged part of an image (a changed entry in a qcow2, VHDX or VDI block table, a DMG chunk that does not decompress, a
bad sector of a local drive) costs only what lies in it: the other volumes are listed and read. What could not be read
is said where it matters, with its place on the disk and the reason, and is never read as zeros:

| It says | What it means |
|---|---|
| `not all of the disk could be read: N bytes at byte X (REASON); what is there of its volumes is not known` | On the first volume of the list. A backup partition table, a VHD footer or the like may be there and is not in the list |
| `not all of it could be read: ...` | The same of one volume, whose file system was found all the same: a RAID, LVM or ZFS label there would not be seen |
| `what it holds is not known: ...` | The volume's first sectors could not be read. That is not "no file system" |
| `no file system found in what could be read; ... could not` | The start was read and shows nothing known; the part named could not be asked |

A source that does not answer (a network fault, an expired link) is not damage: the command stops with that error, or
tries again, as elsewhere.

`auto` selects the largest volume with a recognized filesystem. An encrypted volume counts if a key
is saved for it (see [`unlock`](#unlock)). If the only candidates are locked encrypted volumes,
`auto` picks the largest one and the command stops with a message that tells you to unlock it. A
detached-header LUKS volume (see below) is not a candidate until [`unlock`](#unlock) has saved a
key for it.

Recognized filesystems are NTFS, ext2/3/4, XFS, FAT, exFAT and HFS+ (tried in that order), plus ISO
9660 (with Joliet and Rock Ridge), UDF and APFS on the volumes described above. ReiserFS 3.5 and 3.6 are read by Cloud
Disk Explorer's own reader (`reiserfs.py`: the whole tree from its root, stat data, directories, direct and indirect
items; deleted files from the journal's copies of leaves with `reiserfs-deleted`). It is checked on a ReiserFS 3.6 image Linux 6.1 wrote (every one of its
305 files and links read as Linux read them back: `tests/fixtures/make-reiserfs.sh` makes it); 3.5 only on
mkreiserfs's own empty volume and the tests' writer, as Linux 6.1 no longer mounts the 3.5 format. F2FS (Android's
userdata on many phones) is read by its own reader too (`f2fs.py`: the checkpoint, the node address table with the
checkpoint's journal over it, inodes with inline data and inline folders, and direct, indirect and double-indirect
nodes), checked on two images Linux 6.1 wrote (mkfs.f2fs's defaults, and Android's features: extra attributes,
creation times, flexible inline xattrs, checksums), every file identical. Compressed files are read decompressed:
LZO, LZO-RLE, LZ4 and Zstandard (Zstandard needs the `zstandard` module), with each cluster's checksum checked where
the file keeps one (a mismatch is a note, and the cluster is read all the same, as Linux does); checked on four
images Linux 6.1 wrote, one per algorithm (`make-f2fs-compressed.sh`), 28 of 28 files identical. Deleted files
come from older node copies left in its log ([`f2fs-deleted`](#f2fs-deleted)). In an fscrypt-encrypted folder
(Android's file-based encryption), names are shown as Linux shows them without the key (its no-key names: base64url
of the entry's hash and the encrypted name, or of the name's first 149 bytes and a SHA-256 of the rest), and so are
encrypted symlinks' targets; checked against Linux 6.1's own listing without the key (`make-f2fs-encrypted.sh`), 9 of
9 names identical. `f2fs-deleted` names a deleted file of an encrypted folder the same way: its inode keeps its
encrypted name, and F2FS's dentry hash of it (checked against all 645 dentries of the Linux-written fixtures) gives
the no-key name (the fixture's `gone.txt`, deleted by that name, identical). Contents are not decrypted: they are
listed as stored, with a note. EROFS (Android 10 and later system partitions) is read too (`erofs.py`:
compact and extended inodes; flat, inline-tail and chunk-based data; LZ4, LZMA (MicroLZMA), DEFLATE and Zstandard
(with the `zstandard` module) with compact or
full indexes; big physical clusters, compressed tails inline in the inode (ztailpacking), fragments in the packed
inode, and interlaced uncompressed clusters), checked on four images mkfs.erofs 1.5 built and Linux 6.1 read back and
six that mkfs.erofs 1.8 built (LZMA, DEFLATE, `-C 65536`, ztailpacking, fragments, and all at once) and Linux 6.12 read
back, and two Zstandard images (mkfs.erofs 1.8's defaults, and `-C 65536` with ztailpacking and fragments) that Linux
6.12 read back, every file identical; not read: extra devices (a file using one says so). mkfs.erofs 1.7.1 can leave a compressed
file's whole index as zeros with blocks of 512 bytes (`-b 512`): what is read of such a file is the volume's first blocks, not
what it held. `stat`, `cat`, an export's `notes`, `hashset`'s `note` and the GUI say so.

**A compressed EROFS file can be wrong as mkfs.erofs wrote it, and cdexp cannot tell.** Nothing in such an image marks the file, its
own fsck.erofs can call the image clean, and other readers give wrong bytes too, most often the same ones. So a hash that differs from the
original file's does not by itself show a change made later. Measured on random small images that fsck.erofs called clean, against the
source files, by the tool's own `--extract`: mkfs.erofs 1.7.1 wrote 868 of 20,952 files wrong (4.1 %), with and without its options
ztailpacking, fragments and dedupe; 1.8.10 wrote 336 of 126,434 wrong (0.27 %), all in images made with ztailpacking. cdexp gave the right
bytes of every file that fsck.erofs did. Real images may have more such files or fewer.

JFFS2 and CramFS, the flash
file systems of older embedded devices, are read by cdexp's own readers, in either byte order (a JFFS2 NAND
dump with each page's out-of-band bytes after it, as `nanddump --oob` or a chip-off read gives it, is found and read
without them: `volinfo` says the page and out-of-band sizes): JFFS2's nodes resolved
as the kernel does (the newest version of each name and each byte range), its CRCs checked, and deleted files listed
from what the flash still holds: a deleted name with the inode it named, read from that inode's nodes (`stat`'s
`recovered` says which inode, how many nodes, and the deleting entry's version and time; on NOR flash Linux writes no deleting entry but marks
the nodes as no longer used, so when the file was deleted is not known, and a number Linux may have given to a second
file is said), a deleted folder's names
under it, an earlier file of a name now another file's, and an inode no entry names any more at the root as
`(inode N)`; a name deleted while its file lives on (one name of a hard-linked file, a renamed file's old name) is
listed as a name whose note gives the live file's path; names whose folder nothing on the flash reaches any more are
listed under `/(inode N)`, not as deleted, since that is not known; extended attributes are listed as the file's streams
(`ls -l`'s `[+N streams]`, `stat`'s `stream :NAME`) and read with `cat PATH:NAME`, a deleted file's too, and a value
since changed or an attribute since removed, which JFFS2 leaves on the flash, is `stat`'s `earlier attribute`
(the API's `attribute_history`); a deleted file whose nodes garbage collection partly erased says which bytes no node left covers (they read as
zeros), and how many of its versions are in no node left; a deleted file's nodes are obsolete, and the kernel's garbage collection erases them in time, so a
deleted name may come with no contents ("the name only"). Indexing reports how many nodes there are, how many are
obsolete and how many have a wrong CRC. CramFS is read with its CRC (no times: it
keeps none; group IDs only to 8 bits; images made to be run in place, whose block pointers say where a block
starts, are read too, except a file's stored last block of that kind when its size is a whole number of 4 KiB
blocks, which Linux reads as zeros: `cat` says where the named bytes are. A patched kernel's block that starts
with XZ's magic is read as XZ; its LZO and LZ4 blocks carry no mark of what they are and are refused). QNX4 and QNX6 (Power-Safe), the file systems of QNX devices (car head
units, industrial and medical controllers), are read too (`qnxfs.py`, with `dissect.qnxfs`'s structures): files,
folders, times, owner, mode, symlinks and long names, QNX6 in either byte order. cdexp walks their extent chains,
block trees and directories itself, as dissect.qnxfs 1.2 reads no QNX4 file of more than one extent and ends a QNX6
listing at a cleared slot. Deleted files: on QNX6, Power-Safe keeps the tree one snapshot back under its other
superblock, and what that tree holds that the current one does not is listed as deleted (with its contents, read
from that tree; `stat`'s `recovered` says how many of its blocks the current snapshot uses again, and where its inode
is now when it was moved), as is an inode marked deleted that no name reaches, at the root as `(inode N)`; on QNX4, an
entry not in use that still holds its name and extents, its blocks looked up in the volume's bitmap (`/.bitmap`;
`stat`'s `recovered` says how many are in use, or that it is not known: no bitmap, one that cannot be read, does not
cover the blocks, or has its own blocks as free). On QNX6, a directory slot cleared but still holding a name is
listed too, as that name alone (kind `other`, size 0, no times; `cat` refuses): which inode it named and what it held
are not known. A long name's slot holds no name itself and is not listed, and nor is a name already listed as deleted
with its contents. Only one snapshot back is kept, so a file made and deleted
before the last snapshot is gone. How QNX itself clears a deleted entry or inode was not seen on a volume it wrote:
the test images hold no deleted file (their earlier snapshot is the volume as formatted), so these are tested on
edited copies. Checked on Fox-IT's dissect.qnxfs test images only, not yet on a volume from a QNX device. SquashFS (gzip and XZ), Btrfs (every subvolume: those a folder leads to in place, the others, such as the top level when another is
the default and snapshots no folder leads to, under `/(subvolume ID)`, or `/(deleted subvolume ID)` with their entries
marked deleted when one was deleted and not yet cleaned up (no references, and the orphan item the kernel adds on
deletion; a subvolume a folder of it leads to keeps its own state); when a real folder already has that name, the
subvolume is listed beside it as `/(subvolume ID) #2` and a note says so; `info` counts them, read-only ones too), VMFS 5 and 6, and
UFS1 and UFS2 are read through `dissect.squashfs`, `dissect.btrfs`, `dissect.vmfs` and `dissect.ffs`.

On a JFFS2 volume that is damaged, a file that lost part of its data says so: `4 of its 12 bytes are in no node left (a node of it is
damaged or lost) and read as zeros: bytes 4-7`, or `1 of its nodes are damaged (a wrong checksum), so what they wrote is given as it was
before, or as zeros`. The manifest's `not_whole` has it too. Where a node is lost whole, only the volume can say it: `N bytes in M places hold
neither a whole node nor erased flash`. Any file on it can then be an older state of itself. A file with no node left is refused.

Each of Btrfs' tree blocks, which hold its folders, names, times and the places of its files, is checked as Linux checks it:
its checksum (CRC32C, XXH64, SHA-256 or BLAKE2b), its address, the file system's ID and its generation. Where the first copy is
wrong or cannot be read and there is another (the `DUP` and `RAID1` profiles), that one is read, and the index and `volinfo` say
how many blocks and what was wrong. A block that is damaged in every copy is still read as far as it goes. Then the folders read
through it are among the unreadable ones ("in part"), and `cat`, `stat`, `hash` and an export say it of each file whose size or
place it holds.

The contents of files are checked too, each sector as it is read, against the volume's checksum tree. Where a sector fails and
there is another copy whose checksum is right, that copy is read. Where there is none, Linux gives an I/O error. `cat`, `hash` and
an export give the bytes that are there and say how many sectors fail and where: they are damaged, or somebody changed them outside
the file system. This is known only of what was read, so `stat` does not say it;
[`check-volume --integrity`](#on-btrfs) reads it all. A file written without checksums (`chattr +C`, as
is usual for databases, VM disks and systemd's journals) cannot be checked: `stat`, the GUI's details and the notes of an export say
that Btrfs keeps no checksums of it.

ZFS is read by cdexp's own reader (`zfs/`): each dataset and each snapshot of a pool is a volume of its own,
`PART:zfsID` (ID the dataset's object number, as `zdb` gives it), and the pool's partition names the pool, its
last transaction group and when it was written, and the host that last imported it. Files, folders, symlinks,
times to the nanosecond, owner and mode are read, with every block's checksum checked (a damaged copy is passed
over for another); LZ4, zstd, gzip, LZJB and ZLE blocks are decompressed. Checked on two pools OpenZFS 2.2.2 made
(`tests/fixtures/zfs`): every file of every dataset and of a snapshot reads to the SHA-256 the VM recorded. A dRAID vdev
is read when an OpenZFS is installed on this machine: its permutation maps are OpenZFS's (CDDL), so cdexp ships
none, and reads them from that OpenZFS's `libzpool` or `zfs.ko` (or the file `CDEXP_ZFS_DRAID_MAPS` names),
using a map only when it regenerates to the checksum OpenZFS gives it; the partition's description names the file.
Without one the pool is named and refused, saying so (docs/design/zfs-draid.md). A dataset with native encryption is listed locked (`zfs (locked)` in `info`)
until its passphrase is given: `cdexp unlock DISK -v PART:zfsID --password-file FILE` (or `--password-stdin`, or
Unlock… in the GUI) checks it and saves it, and the dataset then reads as any other. The passphrase's key is
unwrapped as OpenZFS does (PBKDF2-HMAC-SHA1, then AES-GCM), each block decrypted with its own key (HKDF-SHA512 of
the master key and the block's salt) and its GCM tag checked, a dnode block's over its encrypted bonus areas and
the authenticated rest of its dnodes, rebuilt as OpenZFS builds them: a block whose tag fails is refused, and so is
a block of an encrypted type stored unencrypted, which OpenZFS never writes. The tree of pointers is authenticated
from the key down, as OpenZFS does it: the object set's two HMACs (with the dataset's HMAC key) before any pointer in
it is followed, each indirect block's MAC of the blocks below it before any of them is, and each authenticated block's
HMAC, so nothing is read that the key does not vouch for. Keys of version 0 (OpenZFS's first encryption releases) and
big-endian encrypted pools are refused by name. A key asking for more than 10,000,000 PBKDF2 iterations (OpenZFS
writes 350,000) is not tried. AES-GCM with a passphrase is
read (OpenZFS's default), and so is AES-CCM; a dataset whose key is a raw or hex key file (keyformat=raw or hex)
opens with that file: `cdexp unlock DISK -v PART:zfsID --keyfile FILE` (or `keyfile_base64` in the GUI's Unlock),
the file saved as a LUKS key file is. Checked on an AES-256-GCM dataset
OpenZFS 2.2.2 made: every file identical. One disk of a mirror is read alone (each side holds every
block), and the partition says which side it is; checked on both sides of a two-way mirror OpenZFS made, every file
identical. Extended attributes are listed as each file's and folder's streams (`ls -l`'s `[+N streams]`, `stat`'s
`stream :NAME`) and read with `cat PATH:NAME`, from both places ZFS keeps them: the packed list in the file's system
attributes (`xattr=sa`) and the hidden attribute directory (`xattr=dir`, and any too large for the system attributes);
a name in both gives the system attribute's value, as ZFS does, and is said. Checked on a pool with both settings,
every value (empty, binary, 40 KB) identical. Earlier pool states: ZFS writes each transaction group's new blocks elsewhere and its labels keep the
uberblocks of recent txgs, so the pool as it stood then often still reads, files since deleted or changed
included. The pool's partition names the txgs kept (`earlier pool states kept: txg 30, 24, ...`), and a dataset as
it stood at one opens as volume `LABEL@txgN` (`cdexp ls DISK -v 0:zfs274@txg22 /`), with every command; a txg not
kept, or a dataset made after it, is said. The older a state, the likelier its blocks were reused: an unreadable one
says so. Checked on tank1: the dataset at the txg of its snapshot is the snapshot exactly, a file deleted the txg
after included. Gang blocks (a block ZFS split into pieces when free space was fragmented, their pieces perhaps gangs
again) are read through their headers and checked by the block's own checksum over the joined pieces; the
headers' own checksums are not verified yet, and a volume holding one says so. Checked on a pool written with every
large block forced to gang, every file identical. A RAID-Z pool's disks are named together as one source, `zpool:DISK1+DISK2+DISK3` (saved names, paths or
URLs, in any order: each disk's place comes from its own label), and disks left out are rebuilt from parity (the
partition says which): one on RAID-Z1, two on RAID-Z2, three on RAID-Z3
(from P, Q and R). A RAID-Z disk named alone says to name them all. A pool of several top-level vdevs (a stripe, or several
mirrors or RAID-Zs) is read the same way, each block from the vdev its pointer names; with a vdev not given, the
tree is still listed (ZFS keeps metadata's copies on different vdevs), the files whose blocks are all on given
vdevs read, and each other one fails naming the vdev it needs, never giving wrong bytes. A clone says whose clone
it is (`a clone of 'pool/fs@snap'`). Checked on pools OpenZFS made: RAID-Z1 over three disks, RAID-Z2 over three
disks and over five files (every way of leaving two out), RAID-Z3 over six files (three left out), a two-disk stripe whole and by halves, and a clone of a
snapshot, every file identical. A file's runs are not given, as a ZFS block holds its bytes compressed and checksummed. UBI and UBIFS are named but not read. Reiser4 is named, "recognised by its superblock", but not read. A volume that is
recognized but cannot be read says why in `info`. ReFS 3.4 to 3.14 and ReFS 1.2 (also 1.1 and 3.2, each checked on one published sample: Willi Ballenthin's 2012 images and Nordvik et al.'s 2018 image) are
browsed with Cloud Disk Explorer's own readers (`refs 3.14`, `refs 1.2` in `info`; on 1.x, `mlog` explains that there is no metadata log: a ReFS 1.2 volume has none, and its change
journal is read by `journal`); a ReFS volume whose metadata cannot be
read is listed with the reason, for example `ReFS 3.7, 64 KiB clusters, serial ...: metadata unreadable (...)`,
and can still be exported raw. Encrypted
volumes are BitLocker (including Azure Disk Encryption on Windows) and LUKS (including Azure Disk
Encryption on Linux). Cloud Disk Explorer records the detected kind of each volume it probes in `volumes.json` in
the disk's cache directory (remote disks only), so `auto` does not probe every partition on every
command.
A pool whose start was damaged or wiped is read by the two labels at the end of its volume; where something else starts the volume
now, the pool is listed all the same, as one that can be left from an earlier use.

Azure Disk Encryption on a Linux **OS disk** uses LUKS with a *detached header*: the encrypted root
partition has no LUKS header of its own. ADE adds a small (256 MiB) ext2 boot partition that holds
a 32 MiB LUKS2 header in the file `/luks/osluksheader`. Cloud Disk Explorer finds that header automatically: a
volume larger than 2 GiB with no recognized filesystem and no BitLocker or LUKS signature is
treated as LUKS if a volume of at most 2 GiB on the same disk (ext or FAT) contains
`/luks/osluksheader`. `info` shows such a volume as `luks, header LABEL:/luks/osluksheader`. ADE
**data disks** use ordinary LUKS volumes with the header in place.

A logical volume in one piece gets an absolute disk offset, so the metadata prefetch described in
[The index](#the-index) works for it. The others are read without the prefetch: striped ones, those in several
segments, thin volumes and their snapshots, classic snapshots, mirrors, RAID volumes (every type `lvcreate` makes), and
volumes behind a cache or a write cache, whose newer blocks are read from it. Each is read as Linux would read it; what
that needs saying of (an image of a RAID that is stale and left out, a volume caught in a `pvmove`) is in its
description. So is what Linux itself would not use: a thin pool that is not at the group's transaction, metadata that
contradicts itself, a disk that the group has as missing. A volume that cannot be read (VDO, a snapshot whose store ran
out, a RAID stopped halfway through a reshape, a physical volume that is not on this disk) is listed with the reason. In
one with an `error` segment (what `vgreduce --removemissing` leaves of a lost disk) only the reads of that part fail.

A volume group on several disks or partitions is opened by naming them, in any order: `vg:DISK1+DISK2#VG/LV`. The
newest metadata on any of them counts, as in Linux: a disk that was away while the group was changed holds an old copy.
Where two disks have different metadata with the same number, each was changed without the other: `vg:` refuses to choose,
and says which disks disagree.
Two different groups can have the same name (two installations, a system made anew on another disk): then the name is
refused, and the group's id chooses, as the message says: `vg:DISK1+DISK2#VGID/LV`. Without `#VG/LV` the only volume that
opens is taken, and those that did not are named.

A LUKS2 volume has two copies of its header. Where the first is written over, cleared or cannot be read, and there is no
file system on the volume, Cloud Disk Explorer looks for the second (16 KiB to 4 MiB from the volume's start), whose place,
size and checksum have to be right. The volume is then `luks`, its description says by which header it is known, and
`unlock` opens it as usual, if the key slots after the headers are still there. A volume formatted since is listed as the
file system it holds now. Where something else cdexp knows is there (a swap area, a physical volume of LVM, a RAID member,
the mark of a file system too damaged to open), the volume is not taken for LUKS, as `cryptsetup` does not either, and its
description says that a second header is there.

Where both headers are there and one is damaged, `unlock` goes by the one that is whole and says so. Where both are whole, it goes by
the newer, as Linux's `cryptsetup` does. `crypto-inventory` reads by the same header and has the same note.

LVM inside LUKS, which the installers of Debian, Ubuntu and Fedora make of an encrypted disk, is opened the same way once
the LUKS volume's key is saved: `cdexp unlock DISK -v 2 ...`, then `vg:DISK#VG/LV`. `unlock`, and `info` from then on,
name each volume of the group as it is opened.

LVM on a RAID array is opened through a saved name of the array: `cdexp add arr md:DISK1+DISK2`, then `vg:arr#VG/LV`.
`cdexp info md:DISK1+DISK2` lists the group's volumes too, each opened with `-v lvm:VG/LV`.

A whole disk that is a member of a Linux RAID (metadata 0.90 or 1.0, which is at the disk's end) can begin with the
array's partition table, which looks like the disk's own. `info` then says on the first partition that the disk is a
member and what the partitions are worth: in a mirror they hold what this disk last held, in the other levels only a
part of their data, and the array is opened with `md:DISK1+DISK2+...`.

#### Volume Shadow Copies

`info` lists the shadow copies of each NTFS volume it can read (an encrypted volume needs a saved
key) as extra volumes, with their creation times:

```
  [1@vss1] Volume Shadow Copy 1 of volume 1, created 2026-10-12T10:39:05Z
```

Every command accepts such a label: `ls`, `cat`, `cp`, `collect`, `timeline`, and so on. A shadow
copy shows the volume as it was when the copy was taken, including files deleted since then. Use
[`diff`](#diff) to see what changed. Shadow copies get their own index, built on first use.

#### A file system at an offset

A deleted or overwritten partition, a damaged partition table, or a second file system that a tool wrote after the
first, is not in `info`'s list, but it can be opened where it is: `-v at:OFFSET` reads a file system at byte `OFFSET`
of the disk, to the end of the disk, and `-v at:OFFSET:SIZE` limits it to `SIZE` bytes. Both numbers are bytes in
decimal without leading zeros (a partition at sector 63 is `at:32256`), so one place always has one spelling and one
index. Every command that takes `-v` accepts it, including `@vssN` after it; the index is built on first use, as for
any volume. Find the offset with [`read`](#read) (a boot sector, a superblock) or another tool.

An APFS container or a ZFS pool at an offset holds volumes of its own, as one in a partition does:
`cdexp info DISK -v at:OFFSET` lists them below the disk's, each with its label (`at:1048576:apfs1`,
`at:1048576:zfs68`), its file system and whether it is locked, and that label is what `-v` takes. `at:OFFSET` alone is
the container: a command that needs a file system names the volumes in it. One whose checksums fail or that cannot be
listed says so, with the reason, and so does an APFS container longer than the room it has there.

A label that does not fit the disk, or a place where no file system is recognized, is refused with the reason. An
encrypted volume found this way is unlocked like a partition's: `cdexp unlock DISK -v at:OFFSET` with a BitLocker or
LUKS volume's key, and `cdexp unlock DISK -v at:OFFSET:apfsN` or `at:OFFSET:zfsID` with an APFS volume's password or
a ZFS dataset's passphrase or key file (and the API's volume `unlock` route with the same label). The key is saved
under that label and opens that volume only: not one at another offset, nor the same place given with a `SIZE`.
Checked on an encrypted APFS container macOS made and two encrypted OpenZFS pools, written at offsets no partition
table lists: every file identical, and each analysis the same as on the listed volume.

#### Storage Spaces

A Windows Storage Spaces pool spreads a virtual disk over several physical disks. In Azure these
are data disks of one VM, so take a snapshot of every member disk, save each one, and combine them:

```sh
cdexp add data1 "@data1.sas"
cdexp add data2 "@data2.sas"
cdexp add pool "spaces:data1+data2#SqlData"
cdexp info pool
```

`NAME` is the friendly name of the storage space. If it is wrong or missing, the error lists the
spaces in the pool. Cloud Disk Explorer reads the pool metadata from the members, then checks the interleave
against the filesystem it finds in the space (see
[findings/storage-spaces.md](../findings/storage-spaces.md)). If no interleave checks out, or more
than one does, the command stops: Cloud Disk Explorer never guesses.

Simple and mirror spaces are read (two-way mirrors tested; a three-way mirror uses the same records but
has not been tried). A mirror reads with a member disk missing, as long
as every slab still has a copy (`info` says how many members are missing). The copies of a mirror can
disagree: `check-disk` compares them and marks each range where they differ, and `#NAME,copy=N` reads one
copy only, to see both versions:

```sh
cdexp check-disk pool                                          # "mirror copies: 1 range(s) differ"
cdexp add pool-c1 "spaces:data1+data2+data3+data4#SqlData,copy=1"
```

A mirror imaged while Windows repairs it (a member brought back, or the space moved onto a new disk) holds marked
copies: the returning or lost disk's, marked stale, and a new one on another disk, marked as being regenerated.
Cloud Disk Explorer reads the copy that is not marked (the stale one missed the writes made while its disk was
away), or with only marked copies given, the one being regenerated; `info` names the marked copies, and
`#NAME,copy=N` reads copy N where a slab has one.

Parity spaces (single parity, dual parity and dual parity with local reconstruction codes) are read too, with their
write-back caches, and with one member missing (two for dual parity) the missing column is rebuilt from parity:
`info` says RECONSTRUCTED, and how many rows the space's parity journal marks as written since it was last cleared,
the only rows where the rebuilt data can be wrong. `check-disk` compares every stripe with its parity: a member that
missed writes shows there (see [docs/forensics/storage-spaces-parity.md](../forensics/storage-spaces-parity.md)).

A pool imaged while Windows was repairing a parity space holds two copies of the column being moved: the lost
disk's, marked stale, and the new disk's, marked as being regenerated. Windows reads neither, but rebuilds the column
from parity, and so does Cloud Disk Explorer; `info` names both copies, and `#NAME,copy=N` reads copy N instead (the
stale one holds the data from before its disk was lost, the other only what the repair reached). A pool stopped
while Windows brought a returning member up to date marks nothing on its extents: read with every member, that
member's column returns older data. `info` warns where the parity journal shows a repair had begun; run
`check-disk`, which says which source to read.

A simple or mirror space of several columns is opened only when a volume inside (NTFS or BitLocker on a GPT)
confirms the stripe size, since a wrong one would read as scrambled data. A space of one column has no stripe size to
get wrong, so it is opened whatever it holds (ReFS, a raw volume, an MBR table, nothing): when no such volume
confirms it, `info` says the layout was not checked against a volume inside.

Members can be VHD or VHDX files as well as disks.

### Optical disc and Apple disk images

These images read like disks, locally or remotely (a blob SAS URL or any HTTPS server with range
requests): only the directories and files you open are fetched.

**Damaged folders and odd names.** On UDF, JFFS2, ReiserFS, EROFS, F2FS and QNX volumes a damaged folder entry costs only its
own name, and the notes say what was lost. An entry named `.` or `..` that is not the folder itself or its parent is
listed as `\x2E` or `\x2E\x2E`, one with no name as `\(empty)`, and a second entry of a name already in the folder is
listed as well; `stat`'s `note` says so for each. No system writes such names, and most tools pass them by. On F2FS, `stat`'s `note` also says of a name that it can be another folder's, by its hash or
by the folder that its inode names: a damaged address can lead to another folder's block.

**ISO and UDF images.** Each directory tree an image carries is its own volume, because the trees can
disagree (a file left out of one, or named differently in each):

| Tree | Read with | Names |
|---|---|---|
| UDF (DVD, Blu-ray, Windows install media) | Cloud Disk Explorer's own reader, UDF 1.02-2.60 | Unicode |
| Rock Ridge (Unix) | pycdlib | POSIX names, bytes not valid UTF-8 shown as `\xNN`; directories mkisofs relocated past ISO 9660's eight levels (into `rr_moved`) listed at their real place, as xorriso and Linux read them; the times, POSIX mode, owner and group that the image records (`mkisofs -r` writes owner 0 for all files) |
| Joliet (Windows) | pycdlib | UCS-2/UTF-16 |
| ISO 9660 | pycdlib | upper-case 8.3-style; `;1` versions dropped (`README.;1` shows as `README`), other versions kept (`A;2`) |

A damaged ISO 9660 disc is read as far as it can be. Only the damaged record of a folder is passed over, folders whose record is lost are
found through the disc's path table (under their ISO 9660 name), and the volume's problems say what was found that way and what can be missing.

```sh
cdexp info winsrv              # [0] udf ... [0:iso9660] iso9660 ...   (a Windows install ISO)
cdexp ls ubuntu -v iso:joliet /
```

A file that runs past the end of the image (a disc copied only in part) keeps the size its record states, is
counted when the volume is indexed, and is refused when read.

UDF covers File and Extended File Entries, small files stored inside their entry, fragmented and sparse
files, deleted file identifiers (listed as deleted), the metadata partition of UDF 2.50+, and the
virtual (VAT) partition of burned CD-R, DVD-R and BD-R discs, and the sparable partitions of rewritable
CD-RW and DVD-RW discs (packets the drive moved are read from the spare area). Named streams (UDF 2.00+, which
Windows writes for alternate data streams) are listed and read as on NTFS (`cat PATH:STREAM`, `NAME[STREAM]` in
`cp`), on files, directories and the root directory; a stream removed in Windows leaves a deleted identifier,
which is not listed. A Macintosh resource fork that macOS wrote to UDF (as an extended attribute) is listed as a
stream named `rsrc` (`cat FILE:rsrc`, `FILE[rsrc]` in `cp`). A UDF volume in a hard disk partition (Windows'
`format /FS:UDF`, 512-byte blocks) is found like any other. Linux leaves the recorded lengths of a file
that grew inside its last block short of its size: the rest is read from that block, as Linux reads it, and `stat`
notes it. A damaged identifier or file entry costs only itself: the
names after it are listed, a file whose file entry cannot be read is listed by its name alone (`cat` and `cp` say why they
cannot read it, and never give an empty file), and the notes, `stat`'s `note` and `check-volume` say what was damaged.

**Raw CD images** hold 2352-byte sectors (sometimes 2448 or 2368, with subchannel data), modes 1 and 2
form 1. A single data track is recognized from its sector sync patterns, so a `.bin`, `.mdf` or `.img`
opens on its own, as does a Nero `.nrg`, which carries its track table at its end. For a disc with
several tracks, give the descriptor too:

```sh
cdexp add game "optical:game.bin+game.cue"          # CDRWIN cue sheet
cdexp add disc "optical:disc.mdf+disc.mds"          # Alcohol 120%
cdexp add clone "optical:disc.img+disc.ccd"         # CloneCD
cdexp add second "optical:disc.mdf+disc.mds#2"      # track 2 instead of the first data track
```

Each part is a saved name, URL or path; in Azure, each blob needs its own SAS. A data track in a later
session (CD-Extra) is read with its addresses counted from the start of the disc, as written: its start
comes from the MDS or CCD, from an NRG's cue points (a Nero image also opens on its own), or from a cue sheet
with `REM SESSION` lines and a FILE per session or per track, as redump's dumps have (`optical:DATA.bin+DISC.cue`,
DATA being the data track's file; the sizes of the files before it are read from the same folder or URL). A
cue sheet whose sessions share one FILE is refused, since where the gap between them falls is not said. Choosing
an audio track stops with `optical: track 2 is an audio track: it holds no file system to browse`. Not yet: CDI
(DiscJuggler). A CDI image is refused by its trailer, `a DiscJuggler CDI image (version 3.5): CDI images are not
read`, since its raw sectors would otherwise pass for a BIN file's first track.

**DMG (Apple disk images).** The chunk table at the end of the file is read first, then only the chunks a
read touches are fetched and decompressed (raw, ADC, zlib, bzip2, LZFSE, LZMA; each chunk is capped at
its declared size). Inside is an ordinary partition map (GPT or Apple Partition Map) with HFS+ (read
with libfshfs) or APFS (read with dissect.apfs), which need the `apple` extra. A **sparse image** (`.sparseimage`)
and a **sparse bundle** open the same way; give a bundle as its folder or as the path or URL of its `Info.plist`
(`https://.../Disk.sparsebundle/Info.plist?SAS`), and its band files are read from `bands/` beside it, a band that
was never written (missing, or a 404) reading as zeros. A **segmented DMG** (`hdiutil segment`) is opened from its
first part, `X.dmg`, with `X.002.dmgpart` ... beside it; each part's trailer must name it, in order, with one
segment ID. Encrypted ones (`hdiutil create -encryption`, AES-128 or AES-256) open once their password is saved with
`cdexp unlock NAME -v image` (see [unlock](#unlock)). An encrypted APFS volume (FileVault) is listed as `apfs
(locked)` with its password hint, and opens once `cdexp unlock NAME -v LABEL` has saved its password.

**Extended attributes** on HFS+ and APFS (files, directories, symlinks and the root directory) are listed and read as
streams, under the names macOS's `xattr` shows, the resource fork as `com.apple.ResourceFork` (on HFS+ it is a fork
of its own; macOS lists it the same way), and HFS+'s Finder information (type and creator codes, the invisible flag, a
label's colour), which its catalog holds, as `com.apple.FinderInfo` where any is set. An HFS+ attribute stored under
one of these two names, which macOS never does, or a second one of any name, is listed beside the other as
`NAME\attributes-file`, with a note when the volume is indexed. They show in `ls`, are found by `find` (`find mac '*quarantine*'`), read
with `cat PATH:NAME`, a name with `:` in it included, and copied by `cp` as `NAME[STREAM]`:

```sh
cdexp cat mac /Users/alice/Downloads/setup.pkg:com.apple.quarantine
# 0083;6712a3f0;Safari;8C1E2F4A-1111-2222-3333-444455556666
cdexp cat mac /Users/alice/Downloads/setup.pkg:com.apple.metadata:kMDItemWhereFroms | plutil -p -
```

On HFS+, a date of 0 is given as none: macOS writes 0 where there is no date, and also for the first second of 1970. A
date before 1970 is given as it is on the disk, where macOS shows 1970.

As macOS does, a compressed file's own attributes are not listed (`com.apple.decmpfs`, and the resource fork holding
its compressed data: the file reads decompressed), nor are APFS's (`com.apple.fs.symlink`, a symlink's target).
Compressed means marked so (the `UF_COMPRESSED` flag, read on HFS+ from the catalog): a decmpfs attribute on a file not
marked compressed hides nothing, and the file reads as its data fork, as on macOS (on HFS+ such a file, which libfshfs
refuses, is read from its catalog record's extents and the extents overflow file). A resource fork in more than eight
pieces, which libfshfs reads wrongly from there on (it takes the data fork's overflow extents), is read the same way.
So is a file whose attributes cannot be read, as where the attributes file is damaged: `stat` says so. A compressed file cannot
be read then, as the lost attribute says how it is compressed: its contents are refused, and not given as empty.
The catalog is read once when an HFS+ volume opens (40,831 entries over 200 ms requests: about 0.15 s more, nothing more
downloaded). A `/` in an attribute's name is shown as `\x2f`, as in file names,
and a `\` as `\x5c`, so two names never look alike. At most 4,096 attributes are read for one file. `stat` shows the POSIX mode (`mode: -rw-r--r-- (0644)`).
Checked against what macOS lists on an HFS+ and an APFS volume it wrote (`tests/fixtures/make-mac-xattrs.sh`): every
name, size and SHA-256. Indexing 40,829 entries over 200 ms requests costs about 0.6 s more on APFS (7.7 s against 7.1 s)
and 0.1 s on HFS+, with no more downloaded.

Volume labels that contain `:` or `/` are fine on the command line. A label of plain letters, digits, `.` and
`-` names its index file as it is (`index-0.sqlite`); any other label is written with `_` for the other
characters and a hash of the whole label (for example `index-lvm_rootvg_rootlv_<hash>.sqlite`), so two labels
never share an index.

### Archives

An archive opens as one volume, `0`, holding its file tree; every command works on it as on a file system
(`ls`, `tree`, `find`, `cat`, `stat`, `cp`, `timeline`, the GUI). Only the archive's file list is read to list it:
the end of a zip or 7z, the start of a cab, one header per member of a tar or RAR. A stored member is read
straight from its bytes; a compressed one is decompressed from the start of its stream (a 7z folder, which in
a solid archive holds many files; the whole tar of a tar.gz).

| Format | Read here | Through bsdtar or 7-Zip (when installed) | Listed only |
|---|---|---|---|
| zip, Zip64, self-extracting, split | stored, deflate, bzip2, LZMA, xz, Zstandard; ZipCrypto, WinZip AES and PKWARE strong encryption with AES (the file list too) with a password ([unlock](#unlock)) | Deflate64, PPMd (not under encryption) | PKWARE strong encryption with 3DES, RC2, RC4 or certificates; members on parts that are not there |
| tar (ustar, GNU, pax), plain or in gzip, bzip2, xz, Zstandard | everything, sparse members included (Zstandard: with Python 3.14 or the `zstandard` package, `pip install -e ".[zstd]"` in the checkout) | | |
| .gz, .bz2, .xz, .zst holding one file | everything; concatenated streams | | |
| 7z, self-extracting, split | LZMA, LZMA2, Deflate, BZip2, Copy, Zstandard; BCJ, ARM, ARM Thumb, PowerPC, SPARC, IA-64, Delta filters; AES-256 with a password ([unlock](#unlock)), the file list too | BCJ2, PPMd, ARM64, RISC-V | |
| cab, sets | none, MSZIP, LZX, Quantum (with a caution: checked on one 59-byte sample only, and a cabinet has no checksum of decompressed data) | | files continuing in a cabinet that is not there |
| WIM (`winre.wim`, `install.wim`, what DISM or ImageX captured) | stored, XPRESS, LZX and LZMS data, solid blocks (an `.esd`) too; times, attributes, short names, named streams (`NAME:STREAM`), links; in `stat`, each file's owner, group and access list; several images as folders `1`, `2`, ...; data that no image refers to, as an image's deletion leaves it, under `[data of no image]` by its SHA-1; each image's own list of files as `[lists of files]/N` | | LZMS chunks of more than 64 MiB: refused by name. In an `.esd`, a file costs the decompression of what lies before it in its chunk of up to 64 MiB (about 3 MB a second); `check-archive`, `grep`, `yara`, `hashset`, `find --type`, `exif`, `doc-meta` and `cp -r` read files in the order they lie in, so that no chunk is decompressed again. A split set (`.swm`) is read as one ([Split sets](#split-sets)); of a part by itself, files whose data is in another part are not read |
| RAR 4, RAR 5, self-extracting, volume sets | stored and compressed members (RAR 5 LZ and filters; RAR 2.9-4.x LZ, PPMd and the standard filters), solid archives in any order; AES (RAR 3/4, RAR 5) with a password, headers too | RAR 7 compression (a dictionary over 4 GiB: bsdtar 3.7.7 and 7-Zip 26.05 refuse it, RARLAB's `unrar` unpacks it and is used when installed, with the memory it may take held to half the machine's; checked on RAR 7.23's own archive); RAR 1.5-2.6 compression, non-standard RarVM filters (handed over; not checked, no samples) | files continuing in a volume that is not there |

A self-extracting 7z or RAR (an archive appended to a Windows or Linux program) is found in the first 4 MiB of
the program; `info` says how many bytes of program come before it. Only a signature whose header passes its
CRC counts, since self-extractor programs often contain the signature themselves. `check-archive` reads every
member and checks it against the archive's CRC-32s and checksums ([check-archive](#check-archive)).

A ZIP is found from its end, so a file near the end of a disk with no partition table looks like a self-extracting
one. What the disk starts with decides. If that is a volume (a file system, a raw CD image, an encrypted volume, a
RAID or LVM member, or a damaged file system whose first structure is still there), it is volume `0`, as it would be
without the ZIP; its description says where the ZIP ends, and the ZIP opens as volume `0:zip`. Without `-v`, commands
never choose `0:zip`. If nothing cdexp knows comes first, the ZIP is volume `0`. Where another ZIP lies over the disk's
first bytes, that one is `0:zip` and the ZIP near the end is `0:zip-end`.
The beginning of a ZIP in the first sectors, without its end, does not hide a file system or partitions either: the
file system is volume `0` with the ZIP beside it, and partitions that a GPT copy still places are listed as they are.
On a disk with partitions or optical trees, the `image` line of `info` names the ZIP and the `cdexp read` command that
copies it out.

`stat` shows what the archive records about a member: compression, packed size, CRC-32, whether it is in a
solid block, encryption, Unix mode and owner, the system that made it, comments, and notes about its name:

```sh
cdexp stat tests/fixtures/archives/solid.7z /docs/notes.txt
#   ...
#   compression  LZMA2:15
#   packed size  16881
#   CRC-32       cdf56d07
#   solid        one of 5 files in a solid block (42825 bytes unpacked)
```

Names are kept as stored. A `..` component is shown as `\x2E\x2E` and never climbs out of the tree; a
leading `/` or drive letter is dropped from the path and shown as a note (`stored with an absolute path`, `stored
with drive C:`). A drive letter is one followed by a separator (`C:/x`, or `C:\x` in an archive written on Windows):
`a:b.txt`, a name a Unix tool stored, is listed as it is.
When the archive stores one path several times, the last copy (the one an extraction keeps) has the name
and earlier copies are `NAME;1`, `NAME;2`, ... Directories that have no entry of their own are made up from
the paths below them. Times are what the archive records: the MS-DOS time of zip and cab members has no
time zone and is shown as UTC; zip's NTFS extra field and pax records give full precision. A zip member's time is
taken from its NTFS extra field (0x000a), its extended timestamp (0x5455) or Info-ZIP's old Unix field (0x5855), all
UTC, before its MS-DOS time, which is the writer's local clock: `stat` says which (`times from`), and the archive's
description counts the members with only an MS-DOS time.

A `.gz`, `.bz2`, `.xz` or `.zst` that is cut short (a copy that stopped, an image that ends inside it) is read as far
as it goes, and marked as cut short, since what is there is not the whole file: its size in the listing is that of
what is there (`ls -l` adds `[cut short]`, `tree` `(cut short)`), and `stat` has a `cut short` line. `cat` writes what
there is and ends with an error (with `--offset` and `--length` too, once the range goes past what is there), so a
hash of its output is not taken for the file's; `cp` and the GUI's export keep the copy, with `CUT SHORT, not the
whole file` in the manifest's notes beside its size and hashes, and say so in their log and their last lines;
`hashset`, `bookmark --hash` and the other commands that hash give no hash, and `hashset` names in a note the files it
could not hash for this; `diff` says `cut short on side A` (or `B`) and compares no contents of such a file;
`check-archive` calls it `bad`. So with a member of a tar, plain or compressed, that is cut inside it, whose size is
the one the tar records. A file cut exactly between two joined streams cannot be told from a whole one, by cdexp or by
gzip.

A zip has its list of members (the central directory) at its end, so one that is cut short, or whose end is written
over, has lost it. Its members are then listed from the local header in front of each one's data, and the volume's
notes and `check-archive` say so, with what those headers cannot tell: which members were deleted or replaced before (an
updated zip can still hold their data), attributes (a symbolic link is listed as a file), comments, and the system the
zip was made on. `stat` has `listed from its local header` on each such member. What is left of the directory is used
where it is there. The member the zip ends inside is marked `cut short` as above; when its size was only to come behind
its data (a zip written to a pipe), the size shown is that of what is there. Members inside a zip stored in the cut one
are not taken for its own; where that cannot be told, `stat` has a `caution`. bsdtar (from a pipe) and 7-Zip list a cut
zip in the same way, `unzip` refuses it. A damaged record in the directory no longer hides the members after it: the
listing goes on at the next record, and members the directory does not name any more come from their local headers.

A damaged tar is listed as far as it can be. After a header that cannot be read the listing goes on at the next one,
as GNU tar does ("Skipping to next header"); the volume's notes and `check-archive` say where, and what the damaged
header's name field holds. Up to 16 MiB of the archive are looked through for such headers. A member found that way,
rather than where the damaged header says, has a `caution`: it may be from a tar inside that member's contents. Members after the
archive's end mark (`cat a.tar b.tar`, or data added behind it), which `tar -t` and bsdtar do not show without
`--ignore-zeros`, are listed with a `caution` and a note of where they start; of two members with one path, the one
before the mark is the one an extraction gives. A tar hard link stands for the last member of that name before it, or
holds the contents itself when the archive stored them there; a volume of a multi-volume tar lists the rest of a file
begun in an earlier one, with the byte it goes on from.

A Zstandard file made with a dictionary, or with a window of over 128 MiB (`zstd --long=28` and up), is refused with
that reason. A PPMd or Deflate64 member under encryption (in a 7z, BCJ2 too) is not read: extract it with 7-Zip.

An archive is evidence too, so its own numbers are checked before they are used (the limits are in
[SECURITY.md](../../SECURITY.md#parser-faults)). An archive past a limit (a 7z header that decodes to more than
1 GiB, a tar header record over 64 MiB, paths that imply more directories than are listed) stops with an error
rather than a partial listing. A member read through bsdtar or 7-Zip runs the tool without the terminal, so a
tool that wants a password fails instead of prompting; the tool is stopped once it writes more than the member's
size, and what it writes must match the member's CRC-32. A zip member goes to the tool alone, made from its
central directory entry, and one whose local header disagrees with the central directory about encryption or
method is not passed at all.

### Floppy images

A raw floppy dump (`.img`, `.ima`, `.vfd`, `.flp`) is read as a whole-disk FAT volume. Three container formats from
floppy archiving are read as the sectors inside them:

| Format | Read |
|---|---|
| ImageDisk (`.imd`, Dave Dunfield) | every sector record: normal, compressed (one byte repeated), deleted data, data error, unavailable; variable sector sizes; cylinder and head maps |
| Teledisk (`.td0`, Sydex) | raw, repeated-pattern and run-length sectors; "advanced compression" of Teledisk 2.x (LZHUF) and 1.x (its LZW variant), both checked on files Teledisk 2.15 and 1.05 made |
| Magic Shadow Archiver (`.msa`, Atari ST) | raw and run-length coded tracks; checked against Hatari's hmsa |

An Atari ST disk (`.st`, or inside an `.msa`) is FAT12 with a 68000 boot sector, which FAT readers refuse; cdexp
reads it, and `info` says whether its boot sector is executable (its words sum to 0x1234: where boot programs, and
boot-sector viruses, lived).

`info` gives the container's geometry and what imaging recorded about the original disk: sectors not in the
image (read as zeros), sectors marked deleted, sectors read with data errors, duplicates. A file on sectors that an ImageDisk
or Teledisk image holds as read with a data error says so, with how many bytes and where: in `stat`, `cat`, an export's
`notes`, `hashset`'s `note`, a bookmark's hash and the GUI. The sector's checksum was wrong, so its bytes may not be what was
written, but they are what the drive gave, and the file is hashed. A hash that matches nothing can come from that. A file inside
an archive or an image on such a floppy does not say it. A DOS 1.x floppy
(160 KB or 320 KB, also 180 KB and 360 KB) has no BIOS parameter block in its boot sector; its geometry follows
from its size and the media byte that starts the FAT, and `info` says so.

```sh
cdexp info old-backup.td0
# image:    Teledisk image (format 2.1, advanced compression; 80 cylinders, 2 heads, 9 sectors of 512 bytes)
```

Two home computers' disks are read as file trees (volume 0), recognised by their exact sizes and structures:

| Format | Read |
|---|---|
| Amiga (`.adf`, 880 KB and 1.76 MB; `.hdf` hard-disk files, bare or with a Rigid Disk Block, each partition a volume) | OFS and FFS (international names, directory cache), directories, files across extension blocks, soft and hard links, protection bits and comments, dates; header checksums checked |
| Commodore 1541, 1571 and 1581 (`.d64` 35 or 40 tracks, `.d71`, `.d81`; with or without error bytes) | the directory, SEQ, PRG and USR files, disk name and ID; scratched files are listed as deleted and read through their surviving sector chain; sectors the error bytes record as unreadable are counted in `info`. REL files are read as their raw data chain |

```sh
cdexp tree game-disk.d64
# /
# ├── GONE (deleted)
# └── README
```

### AFF images

An AFF image (the Advanced Forensic Format of afflib and `aimage`, AFF1 to AFF3: one `.aff` file) is opened as the
disk inside it, page by page (16 MiB each, usually), so only the pages a read touches are fetched; a page is stored,
zlib- or LZMA-compressed, or recorded as all zeros. `info` and the GUI show what the acquisition recorded (device,
serial number, date, command) and the stored MD5, SHA-1 and SHA-256; `check-image` reads every page and compares
them. A page the file does not hold reads as zeros and is named. Encrypted AFF files (afflib's AES-256: segments
named `.../aes256`, as in Digital Corpora's `seed1.aff`) are refused by name. An AFD folder (`disk.afd/`, holding
`file_000.aff`, `file_001.aff`, ... with the image's pages spread over them) opens as one image, locally or at a URL
(its files are tried in turn, to the first missing). AFM is not read; AFF4 is (below). An AFF records its acquisition
time with no zone: written by FTK Imager (its creator `ADI...`), it is the acquiring computer's local time, and is
shown so (checked on 4.2.2.0 and 8.3.0.27, whose E01s of the same disk hold UTC); from another writer it says no zone is recorded. Checked on Digital Corpora's NPS images: `ntfs1-gen0.aff`, `ntfs1-gen1.aff` and `ipod_nano_virgin.aff` are
identical byte for byte to the E01 copies beside them, and match their own stored hashes.

```sh
cdexp info ipod_nano_virgin.aff          # the device, the acquisition, the stored hashes
cdexp check-image ipod_nano_virgin.aff   # every page, and MD5, SHA-1, SHA-256 against the stored ones
```

### AFF4 images

An AFF4 container (AFF4 Standard v1.0, as Evimetry and pyaff4 write it: a ZIP holding RDF metadata in
`information.turtle` and the image's streams) is opened as the disk inside it. The disk is the aff4:Image's data
stream: a map laying ranges over image streams (chunks stored or compressed with snappy, LZ4, zlib or DEFLATE, in
bevies of chunks with an index each) and over symbolic streams (zeros, a byte repeated, and `UNKNOWN` or
`UNREADABLEDATA` for what the acquisition did not or could not read); the disk between ranges is the map's gap
default. Only the chunks a read touches are fetched. A striped set (`image_1.aff4`, `image_2.aff4`, ...: the map in
one container, streams in others) opens from any of its files, the others found beside it (for a URL, tried in turn
to the first missing); a stream no container holds is an error, never zeros. `info` and the GUI show the device
(make, model, serial, firmware, interface), the acquisition's times, the case details and each stream's stored
hashes; `check-image` reads every chunk of every stream, compares each stream's stored hashes (MD5, SHA-1, SHA-256,
SHA-512, BLAKE2b) and names the ranges the map marks unreadable. Where the image was made with AFF4's hash-based
imaging (every reference image, and Evimetry's), it also checks each chunk against the hashes stored for it (a
damaged one named), each stream's hash of those block hashes, the map's `mapPointHash`, `mapIdxHash`, `mapPathHash`
and `mapHash`, the block-map hash built from them (as pyaff4's validator builds it: the block hashes hashes in the
order MD5, SHA-1, SHA-256, SHA-512, BLAKE2b, then the map's stored point, idx and path hashes), and the image's own
hash (one container's block-map hash, or over a striped set's in map order; Evimetry 2.x's `blockHashesHash`). All
of these match on the seven reference images. AFF4
written before the standard (Evimetry 2.x, the `afflib.org/2009` namespace, usually `.af4`) is read too: its names
taken as the standard's, the image being its own map, its bevy index of 32-bit offsets, and its symbolic streams'
spellings.

An encrypted AFF4 container (AFF4 Standard v1.2, as pyaff4 writes it) holds another container, encrypted: its
`aff4:EncryptedStream` is 512-byte chunks, each AES-XTS encrypted with its number as the tweak. Its password opens it
as an encrypted Apple disk image's does: `cdexp unlock DISK -v image` (or the GUI's Image password) checks it against
the container's password key bag (PBKDF2-HMAC-SHA256, then RFC 3394 AES key unwrap) and saves it; without it the
container is refused, saying so. A certificate key bag (the key encrypted to a certificate's RSA key, OAEP with
SHA-256 and MGF1-SHA-1) opens with the certificate's private key instead: `cdexp unlock DISK -v image --keyfile
KEY.pem` (PEM or DER, not itself encrypted: `openssl pkey -in KEY -out PLAIN.pem` decrypts one), or the GUI's
`keyfile_base64`. The container inside opens as any does (a disk, or a logical image's files). Not read: more than
10,000,000 PBKDF2 iterations, 8 password key bags or 64 certificate key bags. Checked on containers pyaff4 0.34 wrote (`tests/fixtures/make-aff4-encrypted.py`): one within
the encrypted stream's first bevy, identical to pyaff4's reading of it, and one past it, identical to what was
written; pyaff4 0.34 does not read its own stream past the first bevy back.

An AFF4 logical image (AFF4-L: files, not a disk) opens as one volume, its tree the files and folders by their
recorded names (`aff4:originalFileName`; a Windows path split at its backslashes, its drive letter and a UNC path's
`\\server\share` kept as notes). Each file's times are its `aff4:lastWritten` (modified), `aff4:lastAccessed`,
`aff4:recordChanged` (metadata change) and `aff4:birthTime` (created), shown in UTC, with the UTC offsets as recorded
in `stat` ("times from"). A file's data is a zip member, an image stream, or (a hash-based image, as pyaff4's
`Container.createURN` writes) a map over blocks each named by its SHA-512 and stored once. `check-archive` compares
each file with the hashes recorded for it (`aff4:hash`: MD5, SHA-1, SHA-256, SHA-512, BLAKE2b) and each block of a
hash-based image with the SHA-512 it is named by; a file with neither is `unchecked`. Checked on containers pyaff4
0.34 wrote (`tests/fixtures/make-aff4-logical.py`), every file identical to pyaff4's reading of it; no logical image
from Evimetry or another tool has been tried, and a logical image split over several containers is read from the one
opened only.

Checked on the AFF4 Canonical Reference Images (Evimetry; github.com/aff4/ReferenceImages): `Base-Linear`,
`Base-Allocated`, `Base-Linear-AllHashes`, `Base-Linear-ReadError`, the striped `Base-Linear_1`/`_2` and the
pre-standard `Base-Linear.af4` and `Base-Allocated.af4` are
identical to pyaff4's reading of them (the striped pair to `Base-Linear`), every stored stream hash matches (all five
algorithms on AllHashes), and `Base-ExabyteSparse` (9 EB) reads as pyaff4 reads it at its start, its data and its end.
pyaff4 does not read the pre-standard `Base-Linear-ReadError.af4`: it reads as the linear one of the same device but
for the 2 MiB its map marks unreadable, and its stream's stored hashes match.
The tests' own containers are pyaff4's (snappy, zlib, stored; `tests/fixtures/make-aff4.py`). LZ4 is checked on no
real container: the reference images are snappy, and pyaff4 0.34 writes LZ4 chunks with a size prefix it cannot
read back itself.

```sh
cdexp info Base-Linear.aff4              # the device, the acquisition, each stream's stored hashes
cdexp check-image Base-Linear.aff4       # every chunk, and each stream's hashes against the stored ones
cdexp info Base-Linear_2.aff4            # a striped set, from any of its files
```

### AD1 images

An AD1 (FTK Imager's logical image: chosen files and folders, "Contents of a Folder" or a custom content image, no
file system around them) opens as one volume of its files and folders, under the name of the folder imaged (its
drive letter kept as a note). A set split in fragments (`case.ad1`, `case.ad2`, ...) is found from its first file.
Times are the image's own (accessed, created, modified, and the MFT change time from an NTFS source), recorded in UTC
by the FTK Imager versions checked; `stat` shows them as recorded. `check-archive` compares each file with the MD5
and SHA-1 the image records. AD1 versions 3 (FTK Imager 3) and 4 (FTK Imager 4 and later) are read.

```sh
cdexp ls evidence.ad1 /                          # the image's top folders
cdexp check-archive evidence.ad1                 # every file against its recorded MD5 and SHA-1; and its SHA-256 and SHA-384
cdexp unlock evidence.ad1 -v image --password-stdin < pw.txt     # an encrypted one, by its password
cdexp unlock evidence.ad1 -v image --keyfile cert-key.pem        # or by its certificate's private key
```

An AD1 encrypted with FTK Imager's AD encryption (ADCRYPT: AES with a password, or to a certificate's RSA key) opens
once its password, or the private key of the certificate it was encrypted to, is given with `cdexp unlock DISK -v
image` (or the GUI's image unlock); a wrong one is refused by the image's own key check. The key file may be PEM, DER
or an unprotected .pfx/.p12. A damaged or crafted image is refused, never read past its bounds: entry and metadata
chains that loop, chunk tables that do not fit the file's size, and a chunk that inflates past its size are errors.
Checked on images FTK Imager 3.1.1.8, 4.2.2.0 and 8.3.0.27 made of a folder of known files, compressed and not,
split, and encrypted both ways (`tests/fixtures/ad1-sets.tar.xz`).

Old FTK Imager on Windows 11: its AccessData code-signing certificate (2012) has been revoked, so Windows refuses its
elevation prompt ("An administrator has blocked you from running this app"). Started from an already elevated
terminal it runs, as there is no prompt to refuse.

### EnCase images (E01)

An EnCase image (EWF-E01, the format of EnCase, FTK Imager, linen and libewf's `ewfacquire`) is opened as the disk
inside it. The image is a set of segment files: `case.E01`, `case.E02`, ..., `case.E99`, then `case.EAA`, ...
Give the first one; the others are found beside it (in the same folder, or at the same URL with the same SAS
query), up to the first name that is missing. Each must carry the next segment number and, when the writer
records one, the set's GUID, and the last must end the set: a missing, extra or foreign segment stops the
command with the reason (`E01: the last segment given (case.E01) is not the end of the set: segment 2 is
missing`). At a URL, a segment is missing only when the server answers that it is not there (a 4xx); a probe that
gets no answer, or a server error after every retry, stops with `whether case.E02 exists could not be checked ...
try again`, as the set's end is then not known. A split raw image's next part (`.002`, ...) is probed the same way;
so is an AFF4 set's next volume.

```sh
cdexp info case.E01                     # case details, stored hashes; .E02 ... found beside it
cdexp ls case.E01 -v 1 /Users
cdexp check-image case.E01              # every chunk, and the MD5 and SHA-1 against the stored ones
```

Only the chunks a read touches are fetched (32 KiB of media each, usually). Every chunk is checked as it is
read: a stored chunk against its Adler-32, a compressed one by zlib's own check. A chunk that fails is an
error for whatever reads it (`cat` stops, `cp` and `collect` report that file and go on), never different
bytes. A damaged chunk table is read from its `table2` copy, and `info` says so. Sectors the acquisition
could not read are zeros in the image; `info` counts them and `check-image` lists them.

An E01 can also be opened inside another source with `inner:` (for example `inner:evidence.zip#/case/case.E01`):
its other segments are the files `case.E02`, ... in the same folder of the same archive or volume, up to the first
missing, checked as a set beside it would be. A logical evidence file (`.L01`) opens as its files (see
[below](#encase-logical-evidence-files-l01)); EWF2's (`.Lx01`) is refused by name (`E01: an EWF2 logical evidence
file (Lx01): it holds files, not a disk; not supported yet`).

EnCase 7's EWF2 images (`.Ex01`, then `.Ex02` ... `.Ex99`, `.ExAA` ... `.EzZZ`) open the same way. Each segment's
sections are read from its end back (EWF2 puts each section's descriptor after its data); the case data and device
information give the case details, sector size and count, and the sector tables each chunk: compressed (zlib, its own
Adler-32), stored with an Adler-32 after it, or a pattern fill (8 bytes repeated, nothing stored). The stored MD5 and
SHA-1 are shown and checked by `check-image`, and an error table's ranges are counted as E01's are. Encrypted images
and BZip2 compression are refused by name. Checked on sets libewf 20260924 wrote (`tests/fixtures/make-ex01.sh`: two
segment files, 512- and 4096-byte sectors, every chunk kind); no EnCase-written Ex01 has been tried.

SMART images (EWF-S01, `.s01`, as FTK Imager writes them) open the same way: their tables have no checksum after the
entries, the chunks following in the same section. An E01 or SMART image FTK Imager encrypted (AD encryption: its
command line's `--outpass` or `--outcert`) opens with its password or the certificate's private key, as an
[AD1](#ad1-images) does (`cdexp unlock DISK -v image`, the same encryption), split sets included. An E01 header's
times written by FTK Imager (its `acquired with` is `ADI...`) are UTC, not the acquiring computer's local time as
EnCase writes them, and are shown so: checked on FTK Imager 3.1.1, 4.2.2.0 and 8.3.0.27, at UTC-7, against their
own reports;
another FTK version is shown as UTC too, saying it was not checked. Checked on images FTK Imager 3.1.1 and 4.2.2.0
made (`tests/fixtures/ftk311.tar.xz`, `ftk422.tar.xz`).

### EnCase logical evidence files (L01)

An L01 (EnCase's logical evidence file: the files and folders an examiner chose, not a disk) opens as one volume of
them. It is an E01-style segment set (`case.L01`, `case.L02`, ..., found beside the first as for an E01), whose
chunks are checked the same way; its media data is the files' data one after another, and its ltree section (UTF-16
text, its MD5 checked) says which bytes are which file. The root entry (`LogicalEntries` in EnCase 7) is not listed:
its children are the volume's top folders.

```sh
cdexp info phone.L01                             # case details; media size from the ltree
cdexp ls phone.L01 /                             # the top entries
cdexp stat phone.L01 "/Raw Data/.../com.apple.PowerManagement.plist/com.apple.PowerManagement.plist"
cdexp check-archive phone.L01                    # every file against its recorded MD5 and SHA-1; and its SHA-256 and SHA-384
```

What is read, per entry: the name, folder or file, the size, where its data is (its extents), the flags (deleted,
stream, link, sparse, ...: `stat` shows them as `attributes`), the recorded MD5 and SHA-1 (`check-archive` compares
them; all zeros means not recorded), and the creation, access, modification and entry-change times as POSIX
seconds, as documented. A sparse entry is one byte repeated to its size, or, when it names a duplicate data offset,
the bytes there. An entry the L01 marks deleted is listed as deleted. A `/` in a name is shown as `\x2F`. A size
that does not match the data stored is read up to the shorter and noted in `stat`.

A folder entry can carry data of its own: EnCase 7's phone acquisitions keep a block of EnCase's record properties
with each parsed record (a plist shown as a folder of its values, a contact, a message). cdexp lists it as a file
`[folder data]` inside the folder, which `stat` says is not a file of the source (a real child of that name keeps
it; the extra one is then `[folder data 2]`). libewf's `ewfexport` leaves these out.

EnCase 7's volume section declares 524,160 sectors of 4,096 bytes in any L01, whatever it holds; the size of the data
is the ltree's own total, and `info` says both. Checked on two L01s EnCase 7.2.4.2 wrote of an iPhone (Digital
Corpora's 2012 National Gallery DC scenario, `extra/tracy-phone-encase`): every file the same as libewf's
`ewfexport -f files` writes (9,219 and 13,867 files, sparse and duplicate-data entries among them), every folder
there, and every recorded MD5 matching (108 and 148). Not checked yet, for want of a sample: the times (that
acquisition recorded none), an EnCase 5 or 6 L01, an L01 of several segments, and one FTK Imager or another tool
wrote.

### Split sets

Archives and images split into several files are read as one. A set is found from its first part, beside it (in
the same folder, or at the same URL with the same SAS query), or given as `parts:FIRST+SECOND+...`:

| Parts | Made by | Read as |
|---|---|---|
| `X.001`, `X.002`, ... | 7-Zip `-v`, `split`, dd/FTK split images | the parts end to end: a 7z, zip, VHD or raw image inside |
| `X.z01`, `X.z02`, ..., `X.zip` (name `X.zip` or `X.z01`) | Info-ZIP `zip -s`, WinZip | a split zip: its offsets count from the start of the part they name |
| `X.part1.rar`, `X.part2.rar`, ... | RAR volumes | each volume's headers read in turn; a file split across volumes is one member, its pieces joined (its CRC-32 is in the last piece) |
| `X.rar`, `X.r00`, `X.r01`, ... | RAR volumes, old naming | as above |
| `X.swm`, `X2.swm`, `X3.swm`, ... | DISM `/Split-Image` | one Windows image: each part's own table says which data it has. A part is taken when its header has the set's ID and its number; one that is missing is said, and the parts after it are read (of a remote set, only those before it) |
| `A.cab`, then the cabinets its header names | cabinet sets (`makecab`, installers) | a folder that continues into the next cabinet is joined, a data block split between two cabinets too; each file once |

A local set with a part missing in the middle (`X.003` gone, `X.004` there) is read up to the gap, and `info`'s
`image` line and a warning say `INCOMPLETE` and which part is missing. When every later part is gone, only the partition table can
tell: where a partition goes on past the last part that is here, the `image` line says `INCOMPLETE, most likely` and names the next part. Of a single image, `check-disk` says `incomplete:` where a partition or a file system goes on past its end. If the
missing parts held no partition's end, nothing can tell. This is said of remote sets too.

The last part of a split zip read alone lists every member and reads those stored in it; the others say they
are on a part that is not there. Compressed RAR members of a volume set are read through bsdtar (given the
volumes end to end, as libarchive reads sets) or 7-Zip. A cabinet set is found from its first cabinet by the
names its headers record (renamed cabinets: give them as `parts:`); it stops at a name already in the set and at
a cabinet whose set ID or number does not follow.

### A file inside another source

`inner:SOURCE#[VOLUME:]PATH` opens one file of another source as a disk. `SOURCE` is any `DISK` argument;
`VOLUME` is one of its volumes (`auto`, the largest with a file system, when left out); `PATH` is the file.
The file is found through that volume's index (built first if needed) and read as `cat` reads it. What it
holds is then opened like any image: a VHD, VHDX or DMG is unwrapped, an archive is browsed as volume `0`. A VMDK
descriptor's extents, an E01's other segments and the other parts of a [split set](#split-sets) are found beside it in the same folder of the same volume: a VM's
disk in a VMFS datastore opens as `inner:DATASTORE#/vm.vmdk`. A snapshot's or differencing disk's parent is found
the same way, by the file name it gives, beside the child in the same source: an ESXi snapshot in its datastore, a
differencing VHDX in an archive. Nothing named inside evidence is looked for on this computer.

```sh
cdexp info "inner:evidence.zip#/images/web01.vhdx"         # a VHDX in a zip
cdexp ls "inner:web01#1:/Users/bob/Downloads/loot.7z" /    # a 7z on volume 1 of a saved disk
cdexp add web01-in-zip "inner:https://acct.blob.core.windows.net/case/evidence.zip?sv=...#/images/web01.vhdx"
```

A file stored unchanged in the outer source (a stored member, any file of a file system) is read straight
from its bytes, in batches. Inside a compressed member every read decompresses: a deflated disk image is
slow to browse (each jump backwards restarts up to 16 MiB back). Stored zips (`zip -0`) are fast.

### Path syntax

Paths refer to entries in the volume's index. They always use `/` as the separator, on every
filesystem.

| Form | Example | Meaning |
|---|---|---|
| `/PATH` | `/Windows/System32/config/SYSTEM` | An absolute path. Leading and trailing slashes are optional (`Windows/System32/` works too). |
| `@N` | `@115912` | The entry whose MFT segment number (NTFS), inode number (ext, XFS), or directory entry offset (exFAT: the byte offset of its File entry in the volume; FAT: the byte offset of its 8.3 directory entry in the volume, also one the index does not list, such as fat-orphans' `entry_offset`) is `N`. On ext, an inode the index has no entry for (a deleted one, as ext-deleted and `ls` list them) is read where it is in its inode table: `/(inode N)`, deleted, with its owner, times and a fast symlink's target, and a note; a free inode is refused with why. |
| `@at:OFFSET` | `@at:104861696` | The entry recorded at byte `OFFSET` of the volume. UDF: the (Extended) File Entry there, decoded where it is: an earlier directory version's file, as udf-history names it by `entry_offset` (its path `/(file entry at OFFSET)`, with a note; its name is in udf-history's row); extents not recorded read as zeros. An offset with no File Entry (not a block's start, outside the partitions, a bad checksum or CRC, one of the volume's own) is refused with the reason. FAT and exFAT: the same as `@N`. Other file systems refuse it. The API's `entry`, `ls`, `download-ticket` and `download` take it too |
| `@N-S` | `@115912-3` | NTFS: the file of MFT segment N with sequence number S, as the change journal and `$LogFile` name files: only while its record still holds it. In use with sequence S, that file; free with S or S+1 (NTFS adds one when it frees a record), that file, deleted, with a note; otherwise refused (`MFT segment N now holds sequence ..., not S`), as the record holds another file now: `journal --ref N-S` lists what the journal kept of it. The API's `ls` and `entry` take it too (`404` when refused) |
| `PATH:STREAM` | `/Users/alice/Downloads/invoice.pdf:Zone.Identifier` | NTFS and ReFS: the alternate data stream `STREAM` of `PATH`; UDF: its named stream (as Windows writes alternate data streams on UDF 2.01+); HFS+ and APFS: its extended attribute (`setup.pkg:com.apple.quarantine`). `PATH` may also be `@N`. |
| `PATH::$DATA`, `PATH:STREAM:$DATA` | `/boot.ini::$DATA` | The Windows forms of the same: the main stream, and a named stream. |
| `PATH:NAME:$TYPE` | `/Windows:$I30:$INDEX_ALLOCATION` | NTFS only, `cat` only: the raw contents of an attribute of type `$TYPE` (for example `$INDEX_ALLOCATION`, `$REPARSE_POINT`, `$LOGGED_UTILITY_STREAM`). `NAME` may be empty (`PATH::$REPARSE_POINT`). Useful for carving INDX slack. |
| `\xNN`, `\uNNNN`, `\UNNNNNNNN` | `/Docs/report.doc:\x05SummaryInformation` | A character given as 2, 4 or 8 hex digits, in a path or a stream name. Cloud Disk Explorer prints names that contain non-printable characters in this form (see [Output conventions](#output-conventions)), so you can type them back. Some NTFS stream names start with a control character. |
| `\uD83D`, `\xff` as stored text | `/lone-\uD83DSURRX.txt`, `/bad-\xff\xfe.txt` | Names that are not valid Unicode are kept as this text in the index (see [Output conventions](#output-conventions)). Type them as shown: the literal text is looked up first. |
| `/$Orphan/...` | `/$Orphan/notes.txt` | NTFS entries whose parent directory no longer exists, or whose parent MFT record was reused. |

Things to know about paths:

- **Case.** On NTFS, FAT and exFAT, path lookups ignore case, as Windows does: Cloud Disk Explorer tries an exact
  match first, then a case-insensitive one (SQLite `NOCASE`, which folds ASCII letters only). On
  ext and XFS, lookups are case-sensitive. A FAT name with no long name is stored as an upper-case 8.3 name;
  it appears in upper case (`HELLO.TXT`) unless its entry marks the name or the extension as lower case, as
  Windows does for `hello.txt`, `README.txt` or `config`. Those appear as Windows shows them. `find` matches
  ASCII letters without regard to case on every filesystem.
- **Several entries can share a path.** Examples are a deleted file and the live file that replaced
  it, or two orphans with the same name. Commands then use the live entry and print a note on
  stderr that lists the others:
  `note: 2 entries share this path; using @1234. Others: @5678 (deleted)`. Address the others as
  `@N`.
- **The `PATH:STREAM` form is used only when `PATH:STREAM` is not itself an entry** (a POSIX name
  on NTFS may contain a colon) and the colon is in the last path component. A stream name that
  itself contains a colon works: each split is tried. If the stream does not exist, the error lists the streams that do.
- **Escapes.** A path is first looked up exactly as typed. If nothing matches, `\xNN`, `\uNNNN`
  and `\UNNNNNNNN` escapes in it are decoded and it is looked up again. Escapes in a stream name
  are always decoded. `@N` also works for any entry with a number.
- **Hard links** (NTFS names in several directories, ext hard links) appear once per name. On NTFS
  they all have the same `@N`. HFS+ keeps the file itself in a hidden folder of the root, so it is listed there once
  more. A folder with several names (Time Machine makes them on HFS+) is listed in `/.HFS+ Private Directory Data\x0d`,
  and each name is a link to it, with a note: what the folder holds is not listed again under every name.
- **NTFS DOS (8.3) names** are not indexed separately. Only the Win32 or POSIX names appear.

### The index

File-level commands work from a local SQLite index of the volume. The first command that needs it
builds it and prints `building index for volume LABEL (FS); this is a one-time cost` on stderr.
Later commands reuse it without network access for metadata. Only file contents are read from the
disk.

How the index is built depends on the filesystem:

| Filesystem | Metadata prefetch | Parser | Deleted entries |
|---|---|---|---|
| NTFS | The whole `$MFT`, in one batch of parallel requests (when the volume is contiguous on disk) | Cloud Disk Explorer's own MFT record parser (`cdexp/mftfast.py`) | Yes: MFT records not in use, flagged deleted |
| ext2/3/4 | Used inode tables, then directory blocks (when contiguous). ext2 and ext3 group descriptors have no unused-inode count, so their whole inode tables are fetched. If the planner fails, the build logs `ext prefetch stopped early (...); walking directories` and continues without it. | Directory walk with `dissect.extfs` | No (deleted inodes and what the journal holds: [`ext-deleted`](#ext-deleted), [`ext-journal`](#ext-journal)) |
| XFS | The inode B+tree of every allocation group, level by level, then the allocated inode chunks, then directory blocks (when contiguous). If the planner fails, the build logs `xfs prefetch stopped early (...); walking directories` and continues without it. | Directory walk with `dissect.xfs` | No |
| FAT | None | Directory walk with dissect, and Cloud Disk Explorer's own reader of deleted entries (`cdexp/fatdeleted.py`) | Yes: entries marked deleted (0xE5), with the long name rebuilt from its deleted long-name entries, and deleted directories whose first cluster is still free. See [Deleted FAT entries](#deleted-fat-entries). Directories no directory names any more: [`fat-orphans`](#fat-orphans) |
| ISO 9660, Joliet, Rock Ridge | None (directory records are read when the image is opened) | pycdlib (`cdexp/optical.py`) | No |
| UDF | None | Cloud Disk Explorer's own reader (`cdexp/udf.py`) | Yes: file identifiers marked deleted. If their file entry is gone, their address was cleared (Windows clears it) or the entry there belongs to another file (its unique ID differs), only the name is listed, with a note saying why (`stat`'s "recovered", the API's `recovery_note`) that points to `udf-history` for its times and other names. Older versions of directories left on write-once and VAT discs: [`udf-history`](#udf-history). |
| HFS+ | None | libfshfs (`cdexp/apple.py`) | No |
| APFS | None | dissect.apfs (`cdexp/apple.py`) | No |
| exFAT | None | Cloud Disk Explorer's own reader (`cdexp/exfat.py`): directory entry sets, FAT chains, valid data length | Yes: deleted entry sets still present in their directory. Contiguous deleted files are read from their old clusters while the allocation bitmap shows them all free; fragmented deleted files can't be, because their FAT chain is no longer reliable. Deleted directories are entered, along their contiguous run or the FAT chain they had, while their clusters are free, and what they hold is listed as deleted. A deleted directory whose first cluster is in use again says so in `stat` and `ls`, with the live directory that starts there now when there is one: moving a folder, to the Recycle Bin too, leaves its old entry deleted, naming the same cluster. A deleted file whose clusters are in use again gets `held now by` in `stat` (FAT too): the live files whose data is there. A live entry's `stat` gives its first cluster (and the volume byte it starts at), whether its clusters are contiguous (NoFatChain) or follow the FAT, and its valid data length when that is shorter than its size. A live directory that lists nothing gets a note in `ls` naming the clusters that were read and the volume offset of the first (`read -v`), so an empty listing is not mistaken for a directory left unread; a live directory with clusters the allocation bitmap marks free gets a note whether it lists anything or not, since the next file written may overwrite it (indexes built before this are rebuilt once). |
| ReFS | ReFS 3.x: the root page of every directory's table (listed in the object table) in one batch of parallel requests, then their child pages level by level (when contiguous). ReFS 1.x: none | Cloud Disk Explorer's own reader (`cdexp/refs`) | Yes: entries still in the directory pages' node slack (see [index-slack on ReFS](#index-slack-on-refs)) |
| Archives; Amiga and Commodore disks | None (the archive's file list is read when it is opened) | Cloud Disk Explorer's own readers (`cdexp/archive`) | Commodore disks only: scratched files |

#### Damaged FAT and exFAT volumes

A damaged part of a FAT or exFAT volume costs what lies in it, and the build says what that was:

- **Boot sector.** When nothing else is recognised, a FAT32 volume opens by the copy in its sector 6, and an exFAT volume
  by the copy that starts at its sector 12 when that copy's checksum is right. The volume's description says so. FAT12 and
  FAT16 keep no copy.
- **FAT.** Where a sector of the first FAT cannot be read, or an entry in it leads nowhere, the second FAT's entry is
  used. The build counts these. This is not done on FAT32 when mirroring is off. exFAT has one FAT. For a file or folder
  whose own chain needed the second FAT, `stat` says so, and for a file so do `cat`, an export's `notes`, `hashset`'s `note`,
  a bookmark's hash and the GUI's viewer.
- **Folders.** What is in the damaged part is lost and the rest is listed, also after a sector of zeros, where Windows stops.
  A folder whose cluster chain breaks is listed up to the break. `ls` and the build's warning give the reason, with "in
  part".
- **Reads that fail.** At most 16,384 may fail while a volume's folders are read, as a failing disk can take seconds over
  each. After that a folder is listed up to its first bad place, and its note says that the rest was not looked at.
- **exFAT checksums.** A live entry set whose checksum is wrong is listed, and its folder's note counts it.

A sector of zeros at the end of a folder looks the same as a folder that ends there, so `ls` and the build do not say it.
[`check-volume`](#check-volume) shows it when files were lost: their clusters belong to no file (`lost`), and it names the
folders where the lost names can have been (`folder`).

#### Deleted FAT entries

Deleting a file on FAT overwrites the first byte of its directory entries with 0xE5 and frees its clusters in the
FAT; the rest of the entry stays until the slot is reused. The index lists such entries as deleted:

- **Names.** The long name is rebuilt from the deleted long-name entries before the 8.3 entry when their checksum
  matches it with the first character the long name itself gives (Windows makes the 8.3 name from the long one);
  then the 8.3 name's lost first character is restored too. An 8.3-only name keeps a `?` for it (`?HORT.TXT`).
  `stat` (and the GUI's properties) say where the name came from and how well it checks: a long name that matches
  only with another first character is shown but flagged as possibly another entry's.
- **Contents.** The FAT chain is gone, so a deleted file is read as one contiguous run from its first cluster, and
  only while every cluster of that run is still free; a fragmented file read this way is wrong after its first
  fragment, which nothing on the volume can show. Files whose clusters are in use again are listed but not read.
  Free clusters can also hold a later file's data, when that file was deleted too. Where another deleted entry names
  some of the same clusters, `stat` says `clusters also claimed by` with its path, and `cat`, `cp` and `hashset` say
  that the bytes may be another file's. Where the later file's own entry is gone, nothing on the volume can show it.
  In 45 random volumes written by macOS, with many files written over deleted ones, 128 of 1,339 deleted files were
  read wrong, and this marked 78 of those (and 189 of the 1,211 read right). exFAT entries are marked the same way.
- **FAT32.** Windows clears the high 16 bits of the first cluster when it deletes a file (checked on Windows 11). On a
  volume of more than 65535 clusters such a file could start at any of several clusters 65536 apart. When exactly
  one of them has its whole run free in the FAT and a first cluster that is not all zeros (zeros: never written, on
  a new disk), the file is read from there, and `stat` says the cluster was inferred and lists the others. That is
  an inference: a file whose first cluster was zeros, beside another deleted file's bytes, would be placed wrong.
  Otherwise `stat` lists them, `cat` refuses with their byte offsets, and [`read`](#read) shows what is there. A
  deleted directory is not affected: its own `.` entry keeps all 32 bits.
- **Deleted directories** are entered when their first cluster is free and still begins with a `.` entry naming it
  (only that first cluster: the rest of the chain is gone). Windows leaves the entries inside such a directory
  unmarked when it deletes a tree; they are listed as deleted, with their first characters.
- Windows writes a file's data lazily: a file deleted moments after it was written may never have reached the disk,
  and its clusters then hold whatever was there before.

"Contiguous" means the volume has an absolute offset on the disk: a partition, a linear LVM
volume in one segment, a BitLocker volume, or a LUKS volume on one of these (its offset is shifted
by the LUKS data segment offset, because LUKS maps sectors linearly after its header). Other LVM
layouts are indexed without the prefetch.

The directory walk never enters the same directory inode twice. A crafted image in which a
directory contains itself or an ancestor is indexed without looping: the walk skips the repeated
directory, counts it in the index metadata (`directory_loops`), and prints
`warning: N directory loops skipped (a directory reachable from itself)`. A folder that has two names and is not inside
itself, as a move leaves it that was cut off half way, is listed under both, and its files under the first only: `warning: N
folder(s) have a second name`, with up to three of them by both paths (`folders_twice`). Entries without an inode
number (FAT) are tracked by their first cluster instead, and exFAT directories by theirs.

NTFS details:

- Damaged MFT records are counted, not dropped silently, and cost only themselves. The build prints
  `warning: N MFT records could not be parsed (segments ...)` and does not fail; `corrupt_records` counts them.
  A record whose later sectors are torn (the update sequence does not match) or cannot be read, or whose attributes
  stop short of their end marker, keeps what it held before the damage, for example a file's name; `stat` says so
  (`note`). One damaged in its first sector is lost, as is one where `$MFT`'s bitmap says a record is and none begins:
  its file is not listed, and a second warning gives the count and the segments (`lost_records`).
- What names a lost record as its folder is listed under `/$Orphan/(MFT record N, sequence S)`, so a folder's files stay
  together; the folder's name and place are not known (`lost_folders`). The root is always record 5, so its files keep
  their paths when that record is lost. A file in use with no name left is listed as `/$Orphan/(MFT record N)`.
- The first four records are read from `$MFTMirr` where `$MFT`'s copy is damaged. A volume whose `$Secure` or change
  journal cannot be looked up is opened without it, and the build says so.
- An NTFS boot sector with no record in `$MFT` past those `$MFTMirr` has is not opened as a volume, as nothing could be
  listed. Its description says so. [`mft-search`](#mft-search) looks for records all over such a volume.
- Entries whose parent no longer exists (deleted, or its record was reused with a new sequence
  number) are placed under `/$Orphan`.
- An extension record is merged into its base record only if the base is in use, has the sequence
  number the extension names and, when its `$ATTRIBUTE_LIST` is resident, lists it.

On every file system:

- A name that holds `/` or NUL (no file system allows them, but a crafted entry can) is stored with
  them shown as `\x2f` and `\x00`, so it stays one entry in its own directory. Type the escaped form to
  reach it. The build prints `warning: N names contain '/' or NUL, ...` and counts them
  (`escaped_names`).
- An entry whose path would be longer than 32,767 characters (the Windows limit) is listed under
  `/$Orphan` instead (left out on ISO 9660, UDF, HFS+, APFS and archives), with a warning, and counted
  (`too_deep`).

The index is stored per disk and volume. For remote disks it is in the disk's cache directory; for
local images it is in `$CDEXP_CACHE/local-<hash>/`. See [Files, keys and caches](#files-keys-and-caches).
An index is reused only if it was completed, has the current schema version (22, the `schema` that `cdexp index` prints) and was built for this
volume label and from the version of the disk's source that is open, so an interrupted build is redone, and indexes made by earlier versions are rebuilt once. An index of
another type of volume at the same place (a ZIP an earlier version listed in place of the file system) is not used either. To force a rebuild, run [`cdexp index`](#index).
A rebuild is made beside the index that is there and takes its place when it is finished: until then, and when it fails,
is cancelled or is killed, the earlier one is what it was.
When another cdexp is reading the earlier one at that moment (a long analysis, a window), the finished index waits for up to
60 seconds, says so, and can be cancelled. The earlier one can be read meanwhile. After that the build ends with an error,
and the earlier index stays. The new one is kept beside it (`NAME.new`): close what reads the earlier one and run
[`cdexp index`](#index) again, which puts the finished one in its place at once and says when it was built. That is done
only when it is of this version of the source and of cdexp's index, and nothing is missing from it. A source that has no
strong version marker can have changed since, so there the new index is lost.
Two builds of the same volume at once (a command and the window, or two commands) are made one after the other: the second
says that it waits, can be cancelled, and uses the index the first made if that is whole and of the same version of the
source. Otherwise it builds its own. Commands that only read an index do not wait.

For performance measurements, see the [research log](../research-log.md). The design of the
prefetch is in [design/metadata-prefetch.md](../design/metadata-prefetch.md), and the MFT parser in
[design/fast-mft-parser.md](../design/fast-mft-parser.md).

### Output conventions

- **stdout** carries the command's result: listings, file contents, JSON, bodyfiles.
- **stderr** carries progress, notes, warnings, and a network statistics line such as
  `12 requests, 3.4 MiB downloaded, 210 cache hits, 0 unwritten pages skipped`. Every line on stderr is
  escaped as a whole (see below), errors included, since messages quote names, labels and library
  error text from the evidence.
- **Names from the disk are never printed raw.** Any character that Python does not consider
  printable (control characters, and Unicode format and separator characters other than space) is
  shown as an escape: `\xNN` up to U+00FF, `\uNNNN` up to U+FFFF, else `\UNNNNNNNN`. A crafted file
  name cannot send escape sequences to your terminal, and you can type the escaped form back (see
  [Path syntax](#path-syntax)). One exception: a zero-width joiner (U+200D) between two emoji is part
  of an emoji sequence (a family, a rainbow flag) and is shown as is; anywhere else it is escaped.
  Characters such as U+202E (right-to-left override) are always escaped. So are characters that count as printable and show
  as nothing or as a blank (U+3164, U+115F, U+2800, U+034F and the variation selectors), as two names could look the same
  for them. The style of an emoji (U+FE0E, U+FE0F directly after it, or in a keycap) is shown as is. This applies to listings,
  `info`, `stat`, `sources`, the `azure`, `aws` and `gcp` listings, and to analysis output (`journal`,
  `logfile`, `mlog`, `index-slack`, `check-archive`, ...) when it goes to a terminal.
- **CSV and JSON written to a file or a pipe** keep names exactly as stored. In CSV (`journal`, `logfile`, `mlog`,
  `index-slack` and its `--extract` manifest, `check-archive --csv`), a text cell that starts with `=`,
  `+`, `-`, `@`, a tab, a carriage return or `'` gets one `'` in front, so a spreadsheet shows it as text
  instead of running it as a formula. Drop the first `'` of such a cell to get the exact value. JSON is
  never changed. The export manifest (`cdexp-manifest.csv`) has the same guard (since 2026-10-15).
- **A CSV file written with `-o`** starts with a UTF-8 byte-order mark, so Excel, opened with a double click, reads
  its names correctly (without one it takes UTF-8 for the ANSI code page: `café` becomes `cafÃ©`). Stdout and pipes
  get no mark. The export manifest has none either: it is the evidence record that `seal` and the case report read,
  so in Excel open it with **Data > From Text/CSV**, file origin UTF-8. The provenance file's SHA-256 is of the
  bytes written, the mark included.
- **Names that are not valid Unicode** are kept as text: half of a UTF-16 surrogate pair (NTFS, exFAT,
  FAT and UDF allow any 16-bit unit) as `\uD83D`, and bytes that are not UTF-8 (ext, XFS, Rock Ridge)
  as `\xff`. These file systems cannot hold a `\` in a name, so the text cannot be mistaken for
  another file's name. Such files read and export normally (exported names replace `\` with `_`).
- **Sizes** in listings are human-readable (`B`, `K`, `M`, `G`, `T`, in powers of 1024). `stat`
  and the manifest give exact byte counts.
- **SAS tokens are not printed.** URLs are shown without their query string, for example
  `https://md-xxxx.blob.storage.azure.net/xxxx/abcd`. Error messages have URL query strings
  removed too (see [Exit status](#exit-status)).
- **0 rows, and why.** The analyses of what programs and systems record (`browser-history`, `biome`, `burns`, `containers`, `crypto-inventory`, `doc-meta`, `ds-store`,
  `evtx`, `execution`, `exif`, `explorer`, `forte-agent`, `fsevents`, `google-drive`, `grep`, `installs`, `jumplists`, `launched`, `lnk`,
  `logins`, `mail`, `packages`, `pcap`, `persistence`, `prefetch`, `ps-history`, `quarantine`, `recent`, `recycle-bin`, `search-index`, `shellbags`, `spotlight`, `sqlite`,
  `srum`, `sticky-notes`, `systemd-journal`, `tasks`, `tcc`, `text-logs`, `unified-log`, `webapps` and `yara`) say why when they give no row: a first note that starts `0 rows:`, with what
  was looked for and how much of it was found, and one word in the summary's `no_rows`:

  | `no_rows` | Meaning |
  | --- | --- |
  | `not read` | Something of the kind is there and was not read, or perhaps not whole; or a folder that may hold it could not be read when the volume was indexed. |
  | `left out` | There are records or files of the kind, all outside what was asked for (a filter, or the default places). |
  | `not found` | Nothing of the kind was found on the volume. |
  | `empty` | All that was found was read whole, and holds no record (`grep`, `yara`: no match). |

  Where several reasons apply, `no_rows` is the first of them in this order, and the note gives each: a volume is not
  called `empty` while anything that was looked for was not read. `launched` gives the reasons of the analyses it joins.
  `not found` and `empty` say what the volume holds now, not that something never was there.

### Timestamps

The index stores timestamps as nanoseconds since the Unix epoch, in UTC. The CLI prints them as
`YYYY-MM-DDTHH:MM:SSZ` (UTC, whole seconds), `-` when absent, and `?` when out of range.

| Field | `stat` label | NTFS | ext2/3/4, XFS | FAT, exFAT |
|---|---|---|---|---|
| `btime` | created | `$STANDARD_INFORMATION` creation | inode creation time (`crtime`) only; not set if the filesystem has none (for example ext inodes of 128 bytes). There is no fallback to the change time. | FAT creation time (which `dissect.fat` calls `ctime`) |
| `mtime` | modified | `$STANDARD_INFORMATION` modification | modification time | modification time |
| `ctime` | changed (metadata) | `$STANDARD_INFORMATION` MFT entry change | inode change time | not set |
| `atime` | accessed | `$STANDARD_INFORMATION` access | access time | access time (FAT records a date only) |
| `fn_btime` | $FILE_NAME created | `$FILE_NAME` creation | not set | not set |
| `fn_mtime` | $FILE_NAME modified | `$FILE_NAME` modification | not set | not set |

On NTFS, a `$STANDARD_INFORMATION` time that is earlier than its `$FILE_NAME` counterpart can
indicate timestomping. `stat` and `timeline` include both sets of times.

**Two clocks.** Every time has a UTC value and a local one: the local time of the machine or medium it belongs to,
with its UTC offset. File systems record one of the two. NTFS, ReFS, ext, XFS, APFS and HFS+ record UTC, and the local
time comes from the volume's zone of record. FAT records the writer's wall clock with no zone (exFAT does too when an
entry has no UTC offset), and its UTC comes from the zone of record; exFAT entries with an offset record both. The
zone of record is the examiner's (see [`zone`](#zone)), else the one the system on the volume was set to (what
[`timezone`](#timezone) finds: a Windows SYSTEM hive's rules applied as Windows applies them, or a tz database zone
from /etc/localtime, Android or iOS), else that of another volume of the same disk that is already indexed. Without
one, a UTC time has no local companion, and a FAT time no UTC one: it is shown as its wall clock, without a `Z`.
Nothing is assumed, and every pair says what it rests on. A wall-clock time in an hour a daylight-saving change repeats
is ambiguous (both readings are given), and one in an hour it skips never happened on that clock; both are flagged.

`stat` shows both clocks for each time and the zone with its source; `ls -l --times local|both` and the GUI's
properties show them too; `timeline` puts FAT's wall-clock times on UTC when there is a zone of record (and says so).
Until 2026-10-21 FAT times were converted through the zone of the machine running Cloud Disk Explorer, so an index built
elsewhere showed other times; FAT indexes are rebuilt.

## Commands

In the synopses, `DISK` is described in [The DISK argument](#the-disk-argument). Every command
accepts `-h`/`--help`.

### doctor

What this machine's cdexp has and lacks, and what each missing piece costs an examination. Run it after installing,
and after changing Python or adding an extra or a helper program. It only looks: nothing is installed or changed.

```
cdexp doctor [--format text|json]
```

| Area | What it checks |
|---|---|
| `python` | The version (3.12.12 or later, or 3.13.6 or later, is better: their `tarfile` ends a damaged header's listing), the OpenSSL it was built with, and how fast it hashes (SHA-256 over 32 MiB). Under 250 MB/s is a warning: every hash, unlock and export check takes longer. On Windows ARM64 it says to use python.org's ARM64 build (uv's hashes 3.4 to 3.8 times slower there). On Windows ARM64 a second line says which hashes of disks, files and exports Windows computes itself, being faster, and warns if it could not |
| `libraries` | Every library cdexp requires, from its installed metadata, and that it is no older than the release cdexp needs: one line when all are there. With `dissect.volume` before 3.18, `md:`, `vg:` and LVM's RAID volumes are refused, and with `dissect.fve` before 4.6 LUKS is: they would be read wrong. pip keeps to these limits; `--no-deps`, a later downgrade or a distribution's package can go below them |
| `extras` | Each optional extra, and what is lost without it (`aws`, its `aws login` part, `apple`, its LZFSE part, `yara`, `mail`, `zstd`, `gzip`, `postgres`). On Python 3.14 or later `zstd` is the standard library's own decoder, never missing. On Windows ARM64 the four with no build there say "not on this platform" |
| `programs` | bsdtar, 7-Zip (`7zz` or `7z`, NanaZip on Windows), unrar, PhotoRec, git, the cloud CLIs (`az`, `aws`, `gcloud`) and OpenZFS's dRAID maps (or `CDEXP_ZFS_DRAID_MAPS`): where each is, the version it reports, what cdexp uses it for, and the versions the test runs used ("tested with": not a minimum, as no older version is known to fail) |
| `folders` | The cache and configuration folders, the space free under the cache (a warning under 30 GiB), and on Windows whether their volume keeps access lists (FAT and exFAT do not: nothing private is saved there) |

Exit status 1 when a required library is missing or too old (cdexp cannot work as installed); a missing extra or program is not
an error. `--format json` gives every finding (`area`, `item`, `status`: `ok`, `missing`, `warning` or `not on this
platform`, `found`, `means`) and `cannot_work`.

### limits

The limitations register of this build: each known limit (what a reader does not read, what it rests on, what a
cap cuts short), how the tool reports it at the time it is met, and the test that shows the report appears. A limit
with no such test is listed as unassessed; one the tool does not report at the time is listed as "NOT REPORTED"
(documentation is all there is). `--caps` adds every `MAX_*` bound the readers enforce, read from this build's
source with its value and comment. Cite the register of the build you used (it names it); `GET /api/limits` serves
the same.

```
cdexp limits [--caps] [--format text|json]
```

### validation

Each function's requirements, the result each one expects, and the tests that check it (ISO/IEC 27041 5.8.3):
E01 images, VHD and VHDX images, hash-set matching, grep, FAT deleted files, ext4/XFS/NTFS listing, export,
registry hives, SQLite records, timelines, deleted files on exFAT, XFS and UDF, the other image formats (AFF,
AFF4, VMDK, qcow2, DMG, Ex01), and YARA and free-space search. It also lists the functions that have no report yet. `GET /api/validation`
serves the same list.

`--run` runs those tests and writes one validation report per function into `--output-dir`. It needs a source
checkout with the `[dev]` extra, because the tests are not installed with the package. Each report comes as
`validation-ID.json` and `validation-ID.md`, and gives:
- the build (commit, and whether the tree had uncommitted changes), the platform, the start and end times, and the
  command that reruns it;
- what is and is not validated, and the test data with where its expected results come from;
- each requirement with its expected result, its actual result per test, and whether its output is a fact or an
  interpretation;
- the anomalies (each failed or skipped case, with pytest's reason);
- false positive and false negative counts and rates, where a test records ground truth (hash sets, FAT, exFAT and
  XFS deletions, SQLite freelist rows, the listing manifest, free-space search hits). Elsewhere it says "not measured": no rate is invented;
- ILAC G19's characteristics (accuracy, repeatability, reproducibility, robustness, limit of detection), with
  "not assessed" where no test bears on one;
- the function's limits from `cdexp limits`.

Beside the developers' tests, each requirement cites the independent tests of `tests/blackbox` that name it
(see that folder's README for how they were written). `cdexp validation` lists them as `independent test:`, and
the reports run them and count them in the verdict.

The verdict is `met` only when every case of every cited test passed. It is `partly met` when some were skipped,
and `not met` when one failed or did not run. `index.json` lists the reports with their SHA-256 and verdicts, and
`pytest.log` keeps pytest's output. The command exits with an error when a function is not met. The tests are the
developers' own, and every report says so: a lab reruns the reports on its own platform to verify them, and does
not treat them as its own validation.

`--compare RUN RUN [...]` compares the output folders of two or more runs: each requirement's status, each test's
outcome and cases, and each ground-truth count. Runs of the same build on the same platform make it a repeatability
check; another build or platform makes it a reproducibility one, and the answer says which. It exits 1 when the runs
differ, and lists each difference.

```
cdexp validation [--function ID ...] [--format text|json]
cdexp validation --run --output-dir DIR [--function ID ...] [--temp DIR] [--format text|json]
cdexp validation --compare RUN RUN [...] [--format text|json]
```

### reproduce

A check that the same build gives the same output from the same images on another machine, or on the same machine
again (ISO/IEC 27042 3.17 and 3.18). It needs a source checkout, because it uses the images under `tests/fixtures`.
`--output FILE` runs 29 fixed commands on NTFS, ext4, XFS, FAT and E01 images. These include `info`, `ls`, `find`,
`stat`, `cat`, `timeline`, `cp`, `grep`, `fat-orphans` and `check-image`. Each command runs in a fresh process with
empty configuration and cache folders. The run writes the SHA-256 of each command's output, errors, exit status and
written files, together with the build, the libraries, the platform and the machine's time zone.

`--compare A B ...` compares the first run with each of the others and names every difference. Some fields record
the run itself, not the evidence. A difference only in one of these is reported as expected, with the reason:
- a provenance file's `written_at` and its list of libraries (the comparison lists library differences separately);
- the manifest's `extracted_at`;
- the path separators in the manifest's `output` column;
- in messages, an elapsed time ("in 0.1s"), and the separators of the manifest path that `cp` prints.

An installed cdexp has no `tests/fixtures` beside it: copy the checkout's folder and give it with `--fixtures DIR`.
The work folder's path is replaced by `WORK` before hashing. Nothing else is normalized. The command exits with an
error when a difference is not expected.

```
cdexp reproduce --output FILE [--probe ID ...] [--fixtures DIR] [--temp DIR]
cdexp reproduce --compare RUN RUN ... [--format text|json]
```

### about

Print the version, the licence, and the statement that Cloud Disk Explorer is an independent project,
not affiliated with, endorsed, sponsored or supported by Microsoft, Amazon or Google, using their public
APIs, SDKs and tools only as any customer may; plus trademark notices. The GUI's **About** box shows the
same text.

```
cdexp about
```

### add

Save a URL, URL file, disk source or image path under a short name.

```
cdexp add NAME URL
```

`NAME` is 1 to 100 characters, with no `/`, `\` or control characters, and not `.` or `..` (the cloud `open`
commands use the same rule: `azure open` also uses the name as a file name).

| `URL` value | Stored as |
|---|---|
| `https://...` or `http://...` | The URL itself |
| `-` | The first line read from stdin |
| `@FILE` | `@` plus the absolute path of `FILE`. The file is read now to check it is readable, and again by each command, so a renewed SAS written to the same file is used automatically. |
| `ebs://...`, `gcp://...`, `optical:...`, `spaces:...` | The source itself |
| anything else | The absolute path, treated as a local image |

Names are saved in `$CDEXP_CONFIG/sources.json` with mode 0600. An existing name is replaced, except a
name made by `azure open`, `aws open` or `gcp open`, which `add` refuses: run that cloud's `close NAME`
first. Keys saved for a name apply only while it stands for the same evidence: if a name is added again
for another disk, its old keys are not used (`note: the keys saved for 'NAME' were saved for other
evidence under that name; they are not used`). On success, stderr shows `saved NAME -> DESCRIPTION`, where the description is the URL without its
query string, `URL in FILE`, or the image path.

```sh
cdexp add web01 "@./web01.sas"
az snapshot grant-access ... --query accessSAS -o tsv | cdexp add web01 -
cdexp add lab ./images/lab.vhd
```

`add` does not check that the URL works. Run `cdexp info NAME` to check it.

### sources

List saved names, one per line: `NAME<TAB>DESCRIPTION`. URLs are shown without their query string.

```
cdexp sources [--tree]
```

`--tree` groups them as the GUI's Explorer tree does: Azure → tenant → subscription → resource
group → Virtual machines → VM (or Disks and snapshots, or Storage accounts → account → container →
blob), AWS → account → region → Instances → instance (or Volumes and snapshots), Google Cloud → project →
zone → VM instances → instance (or Disks and snapshots), then Local images, Web URLs (any other web server)
and Unplaced SAS URLs. A disk or blob in a cloud is shown with its saved name at the end, `RESOURCE  [NAME]`;
the other groups show `NAME  (PATH)` or `NAME  (HOST)`.

```
Azure
  Contoso (72f9a8bf…)
    Production (4f1c2a90…)
      rg-webfarm
        Virtual machines
          web01
            web01-osdisk-case42  [web01]
Web URLs
  ubuntu-iso  (releases.ubuntu.com)
Unplaced SAS URLs
  old-case  (md-nnhxshg5jv5z.z33.blob.storage.azure.net)
```

### locate

Find where a saved blob SAS URL lives (its subscription and resource group, by looking up the
storage account the URL names), or refresh a snapshot's VM and names. Uses your `az login`.

```
cdexp locate NAME
```

### place

Say which Azure snapshot or disk a saved SAS URL is. A managed snapshot's SAS URL points into a
Microsoft-managed storage account (`md-....blob.storage.azure.net`) and names nothing, so the tree
cannot place it by itself.

```
cdexp place NAME /subscriptions/SUB/resourceGroups/RG/providers/Microsoft.Compute/snapshots/SNAPSHOT
```

### remove

Forget a saved name, as **Remove from list** in the GUI does.

```
cdexp remove NAME
```

The saved URL (or path) goes. The cache, the index and saved keys stay, and nothing changes in Azure.
A name made by `azure open`, `aws open` or `gcp open` is refused, since it has state beyond its saved
source (a SAS file, an access grant, a reader VM and its token): `azure close NAME` (or `aws close`,
`gcp close`) revokes its access and forgets it.

### info

Show the disk layout.

```
cdexp info [-v at:OFFSET[:SIZE]] DISK
```

`-v`/`--volume` adds a place the partition table does not list, with the volumes of an APFS container or a ZFS pool
there (repeatable; see [A file system at an offset](#a-file-system-at-an-offset)).

Example output (stdout):

```
source:   https://md-xxxx.blob.storage.azure.net/xxxx/abcd
size:     136367309312 (127.00 GiB)
vhd:      fixed VHD, 127.00 GiB
written:  14.20 GiB (11.2%) in 5021 page ranges
cache:    /home/me/.cache/clouddiskexplorer/3f9c2b7e1d0a4c5b6e7f8a9b
volumes:
  [0]   500.0M ntfs   type=0x07 (MBR: NTFS, exFAT or HPFS) @1048576
  [1]   126.5G bitlocker (locked) type=0x07 (MBR: NTFS, exFAT or HPFS) @525336576
```

| Line | Meaning |
|---|---|
| `source` | The URL without its query string, or the local path |
| `size` | Size of the blob or file in bytes, including any VHD footer |
| `image` | What a container image or an archive says about itself, printed instead of `vhd`: a VHDX, a dynamic or differencing VHD, a DMG, an EnCase image, a floppy container (ImageDisk, Teledisk, MSA), an Amiga or Commodore disk, or an archive (for example `VHD, dynamic, 2.00 GiB, 2048 KiB blocks` or `7z archive`) |
| (indented, under `image`) | For an EnCase image, what it records about its acquisition, one fact per line (see below) |
| `vhd` | For a fixed VHD, its footer's disk type and size; for a raw image, `no footer (raw image)` |
| `written` | Only for Azure page blobs: bytes in written page ranges, and the number of ranges |
| `cache` | Only for remote disks: the cache directory |
| `volumes` | One line per volume: `[LABEL] SIZE KIND DESCRIPTION @OFFSET` |
| `note:` (indented, under a volume) | A problem noted when the volume was indexed: something that could not be read or is odd, a volume opened by the copy of its boot sector or superblock (its files can be what was there before a format), or a [journal that was not replayed](#a-journal-that-was-not-replayed). The first 20, then how many more there are. `ls`, `find`, `cp` and `collect` say on stderr how many there are, and an export's manifest has them in its `notes` |

`KIND` is the filesystem (for example `ntfs`, `refs 3.4`, `ext`, `xfs`, `fat`, `exfat`, `hfs`, `apfs`,
`udf`, `iso9660`, or `archive` for an archive or a disk read as a file tree), `-` if none was recognized, or for
an encrypted volume `bitlocker` or `luks` followed by `(locked)` or `(key saved)`. A Linux Azure
Disk Encryption OS volume, whose LUKS header is in a file on another volume, shows as
`luks, header 1:/luks/osluksheader (locked)` (or `(key saved)`). `DESCRIPTION` is the partition
type (and name, on GPT), `LVM logical volume`, or `whole disk`. `@OFFSET` is the absolute byte
offset on the disk; LVM volumes other than linear single-segment ones have none. Values above are illustrative.

`(key saved)` means a key is saved for the volume label; `info` does not check that it still
works. `info` probes every volume. The network statistics line goes to stderr.

For an EnCase image, the `image` line is followed by what the image records (values illustrative):

```
image:    EnCase image (EWF-E01, 2 segment files; fixed disk; case number 'case42'; evidence number '7'; examiner 'Contoso IR'; acquired 2026-10-15 09:12:30 UTC)
  description:      app01 system disk
  case number:      case42
  evidence number:  7
  examiner:         Contoso IR
  notes:            seized at the office
  acquired:         2026-10-15 09:12:30 UTC
  media:            fixed disk, 2880 sectors of 512 bytes
  media flags:      a physical device; Tableau write blocker used
  segment files:    2
  set GUID:         6f1c2b3a-...
  stored MD5:       2977cd96072cf82fe994b925482c9bac
  stored SHA-1:     38113675d5e34de71ab260834409bd7d8deba018
```

| Line | Meaning |
|---|---|
| `description`, `case number`, `evidence number`, `examiner`, `notes`, `model`, `serial number`, `device label`, `acquired with`, `acquired on`, `acquired`, `system time` | The case details the image's header records, those present. For an optical disc, `model`, `serial number` and `device label` are the drive it was read in, not the disc, and are named `reading drive's model`, `reading drive's serial number` and `reading drive's label` (the Data Leakage case's CD-R RM#3: an HL-DT-ST DVD+-RW GT80N). `acquired` and `system time` are shown in UTC when the image stores POSIX times; when it stores a date and time without a zone (EnCase's older `header` section), they are the acquiring computer's local time, and say so; FTK Imager writes UTC there, and an image it wrote says so (see [EnCase images](#encase-images-e01)) |
| `media` | The media type and its sectors. A value the EWF format's documentation does not name is given as a number and said to be one (the Data Leakage case's USB stick RM#2 records 0x11): whether that device was removable or fixed is then not recorded, and its `model` and `serial number` name it (a SanDisk Cruzer Fit) |
| `media flags` | An EnCase or FTK Imager image's media flags, as the acquiring tool recorded them: a physical device or a logical one, and a FastBloc or Tableau write blocker used, or none recorded |
| `segment files` | How many segment files were read |
| `set GUID` | The GUID every segment of the set carries (FTK Imager writes none) |
| `stored MD5`, `stored SHA-1` | The hashes computed at acquisition, or `none`. `info` does not check them; [`check-image`](#check-image) does |
| `not read` | Sectors the acquisition could not read, and in how many ranges (zeros in the image) |
| `not read at` | Each such range: its sectors and disk bytes (`OFFSET+LENGTH`, for [`owner --disk-offset`](#owner)); the first 20, then how many more ([`check-image`](#check-image) lists them all and names the files there) |
| `tables` | Chunk tables that failed their checksum; their `table2` copy is used |

### pageranges

List the byte ranges of the disk that were ever written, as reported by Azure's Get Page Ranges
API.

```
cdexp pageranges DISK
```

Output: one tab-separated line per range, `START<TAB>END<TAB>LENGTH`, in bytes, with `END`
exclusive. A summary goes to stderr:
`N ranges, X GiB written of Y GiB`.

Only Azure page blobs (which includes managed disk and snapshot exports) support this. For other
sources the command fails with `this source does not support Get Page Ranges`. Cloud Disk Explorer uses the same
list to serve never-written regions as zeros without downloading them.

### volinfo

Show what a volume records about itself, read from its boot sector, superblock or volume descriptors. Nothing is
written, and no index is needed.

```
cdexp volinfo [-v LABEL] [--json] DISK
```

Serial numbers are shown as Windows shows them: on NTFS, FAT32 and exFAT volumes Windows 11 made, `serial` matches
`vol` and NTFS's `serial_64` matches `fsutil fsinfo ntfsinfo` (checked 2026-10-24, `tests/fixtures/serials-windows.vhd.gz`).

| File system | What is shown |
|---|---|
| FAT12/16/32 | The subtype, decided by the cluster count as Microsoft's specification says (not by the boot sector's type string, which is shown too); the OEM name; the serial number (`XXXX-XXXX`, as `dir` shows it); the boot sector's label and the root directory's label, which is the one Windows shows, each also as its 11 bytes in hex (`boot_sector_label_hex`, `label_hex`: what the text can hide, such as rm#2's `IAMAN $_@`), and when the label entry was written (`label_written_local`, the writer's wall clock: formatting writes it, so it is often the format's time, as rm#2's 2015-03-24 17:02:36); the geometry; the hidden sectors; on FAT32 the FSInfo free count, the backup boot sector, and whether the FATs are mirrored (`fat_mirroring`; `active_fat` when not: cdexp reads the first FAT, and a note says when another is the current one); where the FAT, the root directory (FAT12/16) and the data area start, in bytes (`fat_offset`, `root_directory_offset`, `data_area_offset`: cluster N starts at `data_area_offset + (N - 2) × bytes_per_cluster`) |
| exFAT | Serial number, label, revision, the volume flags (dirty, media failure), percent in use, the partition offset it records, whether the boot region's checksum checks, and whether cdexp could read an allocation bitmap (`allocation_bitmap`: without one, a deleted contiguous file is read with no free check, and says so); where the FAT and the cluster heap start, in bytes (`fat_offset`, `fat_length_bytes`, `cluster_heap_offset`: cluster N starts at `cluster_heap_offset + (N - 2) × bytes_per_cluster`) |
| NTFS | Serial number (as `vol` shows it, and the full 64 bits as `fsutil fsinfo ntfsinfo` does); `$Volume`'s label, NTFS version and flags (dirty, modified by chkdsk, ...); the geometry; `$MFT` and `$MFTMirr` clusters; hidden sectors; whether the backup boot sector in the last sector matches |
| ext2/3/4 | UUID, label, the directory it was last mounted on, when it was created, last mounted, last written and checked, mount count, state, `clean_unmount` (false where the superblock records no clean unmount, so its free counts can lag), the creating OS, the feature flags, lifetime writes, and the errors the kernel recorded; the block size and count, `free_blocks` (and `free_bytes`), `reserved_blocks` and `free_inodes` as the superblock gives them, which Linux writes at unmount (a note when the volume was not unmounted cleanly: they can be behind its block groups'; all that Linux keeps current only in the first superblock is left out, with a note, for a volume opened by a copy of it); `journal_clean` (false when Linux would replay the journal at its next mount, null where that is not known), and then `journal_transactions_to_replay` and `journal_blocks_not_in_place`: what the journal holds that the volume does not have yet (see the notes below) |
| XFS | UUID, label, version, block size; `journal_clean` (false when Linux would replay the log at its next mount, null where that is not known), and then `journal_transactions_to_replay` and `journal_blocks_not_in_place`, `journal_inodes_not_in_place`: what the log holds that the volume does not have yet (see the notes below) |
| UDF | The logical volume label, the volume and volume set identifiers, the logical volume information (often an owner or organization), the implementation and application that wrote it (with the OS class they record), when, and **the UTC offset recorded with each time**; from the integrity descriptor, the last writer, whether it was closed, the file and directory counts it recorded (`files`, `directories`, with `counts_from` saying so) and UDF revisions; the live tree's own counts beside them (`live_files`, `live_directories`, the root counted), with a note when they differ: on rm#3's disc the descriptor records 0 files with 3 live; its partitions (`partitions`: number, first block, blocks), with a note when one runs past the end of the image: on a write-once disc (one with a VAT) that is blank media, never recorded, as on rm#3's CD-R (a 736 MB partition, a 107 MB image); otherwise the image is short, or the disc was still open |
| ISO 9660 | System, volume, volume set, publisher, data preparer and application identifiers (also Joliet's), and the creation, modification, expiration and effective dates with their recorded UTC offsets |
| HFS+ | Label, the Volume UUID macOS shows (derived from the volume ID as macOS does), who last mounted it (Mac OS X, fsck, Linux), attributes, the creation date (which HFS+ keeps in local time, without an offset) and the modification, backup and check dates, counts |
| APFS | Name, UUID, role, volume group, case sensitivity, encryption, counts, last modification and unmount, and `formatted_by` and `modified_by`: the software (`newfs_apfs`, `apfs_kext` with versions) and the times it formatted and last modified the volume |
| Btrfs | Label, UUID, generation, `journal_clean` (false when there is a log tree that Linux would replay at its next mount) and then `journal_inodes_not_in_place` (the files and folders in it; see the notes below), total and used bytes, devices, sector and node size, checksum type, the default subvolume, and each subvolume: `subvolume_ID`, its path from the top level (its names escaped as the listing escapes them), and `subvolume_ID_state`: top level, default, read-only (as snapshots are), deleted and not yet cleaned up, or read-write. A back-reference that loops or is damaged leaves that path null, with a note. Notes also say when the superblock's checksum is wrong, and which tree blocks read so far were damaged. When the default is not the top level, a note says where the listing puts the others (`/(subvolume ID)`) |

Times are UTC (`...Z`) unless the volume records a local time without its offset, which is shown as recorded; a
`..._utc_offset` field gives the offset where one was recorded. UDF and ISO 9660 record the writer's offset, which
can show the time zone of the machine that made the volume; for those, a `..._local` field gives the writer's own clock
with that offset (RFC 3339), beside the UTC time: on the Data Leakage CD, `recorded` 2015-03-24T20:53:17Z,
`recorded_utc_offset` -04:00, `recorded_local` 2015-03-24T16:53:17-04:00.

Below the fields, notes say what disagrees or needs care:

- hidden sectors (or exFAT's partition offset) that are not where the volume is: it was formatted elsewhere, copied,
  or moved;
- a backup boot sector or boot region that differs from the main one, and an exFAT boot checksum that does not check:
  the boot sector was edited after formatting;
- a FAT root directory label that differs from the boot sector's, deleted label entries, and a type string that
  disagrees with the cluster count;
- dirty flags (NTFS, exFAT), a journal or log not replayed (ext, XFS, Btrfs; [below](#a-journal-that-was-not-replayed)), an open UDF integrity descriptor, an HFS+ volume not
  unmounted cleanly: the volume was in use, or not shut down, when it was imaged;
- for a volume read at an offset (`-v at:OFFSET`), the partitions the table lists over it
  (`listed_partitions_over_it`, `bytes_under_listed_partitions`): where they may have written over it, as on rm#2,
  whose old FAT at:16384 lies partly under the current partition. Which of those bytes they did write is not known
  from this: `check-disk` and `fat-orphans` show what is left.

Every value is printed escaped (see [Output conventions](#output-conventions)); `--json` gives the raw values.

```sh
cdexp volinfo usb01
cdexp volinfo -v 1 --json web01
cdexp volinfo -v at:32256 usb01      # a file system the partition table does not list
```

#### A journal that was not replayed

ext3, ext4 and XFS write each change of metadata to a journal first and to its place later. After a crash, a pulled
plug or an image taken while the volume was in use, Linux replays the journal at the next mount. cdexp reads the
volume as it lies and never writes to it, so what is only in the journal is not in the listing: a file can be missing,
still be listed though it was deleted or renamed, or have an older size, times or contents than Linux would show. On
XFS this can be most of the files: it keeps much more in its log.

Btrfs has no journal, but a log tree: `fsync` puts the items of the synced files there, and Linux writes them in place at
the next mount. It is there only when the volume was not unmounted cleanly, and holds what programs made sure of last,
since the last commit (every 30 seconds by default). The note gives how many files and folders it has, the first names
that are not listed here, and those that Linux would remove. `LABEL@replayed` has them in place.

`volinfo` says so in a note, with the number of transactions Linux would replay and of blocks (on XFS inodes too) whose
newest copy in the journal differs from the volume. The index keeps the same note among its problems, which `info`
shows. There is no such note when the volume was unmounted cleanly or has no journal; when all that would be replayed
is in place already, `volinfo` alone says that. With `data=journal`, ext4 logs contents too: the note then says that a
file whose size and times are right can have older contents.

To see the volume as Linux would show it, open `LABEL@replayed` ([below](#a-volume-with-its-journal-replayed)). Examine
both: each can list files that the other does not.

[`xfs-log`](#xfs-log) and [`ext-journal`](#ext-journal) list what the journal holds. Files listed here that Linux would
no longer show after its replay are evidence and stay listed.

Limits: ext4's fast commits are counted here, not compared (the replayed view has them). On XFS, quota changes and
operations left half done (such as freeing a deleted file's blocks) are not counted. Whether a journal on another device holds changes is said to be not
known. For these figures ext's journal checksums are not checked, except those of fast commits (the replayed view
checks them all). A damaged log is said to be damaged, and
the figures can then be too low.

Checked against Linux 6.8 on random volumes cut off while mounted, by the sectors its replay wrote
(`tests/linuxvm`).

A journal can lie on sectors that the image's acquisition could not read. They read as zeros, mostly, and a journal ends at
the first block that is not its own. So where what is found would mean "nothing is missing", the note says that it is not
known, and gives the disk bytes that were lost. Where changes are found, it says that the figures can be wrong. The note of
the replayed view, or the reason why there is none, says it too. An index made before 2026-12-28 does not: index again.

#### A volume with its journal replayed

Where the journal of an ext3, ext4 or XFS volume, or the log tree of a Btrfs volume, holds changes that are not in place, `info` lists a second volume beside it,
`LABEL@replayed`:

```
  [0] 8.0M ext whole disk @0
  [0@replayed] volume 0, the volume as Linux would show it after its replay of the journal, computed by cdexp in memory: 2 transactions (9 to 10), 13 blocks read from the journal, 8 of them different in place
```

Every command accepts the label, as `ls -v 0@replayed`. Name a file by its path there: `@N` can be another file in the view than
in `0`. Nothing is written to the image: cdexp notes in memory which
blocks have a newer copy in the journal, and reads those copies in their place. Volume `0` stays as it is, is still the
default, and still lists what Linux would no longer show. [`diff`](#diff) tells the two apart:
`cdexp diff DISK DISK -a 0 -b 0@replayed`.

What is read from the view is not what lies at those places on the disk, so each command says so on stderr, and each
row of an export's manifest in `notes`, with the places of the journal's blocks that a file's inode and contents were
read from. The view has its own index.

- **Fast commits** (an ext4 option, off by default) say what was done since the last whole transaction, and hold no copies of
  blocks. cdexp does the same things again in memory: inodes, names, and the blocks of files. Where Linux would give a file or folder
  the time of its mount, the view keeps the time that it had, and the note counts them. There is no view where a fast commit changes
  a folder whose names are in its inode (option `inline_data`), or gives blocks to a file or folder that has
  no extents. Of 400 volumes of random work that were cut off, 334 have a view, 154 of these with fast commits: names,
  sizes, contents, owners, modes and link targets are those that Linux 6.8 gives after its replay. Of 278 logs with fast commits that were damaged on purpose, there was no view of each one that Linux 6.8 refused to mount, and the same names and contents of the others.
- **The orphan list** (XFS: unlinked inodes). After its replay Linux also frees files that were open though deleted, and
  finishes files being cut to size. The view does not. Its note counts them.
- **XFS: what the log had begun and not finished.** Linux finishes it after the replay. The view does so for block map updates, which
  decide the blocks that a file's contents are in (blocks shared between files, and files that `xfs_fsr` was moving). It cannot where the
  file's list of extents would need a new block, and attribute updates are not finished: the note then begins with how many
  were left out, and names the inodes of the files. Extents to free, and updates of the reverse map or of reference counts, change
  no file: the note counts them. On 76 random volumes with work of this kind, cut off from Linux 6.8, 101 of 106 such updates were finished, and
  every file but the 5 left out had the contents and extents that Linux gives it. Quota records are left out
  too, and counted.
- **XFS version 4** (as RHEL 7 and older made them by default) has no checksums in its blocks. cdexp checks those of the log's
  records, where Linux wrote them, and the parts of each inode, as Linux does. Compared with Linux 6.8 on 265 random volumes copied
  while mounted: the 222 views were the same in every name, size, time, mode, owner, link count, attribute and byte of contents, and
  on the other 43 Linux's replay changed nothing either. A log of version 1, or an inode in the form from before 2007, is not followed.
- **Btrfs.** The log's items are laid over the trees of each subvolume in memory: names, inodes, extents, attributes and checksums.
  The files' contents are checked against the checksums that the log has for them. Linux also gives each file and folder whose names
  the replay changes the time of that replay. The view keeps the times that the disk has. There is no view where the log takes away
  a subvolume's name (Linux 6.8 does not mount such a volume), where a tree block it needs is damaged in every copy, or where more
  than 1,048,576 items, or 256 MiB of them, would be held. Compared with Linux 6.8 on 200 random volumes copied while mounted: 195 were the same in
  every name, size, mode, owner, link count, attribute and byte of contents, and the other five Linux refused too. Not compared: the
  empty folder that a snapshot has in the place of a subvolume. cdexp gives its name alone, in the view and without it.
- **No view of a volume opened by a copy of its superblock,** where its journal is not empty.
- **No view where Linux would not mount.** cdexp checks the checksums of the journal, and on XFS those of the superblock and
  of blocks written in place after the log's copies, as Linux 6.8 does. At a wrong one Linux
  mostly refuses the mount, so there is no view and `info` gives the reason; a replay up to the damage would be a state that
  Linux never shows. An older journal's remains after the log's end, and a last transaction not written whole, are no
  damage: Linux ends the replay before them, and so does cdexp. A journal without checksums can be damaged with neither
  noticing.
- There is no view either when the journal is on another device, names more than 262,144 blocks, or names a block past the
  volume's end or of the journal itself; or when an XFS volume has features not known to cdexp, or has a log
  written by a big-endian machine. A view is never given in part.
- **Checksums in place.** Linux puts the checksum of an XFS block or inode right as it writes it. cdexp writes nothing, so in
  the view a block from the log has an older checksum than its contents. That is no damage.
- [`ext-deleted`](#ext-deleted), [`ext-journal`](#ext-journal), [`xfs-deleted`](#xfs-deleted), [`xfs-log`](#xfs-log) and searches of free space read the volume as it lies: run them on
  `LABEL`.

Making the view reads the active part of the journal, and the places of the blocks it names, each time the volume is
opened (from the page cache for a remote disk). It was compared with Linux 6.8 after its replay on 300 random volumes
cut off while mounted: every name, time, size and SHA-256, and the reasons for no view on more than 1,000 journals with
damage put in (`tests/linuxvm`). XFS was compared the same way on 321 random volumes and 1,064 logs with damage put in. On 22
of those logs Linux refused the mount and cdexp gave a view, and on 3 it could not read a file or folder that the view lists:
the damage was in what an item says, with its checksum put right. Since 2026-12-29 cdexp checks the parts of a logged inode as Linux
does. On 709 such logs, of versions 4 and 5, Linux then refused three that cdexp gives a view of: the replay had succeeded, and
Linux failed as it freed a deleted file. On two it could not read a folder that the view lists. On 17 others there is no view,
though Linux mounts the volume: their logs break rules that Linux does not check.

### index

Build the index for a volume, replacing any existing index, and print its metadata as JSON.

```
cdexp index [-v LABEL] DISK
```

| Option | Meaning |
|---|---|
| `-v`, `--volume LABEL` | Volume to index (default `auto`) |

Progress goes to stderr. The JSON on stdout has string values. Keys depend on the filesystem:

| Key | Filesystems | Meaning |
|---|---|---|
| `fs_type`, `volume`, `seconds`, `complete`, `schema`, `built_at` | all | Filesystem, volume label, build time, completion flag (`"1"`), schema version, Unix time of the build |
| `records`, `names`, `deleted_records`, `orphans`, `corrupt_records` | NTFS | MFT records parsed, names indexed, records not in use, entries placed under `/$Orphan`, records that could not be parsed |
| `unread_records`, `lost_records`, `lost_folders` | NTFS | Of the damaged records: those a part of which cannot be read from the image, those lost whole (their files are not listed), and the lost folders whose files are listed under `/$Orphan/(MFT record N, sequence S)` |
| `mftmirr`, `opened_through_mftmirr` | NTFS | The comparison of the first MFT records with `$MFTMirr` (as JSON: records compared and those that differ), and the MFT records that were broken and read from `$MFTMirr`'s copies instead (a JSON list, usually `[]`) |
| `unanswered_dirs`, `unanswered_paths` | as `unreadable_dirs` | Those of the unreadable directories (and entries) the disk's source did not answer for (the rest are damaged on the disk): how many, and the first 1000. `/` among them: the file system's reader does not say what is missing, or deleted entries were not looked for, so anything can be missing. Absent where the two could not be told apart |
| `never_read_bytes` | all, of an image that records such sectors | How many of the bytes that the list of files was made from lie on sectors the image's acquisition could not read ([more](#cp)); also among the `problems` |
| `source_version` | all | A digest of the version of the disk's source the index was made of (of every file the disk is made of, as it was when it was opened: a strong version marker, or a local file's size and time), or `not known` when one of them has none |
| `names`, `unreadable_dirs`, `unreadable_paths`, `directory_loops`, `folders_twice` | ext, XFS, FAT, exFAT, ReFS (`unreadable_dirs` and `unreadable_paths` also HFS+, APFS) | Entries indexed, directories that could not be read (and entries whose inode a remote read missed, so whether they are directories is not known), the first 1000 of them with why (a JSON object), directories inside themselves, not entered again; directories with a second name, whose files are listed under the first |
| `not_here_dirs` | HFS+ and APFS, archives and other volumes listed by their own reader | How many of the `unreadable_dirs` are folders of iCloud or another cloud service whose files are not all on this disk ([more](#stat)); 0 on all but APFS |
| `problems` | ext and XFS, and the file systems and archives listed by their own reader; only where there is something to say | What could not be read or is odd, as a JSON list. On ext and XFS: the symbolic links whose target could not be read, the first 1000 of them, and a [journal that was not replayed](#a-journal-that-was-not-replayed). `info` shows them later |
| `deleted`, `refs_version`, `checksums_bad` | ReFS | Deleted entries found in node slack, the ReFS version, metadata pages that failed their checksum |

When a read gets no answer (after the reader's own five tries), a block the source gave earlier is asked for again:

- That is not given either: the source is gone. The build stops there with the source's error (status `1`) and makes no
  index. An index made before stays, and the message says so.
- It is given: only that place is missing. The directory is asked for once more, 5 s after all the others are listed.
  Readers that list the whole volume in one go (HFS+, APFS, UFS, VMFS, SquashFS, cramfs, QNX) list it once more.
- What the whole index rests on (an NTFS `$MFT`) is not given: no index is made. So too on Btrfs, F2FS, EROFS,
  ReiserFS, ZFS, UDF and ISO 9660 and in archives, whose readers do not go on without a part of the listing.

A directory that is not given the second time either, or is damaged, is recorded: the build ends with a
warning, every command that opens that index warns again, `ls` of the directory says that what it holds is missing
from the index, not absent from the volume, a path under it that is not found says the same, and `diff` leaves the
entries under it out of the comparison. Index again to try again those that the source did not give; a new index does not
bring back a damaged one, and the messages say which they are. With directories the source did not give, `index` ends with
status `3` (see [Exit status](#exit-status)).

An index that lacks more of what the source did not give does not take the place of one that lacks less: the earlier one
stays, and a warning says so. They are compared only when both are of the same version of the source and of cdexp's index
format. When that is not so, or not known (a source with no strong version marker), the new one takes its place, and the
warning says why.

You only need `index` to force a rebuild. Other commands build the index on demand.

### ls

List a directory, or show one entry if `PATH` is a file.

```
cdexp ls [-v LABEL] [-l] [--times utc|local|both] [--no-deleted] [-o FILE] DISK [PATH]
```

| Option | Meaning |
|---|---|
| `PATH` | Directory or file (default `/`) |
| `-v`, `--volume LABEL` | Volume (default `auto`) |
| `-l`, `--long` | Long format |
| `--times utc\|local\|both` | With `-l`: UTC (the default), the local time of the volume's zone of record (see [`zone`](#zone)), or both; a FAT time with no zone of record is shown as its wall clock, without a `Z` |
| `--no-deleted` | Hide deleted entries |
| `-o`, `--output FILE` | Write the listing to FILE instead of stdout: UTF-8 with LF line ends, the bytes cdexp printed, with `FILE.provenance.json` beside it. On Windows, use it rather than PowerShell's `>` or a pipe into a cmdlet, which corrupt names outside ASCII ([Installation](#installation)) |

Directories come first, then other entries, sorted by name without regard to case. The short format
prints one name per line, with `/` after directories. The long format prints:

```
d        0B  2024-03-01T10:02:11Z  2023-11-20T08:15:00Z  Users
-     2.1M  2024-03-04T17:44:09Z  2024-03-04T17:44:08Z  invoice.pdf  [+1 stream: Zone.Identifier]
-x   18.0K  2024-03-02T12:00:00Z  2024-03-02T11:59:58Z  dropper.ps1
l       11B  2024-03-01T10:02:11Z  -                     link-to-known -> known.txt
```

| Column | Meaning |
|---|---|
| 1 | Kind: `d` directory, `-` file, `l` symbolic link, `?` other. A following `x` marks a deleted entry. |
| 2 | Size |
| 3 | Modified time (`mtime`) |
| 4 | Created time (`btime`) |
| 5 | Name; ` -> TARGET` for symbolic links (` -> (its target could not be read)` on ext and XFS where it lies in a damaged part of the disk; `stat` says why); `[+N stream(s): NAMES]` for NTFS alternate data streams; then `[...]` markers for NTFS metadata worth a look: `EA NAMES` (extended attributes that Windows doesn't write itself), `TxF`, `recalled` (a deduplicated file written to since it was optimized: see [cat](#cat)), `8.3 NAME?` (a short name not derived from the long name) |

Names that read like something else are printed in single quotes, as a shell would need them: a
leading space, or a trailing dot or space (`'...'`, `'. '`, `'b '`, `'file. .'`). Windows strips
trailing dots and spaces from names, so Explorer and `cmd` can't show or open such entries, and
`. ` or `.. ` would otherwise look like `.` and `..`. Copy the quoted name as it is into the next
command.

A directory's own alternate data streams are not among its children. When the listed directory has
streams (the root directory too: `echo x > C:\:hidden.txt`), `ls` names them in a note on stderr.

On FAT, the root directory's volume label entry (and any deleted label entries) is not a file and is not listed: a
note on the root's listing names it, with when it was written; `volinfo` gives the same.

On ext, a deleted file's name is not in the index: ext keeps it only in the slack of its folder's directory blocks,
where a live entry's record grew over it. `ls` of a live folder reads those blocks (up to 1,024) and lists the deleted
names left there (up to 4,096), after the indexed entries, marked deleted, each with the inode number it named. While
that inode is a deleted one, its size, times, owner, mode and a fast symlink's target are given apart, as `inode_fields` (in the API), never as
the name's own: they are the last file's to hold that number, which may be this name's or a later one's, and the entry
does not say which. (Of 100 such names on 24 ext2 volumes that Linux wrote and deleted from, 10 were not the last
file's.) The inode is read as `@N`, which gives its last holder's file; `ext-deleted`'s `likely_name` weighs which name
that was. When several deleted names of the folder give one inode, or the name's entry gives another file type than the
inode now holds (a file's name on an inode a directory holds now: a later file of that number), the row has no `ref`
either, its inode number only in `inode`. A note on stderr
counts them. `--no-deleted` leaves
them out. On the OSDFCon 2019 web server, `/tmp` lists 33, among them `man-db.config.WSxDEf`, its inode a root-owned
18-byte symlink to `(overlay-whiteout)` deleted at 11:05:47Z, beside the overlayfs exploit's `ofs-lib.so`.

On XFS the same holds for a folder kept in blocks (not a short one kept in its inode, which keeps no deleted name):
the names left in the free regions of its directory blocks are listed after the indexed entries, marked deleted, each
with the inode number it named (taken from its low 32 bits where freeing the region overwrote the high ones, and
said). While that inode is free and keeps its extents its times are given as `inode_fields`, as on ext and for the same
reason; otherwise none are. No size, and nothing
reads such a name's contents: [`xfs-deleted`](#xfs-deleted) reads a free inode's old blocks while they are free.
Checked on a test image Linux made: the four names it deleted from a block and a leaf folder, with the inode numbers
recorded before the deletion.

### tree

Print a directory tree.

```
cdexp tree [-v LABEL] [-d DEPTH] [--no-deleted] [-o FILE] DISK [PATH]
```

| Option | Meaning |
|---|---|
| `PATH` | Root of the tree (default `/`) |
| `-d`, `--depth DEPTH` | Levels to show. `1` shows only the immediate children. Default: unlimited. |
| `-o`, `--output FILE` | Write the listing to FILE instead of stdout: UTF-8 with LF line ends, the bytes cdexp printed, with `FILE.provenance.json` beside it. On Windows, use it rather than PowerShell's `>` or a pipe into a cmdlet, which corrupt names outside ASCII ([Installation](#installation)) |
| `--no-deleted` | Hide deleted entries |

Directories have a trailing `/`. Deleted entries end with ` (deleted)`. Entries with NTFS alternate
data streams end with `[+N stream(s)]`. Names are quoted as by `ls`.

### zone

Show, set or clear a volume's zone of record: the zone its local times are shown in, and its FAT times are put on UTC
with (see [Timestamps](#timestamps)).

```
cdexp zone [-v LABEL] [--all-volumes] [ZONE | --clear] DISK
```

Without `ZONE`, prints the zone and where it comes from: `set by the examiner`, `the system on this volume:
/Windows/System32/config/SYSTEM`, or `the system on volume 2 of this disk: ...`. `ZONE` is a tz database name
(`America/Chicago`, applied with that zone's rules for each date) or a fixed offset (`UTC-05:00`); it is kept in
`zones.json` beside the saved disks, for that volume or, without `-v` or with `--all-volumes`, the whole disk. It
overrides what the volume's system says. The examiner's zone is the only source for removable media (a USB stick, an SD
card), whose own volume holds no system to read one from: set it from what the case shows (the computer it was used
with, a camera's settings), and every time it puts on UTC says so.

```sh
$ cdexp zone usb01 America/Chicago
volume 0: America/Chicago (set by the examiner for the whole disk)
$ cdexp stat usb01 /report.doc
modified  2015-03-24T21:59:26.0000000Z  local 2015-03-24T16:59:26.0000000-05:00
zone      America/Chicago (set by the examiner for the whole disk)
```

### timezone

The time zone the system on a volume was set to, and the artifact it was read from.

```
cdexp timezone [-v LABEL] [--json] DISK
```

Every volume is searched, whatever its file system, so an archive or a collection (KAPE's `C/Windows/...`) works
too; each Windows SYSTEM hive found (`.../System32/config/SYSTEM` at any depth, such as `Windows.old` beside the
current Windows) is reported separately, with where it was found: Windows' own location first, then an older
installation (`Windows.old`), then anywhere else (a collection, or a copy anyone could have put there). A file there
that is not a readable hive is reported as such, and does not stop the others being read.

| System | Source | What is shown |
|---|---|---|
| Windows | The SYSTEM hive: `Select\Current`, then `ControlSetNNN\Control\TimeZoneInformation` | The zone's name (`TimeZoneKeyName`, Vista and later; `StandardName` before), its standard and daylight UTC offsets, the daylight-saving rules, and the offset in effect when Windows last wrote the key (`ActiveTimeBias`), with that time |
| Linux, macOS | `/etc/localtime` (or `/private/etc/localtime`) and `/etc/timezone` | The zone named by the `/etc/localtime` link, the POSIX rule at the end of the zone file, and `/etc/timezone` |
| exFAT volumes (USB drives, SD cards) | The UTC offset recorded with each timestamp | How many timestamps carry each offset: each is the zone of the device that wrote them |
| iOS (iPhone, iPad) | `/private/var/db/timezone/localtime` (`/db/timezone/localtime` on the data volume alone) and `mobile/Library/Preferences/com.apple.preferences.datetime.plist` | The zone the link names, when it was written, and the Settings app's city and `timezoneset` |
| Android | `persist.sys.timezone`: `/data/property/persist.sys.timezone` before Android 9, the `persistent_properties` file since (`/property/...` on the userdata volume alone); `auto_time_zone` and `auto_time` from `settings.db` (with its write-ahead log applied in memory) or `/data/system/users/0/settings_global.xml` | The zone, when the property was written, and whether the zone and the time came from the network or were set by hand |

Times in Windows' key are shown in UTC; offsets are east of UTC (`UTC-05:00` is five hours behind). A zone given
by name (Unix, iOS, Android) also shows its standard and daylight offsets, from the tz database installed on this
computer, for the year the setting was written, and the offset in effect at that moment.

**Phones whose clock was not set.** An Android property or iOS file is dated by the device's clock when it was
written. A phone set up before it got the time from the network writes dates in 1970 or 2000 (NIST's LG K7 chip-off:
its setup wizard, wallpaper and time zone, all at 1970-03-31 21:55). `timezone` says so for any date before 2008,
and gives no "offset when written" then.

**A memory card or USB drive formatted FAT** records local times with no offset, so it cannot say its zone: look at
the device or computer that wrote it.

Android 12 and later write `settings_global.xml` as Android Binary XML (ABX), read as AOSP's `BinaryXmlSerializer`
defines it, and a note says so: checked against files written to that definition, not yet against a phone's own. A
damaged one is named in a note and its settings not shown; the zone itself (`persist.sys.timezone`) is still found.
`TimeZoneInformation` stores its daylight-saving dates as the kernel's `TIME_FIELDS` (the weekday last), not as a
`SYSTEMTIME` like the `TZI` value under `Time Zones` in the SOFTWARE hive; both are read correctly. Windows also keeps
per-year rules for zones whose rules changed (`Time Zones\<zone>\Dynamic DST`: `FirstEntry`, `LastEntry`, a `TZI`
per year) and applies each year's own, the first year's before them and the last year's after, unless
`DynamicDaylightTimeDisabled` is set; local times do the same. US Eastern, for one, ran daylight time from the first
Sunday of April to the last of October until 2006: with only the current rules, a time in late March or the last
days of October 2006 would be an hour off.

**exFAT and macOS.** macOS writes the exFAT offset with its sign inverted, and shifts the stored local time to match,
so cdexp's UTC times for such files are right, but a Mac at UTC-04:00 records `+04:00`. A positive offset on an exFAT
volume may therefore be a Mac west of Greenwich (seen on macOS 27.0.1, which at UTC-07:00 records `+07:00`, and in
Mac-written evidence from 2012). The local clocks of `stat`, `ls --times` and the GUI take this into account: an
entry macOS evidently wrote (an AppleDouble `._` file, `.DS_Store`, `.Spotlight-V100`, `.fseventsd`, `.Trashes` and
the like) is shown at the corrected offset, saying so; any other entry on a volume where macOS wrote such files keeps
the offset as recorded, with a note giving the writer's clock had macOS written it too, except where the volume
itself answers: when other entries recorded the mirror offset (`-04:00` beside macOS's `+04:00`, as on NGDC's
usb-0716, where Windows and a Mac both ran at UTC-04:00), a `+04:00` entry is read as macOS's `-04:00`, its basis says
it is inferred from the volume and its note gives the other reading (a writer east of Greenwich), and the `-04:00`
entries, the other writer's, carry no macOS note. Otherwise a name is the only evidence used: macOS writes ordinary
files as well, which nothing in the entry tells apart. The GUI API (and so `find` through the MCP server) gives the corrected offsets as
`writer_utc_offsets`, beside `utc_offsets` as recorded, with the basis of each. `writer_offsets` gives every time's
writer offset normalised: macOS's sign put right where it is identified, the recorded offset otherwise, each with its
basis, so the Mac's +04:00 and Windows' -04:00 for one zone read alike. `writers` says it in one line per entry:
which times have their offset as recorded (a writer that does not invert it: Windows or Linux), which macOS set (it
wrote the entry, or inferred from the volume), and which have none, an inference by the offsets' signs: on the USB
case, `btime, mtime with the offset as recorded ...; atime by macOS, inferred from the volume`.

What that rests on (2026-11-12). On macOS 27.2.1 at UTC-08:00, a file created at 20:31:54 UTC is stored as 04:31:54
the next day with `+08:00`, and an access time set at 20:33:54 UTC as 04:33:54 `+08:00`: created, modified and
accessed times alike. For 2012's OS X, NGDC's usb-0716 has its own witness, the volume's Spotlight store, whose
dates are UTC: `VM.vmdk`, which the Mac made, is created 19:25:10 and modified 16:11:47 UTC there, and stored as
23:25:10 and 20:11:48 with `+04:00`. So cdexp's UTC for the created and modified times macOS wrote is right on both.
**Access times on that volume are not settled.** macOS does not keep access times on exFAT as files are read; an
access time it wrote alone (no created or modified time in the same minute) falls at 01:40 to 06:15 Eastern as cdexp
reads it, and three such are 4 hours 16 minutes before the files were created. Read 8 hours later they fall in
working hours and after the creation, but no second source confirms that, so they are left as stored and flagged
(`accessed before it was created`). Treat a Mac-written access time alone on an exFAT entry as weak evidence of when.

**A time before NTFS existed.** On NTFS, any time before 1993-07-27 (Windows NT 3.1, the first NTFS) is flagged
in `stat` (`! before NTFS existed ...`): such a time was cleared or forged, as a `$FILE_NAME` changed time of
1601-01-01 is, never one Windows wrote.

**A time before the created time.** An accessed or metadata-changed time earlier than the entry's own created time is
flagged (`! accessed before it was created ...` in `stat`, `flag` in the API, in orange in the GUI): a copy sets those
two times to the moment of copying, so such a time was carried over by a tool, set by hand, or written while a clock
was wrong. A modified time earlier than the created time is not flagged: copying a file keeps it, so it is the usual
mark of a copy. Times are compared at the access time's own resolution (a date on FAT, 2 seconds on exFAT), and on
exFAT only when both carry a UTC offset or neither does.

#### Transaction logs

Windows writes registry changes to a hive's transaction logs (`SYSTEM.LOG`, `.LOG1`, `.LOG2`) before the hive file,
so the newest data can be only in a log. cdexp replays the logs in memory (the evidence is never written):

- the old format (Windows XP to 8) only when the hive's last write did not finish (its two sequence numbers differ);
- the new format (Windows 8.1 and later) from the hive's secondary sequence number on, entry by entry, each only if
  both of its Marvin32 hashes check, stopping at the first that does not follow.

A note says when Windows would do otherwise as it loads the hive (checked on Windows 11): a hive whose sequence numbers
match is loaded without its logs, though cdexp applies the entries that follow it; one whose numbers differ is loaded
with the logs' entries even where they do not follow it. A dirty hive that no log completes is noted. Where the hive
already has all that such entries hold, the note says so, and which entries the logs do not have. A hive whose
base block is damaged is read with the copy its log starts with, as Windows does: the note names the hive that copy is
of, since nothing left in the hive can tie the log to it. Every analysis that reads the hive gives these notes on
damage, not only `reg`.

Log entries that do not continue the hive's sequence are reported, not applied. On a real Windows image (Magnet
Virtual Summit 2023, a dirty SYSTEM hive whose logs hold entries 3024 to 3059 against the hive's 2804), applying the
logs anyway would have made the hive's newest key 14 minutes older (17:14 to 17:00 UTC): the logs were older than the
hive, and replaying them would have rolled the registry back.

`reg --apply-unordered-logs` (the API's `out_of_sequence`) applies them anyway, from the first entry the logs hold, still
each only if its hashes check and stopping at the first that does not follow; the result says
`"out_of_sequence": true` and a note names the gap and says the keys shown are unverified and can be older than the
hive's own. It is a way to look at what the logs hold, in memory: nothing is written to the evidence, and the plain
reading stays the default.

> **Spoliation warning.** Forcing Windows to flush its registry before imaging (`RegFlushKey`, or
> `RegistryKey.Flush()` in .NET) writes to the system under examination: it changes the hives' log files and their
> times, adds NTFS `$LogFile` and `$UsnJrnl` records, and can make Windows write the hive files. It is a live-response
> choice, to record in your case notes, never something to do to a system you must preserve as found. cdexp itself
> never writes to evidence.

An earlier zone can survive the change. Windows rewrites a string value in place when the new one fits its data
cell, so a shorter zone name written over a longer one leaves the longer one's tail. `timezone` reads past each
zone name's end in its cell and reports such a remainder as `earlier`, with the zones of the same installation (its
SOFTWARE hive's `Time Zones` list) whose name has exactly that length and ending. On the Africa DFIR 2021 Windows 10
image, set to UTC, `TimeZoneKeyName`'s cell still ends "fic Standard Time": "UTC" was written over "Pacific Standard
Time" (UTC-08:00, daylight UTC-07:00), the only one of its zones that fits. A shorter remainder, or none, says
nothing about earlier zones: an equal or longer new name writes over the old one, or takes a new cell.

**The zone's history.** The System log's daily uptime events (EventLog 6013) name the zone in force each time
("480 Pacific Standard Time": its bias and standard name). `timezone` lists them as `history` lines, runs of one zone
in the order the events were logged (their record numbers: the clock that stamped them may have jumped), and an
`earlier` zone gets a `changed` line: between the last event naming it and the first naming another. On the Data
Leakage PC, record 521 names Pacific (stamped 2015-03-25 10:33 by the clock before setup set it back) and records
646-1464 Eastern. A run logged later than the next run's first record, though written before it, is marked out of
time order (`out_of_order`: that record's number): the clock was set back between them, so its times are not when the
zone was in force. Record 521 is: it is the earliest zone, not a brief change on 03-25. Only `timezone` reads the log
(a download on a remote disk); the zone of record does not.

### accounts

The local user accounts and groups of each Windows installation on a volume, decoded from its SAM hive.

```
cdexp accounts [-v LABEL] [--clock-corrected] [--json] DISK
```

`--clock-corrected` judges each finding's times, as [`usb`](#usb) does.

Hives are found as for [`timezone`](#timezone) (`.../System32/config/SAM` at any depth, Windows' own location
first), and their transaction logs are replayed the same way. For each account:

| Shown | Source |
|---|---|
| Name, RID, SID | The account's key under `SAM\Domains\Account\Users`, its V value, and the computer's SID at the end of `SAM\Domains\Account`'s V value |
| Last logon, password last set, account expiry, last failed logon, logon count, bad password count, flags (disabled, password not required, ...) | The F value |
| Full name, comments, profile path, home folder, logon script | The V value |
| Microsoft account, password hint | `InternetUserName` and `UserPasswordHint` (Windows 8 and later) |
| Groups | The local groups (`Builtin\Aliases`, `Account\Aliases`) whose C value lists the account's SID |
| When the name key was written | The account's subkey under `Users\Names`; often when the account was made |

The `Names` subkey and the V value both hold the account's name; when they differ (a renamed account, or an edited
hive) both are shown, with a note. **Password hashes are never read.** On the Windows 10 image of the Magnet
Virtual Summit 2023, the Microsoft account had no logon time or count in its F value; check the Security event log
for such accounts.

In `--json` (and the API's `found`), each Windows finding has `artifact` (the SAM hive), `machine_sid` and `users`;
each user `name`, `rid`, `sid`, `full_name`, `microsoft_account`, `flag_names`, `groups`, `last_logon`,
`logon_count`, `last_failed_logon`, `failed_logon_count`, `password_last_set`, `account_expires` and
`names_key_written`, with `notes`, and `error` where the hive could not be read.

#### Linux accounts

On a volume holding a Linux root (`/etc/passwd` or `/etc/shadow`), `accounts` also shows its accounts, after any
Windows ones:

| Shown | Source |
|---|---|
| Name, uid, gid and primary group, comment (GECOS), home, shell, whether the shell allows a login | `/etc/passwd` |
| Groups | `/etc/group`: the primary group, then every group that lists the account |
| Password: the hash algorithm, `locked`, `empty`; last change, must change, min, max, warn and inactive days, expiry | `/etc/shadow` (or a password field in `/etc/passwd` itself) |
| Sudo rules that apply: by name, `#uid`, `%group`, `%#gid`, `ALL` or a `User_Alias`, with file, line and NOPASSWD | `/etc/sudoers` and what it includes |
| Since the backup: `added`, or the fields changed (`shell`, `uid`, `home`, `password`, `password last changed`, ...), and the accounts and group memberships removed or added | `/etc/passwd-`, `/etc/shadow-`, `/etc/group-` |

**The hash and its salt are never output**, only what the password field's form says: the algorithm from its
`$id$` prefix (`1` md5crypt, `2a`/`2b`/`2y` bcrypt, `5` sha256crypt, `6` sha512crypt, `7` scrypt, `y` yescrypt,
`gy` gost-yescrypt; 13 characters with no prefix DES crypt), `locked` when it starts with `!` or `*` (`*` or `!`
alone: no password was ever set), and `empty` when the field is empty: an account that logs in with no password
where PAM allows it. Day fields are shown as dates (UTC); a last change of 0 means the password must be changed at the
next login. Sudoers' `#include`, `@include`, `#includedir` and `@includedir` are followed (as sudo does, an included
folder's names that end in `~` or hold a dot are skipped), at most 8 deep and 64 files; `Defaults` lines and
Host, Runas and Cmnd aliases are not interpreted. Lines that cannot be read, and shadow entries passwd does not
name, are listed as notes. In `--json` a Linux finding has `system` `linux`, `artifact` (`/etc/passwd`), `shadow`,
`sudoers` and `sudo_rules`, `sudo_unmatched` (the rules that name none of the accounts listed, with `file`, `line`, `who` and
`rule`: a group with no members, a removed account, or one of a directory service; null where the accounts or groups
were not all read), `sudoers_times` (each sudoers file's `path`, `modified` and `changed`, beside its
rules: a rule added moves them); each user `name`, `uid`, `gid`, `primary_group`, `gecos`, `home`, `shell`,
`login_shell` (whether its shell allows a login), `groups` (`membership_incomplete` where `/etc/group` was not
read), `password` (`source`, `set`, `algorithm`, `locked`, `empty`, and from shadow `last_change`, `must_change`,
`min_days`, `max_days`, `warn_days`, `inactive_days` and `expires`), `sudo` (each rule's `file`, `line`, `who`, `rule`
and `nopasswd`) and `since_backup`.

`/etc/passwd-`, `shadow-` and `group-` are the copies `useradd`, `usermod`, `userdel`, `passwd`, `groupadd`, `vipw`
and the like write of each file as it was before their change, so comparing them shows what the last such change
did. Each account gets `since_backup` (absent from the backup: `added`; else the fields changed, a password only as
`password`, never its hash), `packages_by_name` (the installed packages in dpkg's status whose name begins with the
account's: `mysql` has `mysql-server`; an empty list for none, null where the status was not read; a match by name,
an inference) and `home_exists` (on the OSDFCon webserver, `webmin` has no package but its home is there), and
`backup_values`, what each changed passwd field was in the backup (on the OSDFCon webserver, `mail`'s
`{"shell": "/usr/sbin/nologin"}`; never a password field, nor anything from shadow), and the finding a `backup` part: when the backup and passwd were last written, the
accounts the backup has and passwd does not (`removed`), and group changes (joined, left, a group added or removed).
A hand edit of `/etc/passwd` leaves the backup as it was, so the difference then spans more than one change; an edit
by a tool that writes no backup leaves no trace in it. On the OSDFCon webserver image, the system account `mail`
was given a password and `/bin/bash` and joined `sudo` between the backup (2019-10-05 11:06 UTC) and passwd
(11:14 UTC). An account whose line is out of the order the other accounts keep between the two files gets `line
moved (line N in the backup, line M now)` among its changes, and `line_moved` (`backup_line`, `line`); the backup part
counts them (`moved`). The tools rewrite a file in its order and append new accounts, so a moved line was moved by
hand; only the fewest accounts that explain the new order are named, so one added or removed above, which shifts
every later line, moves none. There, `php` went from line 29 up to line 12, among the system accounts. The `backup`
part's keys: `passwd` (the backup's path), `passwd_written`, `passwd_backup_written`, `shadow` and `group` (the backups
compared), the counts `added`, `changed` and `moved`, `removed` (the accounts), and `group_changes`: each `group` with
`change` (`added`, `removed` or `changed`), `gid`, and `members`, or `joined` and `left` (with `gid_was` where its gid
changed).

**The log lines of the changes.** Each Linux account is linked to the lines of `/var/log/auth.log` and `secure`
(rotated copies too, gzip, bzip2 and xz among them; other compressions are named as not read) that the account tools
wrote naming it: `useradd`, `usermod`, `userdel`, `groupadd`, `groupmod`, `groupdel`, `passwd`, `chpasswd`, `chage`,
`gpasswd`, `chfn`, `chsh`, `newusers`, and `sudo`'s line where it ran one of them (`by` says who). Each account's
`log_lines` gives the `file`, `line`, `time` (UTC; `time_local` and `year_from`, how the year was found, as
[`text-logs`](#text-logs) has them), `program`, `action`, the ids, home, shell or groups the line names, and `basis`,
why it is linked: the user name; the same uid, or another one (an earlier account of the name, or a forged line); the
uid only, under another name; within 60 s of the last write of `passwd`, `shadow`, `group` or `gshadow`; on the day
shadow gives for the last password change. At most 50 an account, the oldest and the newest (`log_lines_left_out`).
The accounts `passwd-` has and `passwd` does not (`removed`) and the group changes get theirs too.

`account_logs` has the `files` read (`path`, `lines`, `events`, `first`, `last`), `first` and `last` of them all,
`log_only` (accounts and groups the tools' lines name that `passwd` and `group` do not have now: added and removed
again, or renamed), `without_creation_line` (accounts no line creates: made at installation, before the logs begin, or
by hand) and `notes`: how far back the logs go, and when they do not reach the change the backup shows. A `log_note`
on an account says its password was last changed before the logs begin.

**A link, not proof.** Any program can write any tag (`logger -t useradd`), lines can be removed, logs are rotated
away, and a name or uid is used again. No line is shown as written: each entry is put together from the known fields, so
a password or hash on a command line is never repeated. A machine that logs only to systemd's journal has no such file
(a note says so; see [`systemd-journal`](#systemd-journal)). Feature `linux-account-logs`.

The logs are read up to 256 MiB decompressed in all, one file at most half of that, and wtmp's boot times (which date
syslog lines) from at most 50 files and 256 MiB; a note says what was left out. A log that cannot be read or dated is
named in a note and the others are still read; where the linking itself fails, the accounts are listed all the same.

**macOS.** On a Mac volume (its Data volume, or the whole system merged), the local directory, `/private/var/db/dslocal/nodes/Default`: each `users/NAME.plist` and `groups/NAME.plist`. For each account: its names, uid, primary group, real name, home, shell and GeneratedUID; whether it is hidden or disabled and holds a SecureToken; its creation time, last password change and failed logins (its `accountPolicyData`); the kinds of password hash it holds, from `authentication_authority` (the hash, `ShadowHashData`, is never read out); its password hint; and its groups as `id` gives them: the groups naming it or its GeneratedUID, its primary group, the built-in `everyone` and `localaccounts` (which name no one), and every group nesting one of those (`nestedgroups`). The people's accounts are shown; macOS's own (uid under 500 except root, or a name starting with `_`) are counted, and `--json` has them. A deleted record file in the local directory is named. Checked on a macOS 27.0.1 virtual Mac against `dscl` and `id`: every field, and the same 16 groups.
In `--json` a macOS finding has `system` `macos`, `artifact` (the local directory), `users`, `groups` and
`deleted_records`; each user `name`, `aliases`, `uid`, `gid`, `primary_group`, `real_name`, `home`, `shell`,
`generated_uid`, `service` (macOS's own), `hidden`, `disabled`, `secure_token`, `password_hashes`, `hint`, `created`,
`password_set`, `failed_logins`, `last_failed_login`, `groups`, `groups_direct`, `file` and `file_written`; each group
`name`, `gid`, `users`, `member_uids`, `other_users` and `other_users_count`, `other_member_uids_count`, `nested`,
`nested_unknown_count`, `generated_uid` and `file`.

### network

The computer's name, network adapters and remembered networks of each Windows installation on a volume, and a Linux
root's host name, configured interfaces and DHCP leases.

```
cdexp network [-v LABEL] [--clock-corrected] [--json] DISK
```

`--clock-corrected` judges each finding's times, as [`usb`](#usb) does.

Each FileZilla profile on the volume (a folder named `FileZilla`: Windows' `AppData/Roaming/FileZilla`, Linux and
macOS's `.config/filezilla`) is a finding of its own, `system` `file-transfer`: its `user`, the `servers` it connected
to (`recent`, recentservers.xml) and saved (`saved`, sitemanager.xml, with the Site Manager `folder` and `name`), each
with `host`, `port`, `protocol` (FTP, SFTP, FTPS...), `user`, `logon_type` in words and `password_stored`; and its
`tabs` when it last closed (filezilla.xml): `host`, `connected`, `remote_path` (decoded from FileZilla's form, kept as
`remote_path_raw` too) and `local_path`. A stored password's value is never given. On the Windows 10 image: John Doe's
recent server 192.168.1.20:21 (FTP, user kali, the password asked for), and a connected tab in /home/kali/Documents.

Its `queue` is what still waited to be transferred (queue.sqlite3): `transfers`, each with `host`, `port`, `protocol`,
`user`, `password_stored`, `source_file`, `target_file`, `local_path`, `remote_path`, `size`, `errors` and `flags` (as
written: which way a file goes is in them, not decoded), `count`, and `said`, the same in words. An empty queue is said
too: `ever` is SQLite's own count of the rows its table was given, null where there is none, as where no row ever was
(such a count can be deleted). `whole` is false where the table could not be read to its end: then nothing is said to be
empty. A queue says nothing of the transfers done. On the Windows 10 image it is empty, with no such count.

From the SYSTEM hive (in the control set `Select\Current` names): the computer name, the host name and domain, and
for each adapter under `Services\Tcpip\Parameters\Interfaces` its connection name (`Control\Network`), its DHCP
lease (address, mask, gateway, DNS servers, DHCP server, when the lease was obtained and when it ends, in UTC) or its
static addresses, and on Windows 10 and later the earlier networks kept in the adapter's subkeys. Adapters with an
address come first. From the SOFTWARE hive in the same folder, when there is one: each adapter's description
(`NetworkCards`) and the networks Windows Vista and later remembered (`NetworkList`): their names, wired or wireless,
public, private or domain, first and last connected, and the gateway MAC addresses seen. **NetworkList's dates are
local time**, as Windows writes them; [`timezone`](#timezone) gives the offset. On Windows XP, which has no
NetworkList, the wireless networks of Wireless Zero Configuration (`WZCSVC\Parameters\Interfaces\{GUID}`): each
preferred network (`Static#0000`, `Static#0001`, ...) with its SSID, the access point's MAC (BSSID) and the mode
(infrastructure, ad hoc or automatic), on the adapter of that GUID, and which one was last in use (`ActiveSettings`).

In `--json` (and the API's `found`), a Windows finding has `artifact` (the SYSTEM hive), `software` (the SOFTWARE
hive read beside it, or `software_error`), `computer_name`, `host_name`, `domain`, `control_set`, `adapters`,
`profiles` and `notes`. Each adapter: `guid`, `key`, `written`, `connection_name`, `description`, `has_address`,
`dhcp`, `addresses`, `subnet_masks`, `gateways`, `dns_servers`, `domain`, `dhcp_server`, `lease_obtained`,
`lease_expires` (UTC), `earlier_dhcp_address` where a static adapter kept one, `notes`, and `earlier_networks` (each
with `key`, `written` and the same address fields). Each profile: `source` (`NetworkList`, or `WZC` on XP), `name`,
`description`, `guid`, `key`, `written`, `type`, `category`, `created_local`, `last_connected_local` (local time)
and `signatures` (each `gateway_mac`, `dns_suffix`, `first_network` and `managed`); a WZC one `value`, `bssid`,
`mode` and `active`.

**Each MAC address** (an adapter's, a gateway's, an access point's) comes with what it says about itself, in
`mac_info`, `gateway_mac_info` or `bssid_info` in `--json`, and beside it in the text:

- **locally administered** (the second bit of its first octet): set by software, not assigned to a maker. Windows,
  macOS, iOS and Android give a random address per network for privacy; virtual machines and containers make their
  own. Such an address names **no vendor**, whatever its first three octets look like;
- **group** (multicast), and the broadcast address, name no vendor either;
- otherwise, **the vendor** its prefix was assigned to, from an OUI list: the IEEE's registry (`oui.txt` or
  `oui.csv`), Wireshark's `manuf` (its /28 and /36 blocks included) or nmap's `nmap-mac-prefixes`. cdexp ships none.
  It uses the file `CDEXP_OUI` names, else the first copy another tool installed (Linux's `hwdata` or `ieee-data`,
  Wireshark, nmap; their usual places on Linux, macOS with Homebrew, and Windows). `vendor_from` says which list,
  and which block, or why there is no vendor. A vendor is who the prefix was assigned to: a device can carry
  another maker's adapter, and software can set any address.
XP keeps no connection times or gateway MAC addresses there. The key (WEP key, protected key data) is never read.

```
  wireless network SpeedStream (WZC Static#0000, last in use): BSSID 00:c0:02:b9:00:78, infrastructure, on Wireless Network Connection; key written 2004-08-27T15:46:19Z
```

An adapter with no `DhcpIPAddress` and the DHCP server `255.255.255.255` never recorded a lease: on NIST's Hacking
Case both adapters are like that, and the laptop's address (192.168.1.111) is known only from Look@LAN's
`irunin.ini`, not from the registry.

**Linux.** A volume with a Linux root gives a finding of its own, from its files: the host name (`/etc/hostname`,
or `HOSTNAME=` in `/etc/sysconfig/network`, or `/etc/HOSTNAME`); the interfaces as configured, each with the file and
line it comes from: Debian's `/etc/network/interfaces` and `interfaces.d` (method, address, netmask, gateway, DNS,
and whether `auto` or `allow-hotplug` brings it up), Red Hat's `/etc/sysconfig/network-scripts/ifcfg-*`, and
NetworkManager's keyfiles in `/etc/NetworkManager/system-connections` (a Wi-Fi network's SSID). Settings are shown
by a list of the ones known to hold no key or password (addresses, names, methods, SSIDs); any other setting is named
with its value not shown, so a Wi-Fi key, a VPN secret or a MACsec key is never given. A hook's command (`up`,
`pre-up`, ...) is shown as written, each one when a hook is given more than once, as that is where a planted command
would be; hooks are kept whatever the number of settings, and a hook cut for its length (4,096 characters, 16 KiB
for one kind of hook) ends with a mark that says so. When a command names a key or a password by a word such as
key, pass, enc or auth (read as the shell reads it: quotes and backslashes out), the program of every command in it
is still shown (after `;`, `&&`, `|` and the like, and inside `$( )`), with the plain absolute paths among its
arguments, and the other arguments are withheld and counted: a planted command cannot hide itself by naming a key,
or behind a harmless first command. A setting whose name is not a setting's (anything but lower-case letters,
digits, `-` and `_`) is counted, not named, since a line broken oddly can put a key there. That check is a
word list, not a guarantee, so read the file itself (`cat`) for a hook's exact text; interface names by MAC from udev's `70-persistent-net.rules`; resolvers and search domain
from `/etc/resolv.conf`; and `/etc/hosts`. systemd-networkd's `.network` files are read too (the interface matched, DHCP or its addresses, gateway and DNS,
under the same rule for values). netplan's YAML and systemd-networkd's `.netdev` and `.link` files are named in a note, not
parsed. The configuration says what was to happen at boot. What addresses the machine had comes from the DHCP
client's leases: dhclient's lease files in `/var/lib/dhcp`, `/var/lib/dhclient` and `/var/lib/NetworkManager`, one
row per lease with its interface, address, mask, router, DNS, DHCP server, and renew, rebind and expire times (UTC,
as dhclient writes them, or its `epoch N` form); `start` is the expiry less the lease time, as the start itself is
not written. NetworkManager's own client's lease files (`internal-UUID-IFACE.lease`, `KEY=VALUE` lines) give one
lease each, with no times: the file's modified time is when it was written. A folder of more than 64 files is read
to 64, and a note says so. A
`resolv.conf` that is a symbolic link into `/run` is said, not followed: `/run` is made at boot and is not in a disk
image. On the OSDFCon 2019 web server: host name `VulnOSv2`, `eth0` on DHCP, and ten leases, one of 192.168.56.104 in
2016 and nine of 192.168.210.135 from 09:41 to 11:54 UTC on 2019-10-05, the day of the attack.

In `--json`, a Linux finding has `system` `linux`, `artifact`, `host_name` and `host_name_from` (the file), `interfaces`,
`interface_names` (udev's: each `name` and `mac`), `leases`, `lease_addresses` (every address leased, sorted),
`resolvers`, `search`, `hosts` (each `address`, `names` and `line`) and `notes`. Each interface: `name`, `source`
(file) and `line`, `family`, `method`, `options`, and where its file gives them `address`, `netmask`, `gateway`,
`dns`, `mac`, `at_boot`, `connection_type` and `ssid` (NetworkManager). Each lease: `source`, `interface`, `address`,
`netmask`, `routers`, `dns`, `domain`, `host_name`, `server`, `lease_seconds`, `start`, `renew`, `rebind` and
`expire` (a dhclient lease's other options are not kept).

**macOS.** From `/Library/Preferences/SystemConfiguration/preferences.plist`: the computer name and local host name, and each network service in the order macOS tries them, with its interface, IPv4 and IPv6 methods, manual addresses, router and DNS servers (a hidden service is marked so: System Settings does not list it); each interface's MAC address (`NetworkInterfaces.plist`); and the DHCP leases in `/private/var/db/dhcpclient/leases` (the address, when the lease began and for how long, the router's address and MAC). Checked on a macOS 27.0.1 virtual Mac against `scutil`, `networksetup` and `ipconfig getpacket`. And the remembered Wi-Fi networks: from `/Library/Preferences/com.apple.wifi.known-networks.plist` (macOS 11 and later), each network's name, security, when it was added and updated, when it was last joined by the user and by the system, when it last disconnected (and the reason number), when a captive portal's login page was last completed, the private MAC address this Mac used on it and since when, its marks (hidden, captive portal, auto-join off, public, moving, managed by MDM), and its access points, each with its channel, when it was last joined and, when macOS recorded it, where the Mac was (latitude, longitude, accuracy, time). A Passpoint (Hotspot 2.0) profile has no SSID: it is named by its display name and domain, with its realms. Also, for each network: its roaming profile, `JoinedBySystemAtWeek`, backhaul state, when its private address was evaluated, the configuration profile that installed it, macOS's network ID, the other networks at the same place (`CollocatedGroup`), the networks it is seamless with, and `UserPreferredNetworkNames` (each a name and a time). Each access point also gives its DHCP server and IPv4 and IPv6 network signatures. Every other key Apple's CoreWiFi names for a network record is listed by its own name with the value found, such as `ReceivedFromDeviceName` (the device the network was shared from), `RemovedAt`, `NetworkOfInterestHomeState` and `TotalNetworkUsage`. A list gives its first 20 items, and a dictionary (such as enterprise `EAPClientConfiguration`) gives only its key names. The older list's settings are shown too: whether macOS remembers joined networks, whether changes need an administrator, and the private address mode. Its private address keys are shown by size only, never their bytes. `/Library/Preferences/SystemConfiguration/com.apple.wifi.message-tracer.plist`, where a Mac has it, gives per network how many times the Mac joined, roamed and failed to join (limit `macos-wifi-counts-unchecked`). It keeps counts for networks the Mac has since forgotten. macOS 27 keeps only the first 16 and the last 8 bytes of a name over 24 bytes there, so such a name is shown as its start ` ... ` its end, marked `shortened by macOS` with its length; from the older `/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist` and its `.backup` copy, `KnownNetworks` with each network's place in `PreferredOrder` (`preferred #N`), when it was last connected or joined, and its access points, and the networks of each earlier version of that list kept in its `UpdateHistory` (archived when macOS upgraded the file), marked `from an earlier version of the list` with that version's number and when it was archived (the first 32 versions, sharing the file's caps). A name that is not UTF-8 is shown with its bytes in hex. A key the reader does not know is named on a `not read:` line. A network lists its first 100 access points, other access points and channels, and counts them all; one file lists 20,000 of them in all, and a record found under several keys is listed under each, its lists given with the first key only (a note says each). The names were checked on a real Mac running macOS 27.2.1 (`tools/mac-wifi-collector`): cdexp reads every network `networksetup -listpreferredwirelessnetworks` lists, byte for byte, and the one Passpoint profile it does not list. There macOS writes `Hidden` and a top-level `CaptiveProfile` where mac_apt documents `HiddenNetwork` and one in `__OSSpecific__`; both forms are read. No Apple tool shows the times, access points, places or private addresses, so they are read by key name and not checked, and a note says so (limit `macos-wifi-unchecked`). On the virtual Mac, which has no Wi-Fi, it reads the older list's 0 networks.

In `--json`, a macOS finding has `system` `macos`, `artifact`, `computer_name`, `local_host_name`, `host_name`,
`services`, `interfaces`, `leases`, `wifi`, `wifi_files`, `wifi_settings` (`present`, `size`,
`private_mac_rotation_key_time`, ...), `wifi_counts` (the message tracer's `file`, `counts`, `last_submitted`,
`pending`, ...) and `notes`. Each service: `id`, `name`, `device`, `type`, `hardware`, `hidden`, `ipv4`,
`ipv4_addresses`, `ipv4_masks`, `ipv4_router`, `ipv6`, `ipv6_addresses`, `dns` and `search`; each interface: `device`,
`mac`, `name`, `type`, `builtin` and `hidden`; each lease: `interface`, `address`, `start`, `length` (seconds),
`end`, `router`, `router_mac` and `file`. Each Wi-Fi network has `name` (or `ssid_hex`), `key`, `file`, `security`,
the times (`added`, `updated`, `last_connected`, `last_auto_join`, `last_manual_join`, `last_disconnect`, ...), the
marks (`hidden`, `captive`, `auto_join_disabled`, `public`, `moving`, `managed_by_mdm`, `passpoint`, ...), the private
address (`private_mac`, `private_mac_evaluated`, `private_mac_updated`), `access_points` (each `bssid`, `last_associated`,
`channel`, `channel_flags`, `latitude`, `longitude`, `location_accuracy`, `location_time`, `dhcp_server`,
`dhcpv6_server`, `ipv4_signature`, `ipv6_signature` and `awdl_time`)
and their count, `channels`, `collocated`, `seamless_ssids`, `other_bssids`, `user_preferred_names` and `realms`
with counts, `preferred` and `from_update_history` from the older list, `same_record_as`, `more` (CoreWiFi's other
keys by their own names) and `keys_not_read`.

### usb

The USB storage devices each Windows installation on a volume saw.

```
cdexp usb [-v LABEL] [--clock-corrected] [--json] DISK
```

`--clock-corrected` (NTFS) lists every time in the finding at its end, each once: whether Windows wrote it on a wrong clock,
the corrected or the estimated time where there is one, and the fields that hold it. In `--json` that is `clock_times`
(`fields`, `time`, `verdict`, `corrected`, `estimated`, `note`; the verdicts are [`clock-changes`](#clock-changes)'), and
the times themselves stay as recorded. A hive made elsewhere (a copied profile) keeps another computer's times. It reads
`clock-changes` first.

From the SYSTEM hive (the control set `Select\Current` names): each device under `Enum\USBSTOR` with its vendor,
product, revision and serial (an instance whose second character is `&` has a serial Windows made: the device has
none), its friendly name, its USB vendor and product IDs (`Enum\USB\VID_xxxx&PID_yyyy`), and the device property
times under `Properties\{83da6326-97a6-4088-9453-a1923f573b29}`: installed (0064), first installed (0065), and on
Windows 8 and later last arrival (0066) and last removal (0067). `MountedDevices`, each value decoded: a device path,
an MBR disk signature with the partition's byte offset, or a GPT partition GUID. From SOFTWARE, the volume labels and
serials ReadyBoost's `EMDMgmt` keeps. From every user's NTUSER.DAT (with several Windows installations on the volume,
each finding has the users of its own, and a note where whose a profile is cannot be told), the volumes (and shares) their Explorer mounted
(`MountPoints2`), with the key's last-written time and the drive letter where MountedDevices gives one. From
`Windows/inf/setupapi.dev.log`, the start of each device's first install section, in the machine's local time; where
there is none, Windows XP's `Windows/setupapi.log` (below).
From SOFTWARE's `Windows Portable Devices\Devices`, the names Windows showed: a volume's label with its device's
serial, and a phone or camera over MTP (which has no USBSTOR key) with its USB IDs, name and times from `Enum\USB`.

Each EMDMgmt volume is paired with a device where the registry allows it, and `paired_by` says how. Recorded: the
EMDMgmt key names the device. Likely, not proven: exactly one device's portable-device entry has the volume's label
(labels are not unique and can be changed, and a device whose entry is gone is not counted). Not proven: the
volume's key was written within 5 seconds of one device's install or arrival. Two devices with the label are listed
as `candidates`. A MountPoints2 key written within 5 seconds of the volume gives, not proven, its volume GUID, the
user, and from MountedDevices its drive letter and disk (an MBR disk's signature and partition offset);
`mount_paired_by` gives the gap. The device's own first sector, if it has that signature, confirms it. A volume left without a device says why (`unpaired`, and `not paired:` in the text): no label or no
portable-device entry with it (or several), no device installed or arriving within 5 seconds (with the nearest gap),
no MountPoints2 key within 5 seconds (or several), or MountedDevices naming no device for the volume mounted then.
A label more than one volume serial number has is flagged (`label_shared_with`, and a note): two volumes, or one
formatted again with its label (a new serial); on the Data Leakage PC, "IAMAN $_@" is 9E6A-5B82, then B4D8-5399.

Windows XP's `setupapi.log` is read from its documented format, checked on one real log (NIST CFReDS's Hacking Case,
91 finished installs). **That log has no USB storage device**, so those lines were tested only on made-up ones. A time is
taken only from a section (`[2004/08/19 22:35:04 672.4 Driver Install]`) that itself names the device instance.
`setupapi_first_install_local` is the start of the first section saying its install finished successfully. Where an
earlier section, or the only one, names an install of the device and does not say it finished,
`setupapi_unfinished_local` is its start and `setupapi_unfinished` says `error line` (the section has an `#E` line,
which need not be about this device) or `no success line`. Times are local, with no zone. XP can cap or trim the log,
so "first" means the first the log still holds, and a device with no time may still have been installed. Sections
that give only hardware IDs, and messages in a language other than English, are not matched.

Each `MountedDevices` value is tied to its device too, and `tied_by` says how, strongest first:

1. Recorded: the value names the USBSTOR device, or on Windows XP holds the device's `ParentIdPrefix` (read as
   practitioners document it; no Windows XP image with a USB device was there to check it on).
2. The disk examined itself: its MBR signature, or a partition's GPT GUID, read from the disk, is the value's.
   `this_disk_volume` names the volume, so no USB device is looked for. An EMDMgmt volume with the serial of one of the
   disk's own volumes is said to be that, as ReadyBoost lists fixed volumes too.
3. Not proven: a volume paired with a device was mounted from it, or a user's MountPoints2 key for it was written within
   5 seconds of an event of exactly one device (its install, its last arrival, or the last write of its USBSTOR key; not the SetupAPI logs'
   times, which are local with no zone).
   Every value with one MBR disk signature is the same disk, so what ties one ties them all. Several devices are
   listed as `candidates`.
4. Elimination, not proven: one disk and one device are left. The device is in `candidates`, never in
   `device_serial`, as a device whose key is gone is not counted.

An EMDMgmt volume left without a device takes its mount's (`paired_by` begins `signature, not proven`). Each mount point
has its `device_serial` and `tied_by`. Windows 10 names a volume of an MBR disk by the signature and the partition's
offset, `{b41f7a44-0000-0000-0000-300300000000}`: `volume_guid_is` says so, and the drive letter is matched by them.

Cheap devices share serial numbers, so a serial alone does not name a device where several have it. A record that names
one is matched by its class too (vendor, product and revision; `usbstor`), and gives its key as `device_key`. A record
nothing tells apart has no `device_key`: `device_candidates` lists the key of each device it may be, and a note names the
devices that share a serial. At most 8 are listed in this and in `candidates` and `usb_candidates`, and
`device_candidates_more`, `candidates_more` and `usb_candidates_more` count the rest. The USB IDs (`vid`, `pid`) are those of the `Enum\USB` key with the device's serial; where
several have it, the one with the device's `ContainerID`, which Windows 7 and later give to every key of one device, and
where that does not tell either, `usb_candidates` lists them. A `MountedDevices` value cdexp cannot decode (kind `unknown`) is never
taken for another value's volume.

A volume recorded by MBR disk signature is proven to be its device's by the signature in the device's own first sector
(bytes 440 to 443). On CFReDS's Data Leakage PC: two SanDisk Cruzer Fit sticks (4C530012450531101593 and
4C530012550531106501), the volumes "Authorized USB" (5C75-4D3E) and "IAMAN $_@" (9E6A-5B82, then B4D8-5399), and drive
E: (signature e221034c, partition at 64 KiB) mounted by the user informant; rm#2's own first sector holds that
signature, and its media serial is the second stick's. There `usb` pairs "Authorized USB" with the first stick and
the first "IAMAN $_@" with the second, by time (1.5 and 0.8 seconds from each one's first install), and gives
B4D8-5399 its mount: E:, signature e221034c, partition at 64 KiB, which is rm#2. The other signature, e22103d8, is
tied to the first stick: informant's MountPoints2 key for it was written 0.2 seconds from that stick's last USBSTOR key
write. Elimination then leaves e221034c to the second stick, as rm#2's own serial confirms. On the Africa DFIR 2021 Windows 10
desktop, the portable devices are "HACKPLANET" (the LGE USB Drive AA00000000000873), "USB STICK" (a SanDisk Cruzer
Blade) and "LG Q7", a phone over MTP (USB 1004:633E, serial LMQ725K2C1B72A).

In `--json` (and the API's `found`), a finding has `artifact` (the SYSTEM hive), `software` (or `software_error`),
`setupapi`, `control_set`, `devices`, `mounted`, `volume_names`, `portable_devices`, `mount_points` and `notes`.
Each device: `key`, `key_written`, `class`, `vendor`, `product`, `revision`, `vid`, `pid`, `serial`,
`serial_from_device`, `friendly_name`, `installed`, `first_installed`, `last_arrival`, `last_removal`,
`setupapi_first_install_local`, and where the log read is XP's also `setupapi_log` (`setupapi.log`),
`setupapi_unfinished_local` and `setupapi_unfinished` (`setupapi` names the log's path); `usb_candidates`. Each mounted value: `name`, `kind` (`mbr`, `gpt`, `device` or `unknown`),
`disk_signature`, `partition_offset`, `partition_guid`, `device`, `serial`, `usbstor`, `device_key`, `device_candidates`,
`volume_guid`, `drive_letter`, `device_serial`, `tied_by`, `candidates` and `this_disk_volume`. Each volume name:
`this_disk_volume`, `key`, `written`, `label`, `volume_serial`, `label_shared_with`, the pairing (`device_serial`, `device_key`, `device_candidates`, `usbstor`,
`paired_by`, `candidates`, `unpaired`, `friendly_name`, `first_installed`, `installed`) and the mount (`volume_guid`,
`drive_letter`, `disk_signature`, `partition_offset`, `mounted_by`, `mount_paired_by`). Each portable device: `key`,
`written`, `kind`, `friendly_name`, `device_description`, `device_serial`, `vid`, `pid`, `usb_key`, `usbstor`, `device_key`, `device_candidates` and
its times. Each mount point: `user`, `key`, `written`, `volume_guid`, `volume_guid_is`,
`share`, `drive_letter`, `device_serial`, `device_key`, `device_candidates` and `tied_by`.

**macOS.** macOS keeps no registry of the USB devices it saw. On a Mac volume with no Windows on it the command says so, and that the unified logs ([`unified-log`](#unified-log)) are where a device's arrival is recorded.

### system

The product, version, registered owner, install date, last shutdown and installed programs of each Windows
installation on a volume.

```
cdexp system [-v LABEL] [--clock-corrected] [--json] [--against LABEL] DISK
```

`--clock-corrected` judges each finding's times, as [`usb`](#usb) does.

`--against LABEL` compares the installed programs with another volume of the same disk, a shadow copy such as
`1@vss1` or the volume of an earlier image: the programs added, removed and changed between them, matched by their
Uninstall key's path (so a program updated in place is changed, not removed and added), each with its key and when it
was written; `programs_against` in `--json`. An installation whose SOFTWARE hive is not at the same path there is said. A key held by more than one
entry (Windows keeps subkey names unique whatever their case; a crafted hive need not) is never matched: every entry
under it is listed as NOT MATCHED (`duplicates`), so none is dropped. On NIST CFReDS's Data Leakage PC (`-v 1 --against 1@vss1`, the
shadow copy of 2015-03-25 14:57:27 UTC): Eraser 6.2 added, its key written four seconds after the shadow copy, and
iCloud removed.

From the SOFTWARE hive, `Microsoft\Windows NT\CurrentVersion`: `ProductName`, `CurrentVersion`, the build
(`CurrentBuildNumber`, else `CurrentBuild`; Windows XP's `CurrentBuild` reads "Obsolete data - do not use"), `UBR`,
the service pack (`CSDVersion`), `DisplayVersion` or `ReleaseId`, `EditionID`, `RegisteredOwner`,
`RegisteredOrganization`, `SystemRoot`, and the install date: `InstallDate` (seconds since 1970, UTC) and, on
Windows 10 and later, `InstallTime` (a FILETIME). **Windows 11 keeps the name Windows 10
in `ProductName`**: with build 22000 or later, `notes` says so. In `--json` (and the API's `found`) they are `product_name`,
`current_version`, `build`, `update_build`, `service_pack`, `display_version`, `edition`, `registered_owner`,
`registered_organization`, `system_root`, `install_date` and `install_time`, with `key` the key read; the last
shutdown is `shutdown_time` (`control_set`, `shutdown_key`), the last logon `last_logon`, the profiles `profiles`,
the programs `programs` and those with no display name counted in `programs_unnamed`; each finding's `artifact` is
the SOFTWARE hive, `location` where it lies (Windows' own place, or elsewhere), `system` the SYSTEM hive read beside
it, and `error` or `system_error` says what could not be read. A macOS finding has `system` `macos` (`product`,
`version`, `build`, `computer_name`, `setup_done`, `os_installs`, `last_user`); a Linux one `linux`, its fields as
below. **Windows 10 and later rewrite both at each feature update**, so
there they can be the last upgrade rather than the first installation. From the SYSTEM hive in the same folder, when
there is one: the last shutdown, `ShutdownTime` in `ControlSetNNN\Control\Windows` of the control set
`Select\Current` names. On an inner image (`inner:SOURCE#PATH`, a virtual disk inside another source) it is put
beside the virtual disk file's last-modified time on the host (`guest clock: +N s against the host`): a virtual disk is
last written as its guest shuts down, so the difference estimates how far the guest's clock was off where it logged
no correction (`clock-changes` gives the ones it logged). An anchor, not a measurement: a host that wrote the file
later (compacting it, copying it in place, merging a snapshot) makes the guest look behind, and a host time from a FAT
or exFAT volume or a ZIP member can be its writer's local clock. The last user to log on (`last_logon`): Vista and later's
`Microsoft\Windows\CurrentVersion\Authentication\LogonUI` (`LastLoggedOnUser`, with the SID and display name; the key
is written at each logon, so its time dates the last), or else XP's `Winlogon` `DefaultUserName` and
`DefaultDomainName` (the name the logon screen offers, which can be set by hand; the key's time is any change to
Winlogon). XP keeps no SID with the name: the ProfileList entry whose profile folder has the user's name gives it (none
when two do). On the CFReDS images: `.\informant` (Data Leakage PC, 2015-03-25 13:05:47 UTC) and
`N-1A9ODN6ZXK4LQ\Mr. Evil`, S-1-5-21-2000478354-688789844-1708537768-1003 (Hacking Case). With the SAM hive
beside it, the logon is set against the SAM's last logons (`last_logon.sam`: that user's own, and the account the SAM
has as the latest to log on), and a note says where they disagree: another account logged on later, or the same
account's SAM last logon far (over 60 s) from the LogonUI key's time. On the Data Leakage PC, LogonUI's key was
written at 13:05:47 and informant's SAM last logon is 14:45:59, 6,012 s later; Windows 10's agree within a second.
`profiles` lists each profile `Microsoft\Windows NT\CurrentVersion\ProfileList` keeps: its SID and folder, when it
was last loaded (`LocalProfileLoadTimeHigh`/`Low`: a logon) and unloaded (`LocalProfileUnloadTime...`: a logoff),
Windows 7 and later, the key's last-write time, and the SAM account of that SID (`user`; none: a domain account, which
the SAM does not hold, or one deleted). A `.bak` copy is a profile Windows could not load. The text lists the
non-service profiles, latest first; the JSON keeps LocalSystem, LocalService and NetworkService too (`service`). XP
keeps no load times: on the Hacking Case laptop Mr. Evil's key was written at 15:46:23, ten seconds before the last
shutdown. Then the installed programs, from `Microsoft\Windows\CurrentVersion\Uninstall` and, on 64-bit
Windows, `WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall` (marked `[32-bit]`): each subkey's `DisplayName`,
`DisplayVersion`, `Publisher`, `InstallDate` (as the installer wrote it: usually `YYYYMMDD`, sometimes not),
`InstallLocation`, the key's last-write time and its path, for [`reg`](#reg); the JSON adds its uninstaller's command
and icon (`uninstall_command`, `display_icon`). Subkeys with no `DisplayName` (updates,
components) are counted in a note, not listed, as Windows' own list leaves them out. At most 10,000 programs are
listed. Times are UTC.

On NIST's Hacking Case:

```
  product:         Microsoft Windows XP (version 5.1, build 2600)
  owner:           Greg Schardt, organization N/A
  installed:       2004-08-19T22:48:27Z (InstallDate)
  system root:     C:\WINDOWS
  values from:     Microsoft\Windows NT\CurrentVersion
  last shutdown:   2004-08-27T15:46:33Z (/WINDOWS/system32/config/system, ControlSet001\Control\Windows ShutdownTime)
  programs:        13 (Uninstall keys with a DisplayName)
```

**macOS.** From `/System/Library/CoreServices/SystemVersion.plist` (product, version, build), the computer and host names and the model in `/Library/Preferences/SystemConfiguration/preferences.plist`, when Setup Assistant finished (the birth time of `/private/var/db/.AppleSetupDone`, which it makes), each macOS install and update in `/Library/Receipts/InstallHistory.plist`, and the login window's last user. Installed programs are [`installs`](#installs)' (every install and package receipt). Checked on a macOS 27.0.1 virtual Mac against `sw_vers`, `scutil` and the file's own time. A Data volume alone has no SystemVersion.plist: the version is not known from it, and a note says so.

**Linux.** A root with `/etc/os-release` (or `/usr/lib/os-release`), `/etc/lsb-release`, `/etc/debian_version` or
`/etc/redhat-release` gives one finding (`system: linux`): the distribution (`name`, `id`, `version`, `version_id`,
`codename`, and `debian_version` and `redhat_release` as those files have them), the host name (`/etc/hostname`), the
zone (as [timezone](#timezone) reads it), each kernel installed (`/boot/vmlinuz-*` and the folders of
`/lib/modules`), each boot a kernel logged (`boots`: the `Linux version` line a boot writes at `0.000000` in
`/var/log/kern.log`, `syslog`, `messages` and `dmesg`, rotated and `.gz` copies too, with the kernel it ran; syslog's
time is the local clock without a year), and `install_clues`: the created and modified times of `/lost+found` (made
with the file system), `/var/log/installer`, `/etc/machine-id` (the first boot) and `/root/anaconda-ks.cfg`, each a
file's own time, which whoever controls the system can set. A journald-only system keeps its boots in
`/var/log/journal`: a note says so, and [`systemd-journal`](#systemd-journal) reads it. `cdexp packages` lists the packages. Feature `linux-system`.

### reg

A key of a registry hive file on the volume: its last-write time, subkeys and values, with the hive's transaction
logs replayed as above.

```
cdexp reg [-v LABEL] [--json] [--clock-corrected] [--segment NAME ...] [--apply-unordered-logs] DISK HIVE [KEY]
```

`--apply-unordered-logs` also applies transaction log entries that do not follow the hive's sequence number, shown
flagged as unverified (see [Transaction logs](#transaction-logs)); nothing is written to the evidence.

`--clock-corrected` (NTFS) says beside each key's time whether Windows wrote it on a wrong clock, by the rules `evtx
--clock-corrected` follows: `(corrected TIME: ...)` where a logged change set the clock right, else `(clock note N)`,
the notes listed below; a session with only an estimate gives `(estimated TIME, not corrected: clock note N)`. In
`--json`, `written_corrected` (as `written`, in ns), `clock_note` and `written_estimated` on the key and each
subkey, and `clock_corrected`, the counts. It reads `clock-changes` first, which takes up to some minutes. A hive made
elsewhere (Windows' installation image, a copied profile) keeps the key times another computer wrote. The API's registry
route takes it as `clock_corrected=1`.

`HIVE` is the hive file's path (`/Windows/System32/config/SYSTEM`, `/Users/NAME/NTUSER.DAT`); `KEY` uses
backslashes or slashes (`Select`, `ControlSet001/Control/TimeZoneInformation`); without it the root key is shown. A key
whose name holds `/` or `\\` (Java preferences write an upper-case letter as `/` and the letter: `/I/P/Scan`) is named
with `--segment`, once per key from the root, in place of KEY:
`cdexp reg DISK /Users/NAME/NTUSER.DAT --segment Software --segment JavaSoft --segment Prefs --segment /I/P/Scan`.
At or below a `JavaSoft\Prefs` key, each subkey and value also carries `java_name`, and each text value
`java_data`, where they differ from what is stored: the name and value as the Java program gave them (`feeder.ip/Range`
is `feeder.ipRange`; decoded as OpenJDK's `WindowsPreferences` does). `name` and `data` stay as the hive stores them,
and a name in Java's second encoding (`/!...`) is not decoded: a note counts those.
Strings and numbers are printed as they are, binary data as hex. The hive's records are parsed with **dissect.regf**;
names and values are decoded as Windows' registry API gives them, compared key by key on Windows 11
([research log 89](../research-log.md)):

- A string is UTF-16 up to its first NUL. What follows the NUL, half a surrogate pair (shown as `\uD83D`) and an odd
  last byte are not in the text: the line says so, and `--json` has the value's bytes in `data_hex` and the reason in
  `note`. A `REG_MULTI_SZ` keeps the empty strings between others, and one at its end
  (`PendingFileRenameOperations` marks a deletion so); more NULs than that at the end are said in `note`.
- Some programs write 8-bit text into a string value, which Windows then shows as other characters (`path` as `慰桴`).
  Here cdexp differs from Windows: text of 16 or more bytes that are all printable ASCII is read as 8-bit; from 8 bytes
  if its length is odd. (The NULs at the end are no part of the text, but count in the length; tabs and line ends are not
  printable ASCII here.) The note then says that it was stored as 8-bit text and what a Windows program reads. Any other
  value is what Windows shows, and from 4 bytes the note gives the 8-bit text that it "may be": two Chinese characters can
  be four ASCII letters. `reg`, the API and every analysis give the same reading, and `data_hex` has the bytes in both
  cases.
- The default values under `SAM\Domains\...\Aliases\Members` hold group numbers, with their count where the type goes, so
  one group's number says `REG_SZ` and is no text. A default value of that shape has a note with the numbers.
- A number whose size is not its type's (an empty `REG_DWORD`) is an error with its bytes, never 0.
- The key's default value has no name: it is shown as `(Default)`, with `"default": true` in `--json`. A value really
  named `(Default)` has no such mark, and its line says what it is.
- At most 10,000 subkeys and 10,000 values are listed; a note says when there are more.

A damaged hive gives what can be read, and notes count the rest: subkeys and values whose records are lost, counts that
do not agree with the lists (a count of 0 beside a list too), data shorter than its value says, cells marked free, a list that names another key's
subkey (a loop), a hive cut short, and pages in no valid hive bin. A subkey out of its list's order is listed with a
note: Windows 11 drops such a key as it loads the hive. A crafted key lists no more than the hive has room for. Where a key is not found, the message gives those notes too.

A name in KEY is matched as Windows matches it, ignoring case, by looking through the subkeys themselves (not the
list's hash or name hint, which a crafted or damaged hive can get wrong). Windows never writes two subkeys, or two
values, of one key whose names differ only in case; a crafted hive can. Each is then marked `(case duplicate)`
(`case_duplicate` in `--json`), a name given exactly opens that one, and a name that matches several only in
another case opens the first, with a note naming them all (`notes` in `--json`). Windows itself opens the first by
any of the names, and lists only it (checked on Windows 11, [research log 89](../research-log.md)); the note says
so when `reg` opens another. The analyses that read keys (`timezone`,
`accounts`, `network`, `system`, `usb`, `execution`, `tasks`, `shellbags`) take the first, as Windows does, and of
values whose names differ only in case read the first too, as Windows reads it, with a note naming the others.

### find

Find entries whose **name** (not path) matches a pattern, and NTFS alternate data streams whose
stream name matches it.

```
cdexp find [-v LABEL] [--no-deleted | --deleted-only] [--under PATH] [--kind KIND ...]
           [--exclude PATTERN ...] [--with WHAT ...] [--mode BITS] [--utc-offset OFFSET] [--type-mismatch]
           [--created-after TIME] [--created-before TIME] [--modified-after TIME] [--modified-before TIME]
           [--changed-after TIME] [--changed-before TIME] [--allocated] [--shared] [-o FILE]
           DISK PATTERN
```

| Option | Keeps |
|---|---|
| `--no-deleted` | Entries that are not deleted |
| `--deleted-only` | Deleted entries only |
| `--under PATH` | Entries inside the folder `PATH` (ignoring case on NTFS, FAT, exFAT and ReFS) |
| `--kind KIND` | Entries of this kind: `file`, `dir`, `symlink`, `junction` or `other` (repeatable) |
| `--exclude PATTERN` | Entries whose whole path does **not** match `PATTERN` (`*` and `?`, repeatable): `--exclude '/.Spotlight-V100*'` |
| `--type-mismatch` | Only files whose contents are not what their extension says: an Office document named `.jpg` or `.txt`, a picture named `.doc` (see [File types](#file-types)). Reads the first bytes of each file the other filters leave; each line ends with `[contents: TYPE]` |
| `--type WHAT` | Only files whose **contents** are of this type, whatever their name or extension (repeatable; commas between several, any of which will do): `image`, `audio`, `video`, `archive`, `zip-based` (a ZIP, and every format that is one: Office Open XML, OpenDocument, APK, JAR), `ole` (the OLE2 compound files), `office`, `document`, `executable`, `database`, `capture`, `text`; one format (`jpeg`, `png`, `gif`, `bmp`, `tiff`, `webp`, `heic`, `psd`, `pdf`, `rtf`, `word`, `excel`, `powerpoint`, `zip`, `sqlite`, `pst`, `msg`, `lnk`, `evtx`, `registry`, `apk`, `jar`, `plist`, `xml`); or a type exactly as cdexp names it (`"JPEG image"`). The types are those of [File types](#file-types). See [By type](#find-by-type) below |
| `--mode BITS` | Unix file systems (ext, XFS, Btrfs, HFS+, APFS and the others that keep a POSIX mode): entries with every one of these mode bits, by word (`setuid`, `setgid`, `sticky`, `world-writable`) or in octal (`4000`, `2000`, `0002`). Also the Rock Ridge tree of an ISO image. Refused on a file system that keeps no mode (NTFS, FAT, exFAT, ...). ext and XFS indexes built before 2026-12-06 kept no mode: they are built again once, on next use |
| `--utc-offset OFFSET` | exFAT: entries with a time (created, modified or accessed) recorded at this UTC offset: `+04:00`, `-0430`, `UTC-5`, `UTC`; or `none` for a time recorded without one |
| `--created-after TIME`, `--created-before TIME`, `--modified-after TIME`, `--modified-before TIME`, `--changed-after TIME`, `--changed-before TIME` | Entries created (modified; changed: the inode change time on ext, XFS, HFS+ and APFS, the MFT entry's modified time on NTFS, none on FAT) at or after, or before, an ISO 8601 time (UTC unless it gives an offset: `2012-07-10T16:00Z`); an entry without that time is left out. Applied as the index is read, before any limit. FAT times, and exFAT times recorded without an offset, are the writer's local time and are compared as if UTC (a note says so) |
| `-o`, `--output FILE` | Write the list to FILE instead of stdout: UTF-8 with LF line ends, the bytes cdexp printed, with `FILE.provenance.json` beside it. On Windows, use it rather than PowerShell's `>` or a pipe into a cmdlet, which corrupt names outside ASCII ([Installation](#installation)) |

#### Find by type

`--type` reads the start of each file the other filters leave (8 KiB; a few sectors more for an OLE2 file), so narrow
first where the volume is large: the name pattern, `--under`, `--kind`, `--exclude`, the times, `--with`, `--mode` and
`--utc-offset` are all applied before anything is read. At most 100,000 files are read in one search. A note on stderr
says how many were read and matched, how many are of no type cdexp knows, how many are empty, how many **could not be
read** (their type is not known: they are not shown, and are not thereby something else) and how many were not reached.
A deleted entry that matches is read where its data was, which may be another file's now; the note counts them. With
`--type-mismatch`, only the files of the type whose extension does not say so. Alternate data streams are not typed
(`stream contents` are not the file's). A ZIP-based type is told from the names in the file's first 8 KiB, so a
document whose parts are named later is `zip-based` but not `word`.

```sh
cdexp find web01 -v 1 "*" --under /Users --type image
cdexp find web01 -v 1 "*" --type zip-based --type-mismatch
```

`*` matches any run of characters and `?` matches one character. Other characters are literal.
Matching ignores case for ASCII letters (SQLite `LIKE`). Quote the pattern so your shell does not
expand it.

Output, sorted by path: `FLAGS SIZE PATH`, with the same flags as `ls -l`. Deleted entries end with
`  @N` so you can address them directly. `--allocated` adds `[allocated: SIZE]` to each file: the bytes its data
runs take on the volume (a sparse file's holes take none, a compressed file's runs are the compressed ones;
`unknown` for data kept in the file's own record, or a reader that gives no runs). `--shared` adds `[shared: SIZE
with PATH, ...]` to each file other live files share extents with (APFS clones, reflinks, hard links, cross-linked
FAT files): the bytes shared, counted once, and up to five of the others (`and N more`); `can be short` when more
than 100,000 overlapping extents were to be looked at. It needs the volume's extent table, which `owner` builds:
`find --shared` builds it first when it is not built (once per index; it reads every file's location). These are
the API's `allocated=1` and `shared=1`. A matching stream is printed as `PATH:STREAM` with the
stream's size, so `find web01 '*.dll'` also finds a DLL hidden in a directory stream such as
`/Windows/Tracing:test.dll`.

`--with WHAT` keeps only entries that have the given metadata; repeat it to require several. `truncated-times`
works on any file system; `mixed-utc-offsets` on exFAT; `ea` on NTFS, ext, XFS, Btrfs, F2FS and EROFS; `user-ea`, `acl` and `metacopy` on the same but NTFS;
the others on NTFS. Elsewhere they are refused, as an empty list would read as "no file here has one".
Use the pattern `'*'` to search the whole volume.

| `WHAT` | Entries with | On clean Windows Server 2016, 2019 and 2022 volumes |
|---|---|---|
| `ea` | Extended attributes. On ext, XFS, Btrfs, F2FS and EROFS see [below](#find-by-extended-attribute) | Thousands (Windows' own code integrity and kernel caches) |
| `unusual-ea` | An EA that Windows doesn't write itself (`$KERNEL.*` names count as Windows': only kernel mode can set them) | 0 |
| `txf` | A `$TXF_DATA` marker (Transactional NTFS) | 10 to 18 (the Credential Vault uses TxF) |
| `object-id` | An object ID | 6 to 17 |
| `dir-data` | A directory with an unnamed `$DATA` attribute (hidden data: NTFS never gives a directory one; see [cat](#cat)) | 0 |
| `recalled` | A deduplicated file written to since it was optimized: the chunk store keeps the ranges written as they were before (see [cat](#cat)) | 0 (no Data Deduplication) |
| `short-name` | An 8.3 short name | Most entries with long names |
| `odd-short-name` | A short name not derived from the long name | 0 to 3 (Edge installer renames) |
| `truncated-times` | `$SI` created, modified and accessed at whole seconds or milliseconds while changed is not: what `SetFileTime`-based timestomping tools leave | 134 to 216, nearly all under `/WindowsAzure` (the guest agent's extracted packages) |
| `user-ea` | ext, XFS, Btrfs, F2FS and EROFS: an extended attribute whose name begins with `user.` | (not NTFS) |
| `acl` | ext, XFS, Btrfs, F2FS and EROFS: an access or default ACL, which gives rights that the mode does not show | (not NTFS) |
| `metacopy` | ext, XFS, Btrfs, F2FS and EROFS: overlayfs's mark of a file that is [metadata only](#metadata-only), whether it has contents of its own or not | (not NTFS) |
| `compressed-end` | A file compressed by NTFS whose contents cdexp gave **wrong before 2026-12-28**: the last part still compressed, so its hash was wrong too. They are read right now. Use it to check an earlier report | not measured |
| `mac-hidden` | APFS and HFS+: the `hidden` flag, with which the Finder does not show the file | (not NTFS) |
| `mac-dataless` | APFS and HFS+: the `dataless` flag: the file's contents are in iCloud or another cloud service, and not on this disk | (not NTFS) |
| `mixed-utc-offsets` | exFAT: times recorded at different UTC offsets, or some with an offset and some without: the times were written by devices set to different zones, or by one whose setting changed | (not NTFS) |

`--with compressed-end` reads the MFT records of files whose size, or an alternate data stream's, is a whole number of clusters, and no
contents. It does not go by the attribute `compressed`, which can be cleared without changing the file ([the fault it is about](../findings/dissect-ntfs-compressed-end.md)). A note on stderr says how many entries were looked at.

```sh
cdexp find web01 -v 1 "*" --with compressed-end
```

#### Find by extended attribute

On ext, XFS, Btrfs, F2FS and EROFS, `--with ea`, `--with user-ea`, `--with acl` and `--with metacopy` read the inode of each entry that the other filters leave,
as it is now, and the block where its attributes are; no value is given. (On Btrfs the volume's folders are
read first, once.) Each line ends with `[attributes: NAMES]`. On a
system with SELinux nearly every file has the attribute `security.selinux`, so `ea` lists them all: `user-ea` is what
programs and people add. At most 256 MiB are read in one search. A note on stderr says how many entries were looked at,
how many have attributes that **could not be read whole** (they are not shown, and may have what was asked for), and how
many were not looked at. The end of a small file's contents that ext4 keeps in the inode is not counted as an attribute.

```sh
cdexp find web01 -v 1 "*" --with user-ea
cdexp find web01 -v 1 "*" --under /home --with acl
```

#### Metadata only

A container's files can be metadata only. Containers write to an upper layer over the layers of their image (overlayfs:
Docker's `overlay2/ID/diff`, Podman's `overlay/ID/diff`). With overlayfs's option `metacopy`, a change of a file's owner, mode
or times copies only those up: the file in the upper layer has its full size, no block of the disk, and the attribute
`trusted.overlay.metacopy` (or `user.overlay.metacopy`). Its contents are in a lower layer. On ext, XFS, Btrfs, F2FS and EROFS
`cat`, `cp`, `grep` and every hash refuse such a file and say so (before 2026-12-30 they gave zeros up to its size,
with no word: check an earlier report with `find --with metacopy`). The attribute alone refuses nothing, as anyone who can write to
the disk can set it: a file with any block, written or only reserved, or with contents in its inode, is read as before.

An image of composefs (Podman and bootable container systems can use it) is an EROFS volume, and all its files of more than 64 bytes
are metadata only: their contents are in a store of files beside it. `stat` shows which one in `trusted.overlay.redirect`.
Linux itself gives zeros for them where such an image is mounted alone.

Where a file has a size and no block, and its attributes cannot all be read, they can hold that mark: whether its contents are
elsewhere is not known. Such a file is refused too, and the message says so. No byte of the disk is recorded for it, so nothing is hidden.

#### UTC offsets of exFAT

**exFAT's UTC offsets.** exFAT records, with each time, the UTC offset of the device that wrote it, or no offset.
`stat` shows it beside each time (`written at UTC-04:00`); a time recorded without one is the writer's local time,
shown as if it were UTC. macOS writes the offset with its sign inverted (see [timezone](#timezone)), so a Mac at
UTC-04:00 shows as `UTC+04:00`.

```sh
cdexp find web01 "*.evtx"
cdexp find web01 "ConsoleHost_history.txt"
```

### stat

Show every indexed field of one entry.

On ext and XFS, a "not found" for the path of a deleted name that `ls` lists from its folder's directory blocks says
so: the name has no index entry, so it is not an absence. On ext the message names the inode to open it by (`@N`)
while that inode is still a deleted one, and otherwise says the inode is another file's now, or free; on
XFS, `xfs-deleted` reads the old blocks of the inode it named. `cat` and the other file commands say the same.

```
cdexp stat [-v LABEL] DISK PATH
```

Output is one `key  value` pair per line: `path`, `kind`, `size`, `ref`, `deleted`, `link` (symbolic
links only), then whichever timestamps are present (`created`, `modified`, `changed (metadata)`,
`accessed`, and on NTFS `$FILE_NAME created`, `modified`, `changed` and `accessed`), then one
`stream :NAME  SIZE` line per NTFS alternate data stream. For a file, `file type` says what its contents are and
`type mismatch` whether its extension says otherwise (see [File types](#file-types)). For a photo whose EXIF has
them, `GPS position` gives where it was taken (decimal degrees, with the map datum, altitude and GPS time) and
`taken (EXIF DateTimeOriginal)` when (see [exif](#exif)). For a `desktop.ini`, `shows its folder as` names each CLSID
in its `[.ShellClassInfo]` section (`Recycle Bin (CLSID {645ff040-...})`): what the file tells Explorer to show the
folder as. A Recycle Bin's own has that line; on any other folder it hides the folder's files from someone looking in
Explorer. Windows uses it only when the folder has the read-only or system attribute.

A folder on APFS can be `dataless` too: macOS lists such a folder of iCloud only when somebody opens it, so on the disk it can hold nothing, or
a part of its files. An empty listing of it does not show that the folder is empty. `ls` and `stat` of the folder say so, `tree` shows it with
`(not all on this disk)`, and `info`, the build of the index and an export's manifest say that there are such folders. What the disk does hold of
the folder is listed and read as usual. To index the volume again does not bring the other files back.
(Before release 0.1.1, cdexp gave no word of this.) The mark was set in a test image for this: no folder that iCloud itself emptied has been examined.

On APFS and HFS+, `owner` gives the numbers of the file's user and group (`uid 501, gid 20`; the first person made on a Mac
is 501), which [`accounts`](#accounts) names, and `flags` gives the file's flags, as `ls -lO` on a Mac does: `hidden` (the Finder does not show it),
`locked (uchg)`, `locked by the system (schg)`, `append-only`, `restricted (System Integrity Protection)`, `compressed` and others.
`dataless` means that the file's contents are not on this disk: macOS keeps the name and size of a file that is in iCloud
only. Where no block of the disk is recorded for such a file, `cat`, `cp` and every hash refuse it and say so. Anyone can hide a file with `chflags hidden`, and the flag is no evidence of who did so. `find --with mac-hidden` and
`find --with mac-dataless` list the files that have them. A file whose name begins with a full stop is hidden too, with no flag.

On ext2, ext3 and ext4, the inode is read for `owner` and `group` (the 32-bit uid and gid, `i_uid` with
`i_uid_high`, with the names `/etc/passwd` and `/etc/group` on the same volume give them), `mode` (as `ls -l` shows
it, the octal permissions with setuid, setgid and sticky, and the file type), `links`, and `deleted at` (the inode's
`i_dtime`, when set). For a deleted entry the inode is read as it is now, which may hold another file since.

On ReFS, `data` says why a file's bytes read as zeros where its data stream says so: every extent sparse or
unwritten, with no clusters behind its recorded size (a sparse file, or a write the volume never committed: a
Windows 11 Dev Drive volume detached before a flush kept every file's size and read them as zeros, their text in
free space), or a valid data length short of the size. A file whose data is allocated whole has no `data` line.

#### File types

Hiding a file under another extension (a Word document named `winter_storm.amr`, a spreadsheet named
`new_years_day.jpg`) keeps it from a casual look, and the mismatch is itself a finding. Cloud Disk Explorer reads a
file's first bytes and names the format from its signature (as each format's specification gives it), looking one
level into containers: a ZIP's first members name an Office Open XML document, workbook or presentation, an
OpenDocument file, a JAR or an APK; an OLE2 compound file's directory (followed through its FAT and DIFAT) names a
Word, Excel, PowerPoint, Outlook or Visio file of Office 97-2003; an MP4 or QuickTime file that begins with
`skip`, `free`, `wide`, `pnot` or `uuid` boxes is walked to its `ftyp` box, or in an old QuickTime movie with none, to
its `mdat` or `moov` (at most eight boxes; a bare `mdat` first is too weak a mark alone). Text is recognized as text: UTF-8, or
UTF-16 and UTF-32 with a byte order mark where what follows decodes. The extension is then
compared with what that format uses: a mismatch is reported only when the extension is one the format table knows
(`.jpg` holding a Word document, `.txt` holding a presentation), or when there is none and the format has one (a JPEG named `photo`; not a
program of Linux or a Mac, nor a registry hive); an unfamiliar extension, or contents no signature
fits, make no claim. `stat`, `find --type-mismatch`, `fat-orphans`, `udf-history` and the GUI API (`file_type`,
`type_mismatch`) use it. On CFReDS's Data Leakage rm#2 stick all 17 documents in the orphaned tree were named this way:
OLE2 and Office Open XML files under `.amr`, `.zip`, `.db`, `.7z`, `.jpg`, `.avi`, `.svg`, `.png`, `.one`, `.gif` and `.txt`.

Times are shown to 100 ns, the precision NTFS stores, and marked `(whole second)` or `(whole
millisecond)` when the digits below are zero. On NTFS, `time pattern` sorts the eight times into the
notation of Galhuber and Luh (ARES 2021), for example
`$FN.A = $FN.B = $FN.C = $FN.M = $SI.B < $SI.M = $SI.C < $SI.A`, with `≅` for times less than 2 ms
apart; compare it with the paper's table of patterns that normal operations leave. When the 8.3
name's `$FILE_NAME` copy holds other times than the long name's, they are shown as
`$FILE_NAME (8.3) ...`. See [findings/ntfs-timestamps-on-real-systems.md](../findings/ntfs-timestamps-on-real-systems.md)
for how often each of these occurs on clean Windows volumes. `ref` is the MFT segment or inode number, on exFAT the byte offset of the entry's File directory entry, on FAT that of its 8.3 directory entry.

On NTFS, `stat` also shows metadata that the native NT API sets and Explorer never shows, when
present:

| Field | Set by | Meaning |
|---|---|---|
| `owner`, `group` | `NtSetSecurityObject`, file creation | SIDs from the security descriptor in `$Secure`, with names for well-known SIDs |
| `8.3 short name` | NTFS, or `SetFileShortName` (`FileShortNameInformation`) | Marked `not derived from the long name` when it doesn't follow Windows' generation rules: left by a rename, or set by hand to hide behind another name |
| `object id`, `birth volume id`, `birth object id`, `domain id` | Distributed link tracking, `FSCTL_SET_OBJECT_ID` | Version 1 UUIDs show when and on which node (usually a MAC address) they were made; birth IDs survive copies to other machines |
| `extended attributes`, `EA NAME` | `NtSetEaFile`, the EaBuffer of `NtCreateFile` | Each EA's size, `NEED_EA` flag, what it is when Windows writes it itself, and a printable preview |
| `TxF` | Transactional NTFS (`CreateFileTransacted`) | The file took part in an NTFS transaction (`$TXF_DATA`) |

**`AppleDouble`: what macOS keeps in `._NAME` files.** FAT, exFAT, NTFS and network shares have no place for a Mac file's extended attributes,
Finder information and resource fork. macOS writes them in a second file, `._NAME`, in the same folder. In a ZIP file that a Mac made, it is in
`__MACOSX/`. `stat` finds this file and lists what it holds, for example the address that the file was downloaded from. `stat` on the `._` file
itself lists the same. A `._` file is an ordinary file: anyone can write one, and it stays when the file it is about is deleted elsewhere.

On the same volumes, macOS keeps two more things in another form, and `stat` shows them:

| Line | What it is |
|---|---|
| `name on a Mac` | The name as a Mac shows it. These file systems refuse some characters in a name (`" * : < > ? \ \|`, a space or a full stop at the end). macOS writes another character for each, U+F001 to U+F029, and `ls` shows these as `\uf022` |
| `link kept as a file` | Where a symbolic link leads. macOS keeps it as a file of 1,067 bytes that starts with `XSym`. Linux and Samba do the same on some shares |

On ext2, ext3, ext4, XFS, Btrfs, F2FS and EROFS, `stat` lists the entry's **extended attributes** (`cdexp/xattrs.py`), which `ls -l` on Linux
does not show, those that only root may list included. Each has its size, where it is kept, and what it says:

| Attribute | Why it matters | Shown as |
|---|---|---|
| `security.capability` | The program does what root may, with no setuid bit to be seen: `find --mode setuid` does not find it | As `getcap` writes it: `cap_setuid,cap_net_raw=ep` |
| `system.posix_acl_access`, `system.posix_acl_default` (ext), `trusted.SGI_ACL_FILE`, `trusted.SGI_ACL_DEFAULT` (XFS) | Users and groups that have rights the mode does not name | As `getfacl` writes it, with numbers: `user:1000:rw-` |
| `security.selinux` | The file's SELinux label | Its text |
| `user.*`, `trusted.*` and others | Whatever a program or person put there | The first 48 characters, others than printable ones as dots; the SHA-256 of a value over 4096 bytes |

A `not read` line says what could not be read, or does not fit: a block that is no attribute block, a value that is not
where its entry says, and on XFS attributes marked as not whole, whose names Linux does not show. At most 4096 attributes
and 32 MiB of their blocks are read. For a deleted entry the inode is read as it is now.

Two more NTFS fields come from the MFT record itself:

- `sequence`: the record's sequence number. NTFS raises it when it frees a record, so a file
  reference (segment and sequence) names one file, not whatever uses the record later. For a deleted
  entry, `stat` says whether the record is free (`the record is free; NTFS raised the sequence number
  when it was freed`) or already holds another file.
- `record slack`: the bytes between the record's end-of-attributes marker and its allocated size,
  when any are not zero, with the readable names in them. NTFS doesn't clear them when a record
  shrinks, so they keep fragments of earlier attributes: older names, or a directory's index entries
  from before it grew out of the record. On a clean Windows Server 2019 volume, 9.3% of records have
  some, nearly all with names. `cat --record-slack` writes the bytes.

```
path                /Users/alice/Downloads/invoice.pdf
kind                file
size                2201034
ref                 115912
deleted             False
created              2024-03-04T17:44:08.1416823Z
modified             2024-03-04T17:44:09.0221940Z
changed (metadata)   2024-03-04T17:44:09.0221940Z
accessed             2024-03-04T17:44:09.0221940Z
$FILE_NAME created   2024-03-04T17:44:08.1416823Z
$FILE_NAME modified  2024-03-04T17:44:08.1416823Z
$FILE_NAME changed   2024-03-04T17:44:08.1416823Z
$FILE_NAME accessed  2024-03-04T17:44:08.1416823Z
zone                 none: local times are not shown; set one with `cdexp zone web01 -v 1 ZONE`
time pattern         $FN.A = $FN.B = $FN.C = $FN.M = $SI.B < $SI.A = $SI.C = $SI.M
file type            PDF document
attributes           0x20 (archive)
stream :Zone.Identifier  26
```

For a deduplicated file (Windows Data Deduplication), `stat` names the chunk store and counts the chunks
(`deduplication  97 chunks in chunk store {GUID}`), and for one written to since it was optimized, gives the
byte ranges written since (`recalled  4096 bytes in 1 range(s), ...: 3145728-3149824`).

`PATH` cannot be a stream; `stat` the file to see its streams. Read raw attributes with `cat`, for
example `cat DISK 'PATH::$EA'` for the extended attributes as stored.

On ReFS, `stat` also shows the file ID as directory:file (`file id 0x702:0x2`; Windows' 128-bit ID has the directory in
its high 64 bits on ReFS 3.x and in its low 64 bits on 1.x) and, for a file whose
clusters other files also point at (a block clone, deduplication), `shared clusters N of M`.

### cat

Write a file's contents, or an NTFS alternate data stream, to stdout.

```
cdexp cat [-v LABEL] [--raw | --slack | --record-slack | --before-recall | --ea] DISK PATH
cdexp cat [-v LABEL] [--raw | --slack] DISK PATH:STREAM
cdexp cat [-v LABEL] [--offset N] [--length N | --tail N] DISK PATH[:STREAM]
```

`--offset` and `--length` (decimal, or hex with `0x`), or `--tail`, write only that range of the contents. It is read
from where it starts, a seek, not by reading the file from its beginning: over the network only the range (and its
read-ahead) is fetched. Not with `--slack` or `--record-slack`. A range ends where `cat` itself ends, at the end of
the data as read and not at the recorded size, so ranges joined are the whole file; `--tail` counts back from the
recorded size.

`--record-slack` writes the slack of the file's MFT record instead (see `stat`).

`--ea NAME` writes the value of one NTFS extended attribute, matched as NTFS matches names (ignoring case), and
puts its size and SHA-256 on stderr; `cat PATH::$EA` writes the whole raw list. `stat` lists each one with a preview
and its SHA-256, and the GUI's API gives the value whole, as hex (`value_hex`), up to 4 KiB.

On ext, XFS, Btrfs, F2FS and EROFS, `--ea NAME` writes the value of one extended attribute the same way, by its whole name as `stat` gives it
(`--ea user.note`, `--ea security.capability`; case counts there). A value that could not be read is an error that says why.

`cat 'DIR::$DATA'` writes a directory's unnamed `$DATA` attribute. NTFS never gives a directory one and
Windows never shows it, so anything there was most likely written by editing the MFT directly; `stat`, `find --with dir-data`
and `check-volume` point it out, and `cp`, `collect` and GUI exports copy it as `DIR[$DATA]`.

`--before-recall` writes a deduplicated file as it was before it was last written to. Writing to a deduplicated file
puts the new bytes in the file's own clusters and leaves the chunk store as it was, so the chunk store still holds the
earlier contents of the ranges written. `stat` lists those ranges, `find --with recalled` finds such files, and `cp`,
`collect` and GUI exports copy the earlier version next to the file as `NAME[before-recall]`. Other files are refused:
an ordinary file has no earlier version, and a deduplicated file not written to since has none either. On Windows Server
2012 R2, 2016, 2019, 2022 and 2025 test volumes the result matched the hash Windows gave the file before the write
([findings](../findings/data-deduplication.md#files-written-to-after-optimization)).

`--slack` writes only the file slack: the bytes from the end of the file to the end of its last
cluster (or of its allocation). Shrinking a file (`SetEndOfFile`, `FileEndOfFileInformation`) or
writing less than a cluster leaves older data there, which Windows never shows. Stderr says where it
lies: the file's end, its last sector's end (RAM slack, up to there, is what was written with the
file's last sector; `check-volume --ram-slack` looks at that part only) and its last cluster's end,
with the non-zero bytes in each part. The GUI's API gives the same as JSON in the slack download's
`X-Cdexp-Slack` header (`file_end`, `sector_size`, `sector_end`, `cluster_end`, `slack_bytes`,
`nonzero_count`, `ram_slack_bytes`, `ram_slack_nonzero`, `read_whole`). Resident, compressed, sparse
and encrypted streams have no plain slack and are refused.

Like Windows, `cat` returns zeros past an NTFS stream's valid data length (`stat` shows it when it
is below the size). `--raw` returns the clusters there as stored on disk instead. They often hold
a deleted file's data. See
[findings/stale-data-in-preallocated-space.md](../findings/stale-data-in-preallocated-space.md).

The bytes are written unchanged. Redirect them to a file or pipe them to another tool. Directories
are refused. The network statistics line goes to stderr.

```sh
cdexp cat web01 /Windows/System32/drivers/etc/hosts
cdexp cat web01 "/Users/alice/Downloads/invoice.pdf:Zone.Identifier"
cdexp cat web01 "@115912" > invoice.pdf
```

When some of the bytes written lie on sectors the image's acquisition could not read, stderr says how many and where
([Sectors nobody read](#the-manifest)): of the range, with `--offset`, `--length` or `--tail`. Not said of `--slack`,
`--record-slack` and `--ea`.

For evidence you intend to keep, use `cp`, which also records hashes.

### read

Write raw bytes at a byte offset of the disk, or of one volume, to stdout. Nothing is written to the evidence.

```
cdexp read [-v LABEL] [--hex | --fat-entries [--json]] DISK OFFSET [LENGTH]
```

Without `-v`, `OFFSET` counts from the start of the disk the image describes (a VHD's, VHDX's or E01's contents, not
the container file). With `-v LABEL` it counts from the volume's first byte, and an unlocked BitLocker or LUKS volume
is read decrypted; `LABEL` can be any label from `info`, or `at:OFFSET[:SIZE]`. `OFFSET` and `LENGTH` are bytes,
decimal or hex with `0x`; `LENGTH` defaults to 512. A read that reaches the end of the disk or volume stops there,
and says so on stderr.

On a terminal, or with `--hex`, the bytes are shown as a `hexdump -C` style dump: the offset (of the disk or volume),
16 bytes, and the printable ASCII characters, everything else as `.`. Raw bytes from the evidence are never written
to a terminal, where they could act as control sequences. Redirect or pipe the output to get the bytes.

```sh
cdexp read web01 0 512 --hex                 # the MBR
cdexp read web01 -v 1 0x0 0x200 > boot.bin    # the volume's boot sector
cdexp read web01 -v at:32256 1024 1024 --hex  # an ext superblock where the partition table lists nothing
```

`--fat-entries` decodes the bytes as FAT directory entries instead, 32 bytes each, with no file system needed: a
directory cluster found in unallocated space, a carved image, or a damaged volume (carving). Each slot gets a row
whatever its state: `live`, `deleted` (first byte E5), or `unused` (first byte 00, which ends a live directory, though
carved data past it can still be an old entry). For each 8.3 entry: the offset of its slot, attributes, first cluster,
size, modified and created times (the writer's wall clock: FAT keeps no zone), the 8.3 name, and the long name from
the long-name entries before it when their checksum matches. A deleted entry's lost first character comes back from
the long name, checked by the checksum, as in [Deleted FAT entries](#deleted-fat-entries); without one it is `?`. A
deleted entry whose cluster's high 16 bits are 0 is marked: Windows clears them on FAT32. Long-name entries that no 8.3
entry claims are a row of their own (`long name only`), runs of all-zero slots are one row (`empty`), and the bytes
left over past the last full slot are a `partial` row. A slot that breaks FAT's rules (attribute bits FAT does not
define, a character no 8.3 name may hold, a date or time out of range) is still decoded and shown, marked
`IMPLAUSIBLE` with the reasons: random data decodes into such rows too, so judge them by those reasons, not by the
fact that a row exists. `--json` prints one object per row. At most 2 MiB (65536 entries) are decoded at a time.

```sh
cdexp read usb -v 0 0x1a2000 4096 --fat-entries          # one 4 KiB cluster of a FAT32 volume
```

### recycle-bin

List what the Recycle Bin's own records say was deleted: the original path, when (UTC), the size, and whether the
item is still kept beside the record.

```
cdexp recycle-bin [-v LABEL] [--contents-info] [--format csv|json] [-o FILE] DISK [PATH ...]
```

It reads every record file the index has, live or deleted: Windows XP and earlier's `INFO2` (one per user folder,
`RECYCLER\<SID>\INFO2`, or `RECYCLED\INFO2` on FAT), and Windows Vista and later's `$I` files (one per item,
`$Recycle.Bin\<SID>\$I...`, or `$RECYCLE.BIN\$I...` on a removable drive). Each row: `original_path`, `deleted`,
`size`, `format` (`INFO2 v5`, `$I v1` to Windows 8.1, `$I v2` from Windows 10), `user` (the SID folder; none on a
removable drive or XP's FAT, where the row's note says the account is not recorded on the volume and where it may
be found: the computer that deleted it, whose drive letter `original_path` gives), `record` and `drive` (INFO2), `purged` (INFO2: restored or emptied since, its path's first byte
zeroed; the UTF-16 copy of the path still names it; a `$I` record keeps no such flag, so for it `purged` is whether
its `$R` contents are no longer a live file or folder on the volume, and its note says so), `removed` and
`removed_how` (when an item whose contents are gone left the bin, which no record file keeps: on NTFS, from the
change journal while it still holds the record, read once and only when some item's contents are gone. Purged is the
contents' `FILE_DELETE`, the bin emptied or the item deleted from it; restored, or moved out, is their rename out of
the bin, and `removed_how` names where to. A `$I` item found restored this way has `purged` false, which the missing
`$R` alone had made true; an INFO2 item keeps its own flag. Empty when the journal no longer holds the record, or the
volume has none, which a note says. In the same pass, `other_names`: the names the item's file had outside the
bin while it lay there (a hard link), each with when it was last seen, from the journal's paths at that time, and a
note saying so: such an item was not wholly recycled, and that name's own end is in `journal --lifecycles`. On the Data
Leakage PC, 9 of the 16 items (eight sample pictures and the IE 11 installer, recycled from Burn\Burn on
2015-03-24) also stood in Desktop\temp, where a wiper renamed each 7 or 8 times at 15:13:39 the next day, a minute
before the bin was emptied (the MCP server's round r1205). On the Data Leakage PC all 16 items show one emptying of the bin, 2015-03-25T15:14:45.00 to .13Z, which matches the case's published timeline (the cdexp MCP server's run)), `contents` (where the item itself is: `Dc1.exe` beside an
INFO2, `$R...` beside a `$I`) and `contents_kind` (`file`, `dir`, `file (deleted)`, or `not on the volume`),
`record_file` and whether it is deleted. On NTFS, an item not on the volume is looked for in the volume's shadow
copies (up to 16), and `contents_kind` names those that hold it and what it is there: `not on the volume; in shadow
copy 1@vss1:/$Recycle.Bin/S-1-5-21-.../$R55Z163 (a folder) (read it with -v LABEL@vssN)`, the copy's label and the
path in it; read it with `-v 1@vss1` (the live volume does not have it, so `find` there finds nothing). A `$I` record does not say whether the item was a folder, and a
folder's `size` is that of everything in it. Records (`$I`, `INFO2`) the volume no longer has but a shadow copy does
are listed too, after the volume's: `record_file` is `LABEL@vssN:/path`, and a note says so. A record file that cannot be read is named in the notes.

`--contents-info` reads each item's contents, a live file on the volume or else the first shadow copy that holds
them, for `contents_type` (what the bytes are, as `file-types` gives it), `contents_type_mismatch` (when the original
name's extension does not fit them: a `.doc` that is a JPEG), `contents_sha256` and `contents_read_from` (`the
volume`, or the shadow copy's label). A folder's `contents_type` is `folder`, not hashed. Without the option these are
empty, and nothing beyond the records is read. On the Hacking Case it types and hashes Mr. Evil's four installers
(Windows executables) from the volume.

`folder_was_empty` says whether a recycled folder was empty when it was deleted, for a folder that is empty now or gone
as much as for one that holds files. It starts with `no`, `yes` or `cannot be told`, and gives the basis:

- `no`: it holds files now or in a shadow copy; its `$I` record gives a size above 0 (the size of everything in it);
  the change journal has files deleted from it, or moved out of it, after it was recycled and not put there after; or
  `$LogFile` has such an entry taken out of its index.
- `yes`: only from the change journal. It must have the folder's move into the bin, and nothing taken out of it from
  then to the folder's own deletion, or, for a folder still there and empty, to the journal's end.
- `cannot be told`: with what there is. A `$I` size of 0 alone does not say it, as empty files and folders have no
  bytes. Names the folder held at some time (its index's slack, deleted files' records) are given, but not when they
  left it. `$LogFile` never gives a `yes`: its older records have gaps.

The work has limits, and an answer that one of them leaves open is `cannot be told`, with which one: 10,000 recycled
folders and 200,000 files in them followed in the journal, a `$LogFile` of 128 MiB, and 4 MiB of one folder's index.

It is empty for a file, and for an item nothing on the volume says was a folder. The journal is read a second time
only for a folder the sizes and contents do not settle. On the Data Leakage PC all five recycled folders are `no` by
their sizes. With the sizes and shadow copies set aside, the journal alone gives `no` for the four recorded on the
volume, naming 2, 4, 6 and 3 files. No image tested has a folder that was empty when recycled, so `yes` rests on
built records.

An item Windows 10 or later deleted from the bin is `purged`, though the journal has it first as a rename into
`$Extend\$Deleted` (that read as moved out of the bin before 2026-12-23).

A recycled folder's row gives `members`, its files on the volume (each `path` within the folder and `size`, at
most 100), and `members_total`, how many there are; null for a file, or a folder not on the volume.

`PATH` reads record files anywhere instead: a `$I` or `INFO2` file copied out of a bin or carved and saved, or a
folder for every `INFO2` and `$I` file under it. A file named directly is read whatever its name: by its name if it
is `INFO2` or `$I...`, otherwise as a `$I` file and then as `INFO2` (a note says when it is neither). A record outside
a Recycle Bin folder has no `user`, and its note says so; `contents` is the `$R` file beside it (none for a renamed
`$I` file, whose name no longer gives the `$R` one). With `PATH`, the shadow copies' own records are not listed.

Verified on the Hacking Case's XP `INFO2` (four records, `Dc1.exe` to `Dc4.exe`), the 2012 NGDC usb-0716 drive's
Windows 7 `$I` files (a document and a folder) and `$I` version 2 files Windows 11 wrote, with their deletion times
within 0.11 s after the moment of each delete.

### tasks

Scheduled tasks: every task's XML file (`/Windows/System32/Tasks`) and the Task Scheduler's registry copy of it
(`TaskCache` in each SOFTWARE hive), side by side, with where they disagree.

```
cdexp tasks [-v LABEL] [--clock-corrected] [--format csv|json] [-o FILE] DISK
```

`--clock-corrected` (NTFS) adds `time_corrected`, `clock_note` and `time_estimated`, as [`browser-history`](#browser-history)
does, for `last_run`, `tree_written` and `stored`. `registration_date` and the triggers' times are the task's own text. It reads `clock-changes` first.

One row per task the files or the registry know: `path`, what its file says (`author`, `registration_date`, `user`,
`run_level`, `enabled`, `hidden_setting`, `triggers` by kind, `actions`: each program with its arguments, or a COM
handler), what the registry keeps (`last_run` and `last_result`, `stored`, `guid`, `tree_written`: when its Tree key
was last written), `xml_file` (the task's XML file) and `software_hive` (the SOFTWARE hive its registry row came
from), `hidden` and `xml_changed` (true or false; `xml_changed` empty when not compared), and these findings, each in
`note`:

- **hidden**: its Tree entry has no `SD` value, so `schtasks` and the Task Scheduler do not list it (the "Tarrask"
  technique deletes it).
- **removed**: a Tree entry whose task is gone; the task's name and `tree_written` are left.
- **xml_changed**: the file no longer matches the SHA-256 the Task Scheduler stored of it: edited after it was
  registered. The hash (of the file without its byte-order mark) was checked on Windows 11 only; when no task's file
  matches (three or more compared), a note says this Windows may hash another way and not to read it as editing.
- a task registered without its file, or a file never registered.

Checked on a Windows 11 (build 26200) VM, against Windows' own `Get-ScheduledTask` and `Get-ScheduledTaskInfo`: all 276
tasks found, their actions the same, and the last run the same for 274 (the other two Windows shows as never run, its
1999-11-30 placeholder, though the registry keeps a 2025 time); `last_result` matches Windows' except that a task never
run is 0x00000000 here and 0x00041303 there. The stored hash matched the file for all 276. The VM held 34 removed
tasks' names (left by Windows updates) and no hidden task; `stored` is a time Windows does not show, read as when the
machine first stored the task (the same moment for every built-in one).

### unified-log

macOS unified logs (macOS 10.12 and later): every event of the `.tracev3` files, as `log show` prints it. Open the
Data volume, or macOS as it boots.

```
cdexp unified-log [-v LABEL] [--path FOLDER] [--after TIME] [--before TIME] [--fast] [--grep REGEX] [--process TEXT]
                  [--subsystem NAME] [--kind KIND]... [--level LEVEL]... [--format csv|json] [-o FILE] DISK
```

It reads `/private/var/db/diagnostics` (Persist, Special, Signpost, HighVolume and the live file, with the
`timesync` records that turn their Mach times into UTC) and the format strings in `/private/var/db/uuidtext`, or a
`.logarchive` folder given with `--path` (which carries its own). One row per event: `time` (UTC), `kind` (`log`,
`activity`, `signpost`, `statedump`, `simpledump`, `loss`), `level` (Default, Info, Debug, Error, Fault), `process`
and `pid`, `euid`, `subsystem`, `category`, `message`, `sender` (the library that logged it), `thread`,
`activity` and `parent`, the signpost's `signpost_name`, `signpost_type`, `signpost_scope` and `signpost_id`, the
`format` string, the `boot` and the `file`. The filters are applied to each event as it is read, by its own time.
An event with no time (its boot has no `timesync` record) is not shown in a time window: a note counts those.
Reading all of a VM's 450 MB of logs takes about 6 minutes. With `--fast` and a time window, the parts of the logs
their catalogs date wholly outside the window are not even decompressed (that 25-second window in 6 s, the same
events). That trusts the catalogs' dates, which anyone who edits a file can change, so it is not the default: each
file's note says how many parts were skipped, and a catalog whose dates do not match the parts that follow it is
not used to skip any. Rows come in each file's order (Persist, Special,
Signpost, HighVolume, then the live file), not merged by time as `log show` does.

The format was read from Joachim Metz's dtformats and Mandiant's macos-UnifiedLogs (documentation; no code copied)
and checked against `log show` on the archive macOS 27.0.1 itself collected (`log collect`) from a VM: every event of
two minutes on different days and boots, 70,000 events of every kind, with the same message, process, sender,
subsystem, category, pid, uid, level, activity and signpost fields; times within 1.2 µs. Things that differ:

- macOS 27 compresses the logs with LZBITMAP version 12, which cdexp reads (its own decoder; checked against
  libcompression on every chunk of the VM's logs).
- A value is shown with Apple's decoders as far as cdexp knows them (`network:tcp_flags`, mDNSResponder's `mdns:`
  and `mdnsresponder:` family, `mask.hash`, `location:escape_only`, `bytes`, `BOOL`, `uuid_t`, signpost metadata,
  ...); a value no decoder covers is shown as its number, not a guessed name.
- State dumps of a library's own structures (location's) are listed as not decoded.
- A message whose format string is in a uuidtext or dsc file not on the volume has no text; the notes name them.

**A damaged or cut log** gives every event that can still be read, and a note says where the damage is. A log cut short
gives the events up to the cut (an event cut in the middle says `<cut short in the file>`). Past a damaged place reading
goes on at the next chunk, found by its tag, and the note says so. A catalog names the processes of the events after
it: where one is damaged or lost, a process is taken from the catalog before by its unique ID, without `subsystem`,
`category` or `euid`, which can differ between two; a process that one does not hold is left empty. The format has no
checksum, so damage inside an event's text cannot be seen. Limits, each far above real logs and said when reached: 64 MiB
for one chunkset (64 KiB at most in the logs measured), 2 GiB decompressed for one file (58 MiB).

### spotlight

macOS Spotlight's stores: the metadata Spotlight indexed for each file, kept after the file is deleted. Open the Data
volume (or an external drive's volume).

```
cdexp spotlight [-v LABEL] [--deleted-only] [--grep TEXT] [--attributes] [--format csv|json] [-o FILE] DISK
```

It reads every `store.db` (and its `.store.db` copy, for the items only there) on the volume, with the `dbStr-N.map`
tables beside it. One row per item: its `scope` (what the store indexes), `path` (built from the store's own parent
IDs and names), `name`, `on_volume`, `id` and `parent_id`, `kind`, `content_type`, `app` and `url` (for app
content), `created`, `modified`, `added`, `last_used`, `use_count`, `used_dates`, `downloaded`, `where_froms`,
`size`, `owner_uid`, and `updated` (when Spotlight last indexed the item; its values are as they were then).
`--attributes` adds every value Spotlight kept, as JSON; `--deleted-only` keeps the items whose file is gone;
`--grep` the paths holding a text.

- **This volume's store** (`/.Spotlight-V100/Store-V2/UUID`): an item's ID is its file's inode, so `on_volume` says
  whether it is still there (`live`; `missing`: no live file has the inode, deleted; `renamed`: the inode has another
  name). A deleted file keeps its path,
  dates, kind and download source here.
- **The boot and Preboot volumes' stores** (macOS 27 keeps them in `/private/var/db/Spotlight-V100`): items of
  those volumes, whose IDs on the sealed system volume are not inodes; no paths.
- **App content** (CoreSpotlight, `index.spotlightV3` in a user's `Library/Metadata/CoreSpotlight` and app data
  such as a Photos library): items apps gave Spotlight (reminders, settings, help pages), with the `app` that did.

Checked on the cdexp-macOS VM (macOS 27.0.1): its Data volume's store held 3,709 items. For all 3,630 whose ID was an
inode on the volume, the volume's name for that inode was the item's name; 3,601 paths were the same; every
creation date was the inode's to the millisecond (modification dates for 3,528; the others had changed since). 78
items were deleted files, each with its path. Its two Safari downloads' `where_froms` were the same as their
`kMDItemWhereFroms` attributes. The VM's stores are LZ4-compressed, with chunks that refer back into the chunk before
(read by cdexp's own LZ4 decoder); the older layout with the tables inside `store.db`, LZFSE and zlib blocks were not
seen. A compressed LZFSE block is noted, not read (no decoder at hand limits its output); version 1 stores (before
macOS 10.13) are not read. A store is read to 1 GiB decompressed and 10,000,000 items, and paths to 4,096 characters.

Columns not named above: `note`.

### ds-store

macOS `.DS_Store` files: what the Finder recorded about each folder's items. Names of items since deleted, moved or
renamed are often only here. Works on any volume a Mac wrote to, USB sticks and network shares included.

```
cdexp ds-store [-v LABEL] [--under FOLDER] [--records] [--format csv|json] [-o FILE] DISK
```

One row per item of each `.DS_Store` (`--under` keeps those under a folder), with `source` (the `.DS_Store` file),
`source_modified` (its modification time) and `note`: its `folder` and `name`, `in_folder`
(whether an item of that name is in the folder now: false for one deleted, moved or renamed since), `modified` (the
item's modification time when the Finder recorded it), `physical_size` and `logical_size`, `icon_location`, the
Finder `comment`, and in a volume's `.Trashes` the trashed item's `put_back_name` and `put_back_folder` (its
original name and folder). `other` lists the item's other record codes (view settings and the like); `.` is the
folder itself. `--records` gives one row per record instead: its `code`, `meaning`, `type`, `value` and `offset`.

Earlier copies of records are left in a `.DS_Store`'s unused space (past a node's last record, and in its root and
DSDB blocks). Those that differ from the live records are listed with `state` `earlier copy`.

Checked on the 225 `.DS_Store` files of a macOS 27 Mac: every record tree held the record count its header gave
(4,451 records); 71 names were of items no longer in their folders; `modD` matched the item's modification time
within a second for 304 of the 633 items still there (the others had changed since). Their unused space held 534
more records, 527 copies of live ones and 7 earlier view settings; free blocks were zeros. On the cdexp-macOS VM,
`/Applications/.DS_Store` names `/Calculator.app`, a path rather than a name (`in_folder` is left empty for those):
most likely the system volume's app, which the Finder shows in Applications. No independent reader was run beside
it; the comment and put-back codes were not on the VM.

### recent

macOS recent items: the lists each user's Mac keeps of recently used apps, documents, servers and folders. Open the
Data volume, or macOS as it boots.

```
cdexp recent [-v LABEL] [--format csv|json] [-o FILE] DISK
```

One row per item, for each user (and root):

- the shared file lists in `~/Library/Application Support/com.apple.sharedfilelist` (`.sfl2`, `.sfl3`, `.sfl4` on
  macOS 27): `RecentApplications`, `RecentDocuments`, `RecentServers` and `RecentHosts` (the Apple menu's Recent
  Items), `ApplicationRecentDocuments: BUNDLE-ID` (an app's File > Open Recent), `FavoriteVolumes` and
  `FavoriteItems` (the Finder sidebar) and `ProjectsItems` (the Finder's tags);
- the Finder's `Recent Folders` (Go menu) and its Go to Folder history, from `com.apple.finder.plist`.

`position` 0 is the most recently used. Each item's bookmark is read without resolving it, so it says where the
item was when it was added: `target` (the path), `target_created`, `volume_name`, `volume_uuid` and `file_id` (the
inode), or a `url` for one that is not a file (AirDrop, a Finder tag, a server). Items have no time of their own;
`list_modified` is when the list's file last changed; `hidden` and `pinned` are the item's flags, `source` the list
file, and `note` what reading the bookmark said. The sidebar's `FavoriteVolumes` keeps volumes long since
ejected: on the VM, its backup disk, snapshots it mounted and three other Macintosh HD volumes, each with its UUID.

Checked on the cdexp-macOS VM (macOS 27.0.1): all 34 bookmarks of its lists read the same as Foundation reads them
without resolving them (`NSURL resourceValuesForKeys:fromBookmarkData:`; path, creation date, the volume's name,
UUID, path, size and creation date; the program is `tools/oracles/bookmark-values.swift`). Its `RecentApplications`
ran in the order of Biome's last app focus times, but for Calculator, a login item, first (most likely opened at
login without being brought to the front). The Go to Folder keys were not used on the VM.

### installs

macOS install history: what was installed, when and by what. Open the Data volume, or macOS as it boots.

```
cdexp installs [-v LABEL] [--files PACKAGE ... [--check]] [--format csv|json] [-o FILE] DISK
```

One row per install and per package receipt, by `time`:

- **`install`**: an entry of `/Library/Receipts/InstallHistory.plist`: macOS updates, packages, App Store apps and
  Apple's security data (`content_type` `config-data`: XProtect, Gatekeeper and MRT updates), with the `name`,
  `version`, the `process` that installed it (`installer`, `softwareupdated`, `appstoreagent`, ...) and its
  `packages`. Entries stay after a package is removed: the `note` names the packages with no receipt.
- **`receipt`**: a package `pkgutil` knows of, from `/private/var/db/receipts` and Apple's
  `/Library/Apple/System/Library/Receipts`: its identifier (`packages`), `version`, install time (to the
  microsecond), `process`, `prefix` (where it was installed), the `.pkg` file's name (`package_file`) and the install
  `token` (one per install session). `name` is the install that listed the package nearest in time. `paths` is how
  many paths its bill of materials (the `.bom` beside the receipt) lists; a receipt without one says so in `note`.

Checked against `pkgutil --pkg-info` on a macOS 27 Mac: all 182 packages it knew, the same identifier, version and
install time. On the cdexp-macOS VM, the history showed the XProtect updates macOS installed by itself while the VM
ran unattended.

**`--files PACKAGE ...`** lists what the packages installed instead: each path their bills of materials list
(identifiers, or patterns such as `'com.apple.pkg.*'` or `'*'`), with the `kind`, `mode`, `uid`, `gid`, `size`,
`mtime` (UTC), `checksum` and `link` the BOM recorded at install time, and how the volume compares (`on_volume`):

- `same`: the same kind, and for a file the same size and modification time (to the second), for a link the same
  target. A folder's size and time are not compared.
- `differs`: `differences` says how (`size N`, `mtime T`, `target X`, `kind K`, `checksum N`). A file updated since
  the install differs too: macOS's own updates replace files that the template or an earlier package installed.
- `missing`: removed, or on another volume (open macOS as it boots to see the system and data volumes together).
- `outside the package's root`: a record the BOM keeps beside `.` (`..` and what is under it, in
  `com.apple.files.data-template`), or a `.` or `..` name under it, listed as the BOM names it and not compared.

The GUI's Analyze > macOS > Install history form takes the packages and `--check` the same way.

**`--check`** also reads each file of the same size and compares its checksum with the BOM's (POSIX `cksum`'s CRC),
so a file whose contents changed with its size and time kept is found, and one only touched is told apart from one
rewritten. It reads every such file: on the cdexp-macOS VM's 10 packages (13,450 paths), 32 seconds.

On the cdexp-macOS VM, `--files '*' --check` found the XProtect files and launch agents macOS's updates replaced after
the data template was written, `/private/etc/localtime` pointing at the zone set at setup, a Gatekeeper bundle a later
update removed, and 40 files of the same size whose contents changed. The BOM reader gives what Apple's `lsbom` gives
for every path, mode, owner, size, time, checksum and link target, in its order (192 BOMs, 1,132,681 paths, 64-bit
sizes included). Not read: the hard link (`HLIndex`) and `VIndex` trees, and a fat binary's per-architecture records.

### persistence

Persistence: what starts by itself. On macOS, with what macOS recorded about it (open the Data volume, or macOS as
it boots); on a Linux root, its cron jobs, systemd units, init scripts and the like, and its SSH authorized keys
(below).

A background items store's fields are shown within bounds: each field to 65,536 characters, a store's fields to
8 MiB of text in all, and 1 MiB for the text its URL references join into (a URL past that is given as `[cut: ...]`).
A value nested deeper than 64 references is given as `[cut: nested deeper than 64 references]`, alone.
At most 2,000,000 references are followed for one store; past that a value is given as `[cut: ...]`, and each
record is still resolved with 2,000 of its own.
Every record is still given: its numbers and dates whole, and at least 256 characters of each text field, whatever
the records before it hold. A field cut short ends `[cut: ...]`, a record's arguments and items past 1,000 are
counted (or all of them, once the store's 8 MiB is spent), a record the store names again is given once and
the repeats counted, different records past the first 10,000 of a store are counted as NOT GIVEN, and a note names
the file each time. The stores
after it are still read.

```
cdexp persistence [-v LABEL] [--all] [--format csv|json] [-o FILE] DISK
```

It reads four sources and joins them:

- **launchd jobs**: the plists in `/Library/LaunchDaemons`, `/Library/LaunchAgents`, each user's
  `~/Library/LaunchAgents` and root's: `label`, `program` (with its arguments, quoted as a shell would), `run_at_load`,
  `keep_alive`, `schedule` (`StartInterval`, `StartCalendarInterval`, `WatchPaths`, `QueueDirectories`,
  `StartOnMount`), and the plist's `created` and `modified` times. Apple's own, in `/System/Library` on the sealed
  system volume, are counted and listed with `--all`.
- **launchd's overrides** (`/private/var/db/com.apple.xpc.launchd/disabled.plist`, and `disabled.UID.plist` for a
  user's agents), which `launchctl disable` and `enable` write and which win over a plist's own `Disabled` key:
  `disabled` says which applied. An override of a job not listed (Apple's, such as `com.openssh.sshd`, the SSH server,
  disabled on the VM) is a row of its own.
- **Background Task Management** (macOS 13 and later), one store per account in
  `/private/var/db/com.apple.backgroundtaskmanagement`: what Login Items & Extensions shows for each job
  (`btm_state`: enabled or disabled, allowed or not, notified or not), its `btm_type`, `developer`, `team_id`, the
  `executable` and its code `requirement`, and `last_used`, when it last ran. An agent in `/Library/LaunchAgents` has
  a record per user who logged in. The system's daemons are in the store of uid -2. A record with no plist on the
  volume is a row of its own, a `background item`: login items and apps, and jobs whose plist is gone (the record
  stayed after its plist was deleted, on the VM; not checked across a restart), which the `note` points out.
- The **login hook** and **logout hook** in root's `com.apple.loginwindow` preferences.
- **cron, at and periodic**, after the launchd rows:
  - **cron job**: each line of `/etc/crontab` (its USER field is `user`) and of each user's crontab in
    `/usr/lib/cron/tabs` (`/private/var/at/tabs`, the file named for the user), read as on Linux (above). macOS's
    cron has no `cron.d`.
  - **at job**: each job queued in `/usr/lib/cron/jobs` (`/private/var/at/jobs`): `label` its number and queue,
    `schedule` the one time it runs (UTC, from the file's name), `user` from the file's `# atrun uid=` line. `disabled`
    says whether atrun, which runs the jobs, is enabled: launchd's override of `com.apple.atrun`, else its plist's
    `Disabled` key (Apple's plist disables it). A file not named as at names a job is a row too, which atrun does
    not run. Its commands are the file's last lines: read it with `cat`. The `note` gives the login that queued it,
    from at's `# mail` line: a job queued with `sudo at` has `user` root and names the person who typed it. On APFS
    and HFS+, a job whose owner's execute bit is off was started by atrun, which clears it at the start. An
    upper-case queue, and `b`, are batch: `schedule` says it runs once the load average is under 1.5.
  - **crontab**: each user's tab, with what it was installed from (`label`: `-` for piped in,
    `/tmp/crontab.*` for `crontab -e`, else that file) and when, from the comment lines crontab writes at its top.
    The time is the Mac's local clock, with no zone in the file. The row also says when no local account has the
    tab's name, so cron does not run it. A tab left in `/usr/lib/cron/tmp` was not finished installing, and cron does
    not read it.
  - **at counter**: `.SEQ`, the last job number at gave. **at output**: each job's output in `/usr/lib/cron/spool`,
    kept while it runs.

  On newer macOS, cron and at run a job only when Background Task Management has cron enabled: System Settings >
  General > Login Items & Extensions > **Legacy Background Tasks**. macOS 27.2.1 keeps the switch in uid −2's Background Task Management store
  (`BTMSubsystemCron`), not in `sfltool dumpbtm`'s listing. A note gives its value. When it is off, each cron and at
  job's `disabled` says so. Both values were checked on a Mac with macOS 27.2.1, with the switch on and off (research
  log 103). Without the setting, a note says that
  whether the jobs run is not shown. The header, the `# mail`
  login, the batch queue and `.SEQ` were checked on a real Mac running macOS 27.2.1 against `crontab -l` and `atq`.
  - **periodic script** (older macOS; the macOS 27 VM has no `periodic`): each script of `/etc/periodic/daily`,
    `weekly` and `monthly`, and of the folders `local_periodic` names (`/usr/local/etc/periodic` by default;
    `/etc/periodic.conf` can name others). **periodic setting**: each setting of `/etc/periodic.conf` and
    `periodic.conf.local`, which change Apple's defaults.

  - **cron allow**, **cron deny**, **at allow**, **at deny**: each user named in `/usr/lib/cron/cron.allow`,
    `cron.deny`, `at.allow` and `at.deny`. With an allow file, only the users it names may use that tool, and its
    deny file is not in effect (the row says so). Without one, every user the deny file does not name may. With
    neither, only root may use at, and for cron it is site-dependent. A line counts only when it holds the name alone:
    any other is a row that says so. A note sums up who may use each. macOS ships `cron.deny` naming `Guest` and an
    empty `at.deny`, and the note says when the files are as shipped.

  cron and at were checked on a Mac running macOS 27.2.1, against Apple's own `crontab -l`, `atq` and `at -c`, with a
  test crontab and two at jobs (research log 101). periodic is not checked, since macOS 27 has none: a note says so
  whenever a periodic row is listed.

Checked on a macOS 27.0.1 VM: every field of the 10 Background Task Management records (name, developer, team,
type, flags, disposition, identifier, URL, executable, generation, last use, bundle, parent, grouped items) the same
as `sfltool dumpbtm` printed it; the overrides as `launchctl print-disabled` listed them; a daemon, two agents (one a
binary plist) and a login hook made there, read back. Types, flags and dispositions are named where `sfltool` named
them on the VM (app, agent, daemon, developer, legacy; legacy and sandboxed; enabled, allowed, notified); other bits
are given as numbers. Configuration profiles and the login items of macOS 12 and earlier are not read yet.

**Linux.** On a volume with a Linux root and no macOS one, the rows are what that system starts by itself and who
may log in without a password, in the same columns:

- **cron setting**: an environment setting of a crontab that changes what its jobs run (`SHELL` other than
  `/bin/sh` or `/bin/bash`, `LD_PRELOAD`, `BASH_ENV` and any other but the usual `PATH`, `MAILTO`, `HOME` ...).
- **cron job**: each line of `/etc/crontab` and `/etc/cron.d/*` (their USER field is `user`), of users' crontabs in
  `/var/spool/cron/crontabs` or `/var/spool/cron` (the file's name is the user); `schedule` is the five time fields
  or `@reboot` and the like, `program` the command, `path` the file and line. Only a line whose five time fields are
  cron's is a job. Which cron reads the image is not known, so every file of `cron.d` is read: one Debian's cron
  would not run (a name with anything but letters, digits, `_` and `-`), or Red Hat's cronie would not (ending in
  `~`, `.rpmsave`, `.rpmorig`, `.rpmnew`), says so in its rows' note. **anacron job** (`/etc/anacrontab`), **cron script** (each file of
  `/etc/cron.hourly`, `.daily`, `.weekly`, `.monthly`) and **at job** (queued, named only).
- **systemd unit**: the unit files of `/etc/systemd/system` and of users' `~/.config/systemd/user`: `program` is
  its ExecStart lines (a line continued with a backslash joined) and its other Exec settings by name
  (`ExecStop=...`), `user` its `User=`, `schedule` its WantedBy, and `disabled` whether a link in a `.wants` or
  `.requires` folder enables it, or that it is masked (a link to `/dev/null`). A unit that is a link to a file
  elsewhere is a row, its file not read. **systemd drop-in**: each `UNIT.d/*.conf`, which adds settings to the unit
  of that name, a place to add a command to a package's unit. An enabled unit whose file is a
  package's (`/lib/systemd/system`) is read by its link, absolute or relative: the row is the link's (its path and
  times, when the unit was enabled), the settings the file's, its note naming the file. Scope `package` only for a
  file in `/lib/systemd/system` or `/usr/lib/systemd/system`; a file elsewhere keeps the link's scope and its note
  says it is outside them. A link whose file is not on the volume says so. `--all` adds every unit of the packages in
  `/lib/systemd/system` and `/usr/lib/systemd/system`, enabled or not (scope `package`). A note beginning `checked:`
  says what was looked at, found or not: `/etc/ld.so.preload` present or absent, how many authorized keys for how
  many of the homes looked in, and which unit folders.
- **init script** (`/etc/init.d/*`: `schedule` the runlevels with an `S` link in `/etc/rcN.d`, `disabled` when
  none; and an `S` entry of `rcN.d` that is a file put there, or a link to a script outside `init.d`, which runs at
  boot all the same) and **upstart job** (`/etc/init/*.conf`: its `exec` lines, `pre-start exec` and the like, and
  `start on`).
- **rc.local command**: each command line of `/etc/rc.local`, not comments or `exit 0`.
- **ld.so preload**: each library in `/etc/ld.so.preload`, loaded into every program: seldom used at all, and a
  known place for a rootkit's library.
- **web script**: a script file (PHP and its variants, SSI, ColdFusion, JSP, ASP, CGI, Perl, Python, shell) under a
  web root, the extension anywhere in the name (`shell.php.jpg` runs as PHP where Apache maps `.php` by `AddHandler`),
  and every `.htaccess` and `.user.ini` there (they change what the server runs). The roots: `/var/www`, `/srv/www`,
  `/srv/http`, `/usr/share/nginx/html`, and each `DocumentRoot` (Apache) and `root` (nginx) the enabled configuration
  names, read through links (Debian's `sites-enabled` are links, and the folder can be one), a linked root followed to
  its folder, and a link under a root that leads to a folder elsewhere searched as a root too (the server follows it).
  Each root's scripts are counted first, so a folder with none takes no place; at most 32 roots with scripts are
  listed, and any past that are named in a note with their counts. A web shell is a script the server runs on request, persistence that cron and
  systemd do not show. Per root, the 25 most recently changed are listed, by the inode's change time (which a copy or
  `touch` does not set back), and the note counts them all; the rows of all roots are given newest change first: on the
  OSDFCon webserver image, its web shell `/var/www/html/jabc/scripts/update.php` (changed 2019-10-05) comes first. Its content is not judged: read it, or
  run `yara` over the root.
- **authorized key**: each key of `~/.ssh/authorized_keys` and `authorized_keys2` of root, every `/home` folder,
  and every `/etc/passwd` account whose home is elsewhere (a service account's `/var/www`): `program` is its type
  and SHA-256 fingerprint as `ssh-keygen -l` gives it, `label` its comment, `schedule` its options
  (`command="..."`, `from="..."`). The key is the first key type outside double quotes, as sshd reads the line: an
  option's value can hold another key's text. An OpenSSH certificate (`ssh-ed25519-cert-v01@openssh.com` and the
  others) is said to be one; a `cert-authority` line is said to let in any certificate that authority signed for the
  account's names. A key type this reader does not list is still read when the key's own body names the same type
  (SSH keys begin with their type), and said to be one it does not list: a newer or post-quantum type, or one a
  modified sshd accepts; a line whose body names another type stays `not in a known form`.
- **shell start file**: each of `/etc/profile`, `/etc/profile.d/*`, `/etc/bash.bashrc`, `/etc/bashrc`,
  `/etc/environment`, `/etc/zshrc` and each account's `~/.bashrc`, `~/.bash_profile`, `~/.bash_login`, `~/.profile`,
  `~/.bash_logout`, `~/.zshrc`, `~/.zprofile`: one row for the file, whose times are what to look at.
- **shell start line**: a line of one of them that starts something a start file seldom needs to: a download run or
  kept, a decoded payload, a network connection (`nc`, `/dev/tcp`), `eval`, `LD_PRELOAD`, `PROMPT_COMMAND`, a
  `trap`, a common command (`sudo`, `ssh`, `ls`, `ps` ...) replaced by an alias or function, or a program put in the
  background, or quotes that do not close on the line. `note` says which. These are patterns, so they flag lines
  to read and prove nothing: shell is a large language, and a determined writer can say the same thing in a form no
  pattern here knows. Known not to be read exactly: quotes nested inside a command substitution that is itself in
  double quotes, and `$$'...'`; a line using them can hide a background `&` (reporting every such line flagged
  Ubuntu's stock `alert` alias, so it is not done). The file's other lines are not listed: read the file. `eval` is passed over only in an exact
  list of stock lines (Debian's and Ubuntu's `lesspipe` and `dircolors`, `ssh-agent`, `brew shellenv`, `pyenv` and
  `rbenv init`, the `direnv`, `starship` and `zoxide` hooks), each a whole command.
- **PAM line**: a line of `/etc/pam.d/*` that runs a program (`pam_exec`, `pam_script`), loads a module by its full
  path from outside the system's module folders, or puts `pam_permit` in an `auth` stack (the step passes whatever is
  typed).
- **setuid file**, **setgid file**: every live file whose mode has the setuid or setgid bit (the index keeps ext's
  and XFS's modes from 2026-12-06, as the other Unix file systems'), with its mode, and for setuid the owner it runs
  as (`user`, named from `/etc/passwd`). All are listed, wherever they are: one outside the folders a distribution
  keeps its own in (directly in `/bin`, `/sbin`, `/usr/bin` or `/usr/sbin`, or anywhere under `/usr/lib*`,
  `/usr/libexec`, `/lib*` or `/snap`) is flagged in `note`, a known way to keep root; `/usr/local` is the
  administrator's, so flagged too. A name or folder alone is no proof either way. Flagged files are listed first, so
  the cap (5,000) never leaves one out for files in the system folders, and a note counts them.
- **file capabilities**: on ext, XFS, Btrfs, F2FS and EROFS, every live executable file with a `security.capability` attribute, which lets it do
  part of what root may for whoever runs it. It has no setuid bit, so `ls -l` and `find --mode setuid` show nothing. `note`
  gives the capabilities as `getcap` does, names those that can be made into all of root's rights (`cap_setuid`,
  `cap_dac_override`, `cap_sys_admin` and others), and flags a file outside the folders above. Distributions give some of their
  own programs capabilities (`ping`, `mtr-packet`). They are read from each file's inode: a note says how many were looked at,
  and how many could not be read. A file with no execute bit is not looked at.

Commands are given as written, whole: a password or token typed on a cron line, a unit's `ExecStart` or an
authorized key's `command=` is in the output, in clear. That is on purpose (the command is the evidence, and a
pattern would hide some real ones and miss others; the owner's decision, 2026-11-12), unlike `network`, which never
shows a Wi-Fi or link key. Handle the output as you would the image.

`created` and `modified` are each file's own times, UTC: look first at entries written at the time of an
intrusion. Udev rules and kernel modules are not read here, nor PAM's and the shell start files'
ordinary lines, which a note says. On the OSDFCon 2019 web server: 215 rows (86 upstart jobs, 45 init scripts, 38 setuid or
setgid files, all in the system folders, 18 cron scripts, 16 shell start files, 6 cron jobs, 6 systemd units), no
authorized key, no `ld.so.preload`, an empty
`rc.local`, no shell start line and no PAM line flagged (its stock Ubuntu start files and Debian PAM files have none
of the patterns once the distributions' own lines are left out), and none written on the day of the attack.

Columns not named above: `kind` (the row's source, such as **cron job** or **at job**); for Background Task Management items, `btm_user`, `btm_flags` and `btm_name`.

### fsevents

macOS FSEvents: the file-system change history `fseventsd` keeps in each volume's `/.fseventsd` folder. Names of
files long deleted are often only here. Open the Data volume for the user's files (macOS as it boots shows the system
volume's), or an external drive's volume: macOS keeps a history on the volumes it mounts, and `fsevents` reads one on
any file system. Page files reach the disk when a page fills and at a clean shutdown: after a power cut, the VM's
`/.fseventsd` held only its `fseventsd-uuid`.

```
cdexp fsevents [-v LABEL] [--path FOLDER] [--grep TEXT] [--flag FLAG]... [--format csv|json] [-o FILE] DISK
```

One row per record, in event ID order: `event_id`, `path` (from the volume's root), `flags`, `kind` (`file`,
`folder`, `symlink`, and `(hard link)` for an item with more than one name), `node` (the inode; APFS's file ID),
`rename_pair`, `previous_page_written`, `page_written`, `page_file`, `flags_hex` and `version` (the page's, `1SLD`,
`2SLD` or `3SLD`). `--grep` keeps the paths holding a text (any case); `--flag` the records with any of the flags
named (repeatable); `--path` reads another folder of page files, such as a copy kept on the volume.

What a record is:

- **One path, one page.** A record holds every change to one path while its page was open, its flags ORed together,
  under the event ID of the last change. A file created, written and renamed away is one record: `created, renamed,
  modified`. The order of those changes is not kept.
- **The flags**, as Apple's FSEvents API reports them: `created`, `removed`, `renamed` (on both names), `modified`
  (contents written), `inode-metadata` (such as times set), `mode-or-owner` (chmod, chown), `xattr-modified`,
  `xattr-removed`, `finder-info`, `cloned` (an APFS clone, both sides), `mount-or-unmount` (on the volume's root, at
  each boot). A bit with no name is shown as its value (`0x20000000`, on the record ending each session's
  shutdown file).
- **No times.** `page_written` is when the record's page file was written (its modification time): the changes came
  before it. `previous_page_written` is when the page file before it was: the changes came after it, or a few
  seconds before, while that page was still being written. Both are the files' own times, which anyone able to write
  the volume can change. A page file holds hours or days of changes on a quiet machine.
- **`rename_pair`** is the other name of a rename, where its two records are adjacent: both renamed, the same node,
  event IDs one apart. In the VM's test the lower event ID's was the old name. Most renames are not paired: their
  records took later changes.
- **0 rows** are said to be one of four things, first in the notes and in the summary's `no_rows`: `not found` (no such
  folder, or the folder there with no page file; deleted page files listed in it are counted), `not read` (page files
  damaged or not readable, or a folder that could not be read when the volume was indexed), `empty` (page files read
  whole, holding no record) and `left out` (records read, none with the path or flags asked for).
- The notes give the folder's `fseventsd-uuid`, which names the history the event IDs belong to.

Checked on a macOS 27.0.1 VM against Apple's own API: replaying the volume's history with
`FSEventStreamCreate` (since event 0, file events), the API gave 63,674 of the same event IDs, with the same paths and
file IDs, and flags agreeing with these names for all but one (a Finder-info change, which the API also calls an
extended attribute change). A second run told apart the bits the API reports as one (`mode-or-owner`,
`xattr-modified` and `xattr-removed`). Each of 1,755 creations whose file was still there, at the same path, had a
creation time before its `page_written`; some were up to 15 seconds before their `previous_page_written`. The VM
wrote only `1SLD` and `3SLD` pages; `2SLD` (older macOS) is read as others describe it, with no sample. The program
that replays the history is `tools/oracles/fsevents-history.c`.

### quarantine

macOS quarantine: where downloaded files came from. Open the Data volume, or macOS as it boots.

```
cdexp quarantine [-v LABEL] [--all] [--format csv|json] [-o FILE] DISK
```

Each row has the file's `path`, its `created` time and `size`, and a `note`. It joins three records of a download: the file's `com.apple.quarantine` attribute (`flags` in hex, the time it was
`quarantined`, the `agent` that wrote it, the `event` UUID), its `kMDItemWhereFroms` (`where_froms`: the download's
URL and the page it was on) and `kMDItemDownloadedDate` (`downloaded`), and the event of that UUID in the user's
`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2` (`event_time`, `event_agent`, `data_url`,
`origin_url`, `origin_title`, `sender` for mail, `type`). One row per download (`kind` `download`: a file with an
event or a where-from), and one per event no file on the volume carries (`event`: the file deleted, moved off the
volume, or its attribute removed). `--all` adds every other file macOS marked (`marked`): sandboxed apps' own files
carry the attribute too, with no event.

**On any other volume, and in ZIP and tar files,** it reads the `._` files in which macOS keeps these attributes (see [stat](#stat)): a USB stick, a
Windows share, an archive that a Mac made. `path` is then the file that the `._` file is about, and the `note` names the `._` file. The note also
says when the file itself is not there. macOS leaves the quarantine out of some archives and keeps the where-from: `quarantined` and `flags` are
then empty.

Checked on a macOS 27.0.1 VM: Safari's two downloads matched their events by UUID, with the attribute's time equal to
the event's; their URLs were only in `kMDItemWhereFroms` (Safari left the event's URL columns empty). The other
4,822 marked files had no event (flags 0086, 0087, 0082 or 0081). `type` is named in the order of Apple's
`LSQuarantine.h` type constants (0, a web download, seen for Safari's).

### biome

macOS Biome (macOS 14 and later): the event streams macOS keeps of what was used and when. Biome took over
KnowledgeC's app usage (on a macOS 27 VM, `knowledgeC.db` held only 34 rows). Open the Data volume, or macOS as it
boots.

```
cdexp biome [-v LABEL] [--stream NAME]... [--format csv|json] [-o FILE] DISK
```

It reads every stream's SEGB segments, the machine's (`/private/var/db/biome/streams`) and each user's
(`~/Library/Biome/streams`), retired ones (`local/tombstone`) too, in either SEGB layout (version 2 from macOS 14;
version 1 as described by CCL's ccl-segb, with no real sample checked). One row per record: `stream`, `owner`
(`system` or the user's folder), `state` (`written`; `deleted`, whose bytes Biome cleared), `written` (when Biome
wrote it), `crc_ok`, the segment and record, and `fields`: the record's protobuf decoded without a schema
(`[[field, value], ...]`; a double is often a Cocoa time, seconds from 2001; some streams keep Unix seconds). For
these streams `time`, `end`, `app`, `event` and `detail` are named:

| Stream | event | detail |
|---|---|---|
| `App.InFocus` (a user's) | `came into focus`, `left focus` | the app's version (build) |
| `_DKEvent.App.InFocus` (the machine's) | `in focus`, from `time` to `end` | |
| `App.WebUsage` | `active`, `inactive`, `left` (inferred, see below) | the URL |
| `_DKEvent.Safari.History` | `visit` | the URL |
| `App.MenuItem` | `menu item` | the menu item's title |

`--stream` (repeatable, any case) reads only those streams.

Checked on a macOS 27.0.1 VM (Parallels): 1,618 records of 46 streams, every CRC good but those of the four deleted
records (their bytes cleared). 55 of the machine's 64 focus intervals match the user stream's came/left pairs within a
second (the rest `loginwindow`, outside the user's session, or a few seconds apart). Every `App.WebUsage` page load is
within 0.15 s of the visit in Safari's `History.db` (`browser-history`); its states are named from that VM: 3
`active` (a page loaded, or the browser back in focus), 1 `left` (the next page began), 2 `inactive` (three of four
within 10 ms of Safari leaving focus). Apple documents none of this.

### tcc

macOS privacy grants (TCC, "Transparency, Consent and Control"): which apps and programs the system or a user
allowed, or denied, Full Disk Access, Accessibility, Screen Recording, the camera, the microphone, control of another
app (Automation) and the rest, and when. Open the Data volume, or macOS as it boots (`info` lists both).

```
cdexp tcc [-v LABEL] [--format csv|json] [-o FILE] DISK
```

It reads every `TCC.db` with its `-wal`: the machine's (`/Library/Application Support/com.apple.TCC`) and each
user's, in the home folder's `Library/Application Support/com.apple.TCC`, or on macOS 27 in a tccd container
(`/private/var/containers/Data/ProtectedSystem/UUID/Data/Library/...`), whose metadata names its user by uid; the
uid is named from the local accounts (`/private/var/db/dslocal`). One row per grant (`table` `access`) and per lapsed
one (`expired`, with `expired_at`):

- `scope` (`system` or `user`), `user`, `service` (`kTCCService...`) and `what` (its name in System Settings);
- `client`: a bundle ID, or a program's path (`client_type`); `indirect_object`: for Automation, the app controlled;
- `access` (`denied`, `unknown`, `allowed`, `limited`) and `reason` (`user consent`: a prompt answered, `user set`,
  `system set`, `service policy`, `MDM policy` with `policy` naming the profile, ...). The reason names follow public
  research: Apple does not document them;
- `requirement`: the code requirement the grant was given to, as `csreq -t` prints it (so a grant to
  `com.apple.Terminal` names Apple's signature, and an impostor with that bundle ID does not match it);
- `last_modified`, `last_reminded` (UTC), `auth_version`, `flags`.

Checked on a macOS 27.0.1 VM (Parallels): its three databases' 66 grants as `sqlite3` lists them, both tccd
containers' users named (`_mbsetupuser`, uid 248, and the user, uid 501), and every code requirement the same as
`csreq -t` prints it (and 15 more compiled with `csreq -b`).

Columns not named above: `database` (the TCC.db the grant is in).

### srum

SRUM, the System Resource Usage Monitor (Windows 8 and later): per program and user, about once an hour and for
weeks back, what each did. Often the only record on disk of how much data a program sent.

```
cdexp srum [-v LABEL] [--table network|app|connectivity ...] [--clock-corrected] [--format csv|json] [-o FILE] DISK [PATH ...]
```

`PATH` is an `SRUDB.dat`, or a folder for every one under it (default `/Windows/System32/sru/SRUDB.dat`). One row per
SRUM row: `database`, `table`, `time` (UTC: the hour SRUM wrote it), `app` and `app_kind` (a program's path as Windows
names it, `\Device\HarddiskVolumeN\...`, a service, or a packaged app's ID; `#N` where SRUM's ID table has no name),
`user` (a SID; `cdexp accounts` names local ones), and the table's own figures:

- **network** (Network Data Usage): `bytes_sent`, `bytes_received`, `interface` (Ethernet, Wi-Fi, mobile broadband...,
  and its LUID) and `profile_id` (a Wi-Fi profile's number, 0 for none).
- **app** (Application Resource Usage): `foreground_cycles`, `background_cycles`, and bytes read and written in the
  foreground and the background.
- **connectivity** (Network Connectivity): `interface`, `connected_seconds` and `connected_since`. Its `app` and `user`
  are not a program's or an account's.

`--clock-corrected` (NTFS) adds `time_corrected`, `clock_note` and `time_estimated`, as [`browser-history`](#browser-history)
does, for `time` and `connected_since`; `time_corrected` is of `time`. A row adds up what was used before its time: where the
clock was changed within that hour, part of it was used on the other clock. It reads `clock-changes` first.

A database copied from a running Windows was not shut down cleanly: it is read as its pages are, and rows held only
in its transaction logs (`SRU*.log`) are not applied; a note says so. Checked on a Windows 11 (build 26200) VM: its
SRUDB.dat (copied with `esentutl /vss`) against Windows' own `powercfg /srumutil` export of its energy table (the same
app, user and time in 7,208 of its 7,358 rows), and its newest rows were UTC, not local time.

### search-index

List what Windows Search indexed: every item in its database, with the properties Windows read and the text it
indexed.

```
cdexp search-index [-v LABEL] [--store NAME ...] [--grep REGEX] [--text] [--format csv|json] [-o FILE] DISK [PATH ...]
```

The default PATHs are `/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb` (Windows Vista to 10,
an ESE database) and `Windows.db` beside it (Windows 11, SQLite); a folder gives every `Windows.edb` and `Windows.db`
under it. Windows 11's is read from the image as it is, streamed (a desktop's ran to 14 GB): each item is one
`WorkId` of its `SystemIndex_1_PropertyStore` table, each property named by `SystemIndex_1_PropertyStore_Metadata`,
the same properties as the older index's; a `Windows.db-wal` beside it is applied, said in a note. One larger than 1 GiB, whose header is not a write-ahead log's or whose page size SQLite cannot have, or with which the database cannot be read, is left out and said, and the database read without it. Its layout is as
Stroz Friedberg's sidr, dissect.target and SQLECmd's map read it. Checked on a real Windows 11 desktop's index
(2026-12-14, 14 GB, read through a shadow copy, counts only): 1,345,759 items, 97% with a path, the times on nearly
all, 242,394 from Outlook (`mapi16`) and 637,950 with indexed text, its `-wal` applied, in 48 minutes with no note
(feature `search-index-windows-db`). The index holds
files and folders (`store` `file`), Outlook folders, messages and attachments (`mapi15`), Internet Explorer history
(`iehistory`), Sticky Notes and offline files (`csc`), and keeps an item after it is deleted from the volume or the
mail store, until the index is updated: on the Data Leakage PC it holds the message "RE: Last request" from spy
("No problem. U can directly deliver storage devices that stored it."), which is no longer in the mailbox, and both
of informant's replies to it.

One row per item: `database`, `doc_id`, `store`, `path`, `url`, `item_type`, `size`, `created`, `modified`,
`accessed`, `indexed` (when Windows Search read it), `owner`, `subject`, `from`, `to`, `cc`, `sent`, `received`,
`attachments`, `ie_title`, `ie_visit_count`, `deleted`, and the indexed text's `text_length` and `text_preview` (its
first 120 characters); `--text` adds the whole text in `text`; and for a file item, `on_volume`: `live` (a live entry at its path
on this volume), `deleted` (only a deleted entry there), `missing` (nothing there: a file the index still knows after
it was deleted, moved or renamed), or empty on another drive. `live` and `missing` mean the same in `spotlight`'s and
`installs`' `on_volume` (there by inode, and by a package's path). It is looked up by the item's `url`, its path on the volume
(`path` is the display path, whose names Windows localizes: `Chess.lnk` shows as "Chess Titans.lnk"); a drive letter
counts as this volume's once one of its paths is found here. Rows wait for that at most 1,000 at a time; past that
the letter is taken as another drive's, and a note names it, since a path found later would have placed those
rows. On the Data Leakage PC: 333 yes, 2 deleted, 29 no, among
them the Desktop's `S data/Secret Project Data` documents and `temp` folder. `--store` keeps the items of one store (repeatable),
`--grep` those whose path, URL, subject or text matches, in any case. Times are UTC.

The database is ESE, read with dissect.database: Windows 7 keeps its items in `SystemIndex_0A`, its dates and sizes
big-endian, its indexed text scrambled and compressed (XPRESS Huffman, or UTF-16 in runs), as libyal's libesedb reads
it; Windows 10 in `SystemIndex_PropertyStore`, little-endian, its text plain. A database Windows Search was still
writing (a running system's) is read as its pages are, without its transaction logs, and a note says so. On the Data
Leakage PC (Windows 7) and the Africa DFIR 2021 Windows 10 desktop, each item checked had the size and modified time
of the file itself.

### hashset

To set up a shared set in PostgreSQL with Docker, read [Known-file hash sets](hash-sets.md).

A volume's files hashed (MD5, SHA-1, SHA-256 and SHA-384, read once) and looked up in hash sets. A set is a file on this
computer, known-good (software's own files, as NIST's NSRL RDS lists them: set aside) or known-bad (flagged). Nothing
to install or import:

- NSRL RDS version 3, a SQLite database: looked up in place, never loaded (the full sets hold hundreds of millions of
  rows). The table is found by its columns (`FILE`, with `sha256`, `sha1`, `md5` and `file_name`, in NIST's layout).
  NIST indexes `sha256` only (`FILE`'s primary key starts with it), so files are looked up by SHA-256 through that
  index; their MD5 and SHA-1 are not looked up, as every row has all three and a match on those alone would be a
  collision (another file passing for a known one); a note says so. Checked on NIST's RDS 2026.03.1 iOS minimal set
  (a 35.5 GiB database, its zip's SHA-1 NIST's own): a lookup takes 1 ms, where a scan of the table, which an MD5
  lookup needs and which SQLite had chosen for SHA-256 too, took 91 s. A SQLite set whose `sha256` may be empty, or is
  not indexed, has each hash looked up, an unindexed one by one scan of the table.
- A CSV file with a header: NSRL RDS 2.x's `NSRLFile.txt`, and hashdeep's output (`%%%% size,md5,sha256,filename`).
- A list of hashes, one per line, anything after the hash taken as the file's name (`md5sum`, `sha256sum`,
  `md5deep`); `#` starts a comment. Text sets are loaded into memory, up to 20 million hashes (a note says when more
  are left out).

A file that lies partly on sectors the image's acquisition could not read has no hashes, so it is in no set: its `note`
says how many bytes and where (`--show all` lists it), and a note counts and names such files. On LVM, RAID, a storage
space, in a shadow copy or an image inside another, and for a compressed or packed file, that is told by what is read
for it: a file beside such a sector, in the same block (64 KiB on
an md RAID), may then have no hash either ([Sectors nobody read](#the-manifest)).
**Still hashed, with nothing said:** a file whose own record (its MFT record, inode or FAT chain)
is on such a sector, a small file kept in that record or in ReiserFS's tree (NTFS, ext4, UDF, ReiserFS), every file of
a volume whose own map, read once, is on one (a shadow copy's list of blocks, LVM's or a RAID's metadata), and one on a
floppy image's missing sectors.

Each hash's algorithm is told by its length (32 hex digits MD5, 40 SHA-1, 64 SHA-256), in either case.

```
cdexp hashsets add NAME PATH --known-good|--known-bad
cdexp hashsets import NAME SOURCE postgresql://USER@HOST:PORT/DATABASE#TABLE --known-good|--known-bad [--replace]
cdexp hashsets list
cdexp hashsets remove NAME
cdexp hashset [-v LABEL] [--set NAME] [--known-good PATH] [--known-bad PATH] [--show WHICH] [--deleted]
              [--max-size BYTES] [--format csv|json] [-o FILE] DISK [PATH ...]
```

`hashsets add` registers a set under a name (kept in the configuration folder's `hashsets.json`; the file itself is
left where it is), so `--set NAME` names it; `--known-good` and `--known-bad` use a set file without registering it.

**Shared sets in PostgreSQL.** `hashsets import` copies a set file (an RDS v3 SQLite, a CSV, a list) into a table of a
PostgreSQL database (`sha256`, `sha1`, `md5` and, from a column that names it, `sha384`, as bytes; a table imported
before 2026-12-12 has no `sha384` and is read as it was; half the room of hex text, and `file_name`; an RDS set's rows once per SHA-256, NIST listing a file once per package: the iOS minimal set's 94 million rows are 32.6 million hashes), indexes `sha256` (and `md5`, `sha1` and `sha384` where a row has no SHA-256, as only then are they looked up), and registers
it under NAME, so several machines or agents look up one set. `hashsets add NAME postgresql://...#TABLE` registers a
table imported elsewhere. The URL never holds a password: one there is refused, so none is kept in `hashsets.json`;
give it as PostgreSQL's own tools take it (`~/.pgpass`, `PGPASSWORD`). An import that finds no hashes leaves no
table; `--replace` drops an existing one first. As with NIST's SQLite, where every row has a SHA-256, MD5 and SHA-1
are not looked up when SHA-256 is. Needs `pip install -e ".[postgres]"` in the checkout (psycopg). A million rows of
NIST's RDS 2026.03.1 iOS set import in 3.5 s into a local PostgreSQL 17, and a lookup takes 6 ms. The whole set, 94 million rows, imports in 4 minutes as 32,588,475 hashes (NIST's own count of its distinct SHA-256 values), 5.7 GB with its index, and 2,000 hashes are looked up in about 30 ms.

**NIST's whole modern set, as one shared table.** Measured on the Windows 11 ARM64 laptop (2026-12-04, cdexp
`stable-20261204b`, PostgreSQL 17 in Docker on the same machine):

| | |
|---|---|
| The set | NSRL RDS 2026.03.1, Modern Minimal: the latest full release (later ones publish changes only), from [NIST's current RDS page](https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl/nsrl-download/current-rds) |
| What NIST publishes | a zip of 18.8 GB holding one SQLite database of 181.8 GB (it compresses about ten to one) |
| Checking it | the zip's SHA-1 against the `.zip.sha` NIST publishes beside it; the database's SHA-256 against the zip's own `signatures.txt` |
| Room needed | about 220 GB free: the zip, the database unzipped (`hashsets import` reads it from disk, not from inside the zip) and the table. The database can be deleted after the import |
| Its size | 432,866,777 files listed, 72,015,285 different SHA-256 values |
| The import | `cdexp hashsets import --known-good nsrl-modern RDS_2026.03.1_modern_minimal.db "postgresql://USER@127.0.0.1:PORT/DB#nsrl_modern"`: 39.5 minutes (about 1.9 million rows a minute), 44 MiB of memory at most, 72,015,285 rows |
| The table | 9.3 GB and a 4.1 GB index on `sha256`: 13 GB |
| A lookup | under 1 ms by SHA-256, through the table's one index. MD5 and SHA-1 are not looked up in this set at all, as every row has a SHA-256 (above); only a set with no SHA-256 would want an index of its own |
| In use | from the command line and, with the same result, through the MCP server: a volume's 1,132 files checked against the 72 million hashes in 0.9 s: 1,112 known-good (many of them empty files and NTFS's standard ones, such as `$AttrDef`), 20 not in the set: five of the volume's own NTFS metadata files (`$MFT`, `$LogFile` and the like) and fifteen small made-up test files |

These are one machine's figures, relayed by the session that ran them; the download took 17 minutes there and the
unzip 6. Docker's data disk grows by about one and a half times the table's size (19 GB there for the 13 GB table:
the import's write-ahead log and the index build add about half again), and does not shrink by itself.

A long-lived deployment is best given two roles: one that owns the tables and imports, and one that can only read them, which `hashsets add` registers for lookups. A known-good set someone can write to could be used to set malware aside. For example, in PostgreSQL: `CREATE ROLE cdexp_writer LOGIN ...; CREATE ROLE cdexp_reader LOGIN ...; CREATE DATABASE hashsets OWNER cdexp_writer;` then, in it, `REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT USAGE ON SCHEMA public TO cdexp_reader; ALTER DEFAULT PRIVILEGES FOR ROLE cdexp_writer IN SCHEMA public GRANT SELECT ON TABLES TO cdexp_reader;`. Import as the writer, then register the table again with the reader's URL. The registration is what the commands, the GUI and
the MCP server all look a set up by, so it sets the lookup role for all three. Done this way with NIST's modern set
on the Windows ARM64 laptop (2026-12-04): as the reader a lookup works, and DELETE, INSERT, CREATE TABLE, DROP and
TRUNCATE are each refused. **What it does not do:** a program with a shell as the examiner's own account can read
that account's PostgreSQL password file and connect as the writer. The read-only role protects the set from what
goes through cdexp, the GUI and the MCP server; it is no defence against the account itself.

**Other sets an examiner might register.** cdexp names no set but NSRL; it reads formats, so any of these can be
used. None has been loaded or checked by this project, and each publisher's terms and current size should be read at
its source before a download:

| Set | Kind | Format, and what cdexp needs |
|---|---|---|
| NSRL's other RDS sets (Android, iOS, Legacy, the full Modern), NIST | known-good | RDS v3 SQLite: read in place or imported as it is |
| MalwareBazaar's hash exports, abuse.ch | known-bad | plain lists of SHA-256 (also MD5, SHA-1) with `#` comments: as they are |
| VirusShare's hash lists | known-bad | plain lists of MD5 only, in many files: as they are; the whole corpus is more than a text set holds in memory, so it would be imported |
| LOLDrivers (vulnerable and malicious Windows drivers) | known-bad | its own JSON and CSV: the SHA-256 column has to be taken out as a list first |
| CIRCL hashlookup | known-good | an online lookup and a Bloom filter, neither of which cdexp reads; a filter also answers "probably", which is not a match |
| Sets kept for law enforcement (Project VIC, CAID and the like) | known-bad | an examiner entitled to them can register them once converted to a list; this project does not hold, request or test with them |
With PATHs, only those files and the files under those folders are hashed; without, every file of the volume.

| Option | Meaning |
|---|---|
| `--show matches` | Files in any set (the default) |
| `--show known-bad` | Files a known-bad set holds |
| `--show not-known-good` | Every file no known-good set holds: what is left to look at once known software is set aside |
| `--show all` | Every file hashed |
| `--deleted` | Deleted files too, best effort: their clusters may have been reused, so the hash may not be the file's (each row says so) |
| `--max-size BYTES` | Files larger than this are listed with no hashes and a note, not read |

One row per file: `path`, `deleted`, `size`, `md5`, `sha1`, `sha256`, `sha384`, `verdict` (`known-bad`, `known-good`,
`conflict`, `md5-only`, or empty), `sets` (each set that holds it, its kind, how its row stands to the file and the
file's name in the set, as `nsrl (known-good, by sha1: kernel32.dll)`), `note`, and for a deleted file `clusters` and
`clusters_in_use`: how many clusters its contents were read from and how many are in use again now, by a later file
(empty where that cannot be told, or where its contents are in no cluster: `note` says which).

On NTFS a deleted file's clusters can all be free and still hold another file's bytes: that file was written over it and
then deleted too. The index compares the clusters that the records of deleted files name. Where two files name the same
ones, `stat` says `clusters also claimed by` with the other's path, and `cat`, `cp` and `hashset` say that the bytes may
be another file's. In the public Data Leakage image (Windows 7), that is so for 236 of its 887 deleted files that have a
size, and for 207 of them every cluster is free. On a volume whose deleted files name more than 2,000,000 runs of
clusters (or have more than 64 MiB of them recorded), not all are compared, and `stat`, `cat`, `cp` and `hashset` then say of a deleted file that it is not known. A
file whose record was used again leaves nothing to compare, so a
deleted file with no such line can still hold another file's bytes.

#### Deleted files that read as zeros

Where all that was read of a deleted file's clusters is
zeros, its `note` says `only zeros: its blocks were discarded (TRIM), never written, zero-filled when used again, or
the file held zeros`. Which of these it was, the disk does not say, and none is the likely one: a drive may give zeros
for blocks it was told are free, but on [virtual disks under Windows 11](../findings/trim-2026-12-23/README.md) none
of the deleted clusters read as zeros for that reason, and those that did had been allocated again. Where the volume's
bitmap has all the file's clusters in use now, that is said instead (`only zeros: what its clusters hold now,
allocated again`). The row keeps its hashes, but they are those of so many zeros, so they are matched with no set:
`verdict` and `sets` are empty. Such a row is still listed where a set holds the zeros' hash, with that set named in
`note`, and the summary counts them all as `only_zeros`. Where only some clusters are zeros, `note` gives the count
(`1 of its 2 clusters hold only zeros`) and draws nothing from it. The manifest's `notes`, `cat`,
[`fat-orphans`](#fat-orphans), [`udf-history`](#udf-history), [`xfs-deleted`](#xfs-deleted), [`xfs-log`](#xfs-log) and
the other recoveries of deleted files use the same words. Nothing is said of a live file, or of a deleted one that is
empty or kept in its MFT record, nor of the part of a file past its valid data length.

A file that has no hash is in no set, and that says nothing about it. The notes count these files by the reason: not read, cut short with
their archive, partly on sectors that the acquisition could not read, or over `--max-size`.

A set's rows are matched whole (feature `hashset-rows`). A file matches a row when every hash the row has equals the
file's; it is set aside as known-good only when that row has a SHA-384, SHA-256 or SHA-1 (an NSRL RDS 2.x row, MD5 and SHA-1,
needs both to agree). A row whose MD5 or SHA-1 equals the file's while another of its hashes differs is another
file's: verdict `conflict`, shown in every view (a planted MD5 or SHA-1 collision looks like this). A row with an MD5
alone (an md5sum list) gives `md5-only`: a lead, never set aside. A file a known-bad set holds is known-bad, whether
by a whole row or an MD5 alone, even if a known-good set holds it too. Where every row of a SQLite or Postgres set has
a SHA-256 (NIST's RDS v3), MD5 and SHA-1 are not looked up when SHA-256 is, so a conflict there is not seen: no row
of that set holds the file. A set's SHA-384s are read only from a column named `sha384` (or `SHA-384`), as in a cdexp
export manifest, never told by length (SHA3-384 is as long); a Postgres set imported from 2026-12-12 keeps SHA-384
too, an older table has none (feature `hashset-sha384`).
Every file is read whole, so on a cloud disk this reads the volume's data: name folders, or use `--max-size`, to read
less. The API's `hashset` analysis takes `sets` (the names of registered sets, required; never a path), `path`,
`show`, `deleted` and `max_size` (feature `hashset`).

### burns

Disc burns that left staging files: the `DAT#####.tmp`, `FIL#####.tmp` and `POST#####.tmp` files a burn writes and
then deletes (one number for a FIL/POST pair; in the user's Temp folder on Windows 7), taken from the change journal
and grouped into burns by time, with the cdrom driver's events (133, and 113) from System.evtx at the same time. NTFS
only (the journal). The burn type is not inferred from them: see below.

```
cdexp burns [-v LABEL] [--format csv|json] [-o FILE] DISK
```

One row per likely burn (a group of staging files close in time: an inference from their names and times, not a
record of a burn): `session`, `started` and `ended` (UTC, from the staging files' first and last journal records),
`staging_files`, `folder`, `burn_numbers` (the FIL/POST number), `queued_files` (files deleted from a user's Burn
folder, "Files Ready to Be Written to the Disc", during the burn or within 120 s of it: Windows removes them once
written, so likely what the burn wrote, an inference by time), `queued_detail` (the same as a JSON list, each with
its deletion record: `name`, `deleted`, `file` (MFT segment and sequence) and `folder`, so a name used again by
another file is told apart; `staged`, when that file was created in the Burn folder, while the journal still holds
it; and `earlier_copy_binned` (`at`, `file`) when another file of the same name had been moved from the Burn folder
to the Recycle Bin before it was staged: a second copy, staged again. On the Data Leakage PC, burn 4's de, pd, prog,
prop and tr were staged at 20:40:55 and deleted at 20:43:20, and the Recycle Bin's 19:51:47 for those names is the
first copies', de's being file 23461-21), `in_folder_at_start` (what the Burn folder held as the burn began, at
its top, a folder counted once: each item the journal saw arrive, made there or moved in, renames within the folder
followed, with when and how it left: `deleted` as Windows clears what it wrote, `recycled` or `moved out` by someone,
or `still there, or gone with no record`; on the Data Leakage PC, burn 1's five folders, staged at 19:46 and recycled
at 19:51:47, two minutes after it, so never among its queued files), `drive_events` (`TIME event 133 (record N)`)
and a
`note` (every staging file deleted by its end; or no FIL/POST pair among them). A cdrom event with no staging files
near it gets a row of its own. Event 133 is the drive taken for exclusive use; `evtx`'s `decoded` column names the
caller that asked ("Windows" suggests Windows' own burning, an inference). The burn type is not inferred: these are
burns that left staging files. On the CFReDS Data Leakage PC they are the four burns of 2015-03-24 that NIST's key
calls mastered ("with a CD/DVD player"), with events 133 at 19:47:47, 19:56:11, 20:24:46 and 20:41:21 UTC (the key
names the event 113; the image logs 133). Whether a Live File System ("like a USB flash drive") write leaves such files
has not been tested (it needs a disc recorder), so this says neither way; [`udf-history`](#udf-history) reads such a
disc itself.

### clock-changes

```
cdexp clock-changes [-v VOLUME] [--check-time TIME]... [--format csv|json] [-o FILE] DISK
```

`--check-time` (repeatable, at most 200) says of a time from anywhere (a registry key's, a file's, a mail's) whether this
Windows wrote it on a wrong clock, by the rules `--clock-corrected` follows. The time is ISO 8601, read as UTC unless it
gives an offset. The answers are the first messages, and `summary.checked_times` (each `time` as given, `utc`, `verdict`,
`corrected`, `estimated`, `note`). The verdicts:

| Verdict | Meaning |
|---|---|
| `corrected` | on a clock a logged change set right; `corrected` is the time without that error |
| `after_correction` | after a logged change set the clock, before the next boot or change: no correction applies, if that change set it right |
| `ambiguous` | the clock ran that stretch twice, so the time may be right or wrong; not corrected |
| `inferred` | in a stretch only the logs' record order shows, with no change logged; not corrected |
| `slow` | on a clock a logged change set forward; not corrected, as an earlier session can have written the same time |
| `measured` | in an inner image's last session: the offset at its shutdown; `estimated` is the time by it, never `corrected` |
| `estimated` | in a session with no correction logged: the other sessions' offset, to within the seconds `note` says; `estimated` is the time by it, never `corrected` |
| `not_known` | nothing covers the time, and the clock was off elsewhere, or a log is not there or was not read whole; `note` gives what is known: the most the clock can have been fast, or why a time is not judged as the session table reads (a clock set forward may have stopped before that, rather than been slow since the boot) |
| `not_checked` | the check itself failed, for the reason in `note`; the rows are given all the same |
| `no_wrong_clock_shown` | the logs show no wrong clock at all, which does not prove it was right |

Only a time this Windows wrote can be judged so: not one from another machine, such as a mail server's.

Each change of the system clock Windows logged: the System log's Kernel-General event 1 (old time, new time, reason)
and the Security log's event 4616 (also the process and account that changed it). `jump_seconds` is new minus old;
`large` marks a jump of more than 60 s. Windows Time's corrections are fractions of a second. A clock set wrong at
boot, or set by hand, jumps by minutes, hours or days, and timestamps written before such a jump are in the old,
wrong time. On the Data Leakage PC, setup (`msoobe.exe`) set the clock back 2.8 days on 2015-03-22, and the clock
jumped forward 674 s on 2015-03-23 and 2,640 s on 2015-03-25: a guest resumed with its clock stopped.
`events_in_window` lists the logons, logoffs, startups and shutdowns (Security 4624, 4634, 4647, 4608, 4609; System
6005, 6006, 6008, 1074, Kernel-General 12 and 13, Kernel-Power 41) logged with times between a large jump's old and
new time: set back, the clock ran those times twice, so such an event may come from before or after the change; set
forward, it never showed them. On the Data Leakage PC, the 2.8 days setup set back hold 172 of them. A logon
Windows logged twice, for its two sessions (`evtx`'s `linked_logon`), counts as one event; its
second record is still listed, as `logon, second record`.

`wrong_since`, for a clock set back, is when it had gone fast if the change set it right: the last boot logged before
the change (a clock set wrong at boot from the hardware clock), or the last large change before it. This is an
inference. A clock set forward gets none: it had most often stopped while the machine slept or a VM was paused, a
moment nothing logs. `logged_again` counts the records the same log wrote after the change with times in that
stretch: 0 means the clock did not run it again while the log was kept, so a time in it was written on the fast clock.
`timeline --clock-corrected` corrects those times (below). On a Windows 11 VM in Parallels, 16 of 898 large changes
were set back (Windows Time and Parallels Tools, by an hour to 12 days, about a minute after a boot), none run again;
the 882 forward ones were resumes.

A clock set forward over times the same log had already written is another case. `already_past_old` counts the
records the log wrote before the change with times after its old time. When there are any, the clock had been set
back with no change logged, most often at boot from a hardware clock kept in another zone (local time read as UTC, or
the reverse), and this change set it right. Only records since the log's last large change before this one are
counted: before it the clock was another one (a fast clock that a logged change set back leaves such records too).
`slow_since` is then the first boot the log wrote after those records and before the change (its time on the slow
clock; empty when there is none), and `stamped_early` counts the records from that boot to the change with times up
to `old_time`, each stamped about `jump_seconds` early; the records counted in `already_past_old` are on the right
clock. `logged_again` is counted for every clock set back that has a `wrong_since`, however long the log and however
many set-backs it holds (before 2026-11-20 it was left empty past a budget of records looked at, which `timeline
--clock-corrected` takes as "may have run again"). `past_old_by` names a large set-back logged in another log (most
often Security's 4616, when System's own record of it has rolled over) that reached past those records and came back
before `old_time`: a fast clock it set right can have written them, so no `slow_since` is inferred.
This is an inference too, and `timeline --clock-corrected` does not correct these times: the earlier session can
have written the same times rightly. On the Windows 10 desktop the MCP server examined, a jump from 19:58 to 00:58
came after records of 00:17 and 00:46.

One change logged by both logs (the System log's Kernel-General 1 and the Security log's 4616, their old and new times
within 2 s of each other) keeps both rows, each naming the other in `also_in`; `summary.changes_distinct` counts it
once. Neither row's process or account is taken for the other's: a record can be written by whoever controls the
machine, so compare them.
`summary.sessions` is the plain reading, one row per session from a boot to the next (a boot's several start
events are one). The rows are in the order the logs' records have the boots, not by time: a boot on a wrong clock has a
time before or after its neighbours'. Each has `boot`, `until` (the next boot by its own clock, so it can read earlier
than `boot`: `until_earlier_seconds` is then there, by how much), `last_logged` (the last time its records show on the clock it ended on, where known), the `corrections` logged in it (when, how many seconds, whether the
clock was fast or slow, by which record) and `offset_at_boot`, the first correction's offset, or "not known" where none
was logged. Where two or more corrected sessions agree to within a minute, a session with none logged has an `estimate`
of that offset, labelled as not measured there, `estimate_seconds` (positive: the clock was fast) and
`estimate_within_seconds`, how far those sessions differ from it (at least 1). No estimate is given where it would put the
boot before a time that a clock already set by a logged change had reached, by the log's record order: the session then has
that time as `set_clock_read`, and `most_fast_seconds`, the most its clock can have been fast (negative: the least it was
slow). On the Windows 10 image four of the five sessions with no correction logged are such, each booted 53 to 1,700 s after a set
clock, where the others' 7,198 s had been given before. Each session has one `verdict` in a few words, and the first note gives
them as a table, a line a session, before the prose: `set forward|back N s at boot (T)` where its first correction came
within two minutes of the boot (its times after that on the corrected clock), `N s fast|slow from boot until T, then
corrected`, `estimated about N s fast|slow (no correction logged)`, `unknown: no correction logged, at most N s fast by the clock set
before it`, or `unknown: no correction logged`. On the Windows
10 image the 04-29 19:58 session reads `set forward 18002 s at boot`.

`summary.last_session` is the last boot by the log's own record order (`boot`), not by its time, which a clock running
fast puts too late, with the last time the clock was set in that session (`clock_set`: a large change, or a step back no
change logged; empty when none), the shutdown logged after both (`shutdown_logged`), a clock change only another log has
that may fall in it (`clock_set_elsewhere`), the logs not there, not read, or read in part (`logs_not_read_whole`), and the `log`. For a virtual disk inside another image, the offset `system`'s
guest clock measures at the shutdown holds from there on, and `--clock-corrected` offers it beside times from there to the
shutdown. It is not offered, and the messages say why, where that log has no shutdown at the SYSTEM hive's `ShutdownTime`
(the machine crashed later, or was imaged running), where `clock_set_elsewhere` names a change, or where a log is not
there or was not read whole. `summary.guest_clock`, and one of the first messages, give that offset with the times it stands
for: `offset_seconds` (the guest's clock less the host's), `guest_shutdown`, `host_modified`, `host_file`, `from` and
`until`, or, where it stands for no session's times, the reason in `not_offered`.

`summary.affected_windows` lists each large change's window: `from` its new time `until` the next large change's old
time (empty for the last), `clock_moved_seconds` (how far the change moved the clock, not how wrong the window's times are:
`summary.sessions` says that, as far as it is known), and the change's record: a
time recorded inside a window was written on the clock that change set. Which clock was right is what
`wrong_since`, `already_past_old` and `stamped_early` weigh; the windows only say which times one change touched.

**Set-backs no change logged.** A log writes its records in order, so a later record stamped more than two minutes
before the one written just before it means the clock was set back between them, and no change says so. Where no
logged set-back (a large change to an earlier time) fits it, setting the clock to within two minutes of the later
record's time by a jump within two minutes of the step's (each change fitting one step at most, and at most 64 looked
at for one step, said when that is reached), each such step is a row of its own, after the logged ones: `source` `no change logged: the log's own records step
back`, `old_time` and `new_time` the two records' times, `record` empty and
`reason` naming both records. **Records written late at a boot** also step back, and are no clock change: the event log
service writes its own start (6005), then the last records of the session before, which waited for it, then the boot's
start (Kernel-General 12), stamped just before its own. Such a step has the `source` `not a clock change: records written
late at a boot`, is counted in `summary.steps_written_late` alone, and says nothing of the session before (all 12 on the
2012 USB scenario's virtual machine that no logged change made, and 6 of the Data Leakage PC's 8). In a
log that begins at that boot there is no session before to compare with: the `source` is then `not known: records stamped
before the log's first boot`, counted in `summary.unlogged_steps`, and no other time is flagged for it (on the Data
Leakage PC, the installed image's records of 2010). At a boot (an `event log started` within the next few records), when a large forward
correction logged in the same log after the boot and before that log's next boot, within a day, is at least the step and no more than a day over it, the reason says the
session the boot starts began slow, names that correction, and gives how long the machine was off between them (the
correction less the step): on the Windows 10 image, the 04-30 boot's step of 17,554 s is that session's slow start,
set forward 18,002 s at 00:58:42, the machine off about 448 s. Otherwise it says the session before ran fast and was
set right as it started, or the one it starts began slow with no correction logged, and that which is not known (a
virtual machine's time sync does either). Each is an inference from record order. They count in `summary.unlogged_steps` and are
listed apart in `summary.inferred_windows` (`from`, `clock_moved_seconds`, `log`, and `explained_by`), never in the
logged changes' windows. A step a logged set-back explains is listed too, its `source` naming that change's record,
so a crafted change record cannot make a step disappear unseen; a change whose jump is not the step's explains
nothing. At most 200 steps of each kind a log are listed, a note counting the rest;
`summary.unlogged_steps` counts every unexplained one, listed or not.

**What a row rests on.** `basis` is `logged` (a change that a log recorded), `record order` (a step back in a log's own records),
`before first boot` (such a step that nothing can judge) or `written late` (no clock change). Count the clock changes by the rows with
`logged`, and `summary.changes_distinct` where both logs have one. On a step that a logged set-back explains, `explained_by`,
`explained_record` and `explained_log` name that change's source, record and log: the step is that change seen again, not a second one.

`summary.verdicts` has a sentence for each stretch of times written on a wrong clock. `summary.stretches` has the same stretches, in the
same order, in fields: `from`, `until`, `clock_off_seconds` (positive: fast), `basis`, `logged_again` and `verdict`, a few words. Where
`verdict` starts with `perhaps` or `most likely not`, only the record order shows the stretch.

Columns not named above: `logged`, `new_time`, `source`, `user`, `log` and `record` beside `old_time`, `reason` and `process`.

### packages

List a Linux system's packages: what is installed, and when each was installed, upgraded or removed.

```
cdexp packages [-v LABEL] [--format csv|json] [-o FILE] DISK
```

One row per record: `source`, `time` (UTC), `time_local`, `action`, `package`, `arch`, `version`, `old_version`,
`status`, `installed_now` (whether dpkg's status has that package, of that architecture, installed; an "all"
package apt logs under the system's own architecture is found too), `commandline`, `requested_by`, `by_hand` (true for a command run outside the installer, false for
the installer's own, empty where no command line was recorded), `note`. From `/var/lib/dpkg/status`, what is installed now (`installed
now`, a package with triggers still to run too, or `listed (deinstall ok config-files)` and the like), with the changes an interrupted dpkg left
in `/var/lib/dpkg/updates` read over it, as dpkg does (`source` names the file, `note` what status says); from `/var/log/dpkg.log` and its rotated and `.gz`
copies, each `install`, `upgrade`, `remove`, `purge` and `disappear` (a package dpkg dropped as another took over
all its files), its lines not in dpkg's form counted in a note; from `/var/log/apt/history.log` and its copies, each package
of each apt run, with the run's command line and who asked (`Requested-By`), a dependency noted as `automatic` and a run apt ended with an
`Error` noted on its rows; from
`/var/lib/rpm/rpmdb.sqlite` (RHEL 9, Fedora 33 and later), each package's header: name, version and release,
architecture and `INSTALLTIME`. dpkg's and apt's logs record local time: it is converted with the volume's zone, as
`timezone` finds it. rpm's older Berkeley DB `Packages` file is not read (a note says so). On the OSDFCon 2019
webserver, `eggdrop` (an IRC bot) was installed at 2016-05-04 15:44:58 UTC by `apt-get install eggdrop`.

**Installs run outside the installer** (typed by hand, or run by a script). apt's history keeps each run's
command line. The installer runs apt with
`-o APT::Status-Fd=N` (its progress pipe); a command a person typed has none. Rows installed by such a command say so
in `note`, and a note lists every install command run outside the installer (typed by hand, or run by a script), oldest first, with its time, who asked (`Requested-By`, when
apt recorded it), how long after the installer's last run, and the packages it installed (`summary.installs_by_hand`
counts them). On the webserver image the last three, 31 days after the installer, are `apt-get install ngircd`,
`apt-get install tcl tcl-tclreadline` and `apt-get install eggdrop`, within a minute of each other on 2016-05-04: an
IRC server and an IRC bot, among 2,066 rows.

**Packages not installed now.** Each package dpkg's log or apt's history shows that dpkg's status does not list as
installed gets one more row for each architecture of it, `source` `(dpkg's status and the logs)`, `action` `state now: ...`: `removed, its
configuration files kept`, `purged`, or `not in dpkg's status (purged, or its record lost)`, with `time`, `version`
and `note` from the logs' last record of it (`summary.not_installed_now` counts them). So a package installed and
later removed reads as such, not as one that was never there.

### zfs-history

```
cdexp zfs-history DISK -v PART:zfsID [--format csv|json] [-o FILE]
```

A ZFS pool's history, as `zpool history -il` shows it, read from the pool itself (any dataset's volume of the pool
names it): one row per record, `time` (UTC: the pool records seconds since 1970), `txg`, `kind` (`command`, a
`zpool` or `zfs` command as typed, or `internal`, ZFS's own event), `command`, `event` and `detail` (an internal
event's name and text), `dataset`, `dataset_id` (a dataset destroyed and made again under its name has another),
`hostname`, `uid` and `zone`. Whatever else a record holds is in `detail`, as JSON. A call a program made to ZFS, by the `zfs` command
or by any other program, is an internal event named `ioctl create`, `ioctl snapshot` and so on, with the `uid`, the
host and, as `detail`, its arguments (JSON): a dataset or snapshot made without the `zfs` command shows there. The records of the pool's creation are kept for
good; later ones are a ring, and records the ring overwrote are counted in the notes. Checked on the fixture pools:
the commands the script that made them ran, in order, with the VM's host name.

### crypto-inventory

List the cryptography a volume holds or uses, each item classed by what breaks it.

```
cdexp crypto-inventory [-v LABEL] [--format csv|json] [-o FILE] DISK
```

It reads, on a Linux, macOS or Windows root:

- certificates in `/etc/ssl`, `/etc/pki` and the CA certificate folders (a bundle gives one row per certificate):
  the key's algorithm and size, the subject, the issuer, the validity, and the signature algorithm;
- private key files there: their type only (from the PEM label, or the PKCS#8 algorithm). The key is never printed;
  an encrypted one is said to be so;
- SSH: the host keys (`/etc/ssh/ssh_host_*_key.pub`), each account's `.pub` keys and `authorized_keys` lines, and the
  algorithm lines of `sshd_config`, `ssh_config`, their `.d` folders and each account's `~/.ssh/config`
  (`KexAlgorithms`, `HostKeyAlgorithms`, `Ciphers`, `MACs` and the like), one row per algorithm named;
- nginx's and Apache's TLS settings (`/etc/nginx`, `/etc/apache2`, `/etc/httpd`): protocols enabled that are broken
  now (SSLv3, TLS 1.0, TLS 1.1), each cipher suite named (not keywords such as `HIGH`, nor exclusions), and each
  key-exchange group (`ssl_ecdh_curve`, `SSLOpenSSLConfCmd Groups`). A file that sets up TLS but names no group
  gets one row, `OpenSSL's defaults`: the server's OpenSSL chooses, and from 3.5 that offers X25519MLKEM768 first. A
  link (Debian's `sites-enabled`) is read through to its file, whose rows say which link enables them, and each
  file an `include`, `Include` or `IncludeOptional` names is read wherever it is (a glob too, four levels deep); a
  link or include leading to nothing on the volume is said;
- the encryption of each volume of the disk, read from its own header with no key: LUKS (the cipher, the key size,
  and each key slot's key derivation and its cost), BitLocker (the cipher of its full-volume key, the Elephant
  diffuser of Windows Vista and 7 said), FileVault (AES-XTS, as APFS defines it), and ZFS native encryption (its
  suite once the dataset is unlocked; said as unread while locked). AES-128 carries a note: a quantum computer would
  halve it to about 64 bits;
- Windows' certificate stores: the machine's in SOFTWARE (`SystemCertificates`, its Group Policy copy and
  `EnterpriseCertificates`), each user's in NTUSER.DAT, and each user's store files
  (`AppData\Roaming\Microsoft\SystemCertificates`), each certificate's store (`ROOT`, `CA`, `My`, `Disallowed`...)
  named in `detail`. A certificate in `Disallowed` is one Windows distrusts.

Columns: `source` (the file, and `:LINE` for a line of one), `kind`, `algorithm`, `size` (bits), `class`, `detail`,
`note`. The class comes from one fixed table, dated in the notes, never from a score:

| Class | What it means | Examples |
|---|---|---|
| `broken now` | known classical attacks break it | an MD5 or SHA-1 signature; RSA or DSA under 2048 bits; 3DES, RC4 |
| `quantum-vulnerable` | sound today; a large quantum computer would break it | RSA, ECDSA, Ed25519, (EC)DH and X25519 key exchange |
| `post-quantum hybrid` | a classical and a post-quantum algorithm together | `mlkem768x25519-sha256`, X25519MLKEM768 |
| `post-quantum` | NIST's post-quantum algorithms alone | ML-KEM, ML-DSA, SLH-DSA |
| `symmetric` | a quantum computer at most halves its strength | AES, ChaCha20, HMAC |
| `unknown` | not one the table names | said, with what was found |

Every row is shown (the owner's decision, 2026-12-11), so a 2026 system lists many `quantum-vulnerable` items; the
summary counts each class. It is an inventory, not a judgement of the system. Captured TLS traffic is read by `pcap`
(the key exchange offered and chosen, post-quantum or not): together they are the five sources of
docs/design/pqc-audit.md.

### containers

List the containers of a Linux volume, and their images, pods and volumes, as Docker, Podman and containerd recorded them.

```
cdexp containers [-v LABEL] [--root ENGINE:PATH ...] [--format csv|json] [-o FILE] DISK
```

One row per thing, `record` saying which: `store` (a folder an engine keeps its data in), `container`, `pod`, `image`, `volume`, `login`
(a registry that a user logged in to) or `leftover`. A row has `engine`, `store`, `id`, `name`, `image`, `image_id`, `state`, the times
`created`, `started` and `finished` (UTC), `exit_code`, `command`, `mounts`, `ports`, `network`, `namespaces` (those of the host or of another container
that it uses), `restart`, `privileged`, `cap_add`, `env_names`, `labels`, `log_path`, `upper_path` (the folder with what the
container wrote: read it with `ls` and `cat`), `named_by` (what names it), `source` (the file it was read from) and `note`.

**Where it looks.** The usual folders: `/var/lib/docker`, the snap's, `/var/lib/containers/storage`, `/var/lib/containerd`, k3s's, and in each home
`.local/share/docker`, `.local/share/containers/storage` and `.local/share/containerd`. And those the volume's configuration names: `data-root` in a
`daemon.json`, `--data-root` and `--root` in the services' units, `storage.conf`, containerd's `config.toml`. Links are followed. A store
on a volume of its own is read there with `--root`, for example `--root docker:/` or `--root podman:/storage`. Docker keeps images and layers
in its own store or, since Engine 29 on new installations, in containerd's: both are read, and one that is no longer used too.

**What it says, and what it does not.** A row says what the engine's files say; whoever controls the machine can write them. `privileged`,
added capabilities and mounts of `/` or of the engine's socket are given as recorded, with no judgement. `running` means that no stop was written: the
machine was on when the disk was copied, or lost its power. containerd does not record whether a container ran, so its rows have no
`state`. An image's `created` is what its builder wrote.

**Secrets.** An environment variable is given by its name and whether it has a value, never the value. A command is shown by its program and plain
paths, and its other words are counted. A label that looks like a secret has its value left out, by a list of words that is not
complete. `cat` of the file in `source` shows all of them, so treat that file as you would the secrets.

**Leftovers.** `leftover` is a layer, a volume's folder or a container's folder that nothing names: a removal, a crash, a pull that was cut off or
another program can leave it. Where a list or database that could name it was not read whole, nothing is called a leftover, and the store's
row starts with `NOT READ WHOLE`. Pages that a database freed can hold removed containers; they are counted, not read.

**Not read:** Kubernetes' own records (etcd, the kubelet's folder), LXC, and images in an archive (`docker save`). Writable layers are
found for the storage drivers `overlay2`, `overlay` and `fuse-overlayfs`, and containerd's snapshotters that keep folders.

### webapps

List the web applications a Linux server serves, each with its version, read from the application's own files.

```
cdexp webapps [-v LABEL] [--format csv|json] [-o FILE] DISK
```

Where it looks: every document root and alias the web server's configuration names (Apache's `sites-enabled`,
`conf-enabled`, Apache 2.2's `/etc/apache2/conf.d`, `apache2.conf`, `httpd.conf` and `conf.d`, links followed as Apache follows them; nginx's
`sites-enabled`, `conf.d` and `nginx.conf`: `DocumentRoot`, `Alias`, `ScriptAlias`, `root`, `alias`), the usual roots
(`/var/www`, `/var/www/html`, `/srv/www`, `/srv/http`, `/usr/share/nginx/html`) whether named or not, and a folder a
root holds through a link. Under each, an application is found by its marker file, at most three folders down, and
its version read from the line its project writes it on: Drupal (`includes/bootstrap.inc`, `core/lib/Drupal.php`),
WordPress (`wp-includes/version.php`), Joomla (its version classes), phpMyAdmin, phpPgAdmin, OpenDocMan, Moodle,
Nextcloud and ownCloud (`version.php`, told apart by their lines), MediaWiki and Roundcube; and Webmin, a server of its
own, by its `version` file.

One row per application: `application`, `version`, `folder`, `root`, `named_by` (the configuration file and line,
or why the root was read), `marker` (the file the version came from) and `marker_modified`. Every folder directly
under a root that holds no known application is a row too, with `application` empty and a note to read it: an
application the table does not know, or files put there by hand. An alias names one application's folder, so its
own subfolders are not rows. A root the configuration names that is not on the volume is said.

**Packaged applications.** The folders a distribution's package puts an application in (`/usr/share/phpmyadmin`,
`/usr/share/phppgadmin`, `/usr/share/wordpress`, `/usr/share/roundcube`, `/usr/share/mediawiki`,
`/usr/share/drupal7`) are read whether the configuration names them or not, `named_by` saying so. Where the folder is
gone but dpkg's status still lists the package, or its configuration folder (`/etc/phpmyadmin` and the like) is left,
the row says the package was removed and is not served now, with the version dpkg kept (`summary.removed_packages`);
[`packages`](#packages) says when. **The web server's and PHP's packages** installed now (`apache2`, `apache2-bin`,
`nginx`, `lighttpd`, `php*`, `libapache2-mod-php*`) are rows too, each with its version from dpkg's status
(`named_by` `dpkg's status: installed now`, `summary.server_packages`). On the OSDFCon 2019 web server: Apache
2.4.7-1ubuntu4.9 and PHP 5.5.9+dfsg-1ubuntu4.14, Drupal 7.26 also in `/usr/share/drupal7`, and phpMyAdmin 4.0.10 and
phpPgAdmin 5.1 removed. Feature `webapps-packaged`.

On the OSDFCon 2019 web server (VulnOSv2): Drupal 7.26 in `/var/www/html/jabc` and OpenDocMan 1.2.7 in
`/var/www/html/jabcd0cs`, under the `DocumentRoot` that `sites-enabled/000-default.conf` (a link to
`sites-available`) names; the `/usr/share/javascript` and `/usr/lib/cgi-bin` aliases and OpenDocMan's
`/var/www/odm_data`, listed to read. Its phpMyAdmin configuration and `phppgadmin` folder are deleted names only,
so not listed.

### sqlite

List any SQLite database's records without SQLite: the live ones, older copies of rows its `-wal` still holds, and
deleted ones left in free space, from the file and its `-wal` read live or deleted.

```
cdexp sqlite [-v LABEL] [--table NAME]... [--state live|older copy|deleted]... [--format csv|json] [-o FILE] DISK PATH...
```

One row per record: `file`, `table`, `rowid`, `state` (`live`: in the newest copy of a page a table reaches;
`older copy`: an earlier version of its page, in the `-wal`; `deleted`: carved from a page's free space, or in a page
no table reaches any more), `where` (the page or the `-wal` frame), `values` (a JSON object, blobs in hex) and
`note` (a value cut where its page ends: overflow pages are not followed, but for a row whose list of column types goes on
there, which is read whole). Every row in use is given, also one that is like another in all but its `rowid`; of a row's
copies with the same rowid and values one is given, the one in use first. A row in use that cannot be read is
counted in a note, with its table and rowid. An older or deleted record of five columns that reads as one of
SQLite's own list of tables says so in its note.

A database's header can say that some bytes at the end of every page are kept for an extension (Apple's SQLite keeps 12).
They are not left out, as the header is easily edited: they are searched with the rest of the page, and a row that lies in
them, live or deleted, says so in its note. The number only tells how a long row is divided between its page and its
overflow pages, as it does for SQLite; where that leads to no page and the whole page's size does, the latter is used. A
note gives the number, and on how many pages in use those bytes are not zeros.

Nor does the list of tables, or a page's first byte, keep a row from you. A note says where a page is in the b-trees of
more than one table, or by its first byte holds no rows though it does. Rows there, and rows on a page of the list of
tables itself, are given to the table whose columns they fit, and their `note` says that the table is a guess. On a page whose
first byte is wrong they are given as `deleted`. Rows are not looked for in the free space of an index's pages, or of
those that only lead to others.

The rows of a `WITHOUT ROWID` table are read from its index: those in use, and older copies in the `-wal`, each noted as
perhaps another table's. They have no `rowid`. Its deleted rows are looked for in the free space of its own pages, and
on pages no table or index has now (after `DROP TABLE`, or a `DELETE` of every row), where a row is told by its columns
alone and may be an index's entry, which its note says. The note also says whether SQLite lists the page as free: on one
it does not, the row may be a part of a long value in use (and on a free one, of a value deleted since). A partly overwritten row that agrees with a listed one in its
whole key and all that is left of it is a copy, counted in a note and not listed. SQLite writes over the types of the first value or two of a row deleted
by itself: it is then read by the size of its freed space, and its note says so. A value that can be read in more than
one way is null, and the note gives what it may be (`a and then b are together 'left3right3'`). Such a row's values are
wrong where a later row took part of its space, so check them against another source. A deleted row of a table with one
short column is mostly not found. A column SQLite works out when asked (`GENERATED ... VIRTUAL`) is not stored, so it is not among the `values`.

A row in use is told to be a table's by the page it is in, as SQLite tells it, with whatever types it holds. A row
written before a column was added has no value for it: the value is null and the note says so, where SQLite shows the
column's default. A deleted row on a table's page is tried as that table's first. One on a page no table reaches any
more (or in an earlier copy of a page, which may have been another table's) is told by its columns alone, and when
several tables have the same, its note names the others it may be of. Deleted rows from before a column was added are
found too, where the lengths in the row or its freed space confirm how many values it has.

SQLite's own tables (`sqlite_sequence`, `sqlite_stat1` and the like) are listed as any other; their deleted rows are
looked for on their own pages only.

**What a `-wal` keeps from before.** When all of a `-wal` is in the database, SQLite starts the log again from its
front and writes over it little by little: the frames after the new ones are pages of the database as it was. They are
read as older rows, never as live: `state` is `older copy` or `deleted`, `where` names the frame, and the note says how
many times the log was started again since (SQLite counts that in the log's marks). So is a transaction's part that SQLite
does not use, with the note saying so: rolled back, not finished, or after a frame whose checksum does not hold; its
rows may never have been in the database. The frames in use are told as SQLite tells them: the log's marks, checksums that
run on from the header's, up to the last commit. A frame's checksum runs on from the one before it, so the first frame left
after the new ones cannot be checked, and its rows' notes say that. A row that is live, or found in what the database
holds now, is given once, as that. A note counts these frames, and says when part of a `-wal` was not read, whether or not
there are rows. SQLite uses nothing of a `-wal` whose header is damaged. Its frames are still read here, found where one's checksum
runs on from the one before it (at least two are needed, past at most 8 KiB of damage). Their rows are given as older ones, and a
note says that they can be newer than the file's.

0 rows are said to be one of four things, first in the notes and in the summary's `no_rows`: `not read` (found, and not a
database, encrypted, cut short, damaged, or not readable; a `-wal` read in part or not at all, or a frame it
kept from before that is not shown to be empty; or pages with data that no table, list of free pages or map has), `left out` (records read, none of the table or state asked
for), `not found` (one of several files is not on the volume; when none is, the command fails) and `empty` (the
list of tables and every table's pages were reached and hold no record; pages that still hold bytes of what was deleted
are counted). With several files the first of these that any
file has is the summary's, and the note gives each file's own. A file that cannot be read stops no other.

`--table` ignores case, as SQLite's names do. The notes say why a file gives no rows, or fewer than it might: a table
asked for that it lacks, tables with no record found, records left out by `--table` or `--state`, and each table that
is **not read**: a `WITHOUT ROWID` table whose key this reader does not parse (open an exported copy
with SQLite), a virtual table (what it stores is in the tables named after it), or a `CREATE TABLE` this reader does
not parse.

Text is read in the encoding the database's header names: UTF-8, UTF-16LE or UTF-16BE (FileZilla's `queue.sqlite3`
is UTF-16LE), and a note says which when it is not UTF-8. A `-wal` with no database file left is read as UTF-8, and
said to be.

When SQLite deletes a row, it usually writes a freeblock header over the first 4 bytes of the row's cell (a row beside
the page's unallocated space, such as the last one written, keeps them in SQLite 3.51.0 and loses them in 3.40.1). With small numbers, those are the payload length, the rowid, the record header's
length and its first type. Such a row is read from the types that follow when what was lost is known: the header's
length alone, or that and the first column's type when the first column is the rowid alias (`INTEGER PRIMARY
KEY`, always stored as NULL). Its `rowid` is empty, and its note says that the rowid is lost. This is done
inside a freeblock on the page's own chain, and in unallocated space where the size in that header fits the row; and
only for tables with a text column, whose values confirm the row. Where a later row was written over part of it, the
note says so, and the value's last bytes can be the later row's. A database whose file was written over is
read from its `-wal` alone. The reader (`sqlitecarve.py`) is the one `google-drive` uses; its limits are described
there.

### forte-agent

```
cdexp forte-agent [-v LABEL] [--format csv|json] [-o FILE] DISK
```

Forté Agent, the Windows newsreader, from each Data folder that holds AGENT.INI beside GROUPS.DAT. One row of `kind`
`account` (the INI's name, address and news and mail servers; a saved password is said as saved, its value never
given), one per subscribed group (`group`, `store`: the group's article file, named for its ID in hex, and
`articles`), one per Agent folder (Trash, and Outbox or Sent where kept), and one per full article kept (`name` the
From, `subject`, `date` as its Date header gives it, `message_id`, `newsgroups`, `newsreader`, the start of its
`body`, and `from_this_account` where its From is the account's address: a post of the user's own). Agent's formats
are not published; what is read was worked out from the CFReDS Hacking Case's Agent 1.93: `subscribed` is GROUPS.IDX's
flag 0x80, an inference (there its 18 groups include every group with a store, and 16 are in NIST's answer for the
groups Mr. Evil subscribed to); a store of Agent's binary overview records only is counted and said, not read. On the
Hacking Case: the account Mr Evil, whoknowsme@sbcglobal.net on news.dallas.sbcglobal.net, 18 subscribed groups of
35,559 listed, 38 full articles in six stores, none from the account.

Columns not named above: `server` (the news or mail server) and `note`.

### google-drive

List what Google Drive's desktop client did and kept: its sync log's events, and its databases' rows, live and
deleted.

```
cdexp google-drive [-v LABEL] [--format csv|json] [-o FILE] DISK [PATH ...]
```

With no PATH, every account folder under every user's `AppData/Local/Google/Drive` (`Library/Application
Support/Google/Drive` on a Mac): Google Drive 1.x and Backup and Sync 2.x and 3.x, whose first account folder is
`user_default`. Drive for desktop (2017 on, DriveFS) keeps another format, not read here; a note names any `DriveFS` folder on the
volume. Each file is read live, or
deleted where its data still is: signing out deletes the databases. A PATH is a file, or a folder for every one under
it.

One row per event or database row: `user`, `folder`, `source`, `time`, `event`, `name`, `path`, `doc_id`, `ino`,
`mft_entry`, `mft_sequence`, `file_now`, `size`, `modified`, `created`, `checksum`, `shared`, `value`, `state`,
`where`, `line`, `note`. Times are UTC.

- From `sync_log.log` (its lines carry their own offset): `client started` (its build), `signed in` (the account),
  `local create`, `modify`, `delete`, `move` (the file system's events, at the time each carries), each change a
  worker completed (`upload create`: a local file sent to Drive; `upload delete`: one deleted here, and so from
  Drive; `download create`, `download change_acl`, ...), `shared` (the client logged a share: its share dialog, which Explorer's context menu opens), the
  entries the client wrote to snapshot.db, `signed out`, and `client deleted its file`.
- From `snapshot.db`: `cloud entry` (a Drive item: `doc_id`, its ID in its drive.google.com link, name, times, size,
  MD5 `checksum`, `shared`) and `local entry` (a synced file: its file ID `ino`, path, time, size, MD5).
- From `sync_config.db`: `setting` (the sync folder, the client's version, ...). The values the client keeps its
  credentials and switches in (`tango_storage`, `feature_switch`) are never shown.

The databases are read without SQLite, from their pages and their `-wal` file's frames (`sqlitecarve.py`):
`state` is `live`, an `older copy` (in an earlier version of its page, which the log holds), or `deleted` (carved
from a page's free space, or in a page no table reaches any more), and `where` names the page or frame. A deleted
`local entry` whose rowid (its `ino`) is lost, the bytes before its header written over, is given the `ino` of the
one file with its name, checksum and size elsewhere in these rows, and that file's logged `doc_id`, its `note` saying
they are matched, not read (on the Data Leakage PC's 1@vss1, `happy_holiday.jpg`: 4313-16 and its doc ID). A deleted
row whose cell began with a small rowid has lost its record header (SQLite writes a 4-byte free-block header over a
freed cell's start) and is not found; one with a large rowid, as Drive's file IDs are, keeps it. A deleted row of a
table of about 60 columns or more (a record header over 127 bytes) is not looked for. On NTFS, `ino` is
the file reference: `mft_entry` and `mft_sequence`, and `file_now` says whether that MFT record holds the file now.

On the Data Leakage PC: informant signed in as iaman.informant.personal@gmail.com on 2015-03-23, and two files were
uploaded at 20:32:45 UTC, shared from the context menu at 20:34, and deleted at 20:42:16 (from Drive at 20:42:20);
`do_u_wanna_build_a_snow_man.mp3` is Drive item 0Bz0ye6gXtiZaVl8yVU5mWHlGbWc, the ID in the "It's me" message's
link. The client signed out on 2015-03-25 at 15:22:47 and deleted its databases; both were written over since, and
their `-wal` files still hold the deleted rows (the MD5s and sizes). When the databases are deleted on an NTFS volume
with shadow copies, a note names them (`1@vss1`, made 2015-03-25 14:57:27, before the sign-out): run `google-drive`
there, where they are live (on the Data Leakage PC, `sync_config.db` with the account's address). The same are
fields of the summary: `databases_state` gives, by account folder, each database's `present`, `deleted` and `sqlite`
(whether its first bytes are SQLite's header, null where none was read: a deleted one whose clusters were used again
is deleted and not SQLite), and `shadows` the shadow copies the note names, each `label` and `made`.

### sticky-notes

List the notes a user wrote with Sticky Notes, and what is left of deleted ones.

```
cdexp sticky-notes [-v LABEL] [--format csv|json] [-o FILE] DISK [PATH ...]
```

With no PATH, every user's `AppData/Roaming/Microsoft/Sticky Notes/StickyNotes.snt` (Windows 7, 8, and 10 before
version 1607), live and deleted files; a PATH is a file, or a folder for every one under it. One row per note:
`path`, `user`, `file_deleted`, `source`, `note_id`, `id_time`, `created`, `modified`, `text`, `rtf`, `note`.

The file is a compound file with a storage per note, named by the note's ID. `source` is:

- `storage`: a live note. `text` is its UTF-16 stream (or its RTF as text); `created` and `modified` are its
  storage's directory entry times; `id_time` is the time in its ID, a version 1 UUID, when Sticky Notes made the ID.
- `Metafile`: an ID the Metafile still names that has no storage: a deleted note.
- `free space`: RTF in sectors no live stream holds: a deleted note's text, or an older copy of one, until a new
  note is written over it.

Times are UTC. Windows 10's later `plum.sqlite` is not read. On the Data Leakage PC, informant's one note reads
"Tomorrow... / Everything will be OK...": its ID's time is 2015-03-24 18:30:08 UTC, its storage was written at
18:31:17.

### explorer

List what Explorer remembers a user did: searches, typed paths, programs run, documents opened, files chosen in
Open and Save dialogs, and how Windows burns discs.

```
cdexp explorer [-v LABEL] [--clock-corrected] [--format csv|json] [-o FILE] DISK [PATH ...]
```

`--clock-corrected` (NTFS) adds `time_corrected`, `clock_note` and `time_estimated`, as [`browser-history`](#browser-history)
does, for `key_written` and `opened`. It reads `clock-changes` first.

With no PATH, every user's `NTUSER.DAT` (with its transaction logs replayed); a PATH is an `NTUSER.DAT`, or a
folder for every one under it. One row per entry: `hive`, `user`, `list`, `key`, `position` (0 the list's most
recent), `value`, `text`, `target`, `key_written`, `opened`, `note`, and for `RecentDocs` `used_estimate`,
`used_not_before`, `used_not_after`, `used_basis`. The lists, under
`Software\Microsoft\Windows\CurrentVersion\Explorer` unless named:

- `WordWheelQuery`: what was typed in Explorer's search box (Windows 7 and later).
- `TypedPaths`: what was typed in Explorer's address bar; `TypedURLs`: in Internet Explorer's
  (`Software\Microsoft\Internet Explorer\TypedURLs`).
- `RunMRU`: what was run from the Run dialog.
- `RecentDocs`: documents and folders opened, all together and per extension; `target` is the shortcut Windows
  made in Recent.
- `OpenSavePidlMRU` (`OpenSaveMRU` on Windows XP): the files chosen in Open and Save dialogs, per extension, as
  paths; `LastVisitedPidlMRU` (`LastVisitedMRU`): each program, with the folder its dialog last used in `target`
  (Windows XP's `LastVisitedMRU` keeps the folder as text, read as text; later Windows' as shell items). What a
  damaged shell item could not be read for is in `note`; a name it keeps only in ANSI is read as Windows-1252, an
  assumption, as [`lnk`](#lnk) says.
- `CD Burning`: `DefaultToMastered`, how Windows burns a disc unless asked (0 like a USB flash drive, the Live File
  System; 1 with a CD/DVD player, mastered), and `CD Recorder Drive`, the writer.
- `Office File MRU (APP VERSION)` and `Office Place MRU (APP VERSION)` (`Software\Microsoft\Office\VERSION\APP`, and
  from Office 2013 on per signed-in account under `User MRU\ACCOUNT`, named in the list): the documents Office opened
  and their folders, `Item 1` the most recent. `opened` is when each was last opened (UTC), from the value's `[T...]`
  field (a FILETIME in hex); its other bracketed fields (`[F...]`, `[O...]`) are kept in `note` as recorded. Office
  2007 kept the path alone, with no time. `opened` is empty for the other lists.

Each list is ordered by its `MRUListEx` or `MRUList` value. `key_written` is the key's last-written time (UTC): for
a list, when its position 0 entry was added or moved to the front; the registry keeps no time for the other positions.

For `RecentDocs`, cdexp works out when each entry was last used, as an estimate and bounds, never as a recorded time
(UTC). `used_basis` says how:

- An entry at position 0 has its key's last write. Windows puts a document in two lists, the one of everything and its
  extension's (a folder in `Folder`), so an extension's list also dates its first entry further down the list of
  everything.
- The list of everything is in the order of last use, so an entry lies between the dated ones on each side of it:
  `used_not_after` and `used_not_before`. The first holds whatever wrote the key; the second is likely only, as
  removing an entry writes a key too. Where the times do not follow the order, there is no lower bound and `note` says so.
- Another entry has the last modification of the shortcut it names in the user's `Recent` folder, which Windows writes
  again at each use, where that lies within the bounds. A shortcut outside them was written for something else, and
  `note` says so. Only NTFS volumes' shortcuts are used, as FAT keeps local times.

An entry with none of these has its bounds alone. On four Windows XP, 7 and 10 images, 112 of 113 entries have an
estimate; where a list and a shortcut both date an entry, they agree within 11 milliseconds. A clock that was wrong
moves them all (`clock-changes`).

An order is a few bytes, easily emptied or damaged while the values it orders stay. So a value that no order names is
listed too, with no `position` and with why in `note`; for `RecentDocs` it has only `used_not_after`, its key's last
write. A key that has both `MRUListEx` and `MRUList`, which Windows does not write together, is read by the first of them
that names a value it holds (`RunMRU` by `MRUList` first, as Windows writes it), and a note says which.

A slot that a list names more than once, which Windows does not write, is given once, and a note says how many times it
was named. At most 32 MiB of values is held from one hive's lists: one that declares more than is left is not read, and
a note names it. A name longer than 32,767 characters is cut, and an order is read to 10,000 slots; notes say so.

On the Data
Leakage PC, informant's `WordWheelQuery` holds one search, "secret" (key written 2015-03-23 18:40:17 UTC); `RunMRU`
holds `\\10.11.11.128\secured_drive` and `cmd`; `DefaultToMastered` is 0.

### doc-meta

List what Office documents say about themselves: who wrote them and when.

```
cdexp doc-meta [-v LABEL] [--by-content] [--recovered] [--preview N] [--format csv|json] [-o FILE] DISK [PATH ...]
```

With no PATH, every Office document the index has, live and deleted (`.doc`, `.xls`, `.ppt`, their template
kinds, `.msg`, `.vsd`, `.pub`, and `.docx`, `.xlsx`, `.pptx` with their macro and template kinds); the Recycle Bin's
`$I` records are left out. A PATH is a document, or a folder for every one under it. A deleted document is read
where its data is still there; a note says when it is not, and on FAT and exFAT, when its clusters are in use again,
which live files hold them now (as `stat` says).

Under a folder, documents are chosen by their names, and a note counts the other files there. `--by-content` also
reads the first 8 bytes of each of those and takes the ones that are OLE compound files or OOXML packages (a zip with
`[Content_Types].xml`): a document renamed to hide it. It needs a PATH, as it reads every file under it. The summary's
`by_content` counts what it found. On the Data Leakage PC, the shadow copy's Recycle Bin holds 17 Office documents
renamed `.gif`, `.png`, `.jpg`, `.7z`, `.zip`, `.avi`, `.amr`, `.svg`, `.one`, `.db` and `.txt`; by name doc-meta
finds none of them, and with `--by-content` it reads all 17:

```
cdexp doc-meta -v 1@vss1 --by-content pc '/$Recycle.Bin'
```

One row per document: `file`, `deleted`, `format` (`OLE` or `OOXML`), `title`, `subject`, `author`, `last_saved_by`,
`created`, `last_saved`, `last_printed` (UTC), `editing_time` (the total time it was open for editing), `revision`,
`application`, `producer` (a PDF's), `company`, `manager`, `template`, `pages`, `words`, `characters`, `slides`, `comments`, `keywords`,
`category`, `text_preview` (an OOXML document's first 300 characters of text (its text parts read as a stream, up to
8 MiB in all, so a large document's preview comes from its start), or as many as `--preview N` gives
(at most 65,536), cut at a word: a Word document's paragraphs, a workbook's shared strings, a presentation's slides in their order; so a document recovered from a range shows what it says; and a Word 97-2003 `.doc`'s main text, read through its piece table as [MS-DOC] gives it, fields shown as their results, not their codes (where the main text is empty, the text of its headers and footers, text boxes and notes, each marked `[part]`; where it is only pictures, `text_note` says so, naming an INCLUDEPICTURE field's source, as for the USB case's NGDC_blank.doc, whose 7 words Word counted are the field's code); an Excel 97-2003 `.xls`'s shared strings, the text typed into its cells, in the order it was first typed, not the cells' order (numbers and formula results are not read), and a PDF's text, the strings its pages and the form XObjects they draw show, in page order, decoded through each font's ToUnicode map, else as single-byte text (not read: a two-byte font with no ToUnicode map, a content stream under a filter other than FlateDecode, an encrypted PDF; checked on a macOS Quartz PDF and on macOS's own PDFs); a PowerPoint 97-2003 `.ppt`'s text, in its stream's order, which after an edit can still hold text since removed from a slide: both read from Microsoft's specifications and checked on hand-built streams only, not on files Excel or PowerPoint wrote; an encrypted `.doc`, or one of Word 6 or 95, has none; a row with no preview always says why in its `note`: `no text preview: ...` the main text is empty, the body has no text, an Excel or PowerPoint 97-2003 file's text is not read, a stream or part could not be read, or the format's text is not read here), `note`, and `recovery`. A document whose own `created` is more than a minute after its `last_saved` gets a note
(the times it keeps disagree: a clock changed, its properties edited, or a tool that set one and not the other), and
the summary counts them (`created_after_last_save`); on the Data Leakage PC, 13 of Office's own QuickStyles
templates.

`recovery` says how far a deleted document's bytes can be taken for its own: they are read from the clusters it had,
which another file may have used since. On FAT and exFAT it is `stat`'s words: `contiguous and free` (an assumption: the
FAT chain is gone), and `clusters also claimed by PATH` where another deleted file names the same clusters, so that the
contents may be that one's (on NTFS too). Elsewhere it says how many of its clusters are in use again, or that this is not known, and
is empty where none is. A recovered document (below) has the words of the analysis that recovered it. A note counts the
documents that have a `recovery`; a live one never has.

`--recovered` also reads the documents the volume's recovery finds, which exist only as data runs: it runs
[`fat-orphans`](#fat-orphans) on FAT, [`udf-history`](#udf-history) on UDF and
[`ext-deleted`](#ext-deleted) on ext, takes the recovered files whose first bytes are an OLE file's or a zip's, and
reads each from its runs through the volume (`deleted` true; `note` names the recovery and the runs, and says `short read` where
the runs hold less than the recorded size). `recovery` is then `ext-deleted`'s `recovery`, `udf-history`'s `contents`, or
`fat-orphans`' `contents` and `end_check`, and says how many of the bytes lie in sectors the image's acquisition could
not read. A PATH keeps those under it. On NTFS and exFAT, deleted files are in the index already, so it adds nothing. On the Data Leakage case's
burned CD (rm#3), `udf-history` recovers 17 files from earlier versions of the disc's directories, all Office
documents, and `doc-meta --recovered` reads all 17; on the reformatted USB stick (rm#2) `fat-orphans` recovers 18
files and 17 of them are the same documents.

A PDF's document information dictionary (Title, Author, Subject, Keywords, Creator as `application`, Producer as
`producer`, CreationDate as `created`, ModDate as `last_saved`) is found through the last trailer's `/Info`, inside
a compressed object stream too; its XMP packet is the one the catalog names (`/Metadata`; packets of embedded
images are not the document's), and fills what the dictionary lacks, a note saying where they differ (an XMP author
list often names every author). A PDF changed by incremental update keeps every revision: `revision` counts them,
and the note gives what an earlier revision's Info dictionary said where it differs (an earlier author, producer or
save time). `pages` is the page tree's count. A date with an offset is put on UTC; one without is given as written,
marked `(no zone)`. In an encrypted PDF the dictionary's strings are not decoded, and the note says so. Checked
against poppler's `pdfinfo` on five PDFs: the same values and page counts.

An Office 97-2003 file is an OLE compound file, read by dissect.ole or, where it cannot open one, by cdexp's own
reader of Microsoft's [MS-CFB] (dissect.ole fails on a file with no mini FAT, which Office writes when every stream is
at least 4096 bytes: six of those 17 documents). Its `SummaryInformation` and
`DocumentSummaryInformation` property sets are decoded as Microsoft's [MS-OLEPS] describes them, strings in the set's
code page. A `.docx`, `.xlsx` or `.pptx` is a zip; its `docProps/core.xml` and `docProps/app.xml` are read with
defusedxml. The times are the application's: a document copied or downloaded keeps them, so they can be older than
the file system's.

### text-logs

List the lines of a Linux system's text logs, and of mIRC's chat logs on Windows, each with its time in UTC.

```
cdexp text-logs [-v LABEL] [--address ADDRESS] [--grep REGEX] [--after TIME] [--before TIME] [--collapse | --group] [--no-kernel]
                [--format csv|json] [-o FILE] DISK [PATH ...]
```

With no PATH: `auth.log`, `syslog`, `messages`, `secure`, `kern.log`, `mail.log`, `daemon.log`, `cron`, `user.log` in
`/var/log`, and the access and error logs in `/var/log/apache2`, `httpd` and `nginx`, with their rotated and `.gz`
copies; and every mIRC log (a `.log` in a `mIRC/logs` folder: its program folder on Windows XP, the user's
Application Data later). A PATH is a log file, or a folder for the logs in it. `--grep` keeps the lines a regular expression matches
(any case); `--after` (inclusive) and `--before` (exclusive) keep lines by their UTC time.
`--collapse` gives one row for a run of lines, one after another in a file, with the same host, program and
message (a service logging one message over and over): `collapsed` counts the lines folded into it and `last_time`
is the last one's time. Access-log lines and lines of no known form are never folded; the summary's
`collapsed_lines` counts every folded line. A "message repeated N times" line (rsyslog's, holding the message, or
sysklogd's "last message repeated N times") joins the row it repeats: its N is added to that row's `repeated`, it
counts as one of `collapsed`, and the row's `note` says how many such lines it took and how many events the row
stands for (`summary.collapsed_repeat_lines` counts them). Messages that differ only in a connection's
port (`from 10.0.0.5 port 51234`, as sshd writes it) fold too; no other number is ever set aside, since any may be
evidence (`uid=0` against `uid=1000`). Such a row's `note` lists every port folded, in order
(`summary.collapsed_numbers_only` counts those lines).

`--group` (API `group: true`, feature `text-logs-group`) folds the lines of a file alike in kind, host, program and
message (a port aside, as above) wherever they are, not only one after another: one row per such message, in the
order each first appears, `collapsed` the lines folded in and `last_time` the last. Its `note` says how many lines,
how many processes wrote them (`pid` is then empty) and the ports. sshd writes each refused connection as a block of
lines with its own pid and port, so `--collapse` folds none of them; on the OSDFCon webserver image `--group` makes
its 210 "maximum authentication attempts" lines one row. Access-log requests and continuation lines stay rows of
their own. Each file is grouped on its own and given out at its end; past 100,000 rows held back in one file, the rest
of it is given as it comes (`summary.grouped_past_cap`, and said). Ports are listed up to 50 distinct, the rest
counted (`and N more`). `--collapse` and `--group` together are refused.

`--address` (API `address`, feature `text-logs-address`) gives one address's events from every log as one list in time order:
the lines of the text logs above, and the login records of wtmp, btmp, utmp, lastlog and lastlog2 (`kind`
`login-record`, `line` the record's number, `message` such as `failed login: user root on ssh:notty`). An IP address is
compared as a number (`::ffff:10.0.0.5` is `10.0.0.5`), a host name in any case. A line that only names the address in
its text (a firewall's ban, a referrer) is kept, and its `note` says so: it does not show that the address connected. An
IPv6 address is found however it is written, in the text too. `summary.address` holds `first`, `last`, `rows`,
`text_only`, `by_file` (each file's `rows`, `events`, `first`, `last`; a "message repeated N times" line counts N) and
`users` (the names it tried or used). The files overlap: sshd's failed login is a line of auth.log and a record of btmp,
so never add their counts together. A logout record names no address and is not here ([`logins`](#logins) lists it).
`--grep`, `--after` and `--before` narrow the list; `--collapse` and `--group` are refused with it. With a PATH, only
that is read, not the login records. Past 200,000 rows, or 128 MiB
of text, the rest come in file order, and that is said. A login record whose time no clock can show is listed last. On the OSDFCon
2019 webserver, 192.168.210.131 has 2,501 rows in six files, from 09:48:56 to 11:24:11 UTC on 5 October 2019.

`--no-kernel` (API `no_kernel: true`, feature `text-logs-no-kernel`) leaves out the kernel's own lines (a boot writes hundreds of them, about
hardware and drivers), and counts them in `summary.kernel_left_out`, so none is dropped unsaid. A line goes only
when it has the kernel's shape: tagged `kernel`, no pid, and starting with the kernel's printk stamp (`[    0.120000]`).
Any program can write the `kernel` tag (`logger -t kernel`), so a tagged line without that shape is kept and
flagged (`summary.kernel_tagged_kept`). A line forged in the exact shape is left out too: for the whole log, run
without `--no-kernel`.

One row per line: `file`, `line` (its number), `time` (UTC), `time_local` (as the line has it, with the year worked
out for a syslog line), `time_from` (whose time it is: `this line`, or `previous line` for a continuation, which
has none of its own; empty when the row has no time), `time_before` (for a continuation, the next timed line's
time: it was written between that line's and the line before's), `year_from`, `kind` (`syslog`, `iso`, `apache-access`, `apache-error`, `continuation` for a line in none
of these forms after one with a time: the rest of that entry, such as a stack trace, with that line's time and a
`year_from` naming it; or empty for a line in none of them with nothing timed before it), `host`, `program`, `pid`, `message`, and for an access log `address`, `user`, `request`,
`status`, `size`, `referrer` and `agent`; and `note`, which for a continuation says it in words: `time of the previous
line (line N): this line has none of its own; written between it and line M (TIME)`. After an Apache error line
the note adds that such a line is either the rest of that entry (a PHP stack trace) or a CGI script's or child
process's own output, written when it ran: the interval, not the line before's time, is what is known.

An mIRC log (`kind` `mirc`) holds sessions: `Session Start: Fri Aug 20 10:45:34 2004` gives the date, in the
Windows machine's local clock, and each line after it its time of day (`[10:45]`, mIRC's default stamp, to the
minute; `[10:45:12]` where seconds are turned on), a day on where the clock passes midnight; `year_from` says so.
`host` is the session's channel or query (its `Session Ident`), `user` the nick a message is from, and `message` the
rest. The local clock is put on UTC with the volume's zone of record (its Windows registry's, or the examiner's from
`cdexp zone`); with none, `time` is empty and `time_local` given, and a note says so. On the Hacking Case: twelve logs
of 20 August 2004, UnderNet, EFnet and AfterNET channels, on Central time, among them `#Elite.Hackers` and
`#ISO-WAREZ`, and Mr. Evil's own lines as `mrevilrulez`.

When mIRC's logs are read, each `mirc.ini` on the volume gives the identity mIRC was set up with, in
`summary.chat_identities` (each with `client` `mIRC` and its `file`) and a note: `nick`, `alternate_nick`, `full_name` and `email` from its `[mirc]` section, the
server (`server`, `network`, and `server_line` as written) from its `host` line, `ident_userid` from `[ident]` and
`log_folder` from `[dirs]`. On the Hacking Case: nick `Mr`, alternate `mrevilrulez`, full name `Mini Me`, email
`none@of.ya`, server `losangeles.ca.us.undernet.org:6660` (Undernet). Feature `text-logs-chat-identities`. Its
`nicks_in_logs` lists the nicks speaking in its logs that are likely the user's (`nick`, `lines`, `logs`, `why`): the
one or the alternate set, one that begins as they do, or one speaking in more than one log. mIRC never writes which nick
is its user's, so `why` says what each rests on, and says too where a log is named for a nick (a query's other party,
as a rule) or is not under that `mirc.ini`'s folder. There: `mrevilrulez` (the alternate, in 3 logs) and `mrevil` (alike).
Feature `text-logs-chat-nicks`.
Each mIRC session is summed up in `summary.mirc_sessions`: its `file`, `start` and `close` (UTC, as the lines'
times) and `start_line`, `ident` (the channel or query), `lines` and their `first` and `last` times, `speakers`
and `top_speakers` (up to 10, `nick (lines)`), from every line whatever the filters show (at most 2,000
sessions). On the Hacking Case: 12 sessions, `#CyberCafe` the longest (201 lines, 15 speakers). Feature
`text-logs-mirc-sessions`. `summary.mirc_nicks_by_log` gives every nick seen speaking in each log (up to 50,
`nick (lines)`), and `summary.mirc_nicks_across_logs` those speaking in more than one: the user's own nick most likely,
as the one in every channel it logged (an inference: two people can share channels). `mirc.ini`'s nick is the one
set, not necessarily the one used: on the Hacking Case it is `Mr`, while `mrevilrulez` speaks in 3 logs and `mrevil`
in the EFnet one.

For an Apache error line, `address` is the client in the brackets Apache writes before the message (IPv4 only).

For a login line, `address` is the remote host and `user` the account it names, read from the forms OpenSSH's sshd
writes ("Failed password for root from ADDRESS port N", "Accepted ...", "Invalid user ...", "Connection closed by
...", "Received disconnect from ...", sshd's "maximum authentication attempts exceeded", and "message repeated N
times: [ ... ]" around any of them), PAM's `rhost=` and `user=` (from any program), PAM's "session opened for user",
and sudo's own lines (`user` only). A line in no known form leaves them empty, and so does sshd's "Server listening
on ADDRESS", which is the machine's own address. On the OSDFCon 2019 webserver's auth.log, 1,178 of 2,353 lines name
a remote host, 1,145 of them 192.168.210.131. `repeated` is N on a "message repeated N times: [...]" line: rsyslog writes it once for N more
of the message inside, with no time of their own, so to count events count such a line as N and any other as 1. There,
453 Failed password lines are 1,301 failures counted so, against btmp's 1,298 failed logins.

A classic syslog line (`Oct  5 11:05:47 host sshd[3156]: ...`) has no year and no zone. The zone is the volume's, as
[`timezone`](#timezone) finds it (`/etc/localtime`, `/etc/timezone`). The year is worked out, and `year_from` says
from what:

- `a boot wtmp records at TIME`: rsyslog writes a start line at every boot, and wtmp records each boot with its full
  UTC time; a start line within 10 minutes of a boot on the same local day takes that boot's year. In a file rsyslog
  does not announce itself in (`auth.log`), any line within 2 minutes of a boot does (systemd-logind's "New seat").
  From there the year steps up where the dates go from December to January. A file that was never rotated can span
  years with nothing between (the OSDFCon 2019 webserver's runs from April 2016 to October 2019): the boots place each
  part.
- `the file's last-write time`: with no boot to go by, the last line is in the year the file was last written, and the
  years are counted back from it. A gap of more than a year in the file cannot be seen then, and a note says so. A
  line so dated on a day wtmp records boots in other years only gets a `note` naming them (`it may be 2016`): the
  year is not changed, as wtmp is rotated and a boot in that year may be gone from it. On the webserver, mail.log's
  `Apr 16` lines read 2019 from a last write of 2019-10-05, while wtmp's only boots on 04-16 are in 2016. Where the
  file was made (ext4's creation time) in an earlier year, such a line's `year_from` adds `low confidence: the file
  was made 2016-04-16, so any year from 2016 to 2019 fits`, and for a line on the very day it was made, `so most
  likely 2016`; the year is not changed. On the webserver: all 11 lines of mail.err.
- `the file's last-write time in UTC (the volume's zone is not known)`: with no zone found, boots cannot be matched to
  local times, so the year rests on the last-write time in UTC. `time_local` is given and `time` is empty (no zone to
  convert with); a note says the year can be a year off for lines within a day of the new year.

An Apache access line has its own offset (`[05/Oct/2019:13:17:48 +0200]`), and Apache 2.4's error log its year but no
zone (converted with the volume's). A local time the clock passes twice, in the hour summer time ends, is read as
the first, with a note.

### logins

List Linux login records: who logged in, on which terminal, from where and when, the system's boots and shutdowns,
failed logins, and each account's last login.

```
cdexp logins [-v LABEL] [--remote] [--format csv|json] [-o FILE] DISK [PATH ...]
```

`--remote` keeps only the records from another machine: those naming a remote host or address. A console line, a
local display (`:0`), a boot and a run level are left out, and a note counts them (`summary.local_left_out`). The
summaries still count every record. In the API: `remote: true` (feature `logins-remote`).

Each PATH is a login record file, or a folder for the ones in it (by name: `wtmp*`, `btmp*`, `utmp*`, `lastlog*`;
a `.gz` rotation is decompressed). The default is `/var/log/wtmp*` and `/var/log/btmp*` (with their rotations),
`/var/run/utmp`, `/run/utmp`, `/var/log/lastlog` and `/var/lib/lastlog/lastlog2.db`. Live files only. btmp's failed
logins are also counted per user and host (a console's by its line, `tty1 (local)`), with the first and last of
each: a note gives the ten with the most, `summary.failed_logins` the first fifty. On the OSDFCon 2019 webserver:
root from 192.168.210.131, 1,298 times.

| File | What it holds | Format |
|---|---|---|
| `wtmp` | Every login, logout, boot (`BOOT_TIME`, user `reboot`, the kernel version as host), shutdown and run-level change | glibc `struct utmp` records: 384 bytes (x64, and 32-bit x86), or 400 (64-bit ARM, RISC-V, LoongArch) |
| `btmp` | Failed logins (`lastb`) | the same |
| `utmp` | Who was logged in when the system stopped (on `/run`, a tmpfs, so seldom on a disk image) | the same |
| `lastlog` | Each account's last login: the record's number is the uid; a sparse file, so accounts that never logged in are skipped | 292-byte records, or 296 (64-bit ARM, RISC-V, LoongArch) |
| `lastlog2.db` | The same, from util-linux 2.40 on | SQLite, read through dissect.database |

One row per record: `file`, `record` (its number in the file; lastlog: the uid), `type` (`EMPTY`, `RUN_LVL`,
`BOOT_TIME`, `NEW_TIME`, `OLD_TIME`, `INIT_PROCESS`, `LOGIN_PROCESS`, `USER_PROCESS`, `DEAD_PROCESS`, `ACCOUNTING`,
`LASTLOG`, `LASTLOG2`, as the file holds it), `event` (what the record is, in words: every btmp record is `failed
login`, whatever type its writer gave it, sshd's being `LOGIN_PROCESS`; the others by their type: `login`, `logout
(the session's end)`, `boot` and so on), `time` (UTC, to the microsecond), `user` (for a lastlog record, which holds only the uid,
the name `/etc/passwd` gives that uid now), `uid`, `line` (the terminal: `pts/0`, `tty1`,
`ssh:notty`), `host`, `address` (IPv4 or IPv6, from `ut_addr_v6`), `id`, `pid`, `session`, `exit`
(`termination/exit` status of a `DEAD_PROCESS`), `service` (lastlog2's PAM service) and `note`. All-zero slots are
skipped and counted in the notes; a record cut short at the end of a file (a copy taken while it was written) is
reported in the notes, never an error. Nothing in a file says which record size it has: the size whose records make
sense is used, and a note says so when it is the 64-bit ARM one, or when both fit. A user logs in with a `USER_PROCESS` record and out with a `DEAD_PROCESS`
record on the same `line`.

### systemd-journal

List the entries of systemd's journal files, the log of most Linux systems since about 2015: one row per entry, with its
time in UTC.

```
cdexp systemd-journal [-v LABEL] [--unit NAME ...] [--grep REGEX] [--after TIME] [--before TIME] [--limit N] [--fields]
                      [--format csv|json] [-o FILE] DISK [PATH ...]
```

With no PATH: every `.journal` and `.journal~` file in `/var/log/journal` and `/run/log/journal` and the folders in
them (one for each machine ID). A PATH is a journal file, whatever its name, or a folder for every one under it. Live
files only: a note counts the deleted ones. `--unit` keeps the entries from a systemd unit or about it, with `*` and
`?` as wildcards; a name with no type is a service's (`ssh` is `ssh.service`), and it can be given more than once.
`--grep` keeps those whose message a regular expression matches (any case); `--after` (inclusive) and `--before`
(exclusive) those of a time range, by `time`. `--limit N` stops after N entries, and a note says that more match.

One row per entry:

| Column | What it holds |
|---|---|
| `file`, `offset`, `sequence` | The journal file, the entry's place in it, and its sequence number |
| `time` | When journald received it, by the system's clock (UTC) |
| `monotonic`, `boot_id` | Seconds since that boot started (time asleep not counted), and which boot: a change of the clock does not move these |
| `source_time` | The time the sender gave, where it gave one (`_SOURCE_REALTIME_TIMESTAMP`) |
| `host`, `unit`, `user_unit`, `transport`, `command`, `pid`, `uid` | What journald itself recorded of the sender (`_HOSTNAME`, `_SYSTEMD_UNIT`, `_SYSTEMD_USER_UNIT`, `_TRANSPORT`, `_COMM`, `_PID`, `_UID`) |
| `identifier`, `priority`, `level`, `message`, `about_unit` | What the sender wrote (`SYSLOG_IDENTIFIER`, `PRIORITY` and its name, `MESSAGE`, and the unit it is about, such as systemd's `UNIT`): any program can write any of these |
| `listed` | False for an entry that no list in the file leads to |
| `fields` | With `--fields`: every field of the entry, as JSON |
| `note` | What of this entry was not read, and why |

The rows are in file order: each file's entries as journald wrote them, so all of them together are not one list in time
order. Two entries of the same time are two rows. Bytes that are not UTF-8 are shown as `\xff`.

A file that was not closed properly (its state is `online`: the system stopped, or the disk was copied, while journald
had it open; journald renames such a file to `.journal~` when it finds it) or that is cut short is read as far as it goes,
and a note says so. After the entries a file's lists lead to, every object in it is walked for entries that no list leads to
(`listed` false, `summary.unlisted`): one written just before the system stopped and never linked, or one whose list is
damaged. `journalctl` does not show these, and cdexp cannot say which of the two it is. The walk stops at the first damaged
object, which is said too.

Both of the format's layouts (regular and compact), files with and without keyed hashes, and values compressed with
zstd, xz or LZ4 are read. Of a value longer than 1 MiB, the first 1 MiB is given and the row's `note` says so. Not checked:
the hashes of the entries' values, and the seals of a sealed journal (`journalctl --verify` checks both on an exported
file). `summary.journal_files` gives each file's `state`, `flags`, `file_id`, `machine_id`, `sequence_id`, `entries`
read, `header_entries` (the count in its header), `first` and `last` time, and `notes`.

### evtx

List the records of Windows event logs (`.evtx`, Windows Vista and later), filtered as they are read.

```
cdexp evtx [-v LABEL] [--id N ...] [--provider NAME ...] [--event PROVIDER:ID ...] [--after TIME] [--before TIME] [--sort record|time] [--free] [--ranges] [--clock-corrected] [--format csv|json] [-o FILE] DISK [PATH ...]
```

`--clock-corrected` (NTFS) adds `time_corrected` and `clock_note` to each record Windows wrote on a wrong clock that
a large clock change later set right, as `timeline --clock-corrected` and `browser-history --clock-corrected` do:
`time_created` keeps what the log recorded; where the clock ran the same stretch twice, nothing is corrected and
`clock_note` says why. It reads `clock-changes` first. Not with `--ranges`.

Each PATH is an `.evtx` file on the volume, or a folder for every `.evtx` file under it (any case, live files only);
the default is `/Windows/System32/winevt/Logs`. `--id` and `--provider` (any case) can be given more than once;
`--event PROVIDER:ID` (repeatable) matches a provider and an event ID as a pair, so one provider's 1116 is kept
without every other provider's 1116 (the ID is after the last colon; all filters given must hold);
`--after` (inclusive) and `--before` (exclusive) take ISO 8601 times, UTC unless they say otherwise. Rows come file
by file in record order, which is not always time order (a log that wrapped, a clock that was changed); `--sort time`
gives every file's rows together by `time_created` (up to a million rows or 512 MiB of them; past that, record
order, with a note).
One row per record: `file`, `record` (EventRecordID), `time_created` (UTC, to the 100 ns its FILETIME holds), `event_id`, `level` (1 Critical,
2 Error, 3 Warning, 4 Information, 5 Verbose, 0 any; audits are 0), `provider`, `channel`, `computer`, `user_sid`
(when the event has one), `data` (the event's own data, everything outside `<System>`, as compact JSON; binary data
as hex), `decoded` (a driver's binary data, when it is the IO_ERROR_LOG_PACKET the driver logged its event with (the code at
its byte 12 is the event's): its severity, the request and control code by name where known, the final status (a few
by name, such as `STATUS_UNSUCCESSFUL`) and its dump data. A packet holding nothing past the event's code is not
decoded: drivers log ordinary events this way, and its zeros (an IRP_MJ_CREATE, status 0) are not a request; on the
Hacking Case, Tcpip 4201 and Win32k 240 are such. Tcpip 4201, Windows 2000 to XP, is read from its strings instead:
the network adapter, by its GUID, that connected to the network. CD-ROM event 133 with
`IOCTL_CDROM_EXCLUSIVE_ACCESS` names the caller that asked for the drive alone, as burning programs do while they
write: "Windows" on the Data Leakage PC, four times on 2015-03-24. The name is the one the locking program chooses
(IMAPI2, Windows' burning interface, locks under the client name the program gives it); "Windows" names no other
program, as Windows' own burning would, which the text says is an inference: Microsoft does not document the name
Explorer gives; and Windows 2000 to XP's Dhcp 1007, from its strings: the network card's MAC address and the address
it configured itself, a 169.254 one named as APIPA, which Windows gives when no DHCP server answers: on the CFReDS
Hacking Case, `00:10:A4:93:3E:09` (Xircom's, by the OUI list `network` reads too, or why no vendor is named) with `169.254.242.213`, and, where a Tcpip 4201 in the same log connected an adapter in the five minutes before, that adapter offered as the card's (an inference by time; with two such adapters, neither); Windows 2000 to XP's W32Time 35 (the time source the clock was set from, with this machine's and the server's addresses where the string has them: `time.windows.com`, 192.168.1.111 to 207.46.130.100, on the Hacking Case), Workstation 3260 (the workgroup or domain joined: workgroup `EVIL`) and EventLog 6011 (the computer's old and new names: `MACHINENAME` to `N-1A9ODN6ZXK4LQ`); and from Vista on, the Security log's logons, from their fields: 4624 and 4625 (the account, the logon type in words, the address and workstation it came from, the program, and for a failure the reason from `SubStatus` or `Status`), 4634 and 4647 (logoffs; `TargetLogonId` pairs each with its 4624) and 4648 (explicit credentials: whose, for which server). Windows Defender's 1116 (a threat detected: its name, severity and
category, path, user and process), 1117 (an action taken), 1118 and 1119 (an action failed, with the error) and 5007
(its configuration changed: the value before and after, where exclusions are added) are decoded from their named
fields (also what found it, and an error only where its code is not 0), checked on the Africa DFIR CTF 2021 Windows
10 image's Defender log: `Trojan:JS/CoinHive.A` detected and quarantined by Real-Time Protection, and tamper
protection's change from 0x1 to 0x0 in a 5007. The Security decoders follow Microsoft's documented fields; on the Data Leakage PC's `Security.evtx` the cdexp MCP server's run gave every one of its 177 4624, 4634, 4647 and 4648 records a decoded text. Those logon events (4624, 4625, 4634, 4647, 4648) also fill `account` (DOMAIN\\user: logged on, off or failed; for 4648 the account whose credentials were used), `logon_type` and `logon_address`, empty for every other event, so a filter on the account need not search `decoded`'s text: on the Windows 10 image, 643 of 741 logons are SYSTEM's service logons. Logon type 0, SYSTEM's at startup, has no documented name and is given as a number), `linked_logon` (Windows can give one logon two sessions, one elevated and one not, as it does an administrator's, and logs a 4624 for each, so the logon has two rows: this names the other one's logon ID and record. Windows 10 and later write the other's ID in the event; on older Windows it is told from the next record having the same time, account, type and process, and the text says `likely`. Count such a pair as one logon; `summary.linked_logons` counts the rows shown that are in one. With a logon ID and no record, no record beside it matched: look for that logon ID first; `summary.linked_logons_unmatched` counts those), `chunk` (the 64 KiB chunk it was read from) and
`recovered`.

Records are decoded on [dissect.eventlog](https://github.com/fox-it/dissect.eventlog)'s reader of their binary XML's
elements; cdexp reads the templates and values itself. Every chunk in the file is
read, whatever the file header says, and each chunk's header and records are checked against their CRC32s:

- a record in a chunk past the ones the file header counts, or whose record header is numbered at or past its next
  record number, is listed with `recovered` saying why. The record header's number is compared, not `record` (the
  event's `EventRecordID`): a log exported with `wevtutil epl` numbers its headers from 1 and keeps the live log's
  `EventRecordID`s, seen on Windows 11. Windows writes chunks before it updates the header, so a log that was not
  closed cleanly (its header marked dirty; one note counts such files and names a few) can hold records the header does not count yet;
- a chunk that fails a checksum, a record that cannot be decoded (the chunk's other records are still read, except
  those that use a template or a name the bad record holds, which may be its damaged part) and a stretch with no whole
  record in it (treated the same way) are named in the notes, by chunk number and file offset, and reading carries on.
  Where fewer records were read than the chunk's own header counts, the note gives how many, and the first ten numbers.
  A chunk the file header counts and that is all zeros is said too;
- a chunk whose own header is lost (one bad sector does it) still has its records read, as each has a header of its own, up to the first
  that is not numbered after the one before it, which an earlier use of the chunk left. A note says so, and that how many
  records the chunk held is not known. One with no whole record in it is said to be not read;
- a file cut short (a partial copy) has its last chunk read as far as its records go, and a note says so.

**Event IDs and their providers.** An event ID means something only with its provider: `summary.events` gives the
50 commonest (provider, event ID) pairs with their counts. Log clearings are counted in a note (event 104 or 1102
from the Eventlog provider), and the same IDs from other providers are named as not clearings: on the Data Leakage
PC, the one 104 is Microsoft-Windows-Diagnosis-Scripted's. The clearing check sees every record read, before
`--id`, `--provider`, `--after` and `--before`: with any of them, its note says so (and says when there is none), and
`summary.clearings_checked` is the number of records it saw.

**What Windows was set to audit.** For an installation's own Security log (`SecEvent.Evt`, or `Security.evtx` in
`winevt/Logs`), a note says what Windows was set to write to it, from the `SECURITY` hive's key `Policy\PolAdtEv`, and
when that key was last written; `--ranges` says it too. A log with no records can be one that was cleared, or one that
nothing was written to: on the CFReDS Hacking Case (Windows XP) auditing was off, as Windows XP is installed. The key holds
only the setting as last saved, so it does not show what was audited before. `summary.audit_policy` gives, for each such
log, `log`, `artifact` (the hive), `key`, `written`, `enabled`, `settings` (each with `category`, `subcategory`, which
is null before Windows Vista, and `setting`) and `error`, why it could not be read. It is looked up for up to 16 logs,
the volume's own installation first; a note counts the rest. The layout is not documented by Microsoft: it was checked on Windows XP,
7 and 10 images, and the names' order is dissect.target's.

**Chunks in free space (`--free`).** A deleted log's chunks stay in the clusters it used until they are written
over. `--free` also searches the volume's free space (NTFS's `$Bitmap`, ext's block bitmaps; other file systems are
said to be not searched) for chunk headers on a 4 KiB boundary, where a chunk of a log file always starts, and reads
each 64 KiB chunk whose header passes its checksum: a signature with a broken header is counted in a note as a
fragment. The records are rows with `file` `(free space)`, `chunk` the chunk's volume offset, and `recovered` saying
where it was carved from; a chunk partly written over fails its records' checksum and loses the records written over, and
the notes say so. It reads all of the free space: on the Data Leakage PC, 3,384 MiB in 174 s from a local image,
giving 507 records in 11 chunks (System, Security, Setup and others, 2015-03-22 to 03-25).

**Windows NT to XP and Server 2003 (`.evt`).** Those versions keep `AppEvent.Evt`, `SecEvent.Evt` and
`SysEvent.Evt` with the hives, in `/Windows/System32/config`, which is read by default too (a note names only a
default place when neither has a log). The same columns are filled: `event_id` is the ID Event Viewer shows (the low
16 bits; `EventIdentifier` in `data` keeps the whole value when it has more), `level` maps the event type (error 2,
warning 3, information 4, audits 0), `channel` is Application, Security or System from the file name, and `data`
holds the insertion strings (`Data`), the binary data (`Binary`, so `decoded` works for drivers' packets too),
`EventType`, `Category` and `TimeWritten`. `chunk` is the record's byte offset in the file. Times are whole seconds,
as the format keeps them. The live records are read from the header's start offset to its end offset round the
circular buffer (a record that reaches the end of the file goes on after the header), or, when the header is marked
dirty, between the offsets its end-of-file record gives. Whole records outside that range, dropped as the log wrapped
or not yet counted, are listed after the live ones with `recovered` saying so. The reader is written from
Microsoft's `EVENTLOGRECORD` documentation and Joachim Metz's libevt format description; on the CFReDS Hacking Case's
three logs it returns what dissect.eventlog's own EVT reader does, record for record.

A chunk's free space can still hold whole records right after its last one. Windows writes a chunk over the one
before it, so in an exported log these can be that chunk's last records a second time: exact copies are left out
and counted in a note (earlier versions listed them twice). Any other is listed with `recovered` saying that it was
left from an earlier use of the chunk, or that it follows on from the chunk's records and the chunk's header may be
behind; its time and number may be another record's, as Windows can begin to write the next record there before it
moves it to a new chunk. Where the log has that next record, the mixed one is left out and counted, as is one whose
template or names were written over. Records further into the free space
(older, overwritten in part) and chunks elsewhere on the volume are not searched for.

`--ranges` gives one row per log instead of its records: `oldest_record` and `newest_record`, the lowest and highest
record number the log holds, with `oldest_written` and `newest_written`, the time each was written (UTC). It decodes
no record, so it is quick on a large log or a remote disk. Use it to see whether two copies of a log (the live one and
a shadow copy's) overlap before reading either whole. It takes none of the filters, `--sort` or `--free`.

- An `.evtx` is read by its headers alone (`read` is `headers`): the file header, each chunk's 512-byte header with
  the headers of its first and its last record. That is 560 bytes a chunk, where
  a chunk is 64 KiB. Every chunk the file's size holds is looked at, not only those the file header counts, and in
  any order (a log that wrapped). A chunk whose header fails its checksum is not counted, and the row's `note` says
  how many. The numbers are the record headers' own; where a chunk header names another, the note says so.
  The oldest and the newest are chosen by the record headers, never by a chunk header's numbers: a chunk whose
  header names a last record that is not there is said, with the number it names, and only its first record
  counts. A file cut inside its last chunk is said, and that chunk is still looked at. The record headers are not
  checked against the records' data or checksum, which are not read: on a log that was tampered with, a full read
  (which numbers records by their data) can differ.
  `chunks` is how many 64 KiB chunks the file's size holds, used or not; `chunks_with_records` those with a record;
  `header_chunks` the file header's own count, which is lower on a log not closed cleanly. `next_record` is the file
  header's too: on such a log it is stale, and the note says how many records past it the log holds. `dirty` says
  the header is marked so. `doubt` names, space-separated, why the numbers may not be the log's: `cut_short` (the
  file ends inside a chunk, or before the chunks its header counts), `last_record_header_missing` (a chunk's last
  record has no header where the chunk says: the newest may be later than given), `chunk_checksum_failed` (chunks
  not counted), `chunk_header_missing` (chunks the file header counts are zeroed or written over), `no_file_header`; empty where there is none. A stale `next_record` or the times out of order say
  nothing of the numbers, and are not among them.
- Oldest and newest are by record number, not by time. Where the clock was set back, a record between them can be
  the log's latest, and the oldest can be written after the newest: the note says so, and the two times then do not
  bound the log's times. (The Data Leakage PC's MUI log: record 1 was written a day after record 14.)
- An `.evt` is small, and its header is stale in a log not closed cleanly, so it is read whole (`read` is `whole
  file`): the range is of its live records, not the recovered ones.
- A record number is the log's own count. Where Windows 11 cleared an `.evtx` log, the count went on: 25 events, then the clear, and the next
  event was 26. A log that was made anew starts at 1. The same number in two copies is the same record only when its written time is the same too.
- The written time is the record header's. It can differ from `time_created`, which is in the record's data (30
  seconds apart on the Hacking Case's first System record).
- `time_created` and the other FILETIMEs in a record's data are read exactly. dissect.eventlog converts them through
  a float, which gave 10 of the two test logs' 25 event times a microsecond early and dropped the 100 ns digit.

**How `data` names and writes a value.** A `<Data Name="x">` goes by its name, any other element by its path below
`EventData` or `UserData` (`EventXML_Param1`), an attribute by its element's name and its own (`EventData_Name`). A
name used again in the event gets `_1`, `_2` and so on, and an array's values are a list. A value the event leaves
null is not listed. A name is the event's own even where a system field has the same one (`Version`, `Task`,
`Level`): earlier versions called these `Version_1` and so on, and left out those whose names begin with `Security_`,
`Provider_`, `Execution_`, `Correlation_` or `TimeCreated_`. Where the writer kept the event's message with it, that
is `RenderingInfo_Message`, beside its other words (`RenderingInfo_Level`). A value is written as Windows does (`wevtutil qe
/lf:true`) unless this says otherwise:

- a GUID in its own byte order, in capitals (Windows writes small letters). dissect.eventlog reads its 16 bytes in
  order, so earlier versions gave each GUID of an event's data with its first three parts' bytes reversed.
- an ANSI string as text (earlier versions gave most as hex). The log does not record its code page: it is read as
  UTF-8 where it is valid UTF-8 (plain ASCII is), or else as Windows-1252, and a note counts those; Windows reads it in the code page of the
  machine it is opened on. Binary data is hex, in small letters (Windows writes capitals).
- a SYSTEMTIME as its own year to millisecond, with a `Z` as Windows writes it, though the type itself does not say
  UTC or local. Earlier versions took it for the examining machine's local time and moved it to UTC. Fields that are
  no date (all zeros) are given as they are; Windows shows 1601-01-01 for them.
- a true or false value as its number, 1 or 0 (Windows writes `true` and `false`), and a float with every digit
  that tells it from the next one (Windows rounds to 6 or 15); one that is no number as the text `nan`, `inf` or
  `-inf`.
- a FILETIME past the year 9999 (the largest one is often written for "never") as `past the year 9999: FILETIME N`;
  Windows shows a year such as 0828 for it. Half a surrogate pair in a text, which is no character, as `\uD800`
  (Windows: `_`), and control characters as they are (Windows: `_`), as is text after a NUL, which Windows leaves out.
- an element or attribute whose own text stands beside a value (`x %1`) as its parts, each under the name (`a`,
  `a_1`), in the order they are stored; Windows writes them as one text, not always in that order. A processing
  instruction (`<?name text?>`) goes by its path and `?name`.
- a value that cannot be read as its type (too few bytes, a type not known) as `<not read: type 0x08, bytes 0102>`,
  counted in a note.
- an event's own time that is no FILETIME up to the year 9999 (a text, say) as `TimeCreated_SystemTime` in `data`, with
  `time_created` empty.

An event whose template names a value the record does not have is not read, and said so.

Checked against a full read: the two `.evtx` test logs (one chunk each), the Hacking Case's three `.evt` logs
(records 1 to 41 and 1 to 141, and an empty Security log), and by the cdexp MCP server on seven logs of the NIST Data
Leakage Case PC's volume and of its shadow copy (several chunks each, 24 of the copy's not closed cleanly): no
mismatch in a number, and each time equal to the record header's. Not checked on a real log that wrapped: none of
those does, and the wrapped and damaged cases are built ones.

Verified on `TestLogX.evtx` from dissect.eventlog's tests (five events Windows wrote with `Write-EventLog`), and on
copies of it with damaged records, a damaged chunk header, a dirty header counting no chunks, an extra chunk past the
header's last, and every kind of truncation.

### pcap

Conversations in packet captures (pcap and pcapng, as tcpdump, Wireshark, `netsh trace` converted, and most capture
tools write them), and the names in them.

```
cdexp pcap [-v LABEL] [--format csv|json] [-o FILE] DISK [PATH ...]
```

With no PATH, every `.pcap`, `.pcapng`, `.cap` and `.dmp` file on the volume is read (the first 1,000 by path); a
`.cap` or `.dmp` whose header is not a capture's is skipped without a note, and one named is reported. Files with no
extension at all are few (124 of 11,409 on the CFReDS Hacking Case, 988 of 80,101 on a Windows 7 PC), so their first
four bytes are checked against the pcap and pcapng signatures too (the first 2,000 by path), and a note names those
found: the Hacking Case's `/Documents and Settings/Mr. Evil/interception` is, in 7 s over HTTP. A capture with some
other extension is not looked for: name it, or find it with `find --type-mismatch`. Each capture
gives one `flow` row per conversation (protocol and the two ends, either direction; `source` is the side that sent
its first packet, usually the one that opened it; `first`, `last`, `packets`, `bytes`; `source_mac` and
`destination_mac`, the Ethernet addresses each side sent from, on Ethernet captures; `user_agents`, the HTTP requests'
`User-Agent` values, each once), then one row per name found, in packet order (an `http request` row has its own
`User-Agent` in `user_agents`):

| `kind` | `name` | `detail` |
|---|---|---|
| `dns query` | the name asked for (UDP 53, and mDNS on 5353) | the name and its query type |
| `dns answer` | the name answered | the A and AAAA addresses, `no address`, or the error code |
| `http request` | the request's `Host` header | method and path |
| `tls server name` | the server name (SNI) in a TLS ClientHello (empty if it names none) | what the client offered: TLS versions, how many cipher suites, its key shares and groups, and `post-quantum: offered` or `not offered` (a post-quantum group such as X25519MLKEM768, a hybrid, or MLKEM768) |
| `tls server hello` | | what the server chose: the TLS version and its key exchange group, and `post-quantum: yes` or `no` (a session recorded with a classical exchange could be decrypted by a future quantum computer: "harvest now, decrypt later") |

A hello is read from its first segment. A ClientHello with a post-quantum key share runs past a 1,500-byte packet: it is
read as far as the segment goes, and its detail says so. TLS 1.2 and older ServerHellos carry no key share; their
key exchange is chosen later in the handshake and is not read.

**Which end is this machine.** Every row's `local_side` says which of its ends (`source`, `destination` or `both`) is
the capturing machine's, and `local_from` why: the capture's own record of its interface (a pcapng interface block's
`if_IPv4addr`, `if_IPv6addr` or `if_MACaddr`), or an address this volume's Windows recorded for one of its adapters
(the SYSTEM hives `network` reads: a current address, an earlier DHCP lease, or an earlier network's, which another
machine may have had at another time), or the address this volume's System log records as the machine's own (W32Time
35's local endpoint, when it reached its time source, given with that time and how long before or after the capture
begins: a DHCP address can change between). It is never guessed from the busiest address, as a capture can hold only
other machines' traffic; where nothing records an address, `local_side` is empty and a note says the capturing
machine's addresses are not known; when the System log has the machine's address near the capture and no conversation
has it, the note says that too. On the Hacking Case laptop, W32Time 35 has 192.168.1.111 at 15:25:14 on 2004-08-27,
11 minutes before `interception` begins, and every conversation in it is between 192.168.254.x and the Internet: the
laptop captured other machines' traffic (its busiest address, 192.168.254.2, is not its own). A flow's
`mac_known_as` names each of its MAC addresses that a network this volume's Windows remembered has: a wireless
network's access point (XP's WZC keeps its BSSID) or a network's gateway (NetworkList): the capture was likely made
on that network. On the Hacking Case, 36 of `interception`'s 37 conversations go through 00:c0:02:b9:00:78, the
BSSID of the remembered SpeedStream network. `summary.flows_local` counts the conversations with a local end. `summary.user_agents` lists each distinct User-Agent with how many conversations sent it (the 50 sent most;
each flow row keeps its own). `summary.rows_by_kind` counts the rows given, by kind, and a note says the same: the names the summary counts are the rows of every kind but `flow` and `http exchange`, plus the HTTP requests kept inside their exchange rows.

**HTTP exchanges.** Each HTTP/1.x request and its response is also a row (`kind` `http exchange`: `name` the Host,
`detail` `METHOD path -> status line`, and the two apart in `request` and `status`, `user_agents` the request's; an
`http request` row has its METHOD path in `request` too, and is left out where an exchange row covers it, so a
request is listed once; a note counts them), reassembled from the conversation's TCP segments:
in sequence order (a segment can arrive before the one it follows), each byte once, stopping at a gap. `http` is JSON:
for the request and the response, the body's `size`, `sha256` (the entity: chunked encoding and gzip or deflate
undone), `type`, and for text its first 300 characters (`preview`); `complete` false where the capture lacks part of
it. A gzip or deflate body says how far it was undone in `decoded`: `whole`, `in part` (its stream cut short, or
past the size limit: the hash is of what was undone), or `no` (the size and hash are of the encoded bytes). Interim responses (100 Continue) are skipped. A note names every request that carries a body (host, method, path, size and type), so a
form POST is seen whatever columns are shown. On the CFReDS Hacking Case all 40 requests are paired, the Hotmail
compose POST's body names the recipient, subject and text, and every body tshark exports whole is one of these, by
SHA-256; for three responses tshark exported pieces of a segment each, where these are the whole body its
Content-Length gives. At most 4 MiB of each direction and 64 MiB of a capture are kept for this.

Links read: Ethernet (with VLAN tags), Linux cooked capture (v1 and v2), raw IP and BSD loopback; IPv4 and IPv6
(with extension headers; a later fragment counts but carries no names); TCP, UDP and ICMP. Nothing is reassembled: a
request or ClientHello split over two segments gives only what its first holds. A note per file gives its format,
link types, packets not decoded, and any damage (reading stops at a damaged or cut-short packet and says where).
On the test capture (tcpdump's, of real dnsmasq, curl and OpenSSL traffic) the packets, conversations and names are
the ones tshark reads, and on the Hacking Case's `interception` too: 459 packets, 37 conversations (35 TCP, 2 UDP),
40 HTTP requests (to mobile.msn.com and others from 192.168.254.2, 2004-08-27), and 3 frames that are not IP.
That side sent from 00:0f:20:80:47:17, and every one of its web conversations carries `Mozilla/4.0 (compatible; MSIE
4.01; Windows CE; PPC; 240x320)`: Internet Explorer on a Windows CE Pocket PC. A DNS
name is read to 255 bytes, following compression pointers only backwards; names and details are kept to 2,048
characters.

### browser-history

List browser history: the visits, searches and downloads of Chromium browsers (Chrome, Edge, Brave, Opera,
Vivaldi), Firefox, Safari and Internet Explorer 10 and 11 (with Edge before it was Chromium), one row per event.

```
cdexp browser-history [-v LABEL] [--kind visit|search|download|host ...] [--after TIME] [--before TIME] [--search-urls | --search-once] [--visits-once] [--no-ad-hosts] [--clock-corrected] [--format csv|json] [-o FILE] DISK [PATH ...]
```

With no PATH, every history database the index has is read (live files only; a note counts deleted ones): a
`History` file under a known Chromium folder (`AppData/Local/Google/Chrome/User Data/*/`, `Microsoft/Edge`,
`BraveSoftware`, `Library/Application Support/Google/Chrome/`, `.config/google-chrome/`, `.config/chromium/` and the
like), any `places.sqlite` (Firefox's `Profiles/*/`, Thunderbird's too), `Library/Safari/History.db`, and any
`WebCacheV01.dat` (Internet Explorer 10 and 11's, in `AppData/Local/Microsoft/Windows/WebCache/`), and every
`index.dat` under a `History.IE5` folder (Internet Explorer 4 to 9's, in `Local Settings/History/History.IE5/` on
Windows XP), under every user folder. The other `index.dat` files (`Content.IE5`'s cache, `Cookies`) are not history:
a note counts them. Each PATH is a database, or a folder for every one of these under it.
`--no-ad-hosts` leaves out visits (and `:Host:` records) to hosts that only serve advertisements or measure visits:
Internet Explorer records a page's frames as visits, so a page of news lists several. It is off unless asked for, and
a note and `summary.ad_hosts_left_out` count what was left out, by domain. The list is short and matched by whole
names, the domain itself or a host under it: `2mdn.net`, `2o7.net`, `ad.turn.com`, `adnxs.com`, `adsafeprotected.com`,
`adsrvr.org`, `agkn.com`, `amazon-adsystem.com`, `atdmt.com`, `betrad.com`, `bluekai.com`, `casalemedia.com`,
`cdn.turn.com`, `criteo.net`, `demdex.net`, `doubleclick.net`, `everesttech.net`, `google-analytics.com`,
`googleadservices.com`, `googlesyndication.com`, `googletagmanager.com`, `googletagservices.com`, `mathtag.com`,
`moatads.com`, `omtrdc.net`, `openx.net`, `quantserve.com`, `rubiconproject.com`, `scorecardresearch.com`,
`serving-sys.com`, `sitescoutadserver.com`, `smartadserver.com`, `trc.taboola.com`. A search or a download is always
given, whatever its host. Look at them too before a conclusion: a click on an advertisement goes through one. On the
Data Leakage PC it leaves out 37 of 618 rows.
A Tor Browser folder (`Tor Browser/Browser/TorBrowser/Data`) is said in a note and in `summary.tor_browsers` whether or
not it has a history: `started` is true where its profile or Tor's data folder has a file they write as they start
(`written_at_start`), false where none is there, live or deleted, and null where only deleted ones are or not all of it
was looked at (5,000 entries). Folders named `Data` that differ only in case are read together (`data_folders`). Tor Browser
keeps no history unless set to, so an empty one says nothing of its use. On the Africa DFIR 2021 Windows 10 desktop it was
installed and its profile never used, which agrees with `launched`: Windows recorded no run of its `firefox.exe`. macOS'
`TorBrowser-Data` folder is not looked for.
`--kind` can be given more than once (`host`: Internet Explorer's `:Host:` records, one per site a day, which
are not visits, given by default as kind `host` so a count of visits leaves them out); `--after` (inclusive) and `--before` (exclusive) take ISO 8601 times, UTC
unless they say otherwise.

**One row per search.** One search on a web search engine leaves several URLs: the address bar's and the results page
it became, further pages of results, the same terms among images or videos, reloads, going back. By default they are
one `search` row. Rows are one search when all of these hold:

- the terms are the same, upper and lower case alike and runs of spaces as one. Terms that differ are never put
  together, even where one is the start of the other: `red shoes` and `red shoes size 9` are two searches.
- the engine (`search_engine`) is the same: `Bing`, `Google` (its sites in every country), `Yahoo`, `DuckDuckGo`,
  `MSN and Live Search`, `Ask`, `Baidu` or `Yandex`. For any other site whose search Chromium recorded, such as
  YouTube, it is the site's host.
- the browser and its profile are the same (its database; all of a user's `History.IE5` folders are one profile).
- each visit is at most 30 minutes after the one before. So the same terms a day later are another search, and so are the
  same terms 31 minutes after their last visit.

The row is the first visit's, with `last_time` (the last visit's time), `times_seen` (how many visits it stands for),
`search_url_count` (how many different URLs) and `search_copies` (Internet Explorer's copies of those visits, which
`same_as` marks, over and above `times_seen`). `times_seen` is not how often the person searched: one search typed in
Chrome's address bar is often two visits, a second apart. `state` says when the first visit was a reload or a step
back (the search itself may be an earlier one), and when other visits have another state or another source of the
terms than the first. A row with no time or no terms is never put with another. `--after` and `--before` are applied
first, so a search that began before `--after` starts at its first visit in range. Of `index.dat` files, the search
rows come after the last file's other rows, as one search can be in several. At most 200,000 search rows of a database are put
together; more are listed singly, and a note says so. `summary.search_rows` and `summary.searches` count the rows
before and after.

`--search-urls` lists every visit's row instead, as versions before this option did. To see what one search
stands for, give it with `--kind search`, `--after` the row's `time` and `--before` just past its `last_time`. On the four real
images tested, 8 rows are 4 searches (the Hacking Case), 66 are 36 (the Data Leakage PC), 69 are 32 (a Windows 10 PC)
and 18 are 3 (a Windows 7 PC).

`--search-once` gives one search row per terms in each database, however far apart and whatever the engine (compared
casefolded, within `--after` and `--before`): the first, with `times_seen` (how many rows it stands for) and
`last_time` (the latest of their times). A search made again days later is merged into the first too:
`times_seen` and `last_time` say so. Internet Explorer's search rows that `same_as` marks as copies of one another
`index.dat` gave are left out. A note and `summary.searches_merged` count the rows merged and left out. `--visits-once`
lists each Internet Explorer visit once: the copies its daily and weekly MSHist files (or a WebCache's MSHist
containers) keep of a visit listed first, which `same_as` marks, are left out, and the copies note says how many.
Without it every copy is listed, marked.
`--clock-corrected` (NTFS) adds three columns: where Windows wrote a time on a wrong clock that a large clock change
later set right (as `clock-changes` finds them), `time_corrected` gives the corrected `time` and `clock_note` each
correction, of `time`, `end_time` and `last_time`; `time` keeps what the browser recorded. Where the clock ran the
same stretch twice, nothing is corrected and the note says so, as `timeline --clock-corrected` does. A visit synced
from another device is corrected as well, so read the profile's sync state for it. `summary.clock_corrected` counts
both. A time in a session that logged no correction, whose offset the other sessions agree on (`clock-changes`'
`summary.sessions` estimate), gets that estimate in `clock_note`, labelled as one, with how many seconds it holds to,
and offered, never applied. A time after its session's correction, and one no correction is known for, say so there too.
`time_estimated` is `time` less that estimate, or less the offset measured for the last session of a virtual disk's
guest: a field to sort and filter by, in whole seconds, as an estimate holds to some seconds at best (`clock_note` says how many). It is empty where
`time_corrected` or no estimate applies, and it is not a corrected time: say it is estimated where you report it.
`evtx`, `prefetch`, `lnk` and `journal` have the same three columns, `reg --json` has `written_estimated`.

One row per event: `browser`, `user` (the `Users`, `Documents and Settings` or `home` folder it is under), `profile`
(the database's folder), `database`, `kind`, `time` (UTC, to the microsecond), `url`, `host` (the URL's, lower case, without
its port; for a file opened from another computer, that computer; empty for this computer's files and a browser's own pages; for an Internet Explorer `:Host:` record, the site it names, `My Computer` as written), `title`, `search_terms`, `search_engine`, `search_from` (where a search's terms come from: `the
browser's keyword_search_terms table: the terms as typed`, or `decoded from the visit's URL: HOST's NAME parameter,
in the query` or `in the fragment`), `visit_count` and `typed` (the URL's counts), `transition`, `visit_id`,
`from_visit`, and for downloads `download_path`, `received_bytes`, `total_bytes`, `state`, `end_time`, `referrer` and
`mime_type`; and `same_as`, for Internet Explorer's `index.dat` history: XP keeps a visit in `History.IE5`'s own
`index.dat` and in its daily and weekly `MSHist01...` files, so the same visit (the same user, kind, URL and time) is
listed from each (its time to within a second: XP writes each copy's time apart, 10 to 151 ms later in the weekly files on the Hacking Case). `History.IE5`'s own file is read first; a later copy names it in `same_as`, and a note and
`summary.same_as` count them. Keep the rows with no `same_as` to count each visit once.
`url_accounts` gives the accounts the URL names, as `PARAMETER=VALUE`: a parameter called for one (`login`, `user`,
`username`, `email`, `account`, Yahoo's `.id` and the like), any parameter's value that is an email address, or the
URL's own user name (`(user)=NAME`; its password is not given there). `summary.url_accounts` lists each once per host, with its rows and
first and last time. It is what a page's address says, not proof that anyone signed in. On the Hacking Case it gives
`.id=mrevil2000`, from a Yahoo sign-up page's check of whether that ID was free. A URL inside a parameter is not read.

`url_kind` says what the URL points at, to tell web sites from the rest: `web` (http, https), `ftp`, `file` (a file on
this computer), `file share` (one on another computer, which `host` names: `file://SERVER/SHARE/...`), `mail`
(Outlook's items), `program` (a browser's own page, script or help file: `about:`, `res:`, `mk:`), `host record`
(Internet Explorer's `:Host: NAME`: a site, or a computer whose files were opened) and `other`. `summary.url_kinds`
counts them, and a note names those that are not web sites.

- **visit**: Chromium's `visits` with the URL's row in `urls`; `transition` is the core type and its qualifiers
  (`TYPED|FROM_ADDRESS_BAR|CHAIN_START|CHAIN_END`). Firefox's `moz_historyvisits` with `moz_places`; `transition` is
  its visit type (`LINK`, `TYPED`, `BOOKMARK`, `REDIRECT_PERMANENT`, ...). Safari's `history_visits` with
  `history_items`; `from_visit` is the visit that redirected to it.
- **search**: Chromium's `keyword_search_terms`, the text typed into a search engine, from each visit of the
  search's URL, at that visit's time (one row per search, unless `--search-urls`: above). The others keep no search table, so a visit to a search engine's results page
  (Bing, Google, Yahoo, DuckDuckGo, MSN and Live Search, Ask, Baidu, Yandex) gives a search row too, with the terms
  decoded from its URL (`q=`, or `p=`, `wd=`, `text=`), the visit's time, and its `transition` and `state`. A
  URL's fragment is read before its query string: Google Instant keeps the search actually run there
  (`search?q=earlier...#q=latest`), so a Chromium search row's URL can show an earlier search in its query string
  and still be its own. Such a row says so in `state`, naming both searches, since a URL shown cut loses the
  fragment. A Chromium search whose URL row is gone, or is a search engine's page for other terms (its
  id reused), says so in `state`. Then that row's times are another search's, so the search takes its URL, title and
  times from the URL rows whose own query is its terms; when those have keyword rows of their own, which list their
  visits, it gives one row with no time that names them; with none, it has no time.
- **download**: Chromium's `downloads` with the last URL of its `downloads_url_chains` (older History files keep
  the URL and Unix times in `downloads` itself); Firefox's download annotations (`downloads/destinationFileURI` and
  `downloads/metaData` in `moz_annos`, Firefox 26 on), at the time the download was added.

Internet Explorer's `WebCacheV01.dat` is an ESE database. Its `Containers` table names each `Container_N` table, and
the rows come from these:

- **visit**: one row per entry of each container named `History`, and of the daily and weekly `MSHist01...`
  containers, which keep an entry per URL per day or week after `History` has moved on. `time` is the entry's
  AccessedTime; `url` is its Url less the `Visited: USER@` (or `:YYYYMMDDYYYYMMDD: USER@`) prefix, and `user` is that
  USER; `title` is the page title kept in its ResponseHeaders; `visit_count` is its AccessCount and `visit_id` its
  EntryId. `transition` names the container, its number and its partition (`M`, or `L` for Protected Mode's
  Low-integrity history, or an app container's SID). `state` holds the entry's other times: `modified`, `expires`
  and `synced` (UTC) for `History`, and `modified` for `MSHist01...`, which Windows keeps there in local time, so it
  is shown without a `Z`, with its UTC after it. That UTC is by the zone the System log's daily uptime events (event
  6013) name for then, with that zone's daylight-saving rules as the installation defines them. Where they name none
  for that time, the zone of record is used, and the row says it may not be the zone in force. Entries such as
  `:Host: example.com` are kept as they are.
- **download**: one row per entry of a container named `iedownload`, at its AccessedTime: the URL, the path saved to,
  the referrer and the MIME type from the UTF-16 strings that end its ResponseHeaders. When they cannot be decoded,
  the row holds the entry's own `iedownload:{GUID}` URL and a note says so. Sizes and states are not decoded.

Internet Explorer 4 to 9 kept its history in `index.dat` files ("Client UrlCache MMF Ver 5.2"): one in `History.IE5`,
and one per day or week in its `MSHist01YYYYMMDDYYYYMMDD` folders. Each `URL ` record gives a **visit**: `url` and
`user` from its `Visited: USER@` (or `:YYYYMMDDYYYYMMDD: USER@`) prefix, `title` from its data, `visit_count` its hit
count, and `transition` the file and the record's offset. Records in blocks the file's bitmap marks free (deleted
entries) are listed too, and `state` begins `freed record`.

- In `History.IE5`'s own file, and in a daily `MSHist01` file, `time` is the visit in UTC. In a daily file, `state`
  gives the same visit in local time.
- In a weekly `MSHist01` file (one spanning more than a day), the record's UTC time is when Windows wrote the file,
  the same for every record. The visit is the record's local time (`visited ...` in `state`), and `time` is that
  local time put on UTC with the volume's zone of record (see `zone`); `state` says so, names the zone and the offset
  applied (`UTC-05:00 then`), and a note counts the visits at each offset (`summary.local_offsets`). With no
  zone of record, `time` is empty and a note says why. On the Hacking Case the zone is Central Standard Time (UTC-5
  in August 2004), and the daily files' own pairs of times agree: local minus UTC is -5 hours in all 62.

Times are converted from each browser's clock: Chromium's microseconds since 1601, Firefox's microseconds since 1970,
Safari's seconds since 2001 and WebCache's FILETIMEs. Databases are read by
[dissect.database](https://github.com/fox-it/dissect.database), in memory: a browser that was running keeps its
newest changes in the write-ahead log beside the database (`History-wal`, `places.sqlite-wal`), and when there is
one its committed frames are applied, as SQLite would on opening it, and a note says so. Nothing is written to disk.
A file that is not a SQLite database, a table that is damaged (read up to the damage), and a log that cannot be
applied are named in the notes, and reading carries on. Records SQLite has freed (deleted history) are not
recovered (an `index.dat`'s freed records are: see above). A `WebCacheV01.dat` is read with dissect.database's ESE reader, also in memory. Its transaction logs
(`V01*.log`) are not replayed: a database copied while Windows had it open can lack its newest changes, and when its
header says it was not shut down cleanly (`dirty shutdown`), a note says so.

### mail

List the messages in Outlook mail stores (`.pst`, `.ost`), Outlook Express folders (`.dbx`), mbox files
(Thunderbird's folders), Maildir folders (Dovecot, Postfix, KMail), and messages in files of their own: `.eml`, and Apple Mail's
`.emlx`.

```
cdexp mail [-v LABEL] [--bodies] [--message IDENTIFIER ...] [--format csv|json] [-o FILE] DISK [PATH ...]
```

With no PATH, every `.pst` and `.ost` the index has, live and deleted, and every mbox file with a Thunderbird index
(`.msf`) beside it (`Profiles/*/Mail/ACCOUNT/Inbox`, `Sent`, `Drafts`, ...). So is every file that begins as an mbox and
has the name `NAME.mbox`, `NAME.mbx` or `mbox`, or is in `/var/mail` or `/var/spool/mail` (release 0.1.1 and earlier did not read these, and gave
no word of it). An mbox with any other name is read only when you give its path. A PATH may be a store, an mbox file (any
file that starts with a `From ` line), or a folder for every one of these in it. An mbox is read in this process by
Python's email package; `folder` is the account and folder (`pop3.live.com/Inbox`), `date` the message's Date header,
and `submitted` the same time. Thunderbird only marks a message it deletes (X-Mozilla-Status 0x0008) until the folder
is compacted: such a message is listed with `orphan` true and a note saying so. `orphan_basis` gives each store's
reason for an orphan in words: Thunderbird's deleted mark, an Outlook orphan item no folder lists, a `.dbx` message
no index record points to, or one found in a `.pst`'s unused space. `attachments_removed` (mbox and `.dbx`) counts
the attachments Thunderbird marks as deleted or detached in that copy: 0 on a Sent copy with no attachment says it
was not stripped by Thunderbird's own commands, so it was saved without one (whether the message sent had one, a
received copy elsewhere may tell). `mime_parts` (mbox and `.dbx`) names the types of the parts this copy has, in order,
containers first: `multipart/mixed; text/plain; application/zip`. A plain `text/plain` had no place for an attachment;
Thunderbird leaves `text/x-moz-deleted` where it deleted one. Another program may have rewritten a copy with no mark.

**Which text of a message is given** (mbox, `.dbx`, `.eml` and Maildir):

- Every text part, in order. Release 0.1.1 and earlier gave only the first and did not say so: text that goes on after an attachment was not
  shown. If you read a mailbox with one of those, read it again.
- Of the forms of one text (`multipart/alternative`), the plain one if there is one.
- Text before the first part or after the last one, which mail programs do not show. It comes last, under a line that says so, and the `note` gives its
  length and its beginning. The usual line for old programs ("This is a multi-part message in MIME format.") is left out.

**Eudora** (feature `mail-eudora`) keeps each folder in an mbox of its own (`In.mbx`, `Out.mbx`), which release 0.1.1 and earlier
read wrongly when it was named.

- A message starts only at a `From ` line that has a date. Eudora puts no `>` before a sentence that begins with "From ".
- Eudora takes a message apart as it arrives. The text is kept decoded, and the attachments are saved in a folder of their own.
  `attachments` is thus empty, and `mime_parts` gives the type from the headers. The `note` gives the paths that the text names after
  `Attachment Converted:`. A sender can write such a line too.
- The `note` gives the time in the `From ` line. It is the computer's own clock, with no zone, so `delivered` is empty.
- The index (`In.toc`) is not read. It has the status of each message: read, answered, sent.
- An `.mbx` file that does not begin as an mbox is not read, and a note counts these. Outlook Express 4 kept its mail in such files.

**Maildir** (feature `mail-maildir`) keeps each message in a file of its own. A mail folder is a folder with a `cur` and a `new`
in it. With no PATH, every one on the volume is read, live and deleted. A PATH can be the Maildir, one folder of it, or one message.

- The store is the inbox's folder. The folders below it (`.Sent`, `.Work.2024`) belong to the same store: `folder` gives `INBOX`,
  `Sent`, `Work/2024`. KMail's folders have no inbox above them, so each is a store.
- `identifier` is the path of the message's file in the store, and `file_ref` the file's entry, as `@N`. `deleted` is of that file.
- `delivered` is the time in the file's name: when the file was put there, by a delivery or by a mail program that copied it.
  `modified` is the file's own time, which Dovecot shows as the time received; it is empty on FAT and exFAT, which keep no zone.
  **The name is text that anyone with the files can change.**
- `note` gives what the name says was done with the message: read, answered, passed on, flagged, a draft, or marked deleted. A
  message marked deleted has `orphan` true. In `new`, the folder has not been opened
  since the message was put there, by a delivery or by a program that moved it there. In `tmp`, it was still being
  written: it is listed too.
- When the name gives a size (`,S=`) and fewer bytes are there, `cut_short` says so.
- Small letters are Dovecot's keywords, and the note gives their names from the folder's `dovecot-keywords`. A message that was
  passed on can have the keyword `$Forwarded` and not the letter for it.
- Files compressed with gzip, bzip2 or zstd are read (zstd needs Python 3.14 or the `zstd` extra). Those that Dovecot compressed with
  LZ4, or encrypted, are not: a note counts them. Notes also count the files that do not begin as a message, and those that could not be read.
- A file in such a folder that is itself an mbox gives its first message, with a `note`. Give its path to read all of them.
- At most 2 GiB of one store is read, and 200,000 files. After 2 GiB, the first 64 KiB of each message are still read, and
  `cut_short` says so.

**`.eml` and `.emlx`** (feature `mail-eml`) hold one message each. With no PATH, every one on the volume is read, live and
deleted, at most 200,000. The files in a Maildir are listed once, with the Maildir.

- `.eml`: Windows Live Mail and Windows Mail keep mail so, and many programs save a message so. A store is the folder that the files
  are in. `delivered` is empty: the file does not say it. **A loose `.eml` can be from anywhere:** that it is on the disk does not say
  that its user received it.
- `.emlx`: Apple Mail's own. A store is the `NAME.mbox` folder of a mail folder, or `MessageData` on iOS, and `folder` gives the names,
  as `Work/2024`. A list at the end of the file holds what Mail knows of the message: `delivered` is its `date-received`, and `note`
  says whether it was read, answered, passed on, flagged, a draft, or marked deleted (then `orphan` is true). iOS keeps no such list
  there. Apple publishes no description of it: cdexp takes only what independent readers agree on, and gives the number too.
- `.partial.emlx`: Mail keeps the attachments apart. They have no size and no hash in the row, as the message has no bytes of them, and
  the `note` gives the paths where they are.
- `modified` is the file's own time, empty on FAT and exFAT. `cut_short` says where fewer bytes are there than an `.emlx` says.
- At most 64 MiB of a message is read, 2 GiB of one folder's, and 16 GiB in a run. After that, the first 64 KiB of each are still read,
  and `cut_short` or `note` says so. A message that `--message` names is read whole, whatever was read before it.
- An `.eml` that is an mbox gives its first message, and the `note` says that it holds more. Name the file, and all are read.

Outlook Express 5 and 6 keep each folder as a `.dbx` file (`Identities/{...}/Microsoft/Outlook Express/Inbox.dbx`,
and one per newsgroup). Every `.dbx` but `Folders.dbx` (the folder list) is read, by cdexp's own reader. A message
is listed from its index record: number, subject, sender, Message-ID, the created and received times (`submitted`,
`delivered`), and for newsgroups the Xref in `note`; with its text when the file holds it (a newsgroup header's body
is often never downloaded, and the note says so). Outlook Express frees a record's old copy each time it rewrites
it; a freed record whose Message-ID no live record has is a message deleted or moved from the folder, listed with
`orphan` true, its text rebuilt from freed blocks when they are there (4 bytes are lost at the start of each 512).
Message text that no record points to is listed too, `orphan` true, from freed blocks as well (from 2026-12-28): the note
says which, and that such a text can be the rest of a message whose first blocks were used again. One row
per message: its folder, subject, sender, the From, To, Cc and Date of its transport headers (received mail),
its recipients from the recipient table, the delivered, submitted, created and
modified times (UTC), attachment names and sizes, each attachment's SHA-256 (`attachment_sha256`, in the order of
`attachments`, `-` for one not hashed: larger than 256 MiB, deleted or detached from the copy, or not readable whole),
and the body.

`cut_short` says what of a message is not whole in its store, and why; it is empty for a whole one. Where an attachment
is cut, its size and SHA-256 are of what is there, not of the file that was sent: they stay, `attachments` says `cut
short` (or `not whole`) after the size, and the hash will match nothing. A note, given first, counts these messages
(`summary.cut_short`). What is looked at:

- mbox, and a `.dbx` message's text: a message in parts that ends with no closing boundary. The part it ends in is cut;
  the parts before it are whole. (A few programs leave that boundary out of a whole message.)
- `.dbx`: a message whose blocks stop before the last one, or give less than the size in its index record; and one
  rebuilt from freed blocks, which lose 4 bytes of each 512, so none of its attachments is whole.
- `.pst`, `.ost`: an attachment of which libpff can read less than its recorded size (not hashed), and a body it cannot
  read. A store shorter than its own header says is named in a note: libpff opens it and lists what it can, without a
  word of the rest.

A message in one part, in an mbox, has no end mark: one cut there cannot be told from a whole one. `mail` reads no
loose `.msg` file.

A message with no attachment whose text speaks of one (attached, attachment, enclosed) gets a note: none was attached,
or its parts were taken out of that copy, and a sent or received copy elsewhere may have them. In an mbox the message's
own MIME structure narrows it: one that is not `multipart/mixed` has no part an attachment could have been in, so the note
says that most likely none was attached (not for a message read in part, nor one with a uuencoded file in its text), and
for Thunderbird names `global-messages-db.sqlite`, whose index lists attachment names. The same finding is the column
`attachment_mentioned` (true; false for a message with no attachment whose text does not; empty when it has some),
so such messages can be filtered. In Thunderbird's mbox
folders an attachment deleted from the copy (`text/x-moz-deleted`) or detached to a file
(`X-Mozilla-External-Attachment-URL`, the note naming where) is said instead. Sent and draft mail has no transport headers:
there `from` is the message's own sender (its name and address), and `to` and `cc` its recipient rows of each type,
or Outlook's To and Cc lines when it has no rows. A recipient's address is its SMTP address where the store keeps
one, not its Exchange DN (`/o=ExchangeLabs/...`); a sent message's sender, which Outlook keeps only as an Exchange DN,
is given the SMTP address the same store pairs with that DN in another message, and a note counts them.
A PST or OST's unused space is searched too: every data block it still holds, compressed (Outlook 2013's OST keeps
most blocks zlib-compressed) or as stored, that is a message's property context, decoded as [MS-PST] lays it out.
A message no live one accounts for (by subject and creation or submit time) is listed in the folder
`(unused space)`, `orphan` true, its `note` naming the block's offset: a message deleted, or an older copy of one.
Its subject, sender, To and Cc lines and times come from that block. Its recipient rows, attachments and a body too
large for the block are kept in subnode blocks: in Outlook 2013's OST (version 36) they are found through the node
B-tree, whose pages are written anew on each change, so an older copy of a page often still names the deleted
message's node, its subnode block and its folder. Every block is found by the footer at its end (its BID), so the
chain is followed wherever the blocks are; the note says where the message was when that copy was written, and what
could not be recovered (a subnode block written over). A recovered message whose body is kept only as compressed RTF
(Outlook's PR_RTF_COMPRESSED) has it decompressed here ([MS-OXRTFCP], its CRC checked) and turned into text,
`body_format` `rtf`; one whose RTF does not decompress says why in its note.
Outlook's own hidden items (configuration, navigation links) are counted, not listed. A PST Outlook makes (version
23) encodes its blocks' data with compressible encryption ([MS-PST] 5.1, `bCryptMethod` 1): each block is decoded
where it is found, `how` `decoded`. Its node B-tree is read as version 36's is, by its own layout (512-byte pages,
each block known by its 16-byte trailer, whose `wSig` ties it to its offset): a block a node entry names gives its
recipient rows, attachments, large body and folder through its subnodes. A deleted message whose node entry no page
still holds gives what its block holds, its subnodes named. A version 23 PST with Outlook's high encryption (`bCryptMethod` 2, [MS-PST] 5.2) has each block's data keyed by its
BID, so its blocks are taken from the block map, where each is known by its trailer, and decoded there; a store of
another version with high encryption is not searched, and a note says so. High encryption is checked on PSTs built
by the tests only: current Outlook makes none. On a PST
Outlook (Microsoft 365) made on Windows 11, with 20 messages of which 4 were deleted for good, the 16 live ones are
listed and the 4 deleted come back from its unused space, each with its HTML body (their node entries were in no
page left, so their recipients are their To line). On the Data Leakage PC's OST this finds four
messages libpff does not list: "It's me" (iaman to spy, submitted 2015-03-23 20:38:47 UTC, in Sent Items, its HTML
body with its links), "Watch out!" (spy to iaman, Inbox), and replies to "Last request" (its body: "Stop it! ...")
and "Good job, buddy." (whose subnode block was written over), each with its recipients' addresses.

When a message is recovered, `mail` also reads Windows Search's index on the same volume
(`/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb`, and `Windows.db` there on Windows 11, as
`search-index` does; both, where an upgrade left both) and looks for an
Outlook message with the same subject and the same sent time (or received time), within 1 s. The note then names
that item and what the index says of it: its folder when indexed, sender, recipients, attachments with their sizes,
and its indexed text where the recovered body is gone. What the recovered message lost is filled from that item: `to`
(when the store kept none, or only a bare name), `cc`, `attachments` (when its attachment table was lost) and
`body_preview` (its `body_format` then `text (Windows Search's index)`), and `filled_from_index` names them (`to,
attachments, body_preview`), as the note does: those fields are the index's, not the store's. A recovered message whose attachment table was lost and that no indexed item matches has
an empty `attachment_count` (unknown), not 0.

When the volume holds Outlook stores and Windows Search's index, the Outlook messages the index holds that match none
in the stores (by subject and sent or received time) are listed too, last: messages indexed from a store since gone,
or from parts of these stores not read. Each such row's `store` is the index's path, its `note` starts "only in
Windows Search's index", `filled_from_index` is `every field (only in the index)`, and its fields are the index's (sender, recipients, folder as indexed, sent and received
times, attachments, and the start of its text in `body_preview`); a note counts them (`summary.indexed_only`). Notes
name each index looked at, with its items and Outlook messages, and what of it was not read; or say that none was found,
or that one is there and was not looked at because no Outlook message is listed to compare with it.
`summary.search_index` is the path of the index read, empty for none; `indexed_only` is there only when one was. The
reading of `Windows.db` is checked on databases built by the tests only, not on one Windows 11 wrote. On the
Data Leakage PC that is one, "RE: Last request" from spy, sent 2015-03-24 13:33:45 UTC, indexed from the Inbox ("No
problem. U can directly deliver storage devices..."), which the OST no longer holds; `search-index` gives all the index
holds of it. With `--message`, every message of the stores is still compared, and an index-only row is listed only
when its identifier (the index's URL) is one asked for. The index's Outlook items of other kinds (appointments, contacts, tasks: not messages, which `mail` does
not list) are counted by kind in another note and `summary.indexed_other`, not compared; the Data Leakage PC's index
has none (its other Outlook items are folders). On the Data
Leakage PC, "RE: Good job, buddy." matches item 393, sent at the same 19:19:22.086 UTC: to spy.conspirator@nist.gov,
with space_and_earth.mp4 (1,814,110 bytes) attached.
`body_format` says which form the message keeps
it in (`plain`, `html` or `rtf`, the first it has; Outlook often keeps only HTML), and `body_length` and
`body_preview` give its text's length and up to its first 300 characters (cut at a word, ending `…` where the text goes on). HTML and RTF are turned into text: tags, styles and
RTF control words are dropped, and paragraphs become line breaks. `--bodies` adds the whole text, up to 1 MiB, in a
`body` column. Messages
libpff finds outside every folder are listed with `orphan` true: these are deleted.

`from_owner` says whether a message's sender is the store's own account. That is inferred per store, and a note
gives each store's address and what it rests on: the address that sent most of the messages in its Sent Items (or
Sent, or Outbox) folder, when it sent at least half; else, for an Outlook store named after an address (Outlook names
an `.ost` after its account's), that address. For an Outlook Express store (`.dbx`), the accounts its user set up,
mail and news, are taken instead where there are any: each `SMTP Email Address` and `NNTP Email Address` under
`Software\Microsoft\Internet Account Manager\Accounts` in the user's `NTUSER.DAT`, so a news post (in no Sent
folder) is the user's own when it came from one of them. On the Hacking Case laptop that is `whoknowsme@sbcglobal.net`,
and no message in its stores came from it (feature `mail-owner-oe-accounts`). It is empty where no address could be inferred, or the message has no
sender address. A note lists the stores read that hold no message (`summary.empty_stores` counts them). With no path
named, a note also counts other programs' mail on the volume, which mail does not read (`summary.clients_not_read`):
Outlook for Mac's
`.olk14Message` and `.olk15Message`, Lotus Notes' `.nsf`, `.mbx` files that are no mbox, and Forté Agent's news and mail (a folder holding `AGENT.INI` and `GROUPS.DAT`, counted by its `.DAT` files: on the Hacking Case laptop, 15 in `/Program Files/Agent/Data`). A store that could not be read is
counted in `summary.stores_not_read` and said in the first note. `summary.per_store` gives one line per store read (the first 500): its
messages, folders, rows from deleted or orphaned records, news articles, the first and last delivered (or sent)
time, and the owner's address where one was worked out; the GUI's and the MCP server's job results carry it.
`summary.store_numbers` gives each store's number (`number`, `store`, named from `per_store_folder` where they share
one), the number a message is named by (`N#IDENTIFIER`); a note says how many, and the command line prints the list,
`store N = NAME`, one a line.

Needs `pip install -e ".[mail]"` in the checkout (libpff, LGPL-3.0); without it, Outlook stores are not read, and the
first note and `summary.missing_readers` say so. libpff is native code, so it runs in a
separate process: a crash or hang there (a 600 s limit) stops that store only. A store is read into memory,
up to 2 GiB. Bodies are shown in full only with `--bodies`, or for the messages `--message` names: mail is personal data, and
long. `--message IDENTIFIER` (repeatable) gives only the rows whose `identifier` is that, each with its whole body,
and no other message's text: an identifier is its store's own (a PST node, an mbox message's number; `unused@OFFSET`, the offset it was carved
from, for a message recovered from a store's unused space; feature `mail-message-unused`), so an identifier alone
names that number in every store: `STORE#IDENTIFIER` (the row's `store` and `identifier`, joined by `#`) names it in
that store only (feature `mail-message-store`), or give the store as PATH; one not found is said in a note. A Maildir message's
`identifier` is long and holds its file's name: its `file_ref` (`@` and the number of its file's entry, as `cat @N` takes) can be
given in its place, also after a `#`. The same is so for `.eml` and `.emlx` files.

```
$ cdexp mail cfreds_2015_data_leakage_pc.E01
store,store_index,user,deleted,folder,orphan,orphan_basis,kind,newsgroups,subject,sender,from,...
/Users/informant/AppData/Local/Microsoft/Outlook/iaman.informant@nist.gov.ost,1,informant,False,/Root - Mailbox/IPM_SUBTREE/Deleted Items,False,,mail,,RE: It's me,spy,spy <spy.conspirator@nist.gov>,...
```

`kind` is `news` for a newsgroup post (its `Newsgroups` header, or for Outlook Express the groups its `Xref` names,
in `newsgroups`), else `mail`: Outlook Express keeps newsgroups and mail in the same kind of folder file.


On a shadow copy (`-v 1@vss1`), a store Windows removed from the copy as it made it (FilesNotToSnapshot names
Outlook's `.ost` files by default) is a deleted entry whose contents are not there. `mail` and `search-index`
give both MFT records' sequence numbers when the copy's record is free with one a step higher than the same record,
in use, on the volume today, and say this is consistent with such a removal (an inference: the numbers are on-disk
values). Every other note on the file stays. Read it on the volume instead (research log 97).

Columns not named above: `conversation_topic` (Outlook's; empty for mbox).

### mail-diff

Compare two volumes' mail, message by message: the same machine on two dates, a shadow copy against the live
volume, or two machines.

```
cdexp mail-diff [-a LABEL] [-b LABEL] [--format csv|json] [-o FILE] DISK_A DISK_B [PATH ...]
```

`mail` is run on each side (Outlook's `.pst` and `.ost` with what their unused space still holds, Outlook Express's
`.dbx`, mbox files), over the PATHs given or every store, and the messages matched: by Message-ID (Outlook's own
property, so sent and draft mail match too, else the transport headers'), and a message with none by its subject,
sender and time, which `matched_by` says. One row per message that changed, its `change` being `added` (in B only), `removed` (in A
only), `moved` (in both, its stores or folders other), or `deleted` (live in A, in B only a deleted or orphaned copy:
Thunderbird's expunged, Outlook's recovered from unused space); with its `message_id`, `subject`, `from`, `date`,
`in_a` and `in_b`, each copy's `store :: folder`, and `detail` (what differs). The unchanged are counted in a note, not listed. A store either
side could not read is said first: its messages are missing from the comparison. API: the analysis `mail-diff`, with
`other_disk` and `other_volume` as `diff` takes them (feature `mail-diff`).

### lnk

List what shortcut (`.lnk`) files say about their targets.

```
cdexp lnk [-v LABEL] [--all] [--clock-corrected] [--format csv|json] [-o FILE] DISK [PATH ...]
```

Each PATH is a `.lnk` file, or a folder for every `.lnk` under it. With no PATH it reads every `.lnk` in the users'
Recent folders, live and deleted: `Users\*\AppData\Roaming\Microsoft\Windows\Recent` and `...\Microsoft\Office\Recent`,
and Windows XP's `Documents and Settings\*\Recent` and `...\Application Data\Microsoft\Office\Recent`; and each
user's Desktop with its subfolders and network shortcuts (`...\Microsoft\Windows\Network Shortcuts\SHARE\target.lnk`, XP's
`NetHood`). Windows writes a shortcut to Recent each time a user opens a file. `--all` reads every `.lnk` on the
volume instead (the Start Menu, program folders and the rest). The summary's `covered` says which was read; with the
default, `elsewhere` counts the other `.lnk` files on the volume and `elsewhere_by_folder` gives the 20 folders with
the most (a note names them too), so what was left out is known. The GUI and API take `all: true`.

`--clock-corrected` (NTFS) adds `time_corrected` (`lnk_modified`, corrected) and `clock_note` (the correction of each of
the three `lnk_*` times) where Windows wrote them on a wrong clock that a large clock change later set right, as `evtx
--clock-corrected` does. It reads `clock-changes` first. A file copied to the volume can keep a time another computer
wrote, which the correction does not fit. The `target_*` times are left alone, with no note: another computer can have
written them.

One row per shortcut: `lnk`, `user` (the profile folder), `deleted`, `lnk_created`, `lnk_modified` and `lnk_accessed`
(the `.lnk` file's own times, from the index), `target_path` (from LinkInfo: the local path, or the network share and
the rest of the path; else the shell items' path; else the path in its environment variable block, as typed:
`%windir%\notepad.exe`), `arguments`, `working_dir`, `target_created`, `target_modified` and
`target_accessed` (the target's times, as the shortcut's header recorded them when it was last written), `target_size`,
`drive_type` (`fixed`, `removable`, `CD-ROM`, `remote`, ...), `volume_serial` (`XXXX-XXXX`), `volume_label` (the
shortcut's own record of the target's volume, as Windows saw it when it wrote the shortcut: a USB drive that does
not report itself as removable is `fixed`, as the Data Leakage PC's "Authorized USB" is in all four of its
shortcuts; `usb` lists the volume serials and labels Windows recorded), `network_share`, `machine_id` (the NetBIOS name of the machine the target was on, from the TrackerDataBlock),
`droid_mac` (the MAC address in its file tracking ID, when that is a version 1 GUID), `description`, `relative_path`,
`id_list_path` (the target as its shell items name it, such as `My Computer\C:\secret.docx`), `usb_volume` and `note` (what is
damaged, and an environment variable block that names another target than the rest of the shortcut does: Windows
gives that one as the shortcut's target; also bytes that follow the shortcut's end mark, which are not read). `usb_volume`: where the shortcut's `volume_serial` is a volume ReadyBoost's EMDMgmt recorded (as `usb`
gives it), that volume's label and the USB device `usb` pairs it with, and how (`paired by ...`: recorded, likely or
not proven), or why none is; EMDMgmt lists fixed volumes too, so the examined volume's own serial is said to be that
and not counted in `summary.usb_volume`. On the Data Leakage PC the four shortcuts to `E:\RM#1\...` name the SanDisk
Cruzer Fit 4C530012450531101593, paired by time (not proven). `usb_pairing` says how the volume was
matched, in a few words of its own: `by serial, with a device`, `by serial, no device`, `by label only: likely, not
proven` (no EMDMgmt record; the one Windows Portable Devices volume with the shortcut's label) or `this volume's own
serial`. A file that is not a shortcut at all says what it holds instead: empty, all zeros, a type cdexp knows
(as `file-types` names it), or its first 16 bytes; and for a deleted file, that its space may have been used again, so
the bytes may not be the shortcut's own. Times are UTC. ANSI strings are read as Windows-1252, an assumption:
the code page they were written in is not recorded, so a name written on a Windows with another (Japanese, Russian, ...)
comes out as other letters. The bytes 0x81, 0x8D, 0x8F, 0x90 and 0x9D, which Windows-1252 does not define, are given as
the control characters of those numbers, as Windows does, so no byte is lost.

The header is read by [dissect.shellitem](https://github.com/fox-it/dissect.shellitem); LinkInfo
(with its Unicode fields), the string data, the extra data blocks and the shell items are read by cdexp, which keeps
reading a damaged or truncated shortcut as far as it goes, and says in `note` what the file ends in. Half of a UTF-16
surrogate pair, which Windows allows in names, is written `\uD83D`, as in the index's paths.

Microsoft's format ([MS-SHLLINK] 2.4) allows 260 characters in each of the description, relative path, working folder
and icon strings; the arguments have no limit. Where one of the four is longer, `note` names it and its length, as the
file counts it (`description is 300 characters long; the format allows 260, so other programs may show this shortcut
differently`). The whole string is shown as stored. `jumplists` gives the same note for its shortcuts.

Verified on the Hacking Case's eight XP shortcuts (the CD `Jul 28 2004`, serial `1A3A-D55E`; the share
`\\4.12.220.254\TEMP`; the machine `n-1a9odn6zxk4lq`) and the Data Leakage Case PC's 24 (Windows 7).

### jumplists

List the entries of jump lists (Windows 7 and later): what each application's taskbar menu remembers.

```
cdexp jumplists [-v LABEL] [--clock-corrected] [--format csv|json] [-o FILE] DISK [PATH ...]
```

`--clock-corrected` (NTFS) adds `time_corrected`, `clock_note` and `time_estimated`, as [`browser-history`](#browser-history)
does, for `last_access`. The `target_*` times are the target's, which another computer can have written: they are left, with no note. It reads `clock-changes` first.

Each PATH is an `.automaticDestinations-ms` or `.customDestinations-ms` file, or a folder for every one under it. With
no PATH it reads every one in `Users\*\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations` and
`CustomDestinations`, live and deleted. The file name is the application's AppID; `application` names it from a short
table of common AppIDs (Explorer, Office, browsers, Notepad, ...), or from AppIDs computed from programs' usual paths
and AppUserModelIDs (every Office program from 2003 on, 32- and 64-bit, Click-to-Run too; Sticky Notes, Getting
Started, XPS Viewer, CCleaner), which say `computed from ...`; else `unknown AppID`. An AppID is a CRC-64 of the
program's path, its folder written as a KNOWNFOLDERID, upper-cased and in UTF-16LE (or of the AppUserModelID a
program sets); a jump list's file name drops its leading zeros.

An automaticDestinations-ms file is an OLE compound file: one shortcut per stream, and a `DestList` stream with one
record per entry. One row per DestList entry: `jumplist`, `user`, `app_id`, `application`, `kind` (`automatic (DestList
vN)`: version 1 on Windows 7 and 8, 3 or 4 on Windows 10 and 11, 6 on Windows 11 build 28000, where an entry and the
file itself can hold a property store, which a note counts and cdexp does not decode), `stream` (the entry number in hex), `entry`,
`mru_position` (its place in DestList, 0 first: on the Data Leakage PC every list is newest first by `last_access`),
`last_access` (UTC), `pinned`, `access_count` (version 2 and later only), `netbios_name`, `destlist_path`, then the
shortcut's columns as [`lnk`](#lnk) gives them, `times`, `usb_volume` (as `lnk`'s: the USB device a removable
volume's serial belongs to; on the Data Leakage PC, five entries name the first SanDisk stick and one the second,
"IAMAN $_@") and `note`. A stream no DestList entry names, and an entry whose stream
is missing, are listed too, with a note. A customDestinations-ms file (pinned items and application tasks) is a run of
shortcuts: one row each, with no DestList columns. Such a file often holds the same shortcut many times over (a
browser's tasks). Entries of one file that are the same in every column are one row, and `times` says how many the
file holds; the summary's `repeated` counts the entries that are not rows of their own.

The compound file is read by [dissect.ole](https://github.com/fox-it/dissect.ole), with its directory walked without
recursion and sector numbers past the end of the file refused. The DestList parser follows Joachim Metz's
[Jump lists format](https://github.com/libyal/dtformats/blob/main/documentation/Jump%20lists%20format.asciidoc); the
customDestinations reader is lifted from dissect.target's `JumpListFile`.

Verified on the Data Leakage Case PC (Windows 7): 25 jump lists, 104 rows, among them the Explorer entries for the
CD `IAMAN CD`, the USB drives `Authorized USB` (`5C75-4D3E`) and `IAMAN $_@` (`9E6A-5B82`), and the share
`\\10.11.11.128\secured_drive`.

### ps-history

List PowerShell's command history: what was typed at a PowerShell prompt, as PSReadLine kept it.

```
cdexp ps-history [-v LABEL] [--format csv|json] [-o FILE] DISK [PATH ...]
```

Each PATH is a history file, or a folder for every `*_history.txt` under it. With no PATH it reads every user's
`Users\NAME\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\*_history.txt`, live and deleted:
`ConsoleHost_history.txt` for `powershell.exe` and `pwsh.exe`, and one file for each other host program (Visual
Studio Code's).

One row per command, in the order entered: `history`, `user`, `deleted`, `history_modified`, `line` (where the
command starts in the file), `command` (a command of several lines, which PSReadLine writes with a backtick at each
line's end, is one row), `first_word`, `program`, `prefetch_executables`, `prefetch_run_count`,
`prefetch_run_times` and `note`.

**The history records no times.** What the row can say about when:

| Column | What it is | What it is not |
|---|---|---|
| `history_modified` | The file's own modified time: when its last line was written | The time of any line before the last |
| `prefetch_run_times` | The last runs Prefetch kept (eight at most, newest first, UTC) of the program the command would start | The command's own time: the program may have been started by anything, any number of times. They are candidates |

`first_word` says what the command begins with, and so whether a program can be looked for at all:

| `first_word` | Meaning | `program` |
|---|---|---|
| `program` | An `.exe` or `.com`, by path or by name; or a bare name that is no cmdlet, alias or keyword, which PowerShell looks up on the PATH | Its file name in lower case, without the folder (`bettercap`, `nmap.exe`) |
| `script` | A `.ps1`, `.bat`, `.cmd`, `.vbs`, `.js` or `.py` file | Its file name; Prefetch records the interpreter, not the script, so no run times are given |
| `cmdlet` | A `Verb-Noun` name | empty: it runs inside PowerShell |
| `built-in` | An alias or keyword (`cd`, `ls`, `if`) | empty |
| `expression` | A variable, a bracket, a number, or a quoted string that is no path | empty |

Only the first command of a pipeline or of a `;`-separated line is looked at. A bare name is matched against
Prefetch as `NAME.exe` and `NAME.com`; Prefetch cuts a program's name at 29 characters, and so does the match.
Where Prefetch cannot be read, or is off (Windows Server, some SSD setups), the rows come without run times and a
note says so. A command of more than 16,384 characters is cut there, with a note; a file of more than 200,000
commands gives the first 200,000, and a note counts the rest.


### shellbags

List the folders Explorer kept view settings for: shellbags, which remain after the folders, drives and shares are
gone.

```
cdexp shellbags [-v LABEL] [--clock-corrected] [--format csv|json] [-o FILE] DISK [PATH ...]
```

`--clock-corrected` (NTFS) adds `time_corrected`, `clock_note` and `time_estimated`, as [`browser-history`](#browser-history)
does, for `key_written` and `folder_written`. The `item_*` times are the folder's own: they are left, with no note. It reads `clock-changes` first.

Each PATH is an `NTUSER.DAT` or `UsrClass.dat`, or a folder for every one under it. With no PATH it reads every user's:
`Users\*\NTUSER.DAT`, `Users\*\AppData\Local\Microsoft\Windows\UsrClass.dat`, and XP's `Documents and Settings\*\NTUSER.DAT`
and `...\Local Settings\Application Data\Microsoft\Windows\UsrClass.dat`, each with its transaction logs replayed (as
[`reg`](#reg) does). The keys read are `BagMRU` under `Software\Microsoft\Windows\Shell` and `ShellNoRoam` (NTUSER.DAT,
XP's place) and under `Local Settings\Software\Microsoft\Windows\Shell` (UsrClass.dat, Vista and later).

One row per folder, each followed by its subfolders: `hive`, `user`, `key` and `slot` (the registry key and value
holding its shell item), `mru_position` (its place in the key's MRUListEx, 0 the most recent), `path`, `item_type` (the
shell item's kind: `ROOT_FOLDER`, `VOLUME`, `FILE_ENTRY (folder)`, `NETWORK`, ...; a network share's item is named
by its UNC path, which starts the path again: `\\10.11.11.128\secured_drive\Common Data`, not under the shell's
`Network\10.11.11.128`), `key_written` (the last-written
time of the key holding the value: it dates the change of that key's MRU position 0, so on the row at
`mru_position` 0 it is when that item was last opened), `folder_written` (the folder's own subkey's last-written time:
written when something inside it was opened or reordered, not when the folder itself was; a ZIP_CONTENT row's note says
so, as it is easily read as the zip's opening), `item_modified`, `item_created` and `item_accessed` (the times inside the shell item:
the folder's modified time when it was recorded, and its created and accessed times from the BEEF0004 extension block;
MS-DOS date-times in UTC, rounded up to 2 seconds: on the Data Leakage PC, `C:\Windows`'s created
03:20:08.96Z reads 03:20:10Z. A folder on a FAT or exFAT volume, which records its writer's local clock, has them
converted to UTC by the machine's zone when Windows read them; a modified time before the created time is a copy's),
`mft_entry` and `mft_sequence` (the folder's MFT reference, Windows 7 and later),
`device` and `note`. A phone or camera opened in Explorer (Windows Portable Devices) is named as Explorer showed it
("LG Q7"), and it and every folder on it carry `device`, `USB\VID_xxxx&PID_xxxx\SERIAL` from its interface path:
the serial `usb` gives its portable device (on the Africa DFIR 2021 Windows 10 image, LMQ725K2C1B72A). Shell items
cdexp does not decode (some URI, delegate and property-view items) are named
`<UNKNOWN size=... type=...>`. A name an item keeps only in ANSI (a share's, a drive's, a folder's with no long name) is
read as Windows-1252, an assumption, as [`lnk`](#lnk) says.

The walk and the shell item parser are lifted from dissect.target's `regf/shellbags.py`, with dissect.target's records
replaced by these rows; a damaged item is kept with a note, and nesting deeper than 64 levels is cut short with one.

Verified on the Hacking Case (XP: 38 shellbags, among them `\\4.12.220.254\Temp` and mIRC's folders) and the Data
Leakage Case PC (Windows 7: 125, among them `E:\RM#1\Secret Project Data` and `V:\Secret Project Data\final`).
### exif

List what photos' EXIF says, and phone and camera videos' metadata (MP4 and QuickTime): the camera, when each
picture or video was taken, and where.

```
cdexp exif [-v LABEL] [--format csv|json] [-o FILE] DISK [PATH ...]
```

Each PATH is an image file, or a folder for every image under it: by extension (JPEG, TIFF, HEIC/HEIF, PNG, WebP
and the usual raw formats: DNG, CR2, NEF, ARW, ORF, RW2, RAF and others), or for a file with another extension, by
its first bytes (see [File types](#file-types)), deleted files included. A folder gives at most 20,000 images, and
at most 50,000 other files are read for their type; a note says when either cap is reached, and names the files
found by their contents (whose rows' `note` says so too). With no PATH, every file the index has whose name is an
image's, live and deleted, without reading any other for its type. Progress is logged as folders are searched and
images read, which is also where a GUI job's cancel takes effect. One row per file:

- `file`, `deleted`; `make`, `model`, `software`;
- `datetime_original` (when the picture was taken), `datetime_digitized`, `datetime` (IFD0 DateTime: when the file
  was last changed by the camera or software), with the fraction of a second when SubSecTime* gives one. With an
  OffsetTime* (EXIF 2.31 on) the time carries that offset (`2024-05-01T09:59:58+02:00`). **Without one it is the
  camera's own clock, in no stated zone: it is given as written, without `Z`, and is not UTC**; the row's `note` and
  the closing notes say which times those are;
- `latitude`, `longitude`: signed decimal degrees (south and west negative); `latitude_dms`, `longitude_dms`: as
  stored, degrees, minutes and seconds with the N/S or E/W reference, then the three rationals themselves (`16° 0' 0"
  S (16/1 0/1 0/1)`: whole degrees, as an editor leaves them); `altitude`: metres (below sea level
  negative; one with no latitude and longitude, most often 0, is given with a note that it is likely not a
  measurement: cameras write the GPS tags without a fix); `gps_time`: the GPS date and time stamp, UTC by the standard (`Z`); `map_datum` as recorded (usually
  `WGS-84`). A position outside ±90/±180 or with a zero denominator is not given; `0, 0` is given with a note (a
  receiver without a fix often writes it);
- `orientation` (the number and its meaning), `width`, `height` (the EXIF image size); `duration` (a video's, in
  seconds);
- `media`: `image`, or `video`;
- `copied`, `copied_basis`: when the file was created on this volume (UTC), where it is a copy that kept its source's
  modification time, and how that shows; see below;
- `note`: what could not be read, and why.

MP4 and QuickTime videos (`.mp4`, `.m4v`, `.mov`, `.qt`, `.3gp`, `.3g2`, or any file whose first bytes are an MP4
or QuickTime movie's) are read by cdexp's own reader of their metadata boxes (`cdexp/mp4meta.py`), never their media
data. It reads the movie header (`mvhd`: its creation time, its modification time as `datetime`, and the
duration), the first video track's size (`tkhd`), and the camera's own entries in each layout phones write: the user
data's `©xyz` location and `©mak`, `©mod`, `©swr`, `©day` (Android, and QuickTime's older form), Apple's metadata
keys (`com.apple.quicktime.location.ISO6709`, `.make`, `.model`, `.software`, `.creationdate`), and the 3GPP `loci`
box. `datetime_original` is the camera's creation date where it gives one (Apple's carries the offset), else the
movie header's creation time, which the format defines as UTC though some cameras write their local clock there;
the row's `note` says which. A video's position is ISO 6709 decimal degrees as written (its `latitude_dms` and
`longitude_dms` are empty), and `gps_edit_signs` gives only the whole-degree sign: a video records no GPS time.
Videos in other formats (AVI, Matroska, WMV, MPEG, FLV, WebM, AVCHD and the like) are not read: the first note names
them, deleted ones marked, and `summary.videos_not_read` counts them.

The tags are read by [ExifRead](https://github.com/ianare/exif-py) (BSD-3-Clause), which finds the EXIF block in
JPEG, TIFF, HEIC, PNG, WebP and raw files. At most the first 16 MiB of a file are read for it, so damaged counts and
offsets cannot make it read a whole large file; damaged EXIF (truncated, offsets out of range, huge counts, IFD
loops) becomes a note on the row, never an error. MakerNotes and thumbnails are not read.

`gps_edit_signs` lists what says a GPS position may have been put in by hand or by software rather than by the
camera's receiver, each a sign and not a finding: a position in whole degrees (a receiver's fix has minutes and
seconds), no GPS time (a fix records one), and a file changed more than a minute after it was taken (DateTime after
DateTimeOriginal), with the software that saved it. `stat` shows them as `GPS edit sign`. On the Africa DFIR 2021
Windows 10 image, the two photos with GPS, from an LG phone, show all three: GIMP 2.10.18 saved them 13 minutes after
they were taken, at (-16, 23) and (10, 11).

**Copies from a phone (`copied`, NTFS volumes only).** A photo or video copied from a phone over MTP keeps the phone's
modification time, which has whole seconds and no zone. So the copy is created later than it was modified, at a whole
second, and that second is the camera's own (`datetime_original`) to within 3 seconds, or a whole number of quarter hours
from it, a zone's offset. `copied` is given only where all of that holds, and is when the copy was made, not when the
picture was taken. A copy from a camera's card, an archive or a sync program looks the same, so the closing note says
that the file does not tell which, how many have an odd second (FAT's modification times and a plain ZIP's are even),
and the MTP devices the volume's registry names; `summary.copies` counts them. A file saved again after it was copied
no longer shows it, and one with no `datetime_original` cannot. On the Africa DFIR 2021 Windows 10 desktop, 13 of the 15
files in `Pictures/Contact` are such copies, made in six seconds on 2021-04-30 from 00:18:25 UTC, 20 seconds after
`shellbags` has the phone's storage (an LG Q7) opened; the other two are the photos GIMP saved. On the Hacking Case
and the Data Leakage PC, with 413 and 3,847 image files, none is.

### carve

For slack, free space and carving together, read [Slack, free space, and carving](slack-and-free-space.md).

Carve pictures (JPEG, PNG, GIF, BMP, TIFF) from a disk, or one volume, with
[PhotoRec](https://www.cgsecurity.org/wiki/PhotoRec), an established carver that NIST CFTT has tested on its graphic
file carving images. PhotoRec is installed apart (it comes with TestDisk: `brew install testdisk` on macOS, the
`testdisk` package on Linux, the TestDisk download on Windows); cdexp does no carving of its own.

```
cdexp carve DISK [-v LABEL] --out DIR [--types jpg,png,gif,bmp,tif] [--photorec PATH] [--free-only] [--format csv|json] [-o FILE]
```

`--free-only` (with `-v`) carves only the volume's free space, as its file system says, on ext,
NTFS, FAT and exFAT, as [`free-search`](#free-search) reads it (another file system is refused). PhotoRec is given the volume with only
the free runs copied and the allocated space as zeros, at the same offsets, so a carved file's runs are the volume's
as they are; one that ran on into allocated space has zeros there, not the allocated file's bytes (a note says so;
`summary.free_bytes` and `free_runs`).

cdexp gives PhotoRec the bytes as cdexp reads them: a plain local raw image whole as it is, anything else (a VHD, an
E01, a cloud disk, a volume) first copied to a raw file (sparse: blocks the image never stored are not written). PhotoRec
works in a private staging folder cdexp makes in its cache (`carve-staging`), never in `DIR`: the copy, PhotoRec's log
and what it carves stay there, each carved file is hashed there and then copied into `DIR` (through the held folder
when one is held) and checked against that hash, and the staging folder is removed, or what of it could not be removed is said. The staging folder
and each job's own are checked private first (yours alone; never a link), and the carve is refused where they cannot
be made so. A carve needs its free space known and room for the copy and 1 GiB before anything is written. While
PhotoRec runs, the space left is looked at every 5 seconds and PhotoRec stopped when under 1 GiB, the carve said
incomplete, with nothing copied out: a check made at intervals, not a hard limit, so a fast writer, or another
program writing to the same disk, can go below 1 GiB between two looks. Before the copy-out, the output folder must
have room for every carved file and 1 GiB. A carved file whose copy fails is removed, so every file in `DIR` has its
manifest row. PhotoRec runs with no prompts (`/cmd`), with only the types asked
enabled; a cancel stops it. Each carved file is in `DIR/carved.N`, with a row in `DIR/cdexp-manifest.csv` (command `carve`, path `carved:NAME`, its MD5,
SHA-1 and SHA-256, and in its notes the PhotoRec version and the disk bytes it came from), so `case report` lists it
as an export. One row per carved file on stdout: `file`, `type`, `size`, `sha256`, `md5`, `sha1`, `disk_runs` and
`volume_runs` (`OFFSET+LENGTH;...`: the file's own bytes on the disk and in the volume, read from PhotoRec's
`report.xml`), `thumbnail` (a JPEG's embedded thumbnail PhotoRec wrote beside it: it has no runs of its own) and
`output` (in a folder held open, which only the GUI's API can ask for: the names below that folder).

What PhotoRec finds is its own work, and its limits are its own (`cdexp limits`): a file that does not start on a
512-byte sector boundary is not found, fragments out of order or braided with another file's are joined wrongly or
not at all, and a TIFF, which has no end marker, may carry the bytes after it. On NIST's eight graphic carving
images, PhotoRec 7.2 gave what NIST published for 7.0-WIP on the contiguous, braided and shifted images; the
`carving` validation report has the details.

### zipscan

List the ZIP records in a file, or in bytes of the disk, found by their signatures rather than from the archive's
end: for carved or damaged archives, and ZIPs inside other files (OOXML documents, JAR and APK files, a ZIP in a disk
image).

```
cdexp zipscan [-v LABEL] [--format csv|json] [-o FILE] DISK PATH [--offset N] [--length N]
cdexp zipscan [-v LABEL] [--format csv|json] [-o FILE] DISK --offset N [--length N]
cdexp zipscan [--format csv|json] [-o FILE] DISK --disk-offset N [--length N]
```

PATH is a file of the volume; `--offset` starts that many bytes into it and `--length` scans that many (decimal, or
hex with `0x`). Without PATH, `--disk-offset` scans the disk's own bytes from that offset (as `read` and `owner
--disk-offset` address them), and `-v` is not needed; `--offset` without PATH scans the volume's bytes from that
offset (as `fat-orphans` and the other volume tools give them), on a volume that lies in one piece on the disk, up to its
end: the rows' offsets are still the disk's, and a note gives the volume's start to subtract. At most 256 MiB are
scanned. When the range is longer, the first
progress line says so before anything is read, and a note and the summary's `next_offset` give where to scan from
next: 136 KiB before the scan's end, the most a record can be, so one lying across the end is whole in the next scan
(records in that overlap are given by both).

Python's `zipfile` needs the end of central directory record (EOCD), so it cannot list an archive whose end is
missing, and a parser that sizes each member from its local header stops at the first streamed member. `zipscan`
finds every `PK` signature in the bytes and decodes each record on its own (APPNOTE 6.3.10):

- local file headers: version, flags, method, the DOS date and time, CRC-32, sizes, name, and the extra fields Zip64
  (sizes), NTFS (0x000a: modified, accessed, created) and the Unix extended timestamp (0x5455);
- data descriptors, when flag bit 3 says the sizes follow the data: the data ends at the next signature, a
  descriptor's own (`PK 07 08`) or the next record's with an unsigned descriptor before it, and the note says the end
  was found that way;
- central directory entries: the local header offset, external attributes and comment;
- the EOCD, the Zip64 EOCD and its locator, one row each (`eocd`, `zip64-eocd`, `zip64-locator`), with the entry
  count and where the central directory is.

Each central entry is paired with its local header: at the archive's start (from an EOCD: where the central
directory begins less its recorded offset, so a ZIP embedded in other bytes pairs too) plus the entry's offset, or by
name when no EOCD gives one. The two copies are written together, so when they disagree in name, method, CRC, sizes,
DOS time or the encrypted flag, `mismatch` says how: evidence of editing, of a different version of the member, or
of damage.

One row per member: `offset` (of the local header, or of the central entry when there is no local one; in the file,
or the disk with `--disk-offset`), `record` (`local`, `central` or `both`), `name` (UTF-8 when flag bit 11 is set,
otherwise code page 437), `method`, `flags`, `encrypted` (flag bit 0; the note names WinZip AES and strong
encryption), `crc`, `compressed_size`, `uncompressed_size`, `dos_time` (**as written: local, in no stated zone, not
UTC**), `mtime`, `atime`, `ctime` (from the NTFS or Unix extra field, UTC), `data_offset` (where the member's data
starts), `central_offset`, `external_attributes`, `comment`, `mismatch` and `note`.

**What each offset is counted from.** `offset_base` says it for `offset`, `data_offset` and `central_offset`: `file`
(with a PATH: the file's first byte, not the `--offset` the scan began at) or `disk` (the disk's first byte, with
`--disk-offset` or with `--offset` and no PATH). A scan of the volume's bytes (`--offset`, no PATH) gives the same
places from the volume's start too, in `volume_offset`, `volume_data_offset` and `volume_central_offset` (empty
otherwise). A position a note names (a data descriptor's) is counted as the row's offsets are; `cd_offset` in an end
record's note and a central entry's local header offset are from the archive's start, and say so. The summary has
`offsets_from` and, when the scan was cut, `next_offset_from`; for a volume scan `next_offset` is the disk's (give it to
`--disk-offset`) and `next_volume_offset` is the one `--offset` takes (feature `zipscan-offset-base`).

An end record's `implausible` says why it is not confirmed to be one: a Zip64 locator of disk N of 0 disks, or of a
disk past the count, or one whose Zip64 EOCD offset would put the archive's start before byte 0 of the file or disk;
or an EOCD whose central directory would, with no central directory entry found where it says its directory is.
Random bytes hold `PK 05 06` or `PK 06 07` about once in 4 GiB each, so a scan of a disk finds such rows. A locator
that a Zip64 EOCD ends at is taken as real whatever its numbers say, and so is an EOCD with a central directory
entry before it: the tail of an archive whose start is not in the bytes scanned, and a split archive's last part,
are real end records. One without is `not confirmed`, which is not a verdict that it is false. The summary counts
them (`end_records_implausible`). `implausible` is empty for members.

Nothing is trusted: the EOCD's entry count never drives a loop, every length is checked against the bytes there are,
and at most 500,000 signatures and 100,000 records are looked at. A crafted or damaged archive gives notes, never an
error. Member data is not decompressed or checked against its CRC.
### prefetch

List what Windows Prefetch files say about the programs that ran: the executable, how many times, when last, and the
volumes and files it loaded.

```
cdexp prefetch [-v LABEL] [--files] [--name GLOB ...] [--files-matching GLOB ...] [--list [--run-counts]] [--clock-corrected] [--format csv|json] [-o FILE] DISK [PATH ...]
```

`--clock-corrected` (NTFS) adds `time_corrected` (the last run, corrected) and `clock_note` (each run time Windows wrote
on a wrong clock that a large clock change later set right, with its correction), as `timeline --clock-corrected`
does; `last_run` and `run_times` keep what the file recorded. It reads `clock-changes` first. Not with `--list`.
A time in a session that logged no correction, whose offset the other sessions agree on (`clock-changes`'
`summary.sessions` estimate), gets that estimate in `clock_note`, labelled as one, with how many seconds it holds to,
and offered, never applied. A time after its session's correction, and one no correction is known for, say so there too.

Each PATH is a `.pf` file on the volume, or a folder for every `.pf` file under it (any case, live files only); the
default is `/Windows/Prefetch`. `--name` (repeatable, any case) keeps only executables whose name matches, picked by
the files' own names (`NAME.EXE-HASH.pf`) before any is read: on a volume of 232 Prefetch files read over HTTPS,
`--name 'eraser*'` reads one. `--files-matching` (repeatable, any case) keeps only prefetch files that loaded a file whose path matches, those files in a `files_matching` column, and the summary's `without_a_match` counts the rest. The paths begin with a device (`\VOLUME{...}`, `\DEVICE\HARDDISKVOLUMEn` on XP), never a drive letter, so begin a pattern with `*`: on the Hacking Case, `--files-matching '*\MIRC*'` shows NOTEPAD.EXE opening mIRC's `CHANNELS.TXT`. `--list` reads none: one row per prefetch file with `executable` and `prefetch_hash`
(the two parts of its name), `file`, `size`, and `file_created` and `file_modified`, the `.pf` file's own times,
which Windows sets when the program is first run and when it is last run (as a rule: a copied or restored file's
are the copy's). Use it to see which programs have a prefetch file and to choose `--name` patterns. `--list --run-counts` also reads each file for
`run_count` and `last_run` (UTC), the rows staying a list's (a file not read gets null and its reason in `note`). Every format version is read: 17 (Windows XP, 2003), 23 (Vista, 7), 26 (8, 8.1), 30
(Windows 10, both layouts of its header) and 31 (Windows 11), and the files Windows 10 and later compress (`MAM`,
XPRESS Huffman). One row per file: `executable` (as the file names it, at most 29 characters), `executable_path`
(its full path as recorded among the files it loaded, `\DEVICE\HARDDISKVOLUME1\...` or `\VOLUME{...}\...`; null,
with a note, when it is not among them), `executable_volume` (the device it starts with), `executable_volume_serial`
(that device's serial from the file's own `volumes`, to match it to a volume) and `executable_relative` (the path
within that volume), `executable_on_this_volume` (whether that serial is this volume's: true, false, or empty when
either is unknown) and `executable_path_here` (the executable's path on this volume as the index has it, when it is
there; a filter on the `\VOLUME{...}` text matches nothing across files, its first half differing), `executable_candidates_here` (when the file holds no path for its program: up to 5 files
of its name on this volume, live or deleted, as candidates, not its path; a program can be missing from its own list
while on the volume, as WHOIS.EXE, LSASS.EXE and SVCHOST.EXE are on the Hacking Case, so where it ran from is not
inferred), `prefetch_hash` (as in the file name), `version`, `run_count`, `last_run` and `run_times` (UTC; one time to Windows 7, up to eight from
Windows 8 on, most recent first), `volumes` (each volume's `serial`, as `dir` shows it, `created` and
`device_path`; one the file gives no usable creation time also a `note`: match its serial against `usb`'s and
`lnk`'s), `loaded_only_here` (up to 20 files this run loaded that no other prefetch file of the same
executable name read here did; null when there is no other), `files` (with `--files`: the files the program loaded in its first ten seconds, at most 1024;
empty otherwise, as the lists make rows long) and `files_total` (how many),
`file` (the `.pf` file), `compressed`, and `note` (what could not be read). In CSV, the lists are compact JSON. A file
that cannot be read is named in the notes.

Rows of one executable differ by `prefetch_hash` and `file`: Windows keeps one prefetch file per path, and for
programs that host others, such as `rundll32.exe`, one per command line. `loaded_only_here` then names what each
run was for. On the Hacking Case its 15 RUNDLL32.EXE files share one path, and `loaded_only_here` gives `DESK.CPL`,
`NCPA.CPL`, `NEWDEV.DLL`, Windows Media Player's files, and `APPWIZ.CPL` with `123WASP.EXE` and `ANONYMIZER
WEBSITE.LNK`. Every file is read before the first row is given, to compare them; a cancelled GUI job keeps the rows
read so far.

The parser is ported from dissect.target's (Fox-IT, AGPL-3.0) and checked against libscca's documentation of the
format, which corrects it in places: version 17's run count and last run time are read from where Windows writes
them, version 26 is added, and the later Windows 10 layout's run count is read from its own place.

Verified on the 81 version 17 files of NIST's Hacking Case (Windows XP): Cain, Ethereal, NetStumbler, Look@LAN,
mIRC and their installers, with run counts that match UserAssist's; and on the 232 compressed version 30 files
of the Africa DFIR CTF 2021 Windows 10 image (212-byte layout), where every file's run times number its run count (up
to eight), the Tor Browser installer among them, and files of more than 64 KiB decompress whole.

### execution

List the program execution evidence in the registry: UserAssist, the Shimcache, Amcache, and BAM/DAM.

```
cdexp execution [-v LABEL] [--clock-corrected] [--source userassist|shimcache|amcache|bam ...] [--format csv|json] [-o FILE] DISK
```

`--clock-corrected` (NTFS) adds `time_corrected`, `clock_note` and `time_estimated`, as [`browser-history`](#browser-history)
does, for `time`. A Shimcache time is the file's last modified time, which a file copied here can have from another computer. It reads `clock-changes` first.

`--source` can be given more than once; the default is all four. Hives are read with their transaction logs
replayed. One row per entry: `source`, `path`, `time` and `time_is` (what the time is), `run_count`, `focus_count`
and `focus_time_ms`, `position`, `sha1`, `size`, `link_date`, `user`, `artifact` (the hive), `key` and `note`.

- **UserAssist** (every `NTUSER.DAT`, `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`):
  what Explorer started for that user, the name decoded from ROT13; `time` is the last run. Windows 2000 to 2003
  store the count plus 5 (`run_count` is the count less 5, and the note gives the stored count; one stored under 5 gives no run count, its value in the note: on the Hacking Case's XP hive 70 of 122 are, mostly 2,
  and what they count is not established); Windows 7 and later also keep the
  focus count and time. `user` is the profile folder. Programs started another way (a command line, a service) are
  not recorded here.
- **Shimcache** (`AppCompatCache` in the SYSTEM hive's current control set; `AppCompatibility` on XP): the files
  Windows checked for compatibility, in the cache's order (`position` 0 is the most recent); `time` is the file's
  last-modified time, not when it ran, and an entry does not prove it ran. Windows XP (32-bit), Vista and 2003, 7
  (32- and 64-bit), 8.0, 8.1, 10 and 11 are read; `note` names the format, and a CRC32 mismatch.
- **Amcache** (`Amcache.hve`, Windows 8 on and 7 with updates): `Root\InventoryApplicationFile` and the older
  `Root\File` keys: the path, the SHA-1 of the file's first 31,457,280 bytes (its leading `0000` removed), the size,
  the PE link date, and `time` the key's last write. With no `Amcache.hve` on the volume (usual on Windows 7 and
  earlier) a note says so, and names Windows 7's `RecentFileCache.bcf` when it is there.
- **RecentFileCache.bcf** (Windows 7's `Windows\AppCompat\Programs`): the programs the Application Experience
  service saw start since its last inventory run, which empties the list, in the file's order (`position`). The
  entries carry no time: `time` is the cache file's own last write, and `time_is` says so. A file whose first bytes
  are not the cache's, an impossible length or an entry cut off is said, never read past. On the Data Leakage PC it
  lists 21 programs, CCleaner's two among them, which no Uninstall key names any more. `launched` counts it among
  each program's `sources`.
- **BAM and DAM** (the Background and Desktop Activity Moderators, in the SYSTEM hive's current control set:
  `Services\bam\State\UserSettings\SID`, or `Services\bam\UserSettings\SID` on Windows 10 1709 to 1803, and the same
  under `dam`): each program's last run, per user. `path` is the program as Windows names it, a device path
  (`\Device\HarddiskVolume4\Windows\explorer.exe`, its volume as Windows numbered it, not a drive letter) or a
  packaged app's ID (`note` says "a packaged app"); `user` is the account's SID (`cdexp accounts` names local ones);
  `time` is the last run. Windows 10 1709 and later keep them (the VM checked held entries over a year old). DAM keeps entries
  only on Modern Standby devices; `note` marks them.

The Shimcache parser is ported from dissect.target's, with Windows XP, 7 32-bit and 8.0 added. Verified on NIST's
Hacking Case: Mr. Evil's UserAssist (122 entries, among them Cain, Ethereal, NetStumbler, Look@LAN, WinPcap and mIRC,
with run counts that match the prefetch files) and its XP Shimcache (74 entries, Ethereal and Cain at positions 4 and
5); and on the Africa DFIR CTF 2021 Windows 10 image: UserAssist version 5, a Windows 10 Shimcache of 532 entries
(the Tor Browser installer, bettercap) and 287 Amcache files with their SHA-1. BAM was checked on a Windows 11 (build
26200) VM: its SYSTEM hive, copied with its logs, gave the same 61 entries (paths and packaged apps, three accounts) as
Windows' own registry API, at the same times except five programs that ran again between the two reads. DAM was not
seen on a machine here (none is Modern Standby); it is read the same way.

### launched

```
cdexp launched [-v LABEL] [--clock-corrected] [--format csv|json] [-o FILE] DISK
```

`--clock-corrected` (NTFS) adds `time_corrected`, `clock_note` and `time_estimated`, as [`browser-history`](#browser-history)
does, for `last_run`, `bam_last` and `prefetch_first`. The times in `per_path` and `note` are as recorded. It reads `clock-changes` first.

Every program Windows recorded as run, one row each, put together from `prefetch --list --run-counts`, `execution`
(UserAssist, BAM, the Shimcache, Amcache) and `jumplists`. Executables are joined by file name, upper-cased and cut at
29 characters as Prefetch cuts it, so programs of one name in different folders are one row (`paths` lists up to 8).
Such a row's counts are its folders' sum: `folders` counts the folders a name was seen in, `per_path` gives each
path's own sources and runs, and a note and the summary's `joined_folders` name every row that joins more than one.
Columns: `program`, `ran` (`yes` where Prefetch, UserAssist or BAM records a run, or a jump list shows the program
opened files; `no run recorded` where only the Shimcache or Amcache has it: a file Windows saw, which is not a
run, and none of the others records one),
`last_run` and `last_run_from` (the latest of Prefetch's last run, UserAssist's and BAM's), `prefetch_runs` (summed over
its prefetch files), `prefetch_files`, `prefetch_first` (the earliest prefetch file's creation: as a rule the first run
Prefetch kept; Windows writes the file about 10 s after the program starts, so for a program run once it is later than
`last_run`, which a note counts and which is the time of the run; the row's `note` gives the seconds and what is known: that
delay; for more than 60 s, a clock set in between, by the event logs' own record of it, or a file last written before
it was created, whose creation is then no time of a run; or that why is not known), `userassist_runs`, `bam_last`, `users`, `shimcache` and `amcache` (entries), `jump_list`, `sources` and
`paths`, and `uninstall_entry` and `uninstall_match`: the installed programs (Uninstall keys) whose InstallLocation
holds its path (with no InstallLocation, as on most of Windows XP's, the folder a file of its UninstallString or
DisplayIcon is in, said as an inference: `PROGRA~1` is read as Program Files), the most specific first, the drives compared where both are known (a path in BAM's device form
matches, said as volume not checked); an InstallLocation counts only where one program can own it (one level below
Program Files, Program Files (x86) or a profile's AppData\Local\Programs, or two below a drive's root outside the
system's folders), as anyone can write it; else, by name, an entry whose first word is the file name's (an
inference); none where no Uninstall key does: a program run with none was removed after, is portable, or keeps no
folder there. A jump list names its
program by an AppID: where cdexp computed that AppID from an executable's path, the jump
list joins that executable's row (`jump_list`); the others are rows of their own, named as `jumplists` names them. Rows
come latest run first. Times are UTC. A program run and since cleared from all of them leaves no row.

On the CFReDS Data Leakage PC (Windows 7): 173 rows, among them `Eraser.exe` (Prefetch: 2 runs, the last at
2015-03-25T15:13:30Z), the Eraser installer, `CCleaner64.exe` (with its jump list, and no Uninstall entry: run,
then removed) and `CCleaner.exe` (`no run recorded`).

Columns not named above: `note`.

### owner

Say which file's data is at a byte offset: the reverse of [`read`](#read), for an offset found by a search, a carving
tool, `check-disk` or a hex view.

```
cdexp owner [-v LABEL] [--disk-offset | --cluster] [--format csv|json] [-o FILE] DISK OFFSET [OFFSET ...]
```

A long clause that at least three rows' notes share is said once: the first of those rows has it whole, followed
by its number `[N]`; the later ones say `(same as [N] above: its first words …)`, keeping what is their own (a block
number, the nearest descriptor), and the notes list `[N] in K rows' notes: TEXT`, the whole clause. On rm#3, 16
offsets gave 16 notes that repeated the same two sentences.

When more than one live entry's data covers an offset, each still has its row, and the note names them (`shared:
this byte is in the data of more than one live entry (...)`): names of one file (hard links), clones that share
blocks, or cross-linked files.

Offsets are the volume's (as `read -v` takes them), or with `--disk-offset` the disk's; decimal, or hex with `0x`.
On FAT and exFAT, `--cluster` takes cluster numbers instead (as `fat-orphans` and `exfat-deleted` give them, and the
`cluster` column then repeats them): each is placed at the start of that cluster, which [`volinfo`](#volinfo)'s
`data_area_offset` or `cluster_heap_offset` also gives. For
each offset, one row per file whose data covers it: `path`, `stream` (an NTFS alternate data stream, or `$I30` for a
directory's index), `deleted`, `offset_in_file` and the `extent` (`OFFSET+LENGTH` in the volume) it falls in. A byte
of the `$MFT` also gives `mft_record` and `mft_record_is`, the entry that record holds (a resident file's data is
there). When no file covers the offset, `note` says what the space is where cdexp can tell: on FAT and exFAT the
cluster and whether it is free, or that the offset is before the data area (boot sector, FATs, root directory).

On UDF an entry's own structures are owners too, named in `stream`: `(file entry)` (the block of its File Entry),
`(stream directory)`, `(extended attribute file)` (where a resource fork is kept), and each named stream with its
`NAME (file entry)`; a directory's data is its file identifiers. Space no entry covers is named from the volume's
layout: the system area (the first 32 KiB), the volume recognition sequence, the anchor, the main and reserve volume
descriptor sequences, the integrity sequence, the file set descriptor and its system stream directory, the space
bitmap, the metadata partition's files (UDF 2.50), a sparing table or a packet the drive moved, or the Virtual
Allocation Table; within a descriptor sequence, the descriptor there is named by its tag (`the volume descriptor
sequence: the partition descriptor (tag 5, sector 33)`). A partition block is free or in use by the partition's space
bitmap; a write-once disc (a VAT) keeps none, so a recorded block no current entry has is said to be an earlier
version of a file or directory, which [`udf-history`](#udf-history) lists, and where it holds a descriptor, that is
named (an earlier session's Virtual Allocation Table file entry: the Data Leakage CD keeps eight). A block that
holds no descriptor and that no entry owns says which descriptors lie nearest before and after it, within 16
sectors each way (`nearest descriptors: a file set descriptor (tag 256, sector 289) 2 sectors before`), as a hint to
what it belonged to, not a proof.

When the disk image records that its acquisition could not read the bytes at an offset (an E01's error2 ranges, an
AFF file's missing pages, an AFF4 map's `aff4:UnreadableData`), the note starts by saying so: `in a range not read
(read error): the acquisition could not read disk sector 321, so the image's bytes here are not the disk's`, whether
or not a file's data is there. On the Data Leakage case's RM#3 E01, its 16 unread sectors are named this way.

Deleted entries are listed too, beside the live file that now has their clusters when there is one. A deleted FAT or
exFAT file whose clusters are in use again is placed as its directory entry gives it (`claimed`: its first cluster
and size, contiguous, since deleting it freed its FAT chain), so such an offset names both the deleted file and the
live one. NTFS locations are read from each MFT record's own data runs; other file systems' from the extents cdexp
reads the files through. Files whose location cannot be read (kept inside their metadata, or damaged) are counted in
the note, not guessed.

The first lookup reads where every file's data is (one pass over the index; on NTFS, every MFT record) and keeps the
table beside the index, so later lookups are immediate; indexing the volume again builds it again.

Columns not named above: `offset` (the offset asked for) and `disk_offset` (the same offset on the disk).

### cp

Copies files from a volume to a folder on your computer. It calculates the hashes of each file, and writes them in a
manifest.

```
cdexp cp [-v LABEL] -o OUTPUT [-r] [--deleted] [--no-streams] [--seal [--timestamp]] [--passphrase-stdin] DISK PATH [PATH ...]
```

#### Examples of cp

```sh
# one folder, with all that it contains
cdexp cp web01 /Windows/System32/config -r -o ./case42
# the same, with the deleted files
cdexp cp web01 /Users/alice -r --deleted -o ./case42
```

#### Options of cp

| Option | Meaning |
|---|---|
| `PATH ...` | One or more files or folders. You can also use `@N` (the number of an entry) or `PATH:STREAM` |
| `-o`, `--output OUTPUT` | The output folder. This option is necessary. cdexp makes the folder if it does not exist |
| `-r`, `--recursive` | Copy a folder, with all the files below it |
| `--deleted` | With `-r`, also copy the deleted files that cdexp finds |
| `--no-streams` | On NTFS, do not copy the alternate data streams, the extended attributes and the earlier contents of deduplicated files |
| `-v`, `--volume LABEL` | The volume (default `auto`) |
| `--seal` | [Seal](#seal) the manifest. cdexp first asks for the passphrase of the seal |
| `--passphrase-stdin` | Read this passphrase from the standard input |
| `--timestamp` | With `--seal`, add a trusted timestamp from the service that `seal tsa` named |

#### What cp writes

Each file goes to its own path below the output folder. For example, `/Windows/System32/config/SYSTEM` goes to
`OUTPUT/Windows/System32/config/SYSTEM`. Other data of a file goes beside it:

| Name | Contents |
|---|---|
| `NAME[STREAM]` | An NTFS alternate data stream. With `-r`, also the streams of folders |
| `NAME[$EA]` | The NTFS extended attributes |
| `NAME[$EFS]` | The key data of a file with EFS encryption. The file itself stays encrypted |
| `NAME[before-recall]` | The earlier contents of a deduplicated file that changed after its optimization |
| `cdexp-manifest.csv` | [The manifest](#the-manifest) |

- **cp never overwrites a file.** If the name is in use, the new file gets ` (deleted, ref N)` or ` (ref N)`, and then a
  number if necessary.
- **cp never writes outside the output folder.** It replaces characters that are not safe in a name with `_`. The manifest
  keeps the original path.
- **Only you can read the files.** Their mode is 0600. On Windows, an access list does the same. The output folder keeps
  its own permissions.
- **Long parts with only zeros use no space** on your disk. The contents and the hashes do not change.
- **Long paths on Windows:** to open a copy whose path has 240 characters or more, put `\\?\` before the path.

cp does not copy the streams of NTFS system files automatically. To copy one, give its name, for example
`/$Extend/$UsnJrnl:$J`.

#### Deleted files

If you give the name or the number of a deleted file, `--deleted` is not necessary. cdexp reads the clusters that the
deleted entry points to. A different file can use these clusters now. Thus, examine the contents, and look at the columns
`clusters_in_use` and `not_whole` in the manifest.

#### If a file cannot be copied

| Problem | What cp does |
|---|---|
| A path is not in the volume | It stops before it copies a file, and shows `not found: PATH` |
| A file cannot be read | It shows `! PATH: ERROR`, and continues with the next file |
| A copy stops before its end | It deletes that copy, and tells you. One exception: it keeps the copy of an archive member that is cut short. `notes` then says `CUT SHORT`, and `not_whole` gives the cause |
| You name a symbolic link, a device, a pipe or a socket | It copies nothing, because these have no contents |
| Such an entry is below a folder that you copy | It shows the number of these entries at the end |

Each file that cp could not copy has a row in the manifest. Links, devices, pipes and sockets below a folder are only
counted. The `notes` of the row start with `NOT EXPORTED:` and give the
cause. If a file could not be copied, the [exit status](#exit-status) is 1. If the only cause is that the source of the disk
did not answer, it is 3.

#### The manifest

`cp`, `collect` and the export of the graphical interface write the same file: `cdexp-manifest.csv` in the output folder.
A second export into the same folder adds its rows to the file.

| Column | Contents |
|---|---|
| `source` | The path of the image, or the URL without its query string |
| `volume` | The label of the volume |
| `path` | The path in the volume |
| `size` | The number of bytes that cdexp wrote |
| `md5`, `sha1`, `sha256`, `sha384` | The hashes of these bytes. MD5 and SHA-1 are only for old hash sets: do not use them alone to show that a file did not change |
| `deleted` | `1` for a deleted file, or `0` |
| `btime`, `mtime`, `ctime`, `atime` | The times of the file in UTC, with a `Z` at the end. `-` shows that there is no time. A time without a `Z` is a local time from FAT or exFAT: see [zone](#zone) |
| `extracted_at` | When cdexp wrote the row (UTC) |
| `output` | The path of the copy |
| `ref` | The number of the entry: the MFT segment, the inode, or the position of the entry on FAT and exFAT |
| `command` | `cp`, `collect TARGET,...` or `gui` |
| `notes` | What you must know about the contents. For example, that they are encrypted or were decompressed. Also `NOT EXPORTED:` with the cause |
| `tool_version` | The [version](#version) of cdexp |
| `clusters`, `clusters_in_use` | For a deleted file: the number of its clusters, and how many of them are in use again. `unknown` if cdexp cannot find this. `0` does not prove that the contents are from this file |
| `not_whole` | Why the copy is not the full file. Empty if cdexp found no cause, which is not proof |

> [!WARNING]
> Look at `not_whole` before you use a copy as evidence. A copy that is not the full file still agrees with its hashes in
> the manifest.

The causes in `not_whole` are:

- The archive that contains the file ends too early.
- The clusters of a deleted file are in use again. The contents are probably from a different file.
- A part of the file is on sectors that the acquisition could not read. See
  [Sectors that an acquisition could not read](unread-sectors.md).
- A part of a deleted file on JFFS2 is no longer on the flash memory.

If all of a deleted file, or a part of it, is zeros, `notes` tells you. Read
[what this means](#deleted-files-that-read-as-zeros).

A manifest from an earlier version can have fewer columns. cdexp adds rows with the same columns to it. To get all the
columns, use a new output folder.

#### Examine the copies later

`cdexp case report` calculates the hashes of the copies again and compares them with the manifest. You can also use this
program, for which cdexp is not necessary:

```sh
python3 -c 'import csv,hashlib,sys
for r in csv.DictReader(open(sys.argv[1])):
    if r["notes"].startswith("NOT EXPORTED"): print("NOT EXPORTED", r["path"]); continue
    if r.get("not_whole"): print("NOT THE WHOLE FILE", r["path"], r["not_whole"])
    h = hashlib.sha256(open(r["output"],"rb").read()).hexdigest()
    print("OK " if h == r["sha256"] else "BAD", r["output"])' case42/cdexp-manifest.csv
```

### collect

`--seal` seals the manifest when it is written, asking for the seal passphrase first (`--passphrase-stdin` reads it from standard input); `--timestamp` with it adds a trusted timestamp from the service `seal tsa` named; see [seal](#seal).

Extract a built-in artifact set, with the same hashing, safe paths and manifest as `cp`.

```
cdexp collect --list [--verbose]
cdexp collect [-v LABEL] (-o OUTPUT | --dry-run) [-t TARGET ...] [--deleted] [--no-streams] [--max-size BYTES]
             [--seal [--timestamp]] [--passphrase-stdin] DISK
```

| Option | Meaning |
|---|---|
| `--list` | List the targets and exit. No `DISK` is needed. |
| `--verbose` | With `--list`, also print each target's patterns |
| `-o`, `--output OUTPUT` | Output directory (required unless `--list`) |
| `-t`, `--target TARGET` | A target to collect. Repeat for several. Default: chosen by filesystem. |
| `--dry-run` | Print the matching paths on stdout and copy nothing (no `-o` needed) |
| `--deleted` | Include deleted files |
| `--no-streams` | NTFS: skip the alternate data streams of collected files (collected by default, as by `cp`) |
| `--max-size BYTES` | Skip (and list) files larger than this; `0` for no limit. Default: 16 GiB (17179869184) |
| `-v`, `--volume LABEL` | Volume (default `auto`) |

| Target | Contents |
|---|---|
| `windows` | `$MFT`, `$LogFile`, `$Boot`, `$Secure:$SDS`, `$UsnJrnl:$J` and `:$Max`, registry hives (system, per-user, RegBack, Amcache), event logs, Prefetch, SRUM, scheduled tasks, WMI repository, Startup folders, PowerShell history, Recent items, browser history (Chrome, Edge, Firefox), WebCache, ConnectedDevicesPlatform, Recycle Bin, `System32/LogFiles`, IIS logs, `hosts`, DPAPI master keys |
| `azure-windows` | `/WindowsAzure` agent logs, config and goal state; extension `Downloads` (scripts run by Run Command and Custom Script), `RuntimeSettings` and `Status` under `/Packages/Plugins`; `/AzureData/CustomData.bin`; `unattend.xml` and Panther and Sysprep logs |
| `linux` | `/var/log`, accounts (`passwd`, `shadow`, `group`, `gshadow`), sudoers, host configuration, cron, systemd units, `rc.local`, `init.d`, SSH configuration and keys, shell profiles and histories, `/tmp`, `/var/tmp`, `/dev/shm` |
| `azure-linux` | waagent goal state and `ovf-env.xml`, extension config, status and downloaded scripts, `/var/log/azure`, `waagent.log`, cloud-init data, logs and configuration, `/etc/waagent.conf` |
| `aws-windows` | SSM Agent logs, Run Command scripts with their output, Session Manager transcripts, hybrid registration keys; EC2Launch v2 and v1 and EC2Config configuration and logs, and the user data script as run; CloudWatch agent; AWS CLI credentials |
| `aws-linux` | SSM Agent logs, Run Command scripts with their output, sessions, credentials; cloud-init user data, output and state; EC2 Instance Connect scripts, sshd hook and auth logs; CloudWatch agent; AWS CLI credentials |
| `gcp-windows` | Guest agent configuration and state (with the metadata server's mTLS key), startup scripts (deleted after they run), the Application event log, Google's sysprep, the `SOFTWARE` hive, OS Config, Ops Agent, gcloud credentials |
| `gcp-linux` | Guest agent configuration and state, accounts it created from `ssh-keys`, `google_sudoers`, OS Login, startup scripts (deleted after they run) and the journal, OS Config, Ops Agent, gcloud credentials |

The `macos` set has the history of Safari, Chrome, Edge, Brave, Vivaldi, Opera and Firefox and every `.DS_Store` file. It leaves out Apple Mail,
Messages and Spotlight's stores, which are large, and the first two very private: take them with `cp -r` when you want them.

Run `cdexp collect --list --verbose` for the exact patterns. Where each AWS and Google Cloud path comes from is
in [Guest artifacts](../forensics/guest-artifacts.md). Some of these files contain secrets
(`shadow`, SSH private keys, `ovf-env.xml`, extension settings, AWS CLI keys, gcloud tokens). Handle the output
accordingly. Startup scripts on Google Cloud are deleted after they run: add `--deleted` to look for them.

Default targets by filesystem:

| Filesystem | Default targets |
|---|---|
| NTFS, FAT, ReFS | `windows`, `azure-windows`, `aws-windows`, `gcp-windows` |
| ext, XFS | `linux`, `azure-linux`, `aws-linux`, `gcp-linux` |
| any other (exFAT, HFS+, APFS, optical, archives) | none: pass `-t` (without it, `collect` stops with `no default targets for FS; pass -t (see --list)`) |

Pattern rules:

- Patterns are absolute paths matched against the full index path of each file entry.
- `*` matches within one path component, `?` matches one character, and `**` matches any number of
  components. `DIR/**` matches every file below `DIR`.
- `PATH:STREAM` selects an NTFS alternate data stream.
- Matching ignores case on NTFS, FAT and exFAT, and is case-sensitive on ext and XFS.
- Each file (or stream) is collected once, even if several patterns match it.
- Files (or streams) larger than `--max-size` are left out, with
  `warning: N file(s) larger than 16.0G not collected (--max-size raises the limit): PATH, ...` (the first
  ten). Some targets cover folders any user can write (`/tmp`, `/var/tmp`, `/dev/shm`, the Recycle Bin),
  where a sparse file can declare terabytes that would be written out as zeros.

stderr shows `targets NAMES: N files, SIZE` before copying. The manifest's `command` column is
`collect` followed by the target names. As with `cp`, failed files are reported and skipped, and
the command exits 1 if any failed (3 if only because the disk's source did not answer). An unknown `-t` target stops with
`unknown target 'NAME'; available: ...`.

### check-archive

Read every member of an archive and check it against what the archive recorded about it. Members are read
in full (and, from a remote source, downloaded).

```
cdexp check-archive [-v LABEL] [--json | --csv] [--all] [--path PATH] DISK
```

The archive is the disk itself (a zip, 7z, ... opened as a source), or, with `--path`, an archive file inside the
volume (`-v`): a zip in a user's Downloads, read where it lies through the index, without copying it out. The
report names it (`/Users/x/Downloads/a.zip in volume 2: zip archive, ...`). The first part of a split set (`X.swm`, `X.zip`
with `X.z01`, `X.part1.rar`, ...) is read with the parts beside it (`..., a set of 2 parts: ...`), and a part that is missing in the middle is said.

`--path` can also name a folder: every file under it that opens as an archive (each file is tried by its first
bytes, so a renamed archive is found too; files that are not archives are passed over) is checked, up to 10,000 files
tried and 200 archives, with a note when either is reached. Each row's `archive` names the archive its member is in,
text output shows `[bad] /docs/bad.zip :: /b.bin`, and the JSON's `archives` gives each archive's own counts, `parts` (the files of a split set), and `folders`: how many of its members are folders,
which have no row (an archive's description counts every member).

| Format | Checked against | When it cannot be checked |
|---|---|---|
| zip, 7z, RAR | the CRC-32 stored for each member, over the member as read (decompressed) | encrypted members with no password given, or in a method cdexp does not decompress under encryption; members on other parts of a split set |
| cab | the checksum of each data block the member's bytes come from | the cabinet left the checksums zero (MS-CAB allows it); a member whose blocks only some carry a checksum is `unchecked`, with how many were checked |
| WIM | the SHA-1 that the WIM records of each file's data | a file whose data is in another part of a set |
| gzip, bzip2, xz, Zstandard | the stream's own checks as it is decompressed (gzip's CRC-32 and size; bzip2's block and stream CRCs; xz's per-block check; Zstandard's frame checksum when the writer added one). A tar inside is checked as one stream, row `(gzip stream)` | an xz stream made with `--check=none`, or a Zstandard frame without a content checksum: `unchecked` (it decompresses, but cannot be verified) |
| tar | nothing: tar keeps a checksum of each header (checked when listing), none of the data | every member: `unchecked` |

zip also compares each member's local header (the copy before its data) with its central directory entry: a
name, method, CRC-32 or size that differs is a `warning`. Archive tools read one or the other, so an edited
archive can show one name in a listing and extract another. A local header whose member the central directory does not
list (deleted from the directory only, hidden, or of a zip that another was appended to) and bytes after the end of
the archive (a 7z's too) are `warning` rows for `(archive)`, with the member's name and offset. Problems met while listing (a listing that
stopped early, Zip64 counts that disagree, a zip whose own list is lost or damaged) are `bad` rows for `(archive)`. A member the archive is cut short inside is
`bad` too, whatever it holds: no checksum is said to match. A member read through `bsdtar` or
7-Zip must match its stored CRC-32 too.

The report lists the members that are not `ok` (`--all`: every member, with its recorded time) after a count by
status. `--json` and `--csv` give one row per member: `status` (ok, bad, warning, unchecked, or not read when the disk's
source did not answer for it: nothing is known of that member then), `path`, `method`,
`size`, `modified` and `time_basis` (where the time comes from: a zip's MS-DOS time is the writer's local clock with
no zone, so it is given without `Z`; its UTC extra fields' times with it), `stored_crc`, `read_crc`, `detail`. The command exits with status 1 when any member is `bad`. Text output
escapes names and tool messages; CSV guards formula-like cells (see [Output conventions](#output-conventions)).

A copy of the test fixture `basic.zip` whose first member's name was changed in its local header only:

```sh
cdexp check-archive tampered-basic.zip
# zip archive
# 6 checked: 5 ok, 0 bad, 1 warning, 0 unchecked
# [warning] /readme.txt: the local header differs from the central directory: name 'README.TXT'
```

### check-volume

Check the NTFS structures that a tool which hides data, tampers with startup or writes the MFT directly
changes: the MFT mirror, the backup boot sector, the bad-cluster list, and the two volume-wide indexes
of reparse points and object IDs.

```
cdexp check-volume [-v LABEL] [--json] [--extract-bad DIR] [--extract-slack DIR] [--extract-unowned DIR]
                   [--ram-slack] [--integrity] DISK
```

| Check | Compares | Reported when | Clean volumes |
|---|---|---|---|
| `mftmirr` | The first four MFT records with `$MFTMirr` (as in `check-times`) | A record differs | 0 |
| `boot` | The boot sector (VBR) with its backup copy | The copy differs: the finding names the regions (jump, OEM ID, BIOS parameter block, boot code, signature). A copy that can't be found is a `note` | match on all four test volumes |
| `badclus` | The clusters `$BadClus:$Bad` allocates, which are those NTFS marks bad | Any: a virtual disk has no bad sectors, and marking healthy clusters bad hides data from the file system | 0 |
| `reparse` | `$Extend/$Reparse:$R` (one entry per reparse point: tag and file reference) with every file's `$REPARSE_POINT` | An entry whose file record is free or holds another file, an entry whose file has another tag or none, a file whose reparse point is not listed | 0 (46-196 reparse points per volume) |
| `slack` | File system slack (after the last whole cluster) and volume slack (after the file system, to the partition's end, less the backup boot sector) | Any non-zero byte: Windows leaves both empty (`--extract-slack DIR` exports them) | All zeros on four volumes |
| `unowned` | `$Bitmap` with the clusters every attribute of every in-use MFT record maps | Clusters marked used that no file owns (`--extract-unowned DIR` exports them) | 0 |
| `overalloc` (note) | Each stream's allocated size with its size | Whole clusters allocated beyond the size: extra clusters a disk editor gave a file, or an application's preallocation | 0-3 per volume, all logs and databases |
| `boot` | `$Boot`'s allocated size | Not 8,192 bytes (16 sectors): extra clusters given to the boot file | 8,192 |
| `clustersize` (note) | The cluster size with Windows' default for the volume's size | A different size (chosen at format time; larger clusters leave more slack) | default |
| `ramslack` (with `--ram-slack`) | Every file's last sector after its end | Non-zero bytes: Windows writes zeros, also after truncating a file (tested on Server 2022); ntfs-3g keeps old bytes. Reads one sector per file: 2-3 minutes on a Windows system volume over the network | 0 of 165,000 files |
| `dirdata` | Every directory's attributes | A directory with an unnamed `$DATA` attribute (hidden data: NTFS never creates one) | 0 |
| `objid` | `$Extend/$ObjId:$O` (one entry per object ID, with the file reference) with every file's `$OBJECT_ID` | The same three cases for object IDs | 0 |

NTFS updates a file's reparse point or object ID and its index entry in one transaction, so they agree
on a healthy volume. A tool that writes the MFT directly (to plant a junction, change where a link
points, or remove a file without NTFS) updates one side only, and Windows tools that enumerate reparse
points through the index then don't see the change. The `reparse` and `objid` checks parse the whole
`$MFT` again (from the cache after indexing: about 2 s on a Windows Server system volume).

The backup boot sector is not always in the same place. NTFS formats put it in the volume's last
sector, outside the sector count the boot sector gives (Windows Server 2016). A volume extended later
(Azure OS disks that were resized: Server 2019 and 2022) counts the whole partition, and the copy is
the sector just past the partition. On a BitLocker data volume it was also past the partition, but
encrypted with the volume, so `check-volume` reads it through the volume key. All three places are
tried.

A volume whose own boot sector cannot be read, or holds zeros or something else, is opened by the copy in either of the
first two places. The volume's description, the index build and the `boot` check say so, with the copy's place. Formatting a volume again
leaves the old copy at its end, so this is done only where nothing else is recognised (no other file system, encryption,
container, RAID or LVM member, or swap); what is listed may still be what an earlier format held.

Where `$MFT` has damaged records, the checks go on without them. An index entry that names one is not reported, as there
is nothing to compare it with, and `unowned` clusters may be those of its file.

`--extract-bad DIR` writes each bad-cluster run to `DIR/badclus-LCN-COUNT.bin` with its MD5 and
SHA-256.

```
$ cdexp check-volume web01
mftmirr: 4 records compared
boot: match (the sector after the partition)
badclus: 0 bad cluster(s)
dirdata: 0 directories with an unnamed $DATA attribute
allocation: ... records; 0 used cluster(s) no file owns; 0 stream(s) allocated whole clusters beyond their size; $Boot 8192 bytes; cluster size 4096 (default)
ram slack: not checked (--ram-slack)
slack: file system slack ... B, 0 non-zero; volume slack ... B, 0 non-zero
reparse: 46 index entries, 46 files with reparse points
objid: 15 index entries, 15 files with object IDs
0 finding(s)
```

#### On FAT

On FAT12, FAT16 and FAT32, `check-volume` looks at what chkdsk looks at, and reports it without repairing anything
(`cdexp/fatcheck.py`, which reads the boot sector, the FATs and the directories itself, not through the parser the
volume is browsed with). None of the NTFS and ReFS options apply.

| Check | Reported when |
|---|---|
| `fat-copies` | A FAT differs from the first (`inconsistent`; a `note` when FAT32's mirroring is turned off) |
| `boot` | FAT32's backup boot sector (sector 6) differs from the boot sector, by region |
| `fsinfo` | FSInfo's free count is not the FAT's (`note`: Windows does not always keep it current), or it has no signatures |
| `dirty` | FAT[1]'s clean-shutdown bit is clear (in use, or removed without ejecting), or its hard-error bit (`note`) |
| `bad` | Clusters marked bad (`note`) |
| `chain` | A live file's or folder's cluster chain loops, runs into a free or bad cluster or out of the data area, or is shorter than its size needs (its end is lost) or longer |
| `folder` | A folder has a sector of zeros, or another false end mark, with entries after it (`inconsistent`: the check goes on after it, as `ls` does). Or clusters are lost, and these folders end where a whole sector of zeros begins (`note`: the lost names can have been there, or the folder only ends there) |
| `cross-link` | Two chains share clusters: once per pair, with the count and the first shared cluster |
| `lost-directory` | A lost chain that starts with a directory's `.` entry (what chkdsk recovers as FOUND.000\DIR0000): its cluster, the cluster its `..` names (0: it was in the root), and its entries with their sizes; it is walked like the root, so its files' chains are checked under it and not listed again |
| `lost` | Clusters in use that no file or folder reaches, as chains: each one's first cluster, volume byte offset, length and first bytes (what chkdsk gathers into FOUND.000) |
| `unread` | A part of a FAT, a folder, the backup boot sector or FSInfo cannot be read, because the image or disk is damaged there: how many bytes, from where, and what is not known for it |

A place that cannot be read does not end the check: everything else is checked. The entries of a damaged FAT are taken
from the other FAT when the two are kept the same. When a folder could not be read whole, or a chain could not be followed
to its end, clusters that nothing reaches may belong to what was not read. They are then listed as a `note`, not as lost,
and so is a folder that nothing reaches. A disk's source that does not answer is not damage: it ends the check, as before.

Windows' own volumes check clean (the FAT16 and FAT32 test volumes, and FSInfo's count is the FAT's), and so does
the CFReDS Data Leakage USB stick: a quick-formatted, empty FAT32 file system whose old folders (`fat-orphans`) are in
free clusters, which this check does not look at. It read the stick's two FATs and boot sectors over HTTP in 1.6 s.

#### On exFAT

On exFAT (`exfatcheck.py`, written from Microsoft's exFAT specification and reading the volume's bytes itself, not
through the parser it is browsed with), `check-volume` checks, and never repairs:

- the boot region: the boot checksum in sector 11 against sectors 0 to 10, the backup region's (sectors 12 to 23)
  the same, and the two regions against each other, VolumeFlags and PercentInUse left out as the checksum leaves them
  out (`boot`);
- VolumeDirty (not unmounted cleanly) and MediaFailure (`dirty`, notes), and PercentInUse against the allocation
  bitmap (`percent`, a note: Linux's mkfs.exfat leaves it 0);
- the up-case table's checksum (`upcase`) and the allocation bitmap's size (`bitmap`);
- every live directory entry set: its SetChecksum, its NameLength against its File Name entries, its NameHash against
  the name up-cased with the volume's own table, ValidDataLength not past DataLength, and AllocationPossible against
  its cluster (`entry-set`);
- each live file's and folder's clusters: a contiguous run when NoFatChain is set (whose FAT entries the specification
  leaves undefined, so they are not judged), the FAT chain otherwise, which may not loop, run into a free or bad
  entry or out of the heap, and must hold the clusters DataLength needs (`chain`);
- folders with a sector of zeros and entries after it, and, when clusters are lost, the folders that end where a whole
  sector of zeros begins (`folder`, as on FAT);
- clusters two files share (`cross-link`), a file's clusters the allocation bitmap marks free (`bitmap`: a later write
  could take them), and clusters the bitmap marks in use that nothing reaches (`lost`, with each run's first bytes);
- with two FATs (TexFAT), the second against the first (`fat-copies`, a note).

A part of the FAT, a folder, the allocation bitmap or the up-case table that cannot be read is said (`unread`), and the
rest is checked, as on FAT. Nothing is said to be free, in use or lost on the strength of a part that was not read.

The FAT entries of clusters no file reaches are not judged: the allocation bitmap, not the FAT, says what is free, and
writers leave old values there. Volumes three writers made check clean: Linux's `mkfs.exfat`, macOS's `newfs_exfat`
and Windows 11's Format-Volume (`tests/fixtures/make-exfat-macos.sh`, `make-exfat-windows.ps1`), with files written,
deleted, and fragmented into a FAT chain.

#### On UDF

On UDF, `check-volume` checks what ECMA-167 keeps in more than one place and what the volume says of itself
(`cdexp/udfcheck.py`; the anchors and sequences read from the volume's bytes, the tree and space bitmaps through the
UDF reader). Nothing is repaired, and none of the NTFS and ReFS options apply.

| Check | Reported when |
|---|---|
| `anchor` | Fewer than two of the anchors at sectors 256, N-256 and N (`note`: an unfinalized disc, or an image shorter than the volume), anchors naming different sequences, or one failing its CRC |
| `descriptor` | A descriptor in the main or reserve volume descriptor sequence fails its tag checksum or CRC, the reserve sequence is missing (`note`), or a descriptor's two copies differ (the byte where they first do) |
| `integrity` | The logical volume integrity descriptor is open (`note`: not closed after the last write; not said of write-once discs, whose VAT keeps the counts); when closed: its free blocks are not the space bitmap's, a file's unique ID is at or past its next unique ID, or its file and directory counts are not the tree's (`note`) |

Windows 11's own UDF 2.01 and 2.50 volumes check clean, their counts and free blocks the tree's and bitmap's, and so
does another writer's UDF image. The CFReDS Data Leakage CD-R gives one note: only the anchor at 256, as an
unfinalized write-once disc has (1.4 s over HTTP).

#### On XFS

On XFS version 5, `check-volume` checks the CRC32C that Linux writes into every block of the volume's own structures
(`cdexp/xfscheck.py`, which reads the volume's bytes itself). The other commands read a damaged block as far as it goes, and say so of the inode, list of extents and folder blocks
they read a file or folder through: a folder is among the unreadable ones ("in part" where it could be listed), and `stat`, `cat`, a
hash and an export have a note for a file. Of extended attributes, and of what no file is read through, only `check-volume` says it.
Nothing is repaired, and none of the NTFS and ReFS options apply.

| Check | Reported when |
|---|---|
| `checksum` | A block's checksum is wrong: it was damaged after Linux wrote it, or changed by something else than Linux. Checked are each allocation group's superblock copy and headers, the B+trees (free space, inodes, free inodes, owners, shared blocks), every inode in use or free, lists of extents, folders' blocks, extended attributes, symbolic links' targets, and each quota record of a user, group or project |
| `misplaced` | The checksum is right, and the block says that it belongs somewhere else, or it has another volume's UUID. For a quota record: it is another owner's, or of another kind of quota |
| `magic` | What lies where a structure should be is not one, by its first bytes |
| `pointer`, `twice` | A structure names a place that is not in the volume or is of the wrong level, or two structures have the same block |
| `unread`, `not checked`, `limit` | What could not be read or followed, and so was not checked |

A right checksum does not show that a block was never edited: it is no signature, and a tool that knows XFS writes a
new one. Not checked: files' contents (XFS keeps no checksum of them), the log's records (`xfs-log` checks those), the
realtime device, and quota records of a volume that keeps them in a metadata folder (a newer form, which the coverage names).
XFS version 4 has no checksums, and is refused.

Files are read without the two sectors at the start of their allocation group (the superblock's copy and the inode header, AGI), so
damage there is told by `check-volume` only (on version 4, by nothing). A volume of either version whose first group has lost its AGI opens where nothing else is
recognised, and its description and its index say so. So does one whose superblock is lost, by the copy in the next group or the one
after it; a volume of one group keeps no copy. `xfs-deleted` names each group whose AGI is lost: its deleted inodes are not looked for.

A volume cut off while it was mounted has changes in its log that are not in place. There the `magic`, `misplaced`,
`pointer` and `twice` findings are notes, as an interrupted write can account for them, and the coverage says so.
`LABEL@replayed` is refused: its blocks are changed in memory, and Linux would write their checksums anew.

Every XFS version 5 test volume that Linux wrote checks clean, those it was cut off from too.

#### On Btrfs

On Btrfs, `check-volume` checks what Linux's `btrfs scrub` does (`cdexp/btrfscheck.py`, which reads the volume's bytes itself): every copy of
every block of the volume's trees, and with `--integrity` every copy of all data that has a checksum. The other commands check a block or
sector as they read it, and use another copy where one is sound. So damage in a second copy, and in what no file is read through, is
seen here alone. Nothing is repaired, and no other option applies.

| Check | Reported when |
|---|---|
| `superblock` | A copy of the superblock (at 64 KiB, 64 MiB and 256 GiB) fails its checksum, is not one, says that it belongs somewhere else, or differs from the first. Not said of what names the log tree, for which Linux writes the first copy alone |
| `tree-block` | A copy of a tree block fails its checksum, or has another address, volume ID or generation than it should. The finding says whether another copy is sound |
| `pointer` | A block has a right checksum and holds what cannot be: another level, too many items, keys out of order, or a place where the volume has no chunk |
| `data` (with `--integrity`) | A copy of a sector of data fails its checksum, cannot be read, or was never read by whoever made the image. The finding names the file and the byte in it: one file, where snapshots or reflinks share the data |
| `unread`, `not checked`, `limit` | What could not be read or followed, and so was not checked |

`--integrity` reads all data that has a checksum, so on a disk in the cloud it downloads it; without it the coverage says how many bytes that is.
The coverage also counts the files written without checksums (`nodatacow`), whose data cannot be checked, and says whether there
is a log tree, which a volume has that was not unmounted cleanly. Not checked: parity and the mirrors of the RAID0, RAID10, RAID5 and RAID6 profiles, and
subvolumes that are partly deleted. A right checksum does not show that nothing was edited: it is no signature, and a tool that knows Btrfs writes a
new one.

Two volumes of Linux 6.8, damaged on purpose, gave what `btrfs scrub` gives: the same sectors of the same file, one block repaired from its
second copy, and one with no sound copy. The volumes in cdexp's tests that Linux wrote check clean.

#### On ReFS

On a ReFS volume `check-volume` checks the structures that would show damage or editing after Windows wrote
them (`cdexp/refs/check.py`). Each passed on all the test volumes (Windows Server 2012 R2, 2019, 2022 and 2025); `allocation` gives one note on the 2019 volume (below).

| Check | Reported when |
|---|---|
| `boot` | The boot record's checksum fails, or its backup in the volume's last sector differs (or is missing: a note) |
| `superblock` | A copy of the three (clusters 30, N-2, N-3) is missing, or they name different checkpoints |
| `checkpoint` | A checkpoint is unreadable or fails its self-checksum |
| `tables` | The two copies of the container table, or of the object table, list different keys |
| `pages` | A metadata page of any table fails its checksum (CRC-64/NVME or SHA-256), or a table is unreadable |
| `integrity` | With `--integrity`: a cluster of an integrity stream fails its checksum. This reads the data of every such file, so it is off by default; without it the coverage says how many bytes that is, from the metadata alone |
| `volume information` | The volume information's two copies differ, or its backup (row 0x540's cluster) gives another creation time; or the volume was upgraded in place: the backup boot record or the backup of the volume information names an earlier ReFS version (a note: a newer Windows mounted it; Windows rewrites the boot record's version but not its backup's). Its coverage line gives the creation time and the time of the last mount (the layout published by Nordvik et al. 2019 and Prade et al. 2019; see [prior work](../findings/refs-1x-2x-prior-work.md)) |
| `allocation` | The allocators mark a cluster in use that holds data but that nothing on the volume points at (a note), or mark a cluster free that a table or a file uses (inconsistent). It reads the metadata and only the few clusters that are allocated with nothing pointing at them |

The `allocation` coverage line accounts for every allocated cluster (on ReFS 1.x, every 16 KiB block):
referenced by a table, a file or a system object; the metadata log's reserved space; the boot area, superblocks
and checkpoints; pages only the older checkpoint still reaches; structures that are on every clean test volume
without a pointer (the backup of the volume information, at cluster 35; the metadata log's two control
records, written alternately); and what is left,
all-zero or holding data. On the test volumes nothing is in use and marked free, and the only allocated data
nothing points at is one earlier copy of a metadata page on the Server 2019 volume. How the allocators are read
is in `cdexp/refs/allocation.py`.

The `--extract-*` and `--ram-slack` options apply to NTFS only.

### journal

List the change journal: every recorded change, with its reasons and a path reconstructed from the journal
itself. NTFS keeps it in `$Extend/$UsnJrnl:$J`; ReFS in the data of `Change Journal` in its metadata directory
(object 0x520), as version 3 records whose 128-bit IDs are the file IDs Windows reports, shown as
`0xDIRECTORY:0xFILE` (`--ref 0x706` selects a directory's records and its files'). On the four ReFS test
volumes every deletion, rename and move Windows made is in the journal with its full path, including files
in a deleted directory.

```
cdexp journal [-v LABEL] [--format csv|json|bodyfile] [-o FILE] [--reason NAME[,NAME] ...]
              [--since TIME] [--until TIME] [--name GLOB ...] [--ref SEGMENT[-SEQUENCE]] [--under PATH]
              [--keep-unresolved] [--exclude PATTERN ...] [--closes-only] [--lifecycles [--lifecycle-reason NAME ...]]
              [--rules FILE|default] [--summary] [--clock-corrected] DISK
```

| Option | Meaning |
|---|---|
| `--format` | `csv` (default), `json` (one record per line) or `bodyfile` (for `mactime`; the journal time fills all four time columns and the reasons follow the name) |
| `-o FILE` | Write to FILE instead of stdout |
| `--reason NAME` | Only records with any of these reasons: `FILE_CREATE`, `FILE_DELETE`, `RENAME_OLD_NAME`, `RENAME_NEW_NAME`, `DATA_OVERWRITE`, `DATA_EXTEND`, `DATA_TRUNCATION`, `BASIC_INFO_CHANGE`, `SECURITY_CHANGE`, `STREAM_CHANGE`, `CLOSE`, ... (the `USN_REASON_` prefix is optional). Repeatable, or comma-separated |
| `--since`, `--until` | Only records in this time range (ISO 8601; UTC unless the time says otherwise) |
| `--name GLOB` | Only records of files that had a matching name (`*` and `?`; any case): every record of such a file, under its other names too (created as one name and renamed to the one matched, or renamed away and deleted under another), so its whole lifecycle; repeatable, any of them (the API's `name` takes a string or a list; feature `journal-name-lifecycles`) |
| `--ref SEGMENT[-SEQUENCE]` | Only records of this MFT segment, or of files in it; `SEGMENT-SEQUENCE` as the `file` column shows it (`223154-6`) for that one file, not every file that reused the segment. A note and `summary.ref_records` count its own records as listed (`own`) and as the journal has them before any filter (`own_in_journal`), its renames (`renames`, by RENAME_OLD_NAME) and its files' (`children`) |
| `--under PATH` | Only records whose reconstructed path is inside this folder (any case); a record the journal and the volume can no longer place (its path starts with `<parent N-S>`) is left out, and a note says so. With `--lifecycles`, a file that was in the folder is followed from then on wherever it goes, and the files of a folder that was recycled are followed into the bin, so their moves and deletions are there: on the Africa DFIR 2021 Windows 10 desktop, 579 files under a user's folder had read `no delete record`, as Windows moves a file it deletes to `/$Extend/$Deleted` first. `deleted_as` is `recycled with its folder: ...` for a file with no record of its own since its folder went to the bin (with or without `--under`) |
| `--keep-unresolved` | With `--under`: keep those records too, as they may be inside the folder (a deleted folder's files often are) |
| `--lifecycles` | One row per file (MFT segment and sequence) of the records listed, in the order each first appears: `path` (its last), `names` (a JSON list of its paths in order), `name_times` (a JSON list, in the same order, of the time of the record where each name was first seen: a rename's own time, not the file's creation), `first`, `last`, `created`, `deleted`, `deleted_as` (for a deleted file: `download placeholder: ...` when it was deleted under a browser's partial-download name, `.crdownload` (Chromium), `.part` (Firefox), `.partial` (Internet Explorer, the old Edge) or `.download` (Safari), a download given up, failed or finished under another name; `replaced: ...` when another file took its name within 60 s, as a finished download takes its placeholder's; `recycled: ...` when it was renamed into a Recycle Bin (`$Recycle.Bin`, XP's `RECYCLER`, Windows 9x's `RECYCLED`), naming its path there and when, and whether and when it was deleted from it after (a file in the bin and never deleted from it has `recycled` too; so has a file deleted where it lay inside a bin with no rename of its own among the records, as the files of a recycled folder are, which is an inference from its path and says so; a recycled file that kept another name outside the bin while it lay there, a hard link (Windows' disc burning links the files it stages into the Burn folder), says `but one name only`, and `names_outside_bin` lists its names there with when each was last seen (a JSON list of `path` and `last_seen`, at most 16; feature `journal-names-outside-bin`), since only that one name was recycled (on the CFReDS Data Leakage PC, nine files whose Burn/Burn links were recycled on 2015-03-24 while their Desktop/temp names were wiped the next day); one moved out of the bin again is not `recycled`: if it was deleted later, where it was, it is `deleted`, and says when it was in the bin and where it was restored to); `no delete record: ...` when `file_now` says the file is gone from the volume and no `FILE_DELETE` of it is among the records listed (`deleted` stays empty; it names the file's last record, which the deletion came after, and why the record can be missing: left out by the listing's filters, or never written); else `deleted`. The renames into a bin and the deletes there are seen before `--exclude`, so excluding the bin keeps `recycled`. The journal does not record who or what deleted a file, so `deleted` is not "deleted by the user", and the first three rest on the file's name or folder, which any program can choose; `summary.deleted_as` counts each), `records`, `closes` and `reasons` (all of them). Where a file took a name another gave up (deleted, or renamed away) in the same folder within 60 s, `took_name_of` says which and how, and the other's `name_taken_by` says by whom, in either order: Windows 10 frees a deleted name at once and writes its `FILE_DELETE` record when the last handle closes, so that record can come after the new file took the name, at the same instant, and both then say so (`... 0 s before its deleted record`): a replacement, as a browser's download leaves it (an empty placeholder deleted and the partial file renamed onto its name); `file_now`, as on the records; and `hard_links`, the names its `HARD_LINK_CHANGE` records give (a JSON list): names added to or taken from the file as hard links, one file under more than one name at once (on the DFIR CTF 2021 Windows 10 image, 2,386 files had more than one this way, Windows' driver store among them). `overwritten_before_delete` says when a file's contents were written over in place and its very next record is its delete, within 2 s: what SDelete leaves where it does not rename the file (feature `journal-overwritten-before-delete`; `summary.overwritten_before_delete` counts them: null where no such overwrite is among the records listed, or not every file was gathered). It is a mark to look at, not a verdict: Windows, Defender, installers and others do it to databases, logs and temporary files of their own (on that image 31 files of 65,023, one of them wiped by SDelete). `wipe_renames` says when a file was renamed five times or more within 2 s of each other in one folder, each time to a new name of the same length, as SDelete (26 names, AAAA to ZZZZ), Eraser (seven names of random characters on the image below) and similar tools do to wipe a file's name before deleting it (feature `journal-wipe-renames`; `summary.wipe_renames` counts them: 0 for none, null where the records listed have no renames, or where files past the 1,000,000 gathered were renamed and none of those gathered was wiped so; `names` still has the name before). On the CFReDS Data Leakage PC it marks the 10 files wiped while Eraser ran and no other. Another tool may wipe without renaming: an empty value does not say that a file was not wiped. `path_before_delete` and `path_now`, on the records too (features `journal-path-before-delete`, `journal-path-now`): Windows 10 and later delete a file by renaming it into `/$Extend/$Deleted` under a name of digits, and `path_before_delete` says where it was before (its folder's earlier name too, when that was deleted the same way; empty where the journal no longer has the rename), which `--under` and `deleted_as` go by as well; `path_now` is the path of a file still on the volume, the record's own when it still has that name (a file with several hard links has several paths: one is given). On the DFIR CTF 2021 Windows 10 image all 3,361 such records are traced back. A download renamed onto a name no other file had (Chrome's `Unconfirmed NNN.crdownload` to its name, with no placeholder) takes no other file's name: `took_name_of` stays empty, and `renamed_from` gives the `.crdownload` name. All three are on the DFIR CTF 2021 Windows 10 image: the placeholder 0 to 1 s before, an earlier copy deleted 11 to 18 s before, and plain renames. Without `--lifecycles`, the records carry `took_name_of` (on the file's FILE_CREATE or RENAME_NEW_NAME records) and `name_taken_by` (on the other's FILE_DELETE or RENAME_OLD_NAME records) too, found over every record whatever the filters. API `lifecycles`, feature `journal-lifecycles` (`journal-replacements` for the records' columns, `journal-name-times` for `name_times`, `journal-deleted-as` for `deleted_as`) |
| `--lifecycle-reason NAME[,NAME]` | With `--lifecycles`: only the files one of whose records has one of these reasons, each with all its records (created, deleted and every name). `--reason` filters the records first, so a lifecycle built from them holds only those records; repeatable |
| `--closes-only` | One row per change: only the CLOSE record that ends it. Windows writes a record for each step of a change (a new file is often FILE_CREATE, then DATA_EXTEND, then CLOSE), and the last one holds all its reasons. A rename's CLOSE row still names the old path in `renamed_from`. A change still open when the disk was copied has no CLOSE record, so it is not listed |
| `--exclude PATTERN` | Leave out records whose reconstructed path, or `path_before_delete`, matches (`*` and `?`, any case; repeatable): `--exclude '*/~$*'` drops Office's lock files |
| `--rules FILE` | Only records that match a rule (format below); `default` uses the built-in set |
| `--summary` | Totals instead of records: changes by reason, deletions and renames by directory, the busiest minutes for deletion, and rule matches |
| `--clock-corrected` | Adds `time_corrected` and `clock_note` to each record Windows wrote on a wrong clock that a large clock change later set right, as `evtx --clock-corrected` does (it reads `clock-changes` first); `time` stays as recorded, and `--since` and `--until` go by it. Not with `--summary`, `--lifecycles` or `--format bodyfile`; NTFS only |

The journal's records are in the order they were made, so they can check a correction: on the Africa DFIR 2021 Windows
10 desktop, the last record before the clock was set back reads 16:19:12.8, corrected 14:19:14.36, and the next one,
on the right clock, 14:19:14.45. Where the clock ran a stretch twice nothing is corrected, but a record's `usn` against
the step back shows which time round it is from.

The summary's `listed` and `journal_records` count the records listed and those the journal holds (`N of M records
listed` in the note).

CSV columns: `usn`, `time` (100 ns), `reasons`, `file` and `parent` (segment-sequence), `name`, `path`,
`attributes`, `source` (`DATA_MANAGEMENT` and the other source-info flags, set when Windows itself made
the change for a service such as replication), `security_id`, `version`, `renamed_from` (on a RENAME_NEW_NAME record,
the path its RENAME_OLD_NAME record gave the same file), `file_now` (on NTFS: whether the record's own file, its MFT
segment and sequence, is `on the volume` now, or `deleted` with its MFT record free or holding another file),
`took_name_of`, `name_taken_by`, `path_before_delete` and `path_now` (as under `--lifecycles`), `recycled` (below), and
`rules` with `--rules`. `path` is the one the journal gives the file then, not today's, so two files can have one
path: on the Africa DFIR 2021 Windows 10 desktop, Chrome made and deleted a placeholder `SDelete.zip` (1307-14) as the
download started, then renamed the download (1179-10) to that name; `file_now` shows the first deleted, its record now
holding another file, and the second on the volume. `--name` also keeps a
RENAME_NEW_NAME record whose `renamed_from` ends in a matching name, so a file renamed away from a name is followed to
its new one in the same run.
A name that starts with `=`, `+`, `-` or `@` is written with a `'` in front (see
[Output conventions](#output-conventions)); in a bodyfile, `%` and `|` in names are written as `%25` and
`%7C`, as for [`timeline`](#timeline).

**Where the file is now.** `file_now` and `path_now` are about the record's own file, by MFT segment and sequence
number, so a file that reused the segment is never taken for it. `path_now` is empty for a file that is gone.
Junctions and symbolic links have it too.

**The Recycle Bin.** Explorer deletes a file by renaming it into the bin, which writes no `FILE_DELETE`. That comes
only when the bin is emptied, under the bin's name for the file (`$RABCDEF.txt`). So a list of `FILE_DELETE` records
does not show when the user deleted the file, and a namesake's delete (a download's placeholder, an earlier copy) is
easily taken for it. `recycled` says what a record has to do with a bin, and on what basis:

- on a rename into a bin: `moved into the Recycle Bin from PATH`, by the journal's rename.
- on a delete inside a bin: `deleted from the Recycle Bin, not from where it was kept`, with where it, or the recycled
  folder it lay in, was moved from and when. The basis is the journal's rename or, where the journal no longer has it, the
  bin's own record of the item (`$I...` or `INFO2`, a deleted one too, which is then said). With neither, it says that
  nothing tells where the file was before.
- on a delete outside a bin: `perhaps a move into the Recycle Bin, not certain`, when a record of the bin names the same
  path (its drive letter is not compared) within 60 s of the delete, and the journal has no rename to that item's name
  in the bin. The file may have been copied into the bin and the original deleted; a file made under the item's name is
  named where the journal has one. It can also be another file of the same path. A file elsewhere on the volume that has the item's name does not
  count as that rename: only its whole path in the bin does. Where a limit or a missing folder leaves something
  untold, the row says so. No real image tested has such a row.
- empty: neither the journal nor the bin's records tie the record to a bin. That does not say the user did not recycle
  the file.

`summary.moved_to_bin` counts the moves in the whole journal, before any filter, and a note says when a
`--reason FILE_DELETE` list leaves them out. On the CFReDS Data Leakage PC, 33 deletes were from the bin, all of
them with the rename, about 19 hours before. On the DFIR CTF 2021 Windows 10 image, the one file recycled is a rename
at 18:22:17, and the only `FILE_DELETE` of its path, at 18:19:55, is another file's.

`took_name_of` and `name_taken_by` need no option. They cost little: about a second of processor time in ten on the
Data Leakage PC's 317,137 records.

One change to a file is written as several records, each repeating the reasons so far; the last one
adds `CLOSE`. Filter with `--reason CLOSE` for one line per change.

**Paths.** A journal record names only the file and its parent's reference. The parent's name comes
from the journal's own records for that directory: the name it had most recently before the record,
or, when the journal no longer holds one (it is circular), a later one, such as the directory's own
deletion record. If neither exists, the live directory's path is used when its sequence number still
matches; otherwise the path starts with `<parent SEGMENT-SEQ>`, or with `<parent SEGMENT-SEQ, not read>` when
the disk's source did not give that directory's record (`file_now` says so for the file's own). On three clean Windows systems, every
one of 551,956 records got a full path, including files in folders deleted long before.

**Rules.** The format of ntfstool's `usn.analyze` (by thewhiteninja, MIT): a JSON list of

```json
{"id": "lsass-dump", "description": "...", "severity": "high",
 "rule": {"filename": "lsass.*\\.(dmp|dump)", "reason": ["+FILE_CREATE", "+CLOSE"]}}
```

A record matches when `filename` (a regular expression) matches its whole name, each `+FLAG` in
`reason` (and `attributes`) is set, and each `-FLAG` is clear. Two differences: names are matched
ignoring case, as NTFS compares them (ntfstool matches case-sensitively, so its own rule for
`mimikatz.exe-XXXXXXXX.pf` misses the upper-case Prefetch name Windows writes), and a rule can also
have `path`, a regular expression for the whole reconstructed path. The built-in set
(`cdexp/rules/journal-default.json`, our own) looks for credential-theft tools that ran (their
Prefetch files), LSASS dumps, copies of credential hives and `ntds.dit`, the PsExec service, deleted
event logs and Prefetch files, server-side scripts (web shells), archives (staging), and scripts or
programs placed directly in temporary or public folders. Include `+CLOSE` in a rule to match each
change once.

On clean Azure images the built-in rules match the Azure agent's packages (`archive-created`) and
the event logs that image preparation deletes from `System32/winevt/EventLogs` (`event-log-deleted`);
check the dates.

Windows writes version 2 records (all 551,956 on three test volumes). Version 3 records (128-bit file
IDs: ReFS, or NTFS when asked for) are read too. Version 4 records (range tracking: changed byte ranges,
no name or time) are counted and not listed.

```sh
cdexp journal web01 --summary
cdexp journal web01 --reason FILE_DELETE --since 2026-03-04T17:00:00Z -o deleted.csv
cdexp journal web01 --rules default
cdexp journal web01 --format bodyfile -o journal.body && mactime -b journal.body -d > journal.csv
```

### logfile

NTFS only. List the `$LogFile`, NTFS's transaction log (`cdexp/logfile.py`): each logged operation, the MFT
record it acts on, and the names and times it writes.

```
cdexp logfile [-v LABEL] [--record SEGMENT] [--format csv|json|bodyfile] [-o FILE] DISK
```

NTFS logs each change to its metadata before it makes it: a redo operation and an undo operation, the MFT
record or index buffer they act on, and the bytes they write. `logfile` reads every record still in the log
and decodes what it can: index entries added and deleted (the name, the directory and the four
`$FILE_NAME` times), new MFT records (their sequence number and name), attributes created and deleted, and
writes to `$STANDARD_INFORMATION` (the times and file attributes they set). The log is circular, so it holds
the most recent changes only. Its records carry no time of their own: the times listed are the ones the
logged bytes write. A record that runs onto the next pages is joined from them; where an older record runs
onto pages that a newer one now continues on, the newer one has them, and `logfile` says how many older
records it could not list whole (with their LSNs). Of a log larger than 256 MiB (Windows makes it 64 MiB at most, unless
someone sets a larger one), the part up to its newest records is read, and `logfile` and `check-times` say that older ones
were not. A damaged part of the log costs the records of the log pages it lies in, and both commands say how much that
was. What `check-times` finds by the log is then a `note` where a later change to that file can have been in the damaged
part, by the log sequence numbers it held; elsewhere it stays `inconsistent`. A `note` is also, by a
log read in part, what it finds of a file whose MFT record was changed after the newest record read.

| Column | Meaning |
|---|---|
| `lsn`, `transaction` | the log sequence number (the order of events) and the transaction |
| `redo`, `undo` | the operations, by NTFS's names (`AddIndexEntryRoot`, `InitializeFileRecordSegment`, ...); `Checkpoint` for a restart record |
| `record` | the MFT record acted on; for an index entry, the record of the file the entry names |
| `attribute` | the attribute acted on, where the log itself shows which one it is (from the record images and the attributes it adds); otherwise empty |
| `path` | the file's path as the log names it, learned in LSN order (empty until the log names the record; forgotten when the record is deallocated) |
| `now` | the path the record has in the volume today; a record used again since can belong to another file |
| `created` ... `accessed` | the times the logged bytes write, when they write any |
| `file_attributes`, `details` | the `$STANDARD_INFORMATION` file attributes written; what else was decoded (for example `attributes ARCHIVE -> HIDDEN`) |
| `in_copy` | `yes` when the record is only in a copy of its log page, not in the log's circular area (see below) |

`--record SEGMENT` keeps the operations on one MFT record. Example, on the test volume
(`tests/fixtures/ntfs-logfile.vhd.xz`): a file created, renamed, moved and set hidden shows as each of these
steps, with the times Windows wrote; a file created and deleted, and a second file that took its MFT record
with the next sequence number, show under their own names.

**Copies of log pages.** Between its restart pages and its circular area, the log keeps copies of log pages:
two tail pages in LFS 1.1, and in LFS 2.0 (Windows 8 and later, while the volume is mounted) 32 "fast" pages
written in turn. A copy can be newer than the page it copies, so `logfile` reads every version of each page.
On a volume taken while mounted (a snapshot of a running VM, a VHD copied while attached), the newest records
can be in the copies only: in the test VHDX copied while attached, the last three files written before the
copy are in the fast pages alone. Those rows say `in_copy = yes`, and `logfile` says how many there are.
Windows 8 and later turn a log back into 1.1 at a clean dismount; a fast page from while it was mounted can
still hold an older record.

Checked against two volumes made by Windows: one detached cleanly (LFS 1.1) and one VHDX copied while
attached (LFS 2.0) (`tests/test_logfile.py`).

### dedup

NTFS only. List every stream in the volume's Data Deduplication chunk stores, with the files that name it, and
rebuild the streams no file names: the contents of files deleted or rewritten since they were optimized.

```
cdexp dedup [-v LABEL] [--extract DIR] [--max-size BYTES] [--format csv|json] [-o FILE] DISK
```

A deduplicated file's reparse point names a stream: its list of chunks (a stream map) in the chunk store.
Deleting the file, or writing it over and optimizing it again, leaves the old stream map and its chunks in the
store, and Windows lists the stream in a delete log in the store. They stay until garbage collection runs (by
default weekly). Until then `dedup` rebuilds them, every chunk checked against its SHA-512 digest.

| Column | Meaning |
|---|---|
| `store`, `container`, `sequence` | the chunk store's GUID, the stream container file, the stream's sequence number in it |
| `size`, `chunks` | the file's size as the stream describes it, and its number of chunks |
| `status` | `in use` (a file's reparse point names it); `in delete log` (no file names it, and Windows' delete log lists it: its file was deleted, or rewritten with its new data in another stream; this value was `deleted` before 2026-11-25); `unused` (no file names it and the log does not list it) |
| `files` | the files that name it; a deleted file whose MFT record still holds its reparse point is named with ` (deleted)` |
| `recovered`, `sha256` | for a stream no file names: `yes` and the SHA-256 of the rebuilt contents, or `no:` and why |

`--extract DIR` writes each stream no file names to `DIR` as `{STORE}-{CONTAINER}-{SEQUENCE}.bin`, with a
manifest, `cdexp-recovered.csv`. The deleted files' names are usually gone (their MFT records are free and
reused); the size, contents and hash remain. Streams larger than `--max-size` (16 GiB by default; 0 for no
limit) are listed but not rebuilt: a stream map can name one chunk many times, so a crafted one a few MB long
could describe terabytes.

On test volumes from Windows Server 2012 R2, 2016, 2019, 2022 and 2025 with garbage collection turned off, three deleted
files and a file overwritten and optimized again were all rebuilt, each matching the hash Windows gave it before
(`tests/test_dedup.py`; [findings](../findings/data-deduplication.md#what-the-chunk-store-keeps-after-a-delete)).

### reiserfs-deleted

```
cdexp reiserfs-deleted [-v VOLUME] [--no-hash] [--format csv|json] [-o FILE] DISK
```

ReiserFS's journal logs whole blocks, leaves of the tree among them, so a leaf as it was before a file's deletion is
often still there. This reads the journal's committed transactions (a descriptor and a commit block that agree) and
lists every file and folder whose stat data a logged leaf holds and the live tree does not, from its newest copy:
its name and folder from a logged directory entry, its times, and the data its logged items name (a direct item's
bytes from the journal's copy; an indirect item's blocks, which may have been reused: `live_overlap`, `reused_by`). The journal
is a ring (8,193 blocks by default), so only its latest transactions are there. Columns as `f2fs-deleted`'s, with
`object` and `parent_object` (dir_id/objectid keys), `name_note`, `transaction`, `journal_block` (the copy used) and
`leaf_block` (the block it was a copy of) in place of `state`, `node_id`, `parent_inode`, `copies` and `inode_block`,
no `created`, and `found_in`; `data_map`, `runs_complete` and the rule for `sha256` as `f2fs-deleted`'s (blocks that only a logged copy of a tree node had since keep their hash: that
node may never have been written there). `data` also says how many bytes are in holes. On the test image Linux wrote, the deleted `/gone.txt` comes back whole.

When the tree shrinks (files deleted), the leaves it lets go of stay in their blocks until written over: the blocks
the bitmaps mark free are read too, and one that still looks like a leaf is read as the journal's copies are
(`found_in`: `journal` or `free space`, or, on a volume that was not unmounted, `journal, not replayed yet: not
deleted` for a file Linux puts in the tree when it next mounts the volume, which indexing says too; a free-space find has no `transaction`, and where both hold an object the
journal's newest copy is used, and of copies in free space alone the one with the newest change time). A file is given as
its newest copy left has it, which need not be its last state.

ReiserFS soon gives a deleted object's key to another one. `name_note` says where that leaves the name or the folder
uncertain: a name found only in free space, in another leaf than the file, may be another file's; and a file whose folder
was deleted, and the folder's key given to a new one, is listed as `(folder DIR_ID/OBJECTID)/NAME`, not under the new
folder (told by the generation number in the folders' stat data; without one, the note says it may be so). On a volume Linux wrote with 1,200 files deleted with their folder
(`make-reiserfs-busy.sh`), free space alone gives back all 1,200 objects and 1,127 of their names, every content
identical; the journal's copies give all 1,200. At most 16,777,216 free blocks are read (a note says when there are
more).

### f2fs-deleted

```
cdexp f2fs-deleted [-v VOLUME] [--earlier] [--no-hash] [--format csv|json] [-o FILE] DISK
```

F2FS writes every change of a node to a new block and leaves the old one until its segment is cleaned, so a deleted
file's inode is often still there, with its own name (`i_name`) and its folder's inode number. This reads the segment
summary area and every node segment, and lists each file whose inode copy is no longer the live one: `deleted: its
node ID is free`, or `deleted: its node ID is another file's now` (a different generation number); with
`--earlier`, earlier versions of live files too. One row per file, from its newest copy (`copies` counts them). A file
an fsync wrote after the last checkpoint, on a volume that was not unmounted, is in the log only until Linux mounts the
volume: it is listed too, as `not deleted: synced after the last checkpoint`, and indexing the volume says how many
there are (the index has them as the checkpoint does, or not at all).

| Column | Meaning |
|---|---|
| `path` | the live folder named by the copy's parent inode, and its own name; `(folder inode N)/name` when that folder is gone too |
| `name`, `kind`, `size` | its own name, file or folder, and its size |
| `unread_bytes` | how many of its bytes are not read (no block address for them) |
| `state`, `node_id`, `parent_inode`, `copies`, `inode_block` | why it is listed, its node ID, its folder's, how many copies were found, and the block of the copy used |
| `modified`, `changed`, `accessed`, `created` | the copy's times (`created` with extra attributes, as Android uses) |
| `data` | `inline: held in the inode copy`, or how many bytes the copy's own addresses and the nodes still its own name. It begins `only zeros` where all of the data was read (for the SHA-256) and is zeros: F2FS discards a deleted file's blocks by default, and a drive may then give zeros for them; it can have other causes ([which](#deleted-files-that-read-as-zeros)). Of a compressed file it says how much is in compressed clusters, and `not read: ...` when one no longer decompresses: such a file has no `sha256` |
| `data_runs` | volume byte OFFSET+LENGTH ranges of those blocks, in file order, adjacent ones merged |
| `data_map`, `runs_complete` | each run with its place in the file, `FILEOFF@VOLOFF+LEN` (a hole, or a part no record names, never moves a later run), and whether the runs and inline bytes cover the whole file |
| `live_overlap` | a live file holds some of those blocks now: the data was written over |
| `reused_by` | what else was given some of those blocks later, though it may be deleted too: the bytes there are not this file's. On F2FS it is from the segment summaries, which say what each block was last written as (as of the checkpoint); on ReiserFS from the tree and from the other copies found, so a later file of which no copy is left is not seen, and `not known: ...` where there were too many blocks to compare. Empty: no reuse is known |
| `file_type`, `type_mismatch` | from the data as named |
| `sha256` | of what the blocks hold now (not with `--no-hash`). None where `live_overlap` or `reused_by` says some are another's now or since, or that this is not known (an earlier version of a live file shares the blocks not written since, and keeps its hash), or where part of the file is not known |

On the test images Linux wrote, the deleted `/gone.txt` comes back whole (its 21 bytes are inline in the copy). On
the CFReDS Moto E chip-off's userdata it lists 11,737 deleted files, most of them Android's atomic rewrites (each
earlier version of a settings file is an inode deleted when the new one was renamed over it); over the network it
took 14.5 minutes.

### udf-history

UDF: list the files and folders that earlier versions of the directories still name, and recover them.

```
cdexp udf-history [-v LABEL] [--extract FOLDER] [--no-hash] [--format csv|json] [-o FILE] DISK
```

On write-once media (CD-R, DVD±R), and on rewritable discs Windows writes the same way (a virtual partition with a
Virtual Allocation Table), nothing is overwritten: each change to a directory writes a new File Entry for it, and the
table points at the newest. The older ones stay on the disc, with each directory as it was then, naming files and
folders since deleted or renamed and the File Entries that say where their data is. A deleted name in the current
directory often names nothing any more (Windows clears its address), but the earlier version still does.

`udf-history` reads every block of the volume for File Entries (each checked by its tag checksum and descriptor CRC),
groups them by Unique ID, and rebuilds names and parents from every directory version it finds. It lists the entries
the current tree does not reach, with:

| Column | Meaning |
|---|---|
| `path` | The latest name and folder an earlier version gives |
| `kind` | file or folder |
| `earlier_names` | Names it had before (a rename: `design` before `de`), joined with ` \| ` |
| `earlier_names_json` | The same as a JSON list, one item per name whatever it holds |
| `renamed` | When it got another name in the same folder: the first version of the folder that has the new name, with its modified time and offset, and the version before it. The rename came between the two. One item per rename, joined with ` \| `, at most 32. It says so where the two times are the other way round. A move to another folder is not in it |
| `renamed_json` | The same as a JSON list: `from` and `to` (lists of names), `written` and `offset` (the version with the new name), `before_written` and `before_offset`, `order_uncertain` |
| `unique_id`, `versions` | Its UDF Unique ID, and how many File Entries for it are on the disc |
| `version_times` | With more than one: each File Entry's byte offset, size (a file's) and modified time, in the order found, the one the row describes marked `(this row)` (on the Data Leakage CD, `/de`'s three: two at 20:54:42, the row's at 20:58:06); at most 32 |
| `last_named` | The modified time and offset of the parent folder's latest version that still names it (a rename keeps it named: `/de` was named `de` there) |
| `removed` | The modified time and offset of the next version of that folder, the first that no longer names it: writing it is the removal (rm#3's five folders: one root version at 20:58:06Z). Empty when the folder's versions do not show it; `with its folder PATH: TIME (@OFFSET)` when its folder still named it to the end and that folder, or the nearest one above with a removal found, was removed then; a sentence when no later version was found |
| `removal` | The same in plain words: "removed from its folder when the folder was written at T2; the version before, written at T1, still listed it as 'NAME'", or "went with its folder PATH, removed when the folder above that was written at T2 (inferred: ...)" (rm#3's 17 files), or "last listed as 'NAME' by its folder's version written at T1; no later version of the folder was found". Empty where the folder's versions do not show it. A time with none recorded is said so, in both this and `last_named`. |
| `entry_offset` | The volume byte of the File Entry its row describes: `cat`, `stat`, `cp` and the API read the file as `@at:ENTRY_OFFSET` |
| `contents` | `recorded` (its data extents are written), `recorded (in the file entry)`, `not recorded` (with how many bytes are, when some are), or `directory`; with a note when the file is not whole (`not whole: only N of its SIZE bytes could be read`), a note when a live file's data is in the same place, and when all that was hashed is [only zeros](#deleted-files-that-read-as-zeros) |
| `inside` | for a folder: how many files (and how many with data recorded) and folders were found under it, and the path prefix of their rows; `nothing under it found` when none |
| `data_runs` | Where its data is: `OFFSET+LENGTH` volume byte ranges, `;` between extents, to read with [`read`](#read). Unrecorded extents (allocated but not written, or sparse) are left out, so do not sum the lengths to place a byte in the file: use `data_map` |
| `data_map`, `runs_complete` | each recorded run with its place in the file, `FILEOFF@VOLOFF+LEN` (an unrecorded extent never moves a later run), and whether the runs cover the whole file |
| `unread_bytes` | how many bytes of the file's runs lie in sectors the disk image says its acquisition could not read (EWF, AFF, AFF4): zeros in the image, not the disc's bytes, so the contents and the `sha256` have those zeros in them whatever `runs_complete` says. Empty when the image keeps no such record (a raw image); a note says which |
| times, `size` | From its latest File Entry that has recorded extents |

Each file whose data is recorded also gets `file_type` and `type_mismatch` (see [File types](#file-types)) and its
`sha256`, read from its data runs (`--no-hash` skips reading them). `--extract FOLDER` writes each such file there
(names sanitized, never overwriting), with a `cdexp-recovered.csv` manifest of paths, sizes and SHA-256 hashes (`size` is what was written; `note` says when that is not the
whole file); `extracted` names the copy. In the GUI
it is **Analyze > Earlier directory versions…**.

On CFReDS's Data Leakage rm#3 disc, `renamed` dates the renames of the five folders to between 5 and 30 seconds each.

Checked on CFReDS's Data Leakage rm#3 disc: the five folders the current tree shows only as deleted names come back
with their 17 files, under the names they were renamed to (`design` became `de`, and so on), and the files recovered
are identical, byte for byte, to the same files on the scenario's USB stick (rm#2), recovered there by `fat-orphans`.

### fat-orphans

FAT: find deleted directories that no directory names any more, and list what each still holds.

```
cdexp fat-orphans [-v LABEL] [--no-hash] [--format csv|json] [-o FILE] DISK
```

A directory's first cluster begins with its `.` entry (naming that cluster) and its `..` entry (naming its parent).
When a directory and its parent are deleted and the parent's own entry or cluster is reused, nothing leads to the
directory any more, but its cluster still holds its entries. `fat-orphans` reads the start of every free cluster,
keeps those that begin with a `.` entry naming themselves, leaves out the deleted directories the index already
reaches, and lists each one (`orphan@CLUSTER`) and then its entries. An orphan's own name and times were in its
parent's entry for it: when another orphan still lists it (as rm#2's orphan@3 lists `design`, orphan@4), that entry's
row is the folder's only row, with its name and times, and its `contents` says how many entries it has and where they are ("directory
of N entries, listed as the rows of orphan@4"); otherwise the orphan has a row of its own, with `name` empty and `name_from`
"unrecoverable", its times from its own `.` entry (which Windows writes when it makes the folder; FAT's local clock,
as every FAT time) and `contents` its entry count ("directory of N entries"). Each folder appears once.
`parent`, from its `..` entry, is where it was. Every row has a `path` built that way, so it stands alone:
`/(orphan@3: name lost)/design/winter_storm.amr`. The notes say how much was searched ("searched 261119 clusters ...:
the 261119 the first FAT marks free; 7 begin a directory, 0 of them still reachable from the tree"), so no rows means
none were found, not that nothing was read. When nothing is found and the root names nothing either, not even deleted entries, a note says
recovery by directory is unlikely, with why (and how many FAT entries are overwritten), and points to `carve`;
`summary.recovery_unlikely` is true.

`end_check` says, for each file whose contents are read, whether they end at the recorded size as the file's type
ends: a JPEG's `FF D9` marker, a PNG's `IEND` chunk, a GIF's trailer byte (one byte: weak), a PDF's `%%EOF` (only
line ends, spaces or zeros after it), a ZIP's end record with its comment (and so the formats made of ZIP, such as
.docx). Other types read `not checked: no end mark is checked for this type`, and a file not read `not checked:
contents not read`. The reading is one contiguous run of clusters, an assumption: a file that does not end as its type
should may be fragmented, partly overwritten, or have bytes its writer put after the end; one that does is not thereby
right in the middle. `summary.files_not_ending_as_their_type` counts them. On the live files of the CFReDS Hacking
Case and Data Leakage PC images (up to 150 of each type: JPEG, PNG, GIF, PDF, ZIP, .docx), all but 2 GIFs ended as
their type.

A free cluster can also begin with a `.` entry that names **another** cluster: the directory was written under another
geometry (an earlier format with another cluster size or data start), or a directory's cluster was copied there. Both
`.` and `..` must be directory entries of size 0. Such a directory does not fit this volume's geometry, so it is listed apart
(`directory` is `unplaced@BYTE`, the volume byte it is at): one row for it (`first_cluster` is the number its `.`
entry records), then one for each entry after `.` and `..`, up to the end mark or the first slot that is no entry,
within one of this volume's clusters. Names, sizes and times are shown; **nothing is read by the cluster numbers they
record**, so there is no hash, `data_runs` or `data_offset`, and `stat` and `cat` by `@entry_offset` say so.
`summary.unplaced_directories` counts them; the first 4,096 are listed and the rest counted in a note. Only the start
of each free cluster is looked at, so a directory that begins inside a cluster of this volume is not found.

Where there are such directories, the boot sectors of earlier FAT file systems outside the partitions, those that
[`check-disk`](#check-disk) names, are tried on them. A directory fits one if it lies exactly where that file system has the cluster
its `.` entry names. Its rows then name the volume (`at:OFFSET:SIZE`) that opens the earlier file system, with the
folder's files; `fat-orphans` itself still reads nothing by it. The rows of one that none fits say how many were tried.
`summary.volume_geometry` is this volume's own `cluster_size` and `data_start`, to tell it from theirs. `summary.unplaced_boot_sectors` lists each boot sector tried
(`offset`, `fs`, `volume`, `cluster_size`, `data_start` as a byte of this volume, and `directories`, how many fit it, `alike` and `alike_more`: volumes of other boot sectors that place the same ones), those that fit first, and a note says it, also where none was found, none fits, or some of that space could not be read. The 64 that fit the most and 32
that do not are listed, while the rows name one for every directory that any of them places; `summary.unplaced_boot_sectors_more` counts the rest (`fitting`, `others`), each of them tried too. Where more than
2 GiB are written outside the partitions, only the first 256 MiB of them are looked at: `unplaced_boot_sectors_more.bytes_not_looked_at` and the
note say how much was not (`check-disk` reads it all). Both are `null` where they were not looked for, as for a volume that is not one run of the
disk; the note says why.

Two or more of them can tell the geometry they were written under: each records its own cluster's number, so for each
cluster size FAT has (512 bytes to 256 KiB) it gives the byte where the data area would start, and directories of one
format agree on one pair. `summary.unplaced_geometries` lists the pairs that at least two directories with different numbers
agree on, most of them first (`cluster_size`, `data_start` as a byte of this volume, which can be before it, and `directories`,
how many), and a note says it. It is an inference, stronger the more of them agree, for when no boot sector fits;
nothing is read by it.

FAT entries holding values no FAT writes (not free, a cluster number, the bad mark or an end mark) were overwritten
by other data: the clusters they cover are searched too, and a note gives their count and range. On FAT32 the notes
also set the free count against FSInfo's, and say when the second FAT differs from the first. On rm#2's earlier FAT32
(`-v at:16384:4004495360`) partition 0's boot sector overwrote the first FAT from cluster 9472: 296 entries hold
impossible values, which accounts for 296 of the 313 clusters FSInfo counts free and the FAT does not; the other 17
are boot sector bytes that happen to read as possible values. Its second FAT reads as zeros.

Then its entries, read as
[deleted entries](#deleted-fat-entries) are: name, kind, size, first cluster, `contents`
(`contiguous and free` or why not), how the name was found, times (the writer's local time, without a `Z`), and the
byte offset of the entry. A file whose contents are readable also gets `data_runs` (`OFFSET+LENGTH`, as `udf-history`
gives them, for [`read`](#read)), `file_type` and `type_mismatch` (see [File types](#file-types)), and its `sha256`
(`--no-hash` skips reading the files). `parent` is the
directory `..` names when the volume still knows it (the root, a live directory, or a deleted one with `(deleted)`),
another orphan (`orphan@N`), or the bare cluster number.

Each entry is also a file the other commands take, by its byte offset: `cat DISK @ENTRY_OFFSET`, `stat`, `cp`, and
the API's `entry`, `ls` and `download` (so the MCP server's `read_file` and `hash_files`). On FAT, `@N` for an offset
the index has no entry at is the 8.3 directory entry at byte N of the volume, decoded where it is: its long name from
the long-name entries before it in the same cluster, its contents read as a [deleted entry's](#deleted-fat-entries)
(one contiguous run from its first cluster, while those clusters are free). Its path is
`/(directory entry at N)/NAME`, and a note says it is not in the index (the API's `carved`). An offset no entry can be
at (not a multiple of 32, outside the root directory and the data area, all zeros, a long-name entry, the volume label
or a `.` entry) is refused with the reason. Any 8.3 entry works this way, carved ones too (see
[`read --fat-entries`](#read)). udf-history's files, whose `@N` would be cdexp's own entry number on UDF, open as
`@at:ENTRY_OFFSET` (see [Path syntax](#path-syntax)).

It reads the first 64 bytes of every free cluster (in batches, with progress), which on a large remote volume means
reading across all of its free space. A deleted directory's FAT chain was freed, so where its first cluster is full of
entries, the free clusters after it that look like a directory's middle (entries up to an end mark, not a new
directory's `.`) are read as its next, past at most 8 clusters of something else: Windows writes files' data between
a growing directory's clusters (a Windows 11 test folder sat in clusters 6, then 8 to 12, with a file's data in 7).
That is an assumption, and every entry read that way says so (`name_from` here; `entry read in` in `stat`, for the
deleted entries the index lists too); clusters looked at that way are capped at 65,536 per volume. In the GUI it is
**Analyze > Orphaned directories…**. Lost directories whose clusters are still allocated (what chkdsk turns into
`FOUND.000`) are `check-volume`'s `lost-directory` findings.

When orphaned directories are found while the live file system is all but empty and holds no deleted entries, a note
says that is what a quick format leaves (new FATs and an empty root over the old data): deleting the files would
have left their entries in the root, marked deleted. It is said as consistent with a reformat, not proof. Whether an
orphan's own entries are marked deleted is no sign either way: Windows 11 left a deleted folder's file entry unmarked
(`winorph.vhd`). On the CFReDS Data Leakage USB stick: 7 directories of earlier files, 0 live entries, 1 of 261,120
clusters in use. The same are fields of the summary, beside the notes: `consistent_with_quick_format`, `live_entries`,
`deleted_entries`, `clusters_in_use` and `clusters_total`, and the orphans counted as `orphans_with_own_row` and
`orphans_named_by_another` (with `orphaned_directories`, `directories_found`, `free_clusters`,
`impossible_fat_entries` and `fat_copies_differ`).

```sh
cdexp fat-orphans usb01
cdexp fat-orphans usb01 --format json -o orphans.jsonl
```

Columns not named above: for each entry, `first_cluster`, `entry_offset` (the byte offset of its directory entry), `created`, `modified` and `accessed`, `data_offset` (where its data starts on the volume) and `unread_bytes`.

### yara

Scan a volume's files with YARA rules, in one job. Needs `pip install -e ".[yara]"` in the checkout (YARA-X,
VirusTotal's YARA engine, BSD-3-Clause).

```
cdexp yara [-v LABEL] --rules PATH... [--name GLOB] [--under FOLDER] [--exclude GLOB]...
           [--deleted include|exclude|only] [--max-size BYTES] [--max-bytes BYTES] [--timeout SECONDS]
           [--format csv|json] [-o FILE] DISK
```

`--rules` names a rule file, or a folder whose `.yar`, `.yara`, `.rule` and `.rules` files are all read (repeat it
for more). Each file is its own namespace, so two files may hold rules of the same name; `include` works, relative
to the including file. The files scanned are those the index selects, as for `grep`: `--name`, `--under`,
`--exclude`, and `--deleted` (a deleted file is scanned where its contents can still be read).

Each file is read whole, as the file system gives it, and scanned once, so a rule's condition sees all of it
(`filesize`, `uint16(0)`, the `pe`, `elf`, `macho`, `dotnet`, `hash` and `math` modules). Files over `--max-size`
(256 MiB unless given) are not scanned, and are counted; a file whose scan runs past `--timeout` (60 s) is noted.
The external variables classic rule sets use are set for each file: `filename`, `filepath` (its path on the
volume), `extension` (lower case, without the dot) and `filetype` (always empty).

One row per rule that matched a file: `path`, `rule`, `namespace` (the rule file), `tags`, `meta` (as JSON),
`count` (its strings' matches), `matches` (`PATTERN@OFFSET+LENGTH` and up to 32 bytes of each, the first 20; other
bytes as `\xNN`), `matches_json`, `size`, `deleted`, `sha256` (of the bytes scanned) and `ref`. A string is
counted up to 1,000 matches per file.

YARA-X runs nearly all YARA rules; the few it does not accept are refused when the rules are compiled, with the line
and the reason (VirusTotal's documentation lists the differences). Checked against classic YARA 4.2.3 on an ext4
image of 941 files (ELF binaries and libraries, two Windows PE files, documents, made-up files): the same 1,356
rule matches, counts and offsets, over text, `nocase`, `wide`, `xor`, `base64`, hex strings with jumps and
alternatives, regular expressions, counts and offsets, and the `pe`, `elf`, `hash` and `math` modules.

In the GUI (Analyze > Any volume > YARA scan) and over the API the rules are text: typed, or loaded from a file in
the browser. `include` is refused there, as an API client never names a file on this computer, and one request
holds at most 1 MiB of rules; for larger sets, use the command line.

```sh
cdexp yara webserver --rules ~/rules/ --under /var/www --exclude "*/node_modules/*"
```

Columns not named above: `note`.

### grep

Search the contents of a volume's files in one job. It runs where cdexp runs: for a cloud disk read from your
computer, each file searched is read over the network as `cat` would read it; run cdexp in the disk's region (on a
VM there) and only the matches come back to you.

```
cdexp grep [-v LABEL] [--text TEXT]... [--hex HEX]... [--regex REGEX]... [-i] [--name GLOB] [--under FOLDER]
           [--exclude GLOB]... [--deleted include|exclude|only] [--max-size BYTES] [--max-bytes BYTES]
           [--max-file-hits N] [--max-hits N] [--format csv|json] [-o FILE] DISK
```

The files are those the index selects: by `--name` (`*` and `?`, any case), `--under` a folder, leaving out
`--exclude` whole-path patterns (`*` crosses `/`), and deleted files searched where their contents can still be read
(`--deleted exclude` leaves them out, `only` searches only them). Each file's contents are read as the file system gives them
(decompressed, decrypted; not its alternate data streams or extended attributes) and searched for `--text` (as UTF-8 and as UTF-16LE), `--hex` bytes
or `--regex` (a Python regular expression over the bytes as UTF-8); `-i` ignores the case of ASCII letters.

One row per match: `path`, `offset` in the file, `pattern`, `encoding`, `context` (the bytes around it as text, the
match in brackets), `size`, `deleted`, `ref`, and `note`: `more matches in this file not listed` on a file's last
row when `--max-file-hits` cut its matches short, else empty. A file is read in 4 MiB pieces; a match crossing from one into the next
is found (a regular expression's up to 4,096 bytes long). Files larger than `--max-size` (256 MiB) are skipped,
`--max-bytes` stops the search after that much, and at most `--max-file-hits` (100) matches are listed per file and
`--max-hits` (10,000) in all; the notes say what was not searched and which files could not be read (the first 50 by name).
Where a file ended with an error that cdexp did not expect, the note gives the error's name, and the summary counts such files
(`errors_unexpected`): it is damage cdexp does not know, or a fault of its own, so please report it. No match in a
file not searched says nothing about it. `yara` says the same of the files it could not scan.

Checked on the cdexp-macOS VM: two words over a user's Preferences gave the same 749 matches, per file, word and
encoding, as counting the bytes of the copied files; the whole Data volume (27,527 files, 6.2 GB) was searched in
two minutes on a MacBook Air. On NTFS (a Windows 11 VHDX), every count was the same as counting the files Windows
read: plain, LZNT1-compressed, WOF XPRESS4K, XPRESS8K, XPRESS16K and LZX, sparse, UTF-16LE (one match at an odd
offset) and both encodings in one file; a file's alternate data stream was not searched.

### nonzero-map

A map of a volume's non-zero ranges: where anything is written at all. For a volume with no file system, a wiped
one, or space no file system accounts for. It reads the whole volume (from `--start`), so over a network it takes as
long as downloading it would; it needs no index.

```
cdexp nonzero-map [-v LABEL] [--start N] [--min-run N] [--granularity N] [--max-runs N] [--live] [--format csv|json]
                  [-o FILE] DISK
```

The volume is read in blocks of `--granularity` bytes (a power of two from 512 to 1 MiB, default 4096): a block is
non-zero when any byte of it is. Non-zero blocks are joined into a run across zero gaps shorter than `--min-run`
(default 1 MiB), and a run is listed when it spans at least `--min-run`: `offset`, `length` and `end` in bytes of the
volume, and `disk_offset` (the same place on the disk, as `read` and `zipscan --disk-offset` take it; empty for a
volume that is not one range of the disk, such as an LVM volume). A run can hold zeros: the gaps it was joined
across. Shorter runs are counted, not listed (`small_runs`, `small_bytes` in the summary: a stray sector, a backup
boot sector), so a volume of mostly zeros gives a short map that says what it left out. At most `--max-runs` runs
(default 1000) are given; the scan stops there, and the summary's `next_offset` and a note give the `--start` to go
on from. Numbers are decimal, or hex with `0x`. `-v at:OFFSET` maps a range the partition table does not list.

Each run's `first_bytes_type` is what its first bytes match among the formats `file-types` knows (a signature, or
`text`), empty when none: what begins there, not what the whole run is. Zero sectors at a run's start are skipped
and the match says where it is (`PNG image (at +3584)`). With `--live`, `not_live_first_bytes` does the same for each
of a run's first 16 not-live ranges that match one, as `OFFSET+LENGTH: TYPE` joined by `;`. On the Data Leakage PC,
two of the first 30 runs begin with a Windows executable; file system structures match none.

`--live` adds `live_bytes` to each run: how much of it lies in the extents of live files, and of folders' own
blocks on NTFS, UDF, ext, XFS, FAT and exFAT (FAT12 and FAT16's root its fixed region; elsewhere a folder's blocks
count as in no live file; a file's blocks count whole, its slack included; an APFS or HFS+ folder has no blocks of its
own, its entries being records in the file system's tree,
and a file's blocks are those of its file extent records, a compressed file's those of its resource fork; on a file
system whose reader gives no file's place on the volume it is not given, and a note says so) (not deleted,
by the volume's index, which it then needs; the extent table is the `owner` command's), and `not_live`, the
run's parts in no live file as `OFFSET+LENGTH` of the volume joined by `;` (the first 256; `not_live_ranges`
counts them all). The summary's `live_bytes`
and `not_live_bytes` total them. What is in no live file is not all remnants: the file system's own structures that
are not files, deleted files' data and the zero gaps a run joins across are in it
too; `owner` says what holds a given offset.

The summary also gives `volume_size`, `volume_disk_offset`, `scanned_from`, `scanned_to`, `runs`, `run_bytes`,
`nonzero_blocks`, `bytes_read` (what was read: past `scanned_to` when the run limit ended the scan) and
`bytes_not_stored`: what was not read because the image never stored it, by its own block map (a VHD or VHDX
block never written) or as holes of a sparse local file (macOS and Linux; Windows has no way to ask). Those bytes
read as zeros, so the map is the same as with them read. A zero block says only that its bytes are zero: an
unwritten block, a wiped one and a file's own zeros read alike.

### mft-search

NTFS: the MFT records (`FILE`) that lie anywhere on a volume. For a volume whose `$MFT` is lost: neither copy of the record
that says where it is can be used, so no command lists a file, while pieces of the table can still be there. And for what
is left of an older `$MFT`, from before a format, on a volume that opens. It reads the whole volume, but for what its image
never stored: from a remote disk that is as much as downloading it (it says how much before it starts). It needs no index.

```
cdexp mft-search [-v LABEL] [--format csv|json] [-o FILE] DISK
```

The volume can be any: one that opens, one whose partition is listed without a file system, or `-v at:OFFSET`. A record is
looked for at every multiple of 512 bytes: it begins with `FILE`, says it is 1, 2 or 4 KiB long, and each of its sectors ends
in its update sequence number. One that is torn, overwritten or partly in a place that cannot be read is not listed; the
summary counts those (`not_intact`, `in_unread`) and gives the first places. On a volume that opens, the records of its own
`$MFT` are not listed again (`live_records` counts them).

One row for each record, in the order of their places:

| Column | What it holds |
|---|---|
| `offset`, `disk_offset`, `record_size` | Where the record lies, in bytes of the volume and of the disk (empty where the volume is not one range of the disk) |
| `piece` | The piece of a table it is in: records that follow each other with numbers that rise as their places do |
| `place` | On a volume that opens: `$MFTMirr`, `$LogFile`, `clusters in use` or `free clusters` ([`owner`](#owner) names the file). On another: `$MFTMirr` by the boot sector, or `$LogFile` where its own record was found. Empty: not known |
| `record`, `sequence`, `state`, `kind`, `base_record` | The record's own number (not in one written before Windows XP: none is made up), its sequence number, `in use` or `not in use`, and `file`, `dir` or `extension` (a part of the record `base_record`, as RECORD-SEQUENCE). `in use` says what the record said when it was last written, not that the file is there now |
| `name`, `path`, `path_whole`, `path_note`, `other_paths`, `short_name` | Its name, and its path as far as the records found give it (below); other hard links' paths; the 8.3 name |
| `size`, `data`, `clusters`, `runs` | The size of its main data, and where it is: `in the record`, or `in runs`, as LCN+COUNT and as BYTE+LENGTH of the volume, joined by `;` in the file's order. A part that was never written is `hole+LENGTH` |
| `streams` | Its alternate data streams, with their sizes |
| `created` to `accessed`, `fn_created` to `fn_accessed` | The times of `$STANDARD_INFORMATION` and of the name's `$FILE_NAME`, in UTC |
| `lsn`, `copies`, `by_lsn` | Its `$LogFile` sequence number; how many records with its number were found; and whether its sequence number is the `highest` of theirs, `lower`, or the `same` in all. The highest is the newest among the records of one file system: a format starts the numbers again |
| `note` | What is odd: a damaged record, clusters of another size than the volume's, runs that do not lie in the volume, compressed or encrypted data, a link's target |

**Paths.** A record names its folder by record number and sequence number, and every format starts sequence numbers at 1
again, so the two alone do not tell a table's folder from another one's. A path goes on only where more fits:

- The folder's record is looked for in the place that the record's own piece gives it. If it has another sequence number
  there, the folder was deleted or its record used again, and the path stops.
- If no record was found in that place, one in another piece is taken, but only if it can be of the same table: the pieces have
  no record number in common, or the other one has this very file too (the same number, sequence number, name and creation
  time: a copy of the table, as shadow copies keep), both records were last changed in the time of the same format (the creation times of the
  system files' records), and all the copies that fit give the same name and folder. `path_note` then says that a folder was found in another piece.
  That it is of the same table is likely, not proved.
- A folder made after the record was last changed is not taken. A format writes its new `$MFT` over the first records of the
  old one, so that the records of both lie in one row. A clock that was set back stops a path this way too, and so can a
  program that set the file's times back, as Windows' own setup does. The time a record was last changed is therefore the latest of
  what `$STANDARD_INFORMATION` and its names' `$FILE_NAME` say. And the path goes on, with `path_note` saying that the folder is
  likely, if only one format was found, its system files are in the same piece, and at the record's place or behind it in that piece
  is one of a file made since that format: a table is written in the order of its numbers.

**Files with more than one record.** Where a file's attributes do not fit in its record, others continue it, and
`$ATTRIBUTE_LIST` names them. The names and the main data's size and first runs are taken from those that were found and that
name the file by number and sequence number; `note` says from which record. Such records have their own rows too (`extension`).
If the one with the long name was not found, `name` and the path have the short (8.3) one, and `note` and `path_note` say so. If
the one with the main data was not found, `size` and `data` are empty and `note` says so. A deleted file's are not put together:
its records no longer name each other by their present sequence numbers.

A path that reaches the root begins with `/`. Any other begins with the record that is missing, `(MFT record 40, sequence
2)/notes.txt`, and `path_note` says why. `path_whole` tells the two apart.

**Pieces.** The summary counts them and has the 100 largest (`largest_pieces`): where each begins and ends, its first and
last record number, how many records it has, and `in_runs_of`: the records found (in use) whose data runs hold its first
record. That is how a table inside a file shows, such as a disk image's, and the pieces of a table whose own record 0 was
found. Where no such record was found, that a piece is not in a file's data is not known. `formats` has the times the
records of system files were made, where they are more than an hour apart: more than one means more than one format, or
another volume's records.

**The files' contents** are not exported. `runs` says where they were: [`read`](#read) gives a run's bytes, with `-v`, the run's
BYTE and its LENGTH, and the last run is longer than the file's end (`size`). What lies there now may be another file's.
The bytes of a run are the volume's only if the cluster size is right: it is the record's own where the record tells it, else the
boot sector's, and the note says so. Contents `in the record` are in its bytes at `offset`, but for the last two bytes of each 512,
which NTFS keeps in the update sequence array.

While it runs, the records found are in a private folder in the cache (`mft-search/cdexp-mft-*`), which has names from the
evidence in it. It is removed at the end, after a cancel too. A search that is killed leaves it, and the next one, of any
disk, removes it once it is a minute old. On a file system without locks it cannot tell, and leaves the folder there: remove it by hand.

What it does not find: records in what BitLocker or another layer encrypts (unlock the volume first), records inside
compressed files or archives, and a record that does not begin at a sector of the volume.

### free-search

Search a volume's free space only, where a deleted file's data stays until it is written over: on ext what the block
bitmaps mark free, on NTFS `$Bitmap`, on exFAT the allocation bitmap, on FAT the file allocation table.

```
cdexp free-search [-v LABEL] (--text TEXT | --hex HEX)... [-i] [--max-bytes N] [--format csv|json] [-o FILE] DISK
```

`--text` is searched as UTF-8 and as UTF-16LE (repeatable); `-i` matches ASCII letters in any case; `--hex` gives
bytes. One row per hit: `offset` (the volume's), `disk_offset` (where the volume lies in one piece), `block` (the
block's or cluster's number), `pattern`, `encoding`, and `context`, the bytes around it as text with the hit in brackets. A string that runs from one
free block into the next is found; one that continues into a block in use is found where it starts. At most 10,000
hits; `--max-bytes` searches only the first N bytes of free space. Free space is read 64 MiB at a time, and after
each the progress line says how much of it is read, at what speed, and about how long the rest will take at that
speed (`read 128 of 2048 MiB of free space (35.2 MiB/s, about 55 s left)`): a first estimate comes after the first
64 MiB. In the GUI and its API a cancelled search keeps the hits found before the cancel, said to be partial.
ext2, ext3 and ext4: a block group whose bitmap
was never written (BLOCK_UNINIT) is free but for its own bitmaps and inode table.
FAT: a cluster whose table entry was overwritten with a value no FAT holds is searched too, and a note counts them.
exFAT: a volume whose bitmap cannot be read is refused, as what is free is not known. Another file system is refused.

The free space is read in 64 MiB windows, each fetched in parallel, and its size is logged before the search
starts. Blocks the image never stored (a VHD, VHDX, qcow2 or VMDK block never written, a hole of a sparse local file where the
platform says which: not on Windows) are zeros, and are not read unless a `--hex` pattern can match zeros alone;
the bytes on each side of them are, as far as a match and its context reach, so the hits are the same. A note says
how much was left out (a 300 MB sparse ext image: 8.5 s to 0.25 s). Over the network what costs is what is stored: in an E01, a never-written chunk is stored in a few bytes. A
hit says only that the bytes are in free space: `ext-deleted` names deleted files and the blocks they had, and
`owner` says what holds an offset now.

On the OSDFCon 2019 webserver, read from archive.org (an E01): its 30.5 GB root volume has 28.9 GB free in 3,959
runs, and the E01 stores those 925,961 chunks in 293 MiB (902,441 of them in 128 bytes or less: never written).
`free-search --text vulnosadmin` searched all of it in 798 s (36 MiB/s; the first 512 MiB, where most of the old data
is, at about 1.7 MiB/s) and found 301 hits, among them older copies of `/etc/passwd` and `/etc/gshadow`; the cache
grew by 655 MB.

### xfs-deleted

XFS: deleted files, from what XFS leaves of them. No file is extracted.

```
cdexp xfs-deleted [-v LABEL] [--no-hash] [--format csv|json] [-o FILE] DISK
```

When Linux deletes a file on XFS it frees the inode and clears its mode, size and extent count, but leaves its
times and the bytes of its extent list: where its data was. `xfs-deleted` reads every free inode of every
allocation group's inode B+tree and lists those that still hold extent records: `inode`, `deleted` (the change time:
XFS records no deletion time, and this is the last change it recorded, near the removal of the last name or
the inode's free; which of them is not checked), `modified`, `accessed`, `created`, `blocks`, `size_up_to` (the size itself
is gone: this is its blocks'), `extents` (`FILE_BLOCK+COUNT@VOLUME_BYTE`: read one with `cdexp read` or
`export_range`), and `blocks_state`, from the free space B+tree and the log, in `xfs-log`'s words: `free now (they may
still have been overwritten while free, and the file may have been changed after this copy)` (here the copy is the list of
extents), `free now, but used again later in the log (as metadata: ...)`, `used again
later in the log (inode N, generation G)` (free now, but another file had them since), `partly free` or `reused`. The first two can end with `by their own headers, 1 of 3 blocks is an extended
attribute's value of inode N: used again since, or the file's own data made to look so`: that is only what the blocks
say of themselves. For the first two, `file_type` and `blocks_sha256` (of whole blocks; the file's own hash needs its size) are
of what the blocks hold now, which may not be the file's, unless `--no-hash`. What such a hash
proves is under [`xfs-log`](#xfs-log). Where blocks lie past the end of the volume (an image cut short), `note` (in
`xfs-log`, `blocks_state`) says `not whole` and how many bytes are given as zeros. `note` says when the freed inode was modified after the log's last copy of the file.

`names` comes from the log, where it still has the file's name, and from the entries XFS leaves in block, leaf and node
directories: a freed entry keeps its name and the low 32 bits of its inode number (the whole number when it is inside a
larger freed region), but nothing of which file had the number then. So `generation` (the file's, as `xfs-log` gives it:
XFS adds one each time it frees an inode) tells the files of one number apart, and the log says which had the name. A
name the log has for another file of that number is on a row of its own, whose `note` says so; one the log has for no
file has `(a freed entry: perhaps an earlier file with this number)` after it. A short-form directory (inside its inode)
is compacted when an entry goes, so those names are only in the log. A deleted name whose inode was used again is listed
on its own row. A name from the log has its folder's path at the time; one only left in a folder has the folder's path now.

What is left depends on the inode having been written in place with its extents before it was freed: a file that
lived a while (past a log checkpoint, a remount) keeps them; one made and deleted within moments may only be in the
log, which `xfs-log` reads. Checked on images made in a Linux container (`tests/fixtures/make-xfs-deleted.sh`):
every deleted file that outlived a remount was found, with the extents `xfs_bmap` gave before the deletion and its
data's SHA-256 as before; the names deleted from block and leaf directories came back with their inode numbers; a
file made and deleted within one mount left nothing.

The list left in the inode is the one last written in place. It can be older than the file's last changes, or
an earlier file's that had the inode number, when the file was made and deleted between two writes of its inode. So
each is checked against the log (`xfs-log`), and `note` says when the file's last size there is more than the extents
reach. Where the log still holds a later list for the same file, `extents` is that
one, and `note` says so; where the log no longer holds the file, `note` says that the list could not be checked. On
a volume copied or cut off while mounted, `note` says when the log, not replayed yet, has a later file with the inode
number: the row is then of a file before that one. In 60 random file systems
made and deleted from by Linux 6.8 (`tests/linuxvm`), 5 of 89 deleted files whose blocks were called free had another file's data
before this check; after it, none without a note.

Two deleted files can name the same blocks: the second got them after the first was deleted, and then was deleted too. Where
the log no longer holds the second, only its freed inode shows this. So the deleted files are compared with each other. The
one deleted first has the `blocks_state` `not known to be the file's blocks: they are free now, and inode N, a file deleted
TIME, names some of them too`, with no `file_type` and no hash; where both were deleted at the same time, or a time is not
known, each can have it. The order is that of `deleted`, so a clock that was set back can turn it round. Past a limit of
comparisons `blocks_state` says that the blocks `were not compared with those that other deleted files name (too many)`,
also with no hash.

**A hash here can still be another file's.** Where the inode of the second file is in use again too, and the log no longer
holds that file, nothing in these rows shows it. On 60 volumes that Linux 6.8 wrote, small and with a small log that had been
written round, each sector of a file saying whose it is, 113 of 488 hashes were of other data before this comparison, and
57 of 425 after it. On 60 volumes whose log still held all of the work, none of 92 was, before or after. So look at `note`: it says
where the log does not hold the file's list of extents. All of the 57 had that note.

### xfs-log

XFS: the log (journal) as a history of metadata changes. No file is extracted.

```
cdexp xfs-log [-v LABEL] [--no-hash] [--log-volume LABEL] [--format csv|json] [-o FILE] DISK
```

XFS writes each metadata change to its log before it writes it in place, and the log is a ring: a record stays until
the ring comes round and overwrites it, long after the volume stopped needing it. `xfs-log` reads every record of
the ring, those before the tail too, and lists its items oldest first. One row per item:

- `inode`: an inode as it was logged: `kind` (`free` once it was freed), `mode`, `size`, `links`, `generation`, the
  four times, `extents` (`FILE_BLOCK+COUNT@VOLUME_BYTE`, `unwritten` for preallocated ones), a symbolic link's
  target in `link`, a short-form directory's `entries`, `attributes` (extended attributes, `NAMESPACE.NAME=VALUE`, a
  value as text or `0x` and its hex; all of them, uncut, in `attributes_json`), and `names`, from the directory entries in the log that point at this inode and
  generation. A folder's path goes with its generation too: a deleted folder whose inode number another folder has
  now is named from its own entries in the log, not given the new folder's path. A name's path is its folder's at the
  last moment the log shows the file still had that name, and `directory` is the folder's at the time of the row: a
  folder renamed since has another path now. Where the log does not say what a folder was called then, the path has
  `(directory inode N, now PATH: where it was then is not known)` in its place. A name the log does not tie to this very file has `(a freed entry: perhaps an earlier file with
  this number)` after it: the entry was of a file deleted or renamed by then, and the inode number may have been
  another file's before. `inode_now` compares the copy with the inode on the volume: `in use, the same file`, `in use by
  another file (generation N: PATH)` (the live file that holds the number now, from the volume's index), `free`, or `no inode there on the volume (its chunk not written in place)`.
  A file of many extents keeps them in a B+tree, whose root is in the inode and whose other blocks are logged on
  their own: they are read from the log's copies as they were by that inode copy's transaction, and from the volume
  only where the log holds none (and only a block with the B+tree magic, the right level and, on v5, this inode as
  its owner). `extents_from` says which. A deleted file's B+tree blocks may never have been written in place, or may
  hold a later file's tree. Attributes kept in blocks of their own are read the same way (`attributes_from`): every
  leaf, with its local values and the remote values' blocks.
- `directory block`: the directory entries found in the logged parts of a directory block, as
  `name -> inode`; a freed entry is marked, and most keep only the low 32 bits of the inode number (`(freed: low 32
  bits)`). One inside a larger free region is marked `(freed)`: it has its whole number, and looks live by itself.
- `extents freed`: an extent free intent, the blocks a transaction was about to free.

For an inode copy of a file no longer there, `blocks_state` says whether its blocks are `free now (they may still have
been overwritten while free, and the file may have been changed after this copy)` (the free space B+tree), `free now, but used
again since: 1 of 3 blocks is an extended attribute's value of inode N`, `free now, but used again later in the log (as metadata:
...)`, or `used again later in the log (inode N, generation G)` by another file. The second is what a version 5 volume's block
says itself: one of an attribute's value, a link's target, a folder or a list of extents has a header with the volume's UUID,
its own place and its inode, and the first two of these never go through the log. Such a row has no hash. `; modified again
after this copy: TIME in the freed inode` follows where the log's freed copy of the inode has a later time than this
one. For the first and the third, `sha256` is of
what the blocks hold now, to the copy's size, unless `--no-hash`: the file's own bytes only if nothing else was written
there, which is less likely where they were metadata since (that may never have been written in place). Blocks another
file had since, or has now, get no hash. The log does not show every such use:
a file made and deleted between two commits leaves nothing in it. A copy is the file as it was then, so a file changed
just before it was deleted can have had more, or other, data than its last copy says. With those limits, a file made
and deleted before its inode was ever written in place, which `xfs-deleted` cannot find, comes back with its name,
size, times and data.

`lsn` is the log's order (`CYCLE:BLOCK`); `state` is `committed` or `not committed`, with `checksum wrong` when a
record's CRC32C does not match. A transaction whose first record was overwritten is skipped: where its items begin is
not known. When the log does not end with an unmount record, the committed transactions from its tail on are `in the
active log: replayed on the next mount`: the volume may not hold them yet, so the log is newer than the volume there, and
[`LABEL@replayed`](#a-volume-with-its-journal-replayed) is the volume with them. One not committed there is `in the active
log: not replayed`. An
external log (`mkfs.xfs -l logdev=`, mounted with `-o logdev=`) is read from the volume of the same disk that
`--log-volume LABEL` names: the device has no superblock, so each record is checked to name this file system's
UUID. Attribute forks whose extents are a B+tree are read as data forks are (on a version 4 volume's 256-byte
inodes, three attribute blocks are enough). Quota items, and quota and realtime blocks, are not read; a note counts
any in the log. Version 4 volumes (`mkfs.xfs -m crc=0`, as
RHEL 7 and older made them) are read as version 5 ones are.

#### What a deleted file's hash proves

The `sha256` of a deleted file (here, in `xfs-deleted` and in [`ext-deleted`](#ext-deleted)) is of what its blocks hold now.
One that is a known file's shows that they hold that file's contents. One that matches nothing does not show that the
deleted file was unknown: the bytes may be another file's, or of an earlier state.

On 200 XFS volumes made for this by Linux (`tests/linuxvm`: small, with much writing and deleting, so not a rate for real
disks), 4,355 contents had only the words "free now". 114 were not the file's last: 98 were another file's bytes, mostly from
files made and deleted between two commits, which the log never held; 16 were an earlier state of the file, changed again in
the commit that deleted it. 20 of the 98 now say so by their blocks' own headers. The log had no sign of the others.

Checked against `xfs_logprint` on logs Linux wrote in a container (`tests/fixtures/make-xfs-log.sh`): every
transaction, item and inode core, and the records before the tail; and on a busy volume whose log had wrapped
(research log 86). B+tree extent lists and attributes (`tests/fixtures/make-xfs-log-forks.sh`): each fork read as the
kind `xfs_logprint` labels it; one- and two-level trees (230 and 11,990 extents) read as `xfs_bmap` gave them before
deletion, the two-level tree's node block only in the log; the deleted files' SHA-256 as before; every attribute as
`getfattr` gave it, in the inode and in attribute blocks. A version 4 volume and an external log on a second
partition, with 400 attributes in an attribute fork B+tree (`tests/fixtures/make-xfs-log-older.sh`): the same
checks, against `xfs_logprint -l` for the external log. On the version 4 log, `xfs_logprint` 6.1 prints some
inode cores with 64-bit extent counters, which version 2 inodes do not have (a directory with 2^48 extents): those
copies are taken as their bytes say.

Columns not named above: `entries_json` (a short-form directory's entries, as JSON).

### ext-deleted

ext2, ext3 and ext4: list deleted inodes, and what the journal still holds about each.

```
cdexp ext-deleted [-v LABEL] [--no-hash] [--after TIME] [--before TIME] [--name GLOB ...] [--journal-volume LABEL]
                  [--exclude GLOB ...] [--no-earlier-files] [--format csv|json] [-o FILE] DISK
```

A row is one file that held an inode number. The journal holds many copies of one inode, and a number is used again
for new files: the copies of one file (the same generation, the number ext4 gives an inode each time it is used for a
new file; the same creation time and type) are one row, which counts them in `file_copies`, while `journal_copies`
counts the copies of the number, whichever file's. `file_key` names the file, to group rows by (across `--name` or
`--uid` runs of one disk): `INODE-GENERATION`, or `INODE-GENERATION-N` (N counts in journal order) where that would name
two files or the generation is 0, `file_key_note` then saying what it cannot tell. Generation 0 (images written by
`mke2fs -d`, `debugfs` and some tools) and ext3, which records no creation time, leave less to tell files apart by: a
copy that is alive after one that was deleted starts another file, but two files that had the number one after another
with no deleted copy between them can be taken for one. An inode's last file comes first, then the earlier ones the
journal still has a copy of (`earlier_file` says so). The summary's `rows` and `files` (distinct `file_key`s, the same:
one row a file) stand beside `inode_numbers`, the numbers they had. In the API: feature `ext-deleted-file-key`.

`--exclude GLOB` (repeatable) leaves out a deleted inode whose folder (`parent_dir`) or likely path matches, any
case, with its earlier files, before any of its data is read: a service's churn, as PostgreSQL's
`/var/lib/postgresql/*/main/pg_stat_tmp*` on the OSDFCon web server, where 15,835 rows were mostly that. A note counts
them (`summary.excluded`). Each inode's row counts the earlier files of its number in `earlier_files_count`;
`--no-earlier-files` leaves those rows out (up to 16 an inode), said in a note. In the API: `exclude` (a glob or a
list) and `earlier_files: false` (feature `ext-deleted-exclude`).

`summary.deleted_again` lists each path more than one of the rows had (`path`, `files`, `uids`, and `listed`: each
one's `inode`, `created`, `deleted` and whether `data_runs` gives its data), most files first, up to 200 paths and the
newest 20 files of each; `deleted_again_paths` counts them all. A program that saves by renaming a new file over the old
deletes the old one, so these are as a rule replacements. On the OSDFCon web server there are six, among them
`/etc/passwd`, `/etc/group` and `/etc/gshadow`, replaced on 2019-10-05 between 11:06 and 11:10. A file with no name left
is not counted. Feature `ext-deleted-again`.

`--uid N` (repeatable) keeps only inodes whose owner is N, before any of their data is read: the web server's
`www-data` (33) without PostgreSQL's churn. A note counts those left out (`summary.other_owner`). In the API: `uid`
(a uid or a list; feature `ext-deleted-uid`).

`deleted` holds a time or nothing. A file deleted while still open is put on the orphan list, where the inode's
deletion-time field links to the next orphan's inode instead: then `deleted` is empty and `orphan_next_inode` holds
that inode number.

`--journal-volume LABEL` names the volume of the same disk that holds an external journal (`mke2fs -O journal_dev`),
checked by its UUID, as for [`ext-journal`](#ext-journal).

Linux sets a deleted file's modification time as it frees its blocks, so what the inode holds is mostly the deletion's.
`modified` is then the file's own, from the journal's last copy of the inode before it, or empty where the journal has
none; `modified_from` says which, and is empty where `modified` is the inode's. `changed` is always the inode's.

`ext-deleted` reads every block group's inode table (skipping groups whose inodes were never used, and the never-used
tail of each table where the volume records it) and lists each inode with a mode and either a deletion time
(`i_dtime`) or no links. Each row has the inode number, `kind`, `permissions`, `uid`, `gid`, `size`, `links`, the
times (`deleted`, `modified`, `changed`, `accessed`, `created`; UTC, with nanoseconds where the inode has the extra
fields), `inode_in_use` (the inode bitmap), and `extents_zeroed`. A small file with inline data keeps it in the inode:
`inline_data` gives it (as text, or `hex:` when it is not ASCII), with its `file_type` and `sha256`. A deleted
symlink's target is `link_target`: a fast symlink's from the inode (or the journal's copy of it), a longer one's from
its block where the journal gives that back and no block is in use again; one with neither says "no target left". On
the OSDFCon 2019 webserver, 2,165 of its 2,739 deleted symlinks name their targets. A file deleted while
still open goes on the orphan list, which links its inodes through `i_dtime`: its `deleted` says so and names the
next orphan's inode instead of a time.

ext4 zeroes a deleted file's extent tree and its size, so the inode alone does not say where the data was. The
journal may: `ext-deleted` then reads the journal (see [`ext-journal`](#ext-journal)) for copies of the inode's
inode-table block and for directory blocks naming it (at most 256 copies and 256 logged entries an inode are read; `names` and `names_now` list at most
16 names, always the likely one; a note names any
inode cut short, and `summary.inodes_cut_short` counts them). `journal_copies` counts the copies, `names` gives every name a
logged directory block holds for the inode (with the directory block, `live` or `slack`, the sequences, and when those copies were committed: the first and last), joined with ` | `. A name can hold ` | ` and parentheses, so
it could pass for another entry there: `names_json` gives the same names as a JSON list of objects (`name`,
`dir_block`, `state`, `sequences`, `likely`), one per name whatever it holds. An inode
number is reused, so a busy one (in `/tmp`) collects the names of several files that held it in turn: they are
listed in journal order. The name live in the last directory copy committed before the inode's deletion time is
marked `[likely its name when deleted]` and given in `likely_name`, but only from a copy committed after the inode's file was made, where the inode records when (a name live before then is an earlier file's of the same inode number: on the OSDFCon 2019 webserver, read 2026-11-04, 58 inodes had been named that way, their names last seen live 18 s to 4 days before their files were made; inode 1177364's `37292.c` became `sh-thd-2797907191`). `likely_seen` gives when the likely name was seen: its copies' first and last commits, beside the inode's own times. The journal's copies of other files that held the same inode number (another generation, or another creation time) are rows of their own after the inode's (up to 16 each), `earlier_file` saying so: each with its own times, size and data (from its latest intact copy; not hashed or typed) and the name live in a copy committed while it held the inode (`likely_basis` `live-while-held`), from its making to its deletion or the next file's making. On the OSDFCon webserver, 284 such files, 104 named: inode 1177364 held `37292.c` from 11:02:18 to 11:23:47, before `sh-thd-2797907191`. More than 16 earlier files of one number: the newest by the journal's order are listed, and a note and `summary.earlier_files_omitted` count the rest. `names_now` (a JSON list of paths) gives the deleted entries left in the slack of the live directories' blocks, on the volume now, that name the inode: such an entry keeps no time, so it may be an earlier file's of the same number, and it does not set `likely_name`; on the OSDFCon webserver it names 10,495 deleted inodes, 10,399 of them with no likely name from the journal. A file made and removed between two commits is
never live in a copy: its name is in a directory's slack only. When that is the only name ever heard for the inode,
and every copy holding it was committed after the deletion (a deleted entry appears once a file is unlinked; one
already deleted before was an earlier file's), it is given as `likely_name` too; an earlier file of the same inode
could still have had it. `likely_from` says which: `live in the last directory copy before its deletion`, or `the
only name heard ...`. Otherwise the inode's creation time decides: its times are its last file's, so a name already
in a copy committed before that file was made is an earlier file's of the same inode number, and the one name first
seen after it was made is its own (`the only name first seen after this inode's file was made`). When every name
heard is older, none is given, and `likely_from` says so. Then `earlier_name` gives the earlier file's name, the
one before this inode's file: live in the last journal copy before this file was made (`earlier_name_basis`
`live-before-reuse`), or with none live, the deleted entry first seen latest before then
(`latest-deleted-entry-before-reuse`), with `earlier_name_seen` its time. On the OSDFCon 2019 webserver, inodes
1177372 and 1177379 (gcc's temporaries) give `ofs-lib.c` and `ofs-lib.so`, the exploit's files, deleted at 11:04:43. Where the journal heard no name at all and one deleted
entry in a live directory's slack names the inode (`names_now`, as `ls` shows it), that name is given, with
`likely_basis` `only-name-in-slack-now` and `parent_dir` its directory: such an entry keeps no time, so an earlier
file of the same inode number could have had it. A row with `names_now` says so in `names_now_basis`. `--name GLOB` (repeatable, any case) keeps only the inodes one of
whose names (`likely_name`, `names`, `names_now`) matches; the scan is the same. For example: on the OSDFCon 2019 webserver, `ofs-lib.c` and
`ofs-lib.so` (the exploit's) are in `names` of inodes that gcc's temporaries reused a minute later. There this names
90 files by the only-name rule (dpkg's `.dpkg-tmp` files, PHP's session files) and 9 by the creation time (gcc's and
MySQL's temporaries): 1,898 of the 1,913 inodes with a name heard; the other 15 say why not. Whenever names are heard and none is given, `likely_from` says why, starting `none:` (with no creation time, as on ext3, it says that too). `likely_basis` gives the rule as a code, strongest first: `live-before-deletion`, `only-name-after-creation`, `only-name-after-deletion` (an earlier file of the same inode could have had that name), or empty when none is given. `names` keeps the first 16 names heard, and always the likely one. `file_type` and `type_mismatch` judge the data against `likely_name`, or the first name heard when there is none. `--after` (inclusive) and `--before` (exclusive) keep inodes by their deletion time, before any of
their data is read; inodes on the orphan list (no deletion time) are left out then, and a note counts what was.
`parent_dir` is the
folder the likely name (or, without one, every name) was in: the directory the journal's copy of that block names
by its `.` entry, else the live directory whose extents hold the block now. A directory deleted since is named from
the journal's `..` entries and the names it had (on the OSDFCon 2019 webserver, 1,374 of 1,799 likely names get one,
many in `/tmp/update-extraction-2fab6b0a/...`, unpacked and removed); a part it cannot place is
`(deleted directory, inode N)`. The
latest copy from an intact transaction that is the same file (the same `i_generation` and type) and still has
extents gives `earlier_size`, `earlier_extents` (`LOGICAL:BLOCK+COUNT`, `u` for uninitialized) and `earlier_from`
(sequence and commit time): the file as of that copy. A change made after it and written in one transaction with the
deletion leaves no copy, and nothing on the volume shows it: on 572 random ext3 and ext4 volumes that Linux wrote,
48 of the rows gave a size the file had had shortly before. `recovery` then checks those blocks against the block bitmap: `recoverable` when none is
in use now, `partly reallocated` or `reallocated` otherwise. A block that is free now can have held another
file's data since: where the journal shows that, `recovery` says `overwritten`, how many blocks and whose they were. The journal's copies of the
block bitmaps show it too, without a name (`another file's, as the journal's block bitmaps show`). A file that got blocks and lost them within one
transaction is in neither, and nothing on the volume tells of it. Where it shows them as
metadata only since, `recovery` says `free now, but used again later in the journal (as metadata: ...)`.
Where deleted inodes still have their lists of blocks (ext2 as older Linux wrote it), the blocks are also compared with those that other
deleted files name, themselves or through a list of blocks (an indirect block) that is free now. Where a file's own list of
blocks is in use again, or another deleted file names it, `recovery` begins `not known to be the file's blocks`, and no hash is given. The same is
so where another deleted file names some of its blocks, and no time tells which file had them last.
A file whose last list of blocks is lost can still have an earlier one: `recovery` then begins `an older state of the
file`, with the size the later copy of its inode gives. With data=journal (or `chattr +j`), the data of a file deleted
soon after it was written is only in the journal: `data_runs` then point at the journal's copies of those blocks, and
`recovery` counts them. Where all of a file's data reads as zeros, `recovery` begins `only zeros` and names
[what can have caused it](#deleted-files-that-read-as-zeros). A recoverable file gets `data_runs` (volume byte
`OFFSET+LENGTH`, as `udf-history` and `fat-orphans` give them, for [`read`](#read)), `file_type`, `type_mismatch` and
`sha256` (`--no-hash` skips reading the data). `sha256` is of what the blocks hold now, with `recovery` saying what is
known of them; it is not given where another file had any of them since, or any is in use now (`data_runs` still are),
unless the journal holds that block's data. Data held in an inode gets `data_runs` too: the ranges of the inode
(or of the journal's copy of it) that hold it, unless that journal is on another volume. When some of the blocks are
in use now, `held_now_by` names the live file or folder that holds the first of them: what is read there is that
file's data. It is empty when the volume is not indexed, or no indexed file holds the block (feature
`ext-deleted-holder`). Nothing is extracted. An inode whose extents were not zeroed (debugfs
`rm` leaves them, and so did older Linux on ext2) is checked the same way from the inode itself. Two such inodes can name
the same blocks: the file deleted first is then `overwritten`, with the other inode's number and deletion time, and where the
times do not tell which file had the blocks last, both rows say so. Blocks in use now are hashed for one kind of file only:
one deleted while open (on the orphan list, its inode in use too), where the volume's index shows that no live file has any of
them (every live file's and folder's place must be known) and no other deleted inode names them. Where that cannot be shown, `recovery` says `not hashed`. Only blocks named in the inode itself are compared,
not those named through an indirect block or a node of an extent tree.

The limits are real ones. The journal is a ring of a few thousand blocks (128 MiB on most volumes), and holds only
the last transactions: on a busy system the deletion is often all that is left, and the copy before it was
overwritten long ago. A block is free once the file is deleted, and can be reused at once, so `recoverable` means
"not allocated now", not "unchanged": the `sha256` is of what is there now. A deleted name lingers in a directory
block's slack only until an entry is written over it. A journal on another device is read only when its volume is
named with `--journal-volume`; otherwise a note gives its UUID.

```sh
cdexp ext-deleted webserver -v lvm:VulnOSv2-vg/root
cdexp ext-deleted webserver -v lvm:VulnOSv2-vg/root --format json -o deleted.jsonl
```

Columns not named above: `unread_bytes` (how many of the file's bytes are not read: no block address for them).

### ext-journal

ext3 and ext4: list the jbd2 journal's transactions and the file-system blocks each one logged.

```
cdexp ext-journal [-v LABEL] [--journal-volume LABEL] [--format csv|json] [-o FILE] DISK
```

Every block of the journal is read for a jbd2 header, and the blocks are grouped into transactions by sequence
number, oldest first (counted from the log's start, so a sequence that wrapped past 2^32 still sorts after those
before it). One row per logged block: `sequence`, `committed` (the commit block's time, UTC), `state`,
`journal_block`, `block` (the file-system block) and `block_type`, told from the group descriptors and the block's
contents: `superblock`, `group descriptors`, `block bitmap`, `inode bitmap`, `inode table`, `directory`,
`extent tree block`, `xattr block`, or `other (data, indirect block or unrecognised)`.

- An `inode table` row gives the `inodes` the block holds and, in `changes`, every field of each inode that differs
  between the journal's copy and the volume now: `size 5120 -> 0; links 1 -> 0; dtime - -> 2019-10-...; extents
  0:34816+2 -> none`. That is how a deleted file's earlier size, times and blocks come back.
- A `directory` row lists its `entries` as `name -> inode (state)`: `live, still` (in the block now too),
  `live then, gone now`, or `deleted (in slack)` (an entry left in the slack of the entry before it, where a deleted
  name stays until it is overwritten). `entries_changed` keeps only those that are not `live, still`: what that
  copy of the block held differently from the volume now.
- `changes` and `entries` are joined with ` | `, which a name can hold; `changes_json` (`[{"inode", "generation", "changes": [...]}]`: the generation is the copy's, so which file of that
  number it is)
  and `entries_json` (`[{"name", "inode", "state"}]`) give the same as JSON lists, one item each whatever a name holds.
- Revoke records (`revoked`: earlier copies of that block are not replayed) are parsed too, which dissect.extfs skips.
- Volumes with `meta_bg` (as resize2fs leaves a volume grown past its reserved descriptor blocks) are read with each metadata group's own descriptors, which dissect.extfs does not find (`cdexp/extfix.py`): every command, not only these.
- Directories are read block by block by our own code (`cdexp/extfix.py`), with folders and files kept in their own inode (`inline_data`). A damaged block costs only what it held, and the folder is named among those not read whole.
  A file or folder whose inode holds only zeros, or whose group of inodes has a descriptor of zeros, is listed by its name and type with a note, and is among the
  index's problems. Its size, times and contents are not known, so `cat`, `cp` and the hashes refuse it.
- An external journal (on another device: `mke2fs -O journal_dev`, the volume holding only its UUID) is read from the volume of the same disk named with `--journal-volume LABEL` (API `journal_volume`), on `ext-deleted` and `ext-journal`, after checking that its UUID is the one the file system names. Its jbd2 superblock is in the block after its own ext superblock, and its block numbers are the device's, as the kernel reads them. Without the option, a note says the journal is on another device and gives its UUID.

`state` is `intact` when the commit block was found and no other transaction's block lies between the descriptor and
the commit; otherwise `incomplete or partly overwritten`, and `ext-deleted` does not use its copies. When the volume
was not unmounted cleanly, the transactions from the log's start on are `in the log: replayed on the next mount`:
their blocks may not all have been written to the volume yet, and where one was not, its copy is newer than the
volume and `changes` read the other way round. Checksums are not verified.

The journal is a ring: it keeps only the last transactions (a few minutes to days of metadata changes, depending on
the load), and with the default `data=ordered` it logs metadata only, never file contents.

```sh
cdexp ext-journal webserver -v lvm:VulnOSv2-vg/root
```

### mlog

ReFS 3.x only. List ReFS's metadata log (MLog) as a timeline of name operations: creates, renames, moves,
hard links and deletes (`cdexp/refs/mlog.py`). ReFS 1.x has no metadata log (a 1.2 volume's blocks are all
accounted for without one); on 1.x, `mlog` says so, and `journal` reads the change journal.

```
cdexp mlog [-v LABEL] [--format csv|json|bodyfile] [-o FILE] DISK
```

ReFS logs every metadata change as redo operations (insert, delete and update a row; destroy a table;
re-key a table). `mlog` decodes them and groups each transaction into what happened: a name inserted is a
create (or a hard link, when the file already had a name); a name removed with the file's own table destroyed
is a delete (a directory: its name removed and not given back); a name removed and inserted again, or a table
re-keyed under a new name, is a rename (same directory) or a move. The log is on by default (the change
journal is not), so it can show what the journal cannot; it is circular, so it holds the most recent
operations only.

The log's pages are found by reading the whole volume, in 4 MiB pieces. A piece the image never stored (a VHD
or VHDX block never written, a hole of a sparse local file) reads as zeros and holds no page, so it is not
read: the empty 50 GiB Dev Drive fixture stores 303 MiB.

| Column | Meaning |
|---|---|
| `lsn` | the log sequence number of the transaction (the order of events) |
| `action` | `create`, `hard link`, `rename`, `move`, `delete`, or `name removed` (a name gone with no sign of what happened to the file) |
| `path`, `old_path` | the name, and for a rename, move or hard link the old (or first) name |
| `file`, `kind` | the file ID (`0xDIRECTORY:0xFILE`) when the record carries it, and file or dir |
| `size` | ReFS 3.14 and later: a file's latest size the log records (a row update of its data stream) |
| `created` ... `accessed` | the times in the logged record, when it carries them (creates, moves) |
| `opcodes` | the redo operations in the transaction |
| `in_checkpoint` | `no` when the transaction was logged after the checkpoint the volume is read from |

**Changes only in the log.** ReFS writes a checkpoint now and then; between checkpoints, changes are in the
log only, and Windows replays them when it next mounts the volume. A volume taken while in use, or detached
without a final checkpoint, can have its newest changes in the log alone: the tree Cloud Disk Explorer (or
any reader that does not replay the log) shows does not have them. `mlog` marks those transactions
`in_checkpoint = no` and says how many there are. Example: a Dev Drive in a VHDX, detached right after a
file was written, browsed as an empty volume while `mlog` listed the file's create and its size, 22 bytes
(`tests/test_refs_efs.py`). The log holds such a file's name, times and size, not its data: that file's 22 bytes
are in no logged entry, nor in any cluster the entries name, so a log-only file's contents cannot be recovered
from the log.

The index lists those names too, under `/$LogOnly`, at the paths the log gives them once its creates, renames,
moves and deletes are applied in order, with the times and (3.14) size it logs: `ls`, `find`, `timeline` and the
GUI show them; reading one says it is only in the metadata log and the log holds no data. On the Dev Drive above:
`/$LogOnly/dev.txt` (22 bytes) and `/$LogOnly/System Volume Information/WPSettings.dat`. A volume with a root folder
of that name keeps it, and the log's names go under `/$LogOnly (2)` beside it.

On the three ReFS 3.x test volumes (Windows Server 2019, 2022 and 2025), every create the change journal recorded,
every delete, rename and move Windows made, and the hard link are in the timeline; it also has the creations
from before the journal was turned on (`System Volume Information`, ReFS's metadata files).

### index-slack

Recover entries for deleted, renamed and moved files from the slack of directory indexes.

```
cdexp index-slack [-v LABEL] [--all] [--old-pages] [--extract DIR] [--format csv|json|bodyfile] [-o FILE]
                  DISK [PATH]
```

On ReFS, see [On ReFS](#index-slack-on-refs) below.

A directory's `$I30` index is a B-tree of 4 KiB INDX blocks of entries, each holding a copy of the
file's `$FILE_NAME` attribute: name, parent, four times, sizes and flags. When an entry is removed,
NTFS moves the entries after it down and lowers the block's used length; the bytes past the new end
keep the old entries until something overwrites them, and blocks the index no longer uses keep all
theirs. `index-slack` scans `PATH` and every directory below it (default `/`) and reports what it
finds there.

Each entry gets a status from the file's MFT record now:

| Status | Meaning |
|---|---|
| `deleted` | The file's MFT record is free |
| `deleted, record reused` | The record now holds another file (its sequence number moved on) |
| `not known (the file's record was not read)` | The disk's source did not give the file's MFT record: whether it is deleted, renamed or moved is not known. A directory whose index was not given is named in a note |
| `renamed or moved` | The same file exists under another name or in another directory; `now` gives its path |
| `deleted or renamed (file reference overwritten)` | The entry's header is gone (removing entries moves the end-of-block entry over the first stale one), so the file can't be identified, and the directory has no entry with that name now |
| `earlier entry, name still in use` | As above, but the directory has an entry with that name: a stale copy whose times changed, or a file deleted and made again under that name. Shown with `--all` |
| `stale copy`, `stale copy (times since changed)` | A copy of an entry the directory still has, with the same or with earlier times. Shown with `--all` |

CSV columns: `path`, `status`, `now`, `file` (segment-sequence, when known), the four `$FILE_NAME`
times (`created`, `modified`, `changed`, `accessed`), `size`, `allocated`, `namespace` (`WIN32`,
`DOS`, `WIN32_AND_DOS` or `POSIX`), `directory_ref`, and where the entry was found (`vcn`, `offset`,
`free_block`, and `copies` for an entry found more than once). `bodyfile` uses the `$FILE_NAME` times.

On a clean Windows Server 2019 system volume, the 30,321 directories held 67,547 entries in slack,
and 215 were shown by default. Every long name among those created while the change journal reached
back (41) was confirmed deleted or renamed at that path by the journal. 8.3 names (`DOS`) are not in
the journal; they are the short names of the same files. A scan of a whole system volume reads the
same `$I30` blocks as `check-times`: about 110 s from outside Azure.

```sh
cdexp index-slack web01 /Users -o slack.csv
cdexp index-slack web01 --format bodyfile >> timeline.body
```

#### index-slack on ReFS

A ReFS directory is a B+ tree of pages. Two places keep entries that are gone from it
(`cdexp/refs/history.py`):

- **Node slack** (always read): a directory page keeps rows that are no longer in its key index, also past
  its data-area end, which deleting the last rows moves back over them. Windows
  truncates a file before deleting it, so the copy left there usually has the name, times and size but not
  where the data was; small files whose data is inline in the record come back whole. On ReFS 1.x the
  truncation leaves the data's runs in the slack of the record's data attribute, and the directory entry keeps
  the size: the file is rebuilt from those (`data_runs` says `rebuilt from slack`) when the runs start at the
  file's first block, follow one another without a gap, and cover the size with no run to spare. This brought
  back every deleted file on the Server 2012 R2 test volume and `DeletedFile.txt` on both of Nordvik et al.'s
  ReFS 1.2 images from node slack alone.
- **Old pages** (`--old-pages`; **reads every cluster of the volume**): ReFS writes a changed page to a new
  place and leaves the old one until the space is reused. Old copies of directory tables still hold files as
  they were before the deletion, with their extents, and the contents of deleted directories. On the four test
  volumes (ReFS 1.2 from Windows Server 2012 R2, with 64 KiB clusters; ReFS 3.4, 3.7 and 3.14 from Server 2019,
  2022 and 2025) this recovered every deleted file byte for byte. On a 64 KiB-cluster Server 2025 volume that is
  not among the test fixtures, two files did not come back: their old page had been reused. A page that looks
  like a directory table but lies inside a live file's data is that file's content, not an old copy: it is
  skipped, and a note gives the count.

| Column | Meaning |
|---|---|
| `status` | `deleted` (the file ID has no live name), `renamed`, `moved` (with its current path in `now`), or `stale copy` (with `--all`) |
| `file` | the file ID (`0xDIRECTORY:0xFILE`) |
| `source` | `node slack` or `old page` |
| `page_cluster`, `page_clock` | where the copy was found (physical cluster in the volume) and the clock it was written at; of several copies, the newest that still has the file's data is shown |
| `copies` | how many copies of this name and file ID were found |
| `recovered`, `sha256` | for deleted files: whether the data could be read back, and its SHA-256. A copy whose size or runs do not fit in the volume is listed, not recovered |
| `data_runs` | for recovered files: `record` (the copy says where the data is), `rebuilt from slack` (ReFS 1.x: the runs from the slack of the truncated data attribute, the size from the directory entry) or `rebuilt from the record's extents` (ReFS 3.x: the stream truncated to 0 bytes, its extents still in the record, the size from the directory entry) |

`--extract DIR` writes the recovered deleted files under `DIR` (at their old paths, with the same safe names as
`cp`, never over an existing file) with a manifest, `cdexp-recovered.csv`. If that name is taken (by an earlier
run, or by a recovered file of that name), the manifest is `cdexp-recovered-2.csv`, `-3`, and so on. A
recovered file's clusters may have been reused since it was deleted, so check its hash against another record
of the file before relying on it.

The index (`ls`, the GUI) lists the deleted entries found in node slack, struck through; `cat` reads one when
its record still holds the data, or the data was rebuilt (`stat` then shows a `data` line saying so): Windows
truncates a file before deleting it, on ReFS 1.x and on 3.x (seen on 3.14), so a deleted record's data stream says
0 bytes; on 1.x the runs are rebuilt from the slack of the data attribute, on 3.x from the extents the record still
holds, the size in both from the directory entry,
and otherwise says that `index-slack --old-pages` may find an older copy.

### check-disk

List what was written outside every partition, name the structures that explain it, and report the rest.
No file system tool looks there, so it can hide data.

```
cdexp check-disk [--json] [--extract DIR [--extract-all]] DISK
```

On an Azure disk the written regions come from Get Page Ranges, so the rest of the disk is never read; in a VMDK,
qcow2 or VDI image they come from the image's own allocation tables (grains, clusters or blocks it stores, with its
parent's or backing file's where a snapshot leaves them; `written ranges from: the image's allocation tables`); on
a raw image, or one over a raw backing file, the unpartitioned space is scanned for non-zero sectors. Google Cloud
does not say which parts of a disk were written, so a disk read from it is scanned too, and `written ranges from`
says why. Each region gets a name:

| Name | What it is |
|---|---|
| MBR, protective MBR, GPT header and entries, backup GPT, VHD footer | The partition tables and the VHD footer. Only a GPT copy whose CRC-32s hold says how long its entries are (over the usual 16 KiB is said); a damaged one gets no more than the usual array |
| `unexplained: data in a GPT's unused entries`, `unexplained: data after the end of a GPT header` | Bytes no GPT keeps there, whatever its checksums say: a deleted entry's remains, or data put there |
| NTFS backup boot sector of volume N | Just past an NTFS partition (extended Azure volumes) |
| The sector after BitLocker volume N | That volume's backup boot sector, encrypted with it |
| Stale VHD footer, stale GPT header, its partition entries | Left at an earlier end of a disk that was resized (all three Azure Windows OS disks tested) |
| A 16-byte identifier at 64 KiB | On Azure disks made from most marketplace images, Windows and Linux (not Debian 12, AlmaLinux 9 or Azure Linux 3); one value for a group of images; undocumented |
| VhdePref data (`Pref` and `ferP` headers) | Written by the Azure platform: at 128 KiB on Linux images, after the stale footer on resized Windows OS disks; undocumented. A list of the blocks the image reads while booting, which the Azure host fetches ahead of a new VM ([finding](../findings/azure-undocumented-disk-structures.md)). A `ferP` record list covers only its records that are extents of this disk (and at most 2 MiB), not the rest of the run |
| Mirror copies differ | A Storage Spaces mirror whose copies disagree in that range (`#NAME,copy=N` reads each). This range and a stripe that does not match its parity lie inside the space, so each also gets `files`: for each indexed volume it overlaps, the files whose data is there (as `check-image` names them), or `not indexed` |
| GRUB boot loader | GRUB's core.img before the first partition (BIOS Linux disks): as many sectors as the block list in its first sector names, or a sector that contains `GRUB` |
| Boot sector of a file system the partition table does not list | A FAT12/16/32, exFAT or NTFS boot sector (55 AA and a plausible parameter block): an earlier format of the disk, or a hidden volume. It names the `-v at:OFFSET:SIZE` label that opens it and the partitions it overlaps, and a note repeats it. For each partition it overlaps it says which came first: `earlier than partition N` when the partition starts inside one of its structures (its FATs, say) and the partition's first sector does not read as that structure, so the partition was written over it; otherwise `likely earlier`, since only the partition table speaks for the partition, and an edit of the table can change that. The JSON's `file systems not listed` rows carry it as `later`: `{"partition", "earlier": true or null, "evidence"}`. What its fields place is named after it: a FAT32's FSInfo, boot code and backup boot sectors, the FATs (FAT12/16: and the root directory), exFAT's boot and backup boot regions and FAT, NTFS's backup boot sector. A backup whose main boot sector is gone is told by its hidden-sectors field (its volume's place on the disk); one of a listed volume, past its end, means the partition is smaller than its file system. On CFReDS's Data Leakage rm#2, a FAT32 over the whole stick at 16384, under the partition made later at 64 KiB (`earlier than partition 0`: the partition starts inside its FATs): its root directory was in that partition, so little of it remains |
| Fill (still unexplained) | Sectors each holding one short byte pattern repeated (1 to 16 bytes), as fill and wipe tools write: `unexplained: each sector one short byte pattern repeated`, or `unexplained: FF bytes repeated` (erased flash, or a wipe). Different patterns are named alike, so a run filled in turn is one region (rm#2's 1 MiB at 2002255872 alternates `cc 33` and `c3` sectors). They stay findings, flagged and extracted with the rest: up to 16 bytes a sector can still carry data, and which tool wrote one is not known. `fill_pattern` gives the first sector's repeated unit (`cc 33`) and, where it is one, the single-byte pass of Gutmann's method that writes the same bytes (`same_bytes_as`): the same bytes, not an attribution, since one byte repeated is a common fill. A pattern on no such pass is said to match none. It also gives every sector's: `by_sector` (each repeated unit, how many sectors, the first one's offset), `other_units_sectors` (of units past the first 16), `runs` (the first 16 runs of one unit, in order) and `runs_total`; the text output says the same in a line under the region |
| Written, all zeros | Written but empty |
| `not readable: REASON` | A part of the image that cannot be read (see [Parts of the image that cannot be read](#parts-of-the-image-that-cannot-be-read)), marked `!`: what it holds is not known. It is counted neither as written nor as zeros, and is not extracted |
| **unexplained** | Anything else with data: a finding, marked `!`, with its first bytes |

A region that lies in a FAT or exFAT file system found outside the partition table (a reformatted disk's earlier
one) has `placed`: that file system's offset, the region's bytes within its `-v at:` volume, and the areas they are in
(reserved sectors, FATs, root directory, clusters N to M, or past its last cluster). It is by that boot sector's
fields, so it assumes they describe what was there, and does not show whether the bytes are that file system's or
were written over it since.

Where part of the space cannot be read, the rest is checked, and the report says how many bytes were not read (`not
readable`, and `not readable in a volume` for a volume's first sector or sector 0, by which a backup boot sector or the
partition table is known). Data next to such a row may be `unexplained` only because the start of its structure was
lost. Past the first MiB of one damaged area, three sectors of each further MiB are tried; when none can be read, the
whole MiB counts as not readable. Of a split set read only to its missing part, `incomplete` says which part is missing:
the disk goes on past what was checked.

Of a VMDK that keeps the map of its grains twice (VMware's and qemu's sparse ones do), `grain tables` says whether the two
copies agree, and how many grains only one of them has. Every command reads by the first copy. Where a sector of it cannot be
read, holds only zeros or names a place past the file's end, and the second copy has something better there, the second is
used, and a warning says so: other programs can show zeros there.

A name covers only the sectors of the structure its marker starts, never the rest of a written run; large
runs are read in pieces. A name is a reading of the contents, so data disguised as one of these structures
would get its name:
every region is listed with its offset and size, and `--extract-all` exports them all, not only the
unexplained ones (`--extract`). Every file gets its MD5 and SHA-256.

```
$ cdexp check-disk web01
partitions: 4
gpt: True
written ranges from: Get Page Ranges
...
unexplained: 0 region(s), 0 bytes
                 0 +512              12 non-zero  MBR (protective MBR on a GPT disk)
             65536 +512              16 non-zero  a 16-byte identifier at 64 KiB (on every Azure disk tested, ...)
      136365211648 +512              58 non-zero  stale VHD footer for a 127.000 GiB disk (creator 'wa') ...
```

On seven test disks, one region was unexplained: a random-looking sector just past the only partition of
an Azure Disk Encryption Linux data disk.

### check-image

Check an EnCase (E01) image whole: read every chunk, check its checksum, and compare the MD5 and SHA-1 of
the media with the ones stored when the image was made. For an AFF image: every page is decompressed, and the MD5,
SHA-1 and SHA-256 are compared with the stored ones; a page the file does not hold is a finding.

For a DMG, `check-image` checks what `hdiutil verify` checks, on any system, and the data fork too: every chunk is decompressed, and the
CRC-32 of each partition's data is compared with the one stored with its chunk table, the CRC-32 of those with the one in
the image's trailer (`master checksum`), and the data fork's where one is stored (`data fork checksum`; `hdiutil create`
stores none, and `hdiutil verify` does not compare it). A chunk that does not decompress is a finding with its place, and the files whose data is there; so is a
partition whose data differs from its checksum. `bytes marked ignored` counts what hdiutil left out when it made the image
(free space): it reads as zeros and is in no checksum. A CRC-32 shows damage. It does not show that nobody changed the
image, because anybody can compute it again. A DMG has no checksum for a chunk, so there is no `--sample`.

```
cdexp check-image [--json] [--sample PERCENT [--seed N] [--resume]] DISK
```

Without `--sample`, this reads the whole image (from a URL, every segment file is downloaded). Other
sources stop with `check-image checks EnCase (E01), AFF and AFF4 images, and DMGs; this source is not one`. The report gives the
image, its segment files and media, the case details, the number of chunks checked and damaged, the MD5
and SHA-1 computed from the chunks, and for each whether it `matches`, `DIFFERS (stored ...)` or is `not
stored in the image`. It gives the media's SHA-256 and SHA-384 too, from the same read: E01 stores neither, so
they are not checked against anything, but a legacy image (verified by the collision-broken MD5 and SHA-1 stored at
acquisition) gains modern hashes to keep with the case. An AFF image's report gives its SHA-384 the same way. Then
the findings, each with its offset and length on the disk, marked `!`:

| Finding | Meaning |
|---|---|
| `damaged chunk: ...` | The chunk failed its Adler-32 or zlib check, or could not be read. It is hashed as zeros, so the hashes will not match either |
| `sectors N-M could not be read when the image was made (stored as zeros)` | The acquisition's error list (`error2`) |
| `the MD5 (SHA-1) of the media differs from the one stored at acquisition` | The image is not the one that was hashed when it was made |
| `N chunk table(s) failed their checksum; their table2 copy was used` | The data read through the copies; the tables themselves are damaged |

`--json` gives one object: the report's lines as keys, **some with spaces in them**, and `findings`, each
`{"offset", "length", "what", "finding", "files"}`. For an E01: `image`, `segments`, `media`, `set GUID`, the case
details as the image stores them (examiner, case number, notes and the like, by their own names), `chunks checked`,
`damaged chunks`, `md5` and `md5 check`, `sha1` and `sha1 check`, `sha256`, `sha384`, `modern hashes` (what the two
mean) and `verified` (true only with no damage, no repaired table, no hash that differs, and a stored MD5 or SHA-1 to
check). For an AFF: `image`, `pages checked`, `damaged pages`, `pages not in the file`, each hash computed and its
`... check`, and `verified`. For an AFF4: `image`, `chunks checked`, `damaged chunks`, `bytes not read at
acquisition`, the hashes computed and each stored one's `... check` (by stream), `stored hashes`, `seconds` and
`verified`.

Under each damaged chunk or unreadable sector range, `files:` names what was there, per volume it falls in: the files
whose data overlaps it ([`owner`](#owner) answers the same for one offset), deleted ones marked, and on UDF the files
only earlier versions of the directories still name ([`udf-history`](#udf-history)). When none is there it says what
was checked: on UDF, `no indexed file's data, and none of the N files earlier directory versions name`; on FAT, that
files in orphaned directories ([`fat-orphans`](#fat-orphans)) were not checked. A volume not yet indexed says so
(`check-image` does not index volumes itself); a range outside every volume is in partition gaps or tables.

```
$ cdexp check-image case.E01
image: EnCase image (EWF-E01, 2 segment files; fixed disk; case number 'case42'; ...)
segments: 2
media: 1474560 bytes, 2880 sectors of 512 bytes, 45 chunks of 32768 bytes
case number: case42
...
chunks checked: 45
damaged chunks: 0
md5: 2977cd96072cf82fe994b925482c9bac
md5 check: matches
sha1: 38113675d5e34de71ab260834409bd7d8deba018
sha1 check: matches
verified: True
```

`verified` is `True` only when no chunk is damaged, no table needed its copy, no stored hash differs, and
the image stores at least one hash to compare. Otherwise, after the report, the command stops with
`check-image: the image did not verify (see above)` and exit status 1. Sectors not read at acquisition are
reported but do not fail the check: the stored hashes were computed with those zeros. `--json` prints the
same report as one JSON object, its findings in a `findings` list.

#### A sample of the chunks: `--sample`

`--sample 5` checks the checksums of 5% of the chunks and reads no others. **It verifies nothing about the image as
a whole**: no MD5, SHA-1 or other hash of the media is computed or compared, the report's first line begins `A SAMPLE,
NOT A VERIFICATION`, says how many of how many chunks were read and how many were not, and `verified` is always
`False`. A chunk that was not read may be damaged. A chunk's Adler-32 finds accidental damage; it is no proof against
a deliberate change. `--sample 100` reads every chunk's checksum and still computes no hash.

| Image | What can be sampled |
|---|---|
| E01, Ex01 | Every chunk with a checksum: all of an E01's; of an Ex01's, not those stored uncompressed without one, or filled from a pattern in the table |
| AFF4 | Chunks with a block hash stored (hash-based imaging). The stored hashes of those hashes are not checked in a sample. Without block hashes the sample is refused |
| AFF | Refused: cdexp checks it only whole |

The chunks are spread over the image: it is cut into as many equal stretches as there are chunks to read, and SHA-256
of the seed and the stretch's number picks one in each. The seed is random and reported; `--seed N` with the same
share reads the same chunks again. Unread sectors and repaired tables recorded in the image are listed as in the full
check. The command ends with exit status 1 (`the sample found damage`) when a chunk read is damaged or a table needed
its copy; status 0 means only that the chunks read showed none.

**What it saves.** Time and, on a cloud disk, download. Opening the image (segment headers and chunk tables) costs the
same. A remote source is fetched in pages larger than a small chunk, so a sample downloads more than its share: from a
400 MiB test image served over HTTP (an E01 of 178 MiB), `--sample 1` fetched 10 MB and `--sample 10` 66 MB.

**Interrupted runs: `--resume`.** While a sample runs, its progress is kept in the cache (`check-image/` there),
saved every 5 seconds and on Ctrl-C or a cancel. The same command with `--resume` goes on where it stopped: the same
seed, the damage already found, and only the chunks not yet read (chunks read before are not read again, and the
report says how many they were). It is refused when the image has changed (its size, stored hashes, chunk tables, or
a segment file's size and time; a remote source's ETag), when another share or seed is given, and for a remote source
without a strong ETag, where a change could not be seen. A file rewritten in place with its size and time put back is
not noticed. Without `--resume` a new sample starts. The progress is removed when the sample is complete.

The whole-image check cannot be resumed: a hash computed half way cannot be saved and continued.

```
$ cdexp check-image --sample 20 --seed 7 case.E01
result: A SAMPLE, NOT A VERIFICATION: 9 of 45 chunk checksums read, 0 damaged; 36 not checked; no whole-image hash was computed or compared, so this image is NOT verified
...
whole-image hash: NOT verified (MD5): run without --sample
verified: False
```

### check-times

Cross-check NTFS timestamps against three records that NTFS keeps in step with the MFT. A tool that
writes the MFT directly, such as SetMace, changes `$STANDARD_INFORMATION` and `$FILE_NAME` without
updating them; timestomping through the Windows API (`SetFileTime`) updates them as NTFS itself does,
so it is not reported here (`find --with truncated-times` and the time pattern cover that).

On other file systems it checks what those keep. On APFS, each entry's times against each other and against when it
was added to its folder (`apfs-order`, `apfs-added`). On FAT and exFAT, each entry whose accessed time is earlier than
its created time (`fat-order`, `exfat-order`): a copy sets the access time, so one before the creation was carried
over by a tool, set by hand, or a clock changed. It is compared at the access time's resolution (a day on FAT, 2 s on
exFAT, whose created time has hundredths) and only on one clock (exFAT times with a UTC offset and without are not
compared). This is the flag `stat` and the entry's `times` give, listed for the whole volume, deleted entries too,
from the index alone. `--only`, `--history` and `--also` are NTFS's.

```
cdexp check-times [-v LABEL] [--only mftmirr|i30|records|usn|logfile|history ...] [--json]
                  [--history] [--also SOURCE[:VOLUME] ...] DISK [PATH]
```

| Option | Meaning |
|---|---|
| `PATH` | Check this directory and everything under it (default `/`) |
| `--only CHECK` | Run only this check; repeat for several |
| `--json` | Print the coverage and findings as JSON |
| `--history` | Also use older copies of the volume: every Volume Shadow Copy of it, and the `--also` sources (see below) |
| `--also SOURCE[:VOLUME]` | An older snapshot of the same disk: a saved name, URL or image path, with the volume label (default: the same label). Accepted only if its NTFS volume serial number matches. Repeatable |

| Check | Compares | Reported when | Clean volumes |
|---|---|---|---|
| `mftmirr` | The first four MFT records with their copies in `$MFTMirr` (a few KiB; also done at every index build) | A record differs; the finding says which copy is intact | 0 |
| `i30` | Each file's `$SI` created and modified times with the copies in its directory's `$I30` index entry, which NTFS updates together | The created time differs (`inconsistent`); the modified time is more than a minute behind the entry (`note`) | 0 of 163,000-250,000 entries |
| `records` | The MFT records alone, with no log: each file's eight `$SI` and `$FILE_NAME` times. NTFS writes `$FILE_NAME`'s from the clock, to 100 ns | All eight are at whole seconds (`note`): written directly, as SetMace does, or extracted with whole-second times and then renamed or moved, which copies `$SI` to `$FILE_NAME` | 0 of 80,091 files (a Windows 7 system volume) |
| `usn` | `$SI` created with the time of the file's `FILE_CREATE` record in `$Extend/$UsnJrnl:$J` | Later than the record; or more than a minute earlier with no `BASIC_INFO_CHANGE` record (an API time change) and no file-name tunneling (a name freed in the same directory within 15 s) to explain it | 0 |
| `logfile` | `$SI` created with the value NTFS logged in `$LogFile` when it created the record's current instance, plus later logged changes | They differ and the journal shows neither an API change nor tunneling | 0 |

The check is optional because it reads every directory's `$I30` index buffers, the 64 MiB `$LogFile`
and the allocated part of the journal: 110-185 MiB on a Windows Server system volume, about a minute
from outside Azure (20 s once cached). Each check prints its coverage. Where the change journal or the `$LogFile` was not read, or the log not whole, a note
says so: no finding is then no proof. Where the image's acquisition could not read all of the change journal, or of an older copy's that is
used with it, a finding that rests on a missing `BASIC_INFO_CHANGE` record is a `note`, not `inconsistent`: that record can be in the lost part.
So is one of `logfile` where there is no change journal, or it does not reach back to the file's creation: NTFS does not log every change made
through Windows' API.
The journal and the log only
reach back so far (on the test volumes, days to weeks of journal and the last hours of log), so a file
changed earlier is checked by `i30` alone. MFT records that are damaged in an older copy are counted, not compared. A file whose times were also changed through the API is
excused by `usn` and `logfile`, since that change explains a difference; `i30` still checks it.

When neither the journal nor the log is left to compare with (no journal records, and no logged creation of any
file checked), the result says so in a note and points at `find --with truncated-times`: times changed through
`SetFileTime` then leave only their own form. Times before the volume's own creation are not reported: Windows setup
and copies keep files' times, so on one Windows 7 system volume 78,559 of 80,101 files had one.

```
$ cdexp check-times web01
mftmirr: records compared 4
i30: directories 30321; entries checked 250131; unreadable directories 0
usn: journal records 234209; files created in the journal window 2545; journal window ...
logfile: log records 209298; files whose creation the log still holds 1614
1 finding(s):
[i30] inconsistent: /Users/alice/Downloads/invoice.exe  @118804
    $SI created 2011-05-02T07:06:40.0000000Z, but the entry 'invoice.exe' in its directory's $I30 index
    still says 2026-10-12T20:40:00.0973652Z. NTFS updates both together, so $SI was changed outside NTFS
    (a direct MFT write such as SetMace)
```

**Older copies (`--history`).** The live journal and log are circular, so they forget. A shadow copy,
or an older Azure snapshot of the same disk, keeps the journal and log as they were when it was
taken. With `--history`:

- The journals of all copies are stitched by journal ID and USN (a USN is the record's offset in the
  journal and only grows), and the logs by LSN. Each copy's window is printed (`copy ...` lines).
- A gap between copies (records lost between them) and a journal whose ID changed (it was deleted and
  recreated, for example with `fsutil usn deletejournal`) are reported as notes.
- The `usn` and `logfile` checks use the stitched records, but only from the newest gap onwards: a
  gap could hide the record that excuses a difference.
- A fourth check, `history`, compares each file's `$SI` created time in every older copy with today's
  (same MFT record and sequence number). A creation time changes only through the API, which the
  journal records, or through a direct MFT write. If the stitched journal covers everything since the
  copy and holds no `BASIC_INFO_CHANGE` record for the file, the change is reported as
  `inconsistent`; if the journal doesn't reach back that far, as a `note`.

Each copy adds its MFT, journal and log to what is read: another 100-200 MiB per copy on a Windows
Server system volume, much less for shadow copies, which share unchanged blocks with the live volume.

```sh
cdexp check-times web01 --history                       # every shadow copy of the volume
cdexp check-times web01 --history --also web01-march    # plus an older snapshot of the same disk
```

See [findings/ntfs-timestamps-on-real-systems.md](../findings/ntfs-timestamps-on-real-systems.md) for
the measurements behind each rule.

### timeline

Write a [Sleuth Kit bodyfile](https://wiki.sleuthkit.org/Body-file/) of every indexed
entry, for `mactime`, Timesketch, or similar tools.

```
cdexp timeline [-v LABEL] [-o OUTPUT] [--no-deleted] [--fractions] [--clock-corrected] DISK
```

| Option | Meaning |
|---|---|
| `-o`, `--output OUTPUT` | Write to this file instead of stdout |
| `--no-deleted` | Leave out deleted entries |
| `--fractions` | Write fractions of a second where a time has them (`1427213267.657431`): NTFS keeps 100 ns, FAT's creation times 10 ms. Without it, whole seconds, as the Sleuth Kit's `fls` writes them; `mactime` 4.x reads both. |

Each line is `MD5|NAME|INODE|MODE|UID|GID|SIZE|ATIME|MTIME|CTIME|CRTIME`:

| Field | Value |
|---|---|
| `MD5` | Always `0` |
| `NAME` | The path, with control characters escaped (`\xNN`), then `%` written as `%25` and `\|` as `%7C`: `mactime` splits each line at every `\|` and decodes `%XX` in every field, so it shows `%` and `\|` as they are. Deleted entries end with ` (deleted)`. The same holds for the bodyfiles of `journal`, `logfile`, `mlog` and `index-slack`. |
| `INODE` | MFT segment or inode number, `0` if none |
| `MODE` | `d/drwxr-xr-x` (directory), `r/rrwxr-xr-x` (file), `l/lrwxrwxrwx` (symbolic link), `-/----------` (other). These are fixed values, not the real permissions. |
| `UID`, `GID` | Always `0` |
| `SIZE` | Indexed size |
| `ATIME`, `MTIME`, `CTIME`, `CRTIME` | Unix seconds (with `--fractions`, and a decimal part where there is one), `0` if absent |

For NTFS entries that have `$FILE_NAME` times, a second line follows with ` ($FILE_NAME)` added to
the name and all four times from `$FILE_NAME`. Indexes built before schema 6 lack `$FILE_NAME`
accessed and changed; there they are `0`.

```sh
cdexp timeline web01 -o web01.body
mactime -b web01.body -d -z UTC > web01-timeline.csv
```


`--clock-corrected` (NTFS) corrects the times Windows wrote on a fast clock that a large clock change later set back:
those from `clock-changes`' `wrong_since` to the change's old time, less the jump. The entry's name says which times
and by how much (`/a.txt (clock-corrected: crtime -10800 s)`). Every file-system time in the stretch is
shifted, including a time that came from another machine (an archive extracted, or a copy that keeps its times),
which was never written on the wrong clock: check such files before relying on their corrected times. Where the log shows the clock ran that stretch again after the
change (`logged_again`), a time there may have been written either before or after it: it is left as written, and
the name gives the corrected time as the alternative. A time in a session whose offset is only estimated or measured
is left as written too, and the name gives the time that offset would make it (`atime not corrected, estimated TIME`). A
time on a clock a change set forward, or on a clock not known, is left as written and counted in the note. A note lists each stretch and its counts. It rests on the
inference that each change set the clock right; the bodyfile's times are otherwise as recorded.
### diff

Compare the indexes of two volumes and list the files that were added, removed, changed, moved or deleted. Typical
uses: a shadow copy against the live volume, snapshots of the same disk taken on different days, or two backups.

```
cdexp diff [-a LABEL] [-b LABEL] [--root-a FOLDER] [--root-b FOLDER] [--under PATH] [--exclude PATTERN]...
           [--deleted] [--hash | --hash-changed] [--into-images] [--folder-depth N] [--noise include|exclude|only] [--older-first] [--older-first-likely] [--hash-max-size BYTES]
           [--hash-estimate] [--fetch-limit BYTES] [--label-a NAME] [--label-b NAME] [--only CHANGE]...
           [--format txt|csv|json] [-o FILE] DISK_A DISK_B
```

`--format csv` gives the rows as a table, and `--format json` (or `--json`) as a list. `-o` writes them to a file, with
`FILE.provenance.json` beside it.

A file whose only change is its accessed time is counted in the summary's `accessed_only`, with a note, and not
listed: reading a file sets it, so they are many. `--atime` (API `atime: true`) lists each as `modified`, its detail
`accessed only: A -> B`. A file with no accessed time on a side is not counted, nor is one whose contents `--hash`
finds to differ. The note names the first 5, and `summary.accessed_only_files` the first 20 by path (`path`,
`accessed_a`, `accessed`; feature `diff-accessed-named`).

A changed record number makes a file `modified` too (`record 40 -> 52`): another file took its name. On Btrfs, UDF, ISO 9660, in
archives, and on SquashFS, cramfs and EROFS, cdexp's numbers are only a file's place in the list or in the image, so they are not
compared. There a file whose created time differs is `modified` (`created A -> B`). One of the same size, modified time and
created time is told by `--hash` alone.

Every row carries its own `created` and `modified` time (side B's; side A's for a removed file) and, where side A had
the file (modified, moved, deleted in B), `modified_a`, A's modified time: an added file, inside an image too, is dated
without an `ls` of its own. FAT's times are its writer's local clock, with no zone.

Every row says whether it is `noise`: a change the system makes on its own, which rarely matters in a diff:
macOS's `.Spotlight-V100`, `.fseventsd`, `.TemporaryItems` and `.DocumentRevisions-V100` trees, AppleDouble `._`
files and `.DS_Store`; Windows Search's index data (`ProgramData/Microsoft/Search/Data`), browser caches
(Internet Explorer's own: `INetCache/IE` and `Temporary Internet Files/Content.IE5`, Windows XP's too, their `Low` copies, and an
app container's INetCache; Chrome's caches, Firefox's cache2), Windows' certificate revocation cache
(`AppData/LocalLow/Microsoft/CryptnetUrlCache`) and `pagefile.sys`, `hiberfil.sys`, `swapfile.sys`. The
Trash and the Recycle Bin, Prefetch and event logs are not noise: they are often evidence. Nor are INetCache's other
folders: `Content.Outlook` holds copies of attachments opened from Outlook, `Content.Word` Word's AutoRecover and
temporary files, and `Content.MSO` Office's copies of opened documents. The summary's `noise` counts it per
kind of change, and a note says how much of each kind it is; `--noise exclude` leaves it out, `--noise only` lists
it alone (`counts` then counts the rows listed). Text output marks it `[noise]`.

Every row also names its `category`, to filter by: `cookies` (Internet Explorer's `Cookies` and `INetCookies`,
Chrome's and Firefox's cookie stores), `certificate cache`, `Office copies` (INetCache's `Content.Outlook`, `.Word`,
`.MSO`), `browser cache`, `search index`, `macOS metadata`, `swap`, `browser history`, `event logs`, `registry` (hives
and their logs), `NTFS metadata` or `Windows upkeep` (what Windows writes as it runs: signature catalogs, the update
database, reliability data, restore points' own files), else none. A category is not noise: cookies name
the sites visited and stay in every view, as the last five do. `Windows upkeep` goes by a file's name and place, which
anyone can give a file; the WMI repository, `Syscache.hve`, Prefetch files and scheduled tasks are not in it, as they are
evidence. On the USB case's VM, 177 of 1,500 rows have no category (604 before the last five). The summary's `categories` counts the rows of each, and a note lists them.
On the USB case's VM, about 60 of 387 rows left by `--noise exclude` were cookie files.

A note gives the changes by folder: the ten folders with the most, each with its total, a count per kind of change
and how many are noise (the GUI's API lists up to 100 in its summary's `by_folder`). A change counts in the folder it is in, cut
to `--folder-depth` levels below the root compared (default 3: a change to `/Users/alice/AppData/Local/x` counts in
`/Users/alice/AppData`); a change at the top counts in `/`.

**Inside disk images.** A disk image that changed (a `.vhd`, `.vmdk`, `.vhdx`, `.e01`, `.dd`, `.img`, `.raw`, `.iso` or
`.dmg` file) is a `modified` row saying so. With `--into-images` (API `into_images`) what is inside it is compared
too: each side's image is opened where it lies (as `inner:SOURCE#VOLUME:PATH` would open it), its largest file system
indexed in the cache, and the two compared as volumes are, one level deep, up to 8 images. Their changes are rows of
their own, with paths `IMAGE#PATH` (`/disk.img#/home/alice/notes.txt`) and details starting `inside the image`; a note
counts each image's changes, or says why one could not be opened, and the rest of the diff is kept. The summary's
`inside_images` gives each image's counts and its own `sides_order`: `older` is empty where the times cannot order
the inner disks for certain (an inner disk shows a moment no later than its image's acquisition), with
`images_older` (which image was acquired first) and, where the contents suggest it, `likely_older`, an inference.

#### What a hashed diff would read

`--hash` reads whole files on both sides, and with `--into-images` inside each changed image too: hours, or money, for
large files on a cloud disk. `--hash-estimate` (API `hash_estimate`) says how much before it is run. Give it the options
the run will have (`--hash-changed`, `--into-images`, `--deleted`, `--under`, `--exclude`, ...); `--hash` itself is not needed. It reads no
file's contents. It opens and indexes the images inside as the run would, reading their file systems' tables, and the run
then uses the same indexes.

```sh
$ cdexp diff before.vhd after.vhd --deleted --hash-estimate
max_size  files_a  bytes_a  files_b  bytes_b  possible_files  possible_bytes  where
    4096       15     9565       15     9565               7            2602  (volumes)
   65536       17    83293       17    83293               7            2602  (volumes)
 1048576       19   476509       19   476509               7            2602  (volumes)
 4194304       22  6767965       22  6767965               7            2602  (volumes)
no limit       22  6767965       22  6767965               7            2602  (volumes)
```

Each row is what a `--hash-max-size` of `max_size` would read, smaller files included, so choose the limit by looking
down the table. A limit given with `--hash-max-size` gets a row of its own, and the notes speak of it. `--json` gives the
rows as a list.

| Column | Meaning |
|---|---|
| `where` | `(volumes)`: the two volumes compared; an image's path: the files inside it; `(all)`: these together, when there are images |
| `max_size` | The limit in bytes; `no limit` (null in JSON) for a run without one |
| `files_a`, `bytes_a`, `files_b`, `bytes_b` | What is certainly read on each side: files of one size at one path, and files matched as moved by record or created time |
| `possible_files`, `possible_bytes` | The most that is read beside them, both sides together: files that left one path and files of the same size that appeared at another, which `--hash` matches by contents. How many of them are read depends on those contents |
| `fetch_a`, `fetch_b`, `fetch_both` | For a remote source (a cloud disk, a URL), the bytes that would be fetched for these files, the possible ones included: whole pages of cdexp's cache, less what it holds already and what the disk never wrote. `fetch_both` counts a page both sides need once. Empty for a side where no file's place is known, and on a local source |
| `fetch_unknown_files`, `fetch_unknown_bytes` | Files not in the `fetch` columns, as where they lie on the disk is not known: those of a shadow copy, of an unlocked volume whose sectors do not map to the disk one to one, inside a RAR, 7z or compressed tar, on some file systems |

What it cannot know: a file's own metadata and the reader's read-ahead (up to 1 MiB, where it reads a file without
knowing its place) can add to the fetch; a file that turns out unreadable is read less far; and a disk image of the same
size and times on both sides is looked inside only if its contents turn out to differ, which a note says, naming the
first 5. Its files are then not in the table. On a source with no strong version marker nothing read is kept, so a page
several files share is fetched for each (a note says so). The same where the cache's disk is full.

So an estimate is not a limit. To be sure that a run downloads no more than an amount, give it as `--fetch-limit BYTES`
(API `fetch_limit`). Every request for bytes of a remote disk is counted before it is made, by the length it asks for: files'
contents, metadata, read-ahead, an index the command has to build, and a request that failed and is made again. The one
that would go over is not made. The command ends with an error, as **the comparison is not whole**, and an `--output`
file is not written. Pages in the cache cost nothing, so a second run goes on where the first stopped, if the source's
pages are kept. The lists that a cloud gives of a disk's used ranges are not counted.

A directory either index could not read when it was built (`index`) holds entries only one side lists: they are
left out of the comparison instead of being reported as removed or added, and a warning names the directories and
counts the entries (`not_compared` and `unread_directories` in the JSON summary).


| Option | Meaning |
|---|---|
| `DISK_A`, `DISK_B` | The two disks. They can be the same disk, with different volumes. |
| `-a`, `--volume-a LABEL` | Volume of `DISK_A` (default `auto`) |
| `-b`, `--volume-b LABEL` | Volume of `DISK_B` (default `auto`) |
| `--root-a`, `--root-b FOLDER` | Compare from these folders (a Time Machine backup's own dated folder is found by itself) |
| `--under PATH` | Only entries inside this folder, as a path relative to the folders compared |
| `--exclude PATTERN` | Leave out entries whose whole path matches (`*` and `?`, ignoring case), as [`find --exclude`](#find); repeatable. `--exclude '*/AppData/*'` leaves out every profile's AppData |
| `--deleted` | Include deleted entries (see below) |
| `--hash` | Compare contents (SHA-256) where kind, size and times agree, and find moved copies by contents. Reads those files on both sides |
| `--hash-changed` | Compare contents only of the files whose entries differ already (time, record or streams, with the same size) and of moved ones, inside images too with `--into-images`. Far less to read than `--hash`, but a file whose contents alone changed is not found, and no move is matched by contents. With `--into-images` a changed image is not itself read: its `hash` says whether its largest file system was compared inside, or that nothing of its contents was checked (it could not be opened, or more images changed than are looked inside) |
| `--hash-max-size BYTES` | With `--hash` or `--hash-changed`, read no file larger than this: its `hash` column says `not hashed: larger than BYTES bytes (--hash-max-size)`, and no move is matched by its contents |
| `--hash-estimate` | Read no file's contents and compare nothing: print what `--hash` would read under each maximum size (see [below](#what-a-hashed-diff-would-read)) |
| `--fetch-limit BYTES` | Stop, with an error, before the remote sources are asked for more than this many bytes (see [below](#what-a-hashed-diff-would-read)). `0`: read only what the cache holds. Without it there is no limit |
| `--older-first` | Swap the sides when B is the earlier, so `added` is what appeared and `removed` what went (see below) |
| `--older-first-likely` | As `--older-first`, and also when only the sides' own file times say B is likely the earlier (`sides_order`'s `likely_older`, an inference): the summary's `swapped_on` and a note say so |
| `--label-a`, `--label-b NAME` | What to call A and B in the output (`shadow copy 2026-10-01`, `seized`); the JSON result's summary keeps them as `a` and `b` |
| `--only CHANGE` | Show only `added`, `removed`, `modified`, `moved`, `deleted` or `undetermined`. Can be repeated. |
| `--json` | Print a JSON list of `{change, path, kind, size, detail}` (and `from` for a move) instead |

Entries are matched by path (ignoring case when both volumes are NTFS, FAT or exFAT). When several entries share a
path (a second record planted under a name already in use, or a case-only twin), each is kept: they are paired by
path and record number (when both volumes have the same file system), then by path, and any left over are added or
removed, with the detail `N entries share this path`. A file counts as **modified** when its kind, size, modification
time, MFT segment or inode number, or set of streams differs, and with `--hash` when its contents differ (`contents
differ (SHA-256)`): a file rewritten with the same size and a forged timestamp shows up only with `--hash`.
With `--hash`, each changed file also says what was done with its contents (`[hash: ...]`, the JSON's `hash`):
`same` (read on both sides, equal: something else changed), `differs`, `not hashed: sizes differ` (no need: the
sizes already say they differ), `unreadable on side A` (`B`, `both sides`), or `cut short on side A` (`B`, `both
sides`) for a file whose archive ends inside it: what there is of it is not compared as if it were the whole, or
`cannot be told: 512 bytes on side A lie on sectors the acquisition could not read` (or side B, or both): what the
image has there is not the evidence's, so equal hashes would not make the files the same, nor other ones different.
Such a pair with nothing else to tell it apart is **undetermined** (`?`), neither modified nor left out, and
`summary.never_read` counts the files (see [The manifest](#the-manifest)). Without
`--hash` too, a file cut short on one side only (or not at the same place on both) is **modified**, with that detail,
though its size and time are those the archive records for the whole; a file moved by its contents is
`same`, and a file moved by its record or its created time and size has its two copies compared too (`; contents
differ (SHA-256)` in its detail when they do: a file moved and then changed). Side A's copy is the file A had: for a
file deleted in B (`--deleted`), A's live entry, not B's deleted one; a file made after A and moved before B has none
(`not on side A: made after A`, then, for a file B keeps a deleted entry of at its old place, whether its contents are the same as that entry's: `the same as its old deleted entry in B`, `differs from` it (its clusters may have been used again since) or it `unreadable`). Rows that are not a pair of files (added, removed, directories) have none. The summary counts them.
Directories count only when they appear, disappear or move.

**One time offset for every file.** When three or more matching files have modified times that differ, and at least
80% of them differ by the same amount (to the minute), a note names it (`B = A +7:00`, and `summary.time_offset_minutes`):
that is a time zone or a clock between the two sides, not that many edits. The same files copied to FAT (which keeps
local time) and to NTFS, HFS+ or a UDF disc show this. The files are still listed as modified; their sizes, or
`--hash`, say whether the contents changed.

**Moves.** A file removed from one path and added at another is listed once, as `moved` (`R FROM -> TO`), when exactly
one candidate matches it, and the detail says how:

- `same record and created time`: the same MFT segment or inode (NTFS, ReFS, ext, XFS, APFS, HFS+, where a file
  keeps it when it moves) and the same created time, which a move keeps. A record freed and used again by another
  file or folder has that one's created time: it is not taken for a move, and a note counts them (the summary's
  `records_reused`). Where either side has no created time (ext3), the record alone decides, and the detail says
  `same record (no created time on both sides to check it by)`. A moved directory is matched this way too and
  listed once (`directory, same record and created time`): its contents are compared at the new place;
- `same created time and size`: on file systems whose record numbers do not follow a file (FAT and exFAT, where they
  are a directory entry's place), or when the record changed;
- `same contents (SHA-256) and size`: with `--hash`, for a copy made at the new place and the old one removed.

A match is evidence, not proof: two files with the same size and creation time are rare but possible, and a reused
MFT record can carry another file's number. On FAT and exFAT a move row also says that when it moved is not recorded: a move writes a new
directory entry carrying the file's own times, and neither keeps a change time, so its modified time is not the
move's.

**Deleted entries.** With `--deleted`, deleted entries are read on both sides. A file live in A that B has only as a
deleted entry is `deleted` (`live in A, deleted in B`); a deleted entry in B that A does not have was made and deleted
between the two (`not in A: made and deleted between them`). A path deleted on both sides is not listed. Without the
option, deleted entries are left out on both sides. Either kind of deleted entry can be the old place of a move: on
FAT and exFAT a move leaves the old entry deleted, so a file made after A and moved before B is `added`, not `moved`
(A never had it), its detail beginning `made and moved between them`, and `from` naming where it was made; the
summary's `added_then_moved` counts them (Digital Corpora's NGDC drive, 2012-07-03 against 2012-07-16: four PDFs made in
the root and moved into `NGDC things`).

A modified file named as a disk image (`.vmdk`, `.vhd`, `.vhdx`, `.e01`, `.dd`, `.img`, `.raw`, `.iso`, `.dmg`) says
so, with the call that diffs what is inside it, ready to use: `--into-images` in the same call, or the two
[`inner:`](#the-disk-argument) sources with the disks' names and volumes filled in and quoted for a shell (`a disk
image: diff what is inside it in the same call with --into-images (API into_images: true), or on its own: cdexp diff
'inner:usb-0703#0:/VM.vmdk' 'inner:usb-0716#0:/VM.vmdk'`).

A shadow copy against the live volume (the test fixture `history.vhd`, on which a script made and deleted files
between and after its shadow copies), lines shortened:

```sh
$ cdexp diff history.vhd history.vhd -a 0@vss1 -b 0 --deleted --label-a "shadow copy 1" --label-b live
D /$Orphan/g1.txt   (not in A: made and deleted between them)
...
M /$MFT   (size 262144 -> 2621440)
+ /late.txt
+ /mid.txt
```

**Where each side is compared from.** The JSON summary's `roots` gives each side's folder (`a`, `b`: `/` for the
whole volume) and whether diff chose it (`a_chosen`, `b_chosen`: a Time Machine backup's own folder, picked with no
`--root-a` or `--root-b`). `--under` and `--exclude`, and the matching of one side's paths with the other's, are
relative to those folders, so an exclude written as the volume's absolute path does not match a side compared from
inside one. A row's `path` is the whole path on its volume, the folder included: do not put the folder in front of it.

**Which side is earlier.** The JSON summary's `sides_order` says which side shows the earlier moment (`older`: `A`,
`B` or null) and why (`basis`): a shadow copy is earlier than the volume it is a copy of; otherwise shadow copies'
creation times and EnCase (E01) images' acquisition times in UTC are compared (the summary's `acquired` gives both
images' as their headers say). An inner disk (`inner:DISK#PATH`, a VMDK in an E01) has no header of its own and
takes the acquisition of the image it is a file in. That is a bound, not the moment: its contents are no later than
that, and can be much earlier. So an inner disk is the earlier side only when its image was acquired before the
other side's own exact time; two inner disks, or an inner disk whose image was acquired after the other side, are
not ordered (`older` null), and `images_older` says which image was acquired first. `likely_older` is given
beside them, as an inference and never as `older`, when the side whose image was acquired later holds entries dated
after the other side's image was acquired: it was then written to after that, if those file times are true (they
can be set, and a guest's clock can be wrong). `basis` says all this, and the
summary's `acquired_from` names whose time each side's is. When B is the earlier, a note says so: `added` then means in the earlier side only.
`--older-first` swaps the sides in that case, with their roots and labels, so the changes read forward in time
(`swapped` true, and a note).

Output lines start with `+` (only in B), `-` (only in A), `M` (in both, changed), `R` (moved) or `D` (deleted). The
counts, the labels and the filters go to stderr.

### unlock

Verify a key for a BitLocker or LUKS volume, the password of an archive, the password of an encrypted Apple disk
image, or the password of an encrypted APFS volume, and save it, so other commands (and the GUI) can read the volume.

```
cdexp unlock -v LABEL (--bek FILE | --password-file FILE | --password-stdin
                       | --recovery-password PASSWORD | --passphrase PASSPHRASE
                       | --keyfile FILE | --keyvault [--snapshot SNAPSHOT] | --vault VAULT)
                       [--header LABEL:PATH] DISK
cdexp unlock -v 0 [--password-file FILE | --password-stdin] ARCHIVE
cdexp unlock -v image [--password-file FILE | --password-stdin] DISK
cdexp unlock -v LABEL [--password-file FILE | --password-stdin | --passphrase PASSWORD] DISK   # an APFS volume
```

**A BitLocker recovery password or a LUKS passphrase** is best given with `--password-file FILE` (its first line)
or `--password-stdin`: given as `--recovery-password` or `--passphrase`, it is on the command line, which other users
of the machine can read in the process list and which the shell keeps in its history, and `unlock` warns of it.
A password file may be UTF-8 or UTF-16 (a byte order mark is honoured), so Windows PowerShell's `Out-File` writes one
it reads. Piped to `--password-stdin`, a password with characters outside ASCII needs UTF-8 on the pipe: Git Bash and
PowerShell 7 send it, but Windows PowerShell 5.1 turns them into `?` before cdexp sees them, unless
`$OutputEncoding = [Text.UTF8Encoding]::new($false)` is set first.

**A LUKS-encrypted qcow2 image** (qemu's `encrypt.format=luks`) takes its password with `-v image`, as an encrypted
Apple image does: it is checked by unlocking the LUKS header qemu keeps in the image (the key derivation takes a few
seconds), saved with mode 0600, and every command then reads the disk, each data cluster decrypted on your machine.
Without it, or with a wrong one, the image is refused with the reason, never read as ciphertext. The GUI asks for it on
the disk's page. Checked against qemu-img's own decryption (`tests/fixtures/make-qcow-luks.sh`).

**A qcow2 or qcow image in qcow's old AES encryption** (`encrypt.format=aes`, which QEMU deprecated) takes its
password the same way. That format keeps nothing to check a password against: its key is just the password's first
16 bytes. So a wrong password is not refused; the disk reads as noise. The disk's description says so, and `unlock`
says when it finds no file system. Without a password the image is refused. Checked against qemu-img's own
decryption (`tests/fixtures/make-qcow-aes.sh`).

**An encrypted APFS volume** (FileVault: `info` shows `apfs (locked)` and the volume's password hint) opens with its
password, or its recovery key, read as an archive's is (one per line, tried in order, or at a prompt). It is checked
against the volume's keybag and saved with mode 0600; every command then reads the volume, decrypting on your machine
(about 190 MiB/s). Before a keybag is read, its size is checked (at most 16 blocks; macOS writes one), and before a
password is tried, the PBKDF2 work it asks for: at most 64 unlock records, each asking for 1 to 10 million iterations,
and 20 million in all (macOS writes about 100,000 to 1,000,000). A damaged keybag is refused with the reason. A volume whose key is
kept by a Mac's own hardware is refused with the reason. Checked against a volume macOS encrypted
(`tests/fixtures/make-apfs-encrypted.sh`); the recovery key was not tested.

```sh
cdexp info mac          # [0:apfs1] 1.2G apfs (locked) APFS volume 'ENC', encrypted (FileVault), password hint '...'
cdexp unlock mac -v 0:apfs1 --password-file mac.pw
cdexp ls mac -v 0:apfs1 /
```

**An encrypted Apple disk image** (a DMG, sparse image or sparse bundle made with `hdiutil create -encryption`,
AES-128 or AES-256) is unlocked as a whole, before any volume, with the label `image`. The password is read as an
archive's is (from `FILE`, standard input, or a prompt; never an argument), checked against the image's passphrase
key entries, and saved with mode 0600. An image encrypted to a certificate (`hdiutil create -certificate`, with or
without a password) opens instead with the certificate's private key: `--keyfile KEY.pem` (PEM, DER or an
unprotected .pfx/.p12, RSA, not itself encrypted; the same option opens an AD1, E01 or SMART image FTK Imager
encrypted to a certificate), checked against the image's certificate key entry (the one naming that key: RSA PKCS#1 v1.5 over
the same data key a password unwraps) and saved the same way. Every command then decrypts the image as it reads it, and the volumes inside
can be listed, indexed and read like any other (a BitLocker or LUKS volume inside would be unlocked by its own label
as usual):

```sh
cdexp add evidence /cases/42/Laptop.sparsebundle
cdexp unlock evidence -v image --password-file case42.pw
# unlocked: Apple sparse bundle, 0.50 GiB, 8 MiB bands, encrypted (AES-256); volumes 0
# password saved to ~/.config/clouddiskexplorer/keys/....json (mode 0600)
cdexp ls evidence /
```

Only the encrypted image is read; decryption happens on your machine, at about 140 MiB/s. Before a password is tried,
the header's numbers are checked: version 2, AES, blocks of 512 bytes to 4 KiB (hdiutil writes 512), at most 64 key
entries, and at most 10
million PBKDF2 iterations per entry and 20 million for all its passphrase entries together, each tried once (hdiutil
uses 300,000 to 500,000). Images whose key is wrapped with 3DES (said to be used by older
macOS versions) and images that open only with a certificate are refused with the reason, as no sample has been seen.
Each decrypted disk was checked byte for byte against macOS's own reading of the attached image
(`tests/fixtures/make-dmg-encrypted.sh`).

For an archive (zip encrypted with ZipCrypto or WinZip AES, 7z with AES-256, RAR 3/4 or RAR 5 with AES, file
lists too), the passwords are read from `FILE` or standard input, one per line and tried in order (members of
one archive can have different passwords), or one is typed at a prompt; it is never taken
as an argument, where other users and the shell history would see it. Cloud Disk Explorer checks it by
decrypting the smallest encrypted member (and its CRC-32, when small enough to read whole), or the encrypted
file list, then saves it with mode 0600 like the other keys. Every command then reads the encrypted members:

With the test fixture whose file list is encrypted (password `infected`, kept in a 0600 file):

```sh
cdexp unlock -v 0 --password-file case42.pw tests/fixtures/archives/encrypted-names.7z
# password checked: /readme.txt decrypts and matches its CRC-32
# password saved to ~/.config/clouddiskexplorer/keys/....json (mode 0600)
cdexp cat tests/fixtures/archives/encrypted-names.7z /readme.txt
```

A compressed RAR member is decrypted and decompressed here. In a solid archive, a member is decoded through the
members before it, so reading a late member of a large solid archive takes as long as reading those too.
PKWARE's strong encryption (zip flag bit 6; SecureZIP) is decrypted when it uses AES with a password, including an
encrypted central directory (whose local headers are masked, so they are not compared with it). Its key
derivation, which APPNOTE leaves undefined, follows 7-Zip and Microsoft's CryptDeriveKey; it was checked on
SecureZIP archives (AES-128, -192 and -256, stored and deflated, the file list encrypted). 3DES, RC2 and RC4 and
certificate-only archives are listed with the reason, not decrypted (no sample to check them on).

| Option | Applies to | Meaning |
|---|---|---|
| `-v`, `--volume LABEL` | | The encrypted volume, from `info` (required; `auto` is not accepted) |
| `--bek FILE` | BitLocker | A BitLocker external key file (`.BEK`) |
| `--recovery-password PASSWORD` | BitLocker | The 48-digit recovery password |
| `--passphrase PASSPHRASE` | LUKS | A LUKS passphrase |
| `--keyfile FILE` | LUKS | A LUKS key file |
| `--keyvault` | both | Fetch the Azure Disk Encryption secret for the snapshot from Key Vault, using `az` |
| `--snapshot SNAPSHOT` | `--keyvault` | Snapshot name or resource ID. Default: the snapshot recorded by `azure open` for this `DISK` name. |
| `--vault VAULT` | both | Try every Azure Disk Encryption secret in the Key Vault `VAULT` until one unlocks the volume. For volumes whose snapshot carries no encryption settings. |
| `--password-file FILE` | archives, `-v image` | The passwords, one per line of `FILE` |
| `--password-stdin` | archives, `-v image` | The passwords, one per line of standard input. Without either option one password is asked for at a prompt |
| `--header LABEL:PATH` | LUKS | A detached LUKS header: the file `PATH` on volume `LABEL` of the same disk. Found automatically for Azure Disk Encryption, so you normally leave it out. With `--header`, the volume is treated as LUKS. |

If several key options are given, the first in the order above is used.

What happens:

1. Cloud Disk Explorer checks that the volume starts with a BitLocker or LUKS header. If it has neither, no
   recognized filesystem, and no `--header`, Cloud Disk Explorer looks for an Azure Disk Encryption detached
   header (see [Volume labels](#volume-labels)) and prints
   `volume LABEL has no LUKS header of its own; using the detached header 1:/luks/osluksheader`.
   If none is found, it fails with `volume LABEL is not BitLocker or LUKS encrypted`.
2. It unlocks the volume with the key. With a detached header, the header is read from the other
   volume and the volume's data is decrypted with it. A wrong key fails with an error and nothing
   is saved. Before a LUKS key is tried, the header's own numbers are checked, since they come from the
   evidence and set how much work a try costs: a LUKS2 header of 16 KiB to 4 MiB (a power of two), at
   most 32 key slots, at most 4 MiB of key material per slot, PBKDF2 at most 2^27 iterations per key
   slot or digest, Argon2 at most 4 GiB of memory, 4 GiB x 32 passes of memory times passes and 16
   threads, and all key slots together (with the digest check after each) at most 2^28 PBKDF2
   iterations and 2 x (4 GiB x 32) of Argon2 work. Anything more is refused with a message naming it.
   A detached header file larger than 256 MiB is refused.
3. It detects the filesystem inside and saves the key to `$CDEXP_CONFIG/keys/<hash>.json` with mode
   0600 (see [Files, keys and caches](#files-keys-and-caches)). For a remote disk it also records
   the filesystem inside in the disk's `volumes.json`, for example `"luks:ext"` or
   `"bitlocker:ntfs"`. stderr shows `unlocked luks volume LABEL: ext inside` (or
   `no recognized filesystem inside`) and the key file path.

Only ciphertext is downloaded. Decryption happens on your machine. A BitLocker volume keeps its
offset on the disk, and a LUKS volume's offset is shifted by the LUKS data segment offset, so the
metadata prefetch described in [The index](#the-index) works on both.

A detached header is saved as a reference (`detached_header: "LABEL:PATH"`), not as a copy: the
header is read from the disk each time the volume is unlocked.

`--keyvault` runs `az snapshot show` to read the snapshot's `encryptionSettingsCollection`, then
`az keyvault secret show` to read the secret. You need read access to that secret. The secret's
value is base64. For Windows it decodes to a BitLocker external key (`.BEK`); for Linux it decodes
to the LUKS passphrase, and the secret has the tags `DiskEncryptionKeyFileName=LinuxPassPhraseFileName`,
`MachineName` and `DiskEncryptionKeyEncryptionAlgorithm`. Disks that use a key-encryption key (KEK)
are not supported yet; the command says so and stops.

A **data disk added after ADE was enabled** on a Windows VM is BitLocker-encrypted with its own key
in the same vault, but its snapshot has no encryption settings. `--keyvault` then follows the
snapshot's source disk to the VM it is attached to, reads the VM's encryption settings, and tries
the ADE secrets in that vault (secrets tagged with a volume letter first). If the disk is no longer
attached, give the vault yourself with `--vault NAME`. Only secrets that unlock the volume are
saved; the others are never written anywhere. See
[azure/disk-encryption.md](../azure/disk-encryption.md).

Keys are stored per `DISK` argument: the key file name is a hash of it. Use a saved name. If you
pass a raw URL instead, a renewed SAS gives a different key file. The file's `disk` field holds the
saved name, or the URL without its query string; it never holds a SAS token.

> [!CAUTION]
> `--recovery-password` and `--passphrase` put the secret in your shell history and the process
> list. Prefer `--bek`, `--keyfile` or `--keyvault` where you can, use the GUI's **Unlock…**
> dialog, or clear your history afterwards.

Cloud Disk Explorer includes fixes for two bugs in `dissect.fve`'s handling of BitLocker Encrypt-On-Write
volumes, which Azure Disk Encryption uses. See `cdexp/fvefix.py` and
[findings/dissect-fve-eow.md](../findings/dissect-fve-eow.md).

### azure tenants

List the tenants and subscriptions your `az login` can see, with names and GUIDs (and remember the
names for the tree).

```
cdexp azure tenants
```

### azure blobs

List storage accounts (of the default subscription, or `--subscription`), the containers of an
account, or the disk images in a container: page blobs, and blobs named `.vhd`, `.vhdx`, `.img`,
`.raw`, `.dd` or `.bin`.

```
cdexp azure blobs [ACCOUNT[/CONTAINER]] [--subscription SUBSCRIPTION] [--secondary-key | --secondary-key-file FILE]
```

Listing containers works with read access to the account; listing blobs needs a blob data role on
it (Storage Blob Data Reader). Without one, the error says so, and the account's secondary access key
can be used instead (below).

#### The secondary access key

Where your sign-in has no blob data role, the storage account's access key can list blobs and sign a
read-only SAS. Cloud Disk Explorer uses **only the secondary key (key2), never the primary**:

| Option | What happens |
|---|---|
| `--secondary-key` | key2 is fetched with your sign-in (`az storage account keys list`, filtered inside `az` to key2, so the primary never reaches Cloud Disk Explorer). Needs permission to list the account's keys (for example Contributor, or Storage Account Key Operator) |
| `--secondary-key-file FILE` | The key is read from `FILE` (`-` for stdin) and accepted only once confirmed to be key2 through your sign-in. The primary key, any other key, and a key that cannot be confirmed are refused |

The key is never written to disk or logged, and never appears on a command line (`az` gets it as
`AZURE_STORAGE_KEY`, which other users cannot read in the process list); errors from `az` have it
removed. The options work with `azure blobs ACCOUNT[/CONTAINER]`, `azure open ACCOUNT/CONTAINER/BLOB`
(a read-only service SAS for that one blob, signed with key2, at most 7 days) and `azure renew` (a
blob opened with the secondary key is renewed with it again: fetched if no option is given). Such a
SAS cannot be revoked on its own, but rotating the account's **secondary** key revokes every SAS
signed with it, without disturbing anything that uses the primary key.

### azure disks

List managed disks and snapshots, using your `az login`.

```
cdexp azure disks [--subscription SUBSCRIPTION] [--all-subscriptions]
```

| Option | Meaning |
|---|---|
| `--subscription SUBSCRIPTION` | List this subscription only |
| `--all-subscriptions` | List every enabled subscription |

By default only the default subscription is listed. Output:

```
# subscription NAME (SUBSCRIPTION-ID)
disk     web01-os                                                rg-prod          westeurope     Windows    127G Attached    vm=web01
snapshot cdexp-web01-os-20240305101500                           rg-prod          westeurope     Windows    127G Unattached  from=web01-os
         ! Azure Disk Encryption (BitLocker/dm-crypt inside the guest): files need the key from Key Vault
```

Columns are kind, name, resource group, location, OS type, size, disk state, and the VM that uses
the disk (`vm=`) or the snapshot's source (`from=`). A `!` line warns about disks Cloud Disk Explorer cannot read
as-is: Azure Disk Encryption (needs the key, see [`unlock`](#unlock)) and Confidential VM disks
(encrypted with keys bound to the VM; cannot be read).

This command only reads from Azure.

### azure open

Grant read-only access to a snapshot and save the SAS URL under a name.

```
cdexp azure open --name NAME [--snapshot] [--duration DURATION] [--subscription SUBSCRIPTION]
                 [--secondary-key | --secondary-key-file FILE] TARGET
```

| Option | Meaning |
|---|---|
| `TARGET` | A snapshot or disk name (must be unique across the listed subscription), a full resource ID, or `ACCOUNT/CONTAINER/BLOB` for a VHD in a storage account |
| `--name NAME` | The short name to use with other Cloud Disk Explorer commands (required) |
| `--snapshot` | Required when `TARGET` is a disk: create an incremental snapshot of it first |
| `--duration DURATION` | SAS lifetime: seconds, or a number with `s`, `m`, `h` or `d` (default `4h`) |
| `--subscription SUBSCRIPTION` | Subscription to search when `TARGET` is a name |

**A VHD blob** (`ACCOUNT/CONTAINER/BLOB`): Cloud Disk Explorer finds the account's subscription (or
uses `--subscription`) and creates a read-only *user delegation* SAS for that one blob with your
sign-in (`az storage blob generate-sas --as-user`): no account key is used, and it lasts at most 7
days. This needs Storage Blob Delegator and a blob data role on the account. Nothing is written to the
account. Such a SAS cannot be revoked on its own (only all of the account's delegation keys at once),
so `azure close` forgets it and says until when it stays valid.

Every `azure open` records where the disk lives (`$CDEXP_CONFIG/placements.json`), for the Explorer
tree and `sources --tree`; a name that is already saved is refused.

Cloud Disk Explorer never grants access to a disk itself. If `TARGET` is a disk and `--snapshot` is missing, the
command stops without changing anything. With `--snapshot`, Cloud Disk Explorer creates an incremental snapshot
in the disk's resource group, named `cdexp-<disk name>-<UTC timestamp>` and tagged
`created-by=CloudDiskExplorer`, `cdexp-source=<disk name>` and `cdexp-created=<timestamp>`.

Then Cloud Disk Explorer runs `az snapshot grant-access --access-level Read` and:

- writes the SAS URL to `$CDEXP_CONFIG/sas/NAME` (mode 0600),
- saves `NAME` in `sources.json` as `@$CDEXP_CONFIG/sas/NAME`,
- records the snapshot ID, whether Cloud Disk Explorer created it, and the expiry time in
  `$CDEXP_CONFIG/azure.json` (mode 0600).

Writes to Azure: the snapshot (only with `--snapshot`) and the access grant. See
[azure/access-and-snapshots.md](../azure/access-and-snapshots.md) for the Azure side.

### azure renew

Grant a new read-only SAS for a name opened with `azure open`, and replace the saved URL.

```
cdexp azure renew [--duration DURATION] [--secondary-key | --secondary-key-file FILE] NAME
```

`--duration` works as in `azure open` (default `4h`). For a blob, `--secondary-key` and
`--secondary-key-file` work as described in [The secondary access key](#the-secondary-access-key). Commands
that read the name pick up the new URL automatically. Writes to Azure: a new access grant.

### azure preserve

`--seal` seals the custody record when it is written, asking for the seal passphrase first (`--passphrase-stdin` reads it from standard input); `--timestamp` with it adds a trusted timestamp from the service `seal tsa` named; see [seal](#seal).

Copy a disk, inside Azure, into a storage container that you control. Then check the copy and record what
was done.

```
cdexp azure preserve NAME --to ACCOUNT/CONTAINER[/BLOB] [--create-container] [--sha256] [--compare]
                     [--legal-hold TAG] [--retention-days N] [--resume] [--subscription SUB] [--custody-dir DIR]
                     [--seal [--timestamp]] [--passphrase-stdin]
```

NAME is a disk that Azure can read: a snapshot or blob opened with `azure open`, or a saved HTTPS SAS URL.
Azure Storage copies it with [Copy Blob](https://learn.microsoft.com/rest/api/storageservices/copy-blob):
the data goes from Azure to Azure and does not come through your computer. The copy is a page blob, so the
ranges that were never written stay unwritten and cost nothing.

| Option | Meaning |
|---|---|
| `--to ACCOUNT/CONTAINER[/BLOB]` | The destination. BLOB defaults to `NAME-<UTC time>.vhd`. An existing blob is never overwritten |
| `--create-container` | Create the container if it does not exist |
| `--sha256` | Also calculate the SHA-256 of the whole copy, and its SHA-384 from the same read (both in the custody record; the blob's metadata holds the SHA-256). This downloads its written data; unwritten ranges are hashed as zeros without a request |
| `--compare` | Also calculate the SHA-256 and SHA-384 of the source, and require both to match (downloads both) |
| `--legal-hold TAG` | Put the container under a [legal hold](https://learn.microsoft.com/azure/storage/blobs/immutable-legal-hold-overview) with this tag (3 to 23 letters and digits) |
| `--retention-days N` | Add an unlocked [time-based retention policy](https://learn.microsoft.com/azure/storage/blobs/immutable-time-based-retention-policy-overview) of N days to the container |
| `--resume` | Wait for, and verify, a copy started earlier to the same BLOB (if the command was interrupted). Needs `--compare`: anyone allowed to write the container could have put a blob there, and the default checks are sampled. A blob for which Azure reports no copy status is not a copy and is refused |
| `--subscription SUB` | The destination account's subscription (default: found by the account name) |
| `--custody-dir DIR` | Where to save the chain-of-custody record (default: `custody/` in the configuration directory) |

The checks, always:

- Azure reports the copy as complete, with the number of bytes.
- The copy has the same written ranges as the source (page blobs).
- Sampled ranges have the same SHA-256 in both: the first and last MiB and 16 windows of up to 1 MiB, each
  starting at a byte drawn evenly from all the written bytes (inside a long written range as much as at its
  start), with a random seed drawn for this run (so nobody can know in advance where the samples will look). The
  seed, the sampling frame (what the windows were drawn from, its bytes, the window size) and the offsets are in
  the custody record, so the check can be repeated exactly. Samples say the sampled ranges are equal, not the
  whole disk: that is the full hash (`--sha256`, `--compare`).
- Cloud Disk Explorer finds the same partitions and file systems in both.

If a check fails, the command stops with an error, and does not apply the legal hold or retention.

The chain-of-custody record is a JSON file. It has the tool version, the command, the signed-in Azure
identity, this computer's name, the start and end times, the source (snapshot ID or blob, size, ETag; the SAS
is not in it), the destination (copy ID, completion time, ETag), the check results, and the hashes. It is
saved with mode 0600 and uploaded beside the copy as `BLOB.custody.json`. The copy gets metadata
`cdexpsource`, `cdexppreserved` and, with `--sha256`, `cdexpsha256`. A local record is never overwritten:
if its name is taken, the record gets the time in its name. A resumed run uploads its record as
`BLOB.custody.TIME.json` beside the first, and records whether the source Azure says the copy was made
from (`copy_source`) is this source (`copy_source_matches`); a renewed SAS can make them differ, so
`--compare` decides. The snapshot or blob that `azure open` recorded for NAME is named in the record only
while NAME still reads the SAS file `azure open` wrote.

```
$ cdexp azure preserve web01 --to contosoevidence/case42 --create-container --sha256 --legal-hold case42
preserved web01 as contosoevidence/case42/web01-20261014T081500Z.vhd: verified
sha256    5d1f0c...e94b
custody   /home/analyst/.config/clouddiskexplorer/custody/contosoevidence_case42_web01-20261014T081500Z.vhd.custody.json
```

Access: the command uses your `az login` identity, not a storage account key. On the destination account it
needs Storage Blob Data Contributor (which also allows the short read-only user delegation SAS that it uses to
read the copy back). The legal hold and retention policy need management rights on the storage account
(for example Storage Account Contributor). Cloud Disk Explorer never locks a retention policy: a locked policy
cannot be removed or shortened, so lock it yourself, in the portal or with `az`, when you are ready.

Writes to Azure: the container (with `--create-container`), the copy and its custody record, and the legal
hold or retention policy. The copy is stored, and billed, in the destination account. The source does not
change.

### azure close

Revoke access, and optionally delete the snapshot.

```
cdexp azure close [--delete-snapshot] NAME
```

| Option | Meaning |
|---|---|
| `--delete-snapshot` | Also delete the snapshot. Allowed only if Cloud Disk Explorer created it with `azure open --snapshot`. |

Cloud Disk Explorer runs `az snapshot revoke-access`, then (with `--delete-snapshot`) `az snapshot delete`. It
removes `sas/NAME`, the `sources.json` entry and the `azure.json` record. If you ask to delete a
snapshot that Cloud Disk Explorer did not create, the command refuses before changing anything.

The local cache and index are kept. Delete the directory shown by `cdexp info` when you no longer
need them.

### aws accounts

Show the account and the identity you are signed in as.

```
cdexp aws accounts [--profile PROFILE] [--region REGION]
```

```
account 111122223333  region eu-west-1  profile case42
signed in as arn:aws:sts::111122223333:assumed-role/Investigator/analyst
```

`aws accounts`, `aws disks` and `aws open` take `--profile` (default: `$AWS_PROFILE`, else boto3's default
chain) and `--region` (default: the profile's); `aws preserve` and `aws close` use the profile and region saved with the name. Credentials stay with the AWS CLI: Cloud Disk Explorer never stores
them. Errors are reported as `aws: ...`, for example a hint to run `aws login --profile PROFILE` when
there are no credentials.

### aws disks

List the region's EBS volumes and the account's own snapshots, with the instance each volume is attached
to (and each snapshot's source volume and its instance). Snapshots another account shared with this one are
listed after them, marked `shared-by=ACCOUNT`. Public snapshots are not listed. `aws open` takes a shared
snapshot by its ID only, never by a Name tag (its owner chose that), says who shared it, and records the
owner beside the account it is read through.

```
cdexp aws disks [--profile PROFILE] [--region REGION]
```

```
# region eu-west-1
volume   vol-0c3d5e7f9a1b2c4d6    app01-root                      30G in-use     encrypted instance=i-0f1e2d3c4b5a69788 (app01)
snapshot snap-0a1b2c3d4e5f60718   app01-root-case42               30G completed  encrypted from=vol-0c3d5e7f9a1b2c4d6 instance=i-0f1e2d3c4b5a69788 (app01)
# encrypted: at rest, with a KMS key. EBS decrypts it as it is read, if this sign-in may use its KMS key (kms:Decrypt); the listing does not say whether it may.
# BitLocker or LUKS set up inside the guest is separate, and AWS does not list it: once open, `cdexp info` shows it and `cdexp unlock` takes its key.
```

`encrypted` is EBS encryption at rest, with a KMS key. The two lines under the list are printed when anything in it
is encrypted. An encrypted snapshot that another account shared also has a `!` line: its key has to be shared
too. `aws open` names the key (its ARN) before it reads anything. Nothing here asks KMS, so no extra permission is
needed, and whether the key is AWS's or a customer's is not said.

### aws open

Save an EBS snapshot under a name. It is read through the
[EBS direct APIs](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-accessing-snapshot.html):
`ListSnapshotBlocks` names the 512 KiB blocks that hold data (blocks never written are not fetched) and
`GetSnapshotBlock` reads one, with its SHA-256 checked: a block that comes with no SHA-256, a declared length that is not the bytes received, or less than a whole block is refused (an error), never padded or cached.

```
cdexp aws open --name NAME [--snapshot] [--profile PROFILE] [--region REGION] TARGET
```

| Option | Meaning |
|---|---|
| `TARGET` | A snapshot or volume ID, or its `Name` tag |
| `--name NAME` | The short name to use with other commands (required; an existing name is refused) |
| `--snapshot` | Required when `TARGET` is a volume: snapshot it first |

A volume is never read directly: without `--snapshot` the command stops without changing anything. With
it, Cloud Disk Explorer creates a snapshot tagged `CreatedBy=CloudDiskExplorer`, waits until it is
complete, and then until the EBS direct APIs see it (they lag EC2 by a minute or two). A snapshot must be
`completed` to be opened. The source is saved as `ebs://SNAPSHOT?region=REGION&profile=PROFILE`, its
details in `$CDEXP_CONFIG/aws.json`, and where it lives (account, region, instance) for the Explorer
tree. Writes to AWS: the snapshot (only with `--snapshot`).

The caller needs `ebs:ListSnapshotBlocks` and `ebs:GetSnapshotBlock` (plus EC2 describe rights to
list, `ec2:CreateSnapshot` to snapshot, and KMS decrypt rights for encrypted snapshots).

When EBS says it could not use the snapshot's KMS key, `aws open` (or the first command that reads the snapshot, if
EBS lists its blocks and refuses only their contents) stops and gives the two ways on:

- the key's owner lets this sign-in decrypt with it (`kms:Decrypt`), and the key is enabled;
- a sign-in that can use the present key opens the snapshot, copies it under a key you can use with
  [`aws preserve NAME --kms-key KEY`](#aws-preserve), and shares the copy if it is in another account. Making the copy
  needs the present key too, so a sign-in the key refuses cannot make it.

### aws preserve

`--seal` seals the custody record when it is written, asking for the seal passphrase first (`--passphrase-stdin` reads it from standard input); `--timestamp` with it adds a trusted timestamp from the service `seal tsa` named; see [seal](#seal).

Copy an EBS snapshot, inside your AWS account, as evidence. Then check the copy, optionally lock it, and
record what was done.

```
cdexp aws preserve [--to-region REGION] [--kms-key KEY] [--lock-days N] [--sha256] [--compare] [--resume]
                   [--custody-dir DIR] [--seal [--timestamp]] [--passphrase-stdin] NAME
```

NAME is a snapshot opened with `aws open`; the command uses the profile and region saved with it. EBS
copies the snapshot with
[CopySnapshot](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CopySnapshot.html): the data
goes from AWS to AWS and does not come through your computer. The copy is made in the same account. Copying
to another account is not supported yet (it needs a second account to test).

| Option | Meaning |
|---|---|
| `--to-region REGION` | Make the copy in this region (default: the snapshot's own) |
| `--kms-key KEY` | Encrypt the copy with this KMS key (key ID, ARN or alias) |
| `--lock-days N` | Once the copy verifies, lock it in [governance mode](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-snapshot-lock.html) for N days (1 to 36500) |
| `--sha256` | Also calculate the SHA-256 of the whole copy, and its SHA-384 from the same read (both in the custody record; the `cdexp-sha256` tag holds the SHA-256). This reads its written blocks; blocks the snapshot does not list are hashed as zeros without a request |
| `--compare` | Also calculate the SHA-256 and SHA-384 of the source, and require both to match (reads both) |
| `--resume` | Wait for, and verify, the copy that an earlier run started (found by its `cdexp-copy-of` tag), if the command was interrupted. Needs `--compare`: a tag can be set by anyone allowed to tag snapshots, and AWS records no source on a copy, so only reading both sides shows the copy is the source's |
| `--custody-dir DIR` | Where to save the chain-of-custody record (default: `custody/` in the configuration directory) |

The copy is tagged `CreatedBy=CloudDiskExplorer-preserve` (not `CreatedBy=CloudDiskExplorer`, so
`aws close --delete-snapshot` never deletes it), `cdexp-copy-of` (the source snapshot ID), `cdexp-source`
(NAME), `cdexp-preserved` (the start time), `Name`, and, with `--sha256`, `cdexp-sha256`. If the source
already has such a copy in the destination region, the command stops, unless `--resume` is given.

The command waits until the copy is `completed`, and then until the EBS direct APIs see it. The checks,
always, read through the EBS direct APIs:

- The copy and the source have the same size.
- The copy lists the same written blocks as the source.
- Sampled ranges have the same SHA-256 in both: the first and last MiB and up to 16 written ranges, picked
  with a random seed drawn for this run. The seed and the offsets are in the custody record.
- Cloud Disk Explorer finds the same partitions and file systems in both.

If a check fails, the command stops with an error, and does not lock the copy.

The lock is an EBS snapshot lock in governance mode: users with the IAM permission can still remove it or
shorten it. Cloud Disk Explorer never sets compliance mode, which nobody can undo after its cooling-off
period. Set it yourself when you are ready.

The chain-of-custody record is a JSON file. It has the tool version, the command, the signed-in identity
(its ARN), this computer's name, the start and end times, the source (account, region, snapshot ID, volume,
size, encryption, start time), the destination (region, snapshot ID, encryption and KMS key), the check
results, the hashes and the lock. It is saved with mode 0600 on this computer only; it is not uploaded.

```
$ cdexp aws preserve web01 --to-region eu-central-1 --sha256 --lock-days 365
preserved web01 as snap-0fedcba9876543210 (eu-central-1): verified
sha256    5d1f0c...e94b
custody   /home/analyst/.config/clouddiskexplorer/custody/aws_eu-central-1_snap-0fedcba9876543210.custody.json
```

Access: besides what `aws open` needs (`ebs:ListSnapshotBlocks` and `ebs:GetSnapshotBlock`, here on the
source and the copy), the caller needs `ec2:CopySnapshot`, `ec2:CreateTags`, `ec2:DescribeSnapshots`, KMS
rights for an encrypted source or `--kms-key`, and `ec2:LockSnapshot` for `--lock-days`.

Writes to AWS: the copy, its tags, and the lock (with `--lock-days`). The copy is stored, and billed, like
any snapshot. The source does not change.

### aws close

Forget a name opened with `aws open`, and optionally delete the snapshot.

```
cdexp aws close [--delete-snapshot] NAME
```

`--delete-snapshot` is allowed only for a snapshot Cloud Disk Explorer created; the snapshot's
`CreatedBy=CloudDiskExplorer` tag is checked again before deleting. Nothing is revoked: no access was
granted. The local cache and index are kept.

### gcp projects

List the projects `gcloud` can see: ID, name and number.

```
cdexp gcp projects
```

### gcp disks

List a project's persistent disks and snapshots, with the VM each disk is attached to. Reader disks made
by `gcp open` are left out.

```
cdexp gcp disks [--project PROJECT]
```

`--project` defaults to gcloud's (`gcloud config set project ID`).

A disk or snapshot encrypted with a customer's own key has a line under it, starting with `!`, that says what reading
it takes:

- **customer-supplied (CSEK)**: Google keeps only the key's SHA-256, and `gcp open` cannot give it the key, so it
  cannot be opened;
- **customer-managed (CMEK)**: the Cloud KMS key's name. It opens only if the key is enabled and Compute Engine's
  service agent (or the service account set for the key) may decrypt with it, which the listing does not say;
- a customer's key of a kind Google's answer does not name, or a snapshot that names no key although its source disk
  had one: whether it opens is not known.

No line means Google's own keys, which it undoes as the disk is read. BitLocker or LUKS inside the guest is separate
and not listed: once open, `cdexp info` shows it and `cdexp unlock` takes its key.

### gcp open

Google Cloud has no API that reads snapshot data. `gcp open` therefore creates a **reader VM**: an
e2-small VM (no external IP, no service account) with a disk made from the snapshot attached
**read-only**, serving the raw disk by range reads to clients that prove they hold a random token. Cloud
Disk Explorer reaches it through an IAP TCP tunnel (`gcloud compute start-iap-tunnel`), on a firewall rule
that admits only IAP's address range to the reader's port; the reader also drops connections from any other
address. The VM parses nothing on the disk.

```
cdexp gcp open --name NAME [--snapshot] [--project PROJECT] [--zone ZONE] [--hours HOURS] [--spot]
               [--new-reader] TARGET
```

| Option | Meaning |
|---|---|
| `TARGET` | A snapshot or disk name |
| `--name NAME` | The short name to use with other commands (required) |
| `--snapshot` | Required when `TARGET` is a disk: snapshot it first (labelled `created-by=clouddiskexplorer`) |
| `--zone ZONE` | Zone for the reader (default: the source disk's) |
| `--hours HOURS` | Google deletes a new reader VM after this many hours (default 8; 0.17 to 168) |
| `--spot` | Use a Spot VM: 60-91% cheaper, but Google may reclaim (delete) it at any time |
| `--new-reader` | Start a new reader even if one this machine started is running in the zone |

A disk or snapshot encrypted with a customer-supplied key (CSEK) is refused before anything is created: Google
does not keep the key, and there is no option to give it. Someone who has the key can make a disk from it, and a
snapshot of that disk under Google's keys or a Cloud KMS key, to open instead. With a Cloud KMS key (CMEK) the command
warns, names the key and goes on; if Compute Engine's service agent may not decrypt with it, Google refuses to make the
disk. Opening under a CMEK has not been tested.

A new reader serves in about a minute. If a reader this machine started is already running in the zone
(same Spot setting, at least 10 minutes left), the snapshot is attached to it as another read-only disk
instead (about 30 seconds), once it has shown again that it is the one made here; if it does not, a new reader is started, with a warning. The reader's token and certificate, and this computer's own key for that reader, are kept in `$CDEXP_CONFIG/gcp/VM.json` (mode 0600), and the token
reaches the VM through its instance metadata. It never travels with a request: each request carries an HMAC
made with it, and each answer must carry the reader's HMAC over the request and the bytes sent, so nothing
else that listens on the tunnel's local port can learn the token or pass off its own bytes as the disk.
What passes through the tunnel is also encrypted from this computer to the reader (TLS 1.3). The reader makes its own
private key, which never leaves the VM, and a certificate, the only one trusted for it. A program that holds the tunnel's
local port cannot read what passes. Anyone who may read the VM's metadata in the project can have the token, but
the reader answers only the computer that made it: the key for that never leaves it. So a reader cannot be read from another
computer. Readers started by earlier versions of Cloud Disk Explorer do not encrypt, do not check this, have a key that can be read in the project, or start with the evidence attached, and are refused:
`gcp close` them and `gcp open` again. The local cache follows the snapshot, so opening it again
through another reader reuses it.

The certificate is read through Google's API, as a guest attribute of the VM. The account needs the permission
`compute.instances.getGuestAttributes` (it is in Compute Instance Admin (v1)). If an organization policy turns guest
attributes off, or no certificate comes within 5 minutes, `gcp open` stops, says so, and deletes the VM and the disk that it
made. This has been tested on Google Cloud (2026-12-26), with guest attributes turned off on the VM and not by a policy.

The VM starts without the evidence: the disk made from the snapshot is attached when the certificate has come. Do not restart a
reader. Its key is in its memory only, so what it serves after a restart is refused: `gcp close` it and `gcp open` again.

**Several at once.** `gcp open`, `gcp close` and `gcp cleanup --yes` take turns in a project, whether they run in
terminals or in the GUI: a reader is never deleted while another command attaches a disk to it. One that has to
wait says so every 10 seconds, and gives up after 30 minutes with no reader changed; Ctrl-C ends the wait. If the
other command is killed, the wait ends by itself. Taking the snapshot (`--snapshot`) and waiting for a reader to
boot are not part of a turn, and other projects do not wait. This works between commands that share one
`$CDEXP_CONFIG` on one computer: two computers that open and close readers in the same project at the same
moment do not see each other.

**Costs.** The VM and its disk cost money while they run. `gcp close` deletes them. As a backstop,
Google deletes the reader VM at its time limit (`--hours`), even if Cloud Disk Explorer is not running;
the disk made from the snapshot then **stays** (Google auto-deletes only disks attached read-write) and
is still billed until `gcp close` or [`gcp cleanup --yes`](#gcp-cleanup). `gcp open` warns about such
leftover disks. Throughput through the tunnel was about 7 MiB/s from a home connection, which was the
connection's own speed.

Writes to the project: the snapshot (only with `--snapshot`), the reader disk, the VM, and the firewall
rule `cdexp-allow-iap-to-reader` (deleted with the last reader). A rule of that name that Cloud Disk Explorer
did not make, or that allows more than IAP's range to tcp:8443 on VMs tagged `cdexp-reader`, stops `gcp open`
with a message; check it, and delete it to let Cloud Disk Explorer make its own. A rule this computer did not make
(see [`gcp cleanup`](#gcp-cleanup)) is never deleted.

### gcp preserve

`--seal` seals the custody record when it is written, asking for the seal passphrase first (`--passphrase-stdin` reads it from standard input); `--timestamp` with it adds a trusted timestamp from the service `seal tsa` named; see [seal](#seal).

Make a snapshot of a saved snapshot in an evidence project. Then check it and record what was done.

```
cdexp gcp preserve --to-project PROJECT [--snapshot-name NAME] [--storage-location LOCATION] [--sha256]
                   [--compare] [--resume] [--custody-dir DIR] [--seal [--timestamp]] [--passphrase-stdin] NAME
```

NAME is a snapshot opened with `gcp open`. Google Cloud has no snapshot-to-snapshot copy, so Cloud Disk
Explorer makes one in three steps, all inside Google Cloud:

1. A temporary disk is created from the source snapshot in the evidence project, in the reader's zone
   (labelled `created-by=clouddiskexplorer` and `cdexp-role=preserve-temp`).
2. That disk is snapshotted as the copy.
3. The temporary disk is deleted. If the deletion fails, the command says so: delete the disk yourself.

| Option | Meaning |
|---|---|
| `--to-project PROJECT` | The evidence project to make the copy in (required) |
| `--snapshot-name NAME` | The copy's name (default: `cdexp-preserved-SNAPSHOT-TIME`). An existing snapshot is never overwritten |
| `--storage-location LOCATION` | Where Google stores the copy: a region or multi-region, for example `us` (default: Google's choice) |
| `--sha256` | Also read the copy through a reader VM and calculate its SHA-256, and its SHA-384 from the same read (both in the custody record; the labels hold the SHA-256; costs VM time; the reader is closed afterwards) |
| `--compare` | Also read the source, through NAME's reader, and require sampled ranges, volumes and the two hashes to match |
| `--resume` | Verify a copy that an earlier run made (the same `--snapshot-name`), if the command was interrupted. Needs `--compare`: the temporary disk, Google's record of where the copy came from, is gone, and labels can be set by anyone allowed to, so only reading both sides shows the copy is the source's |
| `--custody-dir DIR` | Where to save the chain-of-custody record (default: `custody/` in the configuration directory) |

The copy is labelled `created-by=clouddiskexplorer-preserve` (not `created-by=clouddiskexplorer`, so
`gcp close --delete-snapshot` never deletes it), `cdexp-copy-of` (the source snapshot), `cdexp-source`
(NAME), `cdexp-preserved` (the start time), and, when hashed, `cdexp-sha256-1` and `cdexp-sha256-2` (the
two halves of the SHA-256: a label value holds at most 63 characters).

The checks, always:

- Google reports the copy as `READY`, with the same size as the source.
- Google's own records show where the copy came from: the temporary disk was made from the source
  snapshot's ID, and the copy from the temporary disk's ID.

With `--resume`, the temporary disk is gone, so there is no provenance to check, and `--compare` is required.
Without `--resume`, these checks do not read the content. With `--sha256`, the copy is opened through a reader VM (as
`gcp open` does: a reader this machine started in the same project and zone is reused), hashed, and
closed. With `--compare`, the source is read too, through NAME's reader, which must still be running (and NAME
must still be saved as that reader's source, not re-added for another); the copy and the source must then have the same sampled ranges, the same partitions and file systems, and the
same SHA-256. The samples are picked with a random seed drawn for the run, as in `azure preserve`; the seed and
the offsets are in the custody record. If a check fails, the command stops with an error.

Google Cloud has no snapshot lock. Protect the copy with the evidence project's IAM, for example by
letting few people delete snapshots there.

The chain-of-custody record is a JSON file. It has the tool version, the command, the signed-in `gcloud`
account, this computer's name, the start and end times, the source (project, snapshot, ID, size, source
disk), the destination (the temporary disk and the copy as Google describes them), the check results and
the hashes. It is saved with mode 0600 on this computer only; it is not uploaded.

```
$ cdexp gcp preserve web01 --to-project contoso-evidence --snapshot-name case42-web01 --compare
preserved web01 as contoso-evidence/case42-web01: verified
sha256    5d1f0c...e94b
custody   /home/analyst/.config/clouddiskexplorer/custody/gcp_contoso-evidence_case42-web01.custody.json
```

Access: your `gcloud` sign-in needs to use the source snapshot, and to create and delete disks and create
and label snapshots in the evidence project. `--sha256` and `--compare` also need what `gcp open` needs in
the evidence project.

Writes to Google Cloud: in the evidence project, the temporary disk (deleted) and the copy with its labels.
With `--sha256` or `--compare`, also a reader VM, its disk and the firewall rule
`cdexp-allow-iap-to-reader`, removed afterwards as `gcp close` does. The copy is stored, and billed, in the
evidence project. The source does not change.

### gcp close

Delete the reader VM and its disk (or, when other names share the reader, detach and delete only this
name's disk), and optionally the snapshot.

```
cdexp gcp close [--delete-snapshot] NAME
```

`--delete-snapshot` is allowed only for a snapshot Cloud Disk Explorer took; its label is checked before
deleting. Anything not labelled `created-by=clouddiskexplorer` is never deleted. The firewall rule goes
with the last reader. The local cache and index are kept.

If `gcp close` fails or is stopped while it deletes the reader, run it again. Until then `gcp open` starts a new
reader rather than share one that may be about to go.

### gcp cleanup

List reader disks that no VM uses: left when Google deleted their reader at its time limit, or reclaimed
a Spot reader.

```
cdexp gcp cleanup [--project PROJECT] [--yes]
```

Without `--yes` it only lists them. With `--yes` it deletes those this computer made (they are copies made from
snapshots; the snapshots stay), forgets the names that read them, and deletes the firewall rule it made when no reader
is left.

Labels do not decide this, since anyone who may edit the project can write them. When Cloud Disk Explorer makes a
resource it keeps Google's own number of it in `gcp-made.json`, and every deletion (here, in `gcp close` and in
`gcp preserve`) first compares that number with the one of the resource there now. A disk with the reader's labels and
no matching record is listed apart, with the reason, and never deleted: another computer or an earlier version made it,
or somebody else did. If it is yours to delete, use `gcloud compute disks delete`. The same holds when `gcp-made.json`
is lost or damaged.

The number is the one in Google's own record of the operation that made the resource (`gcloud compute operations list`), not
that of what has the name afterwards. When Google lists no such operation, or more than one for the name, the resource is
not kept as this computer's: a warning says so and gives the command that deletes it. The account needs to be allowed
to list operations (`compute.zoneOperations.list`, `compute.globalOperations.list`). Google's reference says that the
operation of a snapshot can name the disk it is taken from; if it does, `gcp close --delete-snapshot` refuses and gives the
command. On Google Cloud (2026-12-26) the numbers were found and `gcp close --delete-snapshot` deleted a snapshot made by `gcp open`; the
refusals have been tested with a stand-in only.

Before anything is read, `gcp open` checks by those numbers that the reader and its disk are the ones made here. Google must also
say that the disk was made from the snapshot asked for, that only this reader uses it and has it read-only, and that no VM had it
before. A snapshot made with `--snapshot` must be of the very disk asked for, and its name must not have been made twice. When Google lists no operation that made the snapshot,
this cannot tell it from another of the same disk that somebody put in its place moments later, so it stops, reads nothing and leaves the
snapshot. Look at the snapshot's disk and time, and if they are right open it by its name (`gcp open SNAPSHOT`): that it is the right one is then
your statement, and its number is kept from there on. If the other checks fail, or if no number of the reader or its disk
could be kept, it stops and deletes what it can show it made. Someone
who may edit the project can still put another disk in the reader after that check.

The number is compared just before the deletion, which Google takes by name: someone who may delete and make resources in the project, and puts
another of the same name there between those two calls, has that one deleted.

### gui

Start the graphical browser: a local web server on 127.0.0.1 plus a browser page.

```
cdexp gui [--port PORT] [--no-browser] [--exit-on-stdin-eof]
```

| Option | Meaning |
|---|---|
| `--port PORT` | Port to listen on (default: a random free port) |
| `--no-browser` | Print the session URL, which includes the session token, instead of opening a browser |
| `--exit-on-stdin-eof` | Stop when standard input reaches end of file. For a program that runs `cdexp gui` as a child with a pipe as its stdin (an MCP server, for example): when the parent closes the pipe or dies, even by `SIGKILL`, `cdexp gui` stops and cleans up as after Ctrl+C. Input written to the pipe is ignored. Don't use it with stdin redirected from `/dev/null`, which ends at once |

Stop it with Ctrl+C. See [gui.md](gui.md).

### case

`--seal` seals the record at its close (`case close --seal`) when it is written, asking for the seal passphrase first (`--passphrase-stdin` reads it from standard input); `--timestamp` with it adds a trusted timestamp from the service `seal tsa` named; see [seal](#seal).

```
cdexp case open DIR [--name NAME] [--authority TEXT]
cdexp case authority TEXT
cdexp case show [--json]
cdexp case close [--seal [--timestamp]] [--passphrase-stdin]
cdexp case note TEXT
cdexp case bookmark DISK PATH [-v VOLUME] [--note TEXT] [--hash]
cdexp case notes [DIR] [--json]
cdexp case verify [DIR] [--json]
cdexp case report [DIR] [--format markdown|json] [-o FILE]
```

The examination record: a log Cloud Disk Explorer writes as you work. `case open` opens a case in the folder
`DIR` (made if needed). Until `case close`, every `cdexp` command you run, in any terminal, adds two lines to
`DIR/examination-record.jsonl`: one as it starts and one as it ends, so a command that is killed, or a machine
that stops, still leaves the line it started with. With no case open, nothing is recorded; `case show` says which
case is open, and the GUI's title bar shows it (`Case: NAME · recording`, or `No case open`).

Each line is one JSON object:

| Key | Meaning |
|---|---|
| `seq` | The line's number, from 0 |
| `prev` | The SHA-256 of the line before it (64 zeros on the first line) |
| `event` | `case opened`, `case reopened`, `command started` (written as a command starts: its `command`, `options` and `started`), `command` (written as it ends), `gui` (a GUI request, below), `authority`, `note` and `bookmark` (below), `case closed`, or `libraries` (below) |
| `case`, `authority` | The case's name, and what the work is done under, as `case authority` last set it |
| `examiner`, `host`, `pid`, `build` | Your user name, the computer, the process, and the exact build ([Version](#version)) |
| `libraries` | The versions of the libraries the build reads data with, as a digest: the first 16 hex digits of the SHA-256 of their sorted JSON. The first line naming a digest comes after a `libraries` line that lists the versions themselves (`digest`, `libraries`), so a library upgraded in the middle of a case shows |
| `command`, `options` | The command (`ls`, `hashsets add`) and its options. A secret's value (`--recovery-password`, `--passphrase`) is written as `(given; not recorded)`; a file holding one is named, its contents are not. A URL is written as its scheme and host, with its last path segment only when that is a file name (`https://host/…/disk.vhd`; otherwise `https://host/(path not recorded)`), a query can hold a SAS token, and a share link's token can be in its path. A URL with a user name or password in it is not written at all, and a source with an `@` anywhere after its first `://` is written as `(a source with credentials in it; not recorded)`. A `chain:`, `parents:`, `inner:` or other source with a URL in it is written as its kind and its URLs only, `(its other parts not recorded)`: a `+` or `#` inside a URL splits it into pieces that cannot be told from the source's other parts |
| `started`, `ended`, `status` | UTC times, and the exit status (0 for success; see [Exit status](#exit-status)) |
| `start_seq` | On a `command` line: the `seq` of its `command started` line |
| `output_cut` | `true` where the program that the output went to stopped reading before its end (`cdexp ls ... \| head`), so what was seen is not all of it. The `status` is 0 there. Only there when it is so |
| `exports` | For `cp`, `collect` and other exports: each manifest written to, the rows the command added to it, how many of them are of copies that are not whole files (`not_whole`, only when there are any), and the manifest's SHA-256 after. The GUI's `gui job ended` line has the same for an export, a collect and a carve (`[]` when it copied nothing) |

`case authority TEXT` sets the authority recorded from then on, for example a warrant and its scope, or
consent. An image can be searched again later under another authority (*United States v. Ganias*, 2d Cir. 2016,
en banc, left that question open), so set it each time it changes. `case authority ''` clears it.

**Notes and bookmarks.** `case note TEXT` adds your own note to the record (`-` reads it from standard input; up
to 65,536 characters), as a `note` line with its `text` and `at` (UTC). `case bookmark DISK PATH` adds a `bookmark`
line for one entry of the evidence, addressed as for [stat](#stat) (a path, or `@N`), with your `--note` as its
`text`. Its `item` says where the entry is and what it was when you bookmarked it: `disk` (written as every line
writes a source: a URL as its host and file name), `volume`, `fs`, `path`, `ref`, `kind`, `size`, `deleted`, and
`times_ns` (its `btime`, `mtime`, `ctime` and `atime` that the file system keeps, in nanoseconds since 1970;
`times_local` true on FAT, whose times are the writer's local clock with no zone). With `--hash`, cdexp reads the
file and adds its `sha256`, and for a deleted file whose clusters are in use again, or not known not to be, a
`sha256_note` that says so. A line written through the API by someone other than the examiner the record names (an
agent, through the MCP server) carries `written_by`, and `case notes` shows it. Notes and bookmarks are chained like every other line, so one changed or removed later
shows in `case verify`. `case notes` lists them in the record's order (`--json`: the lines themselves). They need an
open case: with none, nothing is recorded and the command says so.

**Tamper evidence.** `case verify` checks the chain. If a line before the last line was changed, removed or added, the
line after it fails, and the exit status is 1. **`case verify` cannot find these changes from the record alone:**

- Lines that were removed from the end of the record
- A change to the last line
- A rewrite of every line from the changed line to the end.

To find them, you need the hash of the last line (SHA-256). `case close` and `case verify` print this hash, with the
SHA-384 of the whole record file beside it (`record_sha384`). Put the two hashes in your notes or report, where a later
rewrite cannot reach them. Then compare them with the hashes that `case verify` prints. The record is a file on your
computer. It is not signed.

**Report sections.** `case report` drafts three sections for your report from a record. Every section is marked as
a draft for you and counsel: it paraphrases the rules and is not legal advice. What must not be missed before it is
signed comes first, under "Before this draft is signed": how many copies are not the whole files they were copied from,
how many downloads are not, of how many copies of deleted files that is not known, and which manifests or GUI exports
the draft could not check. `case report` prints the same on stderr.
- **The record:** whether it verifies, its last hash, the period, the authorities recorded (and how many actions
  had none), the sources, the actions with how many ended in an error, and each command that started and has no
  line saying it ended (killed, or the machine stopped), with its process; likewise each GUI request and each job a
  GUI request started (an analysis, an export) with no end line: the GUI stopped while it ran. The bookmarked entries
  (`case bookmark`), each with its line, time, source, volume, path, kind, size and SHA-256 (when taken), and how
  many notes the record holds. The text of notes and of bookmarks' notes is not copied in: it is your own, and a
  draft may be disclosed. A job still running
  when its case is closed ends in that case's record all the same, its line marked `after_case_closed`. GUI lines from before 2026-11-25 have no start line, so they are not listed.
- **Tools and their limits** (ISO/IEC 27042 9.2): each build the record names (flagged when it had uncommitted
  changes, or is not the build drafting the report), the libraries each one read data with, as the record names
  them (an action recorded before cdexp named them gets the drafting build's, said so), the validation report that covers each action
  (actions no report covers are listed), and the limits the tool does not report at the time.
- **Certification drafts** (FRE 902(14) for copied data, 902(13) for records the process generates): the build, the
  hash algorithm and each export's manifest. Each manifest's SHA-256 is checked against the one recorded, and each
  copy is hashed again against its manifest row (`matches`, `differs`, `missing` or `unreadable`): every row, however many,
  counted (the table lists 200; the JSON data lists up to 100,000 and counts the rest). A copy that matches and is not the
  whole file reads `matches its manifest row, but the copy is not the whole file: REASON`: such rows are listed after
  the first 200 too, and statement 4 counts them. The GUI's exports are checked like `cp`'s; one recorded before
  2026-12-23 is named as not checked, since the record did not name its manifest then. The draft says each copy was
  hashed again only when every manifest was read in full and every copy was found and read; else it gives how many were, and a
  warning at its top says that the others are not certified. An export that could not be is named, and its copies are
  not certified by the draft. A manifest that no longer begins with what was recorded (another file at its path, or
  one edited) is said to be that, and none of its copies is checked; rows that no
  export in the record added (another tool, or cdexp with no case open) are counted and said, and not checked; when more
  rows are listed than the recorded exports added, the draft says how many, and that which ones is not known.
  SHA-256 is justified by second-preimage resistance of the hash the manifest keeps.
  The rule's notice requirement
  is stated. What only the certifier can say (who they are, their qualification, how they know, the declaration) is
  left as a `[bracketed]` placeholder. The GUI's downloads (a file, a byte range, a saved result) are listed after
  the exports with the SHA-256 and size of the bytes the server sent and whether the response ended: they have no
  manifest, and the program does not know where the browser saved them, so hash each saved copy and compare. A
  download recorded before 2026-11-25 has no hash (a saved result's has, from that day).
- **The tool's part of an expert disclosure** (Rule 16(a)(1)(G), Rule 26(a)(2)(B)): its description, the versions
  used, validation and limits. The witness's own opinions, bases, qualifications and history are left to the
  witness.

`-o FILE` writes the draft and never writes over an existing file.

`case open` on a folder that already has a record verifies it first, and refuses one that does not verify. The
record does not replace your notes: it says what was run, not why.

A command's line is written when the command ends. A process that is killed (rather than stopped with Ctrl+C)
leaves no line. A record that cannot be written gives a warning on stderr, and the command's result still stands.
A `cdexp gui` running while a case is open records what it reads and exports, and what changes state, one
line per request (`"event": "gui"`): file downloads (the GUI's file views among them), raw byte reads, the
registry and the accounts, network, system and USB views, analysis result downloads, and every `POST` and `DELETE`
(adding a disk, indexing, exports, analyses, unlocking, opening and closing cloud disks). Each line has `action`
(the route without the disk and volume: `GET download`, `POST analysis journal`), `disk`, `volume`, `query`,
`body` and `status` (`ok`, or the HTTP error status). The body of an unlock or a storage key is written as
`(given; not recorded)`. A download by single-use ticket is recorded only once the ticket is redeemed, with the
file the ticket names (`"by": "ticket"`); a request with neither the session token nor a valid ticket is not
recorded. Browsing is not recorded: listing folders, finding files, an entry's metadata,
and polling jobs. Each line is written after its response is sent. The `gui` command gets a line of its own when
it stops.

### seal

```
cdexp seal key [--passphrase-stdin]
cdexp seal fingerprints
cdexp seal file PATH [--passphrase-stdin] [--timestamp]
cdexp seal tsa [URL] [--clear]
cdexp seal verify SEAL --trust FINGERPRINT,FINGERPRINT [--tsa-roots PEM] [--json]
```

A seal is a signed statement about one file Cloud Disk Explorer wrote: an export manifest (`cdexp-manifest.csv`), a
custody record (`azure`, `aws` or `gcp preserve`), or the case record (`examination-record.jsonl`) at a checkpoint.
It says what was observed, never a conclusion: the file's name, size, SHA-256 and SHA-384, its counts (a manifest's
rows, rows NOT EXPORTED and copies that are not whole files; the record's lines and last hash), the build that sealed it, and the time by this
computer's clock, marked as not attested. The design is docs/design/evidence-seal-keys.md and
evidence-seal-statement.md.

- **The key:** `seal key` makes one pair once: ML-DSA-87 (FIPS 204, a post-quantum signature) and Ed25519. It is
  saved in the configuration folder (`seal-key.json`, readable by your account only), encrypted under a passphrase
  of at least 12 characters (scrypt, then AES-256-GCM). It is never replaced: move it away to make another. It
  prints the two fingerprints; `seal fingerprints` prints them again, with no passphrase. Give them to whoever will
  verify your seals by a route other than the seals: they are what a verifier trusts.
- **Sealing:** `seal file PATH` asks for the passphrase each time (none is kept), signs, and writes
  `PATH.seal.json` beside the file, never over one there. Both signatures are over the same canonical statement:
  ML-DSA-87 with the context string `cdexp-seal-v1`, Ed25519 over that string, a NUL and the statement.
- **Verifying:** `seal verify` needs no key and no network. Each check is one line, `ok` or `NOT`:
  - the seal parses and its statement is canonical;
  - its signers are the keys it carries, and both are among the fingerprints given with `--trust`;
  - the ML-DSA-87 signature holds, and the Ed25519 signature holds (both are needed: one alone fails the seal);
  - the file beside it, of the name it seals, has the size, SHA-256 and SHA-384 sealed.

  For a manifest that is as sealed, a `note:` line says how many of its copies are not the whole files they were copied
  from, counted from the manifest, so for older seals too; it fails nothing (`--json`: `not_whole`).

  It exits 1 if any check fails. A seal moved beside another file fails, and so does a changed or stripped
  signature or a changed statement.

**Sealing as you go:** `--seal` on `cp`, `collect`, `azure preserve`, `aws preserve`, `gcp preserve` and
`case close` asks for the passphrase and checks it before the command starts (a mistyped one cannot cost a long
export), then seals what the command wrote: the manifest (a manifest listing files NOT EXPORTED is sealed too), the
custody record, or the record at its close. `--passphrase-stdin` reads it from standard input. A manifest sealed
again after a later export into its folder gets `cdexp-manifest.csv.seal-TIME.json`: a seal is never replaced.
`--timestamp` with `--seal` adds a trusted timestamp, under the rules of `seal file --timestamp` below: the service
must be named first (the command stops before any work if none is), and if no timestamp comes back no seal is
written. The work the command did is kept and said to be NOT sealed; `seal file` seals it later.

**A trusted timestamp** (RFC 3161) shows a seal existed by a time an authority signed, not only by this computer's
clock. None is asked for unless you choose: there is no default service. `seal tsa URL` names one (your lab's, or a
public one); `seal tsa` shows it and `seal tsa --clear` forgets it. Then `seal file --timestamp` sends the service
the SHA-384 of the seal's two signatures, and nothing else: the service sees your address and the time. If no
timestamp comes back, no seal is written. The token is kept in the seal; `seal verify` checks it:
- the token parses and asks for that digest with the nonce sent;
- the authority's signature holds, by a certificate made for timestamping only, whose validity holds the time;
- with `--tsa-roots PEM` (the authority's root certificates), its chain to one of them. Without that option the
  chain is not checked; the line is marked `--`.

The time and the authority's name are printed. Today's timestamp authorities sign with classical keys (RSA,
ECDSA); the seal's own signatures are post-quantum.

## Version

`cdexp --version` prints the exact build, for example `Cloud Disk Explorer 0.1.0.dev0+g9c8f1be0`: the version, then
`+g` and the first 8 hex digits of the git commit the code runs from. `.dirty` after it means files the
repository tracks had changes on top of that commit; `.unknown-tree` means that could not be checked (no `git`
on the PATH). An installed package names the commit it was built from; one built without a repository (from a
source archive) shows the plain version. Record it in your case notes with the manifest.

The build is also stamped on what Cloud Disk Explorer writes, so an output names the code that made it:

| Output | Where |
|---|---|
| `cdexp-manifest.csv` | the `tool_version` column of each row |
| a file written with `--output` | `OUTPUT.provenance.json` beside it (below) |
| the index of each volume | its metadata: `tool_version`, and `tool_libraries` (JSON) |
| `audit.jsonl` of a cloud or remote disk | a first line per session, `"event": "session"` (see [The audit log](#the-audit-log)) |
| `preserve` custody records | `version` and `libraries` |
| `cdexp about`, the GUI's `GET /api/info` | the first line; `build` |

`OUTPUT.provenance.json` records the analysis and format, `read_from` (each disk and volume the command read,
with its file system; a disk given as a URL is written as its host and file name, as in the
[examination record](#case)), when the file was written (UTC), its size and SHA-256
(so a later change to the file shows), and the build: `version`, `commit`, `dirty` and `libraries`, the
installed versions of the parsers cdexp reads data with (the dissect packages and the optional readers). A
parser is part of the method: a laboratory that validated one build validated those versions too. It is written
again with the output on each run; for a pipe or device given as `--output`, none is written. Output to stdout
has none: use `--output` for a file you will cite.

It also has `source_reads`: how the reads of this command went, also when nothing is missing. An open case's record has the
same for each command, exports included, and the GUI's for each job.

| Field | Meaning |
|---|---|
| `all_answered` | `true` when the disk's source answered every read, at the first try or a later one, and the volume's index lacked no folder for want of an answer. When `false`, `source_failures` says what is missing. It says nothing of damage on the disk itself |
| `requests`, `bytes` | The requests that were answered, and the bytes of the disk they brought. 0 for a local image: its reads are not counted |
| `first`, `last` | When the first and the last of them were answered (UTC) |
| `failed_tries` | Tries of a request that failed, whether or not a later try was answered |
| `pages_read_before` | How often a page was given again that this run of cdexp had read before (for a command, normally 0; for a job of the GUI, by an earlier job) |
| `pages_from_cache` | How often a page came from the cache folder, where another run of cdexp had put it. `audit.jsonl` there has the time of each request |
| `version` | For a remote source: `strong` (every read is tied to one version by a strong ETag, or it is a snapshot), `weak` or `unversioned` (see `sources_not_strongly_versioned`). With several files, the weakest |
| `local_files` | How many local image files were compared, by size and time, with what they were when they were opened. 0: none was (a device, or a disk image inside another image) |
| `changed` | `true` when the source was seen to change after it was opened: a remote file has another version, or a local one another size or time. A warning says so too: what was read can be of two versions. `null` when a local file could not be looked at again. With `weak` or `unversioned`, or `local_files` 0, `false` only means that no change was seen |

## Exit status

| Status | When |
|---|---|
| `0` | Success. Also when the output pipe is closed early (for example `cdexp cat ... \| head`); an open case's record then has `output_cut`. |
| `1` | An expected error, reported as a one-line message on stderr, such as `not found: PATH`, `unknown disk ...`, `no volume '9'; available: 0, 1`, `unknown target ...`, a key that does not unlock the volume, or an `azure: ...`, `aws: ...` or `gcp: ...` error from the cloud's tools, or a `DMG: ...`, `E01: ...` or `optical: ...` message about an image that cannot be read. Also `cp` and `collect` when at least one file could not be copied for a reason other than the disk's source (see `3`), and `check-image` when the image does not verify (with `--sample`: when the sample finds damage). |
| `2` | Invalid command-line arguments (argparse usage error). Also any other error, including network and HTTP errors from the storage service. See below. |
| `3` | Finished, but incomplete: something of the disk was not read because its source did not answer (a server error or a lost connection after every retry, or a network share that went away). `cp` and `collect` too, when that is the only reason files were not copied. Also when a folder is missing from the volume's index because the source did not answer when it was built: for an analysis, `tree`, `find` and `cp -r` when such a folder lies under what was asked for, for `ls` when it is the folder listed or one above it. Its first note, and the last line on stderr, begin with `INCOMPLETE:` and say what is missing. A command that fails keeps its `1` or `2`. Damage of the disk itself is no such failure: it is said with its place, and the status stays as it is. |
| `130` | Interrupted with Ctrl+C. |

A read that fails is tried again, up to 4 times, with waits between the tries. After the first try that fails a line on
stderr says so, with the longest it can take:

```
a request to the disk's source failed (HTTP 503); it is made again, up to 4 times more, for at most about 4 minutes
```

A line of the same sort comes at most every 30 seconds. A request for what will be read next is made once, and its line
says that what needs it asks again. The next line comes before cdexp asks whether the source is still there (below). The
times are what the timeouts and the waits can add up to: a server that answers with errors at once takes about 40
seconds. Ctrl+C ends the command.

When the source does not answer, an analysis names the files it could not read:

```
INCOMPLETE: 2 files were not read because the source did not answer: /Users/x/a.db, /Users/x/b.db. Run it again
```

Reads that were for no file, but for the file system's own structures, are counted beside the files (`and 2 other
reads of the disk`). It goes on with the next file as long as the source is there. After each read that failed, cdexp asks the source again
for a block it gave earlier, past everything it has kept. If that fails too, the source is gone: the analysis stops at
once, since every read after it would wait out its retries as well, and keeps the rows it found before; the note says
so, and that what comes after was not looked at. It also stops after 25 files in a row that could not be read though the
source answers; from the third on, each one is said as it happens (`4 files in a row could not be read; the source
answers`), so that you can stop it yourself. What an analysis counts in all (its summary) is then left out, never given
as 0. An analysis that needs what it could not read (a journal, a table of the file system) ends with the source's error and status `2` instead, never
with "there is none". Where only something about a row could not be looked up (who a user is, whether a package is
installed now, whether a deleted file's blocks are free), the row stays and that column, its note or a note of the
analysis says `not read: the disk's source did not answer`; `installed_now` is empty then. With `-o FILE`, `FILE.provenance.json` has the same account as `source_failures`: the number of
failed `reads`, of `files` not read, the first 100 of their `paths` (the note says when there are more), `index_folders`
(below), and `stopped` with the reason when the run was ended early (`stopped_reason` has it in one word: `source-gone`
or `files-in-a-row`; more may come). The text format of a report has the note as well; CSV and JSON have rows only.

`cp`, `collect` and the GUI's export go on past a file that was not read, and stop trying when the source is gone. Each
file that comes after has its row in the manifest, `NOT EXPORTED: not tried: the disk's source is gone`.

Folders the source did not answer for when the volume's index was built are missing from every later run, though every
read of that run is answered. Such a run says so and names the command that builds the index again:

```
INCOMPLETE: 1 folder of the volume was not read when its index was built because the source did not answer, so what it holds is missing here. Build the index again: cdexp index web01 -v 1
```

Folders that are damaged on the disk are not counted there: building the index again would not bring them back. An index
built by an earlier version may not tell the two apart. It gives the warning it
always gave (`N directories could not be read when this index was built`), and the status stays `0`.

A command that fails (`1` or `2`) after a read got no answer has no output that could be incomplete. Its last line says
instead that the source did not answer, which may be why it failed. An analysis that ended with another error after such a
read shows the source's error, and its last line gives the other one too (`What then ended it, ...`): it may be for want of
that read, or be damage of the disk itself.

An unexpected error is printed as one line, followed by a hint:

```
cdexp: error: RemoteError: HTTP 403 Forbidden from the disk's source (the SAS or signed URL may have expired or been revoked) (https://md-xxxx.blob.storage.azure.net/…/abcd)
(set CDEXP_DEBUG=1 for details)
```

A read error's own text says "the disk's source", never its host or file name: the same text reaches results (a
file an analysis could not read says why in its row, and rows go into reports). Only this line, for the person
running cdexp, adds the source's scheme, host and file name in parentheses.

The message has every URL query string (SAS token) removed, including the bare `/path?...&sig=...` and
`?token=` forms that `requests` puts in its messages, and non-printable characters escaped. Expected
errors (status 1) are scrubbed and escaped the same way, since they can quote names from the evidence or
a URL (a differencing disk's parent). Cloud Disk Explorer never prints
a raw Python traceback by default. With `CDEXP_DEBUG` set to any non-empty value, it also prints the
traceback, with query strings removed in the same way.

Requests to the storage service are tried up to 5 times, with backoff, on network errors and on
HTTP 429, 500 and 503. Any other HTTP error status (for example 403 or 404) fails at once. A 403
error adds `(the SAS may have expired or been revoked)`, a 404 adds `(blob not found)`, and a 412 adds
`(the blob changed since it was opened: its ETag is no longer the one read first)`.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `CDEXP_CONFIG` | `~/.config/clouddiskexplorer` | Configuration directory: saved names, SAS files, keys, Azure state, GUI launch files |
| `CDEXP_CACHE` | `~/.cache/clouddiskexplorer` | Cache directory: downloaded pages, audit logs, indexes |
| `CDEXP_URL` | | The URL used when `DISK` is `-` |
| `CDEXP_KEEP_OPENSSL_CONF` | | `1`: a packaged build keeps `OPENSSL_CONF`, `OPENSSL_CONF_INCLUDE`, `OPENSSL_MODULES` and `OPENSSL_ENGINES`, which it otherwise takes out for itself and the programs it starts, because they make OpenSSL load code from outside the package. For a proxy or FIPS setup that needs them. Other installs always keep them |
| `CDEXP_STRICT_SOURCE` | | `1`: refuse a web source that gives no strong ETag (as `--strict-source`); see [Files, keys and caches](#files-keys-and-caches) |
| `CDEXP_REUSE_UNVERSIONED` | the GUI's setting, off in a fresh install | `1`: for a web source that gives no strong ETag, give bytes already read again without asking the source (as `--reuse-unversioned`); `0`: ask the source at every read, whatever the setting |
| `CDEXP_HASHLIB` | | `1`: on Windows ARM64, compute every hash with Python's own library, not Windows' (the hashes are the same: this repeats a result both ways). No effect elsewhere |
| `CDEXP_ALLOW_SLEEP` | | Set to `1`, cdexp lets the computer go to sleep while it works. Otherwise, on macOS and Windows, a command or a GUI job that runs for more than a minute holds off idle sleep until it ends. The display still turns off, and a closed lid still puts the computer to sleep |
| `CDEXP_DEBUG` | | If set to a non-empty value, unexpected errors also print a traceback (with SAS tokens removed) |
| `CDEXP_USER_AGENT` | `cdexp/VERSION` | The User-Agent header of every request to an HTTP or HTTPS source (and `preserve`'s). Some servers refuse a client library's own (one was reported answering `python-requests` with HTTP 406). A value with a line break or other control character is refused before any request |
| `AWS_PROFILE` | | The default `--profile` of the `aws` subcommands |

The older names `AZVHD_CONFIG` and `AZVHD_CACHE` are still read when the new ones are unset.
`XDG_CONFIG_HOME` and `XDG_CACHE_HOME` are not consulted. `CDEXP_GUI_URL` is used only by the
frontend development server; see `frontend/README.md`.

## Files, keys and caches

Every `cdexp` command (including `gui`) sets the process umask to 077 before it does anything else.
So every file and directory Cloud Disk Explorer creates (configuration, caches, indexes, audit logs, saved keys,
and the files and directories that `cp`, `collect` and GUI exports write) is readable only by you:
mode 0600 for files and 0700 for directories. Directories that already existed keep their mode.

On Windows a mode means nothing, and a new file would take its folder's access list. There each of these files and
folders gets an access list of its own, inherited from nothing: full control for you (your account's SID), SYSTEM and
Administrators, and nobody else. The configuration and cache folders get it once (what is made in them inherits it);
saved keys, URLs, tokens and custody records are created with it, and are **not saved** where it cannot be set (a FAT or
exFAT drive): keep `CDEXP_CONFIG` and `CDEXP_CACHE` on NTFS. Exported files get it too; the folder exported into keeps
its own. The **Mode** column below is macOS's and Linux's. See [platforms.md](../platforms.md).

### Configuration (`$CDEXP_CONFIG`)

| Path | Mode | Written by | Content |
|---|---|---|---|
| `$CDEXP_CONFIG/` | 0700 when Cloud Disk Explorer creates it | | |
| `sources.json` | 0600 | `add`, `azure open`, `azure close`, GUI | `{NAME: VALUE}` where `VALUE` is a URL, `@/path/to/url-file`, or a local image path |
| `sas/NAME` | 0600 (directory 0700) | `azure open`, `azure renew` | One SAS URL |
| `azure.json` | 0600 | `azure open`, `azure renew`, `azure close` | `{NAME: {"snapshot": ID, "created_by_cdexp": bool, "expires": UNIX_TIME}}` |
| `aws.json` | 0600 | `aws open`, `aws close` | `{NAME: {"snapshot", "region", "profile", "created_by_cdexp"}}` |
| `gcp.json` | 0600 | `gcp open`, `gcp close`, `gcp cleanup` | `{NAME: {"project", "zone", "snapshot", "vm", "disk", "device", "created_by_cdexp", "started", "expires", "spot"}}`; `"closing": true` from when `gcp close` begins to delete the reader |
| `gcp-made.json` | 0600 | `gcp open`, `gcp close`, `gcp cleanup`, `gcp preserve` | `{"KIND/PROJECT/ZONE/NAME": {"kind", "project", "zone", "name", "id", "at"}}`: Google's number (`id`) of each resource made here, `null` for one asked for and not seen made. The only proof a deletion takes: do not delete this file while a reader is open |
| `gcp/VM.json` | 0600 (directory 0700) | `gcp open` | `{"project", "zone", "vm", "id", "token", "certificate", "client", "key"}`: Google's number of the reader VM, its random token, the one certificate trusted for it, and this computer's own certificate and private key for that reader; `"key"` says that the reader's own was made on it. Deleted when its reader is closed. (`VM.token`: from an earlier version, whose reader is refused) |
| `gcp/project-ID.lock` | 0600 | `gcp open`, `gcp close`, `gcp cleanup`, `gcp preserve` | Empty: the lock by which these take turns in a project. Stays; it holds nothing up when no command runs |
| `case.json` | 0600 | `case open`, `case authority`, `case close` | The open case: `{"dir", "name", "authority"}`; none when no case is open |
| `seal-key.json` | 0600 | `seal key` | Your seal key pair (ML-DSA-87 and Ed25519), encrypted under your passphrase (scrypt, AES-256-GCM); its public keys in clear. Never replaced |
| `seal-settings.json` | 0600 | `seal tsa` | The RFC 3161 timestamp service `seal file --timestamp` asks; none unless you name one |
| `placements.json` | 0600 | `azure open`, `aws open`, `gcp open`, `locate`, `place` | Where each saved name lives, for `sources --tree` and the Explorer tree |
| `azure-accounts.json` | 0600 | `azure` subcommands, `locate`, `place` | Tenant and subscription names, refreshed whenever `az account list` runs |
| `keys/<16 hex>.json` | 0600 (directory 0700) | `unlock`, the GUI's **Unlock…** | `{"disk": DESCRIPTION, "binding": HASH, "volumes": {LABEL: KEY}}`. See below. The file name is the first 16 hex digits of the SHA-256 of the `DISK` argument. |
| `gui/launch-<16 hex>.html` | 0600 (directory 0700) | `gui` | A page that redirects the browser to the session URL. Deleted after 15 seconds and when the server stops. |

In a key file, `DESCRIPTION` is the saved name (or, for a raw `DISK` argument, the URL without its
query string, `URL in FILE`, or the image path). It never holds a SAS token. `KEY` is an object
with one of these fields, plus `detached_header` for a LUKS volume with a detached header:

| Field | Value |
|---|---|
| `bek` | BitLocker external key file, as `{"base64": "..."}` |
| `recovery_password` | BitLocker recovery password, a string |
| `passphrase` | LUKS passphrase: a string, or `{"base64": "..."}` if it is binary (a passphrase from Key Vault is stored this way) |
| `keyfile` | LUKS key file, as `{"base64": "..."}` |
| `detached_header` | `"LABEL:PATH"` of the detached LUKS header on the same disk. A reference: the header itself is not stored. |

Byte values are stored as `{"base64": ...}` so they are read back as bytes. Key files from earlier
versions, which stored `bek` and `keyfile` as plain base64 strings, are still read.

`binding` is a hash of what the name stood for when the key was saved: the snapshot or blob of an
`azure open` name, the snapshot of a Google Cloud reader, otherwise the source without its query string.
If the name now stands for other evidence, the keys are not used, and the next saved key replaces them.
Key files without `binding` (from earlier versions) are used as before.

`gui` also tightens an existing `gui/` directory to 0700. Back up and protect this directory like
any other credential store. Anyone who can read it can read the disks while the SAS URLs are valid,
and can decrypt the volumes whose keys are saved.

### Cache (`$CDEXP_CACHE`)

Each remote disk gets a directory named by the first 24 hex digits of a SHA-256 over the URL
without its credentials, the size, the ETag and the Last-Modified time. SAS, signed-URL and token
parameters are left out; any other query parameter (`?id=101`) chooses what is read and is kept. A
renewed SAS for the same snapshot reuses the cache as long as the rest of the URL is unchanged. Every
range read sends the ETag seen when the disk was opened as `If-Match`: if the blob changes while it is
read, the read fails with HTTP 412 (`the blob changed since it was opened`) instead of mixing two versions
in the cache.

**A source without a strong version marker.** That `If-Match` needs a strong ETag, which Azure, AWS, Google Cloud
and most web servers give (NIST's servers among them). A source that gives none cannot be tied to one version:

| What the server gives | cdexp calls the source | What cdexp does |
|---|---|---|
| A strong ETag | (nothing said) | Every read is tied to that version; the cache is kept and used again |
| A weak ETag (`W/"..."`), or a modified time only | weakly versioned | Each answer's ETag is compared with the first, and the modified time is sent back as `If-Unmodified-Since` and compared: a change the server reports stops the read. A change it does not report is not seen |
| Neither | unversioned | Nothing shows whether the source changed between reads |

**How such a source is read is the examiner's choice.** Reading evidence live across a network from a server that
does not version it is unusual practice, and cdexp cannot make it one coherent image:

| Choice | What happens | Cost |
|---|---|---|
| Not reused (the default) | Every read asks the source again. No page is kept in memory or on disk | Slow: each read is a request. A read never returns bytes from before a change, but two reads may be of different versions |
| Reused | Bytes read earlier in the session are given again without asking | Fast. A change to the source after the first read is not seen |

Reuse is chosen in the GUI's Settings ("Reuse bytes already read from a web source that has no strong version
marker"), which the commands read too, or for one command with `cdexp --reuse-unversioned COMMAND ...`, or with
`CDEXP_REUSE_UNVERSIONED=1` (`0` turns the setting off for one command). It applies to a disk when it is opened.

The choice belongs to each opened disk. Two disks of one source can be open at once in the GUI, one opened before
the setting was changed and one after: each keeps its own way of reading, its own cache folder and its own
`source.json`, and the GUI's disk details speak of that disk. A manifest's notes and a provenance file speak for
the whole run: where a source was opened both ways they name both, and say that the output does not record which
way each of its bytes was read.

What belongs to the session that made it (one command, or one run of the GUI) is removed when the session ends:
the index, and with reuse the pages. A later session reads the source again and never an earlier session's bytes.
The record of what was asked stays (`audit.jsonl`, and `source.json`, whose `version` says `weak` or
`unversioned` and whose `reads_reused` says which choice was in force). A session that is killed (its window
closed, the machine stopped) cannot remove them itself: while it runs it holds a lock on `session.lock` in its
cache folder, which the system lets go however the process ends, and the next cdexp process to open a disk with
that cache removes the pages and index of every folder whose lock nobody holds, keeping the record and adding a
`pages removed` line to its `audit.jsonl`. A live session's folder is never touched. Folders left by a build
before 2026-12-05 have no lock and are not removed this way. The source is said to be so, with how it
was read, wherever its bytes go:
a `version:` line in `info`, a warning as each command's last message, the `notes` of each row an export writes
to its manifest, `sources_not_strongly_versioned` in an output's provenance file, and a `source version` line in
the GUI's disk details. `cdexp --strict-source COMMAND ...` (or `CDEXP_STRICT_SOURCE=1`) refuses such a source
instead. What this does not do: it cannot show that such a source stayed the same during one session. An index
is what the source held when it was indexed, and a file system's own structures, once read, stay in memory while
its volume is open, whichever choice is in force.

Local images get `local-<24 hex>/`, based on the absolute path, size and modification time,
and hold only indexes. Local split sets are named by each part's absolute path, size, modification time
and inode.

| File | Content |
|---|---|
| `source.json` | URL without query string, size, ETag, Last-Modified, blob type |
| `chunks.bin` | Sparse file laid out like the disk, holding the downloaded 64 KiB pages |
| `pages-65536.map` | One bit per page: set when the page is in `chunks.bin`; then one per page: set when it was stored as zeros |
| `pageranges-v2.json` | Written page ranges from Get Page Ranges, as `[start, end)` pairs (page blobs only). Long lists come in parts, and every part is fetched; a `pageranges.json` from an earlier version, which may be cut short, is not used, and the list is fetched again |
| `volumes.json` | Detected kind per volume label, for example `{"0": "ntfs", "1": "bitlocker:ntfs", "2": "luks:locked", "3": null}` |
| `audit.jsonl` | One JSON line per HTTP request |
| `index-LABEL.sqlite` | The volume's index (a label that is not plain letters, digits, `.` and `-` gets `_` for the other characters and a hash: `index-lvm_rootvg_rootlv_<hash>.sqlite`) |
| `index-LABEL.sqlite.lock` | Held while that index is built, by the one process that builds it. Empty, and it stays |

The cache root also holds `unopened-requests.jsonl` (see [The audit log](#the-audit-log)), and `sessions.lock`: empty, held for an
instant while a session's folder is made or the folders of ended sessions are looked for.

The cache holds file names, metadata and parts of the evidence. It is private to you (see above),
but keep it on storage you control.

Other sources:

| Source | Cache directory |
|---|---|
| EBS snapshot | `ebs-SNAPSHOT/`, with pages of 512 KiB (one EBS block each) |
| Google Cloud reader | named by the project and the snapshot's ID, so a new reader for the same snapshot reuses it |
| `optical:` track of a remote image | `track-N-OFFSET/` inside the data file's cache directory |
| `optical:` track of a local image | `optical-<24 hex>/` (holds only indexes) |
| DMG | the image's own cache directory (its compressed chunks are what is fetched) |

Several cdexp processes (a terminal, the GUI, the MCP server) can read one disk through one cache at the same time.
Builds before 2026-12-22 could not do so safely: one could blank pages another had just cached (easily on macOS,
rarely on Linux and Windows). Update and
restart every cdexp process on the computer, then see the [changelog](../../CHANGELOG.md) for which results to check.

A cache from an earlier version (`pages-65536.bitmap`, or v0.1's `chunks.bitmap`) is adopted automatically; its pages
of zeros are read from the source again.

### The audit log

`audit.jsonl` records every HTTP request Cloud Disk Explorer sends for that disk, including retries:

```json
{"t": 1709634001.53, "method": "GET", "status": 206, "seconds": 0.0841, "range": [1048576, 5242879]}
{"t": 1709634001.21, "method": "GET", "status": 200, "seconds": 0.12, "x-ms-range": "bytes=0-1073741823"}
```

| Key | Meaning |
|---|---|
| `t` | Unix time the request started |
| `method` | `HEAD` or `GET`. Cloud Disk Explorer sends no other methods to the blob. |
| `status` | HTTP status, or `null` if no response was received |
| `seconds` | Duration |
| `range` | Inclusive byte range requested, for data reads |
| `x-ms-range` | The window of a Get Page Ranges request |
| `redirected_to` | Where the server sent the request on to: each step's scheme, host and file name |

Each time the disk is opened, the first line written names the build that makes the requests after it:
`{"t": ..., "event": "session", "tool": "Cloud Disk Explorer", "version": "0.1.0.dev0+g9c8f1be0", "commit": "...",
"dirty": false, "libraries": {...}}`. It has no `method`: it is not a request.

For an EBS snapshot, each line is an EBS direct API call instead:
`{"t": ..., "method": "get_snapshot_block", "status": "ok", "seconds": 0.21, "block": 12}` (or
`list_snapshot_blocks`; a failed call has the exception name as `status`). Block tokens are never logged.

The log never contains the URL or SAS token. The cache directory is named after the blob's
identity, which the first `HEAD` request provides, so requests made before it exists are written
once it is created. If that first `HEAD` fails (for example HTTP 403 with an expired SAS), there is
no cache directory: the attempts are appended to `$CDEXP_CACHE/unopened-requests.jsonl` instead,
with an extra `url` key holding the URL without its query string. Requests that look for the further
parts of a split set, a cabinet set or an EnCase image's segment files beside a remote source are logged
the same way, in each part's own log (or `unopened-requests.jsonl` when the part is not there).

## Known issues

These are current behaviors to be aware of:

- **Storage Spaces:** simple, mirror and parity spaces. A mirror imaged during a repair is read from the
  lowest-numbered copy given, which may be the stale one (not seen on a real image yet; `check-disk` compares the
  copies).
- **EFS** files are exported as ciphertext; Cloud Disk Explorer does not decrypt them.
- **ReFS:** compressed data (LZ4/ZSTD, ReFS 3.9+) is not decoded yet: no volume with compressed data could be
  made to test against. Indexing a 3.9 or later volume says so once in a note, since which files are compressed
  cannot be told; on ReFS 1.x the note says block reference counts are not read. Changes that are only in the metadata log are not replayed; `mlog` lists them
  (`in_checkpoint = no`).
- **Data Deduplication:** deduplicated files are rebuilt from the chunk store (reparse formats 0x0201, Windows Server
  2012 R2; 0x0102, 2016; and 0x0103, 2019 and later; checked on 2012 R2, 2016, 2019, 2022 and 2025), large files over
  several streams or a chained stream map included, and writes far into a file (past 128 MiB on 2016 and 2019). The
  earlier contents of a file written to since it was optimized are kept in the
  chunk store and can be read (`cat --before-recall`). See [findings](../findings/data-deduplication.md).
- **Cloud placeholder** files are reported as unreadable (their data is elsewhere).
- **Optical and Apple images:** CDI, cue sheets with several sessions in one FILE, and APFS volumes encrypted by a Mac's own hardware are not read. Images written by
  Alcohol 120%, Nero, CloneCD or DiscJuggler themselves have not been tested; their formats were checked against CDEmu's
  libmirage.
- **Google Cloud:** a disk left by a reader that reached its time limit is billed until `gcp close` or
  `gcp cleanup --yes`. Google Cloud does not say which parts of a disk were written, so unwritten
  regions are read rather than skipped.
- **XFS B+tree-format directories** (very large directories) are read during the walk rather than
  prefetched. That costs a few round trips per such directory; none occurred on the test disks.

## Walkthrough: an end-to-end investigation

This example triages a Windows VM, `web01`, in resource group `rg-prod`. All names are
placeholders.

**1. Find the disk.**

```sh
az login
cdexp azure disks
```

Check the `!` lines. If the disk uses Azure Disk Encryption you will need the key (step 4). A
Confidential VM disk cannot be read.

**2. Snapshot it and get read-only access.** This is the step that writes to Azure.

```sh
cdexp azure open web01-os --snapshot --name web01 --duration 8h
```

The source disk is not modified, and the VM keeps running. Record the snapshot name from the output
in your case notes.

**3. Look at the layout.**

```sh
cdexp info web01
```

Note the volume labels, the cache directory, and the written size.

**4. Unlock, if encrypted.**

```sh
cdexp unlock web01 -v 1 --keyvault
```

On a Linux VM with Azure Disk Encryption, unlock the large root volume the same way; Cloud Disk Explorer finds
its detached LUKS header on the boot partition by itself.

**5. Build the index.**

```sh
cdexp index web01 -v 1 > web01-index.json
```

This downloads the filesystem metadata once. Later commands are local except for file contents.

**6. Explore.**

```sh
cdexp ls web01 -v 1 /Users -l
cdexp find web01 -v 1 "*.ps1"
cdexp tree web01 -v 1 "/ProgramData/Microsoft/Windows/Start Menu" -d 3
cdexp stat web01 -v 1 /Users/alice/Downloads/invoice.pdf
cdexp cat web01 -v 1 "/Users/alice/Downloads/invoice.pdf:Zone.Identifier"
```

Look for `x` flags (deleted) and `/$Orphan`. Compare `created` with `$FILE_NAME created` in `stat`.

**7. Collect triage artifacts.**

```sh
cdexp collect web01 -v 1 -o ./case42 --dry-run | less
cdexp collect web01 -v 1 -o ./case42
```

**8. Extract anything else of interest.** Address deleted or same-path entries by number.

```sh
cdexp cp web01 -v 1 -o ./case42 /Users/alice/Downloads/invoice.pdf "/Users/alice/Downloads/invoice.pdf:Zone.Identifier"
cdexp cp web01 -v 1 -o ./case42 --deleted "@115912"
```

**9. Build a timeline.**

```sh
cdexp timeline web01 -v 1 -o ./case42/web01.body
mactime -b ./case42/web01.body -d -z UTC > ./case42/web01-timeline.csv
```

**10. Preserve the record.** Keep with your case notes:

- `./case42/cdexp-manifest.csv` (hashes and provenance of every extracted file),
- `web01-index.json`,
- the disk's `audit.jsonl`, `source.json` and `pageranges-v2.json` from the cache directory shown by
  `cdexp info`.

**11. Clean up.**

```sh
cdexp azure close web01 --delete-snapshot     # or without --delete-snapshot, to keep it
rm -r ~/.cache/clouddiskexplorer/<cache directory>         # when you no longer need the local copy
```

For evidence-handling guidance, see [forensics/evidence-handling.md](../forensics/evidence-handling.md).
For what to look for in the Azure guest artifacts, see
[forensics/azure-artifacts.md](../forensics/azure-artifacts.md).
