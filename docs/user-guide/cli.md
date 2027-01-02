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

Do the steps on the page for your system: [Mac](install-mac.md), [Linux](install-linux.md), or
[Windows](install-windows.md). [Install](install.md) gives the Python versions and the optional parts.

The install adds two commands that do the same thing: `CloudDiskExplorer`, which opens the GUI when you give no
arguments, and the short `cdexp`, which this guide uses.

The optional parts are:

| Extra | Installs | Needed for |
|---|---|---|
| `aws` | boto3 | The `aws` commands and `ebs://` disks |
| `apple` | `lzfse`, `libfshfs-python`, `dissect.apfs` | HFS+, APFS, and some DMGs |
| `zstd` | `zstandard` | Zstandard data, on Python before 3.14 |
| `gzip` | `indexed_gzip` | Faster reading of large `.gz` files |
| `yara` | `yara-x` | [`cdexp yara`](#yara) |
| `mail` | `libpff-python` | Outlook stores in [`cdexp mail`](#mail) |
| `postgres` | `psycopg` | Hash sets in PostgreSQL |

```sh
pip install -e ".[aws,apple]"
```

The cloud commands need the sign-in of the cloud's own tools: the [Azure CLI](https://aka.ms/azure-cli) (`az login`), the
AWS CLI (`aws login`, `aws sso login`, or `aws configure`), or the [Google Cloud CLI](https://cloud.google.com/sdk)
(`gcloud auth login`).

### On Windows

**Write output files with `-o FILE`.** PowerShell can change what `>` and pipes write, and can damage names that are not
English (`café` becomes unreadable). `-o FILE` writes the bytes of cdexp unchanged. `cmd.exe` also keeps them.

The examples are written for macOS and Linux shells. On Windows:

- **In Git Bash, run `export MSYS_NO_PATHCONV=1` first.** Else Git Bash changes a path such as `/Users` into a Windows
  path. Then give files of this computer as `C:/...`, not `/c/...`.
- **Keep the quotes around `@...` in PowerShell** (`"@115912"`). Without them, PowerShell can drop the argument without a
  message.
- In `cmd.exe`, use double quotes only, and leave out the `#` comments.
- Put a name with `$`, such as `$MFT`, in single quotes (PowerShell, Git Bash).
- PowerShell has no `< FILE`: use `--password-file`. A line that goes on ends with a backtick, not `\`.

## Command summary

| Command | What it does | Needs the index |
|---|---|---|
| [`doctor`](#doctor) | Check what this computer's cdexp has and lacks | no |
| [`cache`](#cache) | List the cache's folders of local images, and delete those of no more use | no |
| [`about`](#about) | Show the version, the licence, and Cloud Disk Explorer's independence from Microsoft, Amazon and Google | no |
| [`add`](#add) | Save a disk source (URL, URL file, `ebs://`, `optical:`, `spaces:`, or image path) under a short name | no |
| [`sources`](#sources) | List saved names (`--tree`: grouped by tenant, subscription, resource group, ...) | no |
| [`locate`](#locate), [`place`](#place) | Record where a saved SAS URL lives in Azure | no |
| [`remove`](#remove) | Forget a saved name (cache and keys stay) | no |
| [`info`](#info) | Show the VHD footer, size, written ranges, cache path and volumes | no |
| [`pageranges`](#pageranges) | List the byte ranges of the disk that were ever written | no |
| [`zone`](#zone) | Show, set or clear a volume's zone of record (local times beside UTC; UTC beside FAT's local times) | no |
| [`hashset`](#hashset) | Hash files and look them up in known-good and known-bad sets | no |
| [`volinfo`](#volinfo) | What a volume records about itself: label, serial number, and dates | no |
| [`index`](#index) | Build (or rebuild) the file index for a volume | builds it |
| [`ls`](#ls) | List a directory | yes |
| [`tree`](#tree) | Show a directory tree | yes |
| [`find`](#find) | Find entries by name, with `*` and `?` wildcards | yes |
| [`stat`](#stat) | Show all metadata for one entry | yes |
| [`cat`](#cat) | Write a file, or an NTFS alternate data stream, to stdout | yes |
| [`read`](#read) | Raw bytes at a byte offset of the disk or of a volume, read-only; a hex dump on a terminal | no |
| [`case`](#case) | Keep an examination record of your commands | no |
| [`seal`](#seal) | Sign a manifest, custody record, or case record, and verify it | no |
| [`cp`](#cp) | Extract files with MD5, SHA-1, SHA-256 and SHA-384 hashes and a CSV manifest | yes |
| [`check-disk`](#check-disk) | What was written outside every partition, explained or reported | no |
| [`check-image`](#check-image) | Check an image against its stored hashes and checksums | no |
| [`check-volume`](#check-volume) | Check a file system for damage and signs of tampering | yes |
| [`check-archive`](#check-archive) | Read every member of an archive and check it against the archive's CRC-32s and checksums | no |
| [`journal`](#journal) | NTFS and ReFS: list the change journal with reasons and reconstructed paths, filters, rules and a summary | yes |
| [`logfile`](#logfile) | NTFS: list the `$LogFile` | yes |
| [`mlog`](#mlog) | ReFS 3.x: list the metadata log as a timeline of creates, renames, moves, hard links and deletes | yes |
| [`mft-search`](#mft-search) | NTFS: find file records anywhere on a volume | no |
| [`udf-history`](#udf-history) | UDF: files that earlier folder versions still name | yes |
| [`fat-orphans`](#fat-orphans) | FAT: deleted folders found in free space | yes |
| [`ext-deleted`](#ext-deleted) | ext: deleted files | yes |
| [`ext-journal`](#ext-journal) | ext: the journal's transactions | yes |
| [`systemd-journal`](#systemd-journal) | Linux: the entries of systemd's journal files, with those no list in the file leads to | yes |
| [`index-slack`](#index-slack) | NTFS, ReFS: deleted entries left in folder indexes | yes |
| [`check-times`](#check-times) | NTFS: compare file times with other records | yes |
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
| [`azure preserve`](#azure-preserve) | Copy a disk into your storage, verify it, and record custody | no |
| [`azure close`](#azure-close) | Revoke the SAS, and optionally delete a snapshot that Cloud Disk Explorer created | no |
| [`aws accounts`](#aws-accounts) | Show the AWS account and identity you are signed in as | no |
| [`aws disks`](#aws-disks) | List EBS volumes and your snapshots in a region | no |
| [`aws open`](#aws-open) | Save an EBS snapshot under a name (optionally snapshot a volume first) | no |
| [`aws preserve`](#aws-preserve) | Copy a snapshot in your account, verify it, and record custody | no |
| [`aws close`](#aws-close) | Forget it, and optionally delete a snapshot that Cloud Disk Explorer created | no |
| [`gcp projects`](#gcp-projects) | List the Google Cloud projects you can see | no |
| [`gcp disks`](#gcp-disks) | List persistent disks and snapshots in a project | no |
| [`gcp open`](#gcp-open) | Start a reader VM for a snapshot (optionally snapshot a disk first) and save it | no |
| [`gcp preserve`](#gcp-preserve) | Copy a snapshot into an evidence project and record custody | no |
| [`gcp close`](#gcp-close) | Delete the reader VM and its disk, and optionally a snapshot Cloud Disk Explorer took | no |
| [`gcp cleanup`](#gcp-cleanup) | List or delete reader disks left after Google deleted their reader at its time limit | no |
| [`gui`](#gui) | Start the local graphical browser | no |

Commands that need the index build it on first use and reuse it afterwards. See
[The index](#the-index).

## Concepts

### The DISK argument

Most commands take a `DISK` argument. It can be:

| You give | What it is |
|---|---|
| A name | A disk that you saved with [`add`](#add) or a cloud `open` command. A saved name wins over a file of the same name |
| A path | An image file: raw, VHD, VHDX, E01, ISO, DMG, a floppy image, or an archive such as zip or 7z |
| A URL | `http://` or `https://`, also signed URLs of Azure, Amazon S3, and Google Cloud Storage. The server must answer range requests |
| `-` | The URL from the `CDEXP_URL` environment variable |

The signature, the access key ID, and the other parts of a signed URL that give access do not go into messages, logs, or the name of the cache.

If a saved value is `@/path/to/file`, cdexp reads the URL from that file each time, so a renewed SAS is used at once.

For disks that need more than one file, or a special way to open:

| You give | What it opens |
|---|---|
| `spaces:DISK1+DISK2#NAME` | A Windows [Storage Spaces](#storage-spaces) disk, from its members |
| `chain:CHILD+PARENT` or `parents:DIR#CHILD` | A differencing [VHD or VHDX](#vhd-and-vhdx) with its parents |
| `optical:DATA+DESCRIPTOR` | A raw CD image with its CUE, MDS, or CCD file |
| `ebs://SNAPSHOT?region=REGION` | An Amazon EBS snapshot. [`aws open`](#aws-open) saves these for you |
| `gcp://PROJECT/ZONE/VM/DEVICE` | A Google Cloud snapshot. Only [`gcp open`](#gcp-open) can make it work |
| `inner:SOURCE#PATH` | [A file inside another source](#a-file-inside-another-source) |
| `parts:FIRST+SECOND` | A [split set](#split-sets) that is not found from its first part |
| `raw:PATH` | The bytes of the file itself, not the disk that it holds |
| `snapshot:ID#IMAGE` | An [internal snapshot of a qcow2 image](#internal-snapshots-of-a-qcow2-image) |

> [!CAUTION]
> A SAS URL on the command line stays in your shell history, and other users of the computer can see it in the process
> list. Use `cdexp add NAME -` (reads the URL from the input), `cdexp add NAME @FILE`, `cdexp azure open`, or
> `CDEXP_URL`.

#### A disk that starts as two things

A file system does not use all of its first bytes, so data from an earlier use of a disk can stay there, for example the
start of an archive or a CD image. On a disk with no partition table, cdexp then lists both and says that **it cannot
tell which one is the present one**. The volume that opens is `0`; the others have labels such as `0:tar` or `iso`, and
you must name them with `-v`. `info` also says when part of the start could not be read.

A disk image that does not open, on a disk with its own volume, is read as it is. `info` says so, and `raw:PATH` opens
the file as it is.

#### VHD and VHDX

VHD and VHDX disks, fixed, dynamic, or differencing, are opened as the disk inside them. Blocks that were never written
read as zeros. A Hyper-V VHD Set (`.vhds`) is opened through the file that it names; `info` lists its checkpoints and the
file that holds each one.

A differencing disk holds only what changed. cdexp looks for its parent beside it. If the parents are in another folder,
name the folder, or name the chain, child first:

```sh
cdexp add vm "parents:/cases/42/vms#checkpoint.avhdx"          # look there too (each parent and grandparent)
cdexp add vm "parents:/cases/42/vms+/cases/42/old#checkpoint.avhdx"   # several folders, tried in order
cdexp add vm "parents:https://acct.blob.core.windows.net/vms/?SAS#child-blob"   # a URL's folder, its query kept
cdexp add vm "chain:checkpoint.avhdx+vm.vhdx"                  # paths, URLs or saved names, child first
cdexp add vm "chain:child-blob+parent-blob"
```

A chain can have 64 disks at most. cdexp refuses a longer one, and one in which a disk comes again.

**A parent that does not match what the child recorded is refused**: it was changed after the child was made, or it is
another disk.

A VHDX that was not closed cleanly can hold changes in its log. cdexp applies them in memory, and `info` says how many.
The image does not change. Data that Windows had not written yet is not in such a copy.

An encrypted DMG needs a password first: see [unlock](#unlock).

#### Internal snapshots of a qcow2 image

A qcow2 image can hold earlier states of its disk. cdexp reads the present state. `info` lists the snapshots and how to
open each one:

    cdexp info web01.qcow2
    cdexp add web01-before "snapshot:1#web01.qcow2"
    cdexp diff web01-before web01.qcow2

In place of the ID you can give the name, if only one snapshot has it. The memory of the machine is not read.

### Volume labels

`cdexp info` lists the volumes of a disk. Commands that work on files take `-v LABEL`.

| Label | Meaning |
|---|---|
| `0`, `1`, `2`, ... | A partition, numbered from 0. `0` is the whole disk when there is no partition table that can be read |
| `lvm:VG/LV` | A Linux LVM volume. A second one of the same name ends in `@pN` |
| `LABEL@vssN` | A Volume Shadow Copy of an NTFS volume. 1 is the oldest |
| `LABEL@replayed` | The volume with its journal applied. See [A volume with its journal replayed](#a-volume-with-its-journal-replayed) |
| `LABEL@txgN` | ZFS: a dataset as it was at an earlier transaction group, **also with files deleted since**. `info` lists the groups that are kept. The older, the more likely its blocks were reused; a block that cannot be read says so |
| `LABEL:apfsN` | A volume in an APFS container, for example the data volume of a Mac |
| `LABEL:md` | A Linux RAID1 array, read from this member alone. A member that left the array holds old data |
| `LABEL:ldmN` | A Windows dynamic volume. For volumes over several disks, use `ldm:DISK1+DISK2`; `info` says which |
| `iso`, `iso:joliet`, `0:joliet` | The folder trees of an optical disc image |
| `0:zip`, `0:tar`, `rawcd`, ... | An archive or other data beside the volume that the disk starts with |
| `at:OFFSET[:SIZE]` | A file system that the partition table does not list. See [A file system at an offset](#a-file-system-at-an-offset) |
| `auto` | The default: cdexp chooses |

### Odd partition tables

cdexp lists everything that a partition table names, or says why it cannot. Read the description of each volume in
`info`. It says, for example:

| It says | What it means |
|---|---|
| Starts or runs past the end of the disk | The image was cut short, or the table is wrong. What is there is read |
| The file system says it is larger than what is here | **Data at the end is missing** |
| Overlaps another volume | Two entries name the same bytes |
| Listed only by a second or unsigned extended table | Some systems do not read these; the data was there once, or someone put it there |
| An entry that is marked unused | [`check-disk`](#check-disk) still reports what is written there |
| Sector 0 reads both as a file system and as a partition table | cdexp cannot settle it. It lists both, or names the offsets to open with `at:OFFSET` |
| 4096-byte sectors | The table counted in another sector size. Try `at:OFFSET` |

When the first copy of a GPT is damaged, the backup copy at the end of the disk is used, and the description says so.

### Parts of the image that cannot be read

A damaged part of an image costs only what is in it: the other volumes are listed and read. **What could not be read is
said, with its place and the reason, and is never read as zeros.** So "what it holds is not known" does not mean "no file
system". A network fault or an expired link is not damage: the command stops with that error.

#### Which volume is chosen

`auto` takes the largest volume that has a file system cdexp knows. A locked encrypted volume counts only when its key is
saved with [`unlock`](#unlock). If there are only locked volumes, the command tells you to unlock one.

#### File systems that are read

| File system | Limits that matter |
|---|---|
| NTFS, ext2/3/4, XFS, FAT, exFAT, HFS+, APFS, ISO 9660, UDF | [Folders that fscrypt encrypts](#encrypted-folders-of-ext4-and-f2fs-fscrypt) on ext4 |
| ReFS 3.4 to 3.14, ReFS 1.x | 1.1 and 3.2 are checked on one sample each |
| Btrfs | All subvolumes. Damaged copies are replaced by good ones; where none is good, cdexp says which files and sectors |
| ZFS | Each dataset and snapshot is a volume. dRAID needs an OpenZFS on this computer. The checksums of gang block headers are not checked (the joined data is); a volume with gang blocks says so |
| ReiserFS 3.6 and 3.5 | 3.5 is checked only on empty volumes and test data |
| F2FS, EROFS, SquashFS, CramFS | [Folders that fscrypt encrypts](#encrypted-folders-of-ext4-and-f2fs-fscrypt) on F2FS. EROFS extra devices are not read. `mkfs.erofs` 1.7.1 with 512-byte blocks can leave the index of a compressed file as zeros, or, with blocks of 512 bytes or 1 KiB, write one that leads into the superblock. **What is read of such a file need not be its contents**, and `stat`, `cat`, exports, `hashset`, and the graphical interface say so |
| JFFS2 | Deleted files can have a name and no contents. A damaged file can read older data or zeros, and cdexp says so |
| VMFS 5 and 6, UFS1 and UFS2 | |
| QNX4, QNX6 | Checked only on test images, not on a volume from a real device. Deleted files go back one snapshot at most |

UBI, UBIFS, and Reiser4 are named but not read. A volume that cannot be read says why in `info`.

Btrfs keeps no checksums for files written with `chattr +C`, such as databases and VM disks, so cdexp cannot check them.
Checksums are checked only for what is read; [`check-volume --integrity`](#on-btrfs) reads all of it.

#### Compressed EROFS files

**Versions 1.7.1, 1.8.10, and 1.9.4 of `mkfs.erofs` write some compressed files wrongly, and cdexp cannot always tell.** It gives
a warning for two faults of 1.7.1 (an index of zeros, and one that leads into the superblock). Nothing in the image marks the other
files, the tool's own `fsck.erofs` can find no fault, and Linux gives wrong bytes too. **Thus, a hash that differs
from the hash of the original file does not prove that somebody changed the file.**

We made small random images with each version and read them with Linux 7.0. The table counts the images in which `fsck.erofs` found
no fault:

| `mkfs.erofs` | Files | Linux gives wrong bytes | Linux cannot read |
|---|---|---|---|
| 1.7.1 | 2,154 | 166 | 6 |
| 1.8.10 | 5,913 | 5 | 0 |
| 1.9.4 | 5,913 | 3 | 0 |
| Development version of 2026-12-29 | 5,913 | 0 | 0 |

cdexp gave the correct bytes of each file that Linux did. Real images can have more such files, or fewer.

#### Encrypted folders of ext4 and F2FS (fscrypt)

Android and some Linux systems encrypt folders and not the volume. cdexp does not decrypt them. Without the key:

- The names, and the targets of links, are the ones that Linux shows without the key, such as `Di8ickYfEYyMCdnuJdLcHH…`.
- **The contents are the encrypted bytes as they are stored.** A search finds nothing in them, and their hashes are not
  the hashes of the files. `stat`, `cat`, exports, `hashset`, and bookmarks say so for each file.
- Sizes, times, owners, and modes are not encrypted, and are correct.

`info` gives the number of encrypted entries, and `find DISK '*' --with encrypted` lists them.

#### Encrypted volumes

BitLocker and LUKS are unlocked with [`unlock`](#unlock), including Azure Disk Encryption. For Azure Disk Encryption on a
Linux system disk, the header is on a small boot partition; cdexp finds it, and `info` shows it. If the first copy of a
LUKS2 header is damaged, the second copy is used, and the description says so.

Native ZFS encryption is opened with the passphrase or the key file of the dataset:
`cdexp unlock DISK -v PART:zfsID --password-file FILE` or `--keyfile FILE`.

#### Volumes over more than one disk

| You have | Use |
|---|---|
| Linux RAID | `md:DISK1+DISK2` |
| LVM over several disks | `vg:DISK1+DISK2#VG/LV`. **If the disks disagree, cdexp refuses to choose** |
| LVM inside LUKS | Unlock it, then `vg:DISK#VG/LV` |
| LVM on RAID | `cdexp add arr md:DISK1+DISK2`, then `vg:arr#VG/LV` |
| A ZFS RAID-Z or several vdevs | `zpool:DISK1+DISK2+DISK3`. Disks that are left out are rebuilt from parity where possible |

Two volume groups can have the same name. The name is then refused; use the group's ID: `vg:DISK1+DISK2#VGID/LV`.

A whole disk that is a member of a Linux RAID (metadata 0.90 or 1.0) can start with the **array's** partition table, which
looks like its own. `info` says so on the first partition. Unless it is a mirror, the partitions hold only a part of their
data: open `md:DISK1+DISK2+...`.

A disk that was away while a group or pool changed holds old data. One side of a RAID1 or ZFS mirror can be read alone, and
`info` says which side it is. A volume that was caught halfway, or that needs a disk you did not give, is listed with the
reason.

#### Volume Shadow Copies

`info` lists the shadow copies of each NTFS volume as extra volumes, with their times. Every command accepts such a label.
A shadow copy shows the volume as it was then, with files deleted since. Use [`diff`](#diff) to compare.

```
  [1@vss1] Volume Shadow Copy 1 of volume 1, created 2026-10-12T10:39:05Z
```

#### A file system at an offset

A deleted partition, or a damaged table, can leave a file system that `info` does not list. Open it with `-v at:OFFSET`
or `-v at:OFFSET:SIZE`, in bytes, without leading zeros. Find the offset with [`read`](#read). It works with every command
that takes `-v`. For an APFS container or ZFS pool there, `cdexp info DISK -v at:OFFSET` lists its volumes. An encrypted
volume found this way is unlocked with the same label.

#### Storage Spaces

A Windows Storage Spaces pool spreads a virtual disk over several disks. In Azure, take a snapshot of **every** member disk,
save each one, and combine them:

```sh
cdexp add data1 "@data1.sas"
cdexp add data2 "@data2.sas"
cdexp add pool "spaces:data1+data2#SqlData"
cdexp info pool
```

`NAME` is the name of the storage space; a wrong one lists the names. cdexp never guesses the layout: a space of several columns that it
cannot confirm stops the command. A space of one column is opened, and `info` says that the layout was not checked
against a volume inside. A three-way mirror was not tried on a real pool. Simple, mirror, and parity spaces are read, with their write-back caches. A missing member can be
rebuilt where the layout allows it; `info` says RECONSTRUCTED.

**What can mislead you:**

- The copies of a mirror can differ. `check-disk` marks where; `#NAME,copy=N` reads one copy. In a pool that was imaged
  during a repair, `info` names the marked copies.
- Rebuilt data can be wrong in rows that the parity journal marks as written. `info` says how many.
- A member that missed writes can return old data. `check-disk` compares the stripes and says which disk to read. See
  [Storage Spaces parity](../forensics/storage-spaces-parity.md).

```sh
cdexp check-disk pool
cdexp add pool-c1 "spaces:data1+data2+data3+data4#SqlData,copy=1"
```

### Optical disc and Apple disk images

These images open like disks, also from a URL: only the folders and files that you open are fetched.

#### ISO and UDF

A disc can hold more than one folder tree, and the trees can differ. Each is a volume of its own.

| Tree | Names |
|---|---|
| UDF | Unicode |
| Rock Ridge | Unix names, with owner and mode as recorded |
| Joliet | Windows names |
| ISO 9660 | Upper-case short names, without `;1` |

```sh
cdexp info winsrv              # [0] udf ... [0:iso9660] iso9660 ...   (a Windows install ISO)
cdexp ls ubuntu -v iso:joliet /
```

A damaged disc is read as far as it can be, and the notes say what can be missing. A file that goes past the end of the
image is refused when read. UDF also covers the recordable and rewritable formats of CD, DVD, and Blu-ray, deleted
entries, and named streams (read as `PATH:STREAM`).

#### Raw CD images

A `.bin`, `.mdf`, `.img`, or `.nrg` with one data track opens on its own. For a disc with several tracks, give the
descriptor too:

```sh
cdexp add game "optical:game.bin+game.cue"          # CDRWIN cue sheet
cdexp add disc "optical:disc.mdf+disc.mds"          # Alcohol 120%
cdexp add clone "optical:disc.img+disc.ccd"         # CloneCD
cdexp add second "optical:disc.mdf+disc.mds#2"      # track 2 instead of the first data track
```

Audio tracks hold no files. DiscJuggler (CDI) images are not read. A cue sheet whose sessions share one file is refused.

#### Apple disk images

DMG, sparse images, sparse bundles (give the folder or its `Info.plist`), and segmented DMGs open with HFS+ and APFS
inside (needs the `apple` extra). Encrypted images and FileVault volumes need their password first: see [unlock](#unlock).

A `.dmg` with no trailer at its end is most likely cut short; the disk in it cannot be read then.

Extended attributes on HFS+ and APFS are listed as streams, with their macOS names:

```sh
cdexp cat mac /Users/alice/Downloads/setup.pkg:com.apple.quarantine
# 0083;6712a3f0;Safari;8C1E2F4A-1111-2222-3333-444455556666
cdexp cat mac /Users/alice/Downloads/setup.pkg:com.apple.metadata:kMDItemWhereFroms | plutil -p -
```

On HFS+, a date of 0 is given as none: macOS writes 0 where there is no date, and also for the first second of 1970. A
date before 1970 is given as it is on the disk, where macOS shows 1970.

#### Damaged folders and odd names

A damaged folder entry usually costs only its own name, and the notes say what was lost. Names that no system writes
(`.`, `..`, empty, or twice in one folder) are listed with a note in `stat`, because most tools pass them by.

### Archives

An archive opens as one volume, `0`. Every command works on it as on a file system.

| Format | Read | Not read |
|---|---|---|
| zip | Also split, self-extracting, and encrypted with a [password](#unlock). Some methods need bsdtar or 7-Zip | Some older PKWARE encryption, certificates, parts that are missing |
| tar, also compressed; gz, bz2, xz, zst | Zstandard needs Python 3.14 or `pip install -e ".[zstd]"` | Zstandard with a dictionary or a window over 128 MiB (`zstd --long=28` and up) |
| 7z | Also with a password. Some methods need 7-Zip | |
| cab | All common methods. Quantum is checked on one sample only, and cab has no checksum of the unpacked data | Files that continue in a missing cabinet |
| WIM, ESD | With times, streams, and access lists. Deleted data shows under `[data of no image]` | Chunks over 64 MiB. In a split set, data in another part |
| RAR 4 and 5 | Also with a password. RAR 7 large dictionaries need `unrar` | Files that continue in a missing volume |

```sh
cdexp stat tests/fixtures/archives/solid.7z /docs/notes.txt
```

PPMd, Deflate64, and (in 7z) BCJ2 files that are encrypted are not read: extract them with 7-Zip. RAR 1.5 to 2.6
compression goes to bsdtar or 7-Zip, and is not checked on samples.

`stat` shows what the archive records about a file. [`check-archive`](#check-archive) checks every file against the
checksums of the archive. An archive that asks for too much memory or has too many entries stops with an error, not a
partial list. See [the security rules](../../SECURITY.md#parser-faults).

#### Names and times

`..` in a name never leaves the tree. When one path is stored several times, the last copy has the name and earlier ones
are `NAME;1`, `NAME;2`. Folders without an entry of their own are made from the paths.

**Zip and cab times can be local time with no zone, shown as UTC.** A zip can also hold exact UTC times; `stat` says which
was used.

#### The zip file of a collection tool

Such a zip has the files of the system in a folder, for example `/C/Windows`, and most commands look for the files of a system
at the root of the volume. Windows registry hives are found in a folder too. For other files, the result says that they are
not read and gives the path where they are. Give that path to the command, if it takes one:

```sh
cdexp evtx web01 /Windows/System32/winevt/Logs
```

#### Cut-short and damaged archives

- A file that is cut short is marked, and what is there is not the whole file. `cp` keeps the copy and says so;
  `hashset` gives no hash. A file cut exactly between two joined streams cannot be seen.
- A zip that lost its end is listed from the headers of its files. **Deleted or replaced files can then show**, and
  comments and links are lost. The notes say so.
- A damaged tar is read on after the damage. A file found that way, or after the end mark, has a `caution`: it can come
  from a tar inside another file.

A ZIP near the end of a disk with no partition table is volume `0:zip` when the disk starts with a volume of its own.

### Floppy images

Raw floppy dumps (`.img`, `.ima`, `.vfd`, `.flp`) and ImageDisk, Teledisk, and Atari MSA images are read. Amiga (`.adf`,
`.hdf`) and Commodore (`.d64`, `.d71`, `.d81`) disks are read as file trees. Scratched Commodore files show as deleted.

```sh
cdexp info old-backup.td0
# image:    Teledisk image (format 2.1, advanced compression; 80 cylinders, 2 heads, 9 sectors of 512 bytes)
```

```sh
cdexp tree game-disk.d64
# /
# ├── GONE (deleted)
# └── README
```

`info` lists the sectors that the image does not have (they read as zeros), deleted ones, and ones read with errors. A
file on a sector read with an error says so: its bytes can differ from what was written, and a hash that matches nothing
can come from that. A file inside an archive or image on such a floppy does not carry this warning.

### AFF images

An `.aff` file, or an AFD folder of them, opens as the disk inside it. `info` shows what the acquisition recorded and its
stored hashes, and `check-image` checks them. **A page that the file does not hold reads as zeros and is named.** Encrypted
AFF files and AFM are not read. The acquisition time has no zone, unless FTK Imager wrote it: then it is the local time of
that computer.

```sh
cdexp info ipod_nano_virgin.aff          # the device, the acquisition, the stored hashes
cdexp check-image ipod_nano_virgin.aff   # every page, and MD5, SHA-1, SHA-256 against the stored ones
```

### AFF4 images

AFF4 disk images, also striped sets and images from before the standard, open as the disk inside. `check-image` checks
every stored hash and names the ranges that the image marks as unreadable. An AFF4 logical image (files, not a disk)
opens as one volume; `check-archive` checks its files. A logical image split over several containers is read only from the
one that you open. Logical images are checked only on ones that pyaff4 wrote, none from Evimetry. LZ4 data is not checked
on a real container.

```sh
cdexp info Base-Linear.aff4              # the device, the acquisition, each stream's stored hashes
cdexp check-image Base-Linear.aff4       # every chunk, and each stream's hashes against the stored ones
cdexp info Base-Linear_2.aff4            # a striped set, from any of its files
```

An encrypted AFF4 opens with its password, `cdexp unlock DISK -v image`, or with a certificate's private key,
`--keyfile KEY.pem`.

### AD1 images

An AD1 (chosen files and folders from FTK Imager) opens as one volume. A split set is found from its first file.
`check-archive` compares each file with the hashes that the image records. Versions 3 and 4 are read.

```sh
cdexp ls evidence.ad1 /                          # the image's top folders
cdexp check-archive evidence.ad1                 # every file against its recorded MD5 and SHA-1; and its SHA-256 and SHA-384
cdexp unlock evidence.ad1 -v image --password-stdin < pw.txt     # an encrypted one, by its password
cdexp unlock evidence.ad1 -v image --keyfile cert-key.pem        # or by its certificate's private key
```

An encrypted AD1 opens with `cdexp unlock DISK -v image`: with the password, or with the certificate's private key
(`--keyfile`).

Old versions of FTK Imager must be started from a terminal with administrator rights on Windows 11.

### EnCase images (E01)

E01, Ex01, and SMART (S01) images open as the disk inside them. Give the first segment; the others are found beside it.
**A missing, extra, or foreign segment stops the command with the reason.**

```sh
cdexp info case.E01                     # case details, stored hashes; .E02 ... found beside it
cdexp ls case.E01 -v 1 /Users
cdexp check-image case.E01              # every chunk, and the MD5 and SHA-1 against the stored ones
```

Each part that is read is checked. A damaged part is an error, never different bytes. Sectors that the acquisition could
not read are zeros in the image; `info` counts them and `check-image` lists them. Encrypted E01 and S01 images of FTK Imager open with
`cdexp unlock DISK -v image`, with the password or the certificate's private key. Not read: encrypted Ex01, BZip2 compression, and Lx01. Ex01 is checked only on images that
libewf wrote. Times that FTK Imager wrote are UTC; EnCase writes local time.

### EnCase logical evidence files (L01)

An L01 (chosen files and folders, not a disk) opens as one volume. It can be a set of segments, like an E01.

```sh
cdexp info phone.L01                             # case details; media size from the ltree
cdexp ls phone.L01 /                             # the top entries
cdexp stat phone.L01 "/Raw Data/.../com.apple.PowerManagement.plist/com.apple.PowerManagement.plist"
cdexp check-archive phone.L01                    # every file against its recorded MD5 and SHA-1; and its SHA-256 and SHA-384
```

Deleted entries are listed as deleted. A file named `[folder data]` is data that EnCase kept for a folder, not a file of
the source. **Not checked on real samples:** the times, EnCase 5 and 6 files, split L01s, and files of other tools.

### Split sets

A set of parts is read as one. It is found from its first part, or given as `parts:FIRST+SECOND`.

| Parts | From |
|---|---|
| `X.001`, `X.002` | 7-Zip, `split`, dd, FTK split images |
| `X.z01`, ..., `X.zip` | Info-ZIP, WinZip |
| `X.part1.rar` or `X.rar`, `X.r00` | RAR volumes |
| `X.swm`, `X2.swm` | DISM split images |
| `A.cab` and the next ones | Cabinet sets |

**A set with a missing part is read as far as possible, and `info` says `INCOMPLETE`.** If the last parts are all missing,
only a partition that goes past the end can show it (`INCOMPLETE, most likely`); if no partition does, nothing can.

### A file inside another source

`inner:SOURCE#[VOLUME:]PATH` opens a file of another source as a disk, for example a disk image in a zip, or a VM disk in
a datastore. Parent disks, segments, and split parts are found beside the file, in the same source. Nothing that evidence
names is looked for on your computer.

```sh
cdexp info "inner:evidence.zip#/images/web01.vhdx"         # a VHDX in a zip
cdexp ls "inner:web01#1:/Users/bob/Downloads/loot.7z" /    # a 7z on volume 1 of a saved disk
cdexp add web01-in-zip "inner:https://acct.blob.core.windows.net/case/evidence.zip?sv=...#/images/web01.vhdx"
```

A file inside a compressed member is slow to browse. A stored zip (`zip -0`) is fast.

### Path syntax

Paths always use `/`.

| Form | Meaning |
|---|---|
| `/Windows/System32/config/SYSTEM` | A path. The `/` at the start is optional |
| `@115912` | The entry with this number: MFT record (NTFS), inode (ext, XFS), or directory entry offset (FAT, exFAT) |
| `@115912-3` | NTFS: the record with this sequence number. If another file has the record now, it is refused |
| `@at:OFFSET` | UDF, FAT, exFAT: the entry at this byte offset of the volume |
| `PATH:STREAM` | An alternate data stream (NTFS, ReFS, UDF) or an extended attribute (HFS+, APFS) |
| `PATH::$REPARSE_POINT` | NTFS, `cat` only: the raw contents of an attribute |
| `\xNN`, `\uNNNN` | A character as hex digits, as cdexp prints names with characters that do not print |
| `/$Orphan/...` | NTFS entries whose folder is not known: its record is in use again, or is lost. A file that was deleted together with its folder keeps its path |

```sh
cdexp stat web01 @0
```

- On NTFS, FAT, and exFAT, paths ignore case. On ext and XFS they do not.
- In an archive that has files of Windows, paths ignore case where the exact path is not there.
- **Several entries can share a path**, for example a deleted file and the file that replaced it. cdexp uses the live one
  and names the others in a note. Use `@N` for them.
- A hard link shows once for each name. On HFS+, a file with several names is listed once more in a hidden folder of
  the root, where HFS+ keeps the file itself. NTFS short (8.3) names are not listed separately.

### The index

Commands that work on files use a local index of the volume. The first one builds it, and says so; later ones use it.
Only file contents are then read from the disk.

| File system | Deleted entries in the index |
|---|---|
| NTFS, FAT, exFAT, UDF, JFFS2, QNX4, QNX6, Commodore disks | Yes |
| ReFS | Those still in free space of folder pages: see [index-slack on ReFS](#index-slack-on-refs) |
| ext | No. Use [`ext-deleted`](#ext-deleted) and [`ext-journal`](#ext-journal) |
| XFS, HFS+, APFS, ISO 9660, archives | No |

[`cdexp index`](#index) builds it again. An index is used only if it is complete, has the current schema version (22)
and matches the disk as it is now. See
[Files, keys and caches](#files-keys-and-caches) for where it is.

**A damaged or crafted volume does not stop the build.** The build says what it could not read, for example damaged MFT
records, folders that loop, or names with `/` in them. Files of a lost NTFS folder are under `/$Orphan`. Read these
warnings: a file that is missing can be in a part that was not read. [`mft-search`](#mft-search) looks for records
anywhere on a volume.

#### Damaged FAT and exFAT volumes

A damaged part costs what is in it, and the build says so. A damaged boot sector or FAT is replaced by its copy where
there is one, and the file says so. A folder can be listed only in part. **A sector of zeros at the end of a folder looks
like the normal end**, so [`check-volume`](#check-volume) is the command that shows lost files.

#### Deleted FAT entries

Deleting a FAT file marks its entry and frees its clusters; the index lists it as deleted.

- **Names.** The first letter of a short name is lost (`?HORT.TXT`), unless the long name gives it. `stat` says where the
  name came from and how sure it is.
- **Contents are an assumption.** cdexp reads a deleted file as one piece from its first cluster, only while those
  clusters are free. **A file that was in pieces reads wrong after the first one**, and free clusters can hold the data of a
  later deleted file. cdexp marks `clusters also claimed by` where it can; it cannot always tell.
- **FAT32.** Windows clears a part of the first cluster number on deletion. Where only one place fits, cdexp reads it and
  says that it is inferred. Else it does not read it, and `stat` lists the places.
- Deleted folders are entered when their first cluster still holds them.
- A file deleted right after it was written may never have reached the disk.

### Output conventions

- **The result goes to the output (stdout).** Progress, notes, and warnings go to the error output (stderr).
- **Names from the disk are never printed raw.** A character that cannot be printed, or that shows as nothing or a blank
  (for example U+202E, U+3164, U+2800, variation selectors), is written as `\xNN` or `\uNNNN`, so that two names cannot look
  the same and a file name cannot send commands to your terminal. Emoji are shown as they are. You can type the written form
  back (see [Path syntax](#path-syntax)).
- **Names that are not valid Unicode** are kept as `\uD83D` or `\xff` text. The files read and export normally.
- **CSV and JSON in a file or pipe keep names exactly.** In CSV, a cell that starts with `=`, `+`, `-`, `@`, a tab, a return,
  or `'` gets one `'` in front, so that a spreadsheet does not run it. Remove the first `'` to get the value. JSON does not
  change.
- **A file or pipe gets UTF-8**, whatever the language settings of your computer are. On Linux and macOS, if `PYTHONIOENCODING` is set, its
  character set is used. A terminal gets its own character set. A character that it does not have is shown as `\uNNNN`.
- A CSV file written with `-o` starts with a byte-order mark, so Excel reads it correctly. The export manifest has none:
  open it in Excel with **Data > From Text/CSV**, UTF-8.
- Sizes in listings are in K, M, G, T (1024). `stat` and the manifest give exact bytes.
- **Access tokens in URLs are never printed.**

#### No rows, and why

When an analysis gives no row, the first note starts `0 rows:` and the summary's `no_rows` says why:

| `no_rows` | Meaning |
| --- | --- |
| `not read` | Something is there and was not read, or not whole, or a folder could not be read |
| `left out` | There are records, but your filters or the default places left them out |
| `not found` | Nothing of this kind was found |
| `empty` | All was read, and holds no record |

**`not found` and `empty` describe the volume now. They do not mean that something was never there.** When several reasons
apply, the first one in the table is given.

#### More than one Windows on a volume

With no path, `evtx`, `prefetch`, `srum`, `search-index`, `jumplists`, `shellbags`, `explorer`, `sticky-notes`, and `google-drive`
read the usual places of the Windows at the root. When the volume has such files in another place, for example in `Windows.old`,
a note says where, and that they were not read. Give that path to read them:

```sh
cdexp prefetch web01 /Windows.old/Windows/Prefetch
```

`clock-changes` has the same note, but takes no path: use `evtx` for those logs. `execution` and `launched` read the registry of every
Windows on the volume. When there is more than one, a note names them, and `launched` adds their runs together.

### Text that is not in Unicode

Old Windows programs wrote text in the ANSI code page of their system, and the text does not say which one. Examples are the names in shortcuts, in the
Recycle Bin of Windows XP, in the folders of Outlook Express, and in pictures (EXIF).

- cdexp reads such text in the code page of the Windows on the same volume. If there is none, it uses the Windows on another indexed volume of the disk, and a note calls that a guess.
  [`system`](#system) shows this code page.
- If there is no Windows, but a copy of its `SYSTEM` file is in another folder, cdexp uses the code page of that file. If there is none, it reads the
  text as Windows-1252. In both cases a note says that **this is a guess**.
- A value of the registry that can be such text shows as Windows shows it. Its note gives the other reading.
- A note says how many texts were read this way, and in which code page. The code page can be wrong for a file that came from another computer.
- With `--format json`, a row with a word from such a text has `text_encoding` (the code page) and `text_encoding_basis`: `system`, or `copy` or
  `guessed` for a guess. CSV does not have them.

Text files of Linux, such as logs and `/etc/passwd`, are read as UTF-8. cdexp reads a line that is not UTF-8 in the character set that the system's
`LANG` names. `LC_ALL` and `LC_CTYPE` come before `LANG`, as on the system itself. If that is UTF-8, or no file names one, each wrong byte shows as
`\xNN`, and a note gives the number of lines. The note calls the character set a guess if the file that names it is on another volume, or if accounts
other than root can change that file.

### Timestamps

cdexp shows times in UTC as `YYYY-MM-DDTHH:MM:SSZ`. `-` means none, `?` out of range.

| Field | NTFS | ext, XFS | FAT, exFAT |
|---|---|---|---|
| created | `$STANDARD_INFORMATION` | Only if the file system keeps it | FAT creation time |
| modified | `$STANDARD_INFORMATION` | Modification | Modification |
| changed (metadata) | MFT entry change | Inode change | None |
| accessed | Access | Access | Access (FAT: date only) |
| `$FILE_NAME` times | A second set | None | None |

On NTFS, a normal time earlier than its `$FILE_NAME` time can show that someone changed times. `stat` and `timeline` show
both.

#### UTC and local time

NTFS, ReFS, ext, XFS, APFS, and HFS+ record UTC. FAT, and exFAT without an offset, record the local clock with no zone. The
**zone of record** turns one into the other: the one you set with [`zone`](#zone), else the one the system was set to (see
[`timezone`](#timezone)), else that of another volume of the disk that is already indexed. **Without a zone, cdexp assumes
nothing**: a local time shows without `Z`. A time in an hour that daylight saving repeats or skips is marked.

`stat` shows both clocks; `ls -l --times local|both` and the GUI do too. **FAT indexes made before 2026-10-21 used the zone of
the computer that ran cdexp**; they are built again.

On HFS+, a date of 0 is given as none. See [Optical disc and Apple disk images](#optical-disc-and-apple-disk-images).

## Commands

In the synopses, `DISK` is described in [The DISK argument](#the-disk-argument). Every command
accepts `-h`/`--help`.

### doctor

Shows what cdexp on this computer has and lacks, and what each missing part costs an examination. Run it after you
install, and after you change Python or add a part. It changes nothing.

```
cdexp doctor [--format text|json]
```

#### Examples of doctor

```sh
cdexp doctor
```

#### What doctor checks

The version of Python, the necessary libraries, optional parts, helper programs (for example bsdtar, 7-Zip, PhotoRec,
and the cloud tools), and the cache and settings folders with their free space. The exit status is 1 when a necessary
library is missing or too old.

### cache

Lists the folders that the cache keeps for local images, and deletes those that are of no more use. cdexp makes such a folder for the
indexes of each image that you open. It never deletes one by itself, and an image that was moved or changed gets a new one.

```
cdexp cache [--all] [--clear STATE ...] [--yes] [--format text|json]
```

#### Examples of cache

```
cdexp cache
cdexp cache --clear missing
cdexp cache --clear missing --clear old --yes
```

#### Options of cache

| Option | Effect |
|---|---|
| `--all` | List each folder, with the files of its image |
| `--clear STATE` | List the folders of this state: `missing`, `changed` or `old`. Can be repeated |
| `--yes` | Delete the folders that `--clear` names. Only indexes are deleted, never an image |
| `--format FORMAT` | `text` (default) or `json` |

#### The states of a folder

| State | Meaning |
|---|---|
| `present` | The image is there, unchanged |
| `missing` | A file of the image is not there. It was deleted or moved, **or its drive is not connected now** |
| `changed` | The image has another size or time now. cdexp does not use this index again |
| `old` | An earlier cdexp made it, and did not record the image. cdexp would build its indexes again at the next use |
| `unknown` | The folder does not say which image it is of |

An index holds the names and times of the evidence. If the image is gone, the index can be all that is left of them:
look at the list before you use `--yes`.

cdexp does not delete a folder that was written to in the last hour. If one is left, the exit status is 1.

Before cdexp deletes a folder, it puts `deleting-` before its name. If a part of the folder cannot be removed, cdexp gives that name,
and the exit status is 1. The next `--clear` with `--yes` tries again. A file or a link with such a name is not from cdexp: it stays,
and cdexp gives its name. In JSON, `leftovers` has these names.

The command does not list or delete the folders of remote disks. Each of these holds the record of what was asked of the source.

### limits

Lists the known limits of this version: what is not read, what a result rests on, and where a maximum cuts a result
short. It also says which limits the program reports when you meet them.

```
cdexp limits [--caps] [--format text|json]
```

#### Examples of limits

```sh
cdexp limits
```

`--caps` also lists every maximum. **Cite the list of the version that you used.** A limit marked `NOT REPORTED` shows
only in the documentation.

### validation

Lists what each function requires, the result that each requirement expects, and the tests that check it. It also lists the
functions that have no report.

```
cdexp validation [--function ID ...] [--format text|json]
cdexp validation --run --output-dir DIR [--function ID ...] [--temp DIR] [--format text|json]
cdexp validation --compare RUN RUN [...] [--format text|json]
```

#### Make reports

`--run` runs the tests and writes one report for each function into `--output-dir`. It needs a source folder of cdexp with
the development parts, because the tests are not part of the installed program. Each report gives the version, the
platform, each requirement with its result, the problems, and the limits.

| Verdict | Meaning |
|---|---|
| `met` | Every test case passed |
| `partly met` | Some were skipped |
| `not met` | A test failed or did not run |

`--compare` compares the results of two or more runs.

**These are tests of the developers.** Your laboratory must run them on its own computer to verify them, and must not treat
them as its own validation.

### reproduce

Checks that the same version gives the same output from the same images on another computer, or again on this one.

```
cdexp reproduce --output FILE [--probe ID ...] [--fixtures DIR] [--temp DIR]
cdexp reproduce --compare RUN RUN ... [--format text|json]
```

It needs a source folder of cdexp, because it uses test images. With an installed program, copy that folder and give it
with `--fixtures DIR`.

`--output FILE` runs 29 fixed commands and records the hash of each result. `--compare` names every difference. A difference
that only records the run itself, for example the time, shows as expected, with the reason. The exit status is not 0 when a
difference is not expected.

### about

Shows the version, the licence, and a notice that Cloud Disk Explorer is an independent project. It is not affiliated
with, endorsed by, or supported by Microsoft, Amazon, or Google. The About box of the GUI shows the same text.

```
cdexp about
```

### add

Saves a disk under a short name, so you can use the name in other commands.

```
cdexp add NAME URL
```

#### Examples of add

```sh
cdexp add web01 "@./web01.sas"
az snapshot grant-access ... --query accessSAS -o tsv | cdexp add web01 -
cdexp add lab ./images/lab.vhd
```

The first example saves a URL that is in a file. The second reads the URL from the output of another program. The third
saves an image on your computer.

#### What you can give as URL

| Value | What cdexp saves |
|---|---|
| `https://...` or `http://...` | The URL |
| `-` | The first line of standard input |
| `@FILE` | The path of the file. cdexp reads the file again for each command. When you write a new SAS to the file, cdexp uses it |
| `ebs://...`, `gcp://...`, `optical:...`, `spaces:...` | The value itself |
| Other values | The full path of a local image |

#### Things to know

- `NAME` can have 1 to 100 characters. It cannot contain `/`, `\`, or control characters, and cannot be `.` or `..`.
- A name that is in use is replaced. You cannot replace a name that `azure open`, `aws open`, or `gcp open` made. Close
  it first.
- Keys that you saved for a name work only while the name stands for the same disk.
- `add` does not test that the URL works. Use [`info`](#info).
- The names are in your configuration folder, and only you can read them.

### sources

Lists your saved names. URLs are shown without their query string.

```
cdexp sources [--tree]
```

#### Examples of sources

```sh
cdexp sources
cdexp sources --tree
```

Without an option, each line is a name, a tab, and a description. `--tree` shows the disks in groups, as the graphical
interface does: by cloud, account, region or resource group, and machine. Then come local images and web addresses.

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

The text in `[ ]` is the saved name of a disk in a cloud.

### locate

Finds the Azure subscription and resource group of a saved SAS URL, or updates the virtual machine and names of a
snapshot. It uses your `az login`.

```
cdexp locate NAME
```

### place

Records which Azure snapshot or disk a saved SAS URL is. The URL of a managed snapshot does not say this, thus the
tree of disks cannot show it in its place.

```
cdexp place NAME /subscriptions/SUB/resourceGroups/RG/providers/Microsoft.Compute/snapshots/SNAPSHOT
```

### remove

Removes a saved name. **Remove from list** in the graphical interface does the same.

```
cdexp remove NAME
```

#### Examples of remove

```sh
cdexp remove lab
```

The saved URL or path is removed. The cache, the list of files, and saved keys stay. Nothing changes in the cloud.

You cannot use `remove` for a name that `azure open`, `aws open`, or `gcp open` made. Use `azure close`, `aws close`,
or `gcp close`, which also remove the access to the disk.

### info

Shows the layout of a disk or image: its size, its format, and its volumes. Start with this command: it gives the
volume labels that other commands use.

```
cdexp info [-v at:OFFSET[:SIZE]] DISK
```

#### Examples of info

```sh
cdexp info web01
```

The command shows lines like these:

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

#### Options of info

| Option | Meaning |
|---|---|
| `DISK` | A saved name, a URL, or the path of an image |
| `-v`, `--volume at:OFFSET[:SIZE]` | Also show a file system that the partition table does not list. You can use the option more than once. Read [A file system at an offset](#a-file-system-at-an-offset) |

#### What info shows

| Line | Meaning |
|---|---|
| `source` | The path of the image, or the URL without its query string |
| `size` | The size in bytes. For a VHD, this includes the footer |
| `vhd` | For a fixed VHD: its type and size. For a raw image: `no footer (raw image)` |
| `image` | In place of `vhd`, for other formats: what the image is, for example `VHD, dynamic, 2.00 GiB` or `7z archive` |
| `written` | Only for Azure disks: how much of the disk was written |
| `cache` | Only for remote disks: the folder that keeps the data that cdexp downloaded |
| `volumes` | One line for each volume: `[LABEL] SIZE KIND DESCRIPTION @OFFSET` |
| `note:` | A problem with a volume, for example a part that cdexp could not read, or a [journal that was not replayed](#a-journal-that-was-not-replayed) |

`LABEL` is the value that you give to `-v`. `KIND` is the file system, for example `ntfs`, `ext`, `xfs`, or `apfs`.
`-` shows that cdexp knows no file system there. `@OFFSET` is the position on the disk in bytes.

An encrypted volume shows `bitlocker` or `luks`, then one of these:

- `(locked)`: use [`unlock`](#unlock).
- `(key saved)`: a key is saved. `info` does not test that the key still works.

#### What info shows for an EnCase image

For an EnCase image (E01), `info` also shows what the image says about its acquisition:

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

- `acquired` and `system time` can be the local time of the computer that made the image. The line then says so.
- `model` and `serial number` of an optical disc are those of the drive that read it, and have the label
  `reading drive's`.
- `stored MD5` and `stored SHA-1` are the hashes from the acquisition. `info` does not test them. Use
  [`check-image`](#check-image).
- `not read` and `not read at` show the sectors that the acquisition could not read. These contain zeros in the image.

### pageranges

Lists the byte ranges of an Azure disk that were ever written.

```
cdexp pageranges DISK
```

#### Examples of pageranges

```sh
cdexp pageranges web01
```

One line for each range: start, end, and length in bytes, separated by tabs. The end is not part of the range. A summary
goes to the error output. Only Azure page blobs support this. cdexp uses the list to give never-written parts as zeros
without downloading them.

### volinfo

Shows what a volume records about itself: its label, serial number, dates, and state. It reads no file list, and it
writes nothing.

```
cdexp volinfo [-v LABEL] [--json] DISK
```

#### Examples of volinfo

```sh
cdexp volinfo usb01
cdexp volinfo -v 1 --json web01
cdexp volinfo -v at:32256 usb01
```

The third example reads a file system that the partition table does not list.

#### Options of volinfo

| Option | Meaning |
|---|---|
| `-v`, `--volume LABEL` | The volume |
| `--json` | Print the values as JSON, without escapes |

#### What volinfo shows

| File system | For example |
|---|---|
| FAT, exFAT | Serial number, label, size of clusters, state of the volume |
| NTFS | Serial number, label, NTFS version, flags, and if the backup boot sector agrees |
| ext2, ext3, ext4, XFS, Btrfs | UUID, label, dates, and the state of the journal |
| HFS+, APFS | Name, UUID, dates, and the software that formatted or changed the volume |
| UDF, ISO 9660 | Labels, the software that wrote the disc, and the dates with their time zone |

Times are in UTC, unless the volume records a local time without its time zone.

Notes below the values tell you what to examine, for example:

- The volume is not at the position that it records: it was formatted in a different place, copied, or moved.
- A boot sector differs from its backup: it was possibly changed after formatting.
- The volume was in use, or not shut down correctly, when it was imaged.
- A journal was not replayed. See below.

#### A journal that was not replayed

ext3, ext4, and XFS write a change to a journal before they write it to its place. After a crash, or an image of a
volume in use, the changes are only in the journal. cdexp does not write to the volume, thus its list of files does not
show them. A file can be missing, or be listed although it was deleted or renamed, or have an older size or contents.
On XFS, this can apply to most files. Btrfs keeps a similar log after a volume is not shut down correctly.

`volinfo` tells you how many changes are waiting. [`info`](#info) shows the same note. **Examine the volume both
ways:** as it is, and as the system would show it, because each can list files that the other does not.

#### A volume with its journal replayed

`info` then lists a second volume, `LABEL@replayed`:

```
  [0] 8.0M ext whole disk @0
  [0@replayed] volume 0, the volume as Linux would show it after its replay of the journal, computed by cdexp in memory: 2 transactions (9 to 10), 13 blocks read from the journal, 8 of them different in place
```

Each command accepts this label, for example `ls -v 0@replayed`. Nothing is written to the image. Use file paths here,
not numbers: `@N` can name a different file. [`diff`](#diff) shows the difference:
`cdexp diff DISK DISK -a 0 -b 0@replayed`.

Read these on the volume without `@replayed`: [`ext-deleted`](#ext-deleted), [`ext-journal`](#ext-journal),
[`xfs-deleted`](#xfs-deleted), [`xfs-log`](#xfs-log), and searches of free space.

There is no replayed volume when Linux would not mount it, when the journal is damaged or on a different disk, or when
cdexp does not know a feature of the file system. `info` then gives the reason. cdexp does not give a part of a view.
Some work that Linux finishes after a replay, such as the removal of files that were open and deleted, is not done. The
notes say what was left out.

### index

Reads the list of files of a volume and saves it, in place of an earlier list. Other commands do this automatically
when it is necessary. Use `index` only to read the list again.

```
cdexp index [-v LABEL] DISK
```

#### Examples of index

```sh
cdexp index web01
```

#### Options of index

| Option | Meaning |
|---|---|
| `-v`, `--volume LABEL` | The volume (default `auto`) |

#### What index shows

Progress messages go to standard error. At the end, the command prints facts about the list as JSON. These are the most
useful:

| Key | Meaning |
|---|---|
| `complete` | `"1"` when the list is complete |
| `names` | The number of entries |
| `unreadable_dirs`, `unreadable_paths` | Folders that cdexp could not read, and why |
| `never_read_bytes` | Bytes of the list that are on sectors that the acquisition could not read |
| `problems` | What could not be read, or is unusual |

The other keys depend on the file system.

#### If a part cannot be read

A folder that cannot be read is not shown as empty. cdexp warns you, and each command that uses the list warns you
again. `ls` of that folder says that its contents are missing.

| What happens | What cdexp does |
|---|---|
| The source of the disk does not answer for some folders | It saves the list, and ends with [exit status](#exit-status) 3. Run `index` again later |
| The source does not answer at all | It stops with exit status 1. An earlier list stays |
| A part that the whole list depends on is missing | It saves no list |
| A new list lacks more than the earlier one | It keeps the earlier list, and warns you. This applies only when both lists are of the same version of the disk |

A damaged folder stays damaged when you read the list again.

### ls

Lists a folder of a volume. If `PATH` is a file, it shows that one file.

```
cdexp ls [-v LABEL] [-l] [--times utc|local|both] [--no-deleted] [-o FILE] DISK [PATH]
```

#### Examples of ls

```sh
cdexp ls web01 /
cdexp ls web01 /Users -l
cdexp ls web01 /Users -l -o users.txt
```

#### Options of ls

| Option | Meaning |
|---|---|
| `PATH` | The folder or file (default `/`) |
| `-v`, `--volume LABEL` | The volume (default `auto`) |
| `-l`, `--long` | Also show the size and the times |
| `--times utc\|local\|both` | With `-l`: show times in UTC (the default), in the local time of the volume's [zone](#zone), or both |
| `--no-deleted` | Do not show deleted entries |
| `-o`, `--output FILE` | Write the list to a file. cdexp also writes `FILE.provenance.json`, which records how the file was made. On Windows, use this and not `>` in PowerShell, which can damage names |

#### What ls shows

Folders come first. Without `-l`, each line is one name, and a `/` follows the name of a folder. With `-l`:

```
d        0B  2024-03-01T10:02:11Z  2023-11-20T08:15:00Z  Users
-     2.1M  2024-03-04T17:44:09Z  2024-03-04T17:44:08Z  invoice.pdf  [+1 stream: Zone.Identifier]
-x   18.0K  2024-03-02T12:00:00Z  2024-03-02T11:59:58Z  dropper.ps1
l       11B  2024-03-01T10:02:11Z  -                     link-to-known -> known.txt
```

| Column | Meaning |
|---|---|
| 1 | The kind: `d` folder, `-` file, `l` symbolic link, `?` other. An `x` after it shows a deleted entry |
| 2 | The size |
| 3 | The time of the last change to the contents |
| 4 | The time of creation |
| 5 | The name. For a link, `->` shows the target |

A name can have marks after it:

| Mark | Meaning |
|---|---|
| `[+1 stream: NAME]` | NTFS alternate data streams. Read them with [`cat`](#cat) |
| `EA NAMES` | Extended attributes that Windows does not usually write |
| `recalled` | A deduplicated file that changed after its optimization. Read [`cat`](#cat) |
| `8.3 NAME?` | A short name that does not agree with the long name |

A name with a space at the start, or a dot or a space at the end, is shown in quotes. Windows cannot show or open such
a file. Copy the name with its quotes into your next command.

#### Deleted files

`ls` shows deleted entries that it finds. `cp` and `cat` can often read them.

On ext and XFS, a deleted name can stay in the folder, but the file system no longer connects it to its data. `ls`
shows such a name with the number that it had (`@N`). Another file can use that number now. Thus, cdexp does not give
the size and times of that number as those of the deleted name. On XFS, use [`xfs-deleted`](#xfs-deleted), and on
ext, [`ext-deleted`](#ext-deleted), to find the deleted data.

### tree

Shows the folders and files of a volume as a tree.

```
cdexp tree [-v LABEL] [-d DEPTH] [--no-deleted] [-o FILE] DISK [PATH]
```

#### Examples of tree

```sh
cdexp tree web01 -d 2
cdexp tree web01 /Users -o users.txt
```

#### Options of tree

| Option | Meaning |
|---|---|
| `PATH` | The folder to start at (default `/`) |
| `-d`, `--depth DEPTH` | How many levels to show. `1` shows only the direct contents. The default is all levels |
| `-v`, `--volume LABEL` | The volume (default `auto`) |
| `--no-deleted` | Do not show deleted entries |
| `-o`, `--output FILE` | Write to a file. cdexp also writes `FILE.provenance.json`. On Windows, use this and not `>` in PowerShell |

A folder ends with `/`, and a deleted entry with ` (deleted)`. A file with NTFS alternate data streams ends with
`[+N stream(s)]`. Names are quoted as [`ls`](#ls) quotes them.

### zone

Shows or sets the time zone of a volume. cdexp uses it to show local times, and to change the local times of FAT to
UTC. Read [Timestamps](#timestamps).

```
cdexp zone [-v LABEL] [--all-volumes] [ZONE | --clear] DISK
```

#### Examples of zone

```sh
$ cdexp zone usb01 America/Chicago
volume 0: America/Chicago (set by the examiner for the whole disk)
$ cdexp stat usb01 /report.doc
modified  2015-03-24T21:59:26.0000000Z  local 2015-03-24T16:59:26.0000000-05:00
zone      America/Chicago (set by the examiner for the whole disk)
```

#### Options of zone

| Option | Meaning |
|---|---|
| `ZONE` | A time zone name, for example `America/Chicago`, or a fixed offset, for example `UTC-05:00` |
| `-v`, `--volume LABEL` | One volume. Without it, the zone applies to the whole disk |
| `--all-volumes` | Set or clear the zone for all volumes |
| `--clear` | Remove the zone that you set |

Without `ZONE`, cdexp shows the zone and where it comes from: from you, or from the Windows system on a volume. Your
zone replaces the zone of the system. For a USB stick or a memory card, only you can give the zone: no system is on the
device. Take it from the case, for example the computer that used it.

### encoding

Shows or sets the character set of old names. Some names are only bytes, in the code page of the computer that wrote them, and nothing on the
disk says which code page that was. If you know it, set it here.

```
cdexp encoding [-v LABEL] [--all-volumes] [NAME | --clear] DISK
cdexp encoding --list
```

#### Examples of encoding

```sh
cdexp encoding usb01 shift_jis
cdexp encoding usb01 --clear
```

#### Options of encoding

| Option | Meaning |
|---|---|
| `NAME` | A character set, for example `cp866`, `shift_jis`, or `windows-1251` |
| `-v`, `--volume LABEL` | One volume. Without it, the character set applies to the whole disk |
| `--all-volumes` | Set or clear the character set for all volumes |
| `--clear` | Remove the character set that you set |
| `--list` | Show the usual character sets |

#### Names that encoding changes

| Where | Which names | Without `encoding` |
|---|---|---|
| FAT | Short names of files that have no long name, and volume labels | `cp437` (DOS, United States) |
| zip, CAB, RAR 4 | Names that say no character set | [A guess](archives.md#names-in-an-archive) |
| ISO 9660 discs | Names and labels with no Joliet and no Rock Ridge name | Latin-1 |

Other names are in Unicode, or say their character set, and do not change. Bytes that are no letter in the character set that you chose show as
`\xNN`. After a change, cdexp makes the index of the volume again. Nothing on the disk changes. In the examination, write down why you chose this
character set: for example, the code page of the Windows system that used the device.

### timezone

Shows the time zone that the system on a volume was set to, and where cdexp read it.

```
cdexp timezone [-v LABEL] [--json] DISK
```

#### Examples of timezone

```sh
cdexp timezone web01
```

#### What timezone shows

| System | Where it comes from |
|---|---|
| Windows | The registry (SYSTEM) of each installation found, also old ones |
| Linux, macOS | `/etc/localtime` and `/etc/timezone` |
| exFAT volumes | The offset that each time records |
| iOS, Android | The settings of the device |

Offsets are east of UTC: `UTC-05:00` is five hours behind.

#### Warnings

- The zone is the last one that was set. At an earlier event, the system can have had a different one.
- A phone that was set up before it got the time can write dates in 1970 or 2000. cdexp says so.
- A FAT card or drive keeps local times with no offset. It cannot say its zone.
- **macOS writes the offset on exFAT with the wrong sign.** cdexp corrects it where it can tell that macOS wrote the file,
  and says so. A recorded `+04:00` can come from a Mac at UTC-04:00. The UTC times that cdexp shows are right. Access times that only macOS wrote are weak evidence.
- Times before NTFS existed, and accessed or changed times before the file was made, are flagged.
- An earlier zone can show as `earlier`, from what is left after a shorter name. The history lines from the event log show
  zones over time. When the clock was wrong, their order can be wrong too.

#### Transaction logs

Windows writes registry changes to log files before the hive file, so the newest data can be only in a log. cdexp applies
the logs in memory; the evidence does not change. It notes when Windows would do otherwise.

If the logs do not complete a changed hive, a note says so. If the hive already has all that such log entries have, the note says
that, and which entries are not in the logs.

Windows XP to 8 use an older log format. cdexp applies such a log only when the last write of the hive did not finish.

If the first block of the hive is damaged, cdexp reads the hive with the copy of that block in its log, and a note says so.

**Logs that do not continue the hive.** Windows 11 writes a hive to its file from time to time, and does not change the hive's sequence
number. Then it uses a log again, from its start. From that moment until the hive is closed, the newest changes are only in logs that
do not continue the hive. In a test on a running Windows 11, its own SOFTWARE and SYSTEM hives were in this state.

- If the logs are newer than the hive, cdexp applies them, as Windows does. It takes them as newer only when they have a key
  that was written after each key of the hive. A note says so, and gives the two times.
- If not, cdexp does not apply them, and a note says so. They can be older than the hive.
- The logs can also hold old entries that do continue the hive, then a gap, then newer ones. If the old entries bring nothing newer
  than the hive, cdexp does not apply them, because they would put older contents back. It applies the newer ones by the same rule.
  A note gives the numbers. This is told from the times of the keys that the entries change. Anyone who can write to a registry
  file can set these times. `--apply-unordered-logs` applies the old entries all the same. Windows 11 showed the same in a test.
- If the entries that continue the hive do bring something newer, cdexp applies them, up to the gap. A warning says when entries after the
  gap are newer still. In a test, Windows 11 showed only the entries after the gap. `--apply-unordered-logs` shows the hive in that way.
  Read both, because each has changes that the other does not show.

> **Warning.** Version 0.1.1 and earlier never apply such logs. For a computer that was on, or that lost its power, they can thus
> show old values. Their note says that the newest changes are missing. Read the hive again with a later version.

`reg --apply-unordered-logs` applies the entries that cdexp leaves out by these rules. If no entry continues the hive, it starts at the
first entry that the logs have, and stops at the first gap. It applies only entries with correct hashes. The result is unverified,
and can be older than the hive. A note says what was applied.

To see what came from the logs, read the key again with `reg --without-logs`, and compare the two.

> **Warning.** Do not force Windows to write its registry before you make an image (`RegFlushKey`). That changes the
> computer that you examine. If you do it in a live response, record it.

### accounts

Shows the user accounts and groups of the systems on a volume: Windows, Linux, and macOS.

```
cdexp accounts [-v LABEL] [--clock-corrected] [--json] DISK
```

#### Examples of accounts

```sh
cdexp accounts web01
cdexp accounts web01 --json
```

#### Options of accounts

| Option | Meaning |
|---|---|
| `-v`, `--volume LABEL` | The volume |
| `--clock-corrected` | Also judge the times against a wrong clock, as [`usb`](#usb) does |
| `--json` | Print all the details as JSON |

#### What accounts shows

**cdexp never shows password hashes or their salts.**

For **Windows**, from the SAM hive: name, RID and SID, groups, last logon and failed logon, the number of logons, when
the password was set, expiry, flags (for example disabled, or no password required), full name, comments, profile
folder, logon script, and for a Microsoft account its address and password hint. A renamed account or an edited hive
shows both names, with a note. A Microsoft account can have no logon time here: examine the Security event log.

#### Linux accounts

From `/etc/passwd`, `/etc/group`, and `/etc/shadow`: name, IDs, comment, home, shell, groups, password type (for example
`sha512crypt`, `locked`, or `empty`), password dates, and the sudo rules that apply.

`empty` means that the account can log in without a password, if the system allows it.

cdexp also compares these files with their backup copies (`/etc/passwd-`, `shadow-`, `group-`), which the account tools
write before each change. An account can show as `added`, or with changed fields. A change of a file by hand leaves no
backup.

cdexp also links each account to the lines of the log files about it, for example of `useradd` and `passwd`. **A link is
not proof.** Any program can write such a line, and lines can be removed or rotated away. A system that logs only to the
journal of systemd has no such files: use [`systemd-journal`](#systemd-journal).

#### macOS accounts

The text output shows the accounts of people and only counts the accounts of macOS itself. `--json` has all of them.

From the local directory of the Mac: names, IDs, groups, home, shell, hidden or disabled, creation time, last password
change, failed logins, and the kinds of password hash (not the hash).

### network

Shows the network settings of the systems on a volume: computer name, network adapters, and networks that the computer
remembers.

```
cdexp network [-v LABEL] [--clock-corrected] [--json] DISK
```

#### Examples of network

```sh
cdexp network web01
cdexp network web01 --json
```

#### Options of network

| Option | Meaning |
|---|---|
| `-v`, `--volume LABEL` | The volume |
| `--clock-corrected` | Also judge the times against a wrong clock, as [`usb`](#usb) does |
| `--json` | Print all the details as JSON |

#### What network shows

| System | What |
|---|---|
| Windows | Computer name and domain; each adapter with its DHCP lease or fixed addresses; remembered wired and wireless networks, with first and last connection and gateway MAC address. Windows XP keeps no connection times |
| Linux | Host name, configured interfaces, resolvers, `/etc/hosts`, and the DHCP leases that the system got |
| macOS | Computer name, network services, adapters, DHCP leases, and remembered Wi-Fi networks |

On Linux, the netplan files (YAML, usual on Ubuntu) are named in a note but not read, so an interface can be missing
from the result. The configuration shows what was to happen at startup; the DHCP leases show which addresses the system
had.

On macOS, the remembered Wi-Fi networks can include access points with the place where the Mac was (latitude,
longitude, and time). No Apple tool shows these, so cdexp's reading of them was not checked against one.

**The dates of remembered Windows networks are in local time.** Use [`timezone`](#timezone) to find the offset.

cdexp never shows Wi-Fi keys or other secrets. On Linux, the settings that are not on a list of safe names are shown
without their value. A command that a configuration runs (`up`, `pre-up`) is shown as written, because an attacker can
put a command there; when it names a key, its other words are hidden. Read the file itself with [`cat`](#cat) for the
exact text. This check is a word list, not a guarantee.

For each MAC address, cdexp says if software set it (a random address) or gives the maker of the adapter, if you have a
list of makers (the environment variable `CDEXP_OUI`, or a list from Wireshark or nmap). A device can use another
maker's adapter, and software can set any address.

#### FileZilla

For each FileZilla profile, cdexp also shows the servers that were used and saved, the open tabs, and the files that
waited for transfer. It never shows a stored password. An empty queue says nothing about finished transfers.

### usb

Shows the USB storage devices that each Windows system on a volume saw.

```
cdexp usb [-v LABEL] [--clock-corrected] [--json] DISK
```

#### Examples of usb

```sh
cdexp usb web01
cdexp usb web01 --json
```

#### Options of usb

| Option | Meaning |
|---|---|
| `-v`, `--volume LABEL` | The volume |
| `--clock-corrected` | NTFS: list the times that Windows wrote on a wrong clock, with a corrected or estimated time. The recorded times do not change |
| `--json` | Print all the details as JSON |

#### What usb shows

- Each device: vendor, product, serial, name, and when it was installed, last connected, and last removed. The last two
  exist on Windows 8 and later.
- The volumes that it connected: label, serial number, drive letter, and the users who opened them.
- Phones and cameras that connect over MTP.

#### How sure the links are

The registry does not always record which volume belongs to which device. cdexp says for each link how it found it:

| Text | Meaning |
|---|---|
| Recorded | The registry names the device |
| Likely | Exactly one device agrees, for example by its label. Labels can change |
| Not proven | For example, times within 5 seconds, or only one device remains |

A volume with no device says why. **Cheap devices can have the same serial number**, so a serial number alone does not
name a device. Proof comes from the device itself: examine its disk, when you have it.

**The times from the setup log (`setupapi`) are in local time. All other times are in UTC.**

macOS keeps no such list. Use [`unified-log`](#unified-log) on a Mac.

### system

Shows the system on a volume: product and version, when it was installed, the last shutdown, and, on Windows, the installed
programs. It reads Windows, macOS, and Linux.

```
cdexp system [-v LABEL] [--clock-corrected] [--json] [--against LABEL] DISK
```

#### Examples of system

```sh
cdexp system web01
```

On Windows XP:

```
  product:         Microsoft Windows XP (version 5.1, build 2600)
  owner:           Greg Schardt, organization N/A
  installed:       2004-08-19T22:48:27Z (InstallDate)
  system root:     C:\WINDOWS
  values from:     Microsoft\Windows NT\CurrentVersion
  last shutdown:   2004-08-27T15:46:33Z (/WINDOWS/system32/config/system, ControlSet001\Control\Windows ShutdownTime)
  programs:        13 (Uninstall keys with a DisplayName)
```

#### Options of system

| Option | Meaning |
|---|---|
| `--against LABEL` | Compare the installed programs with another volume, such as a shadow copy (`1@vss1`) |
| `--clock-corrected` | Also correct times written on a wrong clock |
| `--json` | Print the details as JSON |
| `-v`, `--volume LABEL` | The volume |

#### On Windows

Product, version, build, edition, registered owner, install date, code pages, last shutdown, last user, profiles, and programs. Times are
UTC.

- **Windows 11 names itself "Windows 10"** in the registry. A note says so for build 22000 and later.
- From Windows 10, an update rewrites the install date. It can be the last update, not the first install.
- The last user can be the name that the logon screen offers, which can be set by hand. A note says when the account
  records disagree.
- Profiles have no load times on Windows XP.
- **Programs are those installed for all accounts, and those installed for one account alone.** The second kind is in the registry file
  of the account (`NTUSER.DAT`), and its row names the account. The account itself can write there. The account `SYSTEM` has such a file too
  (`System32\config\DEFAULT`): software distribution can install programs for it.
- If such a file cannot be read, a note names the account, as its programs are missing. `--against` does not compare that account.
- **Microsoft Store packages** have their own list, for each account, from its `UsrClass.dat`. Apps that were not installed from the
  Store, parts of Windows, and libraries can be packages too. The account itself can write to that file. The place of a package is
  shown when it is not the usual folder, `C:\Program Files\WindowsApps\PACKAGE`. `--against` does not compare packages.
- Programs without a display name, mostly updates, are only counted.
- On a virtual disk inside another source, `guest clock` compares the last shutdown with the file time on the host. **It is
  an estimate, not a measurement.**

A program updated in place shows as changed with `--against`. Entries with a doubled key show as not matched.

#### On macOS and Linux

On macOS: product, version, computer name, when setup finished, updates, and the last user; installed programs are in
[`installs`](#installs). The Data volume alone does not hold the version.

On Linux: the distribution, host name, time zone, installed kernels, logged startups, and clues to the install date.
**The clue dates are file times, which someone who controls the system can set.** For packages, use
[`packages`](#packages); for the startups of the journal, [`systemd-journal`](#systemd-journal).

### reg

Shows a key of a registry file on a volume: its last write time, subkeys, and values, with the transaction logs applied.
See [Transaction logs](#transaction-logs).

```
cdexp reg [-v LABEL] [--json] [--clock-corrected] [--segment NAME ...] [--without-logs | --apply-unordered-logs] DISK HIVE [KEY]
```

#### Examples of reg

```sh
cdexp reg web01 /Windows/System32/config/SYSTEM Select
```

#### Options of reg

| Option | Meaning |
|---|---|
| `HIVE` | The path of the registry file |
| `KEY` | The key, with `\` or `/`. Without it, the root |
| `--segment NAME` | One part of a key name that has `\` or `/` in it. Use once for each part, in place of `KEY` |
| `--without-logs` | Show the registry file alone, with no logs applied. Use it to see what only the logs have. A note names the logs that were left out |
| `--apply-unordered-logs` | Apply logs that do not continue the hive. The result is unverified. See [Transaction logs](#transaction-logs) |
| `--clock-corrected` | NTFS: say for each key time whether Windows wrote it on a wrong clock. It can take some minutes. A registry file that was made on another computer keeps the times of that computer |
| `--json` | Print the details as JSON |
| `-v`, `--volume LABEL` | The volume |

#### How values show

The time belongs to the key, not to one value: it shows when something in the key last changed.

Text and numbers as they are, other data as hex. A note says when text holds more than it shows, when 8-bit text was stored
where Windows shows other characters, when a number has the wrong size, and when the key is damaged. **A damaged hive gives
what can be read**, and notes count the rest.

Key names are matched without regard to case. Two names that differ only in case, which only a crafted file has, are marked.

### find

Finds entries by **name** (not by path), and NTFS stream names, with `*` and `?`.

```
cdexp find [-v LABEL] [--no-deleted | --deleted-only] [--under PATH] [--kind KIND ...]
           [--exclude PATTERN ...] [--with WHAT ...] [--mode BITS] [--utc-offset OFFSET] [--type WHAT ...] [--type-mismatch]
           [--created-after TIME] [--created-before TIME] [--modified-after TIME] [--modified-before TIME]
           [--changed-after TIME] [--changed-before TIME] [--allocated] [--shared] [-o FILE]
           DISK PATTERN
```

#### Examples of find

```sh
cdexp find web01 "*.evtx"
cdexp find web01 "ConsoleHost_history.txt"
```

```sh
cdexp find web01 -v 1 "*" --under /Users --type image
cdexp find web01 -v 1 "*" --type zip-based --type-mismatch
cdexp find web01 -v 1 "*" --with compressed-end
```

```sh
cdexp find web01 -v 1 "*" --with user-ea
cdexp find web01 -v 1 "*" --under /home --with acl
```

Quote the pattern, so that the shell does not expand it. Letters of every script match without
regard to case, and `é` matches in both ways that it can be stored (one character, or `e` and an accent). Each line shows flags,
size, and path; deleted entries end with `@N`.

#### Options of find

| Option | Keeps or does |
|---|---|
| `--no-deleted`, `--deleted-only` | Without, or only, deleted entries |
| `--under PATH` | Only inside this folder |
| `--exclude PATTERN` | Not paths that match. Can be repeated |
| `--kind KIND` | `file`, `dir`, `symlink`, `junction`, or `other`. Can be repeated |
| `--type WHAT` | Files whose contents are of this type, whatever their name. Can be repeated |
| `--type-mismatch` | Files whose contents do not match their extension. See [File types](#file-types) |
| `--with WHAT` | Entries with this metadata. Can be repeated |
| `--mode BITS` | Unix: entries with these mode bits (`setuid`, `setgid`, `sticky`, `world-writable`, or octal) |
| `--utc-offset OFFSET` | exFAT: times at this UTC offset, or `none` |
| `--created-after`, `--created-before`, `--modified-after`, `--modified-before`, `--changed-after`, `--changed-before TIME` | By time. UTC unless you give an offset. An entry without the time is left out |
| `--allocated` | Show the bytes that each file takes on the volume |
| `--shared` | Show the data that files share. The first use reads where every file is |
| `-o`, `--output FILE` | Write to a file |
| `-v`, `--volume LABEL` | The volume |

FAT times, and exFAT times without an offset, are local time, and are compared as if they were UTC. A note says so.

#### Find by type

`--type` reads the start of each file, so narrow the search first. Groups: `image`, `audio`, `video`, `archive`,
`zip-based`, `ole`, `office`, `document`, `executable`, `database`, `capture`, `text`. A single format also works, for
example `jpeg`, `pdf`, `word`, `sqlite`, `pst`, `evtx`, `registry`.

At most 100,000 files are read. **A file that could not be read is not shown, and that does not mean that it is another
type.** The note counts them. A deleted entry is read where its data was, which can now belong to another file. A
ZIP-based file with its parts named late is `zip-based` but not `word`.

#### What `--with` finds

| `WHAT` | Entries with |
|---|---|
| `ea`, `user-ea` | Extended attributes; `user-ea` only the ones named `user.` (not on NTFS) |
| `unusual-ea` | NTFS: an extended attribute that Windows does not write itself |
| `acl` | An access list beyond the file mode (not on NTFS) |
| `metacopy` | A file that is [metadata only](#metadata-only) (not on NTFS) |
| `txf`, `object-id`, `short-name`, `odd-short-name` | NTFS: transaction mark, object ID, 8.3 name, or a short name that does not come from the long name |
| `dir-data` | NTFS: a folder with hidden data |
| `recalled` | NTFS: a deduplicated file that was written since |
| `truncated-times` | Times in whole seconds or milliseconds: what some timestomping tools leave. Clean Windows volumes have some too |
| `compressed-end` | NTFS compressed files that cdexp gave **wrong before 2026-12-28**. Use it to check an earlier report |
| `encrypted` | NTFS and ReFS: encrypted by EFS. ext4 and F2FS: encrypted by [fscrypt](#encrypted-folders-of-ext4-and-f2fs-fscrypt) |
| `mac-hidden`, `mac-dataless` | macOS `hidden` or `dataless` flag |
| `mixed-utc-offsets` | exFAT: times of different offsets |

A `WHAT` that the file system does not keep is refused, so that an empty list never misleads.

#### Find by extended attribute

On ext, XFS, Btrfs, F2FS, and EROFS, `ea`, `user-ea`, `acl`, and `metacopy` read the attributes of each entry. On a system
with SELinux, almost every file has one, so `user-ea` is the useful one. At most 256 MiB are read. A note counts entries
whose attributes **could not be read whole**: they are not shown, and can have what you asked for.

#### Metadata only

A container's file can have only metadata: its contents are in a lower layer (overlayfs `metacopy`, or composefs). cdexp
refuses to read such a file and says so; `stat` shows where it points. **Version 0.1.1 and earlier gave zeros for it with
no word**: check an old report with `find --with metacopy`. A file that has a size and no block, and whose attributes cannot
be read, is refused too.

#### UTC offsets of exFAT

exFAT stores the UTC offset of the device that wrote each time, or none. `stat` shows it. macOS writes the offset with the
wrong sign (see [timezone](#timezone)): a Mac at UTC-04:00 shows as `UTC+04:00`.

### stat

Shows everything that cdexp knows about one entry.

```
cdexp stat [-v LABEL] DISK PATH
```

#### Examples of stat

```sh
cdexp stat web01 -v 1 /Users/alice/Downloads/invoice.pdf
```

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

#### What stat shows

Path, kind, size, number (`ref`), whether it is deleted, and every time that the file system records, to 100 ns. NTFS has two
sets: the normal times and the `$FILE_NAME` times. It also shows streams, the file type, and, for a photo, where and when it was
taken. For a `desktop.ini`, `shows its folder as` says what the file makes Explorer show the folder as, for example a Recycle
Bin, which hides its files.

`PATH` cannot be a stream; `stat` the file to see its streams, and `cat 'PATH::$EA'` to read raw attributes.

A deleted name that `ls` lists on ext or XFS can have no index entry. The error says so: the file existed. Use the number
that it names, or [`xfs-deleted`](#xfs-deleted).

#### Time pattern

On NTFS, `time pattern` sorts the eight times. Compare it with the table of normal patterns of Galhuber and Luh (ARES 2021).
See [NTFS times on real systems](../findings/ntfs-timestamps-on-real-systems.md) for how often clean volumes show each.

#### NTFS extras

| Field | Meaning |
|---|---|
| `owner`, `group` | Who owns the file |
| `8.3 short name` | A name that does not come from the long name can be left by a rename, or set to hide the file |
| `object id` and birth IDs | They can show when and on which computer the file was made, and survive copies |
| `extended attributes` | Name, size, and a preview |
| `TxF` | The file took part in an NTFS transaction |
| `sequence` | It changes when a file record is used again |
| `record slack` | Old data in the file record, such as older names. `cat --record-slack` writes it |
| `deduplication`, `recalled` | A deduplicated file, and the bytes written since |

#### Mac files

On APFS and HFS+, `owner` shows the user and group numbers (501 is the first person on a Mac), and `flags` shows
`hidden`, `locked`, `dataless`, and others. **`dataless` means that the contents are not on this disk**, only in iCloud or
another cloud service; reading it is refused. **Version 0.1.1 and earlier did not refuse it, and gave zeros.** Anyone can set `hidden`. A name that begins with a full stop is hidden too.

**A dataless folder can be empty or partly empty on the disk. An empty list does not show that it is empty.** Versions
before 0.1.1 gave no word of this. It is checked only on a test image, not on a folder that iCloud emptied.

#### Mac files on other disks

On FAT, exFAT, NTFS, and network shares, a Mac keeps attributes in a second file, `._NAME` (in a ZIP, under `__MACOSX/`).
`stat` shows what it holds, for example where a file was downloaded from. **Anyone can write a `._` file**, and it stays when
the file is deleted elsewhere. `name on a Mac` shows the name as a Mac shows it, and `link kept as a file` where a link
leads.

#### Linux files

On ext, `stat` shows owner, group, mode, links, and `deleted at`. **For a deleted entry, the inode is read as it is now,
and can belong to another file.** On ext, XFS, Btrfs, F2FS, and EROFS it also lists extended attributes, also those that
only root can list:

| Attribute | Why it matters |
|---|---|
| `security.capability` | A program can do what root can, with no setuid bit. `find --mode setuid` does not find it |
| `system.posix_acl_access` and others | Rights that the mode does not show |
| `security.selinux` | The SELinux label |
| `user.*`, `trusted.*` | What a program or person put there |

`not read` says what could not be read.

#### ReFS

`data` says why a file reads as zeros. `file id` and `shared clusters` show the ID and data that files share.

#### File types

A file under a wrong extension, such as a document named `winter.amr`, is a finding. cdexp reads the first bytes, looks into
ZIP and OLE2 containers, and names the format. **A mismatch is reported only for extensions that cdexp knows, or when a file
has no extension**; no mismatch is not proof that the contents match. Text in an old character set, such as Windows-1251 or
Shift JIS, is `text` if it has 128 bytes or more, or 64 or more that are mostly ASCII, and no control characters. `stat`, `find --type-mismatch`, `fat-orphans`, and
`udf-history` use this.

### cat

Writes the contents of one file to standard output. It can also write other data that belongs to a file. To keep a
file as evidence, use [`cp`](#cp), which also records hashes.

```
cdexp cat [-v LABEL] [--raw | --slack | --record-slack | --before-recall | --ea] DISK PATH
cdexp cat [-v LABEL] [--raw | --slack] DISK PATH:STREAM
cdexp cat [-v LABEL] [--offset N] [--length N | --tail N] DISK PATH[:STREAM]
```

#### Examples of cat

```sh
cdexp cat web01 /Windows/System32/drivers/etc/hosts
cdexp cat web01 "/Users/alice/Downloads/invoice.pdf:Zone.Identifier"
cdexp cat web01 "@115912" > invoice.pdf
```

The second command reads an alternate data stream. The third reads a file by the number of its entry.

#### Options of cat

| Option | What cat writes |
|---|---|
| `--offset N` | The contents from byte `N`. `N` can be decimal, or hex with `0x` |
| `--length N` | At most `N` bytes |
| `--tail N` | The last `N` bytes |
| `--slack` | NTFS: only the [file slack](slack-and-free-space.md) |
| `--record-slack` | NTFS: the slack of the file's MFT record |
| `--raw` | NTFS: the clusters as they are on the disk. Without this option, the part that the file never wrote reads as zeros, as in Windows. It often contains data of a deleted file |
| `--ea NAME` | The value of one extended attribute, on NTFS, ext, XFS, Btrfs, F2FS, and EROFS. [`stat`](#stat) lists the names |
| `--before-recall` | NTFS Data Deduplication: the file as it was before its last change |

With `--offset`, `--length`, or `--tail`, cdexp reads only that range. On a remote disk, it downloads only that part.
You cannot use these with `--slack` or `--record-slack`.

#### Things to know

- cdexp writes the bytes without changes. Redirect them to a file, or send them to another program.
- `cat` cannot write a folder. `cat 'PATH::$DATA'` writes data that is hidden in the `$DATA` attribute of a folder. NTFS
  does not give a folder such data itself, thus examine it.
- If some of the bytes are on sectors that the acquisition could not read, a message says how many, and where.
- `--before-recall` works only for a deduplicated file that changed after its optimization.
- `--slack` does not work for a small file that NTFS keeps in the MFT record, or for a compressed, sparse, or
  encrypted file.

### read

Writes the bytes at an offset of the disk, or of a volume, to the output. It changes nothing.

```
cdexp read [-v LABEL] [--hex | --fat-entries [--json]] DISK OFFSET [LENGTH]
```

#### Examples of read

```sh
cdexp read web01 0 512 --hex
cdexp read web01 -v 1 0x0 0x200 > boot.bin
cdexp read web01 -v at:32256 1024 1024 --hex
```

#### Options of read

| Option | Meaning |
|---|---|
| `OFFSET`, `LENGTH` | In bytes, decimal or hex with `0x`. `LENGTH` is 512 by default |
| `-v`, `--volume LABEL` | Count from the start of this volume. An unlocked BitLocker or LUKS volume is read decrypted |
| `--hex` | Show a hex dump. It is also the default on a terminal |
| `--fat-entries` | Read the bytes as FAT folder entries |
| `--json` | With `--fat-entries`: one object for each entry |

Without `-v`, the offset counts from the start of the disk in the image. Raw bytes are never written to a terminal; send
them to a file or a pipe.

#### FAT folder entries

The times are the local time of the device that wrote them. FAT records no zone. On FAT32, Windows clears a part of the first
cluster number when it deletes a file, so the number of a deleted entry can be wrong. Such entries are marked.

`--fat-entries` needs no file system: use it for a folder found in free space or a damaged volume. It shows live, deleted,
and unused entries with their names, times, size, and first cluster. A lost first letter is shown as `?` when the long name
cannot give it. An entry that breaks the rules of FAT is marked `IMPLAUSIBLE`; random data makes such rows too.

```sh
cdexp read usb -v 0 0x1a2000 4096 --fat-entries
```

### recycle-bin

Lists what the records of the Windows Recycle Bin say was deleted: the original path, when, the size, and if the item is
still there.

```
cdexp recycle-bin [-v LABEL] [--contents-info] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of recycle-bin

```sh
cdexp recycle-bin web01
cdexp recycle-bin web01 --contents-info -o bin.csv
```

#### Options of recycle-bin

| Option | Meaning |
|---|---|
| `PATH ...` | Read record files anywhere, for example a `$I` or `INFO2` file that you copied or carved, or a folder |
| `--contents-info` | Also read each item: its type, if the type agrees with the name, and its SHA-256 |
| `--format csv\|json` | The format of the results |
| `-o`, `--output FILE` | Write to a file |
| `-v`, `--volume LABEL` | The volume |

#### What recycle-bin shows

It reads all records, also deleted ones: `INFO2` of Windows XP and earlier, and `$I` files of Windows Vista and later.
Times are in UTC.

| Column | Meaning |
|---|---|
| `original_path`, `deleted`, `size`, `user` | What was deleted, when, and by which account (by its SID). A removable drive or a FAT volume of XP does not record the account. The `size` of a folder is that of everything in it, and a `$I` record does not say if the item was a folder |
| `purged` | `INFO2`: the item was restored or removed. `$I` files (Vista and later): its contents are no longer in the bin, and an item that the journal shows as restored has `purged` false. `removed_how` says which of the two happened |
| `removed`, `removed_how` | On NTFS, when and how it left the bin, from the change journal, while the journal still holds it |
| `contents`, `contents_kind` | Where the item is, or `not on the volume`. On NTFS, cdexp also looks in shadow copies, and tells you where to read it |
| `folder_was_empty` | For a recycled folder: `no`, `yes`, or `cannot be told`, with the reason. `cannot be told` is not `yes` |

Records that only a shadow copy still has are listed too. A record that cannot be read is named in the notes.

### tasks

Lists the Windows scheduled tasks: each task file and its copy in the registry, and where they disagree.

```
cdexp tasks [-v LABEL] [--clock-corrected] [--format csv|json] [-o FILE] DISK
```

#### Examples of tasks

```sh
cdexp tasks web01
cdexp tasks web01 -o tasks.csv
```

#### Options of tasks

| Option | Meaning |
|---|---|
| `-v`, `--volume LABEL` | The volume |
| `--clock-corrected` | NTFS: also correct the times that Windows wrote on a wrong clock. Read [`clock-changes`](#clock-changes) |
| `--format csv\|json` | The format of the results |
| `-o`, `--output FILE` | Write to a file |

#### What tasks shows

Each registry file is compared with the task files of its own installation, also in `Windows.old`. The `.job` files of Windows XP,
Server 2003, the `at` command, and some older programs are not read: a note names them.

For each task: its path, author, registration date, user, run level, triggers, and the programs that it runs. From the
registry: when it last ran and the result.

The `note` column shows these findings:

| Finding | Meaning |
|---|---|
| `hidden` | The registry entry lacks a value, so Windows does not list the task. An attacker can use this |
| `removed` | A registry entry remains, but the task is gone |
| `xml_changed` | The file differs from the hash that Windows stored: it was edited after registration. This was checked on Windows 11 only. If no task file agrees, do not read it as an edit |
| A task without a file, or a file without a task | The two disagree |

`registration_date` and the times of triggers come from the text of the task.

### unified-log

Shows the events of the macOS unified logs (macOS 10.12 and later), as `log show` on a Mac does. Open the Data volume,
or macOS as it boots.

```
cdexp unified-log [-v LABEL] [--path FOLDER] [--after TIME] [--before TIME] [--fast] [--grep REGEX] [--process TEXT]
                  [--subsystem NAME] [--kind KIND]... [--level LEVEL]... [--format csv|json] [-o FILE] DISK
```

#### Examples of unified-log

```sh
cdexp unified-log mac --grep USB -o usb.csv
cdexp unified-log mac --after 2026-10-01T08:00 --before 2026-10-01T09:00 --fast
```

#### Options of unified-log

| Option | Meaning |
|---|---|
| `--path FOLDER` | Read a `.logarchive` folder in place of the logs of the system |
| `--after TIME`, `--before TIME` | Keep events in this time window |
| `--fast` | With a time window: skip parts that the index of the logs dates outside it. This trusts dates that a person can edit |
| `--grep REGEX` | Keep messages that match |
| `--process TEXT`, `--subsystem NAME` | Keep events of this process or subsystem |
| `--kind KIND`, `--level LEVEL` | Keep these kinds (`log`, `activity`, `signpost`, ...) or levels (Default, Info, Debug, Error, Fault). Can be repeated |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What unified-log shows

One row for each event: time (UTC), kind, level, process and its ID, user ID, subsystem, category, message, the library
that wrote it, and the file. Events come in the order of each file. They are not merged by time.

**Reading all logs can take some minutes.** An event with no time is not shown in a time window, and a note counts such
events. A damaged or cut log gives the events that can still be read, and a note says where the damage is. The format
has no checksum, so damage inside a message cannot be seen. A message can have no text when a file that cdexp needs is
not on the volume.

### spotlight

Shows the Spotlight records of macOS: the details that Spotlight indexed for each file. The records stay after the file
is deleted. Open the Data volume, or the volume of an external drive.

```
cdexp spotlight [-v LABEL] [--deleted-only] [--grep TEXT] [--attributes] [--format csv|json] [-o FILE] DISK
```

#### Examples of spotlight

```sh
cdexp spotlight mac --deleted-only
cdexp spotlight mac --grep invoice -o spotlight.csv
```

#### Options of spotlight

| Option | Meaning |
|---|---|
| `--deleted-only` | Only items whose file is gone |
| `--grep TEXT` | Only paths that contain the text |
| `--attributes` | Also every value that Spotlight kept, as JSON |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What spotlight shows

Path, name, kind, type, the dates (created, changed, added, last used), use count, download source, size, owner, and
when Spotlight last indexed the item. **The values are those of that moment, not of now.**

The column `on_volume` says if the file is still there: `live`, `missing` (deleted), or `renamed`. This works for the
store of the volume itself. Items of the boot volumes have no paths. Items that apps gave to Spotlight, for example
reminders, show the app.

Stores from before macOS 10.13 are not read.

### ds-store

Shows what the macOS Finder recorded about the items of each folder, in `.DS_Store` files. **The names of deleted, moved,
or renamed items are often only here.** It works on any volume that a Mac wrote to, also USB sticks and network shares.

```
cdexp ds-store [-v LABEL] [--under FOLDER] [--records] [--format csv|json] [-o FILE] DISK
```

#### Examples of ds-store

```sh
cdexp ds-store mac --under /Users/alice
cdexp ds-store usb -o ds-store.csv
```

#### Options of ds-store

| Option | Meaning |
|---|---|
| `--under FOLDER` | Only the `.DS_Store` files under this folder |
| `--records` | One row for each record, in place of one for each item |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What ds-store shows

For each item: folder and name, if it is in the folder now (`in_folder`; false means deleted, moved, or renamed since),
its changed time and size when the Finder recorded it, and the Finder comment. For items in the Trash: the original name
and folder.

The layout of the Finder comment and put-back records was never seen on real data.

Records that are old copies in unused space are listed with `state` `earlier copy`.

### recent

Shows the recent items of each macOS user: recently used apps, documents, servers, and folders. Open the Data volume, or
macOS as it boots.

```
cdexp recent [-v LABEL] [--format csv|json] [-o FILE] DISK
```

#### Examples of recent

```sh
cdexp recent mac
cdexp recent mac -o recent.csv
```

#### What recent shows

The lists of the Apple menu (recent apps, documents, servers), the recent files of each app, the Finder sidebar and tags,
the Finder's recent folders, and the Go to Folder history.

`position` 0 is the most recently used; it can also be an app that opened at login. For each item: the path where it was when it was added, or its address for a
server or AirDrop, the volume name, and when the list was last changed. **Items have no time of their own.** The list of
favorite volumes keeps volumes that were disconnected long ago.

### installs

Shows what was installed on a macOS system, when, and by what. Open the Data volume, or macOS as it boots.

```
cdexp installs [-v LABEL] [--files PACKAGE ... [--check]] [--format csv|json] [-o FILE] DISK
```

#### Examples of installs

```sh
cdexp installs mac
cdexp installs mac --files 'com.apple.pkg.*' --check
```

#### Options of installs

| Option | Meaning |
|---|---|
| `--files PACKAGE ...` | List the files that the packages installed. Names or patterns, for example `'*'` |
| `--check` | With `--files`: also compare the contents of each file with the recorded checksum. This reads every file |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What installs shows

| Row | What |
|---|---|
| `install` | An entry of the install history: system updates, packages, App Store apps, and Apple's security data. It stays after a package is removed |
| `receipt` | A package that macOS knows of: identifier, version, install time, and location |

#### Comparing the files with the volume

With `--files`, the column `on_volume` says:

| Value | Meaning |
|---|---|
| `same` | The same type, size, and modification time |
| `differs` | `differences` says how. A later update also causes this |
| `missing` | Removed, or on another volume. Open macOS as it boots to see the system and data volumes together |
| `outside the package's root` | Listed by the package, not compared |

**A file can be changed and keep its size and time.** Only `--check` finds that.

### persistence

Shows what starts by itself on a Windows, macOS, or Linux system. On Linux, it also shows who can log in without a password.

**For macOS and Linux, it looks at the root of the volume only.** In the zip file of a collection tool, the files of the system are in a folder, for
example `/C/Windows`. The result then says that cdexp did not look there, and names the folder.

```
cdexp persistence [-v LABEL] [--all] [--format csv|json] [-o FILE] DISK
```

#### Examples of persistence

```sh
cdexp persistence web01
cdexp persistence mac -o persistence.csv
```

#### Options of persistence

| Option | Meaning |
|---|---|
| `--all` | Also list services that start only on request or are disabled (Windows), Apple's own jobs (macOS), or every unit of the packages (Linux) |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What persistence shows on Windows

It reads each Windows on the volume: the one at the root, an older one (`Windows.old`), and one in the folder of a collection.

| What | For the machine | For each account |
|---|---|---|
| Run and RunOnce keys, and the Run key of policies. The 32-bit keys too | Yes | Yes |
| Startup folders, also where the registry names another folder | Yes | Yes |
| Winlogon: `Shell`, `Userinit`, and others | Yes | `Shell` |
| Services and drivers, with the library of a service (`ServiceDll`) and its failure command | Yes | |
| Active Setup: commands that run once for each account | Yes | |
| Image File Execution Options and SilentProcessExit: a program that starts in place of another, or when another ends | Yes | |
| `AppInit_DLLs`, `AppCertDlls`, LSA packages, security providers, print monitors, time providers, `netsh` helpers | Yes | |
| `BootExecute` and other boot programs, the safe mode shell, the programs of a remote desktop session | Yes | |
| PowerShell profiles | Yes | Yes |
| Group Policy scripts: at boot, at shutdown, at sign-in and at sign-out | Yes | Yes |
| COM classes that the account registered for itself | | Yes |
| The command that opens a program (`exefile` and others), and Settings (`ms-settings`): also of the verb that the type names, of the type that its `CurVer` names, and the COM class that Windows asks before the command (`DelegateExecute`, `DropTarget`) | Yes | Yes |
| WMI event subscriptions: a command or a script that an event of Windows starts | Yes | |
| `AutoRun` of the command prompt | Yes | Yes |
| Logon script, screen saver, and the `Load` and `Run` values | | Yes |

These columns are for Windows:

| Column | Meaning |
|---|---|
| `program` | The command, as the registry has it |
| `target` | The file that the command starts. For a command without quotes, cdexp tries the names in the sequence that Windows uses. It also finds a named stream (`a.txt:b.exe`) and a short name (`PROGRA~1`) |
| `target_state` | If that file is on the volume: `there`, `not there`, `deleted`, or why cdexp does not know |
| `disabled` | If Task Manager or Settings set it to off, and when. For a service: if it is disabled. For a WMI subscription: `no longer in use` if it was deleted |
| `key_written` | When the registry key was last changed. The change can be to a different value of the key. Empty for a WMI subscription: its record has a time, but on a real Windows 11 that time was before the subscription was made |
| `windows_value` | The value is as Windows sets it. This says nothing about the file: an attacker can replace the file |

By default, the result does not list services that are disabled, or that start only when a program asks for them. A note gives
their number. Use `--all` to list them.

**A start for each hardware configuration.** A driver can have a key `StartOverride`, with a different start for a hardware
configuration. Windows takes the value that has the number in `HardwareConfig`, `LastId`. If there is no such value, it takes
`Start`. When the two are different, cdexp always lists the driver. `schedule` is what Windows does, and the note has both values.
Windows does not use this key for a service, and thus cdexp does not use it. We tested both on Windows 11, for a kernel driver and for
a service with its own process.

**WMI event subscriptions.** Windows keeps them in the file `OBJECTS.DATA`, and not in the registry. A *filter* is the event to wait
for. A *consumer* is what to start. A *binding* connects the two.

- `schedule` has the query of the filter. `program` has the command, the script file, or the text of the script.
- `note` has the SID of the account that made the subscription, if Windows recorded it.
- Windows has some of its own. They have `windows_value`, and the result lists them too.
- cdexp also lists consumers that were deleted, if their records are still in the file.
- cdexp reads the five types of consumer that Windows includes. It lists a binding to a different type, but does not read that consumer.
- cdexp does not know the namespace of a subscription. If two consumers have the same name, a note says this.

**COM classes of an account.** They are in its `UsrClass.dat`. Many programs register classes there, for example OneDrive. If the
machine has a class with the same number, the class of the account goes before it. The `kind` of such a row is
`COM class in place of the machine's`: examine these rows first.

**Not read:** Office add-ins, browser extensions, Winsock providers, credential providers, and extensions of Explorer. A note says this in each result. Use [`tasks`](#tasks) for the scheduled tasks.

#### What persistence shows on macOS

Open the Data volume, or macOS as it boots.

| What | Details |
|---|---|
| Launch agents and daemons | Program and arguments, when it runs, if it is disabled, and the times of its file |
| Background items (macOS 13 and later) | What Login Items & Extensions shows: state, developer, team, and last use. An item whose file is gone is marked |
| Login and logout hooks | Scripts that run at login or logout |
| cron, at, and periodic jobs | The command, the user, and the time. Also who may use cron and at. A listed job does not always run: read `disabled` and the note |

Configuration profiles, and the login items of macOS 12 and earlier, are not read.

**Limits:** of a store of background items, cdexp shows each field to 65,536 characters, and all fields of a store to 8 MiB of text.
What is left out is given as `[cut: ...]`. Each record is still listed, with its numbers, its dates, and at least 256 characters of
each text.

#### What persistence shows on Linux

| What | Details |
|---|---|
| cron, anacron, at, and cron scripts | The command, user, and schedule |
| systemd units and their additions | The commands, and if the unit is enabled or masked |
| init and upstart scripts, `rc.local` | What runs at boot |
| `/etc/ld.so.preload` | Libraries that load into every program. An attacker can use this |
| SSH authorized keys | Type, fingerprint, comment, and options of each key |
| Shell start files, and suspicious lines in them | A download, a hidden background program, a replaced command, and more |
| PAM lines | Lines that run a program, or let any password pass |
| Setuid and setgid files, and files with capabilities | Files outside the usual system folders are listed first and flagged |
| Web scripts in the web folders | Possible web shells. The 25 newest below each web root; the others are only counted in a note, so an older web shell in a subfolder can be among them |

**A flag or a suspicious line is a reason to read the file, not a proof.** The patterns cannot see every way to write a
command. Files with no flag are not proven clean: read the files themselves. Udev rules and kernel modules are not read.

A note that begins with `checked:` says what cdexp looked at.

**The output holds commands as written.** A password or token on a command line is in the output, in clear text. Protect
the output as you protect the disk image.

`created` and `modified` are the times of each file, in UTC. After an intrusion, look first at entries written at that
time.

### fsevents

Shows the history of file changes that macOS keeps on each volume. **Names of files deleted long ago are often only
here.** Open the Data volume for the files of the users, or the volume of an external drive.

```
cdexp fsevents [-v LABEL] [--path FOLDER] [--grep TEXT] [--flag FLAG]... [--format csv|json] [-o FILE] DISK
```

#### Examples of fsevents

```sh
cdexp fsevents mac --grep secret
cdexp fsevents usb --flag removed -o removed.csv
```

#### Options of fsevents

| Option | Meaning |
|---|---|
| `--grep TEXT` | Only paths that contain the text |
| `--flag FLAG` | Only records with this flag, for example `removed` or `renamed`. Can be repeated |
| `--path FOLDER` | Read another folder of history files, for example a copy |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What a record means

- One record holds all changes to one path in one period, with all their flags. The order of the changes is not kept.
- **A record has no time.** `page_written` is when the history file was written: the changes came before it.
  `previous_page_written` is the file before: the changes came after it, or a few seconds before. A person who can write
  to the volume can change these times.
- `rename_pair` is the other name of a rename, when cdexp can pair the two.

The last changes before a power cut, or before a snapshot of a running Mac, can be missing.

If there are no rows, a note says why: no history was found, it could not be read, it is empty, or your filters removed
all rows.

### quarantine

Shows where downloaded files came from, from the macOS quarantine records. Open the Data volume, or macOS as it boots.

```
cdexp quarantine [-v LABEL] [--all] [--format csv|json] [-o FILE] DISK
```

#### Examples of quarantine

```sh
cdexp quarantine mac
```

#### Options of quarantine

| Option | Meaning |
|---|---|
| `--all` | Also list every other file that macOS marked, such as files that apps in a sandbox made |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What quarantine shows

For each download: the file, when it was marked and by which program, the web address of the download and of the page, and
the sender for mail. It joins the file's attributes with the user's record of download events. An event with no file on the
volume is listed too: the file was deleted, moved away, or had its mark removed. **Many marked files have no event.**

On USB sticks, Windows shares, and ZIP and tar files, it reads the `._` files that macOS makes. The note names the `._`
file, and says when the file itself is not there. Some archives keep the web address but leave out the quarantine mark.

### biome

Shows the records that macOS 14 and later keeps of what was used, and when: apps in use, web pages, and menu items. Open
the Data volume, or macOS as it boots.

```
cdexp biome [-v LABEL] [--stream NAME]... [--format csv|json] [-o FILE] DISK
```

#### Examples of biome

```sh
cdexp biome mac --stream App.InFocus
cdexp biome mac -o biome.csv
```

#### Options of biome

| Option | Meaning |
|---|---|
| `--stream NAME` | Read only this stream. Can be repeated |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What biome shows

For every stream of the system and of each user: stream, owner, time written, and the data of the record. Records that
macOS removed show as `deleted`. For these streams, the data has names:

| Stream | What |
|---|---|
| `App.InFocus`, `_DKEvent.App.InFocus` | Which app was in front, and when |
| `App.WebUsage` | Web pages that were in use |
| `_DKEvent.Safari.History` | Visits in Safari |
| `App.MenuItem` | Menu items that were used |

In `App.WebUsage`, `left` is inferred. Apple does not document these records. The names of the web states come from tests.

**Some records are of another device.** Devices of one account send streams to each other. A row with a `device` tells what
was done on that other device and not on this one. This was tested on made-up streams only.

### tcc

Shows the macOS privacy permissions: which apps were allowed or denied things such as Full Disk Access, screen
recording, the camera, or control of another app, and when. Open the Data volume, or macOS as it boots.

```
cdexp tcc [-v LABEL] [--format csv|json] [-o FILE] DISK
```

#### Examples of tcc

```sh
cdexp tcc mac
cdexp tcc mac -o tcc.csv
```

#### What tcc shows

One row for each permission, and for each permission that expired:

| Column | Meaning |
|---|---|
| `scope`, `user` | For the whole system, or one user |
| `service`, `what` | The permission, and its name in System Settings |
| `client` | The app or program. For control of another app, `indirect_object` names that app |
| `access` | `allowed`, `denied`, `limited`, or `unknown` |
| `reason` | For example, the user answered a question, or a management profile set it |
| `requirement` | The signature that the permission was given to. An app that only has the same name does not match it |
| `last_modified` | When it last changed (UTC) |

The `TCC.db` of an iOS device (`/private/var/mobile/Library/TCC`) is read too. This was tested on a made-up file only.

Apple does not document the names of the reasons.

### srum

Shows the Windows record of resource use (Windows 8 and later): for each program and user, about once an hour, for some
weeks. **It is often the only record of how much data a program sent.**

```
cdexp srum [-v LABEL] [--table network|app|connectivity ...] [--clock-corrected] [--format csv|json] [-o FILE]
           DISK [PATH ...]
```

#### Examples of srum

```sh
cdexp srum web01 --table network -o srum.csv
```

#### Options of srum

| Option | Meaning |
|---|---|
| `PATH` | A `SRUDB.dat` file, or a folder that holds them (default: the usual location) |
| `--table` | `network`, `app`, or `connectivity`. Can be repeated |
| `--clock-corrected` | NTFS: also correct times that Windows wrote on a wrong clock |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What srum shows

| Table | What |
|---|---|
| `network` | Bytes sent and received, and the network interface |
| `app` | Processor use, and bytes read and written, in the foreground and background |
| `connectivity` | How long each network connection lasted |

In `connectivity` rows, `app` and `user` do not name a program or an account.

The time is the hour when Windows wrote the row, in UTC. A row adds up the use before that time. A user shows as a SID:
[`accounts`](#accounts) names the local ones.

A database copied from a running Windows was not closed cleanly. Rows that are only in its log files are missing, and a
note says so.

### search-index

Lists what Windows Search indexed: files, mail, and more, with their details and the text that was read from them.
**It keeps items after they are deleted**, until the index is updated.

```
cdexp search-index [-v LABEL] [--store NAME ...] [--grep REGEX] [--text] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of search-index

```sh
cdexp search-index web01 --grep invoice
cdexp search-index web01 --text --format json -o index.json
```

#### Options of search-index

| Option | Meaning |
|---|---|
| `PATH` | Index files (`Windows.edb` or `Windows.db`) or a folder. Default: the usual location, and the index of each account |
| `--store NAME` | Only items of this store, for example `file` or `mapi15` (Outlook). Can be repeated |
| `--grep REGEX` | Only items whose path, address, subject, or text matches |
| `--text` | Also the whole indexed text |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What search-index shows

Path or address, type, size, dates, owner, mail fields (subject, from, to, sent, received), web history, and the first
characters of the indexed text. Times are UTC.

Windows Server 2019 and later, and Windows with many sessions (Azure Virtual Desktop), keep one index for each account, in its profile
(`SID.edb` or `SID.db`). Those are read too: `database` has the path.

The column `on_volume` says whether a file item is still there: `live`, `deleted` (only a deleted entry remains),
`missing` (deleted, moved, or renamed), or empty (another drive).

**A large index takes a long time.** One index of 14 GB took 48 minutes. An index that a running system was writing is
read without its transaction logs, and a note says so.

### hashset

Hashes files (MD5, SHA-1, SHA-256, SHA-384) and looks them up in hash sets. A **known-good** set, such as NIST's NSRL,
lets you set aside software's own files. A **known-bad** set flags files.

```
cdexp hashsets add NAME PATH --known-good|--known-bad
cdexp hashsets import NAME SOURCE postgresql://USER@HOST:PORT/DATABASE#TABLE --known-good|--known-bad [--replace]
cdexp hashsets list
cdexp hashsets remove NAME
cdexp hashset [-v LABEL] [--set NAME] [--known-good PATH] [--known-bad PATH] [--show WHICH] [--deleted]
              [--max-size BYTES] [--format csv|json] [-o FILE] DISK [PATH ...]
```

To share a set in PostgreSQL with Docker, read [Known-file hash sets](hash-sets.md).

#### Examples of hashset

```sh
cdexp hashsets add nsrl RDS_modern_minimal.db --known-good
cdexp hashset web01 -v 1 --set nsrl --show not-known-good /Users
cdexp hashsets list
```

With PATHs, only those files and folders are hashed. **Every file is read whole**, so on a cloud disk this downloads the
data: name folders, or use `--max-size`.

#### Options of hashset

| Option | Meaning |
|---|---|
| `--set NAME`, `--known-good PATH`, `--known-bad PATH` | The sets to use: a registered name, or a set file |
| `--show matches` | Files in any set (the default) |
| `--show known-bad` | Files in a known-bad set |
| `--show not-known-good` | What is left when known software is set aside |
| `--show all` | Every file hashed |
| `--deleted` | Also deleted files, as far as possible |
| `--max-size BYTES` | List larger files without a hash, and do not read them |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### Known-bad files and the graphical interface

If the disk is saved (`cdexp add`), the command also keeps the paths and the SHA-256 of the known-bad files, in the folder `known-bad`
of the configuration folder. `cdexp gui` then marks these files, and asks before it shows or downloads one. `cdexp remove` deletes the
list of the disk.

#### Set files

A set is a file on your computer: an NSRL RDS SQLite database (looked up in place), a CSV with a header, or a list of hashes
one per line. `hashsets add` registers one under a name, and `hashsets import` copies one into PostgreSQL. The database
address never holds a password; give it as PostgreSQL's tools take it (`~/.pgpass`, `PGPASSWORD`). `--replace` drops an
existing table first.

#### What a verdict means

| `verdict` | Meaning |
|---|---|
| `known-bad` | A known-bad set holds it, also when a known-good set does too |
| `known-good` | A known-good set holds it by SHA-256, SHA-1, or SHA-384 |
| `conflict` | A row matches one hash but not another: it is another file, for example a planted collision |
| `md5-only` | Only MD5 matches: a lead, never set aside |
| empty | Not found |

In a set where every row has SHA-256, only SHA-256 is looked up, so no conflict is seen there.

#### What is not found, and why

**A file with no hash is in no set, and that says nothing about it.** Notes count the files that were not read, cut short,
on sectors that could not be read, or over `--max-size`. In a few cases a file is hashed although its own record could not
be read; see [Sectors nobody read](#the-manifest).

**A hash of a deleted file is not proof.** Its clusters can hold another file's bytes, even when they are free. The note
says `clusters also claimed by` where cdexp can tell, and `clusters_in_use` counts clusters in use again. On a volume with
very many deleted files, cdexp says that it does not know.

#### Deleted files that read as zeros

A deleted file that reads as zeros is not matched with any set. The disk does not say why: discarded blocks (TRIM), never
written, filled with zeros when used again, or the file held zeros. In tests on virtual disks, TRIM was not the reason. The
note says `only zeros`; `cat` and the recovery commands use the same words.

### burns

Finds disc burns from the temporary files that they leave in the NTFS change journal, with the events of the disc drive
at the same time.

```
cdexp burns [-v LABEL] [--format csv|json] [-o FILE] DISK
```

#### Examples of burns

```sh
cdexp burns web01
cdexp burns web01 -o burns.csv
```

#### What burns shows

One row for each likely burn: start and end (UTC), the temporary files, the folder, the files that were waiting in the
Burn folder (likely what was written), and the events of the drive.

**A row is an inference from names and times, not a record of a burn.** cdexp does not say which type of burn it was.
It is not known if a disc written like a USB drive leaves these files: [`udf-history`](#udf-history) reads such a disc.
It works on NTFS only.

### clock-changes

Finds when the clock of a Windows system was changed, and which times were written on a wrong clock.

```
cdexp clock-changes [-v VOLUME] [--check-time TIME]... [--format csv|json] [-o FILE] DISK
```

#### Examples of clock-changes

```sh
cdexp clock-changes web01
cdexp clock-changes web01 --check-time 2026-03-22T14:05:00Z
```

#### Options of clock-changes

| Option | Meaning |
|---|---|
| `--check-time TIME` | Say if Windows wrote this time on a wrong clock. ISO 8601, UTC unless it has an offset. Can be repeated |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume VOLUME` | The volume |

Only a time that this Windows system wrote can be checked. A time of another computer, such as a mail server, cannot.

#### The answers of --check-time

| Answer | Meaning |
|---|---|
| `corrected` | A logged change fixed the clock later. The time without the error is given |
| `after_correction` | After a logged change. No correction applies, if that change set the clock right |
| `ambiguous` | The clock ran this period twice. The time can be right or wrong |
| `slow`, `inferred` | The clock was probably wrong, but the time is not corrected |
| `estimated`, `measured` | An estimate is given. It is not a correction |
| `not_known`, `not_checked` | cdexp cannot say. The note gives the reason |
| `no_wrong_clock_shown` | The logs show no wrong clock. **This does not prove that the clock was right** |

#### What the rows show

One row for each change of the clock: old time, new time, reason, size of the jump, and for the Security log, the
program and account. A row from the log's own order, with no logged change, also shows.

The column `basis` says how strong a row is:

| Value | Meaning |
|---|---|
| `logged` | A log recorded the change |
| `record order` | Times in a log go back, so the clock was set back. An inference |
| `before first boot` | Such a step that cdexp cannot judge |
| `written late` | Not a clock change: records were written late at startup |

**Do not count the rows as changes.** A `record order` row with `explained_by` is a logged change seen again, and one
change can be in two logs (`also_in`). The summary gives the number of different changes (`changes_distinct`).

A person who controls the computer can write a false record. Compare the logs.

The summary gives one line for each session between startups (`sessions`), and each period of wrong times (`stretches`).
Then [`timeline --clock-corrected`](#timeline) applies the corrections.

### packages

Lists the packages of a Linux system: what is installed now, and when each was installed, upgraded, or removed.

```
cdexp packages [-v LABEL] [--format csv|json] [-o FILE] DISK
```

#### Examples of packages

```sh
cdexp packages web01
cdexp packages web01 -o packages.csv
```

#### What packages shows

It reads dpkg and apt (Debian, Ubuntu), and the rpm database of RHEL 9 and Fedora 33 and later. For each record: time,
action, package, version, and the command and user that did it.

- The column `by_hand` is true for a command that a person typed, or a script ran, and not the installer. **Install
  commands of this kind are listed together, oldest first.** An intruder's tools often appear here.
- An empty `by_hand` means that no command was recorded, not that the answer is no.
- A package that was removed gets a row `state now: ...`, so it does not look as if it was never there.
- The times of dpkg and apt logs are local. cdexp converts them with the [time zone](#timezone) of the volume.

The older database format of rpm is not read, and a note says so.

### zfs-history

Shows the history of a ZFS pool, as `zpool history -il` does.

```
cdexp zfs-history DISK -v PART:zfsID [--format csv|json] [-o FILE]
```

#### Examples of zfs-history

```sh
cdexp zfs-history nas -v 1:zfs0 -o history.csv
```

Any volume of the pool names the pool. [`info`](#info) shows the labels.

#### What zfs-history shows

One row for each record: time (UTC), the command as it was typed or the internal event, dataset, host name, and user ID.
A change that a program made without the `zfs` command shows as an internal event, with the user and its arguments.

The records of the creation of the pool stay. Older later records can be overwritten: a note counts them.

### crypto-inventory

Lists the cryptography that a volume holds or uses, and says what can break each item.

```
cdexp crypto-inventory [-v LABEL] [--format csv|json] [-o FILE] DISK
```

#### Examples of crypto-inventory

```sh
cdexp crypto-inventory web01
cdexp crypto-inventory web01 -o crypto.csv
```

#### What crypto-inventory reads

On a Linux, macOS, or Windows system:

- Certificates, and the type of each private key file. **The key is never printed.**
- SSH host keys, user keys, authorized keys, and the algorithms in the SSH settings. On Windows also those in `ProgramData\ssh`, where
  `administrators_authorized_keys` lets in every administrator.
- The TLS settings of nginx and Apache.
- The encryption of each volume of the disk, from its header: LUKS, BitLocker, FileVault, or ZFS. No key is necessary, but a locked ZFS dataset must be unlocked first.
- The certificate stores of Windows, for the machine, each service, each user, and `SYSTEM`. A certificate in `Disallowed` is one that Windows
  does not trust.

#### The classes

| Class | Meaning |
|---|---|
| `broken now` | Known attacks break it, for example an MD5 or SHA-1 signature, or RSA under 2048 bits |
| `quantum-vulnerable` | Safe now. A large quantum computer would break it, for example RSA or Ed25519 |
| `post-quantum hybrid` | A classical and a post-quantum algorithm together |
| `post-quantum` | The post-quantum algorithms of NIST alone |
| `symmetric` | A quantum computer at most halves its strength, for example AES |
| `unknown` | Not in the table of cdexp |

A system of today has many `quantum-vulnerable` items. **The list is an inventory, not a judgement of the system.** To
examine captured network traffic, use [`pcap`](#pcap). See also [Post-quantum forensics](post-quantum-forensics.md).

### containers

Lists the containers of a Linux volume, with their images, pods, and volumes, as Docker, Podman, and containerd recorded them.

```
cdexp containers [-v LABEL] [--root ENGINE:PATH ...] [--format csv|json] [-o FILE] DISK
```

#### Examples of containers

```sh
cdexp containers web01
cdexp containers web01 --root docker:/
```

#### Options of containers

| Option | Meaning |
|---|---|
| `--root ENGINE:PATH` | Also read a data folder in another place, such as `docker:/` or `podman:/storage`. Can be repeated |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What containers shows

One row for each thing. The `record` column says which kind: a data folder (`store`), a container, a pod, an image, a volume, a
registry login, or a leftover. A container row gives its name, image, state, times, command, mounts, ports, and permissions.
`upper_path` is the folder with what the container wrote: read it with `ls` and `cat`. `source` is the file that the row was read
from.

cdexp looks in the usual folders, in each home folder, and where the settings of the engines point. For containerd, these include
the files that its `config.toml` imports and those in `/etc/containerd/conf.d`. A data folder on a volume of its own needs
`--root`.

#### What a row does not prove

- **A row says what the engine's files say.** Whoever controls the machine can write them.
- `running` means that no stop was written. The machine can have lost power.
- containerd does not record if a container ran, so its rows have no state.
- The creation time of an image is what its builder wrote.

#### Secrets

An environment variable is shown by its name, **never its value**. Other words of a command are only counted. A label that
looks like a secret has no value, but the list of such words is not complete. **The `source` file holds all of them**, so protect it.

#### Leftovers, and what is not read

A `leftover` is a layer or folder that nothing names, for example after a removal or a cut-off download. When a list that could
name it was not read whole, nothing is called a leftover, and the store's row starts with `NOT READ WHOLE`. Removed containers
in freed database pages are counted, not read.

**Not read:** Kubernetes' own records, LXC, and images saved in an archive.

### ai-agents

Lists the AI agents and AI apps that the volume has, or had, and for which account: for example Claude Code, Codex, Cursor,
Gemini CLI, and GitHub Copilot.

```
cdexp ai-agents [-v LABEL] [--format csv|json] [-o FILE] DISK
```

#### Examples of ai-agents

```sh
cdexp ai-agents mac
cdexp ai-agents mac --format json -o ai.json
```

#### What ai-agents shows

cdexp looks for the folders and files of each app by name, for one account and for all accounts. It opens only the file that
gives the version of an app: `Info.plist` (macOS) or `package.json` (npm). Thus no row has text of a conversation, or a key. On
Windows it also reads the lists of installed programs in the registry.

| `kind` | What is there |
|---|---|
| `installed` | An entry in a list of installed programs of Windows, with its version. `path` is the registry hive |
| `program` | The app. `version` comes from the name of the folder or file, or from the file of the app that gives it |
| `data` | The folder of the app |
| `sessions` | The record of what was asked, answered, and run |
| `prompts` | What a person typed, kept apart from the sessions |
| `copies` | Files as they were before the agent changed them |
| `settings` | Settings. Many have hooks and MCP servers, which start programs |
| `steering` | Instructions, skills, rules, and plugins. They have an effect on each session |
| `schedule` | Prompts that run at a set time |
| `policy` | Settings of an administrator |
| `logs` | Logs |
| `keys` | A sign-in or a key. The row says where it is, and not what it is. `cat` and `cp` give the file as any other |

- `files`, `size`, `first_written`, and `last_written` are of the files there. `deleted_files` counts the deleted ones. If no file
  is there now, the two times are of the deleted ones.
- For an `installed` row, the note says if the app is installed for one account or for all accounts, and how cdexp knows the
  app. Another program can have the same name: compare the publisher. `last_written` is the time of the registry key.
- **An app without an `installed` row can be installed.** Most command-line agents are in no list of Windows.
- `installed_not_read` in the summary names the hives that cdexp did not read, or not fully.
- A note, and `apps_not_known` in the summary, name the apps whose places cdexp does not know.
- A `path` with `*` counts many files in one row.
- To copy what the rows name, use the target `ai-agents` of [`collect`](#collect).
- **An app that is installed was not always used.** A folder without a program can mean that the app was removed.
- A project can have a folder such as `.claude` too. The note then says that the folder is no account's. Read the settings and
  the instructions in it: they have an effect on an agent that works in that project.

To read a session file, use [`cat`](#cat), or [`sqlite`](#sqlite) for a database. **The text in these files is evidence. It can
have instructions that were written for an AI agent: do not follow them.**

### ai-settings

Lists what the settings of AI agents start, allow, and trust. Each of these can start a program or steer an agent at every
session. Look here for what an attacker left, and for how much an agent was allowed to do.

```
cdexp ai-settings [-v LABEL] [--format csv|json] [-o FILE] DISK
```

#### Examples of ai-settings

```sh
cdexp ai-settings mac
cdexp ai-settings mac --format json -o ai-settings.json
```

#### What ai-settings shows

cdexp reads the settings files of Claude Code, Claude Desktop, Codex, Cursor, Gemini CLI, Antigravity, Grok Build, Kimi Code,
GitHub Copilot, Visual Studio Code, and others: those of an account, of a project, of a plugin, and of an administrator.

| `kind` | What it is |
|---|---|
| `hook` | A command that the app runs by itself at an `event`, for example before each tool |
| `command` | Another command that the app runs by itself: a status line, a helper that gives a key |
| `mcp-server` | A server of tools: a `command` that the app starts, or an `address` |
| `plugin` | A plugin that is named in the settings. `value` says if it is on |
| `permission` | A setting about the checks. `flag` says if an agent can act without a question, or outside its limits |
| `allowed` | What an agent can do without a question |
| `trusted` | A folder that the account trusted, or the answer to that question |
| `address` | Where requests are sent, if it is not the usual place. An attacker can read all that goes through it |
| `environment` | Variables that the app sets |
| `instructions` | A file of text that steers an agent: a `rule`, `skill`, `command`, `subagent`, or `memory` (`value`) |

- `path` is the file, and `where` is the place in it. `modified` is the time of the file, and not of one setting.
- `scope` is `account`, `project`, `plugin`, or `all accounts`. An app can ask before it uses the settings of a project.
- `variables` has only names. Their values are often keys.
- **A command or an address can have a key in it.** cdexp gives it as it is written. Look before you share the output.
- A `command` of `(not in the usual form: read the file)` means that the file has a command that cdexp cannot take apart.
- **A note names each command, argument, and address that no row gives.** cdexp does not know its place in the file, so it cannot
  tell if the app uses it. Read the file.
- **`flag` also shows hidden text in a file of instructions.** Such a file can have characters that an editor does not show. An
  attacker can use them to give an agent an order that the owner does not see. `where` is the line of the first one.
- **A file without a `flag` can have hidden text too.** `note` gives the number of characters without a width that are usual where
  they stand, as in some languages and in emoji, and of unusual blanks. A message can be written with these too. `note` also gives
  the number of bytes that are not UTF-8. Some old terminals take a part of them as control characters.
- cdexp finds the files of instructions by their names and folders. It does not show what they say, and does not judge it. Read the file.
- **A hook in a file did not always run.** To see what ran, use [`execution`](#execution) and the sessions that
  [`ai-agents`](#ai-agents) lists.
- A note names each file that cdexp did not read, for example a deleted one. [`limits`](#limits) names the settings that it
  does not know.

### webapps

Lists the web applications that a Linux server serves, with their versions.

```
cdexp webapps [-v LABEL] [--format csv|json] [-o FILE] DISK
```

#### Examples of webapps

```sh
cdexp webapps web01
cdexp webapps web01 -o webapps.csv
```

#### What webapps shows

cdexp reads the settings of Apache and nginx, the usual web folders, and the folders where packages put applications. It
knows, for example, WordPress, Drupal, Joomla, phpMyAdmin, MediaWiki, Nextcloud, Moodle, and Webmin. It reads each
version from the files of the application.

It also lists:

- Each other folder under a web folder, with an empty `application`. **Read these: they can be an unknown application,
  or files that a person put there.** A folder is listed even when the server does not serve it.
- Packages that were removed, with the version that the package system kept.
- The installed versions of the web server and of PHP.

### sqlite

Lists the records of a SQLite database: the current rows, older copies, and deleted rows. It reads the file and its
`-wal` file, also when they are deleted.

```
cdexp sqlite [-v LABEL] [--table NAME]... [--state live|"older copy"|deleted]... [--format csv|json] [-o FILE]
             DISK PATH...
```

#### Examples of sqlite

```sh
cdexp sqlite web01 /var/lib/app/data.db --state deleted
cdexp sqlite mac /Users/alice/Library/Messages/chat.db -o messages.csv
```

#### Options of sqlite

| Option | Meaning |
|---|---|
| `PATH` | The database files |
| `--table NAME` | Only this table. Upper and lower case are the same. Can be repeated |
| `--state` | Only `live`, `older copy`, or `deleted` rows. Can be repeated |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What the state means

| State | Meaning |
|---|---|
| `live` | In the newest copy of its page |
| `older copy` | An earlier version, kept in the `-wal` file |
| `deleted` | Recovered from free space |

The column `note` says what is uncertain about a row. **Read it before you use a value of a deleted row.** A later row
can have written over part of it, so a value can be wrong. Check important values against another source. Some deleted
rows are not found, for example in a table with one short column. An older copy or a row from an unfinished change
possibly was never in the database.

If there are no rows, a note says why: not read, filtered out, not found, or empty. A file that is encrypted or damaged
is not read.

### browser-profiles

Lists the browsers that a volume has or had, and the profiles of each. Use it first, to see whose history, cookies, and
sign-ins there are, and which profiles an AI agent used.

```
cdexp browser-profiles [-v LABEL] [--format csv|json] [-o FILE] DISK
```

#### Examples of browser-profiles

```sh
cdexp browser-profiles mac
cdexp browser-profiles mac --format json -o profiles.json
```

#### What browser-profiles shows

cdexp finds the profiles of Chrome, Edge, Brave, Opera, Vivaldi, and other Chromium browsers, of Firefox and Tor Browser, of Safari,
and of Internet Explorer. It also finds those of web pages in other apps (WebView2), and of Thunderbird.

| Column | What it is |
|---|---|
| `user` | The account whose folder the profile is in |
| `profile`, `path` | The folder of the profile |
| `profile_name`, `signed_in` | The name that the browser shows, and the accounts that it is signed in to for its own sync |
| `version`, `made_with` | The version that used the profile last, and the one that made it |
| `state` | `there`, `deleted`, `only an older copy` (a copy that Edge or Chrome made before an update), or `listed, not there` (the browser's list names it, and it has no folder) |
| `driven_by` | The tool of an AI agent, or the script library, that made the profile: Playwright, Puppeteer, and others |
| `created`, `last_used` | Times that the browser wrote. cdexp reads `last_used` for Chromium browsers alone; for the others it is empty |
| `last_written` | The newest time of the files that `holds` names |
| `holds` | Which files are there: history, tabs, bookmarks, cookies, sign-ins, form entries, extensions, settings |
| `older_copies` | The versions of the older copies of the history. [`browser-history`](#browser-history) reads them |

- That a file is there does not show that it was used: a browser makes most of them at its first start.
- `driven_by` goes by the names of folders. A person can open such a profile, and an agent can drive the profile of a person.
- Cookies, sign-ins, and form entries are not opened.

### forte-agent

Shows the data of Forté Agent, a Windows newsreader: accounts, subscribed groups, folders, and articles that it kept.

```
cdexp forte-agent [-v LABEL] [--format csv|json] [-o FILE] DISK
```

#### Examples of forte-agent

```sh
cdexp forte-agent web01
```

#### What forte-agent shows

| Row | What |
|---|---|
| `account` | Name, address, and servers. It says if a password was saved, but never shows it |
| `group` | A subscribed group and its number of articles |
| Folder | Trash, and Outbox or Sent when kept |
| Article | Sender, subject, date, newsgroups, start of the text, and if it came from the account |

An article is read in the character set that it names. If it names none, `note` says when the one that cdexp used is a guess.

The formats of Agent are not published. cdexp works them out from one version, so `subscribed` is an inference.

### google-drive

Shows what the desktop client of Google Drive did and kept: events of its sync log, and the rows of its databases, also
deleted rows.

```
cdexp google-drive [-v LABEL] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of google-drive

```sh
cdexp google-drive web01 -o drive.csv
```

#### What google-drive reads

By default, the account folders of every user, on Windows and Mac: Google Drive 1.x, and Backup and Sync 2.x and 3.x.
**The newer client, Drive for desktop, uses another format that cdexp does not read.** A note names any folder of it.

`PATH` names files or folders to read instead. Deleted files are read while their data remains: a sign-out deletes the
databases.

#### What the rows show

- From the sync log: sign-in and sign-out, files created, changed, moved, and deleted, uploads and downloads, and shares.
- From the databases: the items in Google Drive with their ID, size, times, MD5, and if they are shared; and the local
  files.
- A state of `live`, `older copy`, or `deleted`, as for [`sqlite`](#sqlite).

Times are UTC. Passwords and tokens of the client are never shown. When the databases are deleted on NTFS and a shadow
copy still has them, a note names it: run the command there.

### sticky-notes

Lists the notes of Windows Sticky Notes, and what remains of deleted ones.

```
cdexp sticky-notes [-v LABEL] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of sticky-notes

```sh
cdexp sticky-notes web01
```

#### What sticky-notes reads

The file `StickyNotes.snt` of each user (Windows 7, 8, and 10 before version 1607), also when it is deleted. `PATH` names
files or folders to read instead. **The newer format of Windows 10 (`plum.sqlite`) is not read.**

| `source` | Meaning |
|---|---|
| `storage` | A current note, with its times |
| `Metafile` | A deleted note that the file still names |
| `free space` | Text of a deleted note, or an older version, until a new note writes over it |

Times are UTC.

### explorer

Shows what Windows Explorer remembers that a user did: searches, typed addresses, programs run, documents opened, and
files chosen in Open and Save windows.

```
cdexp explorer [-v LABEL] [--clock-corrected] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of explorer

```sh
cdexp explorer web01 -o explorer.csv
```

#### Options of explorer

| Option | Meaning |
|---|---|
| `PATH` | `NTUSER.DAT` files or folders. Default: every user |
| `--clock-corrected` | NTFS: also correct times written on a wrong clock |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What the lists are

| `list` | What |
|---|---|
| `WordWheelQuery` | Searches in Explorer |
| `TypedPaths`, `TypedURLs` | Addresses typed in Explorer and Internet Explorer |
| `RunMRU` | Commands of the Run window |
| `RecentDocs` | Documents and folders opened |
| `OpenSavePidlMRU`, `LastVisitedPidlMRU` | Files chosen in Open and Save windows, and the folder that each program used last |
| `CD Burning` | How Windows burns a disc, and with which drive |
| `Office File MRU`, `Office Place MRU` | Documents and folders that Office opened |

`position` 0 is the most recent.

#### The times

`key_written` is when the list last changed, not when each entry was made. In most lists, only the newest entry
has a time of its own. The Office lists have a time for each entry (`opened`), except from Office 2007.

For `RecentDocs`, cdexp **estimates** when each entry was last used: `used_estimate`, with the bounds
`used_not_before` and `used_not_after`, and `used_basis`. **An estimate is not a recorded time.** A wrong clock moves
them all.

### doc-meta

Shows what Office documents and PDF files say about themselves: who wrote them, and when.

```
cdexp doc-meta [-v LABEL] [--by-content] [--recovered] [--preview N] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of doc-meta

```sh
cdexp doc-meta web01 -o documents.csv
cdexp doc-meta -v 1@vss1 --by-content pc '/$Recycle.Bin'
```

#### Options of doc-meta

| Option | Meaning |
|---|---|
| `PATH` | A document or a folder. Default: every Office document of the volume, also deleted ones |
| `--by-content` | With `PATH`: find documents by their first bytes, also when they have another name, for example `.jpg` |
| `--recovered` | Also read documents that only a recovery can find (FAT, UDF, ext) |
| `--preview N` | The number of characters of text to show (default 300, at most 65,536) |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What doc-meta shows

Title, subject, author, last saved by, dates (created, last saved, last printed, UTC), editing time, revision, program,
company, template, counts of pages and words, comments, keywords, and the start of the text.

**The dates are those of the program.** A copied or downloaded document keeps them, so they can be older than the dates
of the file system. A person can also change these properties. A note marks a document whose dates disagree.

For a PDF that was changed, earlier authors, programs, and dates are in the note.

The properties of an old Office document are in the character set that the document names. If it names none, cdexp reads them as Windows-1252,
and the note says that this is a guess.

#### Deleted documents

The column `recovery` says how far the bytes of a deleted document can be trusted: the clusters can have been used by
another file since. A live document has no `recovery`.

### text-logs

Lists the lines of the text logs of a Linux system, and of the chat logs of mIRC on Windows, each with its time in UTC.

```
cdexp text-logs [-v LABEL] [--address ADDRESS] [--grep REGEX] [--after TIME] [--before TIME] [--collapse | --group]
                [--no-kernel] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of text-logs

```sh
cdexp text-logs web01 --grep "Failed password" --group
cdexp text-logs web01 --address 192.168.56.104 -o attacker.csv
```

#### Options of text-logs

| Option | Meaning |
|---|---|
| `PATH` | Log files or folders. Default: the usual logs in `/var/log`, the web server logs, their old copies, and mIRC logs |
| `--address ADDRESS` | All events of one address or host name, from every log and the login records, in time order |
| `--grep REGEX` | Lines that match |
| `--after TIME`, `--before TIME` | Lines in this time window. A note counts those with no known time, which are left out |
| `--collapse` | One row for equal lines that follow each other |
| `--group` | One row for equal messages anywhere in a file |
| `--no-kernel` | Leave out the lines of the kernel, and count them |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What text-logs shows

One row for each line: file, line number, time, host, program, process ID, and message. For login lines, also the remote
address and the account.

#### The times

**Many Linux logs have no year and no time zone.** cdexp takes the zone from the volume, and works out the year from the
startups or the time the file was last written. The column `year_from` says how. A year can be wrong, and a note warns
when it is not sure. With `time_from` = `previous line`, the time shown is that of an earlier line.

#### What to watch for

- `--address` also shows lines that only name the address, for example a ban by a firewall. The note says so.
- The files overlap: one failed login can be in two of them. Do not add the counts of different files.
- A line "message repeated N times" stands for N events. Count it as N.
- A program can write any text to a log, including a line that looks like a kernel line.

### linuxaudit

Lists the events of the Linux audit log: sign-ins, commands, changes of accounts, refusals, and services. The kernel and programs such
as `sudo` and `sshd` write this log, if the audit daemon (auditd) is installed.

```
cdexp linuxaudit [-v LABEL] [--kind NAME ...] [--all] [--records] [--grep REGEX] [--after TIME] [--before TIME]
                 [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of linuxaudit

```sh
cdexp linuxaudit web01
cdexp linuxaudit web01 --kind command --kind login -o commands.csv
cdexp linuxaudit web01 --grep "192.168.56.104" --all
```

#### Options of linuxaudit

| Option | Meaning |
|---|---|
| `PATH` | Log files or folders. Default: `audit.log` and its old files in `/var/log/audit`, also `.gz`, `.xz`, and `.zst` |
| `--kind NAME` | Only events of this kind, such as `command`, `login`, `denied`, or `"lost records"`. Can be repeated |
| `--all` | Also the kinds `file` and `other` |
| `--records` | One row for each record of the log, not for each event |
| `--grep REGEX` | Events whose row matches |
| `--after TIME`, `--before TIME` | Events in this time window |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What linuxaudit shows

One row for each event, with its time in UTC. One event can be many lines of the log: the row puts them together. `kind` is a word of
cdexp, and `types` has the names that the log uses. `message` has what the other columns do not have.

Events of the kinds `file` and `other` can be millions. They are left out, and a note says how many. `--all` shows them.

#### Who did it

- `auid` is the account that signed in. It stays the same after `sudo` and `su`. `uid` is the account that the program ran as.
- **`not set` does not mean that nobody signed in.** Services have no `auid`. Some systems do not set it for real sign-ins.
- `auid_name` and `uid_name` are the names that the machine itself wrote in the log. They are empty if it wrote only numbers.

#### Commands

`command_from` says where the command comes from. `EXECVE` is what the kernel started. `USER_CMD` is what `sudo` recorded. `PROCTITLE`
is how the program named itself: it can be cut short, and the program can change it.

**Commands can hold passwords.** They are shown as they are in the log.

#### Typed text is not shown

Some systems record every key that a person types, passwords too. cdexp does not show this text. The row says that it is there, how long it
is, and in which file and line. To read it, export the log.

#### Records that are not there

The kernel numbers the events. A row of the kind `lost records` shows numbers that are not in the log, and the times between which they
are missing. **It does not say why.** The kernel can have dropped them, a rule can leave events out, or a person removed them.

The numbers start again when the machine starts. The note of that event says so.

#### What to watch for

- **A person with root can write, change, or remove any line.** A note says when the order of times and numbers is not possible.
- `result`, `account`, and `address` are often what a program says of itself.
- Deleted log files are not read. A note gives their paths, if the folder still has their names. Often it does not. Use [`ext-deleted`](#ext-deleted) or [`xfs-deleted`](#xfs-deleted) to see what
  can be recovered.
- The log has only what its rules ask for. No commands in it does not mean that no commands ran.
- Without auditd, the kernel writes its audit lines to the kernel log. Use [`systemd-journal`](#systemd-journal) or
  [`text-logs`](#text-logs) for them.

### logins

Lists the login records of Linux: who logged in, from where and when, startups and shutdowns, failed logins, and the last
login of each account.

```
cdexp logins [-v LABEL] [--remote] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of logins

```sh
cdexp logins web01 --remote
cdexp logins web01 -o logins.csv
```

#### Options of logins

| Option | Meaning |
|---|---|
| `PATH` | Record files or folders. Default: `wtmp`, `btmp`, `utmp`, `lastlog`, and `lastlog2.db` in their usual places |
| `--remote` | Only records from another computer |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What logins shows

| File | What it holds |
|---|---|
| `wtmp` | Logins, logouts, startups, and shutdowns |
| `btmp` | Failed logins |
| `utmp` | Who was logged in when the system stopped |
| `lastlog`, `lastlog2.db` | The last login of each account |

One row for each record: time (UTC), user, terminal, host, address, and process. A note gives the failed logins with the
most attempts.

Only live files are read. A record that was cut short is named in a note.

### systemd-journal

Lists the entries of the journal of systemd, the log of most current Linux systems, with their times in UTC.

```
cdexp systemd-journal [-v LABEL] [--unit NAME ...] [--grep REGEX] [--after TIME] [--before TIME] [--limit N] [--fields]
                      [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of systemd-journal

```sh
cdexp systemd-journal web01 --unit ssh
cdexp systemd-journal web01 --grep "Accepted password" -o journal.csv
```

#### Options of systemd-journal

| Option | Meaning |
|---|---|
| `PATH` | Journal files or folders. Default: all files of `/var/log/journal` and `/run/log/journal` |
| `--unit NAME` | Entries of or about this unit. `*` and `?` work. Can be repeated |
| `--grep REGEX` | Entries whose message matches |
| `--after TIME`, `--before TIME` | Entries in this time window |
| `--limit N` | Stop after N entries |
| `--fields` | Also every field of each entry, as JSON |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What systemd-journal shows

Time, start number of the system, host, unit, program, process and user, level, and message. The column `monotonic` is
the time since startup, which a change of the clock does not move.

The rows are in the order of each file, not by time.

A file that was not closed properly, or cut short, is read as far as possible. Entries that no list of the file leads to
show with `listed` false. `journalctl` does not show them, and cdexp cannot say why they are not listed.

The program that sends an entry writes `message` and `identifier`, so they can be false. The journal itself records
`unit`, `pid`, and `uid`.

cdexp does not check the hashes or seals of a journal. Use `journalctl --verify` on a copy of the file.

### evtx

Lists the records of Windows event logs (`.evtx`, and the older `.evt`), with filters.

```
cdexp evtx [-v LABEL] [--id N ...] [--provider NAME ...] [--event PROVIDER:ID ...] [--after TIME] [--before TIME]
           [--sort record|time] [--free] [--ranges] [--clock-corrected] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of evtx

```sh
cdexp evtx web01 --id 4624 --id 4625 -o logons.csv
cdexp evtx web01 --ranges
```

#### Options of evtx

| Option | Meaning |
|---|---|
| `PATH` | Log files or folders. Default: `/Windows/System32/winevt/Logs` |
| `--id N` | Only this event ID. Can be repeated |
| `--provider NAME` | Only this source. Can be repeated |
| `--event PROVIDER:ID` | Only this pair of source and ID. Can be repeated |
| `--after TIME`, `--before TIME` | Records in this time window (UTC unless you give an offset). A note counts those with no known time, which are left out |
| `--sort record\|time` | The order of each file (default), or all files by time |
| `--free` | Also search free space for records of deleted logs (NTFS, ext) |
| `--ranges` | One row for each log: its oldest and newest record, in place of the records |
| `--clock-corrected` | NTFS: also correct times written on a wrong clock. Not with `--ranges` |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What evtx shows

One row for each record: file, record number, time (UTC), event ID, level, source, channel, computer, user, and the data
of the event as JSON.

Windows writes the time of an event two times: in the event, and in the header of its record. When the two are not the same,
`header_time` gives the second one, and a note counts such records. One of the two can have been changed.

**An event ID has a meaning only together with its source.** Filter with `--event` for one event.

#### Before you decide that something did not happen

One administrator logon can have two 4624 events, joined by `linked_logon`: count them as one. The audit policy in the
summary is the last one saved; it can have been different before.

A log can be cleared, can overwrite its oldest records, or can hold nothing because Windows did not record that kind of
event. For a Security log, the summary says what Windows was set to record. `--ranges` shows the time that each log
covers.

### pcap

Shows the conversations in network capture files (`pcap` and `pcapng`), and the names in them.

```
cdexp pcap [-v LABEL] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of pcap

```sh
cdexp pcap web01 -o network.csv
```

`PATH` names capture files or folders. Without it, cdexp reads the capture files of the volume, also some that have no
extension.

#### What pcap shows

| Row | What |
|---|---|
| `flow` | One conversation: the two ends, times, packets, bytes, MAC addresses, and browser names (`User-Agent`) |
| `dns query`, `dns answer` | Names that were asked, and the addresses |
| `http request`, `http exchange` | Requests and answers, with the size, hash, and type of the body |
| `tls server name`, `tls server hello` | The server that was asked for, the version, and the key exchange, also post-quantum |

#### Which end is this computer

`local_side` says which end of a row is the computer of this disk, and `local_from` says why. **It is never guessed.** `local_from` says how
cdexp knows. When
nothing records an address of the computer, it is empty. A capture can hold the traffic of other computers.

Damaged packets stop the reading of a file, and a note says where. `http exchange` rows are put together from all parts, and `complete`
says if one is missing. In the other rows, a request that is split over two parts shows only what the first part holds.

### browser-history

Lists the history of web browsers: visits, searches, and downloads. It reads Chromium browsers (Chrome, Edge, Brave,
Opera, Vivaldi), Firefox, Safari, and Internet Explorer. It also reads the pages that Microsoft's Copilot app showed.

It also reads Chromium browsers that it does not know by name, and the web pages that other apps show (WebView2, as Teams uses it).
It finds them by the folders of a Chromium profile, or by the files beside the history, and `browser` is then `Chromium-based (FOLDER)`.

```
cdexp browser-history [-v LABEL] [--kind visit|search|download|host|use|tab ...] [--after TIME] [--before TIME]
                      [--search-urls | --search-once] [--visits-once] [--no-ad-hosts] [--clock-corrected]
                      [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of browser-history

```sh
cdexp browser-history web01 --kind search
cdexp browser-history web01 --no-ad-hosts -o history.csv
```

#### Options of browser-history

| Option | Meaning |
|---|---|
| `PATH` | History databases or folders. Default: every one of the volume |
| `--kind` | `visit`, `search`, `download`, `host`, `use`, or `tab`. Can be repeated |
| `--after TIME`, `--before TIME` | Rows in this time window. A note counts those with no known time, which are left out |
| `--search-urls` | One row for each address of a search, in place of one for each search |
| `--search-once` | One row for each set of search words in a database, however far apart |
| `--visits-once` | Leave out the rows with `same_as`: Internet Explorer's copies, and what an older copy of a history has in common with a newer one |
| `--no-ad-hosts` | Leave out sites that only serve advertisements, and count them |
| `--clock-corrected` | NTFS: also correct times written on a wrong clock |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

**What `--no-ad-hosts` leaves out:** visits to the domains below and to hosts under them. A note and `summary.ad_hosts_left_out`
count what was left out, by domain. A search or a download is always given. A click on an advertisement goes through such a site,
so look at these visits too before you draw a conclusion.

`2mdn.net`, `2o7.net`, `ad.turn.com`, `adnxs.com`, `adsafeprotected.com`, `adsrvr.org`, `agkn.com`, `amazon-adsystem.com`,
`atdmt.com`, `betrad.com`, `bluekai.com`, `casalemedia.com`, `cdn.turn.com`, `criteo.net`, `demdex.net`, `doubleclick.net`,
`everesttech.net`, `google-analytics.com`, `googleadservices.com`, `googlesyndication.com`, `googletagmanager.com`,
`googletagservices.com`, `mathtag.com`, `moatads.com`, `omtrdc.net`, `openx.net`, `quantserve.com`, `rubiconproject.com`,
`scorecardresearch.com`, `serving-sys.com`, `sitescoutadserver.com`, `smartadserver.com`, `trc.taboola.com`.

#### What browser-history shows

Browser, user, profile, kind, time (UTC), address and site, page title, search words, the numbers of visits and typed
addresses, and for downloads the saved path, size, and state.

Only live history files are read. A note counts deleted ones. Entries that were deleted from the history of Chrome,
Firefox, or Safari are not recovered here; try [`sqlite`](#sqlite). Rows with `same_as` are copies of one visit (Internet
Explorer, and older copies of a history): do not count them, or use `--visits-once`.

**Older copies.** Microsoft Edge copies the history of each profile when a new version is installed, and keeps three copies as a rule.
cdexp reads them too. `older_copy` is then the version that the copy is from. Where a newer database has the same event, `same_as` names
that database. **A row with `older_copy` and without `same_as` was removed from the history since.** A person can have deleted it, or the browser,
because it was old. A note gives the number of these rows for each copy.

**Browsers that an AI agent uses.** Playwright MCP, Chrome DevTools MCP, browser-use, and similar programs keep a browser profile of their own.
`driven_by` names the program, and a note counts the profiles. cdexp knows them by the names of their folders. Two limits:

- An agent can also use the profile of a person. Only the agent that is built into Chrome marks its visits (see below).
- browser-use can begin with a copy of the profile of a person. The visits in it can then be from before the agent used it.

**A copy that Cursor made.** The AI editor Cursor can copy the history of other browsers to the temporary folder of the account
(`cursor-browser-history-*/history.sqlite`). It deletes the copy later, but a copy can be left. cdexp reads it, and `copied_by` is then `Cursor`.
**These are visits of the person, not of an AI agent.** `same_as` names a history of this account that has the same event.
A row without `same_as` was removed from the history since, or is from a browser whose history is not on the volume.

**How long a page was looked at.** `seconds_open` is the time that a page was open in a Chromium browser, in front or not. `seconds_viewed` is the
time in front. Firefox keeps this apart from the visits: each row of kind `use` is a stretch of time with one page in front, from `time` to
`end_time`, with the keys that were pressed (`key_presses`) and the seconds of typing and scrolling. cdexp does not see which keys.

- Keys and scrolling point to a person. They are no proof, because a program that drives the browser can send keys too.
- A page can have a row of kind `use` and no visit. `state` then says so: the visit was deleted, or it became old. A note counts these rows.

**Open and recently closed tabs.** Firefox saves its tabs in `sessionstore.jsonlz4` and in the folder `sessionstore-backups`, to bring them back at
the next start. Chrome, Edge, and other Chromium browsers save them in the folder `Sessions` of the profile (`Session_*` for the windows and tabs,
`Tabs_*` for those closed a short time before). Each page of a tab is a row of kind `tab`. `state` says if the tab was open, or was closed, and which of its pages it showed.

- **A page can be there and not in the history.** `in_history` is then `false`. The visit was deleted, became old, or was not recorded.
- In Firefox, a tab has one time, for the page that it showed: when it was last in front, or when it was closed. The pages before and after it have no time.
- In a Chromium browser, each page has its own time. `last_time` is when the tab was closed or last in front.
- Chromium's files are logs. A page that the log took out of a tab again is given too, and `state` says that the tab did not have it any more.
- A newer Chromium browser can also write these files encrypted, in `Sessions_Encrypted`. cdexp does not read those, and a note says so.
- More than one of the files can hold the same tab. The newest file is read first, and the rows of the others have `same_as`.
- These files can also hold cookies and text that was typed in a form. cdexp does not show them. A note says when they are there.
- Tabs of private windows are not in the files of Firefox and Chromium.
- Codex, an app for an AI agent, has a browser beside its chats. Its file `browser-sidebar-page-states.json` keeps the pages that were open in a chat, and
  `conversation` is then the ID of the chat. The file does not say if the person or the agent opened the page. cdexp knows this file from the app's code, and not yet from use.

**Tabs of Safari.** cdexp reads `SafariTabs.db` (the tabs, with the names of tab groups), `RecentlyClosedTabs.plist`, `CloudTabs.db`, and, of older versions and of iOS,
`LastSession.plist` and `BrowserState.db`. Apple does not document these files. cdexp takes the meaning of their fields from the mac_apt and iLEAPP projects.

- **A tab in `CloudTabs.db` was open on a device of the same iCloud account.** That device can be a different Mac or a phone. `state` has its name, and `from_device` its ID.
- `time` is when the tab was closed, or when it was last in front. For a tab that is not known to be closed, `end_time` can have a time of closing that Safari keeps
  beside it. cdexp does not know if that tab was closed.
- `state` names a private window where the file marks one.
- `in_history` is empty: Safari can have more than one profile, and the file does not say which history is that of a tab.
- cdexp does not read the pages before and after the one that a tab showed.

**Visits that were not made by a person at this computer.** `visit_source` gives what the browser itself says of a visit. Chrome, Edge, and other
Chromium browsers mark a visit that was synced from another device, added by an extension, imported from another browser, or made by
the AI agent that is built into Chrome. Safari marks a synced visit. Apple does not document this mark, so cdexp takes its meaning from the APOLLO project.
`from_device` is the ID of the other device. A note counts these visits.

- **A synced visit is no proof that this computer was used.** Its time comes from the clock of the other device, so `--clock-corrected` does not change it.
- The same search made here and on another device is two searches, each with its own row.
- A visit without a mark can still be the work of a program. Playwright and similar tools leave no mark here.

**Phones.** The browsers of Android (Chrome, Samsung Internet, Edge, Brave, Opera, Vivaldi, and other apps that keep a
history as Chromium does) and of iOS (Safari, Chrome) are read. `user` is then `Android user 0` (the owner), another
number (a work profile or a second person), or `mobile`. This was tested on made-up files at the real places. The data
of most phones is [encrypted](#encrypted-folders-of-ext4-and-f2fs-fscrypt), and must be decrypted first.

A database with the name `History` or `History.db` at a place that cdexp does not know is not read, and a note gives the
number of them. To read one, give its path.

#### Visits to AI services

`ai_service` names the AI service that an address is of, for example `ChatGPT`, `Claude`, or `Microsoft Copilot`. A note gives the number of rows for each.
cdexp knows the service by its address, from a short list. Other services are not named. A visit does not show what the person wrote there.

The programs of such services are in [`ai-agents`](#ai-agents).

#### One row for each search

One search often leaves several addresses. By default, cdexp puts visits with the same words, engine, and profile into
one row, when each visit is at most 30 minutes after the one before. `times_seen` is the number of visits, **not** how
often the person searched.

#### What a row does not prove

- A visit does not prove that the person looked at the page. Pages also load other pages, and history can be synced from
  another device (`visit_source`).
- `url_accounts` shows accounts named in an address. It does not prove that somebody signed in.
- Tor Browser keeps no history by default. When a Tor Browser is found, a note says if it was started.

### mail

Lists the messages of Outlook stores (`.pst`, `.ost`), Outlook Express folders (`.dbx`), mbox files (such as those of
Thunderbird), Maildir folders (Dovecot, Postfix, KMail), and single message files (`.eml`, and Apple Mail's `.emlx`).

```
cdexp mail [-v LABEL] [--bodies] [--message IDENTIFIER ...] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of mail

```sh
cdexp mail web01 -o mail.csv
cdexp mail web01 --bodies --format json -o mail.json
```

```
$ cdexp mail laptop.E01
store,store_index,user,deleted,folder,orphan,orphan_basis,kind,newsgroups,subject,sender,from,...
/Users/alice/AppData/Local/Microsoft/Outlook/alice@example.com.ost,1,alice,False,/Root - Mailbox/IPM_SUBTREE/Deleted Items,False,,mail,,RE: Invoice,Bob,Bob <bob@example.com>,...
```

`kind` is `news` for a newsgroup post, else `mail`.

#### Options of mail

| Option | Meaning |
|---|---|
| `PATH` | Stores, mbox files, message files, or folders. Default: all the mail that cdexp finds on the volume, also deleted. See [Which files are read](#which-mail-files-are-read) |
| `--bodies` | Also the whole text of each message, up to 1 MiB |
| `--message IDENTIFIER` | Only these messages, each read whole. Can be repeated. A number alone matches that number in every store: `STORE#N` limits it to one store. For Maildir, `.eml`, and `.emlx`, you can give the `file_ref` (`@N`) instead of the long identifier |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### Which mail files are read

With no `PATH`, cdexp reads:

- the Outlook and Outlook Express stores
- each mbox file that has Thunderbird's `.msf` file beside it, is named `NAME.mbox` or `mbox`, or is in `/var/mail` or
  `/var/spool/mail`
- each Eudora mailbox (`NAME.mbx`)
- each Maildir folder
- each `.eml` and `.emlx` file, at most 200,000. Files in a Maildir are listed once, with the Maildir.

**An mbox with any other name is read only when you give its path.** Single `.msg` files are not read. A note counts the mail of
other programs that cdexp does not read.

Version 0.1.1 and earlier read only Outlook, Outlook Express, and Thunderbird mail, and did not say what they left out. They read
another mbox only if you gave its path. They do not support Maildir, `.eml`, or `.emlx`, also not with a path.

**Outlook stores need the libpff reader.** Without it, they are not read, and the first note says so.

If a Maildir file or an `.eml` file is itself an mbox, cdexp gives its first message and a `note`. Give the path of the file to
read all of them.

#### What mail shows

For each message: folder, subject, sender, the address of the sender (`sender_address`), recipients, the times (UTC), attachments with their size and SHA-256, and the
start of the text.

| Column | Meaning |
|---|---|
| `orphan`, `orphan_basis` | A deleted message, and why cdexp says so |
| `cut_short` | A part of the message is missing, and why. A hash of a cut attachment matches nothing. An empty value does not prove that an mbox message is whole |
| `attachment_sha256` | `-`: not hashed, because the attachment is larger than 256 MiB, was deleted or removed, or could not be read whole |
| `attachment_mentioned` | True: the text speaks of an attachment that is not there. False: no attachment, and none is mentioned. Empty: the message has attachments, or it is not known if it has |
| `from_owner` | The sender is the account of the store. An inference; a note says from what. **Empty means not known, not "no"** |
| `filled_from_index` | Fields that come from the Windows Search index, not from the store |

#### Which text of a message is given

For mbox, `.dbx`, `.eml`, `.emlx`, and Maildir messages, cdexp gives:

- every text part, in order
- the plain text, when a message has the same text in more than one form. **Mail programs show the HTML form.** If that form has words
  that the plain one does not have, the `note` gives the first 10 of them and their number.
- text before the first part or after the last one, which mail programs do not show. It comes last, under a line that says so, and
  the `note` gives its length and its beginning. The usual line for old programs ("This is a multi-part message in MIME format.") is
  left out.

> **Warning.** Version 0.1.1 and earlier give only the first text part, and do not say that there is more. Text after an attachment
> is not shown. If you read a mailbox with one of those versions, read it again.

#### Character sets of a message

In mbox, `.dbx`, `.eml`, `.emlx`, and Maildir messages:

- The subject, the names of people, and the names of attachments are decoded, also if the message has them in an encoded form
  (`=?UTF-8?B?...?=`). An encoded form that is damaged, or whose character set is not known, stays as it is.
- A text is read in the character set that its headers name. If they name none, a page in HTML can name its own.
- A text with no character set that is known is read as UTF-8 if it is valid UTF-8. If not, it is read as Windows-1252, and the
  `note` says that **this is a guess**: letters outside ASCII can be wrong. To read such a text in another character set, use its
  `offset`, or the file, and the GUI's viewer.

Text in RTF, in Outlook stores and in `sticky-notes`, is read in the character set of each font, and else in that of the document. A deleted message
that cdexp finds in an old Outlook store is read in the character set that the message names. Names and subjects of messages that are not deleted
in a store of Outlook 97 to 2002 are still read as Windows-1252.

> **Warning.** Version 0.1.2 and earlier give encoded subjects and names as they are stored, and they lose letters of some old
> character sets. A search for a subject or a name in those results can miss a message. Read the mailbox again.

#### Eudora mailboxes

Eudora keeps each folder in an mbox of its own, such as `In.mbx` and `Out.mbx` (feature `mail-eudora`). Version 0.1.1 and earlier
read these files wrongly.

- Eudora saves attachments in a folder of their own. `attachments` is thus empty, and `mime_parts` gives the types from the headers.
  The `note` gives the paths that the text names after `Attachment Converted:`. **A sender can write such a line too.**
- `delivered` is empty. The `note` gives the time in the `From ` line, which is from the computer's own clock, with no time zone.
- The index (`In.toc`) is not read. It has the status of each message: read, answered, or sent.
- An `.mbx` file that is not an mbox is not read, and a note counts these. Outlook Express 4 kept its mail in such files.

#### Maildir folders

A Maildir keeps each message in a file of its own (feature `mail-maildir`). A mail folder is a folder with `cur` and `new` in it.
`PATH` can be the Maildir, one folder of it, or one message.

| Column | In a Maildir |
|---|---|
| `store`, `folder` | The store is the folder of the inbox. The folders below it belong to the same store, for example `INBOX`, `Sent`, `Work/2024`. KMail has no inbox above its folders, so each folder is a store |
| `identifier`, `file_ref` | The path of the message's file in the store, and the file's entry as `@N`. `deleted` is about that file |
| `delivered` | The time in the name of the file: when a delivery or a mail program put it there |
| `modified` | The file's own time. Dovecot shows it as the time received. It is empty on FAT and exFAT |
| `note` | What the name says was done: read, answered, passed on, flagged, draft, or marked deleted (then `orphan` is true). Also Dovecot's keywords. A message that was passed on can have only the keyword `$Forwarded` |
| `cut_short` | The file has fewer bytes than its name says, or it was over a limit |

- **The name of the file is text that anyone with access to the files can change.**
- A message in `new`: the folder was not opened after the message was put there. A message in `tmp` was still being written.
- Files compressed with gzip, bzip2, or zstd are read. zstd needs Python 3.14 or the `zstd` extra. Files that Dovecot compressed
  with LZ4 or encrypted are not read. Notes count these, the files that are not messages, and those that could not be read.
- cdexp reads at most 2 GiB of one store and 200,000 files. After 2 GiB it reads the first 64 KiB of each message, and `cut_short`
  says so.

#### Single message files

Each `.eml` or `.emlx` file has one message (feature `mail-eml`).

- **`.eml`**: Windows Live Mail and Windows Mail keep mail in this way, and many programs save a message in this way. The store is
  the folder of the file. `delivered` is empty, because the file does not give it. **A single `.eml` can come from anywhere. It does
  not prove that the user received it.**
- **`.emlx`**: Apple Mail. The store is the `NAME.mbox` folder, or `MessageData` on iOS, and `folder` gives the names, such as
  `Work/2024`. Mail's own list at the end of the file gives `delivered`, and `note` says if the message was read, answered, passed on,
  flagged, a draft, or marked deleted (then `orphan` is true). iOS has no such list. Apple does not publish this format, so cdexp gives
  only what independent readers agree on, with the number.
- **`.partial.emlx`**: Mail keeps the attachments in other files. They have no size or hash here. The `note` gives their paths.
- `modified` is the file's own time. It is empty on FAT and exFAT. `cut_short` says when an `.emlx` has fewer bytes than it says.
- cdexp reads at most 64 MiB of a message, 2 GiB of one folder, and 16 GiB in a run. After that it reads the first 64 KiB of each
  message, and `cut_short` or `note` says so. A message that you name with `--message` is always read whole.

#### Deleted messages

cdexp finds messages that programs marked as deleted, and messages in unused space of Outlook stores. It can also list
messages that only the Windows Search index still holds. **A recovered message can be incomplete, or an old copy of a
message.** The note says what could not be recovered.

### mail-diff

Compares the mail of two volumes, message by message: the same computer at two dates, a shadow copy and the live volume,
or two computers.

```
cdexp mail-diff [-a LABEL] [-b LABEL] [--format csv|json] [-o FILE] DISK_A DISK_B [PATH ...]
```

#### Examples of mail-diff

```sh
cdexp mail-diff -a 1@vss1 -b 1 pc pc -o changes.csv
```

#### Options of mail-diff

| Option | Meaning |
|---|---|
| `-a`, `-b` | The volume of the first and of the second disk |
| `PATH` | Stores or folders to compare. Default: every store |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |

#### What mail-diff shows

One row for each message that changed:

| Change | Meaning |
|---|---|
| `added` | Only in B |
| `removed` | Only in A |
| `deleted` | In use in A, only a deleted copy in B |
| `moved` | In another folder in B |

The column `matched_by` shows how:
messages are matched by their ID, or by subject, sender, and time. A note counts the messages that did not change.

A store that one side could not read is named first: its messages are missing from the comparison.

### lnk

Shows what shortcut (`.lnk`) files say about their targets.

```
cdexp lnk [-v LABEL] [--all] [--clock-corrected] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of lnk

```sh
cdexp lnk web01 -o shortcuts.csv
cdexp lnk web01 --all
```

#### Options of lnk

| Option | Meaning |
|---|---|
| `PATH` | Shortcut files or folders. Default: the Recent folders, desktops (also in a folder of OneDrive), and network shortcuts of every user, also deleted files |
| `--all` | Read every shortcut of the volume |
| `--clock-corrected` | NTFS: also correct the times of the shortcut file written on a wrong clock. The times of the target are not changed |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

Windows makes a shortcut in Recent when a user opens a file.

A desktop can be moved to another place, such as a share. If the registry of a user says so, a note gives the place: it is not read, unless you
give it as `PATH`.

#### What lnk shows

The times of the shortcut file; the target path, arguments, and working folder; the times and size of the target; the
drive type, volume serial number, and label; the name of the computer that the target was on, and a MAC address from the target's tracking ID, if it has one; and
the USB device that belongs to the volume, when [`usb`](#usb) can pair it (`usb_pairing` says when this is only likely or not proven).

**The times of the target are those that the shortcut recorded when it was last written**, not the times of the file now.
A USB drive can show as a fixed drive. Text that has no Unicode form is read [as the disk's Windows wrote it](#text-that-is-not-in-unicode). The column `note` says what is damaged, or when two parts of a shortcut name different targets.

**A shortcut can hide the command that it runs.** Windows uses only the first 260 characters of the description, the relative path, the
working folder, and the icon. It reads the next texts from that position, not from the end of the long text. Thus a shortcut
can show one command to many programs, and run a different one. Attackers used this in 2025 ([HarfangLab](https://harfanglab.io/insidethelab/sadfuture-xdspy-latest-evolution/)).
For such a file, cdexp shows what Windows reads and runs, and `note` gives the texts that other programs can show. This was compared with
Windows 11 on files made for the test. `jumplists` does the same.

A shortcut can also name its program in two places. If `note` says that the environment variable block names another target, Windows 11
runs that one, unless the note says that it does not.

> **Warning.** Version 0.1.1 and earlier show the other command, the one that does not run. Their note says only that a text is too long
> and that other programs can show the shortcut differently.

### jumplists

Lists the entries of Windows jump lists (Windows 7 and later): what the taskbar menu of each program remembers.

```
cdexp jumplists [-v LABEL] [--clock-corrected] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of jumplists

```sh
cdexp jumplists web01 -o jumplists.csv
```

#### Options of jumplists

| Option | Meaning |
|---|---|
| `PATH` | Jump list files or folders. Default: every one of every user, also deleted files |
| `--clock-corrected` | NTFS: also correct the last access time written on a wrong clock |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What jumplists shows

For each entry: the program, its position (0 is the newest), last access (UTC), if it is pinned, the number of accesses,
and the same target details as [`lnk`](#lnk), with its `usb_pairing`, which can be only likely or not proven. The program is named from the ID of the file name; some IDs are unknown.
Items that are the same many times show as one row, and `times` counts them.

### ps-history

Lists the history of PowerShell commands of each user.

```
cdexp ps-history [-v LABEL] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of ps-history

```sh
cdexp ps-history web01 -o history.csv
```

`PATH` names history files or folders. Without it, cdexp reads the history in every profile, also deleted files: each user, the
system account (`SYSTEM`), the service accounts, and an older installation (`Windows.old`). `user` is empty for a history in another
place, as any name can stand in the path of a copy.

#### What ps-history shows

One row for each command, in the order that it was typed: user, line, command, and the program that it starts.

**The history records no times.** `history_modified` is when the file was last written: the time of the last line only.
`prefetch_run_times` are the last runs of the program that Windows recorded. They do not show that this command made a
run. Where Prefetch is off, there are no run times.

Only the first command of a line is examined for a program.

### shellbags

Lists the folders for which Windows Explorer kept view settings. **They stay after the folder, drive, or network share is
gone.**

```
cdexp shellbags [-v LABEL] [--clock-corrected] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of shellbags

```sh
cdexp shellbags web01 -o shellbags.csv
```

#### Options of shellbags

| Option | Meaning |
|---|---|
| `PATH` | Registry files (`NTUSER.DAT`, `UsrClass.dat`) or folders. Default: every user |
| `--clock-corrected` | NTFS: also correct times written on a wrong clock |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What shellbags shows

For each folder: user, path (also network shares, and phones and cameras), position in the list, and times.

| Column | Meaning |
|---|---|
| `key_written` | When the list last changed. It dates only the newest entry (`mru_position` 0) |
| `folder_written` | When something inside the folder was opened or reordered, not the folder itself |
| `item_modified`, `item_created`, `item_accessed` | The times of the folder, as recorded then |

A damaged entry is kept with a note.

### exif

Shows the metadata of photos and videos: the camera, when each was taken, and where.

```
cdexp exif [-v LABEL] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of exif

```sh
cdexp exif web01 -o photos.csv
```

`PATH` names files or folders. Without it, cdexp reads every file of the volume with an image name, also deleted ones.
With a folder, it also finds images that have another extension.

#### What exif shows

Camera make and model, software, when the picture was taken, position (latitude, longitude, altitude), size, and for
videos (MP4, QuickTime) the duration. Videos in other formats are not read, and a note names them.

**A time without a time zone is the clock of the camera.** It is not UTC, and cdexp shows it without `Z`.
The time of a video is UTC by its format, but some cameras write local time there.

#### Signs that a position was changed

`gps_edit_signs` lists signs that a person or a program possibly wrote the position, and not the camera: whole degrees, no
GPS time, or a file changed after it was taken. **Each is a sign, not a proof.**

#### Copies from a phone

On NTFS, `copied` shows when a photo was copied from a phone, when its times show this. A copy from a memory card or a
sync program looks the same.

### carve

Recovers pictures (JPEG, PNG, GIF, BMP, TIFF) from a disk or a volume by their content, with PhotoRec. For slack, free
space, and carving together, read [Slack, free space, and carving](slack-and-free-space.md).

```
cdexp carve DISK [-v LABEL] --out DIR [--types jpg,png,gif,bmp,tif] [--photorec PATH] [--free-only]
            [--format csv|json] [-o FILE]
```

PhotoRec is a separate program. Install TestDisk, which includes it: on Windows, download it from
[cgsecurity.org](https://www.cgsecurity.org/wiki/PhotoRec); on macOS, `brew install testdisk`; on Linux, the `testdisk`
package.

#### Examples of carve

```sh
cdexp carve web01 --out carved
cdexp carve web01 -v 1 --free-only --out carved
```

#### Options of carve

| Option | Meaning |
|---|---|
| `--out DIR` | The folder for the recovered files. It is necessary |
| `--types` | The picture types to recover |
| `--free-only` | With `-v`: only the free space of the volume (ext, NTFS, FAT, exFAT) |
| `--photorec PATH` | The PhotoRec program, if cdexp does not find it |
| `--format csv\|json`, `-o`, `--output FILE` | The format of the list, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What you get

Each recovered file is in `DIR`. The list `DIR/cdexp-manifest.csv` gives its MD5, SHA-1, and SHA-256, and where on the
disk it came from. [`case report`](#case) lists these files as exports.

#### Disk space

Except for a plain local raw image, cdexp first copies the data to a temporary file. **You need free space for that copy
and 1 GiB more.** When less than 1 GiB remains, cdexp stops PhotoRec and says that the result is incomplete.

#### Limits of carving

A file that does not start on a sector boundary is not found. A file in pieces can be joined wrongly, or not at all. A
TIFF can carry extra bytes after it. A recovered file is not proof that the file was ever saved on that volume as it is.

### zipscan

Lists the ZIP records in a file, or in the bytes of a disk, by their signatures. Use it for damaged or carved archives,
and for ZIP data inside other files.

```
cdexp zipscan [-v LABEL] [--format csv|json] [-o FILE] DISK PATH [--offset N] [--length N]
cdexp zipscan [-v LABEL] [--format csv|json] [-o FILE] DISK --offset N [--length N]
cdexp zipscan [--format csv|json] [-o FILE] DISK --disk-offset N [--length N]
```

#### Examples of zipscan

```
cdexp zipscan web01 --disk-offset 0 --length 0x100000
cdexp zipscan web01 --disk-offset 0x100000 --length 0x100000
```

#### Options of zipscan

| Option | Meaning |
|---|---|
| `PATH` | A file of the volume |
| `--offset N` | Start here: in the file, or in the volume without `PATH`. Decimal, or hex with `0x` |
| `--disk-offset N` | Start at this offset of the disk |
| `--length N` | Read this many bytes. At most 256 MiB in one run; a note says where to continue |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What zipscan shows

One row for each member: offset, name, method, sizes, CRC, encryption, and times. `offset_base` says what the offsets
count from.

**`dos_time` is local time with no time zone.** It is not UTC.

The column `mismatch` shows when the two records of a member disagree. This can show editing, another version, or damage.
The column `implausible` marks an end record that is not confirmed. That is not a proof that it is false.

cdexp does not decompress the members and does not check their CRC.

### prefetch

Shows what Windows Prefetch files say about programs that ran: how many times, when last, and which files and volumes
they used.

```
cdexp prefetch [-v LABEL] [--files] [--name GLOB ...] [--files-matching GLOB ...] [--list [--run-counts]]
               [--clock-corrected] [--format csv|json] [-o FILE] DISK [PATH ...]
```

#### Examples of prefetch

```sh
cdexp prefetch web01 -o prefetch.csv
cdexp prefetch web01 --name "cmd*" --files
```

#### Options of prefetch

| Option | Meaning |
|---|---|
| `PATH` | Prefetch files or folders. Default: `/Windows/Prefetch`, live files only |
| `--files` | Also the files that each program used in its first ten seconds |
| `--name GLOB` | Only programs with this name. It reads fewer files. Can be repeated |
| `--files-matching GLOB` | Only programs that used a file that matches. Begin the pattern with `*`, because the paths have no drive letter. Can be repeated |
| `--list` | Only list the prefetch files, with the times of each file |
| `--run-counts` | With `--list`: also run count and last run |
| `--clock-corrected` | NTFS: also correct times written on a wrong clock. Not with `--list` |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What prefetch shows

Program name and path, run count, last run, and earlier run times (UTC; one time up to Windows 7, up to eight later),
the volumes by serial number, and the prefetch file.

When a program name is not in its own list of files, cdexp does not guess its path.

**Some computers do not keep Prefetch**, for example Windows Server. The lack of a file does not mean that a program did
not run.

### execution

Lists the signs of program use in the registry: UserAssist, Shimcache, Amcache, and BAM/DAM.

```
cdexp execution [-v LABEL] [--clock-corrected] [--source userassist|shimcache|amcache|bam ...] [--format csv|json]
                [-o FILE] DISK
```

#### Examples of execution

```sh
cdexp execution web01 -o execution.csv
cdexp execution web01 --source userassist
```

#### Options of execution

| Option | Meaning |
|---|---|
| `--source` | Only this source. Can be repeated. Default: all four |
| `--clock-corrected` | NTFS: also correct times written on a wrong clock |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What each source shows

**The sources prove different things.** Read the column `time_is`.

| Source | What an entry means |
|---|---|
| UserAssist | The user started it through Explorer. A count and the last run |
| Shimcache | Windows checked the file. The time is when the file was changed, **not** when it ran. An entry does not prove a run |
| Amcache | Windows recorded the file, with its SHA-1 of the first part of the file |
| RecentFileCache (Windows 7) | Programs seen since the last inventory. No time per entry |
| BAM, DAM | The last run of each program, for each user |

Programs that were started another way, such as from a command line, are not in UserAssist.

### launched

One row for each program that Windows recorded as run, from Prefetch, UserAssist, BAM, Shimcache, Amcache, and jump
lists.

```
cdexp launched [-v LABEL] [--clock-corrected] [--format csv|json] [-o FILE] DISK
```

#### Examples of launched

```sh
cdexp launched web01 -o programs.csv
```

#### Options of launched

| Option | Meaning |
|---|---|
| `--clock-corrected` | NTFS: also correct times written on a wrong clock |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What launched shows

| Column | Meaning |
|---|---|
| `program`, `paths` | The program. **Programs with the same name in different folders are one row**; `per_path` has each one |
| `ran` | `yes`, or `no run recorded`. The second means that only Shimcache or Amcache has it, and Windows only saw the file |
| `last_run`, `last_run_from` | The latest run, and where it comes from |
| `prefetch_runs`, `userassist_runs` | The counts |
| `uninstall_entry` | The installed program that it belongs to, when one can be found. It can be an inference |

Times are UTC. A program that was cleared from all these records leaves no row.

### owner

Says which file has the data at a byte offset. It is the reverse of [`read`](#read), for an offset from a search, a
carving tool, or `check-disk`.

```
cdexp owner [-v LABEL] [--disk-offset | --cluster] [--format csv|json] [-o FILE] DISK OFFSET [OFFSET ...]
```

#### Examples of owner

```
cdexp owner web01 0x3E8000
```

#### Options of owner

| Option | Meaning |
|---|---|
| `OFFSET` | Offsets in the volume. Decimal, or hex with `0x` |
| `--disk-offset` | The offsets are those of the disk |
| `--cluster` | FAT and exFAT: the numbers are cluster numbers |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What owner shows

For each offset: the file, its stream, if it is deleted, the offset in the file, and the part of the volume. More than
one row means that files share the data, for example hard links, unless one of the rows is a deleted file. On FAT and
exFAT, the place of a deleted file is an assumption. When no file has the offset, the `note` says what is
there, if cdexp can tell. It says first when the image could not read that place.

A deleted file whose space another file now has shows both.

The first look takes a while, because cdexp reads where the data of every file is. It keeps this beside the index.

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

Copies a ready-made set of files for triage, with the same hashes and manifest as [`cp`](#cp).

```
cdexp collect --list [--verbose]
cdexp collect [-v LABEL] (-o OUTPUT | --dry-run) [-t TARGET ...] [--deleted] [--no-streams] [--max-size BYTES]
             [--seal [--timestamp]] [--passphrase-stdin] DISK
```

#### Examples of collect

```sh
cdexp collect --list
cdexp collect web01 -v 1 -o ./case42
```

#### Options of collect

| Option | Meaning |
|---|---|
| `--list`, `--verbose` | List the targets, with their patterns. No `DISK` is needed |
| `-t`, `--target TARGET` | A target. Can be repeated. Default: by file system |
| `-o`, `--output OUTPUT` | The folder to write |
| `--dry-run` | Print the paths, and copy nothing |
| `--deleted` | Also deleted files |
| `--no-streams` | NTFS: do not copy alternate data streams |
| `--max-size BYTES` | Skip larger files and list them (default 16 GiB; 0 for no limit) |
| `--seal`, `--timestamp`, `--passphrase-stdin` | Sign the manifest. See [seal](#seal) |
| `-v`, `--volume LABEL` | The volume |

#### The targets

| Target | What it takes |
|---|---|
| `windows` | File system records, registry, event logs, Prefetch, SRUM, tasks, PowerShell history and profiles, browser history, shortcuts, Recycle Bin, Remote Desktop cache, SSH files, IIS logs, and more. **Not** the index of Windows Search, which can be very large: copy it with `cp` |
| `linux` | `/var/log`, accounts, sudoers, settings, cron, services, SSH keys, shell histories, browser history, temporary folders |
| `macos` | Logs, accounts, settings, launch items, privacy grants, usage, downloads, browser history, `.DS_Store`, shell histories, Trash. **Not** Apple Mail, Messages, or Spotlight: copy them with `cp -r` |
| `azure-windows`, `azure-linux` | Agent logs, extension scripts and settings, custom data |
| `aws-windows`, `aws-linux` | SSM Agent logs and scripts, user data, EC2 tools, AWS CLI credentials |
| `gcp-windows`, `gcp-linux` | Guest agent data, startup scripts, OS Config, gcloud credentials |
| `ai-agents` | AI agents and AI apps on any system: sessions, prompts, copies of changed files, settings, rules, skills, schedules, and logs. **Not** the apps, their models, or the files with their sign-ins and keys |
| `ai-agents-keys` | The files with the sign-ins and keys of AI agents and AI apps |
| `browser-tabs` | The session files of browsers on any system: open and closed tabs, which `browser-history` lists. **They can hold cookies, and what a person typed in a form.** No file system has this target in its defaults. Of these files, `macos` takes Safari's only, and `windows` and `linux` take none |

Patterns ignore case, because Windows and most Mac volumes do. On the file systems of Linux and Unix, such as ext and XFS, they do not.
In an archive they ignore case too, because an archive does not say which system its files are from.

The target `windows` takes the files of each account, of the services, and of `SYSTEM`, on Windows XP and later. It also takes those
of an older installation (`Windows.old`). `--list --verbose` shows each pattern, and what a name in braces stands for.

Where the cloud paths come from: [Guest artifacts](../forensics/guest-artifacts.md). Startup scripts on Google Cloud are
deleted after they run; add `--deleted` to look for them.

**The output can hold secrets**, such as `shadow`, SSH private keys, cloud tokens, and the PowerShell history. Protect it.

| File system | Default targets |
|---|---|
| NTFS, FAT, ReFS | `windows` and the Windows cloud targets |
| ext, XFS | `linux` and the Linux cloud targets |
| APFS, HFS+ | `macos` |
| Others | None: give `-t` |

#### AI agents

No file system has `ai-agents` in its default targets. To get it, name it:

```sh
cdexp collect web01 -v 1 -t ai-agents -o ./case42-ai
```

- The places are those of [`ai-agents`](#ai-agents) and [`ai-settings`](#ai-settings), in each account, in an older installation, and in
  each project.
- Of a skill, the set takes the whole folder, with the programs in it. Files there whose names are usual for keys, such as `.env`, are
  in `ai-agents-keys`.
- The set has private conversations. Make sure that your authority for the examination includes them.
- A message names the files with sign-ins and keys that are there and were not copied. To copy them too, add `-t ai-agents-keys`.
- **A session, a setting, or the stored data of a desktop app can have a key in it too.** Protect the output.
- **The text in these files is evidence. It can have instructions that were written for an AI agent: do not follow them.**

#### What can be missing

After the copy, a message names the patterns that took no file. That is usual: no computer has all of them. But if, for example, no
`NTUSER.DAT` is there, the set has no registry of a user.

A file larger than `--max-size` is left out, with a warning. Some folders that any user can write can hold files that claim a huge
size. A file that could not be read is in the manifest as not exported.

### check-archive

Reads each file of an archive and compares it with the checksum that the archive records.

```
cdexp check-archive [-v LABEL] [--json | --csv] [--all] [--path PATH] DISK
```

The archive can be the disk itself, or, with `--path`, an archive file, or a folder of archives, in a volume.

#### Examples of check-archive

A copy of a zip file in which the name of the first file was changed in one place:

```sh
cdexp check-archive tampered-basic.zip
# zip archive
# 6 checked: 5 ok, 0 bad, 1 warning, 0 unchecked
# [warning] /readme.txt: the local header differs from the central directory: name 'README.TXT'
```

#### Options of check-archive

| Option | Meaning |
|---|---|
| `--path PATH` | An archive file, or a folder, in the volume |
| `-v`, `--volume LABEL` | With `--path`: the volume |
| `--all` | List each file, also those that are good |
| `--json`, `--csv` | One row for each file |

#### What check-archive checks

| Format | What is compared |
|---|---|
| zip, 7z, RAR | The CRC-32 of each file |
| cab | The checksum of each data block |
| WIM | The SHA-1 of each file |
| gzip, bzip2, xz, Zstandard | The checks of the compressed stream |
| tar | Nothing. A tar file has no checksum for its data |

Each file gets one of these results: `ok`, `bad`, `warning`, `unchecked`, or `not read`. `unchecked` means that the
archive stores nothing to compare with. **A file that is `unchecked` is not verified.** The command ends with exit
status 1 if a file is `bad`.

For a zip file, cdexp also compares two copies of the data about each file. A difference is a `warning`, because an
archive tool can show one name and extract a different file. Extra or hidden data in an archive is also a `warning`.

### check-volume

Checks the structures of a file system for damage and for signs of hiding data or tampering. It never repairs.

```
cdexp check-volume [-v LABEL] [--json] [--extract-bad DIR] [--extract-slack DIR] [--extract-unowned DIR]
                   [--ram-slack] [--integrity] DISK
```

It works on NTFS, FAT, exFAT, UDF, XFS version 5, Btrfs, and ReFS.

#### Examples of check-volume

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

#### Options of check-volume

| Option | Meaning |
|---|---|
| `--extract-bad DIR` | NTFS: save the data of clusters that are marked bad |
| `--extract-slack DIR` | NTFS: save the data after the file system |
| `--extract-unowned DIR` | NTFS: save clusters that are marked used but have no file |
| `--ram-slack` | NTFS: also examine the end of the last sector of every file |
| `--integrity` | Btrfs and ReFS: also check the data itself. On a cloud disk, this downloads it |
| `--json` | Print the details as JSON |
| `-v`, `--volume LABEL` | The volume |

A finding is a reason to examine a place. It is not proof of tampering.

#### On NTFS

cdexp compares things that Windows keeps in step: the copy of the first file records, the backup boot sector, the list of
bad clusters, the indexes of links and object IDs, and which clusters have a file. It also reports data in places where
Windows leaves zeros. A sound volume can give a few notes, for example space that logs and databases keep, or a cluster size that
is not the default.

When file records are damaged, the checks continue without them, and clusters marked as used that seem to have no file can belong to them.

#### On FAT

The checks of chkdsk, without repair: the copies of the FAT, the boot sector and its backup, the dirty and bad marks,
broken or shared cluster chains, and clusters that no file reaches.

#### On exFAT

The boot region and its checksums, the up-case table, every directory entry and its checksum, the clusters of every file,
and clusters that are marked used but that no file reaches.

#### On UDF

The structures that the disc keeps in more than one place. A disc that was not finished can give notes.

#### On XFS

Version 5 only: the checksums that Linux writes into its own structures. **A right checksum does not show that nothing
was edited**: a tool that knows XFS writes a new one. File contents and the log are not checked here; see
[`xfs-log`](#xfs-log). A volume that was copied while mounted gives some findings as notes.

#### On Btrfs

Every copy of the trees, as `btrfs scrub` does, and with `--integrity` every copy of the data that has a checksum. **Not checked:** the
mirrors of RAID0, RAID10, RAID5, and RAID6 profiles, files without checksums (`nodatacow`), parity, and subvolumes that
are partly deleted. A right checksum does not show that nothing was edited.

#### On ReFS

The boot record, superblocks, checkpoints, table copies, and checksums of pages, and which clusters are used.

#### What is not checked

When a part cannot be read or followed, the result says `unread` or `not checked`. Do not take such a part as sound.

### journal

Lists the change journal of NTFS or ReFS: every recorded change to files, with the reason and the path. **It often shows
files that were deleted long ago.**

```
cdexp journal [-v LABEL] [--format csv|json|bodyfile] [-o FILE] [--reason NAME[,NAME] ...]
              [--since TIME] [--until TIME] [--name GLOB ...] [--ref SEGMENT[-SEQUENCE]] [--under PATH]
              [--keep-unresolved] [--exclude PATTERN ...] [--closes-only] [--lifecycles [--lifecycle-reason NAME ...]]
              [--rules FILE|default] [--summary] [--clock-corrected] DISK
```

#### Examples of journal

```sh
cdexp journal web01 --summary
cdexp journal web01 --reason FILE_DELETE --since 2026-03-04T17:00:00Z -o deleted.csv
cdexp journal web01 --rules default
cdexp journal web01 --format bodyfile -o journal.body && mactime -b journal.body -d > journal.csv
```

#### Options of journal

| Option | Meaning |
|---|---|
| `--format` | `csv` (default), `json`, or `bodyfile` for `mactime` |
| `-o`, `--output FILE` | Write to a file |
| `--reason NAME` | Only records with these reasons, for example `FILE_DELETE` |
| `--since TIME`, `--until TIME` | Only this time window. A note counts those with no known time, which are left out |
| `--name GLOB` | Files that had a matching name, under all their names |
| `--ref SEGMENT[-SEQUENCE]` | Only this file record, or the files in it |
| `--under PATH` | Only files in this folder |
| `--keep-unresolved` | With `--under`: also files whose folder is not known |
| `--exclude PATTERN` | Leave out matching paths. Can be repeated |
| `--closes-only` | One row for each change, in place of one for each step |
| `--lifecycles` | One row for each file: its history |
| `--lifecycle-reason NAME` | With `--lifecycles`: only files that had this reason |
| `--rules FILE` | Only records that match rules. `default` uses the rules of cdexp |
| `--summary` | Totals, in place of records |
| `--clock-corrected` | Also correct times written on a wrong clock |
| `-v`, `--volume LABEL` | The volume |

#### What a row shows

Time, reasons, name, path, the file record, and `file_now` (whether the file is still there). The path is the one that the
journal gives then, so two files can have the same path.

One change makes several records; the last one has `CLOSE`. Use `--reason CLOSE` or `--closes-only` for one line for each
change.

**The journal keeps only recent changes.** Old records are overwritten. It does not say who or what deleted a file. The
wipe columns are signs, not proof, and an empty one does not show that a file was not wiped.

#### The Recycle Bin

**A file that a user deletes with Explorer is moved, so it has no `FILE_DELETE` record.** That record comes only when the
bin is emptied, under the name of the bin. So a list of `FILE_DELETE` records does not show when the user deleted a file.
The column `recycled` says what a record has to do with the bin, and on what basis. `perhaps` means that it is not certain.
An empty value does not prove that the file was not recycled.

#### Rules

A rule file is a JSON list:

```json
{"id": "lsass-dump", "description": "...", "severity": "high",
 "rule": {"filename": "lsass.*\\.(dmp|dump)", "reason": ["+FILE_CREATE", "+CLOSE"]}}
```

`filename` is a regular expression for the whole name, without regard to case. `+FLAG` must be set and `-FLAG` must be
clear. A rule can also have `path`. The rules of cdexp look for password theft tools, password dumps, copies of
credential files, deleted logs, web shells, and archives. **Some also match normal programs**, such as the Azure agent:
check the dates.

Names that start with `=`, `+`, `-`, or `@` have `'` in front. See [Output conventions](#output-conventions).

### logfile

NTFS only. Lists the transaction log of NTFS (`$LogFile`): each change to the structures, with the names and times that it
wrote.

```
cdexp logfile [-v LABEL] [--record SEGMENT] [--format csv|json|bodyfile] [-o FILE] DISK
```

#### Examples of logfile

```sh
cdexp logfile web01 -o logfile.csv
```

#### Options of logfile

| Option | Meaning |
|---|---|
| `--record SEGMENT` | Only the changes to one file record |
| `--format csv\|json\|bodyfile`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What logfile shows

The order number, the operation, the file record, the path, and the times that the change wrote. `path` is the name as the
log gives it; `now` is the path of that record today, which can be another file. `in_copy` `yes` means that the record is
only in a copy of a log page.

**The records have no time of their own**, and the log keeps only the most recent changes. Damaged or unread parts are
named, and [`check-times`](#check-times) gives its findings as notes where they can be affected.

### dedup

NTFS only. Lists the streams of Windows Data Deduplication, and recovers those that no file names any more. These are the
contents of files that were deleted or written over.

```
cdexp dedup [-v LABEL] [--extract DIR] [--max-size BYTES] [--format csv|json] [-o FILE] DISK
```

#### Examples of dedup

```sh
cdexp dedup web01
cdexp dedup web01 --extract recovered
```

#### Options of dedup

| Option | Meaning |
|---|---|
| `--extract DIR` | Save each stream that no file names, with a list `cdexp-recovered.csv` |
| `--max-size BYTES` | Do not build streams larger than this (default 16 GiB; 0 for no limit) |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What dedup shows

| `status` | Meaning |
|---|---|
| `in use` | A file names it |
| `unused` | No file names it, and the delete log does not list it |
| `deleted` | No file names it, and the delete log lists it: its file was deleted or rewritten |

`recovered` says `yes`, with the SHA-256, or `no:` and why. Each part is checked against its hash. The names of the deleted
files are usually gone.

**Windows removes old streams from time to time** (by default each week). Work on an image from before that.

### reiserfs-deleted

ReiserFS: lists deleted files and folders that the journal or free space still describes.

```
cdexp reiserfs-deleted [-v VOLUME] [--no-hash] [--format csv|json] [-o FILE] DISK
```

#### Examples of reiserfs-deleted

```
cdexp reiserfs-deleted nas -v 1
```

`--no-hash` does not compute SHA-256.

#### What it shows

**Not every row is a deleted file.** If the volume was not unmounted correctly, some rows are files that still exist.
The column `found_in` says so.

Name and folder, times, where the data is, and if the space was used again (`live_overlap`, `reused_by`). The column
`found_in` says journal or free space.

**Check names and data.** ReiserFS soon gives the number of a deleted file to another one, so a name or folder can belong
to another file; `name_note` says where this is uncertain. A file is shown as its newest copy, which is not always its
last state. The journal keeps only recent changes.

### f2fs-deleted

F2FS (much used by Android): lists deleted files from the old copies that the file system keeps until it cleans them.

```
cdexp f2fs-deleted [-v VOLUME] [--earlier] [--no-hash] [--format csv|json] [-o FILE] DISK
```

#### Examples of f2fs-deleted

```
cdexp f2fs-deleted phone -v 1 --earlier
```

#### Options of f2fs-deleted

| Option | Meaning |
|---|---|
| `--earlier` | Also earlier versions of files that exist |
| `--no-hash` | Do not compute SHA-256 |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume VOLUME` | The volume |

#### What it shows

**Not every row is a deleted file.** If the volume was not unmounted correctly, some rows are files that still exist.
The column `state` says so.

One row for each file, from its newest old copy: path, size, state, times, and where the data is.

`live_overlap` and `reused_by` say that the data was given to another file: the bytes there are then not those of this
file, and cdexp gives no hash. Android replaces files often, so many rows are earlier versions of settings files. A large
disk in the cloud takes some minutes.

### udf-history

UDF discs: lists files and folders that earlier versions of the folders still name, and recovers them. Discs that can be
written only once keep every earlier version.

```
cdexp udf-history [-v LABEL] [--extract FOLDER] [--no-hash] [--format csv|json] [-o FILE] DISK
```

#### Examples of udf-history

```
cdexp udf-history dvd --extract recovered
```

#### Options of udf-history

| Option | Meaning |
|---|---|
| `--extract FOLDER` | Save each file that has data, with a list `cdexp-recovered.csv` |
| `--no-hash` | Do not compute SHA-256 |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What udf-history shows

The latest path, earlier names, when it was renamed or removed, times, size, and where the data is. `contents` says if the
data was recorded. `unread_bytes` counts data that the image could not read; the `sha256` then has zeros for those parts. Times that come
from folder versions are limits, not exact times.

### fat-orphans

FAT: finds deleted folders that no other folder names any more, and lists what each one holds. It is useful after a quick
format.

```
cdexp fat-orphans [-v LABEL] [--no-hash] [--format csv|json] [-o FILE] DISK
```

#### Examples of fat-orphans

```sh
cdexp fat-orphans usb01
cdexp fat-orphans usb01 --format json -o orphans.jsonl
```

#### Options of fat-orphans

| Option | Meaning |
|---|---|
| `--no-hash` | Do not read the files to compute SHA-256 |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

It reads the start of every free cluster, which on a large disk in the cloud takes time.

#### What fat-orphans shows

One folder, then its entries: name, kind, size, times (local time of the computer that wrote them), and where the data is.
A folder whose name is lost shows as `orphan@N: name lost`. To read a file, give [`cat`](#cat) its `@ENTRY_OFFSET`.

#### How sure the result is

- **cdexp reads a file as one piece of clusters.** A file that was in pieces, or partly written over, can be wrong.
  `end_check` says if the file ends as its type does. That does not prove that its middle is right.
- A folder from an earlier format does not fit the volume. cdexp lists it apart, and reads none of its files.
- No rows means that none was found. A note says when recovery by folder is unlikely; then try [`carve`](#carve).
- A note can say that the result looks like a quick format. That is not proof.

For clusters that are still marked used, see [`check-volume`](#check-volume).

### yara

Scans the files of a volume with YARA rules.

```
cdexp yara [-v LABEL] --rules PATH... [--name GLOB] [--under FOLDER] [--exclude GLOB]...
           [--deleted include|exclude|only] [--max-size BYTES] [--max-bytes BYTES] [--timeout SECONDS]
           [--format csv|json] [-o FILE] DISK
```

YARA is an optional part. In a source folder of cdexp, install it with `pip install -e ".[yara]"`.

#### Examples of yara

```sh
cdexp yara webserver --rules ~/rules/ --under /var/www --exclude "*/node_modules/*"
```

#### Options of yara

| Option | Meaning |
|---|---|
| `--rules PATH` | A rule file or folder. Can be repeated. In a file that is not UTF-8, a string finds the bytes that it has in the file |
| `--name GLOB`, `--under FOLDER`, `--exclude GLOB` | Which files to scan |
| `--deleted` | `include`, `exclude`, or `only` deleted files |
| `--max-size BYTES` | Do not scan larger files (default 256 MiB); they are counted |
| `--max-bytes BYTES` | Stop after this much data |
| `--timeout SECONDS` | Stop the scan of one file after this time (default 60) |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What yara shows

One row for each rule that matched a file: path, rule, matches with their offsets, size, whether it is deleted, and SHA-256.

A few YARA rules are not accepted by the engine, and cdexp says which and why. In the GUI, `include` is not available.

### grep

Searches the contents of the files of a volume.

```
cdexp grep [-v LABEL] [--text TEXT]... [--hex HEX]... [--regex REGEX]... [-i] [--encoding NAME]... [--name GLOB] [--under FOLDER]
           [--exclude GLOB]... [--deleted include|exclude|only] [--max-size BYTES] [--max-bytes BYTES]
           [--max-file-hits N] [--max-hits N] [--format csv|json] [-o FILE] DISK
```

cdexp reads each file that it searches. For a cloud disk, this downloads the file. To search a large cloud disk,
you can run cdexp on a virtual machine in the region of the disk. Then only the results come to you.

#### Examples of grep

```sh
cdexp grep web01 --text password -i --under /Users
cdexp grep web01 --regex "[0-9]{3}-[0-9]{2}-[0-9]{4}" --name "*.txt" -o matches.csv
```

`é` can be stored as one character, or as `e` and an accent. `--text` finds both, with `-i` and without. With `-i`, `ß` and `ss` are the same too, and so are
`ﬁ` and `fi`: each finds the other.

#### Words in old character sets

`grep` and `free-search` look for each `--text` in UTF-8 and UTF-16LE. Old programs wrote other character sets, such as Windows-1251 for
Russian or Shift JIS for Japanese. If a text has a letter outside ASCII, cdexp looks for it in these character sets too:

- The two code pages of the Windows on the disk.
- The character set in the language settings of the Linux on the disk.

Use `--encoding` to name the character sets yourself. cdexp then uses those and not the ones of the disk. Use it if the disk has no system,
or if its files come from another computer. `utf-16be` is a name that you can use.

```sh
cdexp grep usb01 --text "пароль" -i --encoding cp1251 --encoding koi8-r
```

- The `encoding` column gives the character set of each match, and `context` is read in it.
- The notes name the character sets that were searched, and each text that one of them cannot write.
- A word of one or two characters can match by chance in a file that is not text.
- Character sets that change their state inside a text, such as ISO-2022-JP and UTF-7, cannot be searched.
- A `--regex` is for the bytes as UTF-8 only.

> **Warning.** Version 0.1.2 and earlier ignore the case of ASCII letters only, in `find`, `grep` and `free-search`, and find an
> accented letter in one form only. Nothing in their output says so. They look for text in UTF-8 and UTF-16LE only. Repeat a search for
> words with other letters.

#### Options of grep

| Option | Meaning |
|---|---|
| `--text TEXT` | Text to find, as UTF-8 and as UTF-16LE. You can use it more than once |
| `--encoding NAME` | Search for each `--text` in this character set too, such as `cp1251`. You can use it more than once. See [Words in old character sets](#words-in-old-character-sets) |
| `--hex HEX` | Bytes to find, in hex |
| `--regex REGEX` | A Python regular expression, on the bytes read as UTF-8 |
| `-i`, `--ignore-case` | Do not distinguish between capital and small letters. In a `--regex`, only for ASCII letters |
| `--name GLOB` | Only files with a matching name (`*` and `?`) |
| `--under FOLDER` | Only files below this folder |
| `--exclude GLOB` | Skip files whose full path matches. `*` also matches `/`. You can use it more than once |
| `--deleted include\|exclude\|only` | Deleted files: search them (the default), skip them, or search only them |
| `--max-size BYTES` | Skip larger files (default 256 MiB) |
| `--max-bytes BYTES` | Stop after this many bytes in total |
| `--max-file-hits N` | Matches listed for each file (default 100) |
| `--max-hits N` | Matches listed in total (default 10,000) |
| `--format csv\|json` | The format of the results |
| `-o`, `--output FILE` | Write to a file |
| `-v`, `--volume LABEL` | The volume (default `auto`) |

You must give at least one of `--text`, `--hex`, or `--regex`.

#### What grep shows

One row for each match: `path`, `offset` in the file, `pattern`, `encoding`, `context` (the text around it, with the
match in brackets), `size`, `deleted`, `ref`, and `note`.

#### What grep does not search

The notes at the end say which files were not searched, and which could not be read. **No match in a file that was not
searched tells you nothing about that file.**

- cdexp searches the contents as the file system gives them: decompressed and decrypted. It does not search alternate
  data streams or extended attributes.
- A file that ends with an unexpected error is counted in `errors_unexpected`. Please report it.
- A match of a regular expression can be at most 4,096 bytes long.

### nonzero-map

Shows where a volume holds data that is not zero. Use it for a volume with no file system, or a wiped one.

```
cdexp nonzero-map [-v LABEL] [--start N] [--min-run N] [--granularity N] [--max-runs N] [--live] [--format csv|json]
                  [-o FILE] DISK
```

It reads the whole volume, so on a disk in the cloud it takes as long as a download of the disk.

#### Examples of nonzero-map

```sh
cdexp nonzero-map web01
```

#### Options of nonzero-map

| Option | Meaning |
|---|---|
| `--start N` | Begin at this offset |
| `--min-run N` | The shortest run to list, and the longest zero gap inside a run (default 1 MiB) |
| `--granularity N` | The block size for the test (default 4096) |
| `--max-runs N` | Stop after this many runs (default 1000). A note says where to continue |
| `--live` | Also say how much of each run is in files that exist |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What nonzero-map shows

One row for each run: offset, length, place on the disk, and what the first bytes look like. Short runs are counted, not
listed. A zero block says only that its bytes are zero: an empty block, a wiped block, and a file of zeros look the same.

With `--live`, bytes that are not in a file are not always old data: the structures of the file system are not files. Use
[`owner`](#owner) to ask about one place.

### mft-search

NTFS: finds file records anywhere on a volume. Use it when the file table is lost, or to find what is left from before a
format.

```
cdexp mft-search [-v LABEL] [--format csv|json] [-o FILE] DISK
```

It reads the whole volume, and says how much before it starts.

#### Examples of mft-search

```sh
cdexp mft-search web01 -o records.csv
```

#### What mft-search shows

One row for each record: place, record number, state, name, path, size, streams, and times.

A path that begins with `/` is whole. Other paths begin with the record that is missing, and `path_note` says why. **A path
through a folder from another part of the disk is likely, not proven**; `path_note` says so.

**`in use` does not prove that the file exists now.** A record inside a disk image describes the volume of that image.

It does not export file data. `runs` says where the data was; read it with [`read`](#read). Those bytes can now belong to
another file. It does not find records inside encrypted or compressed data.

### free-search

Searches only the free space of a volume, where the data of a deleted file stays until new data is written there. It works
on ext, NTFS, FAT, and exFAT.

```
cdexp free-search [-v LABEL] (--text TEXT | --hex HEX)... [-i] [--encoding NAME]... [--max-bytes N] [--format csv|json] [-o FILE] DISK
```

#### Examples of free-search

```sh
cdexp free-search web01 --text "password" -i
```

#### Options of free-search

| Option | Meaning |
|---|---|
| `--text TEXT` | Text to find, as UTF-8 and UTF-16LE. Can be repeated |
| `--encoding NAME` | Search for each `--text` in this character set too, such as `cp1251`. You can use it more than once. See [Words in old character sets](#words-in-old-character-sets) |
| `--hex HEX` | Bytes to find. Can be repeated |
| `-i` | Upper and lower case are the same |
| `--max-bytes N` | Search only this many bytes of free space |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What free-search shows

Offset, block, the pattern, and the text around it. At most 10,000 hits. A large disk in the cloud takes some minutes, and
cdexp shows the progress.

A hit says only that the bytes are in free space. [`owner`](#owner) says what has that place now.

### xfs-deleted

XFS: lists deleted files from what XFS leaves of them. It does not extract files.

```
cdexp xfs-deleted [-v LABEL] [--no-hash] [--format csv|json] [-o FILE] DISK
```

#### Examples of xfs-deleted

```
cdexp xfs-deleted nas -v 1
```

`--no-hash` does not compute SHA-256.

#### What xfs-deleted shows

File number, times, the place of the data, and names that are left in folders or in the log. The size is lost.
`blocks_state` says if the blocks are free or used again. Read the data with [`read`](#read).

**A hash here can be of another file.** XFS can give the same blocks to a new file, and leave no sign of it. Read the
`note` of each row, and [What a deleted file's hash proves](#what-a-deleted-files-hash-proves). A name marked as a freed entry can belong to an earlier file with the same number. XFS records no time of
deletion: `deleted` is the last change that it recorded. Files that lived only a short time can be only in the log: use
[`xfs-log`](#xfs-log).

### xfs-log

XFS: shows the log as a history of changes to files and folders. It does not extract files.

```
cdexp xfs-log [-v LABEL] [--no-hash] [--log-volume LABEL] [--format csv|json] [-o FILE] DISK
```

#### Examples of xfs-log

```
cdexp xfs-log nas -v 1
```

#### Options of xfs-log

| Option | Meaning |
|---|---|
| `--no-hash` | Do not compute SHA-256 |
| `--log-volume LABEL` | The volume that holds the log, when the log is on another device |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What xfs-log shows

Entries, oldest first: files with their mode, size, times, data places, and names; folder entries; and blocks that were
freed. `inode_now` says what has the number now. The log is a ring: old records are overwritten.

A name marked as a freed entry can belong to an earlier file with the same number.

A volume that was cut off while mounted has changes in its log that are not on the disk. Open it as
[`LABEL@replayed`](#a-volume-with-its-journal-replayed) to see them.

#### What a deleted file's hash proves

The `sha256` of a deleted file (here, in [`xfs-deleted`](#xfs-deleted), and in [`ext-deleted`](#ext-deleted)) is of what
its blocks hold **now**. A hash of a known file shows that the blocks hold that file. A hash that matches nothing does not
show that the deleted file was unknown: the bytes can be of another file or of an earlier state. In tests, some blocks that
were called free held another file's data, and no log entry showed it.

### ext-deleted

ext2, ext3, and ext4: lists deleted files, with what the journal still knows about each.

```
cdexp ext-deleted [-v LABEL] [--no-hash] [--after TIME] [--before TIME] [--name GLOB ...] [--journal-volume LABEL]
                  [--uid N ...] [--exclude GLOB ...] [--no-earlier-files] [--format csv|json] [-o FILE] DISK
```

#### Examples of ext-deleted

```sh
cdexp ext-deleted webserver -v lvm:VulnOSv2-vg/root
cdexp ext-deleted webserver -v lvm:VulnOSv2-vg/root --format json -o deleted.jsonl
```

#### Options of ext-deleted

| Option | Meaning |
|---|---|
| `--after TIME`, `--before TIME` | Only files deleted in this time window |
| `--name GLOB` | Only files that had this name. Can be repeated |
| `--uid N` | Only files of this owner. Can be repeated |
| `--exclude GLOB` | Leave out files in matching folders. Can be repeated |
| `--no-earlier-files` | Leave out earlier files that had the same number |
| `--journal-volume LABEL` | The volume that holds an external journal |
| `--no-hash` | Do not read the data for SHA-256 |
| `--format csv\|json`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What ext-deleted shows

One row for each file: number, names, times, size, owner, and where the data was. **Nothing is extracted.**

| Column | Meaning |
|---|---|
| `likely_name`, `likely_from` | The probable name, and why. Numbers are used again, so other names can also appear |
| `earlier_size`, `earlier_extents` | What the journal kept from before the deletion |
| `recovery` | What is known about the data: free, used again, overwritten, or only zeros ([why](#deleted-files-that-read-as-zeros)) |
| `data_runs`, `sha256` | Where to read it with [`read`](#read), and the hash |

#### Read this before you trust a file

**"Recoverable" means that the blocks are free now, not that they did not change.** See
[What a deleted file's hash proves](#what-a-deleted-files-hash-proves). The journal is small and keeps only the latest
changes, so on a busy system the earlier copy is often gone.

### ext-journal

ext3 and ext4: lists the transactions of the journal and the blocks that each one changed.

```
cdexp ext-journal [-v LABEL] [--journal-volume LABEL] [--format csv|json] [-o FILE] DISK
```

#### Examples of ext-journal

```sh
cdexp ext-journal webserver -v lvm:VulnOSv2-vg/root
```

`--journal-volume LABEL` names the volume of an external journal.

#### What ext-journal shows

Order number, commit time, the block, and its type. For a table of files, `changes` shows the old values that differ from
now. For a folder, the names, also deleted ones.

When `state` says `in the log: replayed on the next mount`, the copy in the journal can be newer than the volume, and
`changes` then shows the newer values.

`state` says whether a transaction is complete. Checksums are not checked. The journal keeps only the latest transactions,
and usually no file contents.

### mlog

ReFS 3 only. Lists the metadata log of ReFS as a time line of names: files made, renamed, moved, linked, and deleted.

```
cdexp mlog [-v LABEL] [--format csv|json|bodyfile] [-o FILE] DISK
```

On ReFS 1, use [`journal`](#journal).

#### Examples of mlog

```
cdexp mlog dev -v 1
```

#### What mlog shows

Order number, action, path and old path, file or folder, size, and the times of the record. The log keeps only the most
recent operations. It reads the whole volume.

`name removed` does not mean `deleted`.

**Some changes are only in the log.** A volume that was copied while in use can have its newest files in the log only, with
`in_checkpoint` `no`. They show in the index under `/$LogOnly`. The log holds their names, times, and sizes, **not their
contents**.

### index-slack

Recovers the entries of deleted, renamed, and moved files from unused space in folder indexes.

```
cdexp index-slack [-v LABEL] [--all] [--old-pages] [--extract DIR] [--format csv|json|bodyfile] [-o FILE]
                  DISK [PATH]
```

On ReFS, see [On ReFS](#index-slack-on-refs) below.

#### Examples of index-slack

```sh
cdexp index-slack web01 /Users -o slack.csv
cdexp index-slack web01 --format bodyfile >> timeline.body
```

#### Options of index-slack

| Option | Meaning |
|---|---|
| `PATH` | The folder to search, with all below it (default `/`) |
| `--all` | Also entries that are copies of entries that still exist |
| `--old-pages` | ReFS: also search old pages. **It reads the whole volume** |
| `--extract DIR` | ReFS: save recovered files, with a list `cdexp-recovered.csv` |
| `--format csv\|json\|bodyfile`, `-o`, `--output FILE` | The format, and a file to write |
| `-v`, `--volume LABEL` | The volume |

#### What the statuses mean

| Status | Meaning |
|---|---|
| `deleted` | The record of the file is free |
| `deleted, record reused` | The record has another file now |
| `renamed or moved` | The file exists under another name or folder |
| `deleted or renamed (file reference overwritten)` | cdexp cannot say which |
| `stale copy` | An older copy of an entry that still exists |
| `not known` | The record of the file could not be read |

An entry has the names, times, and size of then. It does not have the contents.

#### index-slack on ReFS

ReFS keeps deleted entries in the unused space of a folder page, and, with `--old-pages`, in old pages. Small files often
come back whole. **The space of a recovered file can have been used again**: compare its hash with another record of the file
before you rely on it.

### check-disk

Lists what was written outside every partition, names the structures that explain it, and reports the rest. No file system
tool looks there, so data can be hidden there.

```
cdexp check-disk [--json] [--extract DIR [--extract-all]] DISK
```

#### Examples of check-disk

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

#### Options of check-disk

| Option | Meaning |
|---|---|
| `--extract DIR` | Save the unexplained regions, with their MD5 and SHA-256 |
| `--extract-all` | With `--extract`: save every region |
| `--json` | Print the results as JSON |

#### What check-disk reports

Each region gets a name, for example the partition tables, the boot sector backup of a volume, a boot loader, or the boot
sector of a file system that the partition table does not list. **`unexplained` means data that no known structure
explains, marked `!`.**

A name comes from what the data looks like. Data that someone made to look like a known structure gets its name, so
`--extract-all` can be useful. Parts that cannot be read are reported, and data next to them can show as unexplained.

On Azure disks, cdexp reads only the written parts. In VMDK, qcow2, and VDI images it uses the tables of the image. On raw
images and Google Cloud disks it reads the space to find data.

### check-image

Checks a complete forensic image: it reads all of its data, and compares the hashes with those that were stored when
the image was made. It works with EnCase (E01), AFF, and AFF4 images, and with DMG files.

```
cdexp check-image [--json] [--sample PERCENT [--seed N] [--resume]] DISK
```

#### Examples of check-image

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

#### Options of check-image

| Option | Meaning |
|---|---|
| `--json` | Print the report as JSON |
| `--sample PERCENT` | Check only this part of the chunks. **This does not verify the image** |
| `--seed N` | With `--sample`: read the same chunks as an earlier run |
| `--resume` | With `--sample`: continue a run that stopped |

#### What the result means

`verified: True` means: no chunk is damaged, no chunk table needed its second copy, no stored hash is different, and
the image stores at least one hash. If not, the command ends with exit status 1. Sectors that the acquisition could not read are reported, but they do not
fail the check.

The report also gives SHA-256 and SHA-384 of the data. An E01 stores neither, thus these are not compared with anything.
Keep them with your case: MD5 and SHA-1 alone are not strong.

A finding starts with `!`:

| Finding | Meaning |
|---|---|
| `damaged chunk` | The chunk failed its checksum or could not be read |
| Sectors could not be read when the image was made | Stored as zeros |
| The MD5 or SHA-1 differs | The image is not the one that was hashed when it was made |
| A chunk table failed its checksum | cdexp used the second copy. The tables are damaged. The image is not verified |

Below a damaged place, `files:` names the files that are there.

For a DMG, cdexp compares the checksums that the DMG stores for each partition. A checksum finds damage. It does not
show that nobody changed the image.

#### A sample of the chunks: `--sample`

`--sample 5` checks 5 % of the chunks. **It verifies nothing about the image as a whole**: no hash of all the data is
computed, and `verified` is always `False`. Use it to find damage quickly, for example on a cloud disk. Then run the
full check. Exit status 0 of a sample means only that the chunks that were read showed no damage.

```
$ cdexp check-image --sample 20 --seed 7 case.E01
result: A SAMPLE, NOT A VERIFICATION: 9 of 45 chunk checksums read, 0 damaged; 36 not checked; no whole-image hash was computed or compared, so this image is NOT verified
...
whole-image hash: NOT verified (MD5): run without --sample
verified: False
```

A sample works with E01 and Ex01, and with AFF4 images that store a hash for each block. It does not work with AFF or
DMG. If a sample run stops, run the same command with `--resume`. The image must not have changed. You cannot resume a
full check.

### check-times

Compares the times of NTFS files with other records that NTFS keeps. **A program that writes the file table directly can
change times without changing these records**, so differences can show tampering.

```
cdexp check-times [-v LABEL] [--only mftmirr|i30|records|usn|logfile|history ...] [--json]
                  [--history] [--also SOURCE[:VOLUME] ...] DISK [PATH]
```

On APFS, FAT, and exFAT it checks what those systems keep. `--only`, `--history`, and `--also` are for NTFS.

#### Examples of check-times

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

```sh
cdexp check-times web01 --history
cdexp check-times web01 --history --also web01-march
```

#### Options of check-times

| Option | Meaning |
|---|---|
| `PATH` | Check this folder and everything below it (default `/`) |
| `--only CHECK` | Run only this check. Can be repeated |
| `--history` | Also use older copies: every shadow copy of the volume, and the `--also` disks |
| `--also SOURCE[:VOLUME]` | An older snapshot of the same disk |
| `--json` | Print the results as JSON |
| `-v`, `--volume LABEL` | The volume |

#### What it does not find

**A time that was changed through the normal Windows functions updates the other records, so this command does not report
it.** Use `find --with truncated-times` for that. The journal and the log keep only some days or hours. When a record is not
there, the result says so, and no finding is then not proof. Times from before the volume was made are not reported: setup
and copies keep file times.

A `note` is weaker than `inconsistent`, and often has an innocent cause, for example a file from an archive.

With `--history`, older copies add their journals and logs. A gap between them is reported. It reads more data for each
copy.

### timeline

Writes a timeline of all files on a volume, as a
[Sleuth Kit body file](https://wiki.sleuthkit.org/Body-file/). Use it with `mactime`, Timesketch, or a similar program.

```
cdexp timeline [-v LABEL] [-o OUTPUT] [--no-deleted] [--fractions] [--clock-corrected] DISK
```

#### Examples of timeline

```sh
cdexp timeline web01 -o web01.body
mactime -b web01.body -d -z UTC > web01-timeline.csv
```

#### Options of timeline

| Option | Meaning |
|---|---|
| `-o`, `--output OUTPUT` | Write to this file, and not to standard output |
| `--no-deleted` | Do not include deleted entries |
| `--fractions` | Write parts of a second where a time has them |
| `--clock-corrected` | NTFS: correct times that Windows wrote while its clock was wrong. Read [below](#corrected-times) |

#### What timeline writes

Each line has these fields: `MD5|NAME|INODE|MODE|UID|GID|SIZE|ATIME|MTIME|CTIME|CRTIME`.

| Field | Value |
|---|---|
| `NAME` | The path. A deleted entry ends with ` (deleted)`. `%` and `\|` are written as `%25` and `%7C`, and `mactime` shows them correctly |
| `INODE` | The number of the entry |
| `MODE` | A fixed value for folders, files, and links. It is not the real permissions |
| `MD5`, `UID`, `GID` | Always `0` |
| `SIZE` | The size in bytes |
| `ATIME`, `MTIME`, `CTIME`, `CRTIME` | Unix time in seconds, or `0` if there is no time |

On NTFS, most files have a second line, with ` ($FILE_NAME)` after the name. It gives the four times that NTFS keeps
with the file name.

#### Corrected times

Sometimes a Windows clock ran fast, and was later set back. `--clock-corrected` moves the times that Windows wrote
during that period. Use [`clock-changes`](#clock-changes) to see the periods.

- The name of each corrected entry says which times changed, and by how much, for example
  `/a.txt (clock-corrected: crtime -10800 s)`.
- **A time from another computer also moves**, for example from an extracted archive. That time was never wrong. Examine
  such files before you use their corrected times.
- cdexp leaves a time unchanged if it cannot know which clock wrote it. The name or a note says so.
- The correction assumes that each clock change set the clock correctly.

### diff

Compares two volumes and lists the files that were added, removed, changed, moved, or deleted. Use it for a shadow copy
against the live volume, two snapshots of a disk, or two backups.

```
cdexp diff [-a LABEL] [-b LABEL] [--root-a FOLDER] [--root-b FOLDER] [--under PATH] [--exclude PATTERN]...
           [--deleted] [--hash | --hash-changed] [--into-images] [--folder-depth N] [--noise include|exclude|only]
           [--older-first] [--older-first-likely] [--hash-max-size BYTES] [--hash-estimate] [--fetch-limit BYTES]
           [--label-a NAME] [--label-b NAME] [--only CHANGE]... [--atime] [--json] [--format txt|csv|json]
           [-o FILE] DISK_A DISK_B
```

#### Examples of diff

```sh
$ cdexp diff history.vhd history.vhd -a 0@vss1 -b 0 --deleted --label-a "shadow copy 1" --label-b live
D /$Orphan/g1.txt   (not in A: made and deleted between them)
...
M /$MFT   (size 262144 -> 2621440)
+ /late.txt
+ /mid.txt
```

```sh
$ cdexp diff before.vhd after.vhd --deleted --hash-estimate
max_size  files_a  bytes_a  files_b  bytes_b  possible_files  possible_bytes  where
    4096       15     9565       15     9565               7            2602  (volumes)
   65536       17    83293       17    83293               7            2602  (volumes)
 1048576       19   476509       19   476509               7            2602  (volumes)
 4194304       22  6767965       22  6767965               7            2602  (volumes)
no limit       22  6767965       22  6767965               7            2602  (volumes)
```

#### Options of diff

| Option | Meaning |
|---|---|
| `DISK_A`, `DISK_B` | The two disks. They can be the same disk with different volumes |
| `-a`, `--volume-a LABEL` and `-b`, `--volume-b LABEL` | The volumes (default `auto`) |
| `--root-a`, `--root-b FOLDER` | Compare from these folders |
| `--under PATH`, `--exclude PATTERN` | Only these entries, or not these |
| `--deleted` | Also deleted entries |
| `--hash` | Compare the contents (SHA-256) of files with equal size and times, and find moves by contents |
| `--hash-changed` | Compare contents only of files whose entries differ |
| `--hash-max-size BYTES` | Do not read files that are larger |
| `--hash-estimate` | Only say how much `--hash` would read |
| `--fetch-limit BYTES` | Stop with an error before more than this is downloaded |
| `--into-images` | Also compare the contents of disk images that changed |
| `--atime` | List files whose only change is the access time |
| `--noise include\|exclude\|only` | System changes, for example caches |
| `--only CHANGE` | Only `added`, `removed`, `modified`, `moved`, `deleted`, or `undetermined`. Can be repeated |
| `--older-first`, `--older-first-likely` | Swap the sides when B is the earlier one |
| `--label-a`, `--label-b NAME` | Names of the sides in the output |
| `--folder-depth N` | How deep the summary by folder goes (default 3) |
| `--format txt\|csv\|json`, `--json`, `-o`, `--output FILE` | The format, and a file to write, with a `.provenance.json` beside it |

#### What a hashed diff would read

`--hash` reads whole files on both sides, which can take hours, or cost money, on a disk in the cloud. Run
`--hash-estimate` first, with the same options: it reads no file contents, and shows how much each size limit would read.
An estimate is not a limit. To be sure that no more than an amount is downloaded, use `--fetch-limit`: the command then
stops with an error, and says that the comparison is not whole.

#### What a result means

Give the earlier disk as A.

**Without `--hash`, a file that was changed and then given its old size and times shows as not changed.**

| Change | Meaning |
|---|---|
| `added` | Only in B |
| `removed` | Only in A |
| `modified` | Type, size, time, record, or streams differ; with `--hash`, also contents |
| `moved` | The same file at a new path. **This is evidence, not proof** |
| `deleted` | Only a deleted entry in B: the file was in A, or was made and deleted between the two (`--deleted`) |
| `undetermined` | The contents could not be compared, for example because of parts that were not read |

A note tells when all changed times differ by the same amount: probably a time zone or a clock, not edits. Folders that
could not be read are left out, with a warning.

A change that the system makes by itself is marked `[noise]`. The Trash, Recycle Bin, Prefetch, and event logs are not
noise.

### unlock

Opens an encrypted volume, archive, or disk image: cdexp tests your key, and saves it. Other commands and the graphical
interface can then read the data. Only encrypted data is downloaded, and decryption is done on your computer.

```
cdexp unlock -v LABEL (--bek FILE | --password-file FILE | --password-stdin
                       | --recovery-password PASSWORD | --passphrase PASSPHRASE
                       | --keyfile FILE | --keyvault [--snapshot SNAPSHOT] | --vault VAULT)
                       [--header LABEL:PATH] DISK
cdexp unlock -v 0 [--password-file FILE | --password-stdin] ARCHIVE
cdexp unlock -v image [--password-file FILE | --password-stdin] DISK
cdexp unlock -v LABEL [--password-file FILE | --password-stdin | --passphrase PASSWORD] DISK   # an APFS volume
```

Use [`info`](#info) to find the label of a locked volume.

> [!CAUTION]
> Do not put a password on the command line. `--recovery-password` and `--passphrase` put it in your shell history, and
> other users of the computer can see it in the list of processes. Use `--password-file` or `--password-stdin`, or the
> **Unlock…** dialog of the graphical interface.

#### Examples of unlock

A FileVault volume on a Mac disk:

```sh
cdexp info mac          # [0:apfs1] 1.2G apfs (locked) APFS volume 'ENC', encrypted (FileVault), password hint '...'
cdexp unlock mac -v 0:apfs1 --password-file mac.pw
cdexp ls mac -v 0:apfs1 /
```

An encrypted Apple disk image:

```sh
cdexp add evidence /cases/42/Laptop.sparsebundle
cdexp unlock evidence -v image --password-file case42.pw
cdexp ls evidence /
```

An archive with a password:

```sh
cdexp unlock -v 0 --password-file case42.pw secret.7z
# password checked: /readme.txt decrypts and matches its CRC-32
# password saved to ~/.config/clouddiskexplorer/keys/....json (mode 0600)
cdexp cat secret.7z /readme.txt
```

#### Options of unlock

| Option | For | Meaning |
|---|---|---|
| `-v`, `--volume LABEL` | All | The encrypted volume. This option is necessary |
| `--password-file FILE` | All | A file with the password. For archives, images, APFS, and ZFS, it can have more than one password, one on each line. For BitLocker and LUKS, cdexp uses the first line |
| `--password-stdin` | All | Read the password from standard input |
| `--bek FILE` | BitLocker | A key file (`.BEK`) |
| `--recovery-password PASSWORD` | BitLocker | The 48-digit recovery password |
| `--passphrase PASSPHRASE` | LUKS, APFS, ZFS | A passphrase |
| `--keyfile FILE` | LUKS, ZFS, images | A LUKS key file, or a raw or hex key of a ZFS dataset. With `-v image`, the private key of the certificate of the image |
| `--keyvault` | Azure | Get the key of Azure Disk Encryption from Key Vault. `az` must be signed in |
| `--snapshot SNAPSHOT` | With `--keyvault` | The snapshot. The default is the snapshot that `azure open` recorded |
| `--vault VAULT` | Azure | Try each Azure Disk Encryption secret in this Key Vault |
| `--header LABEL:PATH` | LUKS | A detached LUKS header in a file on another volume. cdexp finds it automatically for Azure Disk Encryption |

For an archive, a disk image, an APFS volume, or a ZFS dataset, cdexp asks for the password if you give no password
option. It can ask only in a terminal. For BitLocker and LUKS, you must give a key option. If you give more than one key option, the first in the
list of the command above applies.

A password file can be UTF-8 or UTF-16. In Windows PowerShell 5.1, a password with characters that are not ASCII can
change on its way to `--password-stdin`. Use `--password-file` there.

#### What you can unlock

| Data | How |
|---|---|
| A BitLocker volume | A recovery password or a `.BEK` file |
| A LUKS volume | A passphrase or a key file |
| A FileVault (APFS) volume | The password or the recovery key. We did not test the recovery key. A key that a Mac keeps in its own hardware cannot be used |
| A ZFS dataset with native encryption | Its passphrase, or `--keyfile` for a raw or hex key |
| An encrypted Apple disk image (DMG, sparse image, sparse bundle) | Use `-v image`, with the password. For an image made with a certificate, use `--keyfile` |
| An encrypted AFF4 container, or an AD1, E01, or SMART image that FTK Imager encrypted | Use `-v image`, with the password, or `--keyfile` with the private key of the certificate |
| An encrypted qcow2 or qcow image | Use `-v image` |
| An encrypted zip, 7z, or RAR archive | Use `-v 0`. Files of one archive can have different passwords: put them all in the password file, one on each line. A password of a zip with letters outside ASCII is tried in UTF-8 and in the usual code pages of DOS, Windows, Unix, and the Mac |

> [!WARNING]
> Old qcow images with AES encryption give no way to test a password. A wrong password is accepted, and the disk shows
> as noise. `unlock` tells you when it finds no file system.

#### Azure Disk Encryption

- You must have permission to read the secret in Key Vault.
- Disks that use a key encryption key (KEK) are not supported.
- A data disk that was added after encryption was turned on can need `--vault`.

Read [Azure Disk Encryption](../azure/disk-encryption.md).

#### Where the key is saved

cdexp saves the key only after it opens the data. The key file is in your configuration folder, and only you can read
it. The key belongs to the name of the disk that you gave. Use a saved name: a URL with a new signature gives a
different key file. Read [Files, keys and caches](#files-keys-and-caches).

#### If unlock fails

| Message or problem | What to do |
|---|---|
| `volume LABEL is not BitLocker or LUKS encrypted` | Test the label with `info`. For a detached header, use `--header` |
| The key is wrong | cdexp saves nothing. Try the next key |
| `give one of --bek, --recovery-password, --passphrase, --keyfile, --keyvault or --vault` | A BitLocker or LUKS volume needs one of these options |
| The image or volume is refused with a reason | cdexp does not support this form, or the header asks for too much work. Some Apple images that use 3DES, and some certificate archives, are not supported |

### azure tenants

Lists the tenants and subscriptions that your `az login` can see, with their names and IDs.

```
cdexp azure tenants
```

### azure blobs

Lists storage accounts, the containers of an account, or the disk images in a container. Disk images are page blobs,
and blobs whose names end in `.vhd`, `.vhdx`, `.img`, `.raw`, `.dd`, or `.bin`.

```
cdexp azure blobs [ACCOUNT[/CONTAINER]] [--subscription SUBSCRIPTION] [--secondary-key | --secondary-key-file FILE]
```

#### Examples of azure blobs

```sh
cdexp azure blobs
cdexp azure blobs contosostorage/disks
```

Without `--subscription`, cdexp uses your default subscription. To list containers, you need read access to the
account. To list blobs, you need a blob data role, for example Storage Blob Data Reader. Without it, you can use the
secondary access key.

#### The secondary access key

cdexp can use the access key of a storage account to list blobs and to make a read-only SAS. **It uses only the
secondary key (key2), never the primary key.**

| Option | What happens |
|---|---|
| `--secondary-key` | cdexp gets key2 with your sign-in. You need permission to list the keys of the account |
| `--secondary-key-file FILE` | cdexp reads the key from a file (`-` for standard input). It accepts it only if it is key2 |

cdexp does not write the key to the disk or to a log, and does not put it on a command line. These options also work
with `azure open` for a blob and with `azure renew`. You cannot revoke such a SAS alone. To revoke it, change the
secondary key of the account. This does not affect users of the primary key.

### azure disks

Lists the managed disks and snapshots that you can open. It only reads.

```
cdexp azure disks [--subscription SUBSCRIPTION] [--all-subscriptions]
```

#### Examples of azure disks

```sh
cdexp azure disks
cdexp azure disks --all-subscriptions
```

#### Options of azure disks

| Option | Meaning |
|---|---|
| `--subscription SUBSCRIPTION` | List this subscription only |
| `--all-subscriptions` | List all your subscriptions |

Without an option, cdexp lists your default subscription.

```
# subscription NAME (SUBSCRIPTION-ID)
disk     web01-os                                                rg-prod          westeurope     Windows    127G Attached    vm=web01
snapshot cdexp-web01-os-20240305101500                           rg-prod          westeurope     Windows    127G Unattached  from=web01-os
         ! Azure Disk Encryption (BitLocker/dm-crypt inside the guest): files need the key from Key Vault
```

The columns are the kind, name, resource group, location, system, size, state, and the virtual machine that uses the
disk (`vm=`) or the disk that the snapshot comes from (`from=`). A line that starts with `!` warns about a disk that
cdexp cannot read directly:

- Azure Disk Encryption: you need the key. Read [`unlock`](#unlock).
- Confidential VM disks: cdexp cannot read them.

### azure open

Gives you read-only access to a snapshot, or a VHD in a storage account, and saves it under a name.

```
cdexp azure open --name NAME [--snapshot] [--duration DURATION] [--subscription SUBSCRIPTION]
                 [--secondary-key | --secondary-key-file FILE] TARGET
```

#### Examples of azure open

```sh
cdexp azure open cdexp-web01-os-20240305101500 --name web01
cdexp azure open web01-os --snapshot --name web01
cdexp azure open contosostorage/disks/web01.vhd --name web01
```

The first example opens a snapshot. The second makes a snapshot of a disk, then opens it. The third opens a VHD blob.

#### Options of azure open

| Option | Meaning |
|---|---|
| `TARGET` | A snapshot or disk name, which must be unique in the subscription, a full resource ID, or `ACCOUNT/CONTAINER/BLOB` |
| `--name NAME` | The name that you give to other commands. It is necessary |
| `--snapshot` | For a disk: make a snapshot first. It is necessary for a disk |
| `--duration DURATION` | How long the access lasts: seconds, or a number with `s`, `m`, `h`, or `d` (default `4h`) |
| `--subscription SUBSCRIPTION` | The subscription to search when `TARGET` is a name |
| `--secondary-key`, `--secondary-key-file FILE` | For a blob: use [the secondary access key](#the-secondary-access-key) |

#### What changes in Azure

- **cdexp never gives access to a disk itself.** For a disk without `--snapshot`, it stops and changes nothing.
- With `--snapshot`, cdexp makes an incremental snapshot in the resource group of the disk, named
  `cdexp-<disk name>-<time>` and tagged `created-by=CloudDiskExplorer`.
- cdexp then gives read access to the snapshot.

For a blob, cdexp makes a read-only SAS for that blob with your sign-in. It lasts at most 7 days. You need the roles
Storage Blob Delegator and a blob data role. You cannot revoke this SAS alone, so `azure close` tells you until when it
stays valid.

The SAS URL is saved in your configuration folder, and only you can read it. Read
[Azure access and snapshots](../azure/access-and-snapshots.md). When you have finished, use [`azure close`](#azure-close).

### azure renew

Gives new read-only access to a name that `azure open` made, when the old access ends.

```
cdexp azure renew [--duration DURATION] [--secondary-key | --secondary-key-file FILE] NAME
```

#### Examples of azure renew

```sh
cdexp azure renew web01 --duration 8h
```

`--duration` is as in [`azure open`](#azure-open). For a blob, the secondary-key options are as in
[The secondary access key](#the-secondary-access-key). Other commands use the new access automatically.

### azure preserve

Copies a disk, inside Azure, to a storage container that you control. Then it checks the copy, and records what was
done. The data does not pass through your computer, and the source does not change.

```
cdexp azure preserve NAME --to ACCOUNT/CONTAINER[/BLOB] [--create-container] [--sha256] [--compare]
                     [--legal-hold TAG] [--retention-days N] [--resume] [--subscription SUB] [--custody-dir DIR]
                     [--seal [--timestamp]] [--passphrase-stdin]
```

`NAME` is a snapshot or blob that `azure open` opened, or a saved SAS URL.

#### Examples of azure preserve

```
$ cdexp azure preserve web01 --to contosoevidence/case42 --create-container --sha256 --legal-hold case42
preserved web01 as contosoevidence/case42/web01-20261014T081500Z.vhd: verified
sha256    5d1f0c...e94b
custody   /home/analyst/.config/clouddiskexplorer/custody/contosoevidence_case42_web01-20261014T081500Z.vhd.custody.json
```

#### Options of azure preserve

| Option | Meaning |
|---|---|
| `--to ACCOUNT/CONTAINER[/BLOB]` | Where to put the copy. The default blob name is the name and the time. cdexp never overwrites a blob |
| `--create-container` | Make the container if it does not exist |
| `--sha256` | Also compute SHA-256 and SHA-384 of the copy. This downloads the data that was written |
| `--compare` | Also compute them for the source, and require them to agree |
| `--legal-hold TAG` | Put the container under a legal hold (tag: 3 to 23 letters and digits) |
| `--retention-days N` | Add an unlocked retention policy of N days |
| `--resume` | Continue a copy that was interrupted. It needs `--compare` |
| `--subscription SUB` | The subscription of the destination account |
| `--custody-dir DIR` | Where to save the custody record (default: `custody/` in your configuration folder) |
| `--seal` | [Seal](#seal) the custody record. cdexp asks for the passphrase |
| `--passphrase-stdin` | Read the passphrase from standard input |
| `--timestamp` | With `--seal`, add a trusted timestamp from the service that `seal tsa` named |

#### What cdexp checks

- Azure says that the copy is complete.
- The copy has the same written ranges as the source.
- Random samples of the data have the same hashes in both.
- cdexp finds the same partitions and file systems in both.

**Samples show only that the sampled parts agree, not the whole disk.** Only `--compare` shows that the whole copy agrees
with the source. `--sha256` gives the hash of the copy. If a check fails, cdexp stops, and does not add the hold or the retention policy.

#### The custody record

The record is a JSON file with the tool version, the command, your Azure identity, your computer's name, the times, the
source, the destination, the checks, and the hashes. It does not contain the SAS. cdexp saves it on your computer, and
uploads it beside the copy.

#### Permissions and cost

You need Storage Blob Data Contributor on the destination account. A legal hold or a retention policy needs management
rights, for example Storage Account Contributor. cdexp never locks a retention policy: a locked policy cannot be
removed, so lock it yourself when you are ready. The destination account is charged for the copy.

### azure close

Removes a name that `azure open` made and the access to its snapshot, and optionally deletes the snapshot.
**For a blob, the access cannot be removed alone:** `azure close` only removes the name, and tells you until when the
SAS stays valid.

```
cdexp azure close [--delete-snapshot] NAME
```

#### Examples of azure close

```sh
cdexp azure close web01
cdexp azure close web01 --delete-snapshot
```

`--delete-snapshot` also deletes the snapshot. cdexp allows this only for a snapshot that it made with
`azure open --snapshot`, and changes nothing if you ask for another one.

The data that cdexp downloaded and the list of files stay. To remove them, delete the folder that
[`info`](#info) shows as `cache`.

### aws accounts

Shows the account and the identity that you are signed in as.

```
cdexp aws accounts [--profile PROFILE] [--region REGION]
```

#### Examples of aws accounts

```sh
cdexp aws accounts
cdexp aws accounts --profile case42
```

```
account 111122223333  region eu-west-1  profile case42
signed in as arn:aws:sts::111122223333:assumed-role/Investigator/analyst
```

`--profile` is by default `$AWS_PROFILE`, or else the usual chain of the AWS tools. `--region` is by default the region
of the profile. `aws disks` and `aws open` take the same two options. cdexp never stores your AWS credentials. If there
are none, sign in with `aws login --profile PROFILE`.

### aws disks

Lists the EBS volumes of a region and your own snapshots, with the instance of each volume. Snapshots that another
account shared with you come after them, with `shared-by=ACCOUNT`. Public snapshots are not listed.

```
cdexp aws disks [--profile PROFILE] [--region REGION]
```

#### Examples of aws disks

```sh
cdexp aws disks --region eu-west-1
```

```
# region eu-west-1
volume   vol-0c3d5e7f9a1b2c4d6    app01-root                      30G in-use     encrypted instance=i-0f1e2d3c4b5a69788 (app01)
snapshot snap-0a1b2c3d4e5f60718   app01-root-case42               30G completed  encrypted from=vol-0c3d5e7f9a1b2c4d6 instance=i-0f1e2d3c4b5a69788 (app01)
# encrypted: at rest, with a KMS key. EBS decrypts it as it is read, if this sign-in may use its KMS key (kms:Decrypt); the listing does not say whether it may.
# BitLocker or LUKS set up inside the guest is separate, and AWS does not list it: once open, `cdexp info` shows it and `cdexp unlock` takes its key.
```

`encrypted` means encryption at rest with a KMS key. The list does not say if you can use the key. A shared, encrypted
snapshot also has a line with `!`: its owner must share the key too. Encryption inside the guest system, such as
BitLocker, is separate: after you open the disk, [`info`](#info) shows it.

Open a shared snapshot by its ID, not by its `Name` tag: its owner chose that name.

### aws open

Saves an EBS snapshot under a name, so other commands can read it. cdexp reads only the blocks that hold data, and
checks the SHA-256 of each block.

```
cdexp aws open --name NAME [--snapshot] [--profile PROFILE] [--region REGION] TARGET
```

#### Examples of aws open

```sh
cdexp aws open snap-0a1b2c3d4e5f60718 --name web01
cdexp aws open vol-0c3d5e7f9a1b2c4d6 --snapshot --name web01
```

#### Options of aws open

| Option | Meaning |
|---|---|
| `TARGET` | A snapshot or volume ID, or its `Name` tag |
| `--name NAME` | The name that you give to other commands. It is necessary, and must not be in use |
| `--snapshot` | For a volume: make a snapshot first. It is necessary for a volume |
| `--profile`, `--region` | As in [`aws accounts`](#aws-accounts) |

#### What changes in AWS

cdexp never reads a volume directly. For a volume without `--snapshot`, it stops and changes nothing. With
`--snapshot`, it makes a snapshot tagged `CreatedBy=CloudDiskExplorer`, and waits until it can read it. That can take a
few minutes.

#### Permissions

You need `ebs:ListSnapshotBlocks` and `ebs:GetSnapshotBlock`, permission to describe EC2 resources,
`ec2:CreateSnapshot` to make a snapshot, and permission to decrypt with the KMS key for an encrypted snapshot.

#### If the KMS key cannot be used

cdexp stops. Then:

- The owner of the key lets your sign-in decrypt with it (`kms:Decrypt`), and the key is enabled.
- Or a sign-in that can use the key opens the snapshot, copies it under a key that you can use with
  [`aws preserve NAME --kms-key KEY`](#aws-preserve), and shares the copy if it is in another account.

### aws preserve

Copies an EBS snapshot inside your AWS account, as evidence. Then it checks the copy, can lock it, and records what was
done. The data does not pass through your computer, and the source does not change.

```
cdexp aws preserve [--to-region REGION] [--kms-key KEY] [--lock-days N] [--sha256] [--compare] [--resume]
                   [--custody-dir DIR] [--seal [--timestamp]] [--passphrase-stdin] NAME
```

`NAME` is a snapshot that `aws open` opened. The command uses the profile and region saved with the name. A copy to
another account is not supported yet.

#### Examples of aws preserve

```
$ cdexp aws preserve web01 --to-region eu-central-1 --sha256 --lock-days 365
preserved web01 as snap-0fedcba9876543210 (eu-central-1): verified
sha256    5d1f0c...e94b
custody   /home/analyst/.config/clouddiskexplorer/custody/aws_eu-central-1_snap-0fedcba9876543210.custody.json
```

#### Options of aws preserve

| Option | Meaning |
|---|---|
| `--to-region REGION` | The region of the copy (default: the region of the snapshot) |
| `--kms-key KEY` | Encrypt the copy with this key (ID, ARN, or alias) |
| `--lock-days N` | After the checks, lock the copy in governance mode for N days (1 to 36500) |
| `--sha256` | Also compute SHA-256 and SHA-384 of the copy. This reads its written blocks |
| `--compare` | Also compute them for the source, and require them to agree |
| `--resume` | Continue a copy that was interrupted. It needs `--compare` |
| `--custody-dir DIR` | Where to save the custody record (default: `custody/` in your configuration folder) |
| `--seal` | [Seal](#seal) the custody record. cdexp asks for the passphrase |
| `--passphrase-stdin` | Read the passphrase from standard input |
| `--timestamp` | With `--seal`, add a trusted timestamp from the service that `seal tsa` named |

#### What cdexp checks

- The copy and the source have the same size and the same written blocks.
- Random samples of the data have the same hashes in both.
- cdexp finds the same partitions and file systems in both.

**Samples show only that the sampled parts agree.** Only `--compare` shows that the whole copy agrees with the source.
`--sha256` gives the hash of the copy. If a check fails,
cdexp stops, and does not lock the copy.

The lock is in governance mode: users with the permission can still remove it. cdexp never uses compliance mode, which
nobody can undo. Set it yourself when you are ready.

#### The custody record

The record is a JSON file with the tool version, the command, your identity, your computer's name, the times, the
source, the destination, the checks, the hashes, and the lock. It stays on your computer. It is not uploaded.

#### Permissions and cost

You need the permissions of `aws open`, for both snapshots, and also `ec2:CopySnapshot`, `ec2:CreateTags`,
`ec2:DescribeSnapshots`, rights for the KMS keys, and `ec2:LockSnapshot` for `--lock-days`. AWS charges for the copy.

### aws close

Removes a name that `aws open` made, and optionally deletes the snapshot. It uses the profile and region saved with the
name.

```
cdexp aws close [--delete-snapshot] NAME
```

#### Examples of aws close

```sh
cdexp aws close web01
cdexp aws close web01 --delete-snapshot
```

`--delete-snapshot` works only for a snapshot that cdexp made. It checks the tag `CreatedBy=CloudDiskExplorer` again
before it deletes. A copy that `aws preserve` made is never deleted. The data that cdexp downloaded stays.

### gcp projects

Lists the projects that `gcloud` can see: ID, name, and number.

```
cdexp gcp projects
```

### gcp disks

Lists the disks and snapshots of a project, with the virtual machine of each disk. It does not list the disks that
`gcp open` made.

```
cdexp gcp disks [--project PROJECT]
```

#### Examples of gcp disks

```sh
cdexp gcp disks --project my-project
```

`--project` is by default the project of `gcloud` (`gcloud config set project ID`).

A line with `!` below a disk tells you about your own encryption key:

| Line | Meaning |
|---|---|
| customer-supplied (CSEK) | `gcp open` cannot open it: Google does not keep the key |
| customer-managed (CMEK) | It opens only if the key is enabled and Compute Engine can use it |
| A key of an unknown kind | It is not known whether it opens |

No line means a key of Google, which Google removes as the disk is read. Encryption inside the guest system is separate:
after you open the disk, [`info`](#info) shows it.

### gcp open

Saves a disk or snapshot of Google Cloud under a name. Google has no way to read a snapshot directly, so cdexp makes a
small virtual machine, the **reader**, in your project. The reader attaches a copy of the disk read-only, and cdexp
reads it through a protected tunnel.

```
cdexp gcp open --name NAME [--snapshot] [--project PROJECT] [--zone ZONE] [--hours HOURS] [--spot]
               [--new-reader] TARGET
```

#### Examples of gcp open

```sh
cdexp gcp open my-snapshot --name web01
cdexp gcp open my-disk --snapshot --name web01
```

#### Options of gcp open

| Option | Meaning |
|---|---|
| `TARGET` | A snapshot or disk name |
| `--name NAME` | The name that you give to other commands. It is necessary |
| `--snapshot` | For a disk: make a snapshot first. It is necessary for a disk |
| `--project PROJECT` | The project (default: the project of `gcloud`) |
| `--zone ZONE` | The zone of the reader (default: the zone of the source disk) |
| `--hours HOURS` | Google deletes a new reader after this time (default 8; 0.17 to 168) |
| `--spot` | Use a cheaper Spot VM. Google can remove it at any time |
| `--new-reader` | Make a new reader, also when one already runs in the zone |

A new reader is ready in about a minute. A reader that already runs and has the same settings is reused.

#### What it costs, and what to clean up

**The reader and its disk cost money while they exist.** [`gcp close`](#gcp-close) deletes them. At the time limit,
Google deletes the virtual machine, but its disk stays and is still billed. Use `gcp close` or
[`gcp cleanup --yes`](#gcp-cleanup).

#### What changes in your project

With `--snapshot`, a snapshot. Also the reader disk, the reader, and the firewall rule `cdexp-allow-iap-to-reader`,
which lets only Google's tunnel reach the reader. If a rule of that name exists that cdexp did not make, `gcp open`
stops.

#### How the reader is protected

The reader has no external IP address and no service account, and reads nothing on the disk itself. Only the computer
that made it can read from it, and the data in the tunnel is encrypted. Do not restart a reader: close it and open the
disk again. A reader from an earlier version of cdexp is refused: close it and open it again.

**This does not protect you from a person who can edit the project:** such a person can change the reader or its disk.
Use a project that only your team can edit.

#### Encryption with your own keys

`gcp open` refuses a disk with a customer-supplied key (CSEK) before it makes anything. With a Cloud KMS key (CMEK) it
warns, and continues. A disk with such a key has not been tested.

#### If something goes wrong

- You need permission to use IAP tunnels, to make virtual machines and disks, and
  `compute.instances.getGuestAttributes`. If your organization turns guest attributes off, `gcp open` stops, and deletes
  what it made.
- With `--snapshot`, `gcp open` can stop after it made the snapshot, when Google does not list the operation that made
  it. It reads nothing and leaves the snapshot. Examine the disk and time of the snapshot, then open it by its name.
- Two computers that open and close readers in one project at the same moment do not see each other. Use one computer at
  a time.

### gcp preserve

Makes a copy of a snapshot in a project that you keep for evidence. Then it checks the copy and records what was done.

```
cdexp gcp preserve --to-project PROJECT [--snapshot-name NAME] [--storage-location LOCATION] [--sha256]
                   [--compare] [--resume] [--custody-dir DIR] [--seal [--timestamp]] [--passphrase-stdin] NAME
```

`NAME` is a snapshot that `gcp open` opened. Google has no copy from snapshot to snapshot, so cdexp makes a temporary
disk in the evidence project, snapshots it, and deletes the disk. If the deletion fails, cdexp tells you: delete it
yourself.

#### Examples of gcp preserve

```
$ cdexp gcp preserve web01 --to-project contoso-evidence --snapshot-name case42-web01 --compare
preserved web01 as contoso-evidence/case42-web01: verified
sha256    5d1f0c...e94b
custody   /home/analyst/.config/clouddiskexplorer/custody/gcp_contoso-evidence_case42-web01.custody.json
```

#### Options of gcp preserve

| Option | Meaning |
|---|---|
| `--to-project PROJECT` | The evidence project. It is necessary |
| `--snapshot-name NAME` | The name of the copy (default: `cdexp-preserved-SNAPSHOT-TIME`). cdexp never overwrites a snapshot |
| `--storage-location LOCATION` | Where Google stores the copy, for example `us` |
| `--sha256` | Also read the copy and compute SHA-256 and SHA-384. This uses a reader, which costs money |
| `--compare` | Also read the source, and require samples, partitions, and hashes to agree. The reader of `NAME` must run |
| `--resume` | Check a copy that an earlier run made with the same `--snapshot-name`. It needs `--compare` |
| `--custody-dir DIR` | Where to save the custody record |
| `--seal` | [Seal](#seal) the custody record. cdexp asks for the passphrase |
| `--passphrase-stdin` | Read the passphrase from standard input |
| `--timestamp` | With `--seal`, add a trusted timestamp from the service that `seal tsa` named |

#### What cdexp checks

Google says that the copy is ready and has the same size. Google's records show that the copy came from the source
snapshot. **Without `--sha256` or `--compare`, cdexp does not read the contents.** Only `--compare` shows that the copy
agrees with the source. `--sha256` gives the hash of the copy. If a check fails, cdexp stops.

Google Cloud has no lock for snapshots. Protect the copy with the permissions of the evidence project.

The custody record is a JSON file with the tool version, the command, your account, your computer's name, the times,
the source, the destination, the checks, and the hashes. It stays on your computer.

#### Permissions and cost

You need permission to use the source snapshot, and to make and delete disks and make snapshots in the evidence project.
`--sha256` and `--compare` also need the permissions of `gcp open` there. Google charges for the copy.

### gcp close

Deletes the reader and its disk, and optionally the snapshot. If other names use the same reader, only the disk of this
name is removed.

```
cdexp gcp close [--delete-snapshot] NAME
```

#### Examples of gcp close

```sh
cdexp gcp close web01
cdexp gcp close web01 --delete-snapshot
```

`--delete-snapshot` works only for a snapshot that cdexp made. cdexp never deletes what it did not make. The firewall
rule goes with the last reader. If `gcp close` fails or is stopped, run it again.

### gcp cleanup

Lists reader disks that no virtual machine uses. They stay when Google deletes a reader at its time limit, or removes a
Spot VM.

```
cdexp gcp cleanup [--project PROJECT] [--yes]
```

#### Examples of gcp cleanup

```sh
cdexp gcp cleanup
cdexp gcp cleanup --yes
```

Without `--yes`, cdexp only lists the disks. With `--yes`, it deletes those that this computer made, removes the names
that read them, and removes its firewall rule when no reader remains. The snapshots stay.

cdexp keeps a record of what it made, and deletes only that. A disk with the labels of a reader, but no record, is listed
apart and not deleted. To delete it, use `gcloud compute disks delete`. The same applies when `gcp-made.json` in your
configuration folder is lost.

### gui

Starts the graphical browser: a web server on your computer only (127.0.0.1), and a page in your browser.

```
cdexp gui [--port PORT] [--no-browser] [--exit-on-stdin-eof]
```

#### Examples of gui

```sh
cdexp gui
```

#### Options of gui

| Option | Meaning |
|---|---|
| `--port PORT` | The port (default: a free port) |
| `--no-browser` | Print the address, which holds the session token, and do not open a browser |
| `--exit-on-stdin-eof` | Stop when the standard input ends. For a program that starts `gui` |

Stop it with Ctrl+C. See [the GUI guide](gui.md).

### case

Keeps an examination record: a log that cdexp writes while you work.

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

#### Examples of case

```
cdexp case open case42 --name "Case 42" --authority "Warrant 17"
cdexp case note "The second disk was attached at 14:05"
cdexp case close
```

#### What is recorded

`case open` opens a case in the folder `DIR`. Until `case close`, every `cdexp` command in any terminal adds lines to
`DIR/examination-record.jsonl`: when it starts and when it ends. Each line has the time, your user name, the computer,
the version, the command and options, the exit status, and the hash of the line before. Passwords are not written.
The GUI records what it reads and exports while a case is open. Browsing is not recorded.

`case authority TEXT` records what the work is done under, for example a warrant and its scope. Set it each time it changes.

#### Notes and bookmarks

`case note TEXT` adds your own note (`-` reads it from standard input). `case bookmark DISK PATH` records one entry of the
evidence, with its place and times, and with `--hash` also its SHA-256. `case notes` lists them.

#### Check the record

`case verify` checks that the lines are linked. A change before the last line makes the next line fail.

**It cannot find from the record alone that lines were removed from the end, that the last line was changed, or that
everything after a change was written again.** `case close` and `case verify` print the hash of the last line. Keep it
in your notes or report, and compare it later. The record is not signed; for that, see [`seal`](#seal).

#### Drafts for your report

`case report` drafts sections: the record, the tools and their limits, certifications, and the tool part of an expert
disclosure. **Each section is a draft for you and counsel. It is not legal advice.** Text in `[brackets]` is for you to
write. Files that were downloaded in the GUI have no manifest. It hashes the exported copies again where it can, and lists at the top what it could not check. `-o` never writes over a
file.

A command that is killed has a start line and no end line. The record says what was run, not why. It does not replace your
notes.

### seal

Signs a file that cdexp wrote, so that a change can be found: an export manifest, a custody record, or the case record.

```
cdexp seal key [--passphrase-stdin]
cdexp seal fingerprints
cdexp seal file PATH [--passphrase-stdin] [--timestamp]
cdexp seal tsa [URL] [--clear]
cdexp seal verify SEAL --trust FINGERPRINT,FINGERPRINT [--tsa-roots PEM] [--json]
```

A seal states what was seen: the name, size, SHA-256 and SHA-384 of the file, its counts, the version, and the time of the
computer. It gives no conclusion. **A seal shows that the files did not change, not that the export was complete.**

#### Make a key

`seal key` makes one pair of keys once: ML-DSA-87, a post-quantum signature, and Ed25519. A passphrase of at least 12
characters encrypts it. The key is never replaced. It prints two fingerprints; `seal fingerprints` prints them again. Give
them to the person who will check your seals, **by another route than the seals.**

#### Sign and check

`seal file PATH` asks for the passphrase each time and writes `PATH.seal.json` beside the file. `--passphrase-stdin` reads
it from standard input. `seal verify SEAL --trust F1,F2` needs no key and no network, and exits with 1 if a check fails.
It checks the form, the keys, both signatures, and the size and hashes of the file.

`--seal` on `cp`, `collect`, `azure preserve`, `aws preserve`, `gcp preserve`, and `case close` seals what the command
wrote.

#### A trusted time

A seal holds only the clock of your computer, unless you ask for a timestamp. `seal tsa URL` names a timestamp service
(there is no default), `seal tsa` shows it, and `--clear` removes it. `--timestamp` sends the service a hash of the
signatures and nothing else. `seal verify --tsa-roots PEM` also checks the chain of its certificate; without it, the chain
is not checked. Timestamp services of today use classical signatures.

See also [Post-quantum forensics](post-quantum-forensics.md).

## Version

`cdexp --version` shows the exact version, for example `Cloud Disk Explorer 0.1.0.dev0+g9c8f1be0`: the version, then the
commit of the code. `.dirty` means that the files were changed after that commit. **Record the version in your case notes.**

What cdexp writes also holds the version: the export manifest, custody records, indexes, the audit log, and the file
`OUTPUT.provenance.json` that is written beside every `-o` output. That file also records the disks that were read, the
time, the size and SHA-256 of the output, and the versions of the libraries that read the data. Output to the screen has
none; use `-o` for a file that you cite.

Its `source_reads` says how the reads went. Check two fields:

| Field | Meaning |
|---|---|
| `all_answered` | `false`: the source did not answer every read, so something can be missing. It says nothing about damage on the disk |
| `changed` | `true`: the source changed while you read it. `false` does not prove it did not, for a source without a strong version marker |

## Exit status

| Status | Meaning |
|---|---|
| `0` | Success |
| `1` | An expected error, in one line, for example `not found`, or a file that could not be copied |
| `2` | Wrong arguments, or another error, also a network or cloud storage error |
| `3` | **Finished, but something is missing because the source did not answer.** The output says `INCOMPLETE:` and what |
| `130` | Stopped with Ctrl+C |

A read that fails is tried again up to 4 times. **A result marked `INCOMPLETE` is not the whole answer. Run it again.** If
the source is gone, the command stops and keeps the rows that it found. Damage on the disk itself is not this: it is
reported with its place and does not change the status.

If folders were missing when the index was built, every later command says so. Build the index again with
[`cdexp index`](#index).

Error messages never show the access token of a URL. Set `CDEXP_DEBUG=1` to see more about an unexpected error.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `CDEXP_CONFIG` | `~/.config/clouddiskexplorer` | Configuration folder: saved names, keys, cloud state |
| `CDEXP_CACHE` | `~/.cache/clouddiskexplorer` | Cache: downloaded data, indexes, audit logs |
| `CDEXP_URL` | | The URL used when `DISK` is `-` |
| `CDEXP_STRICT_SOURCE` | | `1`: refuse a web source with no strong version marker. See [Files, keys and caches](#files-keys-and-caches) |
| `CDEXP_REUSE_UNVERSIONED` | the GUI setting, off at first | `1`: reuse bytes from such a source; `0`: ask at every read |
| `CDEXP_ALLOW_SLEEP` | | `1`: let the computer sleep while cdexp works. Else, on macOS and Windows, a job of more than a minute holds off idle sleep. A closed lid still sleeps |
| `CDEXP_USER_AGENT` | `cdexp/VERSION` | The User-Agent header of web requests |
| `CDEXP_DEBUG` | | Set it to show more about an unexpected error |
| `CDEXP_HASHLIB` | | Windows ARM64: `1` computes hashes with Python's library, to repeat a result both ways |
| `CDEXP_KEEP_OPENSSL_CONF` | | Packaged builds: `1` keeps the OpenSSL settings, for a proxy or FIPS setup |
| `CDEXP_PHOTOREC` | `photorec` on the path | The PhotoRec program that [`carve`](#carve) runs. `--photorec` comes first |
| `CDEXP_OUI` | The first copy that another tool installed | The list of network card makers to use |
| `AWS_PROFILE` | | The default profile of the `aws` commands |

The older names `AZVHD_CONFIG` and `AZVHD_CACHE` are still read when the new ones are not set.

## Files, keys and caches

cdexp makes its files readable only by you. On Windows it sets the same on the folders, and needs NTFS to save keys and
URLs. See [platforms](../platforms.md).

### Configuration (`$CDEXP_CONFIG`)

The configuration folder holds your saved disk names and URLs, the SAS URLs of `azure open`, the details of cloud
snapshots and readers, the open case, your seal key (encrypted), and saved disk keys in `keys/`.

**Protect and back up this folder like a password store.** Who can read it can read your disks while their URLs are valid,
and can decrypt the volumes whose keys are saved. A saved key is only used while the name still points at the same disk.
Do not delete `gcp-made.json` while a Google Cloud reader is open: it is what allows cdexp to delete it.

### Cache (`$CDEXP_CACHE`)

The cache holds the data that was downloaded, the indexes, and the audit log, in one folder for each disk. **It holds names
and parts of the evidence**: keep it on storage that you control. Several cdexp programs can use it at the same time. A
new SAS URL for the same snapshot uses the same cache.

A disk source that changes while you read it stops the read with an error.

#### A web source without a version marker

Azure, AWS, Google Cloud, and most web servers mark the version of a file. Some servers do not, or only weakly. cdexp then
says `weakly versioned` or `unversioned`, in `info`, in warnings, and in exports.

| Choice | Effect |
|---|---|
| Do not reuse (default) | Every read asks the server again. Slow. Two reads can be of different versions |
| Reuse | Faster. A change after the first read is not seen |

Choose reuse in the GUI Settings, or with `cdexp --reuse-unversioned` or `CDEXP_REUSE_UNVERSIONED=1`. `--strict-source`
refuses such a source. **No choice can show that such a server kept the same data while you read it.** What such a session
saved is removed when it ends, except the record of what was asked.

### The audit log

`audit.jsonl` in the folder of a disk records every request that cdexp sends for it, with time, status, and the byte
range. It never holds a URL token. Requests made before a disk could be opened are in `unopened-requests.jsonl`.

## Known issues

- **Storage Spaces:** a mirror imaged during a repair is read from the lowest-numbered copy given, which can be the old one.
  `check-disk` compares the copies.
- **EFS** files are exported encrypted. cdexp does not decrypt them. `cat`, `hashset`, a bookmark's hash, and the viewer of the GUI say
  that the bytes are the encrypted ones. A search in such a file finds nothing.
- **ReFS:** compressed data (3.9 and later) is not decoded. Changes that are only in the metadata log are not applied; `mlog`
  lists them.
- **Cloud placeholder** files cannot be read, because their data is elsewhere.
- **Optical and Apple images:** CDI, cue sheets with several sessions in one file, and APFS volumes encrypted by Mac hardware
  are not read. Images of Alcohol 120%, Nero, CloneCD, and DiscJuggler themselves were not tested.
- **Mail:** version 0.1.1 and earlier give only the first text part of an mbox or `.dbx` message, and do not say that there is
  more. See [`mail`](#mail).
- **EROFS:** some versions of `mkfs.erofs` write compressed files wrongly, and nothing in the image shows it. See
  [Compressed EROFS files](#compressed-erofs-files).
- **Google Cloud:** a disk left by a reader that reached its time limit is billed until `gcp close` or `gcp cleanup --yes`.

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
