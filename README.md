# Cloud Disk Explorer

Browse and extract files from cloud VM disks (Azure managed disks and VHD blobs, Amazon EBS snapshots
and Google Cloud persistent disk snapshots) **without downloading the disk**. Give it a read-only SAS
URL for an Azure snapshot, or an EBS or Google Cloud snapshot name, and it reads the partition table and
filesystem over HTTPS, fetching only the parts it needs.

> Status: early development (v0.1). Command line, plus a local graphical browser (`cdexp gui`).
> Azure, AWS and Google Cloud are supported. Only the bottom layer (range reads and the list of written
> blocks) is cloud-specific; everything above it is the same for all three.

Documentation: [the index of the pages](docs/README.md), [the command line](docs/user-guide/cli.md), [the GUI](docs/user-guide/gui.md),
[what changed](CHANGELOG.md), and [what is planned or known to be missing](TODO.md).

## Why

Forensic triage of an Azure VM usually means downloading a 127 GB disk, or attaching a copy to an
analysis VM. Cloud Disk Explorer reads the disk where it is. An Azure disk is a fixed-size VHD, which is a raw
disk image with a 512-byte footer, and a SAS URL accepts HTTP range requests. So any byte of the
disk can be read on demand.

## How it stays fast

Reading a filesystem one pointer at a time over the network costs one round trip per pointer.
That's thousands of round trips for a Windows directory tree. Cloud Disk Explorer instead fetches the
core metadata of NTFS, ext, XFS, ReFS, ISO 9660 and HFS+ in a few large parallel batches, then builds a local index. The other
file systems are walked directory by directory; every read still goes through the page cache, which
fetches 1 MiB at a time, so neighbouring metadata usually arrives with the first read:

| Filesystem | Prefetched first | Then |
|---|---|---|
| NTFS | the `$MFT` (one batch) | full tree from MFT records, including deleted entries |
| ext2/3/4 | inode tables, then directory blocks | full walk from the cache |
| XFS | AG inode B+trees level by level, then inode chunks and directory extents | full walk from the cache; `cdexp xfs-deleted` finds deleted files whose inodes still hold their extents, named from freed directory entries; `cdexp xfs-log` reads the log, the records before its tail too: files made and deleted before their inodes were written in place |
| FAT | (directory walk) | |
| exFAT | (directory walk, own reader) | includes deleted entry sets |
| ReFS 3.4-3.14 | the object table, then every directory table level by level (own reader) | every metadata page's checksum is recomputed and reported |
| ReFS 1.2 | (directory walk, own reader) | every metadata block's checksum is checked |
| ISO 9660, Joliet, Rock Ridge | every directory listed by the path tables (two batches), then pycdlib reads them | one volume per tree; the trees can name files differently |
| UDF | (directory walk, own reader: file entries and identifiers) | includes deleted identifiers; one more volume beside the ISO trees |
| HFS+ | the catalog, extents overflow and attributes files (one batch; in a DMG, the chunks behind them) | then the catalog walk through libfshfs |
| APFS | (file-system tree walk, through dissect.apfs) | one volume per APFS volume in the container |
| Archives (zip, tar, tar.gz/.bz2/.xz/.zst, 7z, cab, RAR, WIM) | the archive's own file list (zip, 7z, WIM: at the end; cab: at the start; tar, RAR: a header per member) | one volume; stored members read straight from their bytes |

Volumes inside LVM (linear logical volumes), BitLocker and LUKS get the same planners. The file systems of
optical and Apple images sit inside a container that is read the same way: raw CD sectors (BIN, MDF, NRG,
CloneCD) are mapped to their 2048 data bytes, and a DMG's compressed chunks are fetched and decompressed
only when a read needs them.

Also read by a directory walk: Btrfs (through `dissect.btrfs`; subvolumes and snapshots, those no folder leads to under `/(subvolume ID)`, at most 100,000 of these;
zlib, LZO and Zstandard compression), VMFS 5 and 6 (VMware
datastores, through `dissect.vmfs`; the VMDKs inside are listed and their bytes read), UFS1 and UFS2 (BSD and Solaris
FFS, through `dissect.ffs`), QNX4 and QNX6 (Power-Safe; car head units, industrial and medical devices: with
`dissect.qnxfs`'s structures, its extent chains, block trees and directories walked by cdexp with limits; deleted
files from QNX6's earlier snapshot and QNX4's entries not in use), the
read-only Linux file systems SquashFS (through `dissect.squashfs`; gzip and XZ
compression), EROFS, F2FS and ReiserFS, and two flash file systems of embedded devices, by cdexp's own readers:
JFFS2 (both byte orders; zlib, LZO, rtime; CRCs checked; deleted files whose nodes are still on the flash; extended attributes, with removed and replaced values; NAND dumps with their out-of-band areas) and CramFS (both byte orders,
padded for a boot loader or not; its CRC checked). UBI and UBIFS are named, not read.

ZFS (OpenZFS) pools are read by cdexp's own read-only reader (no `zpool import`): single disks, mirrors, stripes and
RAID-Z1, Z2 and Z3, native encryption, and the checksums OpenZFS writes but for fletcher2 (see **ZFS pools** under
[Windows special cases](#windows-special-cases)). dRAID is read with its permutation maps taken from an installed
OpenZFS (cdexp ships none: they are CDDL).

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

- Never-written regions of the disk (usually over 90%) are skipped using Azure's Get Page Ranges API; on
  AWS the EBS direct APIs list the written blocks the same way. Google Cloud has no such list, so a
  reader VM serves every block of its disk (see [Google Cloud snapshots](#google-cloud-snapshots)).
- Every request is recorded in an audit log next to the cache. Reading a disk sends only `HEAD` and `GET`.
  The `preserve` commands write evidence copies, and only where they are told: `azure preserve` to the
  destination container, `aws preserve` to your own AWS account, `gcp preserve` to the evidence project.
- Extracted files get MD5, SHA-1, SHA-256 and SHA-384 hashes in a CSV manifest.
- `timeline` writes a Sleuth Kit bodyfile, including NTFS `$FILE_NAME` timestamps (useful for spotting timestomping).

## Getting a SAS URL

With the Azure CLI signed in (`az login`), Cloud Disk Explorer can do it for you:

```sh
cdexp azure disks                                  # disks and snapshots, with encryption warnings
cdexp azure open web01-os --snapshot --name web01  # snapshot the disk, grant a 4h read-only SAS
cdexp azure renew web01                            # extend access
cdexp azure preserve web01 --to contosoevidence/case42 --sha256  # server-side evidence copy, verified
cdexp azure close web01 --delete-snapshot          # revoke, and delete the snapshot cdexp made
```

`cdexp azure open` reads a snapshot, never the disk itself. (`cdexp add` takes any URL you give it, so do not give it the
URL of a disk in use.) A snapshot leaves the source disk untouched, and an active
export SAS on a disk prevents its VM from starting. `--snapshot` is required before Cloud Disk Explorer
creates anything in your subscription, and `close --delete-snapshot` only deletes snapshots that
Cloud Disk Explorer created. SAS URLs are stored in `~/.config/clouddiskexplorer/sas/` with mode 0600.

`azure preserve` copies a snapshot, inside Azure, into a storage container you control (optionally under a
legal hold or retention policy), checks the copy against the source, and writes a chain-of-custody record
beside it. See [cli.md](docs/user-guide/cli.md#azure-preserve).

## Amazon EBS snapshots

With the AWS CLI signed in (`aws login --profile NAME`, `aws sso login`, or keys in the environment),
Cloud Disk Explorer reads EBS snapshots through the
[EBS direct APIs](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-accessing-snapshot.html):
`ListSnapshotBlocks` names the 512 KiB blocks that hold data (blocks never written are never fetched)
and `GetSnapshotBlock` reads one, with its SHA-256 checked. Install the AWS extra:
`uv pip install -e ".[aws]"` in your checkout.

```sh
cdexp aws accounts --profile case42                     # who you are signed in as
cdexp aws disks --profile case42 --region eu-west-1     # volumes and your snapshots, by instance
cdexp aws open snap-0a1b2c3d4e5f60718 --name app01 --profile case42
cdexp aws open app01-data --snapshot --name app01-data  # snapshot a volume first (writes to AWS)
cdexp aws preserve app01 --sha256 --lock-days 365        # evidence copy in your account, verified, locked
cdexp aws close app01-data --delete-snapshot            # forget it, and delete the snapshot cdexp made
cdexp add app01 "ebs://snap-0a1b2c3d4e5f60718?region=eu-west-1&profile=case42"   # or by hand
```

As on Azure, a volume is never read directly: `--snapshot` is required before anything is created,
snapshots Cloud Disk Explorer creates are tagged `CreatedBy=CloudDiskExplorer`, and only those can be
deleted. Credentials stay with the AWS CLI; Cloud Disk Explorer stores only the snapshot ID, region and
profile name. The caller needs `ebs:ListSnapshotBlocks` and `ebs:GetSnapshotBlock` (and EC2 describe
rights to list; `ec2:CreateSnapshot` to snapshot; KMS decrypt rights for encrypted snapshots).
`aws preserve` copies a snapshot, inside AWS, in the same account (the same or another region), checks the
copy against the source through the EBS direct APIs, optionally locks it in governance mode (never
compliance mode), and saves a chain-of-custody record on this computer. The copy is tagged
`CreatedBy=CloudDiskExplorer-preserve`, so `aws close --delete-snapshot` never deletes it. See
[cli.md](docs/user-guide/cli.md#aws-preserve).
Design notes: [docs/design/aws.md](docs/design/aws.md).

## Google Cloud snapshots

Google Cloud has **no API that reads snapshot data** (unlike Azure's SAS URLs and AWS's EBS direct APIs).
So, with `gcloud` signed in, `cdexp gcp open` makes a disk from the snapshot, attaches it **read-only**
to a small reader VM (e2-small, no external IP, no service account) that serves the raw disk by range
reads behind a random token, and reaches it through an
[IAP TCP tunnel](https://cloud.google.com/iap/docs/using-tcp-forwarding). The VM parses nothing.

```sh
cdexp gcp projects
cdexp gcp disks --project contoso-ir-prod                   # disks and snapshots, by VM
cdexp gcp open web-eu-1-boot-case42 --name web-eu-1 --project contoso-ir-prod   # about a minute
cdexp gcp open web-eu-1-boot --snapshot --name web-eu-1     # snapshot a disk first
cdexp gcp open web-eu-2-boot-case42 --name web-eu-2         # shares the running reader (about 30 s)
cdexp gcp open db-1-boot-case42 --name db-1 --spot --hours 2   # a cheaper Spot reader, deleted after 2 hours
cdexp gcp preserve web-eu-1 --to-project contoso-evidence --compare   # evidence copy, read and compared
cdexp gcp close web-eu-1                                    # delete the reader VM and its disk
cdexp gcp cleanup --yes                                     # disks left after a reader hit its time limit
```

The reader VM and its disk **cost money while they run**: close them when done. As a backstop, Google
deletes each reader VM after `--hours` (default 8), even with Cloud Disk Explorer closed; the disk made
from the snapshot stays (Google auto-deletes only disks attached read-write, and the reader's disk is
read-only), and `gcp open`, `gcp cleanup` and the GUI point it out. A reader already running in the zone
takes further snapshots as more read-only disks. `--spot` costs 60-91% less; Google may reclaim it at any
time (open it again: the local cache is kept per snapshot). Everything Cloud Disk
Explorer creates is labelled `created-by=clouddiskexplorer`, and `close` deletes only that (the snapshot
too with `--delete-snapshot`, when Cloud Disk Explorer took it); the firewall rule that admits IAP to the
reader's port goes with the last reader. From a home connection the tunnel ran at the link's full speed
(about 7 MiB/s; a direct connection was no faster).

`gcp preserve` makes a snapshot of an opened snapshot in an evidence project (through a temporary disk,
deleted afterwards: Google has no snapshot copy), checks Google's record of where it came from, and saves
a chain-of-custody record on this computer. `--sha256` and `--compare` read the copy (and the source)
through reader VMs and compare their SHA-256. Google has no snapshot lock: protect the copy with the
evidence project's permissions. See [cli.md](docs/user-guide/cli.md#gcp-preserve).
Design and measurements: [docs/design/gcp.md](docs/design/gcp.md).

## Optical disc images (ISO 9660, UDF)

ISO and UDF images read the same way as disks, from a blob SAS URL, any HTTPS URL that supports range
requests, or a local file: only the directories and files you open are fetched. Each directory tree the
image carries is its own volume, because the trees can disagree (a file left out of one, or named
differently in each):

```sh
cdexp info winsrv            # [0] udf ... [0:iso9660] iso9660 ...   (a Windows install ISO)
cdexp info ubuntu            # [iso] Rock Ridge, [iso:joliet], [iso:iso9660], plus the GPT partitions
cdexp ls ubuntu -v iso:joliet /
```

Raw CD images work too: a BIN or MDF on its own when it holds one data track (raw 2352/2448-byte
sectors, mode 1 or mode 2 form 1, recognized from the sector sync patterns), or with its CUE sheet or MDS
descriptor for multi-track discs, as `optical:DATA+DESCRIPTOR[#TRACK]`:

```sh
cdexp add game "optical:game.bin+game.cue"          # saved names, URLs (each blob its own SAS) or paths
cdexp add disc "optical:disc.mdf+disc.mds"
cdexp add clone "optical:disc.img+disc.ccd"           # CloneCD; a Nero .nrg opens on its own
```

Apple disk images (DMG) work the same way: the chunk tables are read from the end of the file and only
the compressed chunks a read touches are fetched and decompressed (raw, ADC, zlib, bzip2, LZFSE, LZMA).
Inside, HFS+ is read with libfshfs and APFS with dissect.apfs; each volume of an APFS container is its own
volume (`0:apfs0`, ...), also in a bare container with no partition map (a `dd` of a Mac's container disk).
Install with `uv pip install -e ".[apple]"` in your checkout. Reading one small file from
a 201 MiB compressed DMG over HTTP fetched 3.1 MiB. Sparse images (`.sparseimage`), sparse bundles (the
`.sparsebundle` folder, or its `Info.plist` path or URL; bands are fetched beside it) and segmented DMGs (`X.dmg` with
its `X.002.dmgpart` ... beside it) are read too. Parallels Desktop disks open from their `.hdd` bundle folder: plain, expanding and
split images, bundles made from a DMG, and their snapshots (`BUNDLE#{GUID}`, listed by `info`). A Mac's system and Data
volumes are also shown together as macOS shows them once booted (`1:apfs0+apfs4`): `/Users`, `/Applications` and the
other firmlinked folders hold the Data volume's files. Encrypted DMGs, sparse images and sparse bundles (AES-128 and
AES-256, as `hdiutil create -encryption` makes them) open once their password is saved with `cdexp unlock DISK -v
image`; each decrypted disk was checked byte for byte against macOS's own reading of the attached image. Encrypted
APFS volumes (FileVault) are listed with their password hint and open once their password or recovery key is saved
with `cdexp unlock DISK -v LABEL`. FileVault on a Mac with Apple silicon or a T2 chip (a virtual Mac's too) ties the
keys to the Mac's Secure Enclave: such a volume cannot be unlocked from its disk, and cdexp says so. APFS snapshots
(Time Machine's local snapshots, the sealed system volume's) are listed under their volume and open as `LABEL@snapN`,
oldest first, each as the volume was then (`cdexp diff` compares two); a FileVault volume's snapshots open with its
saved password. A Time Machine backup disk reads the same way, one snapshot per backup: `cdexp diff`
compares two backups from inside their own dated folders, and `--root-a`/`--root-b` compare a backup's Data folder
with the Mac's own volume, leaving out what Time Machine changes in every copy (its ACL and xattrs, times within 2
microseconds). Clones and sparse files read as macOS reads them. `cdexp collect` on a Mac's Data volume takes a macOS triage
set (unified logs, FSEvents, accounts, launchd and login items, TCC, KnowledgeC and Biome, quarantine events and each
download's source, browser and shell history), each path checked on macOS 27. `cdexp tcc` reads the privacy grants
(TCC.db: Full Disk Access, camera, microphone, Automation, ... with each grant's code requirement decoded); `cdexp unified-log` reads
the unified logs as `log show` prints them (macOS 27's LZBITMAP-compressed ones too); `cdexp fsevents` reads the
file-system change history in `/.fseventsd` (deleted files' names, renames, permission and xattr changes; flags
checked against Apple's own API); `cdexp persistence` lists launchd daemons and agents with what launchd and
Background Task Management recorded of each (disabled, allowed, last run), login items, the records of removed jobs,
and login hooks; `cdexp installs` gives the install history (updates, packages, App Store apps, security data)
with each package receipt, and with `--files` what each package installed (its bill of materials, read as Apple's
`lsbom` reads it), each file compared with the volume (and with `--check`, its checksum); `cdexp recent` lists each user's recent apps, documents, servers and folders and the
volumes the Finder sidebar remembers, each item's bookmark read without resolving it; `cdexp ds-store` reads the
Finder's `.DS_Store` files (names of items since deleted or moved, Trash put-back places, earlier records left in the
file); `cdexp grep` searches the contents of a volume's files in one job (text, bytes or regular
expressions); `cdexp yara` scans them with YARA rules (YARA-X; checked against classic yara); `cdexp spotlight` reads Spotlight's stores (each file's kind, dates, last use, use count and download source,
deleted files' too, with their paths, checked against the volume's own inodes); `cdexp quarantine`
gives each download's source (its quarantine and where-from attributes joined to the user's events); `cdexp
biome` reads Biome's streams (apps in focus, web usage, Safari visits, menu items, and every other stream decoded);
`cdexp system`, `accounts` and `network` read a Mac as they read Windows and Linux (version and build, setup and
install times; each account with its groups as `id` gives them and its creation and password times, never its hash;
network services, MAC addresses, DHCP leases and remembered Wi-Fi networks), checked against `sw_vers`, `dscl`, `id`, `networksetup` and `ipconfig`. Checked on a macOS 27 system disk (a virtual Mac): every file of its system volume matches macOS's
own reading.

Floppy images: raw dumps, ImageDisk (`.imd`) and Teledisk (`.td0`, 1.x and 2.x advanced compression included) files,
DOS 1.x floppies that have no BIOS parameter block, Atari ST disks (`.st`, `.msa`), Amiga disks and hard-disk files
(`.adf`, `.hdf`: OFS and FFS, RDB partitions) and Commodore 1541/1571/1581 disks (`.d64`, `.d71`, `.d81`; scratched
files listed as deleted); `info` reports sectors the imaging could not read or found
deleted or damaged.

Virtual hard disks: a fixed VHD is a raw disk with a footer; dynamic and differencing VHDs and every kind
of VHDX (fixed, dynamic, differencing; 512-byte or 4 KiB sectors) are read through their block allocation
tables, so only the blocks a read touches are fetched. A differencing disk's parent is found from the
relative path it records (a file beside it, or a blob beside it in the same container with the same SAS
query), by the file name its locators give beside the child (a chain copied flat into one folder), in folders
named with `parents:DIR[+DIR...]#CHILD`, or named with `chain:CHILD+PARENT[+GRANDPARENT...]`; a parent whose ID does not match the child is
refused. A VHDX not closed cleanly (copied while attached, or from a crashed host) has metadata writes in
its log: they are replayed in memory, as the specification requires, and the image is never written to.

```sh
cdexp info vm.vhdx                                    # parents beside it are found
cdexp add vm "chain:checkpoint.avhdx+vm.vhdx"         # or give the chain, child first
cdexp info shared.vhds                                # a Hyper-V VHD Set: the .avhdx it names, beside it
```

A Hyper-V VHD Set (`.vhds`, a guest cluster's shared disk) opens as the disk in the `.avhdx` it names, read like any
other; checked on sets Windows 11 made. Sets with checkpoints need cluster storage to make and have not been seen.

EnCase images (EWF-E01, `.E01`): the disk inside is read chunk by chunk, so only the chunks a read touches are
fetched. The other segment files (`.E02`, ...) are found beside the first, locally or at the same URL with the same
SAS query; each must carry the right segment number and, when recorded, the set's GUID. Every chunk is checked against its
Adler-32 as it is read, and a damaged chunk is an error, never different bytes. `info` and the GUI show the case
details, the stored MD5 and SHA-1, and the sectors the acquisition could not read; `check-image` reads every chunk
and compares the MD5 and SHA-1 with the stored ones (`--sample PERCENT` checks only a share of the chunks' checksums,
which verifies nothing as a whole; an interrupted sample continues with `--resume`). Checked on Nordvik et al.'s four published E01 images (20 GiB
in all): the MD5 and SHA-1 of each matched the stored ones. EnCase 7's EWF2 (`.Ex01`, `.Ex02`, ...) is read too:
compressed, stored and pattern-filled chunks, each checked as E01's are; checked on sets libewf 20260924 wrote, which
EnCase-written Ex01 files have not yet confirmed. EnCase's logical evidence files (`.L01`: chosen files, not a disk)
open as a volume of their files and folders, read from the segment set's media data where its ltree places each, and
`check-archive` compares each file with the MD5 and SHA-1 the ltree records; checked on two L01s EnCase 7.2.4.2 wrote
of an iPhone (Digital Corpora's 2012 National Gallery DC scenario): every one of 9,219 and 13,867 files the same as
libewf's `ewfexport` writes, every recorded MD5 matching. Not yet: EWF2 logical files (`.Lx01`) and encrypted or
BZip2-compressed Ex01, which are refused by name.

AFF images (`.aff`, afflib and `aimage`): the disk is read page by page, each page stored, zlib- or LZMA-compressed
or all zeros; `info` shows the acquisition and the stored MD5, SHA-1 and SHA-256, and `check-image` compares them.
Checked on Digital Corpora's NPS AFF images against the E01 copies beside them (identical). Encrypted AFF files are
refused by name; an AFD folder of AFF files is read as one image; AFM is not read.

AFF4 containers (AFF4 Standard v1.0, as Evimetry and pyaff4 write them): the disk is read through its map and image
streams (snappy, LZ4, zlib, DEFLATE or stored chunks; symbolic streams; a striped set from any of its files); `info`
shows the device, the acquisition and each stream's stored hashes, and `check-image` compares them. Checked on the
AFF4 Canonical Reference Images against pyaff4's reading of them (identical) and their stored hashes, pre-standard
(Evimetry 2.x) ones included. A logical AFF4 (AFF4-L: files) opens as a volume of its files and folders, with their
recorded times, and `check-archive` compares their recorded hashes and a hash-based image's SHA-512-named blocks;
checked on containers pyaff4 wrote. An encrypted AFF4 (AES-XTS, its key in a password key bag) opens with its
password (`cdexp unlock -v image`, or the GUI), the container inside read as any; a certificate's key bag is not read.
AD1, FTK Imager's logical image, opens as a volume of its files and folders (split sets of `.ad1`, `.ad2`, ...
included), with their recorded times, and `check-archive` compares each file with the MD5 and SHA-1 the image
records; an encrypted AD1 opens with its password or the private key of the certificate it was encrypted to (`cdexp
unlock -v image`, `--keyfile` for the key: PEM, DER or an unprotected .pfx); checked against FTK Imager 8.3's own
output: compressed and not, split, and encrypted with a password and to a certificate. The same AD encryption on
E01 and SMART images (FTK Imager's command line: `--outpass`, `--outcert`) is decrypted the same way, split sets
included, and SMART images (EWF-S01, `.s01`) are read; checked against FTK Imager 3.1.1's own. An E01 header's times
written by FTK Imager are UTC, not local time as EnCase writes them, and are shown so (checked on 3.1.1, 4.2.2.0
and 8.3.0.27); an AFF's acquisition time written by FTK Imager is the acquiring computer's local time, and is shown
so (checked on 4.2.2.0 and 8.3.0.27).

```sh
cdexp info case.E01                                   # the case details, and .E02 ... found beside it
cdexp check-image case.E01                            # every chunk checked; MD5 and SHA-1 against the stored ones
```

VMware VMDK sparse extents (monolithicSparse, as VMware Workstation and Fusion make them, and the compressed
streamOptimized of OVA/OVF exports) are read grain by grain, so a VM's disk inside other evidence can be browsed:
NGDC 2012 Tracy's 12 GiB `VM.vmdk`, read inside an E01 over HTTPS, opens to its Windows volumes and a shadow copy,
byte for byte as libvmdk reads it. A descriptor file whose extents are files beside it (monolithicFlat,
twoGbMaxExtentSparse and Flat) is read, extents opened by their file names beside it; a snapshot (delta) disk is
read over its parent chain, each parent found as a differencing VHD's is and checked by its CID: a missing or
different parent is refused, never read as zeros. Checked against qemu-img on disks it and qemu-io made (a 4.2 GiB
disk in three extents, a two-level snapshot chain). ESXi's snapshot extents are read too: a -delta.vmdk (COWD) and a
-sesparse.vmdk (SEsparse, every snapshot on VMFS 6), with grains written, left to the parent, zeroed and unmapped;
neither format is published, so they are checked against qemu-img's reading of disks made by hand. An SEsparse
snapshot whose journal is still to be replayed is refused, as qemu refuses it.

QEMU images (qcow2, versions 2 and 3): clusters stored, zero, and zlib- or zstd-compressed (zstd with Python 3.14
or the `zstandard` package), read through backing chains (a
qcow2 or raw backing file, found as a differencing VHD's parent is; a missing one is refused, never read as zeros);
the current state is read, or an internal snapshot (`snapshot:ID#IMAGE`; `info` lists them). Checked against qemu-img on images it and qemu-io made.
LUKS-encrypted images (qemu's `encrypt.format=luks`, aes-xts-plain64) are read with their password (`cdexp unlock
DISK -v image`, or the GUI's Image password, as for encrypted Apple images), checked against qemu-img's own
decryption; so are images in qcow's old AES encryption (qcow2 and version 1), which has no check of the password,
so a wrong one reads as noise and that is said. Extended L2 entries (subclusters) are read, and an image whose data is in an external file (`data_file=`), found by its name beside the image or in a `parents:` folder; without that file it is refused. QEMU's first qcow format (version
1) is read too, compressed clusters and backing files included, checked against qemu-img. VirtualBox VDI images (dynamic and fixed) are read too, checked against qemu-img, and VDI snapshots
(differencing images) through their parents, found by UUID beside them or above their Snapshots folder and checked,
identical to VirtualBox 7.2's own flattening of a two-level chain.

UDF is read by Cloud Disk Explorer's own reader (UDF 1.02-2.60: embedded, fragmented and sparse files,
deleted entries, metadata partitions, the virtual partitions of burned CD-R/DVD-R/BD-R discs, and the
sparable partitions of rewritable CD-RW/DVD-RW discs); ISO 9660, Joliet and Rock Ridge by
[pycdlib](https://github.com/clalancette/pycdlib). UDF named streams are read as alternate data streams, checked on
UDF 2.01 and 2.50 volumes Windows 11 wrote. Tested on the Ubuntu 24.04.5 server ISO (336
files against its `md5sum.txt`) and the Windows Server 2025 evaluation ISO, both read over HTTP from their
publishers; see [docs/design/optical-and-apple-images.md](docs/design/optical-and-apple-images.md).

## Archives (zip, tar, 7z, cab, RAR, WIM)

Archives open like disk images, from a blob, any HTTPS URL with range requests, or a local file: one
volume, `0`, holding the archive's file tree. Listing a zip or 7z reads only its file list at the end, a
cabinet's at the start; a tar or RAR is listed header by header. A member stored without compression is
read straight from its bytes; compressed ones are decompressed from the start of their stream (a 7z
"folder", which in a solid archive holds many files; a whole tar.gz, with decompressor states kept every
16 MiB so later reads restart close by; with `uv pip install -e ".[gzip]"` in your checkout, a .tar.gz or .gz of 32 MiB or
more keeps its seek points in the cache, so reopening it does not decompress it again).

```sh
cdexp ls triage.zip /                         # zip, Zip64, self-extracting
cdexp cat logs.tar.gz /var/log/auth.log       # tar plain or in gzip, bzip2 or xz; also .gz/.bz2/.xz files
cdexp stat loot.7z /docs/plan.xlsx            # compression, packed size, CRC-32, solid block, owner, ...
cdexp cp update.cab / -r -o out/               # cab: none, MSZIP, LZX; hashes in the manifest
cdexp check-archive triage.zip                # every member against its stored CRC-32 or checksums
```

Self-extracting 7z and RAR files (an archive appended to a program) are found inside the program, and split
sets (`X.001`, `X.z01`…`X.zip`, `X.part1.rar`, `X.rar`+`X.r00`) are read as one from their first part.
Encrypted zip (ZipCrypto, WinZip AES), 7z (AES-256) and RAR (RAR 3/4 and RAR 5 AES) members, and encrypted file
lists, are decrypted once the password (or several) is given with `cdexp unlock ARCHIVE -v 0 --password-file FILE` or the
GUI's Archive password dialog. Cabinet sets are joined like split archives. `.tar.zst`
and Zstandard members need Python 3.14 or `uv pip install -e ".[zstd]"` in your checkout. Decompressed here: zip
stored, deflate, bzip2, LZMA, xz and Zstandard; gzip, bzip2, xz and Zstandard around tar; 7z LZMA, LZMA2,
Deflate, BZip2 and Copy with the BCJ, ARM, ARM Thumb, PowerPC, SPARC, IA-64 and Delta filters; cab MSZIP and
LZX and Quantum (Quantum with a caution: checked on one small sample); RAR 5 and RAR 2.9-4.x compression (LZ, PPMd, filters), solid archives included. 7z BCJ2 and PPMd and a
few rarer methods are read through libarchive's `bsdtar` or 7-Zip when one is installed. RAR 1.5-2.6
compression and RAR 7 compression (a dictionary over 4 GiB) are read through RARLAB's `unrar` when it is installed:
bsdtar and 7-Zip refuse both (RAR 2.50 for DOS's own archive, checked 2026-12-06), and the refusal says to install
`unrar`. PKWARE strong encryption with AES (SecureZIP), the file list too, is decrypted with the password; its other ciphers and certificates are listed, not decrypted. Member names are kept as stored: `..` is shown as `\x2E\x2E`, never followed, and when one path
is stored twice the earlier copies are named `NAME;1`, `NAME;2`, ... Details:
[docs/design/archives.md](docs/design/archives.md).

A disk image inside an archive, or an archive inside a disk, opens with
`inner:SOURCE#[VOLUME:]PATH`: the file is found through the outer volume's index and read the way `cat`
reads it, then opened like any image (VHD, VHDX, DMG and a one-segment E01 unwrapped, archives browsed):

```sh
cdexp info "inner:evidence.zip#/images/web01.vhdx"
cdexp ls "inner:web01#1:/Users/bob/Downloads/loot.7z" /
```

To get an Azure SAS URL by hand:

```sh
az snapshot create -g RG -n evidence-snap --source DISK_ID --incremental true
az snapshot grant-access -g RG -n evidence-snap --access-level Read \
    --duration-in-seconds 14400 --query accessSAS -o tsv > disk.sas
```

## Install

Cloud Disk Explorer is not on PyPI. Install it from a copy of this repository, or from a numbered release (see below).

Cloud Disk Explorer supports Python 3.11 to 3.14. It does not support Python 3.15 at this time
([docs/platforms.md](docs/platforms.md)). If you can, use Python 3.12.12 or newer, or 3.13.6 or newer. The `tarfile` module
of these versions reads a damaged tar header correctly ([docs/platforms.md](docs/platforms.md)). The repository includes
the completed GUI. Node is necessary only to change the GUI ([frontend/README.md](frontend/README.md)).

```sh
git clone https://github.com/AtomicGaryBusey/CloudDiskExplorer.git && cd CloudDiskExplorer
python -m venv .venv
.venv/bin/pip install --only-binary :all: --require-hashes -r requirements.lock      # Windows: .venv\Scripts\pip
.venv/bin/pip install --no-deps -e .
```

These commands install the same versions that the tests of the stable builds use:

- The lock file gives one version of each package, and `pip` compares the SHA-256 of the package with the file.
- The commands also install the optional extras. `requirements-test.lock` adds the test tools.
- `pip` uses wheels only. Thus, it does not compile a package on your computer. If a platform has no wheel for a package,
  a marker tells `pip` not to install that package.
- The tests of each stable build do these same steps in a new virtual environment (the `install` step of `tools/ci.py`).
  We also did a test of `requirements-test.lock` on Windows 11 x64 and ARM64 (2026-12-02 and 03).

The `cdexp` command is then in `.venv/bin`. Activate the virtual environment, or type that path.

Then run `cdexp doctor`. It examines the Python build, the libraries, the extras, and the other programs that cdexp can use
(7-Zip, unrar, PhotoRec). For each missing item, it tells you what you cannot do. To see which extras have packages for
each platform, read [docs/platforms.md](docs/platforms.md).

### Without the lock files

Without the lock files, `pip` or `uv` installs the newest version of each dependency. The tests of the stable builds do not
use those versions. (`tools/ci.py` tries them and reports the result, but that result does not stop a stable build.)

```sh
uv venv                                   # or: python -m venv .venv
uv pip install -e .                       # or: .venv/bin/pip install -e .   (Windows: .venv\Scripts\pip)
uv pip install -e ".[aws,apple]"          # optional extras: aws, apple, yara, mail, zstd, gzip, postgres
```

### Tested platforms

We do tests of cdexp on macOS 27 (Apple silicon), Windows 11 (x64 and ARM64) and Ubuntu 24.04 (ARM64). On Ubuntu 24.04
(x86-64), one full test run was successful, for release 0.1.1. We did no tests on other types of Linux or on Windows 10.

On an Intel Mac, you cannot install with the lock files, because one library in them has no build for that computer. You can
install without the lock files. `pip` then uses an old version of that library, which its developers no longer correct. We
tried this with Intel code on an Apple silicon Mac, but not on an Intel Mac ([docs/platforms.md](docs/platforms.md)).

### Windows

cdexp supports Windows 11, x64 and ARM64. The test suite, the GUI and the Model Context Protocol (MCP) server run there.
[docs/platforms.md](docs/platforms.md) shows the differences, and what cdexp does about each one.

- **Install [NanaZip](https://github.com/M2Team/NanaZip) first:** use `winget install M2Team.NanaZip`, or the Microsoft
  Store. NanaZip is the 7-Zip to install on Windows. It puts `7z` on the PATH by itself, and it has a native ARM64 build.
  cdexp uses `7z` for the archive members that it cannot decode itself. The usual 7-Zip installs to
  `C:\Program Files\7-Zip` and does not add itself to the PATH. Thus, cdexp does not find it there.
- **Get the tools:** use `winget install --id Git.Git` and `winget install --id astral-sh.uv`. `uv` has a native ARM64
  build. As an alternative, use `python -m venv` and `pip` from Python. Then `uv` is not necessary.
- **Type the full path of the commands:** they are in `.venv\Scripts` (`.venv\Scripts\cdexp.exe`). On many computers, the
  default execution policy of PowerShell does not let `.venv\Scripts\Activate.ps1` run. You can change that policy with
  `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`. That is your decision.
- **Developer Mode is not necessary.** Without it, Windows does not let cdexp make symbolic links. The test suite then uses
  a junction as the linked folder, and does not do the tests for which a linked file is necessary. The number of these
  tests is different for each version of the suite, and each one shows the cause.
- **Run cdexp from PowerShell or cmd:** Git Bash changes some arguments, for example `/`, into a Windows path. Thus,
  `cdexp ls DISK /` shows "not found" there. If you must use Git Bash, set `MSYS_NO_PATHCONV=1`, or write the path with `//`
  at its start.
- **Long paths** are possible with the LongPathsEnabled setting of Windows off (the default) or on. We did tests with the
  two. cdexp opens paths of 240 UTF-16 units or more in their extended form (an emoji is two units). For a cache or configuration
  folder, it does this from 120 units.
- **Keep the cache, the configuration and case folders on NTFS.** FAT and exFAT keep no access lists. Thus, cdexp does
  not save private data there, and all users of the computer can read an export there.
- **Optional, for `cdexp carve`:** `winget install CGSecurity.TestDisk` puts `photorec_win` on the PATH, where cdexp finds
  it. As an alternative, give its path with `--photorec`.
- **Optional, for RAR 7 compression:** get "UnRAR for Windows" from RARLAB (`unrarw64.exe` from rarlab.com, a
  file that unpacks itself). Unpack it to a folder on the PATH. There is no winget package. The installer of WinRAR is not
  necessary.
- **The MCP server** (CloudDiskExplorer-MCP, a different repository) runs on Windows, x64 and ARM64, with cdexp 9e298b74 or
  newer. Its README tells you what is different there, and which version of cdexp is necessary.

### Windows 11 on ARM64

We do tests on this platform: the suite, the browser test of the GUI, and the MCP server. The computer is a Windows 11 Pro
ARM64 laptop (build 28000, 64 GB). These points are applicable only to this platform:

- **Do not use `uv venv` without `--python`:** it gives you the CPython that `uv` supplies, which is slower here (see the next point).
- **Python:** use the ARM64 build from python.org, and not the CPython of `uv`.
  `winget install --id Python.Python.3.13 --architecture arm64` installs it to
  `%LOCALAPPDATA%\Programs\Python\Python313-arm64\python.exe`. Then use `uv venv --python` with that path, or run that
  program with `-m venv .venv`.
  The build of `uv` calculates hashes about 3.4 to 3.8 times slower. Thus, each hash is slower, and it is slower to unlock a
  volume. The cause is its OpenSSL: SHA-256 125 against 423 MB/s, MD5 158 against 536, on a Surface Laptop Ultra. The time
  for the first part of the test suite was 1,813 s with it, and 1,032 s with the build from python.org (2026-12-03).
- **Extras:** four optional packages have no Windows ARM64 wheel. Because of the lock files and the markers of
  the extras, `uv pip install -e ".[aws,apple]"` installs only the other packages, and does not compile one:
  - `awscrt` gives credentials from `aws login`. Without it, you can use profiles, single sign-on (SSO) and the environment.
  - `lzfse` decodes LZFSE. Without it, LZFSE-compressed DMGs and APFS files are decoded in Python, about 200 times slower.
  - `indexed-gzip` gives saved gzip seek points.
  - `psycopg-binary` supplies a libpq. Without it, a libpq on the PATH is necessary for Postgres hash sets.
- **Programs that have x64 builds only:** PhotoRec and TestDisk, unrar from RARLAB, and the Chromium that Playwright
  installs for the browser test of the GUI. They run with the x64 emulation of Windows.
- **NanaZip** is native ARM64.

### Windows 11 on x64

We do the same tests on this platform, on a Windows 11 Pro x64 laptop (AMD Ryzen 9 7940HS, 32 GB). Each extra has an x64
wheel. Thus, you can use the commands above without a change. PhotoRec and TestDisk, unrar and the Chromium of the browser
test run without emulation.

- **Python:** here the CPython of `uv` is the better build, the opposite of ARM64. The x64 3.13 from python.org has
  OpenSSL 3.0. It reads a file of certificate authorities (CA) about 40 times slower (0.29 s against 7 ms with OpenSSL 3.5 of
  `uv`). It calculates hashes about 25% slower (PBKDF2-SHA256, a million rounds: 0.29 s against 0.22 s). We measured these
  times on 2026-12-03. cdexp reads the CA file only one time for each process, with each of the two builds.

## Usage

The install adds two commands: `CloudDiskExplorer` (with no arguments it opens the GUI) and `cdexp`,
a short alias used in the examples below. Anything saved by older versions (named `azvhd`) is moved
over automatically on first run.

For casework, install a numbered release: its tag and checksum file are signed, its lock file pins every
dependency by hash, and its notes say which validated functions changed since the last release
([docs/releasing.md](docs/releasing.md) says how to check one). On Windows on Arm the lock leaves out four optional packages that
have no wheel there, and what they add: `aws login` credentials, Apple's fast LZFSE decoder (LZFSE DMGs are then
decoded in Python, slower), saved gzip seek points and a bundled libpq ([docs/platforms.md](docs/platforms.md)).

```sh
cdexp add web01 "@disk.sas"               # save the URL under a short name (file mode 0600)
cdexp info web01                          # VHD footer, partitions, filesystems, written ranges
cdexp ls web01 /Windows/System32/config -l
cdexp find web01 "*.evtx"
cdexp tree web01 /Users -d 2
cdexp cat web01 /Windows/System32/drivers/etc/hosts
cdexp stat web01 /Users/alice/Downloads/invoice.pdf  # all timestamps, MFT reference, streams
cdexp cp web01 /Windows/System32/config -r -o ./case42   # files + cdexp-manifest.csv
cdexp collect web01 -o ./case42          # triage artifact set, chosen by filesystem (see --list)
cdexp collect mac -v 1:apfs4 -o ./case43  # macOS: unified logs, FSEvents, TCC, Biome, downloads' sources, ...
cdexp timeline web01 -o web01.body        # then: mactime -b web01.body
cdexp diff web01 web01 -a 3@vss1 -b 3     # what changed since the shadow copy (also: two snapshots)
cdexp diff mac tm -a 1:apfs4 -b 1:apfs0@snap3 --root-b /2026-10-20-165427.backup/Data
                                          # a Mac's Data volume against a Time Machine backup of it
cdexp pageranges web01
```

`-v LABEL` selects a volume (labels come from `info`). The default is the largest volume with a
recognized filesystem. Deleted NTFS entries are shown with an `x` flag, and entries whose parent
directory no longer exists are listed under `/$Orphan`.

Several entries can share a path (a deleted file and its live replacement, or orphans with the
same name). Commands then use the live entry and print a note listing the others. Any entry can
be addressed by its MFT segment or inode number as `@N` (for example, `cdexp stat web01 "@115912"`; the quotes are for PowerShell, which reads a bare `@...` as its own syntax).
NTFS alternate data streams are listed by `ls -l` and `stat`, and read with `cat PATH:STREAM`.

### Graphical browser

`cdexp gui` opens a local web app in the style of Azure Storage Explorer:
- an Explorer tree from Entra tenant and subscription down through resource groups, VMs, snapshots,
  storage accounts and blobs to volumes and folders, for the disks you added and (optionally)
  everything your `az login` can see;
- a sortable file grid with tabs;
- a Properties pane with every timestamp and the MFT reference;
- an Activities pane for index builds, exports and analyses;
- an Analyze menu with the command line's analyses, but for `carve` (check-volume, check-times, journal,
  logfile, index-slack, mlog, check-archive, timeline, collect, diff; check-disk from a disk's **Check disk…**, and
  check-image from **Check image…** on an EnCase image),
  whose results can be saved byte for byte as the CLI prints them, and an Azure view for `azure disks`,
  `open`, `renew`, `preserve` and `close` (AWS and Google Cloud views likewise, with `preserve`). Each view's
  list of disks, volumes and snapshots has a search box: what is typed is found anywhere in a name, in any case
  (on AWS, in the Name tag or the ID), the list narrows to those, and a search nothing matches says "No results
  found".

Most of what the command line does, the GUI does too; carving files (`cdexp carve`) is not in it yet. The
[parity table](docs/reference/gui-api.md#parity-with-the-command-line) lists each command, and `—` marks those that the GUI does not have.

It listens on 127.0.0.1 only and requires a per-session token, which reaches the browser through a
private launch file and never through the command line of a process. With `--no-browser` the link, with the token in it, is printed
in your terminal: treat it as a password while the GUI runs. It sends no CORS headers.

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
- **Timestamps:** all eight NTFS times to 100 ns, marked when whole seconds or milliseconds, with
  their pattern; `find --with truncated-times` for `SetFileTime`-style timestomping; and
  `check-times`, which cross-checks them against `$I30`, the change journal and `$LogFile` to catch
  direct MFT writes such as SetMace.
- **APFS timestamps** to the nanosecond, with each name's **date added** to its folder, which no API sets:
  a creation date forged with `touch -t` or Foundation stays earlier than it. `check-times` on APFS lists
  such files (leads: installers and archives also keep old times) and impossible orderings.
- **Transaction log:** `logfile` lists NTFS's `$LogFile` (LFS 1.1 and 2.0): each logged operation, the
  MFT record it acts on, and the names, times and attributes it writes, with each file's path as the log
  names it; on a volume taken while mounted, the newest records from the log's fast pages too.
- **Metadata Explorer never shows:** extended attributes (decoded, searchable with
  `find --with unusual-ea`, exported as `NAME[$EA]`), object and birth IDs, owners, hand-set 8.3
  names, TxF markers, and file slack (`cat --slack`).
- **ReFS 3.4 to 3.14** (Windows Server 2019, 2022, 2025) is read by Cloud Disk Explorer's own reader: files,
  folders, named streams (`file:stream`), hard links, sparse and block-cloned files, the four times, and the file
  ID Windows reports; checked file by file against what Windows itself saw. Deleted files are recovered from
  node slack and old copy-on-write pages (`index-slack --old-pages`), and `journal` and `mlog` read the change
  journal and the metadata log as timelines ([plan](docs/design/refs-plan.md)). **ReFS 1.2** (Windows Server
  2012 R2, Windows 8.1) is browsed too: files, folders, named streams, links, sparse files, times and IDs, checked
  against a volume Server 2012 R2 made; deleted files (node slack and `--old-pages`), the change journal
  and `check-volume` work on 1.2 too. ReFS 1.x has no metadata log (every block of a 1.2 volume is accounted for
  without one), so `mlog` is 3.x only; on 1.2 it says so and points to `journal`.
- **Windows Storage Spaces** (simple, mirror, and parity) are reassembled from their member disks, VHDs or VHDXs:
  `cdexp add db 'spaces:DATA1+DATA2#SpaceName'`. A mirror reads with a member missing, and `check-disk` reports
  where its copies differ. Parity spaces read in their rotating layout — single parity, dual parity, and dual parity
  with Local Reconstruction Codes (11+ columns) all share one round-robin law — reverse-engineered from Windows
  Server images and cross-checked against the woffko RE project and Microsoft's docs
  ([docs/forensics/storage-spaces-parity.md](docs/forensics/storage-spaces-parity.md)). Recent writes to a parity
  space stay in its hidden write-back cache, often across a clean shutdown, and are on no member's data extent.
  cdexp reads that cache's log (the `SPACELOG` format of Windows Server 2022 pools, worked out here; no public
  description exists) and lays it over the members. Checked against files Windows hashed, and on a 17-column image
  whose 194 MiB of cached data would otherwise read as zeros. The newer `SPCACHE` format of Windows 11 24H2 and later
  is read too, following woffko's description; checked against files Windows 11 hashed, whose volume is not even
  found without the cache. A parity space of any kind reads with one
  member missing: that column is rebuilt from parity and the space is labelled RECONSTRUCTED, since parity that is
  out of date gives wrong bytes there. Dual-parity and LRC spaces also read with two members missing, solved with
  their Reed-Solomon parity; three are refused. Thin parity spaces, and fixed ones Windows
  split over several extents, read too (the parity rotation restarts in each extent run), as do spaces whose columns
  a repair moved to another disk. Pools that keep their configuration on only some disks open from any member that
  has a copy; the newest copy is used, so a failed disk given with the others does not bring back the old layout.
  A member that was away while the space was written holds stale cells that nothing on disk marks:
  `check-disk` checks every stripe against its parity and lists those that do not match; with dual parity or LRC it
  also names the member whose cell does not fit, by decoding the Reed-Solomon parity.
- **Linux MD RAID** (mdadm: linear, RAID0/1/4/5/6/10) is assembled from its member disks, named the same way:
  `cdexp add db 'md:DISK1+DISK2+DISK3'` (`#name` picks one array if the members hold several). A RAID1 mirror
  assembles from a single member, and its listing shows the array and what is inside it. A stale member is left out.
  A RAID4/5/6 with a member missing, or a RAID6 with two, is read: the missing data is rebuilt from parity as Linux does. **SNIA DDF**
  arrays (the on-disk format of hardware RAID controllers) are named the same way. Read through `dissect.volume`'s
  MD and DDF readers, with cdexp's corrections. Checked on arrays Linux made under QEMU (`make-mdraid.sh`,
  `make-ddf.sh`). See [docs/forensics/volume-layer-coverage.md](docs/forensics/volume-layer-coverage.md).
- **ZFS pools** are read by cdexp's own reader, each dataset and snapshot a volume (`PART:zfsID`). A single disk or
  either side of a mirror reads alone; a RAID-Z pool's disks are named together, `cdexp add tank 'zpool:DISK1+DISK2+DISK3'`,
  and up to as many missing disks as the pool has parity are rebuilt (RAID-Z1, Z2 and Z3: three from P, Q and R);
  a dataset with native encryption opens with its passphrase (`cdexp unlock`, AES-GCM); a stripe of several disks is
  read the same way, and with one missing, its files that need it say so. Each block's checksum is checked before it
  is used: fletcher4, SHA-256, SHA-512/256, and the salted BLAKE3, Skein and Edon-R (cdexp's own Python of each:
  slow, so up to 32 MiB of them a pool; past that a block is read unverified, and said).
  Deduplicated datasets read as any other. dRAID pools read, up to their parity count of children missing, when an
  OpenZFS is installed where cdexp runs: the layout's permutation maps are OpenZFS's own (CDDL), so cdexp ships none
  and reads them from that OpenZFS's library or kernel module, each checked against its checksum (or a copy named by
  `CDEXP_ZFS_DRAID_MAPS`); without one a dRAID pool is named and refused. Checked on pools OpenZFS 2.2.2 made in a VM
  (`tests/fixtures/zfs`).
- **Windows dynamic disks** (LDM: simple, spanned, striped, mirrored and RAID-5 volumes, on MBR and GPT disks)
  are assembled from the group's disks, named the same way: `cdexp add db 'ldm:DISK1+DISK2'` (`#VOLUME` picks one
  volume when the disks hold several). A mirror reads from either disk alone; a RAID-5 one disk short is rebuilt
  from parity. A dynamic disk named alone lists the volumes it holds by itself (`LABEL:ldmN`), and describes its
  group's other volumes with the disks each one needs. Read by cdexp's own reader of the LDM database (`cdexp/ldm.py`), checked on disks Windows Server 2003 R2 and
  2008 R2 made.
- **LVM volume groups spanning several disks.** A single-PV VG on a partition is read automatically; one whose
  extents span physical volumes on different disks is assembled by naming them: `cdexp add db
  'vg:DISK1+DISK2#vgname/lvname'` (`#vg/lv` picks the logical volume; the one obvious volume is picked without it).
  A per-partition listing points an LV it cannot read alone at the `vg:` source. Striped, RAID,
  thin, snapshot and cached volumes are read as Linux reads them, by cdexp's own reader (compared with Linux 6.8).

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
| `aws-windows`, `aws-linux` | SSM Agent logs, **scripts run through Run Command** with their output, Session Manager transcripts, EC2Launch and EC2Config (Windows), user data, cloud-init and EC2 Instance Connect (Linux), CloudWatch agent, AWS CLI credentials |
| `gcp-windows`, `gcp-linux` | Guest agent configuration and state, accounts made from `ssh-keys` and OS Login (Linux), startup scripts and their output, OS Config, Ops Agent, gcloud credentials |

Windows volumes (NTFS, FAT, ReFS) default to `windows` and all three clouds' Windows sets; Linux volumes to `linux`
and all three clouds' Linux sets. Sources for every AWS and Google Cloud path:
[docs/forensics/aws-gcp-artifacts.md](docs/forensics/aws-gcp-artifacts.md).

### Hashes, seals and post-quantum cryptography

- Every copy (`cp`, `collect`, the cloud `preserve` commands) records each file's **SHA-256 and SHA-384** in its
  manifest, beside MD5 and SHA-1 (kept for the hash sets and tools that still use them); `check-image`, custody
  records, the case record and hash sets carry SHA-384 beside SHA-256.
- **`cdexp seal`** signs what cdexp wrote (a manifest, a custody record, the case record) with a **hybrid
  post-quantum signature**: ML-DSA-87 (FIPS 204) and Ed25519, both needed. `--seal` on `cp`, `collect`, the
  `preserve` commands and `case close` seals as it goes; `seal verify` needs no key and no network. A trusted
  timestamp (RFC 3161) is added only when you name a service; there is no default.
- **`cdexp crypto-inventory`** lists the cryptography a volume holds or uses (certificates, private key types, SSH,
  nginx and Apache TLS settings, disk encryption, Windows certificate stores), each item classed by what breaks it:
  broken now, quantum-vulnerable, post-quantum hybrid, post-quantum. TLS hellos in a capture name their
  post-quantum key-exchange groups (`pcap`).
- Releases from 0.1.1 are signed with ML-DSA-87 as well as Ed25519 ([docs/releasing.md](docs/releasing.md)).

See [docs/user-guide/cli.md](docs/user-guide/cli.md) (`seal`, `crypto-inventory`) and the designs in
[docs/design](docs/design).

### Detecting or blocking cdexp in your environment

For network administrators and security teams: [docs/detecting-cdexp.md](docs/detecting-cdexp.md) lists what cdexp leaves
on Windows, macOS and Linux, on the network, and in the logs of Azure, AWS and Google Cloud, with rules to find it and
controls to block it.

### Handling hostile evidence

Treat every disk image, snapshot and archive as hostile input. cdexp parses them in its own code and in the
libraries it uses, and a crafted image can target a parser.

- **Run cdexp in an isolated analysis environment:** a VM or a dedicated analysis machine, with no access to your
  production network or credentials beyond those it needs. cdexp reads evidence without changing it, but a
  vulnerability in a parser could still be exploited by an image built for that purpose.
- **Use least-privilege cloud credentials.** The cloud commands need to read snapshots and, for some of them, create
  disks or VMs in your account. Use a role limited to that.
- **Evidence given to an AI assistant can carry prompt injection.** Text in a file, a log or a file name can be
  written to direct an assistant that reads it. The cdexp MCP server marks everything it returns as evidence, not
  instructions. Still, review what an assistant proposes before you act on it, and don't let it act on an
  examiner's behalf without review.
- **Report a security problem privately,** as [SECURITY.md](SECURITY.md) describes, and not in a public issue.

What cdexp itself does with hostile input:

- File names from the disk are never printed raw: control characters are shown as `\xNN`, so a
  crafted name can't send escape sequences to your terminal.
- `cp` sanitizes every path component, never writes outside the output directory, and never
  overwrites a file. Colliding entries get a ` (deleted, ref N)` suffix. The manifest maps each
  original path to its output file.
- Malformed MFT records are skipped and counted, rather than aborting the index. The ext, XFS,
  NTFS, GPT, WOF and Storage Spaces parsing paths are fuzzed (see [docs/testing.md](docs/testing.md#fuzzing)).
- **Deduplicated files** (Windows Data Deduplication) are rebuilt from the volume's chunk store, every chunk checked
  against its SHA-512 digest, including files written to since they were optimized. For those, the chunk store's
  earlier version is read too (`cat --before-recall`, `NAME[before-recall]` in exports).
- A file whose contents can't be read correctly (cloud placeholder, corrupt WOF data, a damaged chunk store)
  is reported as an error and never extracted as zeros. Preallocated space (NTFS valid data length,
  XFS unwritten extents) reads as zeros, as the OS shows it, never as a deleted file's leftovers. EFS-encrypted files are exported as whole
  ciphertext blocks with their `$EFS` key blobs, and flagged in the manifest.

Any command also accepts a local image or archive path instead of a saved name.

## Live response: flushing registry hives (writes to the live system)

`tools/live/cdexp-flush-hives.ps1` flushes a running Windows system's registry hives to disk before it is imaged, so
the image's transaction logs hold the newest changes, and logs what it did. **It writes to the system it runs on**
(the hives' logs, `$LogFile`, `$UsnJrnl`): a deliberate live-response step only, never on a system that must be
preserved as found. Cloud Disk Explorer itself never writes to evidence. See
[docs/user-guide/live-response.md](docs/user-guide/live-response.md), which starts with the spoliation warning.

## Credits and acknowledgements

Cloud Disk Explorer stands on other people's work. Everything it depends on, or learned from, is
listed here.

### Code it runs on

| Project | What Cloud Disk Explorer uses it for | License |
|---|---|---|
| [dissect](https://github.com/fox-it/dissect) by Fox-IT ([docs](https://docs.dissect.tools)): `dissect.ntfs`, `dissect.extfs`, `dissect.xfs`, `dissect.fat`, `dissect.volume`, `dissect.fve`, `dissect.regf`, `dissect.eventlog`, `dissect.database`, `dissect.shellitem`, `dissect.ole`, `dissect.squashfs`, `dissect.btrfs`, `dissect.vmfs`, `dissect.ffs`, `dissect.qnxfs`, with [`dissect.cstruct`](https://github.com/fox-it/dissect.cstruct) and [`dissect.util`](https://github.com/fox-it/dissect.util) | Partition tables, LVM2, Linux MD RAID, Volume Shadow Copies, the NTFS, ext2/3/4, XFS, FAT, SquashFS, Btrfs, VMFS and UFS/FFS parsers, the QNX4 and QNX6 structures, BitLocker and LUKS, Windows registry hives, Windows event logs (EVTX), SQLite with its WAL and ESE databases (browser history), LNK files and shell items, OLE compound files (jump lists). The `*fix.py` modules patch dissect code in place to work around bugs that were reported upstream (below) | AGPL-3.0 (`cstruct`, `util`, `database`: Apache-2.0) |
| Lifted from [dissect.target](https://github.com/fox-it/dissect.target) by Fox-IT (`cdexp/shellitems.py`, the BagMRU walk and the customDestinations reader in `cdexp/shortcuts.py`, and ported into `cdexp/prefetch.py` and `cdexp/execution.py`; the commit is recorded in each) | Shell items (also those of `explorer`'s Open and Save dialog lists), shellbags, jump lists, Prefetch, Shimcache | AGPL-3.0 |
| [libyal libscca](https://github.com/libyal/libscca) documentation by Joachim Metz | The Prefetch format, which the ported parser was corrected against | Documentation |
| [libyal dtformats](https://github.com/libyal/dtformats) by Joachim Metz ("Jump lists format"); Eric Zimmerman's [AppIDs.txt](https://github.com/EricZimmerman/JumpList); Hexacorn's ["JumpLists file names and AppID calculator"](https://www.hexacorn.com/blog/2013/04/30/jumplists-file-names-and-appid-calculator/) (Adam) | The DestList layout; the names of common jump list AppIDs; the AppID's CRC-64 polynomial and folder normalization | Documentation; the AppID table |
| [libyal libevt](https://github.com/libyal/libevt) documentation by Joachim Metz ("Windows Event Log (EVT) format"); Microsoft's `EVENTLOGRECORD` documentation | The `.evt` layout `evtx` reads for Windows NT to XP (written from those descriptions, then checked against dissect.eventlog on the CFReDS Hacking Case's logs) | Documentation |
| [libyal libevtx](https://github.com/libyal/libevtx) documentation by Joachim Metz ("Windows XML Event Log (EVTX) format"); Microsoft's MS-EVEN6 | The templates, names and values of an `.evtx` record's binary XML (`binxml.py`), and the test logs' writer, checked against Windows' own `wevtutil` | Documentation |
| [libyal libmsiecf](https://github.com/libyal/libmsiecf) documentation by Joachim Metz ("MSIE Cache File (index.dat) format") | The `index.dat` record layout `browser-history` reads (written from what that documentation describes, then checked byte by byte against the CFReDS Hacking Case's files) | Documentation |
| Adobe's [PDF Reference](https://opensource.adobe.com/dc-acrobat-sdk-docs/pdfstandards/pdfreference1.7old.pdf) (the text ISO 32000-1 was made from) and its XMP specification | The document information dictionary, object streams, incremental updates and the XMP packet `doc-meta` reads from PDFs | Documentation |
| [poppler](https://poppler.freedesktop.org/)'s `pdfinfo` | The independent reader `doc-meta`'s PDF metadata was checked against (titles, authors, tools, dates and page counts of five PDFs) | Verification |
| Microsoft's [[MS-PST] Outlook Personal Folders (.pst) File Format](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/141923d5-15ab-4ef1-a524-6dce75aae546) | The heap-on-node, BTH and property context `mail` decodes from a store's unused space | Documentation |
| [The SQLite database file format](https://www.sqlite.org/fileformat2.html) (sqlite.org) | Pages, cells, records, serial types, the freelist and the write-ahead log's frames, which `sqlitecarve.py` reads without SQLite for `google-drive` | Documentation |
| [Forensics Wiki: Sticky Notes](https://forensics.wiki/sticky_notes) and SANS's "Digital Forensics: Stuck on Stickies" | The layout of StickyNotes.snt (a storage per note, streams 0 and 3, the Metafile naming the notes) and that a deleted note's text stays in the file, which `sticky-notes` reads | Documentation |
| [libyal libesedb](https://github.com/libyal/libesedb)'s `esedbtools/windows_search.c` by Joachim Metz (LGPL-3.0) | How Windows Search scrambles and compresses its indexed text (the XOR mask, the value types), which `search-index` reimplements | Documentation |
| Joachim Metz's ["Apple Unified Logging and Activity Tracing formats"](https://github.com/libyal/dtformats/blob/main/documentation/Apple%20Unified%20Logging%20and%20Activity%20Tracing%20formats.asciidoc) (libyal dtformats) and Mandiant's [macos-UnifiedLogs](https://github.com/mandiant/macos-UnifiedLogs) | The tracev3, timesync, uuidtext and dsc layouts and the log record fields `cdexp/unifiedlog.py` reads (written from them; no code copied), checked against `log show` on an archive macOS collected | Documentation (Mandiant's: Apache-2.0) |
| David Cowen's [FSEventsParser](https://github.com/dlcowen/FSEventsParser) and Yogesh Khatri's [mac_apt](https://github.com/ydkhatri/mac_apt) | The FSEvents page and record layouts (1SLD, 2SLD, 3SLD) `fsevents` reads (written from them; no code copied); the flag names were worked out again against Apple's FSEvents API on a macOS 27 VM | Documentation |
| Yogesh Khatri's [mac_apt](https://github.com/ydkhatri/mac_apt) (`plugins/airport_preferences.py`) | The key names of macOS's remembered Wi-Fi lists (`com.apple.wifi.known-networks.plist`, and the airport preferences' `KnownNetworks`, `PreferredOrder` and key formats) that `network` reads (written from it; no code copied). Checked on a real macOS 27.2.1 Mac, where two keys differ (research log 102) | MIT; used as documentation |
| Apple's open-source [cron](https://github.com/apple-oss-distributions/cron) (cron-52) and [system_cmds](https://github.com/apple-oss-distributions/system_cmds) (system_cmds-1042: `at`, `atrun`) | What crontab writes at a tab's top (the file installed, and when), the `# mail` line at writes, atrun clearing a started job's execute bit, the batch queues, `.SEQ`, `spool` and `tmp`, and the Background Task Management switch both obey, which `persistence` reads (research log 103; read for facts, no code copied) | Paul Vixie's notice (cron), BSD-2-Clause-FreeBSD (at, atrun); used as documentation |
| [osquery](https://github.com/osquery/osquery)'s `wifi` table (`osquery/tables/networking/darwin/wifi.mm`), WarpedWing's [MARS](https://github.com/WarpedWing/MARS) (`wifi_summary.py`), forensicxlab's [exhume_artefacts](https://github.com/forensicxlab/exhume_artefacts) (`src/parsers/macos/network.rs`) and ciretose-code's [WiFiCheck](https://github.com/ciretose-code/WiFiCheck) | Independent readers of the newer Wi-Fi list that agree with what the real-Mac check found: `Hidden` and a top-level `CaptiveProfile`, the private MAC address, the last disconnect, `UserPreferredNetworkNames` (a name and a time), `SeamlessSSIDList` (SSID bytes), `CollocatedGroup` (other networks' keys), and an access point's `DHCPServerID` (four bytes of IPv4) and `IPv4NetworkSignature` (written from them; no code copied) | Apache-2.0 or GPL-2.0 (osquery), Apache-2.0 (MARS), GPL-3.0 (exhume_artefacts), MIT (WiFiCheck); used as documentation |
| bolodev's [osxripper](https://github.com/bolodev/osxripper) (`plugins/osx/WifiMessageTracer.py`) and MARS | Where `com.apple.wifi.message-tracer.plist` is kept and its maps of joins, roams and failed joins by SSID, which `network` reads (written from them; no code copied). On macOS 27.2.1 the keys are written in another form, found on a real Mac (research log 102) | GPL-3.0 (osxripper); used as documentation |
| Apple's CoreWiFi framework (`CWFNetworkProfile`) | The names of the other keys a network record can hold, which `network` gives as the types it finds (`more`), never assumed. Only the key strings were taken, from decompiled copies of the framework that others published on GitHub. No code was read into cdexp | Key names only (facts) |
| The [Android Open Source Project](https://source.android.com)'s `BinaryXmlSerializer` and `BinaryXmlPullParser` (frameworks/base, `com.android.internal.util`) | The Android Binary XML (ABX) layout `cdexp/abx.py` reads Android 12 and later settings files in (written from those classes; no code copied), checked against files built to its layout and against a Pixel 7a's on Android 14 (Josh Hickman's image, below) | Apache-2.0; used as documentation |
| [ccl-segb](https://github.com/cclgroupltd/ccl-segb) by Alex Caithness (CCL Forensics) | The SEGB segment layouts (versions 1 and 2) `biome` reads macOS Biome streams from (written from that description; no code copied; version 2 checked on a macOS 27 VM's streams) | MIT; used as documentation |
| Alastair Houghton's [mac_alias](https://github.com/dmgbuild/mac_alias) and Sarah Edwards's [mac4n6](https://www.mac4n6.com/) research on shared file lists | The bookmark data layout and keys `cdexp/bookmark.py` reads (written from it; no code copied), and where the recent item lists are; checked against Foundation's reading of the same bookmarks on a macOS 27 VM | Documentation (mac_alias: MIT) |
| Yogesh Khatri's [spotlight_parser](https://github.com/ydkhatri/spotlight_parser) | The Spotlight store.db and dbStr map layouts, the item and value encodings `cdexp/spotlight.py` reads (written from it; no code copied); checked against the volume's own inodes on a macOS 27 VM | GPL-3.0; used as documentation |
| Wim Lewis's Mac::Finder::DSStore format notes, Mark Mentovai's [DS_Store file format](https://wiki.mozilla.org/DS_Store_File_Format) notes and the Kaitai Struct [ds_store](https://formats.kaitai.io/ds_store/) specification | The buddy allocator, record tree, record codes and value types `cdexp/dsstore.py` reads (written from them; no code copied); checked on a macOS 27 Mac's .DS_Store files by their own record counts | Documentation |
| Apple's `pkgutil` | The package receipts `installs` reads were checked against `pkgutil --pkg-info` | Verification |
| Apple's `lsbom`, `mkbom`, `cksum` and the bom(5) manual page | `cdexp/bom.py` reads bills of materials (no format document is published; written from the manual page and what lsbom prints of mkbom's output) and was checked against `lsbom` on 192 BOMs (1,132,681 paths); its checksums against `cksum` | Documentation; verification |
| Apple's `sfltool dumpbtm` and `launchctl print-disabled` | What `persistence` reads from Background Task Management stores and launchd's overrides was checked against them on a macOS 27 VM, and its type, flag and disposition names are theirs | Verification |
| Public research on TCC (the `auth_value` and `auth_reason` codes) and Apple's `csreq` tool | The meanings `tcc` gives a grant's access and reason (Apple documents neither), and the text form its code requirements are checked against | Documentation; verification |
| [libyal libpff](https://github.com/libyal/libpff)'s "Personal Folder File (PFF) format" by Joachim Metz | The layout of the OST version 36 (4 KiB pages and their footers, compressed blocks and their 24-byte footers, node B-tree entries) that `mail`'s unused-space scan reads | Documentation |
| Microsoft's [[MS-CFB] Compound File Binary File Format](https://learn.microsoft.com/en-us/openspecs/windows_protocols/MS-CFB/53989ce4-7b05-4f8d-829b-d08d6148375b) | The compound file structure (header, FAT, DIFAT, directory, mini stream) `doc-meta` reads itself where dissect.ole cannot open a file | Documentation |
| Microsoft's [[MS-OLEPS] Object Linking and Embedding Property Set Data Structures](https://learn.microsoft.com/en-us/openspecs/windows_protocols/MS-OLEPS/bf7aeae8-c47a-4939-9f45-700158dac3bc) | The SummaryInformation and DocumentSummaryInformation property sets `doc-meta` decodes | Documentation |
| Microsoft's [[MS-DOC] Word (.doc) Binary File Format](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-doc/ccd7b486-7881-484c-a137-51170af7cc22) | The FIB, the piece table and the special characters `doc-meta` reads a Word 97-2003 document's text by (`cdexp/wordtext.py`) | Documentation |
| Microsoft's [[MS-XLS] Excel Binary File Format (.xls) Structure](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-xls/cd03cb5f-ca02-4934-a391-bb674cb8aa06) and [[MS-PPT] PowerPoint (.ppt) Binary File Format](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-ppt/6be79dde-33c1-4c1b-8ccc-4b2301c08662) | The shared string table (SST and CONTINUE records) and the text atoms `doc-meta` reads an Excel or PowerPoint 97-2003 file's text by (`cdexp/officetext.py`) | Documentation |
| Microsoft's [KNOWNFOLDERID](https://learn.microsoft.com/windows/win32/shell/knownfolderid) documentation | The Windows 7 library GUIDs shell items name, and the folder GUIDs the AppIDs of programs are computed from | Documentation |
| Mozilla's message flags (`nsMsgMessageFlags`, Thunderbird's source) | The X-Mozilla-Status bit (0x0008, expunged) that marks a message deleted but not yet compacted out of an mbox | Documentation |
| The forensics wiki's ["Outlook express database (dbx)"](https://forensics.wiki/outlook_express_database_(dbx)) page; [libdbx](https://sourceforge.net/projects/ol2mbox/) (the ol2mbox project) | The `.dbx` signature and class IDs; the starting point for `cdexp/dbx.py`, whose layout was then read off the Hacking Case's files (libdbx's FILE-FORMAT notes were not read) | Documentation |
| [ExifRead](https://github.com/ianare/exif-py) by Gene Cash, Ianaré Sévi and contributors | EXIF and GPS from photos | BSD-3-Clause |
| [psycopg](https://www.psycopg.org) by Daniele Varrazzo and contributors (optional, `[postgres]`) | Hash sets kept in PostgreSQL (`hashsets import`); its tests run against the official [PostgreSQL](https://www.postgresql.org) Docker image | LGPL-3.0 (psycopg); PostgreSQL License |
| [cryptography](https://cryptography.io) (with [cffi](https://github.com/python-cffi/cffi) and [pycparser](https://github.com/eliben/pycparser)) | Native AES-XTS for BitLocker and LUKS (`cdexp/fastcrypto.py`), and AES for encrypted archives: zip (WinZip AES), 7z, RAR and SecureZIP (`cdexp/archive/crypto.py`) | Apache-2.0 or BSD-3-Clause |
| [PyCryptodome](https://www.pycryptodome.org) | AES used by `dissect.fve` | BSD-2-Clause and public domain |
| [Requests](https://requests.readthedocs.io), with [urllib3](https://github.com/urllib3/urllib3), [idna](https://github.com/kjd/idna), [charset-normalizer](https://github.com/jawah/charset_normalizer) and [certifi](https://github.com/certifi/python-certifi) | HTTP range reads from Azure | Apache-2.0, MIT, BSD-3-Clause, MIT, MPL-2.0 |
| [defusedxml](https://github.com/tiran/defusedxml) | Parsing Azure XML responses safely | PSF-2.0 |
| [React](https://react.dev), [Fluent UI React v9](https://github.com/microsoft/fluentui) and [Fluent UI System Icons](https://github.com/microsoft/fluentui-system-icons) by Microsoft | The GUI. These and about 100 smaller packages are bundled into `cdexp/gui/static`; their licenses and copyright notices are in [`cdexp/gui/static/THIRD_PARTY_NOTICES.txt`](cdexp/gui/static/THIRD_PARTY_NOTICES.txt) (generated by `npm run build`) | MIT (two Apache-2.0 and 0BSD helpers) |
| [Azure CLI](https://learn.microsoft.com/cli/azure/) | Optional: the `azure` commands and Key Vault unlock run `az` | MIT |
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) by Fox-IT | Optional (`[apple]`): APFS volumes inside DMGs and Mac disks (`cdexp/apple.py`) | AGPL-3.0 |
| [libfshfs](https://github.com/libyal/libfshfs) by Joachim Metz | Optional (`[apple]`): HFS+ volumes | LGPL-3.0 |
| [libpff](https://github.com/libyal/libpff) by Joachim Metz | Optional (`[mail]`): Outlook PST and OST files, read in a separate process | LGPL-3.0 |
| [YARA-X](https://github.com/VirusTotal/yara-x) by VirusTotal (Victor M. Alvarez and contributors) | Optional (`[yara]`): `cdexp yara`, YARA rules over a volume's files. Checked against [YARA](https://github.com/VirusTotal/yara) 4.2.3 (BSD-3-Clause), Debian's package, run in a container | BSD-3-Clause |
| [lzfse](https://pypi.org/project/lzfse/) (Python bindings of Apple's LZFSE, BSD-3-Clause) | Optional (`[apple]`): LZFSE-compressed DMG chunks | MIT |
| [pycdlib](https://github.com/clalancette/pycdlib) by Chris Lalancette | ISO 9660, Joliet and Rock Ridge trees of optical images (`cdexp/optical.py`); UDF is read by our own reader | LGPL-2.1 |
| Python's standard library: [zlib](https://zlib.net) by Jean-loup Gailly and Mark Adler, [bzip2](https://sourceware.org/bzip2/) by Julian Seward, [liblzma](https://tukaani.org/xz/) (XZ Utils) by Lasse Collin and the Tukaani project, and the `tarfile` module | Decompressing archive members (deflate, gzip, bzip2, LZMA, LZMA2, xz, and liblzma's branch and Delta filters) and parsing tar headers (`cdexp/archive/`) | zlib, bzip2-1.0.6, 0BSD (liblzma), PSF-2.0 |
| [indexed_gzip](https://github.com/pauldmccarthy/indexed_gzip) by Paul McCarthy, with zlib's zran | Optional (`[gzip]`): seek points of large gzip files saved in the cache, so a reopened .tar.gz is not decompressed again | zlib |
| [python-zstandard](https://github.com/indygreg/python-zstandard) by Gregory Szorc, with [Zstandard](https://facebook.github.io/zstd/) by Meta | Optional (`[zstd]`, before Python 3.14): Zstandard-compressed tars, files and archive members | BSD-3-Clause |
| [libarchive](https://www.libarchive.org)'s `bsdtar` by Tim Kientzle and contributors; [7-Zip](https://www.7-zip.org) by Igor Pavlov (on Windows through [NanaZip](https://github.com/M2Team/NanaZip), M2-Team's fork of it) | Optional, run as separate programs when installed: archive members in methods not decompressed here (7z BCJ2 and PPMd, and RAR methods `rardec.py` lacks; `cdexp/archive/external.py`) | BSD-2-Clause; LGPL-2.1 with the unRAR restriction |
| [RARLAB](https://www.rarlab.com)'s `unrar` by Alexander Roshal | Optional, run as a separate program when installed: RAR members in RAR 7 compression and RAR 1.5-2.6 compression, which the tools above refuse (`cdexp/archive/external.py`). None of its code is in cdexp | RARLAB's unrar licence (freeware) |
| [PhotoRec](https://www.cgsecurity.org/wiki/PhotoRec) (part of TestDisk) by **Christophe Grenier**, CGSecurity | Optional, run as a separate program when installed: `cdexp carve` carves pictures with it (NIST CFTT tested it on its graphic file carving images: "Test Results for Graphic File Carving Tool: PhotoRec 7.0-WIP", July 2014) | GPL-2.0-or-later |
| [Google Cloud CLI](https://cloud.google.com/sdk) | Optional: the `gcp` commands run `gcloud`, including its IAP tunnel | Apache-2.0 |
| [AWS SDK for Python (Boto3)](https://github.com/boto/boto3), with [botocore](https://github.com/boto/botocore), [s3transfer](https://github.com/boto/s3transfer), [AWS CRT](https://github.com/awslabs/aws-crt-python) and [jmespath](https://github.com/jmespath/jmespath.py) | Optional (`[aws]`): the `aws` commands and reading EBS snapshots through the EBS direct APIs | Apache-2.0 (jmespath: MIT) |

Build and test tools: [Vite](https://vite.dev), [TypeScript](https://www.typescriptlang.org),
[Hatch](https://hatch.pypa.io), [pytest](https://pytest.org), [uv](https://docs.astral.sh/uv/), and
the GitHub Actions [checkout](https://github.com/actions/checkout),
[setup-node](https://github.com/actions/setup-node) and [setup-uv](https://github.com/astral-sh/setup-uv).

### Formats and specifications

- VMware's "Virtual Disk Format 5.0" (the sparse extent header, grain directories and tables, and
  streamOptimized's markers and footer; `cdexp/vmdk.py`, written from it). **Joachim Metz**'s
  [libvmdk](https://github.com/libyal/libvmdk) (LGPL-3.0) was the reference reader the VMDK reader was checked
  against, used only in testing; **QEMU**'s `qemu-img` and `qemu-io` (GPL-2.0) made and read back the descriptor,
  extent and snapshot fixtures (`tests/fixtures/make-vmdk.sh`), run only to make them. ESXi's COWD and SEsparse
  extents have no published specification: their layouts were taken from **QEMU**'s `block/vmdk.c` (GPL-2.0), the
  only public reader, and written anew in Python; qemu-img reads the test disks as the reference.
- Packet captures (`cdexp/pcap.py`, written from them): the IETF OPSAWG drafts describing the pcap and pcapng file
  formats, and tcpdump.org's list of link-layer header types. Its fixture (`tests/fixtures/make-pcap.sh`) is loopback
  traffic from **dnsmasq**, **curl**, **Python**'s `http.server` and **OpenSSL**, captured by **tcpdump**, converted
  to pcapng by **Wireshark**'s `editcap`, and read by `tshark` for the reference counts (all GPL-2.0 or compatible
  licences), run only to make it.
- VirtualBox VDI images (`cdexp/vdi.py`): the VDI header layout as VirtualBox's open-source tree defines it, used
  as a description only; its fixtures are made by `qemu-img`.
- QEMU images (`cdexp/qcow.py`, written from it): QEMU's description of the qcow2 format (`docs/interop/qcow2.txt`
  in QEMU's source); the old AES encryption's key and IV as QEMU's `crypto/block-qcow.c` sets them. Its fixtures
  (`tests/fixtures/make-qcow.sh`, `make-qcow-aes.sh` and the others) are made and read back by QEMU's `qemu-img` and
  `qemu-io` (GPL-2.0), run only to make them.
- Microsoft's [MS-VHDX] Virtual Hard Disk v2 (VHDX) File Format, revision 8.0 (`cdexp/vhdx.py`, written
  from it) and the Virtual Hard Disk Image Format Specification 1.0 (dynamic and differencing VHDs,
  `cdexp/vhd.py`), both published by Microsoft for implementers.
- Apple's UDIF layout (koly trailer, blkx/mish chunk tables) as documented by libyal's libmodi
  ("Mac OS disk image formats") and Apple's `hdiutil(1)`; Apple Data Compression (ADC).
- AFF images (`cdexp/aff.py`, written from these): **Simson Garfinkel**'s description of the format ("AFF: A New
  Format for Storing Hard Drive Images", Communications of the ACM 49(2), 2006) and afflib's documentation of its
  segments. `tests/fixtures/ntfs1-gen0.aff` is Digital Corpora's (NPS's nps-2009-ntfs1 set, made by `aimage`).
- AFF4 images (`cdexp/aff4.py`, written from it): the **AFF4 Standard v1.0** (github.com/aff4/Standard; the AFF4
  project, after **Michael Cohen**, **Simson Garfinkel** and **Bradley Schatz**'s papers), with **pyaff4**
  (Apache-2.0) as a reference only, run in a container to read the reference images and to write the tests'
  containers (`tests/fixtures/make-aff4.py`, and the logical images of `tests/fixtures/make-aff4-logical.py`, whose
  layout, AFF4 Standard v1.1's FileImage, Folder and hash-based maps, was read from pyaff4's writer; and the encrypted
  ones of `tests/fixtures/make-aff4-encrypted.py`, v1.2's EncryptedStream and key bags, likewise); no code is taken
  from it.
- EnCase images (`cdexp/ewf.py`, written from it): **Joachim Metz**'s "Expert Witness Compression Format (EWF)"
  documentation in [libewf](https://github.com/libyal/libewf) (GFDL 1.3). The test images in `tests/fixtures/ewf/`
  were made with libewf's `ewfacquire` and checked with its `ewfverify` (LGPL-3.0), run only to make and check
  fixtures. EWF2 (`cdexp/ewf2.py`, written from it) the same way: Joachim Metz's "Expert Witness Compression Format 2
  (EWF2)" documentation, with libewf experimental 20260924 (built from its signed release tarball, in a container)
  writing the Ex01 fixtures (`tests/fixtures/make-ex01.sh`). L01 (`cdexp/l01.py`, written from the same EWF
  document's ltree section and its file entries category), checked against that libewf's `ewfexport -f files` and
  `ewfinfo -H` on Digital Corpora's L01s, run in the same container. **Rune Nordvik et al.**'s ReFS images (Mendeley Data, doi:10.17632/938fjzx8rc.1, CC BY 4.0), which are
  E01 files, were the reader's check against images made elsewhere; they are not in the repository.
- ECMA-130 (raw CD sectors: sync, header, EDC, P/Q parity); CDEmu libmirage's MDS notes (GPL, consulted only).
- ECMA-119 (ISO 9660), the Joliet specification, IEEE P1282 Rock Ridge / SUSP, ECMA-167 3rd edition and the
  OSTA UDF 2.60 specification (`cdexp/udf.py`, written from these).
- Archives (`cdexp/archive/`, written from these): PKWARE's [.ZIP Application Note](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
  6.3.10 and Info-ZIP's extra field notes; POSIX.1-2001 pax and the GNU tar format documentation (headers
  through Python's `tarfile`); `7zFormat.txt` from Igor Pavlov's LZMA SDK (public domain); Microsoft's
  [\[MS-CAB\]](https://learn.microsoft.com/openspecs/windows_protocols/ms-cab/) and the LZX description in
  [\[MS-PATCH\]](https://learn.microsoft.com/openspecs/windows_protocols/ms-patch/), with the frame and
  alignment rules as **libmspack** (Stuart Caie, LGPL-2.1) implements them (consulted only, no code taken);
  Quantum, which has no published specification, from **Matthew Russotto**'s research as libmspack's `qtmd.c`
  (Stuart Caie, LGPL-2.1) describes and implements it (consulted only, no code taken; `cdexp/archive/cab.py`);
  RARLAB's [RAR 5.0 archive format](https://www.rarlab.com/technote.htm) description and the RAR 4 layout as
  documented with RAR (headers).
- RAR decompression (`cdexp/archive/rardec.py`) is a Python port of **libarchive**'s RAR decoders
  (BSD-2-Clause): the RAR 5 reader by **Grzegorz Antoniak** and the RAR 2.9-4.x reader by **Tim Kientzle** and
  **Andres Mejia**, with their copyright and licence notices kept in the file; and of PPMd variant H as in
  libarchive's `archive_ppmd7.c` by **Igor Pavlov** (public domain), after **Dmitry Shkarin**'s PPMd var.H.
- Floppy containers (`cdexp/floppy.py`, written from these): Dave Dunfield's ImageDisk format description (shipped
  with ImageDisk) and his Teledisk notes; the LZHUF algorithm of **Haruyasu Yoshizaki and Haruhiko Okumura**
  (Teledisk 2.x advanced compression). The test images are written by **libdsk** (John Elliott, LGPL-2.0), run
  only to make fixtures.
- Amiga and Commodore disks (`cdexp/archive/retro.py`) follow the layouts documented in **Laurent Clevy**'s "The ADF
  disk format" FAQ and **Peter Schepers**' D64.TXT; the test images are made by **amitools**' xdftool (Christian
  Vogelgsang, GPL-2.0) and **VICE**'s c1541 (the VICE team, GPL-2.0), run only to make fixtures. Atari ST MSA
  files (`cdexp/floppy.py`) were checked against **Hatari**'s `hmsa` (the Hatari team, GPL-2.0-or-later), which
  also made the `atari.msa` fixture.
- Teledisk 1.x compression (LZW) follows the description in **Dan Gordon**'s
  [retrocompressor](https://github.com/dfgordon/retrocompressor) (MIT); its test files made by Teledisk 1.05 and
  2.15 are kept in `tests/fixtures/floppies/teledisk-real/` with that licence.
- PKWARE strong encryption follows PKWARE's APPNOTE (section 7) and, for the key derivation APPNOTE leaves
  undefined, **Igor Pavlov**'s 7-Zip (`ZipStrong.cpp`, read for the algorithm only) and Microsoft's CryptDeriveKey
  documentation. The SecureZIP test archives come from **Gildas Lormeau**'s [zip.js](https://github.com/gildas-lormeau/zip.js)
  (BSD-3-Clause), kept in `tests/fixtures/archives/securezip/` with its licence.
- RARLAB's **RAR 7.23** (trial version) made the encrypted RAR 5 volume sets and the RAR 7 compression sample in
  [tests/fixtures/archives/rar7/](tests/fixtures/archives/rar7/README.md), from data generated for the purpose;
  its `unrar` is their reference.
- **libarchive**'s test archives (BSD-2-Clause): 42 of them, and three RAR volume sets, are kept, unchanged, in
  [tests/fixtures/archives/libarchive/](tests/fixtures/archives/libarchive/README.md) to test the readers on
  RAR and LZX archives no free tool here can make. **libmspack**'s Quantum test cabinets (Stuart Caie,
  LGPL-2.1) are kept, unchanged, in [tests/fixtures/archives/libmspack/](tests/fixtures/archives/libmspack/README.md)
  with that licence.

- Recycle Bin records (`cdexp/recyclebin.py`): written from the files themselves, Windows XP's `INFO2` (the Hacking
  Case) and the `$I` files of Windows 7 (NGDC usb-0716) and Windows 11 (written for this), decoded by hand and
  checked against the items beside them and the moments of deletion.
- File types (`cdexp/filetype.py`, written from these): Microsoft's [MS-CFB] Compound File Binary format (OLE2 headers,
  FAT, DIFAT and directory entries), PKWARE's ZIP application note, ECMA-376 (Office Open XML package names) and the
  OASIS OpenDocument specification (its `mimetype` member), ISO/IEC 14496-12 (MP4 `ftyp` boxes), and each other
  format's published signature.
- systemd's journal files (`cdexp/systemdjournal.py`, written from it): systemd's
  [Journal File Format](https://systemd.io/JOURNAL_FILE_FORMAT/). Checked against its `journalctl`.
- XFS deleted files (`cdexp/xfsdeleted.py`, written from it): XFS Algorithms & Data Structures (the on-disk inode,
  the inode and free space B+trees, directory data blocks and their free regions). Its test image is made by
  xfsprogs (`mkfs.xfs`, `xfs_bmap`) and deleted from by Linux, in a Debian container
  (`tests/fixtures/make-xfs-deleted.sh`).
- XFS log (`cdexp/xfslog.py`, written from these): the Linux kernel's `xfs_log_format.h` and `xfs_log_recover.c`
  (GPL-2.0; read, not copied) and XFS Algorithms & Data Structures (the log). Checked against `xfs_logprint` from
  xfsprogs, on logs Linux wrote in a Debian container (`tests/fixtures/make-xfs-log.sh`; B+tree extent lists and
  attributes, against `xfs_bmap` and `getfattr` from attr, `tests/fixtures/make-xfs-log-forks.sh`; a version 4 volume and an external log, `tests/fixtures/make-xfs-log-older.sh`, its disk partitioned with sfdisk from util-linux).
- Volume metadata (`cdexp/volmeta.py`, written from these): Microsoft's FAT specification ("FAT: General Overview of
  On-Disk Format" 1.03) and exFAT file system specification; the Linux kernel's ext4 documentation ("Super Block");
  XFS Algorithms & Data Structures; Apple's Technical Note TN1150 (HFS Plus Volume Format) and the Apple File System
  Reference; ECMA-167 with OSTA UDF 2.60, and ECMA-119. Its test volumes are made by Apple's `newfs_msdos`,
  `newfs_exfat`, `newfs_udf` and `hdiutil`, by `mke2fs` from **Theodore Ts'o**'s e2fsprogs (GPL-2.0, as Android's
  platform-tools ship it) and by GNU **xorriso** (Thomas Schmitt, GPL-3.0-or-later), run only to make fixtures; the
  HFS+ and APFS UUIDs were checked against what macOS's `diskutil` reports.
- ReiserFS (`cdexp/reiserfs.py`, written from these): **Florian Buchholz**'s "The structure of the Reiser file
  system" and **Gerson Kurz**'s rfstool notes, with Linux's `fs/reiserfs` headers (GPL-2.0) as reference only.
- F2FS (`cdexp/f2fs.py`, written from these): the Linux kernel's F2FS documentation
  (`Documentation/filesystems/f2fs.rst`) and its on-disk structures (`include/linux/f2fs_fs.h`, GPL-2.0) as
  reference only; no code is taken from either. Its LZO and LZO-RLE decoder is written from the kernel's
  `Documentation/staging/lzo.rst`, and its fscrypt no-key names from `fs/crypto/fname.c` (GPL-2.0, as reference
  only).
- EROFS (`cdexp/erofs.py`, written from these): the Linux kernel's EROFS documentation
  (`Documentation/filesystems/erofs.rst`) and its on-disk structures (`fs/erofs/erofs_fs.h`, GPL-2.0) as reference
  only, and the LZ4 block format's published description (**Yann Collet**); no code is taken from them. LZMA and
  DEFLATE extents are decoded by Python's own `lzma` (liblzma, **Lasse Collin** and others) and `zlib` (**Jean-loup
  Gailly** and **Mark Adler**) modules.
- These readers' test images (`tests/fixtures/make-reiserfs.sh`, `make-f2fs.sh`, `make-erofs.sh`) are made by
  `mkreiserfs` from reiserfsprogs (**Hans Reiser** and Namesys, GPL-2.0), `mkfs.f2fs` from f2fs-tools (**Jaegeuk
  Kim** and Samsung, GPL-2.0) and `mkfs.erofs` from erofs-utils (**Gao Xiang** and others, GPL-2.0; 1.5 and, for
  `make-erofs-newer.sh`, 1.8), then written or read back by the Linux kernel (Debian 12's 6.1 build, and Debian 13's
  6.12 for the newer EROFS images) booted under **QEMU** (GPL-2.0) in a Debian container, all run only to make
  fixtures: none of their code is in Cloud Disk Explorer.
- **Microsoft**: the [VHD format](https://learn.microsoft.com/windows/win32/vstor/about-vhd) (fixed
  VHD footer), the Blob service [Get Page Ranges](https://learn.microsoft.com/rest/api/storageservices/get-page-ranges)
  API, Azure Disk Encryption for [Windows](https://learn.microsoft.com/azure/virtual-machines/windows/disk-encryption-overview)
  and [Linux](https://learn.microsoft.com/azure/virtual-machines/linux/disk-encryption-overview),
  [\[MS-XCA\] Xpress Compression Algorithm](https://learn.microsoft.com/en-us/openspecs/windows_protocols/MS-XCA/a8b7cb0a-92a6-4187-a23b-5e14273b96f8)
  (`cdexp/xpress.py`), the [exFAT specification](https://learn.microsoft.com/windows/win32/fileio/exfat-specification)
  (`cdexp/exfat.py`), the [WOF API](https://learn.microsoft.com/windows/win32/api/wofapi/), and
  [well-known security identifiers](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-identifiers).
- **[wimlib](https://wimlib.net)** by Eric Biggers: its LZX decompressor (`lzx_decompress.c`) and its
  description of the WOF chunk layout are what `cdexp/lzx.py` and `cdexp/wof.py` follow (and its description of
  LZMS what `cdexp/lzms.py` follows), together with
  the system-compression documentation of **[ntfs-3g](https://github.com/tuxera/ntfs-3g)**.
- **[The Sleuth Kit](https://www.sleuthkit.org)**: the [body file](https://wiki.sleuthkit.org/Body-file/)
  format written by `timeline`, for `mactime`.
- **IETF**: [RFC 9562](https://www.rfc-editor.org/rfc/rfc9562) (UUIDs: the time and node in NTFS object
  IDs) and [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339) (timestamps in the GUI API).
- **Windows Storage Spaces** has no public documentation; its on-disk layout was worked out for this
  project ([docs/findings/storage-spaces.md](docs/findings/storage-spaces.md),
  [docs/forensics/storage-spaces-parity.md](docs/forensics/storage-spaces-parity.md)). The parity layout was
  cross-checked against **woffko**'s [ms-storage-spaces-linux-project](https://github.com/woffko/ms-storage-spaces-linux-project)
  format notes (GPL-2.0-or-later; documentation only, no code used), and the reader of the newer write-back cache
  (`SPCACHE`) follows their description of it. The Server 2022 write-back cache's log matches the model of
  Microsoft's patent [US 9,507,733 B2](https://patents.google.com/patent/US9507733B2) (G. Lyakhovitskiy, K. Mehra,
  "Cache destaging for virtual storage devices"); its byte layout is this project's own work.

- ZFS: the on-disk format as **OpenZFS**'s headers and comments lay it out (`vdev_impl.h`, `uberblock_impl.h`,
  `zio_checksum.h`, `nvpair.c`'s XDR encoding, `vdev_raidz.c`'s parity, `zio_crypt.c`'s encryption, CDDL-1.0) and
  Sun Microsystems' "ZFS On-Disk Specification" (2006). No code is taken from them: `cdexp/zfs` is written from
  them and checked against pools OpenZFS made. Its checksums are written from their own specifications: FIPS 180-4
  (SHA-256, SHA-512/256), the BLAKE3 paper and reference implementation (**Jack O'Connor, Jean-Philippe Aumasson,
  Samuel Neves, Zooko Wilcox-O'Hearn**), Skein 1.3 (**Niels Ferguson, Stefan Lucks, Bruce Schneier** and others) and
  Edon-R (**Danilo Gligoroski** and others), as OpenZFS 2.2.2 runs them.
- Post-quantum and integrity: NIST's FIPS 204 (ML-DSA, the seal's and releases' signature) through
  [cryptography](https://cryptography.io); RFC 8032 (Ed25519); RFC 3161 (trusted timestamps) and RFC 5652
  (CMS, the token's signature), read by `cdexp/tsp.py`; RFC 5280 (certificates); RFC 7914 (scrypt). `crypto-inventory`'s classes follow NIST's FIPS 203,
  204 and 205 and NIST IR 8547's transition; the TLS hello reader follows RFC 8446 (TLS 1.3), RFC 8701 (GREASE) and
  IANA's TLS Supported Groups registry for the hybrid groups such as X25519MLKEM768.

### Research, prior art and inspiration

- **ReFS**: **Baptiste Bonnet**'s [forefst](https://github.com/xbqt/forefst) documentation (GPL-3.0-or-later;
  its structure notes are what `cdexp/refs/` was written from, no code taken); **Paul Prade, Tobias Groß and
  Andreas Dewald**, [Forensic Analysis of the Resilient File System (ReFS) Version 3.4](https://doi.org/10.1016/j.fsidi.2020.300915)
  (DFRWS EU 2020); **Rune Nordvik, Henry Georges, Fergus Toolan and Stefan Axelsson**,
  [Reverse engineering of ReFS](https://doi.org/10.1016/j.diin.2019.07.004) (Digital Investigation, 2019);
  **Seonho Lee et al.**, [Forensic analysis of ReFS journaling](https://doi.org/10.1016/j.fsidi.2021.301136)
  (DFRWS APAC 2021); Erik Larsson's [refsprogs](https://github.com/unsound/refsprogs) and Joachim Metz's
  [libfsrefs](https://github.com/libyal/libfsrefs) as references; libfsrefs' ReFS format document (GFDL) named most
  ReFS 1.x structures the 1.x reader (`cdexp/refs/v1.py`) reads. For ReFS 1.x, much was published before us:
  **Willi Ballenthin**'s 2012-2013 notes (the first public 1.x analysis) and sample images, on which the 1.x reader
  was checked against ReFS 1.1; **Paul K. Green**'s 2013 Staffordshire report; **Henry Georges**, *Resilient
  Filesystem* (MSc thesis, NTNU, 2018); and the 1.2 half of Nordvik et al. (2019), which gives the node layout,
  data runs, allocators, the volume information's creation and last-mount times, and deleted-file traces. Also
  Microsoft's [MS-FSA]/[MS-FSCC] notes on ReFS file IDs, Konstantin Germanov's ReFS.bt 010 Editor template, and,
  for the 2014-2015 preview format 2.0, the *Windows ReFS versions* tables (0xbadfca11, XenoPanther) and Didier
  Van Hoye's 2016 post. What each source covers, and what we corrected after reading them:
  [findings/refs-1x-2x-prior-work.md](docs/findings/refs-1x-2x-prior-work.md).

- **[paulmey/inspect-azure-vhd](https://github.com/paulmey/inspect-azure-vhd)** (ext only) and
  **[libguestfs](https://libguestfs.org)** with **[nbdkit](https://gitlab.com/nbdkit/nbdkit)** are the
  prior art we found ([research log §1](docs/research-log.md#1-the-premise)).
- **Michael Galhuber and Robert Luh**, [Time for Truth: Forensic Analysis of NTFS Timestamps](https://doi.org/10.1145/3465481.3470016)
  (ARES 2021) and its supplements: the eight-timestamp pattern notation and the rules of normal
  operations and forgery tools that `stat` and [findings/ntfs-timestamps-on-real-systems.md](docs/findings/ntfs-timestamps-on-real-systems.md)
  build on.
- **Amazon Web Services**, **Google** and the **cloud-init** project: their documentation and the source code of
  [amazon-ssm-agent](https://github.com/aws/amazon-ssm-agent), [guest-agent](https://github.com/GoogleCloudPlatform/guest-agent),
  [google-guest-agent](https://github.com/GoogleCloudPlatform/google-guest-agent), [osconfig](https://github.com/GoogleCloudPlatform/osconfig)
  and their other agents are where the `aws-*` and `gcp-*` artifact paths come from; each is cited in
  [forensics/aws-gcp-artifacts.md](docs/forensics/aws-gcp-artifacts.md). No code is copied.
- **SEC Consult**, [Pentester's Windows NTFS tricks collection](https://sec-consult.com/blog/detail/pentesters-windows-ntfs-tricks-collection/):
  the NTFS tricks tested in `tests/test_ntfs_tricks.py`.
- **Thakur Ashutosh**, [Mastering NTFS Forensics: A Comprehensive Guide for Practitioners](https://medium.com/@ashutoshthakurofficial/mastering-ntfs-forensics-a-comprehensive-guide-for-practitioners-1236618f0d49)
  (Medium, 2025): reviewed for coverage gaps ([coverage reviews](docs/forensics/coverage-reviews.md)).
- **MFTparser**, [$MFTMirr (MFT Mirror): What It Holds and When NTFS Uses It](https://www.mftparser.com/en/blog/mftmirr)
  (2026): prompted the mirror comparison and the recovery through the mirror (our measurements
  differ on the mirror's size and location; see [the edge-case catalog](docs/forensics/ntfs-edge-cases.md)).
- **Cheong Kai Wee**, [Analysis of hidden data in the NTFS file system](https://www.forensicfocus.com/articles/analysis-of-hidden-data-in-the-ntfs-file-system/)
  (Edith Cowan University, 2006; Forensic Focus): reviewed for coverage gaps ([coverage reviews](docs/forensics/coverage-reviews.md)).
- **[ntfstool](https://github.com/thewhiteninja/ntfstool)** by thewhiteninja (MIT): `journal --rules`
  reads its `usn.analyze` rule format, and its USN and `$LogFile` code was a reference when we checked
  ours ([coverage reviews](docs/forensics/coverage-reviews.md)). No code is copied; the built-in rules are our own.
- **Willi Ballenthin**, [INDXParse](https://github.com/williballenthin/INDXParse) (Apache-2.0): the
  established tool for recovering `$I30` slack entries, which `index-slack` does in its own way.
- **Microsoft**, [USN_RECORD_V2](https://learn.microsoft.com/windows/win32/api/winioctl/ns-winioctl-usn_record_v2),
  [V3](https://learn.microsoft.com/windows/win32/api/winioctl/ns-winioctl-usn_record_v3) and
  [V4](https://learn.microsoft.com/windows/win32/api/winioctl/ns-winioctl-usn_record_v4): the change
  journal records and reason flags `journal` decodes.
- **[Undocumented Functions of NTDLL](http://undocumented.ntinternals.net)**
  ([mirror](https://undocumented-ntinternals.github.io)), documented by Tomasz Nowak, Bo Branten and
  the ReactOS project: the native API calls whose effects `tests/test_ntfs_meta.py` checks.
- **[KAPE](https://github.com/EricZimmerman/KapeFiles)** targets by Eric Zimmerman (Kroll): the model
  for `collect`'s artifact sets. The patterns were written for this project; no target files were copied.
- **Azure Storage Explorer**: the GUI follows its layout and feel. Its source isn't public; no code or
  assets from it are used.
- Public malware research on data hidden in NTFS extended attributes (Regin, ZeroAccess) motivated
  the EA checks.

### Upstream reports

Bugs found while building this were reported as Issues and fixes submitted via PR to the projects we depend on:

| Repo | Issue | PR | Bug | Cross-Check |
|---|---|---|---|---|
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) | [#9](https://github.com/fox-it/dissect.apfs/issues/9) | [#14](https://github.com/fox-it/dissect.apfs/pull/14) | A sparse file's holes read as container block 0 (the superblock) instead of zeros. Fix: an extent at physical block 0 reads as zeros | macOS's own reading of an APFS image `hdiutil` made (the hole reads as zeros there); reproduced on `main` |
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) | [#10](https://github.com/fox-it/dissect.apfs/issues/10) | — | `INode.size` takes the size from a `com.apple.decmpfs` attribute even when the file is not marked `UF_COMPRESSED`, so size and contents disagree | macOS's flags and size (`ls -lO`, `stat`) for a file on an image it wrote; reproduced on `main` |
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) | [#11](https://github.com/fox-it/dissect.apfs/issues/11) | — | Hardening: keybags and extended attributes are read as whole as the image declares | Measured on images macOS 27 wrote (an encrypted volume from `diskutil`; a file with 100,000 attributes) |
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) | [#12](https://github.com/fox-it/dissect.apfs/issues/12) | [#13](https://github.com/fox-it/dissect.apfs/pull/13) | `BTree._node_search` raises `UnboundLocalError` on a node with no keys (an empty tree's root). Fix: such a node finds nothing | The code path, with a unit test; security review in [`docs/upstream/security-reviews/`](docs/upstream/security-reviews/) |
| [dissect.cstruct](https://github.com/fox-it/dissect.cstruct) | [#173](https://github.com/fox-it/dissect.cstruct/issues/173) | — | A `wchar` string holding a lone UTF-16 surrogate raises `UnicodeDecodeError`, so an NTFS record whose name holds one cannot be read at all | NTFS names as Windows stores them (it does not check surrogate pairs); a test volume (`tests/fixtures/make-emoji.sh`); reproduced on `main` **Fixed upstream** by [#178](https://github.com/fox-it/dissect.cstruct/pull/178) (merged 2026-11-04; not released after 4.7): main reads the name, checked 2026-11-22; `names.patch_wchar` stays until a release has it |
| [dissect.evidence](https://github.com/fox-it/dissect.evidence) | [#62](https://github.com/fox-it/dissect.evidence/issues/62) | — | AD1: an empty file cannot be read (no chunk table; offset 0 is parsed as one) | Images FTK Imager 3.1.1.8, 4.2.2.0 and 8.3.0.27 made of a folder of known files, and the MD5 and SHA-1 they record |
| [dissect.evidence](https://github.com/fox-it/dissect.evidence) | [#63](https://github.com/fox-it/dissect.evidence/issues/63) | [#64](https://github.com/fox-it/dissect.evidence/pull/64) | EWF: a stored chunk's Adler-32 is cut off unread, so a damaged chunk returns changed bytes with no error; chunks inflate with no limit | Images libewf's `ewfacquire` wrote, with the Adler-32 it stores after each chunk; reproduced on `main` after the EWF rewrite |
| [dissect.fat](https://github.com/fox-it/dissect.fat) | [#44](https://github.com/fox-it/dissect.fat/issues/44) | — | 8.3 names ignore the `DIR_NTRes` lower-case bits: `agent.log` lists as `AGENT.LOG` | How Windows, macOS and Linux show such names; images macOS wrote; reproduced on `main` |
| [dissect.fve](https://github.com/fox-it/dissect.fve) | [#30](https://github.com/fox-it/dissect.fve/issues/30) | — | BitLocker Encrypt-On-Write: some sectors get the wrong condition (encrypted or plaintext), so plaintext is decrypted or ciphertext is not (`_iter_bitmap`, `_iter_run_state`) | The OS disk of an Azure VM (Windows Server 2022) with Azure Disk Encryption: EOW with 2 MiB chunks |
| [dissect.ntfs](https://github.com/fox-it/dissect.ntfs) | [#59](https://github.com/fox-it/dissect.ntfs/issues/59) (evidence added) | — | `ValidDataLength` is not used, so bytes past a file's valid data length read as stale data instead of zeros | The issue (filed by another contributor) cites **Joachim Metz**'s [libfsntfs NTFS documentation](https://github.com/libyal/libfsntfs); our evidence added real volumes where it matters |
| [dissect.ntfs](https://github.com/fox-it/dissect.ntfs) | [#60](https://github.com/fox-it/dissect.ntfs/issues/60) | — | A resident attribute in the last 72 bytes of an MFT record is not found | A volume ntfs-3g wrote (a file with 1,101 hard links, its `$DATA` at offset 960 of the record) |
| [dissect.target](https://github.com/fox-it/dissect.target) | [#1944](https://github.com/fox-it/dissect.target/issues/1944) | — | Prefetch: run count and last run time read from the wrong offsets (Windows XP's in 1601; Windows 10's run count); version 26 not mapped | **Joachim Metz**'s [libscca](https://github.com/libyal/libscca) documentation; the CFReDS Hacking Case (81 of 81 XP files) and the Africa DFIR 2021 Windows 10 image |
| [dissect.util](https://github.com/fox-it/dissect.util) | [#144](https://github.com/fox-it/dissect.util/issues/144) | — | `lzxpress_huffman.decompress` does not decode the last symbols, so the output is short with no error | Files Windows Server 2022 compressed with WOF (Windows Overlay Filter) on an Azure VM, against the original files' SHA-256 **Fixed upstream** by [#154](https://github.com/fox-it/dissect.util/pull/154) (merged 2026-10-28; not released after 3.24): main decodes the chunk in full, with or without the size, checked 2026-11-22 (input cut short raises `TypeError`, not `EOFError`); `xpress.py` stays until a release has it |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#67](https://github.com/fox-it/dissect.volume/issues/67) | — | VSS: `Store.previous_bitmap` reads offset 0 when a store has no previous bitmap, so the first shadow copy cannot be read | A data disk of an Azure VM (Windows Server 2022): 21 files unchanged since the shadow copy, read through it, against the live volume's |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#68](https://github.com/fox-it/dissect.volume/issues/68) | — | VSS: `BlockList` stops at the first empty entry, so a shadow copy shows current data for most changed blocks | **Joachim Metz**'s [libvshadow](https://github.com/libyal/libvshadow) 20260714 (LGPL-3.0) and its VSS format documentation, a reference reader in testing only: with #68 to #70 fixed, 2,280 blocks from all 18 shadow copies of the NPS 2011 Drug Traffic image were identical |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#69](https://github.com/fox-it/dissect.volume/issues/69) | — | VSS: the bitmap test in `Store.read_block` is inverted, so blocks in use read as zeros | As #68 |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#70](https://github.com/fox-it/dissect.volume/issues/70) | — | VSS: `BlockMap.add` puts a descriptor that a forwarder points to under the wrong block | As #68 |
| [dissect.xfs](https://github.com/fox-it/dissect.xfs) | [#55](https://github.com/fox-it/dissect.xfs/issues/55) | — | Unwritten extents (`fallocate`) give stale disk data, not zeros (`INode.dataruns`) | Linux's own reading of the files (their hashes after `fallocate`) |
| [dissect.xfs](https://github.com/fox-it/dissect.xfs) | [#56](https://github.com/fox-it/dissect.xfs/issues/56) | [#57](https://github.com/fox-it/dissect.xfs/pull/57) | Directory blocks larger than file system blocks (`mkfs.xfs -n size=16384`, Amazon Linux 2023) list empty or lose names | Images `mkfs.xfs` (xfsprogs) made; an Amazon Linux 2023 root disk: 22,042 entries through dissect alone, 50,977 read at the real directory block size; reproduced on `main` |
| [libfshfs](https://github.com/libyal/libfshfs) | [#16](https://github.com/libyal/libfshfs/issues/16) | — | A resource fork past its eighth extent reads the data fork's bytes from there on | macOS 27's own HFS+ driver, through `..namedfork/rsrc`, on an image it wrote |
| [libfshfs](https://github.com/libyal/libfshfs) | [#17](https://github.com/libyal/libfshfs/issues/17) | — | A `com.apple.decmpfs` attribute is treated as compression without the `UF_COMPRESSED` flag: an empty file reads as the attribute's payload, a normal one cannot be read | macOS 27's flags, sizes and contents for the same files |
| [ntfstool](https://github.com/thewhiteninja/ntfstool) | [#37](https://github.com/thewhiteninja/ntfstool/issues/37) | — | `usn.analyze` rules match file names case-sensitively, so the default mimikatz rule misses Windows' Prefetch file (`MIMIKATZ.EXE-....pf`) | Windows' Prefetch file names; the source on `master` |
| [regipy](https://github.com/mkorman90/regipy) | [#355](https://github.com/mkorman90/regipy/issues/355) | — | Recovery: a DIRT (old format) log is read from offset 1024 and applied to a clean hive, which corrupts it | **Maxim Suhanov**'s [Windows registry file format specification](https://github.com/msuhanov/regf); the NPS 2011 Drug Traffic SYSTEM hive and the CFReDS Hacking Case |
| [regipy](https://github.com/mkorman90/regipy) | [#356](https://github.com/mkorman90/regipy/issues/356) | — | Recovery: HvLE entries that do not continue the hive's sequence are applied after a warning, rolling the hive back | The Magnet Virtual Summit 2023 image's SYSTEM hive: every key's newest last-write time in the hive and in its logs |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#73](https://github.com/fox-it/dissect.volume/issues/73) | — | An Apple partition map is read in 512-byte blocks whatever its driver descriptor gives: on 4096-byte blocks (an iPod) the HFS+ volume is lost | `cdexp/partfix.py` (NPS 2009 iPod160) |
| [dissect.regf](https://github.com/fox-it/dissect.regf) | [#42](https://github.com/fox-it/dissect.regf/issues/42) | — | A listed subkey cannot be opened by name: `hashname` upper-cases with `str.upper()` (`ß` to `SS`), so a key named `Straße` in an `lh` list is not found; a wrong `lf` hint or `lh` hash hides the key from lookups; `li` lists compare case-sensitively. Fix staged for the hash: each character upper-cased on its own | Windows 11 (build 26200): a hive it wrote (the hash it stored for `Straße` is that of `STRAßE`), and `reg query` opening a key whose `lf` hint was changed; reproduced on `main` |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#74](https://github.com/fox-it/dissect.volume/issues/74) | — | GPT entry count and size used as given: size 0 with a count of 2^32-1 reads one entry four billion times | `cdexp/partfix.py` |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#75](https://github.com/fox-it/dissect.volume/issues/75) | — | An extended partition chain that loops recurses until `RecursionError`; an empty link (HTC phones) does the same, losing the disk | `cdexp/partfix.py`; `tests/test_secreview_containers.py` |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#76](https://github.com/fox-it/dissect.volume/issues/76) | — | A VSS block chain whose `next_offset` loops is read forever | `cdexp/vssfix.py` |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#77](https://github.com/fox-it/dissect.volume/issues/77) | — | VSS range lists: a full 16 KiB block raises `EOFError` and every entry after the first block is read 8 bytes out of step (the blocks are joined, but 677 entries leave 8 bytes over); reading stops at the first empty entry | Not used by cdexp (nothing reads `Store.range_list`) |
| [dissect.fat](https://github.com/fox-it/dissect.fat) | [#45](https://github.com/fox-it/dissect.fat/issues/45) | — | A cluster chain that loops is followed forever | `cdexp/fatfix.py` |
| [dissect.fat](https://github.com/fox-it/dissect.fat) | [#46](https://github.com/fox-it/dissect.fat/issues/46) | — | exFAT: a cluster chain that loops is followed forever; free and bad entries followed as clusters (directory recursion still has no cycle guard: not drafted) | cdexp reads exFAT with its own reader (`cdexp/exfat.py`) |
| [dissect.fat](https://github.com/fox-it/dissect.fat) | [#47](https://github.com/fox-it/dissect.fat/issues/47) | — | exFAT: a directory entry pointing back at the root or an ancestor (or at cluster 0, read from before the cluster heap) recurses until `RecursionError`, and the volume cannot be opened | `cdexp/index.py` `_build_exfat` (the `seen` set), `exfatcheck` |
| [dissect.extfs](https://github.com/fox-it/dissect.extfs) | [#54](https://github.com/fox-it/dissect.extfs/issues/54) | — | ext4 extent trees walked with no depth, entry count or loop checks (157 M extents from three blocks) | `cdexp/extfix.py` |
| [dissect.extfs](https://github.com/fox-it/dissect.extfs) | [#55](https://github.com/fox-it/dissect.extfs/issues/55) | — | ext2/3 block maps: a file ending in a hole reads its last blocks from block 0 of the volume (the superblock on 4 KiB blocks); one list item per block of the declared size | `cdexp/extfix.py` (reads them right); a Linux-made image |
| [dissect.xfs](https://github.com/fox-it/dissect.xfs) | [#58](https://github.com/fox-it/dissect.xfs/issues/58) | — | B+tree walkers follow pointers with no level, record count or loop checks | `cdexp/xfsfix.py` |
| [dissect.cstruct](https://github.com/fox-it/dissect.cstruct) | [#174](https://github.com/fox-it/dissect.cstruct/issues/174) | — | A fixed `wchar[N]` holding a character outside the BMP (a surrogate pair) is written back one UTF-16 unit too long, so a rebuilt structure grows and its later fields move | Not used by cdexp (it does not write structures) **Fixed upstream** by [#178](https://github.com/fox-it/dissect.cstruct/pull/178) (merged 2026-11-04; not released after 4.7): main writes a `wchar[4]` holding a surrogate pair back in 8 bytes, checked 2026-11-22; our staged fix is not needed |
| [dissect.target](https://github.com/fox-it/dissect.target) | [#1950](https://github.com/fox-it/dissect.target/issues/1950) | — | Prefetch version 26 (Windows 8 and 8.1) raises `NotImplementedError`: the version is missing from `prefetch_version_structs` though its layout is there | `cdexp/prefetch.py` reads version 26 |

Registry hives are read with **[dissect.regf](https://github.com/fox-it/dissect.regf)** (Fox-IT, AGPL-3.0); their
transaction-log formats follow **Maxim Suhanov**'s
[Windows registry file format specification](https://github.com/msuhanov/regf); and
**[regipy](https://github.com/mkorman90/regipy)** by Martin Korman (MIT) is the independent reader the registry tests
check against, its SAM parser included (it is not used at run time).

### Forensic test images: NIST CFReDS and the dataset authors

Cloud Disk Explorer was tested against real forensic evidence, read over HTTPS straight from where it is
published, thanks to the people who build, curate and share it. Thank you.

- The **National Institute of Standards and Technology (NIST)** and its
  [Computer Forensic Reference Data Sets (CFReDS)](https://cfreds.nist.gov) project, which catalogues hundreds of
  reference images and evidence packets for the forensics community, publishes its catalogue through an open API,
  and hosts many of the images itself ([cfreds-archive.nist.gov](https://cfreds-archive.nist.gov)). The catalogue
  records we used were entered by **Divya Koya** and **Curtis Mutter**.
- The **IEEE Registration Authority**, whose [registry of MAC address prefixes](https://regauth.standards.ieee.org)
  (OUI, MA-M, MA-S) names each address's vendor in `network`; cdexp reads it, or Wireshark's or nmap's copy of it,
  where one is installed, and ships none.
- **NIST's [National Software Reference Library](https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl)
  (NSRL)**, whose Reference Data Set (RDS) of known software's file hashes is what `hashset` sets aside as
  known-good. cdexp reads NIST's RDS version 3 databases in place and imports them into PostgreSQL; it was checked
  against two of the RDS 2026.03.1 sets, each verified against the hashes NIST publishes with it: iOS Minimal (on
  macOS) and Modern Minimal (on Windows ARM64).
  The sets are NIST's and are not distributed with cdexp.
- **[Digital Corpora](https://digitalcorpora.org)**, founded by **Simson Garfinkel**, and the **Naval Postgraduate
  School (NPS)**, whose realistic scenarios and drive images (hosted by Digital Corpora) are most of the images
  below. As Digital Corpora asks of those who use its data, we cite: Simson Garfinkel, Paul Farrell, Vassil Roussev
  and George Dinolt, "Bringing science to digital forensics with standardized forensic corpora", *Digital
  Investigation* 6 (2009), S2-S11, proceedings of DFRWS 2009, Montreal,
  [doi:10.1016/j.diin.2009.06.016](https://doi.org/10.1016/j.diin.2009.06.016).
- The authors of each dataset, as the CFReDS catalogue names them:

| Dataset (CFReDS title) | Author | What it taught Cloud Disk Explorer |
|---|---|---|
| Hacking Case | NIST | The cdexp MCP server's agents answered the case's questions from it, and showed that time zones, the registry, accounts and network settings were missing; its XP Recycle Bin `INFO2` is a test fixture of the `recycle-bin` parser; its Forté Agent Data folder is what `forte-agent`'s reading of Agent's undocumented files was worked out from, checked against NIST's answer for the subscribed newsgroups |
| Data Leakage Case | NIST | A file named `#` inside a 7z (`inner:`), and a USB drive repartitioned and reformatted over three FAT32 generations; its rm#2 stick's orphaned FAT tree (`fat-orphans`) and its rm#3 disc's earlier UDF directory versions (`udf-history`), the same files on both. `tests/fixtures/udf-history-rm3.img.gz` is the rm#3 disc reduced to its UDF descriptors and one file's data. Its PC's event logs, live and in a shadow copy, checked `evtx --ranges` against a full read (by the cdexp MCP server); its change journal showed a burn's staging hard links (one name recycled, the other wiped: `journal`'s `deleted_as`), and its programs `launched` |
| String Search, V1.1 | NIST | Raw images, read as published |
| Mobile Device Images | NIST | Android chip-offs: phone time zones, and an HTC partition chain, a ZTE GPT and an F2FS userdata that Cloud Disk Explorer misread or could not name |
| DCFL; Basic Mac Image; Russian Tea Room; ASB Image, DD, E01 | NIST | In the test pass (raw, E01 and split images) |
| NPS 2008 iPod0; NPS 2009 iPod160 | Digital Corpora | Apple partition maps with 4,096-byte blocks, an MBR on 4,096-byte sectors that was read as an empty FAT volume, and a TrueCrypt container (backlogged); its AFF copy (`ipod_classic_160gb_reboot1.aff`) opens since 2026-10-23: 60.9 GiB acquired, 163,840 bad sectors, no stored hashes |
| NPS 2011 Drug Traffic Scenario | Digital Corpora | Eighteen shadow copies that exposed three bugs in dissect's VSS reader (reported upstream) |
| 2012 National Gallery DC Scenario | Digital Corpora | 57 images of phones, tablets, an exFAT drive and a home PC over two weeks, with the iPhone's and the tablet's time zones; two corrupt tablet images (as the scenario's own FTK Imager reports say), EnCase `.L01` files of the iPhone, the reference for the L01 reader (`tests/fixtures/get-l01-ngdc.sh` fetches
them into `.cache`; the test skips without them); Android tablet volumes still to be understood; the exFAT drive's Windows 7 `$I` Recycle Bin files are test fixtures of the `recycle-bin` parser |
| NPS 2008 Seed 1 | Digital Corpora | A partition wiped with Gutmann patterns, interrupted part way; the AFF copy is not read yet |
| 2019 Tuck Scenario | Digital Corpora | A macOS APFS system, read as the Mac boots it |
| NPS 2009 Casper RW; NPS 2010 Emails; NPS 2013 Canon1; NPS 2011 Weapon Deletion, Weapons 2 and Control Scenarios | Digital Corpora | Read as published |
| NPS 2009 Domexusers | Digital Corpora | In the test pass |
| Android 14 Image (a Pixel 7a) | **Josh Hickman** ([The Binary Hick](https://thebinaryhick.blog)), hosted by Digital Corpora | The first real Android Binary XML files `cdexp/abx.py` was checked on: `settings_global.xml`, `settings_secure.xml`, `settings_system.xml` and `packages.xml` of its Cellebrite UFED extraction (369 packages), each read whole; `tests/fixtures/android14-pixel7a-settings_global.xml` is that `settings_global.xml`, one file of the image |
| NPS 2009 HFS Journal Test | Simson Garfinkel | DMG images with HFS+, read as published |
| Media Samples 10 (Video) | Arizona State University | In the test pass |
| Magnet Virtual Summit 2023 | Magnet Forensics | A Windows 10 registry: transaction logs older than the hive (regipy#356), a Microsoft account in the SAM, and the network a laptop last joined |

Other public datasets used:

| Dataset | Author | What it taught Cloud Disk Explorer |
|---|---|---|
| [Case #1: Webserver](https://archive.org/details/case1-webserver), OSDFCon 2019 Linux Forensics workshop | Ali Hadi | ext4 on LVM with a journal not yet replayed: `ext-deleted` and `ext-journal` bring back the names the attacker deleted (the overlayfs exploit, `.passwd.swp`) |
| Graphic file carving test images (CFReDS' File Carving Test Reports: eight raw images of 50 pictures, with their layout logs) | NIST CFTT | `cdexp carve` (PhotoRec) checked on all eight against NIST CFTT's published PhotoRec 7.0-WIP results: the contiguous images 47 of 47 complete, as published; nothing off sector boundaries, as published; no false positive in any. Not copied here (2.4 GB): the tests read them from a folder named in `CDEXP_CARVING_IMAGES` |
| [AFF4 Canonical Reference Images](https://github.com/aff4/ReferenceImages) | the AFF4 project; made with **Evimetry** (Bradley Schatz) | A linear, an allocated-only, an all-hashes, a read-error, a striped and a 9-exabyte sparse image: the AFF4 reader matches pyaff4 on all of them, and the README's place for the sparse image's filesystem is not where its map puts it. Not copied here: the repository names no licence; the tests read them from a folder named in `CDEXP_AFF4_REFERENCE` |
| [Prefetch test files](https://github.com/EricZimmerman/Prefetch/tree/master/Prefetch.Test/TestFiles) (MIT) | Eric Zimmerman | Windows 8 (version 26) Prefetch files, with his parser's expected values: the test for the dissect.target fix staged for version 26 (one file, credited in that test) |
| [Africa DFIR CTF 2021, week 1](https://archive.org/details/africa-dfirctf-2021-WK01) (CC BY-NC-ND 4.0) | DFIR.Science | A Windows 10 desktop in a 15-segment E01 on the Internet Archive; the cdexp MCP server's agents test against it, and its timeouts showed a failed read taken for "not this format"; its Defender/Operational log checked `evtx`'s Defender decoding (a CoinHive detection and quarantine, tamper protection turned off) |

No CFReDS or Digital Corpora image is copied into this repository; the tests that use them read them from their
publishers' servers. Where a fixture holds part of one (rm#3's UDF descriptors, the Android 14 image's
`settings_global.xml`), its row above says which part. Findings about the images themselves are in [docs/research-log.md](docs/research-log.md).

### Test data and documentation tools

- The test images in `tests/fixtures` were built in [Debian](https://hub.docker.com/_/debian)
  containers with [ntfs-3g](https://github.com/tuxera/ntfs-3g), [e2fsprogs](https://e2fsprogs.sourceforge.net),
  [xfsprogs](https://git.kernel.org/pub/scm/fs/xfs/xfsprogs-dev.git), [exfatprogs](https://github.com/exfatprogs/exfatprogs),
  [cryptsetup](https://gitlab.com/cryptsetup/cryptsetup), [util-linux](https://github.com/util-linux/util-linux)
  and [attr](https://savannah.nongnu.org/projects/attr). The FAT floppy and Atari ST fixtures were made with
  [dosfstools](https://github.com/dosfstools/dosfstools) and [mtools](https://www.gnu.org/software/mtools/)
  (both GPL-3.0-or-later; Debian and Ubuntu containers), used only to make fixtures. The scripts are next to
  the images. The ZFS pools (`tests/fixtures/zfs`) were made by OpenZFS 2.2.2 (`zfsutils-linux`, CDDL-1.0) on
  [Ubuntu](https://ubuntu.com) 24.04 in a VM, used only to make fixtures. The RFC 3161 timestamps and the TLS hellos
  (`tests/fixtures/tsa`, `tls-hellos.json`) were made by [OpenSSL](https://www.openssl.org) 3 (`openssl ts`,
  `s_client` and `s_server`; Apache-2.0), used only to make fixtures. The RAR 2.0 archive (`archives/rar20`) was made by [RARLAB](https://www.rarlab.com)'s RAR 2.50 for DOS
  (**Eugene Roshal**; shareware, run on its test period, the owner holding a RAR licence) under
  [DOSBox-X](https://dosbox-x.com) (GPL-2.0-or-later), used only to make the fixture. The Btrfs images are made offline by `mkfs.btrfs --rootdir` (btrfs-progs; **Chris Mason** and others), with
  `--compress` and `--subvol`, in a Debian container; the SquashFS images by `mksquashfs` (squashfs-tools; **Phillip Lougher**, GPL-2.0); the UFS/FFS images by `makefs` (NetBSD's portable makefs, as Debian packages it), offline from a directory tree;
  the JFFS2 images by `mkfs.jffs2` ([mtd-utils](http://www.linux-mtd.infradead.org/); **David Woodhouse** and
  others, GPL-2.0) and the CramFS images by `mkfs.cramfs` ([util-linux](https://github.com/util-linux/util-linux);
  GPL-2.0), in a Debian container; the JFFS2 that Linux wrote and used (`jffs2-kernel.img.xz`) by the Linux kernel
  itself (Alpine Linux's linux-lts package, GPL-2.0), as are the one it deleted files on (`jffs2-deleted.img.xz`) the one it partly erased a deleted file on (`jffs2-gc.img.xz`), the one it wrote on simulated NAND (`jffs2-nand.img.xz`: [Ubuntu](https://ubuntu.com/) 24.04's kernel with nandsim, dumped by `nanddump` from [mtd-utils](http://www.linux-mtd.infradead.org/), GPL-2.0), and the one it set extended attributes on (`jffs2-xattr.img.xz`, with getfattr and setfattr from [attr](https://savannah.nongnu.org/projects/attr), GPL-2.0), in [QEMU](https://www.qemu.org/) (GPL-2.0), with
  [BusyBox](https://busybox.net/) (GPL-2.0) as its userland, in an Alpine container. The JFFS2 and CramFS readers (`cdexp/jffs2.py`, `cdexp/cramfs.py`) are written
  from the Linux kernel's `include/uapi/linux/jffs2.h`, `cramfs_fs.h` and `fs/jffs2`, `fs/cramfs` (GPL-2.0; read,
  not copied).
- The video fixtures (`tests/fixtures/mp4meta-*`) are made by [FFmpeg](https://ffmpeg.org/) (its `testsrc`
  pattern; LGPL-2.1-or-later, the build used GPL-enabled), and ffprobe's reading of them is what the tests check
  `cdexp/mp4meta.py` against. That reader is written from ISO/IEC 14496-12 (the ISO base media file format), Apple's
  QuickTime File Format documentation (user data, and the `keys` and `ilst` metadata), and 3GPP TS 26.244 (the
  `loci` box).
- The QNX test images (`tests/fixtures/qnx4.bin.gz`, `qnx6-le.bin.gz`, `qnx6-be.bin.gz`) are Fox-IT's own, from
  [dissect.qnxfs](https://github.com/fox-it/dissect.qnxfs) (AGPL-3.0): QNX file systems are made by QNX's own
  tools, with no common open one. Where they come from, at which commit, and their hashes:
  `tests/fixtures/qnx-SOURCE.txt`.
- The VMFS test images (`tests/fixtures/vmfs5.bin.gz`, `vmfs6.bin.gz`) are Fox-IT's own, from
  [dissect.vmfs](https://github.com/fox-it/dissect.vmfs) (AGPL-3.0): VMFS is proprietary and cannot be made without
  an ESXi host, so these small datastores are reused to test cdexp's integration of that reader, with thanks. See
  `tests/fixtures/vmfs-SOURCE.txt`.
- The LVM and MD RAID test images (`tests/fixtures/lvm*.bin.gz`, `tests/fixtures/md/*.bin.gz`) are likewise Fox-IT's
  own, from [dissect.volume](https://github.com/fox-it/dissect.volume) (AGPL-3.0): device-mapper and md need a real
  kernel to build offline, so these are reused to test cdexp's LVM and MD assembly, with thanks. See
  `tests/fixtures/lvm-SOURCE.txt` and `tests/fixtures/md/SOURCE.txt`.
- The Windows dynamic disk test images (`tests/fixtures/ldm/ldm-data.tar.xz`) are **Matthew Booth**'s, made with
  Windows Server 2003 R2 and 2008 R2 for [libldm](https://github.com/mdbooth/libldm) (Copyright 2012 Red Hat Inc.,
  GPL-3.0): Windows 11 no longer makes dynamic disks, and RAID-5 volumes always needed Windows Server, so these are
  reused to test cdexp's LDM reader, with thanks. See `tests/fixtures/ldm/SOURCE.txt`.
- Real-disk tests and benchmarks used Azure VMs from the Windows Server 2016, 2019, 2022 and 2025, Ubuntu
  20.04 and 22.04, and Red Hat Enterprise Linux 9 marketplace images, and a Windows Server 2012 R2 guest
  under Hyper-V on an Azure VM (no 2012 R2 cloud image remains). Windows' own tools (`compact`, `fsutil`,
  `cipher`, `vssadmin`, `Get-FileHash`) produced the ground truth (`tests/azure`). No operating-system disk
  images are distributed. The fixtures that Windows made hold only small test volumes with synthetic files
  written by the scripts in `tests/azure`: NTFS volumes (`history.vhd.gz`, `timecheck.vhd.gz`), ReFS volumes
  from Windows Server 2012 R2, 2019, 2022 and 2025 (`refs-*.vhd.xz`) and a Dev Drive
  (`refs-devdrive.vhdx.xz`), VHDX files and a Storage Spaces mirror from Windows Server 2022, and, in
  `tests/fixtures/wof`, two small WOF streams of synthetic text that Windows compressed.
- `tests/fixtures/webcache-dissect.dat.xz` is `WebCacheV01.dat` from the tests of
  [dissect.target](https://github.com/fox-it/dissect.target) (Fox-IT, AGPL-3.0): Internet Explorer 11's WebCache from
  a Windows 10 test machine, recompressed with xz.
- `tests/fixtures/evtx-dissect-testlogx.evtx` is `TestLogX.evtx` from the tests of
  [dissect.eventlog](https://github.com/fox-it/dissect.eventlog) (Fox-IT, AGPL-3.0): five events Windows wrote
  to a log of their own with `Write-EventLog`, as its test file records.
- The screenshots in `docs/screenshots` were captured with [Puppeteer](https://pptr.dev) and headless
  Google Chrome.

### Independence and trademarks

Cloud Disk Explorer is an independent open-source project. It is **not affiliated with, endorsed by,
sponsored by or supported by Microsoft, Amazon or Google**. It uses their public APIs, SDKs, command-line
tools and documentation only as any of their customers may, to read disks in cloud accounts that its user
is authorized to access: the Azure CLI and Azure Storage REST API, the AWS SDK for Python (Boto3), the
Amazon EBS direct APIs and AWS CLI sign-in, and the Google Cloud CLI and Compute Engine. It is likewise
independent of Fox-IT, whose dissect libraries it runs on, and of every other project it credits.

Microsoft, Azure, Windows, BitLocker and Fluent are trademarks of the Microsoft group of companies.
Amazon Web Services, AWS and Amazon EBS are trademarks of Amazon.com, Inc. or its affiliates. Google
Cloud and Compute Engine are trademarks of Google LLC. Other names belong to their owners.

The same statement is shown by `cdexp about` and in the GUI's **About** box (`cdexp/about.py`).

## Accessibility

[ACCESSIBILITY.md](ACCESSIBILITY.md) says what has been checked, what does not work yet, and how to report a barrier.

## License

AGPL-3.0-or-later; see [LICENSE](LICENSE). The dissect libraries it builds on are AGPL-3.0 as well.
Bundled GUI components keep their own licenses ([THIRD_PARTY_NOTICES.txt](cdexp/gui/static/THIRD_PARTY_NOTICES.txt)).
