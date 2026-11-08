# Research backlog: Storage Spaces, ZFS, VM disk formats, archives

Status: **plan** (2026-11-08). The open research items of four areas, each with what it is worth, what it needs, how
it would be checked and what stands in its way, then an order to do them in. TODO.md keeps the history of what is
done; this file says what is left and how to get there.

## How the items are ranked

- **Evidence value:** how often the case comes up on the disks cdexp reads (cloud VM disks, their images and
  archives), and what an examiner loses without it: wrong bytes are worse than a refusal, and a refusal is worse than
  a warning.
- **Cost:** work, and what it needs from outside the Mac: an Azure VM (paid, the owner's OK each time), a download
  (the owner's OK), a VM on the owner's Parallels (allowed for Windows tasks), or a sample nobody has yet.
- **Checked against:** every reader here is checked against the system's own reading or a reference reader, as the
  rest of cdexp is. An item with no way to check it waits until there is one.

Sizes: **S** is up to a day of work, **M** a few days, **L** a week or more (a new reader).

## Storage Spaces

Simple, mirror, single and dual parity (LRC included) are read, with a missing member rebuilt from parity (two for
dual parity),
and both write-back cache formats (`SPACELOG`, `SPCACHE`). What is left:

| ID | Item | Value | Needs | Checked against | Size | Blocked on |
|---|---|---|---|---|---|---|
| SS-1 | **Stale parity, row by row:** the parity journal (`SPVDT`) of newer pools and the second log in a `SPACELOG` cache object (from 1 GiB; presumably the parity log of US9507733B2) | High: a rebuilt space is labelled RECONSTRUCTED, correct only where parity was up to date; this would say which rows are | Server 2022 and 2025 pools whose writes are cut off before destaging (as for the cache work), then imaged | Bytes written before the cut, read back through the rebuild | L | Azure VMs (owner's OK) |
| SS-2 | **`SPACELOG` record kind 0x105** (143 sectors holding other LSNs in a wrapped 1 GiB log; perhaps a checkpoint) | Medium: it is counted as not read, so the description warns of possible missing data | The wrapped Server 2022 log already on hand; then a second image to test the guess | Whether replaying with it changes any byte against the destaged data | M | Nothing for the analysis; Azure for a second image |
| SS-3 | **`SPCACHE` on real images:** 4 KiB logical sectors, a cache spanning more than one column (refused now), a chunk rewritten after it was destaged | Medium: today's reads are right, these shapes are refused or unproven | Windows 11 pools made in the Parallels VM (build 26200 has `SpCache`) | Files written in the guest, by hash | M | Nothing |
| SS-4 | **Write-back caches of simple and mirror spaces** (woffko saw Insider build 26340 give simple spaces 1 GiB) | Low today, rising if a release build does it | An Insider build | As SS-3 | M | Owner: enrolling the Parallels VM in Insider changes it |
| SS-5 | **A copy being regenerated** (extent flag 0x01) and **stale extent copies** (marker other than 0xffffffff) | Medium: a pool imaged mid-repair, or written while a disk was away, may read old bytes from the stale copy | A pool with a member detached, written, then imaged before repair (Parallels for mirrors; Server for parity) | Which copy holds the newer bytes | M | Nothing for mirrors; Azure for parity |
| SS-6 | **Extent runs of thin and fragmented mirror and simple spaces** on a real image (mapped by row already) | Medium: thin provisioning is common | Parallels pools: a thin mirror, filled, trimmed and refilled | Files by hash | S | Nothing |

## ZFS

Not read at all. Backlogged by the owner on 2026-10-27, with its start chosen: the single-disk ZFS-on-Linux cloud-VM
disk, then Mac ZFS and the rest. No dissect reader and no mature Python reader exist, so it is an own reader,
comparable in size to ReFS. The full design note is in TODO.md (File systems to add).

| ID | Item | Value | Needs | Checked against | Size | Blocked on |
|---|---|---|---|---|---|---|
| Z-0 | **Fixtures:** single-disk pools with known files, a snapshot, LZ4 and zstd datasets, `zpool export`ed | Needed by every Z item | A Linux kernel with ZFS: an Azure Ubuntu VM, or a Linux VM in Parallels | `zdb` and the kernel's own mount | S | Owner: an Azure VM, or downloading a Linux image for Parallels |
| Z-1 | **Single-disk pool, read-only:** labels and the active uberblock, the MOS, DSL, the dataset's objset, ZAP directories, dnodes, block pointers with their checksums (fletcher4, SHA-256) and compression (LZ4, zstd, gzip, lzjb, zle), ditto copies | High for the cases that have ZFS (Ubuntu's ZFS root, data disks); none for the rest | Z-0 | Every file's hash against the mounted pool | L | Z-0 |
| Z-2 | **Snapshots and clones** (DSL), as `@snap` volumes the way VSS shadow copies are | High: earlier versions of files | Z-0 with snapshots | `zfs send` or mounting the snapshot | M | Z-1 |
| Z-3 | **Mac ZFS** (OpenZFS on OS X: the same format, found in a Mac GPT layout) | Low | A pool from OpenZFS on OS X | As Z-1 | S | Z-1; an OpenZFS on OS X install (owner) |
| Z-4 | **Mirrors and striping** (the vdev tree from the label config) | Medium on cloud VMs with several data disks | Multi-disk fixtures | As Z-1 | M | Z-1 |
| Z-5 | **RAID-Z** (variable-width stripes, parity, a missing device rebuilt) | Medium | RAID-Z1/2 fixtures | As Z-1, with a device removed | L | Z-4 |
| Z-6 | **Native encryption** (per-dataset wrapped keys, AES-GCM/CCM, from the passphrase as for BitLocker and LUKS) | Medium | Encrypted datasets | As Z-1 | M | Z-1 |
| Z-7 | **Gang blocks and dedup (the DDT)** | Low | Fixtures that force them | As Z-1 | M | Z-1 |

## VM disk formats

VMDK (flat, monolithicSparse, streamOptimized, descriptors with separate extents, snapshot chains by CID), qcow2
(zstd, LUKS), qcow v1, VDI (differencing too), VHD/VHDX and Parallels are read. What is left:

| ID | Item | Value | Needs | Checked against | Size | Blocked on |
|---|---|---|---|---|---|---|
| V-1 | **ESXi `-delta` snapshots** (vmfsSparse, the `COWD` format) | High for VMware estates: an ESXi VM with a snapshot keeps its newest writes there | Real `-delta` files | qemu-img, if it reads them (unverified), else ESXi itself | M | A sample: ESXi (not on hand; whether ESXi-Arm runs nested on the M3 is unverified) or a download |
| V-2 | **ESXi `-sesparse` snapshots** (the default on VMFS6 and for disks over 2 TB) | High, as V-1 | Real `-sesparse` files | qemu-img reads SESparse read-only (from memory, to be checked) | M | As V-1 |
| V-3 | **qcow2's old AES encryption** | Low: qemu deprecated it; old images only | An image qemu-img makes with it, if its build still does (to be checked) | qemu-img's decryption | S | Nothing, if qemu-img still writes it |
| V-4 | **Encrypted Parallels disks** | Low: the key derivation is undocumented | Research first | Parallels itself | L | Reverse engineering; no plan yet |

## Archives

zip (Zip64; ZipCrypto and WinZip AES with a password), tar and its compressions, 7z, cab (MSZIP, LZX, Quantum)
and RAR 4 and 5 are read in place, RAR 2.9 to 6 compression by cdexp's own decoder (a port of libarchive's); what it
does not decode goes to bsdtar or 7-Zip when one is installed. What is left:

| ID | Item | Value | Needs | Checked against | Size | Blocked on |
|---|---|---|---|---|---|---|
| R-1 | **Zips over 4 GiB from real tools** (macOS `ditto` and `zip`, 7-Zip, Windows' own) | Medium: large exports and backups | About 5 GiB of disk per sample, deleted after | The tools' own listing and each member's CRC | S | Nothing (disk headroom checked first) |
| R-2 | **RAR 7 compression** (algorithm version 1: dictionaries over 4 GiB) | Medium, rising as RAR 7 spreads; today it goes to bsdtar or 7-Zip if present | The `rar` 7 command-line tool, to make samples | `unrar`'s output | M | Owner: downloading `rar` |
| R-3 | **An encrypted RAR volume set**, to check that path | Medium: encrypted multi-volume sets are common in exfiltration cases | The `rar` tool | `unrar` | S | As R-2 |
| R-4 | **RAR 1.5 to 2.6 compression** (with 2.x audio and multimedia filters) | Low: archives from old disks; today it goes to bsdtar or 7-Zip | Old RAR versions or sample archives | `unrar` | M | Owner: downloading old RAR versions or samples |
| R-5 | **A Quantum cabinet** from Microsoft's tools, to check the Quantum decoder | Low | Microsoft's old tools | `expand` or `cabextract` | S | A sample; low priority |
| R-6 | **PKWARE strong encryption** (3DES, RC2, RC4, certificates) | Low: commercial PKZIP and SecureZIP only | Samples | PKZIP itself | M | No samples, and the tools are commercial |

## Order

1. **Now, needing nothing:** R-1, SS-6, SS-3, SS-2's analysis of the log on hand, then V-3 if qemu-img still writes
   old AES. Each is S or M and checked against the system's own reading.
2. **With one download OK** (the `rar` 7 tool): R-3, then R-2. Then R-4 if old RAR versions can be had.
3. **With Azure OKs** (Windows Server, paid by the hour, torn down when the images are copied): SS-1 with SS-5's
   parity half, in one session, and a second wrapped log for SS-2.
4. **ZFS, when the owner un-backlogs it:** Z-0 (an Azure Ubuntu VM, or a Linux VM in Parallels), Z-1, Z-2, then
   Z-4, Z-6, Z-5, and Z-3 and Z-7 last.
5. **Waiting on samples:** V-1 and V-2 (ESXi), R-5, R-6, V-4, SS-4 (Insider).

What the owner decides: the Azure sessions in step 3, the downloads in steps 2 and 4, whether to enrol the Parallels
VM in Insider (SS-4), and where ESXi snapshot samples may come from (V-1, V-2).
