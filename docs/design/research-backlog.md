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
| SS-1 | ~~The parity journal (`SPVDT`) and the second log of a `SPACELOG` cache object~~ **Done 2026-11-09** (research log 95): both are a map of the rows written to the members, marked before the write; read, and a rebuilt column's description says how many rows it marks. When Windows clears marks is not seen | | | | | |
| SS-2 | ~~`SPACELOG` record kind 0x105~~ **Done 2026-11-09** (research log 94): the log's index of the data records still in it; the 1 GiB image made again on Azure (the first was gone) and archived | | | | | |
| SS-3 | ~~`SPCACHE` on real images: 4 KiB logical sectors, a cache of several columns, a chunk rewritten after a destage~~ **Done 2026-11-09** (research log 92): `spaces-spcache-4k`; found 4 KiB-sector simple and mirror spaces refused | | | | | |
| SS-4 | ~~Write-back caches of simple and mirror spaces~~ **Done 2026-11-09** (research log 91): the Parallels VM's build 26300 makes SPCACHE caches for them, now read; a `SPACELOG` one is still not seen | | | | | |
| SS-5 | ~~**A copy being regenerated** (extent flag 0x01) and **stale extent copies** (marker other than 0xffffffff)~~ **Done 2026-11-09.** Parity (research log 95): seen during a repair onto a new disk, and read as Windows reads it; a member brought back marks nothing (warned of from the journal). Mirror (research log 96): a member brought back gets a stale copy and a new one being regenerated; the stale one was read, and the unmarked one is now | | | | | |
| SS-6 | ~~Extent runs of thin and fragmented mirror and simple spaces~~ **Done 2026-11-09** (research log 91): `spaces-runs-mirror`; found the caches of SS-4 and a provisioning misread | | | | | |

## ZFS

Not read at all. Backlogged by the owner on 2026-10-27, with its start chosen: the single-disk ZFS-on-Linux cloud-VM
disk, then Mac ZFS and the rest. No dissect reader and no mature Python reader exist, so it is an own reader,
comparable in size to ReFS. The full design note is in TODO.md (File systems to add).

| ID | Item | Value | Needs | Checked against | Size | Blocked on |
|---|---|---|---|---|---|---|
| Z-0 | ~~**Fixtures**~~ **Done 2026-12-06** (the owner's choice): `tests/fixtures/zfs`, made by its `make-pools.sh` in an Ubuntu 24.04.5 ARM64 VM in Parallels (zfsutils-linux 2.2.2): tank1 (ashift 12; datasets with compression off, LZ4, zstd and gzip-6, known files, a link, nested folders; `lz4@snap1`, then a file changed and one deleted) and tank2 (ashift 9, recordsize 16K, copies=2, LZ4, and an AES-256-GCM dataset, passphrase `cdexp-zfs-test`), each exported, with `zdb -C`, `zdb -dddd`, the properties and every file's SHA-256 | | | | | |
| Z-1 | **Single-disk pool, read-only:** labels and the active uberblock, the MOS, DSL, the dataset's objset, ZAP directories, dnodes, block pointers with their checksums (fletcher4, SHA-256) and compression (LZ4, zstd, gzip, lzjb, zle), ditto copies **Begun 2026-12-06**: `cdexp/zfs/` (label.py: the four labels, their XDR name-value list and the uberblock ring, each checksum checked; the active uberblock), tested against both fixtures' `zdb -C`; blkptr.py: block pointers, fletcher4 and SHA-256 checked per copy with ditto copies tried in turn, LZ4, zstd, gzip, LZJB, ZLE and embedded data; the root block read as the MOS; dmu.py: dnodes through their indirect levels, micro and fat ZAPs, the MOS's object directory, config and features checked against zdb. dsl.py: every dataset and snapshot from root_dataset down (names, IDs and creation txgs as zdb gives them; each object set a ZPL one). zpl.py: directories, system attributes (bonus and spill) and file bytes; every file of both fixtures reads to the VM's SHA-256, the snapshot included (zstd blocks are magicless frames, found by that). volume.py: datasets and snapshots as volumes PART:zfsID (2026-12-10). Z-1 done. Z-4 begun 2026-12-10: one side of a mirror read alone (tank3); RAID-Z read across its disks as zpool:A+B+C (tank4); two missing rebuilt from P and Q (tank6, tank8); several top-level vdevs read by DVA (tank5); clones name their origin (tank7). Z-6 done 2026-12-10: native encryption opened with the passphrase (AES-GCM; tank2/enc). Z-6b done 2026-12-10: the object set's HMACs, indirect MACs and authenticated blocks' HMACs checked. SHA-512 (SHA-512/256), BLAKE3, Skein and Edon-R (the last three keyed by the pool's checksum salt; Python, no dependency) block checksums checked 2026-12-11 (tank11): every checksum ZFS 2.2 offers. RAID-Z3 read 2026-12-11, three missing disks rebuilt from P, Q and R (tank12). Left: dRAID, gang blocks' header checksums (Z-7: gang blocks read 2026-12-10, tank9; their headers' embedded SHA-256 verifier not yet reproduced). Dedup checked 2026-12-11 (tank13): a deduplicated dataset reads as any other, as ZFS dedups only as it writes; the DDT itself is not listed. CCM suites and raw and hex key files read 2026-12-10 (tank9). Then Z-6 (native encryption) | High for the cases that have ZFS (Ubuntu's ZFS root, data disks); none for the rest | Z-0 | Every file's hash against the mounted pool | L | Z-0 |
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
| V-3 | ~~qcow2's old AES encryption~~ **Done 2026-11-09** (research log 93): qemu-img 7.2 still writes it, qcow2 and version 1; read as qemu-img decrypts it | | | | | |
| V-4 | **Encrypted Parallels disks** | Low: the key derivation is undocumented | Research first | Parallels itself | L | Reverse engineering; no plan yet |

## Archives

zip (Zip64; ZipCrypto and WinZip AES with a password), tar and its compressions, 7z, cab (MSZIP, LZX, Quantum)
and RAR 4 and 5 are read in place, RAR 2.9 to 6 compression by cdexp's own decoder (a port of libarchive's); what it
does not decode goes to bsdtar or 7-Zip when one is installed. What is left:

| ID | Item | Value | Needs | Checked against | Size | Blocked on |
|---|---|---|---|---|---|---|
| R-1 | ~~Zips over 4 GiB from real tools~~ **Done 2026-11-09** (research log 90): Info-ZIP, `ditto`, 7-Zip, .NET, `tar.exe` read right; a piped member is now checked; `Compress-Archive` cannot make one | | | | | |
| R-2 | **RAR 7 compression** (algorithm version 1: dictionaries over 4 GiB). **Partly done 2026-11-12** (research log 98): a sample made; bsdtar and 7-Zip refuse it, so cdexp runs RARLAB's `unrar` for it when installed. Left: cdexp's own decoder | Low now: only archives packed with a dictionary over 4 GiB | A specification, or a decoder under a licence that allows a port (libarchive has none; unrar's does not) | `unrar`'s output | M | No source to port from |
| R-3 | ~~An encrypted RAR volume set~~ **Done 2026-11-12** (research log 98): a member in more than one volume was read wrong (one cipher stream, not one a volume) and checked against the wrong piece's checksum; both fixed, on RAR 7.23's RAR 5 sets. RAR 3/4 sets not seen | | | | | |
| R-4 | **RAR 1.5 to 2.6 compression** (with 2.x audio and multimedia filters). **Partly done 2026-12-06** (the owner's choice): RAR 2.50 for DOS, from RARLAB, run under DOSBox-X, made samples (`tests/fixtures/archives/rar20`); bsdtar 3.7.7 and Homebrew's 7-Zip refuse them, RARLAB's `unrar` reads them, so cdexp hands them to `unrar` and says to install it. Left: cdexp's own decoder, and RAR 1.5 (version 15) samples (no older RAR is published) | Low: archives from old disks | A decoder under a licence that allows a port (libarchive and Homebrew's 7-Zip have none; unrar's licence forbids a port into cdexp's) or the format from a description | `unrar` | M | No permissive source to port from |
| R-5 | **A Quantum cabinet** from Microsoft's tools, to check the Quantum decoder | Low | Microsoft's old tools | `expand` or `cabextract` | S | A sample; low priority |
| R-6 | **PKWARE strong encryption** (3DES, RC2, RC4, certificates) | Low: commercial PKZIP and SecureZIP only | Samples | PKZIP itself | M | No samples, and the tools are commercial |

## Order

1. **Now, needing nothing:** ~~R-1~~, ~~SS-6~~, ~~SS-3~~, ~~V-3~~, ~~SS-2~~ (done; SS-2's image was made again on Azure,
   with the owner's OK, as its first was gone). Each was S or M and checked against the system's own reading.
2. **With one download OK** (the `rar` 7 tool): R-3, then R-2. Then R-4 if old RAR versions can be had.
3. ~~**With Azure OKs:** SS-1 with SS-5's parity half~~ (done 2026-11-09, four VMs for about an hour). SS-5's mirror
   half done the same day in the Parallels VM (research log 96).
4. **ZFS, when the owner un-backlogs it:** Z-0 (an Azure Ubuntu VM, or a Linux VM in Parallels), Z-1, Z-2, then
   Z-4, Z-6, Z-5, and Z-3 and Z-7 last.
5. **Waiting on samples:** V-1 and V-2 (ESXi), R-5, R-6, V-4.

What the owner decides: the downloads in steps 2 and 4, and where ESXi snapshot samples may come from (V-1, V-2).
