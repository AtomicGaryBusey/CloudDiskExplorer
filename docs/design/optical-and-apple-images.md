# Design: optical disc images and Apple disk images in blob storage

Status: steps 1 (ISO 9660/Joliet/Rock Ridge, UDF), 2 (BIN/CUE, MDF/MDS) and 3 (DMG with HFS+/APFS) **built** (2026-10-13); step 4: NRG, CCD and multi-session (CD-Extra) built; CDI pending a decision. The question (from the owner): if ISO, MDF/MDS, CDI or
other optical images, or Apple DMG images, are put in an Azure Blob Storage container, can Cloud Disk
Explorer read their contents the way it reads VHDs?

## Short answer

**Yes.** `RemoteDisk` reads any blob with range requests, block blobs included (`cdexp add NAME <SAS URL>`),
and the parsing above it is now built: ISO 9660, Joliet, Rock Ridge and UDF (step 1), raw CD images as
BIN/CUE and MDF/MDS (step 2), DMG with HFS+ and APFS (step 3), and NRG, CloneCD and later sessions (step 4);
CDI is not read. When this question was first asked, Cloud Disk Explorer understood MBR/GPT/LVM and NTFS,
ext2/3/4, XFS, FAT and exFAT only; the prototypes below showed that the formats could be read over range
requests, selectively, with existing libraries.

Two small transport differences from VHD page blobs: block blobs have no Get Page Ranges, so unwritten
regions are not skipped (images are compact, so it matters little); and the storage-account browser (the
GUI's, and `cdexp azure blobs`) lists page blobs and blobs whose names end in a disk image suffix
(`azure.DISK_IMAGE_SUFFIXES`: `.vhd`, `.vhdx`, `.img`, `.raw`, `.dd`, `.bin`, `.iso`, `.udf`, `.dmg`, `.mdf`,
`.mds`, `.cue`).

## What exists (checked 2026-10-13 on PyPI and GitHub)

| Format | Library | Licence | Notes |
|---|---|---|---|
| ISO 9660, Joliet, Rock Ridge, El Torito, UDF | [pycdlib](https://github.com/clalancette/pycdlib) 1.22.0 | LGPL-2.1-only | Pure Python; `open_fp()` takes any file object |
| APFS | [dissect.apfs](https://github.com/fox-it/dissect.apfs) 1.1 (Fox-IT) | AGPL-3.0-or-later | Same family and licence as our stack; used by dissect.target |
| APFS | [libfsapfs](https://github.com/libyal/libfsapfs) (Joachim Metz) | LGPL-3.0-or-later | C with Python bindings; wheels for macOS, Linux, Windows; status "experimental" |
| HFS+ (and HFS) | [libfshfs](https://github.com/libyal/libfshfs) | LGPL-3.0-or-later | The only reader found; status "experimental"; no dissect module exists |
| DMG (UDIF), sparse image, sparse bundle | [libmodi](https://github.com/libyal/libmodi) | LGPL-3.0-or-later | UDIF uncompressed, ADC, bzip2, LZFSE/LZVN, LZMA, zlib; not encrypted or multi-segment images; status "experimental" |
| Apple Sparse Image Format (ASIF, macOS VM disks) | dissect.hypervisor (`disk/asif.py`) | AGPL-3.0-or-later | Already a dissect dependency's sibling |
| BIN/CUE, ISO/CUE | [libodraw](https://github.com/libyal/libodraw) | LGPL-3.0-or-later | Status "alpha"; nothing else |
| MDF/MDS (Alcohol), NRG (Nero), CCD/IMG/SUB (CloneCD), CDI (DiscJuggler), B5T/B6T, C2D | none usable as a library | — | [libmirage](https://github.com/cdemu/cdemu) (CDEmu, GPL-2.0, C/GLib) parses them all: a reference for our own parsers, not code to take |

Not found: any dissect module for ISO 9660, UDF, HFS+ or DMG (dissect.target's containers and filesystems
were listed); `dmglib` only wraps macOS's `hdiutil` (mounting), so it cannot read over the network.

## Prototypes (2026-10-13), read over HTTP range requests through RemoteDisk

Test tree: 3 small files, a 3 MiB random file, a subfolder with `rocket 🚀.txt`.

| Image | Made by | Read with | Result |
|---|---|---|---|
| ISO, Rock Ridge tree | genisoimage, xorriso | pycdlib | 4/4 files, the emoji one included |
| ISO, Joliet and UDF trees | **macOS `hdiutil makehybrid`** (emoji stored as UTF-16 surrogate pairs) | pycdlib | the emoji file read through both |
| ISO, Joliet and UDF trees | genisoimage, xorriso | — | **the writers lose the emoji**: genisoimage without `-input-charset` stores `ð___`, with it cuts the name at the emoji (UDF and Joliet); xorriso stores `_` in Joliet (which is UCS-2 by its standard). Not a reader problem |
| DMG, HFS+, zlib (UDZO) | `hdiutil create` | libmodi + libfshfs | 4/4 |
| DMG, APFS, LZFSE (ULFO) | `hdiutil create` | libmodi + dissect.apfs, and libmodi + libfsapfs | 4/4 with each |
| DMG, HFS+, zlib, 201 MiB | `hdiutil create` | libmodi + libfshfs | one 10-byte file read with **6 requests, 4.1 MiB downloaded**: only the index and the chunks holding the file |

The partition map inside the DMGs was read with dissect.volume. Not tried yet: Windows-written ISOs
(oscdimg, IMAPI), multi-session discs, UDF 2.50+ (Blu-ray metadata partitions), encrypted DMGs, sparse
bundles (many files, so a folder of blobs), and any of the MDF/MDS, NRG, CCD, CDI formats.

## Step 1 as built

- ISO 9660, Joliet and Rock Ridge through pycdlib, which parses the descriptors and directory records;
  file data is read from each file's extents through our cache (multi-extent files over 4 GiB included).
- **UDF through our own reader** (`cdexp/udf.py`), because pycdlib needs an ISO 9660 tree ("Valid ISO9660
  filesystems must have at least one PVD"), so it cannot open UDF-only media (Blu-ray, burned or
  rewritable discs), and rejects extended allocation descriptors and some entries as unusual.
- Verified: fixtures from macOS `hdiutil`, xorriso, the Linux UDF driver (embedded files, a deleted file)
  and mkudffs (virtual partitions for CD-R/DVD-R/BD-R, UDF 1.50 to 2.50, empty file systems);
  the **Ubuntu 24.04.5 server ISO** over HTTP (Rock Ridge tree; 336 of 336 files under 20 MiB match
  its `md5sum.txt`; 34 larger not read) and the **Windows Server 2025 evaluation ISO** over HTTP (UDF:
  1,167 entries, `setup.exe` and `bootmgr.efi` well-formed with their Authenticode blocks, `install.wim`
  header with 4 images; 6.8 MiB fetched).
- Not verified: a VAT image with files, a UDF 2.50 metadata partition holding files (hdiutil wrote type 1
  maps even when asked for 2.50; mkudffs made a VAT instead), a sparable image from a real drive.
- Sparable partitions (2026-10-17): the sparing table (UDF 2.2.12; the copy whose CRC holds with the highest
  sequence number) maps each moved packet's first block to its place in the spare area, and an extent that crosses a
  moved packet is split there. Checked on `optical-sparable.img` (`make-optical.sh sparable`): mkudffs's CD-RW
  layout written by the Linux driver, then two packets moved by `udf-spare-packets.py` (the file set descriptor's
  and one in the middle of a file), their old blocks overwritten with 0xEE. The kernel read every file the same
  through the table before the image was kept; Cloud Disk Explorer reads the same files.
- Named streams (2026-10-17): Windows keeps alternate data streams on UDF 2.01 and 2.50 as named streams. Each file
  or directory with streams has an Extended File Entry whose stream directory ICB (at 152) names a file entry of
  type 13, a directory of file identifiers, one per stream, each naming the stream's own file entry (type 5); on
  2.50 these are in the metadata partition like other entries. `Remove-Item -Stream` leaves the identifier, marked
  deleted, with its ICB zeroed, and the stream directory, now empty of live streams. `tests/azure/seed-udf-streams.ps1`
  made two such volumes on Windows 11 (run under Parallels with `prlctl exec`): `diskpart format fs=udf revision=2.01`
  and `2.50` on a 64 MiB VHD, 512-byte blocks in an MBR partition. Every stream, including an empty one, one on a
  directory and one with a non-ASCII name, matches Windows' SHA-256. Windows' `Get-Item -Stream *` lists no streams
  of a directory on UDF; the seed reads that one by name. The root directory's own stream (`rootnote`, added
  2026-10-18) is in the root's stream directory, like any directory's.
- Macintosh resource forks (2026-10-18): macOS (`hdiutil makehybrid -udf`, UDF 1.50, 2.01 and 2.50 alike) writes
  no named streams and no Extended File Entries; a resource fork goes in the file's extended attribute file (the
  ICB at 112 of a File Entry, file type 8): an extended attribute header descriptor (tag 262), then implementation
  use attributes, "*UDF FreeEASpace" padding before a large fork, then "*UDF Mac ResourceFork": a 2-byte header
  checksum and the fork, as many bytes as the attribute's implementation use length (11 and 307,207 seen; that
  length leaves out the checksum). The file entry's own "*UDF Mac FinderInfo" attribute ends with the fork's
  length, twice. Cloud Disk Explorer lists the fork as a stream named `rsrc` (as macOS's `..namedfork/rsrc`) and
  reads it in place; `optical-macfork.iso.gz` (`make-optical.sh macfork`) has an 11-byte and a 300 KiB fork, both
  read back byte for byte. Finder information itself is not shown.

## Step 2 as built: raw CD images

`cdexp/rawcd.py` presents the 2048 data bytes of raw sectors (2352, 2448 with 96 bytes of subchannel, 2368;
mode 1 and mode 2 form 1) as a stream that the ISO/UDF readers read unchanged. A single data track is
recognized from its sync patterns, so a BIN or MDF can be opened alone; `optical:DATA+DESCRIPTOR[#TRACK]`
parses a CUE sheet (FILE/TRACK/INDEX, track ends at the next track's pregap) or an MDS descriptor (layout
per CDEmu libmirage's notes) for multi-track discs. A cooked MDF (DVD, 2048-byte sectors) is a plain image.

Verification: `tests/fixtures/make-rawcd.py` writes single-track, mixed-mode (data + audio with pregap),
CD-XA, 2448-byte MDF/MDS and DVD MDF/MDS images from an ISO, with ECMA-130 sync, headers, EDC and P/Q
parity; **libmirage 3.3.3 read every one** (`rawcd-libmirage.py`, openSUSE): the expected tracks, the ISO
descriptor at data sector 16, and EDC/ECC it verified itself. Cloud Disk Explorer then read every file
from each, locally and with BIN and CUE as two HTTP URLs.

Not verified: MDS files written by Alcohol 120% itself (the generator follows libmirage's notes, so this
tests agreement with libmirage, not with Alcohol), CDRWIN cue sheets with several FILE entries from real
rips, mode 2 form 2. (CD-Extra, data in a second session, was not read by step 2; step 4, part 2 reads it:
[below](#step-4-part-2-later-sessions-cd-extra).)

## Step 3 as built: DMG

Our own UDIF reader (`cdexp/udif.py`) rather than libmodi, so chunk fetches go through RemoteDisk's cache
and batched prefetch: the koly trailer, the plist's blkx/mish tables, chunks decompressed on demand
(zlib/bzip2/LZMA from the standard library, ADC our own, LZFSE through the `lzfse` package) with a small
cache of decompressed chunks. HFS+ through libfshfs, APFS through dissect.apfs (`cdexp/apple.py`), each
APFS container volume its own volume.

Verified: twelve images from `hdiutil create` (UDRO, UDCO, UDZO, UDBZ, ULFO, ULMO x HFS+, APFS) decompress
**byte-identical to `hdiutil convert -format UDTO`**, and every file of the test tree reads back from each;
the encrypted image is refused; a 201 MiB UDZO image over HTTP: index and one small file for 3.1 MiB.

Sparse images, sparse bundles and segmented images (2026-10-18, `cdexp/applesparse.py`, `udif.py`): checked on
hdiutil's own (`make-dmg-sparse.sh`): each disk read whole is byte-identical to the attached image's raw device as
macOS reads it, and every file of the tree reads back. A sparse image's band table continues in further headers
every 1,008 bands, and those have a layout of their own (their number at 4, the next header at 0x0C, 1,010 entries
from 0x38), found on images with 4 KiB bands (`-imagekey sparse-band-size=8`; libmodi's notes cover the first
header only). A segmented image's chunk offsets run across the parts' data forks; a compressed chunk can straddle
two parts. Found along the way: `hdiutil convert -format UDTO`, the reference used for the twelve images above,
fills a UDZO image's "ignored" chunks with stale bytes (4 sectors copied from 4 MiB earlier, the same on every
run) where the attached disk reads zeros, as Cloud Disk Explorer does; whole-disk checks now use the attached
device. Details, conditions and consequences: [hdiutil-convert-ignored-chunks.md](../findings/hdiutil-convert-ignored-chunks.md).

Encrypted DMGs, sparse images and sparse bundles (2026-10-18, `cdexp/applecrypt.py`): the "encrcdsa" version 2
format (VileFault, vfdecrypt) as hdiutil writes it on macOS 27: PBKDF2-SHA1 unwraps an AES-192-wrapped key blob (the
data key, an HMAC-SHA1 key and "CKIE"), and the data is AES-CBC per 512-byte block, each IV from an HMAC of the
block's number. Found on the way: the unwrapped blob ends "CKIE" with a NUL; an encrypted read-write image holds the
disk itself (no UDIF inside); in a sparse bundle each band file is encrypted on its own, its blocks numbered from 0
(numbering them by their place in the disk decrypts band 0 only), and a band missing or cut short still reads as zeros
past what is there. Each decrypted disk (AES-128 and -256; UDZO, read-write, sparse image, sparse bundle with a
deleted and a shortened band) is byte-identical to the attached image as macOS reads it.

Encrypted APFS volumes (FileVault, software encryption, as `diskutil apfs addVolume -stdinpassphrase` makes them) open
with their password or recovery key through dissect.apfs, with the keybag's PBKDF2 work bounded first and AES-XTS
through `fastcrypto` (about 190 MiB/s against dissect's 10); checked against a volume macOS wrote
(`tests/fixtures/make-apfs-encrypted.sh`). The recovery key was not tested: macOS makes one only for a FileVault
startup volume, so no sample was made. dissect.apfs tries the string given against every unlock record, the recovery
key's among them.

Not verified or not built: volumes encrypted by a Mac's own hardware (their key is not in the image), keys wrapped with 3DES (older images) or opening by certificate,
DMGs with only a resource fork (very old images), APFS snapshots, Macs' real system disks (Data/System volume groups, firmlinks).

## Step 4, part 1 as built: NRG and CloneCD

Nero images carry their descriptor at the end: a footer (`NER5` + 64-bit offset, or `NERO` + 32-bit) points
to big-endian chunks; `DAOX`/`DAOI` give each track's sector size, mode code and file offsets, `ETN2`/`ETNF`
track-at-once tracks. CloneCD's `.ccd` is an INI file whose `[Entry N]` TOC entries give each track's PLBA;
the `.img` holds raw sectors from LBA 0, so its first data track is also recognized alone. Both verified as
the others: generated images that libmirage read with the ISO descriptor at sector 16 and EDC/ECC verified,
then every file read back. Not verified: images written by Nero or CloneCD themselves.

## Step 4, part 2: later sessions (CD-Extra)

A file system in a later session uses sector addresses counted from the start of the disc. `SessionView`
presents such a track as the disc's whole address space: sectors from the track's start map to the track;
sectors 16-79 (which on the disc belong to session 1) mirror the track's own descriptor area, so the ISO
9660 reader finds the volume descriptors at sector 16 as it expects; other sectors read as zeros. The
start comes from the MDS (start sector) or the CCD (PLBA); CloneCD image offsets now follow libmirage's
per-session layout (the lead-out and lead-in between sessions are not stored in the .img).

Verified with CD-Extra images (an audio track in session 1, a file system mastered by
`xorriso -as mkisofs -C 0,11700` in session 2) as MDF/MDS and IMG/CCD: libmirage places the descriptor at
sector 11716, and every file reads back.

**NRG and CUE (2026-10-17).** A Nero image has a CUEX (or, in v1 images, CUES) and a DAOX (DAOI) chunk per
session, found by their order, as libmirage finds them; the cue point of each track's index 1 is its sector on
the disc. In a cue sheet, `REM SESSION n` starts a session; libmirage reads it only with a FILE per session (with
one FILE across sessions it reads each track as the whole file), and so does Cloud Disk Explorer, refusing one
FILE across sessions. Files follow one another on the disc; a session starts 11,250 sectors after the one before
ends (6,750 sectors of lead-out after the first session, 2,250 after later ones, and 4,500 of lead-in), and its
first track's index 1 150 sectors later, unless the file holds that pregap (INDEX 00) or PREGAP states its length.
There the two differ: libmirage adds its 150 sectors on top, which would move a file system mastered for the
sector in the file, so Cloud Disk Explorer does not. A cue sheet has no sizes, so those of the files before the
data track's are read next to it (the same folder, or the same URL with its query). libmirage reads the NRG and
CUE CD-Extra images with the descriptor at 11716.

## CDI: not built

DiscJuggler's CDI is only partly reverse-engineered: CDEmu's libmirage parser (GPL-2.0-or-later, so its
code could legally be ported into this AGPL project) marks fields it does not understand. No openly
licensed real CDI files were found (Internet Archive and GitHub, 2026-10-13: commercial games with
uploader-applied licence marks only). A parser checked only against libmirage would test agreement with
its interpretation, not with DiscJuggler. Decision (owner, 2026-10-13): wait for a real sample, then build it.

## Licensing

pycdlib (LGPL-2.1) and the libyal libraries (LGPL-3.0-or-later) can be used as unmodified libraries by an
AGPL-3.0 program. dissect.apfs is AGPL like the rest of our dissect stack, so it is preferred for APFS. The
optical raw formats would be our own code, written from format descriptions, with libmirage consulted as a
reference only (no code copied).

## Proposed plan

| # | Step | Notes |
|---|---|---|
| 1 | **ISO 9660/Joliet/Rock Ridge + UDF** via pycdlib; `info`, index, browse, export, GUI; tests with ISOs from macOS, xorriso and Windows (an Azure VM with `oscdimg` or IMAPI2) | The most common format; unlocks the optical containers |
| 2 | **Raw optical containers**: BIN/CUE and MDF/MDS first (2352-byte sectors: sync, header, data, ECC mapped to 2048-byte data sectors; track tables), then NRG, CCD; CDI last (least documented) | Our own small parsers; a cue sheet or MDS descriptor is a second blob next to the image |
| 3 | **DMG**: our own UDIF reader (the `koly` trailer, the `blkx` tables, chunk decompression on demand; zlib, bzip2 and LZMA are in the standard library, LZFSE and ADC need a decoder) so chunk fetches go through our cache and batching, or libmodi if that proves enough; then dissect.apfs for APFS and libfshfs for HFS+ | Encrypted DMGs: a later step (AES with a password-derived key) |
| 4 | The GUI's blob browser and `azure blobs` list `.iso`, `.dmg`, `.bin`/`.cue`, `.mdf`/`.mds`, `.nrg`, `.cdi`, `.ccd` too | Small |

## Sources

- [pycdlib](https://github.com/clalancette/pycdlib); ECMA-119 (ISO 9660), the Joliet specification,
  ECMA-167 / OSTA UDF.
- [dissect.apfs](https://github.com/fox-it/dissect.apfs), [dissect.hypervisor](https://github.com/fox-it/dissect.hypervisor),
  [dissect.target](https://github.com/fox-it/dissect.target).
- libyal by Joachim Metz: [libfshfs](https://github.com/libyal/libfshfs), [libfsapfs](https://github.com/libyal/libfsapfs),
  [libmodi](https://github.com/libyal/libmodi) (and its format documentation), [libodraw](https://github.com/libyal/libodraw).
- [CDEmu / libmirage](https://github.com/cdemu/cdemu) (GPL-2.0): optical image formats, as a reference.

## Prefetch planners (2026-10-14)

Measured first ([benchmarks](../benchmarks.md#optical-and-apple-images-over-https-prefetch-planners-2026-10-14)):
cold indexing of large remote images was 3 to 20 times slower than warm, nearly all of it round trips. Two
planners (`cdexp/planners.py`) now fetch the metadata in parallel before the readers walk it:

- ISO 9660 and Joliet: the path table of each descriptor lists every directory's first sector. One batch fetches
  those sectors; a second fetches the rest of every directory longer than one sector (its length is in its "."
  record). Runs before pycdlib opens the image.
- HFS+: the volume header's extents of the catalog, extents overflow and attributes files, in one batch (in a DMG,
  mapped to the compressed chunks behind them); then, from the extents overflow file just fetched, the catalog's and
  attributes file's extents past the header's eight (a full, fragmented volume grows its catalog a block at a time),
  each only as far as the file's size. Runs before libfshfs opens the volume. On the 16 MB test volume whose catalog
  continues there, indexing over HTTP took 5 requests instead of 10; a large volume was not measured.

Not planned, after measuring: UDF (a 6 GB Windows ISO indexes in 7 requests). Not measured: APFS (no large public
APFS image was at hand); its B-tree nodes are known level by level only, so a planner would batch per level.
