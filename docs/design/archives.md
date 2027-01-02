# Archives over range reads

Evidence often arrives packed: a triage collection zipped by a responder, a `tar.gz` of `/var/log`, a 7z or
RAR file found in a user's profile, a Windows update cabinet, or a whole disk image inside a zip. Cloud
Disk Explorer opens these the way it opens disk images, from a blob, any HTTPS URL with range requests, or a
local file, and reads only what it needs. Code: `cdexp/archive/`, `cdexp/inner.py`.

## How each format suits range reads

| Format | Where the file list is | Reading one member | Listing a remote archive |
|---|---|---|---|
| zip | central directory at the end | its own bytes: stored ones directly, others decompressed alone | one read near the end (the end record and the directory) |
| tar | a header before each member | its own bytes, directly | one header per member; the page cache fetches 1 MiB at a time, so many small members share a read |
| tar.gz, tar.bz2, tar.xz | inside the compressed stream | decompress up to the member | the whole archive, once |
| .gz, .bz2, .xz (not a tar) | one member | decompress up to the offset | the whole file, once, to learn the size |
| 7z | header at the end (usually compressed itself) | decompress its "folder" up to the member; a solid archive puts many files in one folder | two or three reads |
| cab | header, folders and files at the start | decompress its folder up to the member (MSZIP, LZX, Quantum) | one or two reads |
| RAR 4 and 5 | a header before each member | stored members directly; compressed ones by `rardec.py` (a port of libarchive's decoders) | one header per member |

`stream.Decompressed` gives any compressed stream a seekable face. For zlib streams (gzip and deflate) it
keeps a copy of the decompressor every 16 MiB of output on the first pass, so a later read restarts at most
16 MiB before the wanted offset; bzip2 and LZMA decompressors cannot be copied, so a read behind the current
position starts again from the beginning. Concatenated gzip, bzip2 and xz streams (pigz, pbzip2, `cat a.gz
b.gz`) are read on, and counted. When the source is remote, compressed input is fetched ahead in 32 MiB
batches; a compressed zip member's bytes are fetched in one go before it is decompressed.

## What is decompressed here, and what is not

Decompressed by Cloud Disk Explorer itself, with Python's zlib, bz2 and lzma modules (zlib, bzip2 and
liblzma underneath) and its own code:

- zip: stored, deflate, bzip2, LZMA (method 14), Zstandard (93), xz (95).
- tar inside gzip, bzip2, xz or Zstandard; GNU and pax sparse members (holes read as zeros). Zstandard uses
  Python 3.14's `compression.zstd` or the `zstandard` package (fed 4 KiB at a time, so a frame that expands
  enormously cannot fill memory first).
- 7z: LZMA, LZMA2, Deflate, BZip2, Copy and Zstandard (7-Zip ZS), followed by the branch filters for x86 (BCJ), ARM, ARM Thumb,
  PowerPC, SPARC and IA-64, and by Delta. liblzma runs those filters only in front of LZMA or LZMA2, so the
  output of Deflate, BZip2, Copy and LZMA1 is passed to liblzma as LZMA2 "uncompressed" chunks; the LZMA2
  end marker then makes the filters give up the bytes they hold back (LZMA1 has no end marker in 7z, so its
  end is known only from the folder's size).
- cab: none, MSZIP (each 32 KiB block a deflate stream primed with the previous block's output) and LZX
  (window 2^15 to 2^21, Intel E8 translation, uncompressed blocks, matches that run on into the next
  block). The LZX decoder is our own, written from [MS-PATCH] with the frame and alignment rules libmspack
  follows.
- gzip, with `indexed_gzip` installed (`[gzip]`) and an archive of 32 MiB or more: Python's zlib cannot save its
  state, and resuming deflate needs a block's bit position, which it does not report, so the in-memory
  checkpoints are lost on reopening. `stream.IndexedGzip` reads through indexed_gzip (zran's seek points every
  16 MiB, each with its 32 KiB window) and saves the index in the disk's cache folder as it grows (every 8 points,
  at the end of the stream, and when a tar listing finishes; a partial index is valid, reading past it extends
  it). Measured on a 455 MiB .tar.gz (224 MB): `cat` of its last member after reopening, 1.16 s without the
  index, 0.29 s with it (most of that Python's start-up); the index was 928 KiB. The member count and trailing
  bytes still come from the ordinary decompressor, which runs only when they are asked for (`check-archive`).
- cab Quantum: our own decoder, written from Matthew Russotto's research as libmspack's qtmd.c (Stuart Caie,
  LGPL-2.1) describes and implements it, consulted only: an adaptive arithmetic coder over nine frequency models,
  32 KiB frames, position slots; a 0xFF appended after each block, as libmspack does, to find the end of a frame.
  Checked on one real member only (libmspack's 59-byte test, its expected MD5); no Quantum cabinet made by
  Microsoft's tools was found, and cabriolet's Quantum compressor writes streams neither 7-Zip nor this decoder
  reads. A cabinet keeps no checksum of decompressed data, so each Quantum member carries a caution (in `stat` and
  the GUI) to confirm its contents with 7-Zip or cabextract.
- RAR: `cdexp/archive/rardec.py`, a Python port of libarchive 3.7.7's own RAR decoders (BSD-2-Clause: Grzegorz
  Antoniak's RAR 5 reader; Tim Kientzle's and Andres Mejia's RAR 2.9-4.x reader) and of PPMd variant H from
  libarchive's `archive_ppmd7.c` (Igor Pavlov, public domain, after Dmitry Shkarin's PPMd var.H). libarchive's
  decoders are written independently of RARLAB's unrar source, whose licence forbids using it to re-create the
  RAR compressor; nothing here comes from unrar. Covered: RAR 5 (LZ with the Delta, E8, E8E9 and ARM filters,
  dictionaries up to 4 GiB as far as the data reaches: the history kept in memory is the declared dictionary or
  the member's declared size, whichever is smaller, and at most 4 GiB, as unrar allocates; a block's output is
  passed on every 4 MiB), and RAR 2.9-4.x (LZ, PPMd variant H, and the standard
  RarVM filters E8, E8E9, Delta, RGB and Audio, recognised by their program's CRC-32 as libarchive does). The
  window is a linear buffer trimmed behind the output; in a solid archive the decoder of the previous member is
  kept, so reading members in order decodes each once, and a member out of order is decoded through the ones
  before it. Every member is checked against its CRC-32 (or its CRC-32 MAC when encrypted). Not covered, and
  then handed to bsdtar or 7-Zip if installed (whether they read these was not checked: no samples): RAR 7's
  algorithm version 1, RAR 1.5-2.6 compression,
  RarVM programs other than the standard ones, and filters inside PPMd data (libarchive refuses those too). Speed
  in pure Python: a few MB/s for LZ; for PPMd about 430 KB/s on text with an 8 MiB model and 250 KB/s when a
  1 MiB model keeps filling and restarting (measured on the development Mac with CPython 3.13; the first version ran at
  250 and 140). The model's arena is read and written with `struct`, a context's four fields in one call, and
  the escape path's scans are C-level (slices, `accumulate`, `bisect`). The RAR test archives are too small to
  fill a model, so `ppmd-h-restarts.bin` (a stream from a benchmark encoder driving the same model, decoded
  identically by the first version) keeps the restart and sub-allocator paths tested. The decoder was checked against 73 RAR test
  archives from libarchive's test suite (every member's CRC-32; 64 members byte for byte against bsdtar 3.7.7, the rest are in volume sets, encrypted,
  or beyond what bsdtar reads), its crafted archives and 400 randomly damaged ones (each fails with an error).

Read through an external program, when one is installed: libarchive's `bsdtar` first, then 7-Zip (`7zz` or
`7z`). This covers the RAR methods `rardec.py` does not decode (above), 7z BCJ2, PPMd and the ARM64 and
RISC-V filters (Python's lzma module does not expose them), and zip Deflate64 and PPMd. A zip member is
passed alone, as a one-entry zip made from its central directory entry and its data, so the program cannot
read another entry of the same name that the central directory does not list; a member whose local header
differs from the central directory in its encryption or method is not passed at all. For RAR the whole
archive is passed through a pipe, and for 7z as a temporary copy (it must be seekable). The program runs in a
session of its own with no terminal (its input is the archive or nothing), so one that wants a password fails
instead of prompting on the examiner's terminal. Its output comes through a pipe and it is stopped once it
writes more than the member's size; what it writes must match the CRC-32 the archive records. A program that
does not finish within a deadline (30 seconds, or 2 MiB/s of archive if longer) is stopped: libarchive's own
test suite has a RAR file that sends bsdtar 3.7.7 into a loop. A listing reads symbolic link targets through a
program for at most 16 members, and only from an archive of 64 MiB or less. What neither program reads (Zstandard plus SPARC in 7z) is listed
with the reason.

Decrypted with a password the investigator supplies (`cdexp unlock`, `cdexp/archive/crypto.py`): zip
ZipCrypto (the 12-byte header's check byte tests the password; the key state is kept every 1 MiB so reads can
jump; a password that is not ASCII is tried in UTF-8 and in some 30 code pages, as Windows Explorer writes it in the DOS page of its system, and where the one byte fits for
several of these forms, the member's CRC-32 tells which is right), WinZip AES AE-1 and AE-2 (PBKDF2-HMAC-SHA1, AES in counter mode with WinZip's little-endian counter,
the 2-byte password check, and for AE-2, which stores no CRC-32, the HMAC-SHA1 checked by `check-archive`), PKWARE
strong encryption with AES (APPNOTE 7.2-7.3: the decryption header; master key DeriveKey(SHA-1(password)), which
decrypts the random data, PKCS#7 padded, so a wrong password shows; file key DeriveKey(SHA-1(IV + random data));
the verification block and the file data one AES-CBC stream; DeriveKey, which APPNOTE does not define, as 7-Zip's
ZipStrong.cpp and Microsoft's CryptDeriveKey give it: SHA-1 of the digest in 0x36 and in 0x5C padding; an
encrypted central directory the same way, then inflated, its encryption described by the version-2 Zip64 end
record; checked on SecureZIP archives from zip.js's tests), and 7z AES-256 (SHA-256 key stretching over 2^N rounds, AES-CBC, any block decrypted on its own), including an
encrypted file list. The password is never taken on the command line; it is saved 0600 with the volume keys.
RAR is decrypted too: RAR 5 (PBKDF2-HMAC-SHA256 key, password check value, CRC-32s made into MACs when flag
0x02 says so) and RAR 3/4 (RAR's SHA-1 key derivation over 2^18 rounds, including its altered SHA-1 for passwords
long enough to fill a block; no password check, so the CRC-32 decides), headers included. A stored member is
decrypted here, and a compressed one is decrypted on the way into `rardec.py`. A member of a volume set is
decrypted piece by piece, each piece with the salt and IV of its own volume's header, which is how RAR writes
them; no encrypted volume set is among the test archives, so that path is not yet checked on a real one. Only
for a method `rardec.py` does not decode is a plain copy of the archive written for bsdtar (every member
decrypted, its encryption record removed, headers rewritten with new CRCs). Not decrypted: PKWARE strong
encryption with certificates (a list of recipients), with an algorithm other than AES (DES, 3DES, RC2, RC4 and
others), or whose random data is under 3DES; each is refused with the reason. Several passwords can be given;
each member takes the first that fits (zip and RAR 5 by their password checks, RAR 3/4 by the CRC-32).

## Split sets

`cdexp/parts.py` finds a set from its first part, beside it (a local folder, or the same URL with the same SAS
query), or takes `parts:A+B+...`, and joins the parts end to end (`ConcatDisk`, which remembers where each part
starts and sends prefetches to the right part). A byte split (`.001`) needs nothing more: 7z, zip or a raw or VHD
image is read from the joined bytes. A split zip (`.z01`...`.zip`) records, for each member and for the central
directory, the part it starts on and the offset in that part; the zip reader adds the part's start. RAR
volumes each begin with their own signature and main header: the RAR reader walks them in turn, and a file split
across volumes (flagged "continues in the next" and "continues from the previous") becomes one member with its
pieces in order; the last piece's header holds the whole file's CRC-32. bsdtar reads a set's compressed members
from the volumes joined into one stream, as libarchive reads sets. A cabinet set is found from the first cabinet
by the next-cabinet names in each header; a folder that continues into the next cabinet becomes one folder, a data
block split between two cabinets (its first part has an unpacked size of 0) one block, and a file listed by both
cabinets one member.

## Self-extracting archives

A self-extracting zip is a program with a zip appended: its central directory, found from the end, gives every
offset (shifted by the program's length). A self-extracting 7z or RAR has the archive after the program, with
offsets from the archive's own start. When a file starts as a Windows (`MZ`) or ELF program and is not otherwise
an archive, its first 4 MiB are searched for the 7z and RAR signatures, and a hit counts only if the header there
passes its CRC (the 7z start header; the RAR 4 main header; the RAR 5 header): self-extractor programs carry the
signature themselves, as a constant, and libarchive's samples were made with real ones. The archive is then read
from that offset, and `info` and the GUI say how much program comes first.

## Checking members

`check-archive` (Check archive in the GUI) reads every member and checks it against what the archive
recorded: the CRC-32 of zip, 7z and RAR members, the checksum of each cabinet data block, and the checks built
into gzip, bzip2, xz and Zstandard streams (for a tar inside one, the whole stream). For zip it also compares
each member's local header with its central directory entry, since tools read one or the other and an edited
archive can show one name and extract another. tar has no checksum of the data. Some streams carry no check
either: an xz stream made with `--check=none`, a Zstandard frame without its content checksum (the library's
default), and a cabinet member whose blocks only partly carry checksums are reported as `unchecked`, not
`ok`. Tested on deliberately damaged
copies of the fixtures: a flipped byte in deflate data, in stored 7z data, in a cabinet block and in a gzip
stream, and a name changed in a zip local header only.

## Names, duplicates and hostile archives

Member names are evidence. They are kept as stored and shown with the same escapes as file system names: a
`..` component becomes `\x2E\x2E` (shown as a name, never followed), a leading `/` or a drive letter is
dropped from the path and kept as a note, bytes that are not valid in the name's encoding are shown as
`\xNN`. Zip names are UTF-8 when flagged or when they decode as UTF-8 (macOS Archive Utility does not set
the flag), otherwise code page 437; RAR 4 names use its own Unicode encoding when present; cabinet names are
UTF-8 when flagged, otherwise taken as Windows-1252 (the writer's ANSI code page is not recorded).

When an archive stores the same path more than once, the last copy (the one an extraction keeps) has the
name and earlier copies are named `NAME;1`, `NAME;2`, ... A file whose path a directory also has is renamed
the same way. Directories with no entry of their own are made up from the paths below them, and say so.

Counts and sizes read from an archive are checked before they are used: a 7z header that claims more items
than it has bytes, a RAR 5 header over the 2 MiB the format allows, or a 7z header past the end of the file
is refused with a reason. Since the security review (2026-10-15) also:

- 7z: a header is read or decoded up to 1 GiB, and past 64 MiB to no more than 1024 times its packed size; at
  most 65,536 files plus one per byte of archive; coders bound in a loop, or streams bound twice, are refused;
  only the two most recent folder decompressors are kept.
- tar: a header record (a GNU long name, a pax header with a sparse map) is read up to 64 MiB; a negative member
  size, which sends Python's `tarfile` back to the same header (CVE-2025-8194), is refused.
- zip: the central directory is read 4 MiB at a time, the end-record search looks for a directory outside the
  last 64 KiB at most 16 times, and an encrypted central directory is decrypted up to 1 GiB and inflated no
  further than its declared size.
- The directories made up from member paths may hold 64 M characters of path in all (one deep path of n
  components makes n of them).
- Cabinets: an MSZIP block stops at its declared size, and decoder states are saved (every 256 blocks at first,
  at most 16 states) so a member read out of order restarts near it, not at the folder's first block.
- RAR: at most 8192 filters may wait for their data; RAR 3/4 table blocks and PPMd model changes are limited by
  the output they produce; a Delta or Audio filter's channel count is cut to its block's length; encrypted
  members are decrypted 1 MiB at a time; RAR 5 key derivation may cost at most 2^28 PBKDF2 rounds per password
  per archive (real archives reuse one salt).
- 7z: an AES key is derived once per salt (each folder has its own IV but, from 7-Zip, the same salt), and one
  password may cost at most 2^25 SHA-256 rounds per archive: 64 keys at 7-Zip's default 2^19, 2 at the 2^24
  the reader accepts.
- Amiga files that name a data block twice are refused, and hard links are resolved by the block they name.

An archive past one of these limits is an error, not a partial listing. A crafted RAR 5 member that declares a
4 GiB dictionary and a 4 GiB size can still use about 4 GiB of memory, as unrar would. Errors a damaged archive causes in the readers are reported as such, never as a
crash. 105 malformed archives from libarchive's and libmspack's test suites (10 7z, 59 cab, 35 RAR, one
compressed RAR) were run through the readers, every member read: each gives a listing or a reason, none
crashes, and the one that sends bsdtar into a loop is stopped at the 30-second deadline (two are kept in
`tests/fixtures/archives/libarchive/`).

## A disk image inside an archive, or an archive inside a disk

`inner:SOURCE#[VOLUME:]PATH` opens one file of another source as a disk. The file is found through the
volume's index and read the way `cat` reads it, so the outer source can be an archive (a VHDX in a zip) or
any file system Cloud Disk Explorer reads (a zip, ISO or VHDX on an NTFS volume of a cloud disk). Containers
inside are unwrapped as usual (VHD, VHDX, DMG), and an archive inside is browsed as volume 0:

```sh
cdexp info "inner:evidence.zip#/images/web01.vhdx"          # VHDX, dynamic, ...; /images/web01.vhdx in volume 0 of evidence.zip
cdexp ls "inner:vm-disk#1:/Users/bob/Downloads/loot.7z" /   # a 7z on volume 1 of a saved cloud disk
```

Where the file's bytes lie unchanged in the outer source (a stored member, any file of a file system),
reads go straight to them and are fetched in batches. Inside a compressed member every read is a
decompression; random access into a deflated disk image restarts up to 16 MiB back and is slow. Storing a
disk image in a zip without compression (`zip -0`) keeps it fast to read.

## Tested on

- Archives made for the tests (`tests/fixtures/make-archives.py`): Python's own zip and tar writers (fixed
  times and owners), 7-Zip 26.04 (solid, non-solid, Deflate, Copy, BCJ + LZMA, PPMd, encrypted), gcab (MSZIP,
  stored), GNU tar (a sparse member); and odd layouts written by hand: duplicate names, `..`, absolute and
  drive-letter paths, a code page 437 name, a UTF-8 name without its flag, a self-extracting stub in front,
  an encrypted member, Zip64 records.
- libarchive's test archives: the readers were first compared on 67 7z, 7 cab and 22 RAR files with bsdtar
  3.7.7 and with the CRC-32 each 7z and RAR archive stores; the RAR decoder was later checked on 73 of its RAR
  test archives (above). Not all are kept: `tests/fixtures/archives/libarchive/` holds 42 of them (25 RAR, 8 7z,
  6 cab and three self-extracting samples: a 7z in a Windows program, RAR 4 and RAR 5 in Windows programs), and
  its `volumes/` folder 18 parts of three RAR volume sets (see its README).
- Split sets: a 7z in four `.001` parts and an Info-ZIP split zip in four parts (`tests/fixtures/archives/split/`),
  found from their first part locally and over HTTP and given as `parts:`; libarchive's RAR 4 and RAR 5 volume
  sets (stored, compressed and solid; every member checked against its CRC-32); a raw image in three `.001` parts.
- Decryption: zips made by Info-ZIP (ZipCrypto) and 7-Zip (WinZip AES-256, and an AE-2 copy), the 7z fixtures
  with encrypted data and an encrypted file list; wrong passwords refused by the check each format has.
- A real LZX cabinet: Microsoft's Windows Update offline-scan cabinet (`wsusscn2.cab`, 643 MB, LZX:21, one
  folder of 22,372 blocks) read over HTTPS: listing takes one request; `index.xml` reads in seconds; the cabinet
  inside it (`package2.cab`, itself LZX:21) passes `check-archive` for all 12,513 members, which checks both
  layers of LZX output against the inner cabinet's block checksums; and the first 19 MB of the folder decode
  byte for byte as bsdtar decodes them. This found two faults now fixed: a match may run past a 32 KiB frame
  into the next (Microsoft's compressor does this), and the bit reader must not carry a word read past the end of
  one frame's data into the next. Reading back within a member keeps the last 512 decoded blocks (16 MiB).
  `test_real_lzx_cabinet_over_https` repeats it when `CDEXP_NETWORK_TESTS=1`.
- Zips over 4 GiB from Info-ZIP, `ditto`, 7-Zip, .NET's `ZipFile` and Windows' `tar.exe`, and zips of 70,000
  entries, read right (research log 90). Windows PowerShell 5.1's `Compress-Archive` cannot make one: it fails on
  a file over 2 GiB.
- Not yet tested on: RAR archives with Windows NTFS streams and ACLs, tar files from Solaris or AIX.
