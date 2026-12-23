# Parser sources for the round 13 gaps

Which open-source parsers to take for the artifacts the MCP server's round 13 found missing (TODO.md), and what is
ours to build. Researched on 2026-10-22 by reading PyPI metadata and upstream source; **nothing here has been installed
or run yet**: each choice is to be checked on real evidence before it ships.

## Decision: how to take dissect.target's parsers

dissect.target (Fox-IT, AGPL-3.0) has parsers for most of these artifacts, but its plugins are bound to its `Target`
framework, and depending on it pulls in flow.record, structlog, dissect.hypervisor, dissect.evidence and more. We
**lift** the parser classes that take a file object (Prefetch, ShimCache, JumpListFile, UtmpFile, LastLogFile, the
WebCache, shellbag and USB logic), drop the Target and record wiring, keep their copyright headers, and record the
upstream commit beside each, as the `*fix.py` modules record what they patch. Separate dissect packages that are plain
parsers are taken as dependencies.

New dependencies: `dissect.database` (Apache-2.0; supersedes dissect.sql and dissect.esedb), `dissect.shellitem`
and `dissect.ole` (AGPL-3.0), `ExifRead` (BSD-3), and optionally `libpff-python` (LGPL-3.0, native: run it in a
subprocess with a timeout).

## Per gap

| Gap | Take | Build ourselves |
|---|---|---|
| 1. EXIF / GPS | ExifRead 3.5.1 (BSD-3, pure Python, file objects; JPEG, TIFF, HEIC, PNG, WebP, raw). Runner-up Pillow's `getexif` | GPS rationals to degrees; which time is which (DateTimeOriginal, OffsetTime*, GPS time, UTC); a byte cap and exception guard. Feature flag (the MCP server passes it through) |
| 1b. MP4 / QuickTime video metadata | Own (`cdexp/mp4meta.py`, 2026-11-04): ISO/IEC 14496-12 boxes, Apple's QuickTime File Format (user data; `keys` and `ilst`), 3GPP TS 26.244 (`loci`). Checked against ffprobe on FFmpeg-made fixtures in all three layouts | Only the boxes on the way to the metadata, each read capped; mvhd's time is UTC by definition but some cameras write local time |
| 2. Browser history | `dissect.database.sqlite3.SQLite3(fh, wal=fh)`: SQLite from file objects with the WAL applied, per checkpoint | Schema maps: Chrome/Edge (urls, visits, keyword_search_terms, downloads), Firefox places, Safari History.db; times (WebKit µs since 1601, PRTime µs since 1970, Mac absolute since 2001). Deleted records: no library recovers them from file objects; a freelist/freeblock carver, with DC3 sqlite-dissect as reference (1-2 weeks) |
| 2b. IE / Edge legacy WebCacheV01 | `dissect.database.ese.ESE(fh)`; runner-up libesedb (LGPL, better on dirty databases) | The Containers to Container_N mapping (lift dissect.target's `WebCache`); dirty databases: neither library replays the .log files |
| 3. Prefetch | Lift dissect.target `Prefetch(fh)` with `dissect.util.lzxpress_huffman` (MAM): run count and up to 8 run times | Version 26 (Windows 8/8.1) is missing from its table: add and test it. Runner-up libscca (LGPL, native, alpha) |
| 3b. UserAssist, Shimcache, Amcache | Lift `ShimCache(fh, ntversion)` (XP to Windows 10; Vista and 11 unnamed, to be checked); UserAssist and Amcache decoding (50-150 lines each onto dissect.regf). regipy (MIT) as a cross-check | RecentFileCache.bcf; Windows 11 Shimcache verified on a real hive |
| 4. LNK, jump lists, shellbags | `dissect.shellitem` (LNK, shell items); lift dissect.target `JumpListFile` (on dissect.ole) and the shellbag BagMRU walk | The DestList stream (MRU order, entry numbers, access times, pins; versions 1 and 3/4), about 200 lines: dissect.target skips it |
| 5a. ext uid, gid, mode | dissect.extfs: the raw `inode.inode` struct (`i_mode`, `i_uid` + `i_uid_high`, `i_gid` + `i_gid_high`, `i_links_count`, `i_dtime`) | Index columns and `stat` fields |
| 5b. Deleted ext4 inodes, jbd2 | dissect.extfs `JDB2` (walk, commits, descriptor tags with the journal's block copies) | An inode-table scan (dtime set or no links: metadata only, as ext4 zeroes extents); a jbd2 walker mapping logged blocks to inode slots and directory blocks to recover old inode copies (with extents) and old entries; revoke blocks (skipped upstream). extundelete and ext4magic are GPL-2: reference only, never copied |
| 5c. ext "journal" view | Same jbd2 walker | Per transaction (sequence, commit time): blocks written, classed as inode slot (old against current: size, mode, owner, times, dtime), directory block (entries added or removed), bitmap, superblock. The journal is a ring: coverage is short |
| 5d. wtmp, btmp, utmp, lastlog | Build with struct (about 150 lines); dissect.target's UtmpFile takes a Path and stops at a short record: cross-check only | 384-byte utmp (400 on 64-bit ARM; IPv6 in ut_addr_v6), 292-byte lastlog (296 on 64-bit ARM; uid = index, sparse), lastlog2 (SQLite, via dissect.database) |
| 5d2. systemd's journal | Own (`cdexp/systemdjournal.py`, 2026-12-23), from systemd's [Journal File Format](https://systemd.io/JOURNAL_FILE_FORMAT/); no code taken. Checked against systemd 255's `journalctl -o export` on 100 journal files of a running Ubuntu 24.04 system (7 of them `.journal~`): 3,899,570 entries and 97,474,097 fields, all the same. Every one of those files was compact, keyed-hash and zstd | The regular layout, Jenkins hashes, xz, LZ4, unlinked entries and damage are checked only on synthetic files the tests make from the document; `journalctl --verify` passes the undamaged ones, and lists the same entries and fields |
| 5e. passwd, shadow, group, sudoers | Build (text) | Shadow: the hash algorithm only (`$6$` sha512, `$y$` yescrypt, `$2b$` bcrypt ...), locked and empty markers, the day fields; **never the hash** (as the SAM reader never reads hashes). Sudoers: user and group specs, includes, NOPASSWD |
| 6. USN journal filters | ours | `ref` with a sequence number (Filter.match compares segments only); `under` keeping unresolved "?" paths on request; RENAME old/new pairing; an exclude list |
| 7. File range on the download route | ours | Byte range and tail without re-reading from the start |
| 8. Outlook OST/PST | libpff-python 20260926 (LGPL-3.0, wheels for macOS, Linux, Windows; `open_file_object`; deleted and orphan items). No pure-Python alternative; dissect has none | MAPI properties to rows (sender, recipients, times, attachments); run it in a subprocess with a timeout (native code on hostile input) |
| 9. USB device history | No library covers it all. Lift dissect.target `regf/usb.py` (USBSTOR, MountedDevices, MountPoints2, DEVPKEY 0064-0067 times); regipy's usbstor/mountdev as a cross-check | Enum\USB VID/PID, EMDMgmt (volume serial and label), MountedDevices values (MBR signature and offset, `DMIO:ID:` GPT GUIDs, `\??\` strings), a setupapi.dev.log section parser |
| 10. ZIP headers from raw bytes | Build (about 200 lines); Python's zipfile needs the EOCD; Kaitai's zip.ksy (CC0) sizes bodies from the local header and breaks on streamed ZIPs | PK-signature scan; local, central, EOCD, ZIP64; data descriptors; bounds on every length |

## Hostile input

All the dissect and regipy parsers are pure Python: a damaged file raises rather than corrupting memory, but counts
and offsets can still make them loop or allocate without bound, so each gets the caps cdexp's own readers have. The
native libraries (libpff, and libscca or libesedb if chosen) run in a subprocess with a timeout.

## Suggested order

1. EXIF/GPS (small, and the MCP server waits on it). 2. Browser history with dissect.database (WAL; deleted
records later). 3. Prefetch, Shimcache, UserAssist, Amcache (lifted). 4. LNK and jump lists with DestList, shellbags.
5. USB device summary. 6. Linux: ext owner and mode, wtmp/lastlog, accounts; then deleted inodes and jbd2. 7. USN
filters, file ranges, ZIP headers. 8. PST/OST with libpff in a subprocess.


## EWF (E01, Ex01): our own reader, dissect.evidence as a cross-check (2026-10-24)

The owner asked why EWF, unlike the dissect file systems, is read by our own code (`cdexp/ewf.py`, 2026-10-15, and
`cdexp/ewf2.py`), when the policy above takes a dissect package that is a plain parser as a dependency. No reason was
recorded when `ewf.py` was written, and dissect.evidence (Fox-IT, AGPL-3.0) had not been evaluated; on the owner's
approval it was, version 3.13, installed in the dev environment only:

- **Same bytes on clean images.** Its `EWF` reads the four E01 fixtures (EnCase 6 compressed and split, FTK split,
  linen 6 with 4096-byte sectors) identical to ours.
- **A damaged stored chunk is read as other bytes, silently.** It checks no checksum: not the section descriptors'
  Adler-32, not the Adler-32 that follows a stored chunk (it is cut off unread). One byte flipped inside a stored chunk
  of an `ewfacquire -c none` E01 comes back from it as one different byte with no error; ours refuses the chunk ("fails
  its Adler-32 checksum: damaged"). A damaged compressed chunk fails in both, through zlib's own check.
- **Unbounded decompression.** It inflates a chunk with `zlib.decompress` and no limit; ours stops at the chunk size.
- **Not there:** EWF2 (Ex01), the table2 copy of a damaged table, the error2 ranges of sectors the acquisition could
  not read, the stored MD5 and SHA-1 (so `check-image`), batched prefetch of a remote image's chunks, and L01 as files
  (its signature is accepted and read as a disk).
- Not compared: Nordvik et al.'s four E01 images (20 GiB) are in the research blob storage, which this session reads
  only with the owner's OK.

**Decision:** keep `ewf.py` and `ewf2.py` for reading evidence (a forensic reader must not return other bytes for a
damaged chunk), and take dissect.evidence as a dev dependency that the tests check ours against
(`tests/test_ewf_crosscheck.py`), as regipy is for hives. Upstream, the chunk checksum check, a bounded inflate and
EWF2 would each be worth offering to dissect.evidence; any pull request is the owner's call.

dissect.evidence also has an **AD1** reader (`dissect.evidence.ad1`) and AD1 decryption (`dissect.evidence.adcrypt`):
the first candidate for the AD1 backlog item, to be judged the same way (checksums, bounds, on real FTK Imager files)
before it is taken.

## AD1 (FTK Imager's logical images): our own reader, dissect.evidence as a description and cross-check (2026-10-24)

cdexp reads AD1 with its own reader (`cdexp/ad1.py`, `cdexp/archive/ad1fs.py`), written against real FTK Imager
8.3.0.27 output, compression 6 and 0, split in four, and encrypted with a password and to a certificate (RSA-2048:
the salt wrapped with PKCS#1 v1.5), every file checked against the source's SHA-256 (tests/fixtures/ad1-sets.tar.xz). It has the guards dissect's lacks (below): loops and repeated offsets in the entry and
metadata chains are errors, names and values are capped, a chunk table must hold the chunks the file's size needs in
order, each chunk inflates to its size and no more, an empty file reads as empty, and `check-archive` compares each
file with its recorded MD5 and SHA-1. Before, from earlier the same day, an AD1 was refused by name.

dissect.evidence 3.13's `ad1` and `adcrypt` modules, judged as its EWF reader was:

- **Reverse engineered, with unknown fields.** Its sources are FTK Imager itself and three community write-ups (pyad1,
  AD1-tools, tmairi's post); several header fields are `unk`. AD1 version 3 is parsed with version 4's header layout
  apart from the name's offset.
- **Hashes recorded, never checked.** Each file's MD5 and SHA-1 are read (meta 0x5001, 0x5002) but nothing compares
  them with the data read. cdexp would check them, as it checks AFF4-L's.
- **No cycle or bounds guards.** The `next` and `child` chains of entries and metadata are followed until they reach
  0, with no visited set: a loop in a damaged or hostile file never ends. `name_len` and `len` are taken as given.
  Zlib chunks are decompressed with no output limit.
- **Times.** `convert_ts` assumes AD1 times are UTC ("Assuming this is UTC"). Not established; it matters to every
  timeline built on them. And `ctime` falls back to the modification time when the MFT change time is missing, so a
  file shows a change time it does not record.
- **ADCRYPT.** Passphrase (PBKDF2 over a hash of it, the key's HMAC checked) or certificate (RSA PKCS#1 v1.5). Not
  checked against a real encrypted AD1.

Checked 2026-10-24 against real FTK Imager 8.3.0.27 output (made by the owner in the Windows 11 VM: a folder of
known files, encrypted with a password and split in 1 MB segments, and an AD1 of an empty folder):

- ADCRYPT: the password unlocks it (AES-256, PBKDF2 with SHA-512, 4,000 rounds; the key's HMAC checked), and every
  file read across the four segments has the source's SHA-256; the stored MD5s are FTK's CSV's.
- **A bug:** an empty file cannot be read ("total struct size too long"): an upstream report to send.
- Times: stored as text (`20261025T020714.509642`). The files were made at 19:07:14 on a clock 7 hours behind UTC,
  so FTK Imager 8.3 writes UTC, as dissect assumes; other FTK versions not checked.
- An alternate data stream on a file in the folder is not in the image (FTK's CSV does not list it either).

So, as for EWF: a reader of our own, checked against real FTK Imager output, with dissect as a cross-check (it
reads the same files the same way, the empty file apart: to report upstream). One thing dissect leaves out that the
real files settle: ADCRYPT's PBKDF2 is HMAC-SHA1 (pycryptodome's default, which dissect relies on without naming).
