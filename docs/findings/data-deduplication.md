# Windows Data Deduplication on disk

Data Deduplication (Windows Server 2012 and later) cuts files into chunks, keeps each distinct chunk once in a chunk
store, and replaces each file's data with a reparse point. Cloud Disk Explorer rebuilds such files from the chunk
store (`cdexp/dedup.py`). Microsoft does not document the format. This page records what we found on volumes that
Windows Server 2012 R2, 2016, 2019, 2022 and 2025 deduplicated, and how it compares with the two public readers.

## Sources

- **Our test volumes** (2026-10-17 and 18): `tests/azure/seed-dedup.ps1` on Azure VMs with Windows Server 2012 R2 (build
  9600; Azure no longer offers it as such, so Microsoft's HPC Pack 2016 compute-node image built on it), 2016 (14393),
  2019 (17763), 2022 (20348) and 2025 (26100). Each volume is 1 GiB of NTFS with eight files (random, copied, edited,
  text, one random block repeated 64 times, a file under the 32 KiB minimum, a nested file, a deleted file), optimized,
  then edited and optimized again with garbage collection, then edited once more. Windows' SHA-256 of every file after
  each step is in `tests/fixtures/dedup-VERSION.json`. 2019 and 2025 wrote what 2022 wrote: reparse format 0x0103 with
  the recall bitmap inline, and a chunk store with the same files. 2012 R2 writes 0x0201 (below).
- **Jean-Pierre André's ntfs-3g deduplication plugin** (`dedup.c`, GPLv2+, 2016-2018): reparse formats 0x0102 and
  0x0201, the stream and data containers, the redirection table, and the plain LZ77 compression.
- **Stefano Moioli's ManagedDedup** (`DedupReparsePointParser.cs`, MPL-2.0, January 2026): reparse format 0x0103,
  the header checksums and the compression methods.

Both are in [github.com/smx-smx/ntfs-3g-dedup-plugin](https://github.com/smx-smx/ntfs-3g-dedup-plugin). We used them
as references only and wrote our own reader. Neither checks its output against the file Windows wrote, and André
warns that unexpected cases break his. A [blog post](https://7h3kn0w3r.github.io/blog/windows-data-deduplication/)
describes the layout without byte offsets.

## The chain from a file to its bytes

| Step | Where | What it holds | Check |
|---|---|---|---|
| Reparse point | The file's `$REPARSE_POINT` (tag 0x80000013), **non-resident** | The chunk store's GUID; the stream (ID, sequence number), where its stream map is, its size and a 16-byte digest; the recall bitmap, if any | CRC-32 of the whole; in 0x0103, a CRC-32 per record |
| Stream map | `ChunkStore\{GUID}.ddp\Stream\{ID}.{GENERATION}.ccc` (the newest generation) | A "Ckhr" header (0x68 bytes) and "Smap": one 64-byte entry per chunk (sequence number, container, offset, end in the file, stored size, digest); a large map continues in further records ([large files](#large-files)) | CRC-64 of the header; sequence number, size and digest against the reparse point |
| Redirection table | Same file, at 0x3000: "Rrtl", then (sequence number, offset) pairs from 0x3020 | Where a stream map is now, if it moved | CRC-64 of the header |
| Chunk | `ChunkStore\{GUID}.ddp\Data\{ID}.{GENERATION}.ccc` | A "Ckhr" header (0x58 bytes: compression method at 0x20, digest at 0x28), then the chunk | CRC-64 of the header; sequence number, size and digest against the stream map entry; **the digest is the first 32 bytes of the chunk's SHA-512** |

- **Reparse formats.** Server 2016 writes 0x0102: after the format, length and an entry count, a table of (type, size,
  offset) entries. Type 9 is the store GUID, type 8 of 64 bytes the stream reference, type 8 of 4,096 bytes the recall
  bitmap, and the two type-3 values are the recall unit (2^12) and the bitmap's depth. André reads the same data at
  fixed offsets. Server 2022 writes 0x0103: records "FeRp" (file), "RbRp" (recall) and "DdRp" (dedup), each a magic, a
  CRC-32 of the rest, and a table of (type, size, offset) entries, offsets from the record's start. Moioli's parser
  reads these; it does not know the recall bitmap entry. Server 2012 R2 writes 0x0201, a fixed layout (offsets from the
  format): the size of the file at 8 (its one stream covers all of it), two recall fields at 16 (0 and 0 when nothing
  was recalled; 0x129 and 1, the depth, on the recalled file; 0x129 is not explained), the store GUID at 24, a time at
  48, and the 64-byte stream reference at 56 with a **32-byte digest** where 0x0102 has a 16-byte digest, the end and
  the begin (the stream map's header holds the same 32 bytes at 0x38). A recalled file adds a 4 KiB first-level bitmap
  before the CRC-32. Two 32-bit values at 40 (0x400040, and 0x40 or 0x1040 with the bitmap) are not explained either.
  Only these two lengths (124 and 4,220 bytes) are read.
- **Non-resident.** Every deduplicated file on the test volumes has a non-resident `$REPARSE_POINT`, even at 264 bytes.
  Cloud Disk Explorer read reparse tags from resident attributes only, so until 2026-10-17 it did not see the tag,
  and exported deduplicated files as their sparse `$DATA`: all zeros, with no error. The index now reads non-resident
  reparse points, and reading a file checks its MFT record for a reparse point the index does not know.
- **Checksums.** The CRC-64 is the CRC-64/NVME polynomial (reflected, 0x9A6C9329AC4BC9B5) started from zero, not
  from all ones as in ReFS, and inverted at the end (as in ManagedDedup). The container header ("Cthr") has one too,
  at 0x38.
- **Compression.** Text chunks used method 2, plain LZ77 ("XPRESS", [MS-XCA] 2.4); random chunks were stored as they
  are (stored size equal to their size). Methods 1 (LZNT1) and 3 (XPRESS Huffman) are decoded but were not seen;
  the SHA-512 digest checks them as well.
- **Same chunks across versions.** The same files were cut into the same chunks (the same ends and digests), by
  2012 R2, 2016 and 2022 (2012 R2 and 2016 compared chunk by chunk).

## Files written to after optimization

Writing to a deduplicated file does not undo it: Windows recalls the written range into the file's own clusters
and records it in a bitmap, one bit per 4 KiB (512 bytes on 2012 R2). The rest of the file stays in the chunk store,
**as it was before the write**: on every volume the chunk store still held `text.txt` as it was before its last
change (Windows' earlier hash), a record of earlier contents.

- **Server 2022:** the bitmap is in the reparse data (`RbRp`): 4,092 bytes of bits and a CRC-32 of them. The 4 KiB
  write at 3 MiB set bit 768 alone.
- **Server 2016:** the bitmap is in `ChunkStore\{GUID}.ddp\COW\{STREAM}\{SEQUENCE}.00.RB`, and the bitmap in the
  reparse data says where. That file is two copies of a header page "RkBm" (the stream, the sequence number, a
  counter), slots 0 and 1, then two slots per bitmap page: page p in slots 2 + 2p and 3 + 2p, one of them current.
  Bit b of the reparse data's bitmap says that page b / 2 is current in slot b + 2. The 4 KiB write at 3 MiB set bit
  0 there and bit 768 in slot 2; the writes at 20 MiB and 200 MiB of a 300 MiB file (`dedup-recall-2016`) set bits 0
  and 2, and the pages in slots 2 and 4 have bits 5120 and 18464 (page 1 starts at unit 32,736). The type-3 value
  beside the unit was 1 in both cases, so it says "in the COW file", not how many pages.
- **Server 2012 R2:** the same layout, the top bitmap in the reparse data (0x0201), but one bit per 512 bytes: the
  4 KiB write at 3 MiB set bits 6144-6151 of page 0; the writes at 20 MiB and 200 MiB set top bits 2 and 24, slots 4
  and 26, pages 1 and 12 (16 MiB of units per page). Here the recall value was 1 and 2 with one and two pages.
  Nothing in the reparse data or the `COW` file was found to give the unit, so it is taken from these volumes; every
  rebuilt file matching Windows' hash, and its earlier version matching the earlier hash, check it. On the first
  volume the second header copy failed its CRC-32 and on the second it held: a reader looking for "the slot whose
  CRC-32 holds" among slots 1 and 2 (as ours did before) is right only by chance.
- On the 2016 volume a second `COW` file belongs to the first stream of `huge.bin`, which was never written to: one
  page, in slot 34, with 32,224 bits set. The file's reparse data names no recall bitmap, so nothing reads it; what
  writes it was not found.
- Cloud Disk Explorer reads that earlier version: `cat --before-recall`, and `cp` exports it as
  `NAME[before-recall]` (the index marks such files; `find --with recalled`). On every volume its SHA-256 is the
  one Windows gave `text.txt` before the write. Only the units the bitmap marks differ, so it shows exactly what
  the writes replaced.
- NTFS allocated 64 KiB for the 4 KiB written (a sparse file's allocation unit), and the other 60 KiB read as zeros:
  the allocation does not say what was recalled, the bitmap does. Taking the allocated clusters gave the wrong hash.

- **Server 2019, past 128 MiB** (`dedup-recall-2019`): the 0x0103 bitmap in the reparse data covers 128 MiB of 4 KiB
  units, and a write past that moves the bitmap into a `COW` file laid out as 2016's: the writes at 20 MiB and 200 MiB
  set top bits 0 and 2, slots 2 and 4 held bits 5120 and 18464, and the `RbRp` value beside the unit became 1. The
  `RkBm` header gives the sequence number before the stream ID (2016: the stream first) and, at 0x20, the 16 bytes
  of the `RbRp` record's type-12 value. A 4 KiB write at 2.5 GiB of the 3 GiB `huge.bin` set top bit 40 alone (page
  20, slot 42) in the `COW` file of the file's first stream, though the write falls in the third: the bitmap covers
  the file, not a stream. Every file and its earlier version matched Windows' hashes. Server 2022 and 2025
  (2026-10-20, the same seed) wrote the same: format 0x0103, top bits 0 and 2 for the writes in `big.bin`, bit 40 alone
  for the far write in `huge.bin`'s third stream, three 1 GiB stream references, 36,867 chunks; every file and its
  earlier version matched Windows' hashes with the reader unchanged.

## Large files

A stream map holds 64 bytes per chunk, so a large file's map is large: 3 GiB of the test data was 36,865 or 36,867
chunks (`dedup-recall-*`, `huge.bin`). The versions tested split it in two ways:

- **Server 2016** gives the file three stream references in its reparse data (one type-8 entry of 192 bytes), each
  for 1 GiB of the file, the first in a second stream container (stream ID 0x20000). Each is an ordinary stream.
  **Server 2019** does the same in its `DdRp` record (a type-13 value of 192 bytes; 12,289 chunks each), the streams
  in containers 0x20000, 0x10000 and 0x20000.
- **Server 2012 R2** gives it one reference, whose map is a chain of three segments: stream map records with the next
  sequence numbers (2, 3, 4; 16,384, 16,384 and 4,097 chunks), each starting at the next 4 KiB boundary after the one
  before. The reference holds the number of segments (at 16 in the 64-byte entry; 1 for every other file) and the size
  of the last; each later segment's header holds the previous segment's sequence number, stream ID and offset at 0x28
  (zeros in a first segment), and all of them the stream's digest at 0x38. Chunk end offsets run on across segments.

Cloud Disk Explorer reads both: several references in order (a gap between them is refused), and a chain by finding
each segment after the one before and checking that it points back at it; the segments together are bounded by the
stream map limit. `cdexp dedup` lists a chain as one stream.

## What the chunk store keeps after a delete

Deleting a deduplicated file removes the file and its reparse point, not its stream map or chunks: garbage collection (a
scheduled job, weekly by default) does that later. Writing a file over and optimizing it again works the same way: the
new contents get a new stream, and the old one stays. Our second set of test volumes
(`tests/azure/seed-dedup-orphans.ps1`, Server 2016, 2019, 2022 and 2025, 2026-10-17) had dedup's schedules disabled;
after three deletes and one rewrite, the stream container still held all six stream maps, and each of the four that no
file names rebuilt to the SHA-256 Windows had given the file before.

Windows records these streams in a **delete log** in the stream folder, `Stream\{ID}.{N}.delete.log`: "Dlog",
a version, the stream container's ID and a CRC-32 of those 12 bytes, then one 40-byte entry per stream (sequence
number, the stream's 16-byte digest, 16 bytes of zeros, a CRC-32 of the 36 bytes before). Every volume listed
exactly the four streams; 2016 wrote a second log with the rewritten file's stream again. Neither public reader
knows these files.

After garbage collection the stream container is rewritten without them (on our first set of volumes the stream
maps of the deleted and the rewritten file were gone, the rest moved up), and the redirection table, two copies
at 0x3000 and 0x4000, gives the new offsets. `cdexp dedup` lists every stream map and rebuilds those no file
names; the deleted files' names are usually lost, as their MFT records are free and soon reused.

## What Cloud Disk Explorer checks

Every structure above is checked as it is read, and the rebuilt file must end exactly at the size the stream maps
and the file give. A file that fails any check is reported with the reason (for example `chunk 51 fails its SHA-512
digest`) and not exported; a partial copy is removed. On the test volumes every file matched Windows' SHA-256 on
all four versions, including the file optimized again after an edit and the partly recalled one
(`tests/test_dedup.py`).

## Not covered

- 0x0201 layouts other than the two seen.
- A file with a stream map chain on 2016, or several references on 2012 R2 (each version did the other there).
- Volumes from Windows Server 2012 (not offered by Azure any more), and the Hyper-V and backup usage types.
- Chunks that no stream map names any more (after a garbage collection that removed the stream maps but not
  yet every chunk) are not listed. Streams no file names are, and earlier versions of recalled ranges are read
  (see above).
