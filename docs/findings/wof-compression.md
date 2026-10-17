# Finding: WOF-compressed files read as zeros (and dissect.util's XPRESS Huffman drops trailing data)

## WOF files silently read as all zeros

Windows Overlay Filter compression (`compact /exe:...`, CompactOS) replaces a file's main `$DATA`
stream with an empty, sparse stream of the original size. It sets an `IO_REPARSE_TAG_WOF` reparse
point and stores the compressed data in the named stream `WofCompressedData`. A reader that ignores
the reparse point sees a file of the correct size that contains only zeros. There is no error.

On Windows 10/11 and Server, CompactOS and `compact /exe` compress many system binaries this way,
so an investigator could hash, scan or analyse "files" that are only zeros.

Cloud Disk Explorer now reads the reparse data, which names the algorithm:

| Algorithm | Chunk size | Decoder |
|---|---|---|
| XPRESS 4K | 4 KiB | `cdexp/xpress.py` |
| XPRESS 8K | 8 KiB | `cdexp/xpress.py` |
| XPRESS 16K | 16 KiB | `cdexp/xpress.py` |
| LZX | 32 KiB | `cdexp/lzx.py` |

`WofCompressedData` starts with a table of chunk offsets (4 bytes each, or 8 bytes for files of
4 GiB or more) measured from the end of the table. A chunk whose stored size equals its size
uncompressed is stored as is. Both decoders produced files whose SHA-256 match what Windows
computed (`tests/fixtures/wof/`). A truncated or corrupt stream raises an error. It never returns
partial data. WOF chunks carry no checksum, so a corruption that still decodes to the right size
can't be detected.

## dissect.util's XPRESS Huffman decoder drops the final symbols

`dissect.util.compression.lzxpress_huffman.decompress` loops "while input remains". Its bit reader
prefetches input bytes into a 32-bit buffer, so the loop ends while the last symbols are still
buffered. In the test file, 2 of 16 WOF chunks came out as 4,095 bytes instead of 4,096 (and 5
overshot to 4,099, which is harmless once truncated). MS-XCA streams end by output length, so
Cloud Disk Explorer's decoder (`cdexp/xpress.py`) decodes until the requested size has been produced. It also
uses a 15-bit lookup table instead of a bit-by-bit tree walk.

Reported upstream as [fox-it/dissect.util#144](https://github.com/fox-it/dissect.util/issues/144).
The open upstream PR #132, which rewrites this decoder, was tested against the same Windows data
and decodes none of its 16 chunks correctly; the issue says so.

## Other reparse types that hide data

| Type | What Cloud Disk Explorer does |
|---|---|
| Data Deduplication (`IO_REPARSE_TAG_DEDUP`) | The contents are in the chunk store (`System Volume Information\Dedup`). Cloud Disk Explorer rebuilds them ([findings](data-deduplication.md)) |
| Cloud Files placeholder with no local data | Cloud Disk Explorer raises a clear error |
| EFS-encrypted file (attribute `0x4000`) | The contents are ciphertext without the user's EFS key. Cloud Disk Explorer exports them with a warning and a manifest note |
