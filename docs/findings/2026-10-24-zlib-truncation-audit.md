# Audit: decompressed data accepted when its stream is cut short (2026-10-24)

**Why:** reviewing the dissect.evidence#63 fix found that `zlib.decompressobj().decompress(data, limit)` returns what
it has, with no error, when a stream is (a) cut short or (b) missing its zlib trailer (the Adler-32), where
`zlib.decompress(data)` raises. Code using it must check `engine.eof` (or verify otherwise). A length check catches
(a) only when the cut falls before the data ends, never (b). The owner asked that cdexp's own fixes be stable, so
every `decompressobj` use in cdexp was audited (read-only, by a sub-agent; the top finding confirmed by reading
`udif.py` 206-217 and 335-344).

Assumption the fixes rest on, to confirm by test before relying on it: `eof` is True when the output exactly fills
`max_length` (ewf.py's chunk reader already relies on it).

| Site | What | Silent today? | Verdict |
|---|---|---|---|
| `udif.py:212` + `342-343` | DMG chunks: disk sectors | Yes: no `eof` check (zlib, bzip2, LZMA), and the caller **zero-pads** short output to the chunk size | **FIX, first**: raise when the stream did not end; raise instead of padding |
| `vmdk.py:271` | streamOptimized grains: disk sectors | (a) caught by length except the last grain (zero-padded); (b) never | **FIX** |
| `ad1.py:477` | AD1 chunks: file contents | (a) caught; (b) a trailer simply absent passes | **FIX** |
| `aff.py:227` | AFF pages: disk data | (a) caught by length; (b) never | **FIX** |
| `aff4.py:542` | AFF4 zlib chunks: disk data | (a) caught by length; (b) never | **FIX** |
| `ewf2.py:143` | EWF2 device info / case data: image geometry (`ts`, `bp`, `sb`) | Both | **FIX** |
| `ewf.py:233` | EWF header sections: case details | Both | **FIX** (a warning and empty details may be better than refusing the image) |
| `pstcarve.py:240` | carved PST/OST message blocks | Both; no check against the footer's size | **FIX**: return None (already "not recovered") unless `eof` and the exact size |
| `pdfmeta.py:162`, `191` | PDF object streams, XMP: document metadata | Partly | **FIX** (low): skip a stream that ended before both the cap and `eof` |
| `pcap.py:545`, `549` | HTTP bodies undone from gzip/deflate, hashed and reported | Yes: a truncated or unverified body is hashed as the entity; a body that failed to decode is hashed still compressed | **LABEL**: say so in the row |
| `aff4.py:544`, `qcow.py:344`, `erofs.py:413`, `archive/zip.py:252`, `archive/cab.py:391` | raw deflate (no trailer) | (a) caught by exact lengths; (b) n/a | OK |
| `ewf.py:479`, `pstcarve.py:398`, `archive/stream.py:85`, `264`, `zstdframe.py:45` | EWF chunks, PST scan, archive streams, zstd | `eof` already checked | OK |

## Status

- Recorded 2026-10-24; fixes to follow, each with a test that fails on the old code, in the priority order above.
- The eof assumption confirmed: zlib, bzip2 and LZMA each set `eof` when the output exactly fills the limit, and
  not when the stream is cut short (sizes 512, 4096 and 65536; zeros, random and patterned data; zlib levels 0-9).
- Fixed: `udif.py` (b647e71: refused, not zero-filled; a decompression bomb refused too, where it was cut to the
  chunk size), `vmdk.py` (grains), `ad1.py` (chunks), `aff.py` (zlib and LZMA pages), `aff4.py` (zlib chunks; the
  Evimetry and pyaff4 reference images still read and verify), `ewf.py` header sections and `ewf2.py` device
  information and case data (refused, as a header that does not decompress already was; FTK Imager's E01s still
  read), `pstcarve.py` (a block cut short, or short of its footer's size, is not recovered), `pdfmeta.py` object
  streams (the last object dropped when the stream does not end: cut at each of its lengths, the old code gave a
  CreationDate of 14:00 for 14:32 and garbage titles). PDF XMP needs no change: `_xmp` reads only a packet with its
  closing `</x:xmpmeta>` that parses as XML, so a cut packet gives no values. Refusing every PDF stream without its
  Adler-32 was not done: writers omit it and readers accept that, so it would lose metadata from whole documents.
- Labelled: `pcap.py` HTTP bodies carry `decoded` (`whole`, `in part`, or `no`: hashed as sent). Every site in the
  table is now fixed, labelled or checked.
