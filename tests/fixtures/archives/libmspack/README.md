# Quantum test cabinets from libmspack

From Stuart Caie's [libmspack](https://github.com/kyz/libmspack) (commit
`55d501976171397ccd5d5a7a1ca7da065b1d9a06`), LGPL-2.1: [COPYING.LIB](COPYING.LIB). Used unchanged.

| File | Origin in libmspack | What it tests |
|---|---|---|
| mszip_lzx_qtm.cab | `libmspack/test/test_files/cabd/mszip_lzx_qtm.cab` (also `cabextract/test/cabs/mixed.cab`) | one folder each of MSZIP, LZX and Quantum; `qtm.txt` decodes to "If you can read this, the Quantum decompressor is working!" (the MD5 libmspack's test expects) |
| qtm-max-size-block.cab | `cabextract/test/bugs/` | a crafted cabinet (CVE-2018-18584): an error, not a crash |
| cve-2010-2801-qtm-flush.cab, cve-2014-9556-qtm-infinite-loop.cab | `libmspack/test/test_files/cabd/` | crafted cabinets: an error or empty output, never a crash or a hang |

How mszip_lzx_qtm.cab was made is not documented; no Quantum cabinet that Microsoft's tools made, with a known
origin, was found. That 59-byte member is the only real check of the Quantum decoder.
