# RAR 7.23's archives: encrypted volume sets, and RAR 7 compression

Made on 2026-11-12 with RARLAB's `rar` 7.23 (macOS, trial version) from five files written by a seeded generator
(`docs/report.txt`, `docs/notes.txt`, `random.bin`, `small.txt`, `empty.txt`; their SHA-256 values are in
`manifest.json`). The password of every set is `Tr0ub4dor-test`. RARLAB's `unrar t` passes each set.

| Set | Made with |
|---|---|
| `enc-p.partN.rar` | `rar a -ma5 -m3 -v24k -pPASSWORD -r`: the data encrypted, the names not; checksums keyed |
| `enc-hp.partN.rar` | `rar a -ma5 -m3 -v24k -hpPASSWORD -r`: the headers encrypted too |
| `enc-solid-hp.partN.rar` | the same with `-s`: one solid stream |
| `stored-p.partN.rar` | `rar a -ma5 -m0 -v16k -pPASSWORD random.bin`: stored, so the cipher stream is seen bare |

`far-md8g.rar` is RAR 7 compression (algorithm version 1, which RAR writes only for a dictionary over 4 GiB):
`rar a -ma5 -m3 -md8g` of one sparse file of 4,400,537,645 bytes, 256 KiB of seeded random bytes and some text, a
hole of zeros to 4.4 GB, then the same random bytes again (a match over 4 GiB back), the text reversed and
`the end`. Its SHA-256 is 196a8422faf7c62115ab4f2dcb4d496ca9462f731d0c7a2562fd68996b989e06; `rar lt` shows
`RAR 5.0(v70) -m3 -md=4224m`. bsdtar 3.7.7 and 7-Zip 26.05 do not unpack it; RARLAB's `unrar` does.

The archives hold only that generated data. They are test data for `tests/test_archives.py`; `rar` itself is not
kept here or needed by the tests.
