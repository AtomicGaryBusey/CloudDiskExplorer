# Test archives from libarchive

These archives come from libarchive's own test suite (`libarchive/test/test_read_format_*.uu`, decoded from
uuencoding), at commit `435cb40bb60504e50266f19fdcabdfcd86e24bfe` of https://github.com/libarchive/libarchive. libarchive is distributed under
the terms in [COPYING](COPYING) (BSD 2-Clause for these files); its authors made them to test libarchive's own
readers. They are used here unchanged, to test Cloud Disk Explorer's readers against formats it could not
produce itself: RAR (the RAR archiver is proprietary), cabinets with LZX compression (no free LZX
compressor), and 7z archives with less common coder chains.

`libarchive.json` holds what Cloud Disk Explorer reads from each (member kinds, SHA-256 of the contents, link
targets, and the errors it reports). Those contents were checked when recorded: against the CRC-32 that 7z and
RAR store for each member, and against extraction with bsdtar 3.7.7 (`cab_lzx_16bit.cab` gives
"ABABABABABABABAB", as libarchive's own test expects; bsdtar 3.7.7 predates libarchive's fix for its large
pre-tree). Members that Cloud Disk Explorer reads through an external program (7z BCJ2) were read with bsdtar
3.7.7 or 7-Zip 26.04. RAR members are decompressed by Cloud Disk Explorer's own decoder (a port of libarchive's);
the five RAR archives added on 2026-10-14 for it were recorded from that decoder, checked against each member's
CRC-32 and, for every member bsdtar 3.7.7 extracts by name, byte for byte against bsdtar.

| File | What it tests |
|---|---|
| cab_3.cab | LZX (window 2^18), directories, an empty file |
| cab_lzx_16bit.cab | LZX with a 16-bit pre-tree code |
| cab_lzx_e8.cab | LZX with Intel E8 call translation |
| cab_lzx_oob.cab | a damaged LZX cabinet (an error, not a crash) |
| cab_multi.p1.cab | the first cabinet of a set: a member that continues in the next one |
| 7zip_bcj_lzma1.7z | LZMA (no end marker) followed by the x86 BCJ filter |
| 7zip_lzma1_arm.7z | LZMA followed by the ARM filter |
| 7zip_deflate_delta.7z | Deflate followed by the Delta filter |
| 7zip_bcj2_lzma2_1.7z | BCJ2 (four streams): read through bsdtar or 7-Zip |
| 7zip_lzma1_lzma2.7z | a solid archive with LZMA and LZMA2 folders |
| 7zip_empty_file.7z | an empty file (no stream) |
| 7zip_encryption_partially.7z | one AES-encrypted member beside a plain one |
| 7zip_malformed.7z | a header that points past the end of the file |
| rar.rar | RAR 4: directories, a symbolic link, compressed members |
| rar_unicode.rar | RAR 4 Unicode names (its compact name encoding) and a symbolic link |
| rar_windows.rar | RAR 4 written on Windows: attributes, a shortcut file |
| rar_encryption_header.rar | RAR 4 with encrypted headers (cannot be listed) |
| rar5_stored.rar | RAR 5, one stored member (read straight from its bytes) |
| rar5_compressed.rar | RAR 5, compressed |
| rar_compress_best.rar | RAR 4 "best": PPMd variant H |
| rar_filter.rar | RAR 4 with the RarVM E8 filter (a Windows program) |
| rar5_arm.rar | RAR 5 with the ARM filter (an ARM Linux program) |
| rar5_solid.rar, rar5_multiple_files_solid.rar | RAR 5 solid archives |
| rar5_symlink.rar | RAR 5 symbolic links to a file and to a directory |
| rar5_hardlink.rar | RAR 5 hard link |
| rar5_owner.rar | RAR 5 Unix owner and group records |
| rar5_unicode.rar | RAR 5 UTF-8 names outside the Basic Multilingual Plane, a symbolic link |
| rar5_win32.rar | RAR 5 written on Windows: attributes, times |
| rar5_multiarchive.part01.rar | the first volume of a set: a member that continues in the next one |
| 7zip_sfx_modified_pe.exe | a 7z archive appended to a Windows program (self-extracting) |
| rar_sfx.exe | a RAR 4 archive appended to a Windows program |
| rar5_sfx.exe | a RAR 5 archive appended to a Windows program |
| cab_multi.p2.cab | the second cabinet of that set (the headers name them `test_read_format_cab_multi.p1.cab` and `.p2.cab`) |
| rar4_encrypted.rar, rar5_encrypted.rar | RAR 4 and 5, two members encrypted: b.txt with the password `password`, d.txt with `password2` |
| rar4_encrypted_filenames.rar, rar5_encrypted_filenames.rar | RAR 4 (`-hp`) and 5 with encrypted headers, password `password` |
| rar4_solid_encrypted.rar, rar5_solid_encrypted.rar | solid and encrypted, password `password` |
| rar4_solid_encrypted_filenames.rar, rar5_solid_encrypted_filenames.rar | solid, encrypted headers, password `password` |

The passwords are those libarchive's test (`test_read_format_rar_encryption.c`) documents; every member holds
"This is from NAME".

`volumes/` holds three RAR volume sets from the same suite (RAR 5 solid, RAR 4 compressed, RAR 4 stored in ten
parts); `volumes.json` records each member's pieces and SHA-256.
