WOF (`compact /exe:...`) test vectors captured from a Windows Server 2022 test VM (synthetic text
files written by tests/azure/seed-ntfs-traps-2.ps1):

| File | Uncompressed size | SHA-256 of the decompressed file (computed by Windows) |
|---|---|---|
| `xpress.*` (XPRESS 4K) | 64,893 | b02e28c23856b01e054bb785262030d8a9743ee62fe9fae2d54c0b8cf9a4af77 |
| `lzx.*` (LZX) | 55,893 | 4c46fda8ee365a99c7832f621113527a9b09b60d06ddaadefd17751bf6d09b76 |

`*.WofCompressedData` is the named stream's contents; `*.reparse` the $REPARSE_POINT attribute value.
