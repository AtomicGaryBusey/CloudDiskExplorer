# Finding: extracting an EFS file at its logical size loses ciphertext

**Status:** fixed in Cloud Disk Explorer (`files.efs_tail`, `files.export_efs_metadata`).

## What happens

EFS encrypts a file's data in 512-byte blocks. The ciphertext on disk therefore runs past the
file's logical size, up to the next 512-byte boundary. A reader that copies `size` bytes, as for
any other file, cuts off the end of the last block. That block can then never be decrypted, even
by someone who later recovers the user's EFS key, so the end of the file is lost.

Decryption also needs the file's `$EFS` attribute (a `$LOGGED_UTILITY_STREAM` named `$EFS`). It
holds the file encryption key, encrypted for each user (DDF) and recovery agent (DRF). An export
that keeps only `$DATA` cannot be decrypted at all.

## Verification on Windows Server 2022

`tests/azure/seed-efs.ps1` created a 14,800-byte text file, encrypted it with `cipher /e` as a
temporary local user, then deleted the user. Its single cluster on disk is non-zero up to the end
of the 4 KiB cluster.

To find which bytes Windows itself considers the file's ciphertext, `tests/azure/efs-raw-export.ps1`
exported the file with the EFS backup API (`OpenEncryptedFileRaw` / `ReadEncryptedFileRaw`, which
needs no key). It then searched the export for byte sequences that Cloud Disk Explorer read from the snapshot:

| Offset in the file's cluster | In Windows' raw export? |
|---|---|
| 0 | yes, at export byte 1,316 |
| 14,336 | yes |
| 14,800 (the logical size) | yes |
| 14,848 (the 512-byte boundary) | **no** |
| 15,360 and 16,352 | no |

The export is 16,164 bytes: 1,316 bytes of headers and key metadata, followed by exactly 14,848
bytes of file ciphertext. 14,848 is 14,800 rounded up to a multiple of 512. The rest of the cluster
also looks encrypted (probably the zero-filled tail of the page, encrypted along with it), but it is
not part of the file.

## What Cloud Disk Explorer does

- `cp`, `collect` and the GUI export write the ciphertext **up to the 512-byte boundary**: 14,848
  bytes in this example. The manifest note records both lengths:
  `EFS-encrypted: ...; 14848 bytes = whole 512-byte EFS blocks, file size 14800; key blobs in the $EFS attribute`.
- The `$EFS` attribute is written next to the file as `NAME[$EFS]`, with its own manifest row
  (`PATH:$EFS:$LOGGED_UTILITY_STREAM`).
- `stat` shows the `encrypted (EFS)` attribute. `cat` writes the logical size only. Use `cp` for
  EFS files, or read the raw attribute with `cat 'PATH:$EFS:$LOGGED_UTILITY_STREAM'`.

Cloud Disk Explorer does not decrypt EFS. Doing so needs the user's private key, which is protected by DPAPI and
the user's password or the domain's backup key.
