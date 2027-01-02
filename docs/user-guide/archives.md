# Archives

Archives open in the same way as disk images. An archive has one volume, `0`, which contains its tree of files.

```sh
# zip, Zip64, self-extracting
cdexp ls triage.zip /
# tar, also in gzip, bzip2 or xz; also .gz, .bz2 and .xz files
cdexp cat logs.tar.gz /var/log/auth.log
# compression, packed size, CRC-32, solid block, owner, ...
cdexp stat loot.7z /docs/plan.xlsx
# cab: none, MSZIP, LZX; the hashes are in the manifest
cdexp cp update.cab / -r -o out/
# compare each member with its stored CRC-32 or checksums
cdexp check-archive triage.zip
```

In the graphical interface, click **Add disk** and type the path of the archive. To compare the members with their
checksums, open the **Analyze** menu and select **Check archive…**. Read [Adding a disk](gui.md#adding-a-disk).

## What cdexp reads

| Archive | Where the list of files is | Compression that cdexp decodes itself |
|---|---|---|
| zip | At the end | Stored, deflate, bzip2, LZMA, xz, Zstandard |
| tar | A header before each member | gzip, bzip2, xz and Zstandard around the tar |
| 7z | At the end | LZMA, LZMA2, Deflate, BZip2 and Copy, with the BCJ, ARM, ARM Thumb, PowerPC, SPARC, IA-64 and Delta filters |
| cab | At the start | None, MSZIP, LZX, and Quantum (we tested Quantum with only one small sample) |
| RAR | A header before each member | RAR 5, and RAR 2.9 to 4.x (LZ, PPMd, filters), also solid archives |
| WIM | At the end | Stored, XPRESS, LZX and LZMS, also solid blocks (`.esd`) |

For `.tar.zst` files and Zstandard members, Python 3.14 or the `zstd` extra is necessary.

## How fast it is

- cdexp reads a stored member directly from its bytes.
- To read a compressed member, cdexp decompresses its stream from the start. For a solid 7z archive, one stream can hold
  many files.
- For a `tar.gz`, cdexp keeps a restart point each 16 MiB. Thus, a later read starts near its position.
- With the `gzip` extra, cdexp keeps these points in the cache for a `.tar.gz` or `.gz` file of 32 MiB or more. If you open
  the file again, cdexp does not decompress it again.

## Split and self-extracting archives

- cdexp finds a 7z or RAR archive at the end of a program.
- Open a split archive from its first part: `X.001`, `X.z01` ... `X.zip`, `X.part1.rar`, or `X.rar` with `X.r00`. cdexp also
  joins the files of a cabinet set.

## Encrypted archives

Give the password, or more than one, with `cdexp unlock ARCHIVE -v 0 --password-file FILE`, or with the **Archive
password** dialog in the GUI.

This is applicable to zip (ZipCrypto and WinZip AES), 7z (AES-256), RAR 3, 4 and 5 (AES), and to encrypted lists of files.
For PKWARE strong encryption (SecureZIP), cdexp decrypts AES with a password. It lists files with the other ciphers and
with certificates, but it does not decrypt them.

## Methods that a different program decodes

| Method | Program |
|---|---|
| 7z BCJ2 and PPMd, and some unusual methods | `bsdtar` from libarchive, or 7-Zip |
| RAR 1.5 to 2.6 compression, and RAR 7 compression (a dictionary larger than 4 GiB) | `unrar` from RARLAB. `bsdtar` and 7-Zip refuse these two |

If the program is not installed, cdexp refuses the member and tells you which program to install.

## Names in an archive

cdexp keeps the names as they are stored. It shows `..` as `\x2E\x2E` and never follows it. If an archive has the same path
two times, the earlier copies have the names `NAME;1`, `NAME;2`, and so on.

**Names in old character sets.** A zip, CAB or RAR 4 archive can have names that do not say their character set. Windows Explorer writes such
names, and so do many older programs. cdexp reads them like this, and each file has a note that says so, because it is a guess:

| The names | How cdexp reads them |
|---|---|
| All are valid Shift JIS, and one has two kana side by side | As Shift JIS (`cp932`), all of them |
| Others | As the code page of the format: `cp437` for zip and RAR 4, `cp1252` for CAB. A name in Russian, Chinese, Korean, Greek or another script then shows wrong letters |

In some East Asian letters, the second byte is that of a backslash. Where cdexp sees that a backslash is half of such a letter, it makes no folder
of it, and the note says so. This is not always possible: with one such letter between letters of the Latin alphabet, a folder can show that is not in the archive.
`stat` shows the bytes of such a name. If you know the character set, set it with
[`encoding`](cli.md#encoding).

## More information

- [An image in an image](disk-formats.md#an-image-in-an-image): open an archive that is on a disk
- [Archives](cli.md#archives) and [Split sets](cli.md#split-sets) in the command-line guide
- [Design notes](../design/archives.md)
