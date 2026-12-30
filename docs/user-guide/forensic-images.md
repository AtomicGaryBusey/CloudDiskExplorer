# Forensic images

Cloud Disk Explorer reads the disk in a forensic image part by part. It gets only the parts that a command reads.

```sh
# the case details; it finds .E02 ... beside the file
cdexp info case.E01
# examine each chunk; compare MD5 and SHA-1 with the stored ones
cdexp check-image case.E01
```

| Format | Extension | What cdexp reads | Checksums and hashes |
|---|---|---|---|
| EnCase (EWF-E01) | `.E01`, `.E02`, ... | The disk | Adler-32 of each chunk; stored MD5 and SHA-1 |
| EnCase 7 (EWF2) | `.Ex01`, `.Ex02`, ... | The disk: compressed, stored and pattern-filled chunks | As for E01 |
| EnCase logical evidence | `.L01` | A volume of the files and folders | MD5 and SHA-1 of each file |
| SMART (EWF-S01) | `.s01` | The disk | As for E01 |
| AFF (afflib, `aimage`) | `.aff` | The disk; an AFD folder of AFF files as one image | Stored MD5, SHA-1 and SHA-256 |
| AFF4 Standard v1.0 | `.aff4` | The disk, or the files of a logical image (AFF4-L) | The hashes of each stream, or of each file |
| AD1 (FTK Imager) | `.ad1`, `.ad2`, ... | A volume of the files and folders, with their recorded times | MD5 and SHA-1 of each file |

Use `check-image` for an image of a disk, and `check-archive` for an image of files (L01, AFF4-L and AD1).

cdexp cannot read EWF2 logical files (`.Lx01`), Ex01 files that are encrypted or use BZip2, encrypted AFF files, or AFM.

## EnCase images

**The segments.** cdexp finds the other segment files beside the first one, on your computer or at the same URL with the
same SAS query. Each segment must have the correct number and, if the image records it, the GUID of the set.

**Damaged chunks.** cdexp compares each chunk with its Adler-32 when it reads the chunk. A damaged chunk causes an error.
It never gives you different bytes.

**The case details.** `info` and the GUI show the case details, the stored MD5 and SHA-1, and the sectors that the
acquisition could not read.

**A check of a part.** `check-image --sample PERCENT` examines the checksums of only a part of the chunks. It does not
verify the full image. If you stop a sample, continue it with `--resume`.

**The times in the header.** FTK Imager writes the times in an E01 header in UTC. EnCase writes them in local time. cdexp
shows each one correctly.

## AFF and AFF4 images

- cdexp reads the pages of an AFF image that are stored, compressed with zlib or LZMA, or all zeros.
- FTK Imager records the
  acquisition time of an AFF image in the local time of the computer that made it, and cdexp shows it as local time.
- The chunks of an AFF4 image can use snappy, LZ4, zlib or DEFLATE, or be stored. You can open a striped set from each of its
  files. cdexp also reads the images that Evimetry 2.x made before the standard.
- `info` shows the device, the acquisition and the stored hashes of an AFF4 image.
- For an AFF4-L container that uses hashes as names, `check-archive` also examines the blocks that have a SHA-512 name.

## Encrypted images

| Image | What you must have |
|---|---|
| AFF4 (AES-XTS) with a password | The password. cdexp cannot use the key bag of a certificate |
| AD1, and E01 or S01 from FTK Imager (AD encryption) | The password, or the private key of the certificate (`--keyfile`: PEM, DER, or a `.pfx` with no protection) |

Use `cdexp unlock DISK -v image`, or unlock the image in the GUI. For more data, read [unlock](cli.md#unlock).

## How we tested these formats

| Format | Compared with |
|---|---|
| E01 | Four published images (20 GiB in total): the MD5 and SHA-1 of each one agreed with the stored ones |
| Ex01 | Sets that libewf 20260924 wrote. We did not do a test with Ex01 files that EnCase wrote |
| L01 | Two files that EnCase 7.2.4.2 wrote (9,219 and 13,867 files): each file is the same as libewf's `ewfexport` writes, and each recorded MD5 agrees |
| AFF | Published AFF images, and the E01 copies of the same disks: identical |
| AFF4 | The AFF4 Canonical Reference Images, as pyaff4 reads them: identical. For AFF4-L, containers that pyaff4 wrote |
| AD1 | Files from FTK Imager 8.3: compressed and not compressed, split, and encrypted with a password and with a certificate |
| AD encryption of E01 and S01 | Files from FTK Imager 3.1.1 |
| Header times | E01: FTK Imager 3.1.1, 4.2.2.0 and 8.3.0.27. AFF: 4.2.2.0 and 8.3.0.27 |

## More information

[EnCase images](cli.md#encase-images-e01), [EnCase logical evidence files](cli.md#encase-logical-evidence-files-l01),
[AFF images](cli.md#aff-images), [AFF4 images](cli.md#aff4-images) and [AD1 images](cli.md#ad1-images) in the command-line
guide.
