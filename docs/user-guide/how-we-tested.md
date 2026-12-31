# How we tested the readers

Cloud Disk Explorer has its own readers for many formats. This page tells you what we compared their results with. Use it
when you must show that the tool is correct for your work. It is not the validation of your laboratory: read
[Evidence handling](../forensics/evidence-handling.md).

## Forensic images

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

## Virtual machine disks

| Format | Compared with |
|---|---|
| VHD Set | Sets that Windows 11, Windows Server 2022 and Windows Server 2025 made, with and without checkpoints ([details](cli.md#vhd-and-vhdx)) |
| VMDK | libvmdk, for a 12 GiB disk in an E01 image, read through HTTPS: the same bytes. qemu-img, for a 4.2 GiB disk in three extents and for a chain of two snapshots |
| COWD and SEsparse | qemu-img, on disks that we made by hand, because there is no published description of these formats |
| qcow2, qcow | qemu-img, on images that it and qemu-io made. For encrypted images, the decryption of qemu-img |
| VDI | qemu-img. For a chain of two snapshots, the disk that VirtualBox 7.2 made from the chain: identical |

## Optical discs

- The ISO of Ubuntu Server 24.04.5: 336 files, compared with its `md5sum.txt`.
- The evaluation ISO of Windows Server 2025. We read the two ISOs through HTTP from their publishers.
- UDF named streams: volumes of UDF 2.01 and 2.50 that Windows 11 wrote.

## Apple disks and images

- Encrypted images: the bytes of each decrypted disk are the same as macOS reads from the attached image.
- The system disk of a virtual Mac with macOS 27: each file of the system volume agrees with what macOS reads.

## Commands for a Mac

We compared `system`, `accounts` and `network` with `sw_vers`, `dscl`, `id`, `networksetup` and `ipconfig` from macOS. We
compared the flags of `fsevents` with the API of Apple, the package lists of `installs` with `lsbom`, and `yara` with the
classic YARA program. [Credits](../../README.md#credits-and-acknowledgements) lists the sources for each format.

## Volumes on more than one disk

| Type | Compared with |
|---|---|
| Storage Spaces | Files that Windows hashed, and the woffko project. No public description of the `SPACELOG` format exists, so we found it from images of Windows Server |
| MD RAID and DDF | Arrays that Linux made |
| ZFS | Pools that OpenZFS 2.2.2 made |
| Dynamic disks | Disks that Windows Server 2003 R2 and 2008 R2 made |
| LVM | What Linux 6.8 reads |

## NTFS and ReFS

- NTFS: volumes with unusual files, which Windows Server 2022 and ntfs-3g made. [NTFS edge cases](../forensics/ntfs-edge-cases.md) lists each one.
- ReFS: each file on our test volumes, compared with what Windows shows. The volume of ReFS 1.2 came from Windows Server 2012 R2.
- The change to a file's last compressed part (version 0.1.1): the SHA-256 that Windows 11 gives for 91 files.
