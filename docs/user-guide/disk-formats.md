# What you can open

Cloud Disk Explorer opens all these sources in the same way. The source can be in cloud storage, on an HTTPS server that
accepts range requests, or in a file on your computer. cdexp gets only the parts that it reads.

| Source | Formats | Read |
|---|---|---|
| Cloud disks | Azure managed disks, snapshots and VHD blobs; Amazon EBS snapshots; Google Cloud snapshots | [Azure](../azure/access-and-snapshots.md), [AWS](aws-snapshots.md), [Google Cloud](gcp-snapshots.md) |
| Forensic images | EnCase (E01, Ex01, L01), SMART (S01), AFF, AFF4, AD1 | [Forensic images](forensic-images.md) |
| Virtual machine disks | VHD, VHDX, VHD Set, VMDK, qcow2 and qcow, VDI, Parallels | [Virtual machine disks](virtual-disks.md) |
| Discs and floppies | ISO 9660, Joliet, Rock Ridge, UDF; BIN, MDF, NRG and CloneCD; floppy dumps, ImageDisk, Teledisk; Atari ST, Amiga and Commodore disks | [Optical discs and floppies](optical-and-floppy-images.md) |
| Apple images | DMG, sparse images, sparse bundles, segmented DMGs | [Apple disks and images](apple-disks.md) |
| Archives | zip, tar, 7z, cab, RAR, WIM, gz, bz2, xz, zst | [Archives](archives.md) |
| Raw images | A copy of a disk or a volume, byte for byte | [The DISK argument](cli.md#the-disk-argument) |

These pages tell you what cdexp reads in a disk:

- [File systems](file-systems.md)
- [Volumes on more than one disk](multi-disk-volumes.md): Storage Spaces, RAID, ZFS, dynamic disks, LVM
- [Encrypted volumes](encrypted-volumes.md): BitLocker, LUKS, Azure Disk Encryption, FileVault

## An image in an image

A disk image can be in an archive, and an archive can be on a disk. Open it with `inner:SOURCE#[VOLUME:]PATH`:

```sh
cdexp info "inner:evidence.zip#/images/web01.vhdx"
cdexp ls "inner:web01#1:/Users/bob/Downloads/loot.7z" /
```

cdexp finds the file through the index of the outer volume. It reads the file as `cat` does, and opens it as it opens
other images. For more data, read [A file inside another source](cli.md#a-file-inside-another-source).

In the graphical interface, right-click the file and select **Open inside**. The file opens as a disk of its own, in the
list below **Other disks**. An archive or image inside that one opens in the same way, up to four levels deep. Read
[Opening an archive or image inside a volume](gui.md#opening-an-archive-or-image-inside-a-volume).

## Variants that cdexp cannot read

cdexp cannot read some variants of these formats, for example an encrypted AFF file. It then refuses the file and names
the variant. If a necessary part of an image is missing, for example the parent of a differencing disk, cdexp refuses the
image. It does not show the missing data as zeros. `cdexp limits` lists what cdexp cannot do ([limits](cli.md#limits)).
