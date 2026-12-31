# How cdexp reads a disk

To examine an Azure VM, people usually download a disk of 127 GB. Or they attach a copy of the disk to an analysis VM.
Cloud Disk Explorer reads the disk where it is.

## Why this is possible

An Azure disk is a VHD with a fixed size: a raw disk image with a footer of 512 bytes. A SAS URL accepts HTTP range
requests. Thus, cdexp can read each byte of the disk when it is necessary. Only this lowest layer, which reads ranges and
gets the list of written blocks, is different for each cloud.

## Why it is fast

A Windows disk has a very large tree of folders. If a program reads this tree one pointer at a time through a network, it
must wait thousands of times. cdexp gets the metadata in a small number of large groups, at the same time. Then it makes an
index on your computer.

| File system | What cdexp gets first | Then |
|---|---|---|
| NTFS | The `$MFT`, in one group | It makes the full tree from the MFT records, with deleted entries |
| ext2, ext3, ext4 | The inode tables, and then the directory blocks | It reads the tree from the cache |
| XFS | The inode B+trees of each allocation group, level by level, and then the inode chunks and directory extents | It reads the tree from the cache |
| ReFS 3.4 to 3.14 | The object table, and then each directory table, level by level | It calculates the checksum of each metadata page again |
| ISO 9660, Joliet, Rock Ridge | Each directory in the path tables, in two groups | pycdlib reads them |
| HFS+ | The catalog, extents overflow and attributes files, in one group. In a DMG, the chunks that contain them | libfshfs reads the catalog |
| Archives | The list of files in the archive | It makes one volume |

For other file systems, cdexp reads one folder after the other. Each read uses a cache with pages of 1 MiB. Thus, the first
read usually also gets the metadata that is near.

This is also true in a container: volumes in LVM (linear), BitLocker and LUKS use the same method. BitLocker keeps the
position of each sector, so the fast read of the `$MFT` is also possible there.

After this, `ls`, `find` and `tree` use the index on your computer, and take much less than a second. cdexp gets only the
contents of the files that you read. The cache stays on your computer. Thus, you can open the disk again without a second
download.

## Measured times

These are real snapshots of Azure disks, with an empty cache. The home connection had approximately 7 MB/s.
[Benchmarks](../benchmarks.md) gives all the results.

| Disk | Entries | Downloaded | From home | From a VM in the same region |
|---|---|---|---|---|
| Windows Server 2019, 127 GB, NTFS | 158,074 | 129 MiB | ~20 s | 6.1 s |
| Windows Server 2022, Azure Disk Encryption (BitLocker and NTFS) | 147,411 | 127 MiB | 24 s | 6.8 s |
| Ubuntu 20.04, 30 GB, ext4 | 69,221 | 64 MiB | 16–32 s | 9.3 s |
| RHEL 9 `/usr` on LVM, XFS | 57,555 | 63 MiB | 17 s | 6.9 s |
| Ubuntu 22.04, Azure Disk Encryption (LUKS2 and ext4) | 76,107 | 112 MiB | (not measured again) | 18.0 s |

A full triage collection from Windows (695 files, 650 MB, with the index) takes 16 seconds in the same region.

## The parts of a disk that were never written

Usually, more than 90% of a disk was never written. cdexp does not get those parts:

- On Azure, the Get Page Ranges API gives the written ranges.
- On AWS, the EBS direct APIs give the written blocks.
- Google Cloud has no such list. Thus, a reader VM supplies each block of its disk
  ([Google Cloud snapshots](gcp-snapshots.md)).

## What cdexp sends and writes

- To read a disk, cdexp sends only `HEAD` and `GET` requests. An audit log beside the cache records each request.
- The `preserve` commands write evidence copies, and only to the place that you give. `azure preserve` writes to the
  destination container, and `aws preserve` to your own AWS account. `gcp preserve` writes to the evidence project.
- A manifest in the CSV format gives the MD5, SHA-1, SHA-256 and SHA-384 of each file that you copy.

[Evidence handling](../forensics/evidence-handling.md) describes this in full.
