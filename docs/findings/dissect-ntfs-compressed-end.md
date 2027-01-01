# Finding: dissect.ntfs gives the last part of some compressed files still compressed

**Status:** worked around in `cdexp/ntfsfix.py` since 2026-12-28. Reported as
[dissect.ntfs #78](https://github.com/fox-it/dissect.ntfs/issues/78) on 2027-01-01.
**Affects:** dissect.ntfs 3.16 (`CompressedRunlistStream`).
**Impact:** the contents, and so the hashes and search results, of some files compressed by NTFS (`compact /c`, or the "Compress
contents" attribute) were wrong, with no error. Files packed by WOF (`compact /exe`) are read by other code and are not affected.

## Cause

NTFS compresses a file in units of 16 clusters. A unit whose compressed form takes fewer clusters is stored as those clusters,
then a hole up to 16. That hole is what says the unit is compressed.

dissect stops looking at a unit's runs once it has read as many bytes as the file has left. If the clusters of the last unit
hold exactly that many, it never sees the hole, takes the unit for one that is not compressed, and gives the clusters as they are.

| File size | Its last unit | Given |
|---|---|---|
| 4,096 bytes | 1 cluster and a hole | compressed bytes (wrong) |
| 69,632 bytes (17 clusters) | 1 cluster and a hole | the last 4,096 bytes wrong |
| 8,192 bytes, half of it random | 2 clusters and a hole | compressed bytes (wrong) |
| 4,095 or 4,097 bytes | 1 cluster and a hole | right |

(Clusters of 4 KiB.) Only a file whose size is a multiple of the cluster size can be affected.

## How it was found

`tests/linuxvm/windowsfs.py` compares volumes written by Linux with Linux's own reading: 8 files of 4,096 bytes on ntfs-3g
volumes had another SHA-256. Windows 11 then wrote 75 compressed files of many sizes: 8 of them were read wrong. After the
fix all 75 have the SHA-256 that Windows gives.

On a public practice image of a Windows XP computer, 212 of the 1,806 compressed files whose size is a whole number of clusters
(512 bytes there) had been read wrong, system DLLs among them. With the fix, 191 of them are the same as an uncompressed copy of the file
elsewhere on that disk, and the other 21 have the checksum that their own program header gives.

## Fix

Each unit is read by its hole. The chunks in it are decompressed by a decoder of our own, which gives an error for a damaged
one; dissect's goes on with other bytes. A chunk that ends early goes on in zeros, as the format has it. If the clusters
of a last unit hold no compressed data at all, but exactly as many bytes as the file has left, they are still given as they are.

dissect also makes a list of every unit when a file is opened, so a size that a crafted record claims could fill the memory;
the units are now looked up as they are read.

## Which files it was

    cdexp find DISK -v VOLUME '*' --with compressed-end

lists the files of an NTFS volume (streams included) whose contents were given wrong before. Any hash, export or search that an
earlier version of Cloud Disk Explorer made of them has to be made again. An index does not hold contents or hashes, and does
not have to be rebuilt, except that of a disk image or archive that is itself one of these files.

## Lesson

Compare contents with another reader at sizes on the edges (one cluster, one unit, one unit and a cluster), not only at random ones.
