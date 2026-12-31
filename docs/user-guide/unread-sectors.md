# Sectors that an acquisition could not read

When a program makes an image of a disk with bad sectors, it cannot read those sectors. It puts other data in their place,
usually zeros. These bytes are not evidence.

E01, AFF and AFF4 images record which sectors these are. cdexp reads this record, and tells you when a result uses such
sectors. For an image without this record, for example a raw image, cdexp cannot tell you.

## The list of the sectors

`cdexp info` shows the sectors that the image recorded.

## Files

`cp`, `collect`, `stat`, `cat`, `hashset` and `diff --hash` tell you if a file uses these sectors:

| Message | Meaning |
|---|---|
| `512 of its 5000 bytes lie on sectors ...` | cdexp knows the position of the file. It gives you the bytes in the file and on the disk |
| `up to 4096 of the bytes read for it lie on sectors ...` | cdexp does not know the exact position. Some of these bytes can be from a different file |

The second message is for compressed files, files in an image or an archive, shadow copies, and volumes that use LVM, RAID
or a storage pool. For these files, `stat` cannot tell you, because it does not read the contents. On Btrfs, a file whose
data agrees with its checksum gets no message, because the data is correct.

## The list of files

Folders, inodes and the MFT can also be on such sectors. Then files can be missing from the list, or have incorrect data. A
folder can look empty. `cdexp info` shows this as a problem of the index. If the index is from before 2026-12-28, `info`
tells you to make it again with [`cdexp index`](cli.md#index).

In the graphical interface, a volume with such a problem shows **problems noted** below its index state. **Rebuild index**
makes the index again. Read [Building an index](gui.md#building-an-index).

## Journals

If a part of a journal is on such sectors, the command tells you `the journal was not read whole`. Then some records can be
missing from its results. This is applicable to `journal`, `logfile`, `ext-journal`, `ext-deleted`, `xfs-log`,
`check-times` and `recycle-bin`.

## When you get no message

No message is not proof that cdexp read all of the file. cdexp does not tell you in these conditions:

- The record of the file itself (its MFT record, inode or FAT chain) is on such a sector.
- The file is in an archive that packs files together, for example a solid 7z or a cab, and you read many files.
- The file is on APFS, and a node of the file system trees is on such a sector.
- The image is a floppy image or an Apple disk image. Parts that are missing from these images read as zeros.

## A source that does not answer

This is a different problem. If the message is `not read: the disk's source did not answer`, run the command again. The data
can be available later.
