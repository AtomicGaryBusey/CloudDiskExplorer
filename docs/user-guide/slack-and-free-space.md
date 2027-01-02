# Slack, free space, and carving

Data can stay on a disk after a file is deleted or changed. This page shows where to find it, mainly on NTFS.

| Place | What can be there | Command |
|---|---|---|
| File slack: after the end of a file, in its last cluster | Data of an earlier file | `cat --slack` |
| MFT record slack | Old names and other parts of a record | `cat --record-slack` |
| Folder index slack | Names, times, and sizes of deleted, renamed, and moved files | `index-slack` |
| Volume and file system slack, and clusters with no owner | Hidden data | `check-volume` |
| Free space | The contents of deleted files | `free-search`, `carve --free-only` |

In the examples, `web01` is the name of a disk. If a disk has more than one volume, add `-v` and the volume, for example
`-v 1`.

## File slack

```
cdexp cat --slack web01 /Users/alice/report.docx > report.slack
```

cdexp writes the bytes from the end of the file to the end of its last cluster. A message shows where the data is, and
how many bytes are not zero. The part to the end of the last sector is the RAM slack.

A small file can be stored completely in its MFT record. Such a file has no file slack, and cdexp tells you. Compressed,
sparse, and encrypted files also have no file slack that cdexp can give.

## MFT record slack

```
cdexp stat web01 /Users/alice
cdexp cat --record-slack web01 /Users/alice > alice.record-slack
```

`stat` shows the line `record slack` when the slack of the record contains data, with the names that it can read.

## Folder index slack

NTFS keeps a list of the files in each folder. When it removes an entry, a copy can stay in the unused part of the list.

```
cdexp index-slack web01 /Users -o index-slack.csv
```

The command reads the folder and each folder below it. The `status` column shows if each file is deleted, renamed, or
moved. It also works on ReFS. For each status and column, read [`index-slack`](cli.md#index-slack).

An entry shows that a name was in the folder. It does not give the contents of the file.

## Volume slack and clusters with no owner

```
cdexp check-volume --extract-slack slack-out --extract-unowned unowned-out --ram-slack web01
```

This NTFS check finds data that is not zero after the last cluster of the file system and after the file system in its
partition. It also finds clusters that are marked as used, but that no file owns. `--ram-slack` examines each file, and
can take some minutes. Read [`check-volume`](cli.md#check-volume).

## Search the free space

```
cdexp free-search -i --text password --text invoice web01
```

cdexp searches only the space that the file system marks as free, on NTFS, ext2, ext3, ext4, FAT, and exFAT. It searches
for text as UTF-8 and UTF-16LE (and in [old character sets](cli.md#words-in-old-character-sets)), or for bytes with `--hex`. A result gives the offset and the bytes around the text. It
does not tell you which file the data was in.

## Carve pictures

Carving finds files from their contents, without the records of the file system. cdexp uses
[PhotoRec](https://www.cgsecurity.org/wiki/PhotoRec) for this, which you must install separately.

```
cdexp carve -v 1 --free-only --out carved web01
```

`--free-only` carves only the free space of one volume, thus it always needs `-v`, also on a disk with one volume. Without
`--free-only`, cdexp carves the whole disk, or the volume that you give with `-v`.

**cdexp carves only pictures:** JPEG, PNG, GIF, BMP, and TIFF. Each carved file has a row with its hashes in the
manifest. PhotoRec can join the parts of a broken file incorrectly, thus examine each result. Read
[`carve`](cli.md#carve).

## In the graphical interface

| To do this | Select |
|---|---|
| Get the file slack or the MFT record slack | The menu of a file or folder: **Download file slack** or **Download MFT record slack** |
| Read the index slack | **Index slack…** |
| Check the volume | **Check volume…** |
| Search the free space | **Any volume** > **Search free space…** |
| Find pictures in the free space | **Any volume** > **Carve pictures…** |

## Before you rely on the results

- A solid-state drive or a virtual disk can give zeros for deleted data.
- Other files can use the space of a deleted file. Thus, data in free space or slack can be from more than one file.
- For deleted files that are still in the records of the file system, use `find --deleted-only` and `cp --deleted` first.
  Read [NTFS and ReFS](ntfs-and-refs.md).
