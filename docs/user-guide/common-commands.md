# Common commands

This page shows the commands that you use most. [Command line](cli.md) describes each command and all its options.

First, save the source of a disk with a short name. Then use that name in the other commands. In place of a saved name,
you can also give the path of an image or an archive on your computer.

You can do most of these tasks in the graphical interface also:

| Task | In the graphical interface |
|---|---|
| Add a disk | [**Add disk**](gui.md#adding-a-disk) |
| Look at files and find them by name | [Browse and search](gui.md#browsing) |
| Copy files with their hashes | [**Export**](gui.md#exporting-files) |
| Collect files, make a timeline, compare volumes | [The **Analyze** menu](gui.md#analyzing-a-volume) |

## Open a disk

```sh
# save the URL in the file disk.sas with a short name (file mode 0600)
cdexp add web01 "@disk.sas"
# VHD footer, partitions, file systems, written ranges
cdexp info web01
# the ranges of the disk that hold data
cdexp pageranges web01
```

If you do not have a URL, read [Azure: get a SAS URL](../azure/access-and-snapshots.md),
[Amazon EBS snapshots](aws-snapshots.md) or [Google Cloud snapshots](gcp-snapshots.md).

## Look at the files

```sh
cdexp ls web01 /Windows/System32/config -l
cdexp find web01 "*.evtx"
cdexp tree web01 /Users -d 2
cdexp cat web01 /Windows/System32/drivers/etc/hosts
# all times, the MFT reference, the streams
cdexp stat web01 /Users/alice/Downloads/invoice.pdf
```

## Copy files out

```sh
# the files, and cdexp-manifest.csv
cdexp cp web01 /Windows/System32/config -r -o ./case42
# a set of files for triage, which agrees with the file system
cdexp collect web01 -o ./case42
# macOS: unified logs, FSEvents, TCC, Biome, the sources of downloads, ...
cdexp collect mac -v 1:apfs4 -o ./case43
```

[Triage collections](triage-collections.md) shows what each set contains.

## Make a timeline, or compare two volumes

```sh
# then: mactime -b web01.body
cdexp timeline web01 -o web01.body
# what changed after the shadow copy (also: two snapshots)
cdexp diff web01 web01 -a 3@vss1 -b 3
cdexp diff mac tm -a 1:apfs4 -b 1:apfs0@snap3 --root-b /2026-10-20-165427.backup/Data
                                          # the Data volume of a Mac, and a Time Machine backup of it
```

The bodyfile from `timeline` includes the `$FILE_NAME` times of NTFS. They help you to find files with changed times
(timestomping).

## Select a volume

`-v LABEL` selects a volume. `cdexp info` shows the labels. The default is the largest volume that has a known file
system.

## Deleted files, and files with the same path

- An `x` flag shows a deleted NTFS entry.
- `/$Orphan` lists the entries whose parent folder is not known: its record is in use again, or is lost.
- More than one entry can have the same path, for example a deleted file and the file that replaced it. The commands
  then use the live entry, and a note lists the others.
- `@N` selects one entry by its MFT segment or inode number: `cdexp stat web01 "@115912"`. The quotation marks are for
  PowerShell, which reads `@...` without them as its own syntax.
- `ls -l` and `stat` list the alternate data streams of NTFS. `cat PATH:STREAM` reads one.
