# Optical discs and floppies

## ISO and UDF images

cdexp reads an ISO or UDF image in the same way as a disk. It gets only the folders and files that you open.

An image can have more than one tree of folders, and the trees can be different. For example, one tree can have a file
that a second tree does not have, or can give it a different name. Thus, each tree is a volume:

```sh
# [0] udf ... [0:iso9660] iso9660 ...   (an installation ISO of Windows)
cdexp info winsrv
# [iso] Rock Ridge, [iso:joliet], [iso:iso9660], and the GPT partitions
cdexp info ubuntu
cdexp ls ubuntu -v iso:joliet /
```

| Tree | How cdexp reads it |
|---|---|
| UDF 1.02 to 2.60 | With its own reader: embedded, fragmented and sparse files, deleted entries, and named streams (as alternate data streams) |
| ISO 9660, Joliet, Rock Ridge | With [pycdlib](https://github.com/clalancette/pycdlib) |

The UDF reader also knows metadata partitions, the virtual partitions of CD-R, DVD-R and BD-R discs, and the sparable
partitions of CD-RW and DVD-RW discs.

## Raw CD images

A BIN or MDF file with one data track opens without other files. Its sectors can have 2352 or 2448 bytes (mode 1, or mode 2
form 1). For a disc with more than one track, also give the CUE sheet or the MDS descriptor:

```sh
# saved names, URLs (each blob with its own SAS) or paths
cdexp add game "optical:game.bin+game.cue"
cdexp add disc "optical:disc.mdf+disc.mds"
# CloneCD; a Nero .nrg opens without other files
cdexp add clone "optical:disc.img+disc.ccd"
```

To select a track, put `#TRACK` at the end.

## Floppies and disks of older computers

| Type | Files |
|---|---|
| Raw dumps | All extensions, also DOS 1.x floppies that have no BIOS parameter block |
| ImageDisk | `.imd` |
| Teledisk | `.td0`, versions 1.x and 2.x, also with advanced compression |
| Atari ST | `.st`, `.msa` |
| Amiga | `.adf`, `.hdf`: OFS and FFS, with RDB partitions |
| Commodore 1541, 1571 and 1581 | `.d64`, `.d71`, `.d81`. cdexp lists scratched files as deleted |

`info` shows the sectors that the imaging could not read, or that it found deleted or damaged.

## How we tested these formats

- The ISO of Ubuntu Server 24.04.5: 336 files, compared with its `md5sum.txt`.
- The evaluation ISO of Windows Server 2025. We read the two ISOs through HTTP from their publishers.
- UDF named streams: volumes of UDF 2.01 and 2.50 that Windows 11 wrote.

## More information

- [Optical disc and Apple disk images](cli.md#optical-disc-and-apple-disk-images) and [Floppy images](cli.md#floppy-images)
  in the command-line guide
- [Design notes](../design/optical-and-apple-images.md)
