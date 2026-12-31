# File systems

This table shows the file systems that Cloud Disk Explorer reads. `cdexp info` names the file system of each volume.

| Used by | File system | Notes |
|---|---|---|
| Windows | NTFS | Includes deleted entries, alternate data streams and shadow copies. See [NTFS and ReFS](ntfs-and-refs.md) |
| Windows | ReFS 1.2, and 3.4 to 3.14 | cdexp examines the checksum of each metadata page. See [NTFS and ReFS](ntfs-and-refs.md) |
| Windows, cameras, USB drives | FAT, exFAT | Includes deleted entries |
| Linux | ext2, ext3, ext4 | |
| Linux | XFS | `cdexp xfs-deleted` finds deleted files, and `cdexp xfs-log` reads the log (see below) |
| Linux | Btrfs | Subvolumes and snapshots; zlib, LZO and Zstandard compression |
| Linux | F2FS, ReiserFS | |
| Linux, read-only | SquashFS, EROFS | SquashFS with gzip and XZ compression |
| Linux, flash memory | JFFS2, CramFS | See below. cdexp names UBI and UBIFS, but it does not read them |
| macOS | APFS, HFS+ | One volume for each APFS volume in the container. See [Apple disks and images](apple-disks.md) |
| OpenZFS | ZFS | See [ZFS pools](multi-disk-volumes.md#zfs-pools) |
| VMware ESXi | VMFS 5 and 6 | Lists the VMDK files in a datastore and reads their bytes |
| BSD and Solaris | UFS1, UFS2 | |
| QNX | QNX4, QNX6 (Power-Safe) | Found in car systems, and in industrial and medical devices. See below |
| Optical discs | ISO 9660, Joliet, Rock Ridge, UDF | One volume for each tree. See [Optical discs and floppies](optical-and-floppy-images.md) |

[Known limits](cli.md#limits) tells you what cdexp does not read in each of them.

In the graphical interface, open the **Analyze** menu of an XFS volume and select **XFS deleted files…** or **XFS log…**.
Read [Analyzing a volume](gui.md#analyzing-a-volume).

## Notes on some file systems

**XFS.** `xfs-deleted` finds the deleted files whose inodes contain their extents. It gets their names from freed directory
entries. `xfs-log` also reads the log records before the tail. Thus, it finds files that a person made and deleted before
their inodes were written in place.

**Btrfs.** If no folder leads to a subvolume, it is below `/(subvolume ID)`. The maximum is 100,000 of these.

**JFFS2.** cdexp reads the two byte orders, zlib, LZO and rtime compression, and examines the CRCs. It shows deleted files
if their nodes are on the flash memory, and extended attributes with their removed and replaced values. It can read a NAND
dump that includes the out-of-band areas.

**CramFS.** cdexp reads the two byte orders, with or without the space for a boot loader, and examines the CRC.

**QNX.** cdexp shows deleted files from the earlier snapshot of QNX6, and from the QNX4 entries that are not in use.

## A file system that the partition table does not show

Use the volume label `at:OFFSET` to open a file system at a position in bytes. Read
[A file system at an offset](cli.md#a-file-system-at-an-offset).
