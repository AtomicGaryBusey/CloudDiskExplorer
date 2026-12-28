# cdexp against Linux

Makes many small random file systems with a real Linux kernel, in a throwaway virtual machine, and compares what cdexp
reads from each image with what Linux itself saw: listings, times, link targets, modes, owners, contents, and the
places of the data. For deleted files it keeps its own record, and counts how often cdexp gives wrong contents, names
or times with no warning. It is not part of the test suite: it needs Linux with `/dev/kvm`, QEMU and the packages below.

Nothing is mounted on the host, no root and no network are used, and the VM has only disks that are files in `WORK`.

## Setting up

    tests/linuxvm/build-root.sh DEBS BUILD

`DEBS` holds Ubuntu 24.04 packages of the host's architecture (arm64 here; `vm.py` starts `qemu-system-aarch64`):
`linux-image`, `linux-modules` and `linux-modules-extra` of one kernel, `e2fsprogs`, `xfsprogs` (with `libinih1`,
`libedit2`, `libbsd0`, `libmd0`, `liburcu8t64`), `btrfs-progs`, `squashfs-tools`, `erofs-utils`, `f2fs-tools`, `mtd-utils`,
`nilfs-tools`, `reiserfsprogs` (with `libreiserfscore0t64`), `jfsutils`, `acl`, `attr`, `kmod`, `liblzo2-2` and
`libdeflate0`. `mkfs.cramfs` is copied from the host if it is there. The root file system is the Docker image `python:3.12-slim` with those unpacked into it. About 1 GB.

## Running

    python tests/linuxvm/run.py BUILD WORK ext4 xfs btrfs --seeds 0-99 --keep silent
    python tests/linuxvm/run.py BUILD WORK ext4 --seeds 17 --keep all
    python tests/linuxvm/run.py BUILD WORK --again               # the kept images again, after a fix: no VM
    python tests/linuxvm/run.py BUILD WORK --cases FILE.json --keep all     # cases written by hand

The file systems: `ext2`, `ext3`, `ext4`, `xfs`, `btrfs`, `squashfs`, `f2fs`, `erofs`, `reiserfs`, `jffs2` (as NOR
flash), `jffs2-nand`, `jffs2-image` (mkfs.jffs2's), `cramfs`; and, only looked at, images `given.py` makes or takes from
`tests/fixtures`: `cramfs-direct`, `ufs`, `f2fs-cluster` (a compressed cluster damaged), `qnx4`, `qnx6`, `ext-journal` (an ext4 volume not unmounted whose journal
is written on the host, with each kind of checksum and of damage; Linux replays it or refuses to), `xfs-journal` (the same of an XFS volume's log; a log whose items are not whole can crash Linux itself, so run few in a boot). Not here: NILFS2, JFS, Minix and other types cdexp has no
reader for. Linux 6.8's own faults and limits, which are not cdexp's: `qnx6` seeds 0 and 1 show the older of the two
snapshots (seeds 2 and 3 have the newer in both places, and agree); SquashFS XZ images with some BCJ filters are not
mounted; ReiserFS replays its log even read-only, so the harness wipes a copy's log to see the volume as it lies.

A case is a file system's name and a seed (`ext4:17`). The seed gives the mkfs options, the operations, the clock and
the ending, so the same case can be made again; where the kernel puts blocks can differ a little from run to run, so
keep the image of a case worth looking at. 24 cases run in one boot, in a few seconds. `--keep` moves images to
`WORK/kept` with Linux's view beside each as JSON. A kept image can be read with any `cdexp` command.

A case written by hand (to find the least that shows a fault) is a list of
`{"fs": "f2fs", "seed": 1000, "size": 104857600, "mkfs": "mkfs.f2fs -f -q DISK", "mount": "noatime",
"script": ["echo hi > a", "sync", "rm a"], "ending": "unmounted"}`: the shell commands run in the new file system. `mkfs`
of a type made from a folder has `SOURCE` too, and its script fills the folder; `ending` may be `cut`. Deleted files are
not recorded there: look at what cdexp lists.

Differences come in classes. `SILENT` is the worst: cdexp gave something else than Linux and said nothing. `LOUD`:
cdexp said it could not, where Linux could. `NOTE`: a gap or a fact, not an error by itself.

`python tests/linuxvm/mutants.py BUILD WORK` breaks the readers on purpose, one line at a time, and checks that the
comparison sees each: run it after changing `compare.py` (`--only TYPE ...` for some).

## FAT, exFAT and NTFS

`windowsfs.py` does the same for HFS+, UDF, ISO 9660 and the file systems of Windows, as Linux writes them (`vfat`, `exfat`, `ntfs3`, and `ntfs-3g`
through FUSE): random mkfs options and operations, with holes, compression, links and named streams. It runs by itself, in any
Linux virtual machine with `dosfstools`, `exfatprogs` and `ntfs-3g`, as root; copy `guest.py` beside it:

    python3 windowsfs.py make FOLDER FIRST LAST         # in the VM: SEED-KIND.img and .json
    python tests/linuxvm/windowsfs.py compare FOLDER    # on the host

Deleted files are not compared. Left out, as the two sides count or write them differently: DOS attributes, the size of a
symbolic link, `\\` or `/` in its target, and times that Linux does not give.

## How a case goes

1. `guest.py` (in the VM) makes the file system on its own disk, mounts it, and runs 15 to 300 random operations: odd
   names, sparse, fragmented, preallocated and punched files, links, attributes, reflinks, subvolumes, renames over
   files, crowded folders, a full disk, remounts. The clock is set, and jumps between operations.
2. Before a file loses its last name it is recorded: path, times, size, SHA-256, and where its blocks are.
3. The case ends with an unmount, or is cut off: the disk is kept as it lay while mounted.
4. The image is mounted read-only (`noload`, `norecovery` or `rescue=nologreplay` where it was cut off, as cdexp
   replays no log), and everything Linux says of it is written down. So `atime` updates and log replays are not among
   the differences. What Linux shows after the replay is kept too, as `replayed`.
5. `compare.py` (on the host) opens the image as the CLI does and compares. An ext or XFS volume that was cut off is compared
   twice: as it lies, and as `0@replayed` against `replayed`, unless something was left out of it.

Whether a deleted file's blocks are still intact is read from the finished image itself: the blocks FIEMAP gave,
hashed. "Not found though its blocks are intact" is a gap; "content wrong, no warning" is a fault.

## Adding a file system

Add a class to `filesystems.py` and to `FILESYSTEMS` there. `make()` gives the mkfs commands from the case's random
numbers; `mount` the mount options to choose from; `caps` what the operations may use (leave out what the file system
has not, though an operation it refuses only counts as an error); `times` the seconds its times can hold; `raw_view` the
options that mount it without replaying its log. Then:

- a read-only format whose image is made from a folder: `from_directory = True`, as `Squashfs` does;
- one on flash (JFFS2): `device()` makes the MTD device over the case's disk (`block2mtd`) and gives what to mount,
  `release()` undoes it;
- deleted files: nothing to do where the reader lists them in the index (`indexed_deleted` hashes each). A file
  system with an analysis of its own needs a function in `compare.py`'s `DELETED`, as `ext_deleted` is, or rows for
  `deleted_more.py` (F2FS, ReiserFS and JFFS2), which finds each row's file by its creation time or name;
- `hidden`: the folders Linux keeps to itself; `raw_source()`: a copy to mount instead, where no option stops the replay;
- an image no tool here makes: a class from `Given`, and a function in `given.py`.

## Small images for the test suite

`recipes.py` holds file systems made step by step, each showing one kind of fault, and `fixtures.py` makes them:

    python tests/linuxvm/fixtures.py BUILD WORK [NAME ...]

writes `tests/fixtures/kernel-NAME.img.xz` and `kernel-NAME.json.xz` (what Linux saw, with the image's SHA-256).
`tests/test_linux_kernel.py` reads those without the VM. When a random case shows a fault, find the few operations that
make it, add them to a recipe, and check that the comparison shows it before the reader is changed.
