# Volumes on more than one disk

Some volumes use more than one disk, for example a RAID array or a storage pool. Name the disks together, and Cloud Disk
Explorer assembles the volume in memory. It writes nothing to the disks.

| Type | Source |
|---|---|
| Windows Storage Spaces | `spaces:DISK1+DISK2#SpaceName` |
| Linux MD RAID, SNIA DDF | `md:DISK1+DISK2+DISK3`, with `#name` to select one array |
| ZFS pool | `zpool:DISK1+DISK2+DISK3` |
| Windows dynamic disks | `ldm:DISK1+DISK2`, with `#VOLUME` to select one volume |
| LVM volume group | `vg:DISK1+DISK2#vgname/lvname` |

Each `DISK` is a saved name or a path, and can be a VHD or a VHDX. Save the full source with a name:

```sh
cdexp add db "spaces:DATA1+DATA2#SpaceName"
```

In the graphical interface, click **Add disk** and type the same source, such as `spaces:DATA1+DATA2#SpaceName`, in
**SAS URL or path**. Read [Adding a disk](gui.md#adding-a-disk).

## A missing disk

| Type | What cdexp can read |
|---|---|
| Storage Spaces, mirror | The full volume, if each part has a copy |
| Storage Spaces, parity | One disk can be missing. For dual parity and LRC, two. cdexp refuses three |
| MD RAID 1 | One disk is sufficient |
| MD RAID 4, 5 and 6 | One disk can be missing. For RAID 6, two |
| ZFS mirror | Each side is sufficient |
| ZFS RAID-Z1, Z2 and Z3 | One, two or three disks can be missing |
| ZFS dRAID1, dRAID2 and dRAID3 | One, two or three disks can be missing |
| ZFS stripe | The files that use only the available disks. The other files tell you which disk they need |
| Dynamic disks | One disk of a mirror is sufficient. For RAID-5, one disk can be missing |

> [!WARNING]
> Be careful with a volume that has a missing disk. cdexp calculates the missing data from the parity. If the parity is
> not up to date, that data is incorrect. For Storage Spaces, the label RECONSTRUCTED shows that cdexp calculated a part of
> the volume.

## Windows Storage Spaces

cdexp reads simple, mirror and parity spaces. Parity includes single parity, dual parity, and dual parity with Local
Reconstruction Codes (LRC, for 11 or more columns).

- **The write-back cache.** Recent writes to a parity space stay in a hidden cache, frequently also after a correct
  shutdown. Without this cache, such data reads as zeros. cdexp reads the two formats of the cache: `SPACELOG` (Windows
  Server 2022) and `SPCACHE` (Windows 11 24H2 and later).
- **Thin spaces and moved columns.** cdexp reads thin parity spaces, and fixed spaces that Windows divided into more than
  one extent. It also reads spaces whose columns a repair moved to a different disk.
- **The configuration.** Some pools keep it on only some of the disks. cdexp uses the newest copy. Thus, a failed disk
  that you give with the others does not bring back the old layout.
- **Old data on a disk.** A disk that was away while the space changed contains old data, and nothing on the disk shows
  this. `check-disk` compares each stripe with its parity, and lists the stripes that do not agree. For dual parity and
  LRC, it also names the disk with the incorrect data. For a mirror, it shows where the copies are different.

[Parity in Storage Spaces](../forensics/storage-spaces-parity.md) gives
the details, and [Storage Spaces](cli.md#storage-spaces) describes the options.

## Linux MD RAID and SNIA DDF

cdexp reads linear arrays and RAID 0, 1, 4, 5, 6 and 10 that mdadm made. It also reads DDF, the format that hardware RAID
controllers write on their disks. It does not use a disk whose data is old. For more
data, read [the volume layers that cdexp reads](../forensics/volume-layer-coverage.md).

## ZFS pools

cdexp reads a pool with its own reader, and never does a `zpool import`. Each dataset and each snapshot is a volume
(`PART:zfsID`).

- cdexp reads one disk, mirrors, stripes and RAID-Z1, Z2 and Z3, also with deduplication.
- A dataset with native encryption (AES-GCM or AES-CCM) opens with its passphrase or its key file: `cdexp unlock`.
- cdexp examines the checksum of each block before it uses the block: fletcher4, SHA-256, SHA-512/256, BLAKE3, Skein and
  Edon-R. It does not calculate fletcher2.
- For BLAKE3, Skein and Edon-R, cdexp uses slow Python code. Thus, it examines a maximum of 32 MiB of these blocks for
  each pool. It reads the other blocks without this check, and tells you so.
- For a dRAID pool, OpenZFS must be installed on the computer that runs cdexp. cdexp gets the permutation maps from it, and
  compares each map with its checksum. As an alternative, `CDEXP_ZFS_DRAID_MAPS` names a copy of the maps. Without the
  maps, cdexp names the pool and refuses it. The license of the maps (CDDL) does not let us include them.

## Windows dynamic disks

cdexp reads simple, spanned, striped, mirrored and RAID-5 volumes, on MBR and GPT disks. If you give only one disk, `info`
lists the volumes that this disk fully contains (`LABEL:ldmN`), and tells you which disks the other volumes need.

## LVM

- If all of a volume group is on one partition, cdexp reads it automatically.
- If it uses more than one disk, give the disks with `vg:`. If `info` cannot read a logical volume alone, it tells you to
  use `vg:`.
- `#vg/lv` selects the logical volume. If only one is possible, it is not necessary.
- cdexp reads striped, RAID, thin, snapshot and cached volumes as Linux reads them.

[How we tested the readers](how-we-tested.md) tells you what we compared these results with.
