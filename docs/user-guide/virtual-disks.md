# Virtual machine disks

Cloud Disk Explorer reads the disk in the file of a virtual machine. It reads the table of blocks, and then gets only the
blocks that a command reads. It never writes to the image.

| Format | Extension | What cdexp reads |
|---|---|---|
| VHD | `.vhd` | Fixed, dynamic and differencing |
| VHDX | `.vhdx`, `.avhdx` | Fixed, dynamic and differencing, with sectors of 512 bytes or 4 KiB |
| Hyper-V VHD Set | `.vhds` | The disk in the `.avhdx` that the set names |
| VMware | `.vmdk` | Sparse, stream-optimized (OVA and OVF), flat and split extents, and snapshots |
| QEMU | `.qcow2`, `.qcow` | Versions 1, 2 and 3, with backing files and internal snapshots |
| VirtualBox | `.vdi` | Dynamic, fixed and differencing (snapshots) |
| Parallels Desktop | `.hdd` folder | Plain, expanding and split images, bundles made from a DMG, and snapshots |

## A disk with a parent

A checkpoint or a snapshot contains only the changes. The other data is in its parent. cdexp looks for the parent beside
the child, on your computer or at the same URL. It then makes sure that the parent is the correct one. If the parent is
missing or is a different disk, cdexp refuses the image.

```sh
# cdexp finds parents that are beside it
cdexp info vm.vhdx
# or give the chain, with the child first
cdexp add vm "chain:checkpoint.avhdx+vm.vhdx"
# a Hyper-V VHD Set: the .avhdx that it names, beside it
cdexp info shared.vhds
```

If the parents are in different folders, name the folders: `parents:DIR[+DIR...]#CHILD`.

| Format | How cdexp finds and examines the parent |
|---|---|
| VHD, VHDX | By the relative path that the child records, or by the file name in the same folder. The ID must agree |
| VMDK | As for VHD. The CID must agree |
| qcow2, qcow | As for VHD: a backing file in the qcow2, qcow or raw format |
| VDI | By its UUID, beside the child or above its Snapshots folder |

## VHD and VHDX

- A fixed VHD is a raw disk with a footer. An Azure disk has this format.
- A VHDX that was not closed correctly has changes in its log. This occurs when a person copied it while it was attached,
  or when the host stopped suddenly. cdexp applies the log in memory, as the specification requires.
- A VHD Set is the shared disk of a guest cluster.

## VMDK

- cdexp reads the sparse extents grain by grain. VMware Workstation and Fusion make the monolithicSparse type.
- For a descriptor file, cdexp finds the extents by their file names beside it (monolithicFlat, twoGbMaxExtentSparse and
  twoGbMaxExtentFlat).
- cdexp also reads the snapshot extents of ESXi: `-delta.vmdk` (COWD), and `-sesparse.vmdk` (SEsparse, which each snapshot
  on VMFS 6 uses).
- If the journal of an SEsparse snapshot is not yet replayed, cdexp refuses the snapshot. QEMU does the same.

## qcow2 and qcow

- cdexp reads clusters that are stored, zero, or compressed with zlib or zstd. For zstd, Python 3.14 or the `zstandard` package is
  necessary.
- cdexp reads the current state of the disk. To read an internal snapshot, use `snapshot:ID#IMAGE`. `info` lists the
  snapshots.
- cdexp reads extended L2 entries (subclusters).
- The data can be in a different file (`data_file=`). cdexp finds that file by its name, beside the image or in a
  `parents:` folder. Without that file, cdexp refuses the image.
- cdexp reads images with LUKS encryption (aes-xts-plain64) and with the older AES encryption. Save the password with
  `cdexp unlock DISK -v image`, or use **Image password** in the GUI.

> [!WARNING]
> Make sure that the password for the older AES encryption is correct. This encryption cannot show that a password is
> incorrect. If it is incorrect, the data has no meaning. cdexp tells you this.

## Parallels Desktop

Give cdexp the `.hdd` folder. `info` lists the snapshots, and `BUNDLE#{GUID}` opens one.

## More information

[VHD and VHDX](cli.md#vhd-and-vhdx) and [Internal snapshots of a qcow2 image](cli.md#internal-snapshots-of-a-qcow2-image)
in the command-line guide.

[How we tested the readers](how-we-tested.md) gives the evidence for these results.
