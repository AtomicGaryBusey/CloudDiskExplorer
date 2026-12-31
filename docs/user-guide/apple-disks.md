# Apple disks and images

For HFS+, APFS and LZFSE, the `apple` extra is necessary. The commands in [Install](install.md) include it. If you do not
use the lock file, use `.venv/bin/pip install -e ".[apple]"` in your copy of the repository (on Windows, `.venv\Scripts\pip`).

## Disk images

| Image | What cdexp reads |
|---|---|
| DMG | Raw, ADC, zlib, bzip2, LZFSE and LZMA chunks. It reads the tables at the end of the file, and then only the chunks that are necessary |
| Segmented DMG | `X.dmg`, with `X.002.dmgpart` and the other parts beside it |
| Sparse image | `.sparseimage` |
| Sparse bundle | The `.sparsebundle` folder, or the path or URL of its `Info.plist`. cdexp gets the bands from the same place |

As an example, cdexp got 3.1 MiB through HTTP to read one small file from a compressed DMG of 201 MiB.

**Encrypted images** (AES-128 and AES-256) open after you save the password with `cdexp unlock DISK -v image`.

## APFS and HFS+ volumes

- Each volume in an APFS container is a volume in cdexp (`0:apfs0`, ...). This is also true for a container with no
  partition map, for example a `dd` copy of the container disk of a Mac.
- cdexp also shows the System and Data volumes of a Mac together, as macOS shows them after it starts (`1:apfs0+apfs4`).
  `/Users`, `/Applications` and the other linked folders then contain the files of the Data volume.
- cdexp reads clones and sparse files as macOS reads them.

## FileVault

cdexp lists an encrypted APFS volume with its password hint. It opens after you save the password or the recovery key with
`cdexp unlock DISK -v LABEL`.

> [!IMPORTANT]
> On a Mac with Apple silicon or a T2 chip, FileVault connects the keys to the Secure Enclave of the Mac. This is also true
> for a virtual Mac. You cannot unlock such a volume from its disk, and cdexp tells you this.

In the graphical interface, select **Unlock…** on the locked volume. Read [Encrypted volumes](gui.md#encrypted-volumes).

## Snapshots and Time Machine

- cdexp lists the APFS snapshots below their volume, with the oldest first. Examples are the local snapshots of Time
  Machine and the snapshot of the sealed system volume.
- `LABEL@snapN` opens a snapshot, and shows the volume as it was then. For a FileVault volume, the saved password also
  opens its snapshots.
- A Time Machine backup disk has one snapshot for each backup.
- `cdexp diff` compares two snapshots or two backups. For two backups, it starts in the dated folder of each one.
- `--root-a` and `--root-b` compare the Data folder of a backup with the volume of the Mac. This does not show what Time
  Machine changes in each copy (its ACL, its extended attributes, and differences in time of 2 microseconds or less).

In the graphical interface, open the **Analyze** menu and select **Compare with…**. Read [Analyzing a volume](gui.md#analyzing-a-volume).

## More information

- [Evidence on a Mac](mac-evidence.md): the commands that read the logs, the privacy settings and the history of a Mac
- [Optical disc and Apple disk images](cli.md#optical-disc-and-apple-disk-images) in the command-line guide
- [Optical and Apple disk images](gui.md#optical-and-apple-disk-images) in the graphical interface
- [How we tested the readers](how-we-tested.md) gives the evidence for these results.
