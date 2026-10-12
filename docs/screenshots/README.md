# Screenshots

GUI milestones, captured with headless Chrome against real Azure test disks (demo names).

| File | Shows |
|---|---|
| `01-disks.png` | Explorer tree with six saved disks |
| `02-locked-bitlocker-volume.png` | An Azure Disk Encryption (BitLocker) volume without a saved key: lock icon, Unlock action |
| `03-unlock-dialog.png` | Unlock dialog: Key Vault, BEK file or recovery password |
| `04-linux-ade-disk-overview.png` | Linux ADE disk: LUKS root volume with its detached header on the boot partition |
| `05-linux-ade-browsing.png` | Browsing inside the LUKS volume; a crafted file name with ESC characters shown as `\x1b` |
| `06-rhel-lvm-xfs-layout.png` | RHEL 9: GPT partitions and five LVM logical volumes with XFS |
| `06b-rhel-xfs-on-lvm-browsing.png` | Browsing XFS on an LVM logical volume |
| `07-deleted-and-orphaned-files.png` | NTFS `$Orphan`: deleted entries recovered from MFT records, shown struck through |
| `08-light-registry-hives.png`, `08-dark-registry-hives.png` | `Windows/System32/config` with the SYSTEM hive selected: nanosecond `$STANDARD_INFORMATION` times, MFT record |
| `09-dark-volume-search.png` | Dark theme; volume-wide search for `*.evtx` |
