# Screenshots

GUI milestones, captured with headless Chrome against real Azure test disks (demo names).

| File | Shows |
|---|---|
| `01-disks.png` | Explorer tree with ten saved disks |
| `02-locked-bitlocker-volume.png` | An Azure Disk Encryption (BitLocker) volume without a saved key: lock icon, Unlock action |
| `03-unlock-dialog.png` | Unlock dialog: Key Vault, BEK file or recovery password |
| `04-linux-ade-disk-overview.png` | Linux ADE disk: LUKS root volume with its detached header on the boot partition |
| `05-linux-ade-browsing.png` | Browsing inside the LUKS volume; a crafted file name with ESC characters shown as `\x1b` |
| `06-rhel-lvm-xfs-layout.png` | RHEL 9: GPT partitions and five LVM logical volumes with XFS |
| `06b-rhel-xfs-on-lvm-browsing.png` | Browsing XFS on an LVM logical volume |
| `07-deleted-and-orphaned-files.png` | NTFS `$Orphan`: deleted entries recovered from MFT records, shown struck through |
| `08-light-registry-hives.png`, `08-dark-registry-hives.png` | `Windows/System32/config` with the SYSTEM hive selected: owner, all eight `$STANDARD_INFORMATION` and `$FILE_NAME` times to 100 ns, and their time pattern |
| `09-dark-volume-search.png` | Dark theme; volume-wide search for `*.evtx` |
| `10-shadow-copy-listed.png` | Disk overview: a BitLocker volume and its Volume Shadow Copy `1@vss1` |
| `11-shadow-copy-browsing.png` | Inside the shadow copy: `vss-deleted.txt`, deleted from the live volume after the shadow was taken |
| `12-storage-spaces-overview.png` | A Storage Spaces virtual disk (`spaces:sql-data1+sql-data2#AzvhdStripe`) reassembled from two member disks |
| `13-storage-spaces-browsing.png` | Files inside the reassembled space (BitLocker → NTFS) |
| `14-efs-file-properties.png` | Properties of a real EFS-encrypted file: attributes, with the export warning |
| `15-valid-data-length-properties.png` | Properties of a file whose valid data length (1 MiB) is below its size (6 MiB) |
| `16-ntfs-tricks-root.png` | SEC Consult NTFS tricks volume: `...`, `. .`, `.. `, `b ` shown quoted, and a banner for the root directory's own alternate data stream |
| `17-ntfs-tricks-stream-search.png` | Searching `*.dll` finds a DLL hidden in a directory stream (`/Windows/Tracing:test.dll`) |
| `18-extended-attributes-properties.png` | Properties of a file with extended attributes: a hidden `PAYLOAD.BIN` EA flagged as not one of Windows' own, and a WSL `$LXUID` EA |
| `19-object-id-properties.png` | Properties of a file with an object ID: birth volume and object IDs, with the time and MAC address encoded in them |
| `20-timestomped-file-pattern.png` | A file timestomped the way `SetFileTime` tools leave it: whole-second created, modified and accessed times in 2010, a current "changed" time, and the pattern that shows it |
| `21-sequence-and-record-slack.png` | Properties of a folder: its MFT record's sequence number, and the record's slack still naming `file-036.txt` and `file-054.txt` from before the folder's index grew out of the record |
| `22-check-volume-results.png` | Analyze → Check volume…: the results tab with every check's coverage (mirror, boot sector backup, bad clusters, reparse point and object ID indexes) and Save as text or JSON |
| `23-index-slack-results.png` | Analyze → Index slack…: deleted, renamed and moved entries recovered from `$I30` slack, with what each file's record holds now |
| `24-journal-results.png` | Analyze → Change journal…: the change journal paged in a results tab, saved as CSV, JSON or bodyfile exactly as `cdexp journal` writes them |
| `25-journal-options.png` | The Change journal dialog: every `cdexp journal` option (`--reason`, `--since`, `--until`, `--name`, `--ref`, `--rules`, `--summary`) |
| `26-check-times-history.png` | Analyze → Check timestamps… with older copies: the journals of two shadow copies stitched to the live one |
| `27-search-with-filter.png` | Search with a `find --with` filter: files that have an object ID |
| `28-collect-dialog.png` | Analyze → Collect…: the built-in triage targets, with dry run or copy to a folder |
| `29-explorer-tree.png` | The Explorer tree for a demo tenant: tenant → subscription → resource group → Virtual machines → VM → snapshot → volume → folders, and a storage account → container → VHD blobs; dimmed items are not opened yet |
| `30-snapshot-and-open-dark.png` | Snapshot and open… on a VM's disk (dark theme): the box that allows the write to the subscription must be ticked |
| `31-aws-explorer-tree.png` | AWS in the Explorer tree (a fictional account, `111122223333` from the AWS documentation): account → region → Instances → instance → EBS snapshot → volumes, read through the EBS direct APIs |
| `32-aws-view.png` | The AWS view (`cdexp aws accounts`, `disks`, `open`, `close`): a profile and region, the volumes and snapshots grouped by instance, and what is opened |
| `34-gcp-explorer-tree.png` | Google Cloud in the Explorer tree (a fictional project): project → zone → VM instances → VM → snapshot → volumes, read through a reader VM |
| `35-gcp-view.png` | The Google Cloud view (`cdexp gcp projects`, `disks`, `open`, `close`): disks and snapshots by VM, and the readers that are running |
| `36-gcp-open-reader.png` | Open… on a snapshot: what the reader VM is, what it writes to the project and that it costs until closed |
| `38-emoji-names-ntfs.png` | Emoji names on NTFS (`tests/fixtures/emoji.img.gz`): a ZWJ family shown whole, skin tone, flag, VS16 heart, a 60-emoji name, an emoji folder, and a lone UTF-16 surrogate shown as `\uD83D` |
| `40-refs-disk-overview.png` | A ReFS 3.14 volume (from `tests/fixtures/refs-2025.vhd.xz`, demo name) in the disk overview: version, cluster size, serial, indexed |
| `41-refs-browsing.png` | Browsing that ReFS volume: Unicode names, an API-backdated file, and a hard-linked file's properties with its Windows file ID and two named streams |
| `39-windows-iso-udf.png` | The Windows Server 2025 evaluation ISO read over HTTPS from Microsoft's download server: its UDF tree (`sources`), with the ISO 9660 stub tree as a second volume |
| `37-about.png` | The About box: version, license, and the statement that Cloud Disk Explorer is independent of Microsoft, Amazon and Google (the same text as `cdexp about` and the README) |
| `33-aws-snapshot-and-open.png` | Open… on an EBS volume: as on Azure, the box that allows a snapshot (a write to the AWS account) must be ticked |
| `42-refs12-disk-overview.png` | A ReFS 1.2 volume made by Windows Server 2012 R2 (from `tests/fixtures/refs-2012r2.vhd.xz`, demo name) in the disk overview: ReFS 1.2, 64 KiB clusters, indexed |
| `43-refs12-browsing.png` | Browsing it: the API-backdated file, a Unicode/emoji name, the renamed file, and `readme.txt`'s properties with its 1.x file ID and named streams |
| `44-archive-overview.png` | A 7z triage archive (demo names) as a disk: format "7z archive", one volume of type archive, indexed |
| `45-archive-browsing.png` | Browsing inside it: a member's properties with the **Archive** section (LZMA2 compression, packed size, CRC-32, its place in a solid block, Unix mode) |
| `46-check-archive.png` | Check archive on a zip (demo name) whose first member was renamed in its local header only: a warning for that member, the others checked against their CRC-32s |
| `47-archive-password.png` | A 7z whose file list is encrypted (demo name): the volume is locked; the Archive password dialog refuses a wrong password with the check that failed |
| `48-azure-preserve.png` | Azure view → **Preserve…** on an opened snapshot (demo names): the destination container, SHA-256 of the copy, an optional legal hold and retention (`cdexp azure preserve`) |
| `49-c64-disk-scratched-file.png` | A Commodore 1541 disk image (demo name) browsed in the GUI: a scratched file listed as deleted, with its file type and how it was recovered |
| `50-aws-preserve.png` | AWS view: Preserve… on an opened EBS snapshot: copy region, KMS key, a governance lock (never compliance), hashing and comparing (`cdexp aws preserve`) |
| `51-gcp-preserve.png` | Google Cloud view: Preserve… on an opened snapshot: the evidence project, the copy's name and storage location, reading it through a reader VM to hash and compare (`cdexp gcp preserve`) |
| `52-ewf-overview.png` | An EnCase image in two segment files (`app01.E01`, `app01.E02`; demo case details) as a disk: what the image records about its acquisition (case and evidence number, examiner, times, the stored MD5 and SHA-1, the set GUID) and **Check image…** |
| `53-ewf-check-image.png` | Check image on it: every chunk checked and the media's MD5 and SHA-1 recomputed; both match the ones stored at acquisition (`cdexp check-image`) |
| `54-refs-rebuilt-deleted-file.png` | A deleted file on the ReFS 1.2 test volume (Server 2012 R2) in the grid, struck through, with **Properties**: its data was rebuilt from the slack of its truncated data attribute, which the pane says (`cdexp stat` shows the same `data` line) |
| `55-collect-cloud-targets.png` | **Collect…** on a Windows volume (demo disk `app01-os`): the AWS and Google Cloud sets ticked by default beside `windows` and `azure-windows`, since an image does not always say which cloud it came from |
| `56-collect-cloud-dry-run.png` | The dry run: an SSM Run Command script and its output, the SSM Agent and EC2Launch logs and configuration, AWS CLI configuration and the Compute Engine agent's configuration; the user's own notes are left out (`cdexp collect --dry-run`) |
| `57-window.png` | The whole window: the Explorer, a folder tab, the properties of a file, and Activities. This and the next five show a made-up disk (`laptop-07`, user `alice`), written by ntfs-3g for these pictures |
| `58-search-deleted.png` | A search of the whole volume for `*.xlsx`: the search banner, and two deleted files struck through |
| `59-add-disk.png` | The Add disk dialog, with a local image |
| `60-building-the-index.png` | A volume tab while its index is built, read through a local web server that was made slow |
| `61-export.png` | The Export dialog for two files |
| `62-unlock-key-vault.png` | The Unlock dialog with Azure Key Vault selected. The volume has only the marks of BitLocker, and no data |
