# Changelog

## Unreleased (0.1.0.dev0)

First development version. See [docs/research-log.md](docs/research-log.md) for how each piece was
measured and validated.

### Reading remote disks
- Read-only random access to Azure page blobs and managed-disk snapshots over a SAS URL (HTTP range requests).
- 64 KiB page cache on disk, with adjacent pages coalesced into requests of up to 4 MiB.
- Get Page Ranges, so never-written regions are not downloaded.
- An audit log of every request.
- Fixed and raw VHDs; MBR and GPT; LVM2 (linear LVs keep absolute offsets).
- Encrypted volumes: BitLocker and LUKS, including Azure Disk Encryption keys fetched from Key Vault.
- A workaround for dissect.fve Encrypt-On-Write bugs ([fox-it/dissect.fve#30](https://github.com/fox-it/dissect.fve/issues/30)).

### Indexing
- Batched metadata prefetch planners: NTFS (`$MFT`), ext2/3/4 (inode tables, then directories), and XFS (inode B+trees level by level).
- A fast MFT parser, validated with zero mismatches against dissect on 238,734 records.
- The SQLite index includes deleted records, orphans, `$FILE_NAME` times and alternate data streams.

### CLI
- `info`, `index`, `ls`, `tree`, `find`, `stat`, `cat`, `cp`, `collect`, `timeline` (bodyfile), `pageranges`, `unlock`.
- `azure disks|open|renew|close`.
- `cp` and `collect` write MD5, SHA-1 and SHA-256 to a CSV manifest, never overwrite files, and sanitize output paths.
- Evidence-derived strings are printed with control characters escaped.

### GUI
- `azvhd gui`: a local web app in the style of Azure Storage Explorer (Fluent UI). Token-protected, localhost only.
- Unlock BitLocker and LUKS volumes in the GUI (Key Vault, BEK or key file, recovery password or passphrase), with the same verification and key storage as `azvhd unlock`, and a per-volume limit on failed attempts.
- **Refresh** re-reads the disk's source URL and volume list, so a renewed SAS or a CLI unlock is picked up without restarting.
