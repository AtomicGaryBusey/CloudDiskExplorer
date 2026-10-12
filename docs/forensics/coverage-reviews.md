# NTFS coverage reviews

Published NTFS forensics material, checked against what Cloud Disk Explorer does. Each review lists
what the source covers that we already handle, and the gaps it points to. Gaps that were built are
marked **built**; the rest are candidates.

## Thakur Ashutosh, *Mastering NTFS Forensics: A Comprehensive Guide for Practitioners* (Medium, 13 August 2025)

<https://medium.com/@ashutoshthakurofficial/mastering-ntfs-forensics-a-comprehensive-guide-for-practitioners-1236618f0d49>.
A practitioner's overview built on FTK Imager, Eric Zimmerman's MFTECmd and Timeline Explorer, with
screenshots from the TryHackMe [NTFS Analysis](https://tryhackme.com/room/ntfsanalysis) room.

Already covered: MFT parsing with parent references and deleted entries, the four MACB times (all
eight, `$SI` and `$FILE_NAME`), resident and non-resident data, alternate data streams, EFS,
compression, `$MFTMirr` comparison, `$LogFile` and `$UsnJrnl` (used by `check-times` for cross-artifact
validation, the guide's "timestamp forgery in one location rarely matches every redundant copy"),
file slack (`cat --slack`), and collection of `$MFT`, `$LogFile` and `$UsnJrnl:$J` (`collect`).

Gaps it points to:

| Topic in the guide | Cloud Disk Explorer today | Candidate |
|---|---|---|
| Directory index (`$I30`) slack "often reveals payload names that never appear elsewhere" | `$I30` attributes could be exported raw; slack was not parsed | **Built**: `cdexp index-slack` |
| `$UsnJrnl:$J` reason codes, filtered to spot mass deletions or renames | The journal was read for `check-times` only | **Built**: `cdexp journal`, with `--summary` for mass deletions and renames |
| `$LogFile` replay | Parsed for `check-times` (record images, `$SI` writes) | A listing of logged operations per MFT record (lower value: the log covers hours) |
| `$Bitmap` and `$BadClus` "to hunt for intentionally hidden sectors" | `$BadClus:$Bad` was excluded from exports (it spans the volume) | **Built**: `cdexp check-volume` reports and exports clusters marked bad. Still a candidate: clusters allocated in `$Bitmap` that no file owns |
| Partition boot sector integrity (rootkits) | Read; not compared | **Built**: `cdexp check-volume` (the backup is not always in the volume's last sector; see the edge-case catalog) |
| Sequence numbers to detect record reuse | Used internally (journal and history checks) | **Built**: `stat` and the GUI |
| MFT record slack | Not shown | **Built**: `stat`, the GUI and `cat --record-slack` |

## thewhiteninja, *ntfstool* (GitHub, MIT, v1.6)

<https://github.com/thewhiteninja/ntfstool>. A Windows command-line NTFS forensics tool in C++: MBR,
GPT and VBR display, MFT records and index B-trees, `$LogFile` and `$UsnJrnl` dumps, USN analysis with
rules, reparse points, shadow copies, undelete, BitLocker (FVE metadata, key checks, hashes for
cracking tools) and EFS (master keys, private keys, certificates, decryption). Reviewed while
building the items above; its sources were read, none copied.

Used:

- **Rule format.** `journal --rules` reads the format of its `Rules/default.json` (`filename` regex,
  `reason` and `attributes` as `+FLAG`/`-FLAG`). Two differences, both deliberate: names are matched
  ignoring case (ntfstool's `RE2::FullMatch` is case-sensitive, so its own rule
  `mimikatz\.exe(-([A-F0-9]{8}).pf)?` cannot match the upper-case Prefetch name Windows writes), and a
  rule may also have `path`. A candidate upstream report; not filed.
- **USN record versions.** Its `usn.dump` handles version 2 records only, as `check-times` did. Real
  Windows volumes hold only version 2 (551,956 records on three), but `journal` reads version 3 and
  counts version 4 so a volume that has them is not shown empty.
- **Further reading** bundled in its repository: Frank Uijtewaal and Jeroen van Prooijen,
  *UsnJrnl Parsing for File System History* (University of Amsterdam project report, 2016).

Already covered: MFT record display (`stat`), file and stream extraction with hashes (`cp`), shadow
copies (`-v 0@vss1`, `diff`), reparse points and links, undelete of MFT entries (`ls` lists them; `cp -r --deleted`
extracts them), compressed and sparse files (and WOF, which ntfstool does not list), Zone.Identifier,
BitLocker decryption with a recovery password or key.

New gaps it points to:

| Topic in ntfstool | Cloud Disk Explorer today | Candidate |
|---|---|---|
| `bitlocker.info`: the `$bitlocker$` hash of each password and recovery-password protector, for Hashcat or BitCracker | A locked volume needs a key | Print the hashes so a locked volume can be attacked offline with the owner's authorization (low priority: Azure Disk Encryption keys come from Key Vault) |
| `efs.*`: decrypt EFS files with the user's master keys and private key (DPAPI, given the password or SID) | EFS files are detected and their ciphertext exported | EFS decryption from the volume's own key material, given the user's password (large: DPAPI master keys, CAPI/CNG private keys) |
| `reparse`: the volume-wide `$Extend/$Reparse` index | Reparse points are read per file | Compare `$Extend/$Reparse` (and `$Extend/$ObjId`) with the files that claim them: an entry without its file, or a file missing from the index, means a direct MFT write |
| `logfile.dump`: every `$LogFile` record with operation names | Parsed for `check-times` only | A `logfile` listing (the lower-value item from the article review above) |
| `vbr`: the boot code disassembled | `check-volume` names the regions that differ | Out of scope: export the boot sector (`cat '/$Boot'`) for a disassembler |
