# NTFS coverage reviews

Published NTFS forensics material, checked against what Cloud Disk Explorer does. Each review lists
what the source covers that we already handle, and the gaps it points to. Gaps that were built are
marked; the rest are candidates.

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
| Directory index (`$I30`) slack "often reveals payload names that never appear elsewhere" | `$I30` attributes can be exported raw (`cat 'DIR:$I30:$INDEX_ALLOCATION'`); slack is not parsed | Recover deleted and renamed entries (name, parent, all four times, size) from the unused space of INDX buffers, and list them like deleted MFT entries |
| `$UsnJrnl:$J` reason codes, filtered to spot mass deletions or renames | The journal is read for `check-times` only | A `journal` command: every record (time, USN, reasons, file and parent reference, resolved path) as CSV or bodyfile, filterable by reason and time |
| `$LogFile` replay | Parsed for `check-times` (record images, `$SI` writes) | A listing of logged operations per MFT record (lower value: the log covers hours) |
| `$Bitmap` and `$BadClus` "to hunt for intentionally hidden sectors" | `$BadClus:$Bad` is excluded from exports (it spans the volume) | Report clusters that `$BadClus` marks bad (rare on virtual disks, so any is suspicious) and export them; optionally, clusters allocated in `$Bitmap` that no file owns |
| Partition boot sector integrity (rootkits) | Read; not compared | Compare the boot sector with its backup in the volume's last sector |
| Sequence numbers to detect record reuse | Used internally (journal and history checks) | Show the sequence number in `stat` and the GUI |
| MFT record slack | Not shown | Show the bytes after the end-of-attributes marker of a record when they aren't zero |
