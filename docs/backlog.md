# Backlog

Work considered and not done yet. Each item says where it came from. Filing anything upstream needs the
maintainer's (the project owner's) decision first.

## Upstream reports to consider

| Project | What | Evidence | Status |
|---|---|---|---|
| [ntfstool](https://github.com/thewhiteninja/ntfstool) | `usn.analyze` rules match file names case-sensitively (`RE2::FullMatch` on the UTF-8 name), but NTFS names are case-insensitive. Its own default rule `mimikatz\.exe(-([A-F0-9]{8}).pf)?` cannot match the Prefetch file Windows writes, `MIMIKATZ.EXE-1A2B3C4D.pf` (upper-case name, upper-case hash) | `Sources/Utils/usn_rules.cpp`, `USNRule::match`; `Rules/default.json`. `journal --rules` matches ignoring case (`tests/test_journal.py::test_default_rules_load`) | Kept to consider; not filed |
| [dissect.ntfs](https://github.com/fox-it/dissect.ntfs), [dissect.volume](https://github.com/fox-it/dissect.volume), [dissect.xfs](https://github.com/fox-it/dissect.xfs), [dissect.util](https://github.com/fox-it/dissect.util) | Pull requests for the issues already filed (#60, #67, #55, #144; evidence on dissect.ntfs#59) | Our workarounds in `cdexp/*fix.py` | Issues filed; pull requests need Fox-IT's CLA |

## Feature candidates

From the [coverage reviews](forensics/coverage-reviews.md):

| Candidate | Source |
|---|---|
| Clusters allocated in `$Bitmap` that no file owns | Thakur Ashutosh's NTFS guide |
| A `$LogFile` listing with operation names, per MFT record | Thakur Ashutosh's NTFS guide; ntfstool `logfile.dump` |
| `$bitlocker$` hashes of password and recovery-password protectors, for authorized offline recovery | ntfstool `bitlocker.info` |
| EFS decryption from the volume's own key material, given the user's password (DPAPI master keys, private keys) | ntfstool `efs.*` |
| Directories with an unnamed `$DATA` attribute (invisible today) | Cheong Kai Wee, hidden data in NTFS |
| Volume slack, file system slack and written space outside every partition (page ranges), reported and exportable | Cheong Kai Wee, hidden data in NTFS |
| Files allocated whole clusters beyond their size; a larger `$Boot`; a non-default cluster size | Cheong Kai Wee, hidden data in NTFS |
| A volume-wide scan for non-zero RAM slack (opt-in: reads the last cluster of every file) | Cheong Kai Wee, hidden data in NTFS |
