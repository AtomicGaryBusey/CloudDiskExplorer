# TODO

The project backlog: work considered and not done yet. Each item says where it came from. Filing anything upstream needs the
maintainer's (the project owner's) decision first.

## Upstream reports to consider

| Project | What | Evidence | Status |
|---|---|---|---|
| [ntfstool](https://github.com/thewhiteninja/ntfstool) | `usn.analyze` rules match file names case-sensitively (`RE2::FullMatch` on the UTF-8 name), but NTFS names are case-insensitive. Its own default rule `mimikatz\.exe(-([A-F0-9]{8}).pf)?` cannot match the Prefetch file Windows writes, `MIMIKATZ.EXE-1A2B3C4D.pf` (upper-case name, upper-case hash) | `Sources/Utils/usn_rules.cpp`, `USNRule::match`; `Rules/default.json`. `journal --rules` matches ignoring case (`tests/test_journal.py::test_default_rules_load`) | Kept to consider; not filed |
| [dissect.ntfs](https://github.com/fox-it/dissect.ntfs), [dissect.volume](https://github.com/fox-it/dissect.volume), [dissect.xfs](https://github.com/fox-it/dissect.xfs), [dissect.util](https://github.com/fox-it/dissect.util) | Pull requests for the issues already filed (#60, #67, #55, #144; evidence on dissect.ntfs#59) | Our workarounds in `cdexp/*fix.py` | Issues filed; pull requests need Fox-IT's CLA |

## Feature candidates

From the [coverage reviews](docs/forensics/coverage-reviews.md):

| Candidate | Source |
|---|---|
| A `$LogFile` listing with operation names, per MFT record | Thakur Ashutosh's NTFS guide; ntfstool `logfile.dump` |
| `$bitlocker$` hashes of password and recovery-password protectors, for authorized offline recovery | ntfstool `bitlocker.info` |
| EFS decryption from the volume's own key material, given the user's password (DPAPI master keys, private keys) | ntfstool `efs.*` |

| ReFS support: phases 0-5 | [docs/design/refs-plan.md](docs/design/refs-plan.md) |

## AWS support

Done on 2026-10-12 (see [docs/design/aws.md](docs/design/aws.md)). Still open:

- Several regions and AWS Organizations accounts in one listing.
- Snapshots shared from another account (KMS key sharing).
- **Reminder, 2026-10-19:** ask the owner whether to keep the AWS test snapshot `cdexp-multifs` (1 GiB, us-east-2, made by `tests/aws/make-snapshot.py`) or delete it.

## Google Cloud support

Done on 2026-10-12 through a reader VM ([docs/design/gcp.md](docs/design/gcp.md)). Still open:

- The IAP tunnel carries about 7 MiB/s. A direct connection (an external IP admitted only from the
  investigator's address, with TLS and the token) is likely much faster; measuring it needs the owner's OK
  (it exposes the reader to the internet, if only to one address).
- Reuse the local cache when the same snapshot is opened again (the cache is keyed by the reader VM today).
- Export to Cloud Storage (`--via export`) for a stable copy.
- Test resources in the owner's test project: disk `cdexp-test-multifs` and snapshot
  `cdexp-test-multifs-snap` (1 GiB, the multi-filesystem fixture).

## Research

| Question | What it would take | Source |
|---|---|---|
| Does the Azure host really use the "VhdePref" boot prefetch list that marketplace images carry? | Time first boots of VMs created from the same image with the list intact and with it zeroed (a modified copy of the 127 GiB image uploaded as a managed disk), several runs each; or ask Microsoft | [Azure's undocumented disk structures](docs/findings/azure-undocumented-disk-structures.md) |
| What reads the 16-byte identifier at 64 KiB (one constant per OS family)? | Compare with more images and publishers (other Linux distributions, older Windows images, custom images captured from a VM); look for it in Hyper-V and Azure host documentation; ask Microsoft | Same |
