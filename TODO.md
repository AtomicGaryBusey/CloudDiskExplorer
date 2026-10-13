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

## AWS support (target: end of the week of 2026-10-12)

The owner now has an AWS account. Requested: read EBS snapshots the way Azure snapshots are read.

| Piece | Notes |
|---|---|
| Read path | The **EBS direct APIs**: `ListSnapshotBlocks` lists the snapshot's written 512 KiB blocks (the counterpart of Azure's Get Page Ranges) and `GetSnapshotBlock` reads one block by index and token, so the block layer can read only what was written. Needs a block source in the cache layer next to the SAS one, with request batching and the audit log |
| Credentials | The AWS CLI's credential chain (profiles, SSO, environment), as `az login` is used for Azure; never stored by Cloud Disk Explorer; tokens kept out of logs as SAS tokens are |
| Open / close | Snapshot an EBS volume first (`CreateSnapshot`, a write, behind the same explicit confirmation as Azure's Snapshot and open), tag it as created by Cloud Disk Explorer, and delete only those |
| Explorer tree | AWS → account (ID and alias) → region → EC2 instance → its volumes and their snapshots, and snapshots on their own; placements as for Azure |
| CLI and GUI | `cdexp aws accounts/snapshots/open/close` with GUI parity |
| Encryption | EBS encryption is transparent through the direct APIs for an authorized caller (KMS); BitLocker or LUKS inside the guest as today |
| Tests | Stubbed API tests; a real snapshot of a small test volume in the owner's account |

## Research

| Question | What it would take | Source |
|---|---|---|
| Does the Azure host really use the "VhdePref" boot prefetch list that marketplace images carry? | Time first boots of VMs created from the same image with the list intact and with it zeroed (a modified copy of the 127 GiB image uploaded as a managed disk), several runs each; or ask Microsoft | [Azure's undocumented disk structures](docs/findings/azure-undocumented-disk-structures.md) |
| What reads the 16-byte identifier at 64 KiB (one constant per OS family)? | Compare with more images and publishers (other Linux distributions, older Windows images, custom images captured from a VM); look for it in Hyper-V and Azure host documentation; ask Microsoft | Same |
