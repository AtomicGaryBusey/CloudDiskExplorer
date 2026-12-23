# Design: Amazon EBS snapshots

Status: **done** (2026-10-12): read path, `aws` commands, GUI view and Explorer tree.

## Read path

An EBS snapshot is read through the [EBS direct APIs](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-accessing-snapshot.html),
with no volume or instance:

| Azure (page blob over SAS) | AWS (EBS direct APIs) |
|---|---|
| `HEAD`: size | `ListSnapshotBlocks`: `VolumeSize` (GiB) and `BlockSize` (512 KiB) |
| Get Page Ranges: which ranges were written | `ListSnapshotBlocks`: the index of every block that holds data, each with a token |
| `GET` with `Range`, up to 4 MiB | `GetSnapshotBlock`: one block by index and token, with its SHA-256 |

`cdexp/ebs.py` (`EbsSnapshotDisk`) is a `RemoteDisk` whose page is one EBS block, so the page cache on
disk, parallel prefetch, statistics and the audit log are shared. Unlisted blocks read as zeros
without a request. Each block's SHA-256 is checked. Tokens expire (the listing says when); the list is
fetched again five minutes before that. Tokens are kept in memory only: the audit log records the
operation, block index, status and time.

A snapshot that `DescribeSnapshots` reports as `completed` was not yet visible to `ListSnapshotBlocks`
(`SNAPSHOT_NOT_FOUND`) for about a minute in us-east-2; `aws open` waits for it (`aws.wait_readable`).

## Commands and state

`cdexp/aws.py` wraps EC2 and STS with boto3 and the AWS CLI's credential chain (`--profile`, `aws login`
(needs boto3's CRT extra), SSO, environment). The source saved by `aws open` is
`ebs://SNAPSHOT?region=R&profile=P`; `~/.config/clouddiskexplorer/aws.json` records which snapshots
Cloud Disk Explorer created. No credentials are stored. `aws close --delete-snapshot` checks both that
record and the snapshot's `CreatedBy=CloudDiskExplorer` tag.

There is no `renew`: nothing is granted, so nothing expires except the sign-in itself.

`aws preserve` (`cli.aws_preserve`) copies a saved snapshot with `CopySnapshot`, in the same account, to the
same region or `--to-region`. The copy is tagged `CreatedBy=CloudDiskExplorer-preserve` (`aws.PRESERVED`),
not `CreatedBy=CloudDiskExplorer`, so `aws close --delete-snapshot` never deletes it; its `cdexp-copy-of`
tag lets `--resume` find it again. Once the copy is `completed` and the EBS direct APIs see it, both
snapshots are read as `EbsSnapshotDisk`s and checked with `preserve.verify` (size, the written-block lists,
sampled ranges, volumes; with `--sha256` and `--compare`, `preserve.sha256_by_reading`). `--lock-days`
sets an EBS snapshot lock in governance mode (`aws.lock_governance`) only after the copy verifies; compliance
mode is never set. The custody record is saved locally only. Copying to another account is not done: it
would need a second account to test.

Tested live on 2026-10-16 in the owner's test account (us-east-2): a 1 GiB snapshot copied and verified with `--compare` (copy and source SHA-256 equal, and equal to the test image's) and locked for one day; AWS refused to delete the locked copy, which was then unlocked and deleted.

## Testing

- Offline: `tests/test_ebs.py` serves `multi-fs.img.gz` through a stub EBS client (paged listing,
  tokens, expiry, a corrupted block) and checks every file on ext4, XFS and NTFS against the manifest,
  the cache, token renewal, the `aws open`/`close` rules and the GUI endpoints.
- Live: `tests/aws/make-snapshot.py IMAGE` writes a snapshot from a local image (`StartSnapshot`,
  `PutSnapshotBlock`, `CompleteSnapshot`); `CDEXP_AWS_SNAPSHOT=ebs://...` runs the same file checks
  against it. On 2026-10-12 a 1 GiB snapshot of the fixture (29 blocks) passed, and a real volume was
  snapshotted, opened, closed and deleted with the commands.

## Not done yet

- Listing several regions at once, and AWS Organizations accounts (one profile, one region at a time).
- An encrypted snapshot shared from another account has not been read live. Its key has to be shared too: a refusal
  is recognised by the `Reason` of the EBS direct APIs' error (`ebs.key_refusal`) and names the way on, a copy under
  another key made by a sign-in that can use the present one.
- Marketplace AMI snapshots, which the EBS direct APIs refuse.
- `aws preserve` to another account (see above).
