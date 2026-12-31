# Amazon EBS snapshots

Cloud Disk Explorer reads an Amazon EBS snapshot through the
[EBS direct APIs](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-accessing-snapshot.html). It does not download
the snapshot, and it does not start a computer in your account:

- `ListSnapshotBlocks` gives the 512 KiB blocks that hold data. cdexp does not get the blocks that were never written.
- `GetSnapshotBlock` reads one block. cdexp compares the block with its SHA-256.

## Before you start

1. Install the `aws` extra. The commands in [Install](install.md) include it. If you do not use the lock file, use
   `.venv/bin/pip install -e ".[aws]"` in your copy of the repository (on Windows, `.venv\Scripts\pip`).
2. Sign in with the AWS CLI: `aws login --profile NAME` or `aws sso login`. You can also put keys in the environment.
3. Make sure that your identity has the permissions in this table.

| Task | Permissions |
|---|---|
| Read a snapshot | `ebs:ListSnapshotBlocks` and `ebs:GetSnapshotBlock` |
| List volumes and snapshots | The EC2 describe permissions |
| Make a snapshot of a volume | `ec2:CreateSnapshot` |
| Read an encrypted snapshot | The KMS decrypt permissions for its key |

The AWS CLI keeps the credentials. Cloud Disk Explorer saves only the ID of the snapshot, the region and the name of the
profile.

## Open a snapshot

```sh
# the account that you are signed in to
cdexp aws accounts --profile case42
# volumes and your snapshots, by instance
cdexp aws disks --profile case42 --region eu-west-1
cdexp aws open snap-0a1b2c3d4e5f60718 --name app01 --profile case42
```

You can also save the source yourself:

```sh
cdexp add app01 "ebs://snap-0a1b2c3d4e5f60718?region=eu-west-1&profile=case42"
```

## Make a snapshot first

Cloud Disk Explorer does not read a volume directly. If there is no snapshot, tell cdexp to make one. **This writes to
your AWS account:**

```sh
cdexp aws open app01-data --snapshot --name app01-data
# forget the disk, and delete the snapshot that cdexp made
cdexp aws close app01-data --delete-snapshot
```

- cdexp makes nothing in your account without `--snapshot`.
- Each snapshot that cdexp makes has the tag `CreatedBy=CloudDiskExplorer`. cdexp can delete only those snapshots.

## Make an evidence copy

```sh
# a copy in your account, compared with the source, and locked
cdexp aws preserve app01 --sha256 --lock-days 365
```

`aws preserve` copies the snapshot in AWS, in the same account. The region can be the same or a different one. Then it:

- compares the copy with the source through the EBS direct APIs
- locks the copy if you give `--lock-days` (governance mode, never compliance mode)
- saves a chain-of-custody record on this computer.

The copy has the tag `CreatedBy=CloudDiskExplorer-preserve`. Thus, `aws close --delete-snapshot` never deletes it.

## More information

- [aws preserve](cli.md#aws-preserve) and the other `aws` commands in the command-line guide
- [AWS view](gui.md#aws-view) in the graphical interface
- [Design notes](../design/aws.md)
