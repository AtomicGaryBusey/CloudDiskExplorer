# Azure: get a SAS URL

Cloud Disk Explorer reads a disk through a **read-only SAS URL**. This page explains where that URL comes from,
why Cloud Disk Explorer reads snapshots and never live disks, and the limits that matter.

## Managed disks and snapshots are page blobs

An Azure managed disk is stored as a fixed-format VHD in a page blob: the raw disk image, then a
512-byte footer (the `conectix` cookie). `az disk grant-access` and `az snapshot grant-access`
create a temporary, read-only SAS URL on Azure's managed-disk storage (`md-*.blob.storage.azure.net`
or `md-*.blob.core.windows.net`). The URL supports:

- `HEAD`: the size, ETag and blob type (`PageBlob`).
- `GET` with `Range`: any byte range, as `206 Partial Content`.
- `GET ?comp=pagelist` with `x-ms-range`: the list of page ranges that were ever written.

## Always read a snapshot

| Reason | Detail |
|---|---|
| The source stays untouched | A snapshot is a point-in-time copy. Nothing Cloud Disk Explorer does affects the disk or the VM |
| A SAS on a disk blocks the VM | While a disk has an active export SAS, its VM can't start ("There is an active shared access signature outstanding for disk") |
| Attached disks | Granting access to a disk attached to a running VM isn't possible. A snapshot works while the VM runs |
| Evidence | A snapshot fixes the state you analyse, and its ETag goes into the cache identity |

Use **incremental** snapshots. They are fast and cheap: you pay for the changed data only.

## With Cloud Disk Explorer

```sh
az login
cdexp azure disks                                   # disks and snapshots in the default subscription
cdexp azure open web01-os --snapshot --name web01   # create a snapshot, grant a read-only SAS (4 h)
cdexp azure renew web01 --duration 8h               # extend
cdexp azure preserve web01 --to contosoevidence/case42 --sha256  # an evidence copy in Azure, compared with the source
cdexp azure close web01 --delete-snapshot           # revoke; delete the snapshot that cdexp made
```

- `--snapshot` is required before Cloud Disk Explorer creates anything. Cloud Disk Explorer tags the snapshots that it creates
  (`created-by=CloudDiskExplorer`, `cdexp-source`, `cdexp-created`).
- `close --delete-snapshot` deletes only a snapshot that Cloud Disk Explorer created. It checks this before it
  changes anything.
- `azure preserve` copies a snapshot, in Azure, into a storage container that you control. If you want, it puts the copy
  under a legal hold or a retention policy. It compares the copy with the source, and writes a chain-of-custody record
  beside the copy. See [azure preserve](../user-guide/cli.md#azure-preserve).
- `cdexp add` accepts each URL that you give it. Do not give it the URL of a disk in use.
- SAS URLs are stored in `~/.config/clouddiskexplorer/sas/<name>` with mode 0600. `sources.json` holds only a
  reference to that file.

## By hand

```sh
az snapshot create -g RG -n case42-web01 --source DISK_ID --incremental true
az snapshot grant-access -g RG -n case42-web01 --access-level Read \
    --duration-in-seconds 14400 --query accessSAS -o tsv > web01.sas
cdexp add web01 "@web01.sas"
```

The output key is **`accessSAS`**, with uppercase "SAS". JMESPath is case-sensitive, so
`--query accessSas` silently returns nothing.

## Limits and behavior

| Item | Value or behavior |
|---|---|
| SAS lifetime | Up to 5,184,000 s (60 days) with the CLI. Cloud Disk Explorer defaults to 4 h |
| Re-granting on an active snapshot | Same URL path and ETag, so the Cloud Disk Explorer cache stays valid |
| Single page blob targets | Up to 500 requests/s and 60 MiB/s; throttling returns 500, 503 or 429 (Cloud Disk Explorer retries with backoff) |
| Written data | Usually 4 to 10% of an OS disk; Get Page Ranges lets Cloud Disk Explorer skip the rest |
| Cost | Incremental snapshot storage for the changed data, and egress if you read from outside Azure |

## Running inside Azure

Reading from a VM in the same region as the snapshot avoids egress cost and cuts latency from
hundreds of milliseconds to about one. Every planner and cache works the same way there.

## Encrypted disks

| Encryption | Readable by Cloud Disk Explorer? |
|---|---|
| Server-side encryption (platform- or customer-managed keys), encryption at host | Yes, transparently: Azure decrypts it before serving the blob |
| Azure Disk Encryption (BitLocker or dm-crypt inside the guest) | Yes, with the key from Key Vault. See [disk-encryption.md](disk-encryption.md) |
| Confidential VM OS disk encryption | No: the keys are bound to the VM's hardware |

`cdexp azure disks` flags disks and snapshots with ADE or Confidential VM security types.
