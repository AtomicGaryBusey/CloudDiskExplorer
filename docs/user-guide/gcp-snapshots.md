# Google Cloud snapshots

Google Cloud has **no API that reads the data of a snapshot**. Azure has SAS URLs, and AWS has the EBS direct APIs.
Thus, for Google Cloud, `cdexp gcp open` starts a small reader VM in your project:

1. It makes a disk from the snapshot.
2. It attaches the disk, **read-only**, to a small VM (e2-small, with no external IP address and no service account).
3. The VM gives cdexp the ranges of the raw disk that it asks for. A random token protects this. The VM does not
   examine the data. The connection to the VM also uses TLS, with a certificate that the VM makes for itself (from version
   0.1.1).
4. cdexp connects to the VM through an [IAP TCP tunnel](https://cloud.google.com/iap/docs/using-tcp-forwarding).

> [!CAUTION]
> Close the reader when you complete the work. The reader VM and its disk **cost money while they exist**.

## Open a snapshot

Sign in with `gcloud` first.

```sh
cdexp gcp projects
# disks and snapshots, by VM
cdexp gcp disks --project contoso-ir-prod
# about a minute
cdexp gcp open web-eu-1-boot-case42 --name web-eu-1 --project contoso-ir-prod
# make a snapshot of a disk first
cdexp gcp open web-eu-1-boot --snapshot --name web-eu-1
# uses the same reader VM (about 30 s)
cdexp gcp open web-eu-2-boot-case42 --name web-eu-2
# a cheaper Spot VM, deleted after 2 hours
cdexp gcp open db-1-boot-case42 --name db-1 --spot --hours 2
```

If a reader VM operates in the zone, it gets the next snapshots as more read-only disks.

`--spot` costs 60% to 91% less, but Google can stop the VM at any time. If this occurs, open the snapshot again. The
cache on your computer stays, because it belongs to the snapshot.

## Close the reader

```sh
# delete the reader VM and its disk
cdexp gcp close web-eu-1
# delete the disks of readers that reached their time limit
cdexp gcp cleanup --yes
```

Google deletes each reader VM after `--hours` (the default is 8), also when Cloud Disk Explorer is closed. **The disk
stays,** because Google automatically deletes only the disks that a VM can also write to. `gcp open`,
`gcp cleanup` and the graphical interface tell you about such a disk.

All that cdexp makes has the label `created-by=clouddiskexplorer`, and `close` deletes only those items. With
`--delete-snapshot`, it also deletes the snapshot, if cdexp made it. The firewall rule that lets IAP connect to the
reader goes with the last reader.

## Make an evidence copy

```sh
# an evidence copy, read and compared
cdexp gcp preserve web-eu-1 --to-project contoso-evidence --compare
```

Google cannot copy a snapshot. Thus, `gcp preserve` makes a temporary disk from the open snapshot, makes a snapshot of
that disk in the evidence project, and deletes the disk. Then it examines the record that Google keeps of the source,
and saves a chain-of-custody record on this computer.

- `--sha256` and `--compare` read the copy (and the source) through reader VMs, and compare their SHA-256.
- Google has no lock for a snapshot. Use the permissions of the evidence project to protect the copy.

## Speed

From a home connection, the tunnel used the full speed of the connection (about 7 MiB/s). A direct connection was not
faster.

## More information

- [gcp preserve](cli.md#gcp-preserve) and the other `gcp` commands in the command-line guide
- [Google Cloud view](gui.md#google-cloud-view) in the graphical interface
- [Design and measurements](../design/gcp.md)
