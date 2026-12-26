# Design: Google Cloud persistent disk snapshots

Status: **built** (2026-10-12): route A, the reader VM. Route B (export) is not built.

## The question

Azure lets Cloud Disk Explorer read a snapshot over HTTPS (a read-only SAS URL with range reads and Get
Page Ranges); AWS through the EBS direct APIs (`ListSnapshotBlocks`, `GetSnapshotBlock`). Does Google
Cloud have a way to read the bytes of a persistent disk snapshot without restoring it?

## Finding: no direct read API

- The Compute Engine API (discovery documents v1, beta and alpha, revision 20261007, checked
  2026-10-12) has no method that reads snapshot or disk data or lists blocks. `snapshots`:
  `aggregatedList`, `delete`, `get`, `getEffectiveRecycleBinRule`, `getIamPolicy`, `insert`, `list`,
  `setIamPolicy`, `setLabels`, `testIamPermissions`, `updateKmsKey`. `instantSnapshots` and `disks` are
  likewise metadata and management only (`disks.convert` in alpha changes a disk's type).
- The Backup and DR API (revision 20261002) has `dataSources.initiateBackup`, `fetchAccessToken` and
  `finalizeBackup`: these let a third-party backup appliance *write* backups into a backup vault. There
  is no read path to a Compute Engine disk.
- Google staff on the developer forum (2023) said direct snapshot reads are not available and suggested
  creating a disk from the snapshot and attaching it.
- Commercial backup tools confirm it by how they work: Veeam Backup for Google Cloud snapshots the
  disks, re-creates disks from the snapshots, attaches them to a short-lived worker instance in the same
  region, and reads them there.

So on Google Cloud, the bytes of a snapshot can only be read by a VM with a disk made from it, or after
an export to Cloud Storage.

## Two ways Cloud Disk Explorer can still do it

### A. A reader VM that serves the disk (recommended)

`cdexp gcp open SNAPSHOT --name N` would:

1. create a disk from the snapshot (or use a disk's existing snapshot; snapshotting a live disk needs
   `--snapshot`, as on Azure and AWS);
2. start a small VM in the same zone with that disk attached **read-only** (the disk cannot be written,
   and the snapshot is never touched), no public IP, and a startup script (from Cloud Disk Explorer,
   passed as metadata) that serves the block device by HTTP range reads: `HEAD` for the size, `GET` with
   `Range`, a random token (as built, the token is never sent: see below), nothing else; the VM parses nothing, so hostile evidence never runs
   through a parser there;
3. reach it through an IAP TCP tunnel (`gcloud compute start-iap-tunnel`), so nothing listens on the
   internet; and read it with the existing `RemoteDisk`: page cache, prefetch and audit log unchanged.

`cdexp gcp close N` deletes the VM and the disk made from the snapshot (both labelled
`created-by=clouddiskexplorer`), and the snapshot too with `--delete-snapshot` when Cloud Disk Explorer
made it.

| For | Against |
|---|---|
| No copy of the disk: open in about a minute whatever its size | A VM and a disk exist while it is open (a small VM: about $0.01-0.03/hour; the disk: per GB) |
| Random access at disk speed; only what is read crosses the network | It writes to the project (disk, VM, firewall rule for IAP), each behind explicit confirmation |
| Same audit trail and cache as Azure and AWS | IAP tunnel throughput is not documented; to be measured (fallback: an external IP restricted to the investigator's address, TLS and the token) |
| Works for Windows images with Google licences (nothing leaves Google Cloud) | No list of written blocks: never-written regions are read as zeros from the disk instead of skipped (still small; `SEEK_DATA` is not available on a block device) |

### B. Export to Cloud Storage, then read the object

Make an image from the snapshot, `gcloud compute images export --export-format vhdx` (or `vpc`,
`qcow2`; Cloud Build runs Daisy with a temporary VM), then read the object in the bucket through a V4
signed URL with range reads. A VHDX, dynamic VHD or qcow2 container only holds written data. (Since
written: VHDX and dynamic VHD are read by Cloud Disk Explorer's own `cdexp/vhdx.py` and `cdexp/vhd.py`; qcow2
is not read.)

| For | Against |
|---|---|
| No VM of ours; reading is then plain HTTPS like Azure | A full copy: minutes to hours per disk, Cloud Build and storage costs; 24-hour Cloud Build limit |
| The copy in the bucket is a stable evidence item | Google does not permit exporting Windows Server images with Google-provided licences for use outside Google Cloud |
| | Temporary resources may be left behind if the build fails |

B can come later as `--via export` for cases where a copy in Cloud Storage is wanted.

## Built and measured (2026-10-12)

- `cdexp/gcp_reader.py` (the server) and `cdexp/gcp.py` (gcloud, the reader VM, the tunnel); `cdexp gcp
  projects/disks/open/close`; the GUI's Google Cloud view and Explorer tree branch.
- The reader runs as a systemd `DynamicUser` with only the `disk` group, `ProtectSystem=strict` and
  `NoNewPrivileges`; the token reaches it through instance metadata (readable by whoever can read the VM's
  metadata in the project, and useless without IAP tunnel rights as well).
- **The token is never sent (2026-10-15).** The first version sent it as a `?token=` query, so whatever held
  the tunnel's local port (another user of the computer, if it took the port before `gcloud` or after it
  exited) received it and could answer with bytes of its own. Now each request carries `X-Cdexp-Auth: NONCE
  MAC`, an HMAC-SHA256 with the token over a fresh nonce, the method, the path and the range, and the reader
  accepts each nonce once; each answer carries `X-Cdexp-Proof`, the reader's HMAC over that nonce, the status,
  the length, the range and the SHA-256 of the body, which the client checks before it uses a byte
  (`gcp.ReaderAuth`, `gcp_reader.request_mac`, `response_mac`). The reader also drops connections from
  outside IAP's range (`35.235.240.0/20`), so other VMs of the network cannot reach it even with a broader
  firewall rule. A firewall rule of the same name is reused only if it allows exactly IAP's range to
  tcp:8443 on VMs tagged `cdexp-reader` and carries Cloud Disk Explorer's description, and is deleted only
  if it carries the description. Readers started before this change expect the query: close them and open
  them again.
- **TLS to the reader (2026-12-25).** The requests were authenticated and in plain HTTP inside the tunnel, so whatever
  held the tunnel's local port could pass a real reader's answers on and read the evidence in them. Now the reader
  speaks TLS 1.3 only, with a P-256 key and a self-signed certificate made on this computer for each reader and given
  to it as metadata, as the token is. The client trusts that certificate alone, for the name `VM.reader.cdexp.invalid`.
  The key is not kept; the certificate is, with the VM's number. The HMACs stay inside it. Not yet run on a real VM.
- **The reader checks its client too (2026-12-25).** Whoever could read the VM's metadata had the token and the reader's
  key, and could read the disk through a tunnel of their own. Now a client certificate and key are made here for each
  reader, the VM gets the certificate (`cdexp-client`), and the server requires it (`CERT_REQUIRED`, that certificate alone, no session
  tickets). Not protected: such a person can still pass for the reader, with the reader's key from the metadata, where they can take
  the tunnel's place. A key made on the VM itself would end that (next point). Nor from a program on the VM. Not yet run on a real VM.
- **The reader makes its own key (2026-12-26).** The startup script makes the P-256 key and the certificate with the VM's
  `openssl`, in `/var/lib/cdexp` (0700), once: after a restart they are the same. It starts the server, then writes the
  certificate (base64 of its DER, one line) to the guest attribute `cdexp/certificate`. `gcp._published_certificate` asks
  Google for it every 10 seconds for up to 5 minutes (Google allows 10 questions a minute), checks it
  (`gcptls.published`: size, one name, P-256, server use, own signature, dates) and then that the VM of that name still has
  the number of the one made here. If anything fails, or the user stops it, the VM and its disk are deleted. The metadata has
  no private key and no certificate of the reader any more. It takes the permission
  `compute.instances.getGuestAttributes`; the organization policies `compute.disableGuestAttributesAccess` and
  `compute.managed.disableGuestAttributesAccess` prevent it, and then no reader can be opened. Not protected: from a program on the VM, any of which
  can write guest attributes; and from someone who swaps VMs of one name between two questions, since Google gives
  the attribute by name. The start script and the service ran in a virtual machine with
  Debian 12's own cloud image (2026-12-26; systemd 252, OpenSSL 3.0.22, Python 3.11.2, with a stand-in for Google's
  metadata server): the service gets the key as a user of its own, and no other user reads it. On Google's own VM: below.
- **The evidence is attached after the start (2026-12-26).** The first run of the above on Google's own VM published no
  certificate in 5 minutes: `gcp open` stopped, and deleted the VM and the disk. The evidence was made from the same Debian 12
  image as the reader. Two disks with the same partition IDs in a local virtual machine (Debian 12's own cloud image, UEFI, virtio-scsi):
  it started from the read-only evidence both times, whichever disk came first, and not one service of ours ran. The VM's console on
  Google was not kept, so that this was the reason there too is likely and not shown. Now the VM starts with its own disk alone, and the
  disk made from the snapshot is attached when the certificate is here. In the same local machine, with the evidence attached
  after the start: the root stayed the VM's own, nothing of the evidence was mounted, it was read-only, and its first MiB was the same as read outside.
  The key and the certificate are in `/run/cdexp-own` now, so they are not the same after a restart, and the VM is made with
  `--no-restart-on-failure`.
- **Run on Google (2026-12-26, build 5ee9e0a0, one project and zone, e2-small, a 10 GB snapshot made from the reader's own Debian 12 image):**
  30 of 30 checks passed, and everything made was deleted. The reader started from its own disk; the evidence was attached after, read-only and
  not mounted. A second VM hashed the snapshot by itself: the size and each MiB compared (10, across the 10 GB) were the same. Through Google's
  tunnel the reader refused a client with no certificate, one with another reader's, and a wrong token. A second certificate published in its
  place was not believed. A second snapshot's disk went to the running reader and was read. With guest attributes off the open stopped after 300
  seconds, attached nothing, and deleted the VM and the disk. After a restart, with the evidence still attached, the VM was refused, as its key was gone. That time it
  had started from its own disk (by its console, the writable one of the two): so that the evidence's system can start there has been seen in the
  local machine only. Not shown on Google: an organization policy, a Spot reader, a customer-managed key, two computers.
- In the owner's test project (us-central1-a): `gcp open` on a 1 GiB snapshot of the
  multi-filesystem fixture served in 68 s (VM creation, boot, IAP reachable); all 912 files on ext4, XFS
  and NTFS matched the manifest; `gcp close` deleted the VM, its disk and the firewall rule.
- `gcloud start-iap-tunnel` exits when its first connection test fails, which it does until the VM has
  booted ("Failed to lookup instance"): the tunnel is retried until the reader answers.
- **Throughput through IAP: 6-7 MiB/s**, from Washington State to us-central1, for 4 MiB range reads:
  the same with 1, 8 or 16 parallel requests, with 1, 4 or 8 tunnels, with NumPy in gcloud's Python,
  and with data already in the VM's page cache. So the limit is IAP's forwarding, not the disk or VM.
  Enough for browsing, indexing and extracting files; slow for bulk copies (a 1 GiB $MFT takes about
  2.5 minutes).
- **That is the client's internet link, not IAP.** A direct connection (the reader given an external IP
  for the test, a firewall rule admitting only the client's address, both removed afterwards) was no
  faster: 1.6 MiB/s with one stream, 4.5 with 8, 5.1-6.2 with 16. A plain download from Google's own
  servers ran at 4.7 MiB/s on the same link, and this link was measured at 6-7 MiB/s for Azure too
  (docs/benchmarks.md). So the tunnel stays the only route: an external IP would add exposure for no
  gain here. On a faster link, or from a VM in Google Cloud, IAP's own ceiling is still unmeasured.

## Faster and cheaper readers (2026-10-12)

| Change | How | Measured |
|---|---|---|
| One call (until 2026-12-25) | `instances create --create-disk=source-snapshot=...,mode=ro,device-name=evidence` | open: 68 s → **58 s**. Since 2026-12-25 the disk is made first, by a call of its own: one made with the VM has no operation that gives its number, and only what has one is deleted (`gcpmade.py`). Not measured since |
| Shared reader | a running reader in the zone (this machine's, same Spot setting, at least 10 minutes left) gets the next snapshot as another read-only disk (`attach-disk --mode ro`, device `evidence-2`, ...); the reader serves `/disk/evidence-N`; closing one detaches and deletes only its disk | second open: **29 s**; 9 requests read every NTFS file through `evidence-2` |
| Time limit | `--max-run-duration` (`--hours`, default 8) with `--instance-termination-action=DELETE`: Google deletes the VM even if Cloud Disk Explorer is not running | a Spot reader with `--hours 0.17` (10 min) opened at 20:01 was deleted by Google at 20:12 |
| Spot | `--provisioning-model=SPOT`, same DELETE action | `provisioningModel: SPOT`, read normally |
| Cache per snapshot | sources carry the snapshot's numeric ID (`gcp://P/Z/VM/DEVICE?snapshot=ID`); the cache is keyed by it, so reopening through a new reader reuses it | both names shared one cache |

**Auto-delete and read-only do not mix**: Google refuses `autoDelete` on a disk attached read-only
("autoDelete can only be set on disk attached in read-write mode"). The reader's disk stays read-only
(a hypervisor guarantee, stronger than anything inside the VM), so when Google deletes a reader at its time
limit the disk made from the snapshot is left, still billed. `gcp.leftover_disks` finds reader-labelled
disks with no users; `gcp open` warns about them, `gcp cleanup --yes` (and the GUI) deletes them and
forgets the names that read them, and the IAP firewall rule once no reader is left. Tested live: after
Google deleted the Spot reader above, `gcp cleanup` listed its 1 GB disk, and `--yes` deleted it, forgot
the name and removed the firewall rule.

An *idle* timeout was considered and left out: the reader has no service account, so it cannot delete
itself, and stopping itself would end the VM charge but keep the disk billed.

## One reader, several cdexp processes (2026-12-23)

`gcp close` decides from `gcp.json` whether another disk uses the reader, then deletes the VM, which takes a
while. A `gcp open` in another process could attach a disk to that reader in between, and lost it. Open, close
and `cleanup --yes` now hold one lock (`gcp.readers_held`, `gcp/project-ID.lock`) while they do this.

- **Per project, not per reader.** The firewall rule belongs to all the project's readers (a close that found none
  left deleted it under an open in another zone), and a disk made for a reader but not attached yet looks like a
  leftover to `cleanup`.
- **Not the whole command.** Taking a snapshot and waiting for the reader to boot are outside it: by then the new
  name is in `gcp.json`, where a close sees it.
- **What was read before the wait is read again after it**: the name still free (open), the entry still the same
  (close).
- **Order.** This lock first, then `private.changing`'s, never the other way, and never two projects' at once.
- **The holder dies:** the system releases the lock (`flock`; on Windows a byte-range lock). A gcloud call is
  stopped after 30 minutes, so that is also how long a second command waits.
- **A close cut short:** Google may still delete the reader after an open saw it running. The close marks the entry
  `closing` before it asks, and no open shares a reader so marked.
- **Not covered:** two computers, or two `CDEXP_CONFIG` folders, in one project. They never share a reader, but
  they do share the firewall rule and see each other's leftover disks (each deletes only its own, below).

Tested with real processes and a stand-in for gcloud, not with Google Cloud.

## What may be deleted (2026-12-25)

Until this day a label (`created-by`, `cdexp-role=reader`), or the firewall rule's description, said what was ours to
delete. Anyone who may edit the project can write those, so a disk of evidence that was given them was deleted by
`gcp cleanup --yes`. Google gives each resource a number (`id`) that nobody can set and that is not used again.
`gcpmade.py` keeps it in `gcp-made.json` when the resource is made, under its kind, project, zone and name, and
`gcp._delete`, the one way to a deletion, lists the resource again and compares.

- **Before Google is asked**, the name is written with no number, so a resource whose making was cut short is told
  (`NOT_SEEN`), not deleted. If the file cannot be written, nothing is made.
- **No match, no file, or a damaged file:** nothing is deleted. This also stops an upgrade from deleting what an
  earlier version made; the message gives the `gcloud` command.
- **A reader is shared only if it is the VM made here**, by its number: a VM that took its name gets no evidence disk.
- **What is left:** the comparison and the deletion are two calls, and the deletion is by name. Google's API takes the
  number in the name's place, which would close that gap; whether `gcloud` passes it on has not been tried.

On Google Cloud (2026-12-26): what `gcp open` made was recorded with its number and deleted by it. The refusals (no match, no file, another's
resource) are tested with a stand-in for gcloud only.

## Preserving a snapshot (2026-10-16)

Google has no snapshot-to-snapshot copy, so `gcp preserve` (`cli.gcp_preserve`, `gcp.copy_snapshot`) makes a
temporary disk from the source snapshot in the evidence project (labelled `cdexp-role=preserve-temp`),
snapshots it, and deletes it. The copy is labelled `created-by=clouddiskexplorer-preserve`
(`gcp.PRESERVED_LABEL`), not `created-by=clouddiskexplorer`, so `gcp close --delete-snapshot` never deletes
it. Without reading anything, the checks are the copy's `READY` status, its size, and Google's provenance:
the temporary disk's `sourceSnapshotId` is the source snapshot's ID, and the copy's `sourceDiskId` is the
temporary disk's ID. `--sha256` opens the copy through a reader VM (`gcp open`) and hashes it; `--compare`
also reads the source through NAME's reader and runs `preserve.verify` on the two. Google has no snapshot
lock: the evidence project's IAM protects the copy.

Tested live on 2026-10-16 in the owner's test project: a 1 GiB snapshot preserved with `--compare`; the
SHA-256 of the copy and of the source were equal, and equal to the test image's.

## A real Windows disk (2026-10-12)

A Windows Server 2022 Datacenter VM (10.0.20348, e2-standard-2, 50 GB pd-balanced boot disk, no external
IP, no service account) in the owner's test project ran `tests/gcp/seed-windows.ps1` as its startup
script: known files in C:\cdexp-test, their SHA-256 hashes as Windows computes them (`Get-FileHash`),
published as the guest attribute `cdexp/manifest`, then a clean shutdown. Then, with the real commands:

| Step | Result |
|---|---|
| `gcp open cdexp-wintest --snapshot --hours 2` | snapshot of the 50 GB disk, reader created, serving: **232 s** in all (the snapshot most of it) |
| `info` | GPT: Microsoft reserved, EFI (FAT), 49.9 GB NTFS; 11 requests, 9.1 MiB |
| `index` of C: | 410,080 MFT records, 446,513 names, **91 s** the first time |
| Every file against Windows' hashes | **7 of 7 match**: plain, 5 MiB random, NTFS-compressed (attribute 0x820 = Archive, Compressed, as Windows reported), a file with an alternate data stream, the Unicode-named file, and both names of a hard link (the same MFT record, 111901) |
| The alternate data stream `with-ads.txt:hidden` | matches |
| `gcp close --delete-snapshot`, then the Windows VM deleted | nothing left but the 1 GiB fixture disk and snapshot |

Two things this run did **not** show, stated so nobody reads more into it:

- **The deleted file was not found**, by name in the index, in the folder's `$I30` slack, or anywhere in
  `$MFT` as UTF-16. The `done` file created right after the deletion sits in an MFT record with sequence
  number 5 (used and freed before), which fits NTFS reusing the deleted file's record, but on a busy system
  volume that is not proof. Deleted-file listing is tested elsewhere (the NTFS fixture, Azure disks); this
  test did not demonstrate it.
- **The Unicode name was garbled by the seed, not the reader.** Windows PowerShell 5.1 read the BOM-less
  UTF-8 script as Windows-1252, so Windows created `Ã¼nÃ¯cÃ¸dÃ©-å\x90\x8då‰\x8d.txt`; re-encoding that name
  as Windows-1252 bytes and decoding them as UTF-8 gives exactly `ünïcødé-名前`, and the content matched by
  hash. The reader showed the name as stored. The script now builds the name from code points (ASCII
  source); that version has **not been run on Windows yet**.

Customer keys: `gcp.customer_key` tells a supplied key (CSEK) from a Cloud KMS key (CMEK) by the fields the lists
return. `gcp open` refuses a CSEK, whose raw key it has no way to give, and warns for a CMEK. A CMEK is used by Compute
Engine's service agent when the disk is made, not by the reader VM, so the reader's having no service account should
not matter; that is not tested.

Not tested yet: disks with customer-managed encryption keys (CMEK), disks much larger than 50 GB, and IAP's
throughput from a faster link than the owner's.

## Plan (as proposed)

| # | Step | Size |
|---|---|---|
| 1 | The serving script (Python standard library only, read-only `open()` of the device, range and `HEAD`, token check, request log), tested locally against a loop image | ½ day |
| 2 | `cdexp/gcp.py` (Compute Engine through `gcloud` or `google-cloud-compute`, chosen then), `gcp projects/disks/open/close`, labels, state in `gcp.json`, the tunnel kept by Cloud Disk Explorer while a disk is in use | 1-2 days |
| 3 | Live test: a small test disk with the multi-filesystem fixture, every file against the manifest; IAP throughput measured against an external-IP variant | ½ day |
| 4 | GUI: a GCP view and a GCP branch in the Explorer tree (project → zone → instance → disk); parity tests | 1 day |
| 5 | Optional: export route (B) | 1 day |

Needs from the owner: a signed-in `gcloud` (the saved token on this machine has expired: `gcloud auth
login`), a project for test resources, and approval to create a disk, a VM and an IAP firewall rule there.

## Sources

- Compute Engine API discovery documents:
  `https://compute.googleapis.com/$discovery/rest?version=v1` (and `beta`, `alpha`), revision 20261007.
- Backup and DR API discovery document, revision 20261002.
- [Google Developer forums: direct APIs to read block-level information from a snapshot](https://discuss.google.dev/t/gcp-compute-disk-direct-apis-to-read-or-write-block-level-information-from-its-snapshot/130328).
- [Veeam Backup for Google Cloud: how backup works](https://helpcenter.veeam.com/docs/vbgc/guide/how_backup_works.html?ver=40).
- [Export a custom image to Cloud Storage](https://docs.cloud.google.com/compute/docs/images/export-image).
- [Share disks between instances (read-only mode)](https://docs.cloud.google.com/compute/docs/disks/sharing-disks-between-vms).
- [gcloud compute start-iap-tunnel](https://docs.cloud.google.com/sdk/gcloud/reference/compute/start-iap-tunnel).
