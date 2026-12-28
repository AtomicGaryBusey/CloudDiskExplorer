# Detecting and blocking Cloud Disk Explorer

This guide is for network administrators and security teams who want to know where Cloud Disk Explorer (`cdexp`) is
used in their environment, or who want to block it.

cdexp is a forensic tool. It reads disk images and cloud disk snapshots without downloading all of them. The same
ability is useful to an intruder who already has cloud credentials: a snapshot of a server's disk holds its password
hashes, keys and documents. cdexp doesn't bypass access controls or exploit anything, so what matters most is who may
snapshot and export your disks.

- [What to know first](#what-to-know-first)
- [Quick reference](#quick-reference)
- [On a computer that runs cdexp](#on-a-computer-that-runs-cdexp)
- [On the network](#on-the-network)
- [In Azure](#in-azure)
- [In AWS](#in-aws)
- [In Google Cloud](#in-google-cloud)
- [Techniques (MITRE ATT&CK)](#techniques-mitre-attck)
- [Ready-made rules](#ready-made-rules)
- [Blocking cdexp](#blocking-cdexp)
- [If you find it](#if-you-find-it)
- [Limits of this guide](#limits-of-this-guide)

## What to know first

1. **The examined machine shows nothing.** cdexp reads a snapshot or an image, not the running computer. It installs
   nothing there, and that computer's own logs and EDR see no file access. Look in the cloud's audit logs, and on the
   computer where cdexp runs.
2. **Names are easy to change, behavior is not.** cdexp is open source. Anyone can rename it, set another
   User-Agent (`CDEXP_USER_AGENT`), move its folders (`CDEXP_CONFIG`, `CDEXP_CACHE`) or edit the code. The names below
   find ordinary use. To find someone who hides, use the cloud API calls: cdexp can't read a private snapshot without
   them.
3. **A match is not proof of misuse.** Incident responders and administrators use cdexp too. Compare a match with
   your approved users, computers and cases.

## Quick reference

"Strength" says how hard the indicator is to avoid: **strong** needs different access or a different method, **medium**
needs a change to the code, **weak** needs only a setting or a new name.

| Where | Indicator | Strength |
|---|---|---|
| Azure Activity Log | `Microsoft.Compute/snapshots/beginGetAccess/action` by an unexpected caller | strong |
| AWS CloudTrail (data events) | many `ebs:GetSnapshotBlock` calls after `ListSnapshotBlocks` | strong |
| Google Cloud audit logs | a snapshot, then a VM and disk made from it, then an IAP tunnel to port 8443 | strong |
| Azure tags | `created-by=CloudDiskExplorer`, `cdexp-source`, `cdexp-created` | medium |
| AWS tag | `CreatedBy=CloudDiskExplorer` | medium |
| Google Cloud | label `created-by=clouddiskexplorer`, firewall rule `cdexp-allow-iap-to-reader`, network tag `cdexp-reader` | medium |
| HTTP `Server` header (loopback only) | `cdexp-gui` | medium |
| Local folders | `~/.config/clouddiskexplorer`, `~/.cache/clouddiskexplorer` | weak |
| Process or command line | `cdexp`, `CloudDiskExplorer`, `python -m cdexp` | weak |
| HTTP `User-Agent` | `cdexp/VERSION`, for example `cdexp/0.1.1.dev0` | weak |

## On a computer that runs cdexp

### Files and folders, all systems

cdexp uses the same folder names on Windows, macOS and Linux:

| System | Settings | Cache |
|---|---|---|
| Windows | `%USERPROFILE%\.config\clouddiskexplorer\` | `%USERPROFILE%\.cache\clouddiskexplorer\` |
| macOS | `/Users/NAME/.config/clouddiskexplorer/` | `/Users/NAME/.cache/clouddiskexplorer/` |
| Linux | `/home/NAME/.config/clouddiskexplorer/`, `/root/.config/clouddiskexplorer/` | the same under `.cache/` |

Early versions used the name `azvhd` in place of `clouddiskexplorer`.

| File | What it tells you |
|---|---|
| `.config/clouddiskexplorer/sources.json` | the disks the user saved: names, URLs, paths. **It can hold SAS tokens** |
| `.config/clouddiskexplorer/sas/`, `keys/` | SAS URLs and disk unlock keys. **Treat them as secrets** |
| `.config/clouddiskexplorer/azure.json`, `aws.json`, `gcp.json` | the cloud snapshots and readers cdexp opened |
| `.config/clouddiskexplorer/custody/` | records of `preserve` copies |
| `.cache/clouddiskexplorer/ID/audit.jsonl` | one line per request: time, byte range, version. The best record of what was read |
| `.cache/clouddiskexplorer/ID/source.json`, `volumes.json` | which disk it was, and its volumes |
| `.cache/clouddiskexplorer/ID/chunks.bin`, `pages-65536.map` (`.bitmap` before 2026-12-22) | the parts of the disk that were read. **Holds evidence data** |
| `.cache/clouddiskexplorer/ID/index-VOLUME.sqlite` | the file list of a volume |
| `cdexp-manifest.csv` (in an export folder) | every file copied out, with hashes |
| `examination-record.jsonl` (in a case folder) | the commands run in a case |

`ID` is 24 hexadecimal digits. Temporary folders start with `cdexp-`, for example `cdexp-carve-` and `cdexp-gcp-`.

An installed copy also leaves the Python package folder `cdexp` and a folder whose name starts with
`clouddiskexplorer-` and ends with `.dist-info` in `site-packages`. A source checkout has a `cdexp` folder and a
`pyproject.toml` that names `CloudDiskExplorer`.

Installer packages for macOS and Windows and a Linux archive are planned and not published yet. The macOS package will install
`/opt/clouddiskexplorer` and `/etc/paths.d/clouddiskexplorer`, with the package receipt `com.clouddiskexplorer.cdexp`
(`pkgutil --pkgs` lists it). The Linux archive is one folder named `clouddiskexplorer-VERSION-linux-ARCH`, anywhere.
The Windows package will install `%LOCALAPPDATA%\Programs\CloudDiskExplorer` for one user, add its `bin` folder to that
user's PATH, and be listed as `Cloud Disk Explorer` under Settings > Apps (upgrade code
`{4E305456-4764-484F-AFA2-F8C50A1DC7CF}`).

### Processes

cdexp is a Python program, so the process is usually Python:

| System | What to look for |
|---|---|
| Windows | `cdexp.exe` or `CloudDiskExplorer.exe` (small launchers in a `Scripts` folder, or the Windows package's `bin`), which start `python.exe` |
| macOS, Linux | `python` or `python3` with a path that ends in `/bin/cdexp` or `/bin/CloudDiskExplorer` |
| All | `python -m cdexp ...`, `python -I -m cdexp.mailstore` (a child process that reads Outlook stores) |

Match the command line, not only the process name. Useful words after `cdexp`: `azure open`, `aws open`, `gcp open`,
`preserve`, `cp`, `cat`, `collect`, `gui`.

cdexp starts other programs too. These parent and child pairs are good hunting material:

- Python starts `az` with `snapshot grant-access`, `snapshot create` or `snapshot revoke-access`.
- Python starts `gcloud` with `compute disks snapshot`, `compute instances create` or `compute start-iap-tunnel`.
- Python starts `photorec` (`photorec_win.exe` on Windows) in a folder that starts with `cdexp-carve-`.

cdexp doesn't make itself persistent. It adds no service, scheduled task, launch agent, cron job, registry value or
driver, and it doesn't need administrator rights.

### The graphical interface

`cdexp gui` runs a web server on `127.0.0.1` only, on a port the system chooses. Nothing listens on the network, so a
network scan doesn't find it. On the computer itself:

- the response header is `Server: cdexp-gui`, and the page title is `Cloud Disk Explorer`;
- `/api/` requests without a token get status 401 and `"code": "bad_token"`;
- requests carry the header `X-Cdexp-Token`;
- the browser history can hold `http://127.0.0.1:PORT/` with the title `Cloud Disk Explorer`.

### The live-response script

`tools/live/cdexp-flush-hives.ps1` is a separate PowerShell script for a **running** Windows computer. It flushes the
registry hives to disk, so an image taken next is complete. It needs administrator rights and is the only part of the
project meant to run on the examined Windows computer. Look for its name in PowerShell script block logs (event 4104), and
for calls to `RegFlushKey` on all hives. The SHA-256 of the current version, with LF line endings:

```text
647d1dead34df622f365624f94eae42793d7f7755d6655e6f332a7e229939dbd
```

### The MCP server

The companion [CloudDiskExplorer-MCP](https://github.com/AtomicGaryBusey/CloudDiskExplorer-MCP) lets an AI assistant use
cdexp. Look for the command `clouddiskexplorer-mcp`, the Python package `clouddiskexplorer_mcp`, and either name in an
AI client's MCP settings.

## On the network

cdexp itself sends HTTPS requests with the Python `requests` library. This is a real request, captured from the
version of 2026-12-21:

```http
GET /disk.img?sv=...&sig=... HTTP/1.1
User-Agent: cdexp/0.1.1.dev0
Accept-Encoding: gzip, deflate
Accept: */*
Connection: keep-alive
x-ms-version: 2021-08-06
Range: bytes=0-1048575
If-Match: "ETAG"
```

What stands out:

- a `HEAD` request, then many `GET` requests with a `Range` header for **one** large object;
- early reads of the first 1 MiB and of the last bytes, then small ranges spread over the file. Most requests are
  multiples of 64 KiB and at most 4 MiB, up to 16 at a time;
- `x-ms-version: 2021-08-06`, sent even to servers that are not Azure;
- for a name that ends in `.zip`, requests for the split parts beside it (`.z01`, `.z02`), and for `X.swm`, for `X2.swm`, `X3.swm` and on.

You see these only where TLS is inspected, or in the storage service's own logs. Without inspection you see host names:

| Host | Meaning |
|---|---|
| `md-*.blob.storage.azure.net`, `md-*.blob.core.windows.net` | an exported Azure managed disk or snapshot. **Rare in normal office traffic** |
| `ACCOUNT.blob.core.windows.net` | any Azure blob, so common |
| `ebs.REGION.amazonaws.com` | the EBS direct APIs. Backup products use them too |
| `tunnel.cloudproxy.app` | Google's IAP TCP tunnels, used by `gcloud` |

Don't rely on a TLS fingerprint such as JA3. cdexp's is that of Python and its libraries, and many programs share it.

## In Azure

cdexp uses the Azure CLI (`az`) with the user's own sign-in. For a managed disk it does this:

1. lists disks and snapshots;
2. with `--snapshot`, creates an incremental snapshot named `cdexp-DISK-YYYYMMDDHHMMSS`, with the tags
   `created-by=CloudDiskExplorer`, `cdexp-source` and `cdexp-created`;
3. asks for a read-only SAS URL of the snapshot, never of the disk;
4. reads the snapshot through that URL;
5. when the user runs `azure close`, revokes the URL and, if asked, deletes a snapshot that it made. A user who never
   closes it leaves the snapshot, with its tags, for you to find.

| Log | Look for |
|---|---|
| Activity Log | `Microsoft.Compute/snapshots/write`, then `Microsoft.Compute/snapshots/beginGetAccess/action` |
| Activity Log | `Microsoft.Compute/snapshots/endGetAccess/action`, `Microsoft.Compute/snapshots/delete` |
| Activity Log | `Microsoft.Storage/storageAccounts/listkeys/action`, when a user lets cdexp use an account's secondary key |
| `StorageBlobLogs` | `UserAgentHeader` holding `cdexp/`, for blobs in **your** storage accounts |

Two limits:

- `StorageBlobLogs` exists only where a diagnostic setting sends the logs to a workspace.
- An exported disk is served from a storage account that Microsoft manages (`md-*`). We know of no log of those reads
  that a customer can see. **`beginGetAccess` is the event to alert on**; the reads after it are not visible to you.

`preserve` also copies a snapshot to a storage account. The copy carries the blob metadata `cdexpsource` and
`cdexppreserved`.

## In AWS

cdexp uses boto3 with the user's own credentials and reads snapshots with the EBS direct APIs. No volume or instance is
created.

| Event | Kind | Notes |
|---|---|---|
| `CreateSnapshot` | management | tag `CreatedBy=CloudDiskExplorer`, description `Cloud Disk Explorer snapshot of vol-...` |
| `DescribeSnapshots` with `RestorableByUserIds` = `self` | management | lists the snapshots shared with the account |
| `ListSnapshotBlocks`, `GetSnapshotBlock` | **data** | the reads themselves: one `GetSnapshotBlock` for each 512 KiB block |
| `CopySnapshot`, `LockSnapshot` | management | from `preserve`, tag `CreatedBy=CloudDiskExplorer-preserve` |
| `DeleteSnapshot` | management | only for snapshots that cdexp made |

**CloudTrail doesn't record data events unless you turn them on.** Without them you don't see a snapshot being read.
Turn on data events for the resource type `AWS::EC2::Snapshot`
([AWS documentation](https://docs.aws.amazon.com/ebs/latest/userguide/logging-ebs-apis-using-cloudtrail.html)). They
cost extra.

The `userAgent` field shows Boto3 and Botocore, not cdexp. To tell cdexp from a backup product, use the identity, the
source address and the pattern: a backup reads all of a snapshot, while cdexp usually reads a small, scattered part.

## In Google Cloud

Google Cloud has no API that reads a snapshot, so cdexp makes a small VM that serves the disk through an IAP tunnel.
This leaves the most traces of the three clouds:

| Trace | Value |
|---|---|
| Snapshot, VM and disk names | start with `cdexp-`; the VM ends with `-vm`, the disk with `-disk` |
| Labels | `created-by=clouddiskexplorer`, `cdexp-role=reader` |
| VM | `e2-small`, image family `debian-12`, no external address, no service account, deleted after a set time |
| VM metadata keys | `startup-script`, `cdexp-reader`, `cdexp-token` |
| Network tag | `cdexp-reader` |
| Firewall rule | `cdexp-allow-iap-to-reader`: `35.235.240.0/20` to TCP port 8443 |
| Inside the VM | `/opt/cdexp/reader.py`, `/run/cdexp/token`, the systemd unit `cdexp-reader` |
| Client command | `gcloud compute start-iap-tunnel cdexp-...-vm 8443` |

Snapshot, disk, VM and firewall changes are in the Admin Activity audit log, which is always on. Tunnel connections are in
IAP's Data Access audit log, which you may have to turn on.

## Techniques (MITRE ATT&CK)

These are the techniques that cdexp's features correspond to **if** someone uses it without permission. They don't
describe normal forensic work.

| Technique | How cdexp relates to it |
|---|---|
| [T1580 Cloud Infrastructure Discovery](https://attack.mitre.org/techniques/T1580/) | lists disks, snapshots and VMs |
| [T1578.001 Create Snapshot](https://attack.mitre.org/techniques/T1578/001/) | `azure open --snapshot`, `aws` and `gcp` snapshots |
| [T1578.002 Create Cloud Instance](https://attack.mitre.org/techniques/T1578/002/) | the Google Cloud reader VM |
| [T1530 Data from Cloud Storage](https://attack.mitre.org/techniques/T1530/) | reads disk images in blob storage |
| [T1003.002 Security Account Manager](https://attack.mitre.org/techniques/T1003/002/), [T1003.003 NTDS](https://attack.mitre.org/techniques/T1003/003/), [T1003.008 /etc/passwd and /etc/shadow](https://attack.mitre.org/techniques/T1003/008/) | can copy these files from an image. cdexp doesn't crack or decrypt password hashes |
| [T1552.001 Credentials In Files](https://attack.mitre.org/techniques/T1552/001/) | `grep` and file copies find keys and settings files |
| [T1114.001 Local Email Collection](https://attack.mitre.org/techniques/T1114/001/) | reads mail stores in an image |
| [T1572 Protocol Tunneling](https://attack.mitre.org/techniques/T1572/) | the IAP tunnel to the reader VM |
| [T1537 Transfer Data to Cloud Account](https://attack.mitre.org/techniques/T1537/) | `preserve` copies a disk to another account |

cdexp has no feature for execution on a remote computer, persistence, privilege escalation, exploitation or command and
control.

## Ready-made rules

Test each rule in your own environment before you alert or block on it.

### Microsoft Sentinel or Log Analytics (KQL)

Every export of a snapshot or disk. This is the most useful rule here, and it doesn't depend on cdexp's name:

```kusto
AzureActivity
| where OperationNameValue in~ ("Microsoft.Compute/snapshots/beginGetAccess/action",
                                "Microsoft.Compute/disks/beginGetAccess/action")
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ActivityStatusValue, _ResourceId
```

Reads of your own blobs by cdexp's User-Agent:

```kusto
StorageBlobLogs
| where UserAgentHeader has "cdexp/"
| summarize Requests = count(), First = min(TimeGenerated), Last = max(TimeGenerated)
    by AccountName, CallerIpAddress, AuthenticationType, UserAgentHeader
```

### Azure Resource Graph

Snapshots that cdexp made and that still exist:

```kusto
resources
| where type =~ "microsoft.compute/snapshots"
| where tags["created-by"] =~ "CloudDiskExplorer" or name startswith "cdexp-"
```

### AWS CloudTrail Lake or Athena

Who read snapshot blocks, and how many. It needs data events. For Athena, use your table's name and the column names
`eventname` and `useridentity`:

```sql
SELECT userIdentity.arn, sourceIPAddress, count(*) AS blocks, min(eventTime) AS first, max(eventTime) AS last
FROM EVENT_DATA_STORE_ID
WHERE eventSource = 'ebs.amazonaws.com' AND eventName = 'GetSnapshotBlock'
GROUP BY userIdentity.arn, sourceIPAddress
ORDER BY blocks DESC
```

Snapshots that cdexp made:

```bash
aws ec2 describe-snapshots --owner-ids self --filters Name=tag:CreatedBy,Values=CloudDiskExplorer,CloudDiskExplorer-preserve
```

### Google Cloud Logging

```text
protoPayload.serviceName="compute.googleapis.com"
(protoPayload.resourceName:"/cdexp-" OR protoPayload.resourceName:"cdexp-allow-iap-to-reader")
```

### Sigma (process creation)

```yaml
title: Cloud Disk Explorer Execution
id: 6f0a4c52-6d0c-4e0b-9a57-3d1f2b7c8e41
status: experimental
description: Detects cdexp or its MCP server by command line. Used by forensic examiners; check for permission.
references:
    - https://github.com/AtomicGaryBusey/CloudDiskExplorer
logsource:
    category: process_creation
detection:
    launcher:
        Image|endswith:
            - '\cdexp.exe'
            - '\CloudDiskExplorer.exe'
            - '\clouddiskexplorer-mcp.exe'
    command:
        CommandLine|contains:
            - '-m cdexp'
            - '/bin/cdexp'
            - '/bin/CloudDiskExplorer'
            - 'clouddiskexplorer-mcp'
            - 'cdexp-flush-hives.ps1'
    condition: launcher or command
falsepositives:
    - Approved digital forensics and incident response work
level: medium
```

### YARA (files on disk)

The first rule finds cdexp's code. The second finds its request log, which stays after the program is removed:

```yara
rule CloudDiskExplorer_Code
{
    meta:
        description = "Cloud Disk Explorer (cdexp) source or installed package"
        reference = "https://github.com/AtomicGaryBusey/CloudDiskExplorer"
    strings:
        $a = "CDEXP_USER_AGENT" ascii
        $b = "X-Cdexp-Token" ascii
        $c = "cdexp-gui" ascii
        $d = "cdexp-allow-iap-to-reader" ascii
        $e = "created-by=CloudDiskExplorer" ascii
        $f = "from cdexp" ascii
        $g = "Cloud Disk Explorer" ascii
    condition:
        filesize < 5MB and (2 of ($a, $b, $c, $d, $e) or ($g and any of ($a, $b, $c, $d, $e, $f)))
}

rule CloudDiskExplorer_Audit_Log
{
    meta:
        description = "Cloud Disk Explorer (cdexp) request log, audit.jsonl"
        reference = "https://github.com/AtomicGaryBusey/CloudDiskExplorer"
    strings:
        $tool = /"tool": ?"Cloud Disk Explorer"/ ascii
        $session = /"event": ?"session"/ ascii
    condition:
        $session in (0..200) and $tool in (0..400)
}
```

The code rule also matches documents about cdexp, this guide included.

### Finding its folders

Windows, in PowerShell as an administrator:

```powershell
Get-ChildItem C:\Users\*\.config\clouddiskexplorer, C:\Users\*\.cache\clouddiskexplorer -Force -ErrorAction SilentlyContinue
```

macOS and Linux:

```bash
sudo find /Users /home /root -maxdepth 4 -type d -name clouddiskexplorer 2>/dev/null
```

## Blocking cdexp

**Block the access, not the name.** Blocking only `cdexp` stops an honest user. It doesn't stop an intruder, who can
rename the tool or call the same cloud APIs with the official command-line tools. The controls below work against all
of them.

| Cloud | Control |
|---|---|
| Azure | Remove `Microsoft.Compute/snapshots/beginGetAccess/action` and `Microsoft.Compute/disks/beginGetAccess/action` from roles that don't need them |
| Azure | Set the network access policy of disks and snapshots to `DenyAll`, or `AllowPrivate` with Private Link ([Microsoft's guide](https://learn.microsoft.com/azure/virtual-machines/disks-restrict-import-export-overview)) |
| Azure | Set the data access authentication mode to `AzureActiveDirectory`, so that a stolen SAS URL is not enough ([Microsoft's guide](https://learn.microsoft.com/azure/virtual-machines/disks-secure-upload-download)) |
| Azure | For storage accounts, turn off shared key access and restrict the network |
| AWS | Deny `ebs:GetSnapshotBlock` and `ebs:ListSnapshotBlocks` with a service control policy, except for your backup and forensic roles |
| AWS | Restrict `ec2:CreateSnapshot`, `ec2:CopySnapshot` and `ec2:ModifySnapshotAttribute`, and block public access for snapshots |
| AWS | Encrypt snapshots with your own KMS key, and limit who may use the key |
| Google Cloud | Restrict `compute.disks.createSnapshot`, `compute.snapshots.useReadOnly`, `compute.instances.create` and `iap.tunnelInstances.accessViaIAP` |

**Warning: backup and disaster recovery products use the same permissions.** Find those identities first and exempt them,
or your backups stop.

On your computers:

- **Application control.** With App Control for Business or AppLocker on Windows, allow only approved programs and only
  approved Python installations. A rule for `cdexp.exe` alone is weak, as `python -m cdexp` does the same.
- **Web proxy.** Block `md-*.blob.storage.azure.net` for users who have no reason to export disks. Where TLS is
  inspected, block the User-Agent `cdexp/`.
- **Encryption.** Full-disk encryption inside the VM (BitLocker, LUKS) protects a snapshot only while its key is
  somewhere else. cdexp can open such a volume when the user has the key.

## If you find it

1. **Ask first.** Your own incident response team or an outside examiner may be using it.
2. **Don't delete the folders.** `audit.jsonl` records which byte ranges were read and when, and `cdexp-manifest.csv`
   records which files were copied. They are the best evidence of what was exposed.
3. **Protect what you collect.** The folders can hold SAS URLs, unlock keys and parts of the disk.
4. If the use was not approved, revoke the snapshot's SAS access, disable the identity that was used, look for its
   other snapshots and exports, and treat every credential stored on the disk as exposed.

## Limits of this guide

- The names, folders, headers, tags and commands come from cdexp's code. The HTTP request, the files and the GUI
  responses were also captured from a run on macOS on 2026-12-21. The project's tests compare the main names in
  this guide with the code, so that a rename doesn't leave the guide out of date.
- The two YARA rules were run against cdexp's own files, which they match, and 6,438 files of other Python packages,
  which they don't. The KQL, SQL, Sigma and Google Cloud rules were **not** run
  against live logs. How each cloud logs an action comes from the vendor's documentation.
- We publish no file hashes for the program. It is installed from source, and its files change with every commit. For
  signed release files, see [releasing.md](releasing.md).
- cdexp is not made to image a running computer's own disk. On macOS, a test with an attached disk image read
  `/dev/diskN` with a wrong size of 0, and `/dev/rdiskN` failed. We did not test `\\.\PhysicalDriveN` on Windows.
- A changed copy can avoid every name in this guide. The cloud API events are the ones to rely on.

If you know a better indicator, or one of these is wrong, please open an issue.
