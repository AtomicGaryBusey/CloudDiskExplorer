# azvhd documentation

azvhd browses and extracts files from Azure VM disks over a read-only SAS URL, using HTTP range
requests, without downloading the disk. Start with the [project README](../README.md) for an
overview, then use the pages below.

## Using azvhd

| Page | Description |
|---|---|
| [user-guide/cli.md](user-guide/cli.md) | Complete command-line reference: every subcommand and flag, path syntax, volume labels, output formats, files and permissions, and an end-to-end investigation walkthrough |
| [user-guide/gui.md](user-guide/gui.md) | How to launch and use the graphical browser (`azvhd gui`), and its security model |
| [reference/gui-api.md](reference/gui-api.md) | The GUI server's HTTP API: endpoints, parameters, JSON shapes, status and error codes, authentication |

## Azure

| Page | Description |
|---|---|
| [azure/access-and-snapshots.md](azure/access-and-snapshots.md) | Where SAS URLs come from, why azvhd reads snapshots and never live disks, and the limits that matter |
| [azure/disk-encryption.md](azure/disk-encryption.md) | Reading disks protected by Azure Disk Encryption (BitLocker and dm-crypt keys in Key Vault) |

## Forensics

| Page | Description |
|---|---|
| [forensics/evidence-handling.md](forensics/evidence-handling.md) | What touches the evidence, and how to explain and defend an acquisition made with azvhd |
| [forensics/azure-artifacts.md](forensics/azure-artifacts.md) | Azure guest artifacts (VM agent, Run Command, extensions, provisioning) and what they reveal |

## How it works

| Page | Description |
|---|---|
| [architecture.md](architecture.md) | Module map, data flow from SAS URL to index, on-disk layouts and schema, and threading |
| [design/remote-block-layer.md](design/remote-block-layer.md) | Design of the page cache and HTTP request strategy in `blob.py` |
| [design/metadata-prefetch.md](design/metadata-prefetch.md) | Design of the batched metadata prefetch planners for NTFS, ext and XFS |
| [design/fast-mft-parser.md](design/fast-mft-parser.md) | Design of the minimal NTFS MFT record parser used to build the index |
| [findings/dissect-fve-eow.md](findings/dissect-fve-eow.md) | Finding: dissect.fve misreads BitLocker Encrypt-On-Write volumes, and azvhd's workaround |
| [research-log.md](research-log.md) | What was tried, measured and learned while building azvhd, including all performance figures |

## Contributing

| Page | Description |
|---|---|
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Development setup, code style, tests, commit messages, and security-sensitive areas |
| [testing.md](testing.md) | Running the tests, what each test covers, fixtures, and the Azure integration checks |
| [../SECURITY.md](../SECURITY.md) | Threat model and how to report a vulnerability |
| [../CHANGELOG.md](../CHANGELOG.md) | Changes by version |
| [../frontend/README.md](../frontend/README.md) | Building and developing the GUI frontend |

- [benchmarks.md](benchmarks.md): home and in-Azure measurements (latency, throughput, cold index, extraction).
- [forensics/ntfs-edge-cases.md](forensics/ntfs-edge-cases.md): every NTFS trap tested (links, hard-link cap, streams, $I30 tricks, names, WOF, VSS, Storage Spaces) and how azvhd handles it.
- [findings/storage-spaces.md](findings/storage-spaces.md): reverse-engineered Storage Spaces layout.
- [findings/wof-compression.md](findings/wof-compression.md): WOF files reading as zeros; XPRESS/LZX decoding.
- [findings/dissect-ntfs-attribute-header.md](findings/dissect-ntfs-attribute-header.md): dissect.ntfs drops attributes at the end of full MFT records.
- [findings/dissect-vss-previous-bitmap.md](findings/dissect-vss-previous-bitmap.md): dissect.volume can't read the oldest shadow copy.
