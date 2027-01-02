# Cloud Disk Explorer documentation

Cloud Disk Explorer browses and extracts files from cloud VM disks (Azure managed disks and VHD blobs, Amazon
EBS snapshots, Google Cloud snapshots), VHD and VHDX files, optical and Apple disk images, archives (zip,
tar, 7z, cab, RAR, WIM) and floppy and retro-computer disk images, using HTTP range requests, without downloading
the disk. Start with the [project README](../README.md) for an overview, then use the
pages below.

## Using Cloud Disk Explorer

| Page | Description |
|---|---|
| [user-guide/first-steps.md](user-guide/first-steps.md) | For a new user: install, open the practice image, look around, copy files out and check the image, on the command line and in the GUI |
| [user-guide/install.md](user-guide/install.md) | What is necessary, the tested systems, and the optional parts |
| [user-guide/install-mac.md](user-guide/install-mac.md) | All the steps for a Mac |
| [user-guide/install-linux.md](user-guide/install-linux.md) | All the steps for Linux |
| [user-guide/install-windows.md](user-guide/install-windows.md) | All the steps for Windows 11, on x64 and on ARM64 |
| [user-guide/update.md](user-guide/update.md) | How to go to a newer release safely and how to go back, for cdexp and the MCP server, with rules for AI agents |
| [user-guide/common-commands.md](user-guide/common-commands.md) | The commands that you use most, with examples |
| [user-guide/aws-snapshots.md](user-guide/aws-snapshots.md) | Open an Amazon EBS snapshot, and make an evidence copy |
| [user-guide/gcp-snapshots.md](user-guide/gcp-snapshots.md) | Open a Google Cloud snapshot through a reader VM, and what it costs |
| [user-guide/disk-formats.md](user-guide/disk-formats.md) | The list of the sources that cdexp opens, and an image in an image |
| [user-guide/forensic-images.md](user-guide/forensic-images.md) | EnCase, SMART, AFF, AFF4 and AD1 images |
| [user-guide/virtual-disks.md](user-guide/virtual-disks.md) | VHD, VHDX, VMDK, qcow2, VDI and Parallels disks |
| [user-guide/optical-and-floppy-images.md](user-guide/optical-and-floppy-images.md) | ISO and UDF images, raw CD images, floppies and disks of older computers |
| [user-guide/apple-disks.md](user-guide/apple-disks.md) | DMG, sparse images, APFS, HFS+, FileVault and Time Machine |
| [user-guide/archives.md](user-guide/archives.md) | zip, tar, 7z, cab, RAR and WIM archives |
| [user-guide/file-systems.md](user-guide/file-systems.md) | The file systems that cdexp reads |
| [user-guide/multi-disk-volumes.md](user-guide/multi-disk-volumes.md) | Storage Spaces, RAID, ZFS, dynamic disks and LVM |
| [user-guide/encrypted-volumes.md](user-guide/encrypted-volumes.md) | How to unlock BitLocker, LUKS, Azure Disk Encryption and FileVault volumes |
| [user-guide/triage-collections.md](user-guide/triage-collections.md) | The sets of files that `cdexp collect` copies |
| [user-guide/ntfs-and-refs.md](user-guide/ntfs-and-refs.md) | Streams, shadow copies, changed times, the transaction log and ReFS |
| [user-guide/hash-sets.md](user-guide/hash-sets.md) | Known-good and known-bad hash sets, and a shared set in PostgreSQL with Docker |
| [user-guide/slack-and-free-space.md](user-guide/slack-and-free-space.md) | File, record and index slack, free space, and picture carving |
| [user-guide/mac-evidence.md](user-guide/mac-evidence.md) | The commands that read the logs, privacy settings and history of a Mac |
| [user-guide/hashes-and-seals.md](user-guide/hashes-and-seals.md) | The hashes that cdexp records, and post-quantum signatures |
| [user-guide/hostile-evidence.md](user-guide/hostile-evidence.md) | How to work safely with images that can contain an attack |
| [user-guide/post-quantum-forensics.md](user-guide/post-quantum-forensics.md) | Post-quantum cryptography: how cdexp protects its records, and how to examine a system's cryptography |
| [user-guide/how-it-reads.md](user-guide/how-it-reads.md) | Why cdexp does not download the disk, measured times, and what it sends and writes |
| [user-guide/unread-sectors.md](user-guide/unread-sectors.md) | What cdexp tells you about bad sectors that an image recorded |
| [user-guide/how-we-tested.md](user-guide/how-we-tested.md) | What we compared the results of the readers with |
| [user-guide/cli.md](user-guide/cli.md) | Complete command-line reference: every subcommand and flag, path syntax, volume labels, output formats, files and permissions, and an end-to-end investigation walkthrough |
| [user-guide/gui.md](user-guide/gui.md) | How to launch and use the graphical browser (`cdexp gui`), and its security model |
| [reference/gui-api.md](reference/gui-api.md) | The GUI server's HTTP API: endpoints, parameters, JSON shapes, status and error codes, authentication |
| [screenshots/README.md](screenshots/README.md) | What each screenshot in `docs/screenshots/` shows |
| [platforms.md](platforms.md) | How macOS, Linux and Windows differ for Cloud Disk Explorer (private files, holes in written files, paths, external programs) and what a per-platform release must keep |
| [user-guide/live-response.md](user-guide/live-response.md) | A separate tool for a live Windows computer: writing registry hives to its disk before imaging. It changes the examined system: read the spoliation warning first |
| [releasing.md](releasing.md) | What a release holds, how to check its signatures and files, and how one is made |
| [stable-builds.md](stable-builds.md) | The named stable builds: what changed in each, its known faults, and on which platforms it was tested |

## Azure

| Page | Description |
|---|---|
| [azure/access-and-snapshots.md](azure/access-and-snapshots.md) | Where SAS URLs come from, why Cloud Disk Explorer reads snapshots and never live disks, and the limits that matter |
| [azure/disk-encryption.md](azure/disk-encryption.md) | Reading disks protected by Azure Disk Encryption (BitLocker and dm-crypt keys in Key Vault) |

## AWS and Google Cloud

| Page | Description |
|---|---|
| [design/aws.md](design/aws.md) | Reading EBS snapshots through the EBS direct APIs: the read path, commands and state, tests |
| [design/gcp.md](design/gcp.md) | Google Cloud has no snapshot read API: the reader VM, the IAP tunnel, faster and cheaper readers, measurements, and a real Windows disk test |

## Forensics

| Page | Description |
|---|---|
| [detecting-cdexp.md](detecting-cdexp.md) | For defenders: the traces cdexp leaves on hosts, networks and in cloud logs, detection rules, and how to block it |
| [forensics/evidence-handling.md](forensics/evidence-handling.md) | What touches the evidence, and how to explain and defend an acquisition made with Cloud Disk Explorer |
| [forensics/standards-evaluation-plan.md](forensics/standards-evaluation-plan.md) | Plan (not yet carried out) to evaluate Cloud Disk Explorer against NIST CFTT, SWGDE, ASTM, ISO/IEC and US evidence law (FRE 702, 901, 902(13)/(14)), and the records a practitioner needs |
| [forensics/azure-artifacts.md](forensics/azure-artifacts.md) | Azure guest artifacts (VM agent, Run Command, extensions, provisioning) and what they reveal |
| [forensics/guest-artifacts.md](forensics/guest-artifacts.md) | What a cloud records inside a guest: which page to read, and what was seen on real guests |
| [forensics/aws-artifacts.md](forensics/aws-artifacts.md) | AWS guest artifacts, with the source of each path |
| [forensics/gcp-artifacts.md](forensics/gcp-artifacts.md) | Google Cloud guest artifacts, with the source of each path |
| [forensics/ntfs-edge-cases.md](forensics/ntfs-edge-cases.md) | Every NTFS edge case and trap tested (links, the hard-link cap, streams, `$I30` tricks, hostile names, WOF, shadow copies, Storage Spaces) and how Cloud Disk Explorer handles each |
| [forensics/volume-layer-coverage.md](forensics/volume-layer-coverage.md) | What is read below the file system (partition tables, volume managers, software RAID, Storage Spaces, shadow copies), and what is not |
| [forensics/storage-spaces-parity.md](forensics/storage-spaces-parity.md) | How a Storage Spaces parity disk is laid out and read, worked out from real images |
| [forensics/wording-audit.md](forensics/wording-audit.md) | Where the output stated an inference as a fact, and what was changed |
| [forensics/parser-sources.md](forensics/parser-sources.md) | Research of 2026-10-22: which open-source parsers to use for the artifacts then missing |

## How it works

| Page | Description |
|---|---|
| [architecture.md](architecture.md) | Module map, data flow from SAS URL to index, on-disk layouts and schema, and threading |
| [design/remote-block-layer.md](design/remote-block-layer.md) | Design of the page cache and HTTP request strategy in `blob.py` |
| [design/metadata-prefetch.md](design/metadata-prefetch.md) | Design of the batched metadata prefetch planners for NTFS, ext and XFS |
| [design/optical-and-apple-images.md](design/optical-and-apple-images.md) | Optical and Apple images in blob storage: ISO 9660/Joliet/Rock Ridge, our own UDF reader, raw CD images (BIN/CUE, MDF/MDS, NRG, CloneCD, CD-Extra), DMG with HFS+ and APFS; what was verified and how; CDI pending |
| [design/refs-plan.md](design/refs-plan.md) | Plan and progress: phases 0-6 done (readers for ReFS 3.x and 1.2), LZ4/ZSTD compression still open. ReFS support: where ReFS shows up on Azure, the available parsers and why we write our own, the format, phases, risks |
| [design/archives.md](design/archives.md) | Archives over range reads: zip, tar, 7z, cab and RAR as volumes, split sets, passwords, `inner:` sources, our own decoders and when external tools are used |
| [design/fast-mft-parser.md](design/fast-mft-parser.md) | Design of the minimal NTFS MFT record parser used to build the index |
| [design/ai-agents.md](design/ai-agents.md) | Design, begun: what an image shows of AI agents and AI apps, and how the text of a conversation is given |
| [design/linux-audit-log.md](design/linux-audit-log.md) | Design of `linuxaudit`: the Linux audit log's records put together as events, missing serial numbers, and typed text that is not shown |
| [design/evidence-seal-statement.md](design/evidence-seal-statement.md) | Design of the evidence seal: the signed statement and its verifier |
| [design/evidence-seal-keys.md](design/evidence-seal-keys.md) | Design of the evidence seal: where the examiner's signing keys are kept |
| [design/pqc-audit.md](design/pqc-audit.md) | Design of `crypto-inventory`: the cryptography an examined system uses, and what a quantum computer would break |
| [design/zfs-draid.md](design/zfs-draid.md) | ZFS dRAID: the permutation maps are read from the examiner's own OpenZFS |
| [findings/dissect-fve-eow.md](findings/dissect-fve-eow.md) | Finding: dissect.fve misreads BitLocker Encrypt-On-Write volumes, and Cloud Disk Explorer's workaround (reported upstream) |
| [findings/dissect-ntfs-attribute-header.md](findings/dissect-ntfs-attribute-header.md) | Finding: dissect.ntfs drops attributes near the end of full MFT records (reported upstream) |
| [findings/dissect-ntfs-compressed-end.md](findings/dissect-ntfs-compressed-end.md) | Finding: dissect.ntfs gives the last part of some compressed files still compressed, and Cloud Disk Explorer's workaround |
| [findings/dissect-vss-previous-bitmap.md](findings/dissect-vss-previous-bitmap.md) | Finding: dissect.volume can't read most of a shadow copy that has no previous bitmap (reported upstream) |
| [findings/wof-compression.md](findings/wof-compression.md) | Finding: WOF-compressed files read as zeros; XPRESS and LZX decoding; dissect.util's XPRESS Huffman decoder drops trailing data (reported upstream) |
| [findings/efs-ciphertext-length.md](findings/efs-ciphertext-length.md) | Finding: extracting an EFS file at its logical size loses ciphertext; verified against Windows' raw EFS export |
| [findings/stale-data-in-preallocated-space.md](findings/stale-data-in-preallocated-space.md) | Finding: preallocated space (NTFS valid data length, XFS unwritten extents) was read as file contents; 123 such files on a clean Windows Server (reported upstream) |
| [forensics/coverage-reviews.md](forensics/coverage-reviews.md) | Published NTFS forensics material checked against Cloud Disk Explorer, with credit, and the gaps each points to |
| [findings/ntfs-timestamps-on-real-systems.md](findings/ntfs-timestamps-on-real-systems.md) | Finding: how often timestamp forgery signals (whole seconds, $SI before $FN, cloned times, differing $FN copies) occur on clean Windows Server volumes, measured against Galhuber and Luh (ARES 2021) |
| [findings/azure-undocumented-disk-structures.md](findings/azure-undocumented-disk-structures.md) | Finding: an identifier at 64 KiB and a boot prefetch list ("VhdePref") that Azure marketplace images carry outside their partitions, undocumented; how they were traced |
| [findings/refs-1x-2x-prior-work.md](findings/refs-1x-2x-prior-work.md) | Finding: what was published on ReFS 1.x and 2.x before us, checked statement by statement against our reader; two of our statements corrected; ReFS 1.1 checked on Ballenthin's 2012 images |
| [findings/storage-spaces.md](findings/storage-spaces.md) | Finding: the Windows Storage Spaces on-disk format (simple and mirror spaces), reverse-engineered |
| [findings/hdiutil-convert-ignored-chunks.md](findings/hdiutil-convert-ignored-chunks.md) | Finding: `hdiutil convert -format UDTO` writes stale bytes (copied from 4 MiB earlier) into a DMG's trailing free space, where the attached disk reads zeros; how (a 4 MiB staging buffer), tested for leaks (none: correctness, not security); why the attached disk is the reference |
| [findings/data-deduplication.md](findings/data-deduplication.md) | Finding: how Windows Data Deduplication is stored on disk, on Windows Server 2012 R2 to 2025 |
| [findings/2026-10-24-zlib-truncation-audit.md](findings/2026-10-24-zlib-truncation-audit.md) | Audit: compressed data accepted although its stream was cut short, and what was changed |
| [findings/trim-2026-12-23/README.md](findings/trim-2026-12-23/README.md) | Measured on Windows 11: what is left of deleted files on NTFS, ReFS and exFAT after TRIM |
| [benchmarks.md](benchmarks.md) | Measurements from home and from inside Azure: latency, throughput, cold index times, extraction |
| [../UPSTREAM_ISSUES.md](../UPSTREAM_ISSUES.md) | The bugs that we found in other projects and reported to them, with the state of each |
| [../CREDITS.md](../CREDITS.md) | The projects, specifications, research and test images that Cloud Disk Explorer stands on |
| [TODO.md](../TODO.md) | The backlog: upstream reports to consider, feature candidates from the coverage reviews, open research questions |
| [research-log.md](research-log.md) | What was tried, measured and learned while building Cloud Disk Explorer, including all performance figures |

## Contributing

| Page | Description |
|---|---|
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Development setup, code style, tests, commit messages, and security-sensitive areas |
| [testing.md](testing.md) | Running the tests, what each test covers, fixtures and their generators, independent checks (libmirage, hdiutil), and the cloud integration checks |
| [../SECURITY.md](../SECURITY.md) | Threat model and how to report a vulnerability |
| [release-notes/index.md](release-notes/index.md) | What is new and what changed in each version, for users: [0.1.2](release-notes/0.1.2.md), [0.1.1](release-notes/0.1.1.md), [0.1.0](release-notes/0.1.0.md) |
| [../CHANGELOG.md](../CHANGELOG.md) | Changes by version |
| [../frontend/README.md](../frontend/README.md) | Building and developing the GUI frontend |

## Plans and studies

| Page | Description |
|---|---|
| [design/research-backlog.md](design/research-backlog.md) | Plan: open research on Storage Spaces, ZFS, virtual disk formats and archives, in order |
| [strategy/packaged-builds.md](strategy/packaged-builds.md) | Plan and progress: installers for macOS, Linux and Windows |
| [strategy/market-study.md](strategy/market-study.md) | Study of 2026-10-22: Cloud Disk Explorer beside other forensic suites |
| [design/docs-site-plan.md](design/docs-site-plan.md) | Plan for a documentation website |
| [design/docs-site-spec.md](design/docs-site-spec.md) | The specification that the plan answers |

## Not listed page by page

- `upstream/issue-drafts/`: the texts of reports and pull requests written for other projects.
- [upstream/security-reviews/](upstream/security-reviews/README.md): the security review of each pull request to another project. Its own page lists them.
