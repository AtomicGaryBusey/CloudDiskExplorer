# Market study: where Cloud Disk Explorer stands among forensic suites

A research study for the owner, not a decision. Researched on 2026-10-22 by three agents: one surveyed commercial
suites, one surveyed free and open-source tools and cloud forensics, and one inventoried CDE from its own docs.
Each researched for about 15 minutes, from public pages.

**How far to trust it.** Vendor pages are marketing, and most omit file-system lists, ReFS, Storage Spaces and
artifact detail. **"?" in the matrix means not found, not unsupported.** Prices are rough and mostly not public.
Claims the agents checked on a fetched page are the basis here. Their inferences are marked *(inferred)*. The
sources are listed at the end.

## 1. The field in one paragraph each

**Commercial suites.**
- **OpenText Forensic (formerly EnCase).** A 1-year term licence on Windows. It reads E01, L01 and AFF4, and decrypts
  APFS, FileVault 2 and BitLocker. Its cloud collection covers M365, Facebook and Azure Blobs, not VM disks. No
  public price: one university pays $1,700 for 3 years, and an older Endpoint Investigator figure was $18,995
  perpetual.
- **Exterro FTK 8.** Windows, quote only. It has 190+ connectors (email, cloud, collaboration), BitLocker decryption,
  and live endpoints through an add-on. FTK Imager is a free, separate imager.
- **Magnet AXIOM / AXIOM Cyber.** Windows, quote only (forum figures: about $5k and about $8k). It acquires cloud VMs
  **by export and download**: EC2 exports to S3 and is downloaded; one Azure walkthrough took about 37 minutes for
  30 GB. It reads AFF4, does YARA and MITRE mapping, and holds the one current NIST CFTT report found (cloud data
  extraction, 2024).
- **X-Ways Forensics.** Windows, and **the only published price**: $4,005 perpetual, or $1,560 for a year. It reads a
  very wide set of file systems (including XFS, Btrfs, UDF and ReiserFS), plus LVM2 and RAID, and VHD, VHDX, VMDK and
  VDI. It is fast and cheap; its UI is famously spartan *(opinion)*.
- **Belkasoft X.** Strong on mobile, messengers and webmail. It reads XFS, Btrfs and F2FS, and E01, Ex01 and L01. It
  **detects BitLocker but does not decrypt it.** Corporate is about €999 per licence per month on one source.
- **Cellebrite Inspector.** Mac-focused: T2, APFS snapshots, Time Machine.
- **Darktrace Forensic Acquisition & Investigation (formerly Cado).** SaaS that captures natively from AWS, Azure and
  GCP and builds an automated timeline. It uses EBS Direct on AWS, but **its documentation says the worker downloads
  the snapshot** before processing. Quote only.

**Free and open source.**
- **Autopsy 4.23 / The Sleuth Kit 4.14.** Apache and mixed licences, Windows-first GUI. It has keyword search (Solr),
  NSRL hash sets, the PhotoRec carver, YARA, timelines, reports and multi-user cases. TSK 4.14 removed the XFS and
  Btrfs support that 4.13 had added. Its BitLocker support works on Windows only. Version 4.23 adds an MCP server.
- **dissect.target 3.25 (Fox-IT, AGPL).** 300+ parsers, the broadest scriptable set. No GUI, and **no cloud or HTTP
  loader**. CDE already uses its packages.
- **Velociraptor 0.77 (AGPL).** Live response across fleets (VQL, YARA, hunts). No cloud-disk accessor.
- **plaso / Timesketch.** The super-timeline and collaborative timeline analysis.
- **Smaller tools.** bulk_extractor, PhotoRec, RegRipper (4.0 is personal and academic use only), Eric Zimmerman's
  tools (MIT), UAC (active), CyLR (dormant), KAPE (free for personal use only).
- **Cloud open source: libcloudforensics, dfTimewolf, AWS's Automated Forensics Orchestrator.** All of them **copy the
  disk** into a forensic account and attach it to an analysis VM. dsnap, coldsnap and snap4n6 download whole images
  through EBS Direct.

**The finding that matters most:** no tool, free or commercial, was found documented to **parse a cloud disk in place
through ranged reads** (an Azure SAS URL, or EBS Direct `GetSnapshotBlock`) without copying or downloading it first.
That is CDE's founding capability: one 127 GB disk was indexed with 129 MiB downloaded, in 6 seconds in-region. The
search was limited, and closed products such as Binalyze, Wiz, Mitiga and Sygnia were not checked, so read this as
"not found", not as proof.

## 2. Feature matrix

✓ = yes, ~ = partly, ✗ = no, ? = not found in public sources. CDE marks are from its own docs; "building" means in
progress on 2026-10-22.

| Capability | **CDE** | Autopsy/TSK | dissect.target | EnCase | FTK | AXIOM Cyber | X-Ways | Belkasoft X | Darktrace/Cado |
|---|---|---|---|---|---|---|---|---|---|
| Price | Free (AGPL) | Free | Free (AGPL) | Quote; term licence | Quote | Quote | $1,560/yr, $4,005 perpetual | Quote | Quote, SaaS |
| GUI | ✓ web | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ web |
| CLI / scriptable API | ✓ CLI, REST, MCP | ~ | ✓ Python | ✓ EnScript | ~ scripts | ? | ~ | ? | ✓ API |
| Runs on macOS and Linux | ✓ | ~ | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ | SaaS |
| **Reads Azure, AWS and GCP disks in place, without a copy** | **✓** (GCP through a reader VM) | ✗ | ✗ | ✗ | ✗ | ✗ (export, then download) | ✗ | ✗ | ~ (native capture, then download) |
| Preserves cloud evidence (server-side copy, verified) | ✓ | ✗ | ✗ | ✗ | ✗ | ~ | ✗ | ✗ | ✓ |
| E01 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| AFF4 / Ex01 / L01 | ~ (AFF4 ✓, Ex01 ✓; L01/Lx01 refused) | ? | ~ | ✓ | ~ | ✓ AFF4 | ~ | ✓ Ex01, L01 | ? |
| VHD/VHDX, VMDK | ✓ (VMDK sparse only) | ~ | ✓ | ? | ? | ✓ | ✓ | ✓ | ✓ |
| NTFS, FAT, exFAT | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ? |
| ReFS | ✓ (1.x, 3.x, with deleted files) | ✗ | ? | ? | ? | ? | ? *(inferred: maybe newer versions)* | ? | ? |
| ext4, XFS | ✓ | ✓ ext, ✗ XFS | ✓ | ? | ? | ✓ ext | ✓ | ✓ | ? |
| Btrfs | ~ (default subvolume; snapshots and compressed extents pending) | ✗ | ✓ | ? | ? | ? | ✓ | ✓ | ? |
| APFS, HFS+ | ✓ | ~ HFS+ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ? |
| BitLocker / LUKS / FileVault | ✓ / ✓ / ✓ (with password; not Secure-Enclave-bound) | ~ BitLocker on Windows | ✓ / ✓ / ? | ✓ / ? / ✓ | ✓ / ? / ? | ? / ? / ✓ | ? | ✗ (detects only) | ? |
| Storage Spaces, LVM, VSS | ✓ (simple and mirror) / ✓ / ✓ | ? / ? / ~ | ? / ✓ / ✓ | ? / ? / ✓ | ? | ? | ✗ / ✓ / ? | ? | ? |
| Deleted files from metadata | ✓ (NTFS, ReFS, FAT, exFAT, UDF, ext, ReiserFS) | ✓ | ~ | ✓ | ✓ | ✓ | ✓ | ✓ | ? |
| Carving | ✗ (backlogged) | ✓ PhotoRec | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ? |
| Registry with log replay | ✓ | ~ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ? |
| Event logs (EVTX) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Prefetch, UserAssist, Shimcache, Amcache | ✓ | ~ | ✓ | ✓ | ✓ | ✓ | ~ | ✓ / ? | ? |
| LNK, jump lists, shellbags | ✓ | ~ | ✓ | ✓ | ✓ | ✓ | ? | ✓ / ? | ? |
| Browser history | ✓ Chromium, Firefox, Safari, IE/legacy Edge | ✓ | ✓ | ✓ | ✓ | ✓ | ? | ✓ | ? |
| Email (PST/OST) | ✗ | ✓ | ? | ✓ | ✓ | ✓ | ? | ✓ | ? |
| EXIF / GPS | ✓ | ✓ | ✗ | ? | ? | ✓ | ? | ? | ? |
| USB device history | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ? | ? | ? |
| Linux logins and accounts | ✓ | ~ | ✓ | ? | ? | ? | ? | ? | ? |
| Mobile (phones) | ✗ | ✓ Android/iOS | ~ | ✓ (add-on) | ✓ | ✓ | ✗ | ✓ | ✗ |
| Memory | ✗ | ✗ | ✗ | ? | ✓ | ✓ | ~ | ✓ | ✓ |
| Timeline | ✓ (bodyfile) | ✓ | ✓ (records) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Keyword search over all data | ✗ (names only; byte search on demand) | ✓ Solr | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Hash sets (NSRL, known-bad) | ✓ | ✓ | ~ | ✓ | ✓ | ✓ | ✓ | ✓ | ? |
| YARA | ✗ | ✓ | ✓ | ? | ? | ✓ | ? | ? | ? |
| Cases, bookmarks, reports, multi-examiner | ✗ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Integrity checks (E01 chunks, metadata mirrors, tampering, timestomping) | ✓ (check-image, check-volume, check-times, check-disk) | ~ | ~ | ✓ | ✓ | ? | ✓ | ? | ? |
| Validation (NIST CFTT) | ✗ (own checks against CFReDS and Digital Corpora) | ? | ? | ? | 2014 report only | ✓ 2024 cloud report | ? | ? | ? |

## 3. Where CDE is distinctive

1. **Cloud disks read in place, from three clouds.** Ranged reads of Azure SAS URLs, the EBS direct APIs, and GCP
   through a read-only reader VM, with an audit log of every request and only HEAD and GET sent. Every other workflow
   found copies or downloads first.
2. **Breadth below the file system that the suites don't list:** ReFS (with deleted files), Storage Spaces, Windows
   Data Deduplication, WOF compression, Azure Disk Encryption (BitLocker and LUKS with detached headers),
   VSS, APFS snapshots and Time Machine diffs.
3. **Integrity checks as features:** E01 chunk verification, data outside partitions, timestomp detection, and
   tamper checks on metadata mirrors.
4. **An API-first, agent-friendly design.** A REST API with feature flags drives an MCP server, which evaluates CDE
   on public cases. Autopsy 4.23 has just added a Windows-only MCP server; nothing else found has one.
5. **Cross-platform and free:** most commercial suites are Windows-only.

## 4. Gaps, grouped by how they relate to CDE's purpose

**A. Close to the core: triage of a cloud or VM disk.** Most of these are planned in docs/forensics/parser-sources.md.
- Execution and usage artifacts: prefetch, UserAssist, Shimcache, Amcache, USB history and IE/legacy-Edge
  WebCacheV01 are done; SRUM, BAM/DAM, ActivitiesCache (Windows Timeline), RecentDocs/RunMRU and Scheduled Tasks
  remain (see the 2026-10-27 coverage-and-parity audit in TODO.md).
- macOS artifact parsing: the files are collected, none are interpreted yet (TCC, KnowledgeC/Biome, quarantine,
  unified logs, FSEvents, Spotlight, launchd/login items). The biggest OS-coverage asymmetry.
- Intake: L01/Lx01 (AFF4 and Ex01 are done); VMDK flat and descriptor files (sparse is done); QCOW2 and VDI are done.
- Btrfs is read (default subvolume); its snapshots/other subvolumes and compressed extents are the follow-up. Deleted ext4 inodes and the jbd2 journal.
- Keyword search over file contents as a job, run where the disk lives.
- Hash-set lookup (NSRL known-good, known-bad) — done (`cdexp hashsets`).

**B. Suite features: valuable, but what makes a "suite".**
- Carving (unallocated space); mail stores (PST/OST through libpff); YARA.
- Cases, bookmarks, tags and reports; multi-examiner review.

**C. Different products.**
- Mobile phone extraction and parsing; memory forensics; live endpoint response at fleet scale (Velociraptor's
  territory); eDiscovery connectors (FTK's 190 connectors).

## 5. Where the "good enough" line could be drawn (options, not a decision)

Three positions the evidence supports, each with its trade-offs:

1. **A cloud disk browser and triage tool.** Browse, extract, preserve and check, plus the artifacts an incident
   responder reads first (the A list). Hand everything else off through standard outputs (bodyfile, CSV/JSON, E01 or
   VHD exports) to Autopsy, X-Ways or plaso. It stays small and stays the one tool that reads in place; the risk is
   that users still need a second tool for every full case.
2. **Cloud triage plus selected suite features that are cheap where the disk lives.** Add keyword search, hash sets
   and YARA run in-region over ranged reads, because downloading to run them elsewhere is exactly what CDE avoids.
   Leave out cases and reports, carving, mail, mobile and memory. This uses the distinctive capability as the reason
   for each addition.
3. **A full suite.** Cases, reports, carving, mail, multi-examiner review. It would compete with Autopsy (free)
   and $1.5k–$10k+ tools on their home ground. That is a large, continuing cost (validation, court standing, CFTT)
   that the "browse a VHD in Azure" origin does not call for.

A test that would sort any candidate feature: **does it need the data where the disk lives, or is it cheaper to do
there?** If yes (search, hashing, YARA, triage parsers over terabytes), it fits CDE's reason to exist. If it works as
well on an exported image in an existing tool (case management, reporting, mobile), handing off may be the better line.

## Sources

**Commercial:**
- gartner.com/reviews/product/opentext-encase-forensic
- opentext.com/products/forensic
- forensicfocus.com (EnCase 8.07 and 8.08 notes; AXIOM Azure walkthrough; X-Ways APFS forum)
- scworld.com/product-test/encase-endpoint-investigator
- g2.com/products/ftk-forensic-toolkit/pricing
- exterro.com/digital-forensics-software/forensic-toolkit
- dhs.gov/nist-cftt-reports, and the FTK 3.3 and cloud data extraction reports
- docs.magnetforensics.com (acquire-amazon-ec2, acquiring-cloud-evidence)
- magnetforensics.com/products/magnet-axiom-cyber
- x-ways.net/order.html and x-ways.net/forensics
- belkasoft.com/x_computer
- cellebrite.com/en/enterprise/cellebrite-inspector
- darktrace.com/forensic-acquisition-investigation
- docs.cadosecurity.com

**Free and open source, and cloud:**
- github.com/sleuthkit/autopsy/releases, autopsy.com/2026/04
- pypi.org/project/dissect.target, docs.dissect.tools (loaders)
- fosdem.org/2026 (dissect slides)
- github.com/Velocidex/velociraptor/releases
- github.com/log2timeline/plaso/releases
- github.com/google/timesketch/releases
- github.com/keydet89/RegRipper4.0
- github.com/EricZimmerman/MFTECmd
- kroll.com (KAPE EULA)
- github.com/tclahr/uac/releases
- github.com/google/cloud-forensics-utils
- docs.aws.amazon.com (Automated Forensics Orchestrator)
- github.com/RhinoSecurityLabs/dsnap
- learn.microsoft.com (Azure forensics architecture; snapshot SAS)
- sans.org/blog/cloud-native-forensic-imaging-part-2
- darktrace.com (the Cado blog and acquisition news)

**CDE:** README.md, docs/user-guide/cli.md, docs/reference/gui-api.md, CHANGELOG.md, TODO.md.
