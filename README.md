# Cloud Disk Explorer

Cloud Disk Explorer lets you look in a disk and copy files out of it **without a download of the disk**. It reads cloud
disks (Azure managed disks and VHD blobs, Amazon EBS snapshots, Google Cloud snapshots) where they are, and it reads disk
images and archives on your computer. It gets only the parts that it needs, and it never writes to the evidence.

Use it from the command line (`cdexp`) or in your browser (`cdexp gui`).

**Documentation:** [docs.clouddiskexplorer.app](https://docs.clouddiskexplorer.app) has the guides, and
[api.clouddiskexplorer.app](https://api.clouddiskexplorer.app) describes the HTTP API.

> [!NOTE]
> This is version 0.1, in early development. [Known limits](docs/user-guide/cli.md#limits) tells you what it cannot do.
>
> These pages describe the newest code, of 31 December 2026. Version 0.1.1 is older and does not have all of it.
> [Which version to install](docs/user-guide/install.md#which-version-to-install) tells you more.

## Start

| You want to | Read |
|---|---|
| Install it | [Mac](docs/user-guide/install-mac.md), [Linux](docs/user-guide/install-linux.md) or [Windows](docs/user-guide/install-windows.md) |
| Try it with a practice image, without a cloud account | [First steps](docs/user-guide/first-steps.md) |
| Open a disk in the cloud | [Azure: get a SAS URL](docs/azure/access-and-snapshots.md), [Amazon EBS snapshots](docs/user-guide/aws-snapshots.md), [Google Cloud snapshots](docs/user-guide/gcp-snapshots.md) |
| Open an image or an archive | [What you can open](docs/user-guide/disk-formats.md) |
| See the usual commands | [Common commands](docs/user-guide/common-commands.md) |
| Use the graphical interface | [Graphical interface](docs/user-guide/gui.md) |

## Install

```sh
git clone https://github.com/AtomicGaryBusey/CloudDiskExplorer.git && cd CloudDiskExplorer
python -m venv .venv
.venv/bin/pip install --only-binary :all: --require-hashes -r requirements.lock      # Windows: .venv\Scripts\pip
.venv/bin/pip install --no-deps -e .
```

Cloud Disk Explorer supports Python 3.11 to 3.14. It is not on PyPI. [Install](docs/user-guide/install.md) gives the steps
for each system, and the tested versions.

## Examine evidence

| You want to | Read |
|---|---|
| Copy the important files for a first look | [Triage collections](docs/user-guide/triage-collections.md) |
| Examine Windows volumes | [NTFS and ReFS](docs/user-guide/ntfs-and-refs.md) |
| Examine a Mac | [Evidence on a Mac](docs/user-guide/mac-evidence.md) |
| Open a BitLocker, LUKS or FileVault volume | [Encrypted volumes](docs/user-guide/encrypted-volumes.md) |
| Open a RAID array or a storage pool | [Volumes on more than one disk](docs/user-guide/multi-disk-volumes.md) |
| Explain what touches the evidence | [Evidence handling](docs/forensics/evidence-handling.md) |
| Sign your results | [Hashes and seals](docs/user-guide/hashes-and-seals.md) |

> [!WARNING]
> Before you open evidence, read [Hostile evidence](docs/user-guide/hostile-evidence.md). A disk image can contain an
> attack on the program that reads it.

## More information

- [The index of the pages](docs/README.md) and [the command line](docs/user-guide/cli.md)
- [How cdexp reads a disk](docs/user-guide/how-it-reads.md), and why it is fast
- [Release notes](docs/release-notes/index.md), and [what is planned or known to be missing](TODO.md)
- For security teams: [how to detect or block cdexp](docs/detecting-cdexp.md)
- To report a security problem: [SECURITY.md](SECURITY.md)

## Credits and acknowledgements

Cloud Disk Explorer stands on other people's work. Everything it depends on, or learned from, is
listed here.

### Code it runs on

| Project | What Cloud Disk Explorer uses it for | License |
|---|---|---|
| [dissect](https://github.com/fox-it/dissect) by Fox-IT ([docs](https://docs.dissect.tools)): `dissect.ntfs`, `dissect.extfs`, `dissect.xfs`, `dissect.fat`, `dissect.volume`, `dissect.fve`, `dissect.regf`, `dissect.eventlog`, `dissect.database`, `dissect.shellitem`, `dissect.ole`, `dissect.squashfs`, `dissect.btrfs`, `dissect.vmfs`, `dissect.ffs`, `dissect.qnxfs`, with [`dissect.cstruct`](https://github.com/fox-it/dissect.cstruct) and [`dissect.util`](https://github.com/fox-it/dissect.util) | Partition tables, LVM2, Linux MD RAID, Volume Shadow Copies, the NTFS, ext2/3/4, XFS, FAT, SquashFS, Btrfs, VMFS and UFS/FFS parsers, the QNX4 and QNX6 structures, BitLocker and LUKS, Windows registry hives, Windows event logs (EVTX), SQLite with its WAL and ESE databases (browser history), LNK files and shell items, OLE compound files (jump lists). The `*fix.py` modules patch dissect code in place to work around bugs that were reported upstream (below) | AGPL-3.0 (`cstruct`, `util`, `database`: Apache-2.0) |
| Lifted from [dissect.target](https://github.com/fox-it/dissect.target) by Fox-IT (`cdexp/shellitems.py`, the BagMRU walk and the customDestinations reader in `cdexp/shortcuts.py`, and ported into `cdexp/prefetch.py` and `cdexp/execution.py`; the commit is recorded in each) | Shell items (also those of `explorer`'s Open and Save dialog lists), shellbags, jump lists, Prefetch, Shimcache | AGPL-3.0 |
| [libyal libscca](https://github.com/libyal/libscca) documentation by Joachim Metz | The Prefetch format, which the ported parser was corrected against | Documentation |
| [libyal dtformats](https://github.com/libyal/dtformats) by Joachim Metz ("Jump lists format"); Eric Zimmerman's [AppIDs.txt](https://github.com/EricZimmerman/JumpList); Hexacorn's ["JumpLists file names and AppID calculator"](https://www.hexacorn.com/blog/2013/04/30/jumplists-file-names-and-appid-calculator/) (Adam) | The DestList layout; the names of common jump list AppIDs; the AppID's CRC-64 polynomial and folder normalization | Documentation; the AppID table |
| [libyal libevt](https://github.com/libyal/libevt) documentation by Joachim Metz ("Windows Event Log (EVT) format"); Microsoft's `EVENTLOGRECORD` documentation | The `.evt` layout `evtx` reads for Windows NT to XP (written from those descriptions, then checked against dissect.eventlog on the CFReDS Hacking Case's logs) | Documentation |
| [libyal libevtx](https://github.com/libyal/libevtx) documentation by Joachim Metz ("Windows XML Event Log (EVTX) format"); Microsoft's MS-EVEN6 | The templates, names and values of an `.evtx` record's binary XML (`binxml.py`), and the test logs' writer, checked against Windows' own `wevtutil` | Documentation |
| [libyal libmsiecf](https://github.com/libyal/libmsiecf) documentation by Joachim Metz ("MSIE Cache File (index.dat) format") | The `index.dat` record layout `browser-history` reads (written from what that documentation describes, then checked byte by byte against the CFReDS Hacking Case's files) | Documentation |
| Adobe's [PDF Reference](https://opensource.adobe.com/dc-acrobat-sdk-docs/pdfstandards/pdfreference1.7old.pdf) (the text ISO 32000-1 was made from) and its XMP specification | The document information dictionary, object streams, incremental updates and the XMP packet `doc-meta` reads from PDFs | Documentation |
| [poppler](https://poppler.freedesktop.org/)'s `pdfinfo` | The independent reader `doc-meta`'s PDF metadata was checked against (titles, authors, tools, dates and page counts of five PDFs) | Verification |
| Microsoft's [[MS-PST] Outlook Personal Folders (.pst) File Format](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/141923d5-15ab-4ef1-a524-6dce75aae546) | The heap-on-node, BTH and property context `mail` decodes from a store's unused space | Documentation |
| [The SQLite database file format](https://www.sqlite.org/fileformat2.html) (sqlite.org) | Pages, cells, records, serial types, the freelist and the write-ahead log's frames, which `sqlitecarve.py` reads without SQLite for `google-drive` | Documentation |
| [Forensics Wiki: Sticky Notes](https://forensics.wiki/sticky_notes) and SANS's "Digital Forensics: Stuck on Stickies" | The layout of StickyNotes.snt (a storage per note, streams 0 and 3, the Metafile naming the notes) and that a deleted note's text stays in the file, which `sticky-notes` reads | Documentation |
| [libyal libesedb](https://github.com/libyal/libesedb)'s `esedbtools/windows_search.c` by Joachim Metz (LGPL-3.0) | How Windows Search scrambles and compresses its indexed text (the XOR mask, the value types), which `search-index` reimplements | Documentation |
| Joachim Metz's ["Apple Unified Logging and Activity Tracing formats"](https://github.com/libyal/dtformats/blob/main/documentation/Apple%20Unified%20Logging%20and%20Activity%20Tracing%20formats.asciidoc) (libyal dtformats) and Mandiant's [macos-UnifiedLogs](https://github.com/mandiant/macos-UnifiedLogs) | The tracev3, timesync, uuidtext and dsc layouts and the log record fields `cdexp/unifiedlog.py` reads (written from them; no code copied), checked against `log show` on an archive macOS collected | Documentation (Mandiant's: Apache-2.0) |
| David Cowen's [FSEventsParser](https://github.com/dlcowen/FSEventsParser) and Yogesh Khatri's [mac_apt](https://github.com/ydkhatri/mac_apt) | The FSEvents page and record layouts (1SLD, 2SLD, 3SLD) `fsevents` reads (written from them; no code copied); the flag names were worked out again against Apple's FSEvents API on a macOS 27 VM | Documentation |
| Yogesh Khatri's [mac_apt](https://github.com/ydkhatri/mac_apt) (`plugins/airport_preferences.py`) | The key names of macOS's remembered Wi-Fi lists (`com.apple.wifi.known-networks.plist`, and the airport preferences' `KnownNetworks`, `PreferredOrder` and key formats) that `network` reads (written from it; no code copied). Checked on a real macOS 27.2.1 Mac, where two keys differ (research log 102) | MIT; used as documentation |
| Apple's open-source [cron](https://github.com/apple-oss-distributions/cron) (cron-52) and [system_cmds](https://github.com/apple-oss-distributions/system_cmds) (system_cmds-1042: `at`, `atrun`) | What crontab writes at a tab's top (the file installed, and when), the `# mail` line at writes, atrun clearing a started job's execute bit, the batch queues, `.SEQ`, `spool` and `tmp`, and the Background Task Management switch both obey, which `persistence` reads (research log 103; read for facts, no code copied) | Paul Vixie's notice (cron), BSD-2-Clause-FreeBSD (at, atrun); used as documentation |
| [osquery](https://github.com/osquery/osquery)'s `wifi` table (`osquery/tables/networking/darwin/wifi.mm`), WarpedWing's [MARS](https://github.com/WarpedWing/MARS) (`wifi_summary.py`), forensicxlab's [exhume_artefacts](https://github.com/forensicxlab/exhume_artefacts) (`src/parsers/macos/network.rs`) and ciretose-code's [WiFiCheck](https://github.com/ciretose-code/WiFiCheck) | Independent readers of the newer Wi-Fi list that agree with what the real-Mac check found: `Hidden` and a top-level `CaptiveProfile`, the private MAC address, the last disconnect, `UserPreferredNetworkNames` (a name and a time), `SeamlessSSIDList` (SSID bytes), `CollocatedGroup` (other networks' keys), and an access point's `DHCPServerID` (four bytes of IPv4) and `IPv4NetworkSignature` (written from them; no code copied) | Apache-2.0 or GPL-2.0 (osquery), Apache-2.0 (MARS), GPL-3.0 (exhume_artefacts), MIT (WiFiCheck); used as documentation |
| bolodev's [osxripper](https://github.com/bolodev/osxripper) (`plugins/osx/WifiMessageTracer.py`) and MARS | Where `com.apple.wifi.message-tracer.plist` is kept and its maps of joins, roams and failed joins by SSID, which `network` reads (written from them; no code copied). On macOS 27.2.1 the keys are written in another form, found on a real Mac (research log 102) | GPL-3.0 (osxripper); used as documentation |
| Apple's CoreWiFi framework (`CWFNetworkProfile`) | The names of the other keys a network record can hold, which `network` gives as the types it finds (`more`), never assumed. Only the key strings were taken, from decompiled copies of the framework that others published on GitHub. No code was read into cdexp | Key names only (facts) |
| The [Android Open Source Project](https://source.android.com)'s `BinaryXmlSerializer` and `BinaryXmlPullParser` (frameworks/base, `com.android.internal.util`) | The Android Binary XML (ABX) layout `cdexp/abx.py` reads Android 12 and later settings files in (written from those classes; no code copied), checked against files built to its layout and against a Pixel 7a's on Android 14 (Josh Hickman's image, below) | Apache-2.0; used as documentation |
| [ccl-segb](https://github.com/cclgroupltd/ccl-segb) by Alex Caithness (CCL Forensics) | The SEGB segment layouts (versions 1 and 2) `biome` reads macOS Biome streams from (written from that description; no code copied; version 2 checked on a macOS 27 VM's streams) | MIT; used as documentation |
| Alastair Houghton's [mac_alias](https://github.com/dmgbuild/mac_alias) and Sarah Edwards's [mac4n6](https://www.mac4n6.com/) research on shared file lists | The bookmark data layout and keys `cdexp/bookmark.py` reads (written from it; no code copied), and where the recent item lists are; checked against Foundation's reading of the same bookmarks on a macOS 27 VM | Documentation (mac_alias: MIT) |
| Yogesh Khatri's [spotlight_parser](https://github.com/ydkhatri/spotlight_parser) | The Spotlight store.db and dbStr map layouts, the item and value encodings `cdexp/spotlight.py` reads (written from it; no code copied); checked against the volume's own inodes on a macOS 27 VM | GPL-3.0; used as documentation |
| Wim Lewis's Mac::Finder::DSStore format notes, Mark Mentovai's [DS_Store file format](https://wiki.mozilla.org/DS_Store_File_Format) notes and the Kaitai Struct [ds_store](https://formats.kaitai.io/ds_store/) specification | The buddy allocator, record tree, record codes and value types `cdexp/dsstore.py` reads (written from them; no code copied); checked on a macOS 27 Mac's .DS_Store files by their own record counts | Documentation |
| Apple's `pkgutil` | The package receipts `installs` reads were checked against `pkgutil --pkg-info` | Verification |
| Apple's `lsbom`, `mkbom`, `cksum` and the bom(5) manual page | `cdexp/bom.py` reads bills of materials (no format document is published; written from the manual page and what lsbom prints of mkbom's output) and was checked against `lsbom` on 192 BOMs (1,132,681 paths); its checksums against `cksum` | Documentation; verification |
| Apple's `sfltool dumpbtm` and `launchctl print-disabled` | What `persistence` reads from Background Task Management stores and launchd's overrides was checked against them on a macOS 27 VM, and its type, flag and disposition names are theirs | Verification |
| Public research on TCC (the `auth_value` and `auth_reason` codes) and Apple's `csreq` tool | The meanings `tcc` gives a grant's access and reason (Apple documents neither), and the text form its code requirements are checked against | Documentation; verification |
| [libyal libpff](https://github.com/libyal/libpff)'s "Personal Folder File (PFF) format" by Joachim Metz | The layout of the OST version 36 (4 KiB pages and their footers, compressed blocks and their 24-byte footers, node B-tree entries) that `mail`'s unused-space scan reads | Documentation |
| Microsoft's [[MS-CFB] Compound File Binary File Format](https://learn.microsoft.com/en-us/openspecs/windows_protocols/MS-CFB/53989ce4-7b05-4f8d-829b-d08d6148375b) | The compound file structure (header, FAT, DIFAT, directory, mini stream) `doc-meta` reads itself where dissect.ole cannot open a file | Documentation |
| Microsoft's [[MS-OLEPS] Object Linking and Embedding Property Set Data Structures](https://learn.microsoft.com/en-us/openspecs/windows_protocols/MS-OLEPS/bf7aeae8-c47a-4939-9f45-700158dac3bc) | The SummaryInformation and DocumentSummaryInformation property sets `doc-meta` decodes | Documentation |
| Microsoft's [[MS-DOC] Word (.doc) Binary File Format](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-doc/ccd7b486-7881-484c-a137-51170af7cc22) | The FIB, the piece table and the special characters `doc-meta` reads a Word 97-2003 document's text by (`cdexp/wordtext.py`) | Documentation |
| Microsoft's [[MS-XLS] Excel Binary File Format (.xls) Structure](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-xls/cd03cb5f-ca02-4934-a391-bb674cb8aa06) and [[MS-PPT] PowerPoint (.ppt) Binary File Format](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-ppt/6be79dde-33c1-4c1b-8ccc-4b2301c08662) | The shared string table (SST and CONTINUE records) and the text atoms `doc-meta` reads an Excel or PowerPoint 97-2003 file's text by (`cdexp/officetext.py`) | Documentation |
| Microsoft's [KNOWNFOLDERID](https://learn.microsoft.com/windows/win32/shell/knownfolderid) documentation | The Windows 7 library GUIDs shell items name, and the folder GUIDs the AppIDs of programs are computed from | Documentation |
| Eudora 7.1's own [source code](https://computerhistory.org/blog/the-eudora-email-client-source-code/) (Computer History Museum) | Where a message starts in a mailbox, and what Eudora leaves of it (`cdexp/eudora.py`) | BSD-style licence; no code is taken |
| D. J. Bernstein's [maildir](https://cr.yp.to/proto/maildir.html) page and Dovecot's [Maildir](https://doc.dovecot.org/main/core/config/mailbox/formats/maildir.html) documentation | What a Maildir's folders and file names mean (`cdexp/maildir.py`) | Documentation |
| Mozilla's message flags (`nsMsgMessageFlags`, Thunderbird's source) | The X-Mozilla-Status bit (0x0008, expunged) that marks a message deleted but not yet compacted out of an mbox | Documentation |
| The forensics wiki's ["Outlook express database (dbx)"](https://forensics.wiki/outlook_express_database_(dbx)) page; [libdbx](https://sourceforge.net/projects/ol2mbox/) (the ol2mbox project) | The `.dbx` signature and class IDs; the starting point for `cdexp/dbx.py`, whose layout was then read off the Hacking Case's files (libdbx's FILE-FORMAT notes were not read) | Documentation |
| [ExifRead](https://github.com/ianare/exif-py) by Gene Cash, Ianaré Sévi and contributors | EXIF and GPS from photos | BSD-3-Clause |
| [psycopg](https://www.psycopg.org) by Daniele Varrazzo and contributors (optional, `[postgres]`) | Hash sets kept in PostgreSQL (`hashsets import`); its tests run against the official [PostgreSQL](https://www.postgresql.org) Docker image | LGPL-3.0 (psycopg); PostgreSQL License |
| [cryptography](https://cryptography.io) (with [cffi](https://github.com/python-cffi/cffi) and [pycparser](https://github.com/eliben/pycparser)) | Native AES-XTS for BitLocker and LUKS (`cdexp/fastcrypto.py`), and AES for encrypted archives: zip (WinZip AES), 7z, RAR and SecureZIP (`cdexp/archive/crypto.py`) | Apache-2.0 or BSD-3-Clause |
| [PyCryptodome](https://www.pycryptodome.org) | AES used by `dissect.fve` | BSD-2-Clause and public domain |
| [Requests](https://requests.readthedocs.io), with [urllib3](https://github.com/urllib3/urllib3), [idna](https://github.com/kjd/idna), [charset-normalizer](https://github.com/jawah/charset_normalizer) and [certifi](https://github.com/certifi/python-certifi) | HTTP range reads from Azure | Apache-2.0, MIT, BSD-3-Clause, MIT, MPL-2.0 |
| [defusedxml](https://github.com/tiran/defusedxml) | Parsing Azure XML responses safely | PSF-2.0 |
| [React](https://react.dev), [Fluent UI React v9](https://github.com/microsoft/fluentui) and [Fluent UI System Icons](https://github.com/microsoft/fluentui-system-icons) by Microsoft | The GUI. These and about 100 smaller packages are bundled into `cdexp/gui/static`; their licenses and copyright notices are in [`cdexp/gui/static/THIRD_PARTY_NOTICES.txt`](cdexp/gui/static/THIRD_PARTY_NOTICES.txt) (generated by `npm run build`) | MIT (two Apache-2.0 and 0BSD helpers) |
| [Azure CLI](https://learn.microsoft.com/cli/azure/) | Optional: the `azure` commands and Key Vault unlock run `az` | MIT |
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) by Fox-IT | Optional (`[apple]`): APFS volumes inside DMGs and Mac disks (`cdexp/apple.py`) | AGPL-3.0 |
| [libfshfs](https://github.com/libyal/libfshfs) by Joachim Metz | Optional (`[apple]`): HFS+ volumes | LGPL-3.0 |
| [libpff](https://github.com/libyal/libpff) by Joachim Metz | Optional (`[mail]`): Outlook PST and OST files, read in a separate process | LGPL-3.0 |
| [YARA-X](https://github.com/VirusTotal/yara-x) by VirusTotal (Victor M. Alvarez and contributors) | Optional (`[yara]`): `cdexp yara`, YARA rules over a volume's files. Checked against [YARA](https://github.com/VirusTotal/yara) 4.2.3 (BSD-3-Clause), Debian's package, run in a container | BSD-3-Clause |
| [lzfse](https://pypi.org/project/lzfse/) (Python bindings of Apple's LZFSE, BSD-3-Clause) | Optional (`[apple]`): LZFSE-compressed DMG chunks | MIT |
| [pycdlib](https://github.com/clalancette/pycdlib) by Chris Lalancette | ISO 9660, Joliet and Rock Ridge trees of optical images (`cdexp/optical.py`); UDF is read by our own reader | LGPL-2.1 |
| Python's standard library: [zlib](https://zlib.net) by Jean-loup Gailly and Mark Adler, [bzip2](https://sourceware.org/bzip2/) by Julian Seward, [liblzma](https://tukaani.org/xz/) (XZ Utils) by Lasse Collin and the Tukaani project, and the `tarfile` module | Decompressing archive members (deflate, gzip, bzip2, LZMA, LZMA2, xz, and liblzma's branch and Delta filters) and parsing tar headers (`cdexp/archive/`) | zlib, bzip2-1.0.6, 0BSD (liblzma), PSF-2.0 |
| [indexed_gzip](https://github.com/pauldmccarthy/indexed_gzip) by Paul McCarthy, with zlib's zran | Optional (`[gzip]`): seek points of large gzip files saved in the cache, so a reopened .tar.gz is not decompressed again | zlib |
| [python-zstandard](https://github.com/indygreg/python-zstandard) by Gregory Szorc, with [Zstandard](https://facebook.github.io/zstd/) by Meta | Optional (`[zstd]`, before Python 3.14): Zstandard-compressed tars, files and archive members | BSD-3-Clause |
| [libarchive](https://www.libarchive.org)'s `bsdtar` by Tim Kientzle and contributors; [7-Zip](https://www.7-zip.org) by Igor Pavlov (on Windows through [NanaZip](https://github.com/M2Team/NanaZip), M2-Team's fork of it) | Optional, run as separate programs when installed: archive members in methods not decompressed here (7z BCJ2 and PPMd, and RAR methods `rardec.py` lacks; `cdexp/archive/external.py`) | BSD-2-Clause; LGPL-2.1 with the unRAR restriction |
| [RARLAB](https://www.rarlab.com)'s `unrar` by Alexander Roshal | Optional, run as a separate program when installed: RAR members in RAR 7 compression and RAR 1.5-2.6 compression, which the tools above refuse (`cdexp/archive/external.py`). None of its code is in cdexp | RARLAB's unrar licence (freeware) |
| [PhotoRec](https://www.cgsecurity.org/wiki/PhotoRec) (part of TestDisk) by **Christophe Grenier**, CGSecurity | Optional, run as a separate program when installed: `cdexp carve` carves pictures with it (NIST CFTT tested it on its graphic file carving images: "Test Results for Graphic File Carving Tool: PhotoRec 7.0-WIP", July 2014) | GPL-2.0-or-later |
| [Google Cloud CLI](https://cloud.google.com/sdk) | Optional: the `gcp` commands run `gcloud`, including its IAP tunnel | Apache-2.0 |
| [AWS SDK for Python (Boto3)](https://github.com/boto/boto3), with [botocore](https://github.com/boto/botocore), [s3transfer](https://github.com/boto/s3transfer), [AWS CRT](https://github.com/awslabs/aws-crt-python) and [jmespath](https://github.com/jmespath/jmespath.py) | Optional (`[aws]`): the `aws` commands and reading EBS snapshots through the EBS direct APIs | Apache-2.0 (jmespath: MIT) |

Build and test tools: [Vite](https://vite.dev), [TypeScript](https://www.typescriptlang.org),
[Hatch](https://hatch.pypa.io), [pytest](https://pytest.org), [uv](https://docs.astral.sh/uv/), and
the GitHub Actions [checkout](https://github.com/actions/checkout),
[setup-node](https://github.com/actions/setup-node) and [setup-uv](https://github.com/astral-sh/setup-uv).

### Formats and specifications

- VMware's "Virtual Disk Format 5.0" (the sparse extent header, grain directories and tables, and
  streamOptimized's markers and footer; `cdexp/vmdk.py`, written from it). **Joachim Metz**'s
  [libvmdk](https://github.com/libyal/libvmdk) (LGPL-3.0) was the reference reader the VMDK reader was checked
  against, used only in testing; **QEMU**'s `qemu-img` and `qemu-io` (GPL-2.0) made and read back the descriptor,
  extent and snapshot fixtures (`tests/fixtures/make-vmdk.sh`), run only to make them. ESXi's COWD and SEsparse
  extents have no published specification: their layouts were taken from **QEMU**'s `block/vmdk.c` (GPL-2.0), the
  only public reader, and written anew in Python; qemu-img reads the test disks as the reference.
- Packet captures (`cdexp/pcap.py`, written from them): the IETF OPSAWG drafts describing the pcap and pcapng file
  formats, and tcpdump.org's list of link-layer header types. Its fixture (`tests/fixtures/make-pcap.sh`) is loopback
  traffic from **dnsmasq**, **curl**, **Python**'s `http.server` and **OpenSSL**, captured by **tcpdump**, converted
  to pcapng by **Wireshark**'s `editcap`, and read by `tshark` for the reference counts (all GPL-2.0 or compatible
  licences), run only to make it.
- VirtualBox VDI images (`cdexp/vdi.py`): the VDI header layout as VirtualBox's open-source tree defines it, used
  as a description only; its fixtures are made by `qemu-img`.
- QEMU images (`cdexp/qcow.py`, written from it): QEMU's description of the qcow2 format (`docs/interop/qcow2.txt`
  in QEMU's source); the old AES encryption's key and IV as QEMU's `crypto/block-qcow.c` sets them. Its fixtures
  (`tests/fixtures/make-qcow.sh`, `make-qcow-aes.sh` and the others) are made and read back by QEMU's `qemu-img` and
  `qemu-io` (GPL-2.0), run only to make them.
- Microsoft's [MS-VHDX] Virtual Hard Disk v2 (VHDX) File Format, revision 8.0 (`cdexp/vhdx.py`, written
  from it) and the Virtual Hard Disk Image Format Specification 1.0 (dynamic and differencing VHDs,
  `cdexp/vhd.py`), both published by Microsoft for implementers.
- Apple's UDIF layout (koly trailer, blkx/mish chunk tables) as documented by libyal's libmodi
  ("Mac OS disk image formats") and Apple's `hdiutil(1)`; Apple Data Compression (ADC).
- AFF images (`cdexp/aff.py`, written from these): **Simson Garfinkel**'s description of the format ("AFF: A New
  Format for Storing Hard Drive Images", Communications of the ACM 49(2), 2006) and afflib's documentation of its
  segments. `tests/fixtures/ntfs1-gen0.aff` is Digital Corpora's (NPS's nps-2009-ntfs1 set, made by `aimage`).
- AFF4 images (`cdexp/aff4.py`, written from it): the **AFF4 Standard v1.0** (github.com/aff4/Standard; the AFF4
  project, after **Michael Cohen**, **Simson Garfinkel** and **Bradley Schatz**'s papers), with **pyaff4**
  (Apache-2.0) as a reference only, run in a container to read the reference images and to write the tests'
  containers (`tests/fixtures/make-aff4.py`, and the logical images of `tests/fixtures/make-aff4-logical.py`, whose
  layout, AFF4 Standard v1.1's FileImage, Folder and hash-based maps, was read from pyaff4's writer; and the encrypted
  ones of `tests/fixtures/make-aff4-encrypted.py`, v1.2's EncryptedStream and key bags, likewise); no code is taken
  from it.
- EnCase images (`cdexp/ewf.py`, written from it): **Joachim Metz**'s "Expert Witness Compression Format (EWF)"
  documentation in [libewf](https://github.com/libyal/libewf) (GFDL 1.3). The test images in `tests/fixtures/ewf/`
  were made with libewf's `ewfacquire` and checked with its `ewfverify` (LGPL-3.0), run only to make and check
  fixtures. EWF2 (`cdexp/ewf2.py`, written from it) the same way: Joachim Metz's "Expert Witness Compression Format 2
  (EWF2)" documentation, with libewf experimental 20260924 (built from its signed release tarball, in a container)
  writing the Ex01 fixtures (`tests/fixtures/make-ex01.sh`). L01 (`cdexp/l01.py`, written from the same EWF
  document's ltree section and its file entries category), checked against that libewf's `ewfexport -f files` and
  `ewfinfo -H` on Digital Corpora's L01s, run in the same container. **Rune Nordvik et al.**'s ReFS images (Mendeley Data, doi:10.17632/938fjzx8rc.1, CC BY 4.0), which are
  E01 files, were the reader's check against images made elsewhere; they are not in the repository.
- ECMA-130 (raw CD sectors: sync, header, EDC, P/Q parity); CDEmu libmirage's MDS notes (GPL, consulted only).
- ECMA-119 (ISO 9660), the Joliet specification, IEEE P1282 Rock Ridge / SUSP, ECMA-167 3rd edition and the
  OSTA UDF 2.60 specification (`cdexp/udf.py`, written from these).
- Archives (`cdexp/archive/`, written from these): PKWARE's [.ZIP Application Note](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
  6.3.10 and Info-ZIP's extra field notes; POSIX.1-2001 pax and the GNU tar format documentation (headers
  through Python's `tarfile`); `7zFormat.txt` from Igor Pavlov's LZMA SDK (public domain); Microsoft's
  [\[MS-CAB\]](https://learn.microsoft.com/openspecs/windows_protocols/ms-cab/) and the LZX description in
  [\[MS-PATCH\]](https://learn.microsoft.com/openspecs/windows_protocols/ms-patch/), with the frame and
  alignment rules as **libmspack** (Stuart Caie, LGPL-2.1) implements them (consulted only, no code taken);
  Quantum, which has no published specification, from **Matthew Russotto**'s research as libmspack's `qtmd.c`
  (Stuart Caie, LGPL-2.1) describes and implements it (consulted only, no code taken; `cdexp/archive/cab.py`);
  RARLAB's [RAR 5.0 archive format](https://www.rarlab.com/technote.htm) description and the RAR 4 layout as
  documented with RAR (headers).
- RAR decompression (`cdexp/archive/rardec.py`) is a Python port of **libarchive**'s RAR decoders
  (BSD-2-Clause): the RAR 5 reader by **Grzegorz Antoniak** and the RAR 2.9-4.x reader by **Tim Kientzle** and
  **Andres Mejia**, with their copyright and licence notices kept in the file; and of PPMd variant H as in
  libarchive's `archive_ppmd7.c` by **Igor Pavlov** (public domain), after **Dmitry Shkarin**'s PPMd var.H.
- Floppy containers (`cdexp/floppy.py`, written from these): Dave Dunfield's ImageDisk format description (shipped
  with ImageDisk) and his Teledisk notes; the LZHUF algorithm of **Haruyasu Yoshizaki and Haruhiko Okumura**
  (Teledisk 2.x advanced compression). The test images are written by **libdsk** (John Elliott, LGPL-2.0), run
  only to make fixtures.
- Amiga and Commodore disks (`cdexp/archive/retro.py`) follow the layouts documented in **Laurent Clevy**'s "The ADF
  disk format" FAQ and **Peter Schepers**' D64.TXT; the test images are made by **amitools**' xdftool (Christian
  Vogelgsang, GPL-2.0) and **VICE**'s c1541 (the VICE team, GPL-2.0), run only to make fixtures. Atari ST MSA
  files (`cdexp/floppy.py`) were checked against **Hatari**'s `hmsa` (the Hatari team, GPL-2.0-or-later), which
  also made the `atari.msa` fixture.
- Teledisk 1.x compression (LZW) follows the description in **Dan Gordon**'s
  [retrocompressor](https://github.com/dfgordon/retrocompressor) (MIT); its test files made by Teledisk 1.05 and
  2.15 are kept in `tests/fixtures/floppies/teledisk-real/` with that licence.
- PKWARE strong encryption follows PKWARE's APPNOTE (section 7) and, for the key derivation APPNOTE leaves
  undefined, **Igor Pavlov**'s 7-Zip (`ZipStrong.cpp`, read for the algorithm only) and Microsoft's CryptDeriveKey
  documentation. The SecureZIP test archives come from **Gildas Lormeau**'s [zip.js](https://github.com/gildas-lormeau/zip.js)
  (BSD-3-Clause), kept in `tests/fixtures/archives/securezip/` with its licence.
- RARLAB's **RAR 7.23** (trial version) made the encrypted RAR 5 volume sets and the RAR 7 compression sample in
  [tests/fixtures/archives/rar7/](tests/fixtures/archives/rar7/README.md), from data generated for the purpose;
  its `unrar` is their reference.
- **libarchive**'s test archives (BSD-2-Clause): 42 of them, and three RAR volume sets, are kept, unchanged, in
  [tests/fixtures/archives/libarchive/](tests/fixtures/archives/libarchive/README.md) to test the readers on
  RAR and LZX archives no free tool here can make. **libmspack**'s Quantum test cabinets (Stuart Caie,
  LGPL-2.1) are kept, unchanged, in [tests/fixtures/archives/libmspack/](tests/fixtures/archives/libmspack/README.md)
  with that licence.

- Recycle Bin records (`cdexp/recyclebin.py`): written from the files themselves, Windows XP's `INFO2` (the Hacking
  Case) and the `$I` files of Windows 7 (NGDC usb-0716) and Windows 11 (written for this), decoded by hand and
  checked against the items beside them and the moments of deletion.
- File types (`cdexp/filetype.py`, written from these): Microsoft's [MS-CFB] Compound File Binary format (OLE2 headers,
  FAT, DIFAT and directory entries), PKWARE's ZIP application note, ECMA-376 (Office Open XML package names) and the
  OASIS OpenDocument specification (its `mimetype` member), ISO/IEC 14496-12 (MP4 `ftyp` boxes), and each other
  format's published signature.
- systemd's journal files (`cdexp/systemdjournal.py`, written from it): systemd's
  [Journal File Format](https://systemd.io/JOURNAL_FILE_FORMAT/). Checked against its `journalctl`.
- XFS deleted files (`cdexp/xfsdeleted.py`, written from it): XFS Algorithms & Data Structures (the on-disk inode,
  the inode and free space B+trees, directory data blocks and their free regions). Its test image is made by
  xfsprogs (`mkfs.xfs`, `xfs_bmap`) and deleted from by Linux, in a Debian container
  (`tests/fixtures/make-xfs-deleted.sh`).
- XFS log (`cdexp/xfslog.py`, written from these): the Linux kernel's `xfs_log_format.h` and `xfs_log_recover.c`
  (GPL-2.0; read, not copied) and XFS Algorithms & Data Structures (the log). Checked against `xfs_logprint` from
  xfsprogs, on logs Linux wrote in a Debian container (`tests/fixtures/make-xfs-log.sh`; B+tree extent lists and
  attributes, against `xfs_bmap` and `getfattr` from attr, `tests/fixtures/make-xfs-log-forks.sh`; a version 4 volume and an external log, `tests/fixtures/make-xfs-log-older.sh`, its disk partitioned with sfdisk from util-linux).
- Volume metadata (`cdexp/volmeta.py`, written from these): Microsoft's FAT specification ("FAT: General Overview of
  On-Disk Format" 1.03) and exFAT file system specification; the Linux kernel's ext4 documentation ("Super Block");
  XFS Algorithms & Data Structures; Apple's Technical Note TN1150 (HFS Plus Volume Format) and the Apple File System
  Reference; ECMA-167 with OSTA UDF 2.60, and ECMA-119. Its test volumes are made by Apple's `newfs_msdos`,
  `newfs_exfat`, `newfs_udf` and `hdiutil`, by `mke2fs` from **Theodore Ts'o**'s e2fsprogs (GPL-2.0, as Android's
  platform-tools ship it) and by GNU **xorriso** (Thomas Schmitt, GPL-3.0-or-later), run only to make fixtures; the
  HFS+ and APFS UUIDs were checked against what macOS's `diskutil` reports.
- ReiserFS (`cdexp/reiserfs.py`, written from these): **Florian Buchholz**'s "The structure of the Reiser file
  system" and **Gerson Kurz**'s rfstool notes, with Linux's `fs/reiserfs` headers (GPL-2.0) as reference only.
- F2FS (`cdexp/f2fs.py`, written from these): the Linux kernel's F2FS documentation
  (`Documentation/filesystems/f2fs.rst`) and its on-disk structures (`include/linux/f2fs_fs.h`, GPL-2.0) as
  reference only; no code is taken from either. Its LZO and LZO-RLE decoder is written from the kernel's
  `Documentation/staging/lzo.rst`, and its fscrypt no-key names from `fs/crypto/fname.c` (GPL-2.0, as reference
  only).
- EROFS (`cdexp/erofs.py`, written from these): the Linux kernel's EROFS documentation
  (`Documentation/filesystems/erofs.rst`) and its on-disk structures (`fs/erofs/erofs_fs.h`, GPL-2.0) as reference
  only, and the LZ4 block format's published description (**Yann Collet**); no code is taken from them. LZMA and
  DEFLATE extents are decoded by Python's own `lzma` (liblzma, **Lasse Collin** and others) and `zlib` (**Jean-loup
  Gailly** and **Mark Adler**) modules.
- These readers' test images (`tests/fixtures/make-reiserfs.sh`, `make-f2fs.sh`, `make-erofs.sh`) are made by
  `mkreiserfs` from reiserfsprogs (**Hans Reiser** and Namesys, GPL-2.0), `mkfs.f2fs` from f2fs-tools (**Jaegeuk
  Kim** and Samsung, GPL-2.0) and `mkfs.erofs` from erofs-utils (**Gao Xiang** and others, GPL-2.0; 1.5 and, for
  `make-erofs-newer.sh`, 1.8), then written or read back by the Linux kernel (Debian 12's 6.1 build, and Debian 13's
  6.12 for the newer EROFS images) booted under **QEMU** (GPL-2.0) in a Debian container, all run only to make
  fixtures: none of their code is in Cloud Disk Explorer.
- **Microsoft**: the [VHD format](https://learn.microsoft.com/windows/win32/vstor/about-vhd) (fixed
  VHD footer), the Blob service [Get Page Ranges](https://learn.microsoft.com/rest/api/storageservices/get-page-ranges)
  API, Azure Disk Encryption for [Windows](https://learn.microsoft.com/azure/virtual-machines/windows/disk-encryption-overview)
  and [Linux](https://learn.microsoft.com/azure/virtual-machines/linux/disk-encryption-overview),
  [\[MS-XCA\] Xpress Compression Algorithm](https://learn.microsoft.com/en-us/openspecs/windows_protocols/MS-XCA/a8b7cb0a-92a6-4187-a23b-5e14273b96f8)
  (`cdexp/xpress.py`), the [exFAT specification](https://learn.microsoft.com/windows/win32/fileio/exfat-specification)
  (`cdexp/exfat.py`), the [WOF API](https://learn.microsoft.com/windows/win32/api/wofapi/), and
  [well-known security identifiers](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-identifiers).
- **[wimlib](https://wimlib.net)** by Eric Biggers: its LZX decompressor (`lzx_decompress.c`) and its
  description of the WOF chunk layout are what `cdexp/lzx.py` and `cdexp/wof.py` follow (and its description of
  LZMS what `cdexp/lzms.py` follows), together with
  the system-compression documentation of **[ntfs-3g](https://github.com/tuxera/ntfs-3g)**.
- **[The Sleuth Kit](https://www.sleuthkit.org)**: the [body file](https://wiki.sleuthkit.org/Body-file/)
  format written by `timeline`, for `mactime`.
- **IETF**: [RFC 9562](https://www.rfc-editor.org/rfc/rfc9562) (UUIDs: the time and node in NTFS object
  IDs) and [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339) (timestamps in the GUI API).
- **Windows Storage Spaces** has no public documentation; its on-disk layout was worked out for this
  project ([docs/findings/storage-spaces.md](docs/findings/storage-spaces.md),
  [docs/forensics/storage-spaces-parity.md](docs/forensics/storage-spaces-parity.md)). The parity layout was
  cross-checked against **woffko**'s [ms-storage-spaces-linux-project](https://github.com/woffko/ms-storage-spaces-linux-project)
  format notes (GPL-2.0-or-later; documentation only, no code used), and the reader of the newer write-back cache
  (`SPCACHE`) follows their description of it. The Server 2022 write-back cache's log matches the model of
  Microsoft's patent [US 9,507,733 B2](https://patents.google.com/patent/US9507733B2) (G. Lyakhovitskiy, K. Mehra,
  "Cache destaging for virtual storage devices"); its byte layout is this project's own work.

- ZFS: the on-disk format as **OpenZFS**'s headers and comments lay it out (`vdev_impl.h`, `uberblock_impl.h`,
  `zio_checksum.h`, `nvpair.c`'s XDR encoding, `vdev_raidz.c`'s parity, `zio_crypt.c`'s encryption, CDDL-1.0) and
  Sun Microsystems' "ZFS On-Disk Specification" (2006). No code is taken from them: `cdexp/zfs` is written from
  them and checked against pools OpenZFS made. Its checksums are written from their own specifications: FIPS 180-4
  (SHA-256, SHA-512/256), the BLAKE3 paper and reference implementation (**Jack O'Connor, Jean-Philippe Aumasson,
  Samuel Neves, Zooko Wilcox-O'Hearn**), Skein 1.3 (**Niels Ferguson, Stefan Lucks, Bruce Schneier** and others) and
  Edon-R (**Danilo Gligoroski** and others), as OpenZFS 2.2.2 runs them.
- Post-quantum and integrity: NIST's FIPS 204 (ML-DSA, the seal's and releases' signature) through
  [cryptography](https://cryptography.io); RFC 8032 (Ed25519); RFC 3161 (trusted timestamps) and RFC 5652
  (CMS, the token's signature), read by `cdexp/tsp.py`; RFC 5280 (certificates); RFC 7914 (scrypt). `crypto-inventory`'s classes follow NIST's FIPS 203,
  204 and 205 and NIST IR 8547's transition; the TLS hello reader follows RFC 8446 (TLS 1.3), RFC 8701 (GREASE) and
  IANA's TLS Supported Groups registry for the hybrid groups such as X25519MLKEM768.

### Research, prior art and inspiration

- **ReFS**: **Baptiste Bonnet**'s [forefst](https://github.com/xbqt/forefst) documentation (GPL-3.0-or-later;
  its structure notes are what `cdexp/refs/` was written from, no code taken); **Paul Prade, Tobias Groß and
  Andreas Dewald**, [Forensic Analysis of the Resilient File System (ReFS) Version 3.4](https://doi.org/10.1016/j.fsidi.2020.300915)
  (DFRWS EU 2020); **Rune Nordvik, Henry Georges, Fergus Toolan and Stefan Axelsson**,
  [Reverse engineering of ReFS](https://doi.org/10.1016/j.diin.2019.07.004) (Digital Investigation, 2019);
  **Seonho Lee et al.**, [Forensic analysis of ReFS journaling](https://doi.org/10.1016/j.fsidi.2021.301136)
  (DFRWS APAC 2021); Erik Larsson's [refsprogs](https://github.com/unsound/refsprogs) and Joachim Metz's
  [libfsrefs](https://github.com/libyal/libfsrefs) as references; libfsrefs' ReFS format document (GFDL) named most
  ReFS 1.x structures the 1.x reader (`cdexp/refs/v1.py`) reads. For ReFS 1.x, much was published before us:
  **Willi Ballenthin**'s 2012-2013 notes (the first public 1.x analysis) and sample images, on which the 1.x reader
  was checked against ReFS 1.1; **Paul K. Green**'s 2013 Staffordshire report; **Henry Georges**, *Resilient
  Filesystem* (MSc thesis, NTNU, 2018); and the 1.2 half of Nordvik et al. (2019), which gives the node layout,
  data runs, allocators, the volume information's creation and last-mount times, and deleted-file traces. Also
  Microsoft's [MS-FSA]/[MS-FSCC] notes on ReFS file IDs, Konstantin Germanov's ReFS.bt 010 Editor template, and,
  for the 2014-2015 preview format 2.0, the *Windows ReFS versions* tables (0xbadfca11, XenoPanther) and Didier
  Van Hoye's 2016 post. What each source covers, and what we corrected after reading them:
  [findings/refs-1x-2x-prior-work.md](docs/findings/refs-1x-2x-prior-work.md).

- **[paulmey/inspect-azure-vhd](https://github.com/paulmey/inspect-azure-vhd)** (ext only) and
  **[libguestfs](https://libguestfs.org)** with **[nbdkit](https://gitlab.com/nbdkit/nbdkit)** are the
  prior art we found ([research log §1](docs/research-log.md#1-the-premise)).
- **Michael Galhuber and Robert Luh**, [Time for Truth: Forensic Analysis of NTFS Timestamps](https://doi.org/10.1145/3465481.3470016)
  (ARES 2021) and its supplements: the eight-timestamp pattern notation and the rules of normal
  operations and forgery tools that `stat` and [findings/ntfs-timestamps-on-real-systems.md](docs/findings/ntfs-timestamps-on-real-systems.md)
  build on.
- **Amazon Web Services**, **Google** and the **cloud-init** project: their documentation and the source code of
  [amazon-ssm-agent](https://github.com/aws/amazon-ssm-agent), [guest-agent](https://github.com/GoogleCloudPlatform/guest-agent),
  [google-guest-agent](https://github.com/GoogleCloudPlatform/google-guest-agent), [osconfig](https://github.com/GoogleCloudPlatform/osconfig)
  and their other agents are where the `aws-*` and `gcp-*` artifact paths come from; each is cited in
  [forensics/guest-artifacts.md](docs/forensics/guest-artifacts.md). No code is copied.
- **SEC Consult**, [Pentester's Windows NTFS tricks collection](https://sec-consult.com/blog/detail/pentesters-windows-ntfs-tricks-collection/):
  the NTFS tricks tested in `tests/test_ntfs_tricks.py`.
- **Thakur Ashutosh**, [Mastering NTFS Forensics: A Comprehensive Guide for Practitioners](https://medium.com/@ashutoshthakurofficial/mastering-ntfs-forensics-a-comprehensive-guide-for-practitioners-1236618f0d49)
  (Medium, 2025): reviewed for coverage gaps ([coverage reviews](docs/forensics/coverage-reviews.md)).
- **MFTparser**, [$MFTMirr (MFT Mirror): What It Holds and When NTFS Uses It](https://www.mftparser.com/en/blog/mftmirr)
  (2026): prompted the mirror comparison and the recovery through the mirror (our measurements
  differ on the mirror's size and location; see [the edge-case catalog](docs/forensics/ntfs-edge-cases.md)).
- **Cheong Kai Wee**, [Analysis of hidden data in the NTFS file system](https://www.forensicfocus.com/articles/analysis-of-hidden-data-in-the-ntfs-file-system/)
  (Edith Cowan University, 2006; Forensic Focus): reviewed for coverage gaps ([coverage reviews](docs/forensics/coverage-reviews.md)).
- **[ntfstool](https://github.com/thewhiteninja/ntfstool)** by thewhiteninja (MIT): `journal --rules`
  reads its `usn.analyze` rule format, and its USN and `$LogFile` code was a reference when we checked
  ours ([coverage reviews](docs/forensics/coverage-reviews.md)). No code is copied; the built-in rules are our own.
- **Willi Ballenthin**, [INDXParse](https://github.com/williballenthin/INDXParse) (Apache-2.0): the
  established tool for recovering `$I30` slack entries, which `index-slack` does in its own way.
- **Microsoft**, [USN_RECORD_V2](https://learn.microsoft.com/windows/win32/api/winioctl/ns-winioctl-usn_record_v2),
  [V3](https://learn.microsoft.com/windows/win32/api/winioctl/ns-winioctl-usn_record_v3) and
  [V4](https://learn.microsoft.com/windows/win32/api/winioctl/ns-winioctl-usn_record_v4): the change
  journal records and reason flags `journal` decodes.
- **[Undocumented Functions of NTDLL](http://undocumented.ntinternals.net)**
  ([mirror](https://undocumented-ntinternals.github.io)), documented by Tomasz Nowak, Bo Branten and
  the ReactOS project: the native API calls whose effects `tests/test_ntfs_meta.py` checks.
- **[KAPE](https://github.com/EricZimmerman/KapeFiles)** targets by Eric Zimmerman (Kroll): the model
  for `collect`'s artifact sets. The patterns were written for this project; no target files were copied.
- **Azure Storage Explorer**: the GUI follows its layout and feel. Its source isn't public; no code or
  assets from it are used.
- Public malware research on data hidden in NTFS extended attributes (Regin, ZeroAccess) motivated
  the EA checks.

### Upstream reports

Bugs found while building this were reported as Issues and fixes submitted via PR to the projects we depend on:

| Repo | Issue | PR | Bug | Cross-Check |
|---|---|---|---|---|
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) | [#9](https://github.com/fox-it/dissect.apfs/issues/9) | [#14](https://github.com/fox-it/dissect.apfs/pull/14) | A sparse file's holes read as container block 0 (the superblock) instead of zeros. Fix: an extent at physical block 0 reads as zeros | macOS's own reading of an APFS image `hdiutil` made (the hole reads as zeros there); reproduced on `main` |
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) | [#10](https://github.com/fox-it/dissect.apfs/issues/10) | — | `INode.size` takes the size from a `com.apple.decmpfs` attribute even when the file is not marked `UF_COMPRESSED`, so size and contents disagree | macOS's flags and size (`ls -lO`, `stat`) for a file on an image it wrote; reproduced on `main` |
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) | [#11](https://github.com/fox-it/dissect.apfs/issues/11) | — | Hardening: keybags and extended attributes are read as whole as the image declares | Measured on images macOS 27 wrote (an encrypted volume from `diskutil`; a file with 100,000 attributes) |
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) | [#12](https://github.com/fox-it/dissect.apfs/issues/12) | [#13](https://github.com/fox-it/dissect.apfs/pull/13) | `BTree._node_search` raises `UnboundLocalError` on a node with no keys (an empty tree's root). Fix: such a node finds nothing | The code path, with a unit test; security review in [`docs/upstream/security-reviews/`](docs/upstream/security-reviews/) |
| [dissect.cstruct](https://github.com/fox-it/dissect.cstruct) | [#173](https://github.com/fox-it/dissect.cstruct/issues/173) | — | A `wchar` string holding a lone UTF-16 surrogate raises `UnicodeDecodeError`, so an NTFS record whose name holds one cannot be read at all | NTFS names as Windows stores them (it does not check surrogate pairs); a test volume (`tests/fixtures/make-emoji.sh`); reproduced on `main` **Fixed upstream** by [#178](https://github.com/fox-it/dissect.cstruct/pull/178) (merged 2026-11-04; not released after 4.7): main reads the name, checked 2026-11-22; `names.patch_wchar` stays until a release has it |
| [dissect.evidence](https://github.com/fox-it/dissect.evidence) | [#62](https://github.com/fox-it/dissect.evidence/issues/62) | — | AD1: an empty file cannot be read (no chunk table; offset 0 is parsed as one) | Images FTK Imager 3.1.1.8, 4.2.2.0 and 8.3.0.27 made of a folder of known files, and the MD5 and SHA-1 they record |
| [dissect.evidence](https://github.com/fox-it/dissect.evidence) | [#63](https://github.com/fox-it/dissect.evidence/issues/63) | [#64](https://github.com/fox-it/dissect.evidence/pull/64) | EWF: a stored chunk's Adler-32 is cut off unread, so a damaged chunk returns changed bytes with no error; chunks inflate with no limit | Images libewf's `ewfacquire` wrote, with the Adler-32 it stores after each chunk; reproduced on `main` after the EWF rewrite |
| [dissect.fat](https://github.com/fox-it/dissect.fat) | [#44](https://github.com/fox-it/dissect.fat/issues/44) | — | 8.3 names ignore the `DIR_NTRes` lower-case bits: `agent.log` lists as `AGENT.LOG` | How Windows, macOS and Linux show such names; images macOS wrote; reproduced on `main` |
| [dissect.fve](https://github.com/fox-it/dissect.fve) | [#30](https://github.com/fox-it/dissect.fve/issues/30) | — | BitLocker Encrypt-On-Write: some sectors get the wrong condition (encrypted or plaintext), so plaintext is decrypted or ciphertext is not (`_iter_bitmap`, `_iter_run_state`) | The OS disk of an Azure VM (Windows Server 2022) with Azure Disk Encryption: EOW with 2 MiB chunks |
| [dissect.ntfs](https://github.com/fox-it/dissect.ntfs) | [#59](https://github.com/fox-it/dissect.ntfs/issues/59) (evidence added) | — | `ValidDataLength` is not used, so bytes past a file's valid data length read as stale data instead of zeros | The issue (filed by another contributor) cites **Joachim Metz**'s [libfsntfs NTFS documentation](https://github.com/libyal/libfsntfs); our evidence added real volumes where it matters |
| [dissect.ntfs](https://github.com/fox-it/dissect.ntfs) | [#60](https://github.com/fox-it/dissect.ntfs/issues/60) | — | A resident attribute in the last 72 bytes of an MFT record is not found | A volume ntfs-3g wrote (a file with 1,101 hard links, its `$DATA` at offset 960 of the record) |
| [dissect.target](https://github.com/fox-it/dissect.target) | [#1944](https://github.com/fox-it/dissect.target/issues/1944) | — | Prefetch: run count and last run time read from the wrong offsets (Windows XP's in 1601; Windows 10's run count); version 26 not mapped | **Joachim Metz**'s [libscca](https://github.com/libyal/libscca) documentation; the CFReDS Hacking Case (81 of 81 XP files) and the Africa DFIR 2021 Windows 10 image |
| [dissect.util](https://github.com/fox-it/dissect.util) | [#144](https://github.com/fox-it/dissect.util/issues/144) | — | `lzxpress_huffman.decompress` does not decode the last symbols, so the output is short with no error | Files Windows Server 2022 compressed with WOF (Windows Overlay Filter) on an Azure VM, against the original files' SHA-256 **Fixed upstream** by [#154](https://github.com/fox-it/dissect.util/pull/154) (merged 2026-10-28; not released after 3.24): main decodes the chunk in full, with or without the size, checked 2026-11-22 (input cut short raises `TypeError`, not `EOFError`); `xpress.py` stays until a release has it |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#67](https://github.com/fox-it/dissect.volume/issues/67) | — | VSS: `Store.previous_bitmap` reads offset 0 when a store has no previous bitmap, so the first shadow copy cannot be read | A data disk of an Azure VM (Windows Server 2022): 21 files unchanged since the shadow copy, read through it, against the live volume's |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#68](https://github.com/fox-it/dissect.volume/issues/68) | — | VSS: `BlockList` stops at the first empty entry, so a shadow copy shows current data for most changed blocks | **Joachim Metz**'s [libvshadow](https://github.com/libyal/libvshadow) 20260714 (LGPL-3.0) and its VSS format documentation, a reference reader in testing only: with #68 to #70 fixed, 2,280 blocks from all 18 shadow copies of the NPS 2011 Drug Traffic image were identical |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#69](https://github.com/fox-it/dissect.volume/issues/69) | — | VSS: the bitmap test in `Store.read_block` is inverted, so blocks in use read as zeros | As #68 |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#70](https://github.com/fox-it/dissect.volume/issues/70) | — | VSS: `BlockMap.add` puts a descriptor that a forwarder points to under the wrong block | As #68 |
| [dissect.xfs](https://github.com/fox-it/dissect.xfs) | [#55](https://github.com/fox-it/dissect.xfs/issues/55) | — | Unwritten extents (`fallocate`) give stale disk data, not zeros (`INode.dataruns`) | Linux's own reading of the files (their hashes after `fallocate`) |
| [dissect.xfs](https://github.com/fox-it/dissect.xfs) | [#56](https://github.com/fox-it/dissect.xfs/issues/56) | [#57](https://github.com/fox-it/dissect.xfs/pull/57) | Directory blocks larger than file system blocks (`mkfs.xfs -n size=16384`, Amazon Linux 2023) list empty or lose names | Images `mkfs.xfs` (xfsprogs) made; an Amazon Linux 2023 root disk: 22,042 entries through dissect alone, 50,977 read at the real directory block size; reproduced on `main` |
| [libfshfs](https://github.com/libyal/libfshfs) | [#16](https://github.com/libyal/libfshfs/issues/16) | — | A resource fork past its eighth extent reads the data fork's bytes from there on | macOS 27's own HFS+ driver, through `..namedfork/rsrc`, on an image it wrote |
| [libfshfs](https://github.com/libyal/libfshfs) | [#17](https://github.com/libyal/libfshfs/issues/17) | — | A `com.apple.decmpfs` attribute is treated as compression without the `UF_COMPRESSED` flag: an empty file reads as the attribute's payload, a normal one cannot be read | macOS 27's flags, sizes and contents for the same files |
| [ntfstool](https://github.com/thewhiteninja/ntfstool) | [#37](https://github.com/thewhiteninja/ntfstool/issues/37) | — | `usn.analyze` rules match file names case-sensitively, so the default mimikatz rule misses Windows' Prefetch file (`MIMIKATZ.EXE-....pf`) | Windows' Prefetch file names; the source on `master` |
| [regipy](https://github.com/mkorman90/regipy) | [#355](https://github.com/mkorman90/regipy/issues/355) | — | Recovery: a DIRT (old format) log is read from offset 1024 and applied to a clean hive, which corrupts it | **Maxim Suhanov**'s [Windows registry file format specification](https://github.com/msuhanov/regf); the NPS 2011 Drug Traffic SYSTEM hive and the CFReDS Hacking Case |
| [regipy](https://github.com/mkorman90/regipy) | [#356](https://github.com/mkorman90/regipy/issues/356) | — | Recovery: HvLE entries that do not continue the hive's sequence are applied after a warning, rolling the hive back | The Magnet Virtual Summit 2023 image's SYSTEM hive: every key's newest last-write time in the hive and in its logs |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#73](https://github.com/fox-it/dissect.volume/issues/73) | — | An Apple partition map is read in 512-byte blocks whatever its driver descriptor gives: on 4096-byte blocks (an iPod) the HFS+ volume is lost | `cdexp/partfix.py` (NPS 2009 iPod160) |
| [dissect.regf](https://github.com/fox-it/dissect.regf) | [#42](https://github.com/fox-it/dissect.regf/issues/42) | — | A listed subkey cannot be opened by name: `hashname` upper-cases with `str.upper()` (`ß` to `SS`), so a key named `Straße` in an `lh` list is not found; a wrong `lf` hint or `lh` hash hides the key from lookups; `li` lists compare case-sensitively. Fix staged for the hash: each character upper-cased on its own | Windows 11 (build 26200): a hive it wrote (the hash it stored for `Straße` is that of `STRAßE`), and `reg query` opening a key whose `lf` hint was changed; reproduced on `main` |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#74](https://github.com/fox-it/dissect.volume/issues/74) | [#104](https://github.com/fox-it/dissect.volume/pull/104) | GPT entry count and size used as given: size 0 with a count of 2^32-1 reads one entry four billion times | `cdexp/partfix.py` |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#75](https://github.com/fox-it/dissect.volume/issues/75) | [#105](https://github.com/fox-it/dissect.volume/pull/105) | An extended partition chain that loops recurses until `RecursionError`; an empty link (HTC phones) does the same, losing the disk | `cdexp/partfix.py`; `tests/test_secreview_containers.py` |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#76](https://github.com/fox-it/dissect.volume/issues/76) | [#106](https://github.com/fox-it/dissect.volume/pull/106) | A VSS block chain whose `next_offset` loops is read forever | `cdexp/vssfix.py` |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | [#77](https://github.com/fox-it/dissect.volume/issues/77) | [#107](https://github.com/fox-it/dissect.volume/pull/107) | VSS range lists: a full 16 KiB block raises `EOFError` and every entry after the first block is read 8 bytes out of step (the blocks are joined, but 677 entries leave 8 bytes over); reading stops at the first empty entry | Not used by cdexp (nothing reads `Store.range_list`) |
| [dissect.fat](https://github.com/fox-it/dissect.fat) | [#45](https://github.com/fox-it/dissect.fat/issues/45) | [#53](https://github.com/fox-it/dissect.fat/pull/53) | A cluster chain that loops is followed forever | `cdexp/fatfix.py` |
| [dissect.fat](https://github.com/fox-it/dissect.fat) | [#46](https://github.com/fox-it/dissect.fat/issues/46) | [#53](https://github.com/fox-it/dissect.fat/pull/53) | exFAT: a cluster chain that loops is followed forever; free and bad entries followed as clusters (directory recursion still has no cycle guard: not drafted) | cdexp reads exFAT with its own reader (`cdexp/exfat.py`) |
| [dissect.fat](https://github.com/fox-it/dissect.fat) | [#47](https://github.com/fox-it/dissect.fat/issues/47) | — | exFAT: a directory entry pointing back at the root or an ancestor (or at cluster 0, read from before the cluster heap) recurses until `RecursionError`, and the volume cannot be opened | `cdexp/index.py` `_build_exfat` (the `seen` set), `exfatcheck` |
| [dissect.extfs](https://github.com/fox-it/dissect.extfs) | [#54](https://github.com/fox-it/dissect.extfs/issues/54) | [#62](https://github.com/fox-it/dissect.extfs/pull/62) | ext4 extent trees walked with no depth, entry count or loop checks (157 M extents from three blocks) | `cdexp/extfix.py` |
| [dissect.extfs](https://github.com/fox-it/dissect.extfs) | [#55](https://github.com/fox-it/dissect.extfs/issues/55) | — | ext2/3 block maps: a file ending in a hole reads its last blocks from block 0 of the volume (the superblock on 4 KiB blocks); one list item per block of the declared size | `cdexp/extfix.py` (reads them right); a Linux-made image |
| [dissect.xfs](https://github.com/fox-it/dissect.xfs) | [#58](https://github.com/fox-it/dissect.xfs/issues/58) | [#65](https://github.com/fox-it/dissect.xfs/pull/65) | B+tree walkers follow pointers with no level, record count or loop checks | `cdexp/xfsfix.py` |
| [dissect.cstruct](https://github.com/fox-it/dissect.cstruct) | [#174](https://github.com/fox-it/dissect.cstruct/issues/174) | — | A fixed `wchar[N]` holding a character outside the BMP (a surrogate pair) is written back one UTF-16 unit too long, so a rebuilt structure grows and its later fields move | Not used by cdexp (it does not write structures) **Fixed upstream** by [#178](https://github.com/fox-it/dissect.cstruct/pull/178) (merged 2026-11-04; not released after 4.7): main writes a `wchar[4]` holding a surrogate pair back in 8 bytes, checked 2026-11-22; our staged fix is not needed |
| [dissect.target](https://github.com/fox-it/dissect.target) | [#1950](https://github.com/fox-it/dissect.target/issues/1950) | — | Prefetch version 26 (Windows 8 and 8.1) raises `NotImplementedError`: the version is missing from `prefetch_version_structs` though its layout is there | `cdexp/prefetch.py` reads version 26 |

Registry hives are read with **[dissect.regf](https://github.com/fox-it/dissect.regf)** (Fox-IT, AGPL-3.0); their
transaction-log formats follow **Maxim Suhanov**'s
[Windows registry file format specification](https://github.com/msuhanov/regf); and
**[regipy](https://github.com/mkorman90/regipy)** by Martin Korman (MIT) is the independent reader the registry tests
check against, its SAM parser included (it is not used at run time).

### Forensic test images: NIST CFReDS and the dataset authors

Cloud Disk Explorer was tested against real forensic evidence, read over HTTPS straight from where it is
published, thanks to the people who build, curate and share it. Thank you.

- The **National Institute of Standards and Technology (NIST)** and its
  [Computer Forensic Reference Data Sets (CFReDS)](https://cfreds.nist.gov) project, which catalogues hundreds of
  reference images and evidence packets for the forensics community, publishes its catalogue through an open API,
  and hosts many of the images itself ([cfreds-archive.nist.gov](https://cfreds-archive.nist.gov)). The catalogue
  records we used were entered by **Divya Koya** and **Curtis Mutter**.
- The **IEEE Registration Authority**, whose [registry of MAC address prefixes](https://regauth.standards.ieee.org)
  (OUI, MA-M, MA-S) names each address's vendor in `network`; cdexp reads it, or Wireshark's or nmap's copy of it,
  where one is installed, and ships none.
- **NIST's [National Software Reference Library](https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl)
  (NSRL)**, whose Reference Data Set (RDS) of known software's file hashes is what `hashset` sets aside as
  known-good. cdexp reads NIST's RDS version 3 databases in place and imports them into PostgreSQL; it was checked
  against two of the RDS 2026.03.1 sets, each verified against the hashes NIST publishes with it: iOS Minimal (on
  macOS) and Modern Minimal (on Windows ARM64).
  The sets are NIST's and are not distributed with cdexp.
- **[Digital Corpora](https://digitalcorpora.org)**, founded by **Simson Garfinkel**, and the **Naval Postgraduate
  School (NPS)**, whose realistic scenarios and drive images (hosted by Digital Corpora) are most of the images
  below. As Digital Corpora asks of those who use its data, we cite: Simson Garfinkel, Paul Farrell, Vassil Roussev
  and George Dinolt, "Bringing science to digital forensics with standardized forensic corpora", *Digital
  Investigation* 6 (2009), S2-S11, proceedings of DFRWS 2009, Montreal,
  [doi:10.1016/j.diin.2009.06.016](https://doi.org/10.1016/j.diin.2009.06.016).
- The authors of each dataset, as the CFReDS catalogue names them:

| Dataset (CFReDS title) | Author | What it taught Cloud Disk Explorer |
|---|---|---|
| Hacking Case | NIST | The cdexp MCP server's agents answered the case's questions from it, and showed that time zones, the registry, accounts and network settings were missing; its XP Recycle Bin `INFO2` is a test fixture of the `recycle-bin` parser; its Forté Agent Data folder is what `forte-agent`'s reading of Agent's undocumented files was worked out from, checked against NIST's answer for the subscribed newsgroups |
| Data Leakage Case | NIST | A file named `#` inside a 7z (`inner:`), and a USB drive repartitioned and reformatted over three FAT32 generations; its rm#2 stick's orphaned FAT tree (`fat-orphans`) and its rm#3 disc's earlier UDF directory versions (`udf-history`), the same files on both. `tests/fixtures/udf-history-rm3.img.gz` is the rm#3 disc reduced to its UDF descriptors and one file's data. Its PC's event logs, live and in a shadow copy, checked `evtx --ranges` against a full read (by the cdexp MCP server); its change journal showed a burn's staging hard links (one name recycled, the other wiped: `journal`'s `deleted_as`), and its programs `launched` |
| String Search, V1.1 | NIST | Raw images, read as published |
| Mobile Device Images | NIST | Android chip-offs: phone time zones, and an HTC partition chain, a ZTE GPT and an F2FS userdata that Cloud Disk Explorer misread or could not name |
| DCFL; Basic Mac Image; Russian Tea Room; ASB Image, DD, E01 | NIST | In the test pass (raw, E01 and split images) |
| NPS 2008 iPod0; NPS 2009 iPod160 | Digital Corpora | Apple partition maps with 4,096-byte blocks, an MBR on 4,096-byte sectors that was read as an empty FAT volume, and a TrueCrypt container (backlogged); its AFF copy (`ipod_classic_160gb_reboot1.aff`) opens since 2026-10-23: 60.9 GiB acquired, 163,840 bad sectors, no stored hashes |
| NPS 2011 Drug Traffic Scenario | Digital Corpora | Eighteen shadow copies that exposed three bugs in dissect's VSS reader (reported upstream) |
| 2012 National Gallery DC Scenario | Digital Corpora | 57 images of phones, tablets, an exFAT drive and a home PC over two weeks, with the iPhone's and the tablet's time zones; two corrupt tablet images (as the scenario's own FTK Imager reports say), EnCase `.L01` files of the iPhone, the reference for the L01 reader (`tests/fixtures/get-l01-ngdc.sh` fetches
them into `.cache`; the test skips without them); Android tablet volumes still to be understood; the exFAT drive's Windows 7 `$I` Recycle Bin files are test fixtures of the `recycle-bin` parser |
| NPS 2008 Seed 1 | Digital Corpora | A partition wiped with Gutmann patterns, interrupted part way; the AFF copy is not read yet |
| 2019 Tuck Scenario | Digital Corpora | A macOS APFS system, read as the Mac boots it |
| NPS 2009 Casper RW; NPS 2010 Emails; NPS 2013 Canon1; NPS 2011 Weapon Deletion, Weapons 2 and Control Scenarios | Digital Corpora | Read as published |
| NPS 2009 Domexusers | Digital Corpora | In the test pass |
| Android 14 Image (a Pixel 7a) | **Josh Hickman** ([The Binary Hick](https://thebinaryhick.blog)), hosted by Digital Corpora | The first real Android Binary XML files `cdexp/abx.py` was checked on: `settings_global.xml`, `settings_secure.xml`, `settings_system.xml` and `packages.xml` of its Cellebrite UFED extraction (369 packages), each read whole; `tests/fixtures/android14-pixel7a-settings_global.xml` is that `settings_global.xml`, one file of the image |
| NPS 2009 HFS Journal Test | Simson Garfinkel | DMG images with HFS+, read as published |
| Media Samples 10 (Video) | Arizona State University | In the test pass |
| Magnet Virtual Summit 2023 | Magnet Forensics | A Windows 10 registry: transaction logs older than the hive (regipy#356), a Microsoft account in the SAM, and the network a laptop last joined |

Other public datasets used:

| Dataset | Author | What it taught Cloud Disk Explorer |
|---|---|---|
| [Case #1: Webserver](https://archive.org/details/case1-webserver), OSDFCon 2019 Linux Forensics workshop | Ali Hadi | ext4 on LVM with a journal not yet replayed: `ext-deleted` and `ext-journal` bring back the names the attacker deleted (the overlayfs exploit, `.passwd.swp`) |
| Graphic file carving test images (CFReDS' File Carving Test Reports: eight raw images of 50 pictures, with their layout logs) | NIST CFTT | `cdexp carve` (PhotoRec) checked on all eight against NIST CFTT's published PhotoRec 7.0-WIP results: the contiguous images 47 of 47 complete, as published; nothing off sector boundaries, as published; no false positive in any. Not copied here (2.4 GB): the tests read them from a folder named in `CDEXP_CARVING_IMAGES` |
| [AFF4 Canonical Reference Images](https://github.com/aff4/ReferenceImages) | the AFF4 project; made with **Evimetry** (Bradley Schatz) | A linear, an allocated-only, an all-hashes, a read-error, a striped and a 9-exabyte sparse image: the AFF4 reader matches pyaff4 on all of them, and the README's place for the sparse image's filesystem is not where its map puts it. Not copied here: the repository names no licence; the tests read them from a folder named in `CDEXP_AFF4_REFERENCE` |
| [Prefetch test files](https://github.com/EricZimmerman/Prefetch/tree/master/Prefetch.Test/TestFiles) (MIT) | Eric Zimmerman | Windows 8 (version 26) Prefetch files, with his parser's expected values: the test for the dissect.target fix staged for version 26 (one file, credited in that test) |
| [Africa DFIR CTF 2021, week 1](https://archive.org/details/africa-dfirctf-2021-WK01) (CC BY-NC-ND 4.0) | DFIR.Science | A Windows 10 desktop in a 15-segment E01 on the Internet Archive; the cdexp MCP server's agents test against it, and its timeouts showed a failed read taken for "not this format"; its Defender/Operational log checked `evtx`'s Defender decoding (a CoinHive detection and quarantine, tamper protection turned off) |

No CFReDS or Digital Corpora image is copied into this repository; the tests that use them read them from their
publishers' servers. Where a fixture holds part of one (rm#3's UDF descriptors, the Android 14 image's
`settings_global.xml`), its row above says which part. Findings about the images themselves are in [docs/research-log.md](docs/research-log.md).

### Test data and documentation tools

- The test images in `tests/fixtures` were built in [Debian](https://hub.docker.com/_/debian)
  containers with [ntfs-3g](https://github.com/tuxera/ntfs-3g), [e2fsprogs](https://e2fsprogs.sourceforge.net),
  [xfsprogs](https://git.kernel.org/pub/scm/fs/xfs/xfsprogs-dev.git), [exfatprogs](https://github.com/exfatprogs/exfatprogs),
  [cryptsetup](https://gitlab.com/cryptsetup/cryptsetup), [util-linux](https://github.com/util-linux/util-linux)
  and [attr](https://savannah.nongnu.org/projects/attr). The FAT floppy and Atari ST fixtures were made with
  [dosfstools](https://github.com/dosfstools/dosfstools) and [mtools](https://www.gnu.org/software/mtools/)
  (both GPL-3.0-or-later; Debian and Ubuntu containers), used only to make fixtures. The scripts are next to
  the images. The ZFS pools (`tests/fixtures/zfs`) were made by OpenZFS 2.2.2 (`zfsutils-linux`, CDDL-1.0) on
  [Ubuntu](https://ubuntu.com) 24.04 in a VM, used only to make fixtures. The RFC 3161 timestamps and the TLS hellos
  (`tests/fixtures/tsa`, `tls-hellos.json`) were made by [OpenSSL](https://www.openssl.org) 3 (`openssl ts`,
  `s_client` and `s_server`; Apache-2.0), used only to make fixtures. The RAR 2.0 archive (`archives/rar20`) was made by [RARLAB](https://www.rarlab.com)'s RAR 2.50 for DOS
  (**Eugene Roshal**; shareware, run on its test period, the owner holding a RAR licence) under
  [DOSBox-X](https://dosbox-x.com) (GPL-2.0-or-later), used only to make the fixture. The Btrfs images are made offline by `mkfs.btrfs --rootdir` (btrfs-progs; **Chris Mason** and others), with
  `--compress` and `--subvol`, in a Debian container; the SquashFS images by `mksquashfs` (squashfs-tools; **Phillip Lougher**, GPL-2.0); the UFS/FFS images by `makefs` (NetBSD's portable makefs, as Debian packages it), offline from a directory tree;
  the JFFS2 images by `mkfs.jffs2` ([mtd-utils](http://www.linux-mtd.infradead.org/); **David Woodhouse** and
  others, GPL-2.0) and the CramFS images by `mkfs.cramfs` ([util-linux](https://github.com/util-linux/util-linux);
  GPL-2.0), in a Debian container; the JFFS2 that Linux wrote and used (`jffs2-kernel.img.xz`) by the Linux kernel
  itself (Alpine Linux's linux-lts package, GPL-2.0), as are the one it deleted files on (`jffs2-deleted.img.xz`) the one it partly erased a deleted file on (`jffs2-gc.img.xz`), the one it wrote on simulated NAND (`jffs2-nand.img.xz`: [Ubuntu](https://ubuntu.com/) 24.04's kernel with nandsim, dumped by `nanddump` from [mtd-utils](http://www.linux-mtd.infradead.org/), GPL-2.0), and the one it set extended attributes on (`jffs2-xattr.img.xz`, with getfattr and setfattr from [attr](https://savannah.nongnu.org/projects/attr), GPL-2.0), in [QEMU](https://www.qemu.org/) (GPL-2.0), with
  [BusyBox](https://busybox.net/) (GPL-2.0) as its userland, in an Alpine container. The JFFS2 and CramFS readers (`cdexp/jffs2.py`, `cdexp/cramfs.py`) are written
  from the Linux kernel's `include/uapi/linux/jffs2.h`, `cramfs_fs.h` and `fs/jffs2`, `fs/cramfs` (GPL-2.0; read,
  not copied).
- The video fixtures (`tests/fixtures/mp4meta-*`) are made by [FFmpeg](https://ffmpeg.org/) (its `testsrc`
  pattern; LGPL-2.1-or-later, the build used GPL-enabled), and ffprobe's reading of them is what the tests check
  `cdexp/mp4meta.py` against. That reader is written from ISO/IEC 14496-12 (the ISO base media file format), Apple's
  QuickTime File Format documentation (user data, and the `keys` and `ilst` metadata), and 3GPP TS 26.244 (the
  `loci` box).
- The QNX test images (`tests/fixtures/qnx4.bin.gz`, `qnx6-le.bin.gz`, `qnx6-be.bin.gz`) are Fox-IT's own, from
  [dissect.qnxfs](https://github.com/fox-it/dissect.qnxfs) (AGPL-3.0): QNX file systems are made by QNX's own
  tools, with no common open one. Where they come from, at which commit, and their hashes:
  `tests/fixtures/qnx-SOURCE.txt`.
- The VMFS test images (`tests/fixtures/vmfs5.bin.gz`, `vmfs6.bin.gz`) are Fox-IT's own, from
  [dissect.vmfs](https://github.com/fox-it/dissect.vmfs) (AGPL-3.0): VMFS is proprietary and cannot be made without
  an ESXi host, so these small datastores are reused to test cdexp's integration of that reader, with thanks. See
  `tests/fixtures/vmfs-SOURCE.txt`.
- The LVM and MD RAID test images (`tests/fixtures/lvm*.bin.gz`, `tests/fixtures/md/*.bin.gz`) are likewise Fox-IT's
  own, from [dissect.volume](https://github.com/fox-it/dissect.volume) (AGPL-3.0): device-mapper and md need a real
  kernel to build offline, so these are reused to test cdexp's LVM and MD assembly, with thanks. See
  `tests/fixtures/lvm-SOURCE.txt` and `tests/fixtures/md/SOURCE.txt`.
- The Windows dynamic disk test images (`tests/fixtures/ldm/ldm-data.tar.xz`) are **Matthew Booth**'s, made with
  Windows Server 2003 R2 and 2008 R2 for [libldm](https://github.com/mdbooth/libldm) (Copyright 2012 Red Hat Inc.,
  GPL-3.0): Windows 11 no longer makes dynamic disks, and RAID-5 volumes always needed Windows Server, so these are
  reused to test cdexp's LDM reader, with thanks. See `tests/fixtures/ldm/SOURCE.txt`.
- Real-disk tests and benchmarks used Azure VMs from the Windows Server 2016, 2019, 2022 and 2025, Ubuntu
  20.04 and 22.04, and Red Hat Enterprise Linux 9 marketplace images, and a Windows Server 2012 R2 guest
  under Hyper-V on an Azure VM (no 2012 R2 cloud image remains). Windows' own tools (`compact`, `fsutil`,
  `cipher`, `vssadmin`, `Get-FileHash`) produced the ground truth (`tests/azure`). No operating-system disk
  images are distributed. The fixtures that Windows made hold only small test volumes with synthetic files
  written by the scripts in `tests/azure`: NTFS volumes (`history.vhd.gz`, `timecheck.vhd.gz`), ReFS volumes
  from Windows Server 2012 R2, 2019, 2022 and 2025 (`refs-*.vhd.xz`) and a Dev Drive
  (`refs-devdrive.vhdx.xz`), VHDX files and a Storage Spaces mirror from Windows Server 2022, and, in
  `tests/fixtures/wof`, two small WOF streams of synthetic text that Windows compressed.
- `tests/fixtures/webcache-dissect.dat.xz` is `WebCacheV01.dat` from the tests of
  [dissect.target](https://github.com/fox-it/dissect.target) (Fox-IT, AGPL-3.0): Internet Explorer 11's WebCache from
  a Windows 10 test machine, recompressed with xz.
- `tests/fixtures/evtx-dissect-testlogx.evtx` is `TestLogX.evtx` from the tests of
  [dissect.eventlog](https://github.com/fox-it/dissect.eventlog) (Fox-IT, AGPL-3.0): five events Windows wrote
  to a log of their own with `Write-EventLog`, as its test file records.
- The screenshots in `docs/screenshots` were captured with [Puppeteer](https://pptr.dev) and headless
  Google Chrome.

### Independence and trademarks

Cloud Disk Explorer is an independent open-source project. It is **not affiliated with, endorsed by,
sponsored by or supported by Microsoft, Amazon or Google**. It uses their public APIs, SDKs, command-line
tools and documentation only as any of their customers may, to read disks in cloud accounts that its user
is authorized to access: the Azure CLI and Azure Storage REST API, the AWS SDK for Python (Boto3), the
Amazon EBS direct APIs and AWS CLI sign-in, and the Google Cloud CLI and Compute Engine. It is likewise
independent of Fox-IT, whose dissect libraries it runs on, and of every other project it credits.

Microsoft, Azure, Windows, BitLocker and Fluent are trademarks of the Microsoft group of companies.
Amazon Web Services, AWS and Amazon EBS are trademarks of Amazon.com, Inc. or its affiliates. Google
Cloud and Compute Engine are trademarks of Google LLC. Other names belong to their owners.

The same statement is shown by `cdexp about` and in the GUI's **About** box (`cdexp/about.py`).

## Accessibility

[ACCESSIBILITY.md](ACCESSIBILITY.md) says what has been checked, what does not work yet, and how to report a barrier.

## License

AGPL-3.0-or-later; see [LICENSE](LICENSE). The dissect libraries it builds on are AGPL-3.0 as well.
Bundled GUI components keep their own licenses ([THIRD_PARTY_NOTICES.txt](cdexp/gui/static/THIRD_PARTY_NOTICES.txt)).
