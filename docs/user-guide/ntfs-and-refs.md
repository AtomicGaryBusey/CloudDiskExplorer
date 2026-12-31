# NTFS and ReFS

This page tells you what Cloud Disk Explorer shows on Windows volumes that other tools can hide or read incorrectly.
[NTFS edge cases](../forensics/ntfs-edge-cases.md) lists the unusual cases.

## Files on NTFS

| Item | What cdexp does |
|---|---|
| Files with WOF or CompactOS compression | It decompresses them (XPRESS and LZX). Other tools can give you zeros and no error |
| Symbolic links, junctions, Interix and WSL links | It shows them with their targets. It never follows them |
| Streams and raw attributes | It reads `file::$DATA`, `file:stream:$DATA`, and attributes such as `dir:$I30:$INDEX_ALLOCATION` |
| Volume Shadow Copies | They are volumes: `1@vss1`, and so on, with earlier versions of files and deleted files |
| Deduplicated files | It builds them again from the chunk store, and compares each chunk with its SHA-512 digest |

For a deduplicated file that changed after its optimization, cdexp can also read the earlier version from the chunk store:
use `cat --before-recall`. In an export, this version has the name `NAME[before-recall]`.

cdexp also shows data that Windows Explorer does not show:

- extended attributes, decoded. Find them with `find --with unusual-ea`. An export gives them the name `NAME[$EA]`
- object IDs and birth IDs, owners, 8.3 names that a person set, and TxF markers
- file slack (`cat --slack`). Read [Slack, free space, and carving](slack-and-free-space.md).

In the graphical interface, the **Properties** pane has the button **Download before recall** for such a file. Read
[Downloading a file](gui.md#downloading-a-file).

## Times, and signs of changed times

- cdexp shows all eight NTFS times, to 100 ns. It marks a time that has only full seconds or milliseconds, and shows its
  pattern.
- `find --with truncated-times` finds such times. The `SetFileTime` function of Windows can cause them (timestomping).
- `check-times` compares the times with `$I30`, the change journal and `$LogFile`. Thus, it can find a direct change to
  the MFT, for example by SetMace.

**On APFS,** `check-times` is also useful. APFS records the time when each name was added to its folder, and no API can set
that time. A creation date that `touch -t` changed is earlier than it. This is not proof: installers and archives also
keep old times. `check-times` also lists times whose sequence is not possible.

## The transaction log

`logfile` lists the `$LogFile` of NTFS (LFS 1.1 and 2.0). For each operation, it shows the MFT record that changed, and
the names, times and attributes that Windows wrote. It also shows the path of the file as the log gives it. If a person copied the volume
while it was in use, `logfile` also reads the newest records from the fast pages of the log.

## ReFS

| | ReFS 3.4 to 3.14 | ReFS 1.2 |
|---|---|---|
| Windows version | Windows Server 2019, 2022 and 2025 | Windows Server 2012 R2, Windows 8.1 |
| Files, folders, named streams, links, sparse files, times, IDs | Yes, also files with cloned blocks | Yes |
| Deleted files (`index-slack --old-pages`) | Yes | Yes |
| Change journal (`journal`) | Yes | Yes |
| Metadata log (`mlog`) | Yes | ReFS 1.x does not have this log. Use `journal` |

cdexp gets deleted files from the slack of the nodes and from old copy-on-write pages. It reads ReFS with its own reader. For more data, read the [design notes](../design/refs-plan.md).

In the graphical interface, the metadata log is in the **Analyze** menu: **Metadata log…**. Read
[Analyzing a volume](gui.md#analyzing-a-volume).
