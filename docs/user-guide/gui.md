# Cloud Disk Explorer GUI

`cdexp gui` starts a local web app for browsing disks. It looks like a desktop storage explorer: a
tree of disks, volumes and folders on the left, a tabbed file grid in the middle, a Properties pane
on the right and an Activities pane at the bottom.

The GUI uses the same saved disks, keys, caches and indexes as the command line. Anything you add,
unlock or index in one is available in the other. See [cli.md](cli.md) for the command line, and
[../reference/gui-api.md](../reference/gui-api.md) for the HTTP API behind the GUI.

- [Starting the GUI](#starting-the-gui)
- [Layout](#layout)
- [Adding a disk](#adding-a-disk)
- [Building an index](#building-an-index)
- [Browsing](#browsing)
- [Deleted files](#deleted-files)
- [Viewing a file](#viewing-a-file)
- [Opening an archive or image inside a volume](#opening-an-archive-or-image-inside-a-volume)
- [Downloading a file](#downloading-a-file)
- [Exporting files](#exporting-files)
- [Encrypted volumes](#encrypted-volumes)
- [Optical and Apple disk images](#optical-and-apple-disk-images)
- [EnCase images](#encase-images)
- [Analyzing a volume](#analyzing-a-volume)
- [Azure view](#azure-view)
- [AWS view](#aws-view)
- [Google Cloud view](#google-cloud-view)
- [Cases](#cases)
- [Case notes and bookmarks](#case-notes-and-bookmarks)
- [Settings](#settings)
- [About Cloud Disk Explorer](#about-cloud-disk-explorer)
- [Removing a disk](#removing-a-disk)
- [Parity with the command line](#parity-with-the-command-line)
- [Security model](#security-model)
- [Troubleshooting](#troubleshooting)

## Starting the GUI

```sh
cdexp gui                     # opens your default browser
cdexp gui --no-browser        # prints the link instead
cdexp gui --port 8799         # fixed port (default: a random free port)
```

The server listens on `127.0.0.1` only. With the default options, Cloud Disk Explorer prints

```
cdexp gui running at http://127.0.0.1:PORT/ (opening your browser; use --no-browser to print a link instead)
```

and opens your browser through a private launch file (see [Security model](#security-model)). With
`--no-browser` it prints the full session link, `http://127.0.0.1:PORT/#token=...`. Open that link
in a browser on the same machine. The `#token=...` part is the session token. Treat the link like a
password.

Stop the server with Ctrl+C in the terminal. Running index builds and exports stop with it.

The frontend is prebuilt and ships inside the Python package, so you do not need Node.js. If the
page says `the frontend is not built`, see `frontend/README.md`.

If you open `http://127.0.0.1:PORT/` without the token (for example from a bookmark), the page
shows "This page needs its session link". Use the link from the current `cdexp gui` run. Each run
has a new token. The page keeps the token in the browser tab's session storage and removes it from
the address bar, so reloading the tab keeps working, but a new tab or window needs the link again.

## Layout

<!-- screenshot: the full window with a disk expanded in the Explorer, a folder tab open, a file selected in the grid, the Properties pane and an Activities entry -->

| Area | What it shows |
|---|---|
| Title bar | **Cloud Disk Explorer**, the version, the case button (**No case open**, or **Case: NAME · recording**: see [Cases](#cases)), **Settings** (see [Settings](#settings)) and **About** (see [About Cloud Disk Explorer](#about-cloud-disk-explorer)). While a case is open, **Notes** too |
| Activity bar (far left) | Explorer, the [Azure](#azure-view), [AWS](#aws-view) and [Google Cloud](#google-cloud-view) views, **Add disk**, and a button to show or hide Activities |
| Explorer | The tree: **Disks**, then each saved disk, its volumes, and their folders |
| Tabs | One tab per opened volume (and one per disk overview). Middle-click a tab to close it. |
| Command bar | Back, Forward, Up, **Refresh**, **Download**, **Export**, **Copy path**, **Show deleted**, **Properties**, **Analyze**, the search filter list, and the filter and search box |
| Address bar | A breadcrumb: `DISK / Volume LABEL (FS, SIZE)` and the folders down to the current one |
| File grid | The folder's contents, or search results |
| Status bar | Item count, deleted count, and the number and total size of selected items |
| Properties | What the index knows about the selected item, or about the disk on a disk tab. Of more than 50 extended attributes it shows the first 50 and says so; `cdexp stat` lists them all. For a deleted FAT or exFAT file it says the first cluster, whether the contents are read and why, and any other deleted entry that claims the same clusters; for ext, the owner and permissions; for a name or inode read where it lies, what it was read from. Its **Zone** line names the zone of record the times' local clock uses; **Set zone…** sets the examiner's (a tz database name such as `America/Chicago`, an offset such as `UTC-05:00`, or `UTC`) for this volume or every volume of the disk, remembered or for this session only, as `cdexp zone` does, and **Clear the examiner's zone** goes back to what the evidence says. A FAT time, or an exFAT one recorded without an offset, has no UTC until a zone is set |
| Activities | Index builds, exports, analyses and Azure, AWS and Google Cloud jobs, with progress |

The panes can be resized by dragging the splitters. The theme follows your operating system's light
or dark setting.

**In a narrow window** (under 1000 CSS pixels wide: a small window, or zoom of about 150% and more on a
small screen) one pane shows at a time. A row of buttons under the title bar moves between **Explorer** (or
the cloud view that is open), **Files**, **Properties** and **Activities**, and the focus goes with it.
Opening a disk, a volume or a job's results shows Files; the chevron beside a disk only opens it in the
tree. The page scrolls down, and only the file list and tables scroll sideways.

### Explorer tree

![The Explorer tree, from tenant to folder](../screenshots/29-explorer-tree.png)

The tree shows where each disk lives, as Azure Storage Explorer does:

```
Azure
└─ tenant (name, short GUID)
   └─ subscription (name, short GUID)
      └─ resource group
         ├─ Virtual machines → VM → its disks, and snapshots of them
         ├─ Disks and snapshots      (not attached to a VM)
         └─ Storage accounts → account → blob container → VHD blob
AWS
└─ Account 111122223333
   └─ region (eu-west-1)
      ├─ Instances → instance (name and ID) → EBS snapshot
      └─ Volumes and snapshots   (snapshots not tied to a known instance)
Google Cloud
└─ project (contoso-ir-prod)
   └─ zone (europe-west1-b)
      ├─ VM instances → VM → snapshot read through a reader VM
      └─ Disks and snapshots
Local images
Web URLs
Unplaced SAS URLs
```

and below each disk, as before: volumes → the filesystem root → folders.

![AWS in the Explorer tree](../screenshots/31-aws-explorer-tree.png)

- The **AWS** and **Google Cloud** branches list the disks you opened through those clouds (with
  `cdexp aws open` / `cdexp gcp open`, or the [AWS](#aws-view) and [Google Cloud](#google-cloud-view)
  views), placed by where they came from: an EBS snapshot under its account, region and the instance
  whose volume it was; a Google Cloud snapshot under its project, zone and the VM of its source disk. A
  snapshot shows its name tag and ID (AWS) or its name (Google Cloud), with the saved name dimmed after
  it. The branches appear only when there is something in them; unlike Azure, they do not list
  everything the sign-in can see (use the AWS and Google Cloud views for that).
- Any other HTTP(S) URL (for example a public ISO on a vendor's download server) goes under **Web URLs**,
  by host. These are not in any cloud account, so they have no **Place…** or **Locate in Azure**.

![Google Cloud in the Explorer tree](../screenshots/34-gcp-explorer-tree.png)

- **Two ways in.** Disks you added (with Add disk, `cdexp add`, or by opening them through Azure)
  are placed in the hierarchy. With **Show all Azure resources** on (the filter button at the top;
  the default when `az login` works), the tree also lists everything your sign-in can see: every
  VM's disks, every snapshot, every storage account, container and VHD blob, loaded as you expand
  them. Items you have not opened are dimmed; their `...` menu offers **Open…** (a snapshot or blob:
  a read-only SAS), or **Snapshot and open…** (a disk: Cloud Disk Explorer reads snapshots only,
  so this first creates an incremental snapshot, which writes to your subscription and needs the
  box ticked). When the job finishes, the item becomes a disk you can expand.
- **Where a disk lives** is recorded when it is opened through Azure. A SAS URL pasted in for a
  blob in your own storage account names the account, container and blob; the tree finds its
  subscription and resource group (**Locate in Azure**; `cdexp locate`). A managed disk's or
  snapshot's SAS URL points into a Microsoft-managed storage account and names nothing, so it goes
  under **Unplaced SAS URLs** until you say which snapshot it is (**Place…**; `cdexp place`).
- Azure names are case-insensitive, and Azure reports some in capitals (`RG-WEB` and `rg-web` are one
  resource group): the tree merges them and shows the spelling with lowercase letters.
- Listing blobs needs a blob data role on the storage account (Storage Blob Data Reader; Storage
  Blob Delegator for the read-only SAS). Without it, the container says so; click the message (or
  **Use the secondary access key…** in the account's `...` menu) to use the account's **secondary**
  access key instead: fetched with your sign-in, or typed in and accepted only once confirmed to be
  the secondary key. The primary key is never used. The key is kept in memory for the session only
  (the account shows "secondary key"; **Forget the secondary key** drops it), never saved, logged or
  sent back to the page. Blobs opened then get a read-only SAS signed with it (at most 7 days);
  rotating the secondary key revokes them all. See [cli.md](cli.md#the-secondary-access-key).
- `cdexp sources --tree` prints the same grouping of your saved disks.

![Snapshot and open](../screenshots/30-snapshot-and-open-dark.png)

- Click a **disk** to open its overview tab. The overview shows the source (the URL without its
  SAS token), size, format (VHD type or raw image; for an EnCase image also what it records about the
  acquisition, see [EnCase images](#encase-images)), written size, and a table of volumes with their
  filesystem, size, description and index state, and **Open**, **Build index** or **Unlock…**
  buttons. Under the index state, **N problems noted** opens what was noted when the volume was indexed, such as a
  part that could not be read or a [journal that was not replayed](cli.md#a-journal-that-was-not-replayed). An
  export's manifest has the same notes.
- Expand a disk to see its **volumes**. Each shows its label (`Volume 0`, `lvm:VG/LV`, or for optical
  and Apple images labels such as `0:joliet` or `0:apfs0`, see
  [Optical and Apple disk images](#optical-and-apple-disk-images)), the filesystem, the size, and
  `not indexed` if there is no index yet. Hover for the partition description and offset. A volume
  whose filesystem was recognized but cannot be read yet shows `unknown`, and its description ends
  with the reason, for example `(not readable yet: ReFS 2.0 (a 2014-2015 Windows preview format) is not supported yet (1.x and 3.x are))`.
- **ReFS** volumes (1.2, and 3.4 to 3.14) are browsed like NTFS ones. The properties panel shows the file ID as
  Windows reports it (`0x702:0x2`, directory and file) and the named streams; a ReFS volume whose
  metadata cannot be read shows `ReFS` with the reason in its description.

![A ReFS volume](../screenshots/41-refs-browsing.png)
- Click a volume to open it in a tab. Expand an indexed volume to see its folders. Folders load as
  you expand them. The tree shows live folders only; deleted ones appear in the grid. A folder with
  many subfolders shows them all, up to 50,000; past that, a last line says so and opens the folder,
  whose view lists any number.
- An ext3, ext4, XFS or Btrfs volume whose journal (Btrfs: log tree) was not replayed has a second volume beside it, `LABEL@replayed`: the volume as
  Linux would show it after its replay, computed in memory. It is indexed, browsed and exported like any other, and
  is not what lies on the disk: see [the command-line guide](cli.md#a-volume-with-its-journal-replayed).
- A locked encrypted volume shows a lock icon. Clicking it opens **Unlock…** (see
  [Encrypted volumes](#encrypted-volumes)).
- The `...` menu on each item has more actions: **Open overview**, **Refresh**, **Check disk…**,
  **Check image…** (EnCase images), **Page ranges…** and **Remove from list** for disks; **Open in new tab**, **Build index** or
  **Rebuild index**, and **Analyze** for volumes (**Unlock…** instead, for a locked volume); **Open in new tab** for folders.
  Middle-click a folder to open it in a new tab.
- **Refresh** on a disk re-reads the disk's source URL and volume list. If the source URL changed
  (for example after `cdexp azure renew`), the disk is reopened, unless an index build or export
  on that disk is running.
- The buttons at the top of the Explorer switch between all Azure resources and only added disks,
  add a disk, and refresh everything: the list of saved disks, every disk already opened (as
  **Refresh** does), and the Azure listings.

### File grid

<!-- screenshot: the file grid with a deleted entry (struck through) and the search banner -->

Columns: **Name**, **Size**, **Modified (UTC)**, **Created (UTC)**, **Kind** and **Deleted**. Search
results add a **Path** column. Click a column header to sort; drag a header edge to resize.

The two time columns say which clock they show. FAT records the writer's local time with no zone, so there they are
**Modified (local)** and **Created (local)** until a zone of record is set (**Set zone…** in the Properties pane), and
UTC converted from it after. On exFAT, where some entries can lack an offset, a list with both is headed **(UTC or
local)** and each local time is marked `local`.

Names with a leading space, or a trailing dot or space (`'...'`, `'. .'`, `'file. .'`), are shown
in single quotes, as `cdexp ls` prints them, here and in the tree, the breadcrumbs and the
Properties pane. Control and other invisible characters (ESC, U+202E right-to-left override, zero-width
spaces, no-break and other look-alike spaces) are shown as escapes (`\x1b`, `\u202e`), by the same rule as
the CLI (what Python's `str.isprintable()` rejects), so a crafted name cannot hide or disguise characters.
The same goes for link targets, stream names, owners, 8.3 names, volume labels and descriptions, and tab
titles. Emoji are shown as they are; a zero-width joiner *between two emoji* is part of
an emoji sequence (a family, a flag) and is kept, so 👨‍👩‍👧‍👦 shows as one family; anywhere else it is
escaped as `\u200d`. Names that are not valid Unicode are stored as visible escape text: a lone UTF-16
surrogate on NTFS, exFAT or FAT as `\uD83D`, bytes that are not UTF-8 on ext or XFS as `\xff`
([screenshot 38](../screenshots/38-emoji-names-ntfs.png)). Windows strips trailing dots and spaces, so its own tools can't show or open these
entries. When the open folder itself has NTFS alternate data streams (the root directory too), a
banner above the grid names them, with a download link for each.

A folder is loaded 10,000 entries at a time. When it holds more, a banner says so, and **Load more** fetches
the next 10,000. Sorting and the name filter apply to the entries loaded so far; search the volume to find a
name among the rest.

With a keyboard, the arrow keys move through the tree and expand and collapse it, and **Enter** does what a click on
the item does: a disk's overview or a volume's folder opens in a tab, and a locked volume asks to be unlocked.
**Shift+F10** opens the item's menu.

| Action | Mouse | Keyboard |
|---|---|---|
| Select | Click | Up, Down, Page Up, Page Down, Home, End |
| Extend the selection | Shift+click | Shift with the keys above |
| Add or remove one item | Ctrl+click or Cmd+click | Ctrl or Cmd with the arrow keys to reach it, then Space |
| Select all | | Ctrl+A or Cmd+A |
| Clear the selection | | Escape |
| Open a folder, or download a file | Double-click | Enter |
| Up one level | | Backspace |
| Back, Forward | | Alt+Left, Alt+Right |
| The item's menu | Right-click | Shift+F10, or the Menu key |
| Sort by a column | Click its heading | Tab to its heading, then Enter |
| Widen or narrow a column | Drag its edge | Shift+Right, Shift+Left on its heading |
| Resize a pane | Drag its edge | Tab to the divider, then the arrow keys |
| Switch between tabs | Click | Tab to the tab strip, then Left, Right, Home, End |
| Close a tab | Middle-click, or its Close button | Delete on the tab |

**Right-click menus.** A right-click on an item opens its menu at the pointer; Shift+F10 or the Menu key opens it
under the focused item, and Escape closes it and returns the focus where it was. A right-click on an item that is not
selected selects it first; on one that is, the menu applies to the whole selection.

| Where | The menu |
|---|---|
| A file or folder in the grid (and search results) | Open (folder) or Download (file); for an NTFS item, Download file slack and Download MFT record slack; Export…; Copy path; Show in folder (search results); Properties. With several selected: Export N items… and Copy paths |
| A disk, volume, folder or cloud item in the Explorer tree | The same items as its ... button: for a disk, Open overview, Refresh, Check disk…, Page ranges…, Remove from list; for a volume, Unlock… or Open in new tab, Build index, Analyze |
| A job in Activities | Open results and Save as (an analysis), Cancel (running), Copy output folder path (an export), Copy message |

What works without a mouse, zoomed in or with a screen reader, and what does not yet, is in
[ACCESSIBILITY.md](../../ACCESSIBILITY.md).

The rarer downloads (raw past the valid data length, before recall, a directory's hidden $DATA) stay in the
Properties pane, which has the file's full details.

### Properties pane

For a file or folder, the Properties pane shows:

- **General**: name, path, kind, size (with exact bytes), whether it is deleted, the MFT record
  (segment) number on NTFS or the inode number elsewhere, the link target for symbolic links, the
  disk and the volume.
- **Timestamps**: created, modified, changed (on NTFS, "MFT entry changed") and accessed, in UTC with
  full sub-second precision. On NTFS these are the `$STANDARD_INFORMATION` times. If one is more
  than a second earlier than its `$FILE_NAME` counterpart and is a whole second (no fraction), it is
  marked "Whole-second time earlier than the $FILE_NAME time: check for timestomping". An earlier time
  alone is common on clean systems, so it is not marked.
- **NTFS metadata**, when present: the owner and group SIDs; the 8.3 short name, with a warning when
  it isn't derived from the long name; the object ID and birth volume, object and domain IDs (with
  the time and node of version 1 UUIDs); the extended attributes, each with its size, its `NEED_EA`
  flag, what it is when Windows writes it itself, and a preview, with a warning when any is not one
  of Windows' own; and a marker for files that took part in an NTFS transaction (TxF). This is the
  same as `cdexp stat`; see [screenshot 18](../screenshots/18-extended-attributes-properties.png).
- **Extended attributes** (ext, XFS, Btrfs, F2FS, EROFS): each one's value or what it says (a program's capabilities, an ACL), its size and where
  it is kept, as `cdexp stat` gives them; the first 50, and a warning with what could not be read.
- **$FILE_NAME timestamps** (NTFS): created, modified, changed and accessed; the 8.3 name's copies
  when they differ; and the **time pattern** of all eight times in the notation of Galhuber and Luh
  (ARES 2021). NTFS times are marked "(whole second)" or "(whole millisecond)" when the digits
  below are zero.
- **Alternate data streams** (NTFS): each stream's name and size, with a download button.

Copy buttons next to the name, path and number put them on the clipboard as shown: escaped, as `cdexp`
prints them and accepts them typed back, so a name with a line break, an escape sequence or a bidi override
cannot turn into something else where it is pasted. When the escaped text differs from the real one, a
**raw** button next to it copies the exact characters; paste them only where they cannot run as a command.

A warning beside a value has a triangle, which a screen reader reads as "Warning", so its colour is not all that says
so.

On a disk tab, the pane shows the disk's source, size, VHD type, written size and volumes.

## Adding a disk

<!-- screenshot: the Add disk dialog -->

1. Click **Add disk** (the `+` in the activity bar or the Explorer header).
2. Enter a **Display name**: up to 100 characters, without `/`, `\` or control characters.
3. In **SAS URL or path**, enter one of:
   - a read-only SAS URL for a disk snapshot, or any other HTTP(S) URL that supports range requests
     (for example an ISO on a download server),
   - `@/path/to/file.sas`, the path of a file that holds the URL (Cloud Disk Explorer re-reads the file, so a
     renewed SAS written to it is picked up),
   - the path of a local image: raw, VHD (fixed, dynamic or differencing), VHDX, ISO/UDF, a raw CD image (BIN, MDF, NRG, CloneCD IMG)
     or a DMG, or of an archive (zip, tar, tar.gz, 7z, cab, RAR, WIM, ...): an archive is one volume, and the
     Properties pane shows what it records about each member under **Archive** (compression, packed size,
     CRC-32, encryption, ...),
   - the path of a floppy disk image, an ImageDisk file or a Teledisk file (see [Floppy images](cli.md#floppy-images)
     in the CLI guide),
   - `chain:CHILD+PARENT`, a differencing VHD or VHDX and its parent. Use this if the parent is not in the same folder,
   - `parts:FIRST+SECOND+...`, the parts of a split archive or image, in sequence. Use this if Cloud Disk Explorer does
     not find the other parts from part 1,
   - `md:A+B`, the disks of a Linux RAID, or the DDF disks of a hardware RAID,
   - `ldm:A+B[#VOLUME]`, Windows dynamic disks,
   - `vg:A+B`, the disks of an LVM volume group,
   - `spaces:A+B[#SPACE]`, the disks of a Storage Spaces pool. For `md:`, `ldm:`, `vg:` and `spaces:`, give each disk as
     a saved name, a URL or a path,
   - `inner:SOURCE#[VOLUME:]PATH`, a file inside another source opened as a disk (a VHDX in a zip, a 7z on a
     disk's NTFS volume; see the CLI guide's [A file inside another source](cli.md#a-file-inside-another-source)),
   - `ebs://SNAPSHOT?region=REGION&profile=PROFILE`, an EBS snapshot (read with your AWS CLI sign-in),
   - `optical:DATA+DESCRIPTOR[#TRACK]`, a raw CD image and its CUE sheet, MDS or CCD (each a saved name,
     URL or path; see [Optical and Apple disk images](#optical-and-apple-disk-images)).
4. Click **Add**.

A `gcp://` source cannot be added here: it is created by `cdexp gcp open` or the
[Google Cloud view](#google-cloud-view), which hold the reader VM's token.

The URL field is a password field. Cloud Disk Explorer stores the URL in `sources.json`, readable only by you (mode 0600; an access list on Windows), and only
ever shows it back without its query string. A file given with `@` must contain exactly one `http://`
or `https://` URL; its contents are never shown, even in error messages.

Adding a disk under an existing name replaces it, which is how you give a disk a new SAS URL after
the old one expires. To create the snapshot and the SAS URL, use `cdexp azure open` on the command
line (see [cli.md](cli.md#azure-open)), or the [Azure view](#azure-view). Disks opened that way, and
through the AWS and Google Cloud views, appear in the GUI automatically.

## Building an index

Browsing and searching need a local index of the volume, the same one the CLI uses. Building it
reads the filesystem metadata once: the whole `$MFT` on NTFS, inode tables and directories on ext,
or inode B+trees, inode chunks and directories on XFS. On FAT and exFAT Cloud Disk Explorer walks the directories;
on ReFS it walks the directory tables; on ISO 9660, UDF, HFS+ and APFS it walks the directory tree
through the volume's reader; in an archive it reads the member list.

To build it, do one of the following:

- Open the volume and click **Build index** in the tab.
- Click **Build index** in the disk overview.
- Choose **Build index** from the volume's `...` menu in the Explorer.

<!-- screenshot: the "Build index" state of a volume tab, with a progress bar -->

Progress appears in the tab and in Activities. When the build finishes, the tab loads the folder.
If the build fails, the tab shows the error and a **Try again** button. An index build cannot be
cancelled from the GUI.

To rebuild an existing index, choose **Rebuild index** from the volume's `...` menu. Only one build
runs per volume at a time.

For performance figures, see the [research log](../research-log.md).

## Browsing

- Double-click a folder, or use the breadcrumb, Back, Forward and Up.
- **Filter**: type in the box to filter the current folder by name.
- **Search**: press Enter in the box to search the whole volume by name. Without `*` or `?`, the
  text is searched as `*TEXT*`. With wildcards, the pattern is used as it is. Matching ignores the
  case of ASCII letters. Results show a Path column. Alternate data stream names match too: a
  stream result shows as `NAME:STREAM` (for example `Tracing:test.dll`), and opening, downloading
  or exporting it acts on that stream. At most 5000 results are shown; a banner says when there were
  more. **Clear search** returns to the folder.
- **Search filter** (the list left of the box) is `cdexp find --with`: only entries with extended
  attributes (`ea`, `unusual-ea`), an object ID, an 8.3 short name (`short-name`, `odd-short-name`),
  `truncated-times` or a TxF marker. With a filter, an empty box searches every entry.
- **Copy path** copies the selected paths (one per line, escaped as shown), or the current folder's path.
- **Refresh** reloads the folder or the search.

Paths and names are shown as the filesystem stores them, except that a `/` or NUL inside a name (which a
crafted entry can hold) is shown as `\x2f` or `\x00`, so it cannot pose as a path into another folder.
NTFS orphans (entries whose parent no longer exists), and entries whose path would be longer than 32,767
characters, are under `/$Orphan`.

### A disk that changes while it is open

A warning above a folder, and on the disk's own page, says that the source of the disk changed after it was opened: a local image file has
another size or time than then (the disk of a running virtual machine does), or a read of a remote file found another version of it. What is on
the page can then be of two versions of the disk, and may not fit together. Make a copy or a snapshot that nothing writes to, and add that. The
page asks the server when you open a folder or select a file, and every 15 seconds. A change of a remote file is seen only when something of it
is read. No warning does not prove that nothing changed: for a disk with no strong version marker, or a device, it is not known.

## Deleted files

On NTFS, the index includes MFT records that are no longer in use; on exFAT, deleted directory entry
sets; on ReFS, entries found in the slack of directory pages; on UDF, the file identifiers marked
deleted (with the data their file entry still describes, if it survives); and on Commodore disks,
scratched files. They appear in the grid dimmed and struck through, with a **Deleted** marker. Other
filesystems do not show deleted entries.

- **Show deleted** in the command bar hides or shows them. The status bar says how many are hidden.
- On ReFS 1.x, Windows truncates a file before deleting it, but the runs stay in the slack of the file's data
  attribute. When they are whole, the file is read from them, and the Properties pane shows a **Data** line,
  "Rebuilt from slack", with a warning that the clusters may since hold other data
  (`docs/screenshots/54-refs-rebuilt-deleted-file.png`; `cdexp stat` shows the same).
- A deleted file and the live file that replaced it can have the same path. The GUI keeps track of
  the exact entry you select (by path and MFT number), so downloads, exports and properties use
  the one you chose. On FAT the entry is its own directory entry, and on ReFS its file ID, so two entries
  of the same name each give their own data.
- Downloading or exporting a deleted file reads the clusters its metadata still points to. They may
  have been reused by other data, so treat the content as best effort.

## Viewing a file

Right-click a file and choose **View** to see it without downloading it. The viewer reads the file's first part and
shows it in one of three ways, with tabs to switch:

- **Text**: text files (`.txt`, `.log`, `.csv`, `.json`, `.xml`, `.ini` and the like), read as UTF-8 or UTF-16 where a
  byte order mark says so, else as UTF-8 where it decodes, else as Windows-1252. The encoding used is said.
- **Image**: `.jpg`, `.jpeg`, `.png`, `.gif`, `.bmp`, `.webp` and `.ico`, drawn as an image. An image larger than the
  viewer's limit is not drawn.
- **Hex**: any other file, as offsets, bytes in hex and their printable characters (the first 64 KiB).

The viewer shows at most 8 MiB of a file by default: **Settings** sets this from 1 to 100 MiB. A longer text or hex view
shows the file's first part and says so. A file over 100 MiB is downloaded, not viewed. Nothing in a file is run: text
is shown as text, and images are drawn with a type the viewer sets itself. With a case open, each view is written to
its examination record as `GET view`, with the hash and size of what was shown. A file a hash-set job matched to a
known-bad set asks first, as a download does.

## Opening an archive or image inside a volume

Right-click a file whose name says it is an archive or a disk image (`.zip`, `.7z`, `.rar`, `.tar`, `.gz`, `.cab`,
`.E01`, `.vhd`, `.vhdx`, `.vmdk`, `.qcow2`, `.dmg`, `.iso`, `.img`, `.dd` and the like) and choose **Open inside**. It
is opened as a disk of its own and listed under **Other disks** by the file's name and where it was ("inner.zip
(inside meta)"). Its volume opens in a tab, ready to index and browse. It stays open until the GUI stops, or until it
is removed. An archive or image inside that one opens the same way, up to four levels deep. This is the command line's
`inner:DISK#VOLUME:PATH`, the API's `open-inner` and the MCP server's `cdexp_open_inner`.

## Downloading a file

Select one file and click **Download**, double-click it, or press Enter. Your browser saves it under
the file's name. If the file cannot be read to the end (a damaged or cut-short image), the download stops
and the browser shows it as failed, never as a complete file. To download an alternate data stream, use the download button next to the stream
in the Properties pane; it is saved as `NAME_STREAM`.

On NTFS, the Properties pane also offers the other things `cdexp cat` can write:

| Button | CLI | Saved as |
|---|---|---|
| **Download file slack** (files) | `cat --slack` | `NAME.slack` |
| **Download MFT record slack** (files and folders) | `cat --record-slack` | `NAME.record-slack` |
| **Download raw (past valid data length)** (when the valid data length is below the size) | `cat --raw` | `NAME.raw` |
| **Download the hidden $DATA** (folders with an unnamed `$DATA` attribute) | `cat 'DIR::$DATA'` | `NAME.dir-data` |
| **Download before recall** (deduplicated files written to since they were optimized) | `cat --before-recall` | `NAME.before-recall` |

For a deduplicated file the Properties pane also shows its chunk store and, if it was written to since it was
optimized, the byte ranges written (**Recalled**), as `cdexp stat` does.

Downloads are not hashed or logged in a manifest. For evidence, use Export.

**Files matched to a known-bad hash set.** After a **Hash sets** analysis matched a file to a known-bad set, the
folder view marks it **known-bad** (its tooltip names the set), and downloading it first asks **Download a file
matched to a known-bad hash set?**, naming the set: **Cancel** downloads nothing. **Settings** (title bar) turns
the question off: *Ask before downloading a file a hash-set job matched to a known-bad set*. It is on in a fresh
install and kept in the configuration folder (`gui/settings.json`); the files stay marked either way. The marks last
while the GUI runs; a new run asks once the analysis has run again.

## Exporting files

<!-- screenshot: the Export dialog -->

Export copies files to a folder on your computer, with the same hashing, safe file names and
`cdexp-manifest.csv` as `cdexp cp` (see [cli.md](cli.md#the-manifest)). The manifest's `command`
column is `gui`.

1. Select files and folders in the grid, or select nothing to export the current folder.
2. Click **Export**.
3. Check the **Output folder**. It must be an absolute path. The default is
   `HOME/cdexp-export/DISK-TIMESTAMP`. The folder is created if needed.
4. Choose whether to **Include deleted files**. The box is checked by default if your selection
   contains a deleted entry.
5. **Include alternate data streams** is on by default, as in `cdexp cp`; clear it for
   `cp --no-streams`.
6. Click **Export**.

Folders are exported recursively. The export runs in the background; follow it in Activities, where
you can **Cancel** it and copy the output folder path. Cancelling stops before the next file, or at the next request to
the disk's source, whichever comes first; the copy of the file it was in is removed. Files already written stay, with
their manifest rows.

Exports never overwrite a file. Entries that would land on the same path (for example a deleted
file and its replacement, or exporting the same file twice into one folder) get a
` (deleted, ref N)` or ` (ref N)` suffix, then a counter. File names from the disk are sanitized so
nothing is written outside the output folder.

When the export finishes, Activities shows `Exported X of Y file(s) to FOLDER`, and the number of
failures with the first error. A file that fails is skipped and the rest continue. If the disk's source is gone, the
files that are left are not tried: the message counts them, and each has its row in the manifest, whose notes begin with
`NOT EXPORTED:`. The message also counts symlinks, devices and the like, which have no contents to copy.

A stream found by a search (`NAME:STREAM`) is exported on its own as `NAME[STREAM]`, as
`cdexp cp DISK 'PATH:STREAM'` does.

## Encrypted volumes

<!-- screenshot: the Unlock dialog for a BitLocker volume, with Azure Key Vault selected -->

A locked BitLocker or LUKS volume, or a ZFS dataset with native encryption, shows a lock icon and "BitLocker,
locked", "LUKS, locked" or "ZFS, locked" instead of a filesystem. To unlock it, open **Unlock…** in one of these ways:

- click the volume in the Explorer,
- choose **Unlock…** from the volume's `...` menu,
- click **Unlock…** in the disk overview's volume table.

Then choose a **Key source**:

| Key source | BitLocker | LUKS | ZFS |
|---|---|---|---|
| **Azure Key Vault (Azure Disk Encryption)** | yes | yes | no (not offered) |
| A file | **BEK file (.BEK)** | **Key file** | **Key file** (a raw or hex key) |
| Typed | **Recovery password** (48 digits in 8 groups of 6) | **Passphrase** | **Passphrase** |

- **Azure Key Vault** uses your `az login`, like `cdexp unlock --keyvault` (see
  [cli.md](cli.md#unlock)). Leave **Snapshot** empty to use the snapshot recorded by
  `cdexp azure open` for this disk name, or enter the snapshot's name or resource ID. The request
  runs while you wait and can take a few seconds.
  A data disk added to a VM after Azure Disk Encryption was enabled is encrypted with its own key,
  but its snapshot has no encryption settings. Cloud Disk Explorer then finds the vault through the VM the disk
  is attached to and tries the keys in it. If the disk is no longer attached, enter the vault in
  **Key Vault name (optional)**. Only the key that unlocks the volume is saved.
- **Files** can be at most 64 KiB. The browser reads the file and sends it only to the local Cloud Disk Explorer
  server.
- Passwords and passphrases are typed into a password field.

An archive whose file list is encrypted (a 7z made with "encrypt file names") shows "Archive, locked"; one with
encrypted members is browsable, its description counts the encrypted members, and **Password…** in the disk
overview gives the password. Both open the **Archive password** dialog: one password field, checked on an
encrypted member (or the file list) as `cdexp unlock --password-file` checks it, then saved readable only by you
permissions. A wrong password is refused with the check that failed.

Cloud Disk Explorer verifies the key exactly as `cdexp unlock` does: it unlocks the volume and looks for a
filesystem inside. It saves the key (readable only by you, in the same key file the CLI uses) only if the key
works, then shows `Unlocked DISK / LABEL: ext inside. Key saved.` and refreshes the disk. A wrong
key is reported ("the key did not unlock this LUKS volume") and nothing is saved. Keys are never
shown again, and are never included in any response, error message or log.

After 5 failed attempts on one volume within a minute, further attempts are refused ("too many
failed unlock attempts ...; try again in N s") until a minute has passed since the first of them.

A key saved with the CLI (`cdexp unlock`) works in the GUI after you choose **Refresh** on the disk.
You do not need to restart the GUI. **Refresh** re-reads the disk's source URL and volume list.

Linux VMs with Azure Disk Encryption keep the LUKS header of the OS disk's root volume in a file,
`/luks/osluksheader`, on a small boot partition (a *detached header*). The GUI finds it
automatically, the same way the CLI does, so such a volume shows as "LUKS, locked" and unlocks like
any other LUKS volume.

For any other detached header, enter it in the Unlock dialog's **Detached header** field (LUKS
only) as `LABEL:PATH`: the volume label and the path of the header file on that volume, as
`cdexp unlock --header` takes it.

| Volume state | Shown as | What you can do |
|---|---|---|
| Locked: no saved key, or a saved key that failed when the GUI tried it | Lock icon, and "BitLocker, locked" or "LUKS, locked" instead of a filesystem. The description starts with ``Bitlocker-encrypted, locked: unlock it here or run `cdexp unlock DISK -v LABEL ...` `` (`Luks-encrypted` for LUKS). | **Unlock…** only. There is no Open or Build index. |
| Key saved and working | The filesystem inside, for example NTFS. The description starts with `Bitlocker (unlocked with saved key)` (or `Luks (...)`). | Open and index it as usual. |

The GUI learns the filesystem inside an encrypted volume from `volumes.json` in the disk's cache
directory (written by `cdexp unlock`, by **Unlock…** and by CLI commands that open the volume). If
nothing is recorded yet, it unlocks the volume once with the saved key to find out; if that fails,
the volume is shown as locked. If a saved key stops working after its filesystem was recorded, the
volume is still listed as unlocked, and opening it fails with
`the saved key no longer unlocks volume LABEL; unlock it again`. Save a working key with
`cdexp unlock`, then **Refresh** the disk.

The GUI decrypts locally with the saved key. Only ciphertext is downloaded. See
[cli.md](cli.md#unlock) and [azure/disk-encryption.md](../azure/disk-encryption.md).

## Optical and Apple disk images

ISO, UDF, raw CD and DMG images open like any other disk, local or remote (a blob, or an HTTP(S) URL
with range support); only the parts you browse are read.

![The Windows Server ISO's UDF tree, read over HTTPS](../screenshots/39-windows-iso-udf.png)

- **One volume per directory tree.** An ISO can carry up to four trees over the same data: UDF, Rock
  Ridge, Joliet and ISO 9660. They can disagree (a file missing from one, or named differently in each),
  so each is its own volume: `0` is the richest (UDF, then Rock Ridge where it has names, then Joliet), then `0:rockridge`,
  `0:joliet`, `0:iso9660` for the others. On a hybrid ISO (most Linux install media), which also has an
  MBR or GPT, the trees are `iso`, `iso:joliet`, ... next to the partitions. The filesystem column shows
  `ISO 9660` or `UDF`.
- **Raw CD images** (BIN, MDF, NRG, CloneCD IMG) with one data track open on their own. For a disc with
  several tracks, add `optical:DATA+DESCRIPTOR`, with `#TRACK` to pick a data track; an audio track is
  refused with the reason. A data track in a later session (CD-Extra) is read in the whole disc's address
  space, so its file system resolves.
- **DMG** images are decompressed chunk by chunk as they are read. Inside, an **HFS+** volume shows as
  `HFS+`, and each volume of an **APFS** container as its own volume `LABEL:apfsN` (the container
  partition is marked `(APFS container)`; the volume's name is in its description). These need the
  optional `[apple]` install extra. An encrypted DMG, sparse image or sparse bundle shows as locked: enter its
  password in the **Image password** field on the disk's page and choose **Unlock**. Cloud Disk Explorer checks it
  against the image, saves it readable only by you (as `cdexp unlock NAME -v image` does) and opens the disk. Five
  wrong passwords in a minute make it wait. A sparse bundle is added by its folder (or its `Info.plist`). An
  encrypted APFS volume (FileVault) shows `FileVault, locked` with its password hint; Unlock… asks for its password
  or recovery key, checks it against the volume's keybag and saves it, readable only by you.
- **Extended attributes** on HFS+ and APFS (`com.apple.quarantine`, `com.apple.metadata:kMDItemWhereFroms`, the
  resource fork as `com.apple.ResourceFork`, ...) are listed in a file's properties under **Extended attributes**,
  each with a download button, found by a search, and exported as `NAME[STREAM]`. Properties shows the POSIX
  **Mode** (`-rw-r--r-- (0644)`) on these volumes.

Details, verification and what is not supported yet: [cli.md](cli.md) and
[design/optical-and-apple-images.md](../design/optical-and-apple-images.md).

## EnCase images

![An EnCase image's overview](../screenshots/52-ewf-overview.png)

An EnCase image (`.E01`) opens like any other disk, local or remote; add its first segment file, and the
others (`.E02`, ...) are found beside it. The disk overview shows, after **Format**, one row for each fact the
image records about its acquisition: the case and evidence number, examiner, notes and times, the media, the number of
segment files, the set GUID, the stored MD5 and SHA-1, and any sectors the acquisition could not read.
Every chunk is checked as it is read; a damaged one is an error for the file that needs it.

**Check image…** (the overview's **Image check** row, and the disk's `...` menu) runs `cdexp check-image` in the background:
it reads every chunk, checks it, and compares the media's MD5 and SHA-1 with the stored ones. Its results tab
says `matches` or `DIFFERS` for each hash and lists damaged chunks and unread sectors. It reads the whole
image, unless **Check a sample of the chunks only** is ticked
([`--sample`](cli.md#a-sample-of-the-chunks---sample)): then only that share of the chunks has its checksum checked,
no hash is computed, and the results begin **A SAMPLE, NOT A VERIFICATION**. The seed (`--seed`) picks which chunks,
and **Go on with an interrupted sample** is `--resume`.

![Check image on an EnCase image](../screenshots/53-ewf-check-image.png)

Details: [cli.md](cli.md#encase-images-e01) and [`check-image`](cli.md#check-image).

## Analyzing a volume

On an NTFS volume the dialogs of Change journal, Event logs, Shortcuts, Jump lists, Shellbags, Explorer history,
Programs run, Prefetch, Execution evidence and Scheduled tasks offer **Correct times by the logged clock changes**
(`--clock-corrected`, as Timeline and Browser history do). The correction is an inference: the results keep each
recorded time as it was and add the corrected one in `time_corrected`, with `clock_note` saying why.

![The check-volume results](../screenshots/22-check-volume-results.png)

The **Analyze** menu (in the folder view's command bar, and in a volume's `...` menu in the tree)
runs the command line's analyses on the volume. Each opens a dialog with the command's options,
labelled with their CLI flags, and runs in the background (Activities shows its progress; it can be
cancelled). The volume must be indexed.

| Menu item | CLI | Saved as |
|---|---|---|
| Check volume… (NTFS, ReFS, FAT, exFAT, UDF, XFS, Btrfs): options to export bad clusters, slack and unowned clusters with hashes, to check RAM slack (NTFS), and to check every integrity stream (ReFS) | `check-volume` with `--extract-bad`, `--extract-slack`, `--extract-unowned`, `--ram-slack`, `--integrity` | text, JSON |
| Check archive… (archives: every member against its CRC-32 or checksums; zip local headers) | `check-archive --all` | text, JSON, CSV |
| Check timestamps… (NTFS, APFS, FAT, exFAT) | `check-times`, with `--only`, `--history` and `--also` | text, JSON |
| Change journal… (NTFS, ReFS) | `journal`, with `--reason`, `--since`, `--until`, `--name`, `--ref`, `--rules` and `--summary`. Its other filters (`--under`, `--exclude`, `--keep-unresolved`, `--closes-only`, `--lifecycles`, `--lifecycle-reason`) are on the command line and in the API | CSV, JSON, bodyfile (text and JSON with `--summary`) |
| $LogFile… (NTFS) | `logfile`, with `--record` | CSV, JSON, bodyfile |
| Deduplication… (NTFS): every stream in the Data Deduplication chunk store; deleted and rewritten files' contents rebuilt, and with a folder written out | `dedup`, with `--extract` | CSV, JSON |
| Metadata log… (ReFS) | `mlog` | CSV, JSON, bodyfile |
| Index slack… (NTFS, ReFS; on ReFS also old copies of directory tables and extraction of recovered files) | `index-slack`, with `PATH`, `--all`, and on ReFS `--old-pages` and `--extract` | CSV, JSON, bodyfile |
| Timeline… | `timeline` | bodyfile |
| Orphaned directories… (FAT) | [`fat-orphans`](cli.md#fat-orphans), its options as there | CSV, JSON |
| Earlier directory versions… (UDF) | [`udf-history`](cli.md#udf-history), its options as there | CSV, JSON |
| Owner of offsets… | [`owner`](cli.md#owner): the offsets, and `--disk-offset` where they are the disk's and not the volume's (`--cluster` is on the command line only) | CSV, JSON |
| Recycle Bin… | [`recycle-bin`](cli.md#recycle-bin), its options as there | CSV, JSON |
| Collect… | `collect`: targets, `--deleted`, `--no-streams`, and either `--dry-run` or a folder to copy into (an export, with the manifest). A size limit in GiB (`--max-size`, 16 by default, 0 for none): the files it skips are named in the activity's message | text (dry run) |
| Compare with… | `diff`: this volume is A; pick disk and volume B, and `--only`; `--hash`, `--hash-max-size`, `--fetch-limit` and **Show what hashing would read** ([see below](#what-hashing-would-read)) | text, JSON |
| Page ranges… (the disk's `...` menu, and the disk overview) | `pageranges` | text |
| Check disk… (the disk's `...` menu, and the disk overview) | `check-disk` | text, JSON |
| Check image… (EnCase images; the disk's `...` menu, and the disk overview): every chunk checked, and the MD5 and SHA-1 against the stored ones. Reads the whole image, or with **--sample** a share of its chunks, which verifies nothing | `check-image`: `--sample`, `--seed`, `--resume` | text, JSON |
| Windows artifacts ▸ Event logs… | `evtx`: paths, `--id`, `--provider`, `--after`, `--before`, `--sort time` | CSV, JSON |
| Windows artifacts ▸ Prefetch… | `prefetch`: paths, `--name`, `--files` | CSV, JSON |
| Windows artifacts ▸ Execution evidence… | `execution`: `--source` | CSV, JSON |
| Windows artifacts ▸ Shortcuts…, Jump lists…, Shellbags… | `lnk`, `jumplists`, `shellbags`: paths | CSV, JSON |
| Windows artifacts ▸ Text logs (mIRC)… | [`text-logs`](cli.md#text-logs): paths, `--address`, `--grep`, `--after`, `--before` | CSV, JSON |
| Windows artifacts ▸ Browser history… | `browser-history`: paths, `--kind`, `--after`, `--before`, `--search-urls` | CSV, JSON |
| Windows artifacts ▸ Scheduled tasks… | `tasks` | CSV, JSON |
| macOS ▸ Privacy grants (TCC)… | `tcc` | CSV, JSON |
| macOS ▸ Unified logs… | `unified-log` (`after`, `before`, `fast`, `grep`, `process`, `subsystem`, `kinds`, `levels`, `path`) | CSV, JSON |
| macOS ▸ Downloads (quarantine)… | `quarantine` (`all`) | CSV, JSON |
| Any volume ▸ Search file contents… | `grep` (`text`, `hex`, `regex`, `ignore_case`, `name`, `under`, `exclude`, `deleted`, `max_size`) | CSV, JSON |
| macOS ▸ Spotlight store… | `spotlight` (`deleted_only`, `grep`, `attributes`) | CSV, JSON |
| macOS ▸ .DS_Store files… | `ds-store` (`under`, `records`) | CSV, JSON |
| macOS ▸ Recent items… | `recent` | CSV, JSON |
| macOS ▸ Install history… | `installs` | CSV, JSON |
| macOS ▸ Persistence (launchd, login items)… | `persistence` (`all`) | CSV, JSON |
| macOS ▸ FSEvents… | `fsevents` (`grep`, `flags`, `path`) | CSV, JSON |
| macOS ▸ Biome streams… | `biome` (`streams`: a list of stream names) | CSV, JSON |
| Windows artifacts ▸ SRUM… | `srum`: paths, `--table` | CSV, JSON |
| Windows artifacts ▸ Search index… | `search-index`: paths, `--store`, `--grep`, `--text` | CSV, JSON |
| Windows artifacts ▸ Mail stores… | `mail`: paths, `--bodies` | CSV, JSON |
| Linux ▸ Login records…, Text logs… | `logins`: paths; `text-logs`: paths, `--address`, `--grep`, `--after`, `--before` | CSV, JSON |
| Linux ▸ systemd journal… | [`systemd-journal`](cli.md#systemd-journal): paths, `--unit`, `--grep`, `--after`, `--before`, `--limit`, `--fields` | CSV, JSON |
| Linux ▸ XFS deleted files… (XFS) | `xfs-deleted` (reading for type and SHA-256, or `--no-hash`) | CSV, JSON |
| Linux ▸ Deleted inodes…, ext journal… (ext) | `ext-deleted` (reading for type and SHA-256, or `--no-hash`), `ext-journal` | CSV, JSON |
| Any volume ▸ Document metadata… | `doc-meta`: paths, `--by-content`, `--recovered` | CSV, JSON |
| Any volume ▸ Photo EXIF…, ZIP records… | `exif`: paths; `zipscan`: a file, `--offset`, `--length` | CSV, JSON |
| Windows artifacts ▸ Disc burns… | [`burns`](cli.md#burns), its options as there | CSV, JSON |
| Windows artifacts ▸ Forté Agent news… | [`forte-agent`](cli.md#forte-agent), its options as there | CSV, JSON |
| Windows artifacts ▸ Clock changes… | [`clock-changes`](cli.md#clock-changes); its form takes the times to check (`--check-time`), one per line, each answered at the top of the results | CSV, JSON |
| Windows artifacts ▸ PowerShell history… | [`ps-history`](cli.md#ps-history), its options as there | CSV, JSON |
| Windows artifacts ▸ Explorer history… | [`explorer`](cli.md#explorer), its options as there | CSV, JSON |
| Windows artifacts ▸ Google Drive… | [`google-drive`](cli.md#google-drive), its options as there | CSV, JSON |
| Windows artifacts ▸ Sticky Notes… | [`sticky-notes`](cli.md#sticky-notes), its options as there | CSV, JSON |
| Windows artifacts ▸ Compare mail with… | [`mail-diff`](cli.md#mail-diff), its options as there | CSV, JSON |
| Linux ▸ Packages… | [`packages`](cli.md#packages), its options as there | CSV, JSON |
| Linux ▸ Web applications… | [`webapps`](cli.md#webapps), its options as there | CSV, JSON |
| Linux ▸ XFS log… (XFS) | [`xfs-log`](cli.md#xfs-log), its options as there | CSV, JSON |
| Any volume ▸ Search free space… (ext, NTFS, FAT, exFAT) | [`free-search`](cli.md#free-search), its options as there | CSV, JSON |
| Linux ▸ Deleted ReiserFS files… (ReiserFS) | [`reiserfs-deleted`](cli.md#reiserfs-deleted), its options as there | CSV, JSON |
| Linux ▸ Deleted F2FS files… (F2FS) | [`f2fs-deleted`](cli.md#f2fs-deleted), its options as there | CSV, JSON |
| Any volume ▸ Hash sets… | [`hashset`](cli.md#hashset), its options as there | CSV, JSON |
| Any volume ▸ YARA scan… | [`yara`](cli.md#yara), its options as there | CSV, JSON |
| Any volume ▸ Packet captures… | [`pcap`](cli.md#pcap), its options as there | CSV, JSON |
| Any volume ▸ SQLite records… | [`sqlite`](cli.md#sqlite), its options as there | CSV, JSON |
| Windows artifacts ▸ Programs run… | [`launched`](cli.md#launched) | CSV, JSON |
| Any volume ▸ ZFS pool history… (ZFS) | [`zfs-history`](cli.md#zfs-history) | CSV, JSON |
| Any volume ▸ Cryptography inventory… | [`crypto-inventory`](cli.md#crypto-inventory) | CSV, JSON |
| Any volume ▸ MFT records… (also on a volume that has no index or does not open) | [`mft-search`](cli.md#mft-search) | CSV, JSON |
| Any volume ▸ Non-zero map… | [`nonzero-map`](cli.md#nonzero-map): `--start`, `--min-run`, `--granularity`, `--max-runs`, `--live` | CSV, JSON |

The artifact analyses are in four submenus (Windows artifacts, macOS, Linux, Any volume), so the menu fits a small window; each one's paths
field, left empty, reads what the command reads with no PATH (the hint under it says what).

When an analysis finishes, its results open in a tab: the coverage and counts the CLI prints, notes,
and the rows in pages of 500. **Save as** writes the results in each of the command's formats, and
the file is the same, byte for byte, as the command line's output with the same options (the GUI
runs the same code; `tests/test_gui_parity.py` checks every format). Beside it the browser saves
`NAME.provenance.json`, as the CLI writes beside an `--output` file: the analysis, the volumes it read, the
exact build, and the file's SHA-256 and size. **Open results** in Activities
reopens the tab. Results stay until the Activities list is cleared or the GUI stops; they are kept
in a private folder (`~/.config/clouddiskexplorer/gui/results`, mode 0700) meanwhile, since they
hold names and paths from the evidence.

If the first note begins with `INCOMPLETE:`, something of the disk was not read because its source did not answer (a
server error, a lost connection or a network share that went away, after every retry). The note names the files, and
says when the run was ended early (its source is gone, or 25 files in a row could not be read though the source answers;
Activities says so from the third on, and you can cancel it): the rows are then those found before, and what comes after
was not looked at. Run the analysis again. When the note says that folders were not read when the index was built, choose **Rebuild index** first,
since running it again would miss the same folders. An activity that failed or was cancelled can have lost reads too: the
API's `source_failures` of the job has them. While a read that failed is tried again, Activities says so after the first
try: what failed, how often it is tried again, and the longest that can take. **Cancel** ends the tries and the waits
between them; the job says `Cancelling` until it has ended, and an analysis keeps the rows found before. See
[Exit status](cli.md#exit-status) for the same on the command line.

### What hashing would read

Comparing contents (`--hash`) reads files from both volumes, which on a cloud disk is a download. In the **Compare
with…** dialog, **Show what hashing would read** counts it first, with the dialog's other options and reading no
file's contents ([`--hash-estimate`](cli.md#what-a-hashed-diff-would-read)): a sentence for the size limit typed (or
none), and a table of the files, bytes and, for a remote disk, download under each limit. The dialog stays open, so
the options can be changed and the estimate asked for again; closing it cancels a count still running.

The estimate is not a limit: a run can download more, for example when the cache's disk is full. **Most to download from
remote disks** (`--fetch-limit`) is one: the comparison stops with an error before it goes over, and what it had found
until then is not the whole result.


## Azure view

The cloud button in the activity bar shows the Azure view, which does what `cdexp azure` does with
your `az login`:

- **Disks and snapshots** of the chosen subscription (`azure disks`), with their resource group,
  location, size, state, VM or source disk, and a warning when Azure Disk Encryption means a key is
  needed.
- **Open…** (`azure open`): a name and a SAS lifetime. A disk can only be opened by ticking
  **Create an incremental snapshot first**, which writes to your subscription; the disk itself is
  never read.
- **Opened**: the names opened this way, with their expiry, **Renew…** (`azure renew`) and
  **Close…** (`azure close`: revokes the SAS and removes the name). **Also delete the snapshot** is
  offered only for snapshots Cloud Disk Explorer created.
- **Preserve…** (`azure preserve`), on each opened name: the destination (`ACCOUNT/CONTAINER[/BLOB]`) and
  the command's options except `--resume`, `--subscription` and `--custody-dir`: create the container, SHA-256 of the copy, compare with the source, a
  legal hold tag and retention days. It runs as an activity. When it finishes, the activity gives the copy,
  its SHA-256 and the path of the chain-of-custody record.

## AWS view

![The AWS view](../screenshots/32-aws-view.png)

The cloud-with-a-cube button in the activity bar shows the AWS view, which does what `cdexp aws` does
with your AWS CLI sign-in (`aws login`, `aws sso login`, or keys in the environment). Cloud Disk Explorer
stores no credentials.

- **Profile** (`--profile`): an AWS CLI profile from this machine's configuration, or one typed in;
  empty uses `$AWS_PROFILE` or the default chain. **Region** (`--region`): empty uses the profile's.
  **List** shows the account (`aws accounts`) and the region's **Volumes and snapshots** (`aws disks`),
  grouped by the instance they belong to, with size, state, encryption, a snapshot's source volume and
  start time. When the sign-in is missing or expired, the error says to run
  `aws login --profile PROFILE` in a terminal, then refresh.
  Snapshots another account shared with this one are listed too, marked "shared by ACCOUNT"; public
  snapshots are not. "encrypted" is EBS encryption at rest, with a KMS key: the snapshot reads as usual if the
  sign-in may use the key (`kms:Decrypt`; an encrypted row says so below it). BitLocker or LUKS inside the guest is separate, is not in the list, and
  is unlocked after opening. If EBS cannot use the key, opening fails and the error gives the next step.
- **Open…** (`aws open`): a name. A snapshot is saved as an `ebs://` source, read block by block with
  the EBS direct APIs; snapshots that are not `completed` cannot be opened. A volume can be opened only
  by ticking **Create a snapshot first**, which writes to your AWS account (a snapshot tagged
  `CreatedBy=CloudDiskExplorer`; minutes for a large volume); the volume itself is never read. Opening
  runs as a job in Activities.

![Open… on an EBS volume](../screenshots/33-aws-snapshot-and-open.png)

- **Opened**: the names opened this way, with snapshot, region and profile, and **Close…**
  (`aws close`: removes the name). **Also delete the snapshot** is offered only for snapshots Cloud Disk
  Explorer created.
- **Preserve…** (`aws preserve`), on each opened name: the region for the copy, a KMS key, governance
  lock days, SHA-256 of the copy, compare with the source, and resume; everything the command takes
  except `--custody-dir`. Ticking compare also hashes the copy. It runs as an activity. When it finishes,
  the activity gives the copy's snapshot ID and region, its SHA-256, whether it was locked, and the path of
  the chain-of-custody record.

## Google Cloud view

![The Google Cloud view](../screenshots/35-gcp-view.png)

The next button shows the Google Cloud view, which does what `cdexp gcp` does with your `gcloud`
sign-in. Google Cloud has no API that reads snapshot data, so opening a snapshot starts a small
**reader VM** with a disk made from the snapshot attached read-only, reached through an IAP tunnel (see
[cli.md](cli.md) and [design/gcp.md](../design/gcp.md)).

- **Project** (`--project`): the projects gcloud can see. The view opens on the project last chosen in this
  browser, else gcloud's default, passing over a project without Compute Engine enabled (a note says which). **Disks and
  snapshots** (`gcp disks`) lists them by VM instance, with zone, size, state, a snapshot's source disk,
  and whose key encrypts it, when not Google's: "customer-managed key", "customer-supplied key", or "customer's
  key, kind not known". A row says below it what reading such a disk takes. One
  under a customer-supplied key (CSEK) cannot be opened: the job fails, with the reason, before anything is created.
- **Open…** (`gcp open`): a name, and:
  - **Zone** (`--zone`): empty uses the source disk's zone;
  - **Delete the reader VM after (hours)** (`--hours`, 0.17 to 168, default 8): Google deletes the
    reader VM then, even if Cloud Disk Explorer is not running;
  - **Spot VM** (`--spot`): 60-91% cheaper, but Google may reclaim it at any time;
  - **Start a new reader even if one is running in this zone** (`--new-reader`): otherwise a reader
    this machine started in the zone is reused, and the snapshot is attached to it as another
    read-only disk (about 30 seconds instead of about a minute);
  - for a disk, **create a snapshot of it first** (`--snapshot`), which must be ticked.

  The dialog's warning says what it writes to the project (a disk, an e2-small VM and an IAP firewall
  rule) and that they cost money until closed. Opening runs as a job in Activities.

![Open… on a Google Cloud snapshot](../screenshots/36-gcp-open-reader.png)

- **Opened (reader VMs running)**: each name with its snapshot, project, zone and reader VM, the device
  when it shares a reader, Spot, and when Google deletes the VM. **Close…** (`gcp close`, a job)
  deletes the reader VM and its disk (or, on a shared reader, detaches and deletes only this disk), and
  the IAP firewall rule when no reader is left. **Also delete the snapshot** is offered only for
  snapshots Cloud Disk Explorer created.
- **Preserve…** (`gcp preserve`), on each opened name: the evidence project (required), the copy's
  name, the storage location, SHA-256 of the copy (through a reader VM, closed afterwards), compare with
  the source (through this name's reader), and resume; everything the command takes except
  `--custody-dir`. The dialog says that Google has no snapshot lock, so the evidence project's
  permissions protect the copy. It runs as an activity. When it finishes, the activity gives the copy,
  whether its content was read, its SHA-256, and the path of the chain-of-custody record.
- Leftover disks: when Google has deleted a reader VM at its time limit, the disk made from the
  snapshot stays (Google refuses auto-delete on a disk attached read-only) and is still billed. The view
  then shows a warning listing the disks with their zone and size, and **Delete leftover disks
  (gcp cleanup --yes)**, which deletes those this computer made, forgets the names that read them, and removes the
  firewall rule it made when no reader is left. The snapshots stay. A disk that is not shown to be made by this
  computer says so and is not deleted ([`gcp cleanup`](cli.md#gcp-cleanup)).
- Opening, closing and cleaning up readers take turns in a project, with `cdexp gcp` in a terminal too. An
  activity that waits for another says so; **Delete leftover disks** waits 20 seconds, then asks you to try again.

## Cases

The title bar's case button says whether a case is open, and is the menu for everything a case has done to it.
What it does is what `cdexp case` does in a terminal, to the same case: one opened here is open in a terminal too,
and the other way round.

- **No case open** → **Open or start a case…**: the case folder (type its full path, or **Browse…** for the
  folders of this computer, one level at a time: names of folders only, never files; **Show hidden folders** lists
  those whose names begin with a dot too, and **New folder** makes one there, private to you, and puts it in the
  field), a case name or number (the
  folder's name if left empty) and the authority the examination is under (it can be set later). Under the folder,
  **Recently opened cases** lists the last ten case folders this GUI opened, newest first: a click fills the field,
  and × takes one off the list (the folder and its record are not touched). Only the folders' paths are kept, in
  `gui/recent-cases.json` in the configuration folder; one that no longer holds a record is marked so. A new folder is
  made; a folder that already holds an examination record is checked first and, if every line of it still
  verifies, continued (**Reopen case**). A record that does not verify is not added to. Keep the case folder off
  the evidence.
- **No case open** → **Check or report on a closed case…**: name a case folder (or **Browse…**) and **Check** its
  record or save its draft report, without opening the case. Nothing is added to the record.
- **Case: NAME · recording** →
  - **Notes and bookmarks…** (below);
  - **Set the authority…**: recorded with each action from that line on; earlier lines keep what they had;
  - **Check the record…**: each line against the one before it, as `cdexp case verify` does, with the record's
    last hash;
  - **Draft report (Markdown)** / **(JSON)**: `cdexp case report`'s draft sections, saved by the browser where you
    choose. It is a draft for you to complete, and says so. Your exports here are listed and checked in it. When some
    copies are not the whole files they were copied from, the message says how many, as the top of the draft does;
  - **Close the case…**: after it nothing is recorded until a case is open again. It shows the record's line count
    and **last hash**: put that in your notes, since a later rewrite of the record cannot match it. A job still
    running ends in that case's record all the same.

The case's own lines made here (opened, reopened, authority, closed) carry `"via": "gui"` in the record; those a
terminal makes carry nothing, as before. Agents working through the MCP server are not offered any of this: opening
and closing a case is the examiner's.

## Case notes and bookmarks

While a case is open (the title bar says **Case: NAME · recording**), the
title bar has **Notes**: it lists the case's notes and bookmarks, in the record's order, and **Add note** adds
yours. In a folder, right-click one file or folder and choose **Bookmark…** to record it in the case: where it is
and what it was (size, times), with your note, and for a file its SHA-256 if **Read the file and record its
SHA-256** is ticked (the default). Each goes in the case's examination record as a line of its own, chained like
every other, so a later change to it shows in `cdexp case verify`; `cdexp case notes` lists them in a terminal. With no
case open, **Bookmark…** is greyed out and **Notes** is not shown: there is nowhere to record them.

## Settings

To see the settings, click **Settings** in the title bar. Cloud Disk Explorer saves a change immediately, in the file
`gui/settings.json` in the configuration folder. If a case is open, the case also records the change.

| Setting | Initial value | Function |
|---|---|---|
| **Ask before downloading a file a hash-set job matched to a known-bad set** | On | Cloud Disk Explorer asks you before it downloads the file (see [Downloading a file](#downloading-a-file)). The **known-bad** mark on the file does not change with this setting |
| **The file viewer shows at most (MiB)** | 8 | You can set a value from 1 to 100. If a file is larger, the text view and the hex view show only the start of the file, and tell you. The viewer does not show a larger picture (see [Viewing a file](#viewing-a-file)) |
| **Reuse bytes already read from a web source that has no strong version marker** | Off | See [Web sources without a strong ETag](#web-sources-without-a-strong-etag) |

### Web sources without a strong ETag

An ETag is a mark that a web server gives to one version of a file. If the server does not give a strong ETag, Cloud
Disk Explorer cannot make sure that the source stays the same between two reads. The third setting is for these sources:

- **Off:** Cloud Disk Explorer gets the data from the source again for each read. This is slower.
- **On:** Cloud Disk Explorer keeps the data from each read, and uses it again in the same session. This is faster. But
  if the source changes, you do not see the change in that data.

**With the setting On or Off, Cloud Disk Explorer cannot prove which version of the source it read.** The disk details,
the exports and the provenance records tell you this.

A change to this setting applies to the disks that you open after the change. It also applies to the `cdexp` commands.
It does not apply to Azure, AWS and Google Cloud sources, or to web servers that give a strong ETag.

## About Cloud Disk Explorer

![The About box](../screenshots/37-about.png)

**About** in the title bar shows the version, the licence (AGPL-3.0-or-later), and the statement that
Cloud Disk Explorer is an independent open-source project, not affiliated with, endorsed, sponsored or
supported by Microsoft, Amazon or Google, with their trademark notices and a link to the bundled
components' licences (third-party notices). The text comes from the server, so it is the same as
`cdexp about` prints.

## Removing a disk

Choose **Remove from list** from the disk's `...` menu (`cdexp remove NAME` on the command line).
This removes the name from `sources.json`. It does not delete the cache, the index or saved keys.

A disk opened from the Azure, AWS or Google Cloud view (`azure open`, `aws open`, `gcp open`) cannot be
removed this way, and its name cannot be added again: it has a SAS file, an access grant, or a reader VM and
its token, which only Close… cleans up. Remove from list says so; use Close… in that view (`cdexp azure
close`, `aws close`, `gcp close`). A reader VM keeps costing money until it is closed or reaches its time
limit.

## Parity with the command line

Most CLI commands have a GUI equivalent. The table that marks those with none is in the
[API reference](../reference/gui-api.md#parity-with-the-command-line).

## Security model

The GUI is a web server on your machine. These measures keep other local users, other websites in
your browser, and other processes from using it:

| Measure | What it does |
|---|---|
| Localhost only | The server binds to `127.0.0.1`, so other machines cannot connect. |
| Host header check | Requests are refused (HTTP 421) unless the `Host` header is exactly `127.0.0.1:PORT` or `localhost:PORT`. This defeats DNS rebinding, where a hostile website points its own domain name at 127.0.0.1. |
| Session token | A random token is created each run. Every API request must send it in the `X-Cdexp-Token` header. The token is never accepted in a URL query string. |
| Unlock keys | Unlock keys are verified and saved like `cdexp unlock`, never echoed, and failed attempts are limited to 5 per volume per minute. |
| Launch file | Cloud Disk Explorer does not put the token on a browser command line, where other local users could read it from the process list. It writes a small HTML page that redirects to the session link into `$CDEXP_CONFIG/gui/` (directory mode 0700, file mode 0600; on Windows an access list for you, SYSTEM and Administrators), opens the browser on that file, and deletes the file after 15 seconds and when the server stops. |
| URL fragment | The token is in the `#token=` fragment, which browsers do not send to servers or in `Referer` headers. The page moves it into session storage and removes it from the address bar. |
| Download tickets | A plain download link cannot send a header. So the page first asks the API (with the token) for a ticket, and puts only the ticket in the link. A ticket is random, works once, expires after 60 seconds, and is bound to what it was asked for: one entry and stream of a volume, one range of bytes, or one analysis result. Only the three download routes (a file, raw bytes, and an analysis result) accept a ticket in place of the token. |
| No CORS | The server sends no `Access-Control-*` headers and refuses `OPTIONS` requests. JSON request bodies must have `Content-Type: application/json`, which other websites cannot send without a preflight. So other origins can neither call the API nor read its responses. |
| Response headers | `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin`. Pages also get a strict `Content-Security-Policy`. API responses are `Cache-Control: no-store`. |
| No secrets in responses | Error messages have URL query strings removed, and every JSON response is checked for the SAS tokens (and Google Cloud reader tokens) of the open disks. A URL file's contents are never echoed. |
| Quiet logging | The server does not log request paths to the console, because they can name evidence files, except in the one line it prints for an unexpected error, which is escaped like the CLI's output. |

What this does not protect against:

- Anyone who has the session token (for example from the `--no-browser` output or your browser's
  session storage) can use the API as you, while the server runs. That includes reading any file you
  can read through `@FILE` disk entries, and exporting to any folder you can write to.
- Other processes running as your user can read your configuration directory, saved keys and SAS
  files directly. The GUI does not add protection against them.

See [SECURITY.md](../../SECURITY.md) for the full threat model.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "This page needs its session link" | The tab has no token. Use the link from the current `cdexp gui` run, or restart it. |
| "Cannot reach the Cloud Disk Explorer server. Is it still running?" | The server stopped. Restart `cdexp gui` and open the new link. |
| A disk shows "Can't open: ..." | The disk overview's hint depends on the error. An Azure SAS URL expired or is wrong: renew it (`cdexp azure renew NAME`) or add the disk again under the same name with a new URL. An EBS snapshot (`EBS` or `aws:` in the error): the AWS sign-in expired; run `aws login` (or `aws sso login`). A Google Cloud disk (`gcp`, `IAP` or `reader VM` in the error): check that gcloud is signed in and the reader VM is running (Google deletes it at its time limit; open the snapshot again). Or the image path no longer exists. Then **Refresh** (or click the error). |
| "NAME is an encrypted Apple disk image ...: enter its password" | Enter the image's password on the disk's page and choose **Unlock** (or run `cdexp unlock NAME -v image` and **Refresh** the disk). |
| Reads fail on a disk that opened earlier in this session | The SAS URL probably expired. Renew it (`cdexp azure renew NAME`) or add the disk again under the same name, then choose **Refresh** on the disk. **Refresh** re-reads the source URL and reopens the disk, unless an index build or export on that disk is running. |
| An unlocked volume still shows as locked | Choose **Refresh** on the disk (for example after `cdexp unlock` on the command line). If it is still locked, the saved key no longer unlocks the volume: unlock it again. |
| "too many failed unlock attempts for volume ...; try again in N s" | 5 attempts with a wrong key failed within a minute. Wait the number of seconds shown, then check the key and try again. |
| A volume shows "unknown" and cannot be opened | No supported filesystem was recognized, or one was recognized that cannot be read yet: hover for the description, which then ends with `(not readable yet: REASON)`. |
| "volume ... is not indexed yet" | Build the index. |
| `missing or wrong X-Cdexp-Token` when using the API directly | Send the token in the `X-Cdexp-Token` header. See [../reference/gui-api.md](../reference/gui-api.md). |
| `bad Host header` | Use `127.0.0.1:PORT` or `localhost:PORT`, not another host name. |
