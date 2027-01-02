# Cloud Disk Explorer GUI

`cdexp gui` starts a local web app that you use to browse disks. It looks like a desktop storage explorer. A tree of
disks, volumes and folders is on the left, and a file grid with tabs is in the middle. The Properties pane is on the
right, and the Activities pane is at the bottom.

The GUI uses the same saved disks, keys, caches and indexes as the command line. If you add, unlock or index an item in
one of them, it is available in the other. For the command line, see [cli.md](cli.md). For the HTTP API behind the GUI,
see [../reference/gui-api.md](../reference/gui-api.md).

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

The server listens on `127.0.0.1` only. With the default options, Cloud Disk Explorer prints this line:

```
cdexp gui running at http://127.0.0.1:PORT/ (opening your browser; use --no-browser to print a link instead)
```

Then it opens your browser through a private launch file (see [Security model](#security-model)).

With `--no-browser`, it prints the full session link, `http://127.0.0.1:PORT/#token=...`. Open that link in a browser on
the same computer. The `#token=...` part is the session token. **Treat the link like a password.**

To stop the server, push Ctrl+C in the terminal. The index builds and exports that are in progress stop with it.

The GUI comes built in the Python package, so Node.js is not necessary. If the page says `the frontend is not built`, see
`frontend/README.md`.

Each run of `cdexp gui` has a new token. If you open `http://127.0.0.1:PORT/` without the token, for example from a
bookmark, the page shows "This page needs its session link". Use the link from the current run.

The page keeps the token in the session storage of the browser tab, and removes it from the address bar. Thus, you can
reload the tab. But a new tab or window needs the link again.

## Layout

![The whole window: the Explorer with the disk laptop-07 open, the files of a Documents folder, the properties of the selected file, and the Activities](../screenshots/57-window.png)

| Area | What it shows |
|---|---|
| Title bar | **Cloud Disk Explorer**, the version, the case button (**No case open**, or **Case: NAME · recording**: see [Cases](#cases)), **Settings** (see [Settings](#settings)) and **About** (see [About Cloud Disk Explorer](#about-cloud-disk-explorer)). While a case is open, **Notes** too |
| Activity bar (far left) | Explorer, the [Azure](#azure-view), [AWS](#aws-view) and [Google Cloud](#google-cloud-view) views, **Add disk**, and a button to show or hide Activities |
| Explorer | The tree: **Disks**, then each saved disk, its volumes, and their folders |
| Tabs | One tab for each open volume, and one for each disk overview. To close a tab, middle-click it |
| Command bar | Back, Forward, Up, **Refresh**, **Download**, **Export**, **Copy path**, **Show deleted**, **Properties**, **Analyze**, the search filter list, and the filter and search box |
| Address bar | A breadcrumb: `DISK / Volume LABEL (FS, SIZE)` and the folders down to the current one |
| File grid | The contents of the folder, or search results |
| Status bar | The number of items, the number of deleted items, and the number and total size of the selected items |
| Properties | What the index knows about the selected item, or about the disk on a disk tab (see [Properties pane](#properties-pane)) |
| Activities | Index builds, exports, analyses and Azure, AWS and Google Cloud jobs, with their progress |

To change the size of a pane, drag its splitter. The theme follows the light or dark setting of your operating system.

**In a narrow window,** one pane shows at a time. A window is narrow if it is less than 1000 CSS pixels wide. This can be a
small window, or a zoom of about 150% and more on a small screen.

- A row of buttons below the title bar moves between **Explorer** (or the cloud view that is open), **Files**,
  **Properties** and **Activities**. The focus goes with it.
- If you open a disk, a volume or the results of a job, Files shows. The chevron beside a disk only opens the disk in the
  tree.
- The page scrolls down. Only the file list and the tables scroll sideways.

### Explorer tree

![The Explorer tree, from tenant to folder](../screenshots/29-explorer-tree.png)

The tree shows where each disk is, as Azure Storage Explorer does:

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

Below each disk are its volumes. Below each volume are the root of the file system and the folders.

![AWS in the Explorer tree](../screenshots/31-aws-explorer-tree.png)

- **AWS and Google Cloud:** these branches list the disks that you opened through those clouds. You can do this with
  `cdexp aws open` and `cdexp gcp open`, or with the [AWS](#aws-view) and [Google Cloud](#google-cloud-view) views.
  - An EBS snapshot is below its account, its region and the instance whose volume it was. It shows its name tag and ID.
  - A Google Cloud snapshot is below its project, its zone and the VM of its source disk. It shows its name.
  - The saved name is dimmed, after the name of the snapshot.
  - A branch shows only when there is something in it. Unlike the Azure branch, these branches do not list everything that
    the sign-in can see. For that, use the AWS and Google Cloud views.
- **Web URLs:** this branch lists the other HTTP(S) URLs by host, for example a public ISO on the download server of a
  vendor. These disks are not in a cloud account, so they have no **Place…** or **Locate in Azure**.

![Google Cloud in the Explorer tree](../screenshots/34-gcp-explorer-tree.png)

**Disks in Azure.** The tree gives a place to each disk that you added, with **Add disk**, with `cdexp add`, or by
opening it through Azure. If **Show all Azure resources** is on, the tree also lists all that your sign-in can see.
These are the disks of each VM, and each snapshot, storage account, container and VHD blob. **Show all Azure resources** is the
filter button at the top. It is on by default when `az login` works. The tree loads the items as you expand them.

Items that you have not opened are dimmed. Their `...` menu has one of these commands:

- **Open…**, for a snapshot or a blob. This makes a read-only SAS.
- **Snapshot and open…**, for a disk. Cloud Disk Explorer reads snapshots only. Thus, this command first creates an
  incremental snapshot. **That writes to your subscription,** and you must tick the box.

When the job finishes, the item becomes a disk that you can expand.

**Where a disk lives.** Cloud Disk Explorer records this when you open the disk through Azure. For a SAS URL that you
paste, there are two conditions:

- The SAS URL of a blob in your own storage account names the account, the container and the blob. The tree finds the
  subscription and the resource group (**Locate in Azure**, `cdexp locate`).
- The SAS URL of a managed disk or a snapshot points into a storage account that Microsoft manages, and names nothing.
  Thus, the disk goes below **Unplaced SAS URLs** until you say which snapshot it is (**Place…**, `cdexp place`).

Azure names are case-insensitive, and Azure reports some of them in capitals (`RG-WEB` and `rg-web` are one resource
group). The tree merges them and shows the spelling with lowercase letters.

**Permission to list blobs.** To list blobs, you need a blob data role on the storage account: Storage Blob Data Reader.
For the read-only SAS, you need Storage Blob Delegator. If you do not have the role, the container tells you. You can then
use the **secondary** access key of the account:

1. Click the message, or click **Use the secondary access key…** in the `...` menu of the account.
2. Get the key with your sign-in, or type it. Cloud Disk Explorer accepts a typed key only after it confirms that this is
   the secondary key.

- Cloud Disk Explorer never uses the primary key.
- It keeps the secondary key in memory for the session only, and the account shows "secondary key". To remove the key, use
  **Forget the secondary key**.
- It never saves or logs the key, and never sends it back to the page.
- Blobs that you then open get a read-only SAS that is signed with this key, for at most 7 days. If you rotate the
  secondary key, you revoke them all. See [cli.md](cli.md#the-secondary-access-key).

`cdexp sources --tree` prints your saved disks in the same groups.

![Snapshot and open](../screenshots/30-snapshot-and-open-dark.png)

**Disks and volumes in the tree:**

- **To open the overview of a disk,** click the disk. The overview shows the source (the URL without its SAS token), the
  size, the format and the written size. The format is the VHD type or a raw image. For an EnCase image, it also shows
  what the image records about the acquisition (see [EnCase images](#encase-images)).
- **The table of volumes** in the overview shows the file system, the size, the description and the index state of each
  volume, and the **Open**, **Build index** or **Unlock…** button. Below the index state, **N problems noted** opens what
  was noted when the volume was indexed. Examples are a part that could not be read, or a
  [journal that was not replayed](cli.md#a-journal-that-was-not-replayed). The manifest of an export has the same notes.
- **To see the volumes in the tree,** expand the disk. Each volume shows its label, its file system and its size, and
  `not indexed` if there is no index yet. The label is `Volume 0` or `lvm:VG/LV`. For optical and Apple images, it is a
  label such as `0:joliet` or `0:apfs0` (see [Optical and Apple disk images](#optical-and-apple-disk-images)). To see the
  partition description and the offset, put the pointer on the volume.
- **A volume that shows `unknown`** has a file system that was recognized but cannot be read yet. Its description ends with
  the reason, for example `(not readable yet: ReFS 2.0 (a 2014-2015 Windows preview format) is not supported yet (1.x and 3.x are))`.
- **ReFS** volumes (1.2, and 3.4 to 3.14) are browsed like NTFS volumes. The Properties pane shows the file ID as Windows
  reports it (`0x702:0x2`, directory and file), and the named streams. A ReFS volume whose metadata cannot be read shows
  `ReFS`, with the reason in its description.

![A ReFS volume](../screenshots/41-refs-browsing.png)

- **To open a volume in a tab,** click it. To see its folders, expand an indexed volume. The folders load as you expand
  them. The tree shows live folders only. Deleted folders show in the grid. A folder shows up to 50,000 subfolders. If
  there are more, a last line tells you, and opens the folder. The view of the folder lists any number.
- **A volume with the label `LABEL@replayed`** is a second volume beside an ext3, ext4, XFS or Btrfs volume whose journal
  (Btrfs: log tree) was not replayed. It is the volume as Linux would show it after its replay, computed in memory. You can
  index, browse and export it as any other volume. **It is not what lies on the disk:** see
  [the command-line guide](cli.md#a-volume-with-its-journal-replayed).
- **A locked encrypted volume** shows a lock icon. If you click it, **Unlock…** opens (see
  [Encrypted volumes](#encrypted-volumes)).

**The `...` menu** of each item has more commands:

- **Disk:** **Open overview**, **Refresh**, **Check disk…**, **Check image…** (EnCase images), **Page ranges…** and
  **Remove from list**
- **Volume:** **Open in new tab**, **Build index** or **Rebuild index**, and **Analyze**. A locked volume has **Unlock…**
  instead
- **Folder:** **Open in new tab**. You can also middle-click the folder.

**Refresh** on a disk reads the source URL and the volume list of the disk again. If the source URL changed, for example
after `cdexp azure renew`, the disk is opened again. This does not occur while an index build or an export on that disk is
in progress.

The buttons at the top of the Explorer do these functions:

- Change between all Azure resources and only the added disks
- Add a disk
- Refresh everything: the list of saved disks, each disk that is open (as **Refresh** does), and the Azure lists.

### File grid

![A search for *.xlsx: a banner gives the number of results, and the names of two deleted files are struck through](../screenshots/58-search-deleted.png)

The columns are **Name**, **Size**, **Modified (UTC)**, **Created (UTC)**, **Kind** and **Deleted**. Search results also
have a **Path** column. To sort, click the heading of a column. To change the width of a column, drag the edge of its
heading.

**Times.** The two time columns tell you which clock they show:

- FAT records the local time of the writer, with no zone. Thus, the columns are **Modified (local)** and
  **Created (local)** until a zone of record is set (**Set zone…** in the Properties pane). After that, they show UTC that
  is converted from the local time.
- On exFAT, some entries can lack an offset. A list with the two types has the heading **(UTC or local)**, and each local
  time has the mark `local`.

**Names.** A crafted name cannot hide or disguise characters:

- A name with a leading space, or with a trailing dot or space (`'...'`, `'. .'`, `'file. .'`), shows in single quotes, as
  `cdexp ls` prints it. This is the same in the grid, the tree, the breadcrumbs and the Properties pane.
- Control characters and other invisible characters show as escapes (`\x1b`, `\u202e`). Examples are ESC, the U+202E
  right-to-left override, zero-width spaces, and no-break and other look-alike spaces. The rule is the same as for the CLI:
  what `str.isprintable()` of Python rejects, and characters that show as nothing or as a blank, such as U+3164. It also applies to link targets, stream names, owners, 8.3 names, volume
  labels and descriptions, and tab titles.
- Emoji show as they are. A zero-width joiner *between two emoji* is part of an emoji sequence (a family, a flag) and is
  kept, so 👨‍👩‍👧‍👦 shows as one family. In all other places it shows as `\u200d`.
- Names that are not valid Unicode are stored as visible escape text. A lone UTF-16 surrogate on NTFS, exFAT or FAT shows
  as `\uD83D`. Bytes that are not UTF-8 on ext or XFS show as `\xff`
  ([screenshot 38](../screenshots/38-emoji-names-ntfs.png)).
- Windows removes trailing dots and spaces, so its own tools cannot show or open these entries.

**Alternate data streams.** If the open folder itself has NTFS alternate data streams (the root folder too), a banner
above the grid names them, with a download link for each.

**Large folders.** The GUI loads 10,000 entries of a folder at a time. If the folder holds more, a banner tells you, and
**Load more** gets the next 10,000. The sort and the name filter apply only to the entries that are loaded. To find a name
among the others, search the volume.

**Keyboard in the tree.** The arrow keys move through the tree, and expand and collapse it. **Enter** does the same as a
click on the item. The overview of a disk or the folder of a volume opens in a tab. A locked volume asks you to unlock it. **Shift+F10** opens the menu of the item.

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

**Right-click menus.** To open the menu of an item, right-click it. The menu opens at the pointer. Shift+F10 or the Menu key
opens it below the item that has the focus. Escape closes it, and the focus goes back to where it was. If the item is not
selected, a right-click selects it first. If it is selected, the menu applies to the full selection.

| Where | The menu |
|---|---|
| A file or folder in the grid (and search results) | Open (folder) or Download (file); for an NTFS item, Download file slack and Download MFT record slack; Export…; Copy path; Show in folder (search results); Properties. With several selected: Export N items… and Copy paths |
| A disk, volume, folder or cloud item in the Explorer tree | The same items as its ... button: for a disk, Open overview, Refresh, Check disk…, Page ranges…, Remove from list; for a volume, Unlock… or Open in new tab, Build index, Analyze |
| A job in Activities | Open results and Save as (an analysis), Cancel (running), Copy output folder path (an export), Copy message |

To know what works without a mouse, with zoom or with a screen reader, and what does not work yet, see
[ACCESSIBILITY.md](../../ACCESSIBILITY.md).

The less usual downloads stay in the Properties pane, which has the full details of the file. These are the raw contents
past the valid data length, the contents before recall, and the hidden $DATA of a directory.

### Properties pane

For a file or folder, the Properties pane shows:

- **General**: the name, the path, the kind, the size (with exact bytes), and whether the item is deleted. It also shows
  the disk, the volume, and the link target of a symbolic link. On NTFS, it shows the MFT record (segment) number. On other
  file systems, it shows the inode number.
- **Timestamps**: created, modified, changed (on NTFS, "MFT entry changed") and accessed, in UTC with full sub-second
  precision. On NTFS, these are the `$STANDARD_INFORMATION` times. A time gets the mark "Whole-second time earlier than the
  $FILE_NAME time: check for timestomping" if it is more than a second earlier than its `$FILE_NAME` counterpart and is a
  whole second (no fraction). An earlier time alone is common on clean systems, so it gets no mark.
- **Zone**: the zone of record that the local clock of the times uses. See [The zone of record](#the-zone-of-record).
- **NTFS metadata**, when present:
  - the owner and group SIDs
  - the 8.3 short name, with a warning when it is not derived from the long name
  - the object ID and the birth volume, object and domain IDs (with the time and node of version 1 UUIDs)
  - the extended attributes, each with its size, its `NEED_EA` flag, a preview, and what it is when Windows writes it
    itself. There is a warning when one of them is not one of Windows' own
  - a marker for files that took part in an NTFS transaction (TxF).

  This is the same as `cdexp stat`; see [screenshot 18](../screenshots/18-extended-attributes-properties.png).
- **Extended attributes** (ext, XFS, Btrfs, F2FS, EROFS): the value of each one, or what it says (the capabilities of a
  program, an ACL), its size and where it is kept, as `cdexp stat` gives them. If there are more than 50, the pane shows
  the first 50 and tells you. `cdexp stat` lists them all. A warning tells you what could not be read.
- **$FILE_NAME timestamps** (NTFS): created, modified, changed and accessed. If the copies of the 8.3 name are different,
  the pane shows them too. It also shows the **time pattern** of all eight times in the notation of Galhuber and Luh (ARES
  2021). NTFS times have the mark "(whole second)" or "(whole millisecond)" when the digits below are zero.
- **Alternate data streams** (NTFS): the name and size of each stream, with a download button.
- **A deleted FAT or exFAT file**: the first cluster, whether the contents are read and why, and any other deleted entry
  that claims the same clusters.
- **ext**: the owner and the permissions.
- **A name or inode that was read where it lies**: what it was read from.

The copy buttons next to the name, the path and the number copy them as shown, which is the escaped form. `cdexp` prints
this form, and accepts it when you type it. Thus, a name with a line break, an escape sequence or a bidi override cannot turn into something
else where you paste it. If the escaped text is different from the real text, a **raw** button next to it copies the exact
characters. **Paste them only where they cannot run as a command.**

A warning beside a value has a triangle, which a screen reader reads as "Warning". Thus, its colour is not the only sign.

On a disk tab, the pane shows the source, the size, the VHD type, the written size and the volumes of the disk.

#### The zone of record

**Set zone…** sets the zone of the examiner, for this volume or for every volume of the disk. The GUI can remember the zone,
or use it for this session only, as `cdexp zone` does. The zone is one of these:

- a tz database name, such as `America/Chicago`
- an offset, such as `UTC-05:00`
- `UTC`.

**Clear the examiner's zone** goes back to what the evidence says. A FAT time has no UTC until a zone is set. The same is
true for an exFAT time that was recorded without an offset.

#### The character set of old names

On a disk tab, a volume that can have old names has a **Character set of old names**. Old names are short names on FAT, names in an archive
that say no character set, and names on a disc with no Joliet. **Set character set…** sets it, as
[`cdexp encoding`](cli.md#encoding) does. Then build the index of the volume again.

## Adding a disk

![The Add disk dialog, with a display name and the path of a local image](../screenshots/59-add-disk.png)

1. Click **Add disk** (the `+` in the activity bar or the Explorer header).
2. Type a **Display name**. It can have up to 100 characters, without `/`, `\` or control characters.
3. In **SAS URL or path**, type one of the sources below.
4. Click **Add**.

**Disk images and archives on this computer:**

- The path of a local image: raw, VHD (fixed, dynamic or differencing), VHDX, ISO/UDF, a raw CD image (BIN, MDF, NRG,
  CloneCD IMG) or a DMG
- The path of a floppy disk image, an ImageDisk file or a Teledisk file (see [Floppy images](cli.md#floppy-images) in the
  CLI guide)
- The path of an archive (zip, tar, tar.gz, 7z, cab, RAR, WIM, ...). An archive is one volume. The Properties pane shows
  what it records about each member under **Archive** (compression, packed size, CRC-32, encryption, ...).

**Disks on a server or in a cloud:**

- A read-only SAS URL for a disk snapshot, or another HTTP(S) URL that supports range requests, for example an ISO on a
  download server
- `@/path/to/file.sas`, the path of a file that holds the URL. Cloud Disk Explorer reads the file again, so it finds a
  renewed SAS that you write to the file
- `ebs://SNAPSHOT?region=REGION&profile=PROFILE`, an EBS snapshot. Cloud Disk Explorer reads it with your AWS CLI sign-in.

If you give a saved name to another image in the terminal while the window is open, the window refuses to read that disk
until you refresh it. So files of the earlier image are not shown under the name of the new one.

**Disks in more than one part.** Give each part as a saved name, a URL or a path:

- `chain:CHILD+PARENT`, a differencing VHD or VHDX and its parent. Use this if Cloud Disk Explorer does not find the parent
  beside the child
- `parts:FIRST+SECOND+...`, the parts of a split archive or image, in sequence. Use this if Cloud Disk Explorer does not
  find the other parts from part 1
- `md:A+B`, the disks of a Linux RAID, or the DDF disks of a hardware RAID
- `ldm:A+B[#VOLUME]`, Windows dynamic disks
- `vg:A+B`, the disks of an LVM volume group
- `spaces:A+B[#SPACE]`, the disks of a Storage Spaces pool
- `optical:DATA+DESCRIPTOR[#TRACK]`, a raw CD image and its CUE sheet, MDS or CCD (see
  [Optical and Apple disk images](#optical-and-apple-disk-images)).

**A file inside another source:**

- `inner:SOURCE#[VOLUME:]PATH` opens the file as a disk, for example a VHDX in a zip, or a 7z on the NTFS volume of a disk
  (see [A file inside another source](cli.md#a-file-inside-another-source) in the CLI guide).

You cannot add a `gcp://` source here. `cdexp gcp open` or the [Google Cloud view](#google-cloud-view) creates it, because
they hold the token of the reader VM.

**How the URL is kept.** The URL field is a password field. Cloud Disk Explorer stores the URL in `sources.json`, which only
you can read (mode 0600, or an access list on Windows). It only ever shows the URL without its query string. A file that
you give with `@` must contain exactly one `http://` or `https://` URL. The contents of that file are never shown, even in
error messages.

**To give a disk a new SAS URL** after the old one expires, add the disk again with the same name. This replaces the disk.

To create the snapshot and the SAS URL, use `cdexp azure open` on the command line (see [cli.md](cli.md#azure-open)), or the
[Azure view](#azure-view). Disks that you open in this way, or through the AWS and Google Cloud views, show in the GUI
automatically.

## Building an index

To browse and search, you need a local index of the volume. The CLI uses the same index. To build it, Cloud Disk Explorer
reads the metadata of the file system one time:

- **NTFS:** the whole `$MFT`
- **ext:** the inode tables and directories
- **XFS:** the inode B+trees, the inode chunks and the directories
- **FAT and exFAT:** a walk of the directories
- **ReFS:** a walk of the directory tables
- **ISO 9660, UDF, HFS+ and APFS:** a walk of the directory tree through the reader of the volume
- **An archive:** the member list.

To build the index, do one of these:

- Open the volume, and click **Build index** in the tab.
- Click **Build index** in the disk overview.
- Choose **Build index** from the `...` menu of the volume in the Explorer.

![A volume tab while its index is built: a progress bar in the tab, and the same build in Activities with its Cancel button](../screenshots/60-building-the-index.png)

The progress shows in the tab and in Activities. When the build finishes, the tab loads the folder. If the build fails, the
tab shows the error and a **Try again** button. To stop a build, click **Cancel**
(the square) beside it in Activities.

To build an index again, choose **Rebuild index** from the `...` menu of the volume. Only one build runs at a time for each
volume.

For performance figures, see the [research log](../research-log.md).

## Browsing

- To open a folder, double-click it. You can also use the breadcrumb, Back, Forward and Up.
- **Filter**: type in the box to filter the current folder by name.
- **Search**: push Enter in the box to search the whole volume by name.
  - Without `*` or `?`, the GUI searches for `*TEXT*`. With wildcards, it uses the pattern as it is. The search ignores the
    case of letters in every script.
  - The results have a Path column. The GUI shows at most 5000 results. If there were more, a banner tells you.
  - The names of alternate data streams match too. The result shows as `NAME:STREAM`, for example `Tracing:test.dll`. If you
    open, download or export this result, the GUI uses that stream.
  - To go back to the folder, use **Clear search**.
- **Search filter** (the list to the left of the box) is `cdexp find --with`. It shows only entries with extended attributes
  (`ea`, `unusual-ea`), an object ID, an 8.3 short name (`short-name`, `odd-short-name`), `truncated-times` or a TxF marker,
  files that are encrypted (`encrypted`), or files of a Mac that have the flag `hidden` or `dataless` (`mac-hidden`, `mac-dataless`).
  With a filter, an empty box searches every entry.
- **Copy path** copies the selected paths (one on each line, escaped as shown), or the path of the current folder.
- **Refresh** loads the folder or the search again.

Paths and names show as the file system stores them, with one exception. A crafted entry can hold a `/` or NUL inside a name.
It shows as `\x2f` or `\x00`, so it cannot pose as a path into another folder.

NTFS orphans are entries whose parent is not known: its record is in use again, or is lost. They are in `/$Orphan`, together with entries whose path would be
longer than 32,767 characters.

### A disk that changes while it is open

A warning above a folder, and on the page of the disk, tells you that the source of the disk changed after you opened it.
There are two causes:

- A local image file has a different size or time than it had then. The disk of a running virtual machine does this.
- A read of a remote file found a different version of the file.

What is on the page can then be of two versions of the disk, and may not fit together. Make a copy or a snapshot that nothing
writes to, and add that copy.

The page asks the server when you open a folder or select a file, and every 15 seconds. It sees a change of a remote file
only when something of the file is read. **No warning does not prove that nothing changed.** For a disk with no strong
version marker, or for a device, it is not known.

## Deleted files

The index includes deleted entries on these file systems. Other file systems do not show deleted entries:

- **NTFS:** MFT records that are no longer in use
- **exFAT:** deleted sets of directory entries
- **ReFS:** entries found in the slack of directory pages
- **UDF:** file identifiers with the deleted mark, with the data that their file entry still describes, if it survives
- **Commodore disks:** scratched files.

In the grid, these entries are dimmed and struck through, and have a **Deleted** marker.

- **Show deleted** in the command bar hides or shows them. The status bar tells you how many are hidden.
- On ReFS 1.x, Windows truncates a file before it deletes the file, but the runs stay in the slack of the data attribute.
  When the runs are whole, Cloud Disk Explorer reads the file from them. The Properties pane then shows a **Data** line,
  "Rebuilt from slack", with a warning that the clusters may since hold other data
  (`docs/screenshots/54-refs-rebuilt-deleted-file.png`; `cdexp stat` shows the same).
- A deleted file and the live file that replaced it can have the same path. The GUI keeps the exact entry that you select (by
  path and MFT number). Thus, downloads, exports and properties use the entry that you chose. On FAT, the entry is its own
  directory entry, and on ReFS it is the file ID. Two entries with the same name thus each give their own data.
- If you download or export a deleted file, the GUI reads the clusters that its metadata still points to. Other data can be
  in these clusters now, so **the content can be incorrect**.

## Viewing a file

To see a file without a download, right-click it and choose **View**. The viewer reads the start of the file and shows it in
one of three ways. Tabs let you change between them:

- **Text**: text files (`.txt`, `.log`, `.csv`, `.json`, `.xml`, `.ini` and the like). The viewer reads them as UTF-8 or
  UTF-16 where a byte order mark says so. If there is no such mark, it reads them as UTF-16 where every second byte is
  zero in most of the text, as in Latin letters, or where most of the letters are of one script such as Greek, Cyrillic,
  Hebrew, Arabic or Thai. If not, it reads them as UTF-8 where that decodes. If not, it uses the code page of the Windows
  on the disk, or the character set of its Linux, and names the file that says so. If no system is known, it uses Windows-1252, and says that this is a
  guess. The viewer tells you which encoding it used. If the text looks wrong, choose another **Encoding**: UTF-16 text in
  Korean, Japanese or Chinese, for example, has no sign of its encoding. If some bytes are not valid in the encoding that
  you chose, the viewer says so. Lines in Hebrew or Arabic go from right to left. Some characters cannot be seen, or change
  the order in which the text is drawn: a file can use them to show you something else than it holds. The viewer counts them
  and names them. To see where they are, select **Show their codes**.
- **Image**: `.jpg`, `.jpeg`, `.png`, `.gif`, `.bmp`, `.webp` and `.ico`, drawn as an image. The viewer does not draw an
  image that is larger than its limit.
- **Hex**: any other file, as offsets, bytes in hex and their printable characters (the first 64 KiB).

By default, the viewer shows at most 8 MiB of a file. You can set this from 1 to 100 MiB in [Settings](#settings). If a text
view or hex view is longer, it shows the start of the file and tells you. A file over 100 MiB is downloaded, not viewed.

Nothing in a file is run. Text shows as text, and images are drawn with a type that the viewer sets itself.

If a case is open, each view is a line of its examination record (`GET view`), with the hash and the size of what was shown.
If a hash-set job matched the file to a known-bad set, the GUI asks you first, as for a download.

## Opening an archive or image inside a volume

Right-click a file whose name says that it is an archive or a disk image, and choose **Open inside**. Examples are `.zip`,
`.7z`, `.rar`, `.tar`, `.gz`, `.cab`, `.E01`, `.vhd`, `.vhdx`, `.vmdk`, `.qcow2`, `.dmg`, `.iso`, `.img` and `.dd`.

- The file opens as a disk of its own. It is in the list below **Other disks**, with the name of the file and where it was
  ("inner.zip (inside meta)").
- Its volume opens in a tab. You can then index and browse it.
- It stays open until the GUI stops, or until you remove it.
- An archive or image inside that one opens in the same way, up to four levels deep.

This is the same as `inner:DISK#VOLUME:PATH` on the command line, `open-inner` in the API and `cdexp_open_inner` in the MCP
server.

## Downloading a file

Select one file, and click **Download**. You can also double-click the file, or push Enter. Your browser saves it with the
name of the file.

If the file cannot be read to the end (a damaged or cut-short image), the download stops. The browser shows it as failed,
never as a complete file.

To download an alternate data stream, use the download button next to the stream in the Properties pane. The stream is saved
as `NAME_STREAM`.

On NTFS, the Properties pane also offers the other things that `cdexp cat` can write:

| Button | CLI | Saved as |
|---|---|---|
| **Download file slack** (files) | `cat --slack` | `NAME.slack` |
| **Download MFT record slack** (files and folders) | `cat --record-slack` | `NAME.record-slack` |
| **Download raw (past valid data length)** (when the valid data length is below the size) | `cat --raw` | `NAME.raw` |
| **Download the hidden $DATA** (folders with an unnamed `$DATA` attribute) | `cat 'DIR::$DATA'` | `NAME.dir-data` |
| **Download before recall** (deduplicated files written to since they were optimized) | `cat --before-recall` | `NAME.before-recall` |

For a deduplicated file, the Properties pane also shows its chunk store. If the file was written to since it was optimized,
the pane shows the byte ranges that were written (**Recalled**), as `cdexp stat` does.

**Downloads are not hashed or logged in a manifest. For evidence, use Export.**

**Files matched to a known-bad hash set.** After a **Hash sets** analysis, or the command `cdexp hashset`, matches a file to a known-bad set, the folder view
marks the file **known-bad**. The tooltip of the mark names the set. Before a download, the GUI asks **Download a file
matched to a known-bad hash set?**, and names the set. **Cancel** downloads nothing.

- To turn the question off, use *Ask before downloading a file a hash-set job matched to a known-bad set* in
  [Settings](#settings). It is on in a fresh install. The files keep the mark when the question is off.
- The marks of a saved disk stay after you close the GUI, in the folder `known-bad` of the configuration folder. This folder
  contains the paths of the files and their SHA-256. To remove the marks of a disk, remove the disk, and add it again.
- If Cloud Disk Explorer cannot read the marks of a disk, it asks about each file of that disk, and tells you why.
- The marks of a disk that is not saved, such as an image in an image, last while the GUI runs.
- An export does not ask. It copies these files too, and names them in its last message and in the `notes` of the manifest.
- The view of raw bytes and the analyses do not ask. An analysis such as **Search file contents** can show a
  part of the file.

## Exporting files

![The Export dialog for two files: the output folder, and the options for deleted files and alternate data streams](../screenshots/61-export.png)

Export copies files to a folder on your computer. It uses the same hashes, safe file names and `cdexp-manifest.csv` as
`cdexp cp` (see [cli.md](cli.md#the-manifest)). The `command` column of the manifest is `gui`.

1. Select files and folders in the grid. To export the current folder, select nothing.
2. Click **Export**.
3. Make sure that the **Output folder** is correct. It must be an absolute path. The default is
   `HOME/cdexp-export/DISK-TIMESTAMP`. If the folder does not exist, Cloud Disk Explorer creates it.
4. Choose whether to **Include deleted files**. By default, the box is ticked if your selection contains a deleted entry.
5. If you do not want alternate data streams, clear **Include alternate data streams**. It is on by default, as in
   `cdexp cp`. When it is clear, the export is the same as `cp --no-streams`.
6. Click **Export**.

The export includes the contents of folders at all levels. It runs in the background. In Activities, you can follow it,
**Cancel** it, and copy the path of the output folder.

**If you cancel an export,** it stops before the next file, or at the next request to the source of the disk, whichever
comes first. The copy of the file that it was in is removed. Files that are already written stay, with their manifest rows.

**Exports never overwrite a file.** Some entries have the same path, for example a deleted file and its replacement.
This also occurs if you export the same file two times into one folder. These entries get a ` (deleted, ref N)` or ` (ref N)` suffix, and then a counter.
Cloud Disk Explorer sanitizes the file names from the disk, so nothing is written outside the output folder.

**When the export finishes,** Activities shows `Exported X of Y file(s) to FOLDER`, and the number of failures with the first
error.

- If a file fails, the export skips it and continues with the others.
- If the source of the disk is gone, the export does not try the files that are left. The message counts them. Each one has
  its row in the manifest, with notes that begin with `NOT EXPORTED:`.
- The message also counts symlinks, devices and the like, which have no contents to copy.

A stream that a search found (`NAME:STREAM`) is exported on its own as `NAME[STREAM]`, as `cdexp cp DISK 'PATH:STREAM'` does.

## Encrypted volumes

![The Unlock dialog of a BitLocker volume, with Azure Key Vault selected: boxes for the snapshot and the name of the key vault](../screenshots/62-unlock-key-vault.png)

These volumes can be locked: a BitLocker volume, a LUKS volume, and a ZFS dataset with native encryption. A locked volume
shows a lock icon, and "BitLocker, locked", "LUKS, locked" or "ZFS, locked" instead of a file system.

To unlock the volume, open **Unlock…** in one of these ways:

- Click the volume in the Explorer.
- Choose **Unlock…** from the `...` menu of the volume.
- Click **Unlock…** in the table of volumes of the disk overview.

Then choose a **Key source**:

| Key source | BitLocker | LUKS | ZFS |
|---|---|---|---|
| **Azure Key Vault (Azure Disk Encryption)** | yes | yes | no (not offered) |
| A file | **BEK file (.BEK)** | **Key file** | **Key file** (a raw or hex key) |
| Typed | **Recovery password** (48 digits in 8 groups of 6) | **Passphrase** | **Passphrase** |

- **Azure Key Vault** uses your `az login`, as `cdexp unlock --keyvault` does (see [cli.md](cli.md#unlock)). If you leave
  **Snapshot** empty, it uses the snapshot that `cdexp azure open` recorded for this disk name. You can also type the name or
  the resource ID of the snapshot. The request runs while you wait, and can take a few seconds.
- **Files** can be at most 64 KiB. The browser reads the file and sends it only to the local Cloud Disk Explorer server.
- **Passwords and passphrases** go into a password field.

**A data disk that was added to a VM after Azure Disk Encryption was enabled** is encrypted with its own key. But its snapshot
has no encryption settings. Cloud Disk Explorer then finds the vault through the VM that the disk is attached to, and tries
the keys in that vault. If the disk is no longer attached, type the vault in **Key Vault name (optional)**. Only the key that
unlocks the volume is saved.

**Archives.** An archive whose file list is encrypted (a 7z made with "encrypt file names") shows "Archive, locked". If only
the members are encrypted, you can browse the archive, and its description counts the encrypted members. To give the
password, use **Password…** in the disk overview.

For the two types, the **Archive password** dialog opens, with one password field. Cloud Disk Explorer checks the password on
an encrypted member (or on the file list), as `cdexp unlock --password-file` does. It then saves the password, and only you
can read it. If the password is wrong, Cloud Disk Explorer refuses it, and tells you which check failed.

**How a key is checked and saved.** Cloud Disk Explorer verifies the key exactly as `cdexp unlock` does: it unlocks the volume
and looks for a file system inside.

- If the key works, Cloud Disk Explorer saves it in the same key file that the CLI uses, and only you can read it. The GUI
  shows `Unlocked DISK / LABEL: ext inside. Key saved.` and refreshes the disk.
- If the key is wrong, the GUI tells you ("the key did not unlock this LUKS volume"), and nothing is saved.
- Keys are never shown again. They are never included in a response, an error message or a log.

After 5 failed attempts on one volume within a minute, Cloud Disk Explorer refuses more attempts ("too many failed unlock
attempts ...; try again in N s"). You can try again when a minute has passed since the first of them.

**A key that you save with the CLI** (`cdexp unlock`) works in the GUI after you choose **Refresh** on the disk. It is not
necessary to start the GUI again. **Refresh** reads the source URL and the volume list of the disk again.

**Detached headers.** A Linux VM with Azure Disk Encryption has a *detached header*: the LUKS header of the root volume
of its OS disk is a file, `/luks/osluksheader`, on a small boot partition. The GUI finds this header automatically, as the CLI
does. Thus, such a volume shows as "LUKS, locked", and you unlock it as any other LUKS volume.

For any other detached header, use the **Detached header** field of the Unlock dialog (LUKS only). Type `LABEL:PATH`: the volume
label, and the path of the header file on that volume, as for `cdexp unlock --header`.

| Volume state | Shown as | What you can do |
|---|---|---|
| Locked: no saved key, or a saved key that failed when the GUI tried it | Lock icon, and "BitLocker, locked" or "LUKS, locked" instead of a file system. The description starts with ``Bitlocker-encrypted, locked: unlock it here or run `cdexp unlock DISK -v LABEL ...` `` (`Luks-encrypted` for LUKS). | **Unlock…** only. There is no Open or Build index. |
| Key saved and working | The file system inside, for example NTFS. The description starts with `Bitlocker (unlocked with saved key)` (or `Luks (...)`). | Open and index it as usual. |

**How the GUI knows the file system inside.** The GUI reads this from `volumes.json` in the cache folder of the disk.
`cdexp unlock`, **Unlock…** and the CLI commands that open the volume write that file.

- If nothing is recorded yet, the GUI unlocks the volume one time with the saved key to find out. If that fails, the volume
  shows as locked.
- A saved key can stop working after the file system was recorded. The volume is then still in the list as unlocked, but it
  does not open. The error is `the saved key no longer unlocks volume LABEL; unlock it again`. Save a key that works with
  `cdexp unlock`, and then choose **Refresh** on the disk.

The GUI decrypts on your computer with the saved key. Only ciphertext is downloaded. See [cli.md](cli.md#unlock) and
[azure/disk-encryption.md](../azure/disk-encryption.md).

## Optical and Apple disk images

ISO, UDF, raw CD and DMG images open as any other disk does. They can be local or remote (a blob, or an HTTP(S) URL with range
support). Cloud Disk Explorer reads only the parts that you browse.

![The Windows Server ISO's UDF tree, read over HTTPS](../screenshots/39-windows-iso-udf.png)

- **One volume per directory tree.** An ISO can carry up to four trees over the same data: UDF, Rock Ridge, Joliet and ISO
  9660. They can disagree: a file can be missing from one, or have a different name in each. Thus, each tree is its own volume.
  - `0` is the richest tree: UDF, then Rock Ridge where it has names, then Joliet. The others are `0:rockridge`, `0:joliet`
    and `0:iso9660`.
  - A hybrid ISO also has an MBR or GPT. Most Linux install media are of this type. Its trees are `iso`, `iso:joliet`, ...,
    next to the partitions.
  - The file system column shows `ISO 9660` or `UDF`.
- **Raw CD images** (BIN, MDF, NRG, CloneCD IMG) with one data track open on their own. For a disc with more than one track,
  add `optical:DATA+DESCRIPTOR`, with `#TRACK` to select a data track. Cloud Disk Explorer refuses an audio track, and gives
  the reason. A data track in a later session (CD-Extra) is read in the address space of the whole disc, so its file system
  resolves.
- **DMG** images are decompressed chunk by chunk as they are read. An **HFS+** volume inside shows as `HFS+`. Each volume of an
  **APFS** container is its own volume, `LABEL:apfsN`. The container partition has the mark `(APFS container)`, and the name
  of the volume is in its description. These volumes need the optional `[apple]` install extra.
- **An encrypted DMG, sparse image or sparse bundle** shows as locked. Type its password in the **Image password** field on the
  page of the disk, and choose **Unlock**. Cloud Disk Explorer checks the password against the image, saves it so that only you
  can read it (as `cdexp unlock NAME -v image` does), and opens the disk. After five wrong passwords in a minute, you must
  wait. To add a sparse bundle, give its folder (or its `Info.plist`).
- **An encrypted APFS volume** (FileVault) shows `FileVault, locked`, with its password hint. **Unlock…** asks for its password
  or recovery key. Cloud Disk Explorer checks it against the keybag of the volume, and saves it so that only you can read it.
- **Extended attributes** on HFS+ and APFS are in the properties of a file, under **Extended attributes**. Examples are
  `com.apple.quarantine`, `com.apple.metadata:kMDItemWhereFroms`, and the resource fork as `com.apple.ResourceFork`. Each one
  has a download button. A search finds them, and an export writes them as `NAME[STREAM]`. On these volumes, Properties also
  shows the POSIX **Mode** (`-rw-r--r-- (0644)`).

For the details, the verification and what is not supported yet, see [cli.md](cli.md) and
[design/optical-and-apple-images.md](../design/optical-and-apple-images.md).

## EnCase images

![An EnCase image's overview](../screenshots/52-ewf-overview.png)

An EnCase image (`.E01`) opens as any other disk does, local or remote. Add its first segment file. Cloud Disk Explorer finds
the others (`.E02`, ...) beside it.

After **Format**, the disk overview shows one row for each fact that the image records about its acquisition:

- The case number, the evidence number, the examiner, the notes and the times
- The media, the number of segment files, and the set GUID
- The stored MD5 and SHA-1
- The sectors that the acquisition could not read.

Cloud Disk Explorer checks every chunk as it reads it. A damaged chunk is an error for the file that needs it.

**Check image…** runs `cdexp check-image` in the background. It is in the **Image check** row of the overview, and in the `...`
menu of the disk. It reads every chunk, checks it, and compares the MD5 and SHA-1 of the media with the stored ones. For each
hash, the results tab says `matches` or `DIFFERS`. It also lists damaged chunks and unread sectors.

Check image reads the whole image, unless you tick **Check a sample of the chunks only**
([`--sample`](cli.md#a-sample-of-the-chunks---sample)). Then:

- Only that share of the chunks has its checksum checked, and no hash is computed.
- The results begin with **A SAMPLE, NOT A VERIFICATION**.
- The seed (`--seed`) picks which chunks are checked. **Go on with an interrupted sample** is `--resume`.

![Check image on an EnCase image](../screenshots/53-ewf-check-image.png)

For the details, see [cli.md](cli.md#encase-images-e01) and [`check-image`](cli.md#check-image).

## Analyzing a volume

![The check-volume results](../screenshots/22-check-volume-results.png)

The **Analyze** menu runs the analyses of the command line on the volume. It is in the command bar of the folder view, and in
the `...` menu of a volume in the tree. The volume must be indexed.

Each analysis opens a dialog with the options of the command. The labels give the CLI flags. The analysis runs in the
background. Activities shows its progress, and you can cancel it there.

**Correct times by the logged clock changes** (`--clock-corrected`) is in these dialogs on an NTFS volume: Change journal, Event
logs, Shortcuts, Jump lists, Shellbags, Explorer history, Programs run, Prefetch, Execution evidence and Scheduled tasks.
Timeline and Browser history also have it. **The correction is an inference.** The results keep each recorded time as it was, and
add the corrected time in `time_corrected`. `clock_note` says why.

| Menu item | CLI | Saved as |
|---|---|---|
| Check volume… (NTFS, ReFS, FAT, exFAT, UDF, XFS, Btrfs): options to export bad clusters, slack and unowned clusters with hashes, to check RAM slack (NTFS), and to check every integrity stream (ReFS) | `check-volume` with `--extract-bad`, `--extract-slack`, `--extract-unowned`, `--ram-slack`, `--integrity` | text, JSON |
| Check archive… (archives: every member against its CRC-32 or checksums; zip local headers) | `check-archive --all` | text, JSON, CSV |
| Check timestamps… (NTFS, APFS, FAT, exFAT) | `check-times`, with `--only`, `--history` and `--also` | text, JSON |
| Change journal… (NTFS, ReFS) | `journal`, with `--reason`, `--since`, `--until`, `--name`, `--ref`, `--under`, `--keep-unresolved`, `--exclude`, `--closes-only`, `--lifecycles`, `--lifecycle-reason`, `--rules default` and `--summary`. A rules file of your own is for the command line only | CSV, JSON, bodyfile (text and JSON with `--summary`) |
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
| Any volume ▸ Browsers and profiles… | [`browser-profiles`](cli.md#browser-profiles) | CSV, JSON |
| Any volume ▸ AI agents and apps… | [`ai-agents`](cli.md#ai-agents) | CSV, JSON |
| Any volume ▸ AI agent settings… | [`ai-settings`](cli.md#ai-settings) | CSV, JSON |
| Any volume ▸ What starts by itself… | `persistence` (`all`) | CSV, JSON |
| Any volume ▸ Search file contents… | `grep` (`text`, `hex`, `regex`, `ignore_case`, `name`, `under`, `exclude`, `deleted`, `max_size`) | CSV, JSON |
| macOS ▸ Spotlight store… | `spotlight` (`deleted_only`, `grep`, `attributes`) | CSV, JSON |
| macOS ▸ .DS_Store files… | `ds-store` (`under`, `records`) | CSV, JSON |
| macOS ▸ Recent items… | `recent` | CSV, JSON |
| macOS ▸ Install history… | `installs` | CSV, JSON |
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
| Linux ▸ Audit log… | [`linuxaudit`](cli.md#linuxaudit), its options as there | CSV, JSON |
| Linux ▸ Containers… | [`containers`](cli.md#containers), its options as there | CSV, JSON |
| Linux ▸ Web applications… | [`webapps`](cli.md#webapps), its options as there | CSV, JSON |
| Linux ▸ XFS log… (XFS) | [`xfs-log`](cli.md#xfs-log), its options as there | CSV, JSON |
| Any volume ▸ Search free space… (ext, NTFS, FAT, exFAT) | [`free-search`](cli.md#free-search), its options as there | CSV, JSON |
| Linux ▸ Deleted ReiserFS files… (ReiserFS) | [`reiserfs-deleted`](cli.md#reiserfs-deleted), its options as there | CSV, JSON |
| Linux ▸ Deleted F2FS files… (F2FS) | [`f2fs-deleted`](cli.md#f2fs-deleted), its options as there | CSV, JSON |
| Any volume ▸ Carve pictures… (also in the disk's `...` menu, for the whole disk, and on a volume that has no index or does not open) | [`carve`](cli.md#carve): `--types`, `--free-only`, `--out`. [See below](#carve-pictures) | CSV, JSON |
| Any volume ▸ Hash sets… | [`hashset`](cli.md#hashset), its options as there | CSV, JSON |
| Any volume ▸ YARA scan… | [`yara`](cli.md#yara), its options as there | CSV, JSON |
| Any volume ▸ Packet captures… | [`pcap`](cli.md#pcap), its options as there | CSV, JSON |
| Any volume ▸ SQLite records… | [`sqlite`](cli.md#sqlite), its options as there | CSV, JSON |
| Windows artifacts ▸ Programs run… | [`launched`](cli.md#launched) | CSV, JSON |
| Any volume ▸ ZFS pool history… (ZFS) | [`zfs-history`](cli.md#zfs-history) | CSV, JSON |
| Any volume ▸ Cryptography inventory… | [`crypto-inventory`](cli.md#crypto-inventory) | CSV, JSON |
| Any volume ▸ MFT records… (also on a volume that has no index or does not open) | [`mft-search`](cli.md#mft-search) | CSV, JSON |
| Any volume ▸ Non-zero map… | [`nonzero-map`](cli.md#nonzero-map): `--start`, `--min-run`, `--granularity`, `--max-runs`, `--live` | CSV, JSON |

The artifact analyses are in four submenus (Windows artifacts, macOS, Linux, Any volume), so that the menu fits a small window.
If you leave the paths field of an analysis empty, it reads what the command reads with no PATH. The hint below the field tells
you what that is.

**Results.** When an analysis finishes, its results open in a tab. The tab shows the coverage and counts that the CLI prints,
the notes, and the rows in pages of 500.

If the text of a row is not in Unicode on the disk, the table has the column `text read as`. It gives the character set that the
text was read in, and how that is known. If it is a guess, compare the text with the disk. CSV files do not have this column.

- **Save as** writes the results in each of the formats of the command. The file is the same, byte for byte, as the output of the
  command line with the same options.
- Beside that file, the browser saves `NAME.provenance.json`, as the CLI writes beside an `--output` file. It gives the analysis,
  the volumes that it read, the exact build, and the SHA-256 and size of the file.
- To open the tab again, use **Open results** in Activities.
- The results stay until you clear the Activities list, or until the GUI stops. Until then, they are in a private folder
  (`~/.config/clouddiskexplorer/gui/results`, mode 0700), because they hold names and paths from the evidence.

**Incomplete results.** If the first note begins with `INCOMPLETE:`, something of the disk was not read, because its source did
not answer. The cause can be a server error, a lost connection or a network share that went away, after every retry.

- The note names the files. It also says when the run ended early. This occurs if the source is gone, or if 25 files in a row
  could not be read though the source answers. In the second condition, Activities tells you from the third file on, and you can
  cancel the run.
- The rows are then those that were found before. What comes after was not looked at.
- Run the analysis again. If the note says that folders were not read when the index was built, choose **Rebuild index** first. If
  you do not, the analysis would miss the same folders again.
- An activity that failed or was cancelled can have lost reads too. The `source_failures` of the job in the API has them.

**Retries.** While Cloud Disk Explorer tries a failed read again, Activities gives you this data after the first try: what failed,
how many times it tries again, and the longest time that this can take. **Cancel** stops the tries at any time. The job says
`Cancelling` until it has ended. An analysis keeps the rows that it found before. For the same on the command line, see
[Exit status](cli.md#exit-status).

### What hashing would read

To compare contents (`--hash`), Cloud Disk Explorer reads files from the two volumes. On a cloud disk, this is a download.

In the **Compare with…** dialog, **Show what hashing would read** counts this first. It uses the other options of the dialog, and
reads no contents of files ([`--hash-estimate`](cli.md#what-a-hashed-diff-would-read)). It shows a sentence for the size limit
that you typed (or for no limit). It also shows a table of the files, the bytes and, for a remote disk, the download under each
limit.

The dialog stays open, so you can change the options and ask for the estimate again. If you close the dialog, a count that still
runs is cancelled.

**The estimate is not a limit.** A run can download more, for example when the disk of the cache is full. **Most to download from
remote disks** (`--fetch-limit`) is a limit: the comparison stops with an error before it goes over. What it found until then is
not the whole result.

### Carve pictures

**Carve pictures…** looks for JPEG, PNG, GIF, BMP and TIFF pictures by their contents, also where no file is left that names
them. It uses PhotoRec, a separate program. When PhotoRec is not installed, the dialog says how to install it.

1. Open the dialog:
   - For one volume, select **Analyze**, then **Any volume**, then **Carve pictures…**.
   - For the whole disk, select **Carve pictures…** in the `...` menu of the disk.
2. Read what the carve needs. For a plain raw image, PhotoRec reads the image file itself. In all other cases, cdexp first copies
   the whole disk or volume to this computer. **If the disk is in a cloud, this downloads it.**
3. Select the kinds of pictures.
4. To leave out the pictures of files that are still there, select **Only the space that the file system marks free**. This is
   possible for a volume with ext, NTFS, FAT or exFAT.
5. Type the output folder, and select **Run**.

The activity shows how far the carve is. **Cancel** stops it. The results have one row for each picture, with its size, its hashes
and its place on the disk. Select the name of a picture to see it. The pictures are in the output folder, with their hashes in
`cdexp-manifest.csv`. If you move or change a picture there, the results do not show it any more: cdexp shows it only while its
SHA-256 is the one that it recorded. If a hash-set job matched the same contents to a known-bad set, the GUI asks you first. A web browser cannot draw a TIFF picture: open it from the folder.

**A carved picture has no name, folder or times of its own.** Its name comes from PhotoRec, which makes it from the place where it
found the picture. For what carving cannot find, read [Limits of carving](cli.md#limits-of-carving).

## Azure view

The cloud button in the activity bar shows the Azure view. It does what `cdexp azure` does, with your `az login`:

- **Disks and snapshots** of the chosen subscription (`azure disks`). The list shows the resource group, the location, the size,
  the state, and the VM or source disk. A warning tells you when a key is needed because of Azure Disk Encryption.
- **Open…** (`azure open`): type a name and a SAS lifetime. For a disk (not a snapshot), you must also tick
  **Create an incremental snapshot first**. **This writes to your subscription.** The disk itself is never read.
- **Opened**: the names that you opened in this way, with their expiry.
  - **Renew…** is `azure renew`.
  - **Close…** is `azure close`: it revokes the SAS and removes the name. **Also delete the snapshot** is offered only for
    snapshots that Cloud Disk Explorer created.
- **Preserve…** (`azure preserve`), on each opened name: type the destination (`ACCOUNT/CONTAINER[/BLOB]`) and select the options.
  - The options are: create the container, SHA-256 of the copy, compare with the source, a legal hold tag, and retention days.
    `--resume`, `--subscription` and `--custody-dir` are only on the command line.
  - It runs as an activity. When it finishes, the activity gives the copy, its SHA-256 and the path of the chain-of-custody record.

## AWS view

![The AWS view](../screenshots/32-aws-view.png)

The button with a cloud and a cube in the activity bar shows the AWS view. It does what `cdexp aws` does, with your AWS CLI
sign-in (`aws login`, `aws sso login`, or keys in the environment). Cloud Disk Explorer stores no credentials.

- **Profile** (`--profile`): an AWS CLI profile from the configuration of this computer, or one that you type. If it is empty, the
  view uses `$AWS_PROFILE` or the default chain.
- **Region** (`--region`): if it is empty, the view uses the region of the profile.
- **List** shows the account (`aws accounts`) and the **Volumes and snapshots** of the region (`aws disks`), in groups by the
  instance that they belong to. It shows the size, the state, the encryption, and the source volume and start time of a snapshot.
  - If the sign-in is missing or expired, the error tells you to run `aws login --profile PROFILE` in a terminal, and then to
    refresh.
  - The list includes snapshots that another account shared with this one, with the mark "shared by ACCOUNT". It does not include
    public snapshots.
  - "encrypted" is EBS encryption at rest, with a KMS key. If the sign-in may use the key (`kms:Decrypt`), the snapshot reads as
    usual. An encrypted row tells you this below it. If EBS cannot use the key, the snapshot does not open, and the error gives the
    next step.
  - BitLocker or LUKS inside the guest is separate. It is not in the list, and you unlock it after you open the snapshot.
- **Open…** (`aws open`): type a name.
  - A snapshot is saved as an `ebs://` source. Cloud Disk Explorer reads it block by block with the EBS direct APIs. You cannot open
    a snapshot that is not `completed`.
  - To open a volume, you must tick **Create a snapshot first**. **This writes to your AWS account:** a snapshot with the tag
    `CreatedBy=CloudDiskExplorer`, which takes minutes for a large volume. The volume itself is never read.
  - It runs as a job in Activities.

![Open… on an EBS volume](../screenshots/33-aws-snapshot-and-open.png)

- **Opened**: the names that you opened in this way, with the snapshot, the region and the profile. **Close…** (`aws close`)
  removes the name. **Also delete the snapshot** is offered only for snapshots that Cloud Disk Explorer created.
- **Preserve…** (`aws preserve`), on each opened name: the region for the copy, a KMS key, governance lock days, SHA-256 of the
  copy, compare with the source, and resume. These are all the options of the command, but not `--custody-dir`.
  - If you tick compare, the copy is also hashed.
  - It runs as an activity. When it finishes, the activity gives the snapshot ID, the region and the SHA-256 of the copy. It
    also tells you if the copy was locked, and gives the path of the chain-of-custody record.

## Google Cloud view

![The Google Cloud view](../screenshots/35-gcp-view.png)

The next button shows the Google Cloud view. It does what `cdexp gcp` does, with your `gcloud` sign-in.

Google Cloud has no API that reads snapshot data. Thus, when you open a snapshot, Cloud Disk Explorer starts a small **reader VM**.
A disk that is made from the snapshot is attached to it read-only. Cloud Disk Explorer connects to the reader VM through an IAP
tunnel (see [cli.md](cli.md) and [design/gcp.md](../design/gcp.md)).

- **Project** (`--project`): the projects that gcloud can see. The view opens on the project that you chose last in this browser,
  and if there is none, on the default of gcloud. It skips a project that does not have Compute Engine enabled, and a note tells you
  which one.
- **Disks and snapshots** (`gcp disks`) lists them by VM instance, with the zone, the size, the state, and the source disk of a
  snapshot.
  - The list shows whose key encrypts a disk, when it is not a key of Google: "customer-managed key", "customer-supplied key", or
    "customer's key, kind not known". Below such a row is what is necessary to read the disk.
  - You cannot open a disk under a customer-supplied key (CSEK). The job fails, with the reason, before anything is created.
- **Open…** (`gcp open`): type a name, and set these options:
  - **Zone** (`--zone`): if it is empty, the zone of the source disk is used.
  - **Delete the reader VM after (hours)** (`--hours`, 0.17 to 168, default 8): Google deletes the reader VM then, even if Cloud Disk
    Explorer is not running.
  - **Spot VM** (`--spot`): 60-91% cheaper, but Google may reclaim it at any time.
  - **Start a new reader even if one is running in this zone** (`--new-reader`): if you do not tick this, a reader that this computer
    started in the zone is used again. The snapshot is attached to it as another read-only disk. This takes about 30 seconds
    instead of about a minute.
  - For a disk, **create a snapshot of it first** (`--snapshot`). You must tick this.

  The warning in the dialog says what it writes to the project: a disk, an e2-small VM and an IAP firewall rule. **They cost money
  until you close them.** It runs as a job in Activities.

![Open… on a Google Cloud snapshot](../screenshots/36-gcp-open-reader.png)

- **Opened (reader VMs running)**: each name with its snapshot, project, zone and reader VM, the device when it shares a reader,
  Spot, and when Google deletes the VM.
  - **Close…** (`gcp close`, a job) deletes the reader VM and its disk. On a shared reader, it detaches and deletes only this disk.
    When no reader is left, it also deletes the IAP firewall rule.
  - **Also delete the snapshot** is offered only for snapshots that Cloud Disk Explorer created.
- **Preserve…** (`gcp preserve`), on each opened name: the evidence project (required), the name of the copy, the storage location,
  SHA-256 of the copy (through a reader VM, closed afterwards), compare with the source (through the reader of this name), and
  resume. These are all the options of the command, but not `--custody-dir`.
  - Google has no snapshot lock, as the dialog says. Thus, the permissions of the evidence project protect the copy.
  - It runs as an activity. When it finishes, the activity gives the copy, whether its content was read, its SHA-256, and the path of
    the chain-of-custody record.
- **Leftover disks**: Google deletes a reader VM at its time limit. But the disk that was made from the snapshot stays, and **you
  continue to pay for it**. (Google refuses auto-delete on a disk that is attached read-only.) The view then shows a warning with a list
  of the disks, their zone and their size.
  - **Delete leftover disks (gcp cleanup --yes)** deletes the disks that this computer made, and forgets the names that read them.
    When no reader is left, it also removes the firewall rule that it made. The snapshots stay.
  - A disk that is not shown to be made by this computer says so, and is not deleted ([`gcp cleanup`](cli.md#gcp-cleanup)).
- **Turns**: in one project, only one activity at a time opens, closes or cleans up readers. This includes `cdexp gcp` in a terminal
  on this computer.
  An activity that waits for another one says so. **Delete leftover disks** waits 20 seconds, and then asks you to try again.

## Cases

The case button in the title bar says whether a case is open. It is also the menu for everything that you can do with a case. It
does what `cdexp case` does in a terminal, to the same case. A case that you open here is also open in a terminal, and the other
way round.

**To open or start a case,** click **No case open**, and then **Open or start a case…**. Fill in these fields:

- **The case folder.** Type its full path, or use **Browse…**. This shows the folders of this computer, one level at a time: names
  of folders only, never files. **Show hidden folders** also lists the folders whose names begin with a dot. **New folder** makes a
  folder there, private to you, and puts it in the field. **Keep the case folder off the evidence.**
- **A case name or number.** If you leave this empty, it is the name of the folder.
- **The authority** that the examination is under. You can also set this later.

If the folder does not exist, Cloud Disk Explorer makes it. If the folder already holds an examination record, Cloud Disk Explorer
checks the record first. If every line still verifies, the case continues (**Reopen case**). Nothing is added to a record that does
not verify.

**Recently opened cases** lists the last ten case folders that this GUI opened, newest first. Click one to fill the field. Click × to
take one off the list: this does not touch the folder or its record. Only the paths of the folders are kept, in
`gui/recent-cases.json` in the configuration folder. A folder that no longer holds a record has a mark that says so.

**To check or report on a closed case,** click **No case open**, and then **Check or report on a closed case…**. Name a case folder
(or use **Browse…**). You can **Check** its record or save its draft report. This does not open the case, and adds nothing to the
record.

**While a case is open,** click **Case: NAME · recording** for these commands:

- **Notes and bookmarks…** (see [Case notes and bookmarks](#case-notes-and-bookmarks))
- **Set the authority…**: the authority is recorded with each action from that line on. Earlier lines keep what they had.
- **Check the record…**: compares each line with the one before it, as `cdexp case verify` does, and shows the last hash of the record.
- **Draft report (Markdown)** / **(JSON)**: the draft sections of `cdexp case report`. The browser saves them where you choose. **It is
  a draft for you to complete,** and says so. It lists the exports in the record of the case, from the GUI and from the command line. It compares
  each copy with its manifest. If some copies are not the whole files that they were copied from, the message says how many. The top of the draft says this too.
- **Close the case…**: after this, nothing is recorded until a case is open again. It shows the number of lines of the record and its
  **last hash**. **Put that hash in your notes:** a later rewrite of the record cannot match it. A job that still runs ends in the
  record of that case all the same.

The lines about the case itself that are made here (opened, reopened, authority, closed) carry `"via": "gui"` in the record. The lines
that a terminal makes do not carry this. Agents that work through the MCP server cannot use these commands: to open and close a case is
the task of the examiner.

## Case notes and bookmarks

While a case is open, the title bar says **Case: NAME · recording**, and also has **Notes**.

- **Notes** lists the notes and bookmarks of the case, in the sequence of the record. To add a note, use **Add note**.
- **To record a file or folder in the case,** right-click it in a folder, and choose **Bookmark…**. The bookmark records where the item is
  and what it was (size, times), with your note. For a file, it also records the SHA-256 if **Read the file and record its SHA-256** is
  ticked (the default).

Each note and bookmark is a line of its own in the examination record of the case, in the same chain as all the other lines. Thus,
`cdexp case verify` finds a later change to it, unless it is the last line of the record. To find that change also, compare
the last hash with the one in your notes (see [the examination record](../forensics/evidence-handling.md#examination-record)).
To list them in a terminal, use `cdexp case notes`.

If no case is open, **Bookmark…** is greyed out and **Notes** does not show, because there is nowhere to record them.

## Settings

To see the settings, click **Settings** in the title bar. Cloud Disk Explorer saves a change immediately, in the file
`gui/settings.json` in the configuration folder. If a case is open, the case also records the change.

| Setting | Initial value | Function |
|---|---|---|
| **Ask before downloading a file a hash-set job matched to a known-bad set** | On | Cloud Disk Explorer asks you before it downloads the file (see [Downloading a file](#downloading-a-file)). The **known-bad** mark on the file does not change with this setting |
| **The file viewer shows at most (MiB)** | 8 | You can set a value from 1 to 100. If a file is larger, the text view and the hex view show only the start of the file, and tell you. The viewer does not show a larger picture (see [Viewing a file](#viewing-a-file)) |
| **Reuse bytes already read from a web source that has no strong version marker** | Off | See [Web sources without a strong ETag](#web-sources-without-a-strong-etag) |

### The cache's folders of local images

Cloud Disk Explorer keeps a folder with the indexes of each local image that you open, and does not delete it by itself. To see how
many there are, click **Look at the cache** in Settings. The list shows how many folders are of an image that is there, missing, or
changed, and how many an earlier version made.

To delete the folders of one kind, click **Delete** beside it, and confirm. Only indexes are deleted, never an image.
**An image on a drive that is not connected is also shown as missing.** If an image is gone, its index can be all that is left of
the names and times in it. [`cdexp cache --all`](cli.md#cache) lists each folder with its image.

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

**About** in the title bar shows:

- The version and the licence (AGPL-3.0-or-later)
- The statement that Cloud Disk Explorer is an independent open-source project, not affiliated with, endorsed, sponsored or supported by
  Microsoft, Amazon or Google, with their trademark notices
- A link to the licences of the bundled components (third-party notices).

The text comes from the server, so it is the same as the text that `cdexp about` prints.

## Removing a disk

Choose **Remove from list** from the `...` menu of the disk. On the command line, this is `cdexp remove NAME`. It removes the name from
`sources.json`. **It does not delete the cache, the index or the saved keys.**

You cannot remove a disk in this way if you opened it from the Azure, AWS or Google Cloud view (`azure open`, `aws open`, `gcp open`).
You also cannot add its name again. Such a disk has a SAS file, an access grant, or a reader VM and its token. Only **Close…** cleans
these up. **Remove from list** tells you this. Use **Close…** in that view (`cdexp azure close`, `aws close`, `gcp close`).

**A reader VM costs money** until you close it or it reaches its time limit.

## Parity with the command line

Most CLI commands have a GUI equivalent. The table that marks those with none is in the
[API reference](../reference/gui-api.md#parity-with-the-command-line).

## Security model

The GUI is a web server on your computer. These measures keep other local users, other websites in your browser, and other processes from
using it:

| Measure | What it does |
|---|---|
| Localhost only | The server binds to `127.0.0.1`, so other machines cannot connect. |
| Host header check | Requests are refused (HTTP 421) unless the `Host` header is exactly `127.0.0.1:PORT` or `localhost:PORT`. This defeats DNS rebinding, where a hostile website points its own domain name at 127.0.0.1. |
| Session token | A random token is created each run. Every API request must send it in the `X-Cdexp-Token` header. The token is never accepted in a URL query string. |
| Unlock keys | Unlock keys are verified and saved like `cdexp unlock`, never echoed, and failed attempts are limited to 5 per volume per minute. |
| Launch file | Cloud Disk Explorer does not put the token on a browser command line, where other local users could read it from the process list. It writes a small HTML page into `$CDEXP_CONFIG/gui/`, and opens the browser on that file. The page redirects to the session link. The folder has mode 0700 and the file has mode 0600. On Windows, they have an access list for you, SYSTEM and Administrators. Cloud Disk Explorer deletes the file after 15 seconds and when the server stops. |
| URL fragment | The token is in the `#token=` fragment, which browsers do not send to servers or in `Referer` headers. The page moves it into session storage and removes it from the address bar. |
| Download tickets | A plain download link cannot send a header. So the page first asks the API (with the token) for a ticket, and puts only the ticket in the link. A ticket is random, works one time, and expires after 60 seconds. It is only for the item that the page asked for: one entry and stream of a volume, one range of bytes, or one analysis result. Only the three download routes (a file, raw bytes, and an analysis result) accept a ticket in place of the token. |
| No CORS | The server sends no `Access-Control-*` headers and refuses `OPTIONS` requests. JSON request bodies must have `Content-Type: application/json`, which other websites cannot send without a preflight. So other origins can neither call the API nor read its responses. |
| Response headers | `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin`. Pages also get a strict `Content-Security-Policy`. API responses are `Cache-Control: no-store`. |
| No secrets in responses | Error messages have URL query strings removed, and every JSON response is checked for the SAS tokens (and Google Cloud reader tokens) of the open disks. A URL file's contents are never echoed. |
| Quiet logging | The server does not print request paths in the terminal, because they can name evidence files. The exception is the one line that it prints for an unexpected error. That line is escaped like the output of the CLI. |

**What this does not protect against:**

- A person who has the session token can use the API as you, while the server runs. They can get the token from the `--no-browser` output or
  the session storage of your browser, for example. They can then read any file that you can read, through `@FILE` disk entries. They can also
  export to any folder that you can write to.
- Other processes that run as your user can read your configuration folder, your saved keys and your SAS files directly. The GUI does not
  add protection against them.

For the full threat model, see [SECURITY.md](../../SECURITY.md).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "This page needs its session link" | The tab has no token. Use the link from the current `cdexp gui` run, or start it again |
| "Cannot reach the Cloud Disk Explorer server. Is it still running?" | The server stopped. Start `cdexp gui` again, and open the new link |
| A disk shows "Can't open: ..." | Find the cause in the table below. The hint in the disk overview depends on the error. Then choose **Refresh**, or click the error |
| "NAME is an encrypted Apple disk image ...: enter its password" | Type the password of the image on the page of the disk, and choose **Unlock**. You can also run `cdexp unlock NAME -v image`, and then **Refresh** the disk |
| Reads fail on a disk that opened earlier in this session | The SAS URL probably expired. Renew it (`cdexp azure renew NAME`), or add the disk again with the same name. Then choose **Refresh** on the disk. This reads the source URL again and opens the disk again. It does not occur while an index build or export on that disk is in progress |
| An unlocked volume still shows as locked | Choose **Refresh** on the disk, for example after `cdexp unlock` on the command line. If it is still locked, the saved key no longer unlocks the volume. Unlock it again |
| "too many failed unlock attempts for volume ...; try again in N s" | 5 attempts with a wrong key failed within a minute. Wait the number of seconds that the message shows, then check the key and try again |
| A volume shows "unknown" and cannot be opened | No supported file system was recognized, or one was recognized that cannot be read yet. Put the pointer on the volume to see its description. For the second cause, the description ends with `(not readable yet: REASON)` |
| "volume ... is not indexed yet" | Build the index |
| `missing or wrong X-Cdexp-Token` when using the API directly | Send the token in the `X-Cdexp-Token` header. See [../reference/gui-api.md](../reference/gui-api.md) |
| `bad Host header` | Use `127.0.0.1:PORT` or `localhost:PORT`, not another host name |

If a disk shows "Can't open: ...":

| Disk | Cause and fix |
|---|---|
| An Azure SAS URL | The URL expired or is wrong. Renew it (`cdexp azure renew NAME`), or add the disk again with the same name and a new URL |
| An EBS snapshot (`EBS` or `aws:` in the error) | The AWS sign-in expired. Run `aws login` (or `aws sso login`) |
| A Google Cloud disk (`gcp`, `IAP` or `reader VM` in the error) | Make sure that gcloud is signed in and that the reader VM is running. Google deletes the VM at its time limit. If it is deleted, open the snapshot again |
| A local image | The path of the image possibly no longer exists |
