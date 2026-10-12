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
- [Downloading a file](#downloading-a-file)
- [Exporting files](#exporting-files)
- [Encrypted volumes](#encrypted-volumes)
- [Removing a disk](#removing-a-disk)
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
| Title bar | **Cloud Disk Explorer**, and the version |
| Activity bar (far left) | Explorer, **Add disk**, and a button to show or hide Activities |
| Explorer | The tree: **Disks**, then each saved disk, its volumes, and their folders |
| Tabs | One tab per opened volume (and one per disk overview). Middle-click a tab to close it. |
| Command bar | Back, Forward, Up, **Refresh**, **Download**, **Export**, **Copy path**, **Show deleted**, **Properties**, and the filter and search box |
| Address bar | A breadcrumb: `DISK / Volume LABEL (FS, SIZE)` and the folders down to the current one |
| File grid | The folder's contents, or search results |
| Status bar | Item count, deleted count, and the number and total size of selected items |
| Properties | Everything the index knows about the selected item, or about the disk on a disk tab |
| Activities | Index builds and exports, with progress |

The panes can be resized by dragging the splitters. The theme follows your operating system's light
or dark setting.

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
Local images
Unplaced SAS URLs
```

and below each disk, as before: volumes → the filesystem root → folders.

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
  SAS token), size, format (VHD type or raw image), written size, and a table of volumes with their
  filesystem, size, description and index state, and **Open**, **Build index** or **Unlock…**
  buttons.
- Expand a disk to see its **volumes**. Each shows its label (`Volume 0`, or `lvm:VG/LV`), the
  filesystem, the size, and `not indexed` if there is no index yet. Hover for the partition
  description and offset.
- Click a volume to open it in a tab. Expand an indexed volume to see its folders. Folders load as
  you expand them. The tree shows live folders only; deleted ones appear in the grid.
- A locked encrypted volume shows a lock icon. Clicking it opens **Unlock…** (see
  [Encrypted volumes](#encrypted-volumes)).
- The `...` menu on each item has more actions: **Open overview**, **Refresh** and
  **Remove from list** for disks; **Open in new tab** and **Build index** or **Rebuild index** for
  volumes (**Unlock…** instead, for a locked volume); **Open in new tab** for folders.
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

Names with a leading space, or a trailing dot or space (`'...'`, `'. .'`, `'file. .'`), are shown
in single quotes, as `cdexp ls` prints them, here and in the tree, the breadcrumbs and the
Properties pane. Windows strips trailing dots and spaces, so its own tools can't show or open these
entries. When the open folder itself has NTFS alternate data streams (the root directory too), a
banner above the grid names them, with a download link for each.

| Action | Mouse | Keyboard |
|---|---|---|
| Select | Click | Up, Down, Page Up, Page Down, Home, End |
| Extend the selection | Shift+click | Shift with the keys above |
| Add or remove one item | Ctrl+click or Cmd+click | |
| Select all | | Ctrl+A or Cmd+A |
| Clear the selection | | Escape |
| Open a folder, or download a file | Double-click | Enter |
| Up one level | | Backspace |
| Back, Forward | | Alt+Left, Alt+Right |

### Properties pane

For a file or folder, the Properties pane shows:

- **General**: name, path, kind, size (with exact bytes), whether it is deleted, the MFT record
  (segment) number on NTFS or the inode number elsewhere, the link target for symbolic links, the
  disk and the volume.
- **Timestamps**: created, modified, changed (on NTFS, "MFT entry changed") and accessed, in UTC with
  full sub-second precision. On NTFS these are the `$STANDARD_INFORMATION` times. If one is more
  than a second earlier than its `$FILE_NAME` counterpart, it is marked "Earlier than the $FILE_NAME
  time: possible timestomping".
- **NTFS metadata**, when present: the owner and group SIDs; the 8.3 short name, with a warning when
  it isn't derived from the long name; the object ID and birth volume, object and domain IDs (with
  the time and node of version 1 UUIDs); the extended attributes, each with its size, its `NEED_EA`
  flag, what it is when Windows writes it itself, and a preview, with a warning when any is not one
  of Windows' own; and a marker for files that took part in an NTFS transaction (TxF). This is the
  same as `cdexp stat`; see [screenshot 18](../screenshots/18-extended-attributes-properties.png).
- **$FILE_NAME timestamps** (NTFS): created, modified, changed and accessed; the 8.3 name's copies
  when they differ; and the **time pattern** of all eight times in the notation of Galhuber and Luh
  (ARES 2021). NTFS times are marked "(whole second)" or "(whole millisecond)" when the digits
  below are zero.
- **Alternate data streams** (NTFS): each stream's name and size, with a download button.

Copy buttons next to the name, path and number put them on the clipboard.

On a disk tab, the pane shows the disk's source, size, VHD type, written size and volumes.

## Adding a disk

<!-- screenshot: the Add disk dialog -->

1. Click **Add disk** (the `+` in the activity bar or the Explorer header).
2. Enter a **Display name**: up to 100 characters, without `/`, `\` or control characters.
3. In **SAS URL**, enter one of:
   - a read-only SAS URL for a disk snapshot,
   - `@/path/to/file.sas`, the path of a file that holds the URL (Cloud Disk Explorer re-reads the file, so a
     renewed SAS written to it is picked up),
   - the path of a local raw or fixed-VHD image.
4. Click **Add**.

The URL field is a password field. Cloud Disk Explorer stores the URL in `sources.json` with mode 0600, and only
ever shows it back without its query string. A file given with `@` must contain exactly one `http://`
or `https://` URL; its contents are never shown, even in error messages.

Adding a disk under an existing name replaces it, which is how you give a disk a new SAS URL after
the old one expires. To create the snapshot and the SAS URL, use `cdexp azure open` on the command
line (see [cli.md](cli.md#azure-open)). Disks opened that way appear in the GUI automatically.

## Building an index

Browsing and searching need a local index of the volume, the same one the CLI uses. Building it
reads the filesystem metadata once: the whole `$MFT` on NTFS, inode tables and directories on ext,
or inode B+trees, inode chunks and directories on XFS. On FAT and exFAT Cloud Disk Explorer walks the directories.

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
- **Copy path** copies the selected paths (one per line), or the current folder's path.
- **Refresh** reloads the folder or the search.

Paths and names are shown as the filesystem stores them. NTFS orphans (entries whose parent no
longer exists) are under `/$Orphan`.

## Deleted files

On NTFS, the index includes MFT records that are no longer in use. They appear in the grid dimmed
and struck through, with a **Deleted** marker. Other filesystems do not show deleted entries.

- **Show deleted** in the command bar hides or shows them. The status bar says how many are hidden.
- A deleted file and the live file that replaced it can have the same path. The GUI keeps track of
  the exact entry you select (by path and MFT number), so downloads, exports and properties use
  the one you chose.
- Downloading or exporting a deleted file reads the clusters its metadata still points to. They may
  have been reused by other data, so treat the content as best effort.

## Downloading a file

Select one file and click **Download**, double-click it, or press Enter. Your browser saves it under
the file's name. To download an alternate data stream, use the download button next to the stream
in the Properties pane; it is saved as `NAME_STREAM`.

On NTFS, the Properties pane also offers the other things `cdexp cat` can write:

| Button | CLI | Saved as |
|---|---|---|
| **Download file slack** (files) | `cat --slack` | `NAME.slack` |
| **Download MFT record slack** (files and folders) | `cat --record-slack` | `NAME.record-slack` |
| **Download raw (past valid data length)** (when the valid data length is below the size) | `cat --raw` | `NAME.raw` |

Downloads are not hashed or logged in a manifest. For evidence, use Export.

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
you can **Cancel** it and copy the output folder path. Cancelling stops before the next file; files
already written stay, with their manifest rows.

Exports never overwrite a file. Entries that would land on the same path (for example a deleted
file and its replacement, or exporting the same file twice into one folder) get a
` (deleted, ref N)` or ` (ref N)` suffix, then a counter. File names from the disk are sanitized so
nothing is written outside the output folder.

When the export finishes, Activities shows `Exported X of Y file(s) to FOLDER`, and the number of
failures with the first error. A file that fails is skipped and the rest continue.

A stream found by a search (`NAME:STREAM`) is exported on its own as `NAME[STREAM]`, as
`cdexp cp DISK 'PATH:STREAM'` does.

## Encrypted volumes

<!-- screenshot: the Unlock dialog for a BitLocker volume, with Azure Key Vault selected -->

A locked BitLocker or LUKS volume shows a lock icon and "BitLocker, locked" or "LUKS, locked"
instead of a filesystem. To unlock it, open **Unlock…** in one of these ways:

- click the volume in the Explorer,
- choose **Unlock…** from the volume's `...` menu,
- click **Unlock…** in the disk overview's volume table.

Then choose a **Key source**:

| Key source | BitLocker | LUKS |
|---|---|---|
| **Azure Key Vault (Azure Disk Encryption)** | yes | yes |
| A file | **BEK file (.BEK)** | **Key file** |
| Typed | **Recovery password** (48 digits in 8 groups of 6) | **Passphrase** |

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

Cloud Disk Explorer verifies the key exactly as `cdexp unlock` does: it unlocks the volume and looks for a
filesystem inside. It saves the key (mode 0600, in the same key file the CLI uses) only if the key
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

| Volume state | Shown as | What you can do |
|---|---|---|
For any other detached header, enter it in the Unlock dialog's **Detached header** field (LUKS
only) as `LABEL:PATH`: the volume label and the path of the header file on that volume, as
`cdexp unlock --header` takes it.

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

## Analyzing a volume

![The check-volume results](../screenshots/22-check-volume-results.png)

The **Analyze** menu (in the folder view's command bar, and in a volume's `...` menu in the tree)
runs the command line's analyses on the volume. Each opens a dialog with the command's options,
labelled with their CLI flags, and runs in the background (Activities shows its progress; it can be
cancelled). The volume must be indexed.

| Menu item | CLI | Saved as |
|---|---|---|
| Check volume… (NTFS) | `check-volume` | text, JSON |
| Check timestamps… (NTFS) | `check-times`, with `--only`, `--history` and `--also` | text, JSON |
| Change journal… (NTFS) | `journal`, with every filter, `--rules` and `--summary` | CSV, JSON, bodyfile (text and JSON with `--summary`) |
| Index slack… (NTFS) | `index-slack`, with `PATH` and `--all` | CSV, JSON, bodyfile |
| Timeline… | `timeline` | bodyfile |
| Collect… | `collect`: targets, `--deleted`, `--no-streams`, and either `--dry-run` or a folder to copy into (an export, with the manifest) | text (dry run) |
| Compare with… | `diff`: this volume is A; pick disk and volume B, and `--only` | text, JSON |
| Page ranges… (the disk's `...` menu, and the disk overview) | `pageranges` | text |
| Check disk… (the disk's `...` menu, and the disk overview) | `check-disk` | text, JSON |

When an analysis finishes, its results open in a tab: the coverage and counts the CLI prints, notes,
and the rows in pages of 500. **Save as** writes the results in each of the command's formats, and
the file is the same, byte for byte, as the command line's output with the same options (the GUI
runs the same code; `tests/test_gui_parity.py` checks every format). **Open results** in Activities
reopens the tab. Results stay until the Activities list is cleared or the GUI stops; they are kept
in a private folder (`~/.config/clouddiskexplorer/gui/results`, mode 0700) meanwhile, since they
hold names and paths from the evidence.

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

## Removing a disk

Choose **Remove from list** from the disk's `...` menu (`cdexp remove NAME` on the command line).
This removes the name from `sources.json`. It does not delete the cache, the index, saved keys, or
a SAS file created by `cdexp azure open`, and it does not revoke access in Azure. Use Close… in the
Azure view, or `cdexp azure close`, for that.

## Parity with the command line

Every CLI command has a GUI equivalent; the table is in the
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
| Launch file | Cloud Disk Explorer does not put the token on a browser command line, where other local users could read it from the process list. It writes a small HTML page that redirects to the session link into `$CDEXP_CONFIG/gui/` (directory mode 0700, file mode 0600), opens the browser on that file, and deletes the file after 15 seconds and when the server stops. |
| URL fragment | The token is in the `#token=` fragment, which browsers do not send to servers or in `Referer` headers. The page moves it into session storage and removes it from the address bar. |
| Download tickets | A plain download link cannot send a header. So the page first asks the API (with the token) for a ticket, and puts only the ticket in the link. A ticket is random, works once, expires after 60 seconds, and is bound to one disk, volume, entry and stream. |
| No CORS | The server sends no `Access-Control-*` headers and refuses `OPTIONS` requests. JSON request bodies must have `Content-Type: application/json`, which other websites cannot send without a preflight. So other origins can neither call the API nor read its responses. |
| Response headers | `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin`. Pages also get a strict `Content-Security-Policy`. API responses are `Cache-Control: no-store`. |
| No secrets in responses | Error messages have URL query strings removed, and every JSON response is checked for the SAS tokens of the open disks. A URL file's contents are never echoed. |
| Quiet logging | The server does not log request paths to the console, because they can name evidence files. |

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
| A disk shows "Can't open: ..." | The SAS URL expired or is wrong, or the image path no longer exists. Renew it (`cdexp azure renew NAME`) or add the disk again under the same name with a new URL, then **Refresh** (or click the error). |
| Reads fail on a disk that opened earlier in this session | The SAS URL probably expired. Renew it (`cdexp azure renew NAME`) or add the disk again under the same name, then choose **Refresh** on the disk. **Refresh** re-reads the source URL and reopens the disk, unless an index build or export on that disk is running. |
| An unlocked volume still shows as locked | Choose **Refresh** on the disk (for example after `cdexp unlock` on the command line). If it is still locked, the saved key no longer unlocks the volume: unlock it again. |
| "too many failed unlock attempts for volume ...; try again in N s" | 5 attempts with a wrong key failed within a minute. Wait the number of seconds shown, then check the key and try again. |
| A volume shows "unknown" and cannot be opened | No supported filesystem was recognized. |
| "volume ... is not indexed yet" | Build the index. |
| `missing or wrong X-Cdexp-Token` when using the API directly | Send the token in the `X-Cdexp-Token` header. See [../reference/gui-api.md](../reference/gui-api.md). |
| `bad Host header` | Use `127.0.0.1:PORT` or `localhost:PORT`, not another host name. |
