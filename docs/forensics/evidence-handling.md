# Evidence handling with Cloud Disk Explorer

This page is for investigators who need to explain and defend how they acquired and examined
evidence with Cloud Disk Explorer.

## What touches the evidence

| Action | Effect on the source |
|---|---|
| Browsing, indexing, extracting, collecting | HTTP `HEAD` and `GET` only, through a read-only SAS. Nothing can be written |
| `cdexp azure open --snapshot` | Creates a new snapshot. The source disk isn't modified |
| `cdexp azure open`, `renew` | Grants read access on a snapshot (its state becomes `ActiveSAS`) |
| `cdexp azure preserve` | Reads the source (Azure copies it server-side with Copy Blob; the checks read it with `GET`). Writes only to the destination container you name: the copy, its custody record, and an optional legal hold or retention policy |
| `cdexp azure close` | Revokes access. With `--delete-snapshot`, deletes a snapshot that Cloud Disk Explorer created, and nothing else |
| Reading an EBS snapshot (`ebs://`) | `ListSnapshotBlocks` and `GetSnapshotBlock` only; each block's SHA-256 from AWS is checked |
| `cdexp aws open VOLUME --snapshot` | Creates a snapshot of the volume, tagged `CreatedBy=CloudDiskExplorer`. The volume isn't modified |
| `cdexp aws preserve` | Reads the source (EBS copies it with CopySnapshot; the checks read it through the EBS direct APIs). Writes a copy in the same account, tagged `CreatedBy=CloudDiskExplorer-preserve`, and with `--lock-days` a governance-mode lock on it. The custody record stays on this computer |
| `cdexp aws close --delete-snapshot` | Deletes a snapshot Cloud Disk Explorer created (recorded and tagged), and nothing else |
| `cdexp gcp open` | Makes a **copy**: a new disk from the snapshot, attached read-only to a reader VM. The snapshot and the source disk aren't modified; what is read is that copy |
| `cdexp gcp open DISK --snapshot` | Also creates a snapshot of the disk, labelled `created-by=clouddiskexplorer` |
| `cdexp gcp preserve` | Reads the source snapshot (a temporary disk is made from it). Writes, in the evidence project, the temporary disk (deleted) and the copy, labelled `created-by=clouddiskexplorer-preserve`; with `--sha256` or `--compare`, a reader VM for the copy, closed afterwards. Without those flags the content is not read: only status, size and Google's provenance are checked. The custody record stays on this computer |
| `cdexp gcp close`, `gcp cleanup` | Delete the reader VM and the disk copy (and, with `--delete-snapshot`, a snapshot Cloud Disk Explorer took), nothing else |
| Optical and Apple images (ISO, BIN/CUE, MDF/MDS, NRG, CloneCD, DMG) | Read only, like any image; a DMG is decompressed in memory, chunk by chunk |

Record the snapshot's resource ID (Azure), snapshot ID and region (AWS) or snapshot name, its numeric ID
and project (Google Cloud), and its creation time in your notes. They identify the evidence. On Google
Cloud the bytes come from a disk made from the snapshot, not the snapshot itself; Google's disk creation
is the step to cite.

## Audit trail

Each disk's cache directory (`cdexp info` shows the path) contains `audit.jsonl`, with one line per
HTTP request:

```json
{"t": 1791791529.79, "method": "GET", "status": 206, "seconds": 0.21, "range": [593494016, 594018303]}
```

- Each session starts with a line naming the build (`"event": "session"`: version with commit, whether the code
  had changes, parser library versions).
- The SAS token never appears in it. URLs are redacted everywhere Cloud Disk Explorer stores them.
- `source.json` records the redacted URL, size, ETag and Last-Modified time of the blob that was
  read.
- For an EBS snapshot (cache directory `ebs-SNAPSHOT`), each line names the API operation
  (`list_snapshot_blocks`, `get_snapshot_block`), its status, duration and block index; block tokens are
  never written. `source.json` records the snapshot ID, region, size, block size and block count.
- For a Google Cloud reader, the lines are the HTTP requests through the tunnel (the token is never sent:
  requests and answers carry HMACs made with it); the reader VM also logs each request to its systemd
  journal, which disappears with the VM.

## Hashes and the manifest

`cp`, `collect` and the GUI's export append one row per file to `cdexp-manifest.csv` in the output directory:

| Column | Meaning |
|---|---|
| `source` | Redacted blob URL |
| `volume` | Volume label |
| `path` | Path inside the volume (`PATH:STREAM` for alternate data streams) |
| `size` | Bytes written |
| `md5`, `sha1`, `sha256` | Hashes computed while copying |
| `deleted` | 1 if the entry was not in use |
| `btime`, `mtime`, `ctime`, `atime` | Timestamps (UTC) from the filesystem (`$STANDARD_INFORMATION` on NTFS) |
| `extracted_at` | When the file was written (UTC) |
| `output` | The local file that was written |
| `ref` | MFT segment or inode number |
| `command` | `cp`, `collect <targets>`, or `gui` (an export from the GUI) |
| `notes` | What an examiner should know about the bytes written, empty otherwise: EFS ciphertext, data past the valid data length read as zeros, a WOF-compressed file decompressed, and similar. A manifest written by an older version without this column keeps its 16 columns when appended to |
| `tool_version` | The exact build that wrote the row: version, commit, and `.dirty` if the code had changes on top of it. A manifest written before this column keeps its 17 columns when appended to |

Output files are opened with exclusive creation, so a file is never overwritten.

## Deleted entries, orphans, and shared paths (NTFS)

- **Deleted entries** are MFT records whose in-use flag is clear. Their names and metadata are
  intact. Their contents may already be overwritten, so treat extracted contents of deleted files
  as best effort. `ls` shows them with an `x` flag; `cp` skips them unless you pass `--deleted`.
- **Orphans** are entries whose parent directory record was deleted or reused (detected with the
  parent's sequence number). They are listed under `/$Orphan`.
- **Shared paths.** A deleted file and its live replacement, or two orphans, can have the same
  path. Commands then use the live entry and print a note that lists the others. Address any entry
  exactly as `@N` (its MFT segment or inode number). Exports give colliding entries a
  ` (deleted, ref N)` suffix, and the manifest maps each path to its output file.
- **Timestomping.** NTFS keeps timestamps in both `$STANDARD_INFORMATION` (easy to change from user
  mode) and `$FILE_NAME`. `stat` shows both, and `timeline` writes both: the `$FILE_NAME` times are
  separate lines marked `($FILE_NAME)`. A `$SI` time earlier than the `$FN` time is a classic sign
  of timestomping.

## Hash-set hits and viewing

The `hashset` analysis (CLI and GUI) reports a file that matches a known-bad set as a row: its path, hashes and
the set it matched. It does not open, show or preview the file. The GUI never displays a file's contents: opening
a file, or its download button, saves it through the browser, which is an action the examiner takes. With a case
open (`cdexp case open`), each such download is a line of the examination record, so the record shows when a
flagged file was first opened and under which authority. *United States v. Wilson* (9th Cir. 2021) held that a
hash match alone did not authorize opening the file. Whether you have that authority is your decision and your
counsel's, not the tool's. To examine a hit without opening it, use its row and its metadata (`stat`, the
Properties pane), which do not read its contents for you to see.

## Hostile evidence

A compromised system can carry data crafted to attack the tools that examine it. Cloud Disk Explorer assumes
that it does:

- **Terminal output.** File names, link targets, partition names and error text are printed with
  control characters escaped (the ESC character is shown as the four visible characters `\x1b`). A file named
  `evil\x1b[31mRED\x1b[0m.txt` can't recolor or rewrite your terminal.
- **Output paths.** Each path component is sanitized (`..`, `/`, `\`, NUL and control characters
  are replaced), and the result must stay inside the output directory. The name on disk can then
  differ from the evidence name; the manifest's `path` column keeps the original.
- **Parser faults.** A malformed MFT record is skipped and counted (`corrupt_records` in the index
  metadata) instead of aborting the index. Planner failures fall back to plain walks.
- **Odd names.** Names that are not valid Unicode are kept visible, not dropped: lone UTF-16 surrogates
  as `\uD83D`, non-UTF-8 bytes as `\xff`. Invisible characters are escaped, except a zero-width joiner
  between two emoji, which is part of an emoji sequence.
- **Decompression bombs.** DMG chunks are never decompressed beyond their declared size, and
  compressed streams that claim more are refused.
- **Optical images with several trees.** An ISO can carry ISO 9660, Joliet, Rock Ridge and UDF trees over
  the same data, and they can disagree (a file left out of one, or named differently). Each tree is its
  own volume; check more than one when it matters.
- **Decryption sanity.** Watch the orphan and corrupt-record counts. An unusual number can mean
  a damaged or tampered volume, or a parsing problem; see the BitLocker finding in
  [../findings/dissect-fve-eow.md](../findings/dissect-fve-eow.md).

## Timeline

`cdexp timeline DISK -o disk.body` writes a Sleuth Kit **bodyfile** (`mactime -b disk.body`).
Deleted entries are marked `(deleted)`. Times are whole seconds, as the format requires; the index
keeps nanoseconds.

## Examination record

`cdexp case open DIR` starts a per-case log, `DIR/examination-record.jsonl`. It records each command run until
`cdexp case close`: its options (secrets left out), times, exit status, the exact build, the examiner, the
authority set with `cdexp case authority`, and what was exported (the manifest, its rows added, its SHA-256).
A `cdexp gui` running meanwhile records each download (the file views among them), raw read, registry or
system view, export, analysis and change of state, so the record is also a viewing log.
Each line carries the SHA-256 of the one before it. `cdexp case verify` finds a line that was changed, removed or
added. Record the last line's hash, which `case close` prints, in your notes: it anchors the record against a
rewrite of the whole chain. The record supports disclosure of the facts or data considered (FRE 705, Rules 16 and
26). It does not replace your contemporaneous notes. See [case](../user-guide/cli.md#case).

## Reproducibility

- Every output names the exact build that made it: `cdexp --version` (for example
  `0.1.0.dev0+g9c8f1be0`, `.dirty` when the code had changes on top of that commit), the manifest's
  `tool_version`, `OUTPUT.provenance.json` beside each file written with `--output` (with that file's SHA-256 and
  the parser libraries' versions), the index's metadata and the audit log's session lines. To reproduce a
  result, run the same build, with the same library versions, on the same image. See
  [Version](../user-guide/cli.md#version).

- The index (`index-*.sqlite`) can be rebuilt from the cache at any time with `cdexp index`.
- The page cache holds the exact bytes that were read, laid out at their disk offsets
  (`chunks.bin` with a presence bitmap). Hashes of extracted files can be recomputed from it
  without contacting Azure.
