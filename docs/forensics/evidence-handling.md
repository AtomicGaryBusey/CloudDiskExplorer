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
| Reading an EBS snapshot (`ebs://`) | `ListSnapshotBlocks` and `GetSnapshotBlock` only; each block's SHA-256 from AWS is checked, and a block with none, or not whole, is refused, never cached |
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
| `md5`, `sha1`, `sha256` | Hashes computed while copying (MD5 and SHA-1 for matching older sets and tools only: collision-broken) |
| `deleted` | 1 if the entry was not in use |
| `btime`, `mtime`, `ctime`, `atime` | Timestamps (UTC) from the filesystem (`$STANDARD_INFORMATION` on NTFS) |
| `extracted_at` | When the file was written (UTC) |
| `output` | The local file that was written (for an export into a folder held open by its identity, its path below that folder, which `notes` names by device and inode) |
| `ref` | MFT segment or inode number |
| `command` | `cp`, `collect <targets>`, or `gui` (an export from the GUI) |
| `notes` | What an examiner should know about the bytes written, empty otherwise: EFS ciphertext, data past the valid data length read as zeros, a WOF-compressed file decompressed, a FAT file whose cluster chain was read from the second FAT, and similar. A manifest written by an older version without this column keeps its 16 columns when appended to |
| `tool_version` | The exact build that wrote the row: version, commit, and `.dirty` if the code had changes on top of it. A manifest written before this column keeps its 17 columns when appended to |
| `sha384` | SHA-384 computed in the same pass: a second modern hash beside SHA-256, never in place of it. A manifest written before this column keeps its 18 columns when appended to, and records none |
| `not_whole` | Why the copy is not the whole file it was copied from (its archive is cut short inside it; a deleted file's clusters are in use again; bytes the flash no longer holds). Its hashes are then not the original file's. Empty when nothing says so |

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
Properties pane), which do not read its contents for you to see. Once a hash-set job in the GUI has matched a file
to a known-bad set, the folder view marks it **known-bad**, and downloading it asks first, naming the set (a setting,
on in a fresh install; the API refuses with `409 known_bad` until the request confirms).

## Hostile evidence

A compromised system can carry data crafted to attack the tools that examine it. Cloud Disk Explorer assumes
that it does:

- **Terminal output.** File names, link targets, partition names and error text are printed with
  control characters escaped (the ESC character is shown as the four visible characters `\x1b`). A file named
  `evil\x1b[31mRED\x1b[0m.txt` can't recolor or rewrite your terminal.
- **Output paths.** Each path component is sanitized (`..`, `/`, `\`, NUL and control characters
  are replaced), and the result must stay inside the output directory. The name on disk can then
  differ from the evidence name; the manifest's `path` column keeps the original.
- **Parser faults.** A damaged MFT record, or a part of `$MFT` that cannot be read, costs the records it lies in
  and is counted (`corrupt_records`, `lost_records` in the index metadata) instead of aborting the index. Planner failures fall back to plain walks.
- **Odd names.** Names that are not valid Unicode are kept visible, not dropped: lone UTF-16 surrogates
  as `\uD83D`, non-UTF-8 bytes as `\xff`. Invisible characters are escaped, also those that Unicode counts as
  printable (U+3164 for one), except a zero-width joiner between two emoji and the style of an emoji, which are part of it.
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

## Recorded and derived

A report keeps apart what the evidence records and what the examiner concludes from it (ISO/IEC 27042 8.2). Most
columns are one field read from the disk. The ones below are computed by cdexp from several records, a time
window, a name or a table, so treat them as leads to check, not as findings. Each says how it was reached in a
`*_from`, `*_basis`, `paired_by` or `note` value, or in the analysis's notes.

| Analysis | Columns | Derived from |
|---|---|---|
| `usb` | `device_serial` and `paired_by` (unless the EMDMgmt key names the device), `candidates`, `volume_guid`, `mounted_by`, `drive_letter`, `disk_signature`, `mount_paired_by`; `tied_by` with its `device_serial` and `candidates`, unless it begins `recorded` | a volume label matched to one Portable Devices entry, writes within 5 seconds of each other, one disk signature taken as one disk, or elimination |
| `burns` | every column | staging file names grouped by a 120-second gap, with cdrom events near them |
| `clock-changes` | `large`, `wrong_since`, `logged_again`, `already_past_old`, `slow_since`, `stamped_early`, `past_old_by`, `events_in_window` | the order of boots, changes and other records in the logs |
| `timeline --clock-corrected` | the corrected times (`clock-corrected` in the name); a time with only an estimate stays as recorded, the estimate in the name | `wrong_since`, on the inference that each change set the clock right |
| `pcap` | `source`, `local_side`, `local_from` | the first packet of a conversation; addresses recorded for this machine |
| `browser-history` | `same_as`, `times_seen`, `last_time`, `search_terms`, `search_url_count`, `search_copies` | copies of a visit within a second; search URLs parsed; visits of the same terms, engine and profile within 30 minutes of each other taken as one search |
| `mail` | `from_owner` | the most frequent sender in Sent, or the store's file name |
| `journal` lifecycles | `took_name_of`, `name_taken_by`, `deleted_as`, `file_now`, `wipe_renames`, `overwritten_before_delete` | a name reused in the same folder within 60 seconds; the name's suffix; quick renames to names of one length; an overwrite in place with the delete as the next record |
| `journal` | `recycled` | the journal's renames into the bin; else the bin's own record of the item; else a bin record of the same path within 60 seconds of the delete (said as perhaps) |
| `recycle-bin` | `purged`, `removed`, `removed_how`, `user` | the change journal matched on the bin's names; the bin folder's SID |
| `recycle-bin` | `folder_was_empty` | contents now or in a shadow copy, the `$I` size, the change journal's records of its files after the move, `$LogFile`'s index entries; `yes` from the journal only |
| `ext-deleted` | `likely_name`, `likely_from`, `likely_basis`, `likely_seen` | names in journal copies, by the rule `likely_basis` names |
| `xfs-deleted` | `deleted` | the inode's change time: XFS records no deletion time |
| `owner` | `mft_record`, `mft_record_is` | the offset in `$MFT` divided by the record size |
| `tasks` | `hidden`, `xml_changed`, `stored` | no SD value; the stored hash compared (checked on Windows 11 only); DynamicInfo's first time |
| `explorer`, `shellbags` | `key_written` read as the date of position 0 | the key's last write, which any of its values can cause |
| `explorer` (`RecentDocs`) | `used_estimate`, `used_not_before`, `used_not_after` | the last writes of the lists an entry is first in, the lists' order, and the last modification of the shortcut it names; `used_basis` says which |
| `jumplists` | `application` | a table of known AppIDs |
| `check-disk` | region kinds | the shape of the sectors: "most likely" where the shape alone decides it |
| analyses that type files | `file_type`, `type_mismatch` | the file's signature compared with its extension |
| `packages` | install commands run outside the installer (`installs_by_hand`) | apt's command line with no installer progress pipe: typed by hand, or run by a script |
| `exif` | `edit_signs` ("likely saved again after it was taken", "no GPS time") | DateTime more than 60 s after DateTimeOriginal; a GPS position with no GPS time |
| `exif` | `copied`, `copied_basis` | a file created later than it was modified, and modified at a whole second within 3 s of the camera's time, or a multiple of 15 minutes from that |
| `sqlite`, `google-drive` | `deleted` rows | a cell in free space: a deleted row, or an old one an update left |
| `spotlight` | `deleted`, `renamed` | the store's file ID matched against the live files: deleted, or moved off the volume |
| `persistence` | `last_used` read as the job's last run | BTM's own last-used time, whose meaning Apple does not document |

## Limits

`cdexp limits` lists what this build is known not to read, or reads on an assumption, with how it tells you at the
time (a note, a problem, a refusal, a column) and the test that shows it does; `--caps` adds every bound a reader
enforces. A limit not reported at the time would be marked so, and a report should then say the limit applies; in
this build each is reported. Two are said once per volume, not file by file: ReFS 3.9 and later can compress files,
which is not decoded, and ReFS 1.x's block reference counts are not read. Cite the register of the build used, which it names.

## Report sections

`cdexp case report DIR` drafts report sections from the examination record: the tools and their limits, FRE
902(13) and 902(14) certification drafts (each exported copy hashed again against its manifest), and the tool's
part of an expert disclosure. They are drafts. Check each statement against the record and your notes, complete the
bracketed placeholders, and have counsel decide what the case needs. See [the CLI guide](../user-guide/cli.md#case).

## Validation reports

`cdexp validation` publishes each function's requirements with the tests that check them. From a source checkout,
`cdexp validation --run --output-dir DIR` reruns those tests on your platform and writes one report per function:
the build, the platform, each requirement's expected and actual result, the anomalies, and false positive and
negative rates where a test records ground truth. Use the reports to verify, on your own machine, the build you
will use; run them twice and compare the runs with `cdexp validation --compare` for repeatability. They are not
your laboratory's validation. Most of the tests are the developers' own. The independent
ones (`tests/blackbox`) were written from the requirements and the documentation by an AI agent of the same family
the developers use, so they are independent in how they were written, not in who wrote them. The test data is small
and mostly synthetic, and the verdict says only whether the listed requirements were met. Whether the method is fit
for casework is the laboratory's decision. `cdexp validation` also lists the functions that have no report yet.

## Examination record

`cdexp case open DIR` starts a per-case log, `DIR/examination-record.jsonl`. It records each command run until
`cdexp case close`: its options (secrets left out), times, exit status, the exact build and its libraries, the examiner, the
authority set with `cdexp case authority`, and what was exported (the manifest, its rows added, its SHA-256).
A `cdexp gui` running meanwhile records each download (the file views among them), raw read, registry or
system view, export, analysis and change of state, so the record is also a viewing log.
A command writes one line as it starts and one as it ends, so a command that was killed, or a machine that
stopped, still leaves the first; `cdexp case report` lists those. The GUI's recorded requests do the same (a
ticketed download's start line once its ticket is redeemed), and a job a request starts (an analysis, an export,
an index build) writes a line when it ends, naming that request's start: a GUI stopped during a download or a job
leaves a start with no end, which `case report` lists too. The GUI shows in its title bar whether a case is
open: with none open, nothing it does is recorded.
Each line carries the SHA-256 of the one before it. `cdexp case verify` finds a line that was changed, removed or
added. Record the last line's hash, which `case close` prints, in your notes: it anchors the record against a
rewrite of the whole chain. The record supports disclosure of the facts or data considered (FRE 705, Rules 16 and
26). It does not replace your contemporaneous notes. See [case](../user-guide/cli.md#case).

## Seals

A hash chain shows a record was not changed after the fact only if its last hash is kept somewhere else. A **seal**
does more: it signs a statement of what a file Cloud Disk Explorer wrote holds, so anyone given your key's
fingerprints can check the file later, with no key and no network (`cdexp seal verify`).

- What can be sealed: an export manifest (`cp`, `collect`), a custody record (`azure`, `aws` or `gcp preserve`), and
  the examination record at `case close`. Pass `--seal` to those commands, or run `cdexp seal file PATH` later.
- What a seal says: the file's name, size, SHA-256 and SHA-384, its counts (a manifest's rows, rows NOT EXPORTED and copies that are not whole files;
  the record's lines and last hash), the build that sealed it, and this computer's time, marked as not attested.
  It states what was observed, never a conclusion.
- How it is signed: ML-DSA-87 (FIPS 204, post-quantum) and Ed25519, over the same statement. Both must hold: a
  seal with one signature changed or stripped fails. The key is yours, made once with `cdexp seal key`, kept
  encrypted under a passphrase in the configuration folder; the passphrase is asked for every time.
- Who trusts it: give your two fingerprints (`cdexp seal fingerprints`) to whoever will verify, by a route other
  than the seal itself (your report, your lab's register). A seal proves only that the holder of that key signed it.
- When it was made: the seal's own time is this computer's clock. For a time an outside party attests, add an RFC
  3161 timestamp (`--timestamp` with `--seal`, or `seal file --timestamp`, after naming a service with
  `cdexp seal tsa URL`): the service is sent
  only a digest of the seal's signatures, and sees your address and the time. There is no default service. Today's
  timestamp authorities sign with classical keys, and the seal notes it; `seal verify` checks the authority's
  chain only when given its roots (`--tsa-roots`).
- A seal is never replaced: a manifest sealed again after a later export into its folder gets a seal of its own
  name. A seal moved beside another file fails.

Seals add to the examination record; they do not replace your notes, the record's last hash in them, or your lab's
own custody procedure. See [seal](../user-guide/cli.md#seal) and the designs in `docs/design/evidence-seal-keys.md`
and `evidence-seal-statement.md`.

## Reproducibility

- Every output names the exact build that made it: `cdexp --version` (for example
  `0.1.0.dev0+g9c8f1be0`, `.dirty` when the code had changes on top of that commit), the manifest's
  `tool_version`, `OUTPUT.provenance.json` beside each file written with `--output` (with that file's SHA-256 and
  the parser libraries' versions) and beside each result the GUI saves (`NAME.provenance.json`), the index's metadata and the audit log's session lines. To reproduce a
  result, run the same build, with the same library versions, on the same image. See
  [Version](../user-guide/cli.md#version).

- The index (`index-*.sqlite`) can be rebuilt from the cache at any time with `cdexp index`.
- The page cache holds the exact bytes that were read, laid out at their disk offsets
  (`chunks.bin` with a map of the pages held). Hashes of extracted files can be recomputed from it
  without contacting Azure.
