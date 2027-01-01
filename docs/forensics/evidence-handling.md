# Evidence handling with Cloud Disk Explorer

This page is for investigators. It helps you to tell others how you got and examined evidence with Cloud Disk Explorer,
and to defend that work.

## What touches the evidence

| Action | Effect on the source |
|---|---|
| Browse, index, extract, collect | HTTP `HEAD` and `GET` only, through a read-only shared access signature (SAS). Nothing can be written |
| `cdexp azure open --snapshot` | Creates a new snapshot. The source disk is not modified |
| `cdexp azure open`, `renew` | Gives read access to a snapshot (its state becomes `ActiveSAS`) |
| `cdexp azure preserve` | Reads the source. Azure copies it on the server side with Copy Blob, and the checks read it with `GET`. The command writes only to the destination container that you name: the copy, its custody record, and an optional legal hold or retention policy |
| `cdexp azure close` | Revokes access. With `--delete-snapshot`, deletes a snapshot that Cloud Disk Explorer created, and nothing else |
| Read an EBS snapshot (`ebs://`) | `ListSnapshotBlocks` and `GetSnapshotBlock` only. Cloud Disk Explorer checks the SHA-256 that AWS gives for each block. It refuses a block that has no SHA-256 or is not whole, and never keeps that block in the cache |
| `cdexp aws open VOLUME --snapshot` | Creates a snapshot of the volume, with the tag `CreatedBy=CloudDiskExplorer`. The volume is not modified |
| `cdexp aws preserve` | Reads the source. EBS copies it with CopySnapshot, and the checks read it through the EBS direct APIs. The command writes a copy in the same account, with the tag `CreatedBy=CloudDiskExplorer-preserve`. With `--lock-days`, it also puts a governance-mode lock on the copy. The custody record stays on this computer |
| `cdexp aws close --delete-snapshot` | Deletes a snapshot that Cloud Disk Explorer created (recorded and tagged), and nothing else |
| `cdexp gcp open` | Makes a **copy**: a new disk from the snapshot, attached read-only to a reader VM. The snapshot and the source disk are not modified. Cloud Disk Explorer reads that copy |
| `cdexp gcp open DISK --snapshot` | Also creates a snapshot of the disk, with the label `created-by=clouddiskexplorer` |
| `cdexp gcp preserve` | Reads the source snapshot (a temporary disk is made from it). In the evidence project, the command writes the temporary disk, which it then deletes, and the copy, with the label `created-by=clouddiskexplorer-preserve`. With `--sha256` or `--compare`, it also makes a reader VM for the copy, and closes it afterwards. Without those flags, it does not read the content: it checks only the status, the size and Google's provenance. The custody record stays on this computer |
| `cdexp gcp close`, `gcp cleanup` | Delete the reader VM and the disk copy, and nothing else. With `--delete-snapshot`, also delete a snapshot that Cloud Disk Explorer made |
| Optical and Apple images (ISO, BIN/CUE, MDF/MDS, NRG, CloneCD, DMG) | Read only, as for any image. A DMG is decompressed in memory, chunk by chunk |

Record these items in your notes. They identify the evidence:

- **Azure:** the resource ID of the snapshot, and its creation time
- **AWS:** the snapshot ID, the region, and the creation time
- **Google Cloud:** the snapshot name, its numeric ID, the project, and the creation time.

On Google Cloud, the bytes come from a disk that is made from the snapshot, and not from the snapshot itself. The step to
cite is the disk creation by Google.

## Audit trail

The cache folder of each disk contains the file `audit.jsonl`. To see the path of the folder, use `cdexp info`.
The file has one line for each HTTP request:

```json
{"t": 1791791529.79, "method": "GET", "status": 206, "seconds": 0.21, "range": [593494016, 594018303]}
```

- **Session line:** each session starts with a line that names the build (`"event": "session"`). It gives the version with
  the commit, tells you if the code had changes, and gives the versions of the parser libraries.
- **SAS token:** the token never appears in the file, and it is not in `source.json`. **The configuration folder is
  different:** it keeps the full SAS URL of a saved disk (`sources.json` and the `sas` folder). Do not give that folder to
  another person.
- **`source.json`:** this file records the redacted URL, the size, the ETag and the Last-Modified time of the blob that
  was read.
- **EBS snapshot:** the cache folder is `ebs-SNAPSHOT`. Each line names the API operation (`list_snapshot_blocks`,
  `get_snapshot_block`), its status, its duration and the block index. Block tokens are never written. `source.json`
  records the snapshot ID, the region, the size, the block size and the block count.
- **Google Cloud reader:** the lines are the HTTP requests through the tunnel. The token is never sent: requests and
  answers carry HMACs that are made with it. The reader VM also logs each request to its systemd journal. That journal
  disappears with the VM.

## Hashes and the manifest

`cp`, `collect` and the export of the GUI add one row for each file to `cdexp-manifest.csv` in the output folder:

| Column | Meaning |
|---|---|
| `source` | Redacted blob URL |
| `volume` | Volume label |
| `path` | Path in the volume (`PATH:STREAM` for alternate data streams) |
| `size` | Bytes written |
| `md5`, `sha1`, `sha256` | Hashes calculated during the copy. Use MD5 and SHA-1 only to match older sets and tools: they are collision-broken |
| `deleted` | 1 if the entry was not in use |
| `btime`, `mtime`, `ctime`, `atime` | Timestamps (UTC) from the file system (`$STANDARD_INFORMATION` on NTFS) |
| `extracted_at` | When the file was written (UTC) |
| `output` | The local file that was written. For an export into a folder held open by its identity, this is the path below that folder, and `notes` names the folder by device and inode |
| `ref` | MFT segment or inode number |
| `command` | `cp`, `collect <targets>`, or `gui` (an export from the GUI) |
| `notes` | What an examiner must know about the bytes written, and empty if there is nothing to tell. Examples: EFS ciphertext, data past the valid data length read as zeros, a WOF-compressed file decompressed, a FAT file whose cluster chain was read from the second FAT. A manifest from an older version without this column keeps its 16 columns when rows are added to it |
| `tool_version` | The exact build that wrote the row: version, commit, and `.dirty` if the code had changes on top of that commit. A manifest from before this column keeps its 17 columns when rows are added to it |
| `sha384` | SHA-384 calculated in the same pass. It is a second modern hash together with SHA-256, and never replaces it. A manifest from before this column keeps its 18 columns when rows are added to it, and records no SHA-384 |
| `not_whole` | Why the copy is not the whole file that it was copied from. Examples: the archive is cut short inside the file, the clusters of a deleted file are in use again, or the flash no longer holds some bytes. The hashes of the copy are then not the hashes of the original file. Empty when nothing says so |

Cloud Disk Explorer opens each output file with exclusive creation. Thus, it never overwrites a file.

## Deleted entries, orphans, and shared paths (NTFS)

- **Deleted entries** are MFT records whose in-use flag is clear. Their names and metadata are complete. But
  other data can be in the place of their contents. Thus, the contents that you get from a deleted file can be
  incorrect. `ls` shows these entries with an `x` flag. `cp` skips them unless you use `--deleted`.
- **Orphans** are entries whose parent folder record was used again or is lost. Cloud Disk Explorer finds them with the
  sequence number of the parent, and lists them in `/$Orphan`. Windows increases that number by one when it deletes a
  folder. Thus, the files that were deleted together with a folder are listed in that folder, also as deleted.
- **Shared paths:** a deleted file and its live replacement, or two orphans, can have the same path. Commands then use
  the live entry and print a note that lists the others. To select only one entry, use `@N` (its MFT segment or inode
  number). Exports give entries with the same path a ` (deleted, ref N)` suffix. The manifest maps each path to its
  output file.
- **Timestomping:** NTFS keeps timestamps in `$STANDARD_INFORMATION`, which is easy to change from user mode, and in
  `$FILE_NAME`. `stat` shows the two sets, and `timeline` writes the two sets. In `timeline`, the `$FILE_NAME` times are
  separate lines with the mark `($FILE_NAME)`. A `$SI` time that is earlier than the `$FN` time is a classic sign of
  timestomping.

## Hash-set hits and viewing

If a file matches a known-bad set, the `hashset` analysis (CLI and GUI) reports it as a row: its path, its hashes and the
set that it matched. The analysis does not open, show or preview the file.

The GUI shows the contents of a file when you use **View** (see [Viewing a file](../user-guide/gui.md#viewing-a-file)). A
download saves the file through the browser. Each one is an action that the examiner takes. If a case is open
(`cdexp case open`), each view and each download is a line of the examination record. Thus, the record shows when a
flagged file was first viewed or downloaded in the GUI, and under which authority.

*United States v. Wilson* (9th Cir. 2021) held that a hash match alone did not authorize opening the file. Whether you
have that authority is your decision and your counsel's, not the tool's. To examine a hit without opening it, use its row
and its metadata (`stat`, the Properties pane). They do not read the contents of the file for you to see.

After a hash-set job in the GUI matches a file to a known-bad set, the folder view marks the file **known-bad**. Before
you view or download the file, the GUI asks you, and names the set. This is a setting, which is on in a fresh install.
While it is on, the API refuses with `409 known_bad` until the request confirms.

The question has these limits. Do not use it as the only control on who sees the contents of a file:

- The GUI keeps the marks in memory. After you start the GUI again, it does not ask until the hash-set job has run again.
- An export copies the file and does not ask.
- The view of raw bytes shows the bytes of the file and does not ask.
- An analysis can show a part of the contents and does not ask. For example, **Search file contents** shows the text
  around each match.

## Hostile evidence

A compromised system can carry data that a person made to attack the tools that examine it. Cloud Disk Explorer assumes
that it does:

- **Terminal output:** Cloud Disk Explorer escapes the control characters in file names, link targets, partition names and
  error text. For example, it shows the ESC character as the four visible characters `\x1b`. Thus, a file with the name
  `evil\x1b[31mRED\x1b[0m.txt` cannot recolor or rewrite your terminal.
- **Output paths:** Cloud Disk Explorer sanitizes each path component: it replaces `..`, `/`, `\`, NUL and control
  characters. The result must stay in the output folder. The name on your disk can then be different from the name in
  the evidence. The `path` column of the manifest keeps the original name.
- **Parser faults:** a damaged MFT record, or a part of `$MFT` that cannot be read, costs only the records that it lies in.
  Cloud Disk Explorer counts these records (`corrupt_records`, `lost_records` in the index metadata) and does not stop the
  index. If the planner fails, Cloud Disk Explorer uses a plain walk.
- **Unusual names:** names that are not valid Unicode stay visible. A lone UTF-16 surrogate shows as `\uD83D`, and a
  non-UTF-8 byte shows as `\xff`. Invisible characters are escaped, also those that Unicode counts as printable (for
  example U+3164). A zero-width joiner between two emoji, and the style of an emoji, are not escaped: they are part of the
  emoji.
- **Decompression bombs:** DMG chunks are never decompressed to more than their declared size. Cloud Disk Explorer refuses
  compressed streams that claim more.
- **Optical images with more than one tree:** an ISO can carry ISO 9660, Joliet, Rock Ridge and UDF trees over the same
  data. These trees can disagree: a file can be absent from one tree, or have a different name in it. Each tree is its own
  volume. If the difference is important, examine more than one tree.
- **Decryption sanity:** look at the counts of orphans and corrupt records. An unusual number can mean a damaged volume, a
  volume that a person tampered with, or a parsing problem. See the BitLocker finding in
  [../findings/dissect-fve-eow.md](../findings/dissect-fve-eow.md).

## Timeline

`cdexp timeline DISK -o disk.body` writes a Sleuth Kit **bodyfile** (`mactime -b disk.body`). Deleted entries have the mark
`(deleted)`. Times are whole seconds, because the format has no smaller unit. The index keeps nanoseconds.

## Recorded and derived

A report keeps apart what the evidence records and what the examiner concludes from it (ISO/IEC 27042 8.2). Most columns
are one field that cdexp read from the disk. But cdexp computes the columns below from more than one record, a time window,
a name or a table. Treat them as leads to check, not as findings. Each one says how it was reached, in a `*_from`,
`*_basis`, `paired_by` or `note` value, or in the notes of the analysis.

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

`cdexp limits` lists what this build is known not to read, and what it reads on an assumption. For each limit it shows how
cdexp tells you at the time (a note, a problem, a refusal, a column), and the test that shows that it does. `--caps` adds
each bound that a reader enforces.

If cdexp does not report a limit at the time, the list shows a mark for it. Your report must then say that the limit is
applicable. In this build, cdexp reports each limit. It reports two of them one time for each volume, and not for each
file:

- ReFS 3.9 and later can compress files, and cdexp does not decode this compression.
- cdexp does not read the block reference counts of ReFS 1.x.

Cite the register of the build that you used. The register names that build.

## Report sections

`cdexp case report DIR` drafts report sections from the examination record:

- The tools and their limits
- Drafts of the FRE 902(13) and 902(14) certifications, for which cdexp hashes each exported copy again and compares it
  with its manifest
- The part of an expert disclosure that is about the tool.

These sections are drafts. Compare each statement with the record and your notes, and complete the placeholders in
brackets. Counsel must decide what the case needs. See [the CLI guide](../user-guide/cli.md#case).

## Validation reports

`cdexp validation` shows the requirements of each function, with the tests that check them. From a source checkout,
`cdexp validation --run --output-dir DIR` runs those tests again on your platform. It writes one report for each function,
with this data:

- The build and the platform
- The expected result and the actual result of each requirement
- The anomalies
- The rates of false positives and false negatives, where a test records ground truth.

Use the reports to verify, on your own computer, the build that you will use. To examine repeatability, run them two times,
and then compare the runs with `cdexp validation --compare`.

**The reports are not the validation of your laboratory.** Know these limits:

- Most of the tests are the developers' own.
- An AI agent wrote the independent tests (`tests/blackbox`) from the requirements and the documentation. That agent is of
  the same family that the developers use. Thus, the tests are independent in how they were written, not in who wrote
  them.
- The test data is small and mostly synthetic.
- The verdict says only whether the listed requirements were met. Whether the method is fit for casework is the decision
  of the laboratory.

`cdexp validation` also lists the functions that do not have a report at this time.

## Examination record

`cdexp case open DIR` starts a log for one case, `DIR/examination-record.jsonl`. Until `cdexp case close`, the log records
this data about each command that you run:

- Its options (without secrets), its times and its exit status
- The exact build and its libraries
- The examiner, and the authority that you set with `cdexp case authority`
- What was exported: the manifest, the rows added to it, and its SHA-256.

If `cdexp gui` runs during that time, it also records these actions:

- Each view of a file, of the registry or of the system
- Each download, raw read and export
- Each analysis and each change of state.

Thus, the record is also a log of what was viewed. The title bar of the GUI shows
whether a case is open. If no case is open, nothing that the GUI does is recorded.

These actions write lines in the record:

- **A command** writes one line when it starts and one line when it ends.
- **A recorded request in the GUI** does the same. For a download with a ticket, the start line is written when the ticket is
  used, not when it is issued.
- **A job** (an analysis, an export or an index build) writes one more line when it ends. That line names the start line of
  the request that started the job.

Thus, a start line without an end means that the command, the download or the job was stopped, or that it still runs. For
example, a person killed the command, or the computer or the GUI stopped. `cdexp case report` lists these lines.

Each line carries the SHA-256 of the line before it. Thus, `cdexp case verify` finds a line that was changed, removed or
added before the last line. **It cannot find these changes from the record alone:**

- Lines that were removed from the end of the record
- A change to the last line
- A rewrite of the whole chain.

To find them, you need the hash of the last line. `case close` prints this hash. Record it in your notes, and compare it with
the hash that `case verify` shows.

The record supports disclosure of the facts or data considered (FRE 705, Rules 16 and 26). It does not replace your
contemporaneous notes. See [case](../user-guide/cli.md#case).

## Seals

A hash chain shows that a record was not changed after the fact only if its last hash is kept somewhere else. A **seal**
does more: it signs a statement of what a file that Cloud Disk Explorer wrote holds. A person who has the fingerprints of
your key can check the file later, with no key and no network (`cdexp seal verify`).

- **What you can seal:** an export manifest (`cp`, `collect`), a custody record (`azure`, `aws` or `gcp preserve`), and the
  examination record at `case close`. Use `--seal` with those commands, or run `cdexp seal file PATH` later.
- **What a seal says:** the name, the size, the SHA-256 and the SHA-384 of the file, its counts, the build that sealed it,
  and the time of this computer, marked as not attested. For a manifest, the counts are the rows, the rows NOT EXPORTED and
  the copies that are not whole files. For the examination record, they are the lines, with the last hash. A seal states
  what was observed, never a conclusion.
- **How it is signed:** with ML-DSA-87 (FIPS 204, post-quantum) and Ed25519, over the same statement. The two signatures
  must hold: a seal with one signature changed or removed fails. The key is yours. You make it one time with
  `cdexp seal key`. It stays in the configuration folder, encrypted under a passphrase. Cloud Disk Explorer asks for the
  passphrase every time.
- **Who trusts it:** give your two fingerprints (`cdexp seal fingerprints`) to the person who will verify the seal. Do not
  send them together with the seal. Use, for example, your report or the register of your laboratory. A seal proves only
  that the holder of that key signed it.
- **When it was made:** the time in the seal is from the clock of this computer. For a time that an outside party attests,
  add an RFC 3161 timestamp. First, name a service with `cdexp seal tsa URL`: there is no default service. Then use
  `--timestamp` with `--seal`, or `seal file --timestamp`. The service is sent only a digest of the signatures of the
  seal, and sees your address and the time. The timestamp authorities of today sign with classical keys, and the seal
  notes this. `seal verify` checks the chain of the authority only when you give its roots (`--tsa-roots`).
- **A seal is never replaced:** if you seal a manifest again after a later export into its folder, the new seal gets its
  own name. If a person puts a seal with a different file, the check of the seal fails.

Seals add to the examination record. They do not replace your notes, the last hash of the record in those notes, or the
custody procedure of your laboratory. See [seal](../user-guide/cli.md#seal) and the designs in
`docs/design/evidence-seal-keys.md` and `evidence-seal-statement.md`.

## Reproducibility

Each output names the exact build that made it:

- `cdexp --version` shows the build, for example `0.1.0.dev0+g9c8f1be0`. The version ends with `.dirty` when the code had
  changes on top of that commit.
- The manifest has the `tool_version` column.
- `OUTPUT.provenance.json` is beside each file that `--output` writes. It holds the SHA-256 of that file and the versions
  of the parser libraries.
- `NAME.provenance.json` is beside each result that the GUI saves.
- The metadata of the index and the session lines of the audit log also name the build.

To reproduce a result, run the same build, with the same library versions, on the same image. See
[Version](../user-guide/cli.md#version).

You can also use the cache:

- `cdexp index` can build the index (`index-*.sqlite`) again from the cache at any time.
- The page cache holds the exact bytes that were read, at their disk offsets (`chunks.bin`, with a map of the pages held).
  You can calculate the hashes of extracted files again from it, without a connection to Azure.
