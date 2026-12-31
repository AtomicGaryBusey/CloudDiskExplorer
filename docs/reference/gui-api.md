# GUI HTTP API reference

`cdexp gui` runs a local web server. It serves a JSON API under `/api`, and the graphical interface at every other path.
This reference is for people who write scripts or programs that use the API.

**The API can change between versions.** It has no version guarantee yet. To find out what a server can do, read
`features` from [`GET /api/info`](#get-apiinfo).

## Connecting

| Item | Value |
|---|---|
| Address | `http://127.0.0.1:PORT`. The server accepts connections from this computer only. `PORT` is `--port`, or a free port. |
| Protocol | HTTP/1.0, one request for each connection. A download to an HTTP/1.1 client is answered with HTTP/1.1, in chunks, and the connection then closes. |
| Token | `cdexp gui --no-browser` prints it in the address: `http://127.0.0.1:PORT/#token=TOKEN`. A new token is made each time the server starts. |

## Request processing

The server checks each request in this order:

1. **Host.** The `Host` header must be `127.0.0.1:PORT` or `localhost:PORT`. If not: `421`, `bad_host`.
2. **Method.** `OPTIONS`, `PUT`, and `PATCH` get `405`, `method`. Paths outside `/api` accept only `GET` and `HEAD`, and serve
   [static files](#static-files).
3. **Path.** The path after `/api/` is split at each `/` before it is decoded. Thus `%2F` stays inside one part. Encode disk
   names, volume labels, and job IDs (for example with `encodeURIComponent`):
   `/api/disks/web01/volumes/lvm%3Avg%2Flv/ls`
4. **Query.** Empty values are kept. When a parameter occurs twice, the last value is used.
5. **Token.** See [Authentication](#authentication). If it is wrong: `401`, `bad_token`.
6. **Route.** `HEAD` works like `GET`, with no body. An unknown route gets `404`, `no_route`.

## Authentication

Send the token in a header with every `/api` request:

```
X-Cdexp-Token: TOKEN
```

**The server never accepts the token in a query string or a cookie.**

The one exception is a download with a **ticket**: `GET` or `HEAD` on `/api/disks/{disk}/volumes/{label}/download`,
`/api/jobs/{id}/result/download`, or `/api/disks/{disk}/raw`, with a `ticket` parameter. A ticket opens only the kind of route
that it was made for, and the ticket decides what is downloaded. To get one, send
[`POST .../download-ticket`](#post-apidisksdiskvolumeslabeldownload-ticket) with the token.

## Request bodies

A `POST` request can carry a JSON object.

| Condition | Result |
|---|---|
| No body | Read as `{}` |
| Body over 1 MiB (1,048,576 bytes) | `413`, `too_large` |
| `Content-Type` is not `application/json` | `415`, `bad_content_type` |
| Not valid JSON, or not an object | `400`, `bad_json` |
| `Content-Length` is not a number of 0 or more | `400`, `bad_request` |

A web page from another site cannot send such a request: the browser would first ask with `OPTIONS`, which the server refuses.

## Responses and errors

### Headers

Every response has these headers:

| Header | Value |
|---|---|
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` |
| `X-Frame-Options` | `DENY` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `Server` | `cdexp-gui` |

A JSON response also has `Content-Type: application/json`, `Content-Length`, and `Cache-Control: no-store`. No response has
`Access-Control-*` headers. Before it sends JSON, the server replaces the access token of every open disk with `<redacted>`.

### Errors

An error is a JSON object:

```json
{"error": "volume 0 is not indexed yet", "code": "not_indexed", "job": null}
```

| Key | Meaning |
|---|---|
| `error` | A message for people. Query strings and access tokens in it are replaced with `?<redacted>`. |
| `code` | A short code for programs. See the [error code index](#error-code-index). |
| Other keys | `not_indexed` adds `job`: the ID of an index job that runs for the volume, or `null`. `rate_limited` adds `retry_after`, in seconds. |

An unexpected error gives `500`, `internal`, and the message `ExceptionType: message`. The server also prints it, and prints one
line when a job fails in an unexpected way.

## Data types

### Entry

One index entry: a file, directory, symbolic link or other object.

```json
{
  "path": "/Users/alice/Downloads/invoice.pdf",
  "parent_path": "/Users/alice/Downloads",
  "name": "invoice.pdf",
  "kind": "file",
  "size": 2201034,
  "ref": 115912,
  "deleted": false,
  "btime": "2024-03-04T17:44:08.1234567Z",
  "mtime": "2024-03-04T17:44:09Z",
  "ctime": "2024-03-04T17:44:09Z",
  "atime": "2024-03-04T17:44:09Z",
  "fn_btime": "2024-03-04T17:44:08.1234567Z",
  "fn_mtime": "2024-03-04T17:44:08.1234567Z",
  "link": null,
  "streams": {"Zone.Identifier": 26}
}
```

| Field | Type | Meaning |
|---|---|---|
| `path` | string | Absolute path in the volume, `/`-separated |
| `parent_path` | string or null | Parent directory's path; `null` for `/` |
| `name` | string | Last path component; `""` for `/` |
| `kind` | string | `file`, `dir`, `symlink` or `other` |
| `size` | integer or null | Size in bytes as indexed (`0` for directories) |
| `ref` | integer or null | The number that `@N` takes ([by file system](../user-guide/cli.md#path-syntax)): an MFT segment (NTFS), an inode (ext, XFS), the byte offset of the directory entry (FAT, exFAT), or only the entry's place in cdexp's list (Btrfs, UDF, ISO 9660, archives); `null` for `/$Orphan`. It names an entry of one volume in one index: go from a volume to its `LABEL@replayed`, its shadow copies or another disk by `path` |
| `deleted` | boolean | `true` for NTFS MFT records not in use |
| `btime`, `mtime`, `ctime`, `atime` | string or null | Created, modified, metadata changed, accessed. See the [timestamp table](../user-guide/cli.md#timestamps). |
| `fn_btime`, `fn_mtime`, `fn_ctime`, `fn_atime` | string or null | NTFS `$FILE_NAME` created, modified, metadata changed and accessed |
| `added` | string or null | APFS and HFS+: when the name was put in its folder (`date_added`; HFS+ to the second, null where the volume did not record it) |
| `mac_flags` | array | APFS and HFS+ only (feature `mac-flags`): the file's flags as words (`hidden`, `locked (uchg)`, `dataless (its contents are not on this disk)`, ...), `[]` where it has none |
| `link` | string or null | Symbolic link target |
| `streams` | object | NTFS alternate data streams, `{name: size}`; `{}` otherwise |
| `attributes` | array or null | Windows file attribute names (`read-only`, `hidden`, `system`, `archive`, `compressed`, `encrypted (EFS)`, ...) on NTFS, FAT and exFAT; on ext, XFS, HFS+, APFS, ReiserFS, F2FS, EROFS, SquashFS, Btrfs, VMFS, UFS, QNX, CramFS and JFFS2 one item, the POSIX mode as `mode -rw-r--r-- (0644)` (feature `posix-mode`); ISO 9660 and UDF flags there; `null` elsewhere |
| `unix_owner` | object | ext, XFS, and (feature `mac-owner`) APFS and HFS+, a live entry, and (feature `rock-ridge-owner`) the Rock Ridge tree of an ISO image, whose `attributes` then end with the POSIX mode: `{"uid": 501, "gid": 0}`, the owner and group ids the inode records (`stat` names them from the volume's passwd and group on ext) (feature `unix-owner`) |
| `cut_short` | string | Only in an archive, for a member the archive is cut short inside: how much of the file is there (`only 700 of its 8880 bytes are here: the archive ends inside it`). Where the archive does not record the file's size (a cut `.gz`), `size` is that of what is there. Its download is broken off where the data ends, as for any short read; an export keeps the copy, with `CUT SHORT` in the manifest's notes |
| `entry_note` | string | FAT (in an entry's details only: its cluster chain was read from the second FAT, as the first is damaged there), Btrfs (in an entry's details only: what damage it was read past; `Btrfs keeps no checksums of this file's contents (…)`), any file on a floppy image's sectors recorded with a data error (in its details only), NTFS (its MFT record is damaged; a folder whose record is lost), ReFS (the metadata log deletes, renames or moves it after the last checkpoint), UDF, JFFS2, ReiserFS, EROFS, F2FS, QNX, ext, XFS and FAT (`the 8.3 entry that should follow its long name holds nothing …`), live entries only: what is damaged or odd in it (on ext and XFS: `its link target could not be read`, with why, where `link` is `null`; its file entry cannot be read, so it is listed by name alone; its folder is not reachable; its name is `.` or `..`, or another entry's of the same folder; on XFS version 5: its inode fails its checksum or is not where it says, and in an entry's details also its list of extents or its folder's blocks) |
| `recovery_note` | string | JFFS2 and QNX, deleted entries only (QNX: feature `qnx-deleted`; on QNX6, the earlier snapshot it came from, where its inode is now, and how many of its blocks the current snapshot uses again): what the entry was read from (the inode whose nodes are still on the flash, the deleting entry's version and time), or that its name alone is left (feature `jffs2-deleted`) |
| `attribute_history` | list | JFFS2 only, where there is one (feature `jffs2-xattr`): extended attributes the flash still holds that are no longer in effect, each `{name, value, state}`: `state` is `removed` or `replaced by a later value`; `value` is text, or `0x` and its hex (cut at 4,096 bytes, its size given). Those in effect are the entry's `streams` |
| `reparse` | string or null | NTFS reparse point type and tag, for example `symlink (0xa000000c)`; `null` if none |
| `utc_offsets` | object | exFAT only: `{"btime": -240, "mtime": null, "atime": 240}`, the UTC offset (minutes east) each time was recorded at; `null` for a time recorded without one (the writer's local time, read as UTC). Absent on other file systems, and on the root (no directory entry) |
| `writer_utc_offsets` | object | exFAT, on a volume macOS wrote on, only where macOS's inverted sign is identified: `{"mtime": {"offset": -420, "basis": "macOS wrote this entry and inverts the sign"}}`, the writer's real offset beside `utc_offsets`' recorded one. The basis says whether macOS evidently wrote the entry (an AppleDouble `._` file, `.DS_Store` and the like) or it is inferred from the volume (other entries recorded the mirror offset). Absent where macOS may only have written other entries: then `times`' note gives the other reading (feature `writer-utc-offsets`) |
| `times` | object | Each time on two clocks, from the volume's zone of record (see the CLI's Timestamps): `{"mtime": {"utc": "2015-03-24T21:59:26.0000000Z" or null, "local": "2015-03-24T16:59:26.0000000-05:00" (no offset when the zone is unknown) or null, "basis": "what they rest on", "note": a repeated or skipped hour, or on an exFAT volume macOS wrote to, the writer's clock had macOS written this entry, "flag": on `atime` or `ctime`, that it is earlier than the entry's created time}, ...}` for `btime`, `mtime`, `ctime`, `atime`. On exFAT, an entry macOS evidently wrote (an AppleDouble `._` file, `.DS_Store`, `.Spotlight-V100`, `.fseventsd` and the like) gets its `local` corrected, since macOS records the offset with its sign inverted, and its `basis` says so; so does an entry recording `+P` on a volume where macOS wrote and other entries recorded `-P` (the basis says it is inferred from the volume, the note gives the other reading). `utc` is null for a FAT time with no zone of record; `local` is null for a UTC time with none. In `ls`, `find` and `entry` (feature `times-local`) |
| `zone` | object | `entry` only: the zone of record `{"name", "source"}`, or null |
| `file_type`, `type_mismatch` | string or null | What a file's contents are (`"Word document (Office Open XML)"`, `"text"`), and why its extension does not fit them (or null). Always in `entry`; in `ls` and `find` with `types=1`, which reads the first bytes of each file listed. `file_type` is `not read: the disk's source did not answer` where those bytes were not given. Feature `file-types` |
| `folder_classes` | list | Only in `entry` (feature `folder-classes`): for a `desktop.ini`, the CLSIDs in its `[.ShellClassInfo]` section, which say what Explorer shows the folder as: `key` (`CLSID`, `CLSID2` or `UICLSID`), `clsid`, `name` (null for one cdexp has no name for). Empty for every other file. |
| `carved`, `ext_recovery` | string, object | ext: an entry not in the index, read where it is (feature `ext-deleted-entries`). `entry` with `path=@N` for a deleted inode gives `/(inode N)`; `ls` of a live folder adds, after its indexed entries (paged with them by `offset` and `limit`), the deleted names its own directory blocks still hold (slack), marked deleted. `carved` says which and what is known; `ext_recovery` has `inode`, `uid`, `gid`, `mode`, `links`, `dtime` (null where that inode is in use again, or free), and for a name its directory `block` and `offset_in_block`, and `inode_names`: how many deleted names of the folder give that inode number (over 1: the inode's size and times are of one file, the last to hold it, so they describe at most one of those names). For any such name they are given as `inode_fields` (`size`, null where the deletion cleared it, `link`, a fast symlink's target, `created`, `modified`, `changed`, `accessed`), and the entry's own size, target and times are null, as the inode's last file may be another than this name's; over 1, its `ref` is null too, so opening the row cannot read the last holder's file
as this name's: the number stays in `inode`, to read as `@N`; `carved` says so). `live_namesake` (feature `slack-live-namesake`): the inode of a live file of the same folder that has the same name, when one does: the name's path is that file's, so the path alone opens the live file, never this name; `carved` says so. A client opening a deleted row that has no `ref` sends `deleted` (below), or nothing at all. A deleted file whose inode has size 0 and no blocks left has `size` null, not 0: the size was cleared with the block map at deletion, or the file was empty; `carved` says so. `owner=1` on `ls` and `find` adds `owner` to ext entries | 
| `local_times` | bool | FAT only: `true`. The times are the writer's local wall clock (FAT records no zone), sent as if UTC: the `Z` is not one the volume recorded |
| `xfs_recovery` | object | XFS: a deleted name `ls` lists from a live folder's directory blocks (feature `xfs-slack-recovery`), with `carved` saying what is known: `inode` (the inode number it named, or null when none is left), `inode_low32` (its low 32 bits, which are all that is left when the region's freeing overwrote the high ones) and `offset_in_directory` (the entry's byte in the folder's directory data). `inode_fields` (`created`, `modified`, `changed`, `accessed`; null where the inode is in use or keeps no extents): the times of the inode it named, which its last file left, this name's or a later one; the entry's own times are null. `live_namesake` as on ext. `ref` stays null: a free inode is not opened as a file; `xfs-deleted` reads its old blocks while they are free |
| `udf_recovery` | object | UDF: a File Entry read by its byte (`@at:OFFSET`), with `carved` saying what is known: `{"entry_offset", "unique_id", "contents"}` |
| `clusters_shared_with` | object | Only from `GET .../entry`, NTFS, deleted entries only: another deleted file whose MFT record names some of this file's clusters too, by stream: `{STREAM: PATH}`, with `""` for the file's own contents and `(MFT record N)` for a record with no name. One was written over the other, so the bytes may be that one's. Absent where there is none |
| `exfat_recovery` | object | exFAT, deleted entries only: `cluster` (the first cluster), `contents` (`contiguous and free`, `clusters in use again`, `fragmented: not read ...`, `empty`; on a volume with no allocation bitmap cdexp could read, `read with no free check: ...` for a contiguous file, whose bytes are read though they may be another file's now, and `not read: no allocation bitmap ...` otherwise (feature `exfat-no-bitmap`); for a directory `read from its free clusters`, `read from its first N of M clusters ...` or `first cluster in use again`), `shared_with`, `shared_same_time`, `shared_unchecked` (as in `fat_recovery`) and `now_at` (a live directory that starts at that first cluster now: the directory was moved, often to the Recycle Bin) |
| `fat_recovery` | object | FAT, deleted entries only: how far to trust what was recovered. `short_name` (the 8.3 name; `?` for a first character that could not be restored), `name_from` (`long name` or `8.3 name`), `long_name` (`none`, `checksum matched`, `checksum matched; no terminator, so pieces before the first found may be missing`, `checksum matched only with a first character the long name does not give ...: it may be another entry's long name`, or `present, but ...: not used`), `first_char` (how the 8.3 name's first character was found: `kept`, `from the long name, checked by its checksum`, `the only one the checksum allows`, or `lost ...`), `cluster` (the first cluster, `null` when unknown), `cluster_candidates` and `cluster_from` (FAT32 volumes over 65535 clusters, where the high 16 bits are 0: Windows clears them on deletion), and `contents`: `contiguous and free` (`download` reads one run from `cluster` on: an assumption, the FAT chain is gone; with `shared_with`, the path of another deleted entry that names some of the same clusters: one was written over the other and the bytes may be that one's, or, with `shared_same_time`, it has the same first cluster and time created and may be this file's earlier name; with `shared_unchecked: true`, the volume has more than 2,000,000 deleted entries and not all were compared, so a missing `shared_with` says nothing), `clusters in use again`, `first cluster ambiguous`, `first cluster outside the data area` (for these three `download` fails with `502 read_failed` and the reason, candidates and byte offsets included; for `clusters in use again` the error also names the live files that hold them now, `its clusters are held now by /PATH`, as `stat`'s `held now by` does; exFAT's `exfat_recovery` the same), `empty` or `directory` |
| `never_read` | array | Only from `GET .../entry`: what of the file's contents (`stream` empty) and of each alternate stream lies on sectors the image's acquisition could not read, as its own record says: `stream`, `bytes`, and `said`, the sentence with the places. Empty when there is nothing to say, which includes an image that keeps no such record. `bytes` is null, and `said` says so, where only reading the contents would tell (a RAID, LVM, a shadow copy, a compressed file). It is no failed read: that is `source_failures` ([Sectors nobody read](../user-guide/cli.md#the-manifest)) |
| `valid_data_length` | integer or null | Only from `GET .../entry`: the NTFS valid data length of a file when it is below `size` (bytes past it read as zeros), else `null` |
| `dedup` | object or null | Only from `GET .../entry`, for a deduplicated NTFS file: `store` (the chunk store's GUID), `chunks`, `recalled`, the first 8 `[start, end]` byte ranges written to since it was optimized (`cat --before-recall` reads them as they were), and `recalled_bytes` and `recalled_ranges`, the total and the count of all of them; `{"error": ...}` when the file can't be rebuilt; else `null` |
| `ntfs` | object | Only from `GET .../entry`, NTFS: the record's details (owner, short name, `$FILE_NAME` times, object ID, extended attributes, ...), as `cdexp stat` shows them |
| `owner` | object or null | Only from `GET .../entry`, on ext2, ext3 and ext4: `{"uid", "gid", "user", "group", "mode", "permissions", "file_type", "links", "dtime"}`, read from the inode: the 32-bit uid and gid, their names from the volume's `/etc/passwd` and `/etc/group` (or `null`), `mode` as four octal digits (`"4750"`), `permissions` as `ls -l` shows it (`"-rwsr-x---"`), `file_type`, the link count, and `dtime` (RFC 3339, UTC) or `null`. For a deleted entry the inode is read as it is now. `null` on other file systems. Feature `ext-owner` |
| `xattrs` | object | Only from `GET .../entry`, on ext and XFS, on Btrfs (feature `btrfs-xattrs`), and on F2FS and EROFS (`f2fs-erofs-xattrs`), and only where the inode has extended attributes or they could not be read: `{"attributes": [{"name", "size", "where", "meaning", "preview", "sha256", "value_hex"}], "problems": [...]}`. `name` has its namespace (`security.capability`); `meaning` is a capability set as `getcap` writes it or an ACL as `getfacl` does, else `null`; `preview` is the first 48 characters; `value_hex` is left out for a value over 4096 bytes. `preview` and `sha256` are `null` for a value that was not read, and `problems` says why. For a deleted entry the inode is read as it is now. Feature `linux-xattrs`. On any file system also what macOS keeps of the file in a `._NAME` file (feature `appledouble`); `where` then names that file |
| `mac_name` | string | Only from `GET .../entry`, and only where macOS wrote another character for one that the file system refuses: the name as a Mac shows it (`a:b` for `a\uf022b`). Feature `appledouble` |
| `mac_link` | string | Only from `GET .../entry`: where a symbolic link leads that is kept as a file (`XSym`). Feature `appledouble` |
| `refs` | object | Only from `GET .../entry`, a ReFS file: `{"shared_clusters", "clusters"}` (clusters it shares with other files, of its own); a deleted ReFS file whose data was rebuilt (truncated before the delete: 1.x from slack, 3.x from its record's extents) also has `"data"`, the text `cdexp stat` shows on its `data` line |
| `archive` | array | Only from `GET .../entry`, in an archive or a disk read as one: `[label, value]` pairs, as `cdexp stat` shows them (compression, CRC-32, encryption, a caution, ...) |
| `stream` | string | Only from `find`: set when the match is a stream's name (`NAME:STREAM`) |

Timestamps are RFC 3339 strings in UTC with a `Z` suffix and up to nine fractional digits, with
trailing zeros removed (no fraction if it is zero). They are strings because nanosecond integers
exceed JavaScript's exact integer range.

Several entries can share a `path` (for example a deleted file and its live replacement). Use
`path` plus `ref` to address one exactly.

### Job

A background index build or export.

```json
{
  "id": "3",
  "kind": "export",
  "title": "Export 2 item(s) from web01 / 1",
  "progress": 0.42,
  "status": "running",
  "message": "[17/40] /Windows/System32/config/SYSTEM",
  "started": 1709634001.53,
  "finished": null,
  "cancellable": true,
  "disk": "web01",
  "volume": "1",
  "output": "/home/me/cdexp-export/web01-2024-03-05-10-20-01"
}
```

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Sequential ID, unique for the server's lifetime |
| `kind` | string | `index`, `export` (also `collect` with an output folder), `analysis`, `azure`, `aws` (`aws open`, `aws preserve`) or `gcp` (`gcp open`, `gcp close`, `gcp preserve`) |
| `title` | string | Human-readable description |
| `progress` | number or null | 0.0 to 1.0, or `null` when unknown. `1.0` when done. |
| `chunks_not_decoded` | number, in an analysis's result summary | The event-log chunks in which a record could not be decoded (each also said in a note, with how many: that chunk's records that use the bad one's template or names are not read, its others and the log's other chunks are), from any analysis that reads a log; left out where there are none. |
| `progress_phase` | object or null | An analysis job's current step, from its `checked/read N of M` lines (feature `job-progress-phase`): `name` (the unit, `free clusters`, `entries of the directories found`, `blocks`), `done` and `total`, `bytes_done` and `bytes_total` where the line gives bytes, `phase` and `phases` where it says `(phase K of P)` (`fat-orphans` and `udf-history`: the scan, then reading what it found; `launched`: its four sources), and `part` (`partition N`: udf-history scans each partition on its own, so `done` starts again with a new part). `null` between such lines and once the job has ended. |
| `status` | string | `running`, `done`, `error` or `cancelled` |
| `message` | string | Latest progress line, and after it, while files in a row cannot be read though the source answers, `N files in a row could not be read; the source answers` (from the third on; feature `source-failures`), then what `source_trying` says, and `Cancelling` once a cancel was asked for; on completion, a summary; on error, the error. Scrubbed of SAS tokens. |
| `error_code` | string | Only on a job that ended with `error` for a reason a client can act on (feature `pattern-timeout`): `fetch_limit` (a `diff` that would have gone over its `fetch_limit`; feature `diff-fetch-limit`), `fetch_limit_not_kept` (a source does not tell of each request, so no limit would be kept: a higher one does not help), `pattern_timeout` ([a pattern that takes too long](#a-pattern-that-takes-too-long)), `index_changed` (a `diff` with `expect_builds`; feature `expect-builds`) |
| `started`, `finished` | number, number or null | Unix times (seconds, fractional) |
| `cancellable` | boolean | `true` for exports, analyses and index builds. `azure`, `aws` and `gcp` jobs cannot be cancelled. |
| `analysis` | string | Analyses (and `collect` exports): the kind, as in the URL |
| `result` | object | Finished analyses: `{"rows": N, "formats": [...]}` |
| `read_failures` | number | Analyses and exports with a failed read only, however they end (`error` and cancelled ones too: feature `read-failures-always`; an error that says "there is none" may then be for want of those reads). In a finished one `status` is still `done`, but this many reads from the disk's source failed after every retry while the job ran (a server's 5xx or a lost connection, outlasting the request's own retries and then about 4 minutes of waits, 15, 30, 60 and 120 s, feature `job-outage-wait`; with `source-failures`, a file after three in a row that could not be read though the source answers gets the retries only, until a file is read well, and the note says how many reads that were), so what they held is missing from the rows; the result's summary has the same `read_failures`, and its first note says so. Run the analysis again. Counted for this job only (its own requests and its prefetch threads'; feature `read-failures-per-job`; before it, the server's whole process). With `source-failures`, exports have it too, and it is above 0 whenever `source_failures.reads` is, also for a read that made no request of its own (a network share's). |
| `failed_reads` | array | With `read_failures`: each failed request's `source` ("the disk's source", as row notes say: never the host or file name), `file` (a 12-character digest that is the same for every request to one file of the set, so a split image's segments are told apart), `offset` and `length` in that file, the first 100. A note names a file the analysis left out only where it saw one. |
| `source_failures` | object | Jobs that miss something because the disk's source did not answer only (feature `source-failures`: with it, a job without the key had every read answered), however they end (`error` and cancelled ones too). `reads`: a whole number, the reads that got no answer, however they were asked for; 0 only when nothing but the volume's index was short (`index_folders`). `files`: how many files were not read, or not wholly. `files_at_least: true` beside it where more than the 1,000,000 that are told apart failed. `paths`: the first 100 of them, so shorter than `files` when there are more (the note says so too). `index_folders`, absent when there are none: folders the source did not answer for when the volume's index was built, so that what they hold is missing here too; build the index again (`rebuild`), as running the job again changes nothing. They are never folders damaged on the disk; an index built before this feature does not tell the two apart, so its gaps are in `unreadable_dirs` only. When the run was ended early, `stopped` says why in words, and `stopped_reason` in one: `source-gone` (a block the source gave earlier could not be read again either) or `files-in-a-row` (25 files in a row could not be read though the source answers). This list is open: treat a word you do not know as "ended early". `later_error`, in an analysis that ended with an error only: the error that ended it after a read got no answer, as text, when it is not the source's own. The job's `message` has the source's error then; the later one may be for want of that read, or be damage of the disk itself. The rows of such a run are those found before, what comes after was not looked at, and the summary keys an analysis fills in at its end are absent, never 0; `partial_rows` is not set, which is for a cancel. The result's summary has the same object, its first note begins with `INCOMPLETE:`, as does the `txt` format, and a downloaded result's provenance has it too. Unlike `read_failures`, a request made ahead of its read, or one that was made again and answered, is not in it: nothing is missing for want of those. When `reads` is not 0 the job has `read_failures` as well. Damage of the disk itself is never in it. |
| `source_reads` | object | Jobs that have ended and used a disk (feature `source-reads`), whether or not anything is missing: how the job's reads of the disk's source went, as `OUTPUT.provenance.json` has it ([its fields](../user-guide/cli.md#version)). `changed: true`: the source changed after it was opened, and `message` of a finished job ends with a sentence that says so. `GET /api/jobs/ID/result/provenance` has the same object, and `summary` of `GET /api/jobs/ID/result` then has `source_changed: true` and the same sentence first in its `notes` (feature `result-source-changed`), for a cancelled job's rows too |
| `cancel_requested` | true | Running exports, analyses and index builds (`cancellable`) whose cancel was asked for (feature `job-cancel-requested`), from the answer of the cancel itself until the job has ended; absent otherwise, never `false`. The job ends at its next step, or its next request to the disk's source: tries, waits between them and waits for an outage end at once, and no further request is made. It then ends as `cancelled`, or as `done` when all of its work was done before it heard the cancel. |
| `source_trying` | text | Running jobs of any kind, while a request to the disk's source that failed is tried again (feature `job-source-trying`): what failed (never the host or file name), how often it is tried again, and the longest that can take (every try to its timeouts, and the waits). Also while the source is asked whether it is still there, and after a request for what is read next failed, which is not made again until a read needs it. Absent once a request is answered or given up, once a cancel was asked for, and while a read waits out an outage, which `source_waiting` says. For people: `message` ends with the same words. |
| `source_waiting` | text | Running analyses only, while a read waits out an outage of the disk's source: what failed (never the host or file name) and how long it waits, try N of 4. Gone when the read succeeds or is given up. A cancel ends the wait at once. |
| `source_waiting_left` | integer | With `source_waiting` (feature `job-source-waiting-left`): the seconds until the soonest waiting read tries the source again (at least 1; 5 while a read whose wait is over tries again), as a `503 source_waiting`'s `retry_after`. The read may fail and wait again, so it is when the job's status can next change, not when the source is back. Absent when no wait gave an end. |
| `reads_recovered` | number | Finished analyses only: this many reads failed and then succeeded after such a wait, so what they held is in the rows; the result's summary has the same `reads_recovered`, and a note says so. |
| `busy_seconds` | number | Analyses only, running or finished (feature `job-busy-seconds`): the job's time so far, or in all, less `outage_waited_seconds`, to a tenth: the seconds in which no read of it was waiting out an outage. A pace or an estimate is better taken from this than from `started`. |
| `outage_waited_seconds` | number | Analyses whose reads waited out an outage only (feature `outage-waited-seconds`; while the job runs too with `job-busy-seconds`): the seconds, to a tenth, in which at least one read of the job was waiting, by the clock (two reads waiting through one outage count once); the result's summary has the same. The job's own time includes them, so a pace is its time less this. Work that needed no read can have gone on meanwhile, so the difference is at least the time with no read waiting. Absent when no read waited. |
| `missing_readers` | list | Finished analyses that left evidence unread because a reader is not installed only (`mail` without libpff: `["libpff-python"]`): `status` is still `done`, the result's summary has the same list and `stores_not_read`, and its first note says so. Install the extra and run it again. |
| `disk`, `volume` | string, string or null | The disk name and volume label (`null` for disk-level analyses: `pageranges`, `check-disk`, `check-image`) |
| `output` | string | Exports only: the output folder |
| `custody` | string | Finished `azure preserve`, `aws preserve` and `gcp preserve` jobs: the path of the chain-of-custody record |
| `errors` | array of strings | Exports only, once the export has finished (not after cancellation or an unexpected error): up to 100 per-file error messages. When the disk's source is gone (`source_failures.stopped`), the files after that are not tried: `message` still says `Exported N of M file(s)`, M counting them, and ends with how many; each has its manifest row, `NOT EXPORTED: not tried: the disk's source is gone`. A path asked for that has no contents to copy (a symlink, a device) is an error here too, and has such a row |
| `left_out` | object | Exports only (feature `export-left-out`): how many entries below the folders exported have no contents to copy, by kind (`symlink`, `junction`, `other`: a device, pipe, socket or entry of unknown type, or an entry of which only the name is left, which `message` counts apart). They have no manifest row, and `message` ends with their count. Absent if there are none |
| `cut_short` | array of strings | Exports only, and only when there are any: up to 100 copies that were kept but are not whole files, since the archive they are in is cut short inside them, each with its manifest note (`/log.txt: CUT SHORT, not the whole file: ...`) |
| `known_bad` | array of strings | Exports only, and only when there are any (feature `export-known-bad`): up to 100 copies whose SHA-256 is that of a file that a finished `hashset` job on the volume matched to a known-bad set, each with the sets (`/bin/x: badset`). The manifest's `notes` say it too. An export does not ask first |
| `known_bad_compared` | string | Exports only (feature `export-known-bad-compared`): how much of the volume was looked up in a known-bad set, by the `hashset` job that did the most since the server started. `no`: none was, so no `known_bad` says nothing about the copies. `part`: not every file, as with `path` or `max_size`, a file that could not be read, a deleted file that reads as only zeros, two files with one path (one of them is hashed), or an index with problems (what it does not list cannot be looked up). `live`: every live file in the index, and no deleted one. `all`: every file in it, deleted ones too. An alternate data stream is never looked up. It says nothing of which sets those were. It holds for the index that the job read: a new index of the volume, a restart of the server, and a removed or replaced disk set it back to `no` |
| `not_whole` | array of strings | Exports only, and only when there are any: up to 100 copies that are not the whole files they were copied from, each with why, as the manifest's `not_whole` column has it. Those in `cut_short` are among them, as is a deleted file whose clusters are in use again |
| `unreadable_why` | object | With `unreadable_paths` (feature `unreadable-why`): for each path in it, why the directory could not be read, or not whole, in at most 500 characters. A reason that starts with "in part: " is of a directory that was read, but not whole. It is the reason that `ls` gives in its note. |
| `partial_dirs` | number | With `unreadable_dirs`: how many of them were read, but not whole or through damaged blocks, so their entries are listed and some can be missing or wrong. The rest were not read at all. Absent before feature `partial-dirs` |
| `incomplete`, `unreadable_dirs`, `unreadable_paths` | true, number, array of strings | Index builds that finished with gaps only: `status` is still `done`, but `unreadable_dirs` directories could not be listed (the source did not give them, also when asked once more at the end, or damage), so what they hold is missing from the index; `unreadable_paths` names the first 20. Index again (`rebuild`) to try them again, unless `unanswered_dirs` is 0. |
| `not_here_dirs` | number | With `unreadable_dirs` (feature `apfs-cloud-folders`): how many of `partial_dirs` are APFS folders whose files are only in iCloud or another cloud service, or in part. They are not damaged, and indexing again does not bring the files back. 0 for none |
| `unanswered_dirs` | number | Beside `unreadable_dirs` (feature `index-unanswered-dirs`): how many of those directories the disk's source did not answer for, which indexing again may bring back. The rest are damaged on the disk, so at 0 indexing again changes nothing, and `message` says so. Absent where the file system's reader does not tell the two apart: then it is not known. |
| `kept_before` | true | Index builds only (feature `index-kept-before`): the new index lacked more of what the disk's source did not give than the one made before, so that one stays and is what every route reads. `status` is `done`, and `message` starts with `Not replaced: ` and says why. `incomplete`, `unreadable_dirs`, `unreadable_paths` and `unanswered_dirs` are then of the index that stayed, and absent when it has no gaps; `message` names its gaps too. |

Index build progress comes from the build's own log lines. `progress` is set while a `N/M chunks`
line is being reported (the `$MFT`, inode table and directory prefetches) and is `null` otherwise.
Export progress is the fraction of bytes copied, by indexed size.

## Endpoints

| Method | Path | Success | Purpose |
|---|---|---|---|
| `GET` | [`/api/info`](#get-apiinfo) | 200 | Server version and limits |
| `GET` | [`/api/disks`](#get-apidisks) | 200 | List saved disks |
| `POST` | [`/api/disks`](#post-apidisks) | 201 | Save a disk |
| `GET` | [`/api/disks/{disk}`](#get-apidisksdisk) | 200 | Open a disk; layout and volumes |
| `GET` | [`/api/disks/{disk}/source`](#get-apidisksdisksource) | 200 | Whether the disk's source was seen to change since it was opened |
| `DELETE` | [`/api/disks/{disk}`](#delete-apidisksdisk) | 200 | Remove a saved disk |
| `POST` | [`/api/disks/{disk}/volumes/{label}/open-inner`](#post-apidisksdiskvolumeslabelopen-inner) | 201 | Open an image file on the volume, unsaved |
| `POST` | [`/api/disks/{disk}/unlock-image`](#post-apidisksdiskunlock-image) | 200 | Verify and save the password (or a certificate's private key) of an encrypted Apple disk image, LUKS qcow2 image, AFF4 container, or image FTK Imager encrypted (AD1, E01, SMART) |
| `POST` | [`/api/disks/{disk}/volumes/{label}/unlock`](#post-apidisksdiskvolumeslabelunlock) | 200 | Verify and save a key for an encrypted volume |
| `POST` | [`/api/disks/{disk}/volumes/{label}/index`](#post-apidisksdiskvolumeslabelindex) | 202 | Start an index build |
| `GET` | [`/api/disks/{disk}/volumes/{label}/ls`](#get-apidisksdiskvolumeslabells) | 200 | List a directory |
| `GET` | [`/api/disks/{disk}/volumes/{label}/entry`](#get-apidisksdiskvolumeslabelentry) | 200 | One entry |
| `GET` | [`/api/disks/{disk}/volumes/{label}/diff-root`](#get-apidisksdiskvolumeslabeldiff-root) | 200 | Where `diff` would compare the volume from |
| `GET` | [`/api/disks/{disk}/volumes/{label}/metadata`](#get-apidisksdiskvolumeslabelmetadata) | 200 | What the volume records about itself (label, serial, identifiers, writers) |
| `GET` | [`/api/disks/{disk}/volumes/{label}/timezone`](#get-apidisksdiskvolumeslabeltimezone) | 200 | The time zone the system was set to |
| `GET` | [`/api/disks/{disk}/volumes/{label}/accounts`](#get-apidisksdiskvolumeslabelaccounts) | 200 | Windows accounts and groups (SAM); Linux accounts (`/etc/passwd`, shadow, group, sudoers) |
| `GET` | [`/api/disks/{disk}/volumes/{label}/network`](#get-apidisksdiskvolumeslabelnetwork) | 200 | Windows computer name, adapters and remembered networks; a Linux root's host name, interfaces and DHCP leases |
| `GET` | [`/api/disks/{disk}/volumes/{label}/system`](#get-apidisksdiskvolumeslabelsystem) | 200 | Windows product, owner, install date, last shutdown and installed programs |
| `GET` | [`/api/disks/{disk}/volumes/{label}/registry`](#get-apidisksdiskvolumeslabelregistry) | 200 | A registry key in a hive file |
| `GET` | [`/api/disks/{disk}/volumes/{label}/find`](#get-apidisksdiskvolumeslabelfind) | 200 | Search by name |
| `POST` | [`/api/disks/{disk}/volumes/{label}/download-ticket`](#post-apidisksdiskvolumeslabeldownload-ticket) | 201 | Get a single-use download ticket |
| `GET` | [`/api/disks/{disk}/volumes/{label}/download`](#get-apidisksdiskvolumeslabeldownload) | 200 | Download a file or stream |
| `GET` | [`/api/disks/{disk}/volumes/{label}/view`](#get-apidisksdiskvolumeslabelview) | 200 | A file's first bytes, for the viewer |
| `GET` | [`/api/disks/{disk}/bytes`](#get-apidisksdiskbytes) | 200 | Raw bytes at an offset of the disk or a volume, as JSON (at most 64 KiB) |
| `GET` | [`/api/disks/{disk}/unread`](#get-apidisksdiskunread) | 200 | The parts of a range the disk image says its acquisition could not read |
| `POST` | [`/api/disks/{disk}/raw-ticket`](#post-apidisksdiskraw-ticket) | 201 | A single-use ticket to download raw bytes |
| `GET` | [`/api/disks/{disk}/raw`](#get-apidisksdiskraw) | 200 | Download raw bytes at an offset (ticket, or token) |
| `POST` | [`/api/disks/{disk}/volumes/{label}/export`](#post-apidisksdiskvolumeslabelexport) | 202 | Start an export |
| `POST` | [`/api/disks/{disk}/volumes/{label}/analysis/{kind}`](#analyses) | 202 | Start an analysis: `check-volume`, `check-times`, `journal`, `index-slack`, `logfile`, `dedup`, `mlog`, `fat-orphans`, `udf-history`, `ext-deleted`, `ext-journal`, `timeline`, `collect`, `diff`, `check-archive` |
| `POST` | [`/api/disks/{disk}/analysis/{kind}`](#analyses) | 202 | Disk-level analyses: `pageranges` (written ranges), `check-disk` (space outside the partitions), `check-image` (an EnCase image's chunks and stored hashes) |
| `POST` | [`/api/disks/{disk}/locate`](#the-explorer-tree-where-each-disk-lives) | 200 | Find where a blob SAS URL lives in Azure (`locate`) |
| `POST` | [`/api/disks/{disk}/place`](#the-explorer-tree-where-each-disk-lives) | 200 | Say which Azure disk or snapshot an unplaced SAS URL is (`place`) |
| `GET` | [`/api/collect-targets`](#get-apicollect-targets) | 200 | The built-in `collect` targets |
| `GET` | [`/api/jobs/{id}/result`](#get-apijobsidresult) | 200 | A page of an analysis's results |
| `POST` | [`/api/jobs/{id}/result-ticket`](#post-apijobsidresult-ticket) | 201 | A single-use ticket to save the results in a CLI format |
| `GET` | [`/api/jobs/{id}/result/download`](#post-apijobsidresult-ticket) | 200 | The results file (ticket) |
| `GET` | [`/api/azure/subscriptions`](#azure) | 200 | Azure subscriptions (`az account list`) |
| `GET` | [`/api/azure/tenants`](#the-explorer-tree-where-each-disk-lives) | 200 | Tenants and their subscriptions (`azure tenants`) |
| `GET` | [`/api/azure/storage-accounts`](#the-explorer-tree-where-each-disk-lives), [`containers`](#the-explorer-tree-where-each-disk-lives), [`blobs`](#the-explorer-tree-where-each-disk-lives) | 200 | Storage accounts, containers and disk-image blobs (`azure blobs`) |
| `POST`, `GET`, `DELETE` | [`/api/azure/storage-key`, `storage-keys`, `storage-key/{account}`](#the-explorer-tree-where-each-disk-lives) | 200 | Hold, list or forget a storage account's secondary key for the session |
| `GET` | [`/api/azure/resources`](#azure) | 200 | Managed disks and snapshots in a subscription |
| `GET` | [`/api/azure/opened`](#azure) | 200 | Names opened with `azure open` |
| `POST` | [`/api/azure/open`](#azure) | 202 | Grant a read-only SAS on a snapshot (optionally snapshot a disk first) and save it |
| `POST` | [`/api/azure/opened/{name}/renew`](#azure) | 200 | Grant a new SAS |
| `POST` | [`/api/azure/opened/{name}/preserve`](#azure) | 202 | Copy it server-side into a container you control, verify it and record the chain of custody (`azure preserve`) |
| `POST` | [`/api/azure/opened/{name}/close`](#azure) | 200 | Revoke the SAS; optionally delete a snapshot Cloud Disk Explorer created |
| `GET` | [`/api/gcp/projects`](#google-cloud) | 200 | Projects gcloud can see, and its default |
| `GET` | [`/api/gcp/resources`](#google-cloud) | 200 | Disks and snapshots in a project (`gcp disks`) |
| `GET` | [`/api/gcp/opened`](#google-cloud) | 200 | Names opened with `gcp open` (reader VMs running) |
| `POST` | [`/api/gcp/open`](#google-cloud) | 202 | Start a reader VM for a snapshot (optionally snapshot a disk first) |
| `POST` | [`/api/gcp/opened/{name}/preserve`](#google-cloud) | 202 | Make a snapshot of it in an evidence project, check it and record the chain of custody (`gcp preserve`) |
| `POST` | [`/api/gcp/opened/{name}/close`](#google-cloud) | 202 | Delete the reader VM and its disk; optionally a snapshot Cloud Disk Explorer created |
| `GET` | [`/api/gcp/leftovers`](#google-cloud) | 200 | Reader disks no VM uses (left at a reader's time limit) |
| `POST` | [`/api/gcp/cleanup`](#google-cloud) | 200 | Delete them (`gcp cleanup --yes`) |
| `GET` | [`/api/aws/profiles`](#aws) | 200 | AWS CLI profiles on this machine |
| `GET` | [`/api/aws/identity`](#aws) | 200 | The account and identity signed in (`aws accounts`) |
| `GET` | [`/api/aws/resources`](#aws) | 200 | EBS volumes and the account's snapshots in a region (`aws disks`) |
| `GET` | [`/api/aws/opened`](#aws) | 200 | Names opened with `aws open` |
| `POST` | [`/api/aws/open`](#aws) | 202 | Save an EBS snapshot (optionally snapshot a volume first) |
| `POST` | [`/api/aws/opened/{name}/preserve`](#aws) | 202 | Copy it inside the account, verify it, optionally lock it in governance mode, and record the chain of custody (`aws preserve`) |
| `POST` | [`/api/aws/opened/{name}/close`](#aws) | 200 | Forget it; optionally delete a snapshot Cloud Disk Explorer created |
| `GET` | [`/api/jobs`](#get-apijobs) | 200 | List jobs |
| `DELETE` | [`/api/jobs`](#delete-apijobs) | 200 | Clear finished jobs |
| `POST` | [`/api/jobs/{id}/cancel`](#post-apijobsidcancel) | 200 | Request cancellation |

All endpoints need the token, except the routes that take a ticket (a volume's file, a job's result, raw bytes). `HEAD` works wherever `GET` does.

Errors common to every volume endpoint (`/api/disks/{disk}/volumes/{label}/...`):

| Status | Code | When |
|---|---|---|
| 404 | `no_disk` | `{disk}` is not a saved name, or its saved value cannot be resolved |
| 502 | `open_failed` | The disk cannot be opened (network error, expired SAS, unreadable or invalid URL file) |
| 503 | `source_unreachable` | The disk's source did not answer (a timeout, the connection lost) or answered a server error or throttling after every retry, also while probing for the next segment of a set; `retry: true`. The image is not shown to be broken: try again (feature `source-unreachable`) |
| 502 | `read_failed` | The disk opened, but its layout (partitions and volumes) could not be read |
| 503 | `source_waiting` | Another read of the disk is waiting out an outage of its source (a job's, a raw download's), and this request would have to queue behind it: the volume's parser is held by that read, or the disk's volumes are not known yet. `retry: true`, `source_waiting` says what that read waits for, and `retry_after` is the whole seconds (1 or more) until that read tries the source again (feature `source-waiting-retry-after`; left out when the wait gave no end). That read may fail again and wait longer, up to 120 s a wait, or be given up: `retry_after` is when the answer can next change, not when the source is back. Answered within about a second, never by waiting (feature `volume-source-waiting`; a server without it queues). `ls`, `entry`, `find`, `zone`, `metadata`, `bytes`, `raw`, `download`, `download-ticket`, the registry and Windows views answer so (feature `source-waiting-all-routes`). The volume is in use and a read of the disk is waiting: the read that holds it is usually the one that waits, but need not be. With the feature, `retry_after` is the soonest of the waits now on, and 5 when that wait is over and its read is trying the source again. A download or `raw` read is refused only before its first byte: once under way it queues, and is not cut |
| 404 | `no_volume` | `{label}` is not one of the disk's volume labels, nor a valid `at:OFFSET[:SIZE]` (a file system at a byte offset the partition table does not list, as on the command line; its index is built like any volume's, and a place with no file system fails the index job with the reason), nor a volume of the APFS container or ZFS pool there (`at:OFFSET[:SIZE]:apfsN`, `at:OFFSET[:SIZE]:zfsID`; the error says what is there) |
| 423 | `locked` | The volume is encrypted and no key is saved for it. Every volume endpoint except [`unlock`](#post-apidisksdiskvolumeslabelunlock) returns this. |

Endpoints that read the index also return `409 not_indexed` when the volume has no complete index.

A volume with a saved key passes this check even if the key no longer unlocks it. Endpoints that
only read the index (`ls`, `entry`, `find`, `download-ticket`) then still work on an existing
index, and reading the volume itself fails with `423 locked`
(`the saved key no longer unlocks volume LABEL; unlock it again`): as the response of `download`,
or in the job of an index build or export.

### GET /api/info

Server information.

Response `200`:

```json
{"version": "0.1.0.dev0", "find_limit": 5000, "ls_limit": 10000, "home": "/home/me",
 "about": {"name": "Cloud Disk Explorer", "version": "0.1.0.dev0", "license": "AGPL-3.0-or-later",
           "independence": "Cloud Disk Explorer is an independent open-source project. ...",
           "also_independent": "It is likewise independent of Fox-IT, ...",
           "trademarks": "Microsoft, Azure, Windows, BitLocker and Fluent are trademarks of ..."},
 "features": ["find-filters", "timezone", "registry", "open-inner", "accounts", "network", "system",
              "utc-offsets", "transient-disks", "unlock-unsaved", "raw-read", "volume-at", "volume-metadata",
              "fat-deleted", "fat-orphans", "diff-filters",
              "udf-history", "times-local", "file-types", "owner", "recycle-bin", "owner-cluster",
              "find-times", "evtx",
              "journal-under", "usb", "journal-filters", "download-range", "browser-history", "lnk", "jumplists", "ps-history", "shellbags", "exif", "zipscan", "logins", "linux-accounts", "ext-owner", "ext-deleted", "ext-journal", "prefetch", "execution"]}
```

| Field | Meaning |
|---|---|
| `version` | Cloud Disk Explorer version |
| `commit` | The git commit the server's code runs from (40 hex digits), read when the server started; `null` for an installed package with no repository beside it. It does not say whether the working tree has changes on top (feature `info-commit`) |
| `build` | The exact build (feature `info-build`): `version` with the commit and `.dirty` when tracked files had changes (`0.1.0.dev0+g9c8f1be0`), `commit`, `dirty` (`true`, `false`, or `null` when not known), and `libraries`, the installed versions of the parsers cdexp reads data with. See [Version](../user-guide/cli.md#version) |
| `find_limit` | Maximum number of results `find` returns |
| `features` | The [feature flags](#feature-flags) of this server |
| `optional_readers` | The packages a plain install leaves out (pyproject's extras), so a client can warn before it runs an analysis whose evidence one of them reads: each with `module`, `package`, `extra` (`pip install -e ".[EXTRA]"` in the checkout), `reads`, `installed`, and, when not installed, `without` (what cdexp does without it). `pypff` missing means `mail` lists no message of an Outlook `.pst` or `.ost` |
| `ls_limit` | Maximum number of entries one `ls` page returns |
| `home` | The user's home directory (the frontend uses it for the default export folder) |
| `about` | The About box's text: `name`, `version` (the exact build, as `build.version` gives it: its commit, and `.dirty` with changes on top; until 2026-11-25 the bare package version), `license`, and the `independence`, `also_independent` and `trademarks` statements, the same text `cdexp about` prints |

#### Feature flags

A flag says that this server has something that the first API did not have. Read the flags to find out what a server can do.

| Flag | What it adds |
| --- | --- |
| `hashset-not-hashed` | the `summary` of a `hashset` job counts the files that it did not hash: `not_read`, `cut_short`, `never_read`, `over_max_size` |
| `export-known-bad-compared` | an export says how much of the volume was looked up in a known-bad set: `known_bad_compared` of the job, and of a `hashset` job's `summary` |
| `export-known-bad` | an export names the files that a hash-set job matched to a known-bad set: `known_bad` of the job, and the manifest's notes |
| `appledouble` | what macOS keeps in `._` files, in `xattrs` and in the `quarantine` analysis, on any volume; `mac_name`, `mac_link` |
| `mac-owner` | `unix_owner` on APFS and HFS+ |
| `mac-flags` | `mac_flags` of an entry, and the `find` filters `mac-hidden` and `mac-dataless` |
| `apfs-cloud-folders` | an APFS folder whose files are only in iCloud, or in part, is said to be so: in `ls` by `X-Cdexp-Unread` and `X-Cdexp-Note`, in its `entry_note`, and in the counts of an index build |
| `overlay-metacopy-erofs` | what `overlay-metacopy` says holds on EROFS too, and a file with no block whose attributes cannot all be read is refused on each of these file systems |
| `overlay-metacopy` | a file that overlayfs marks as metadata only, with no block of the disk, is refused where it read as zeros, and the `find` filter `metacopy` |
| `disk-source-changed` | `source_changed` of an open disk, in `GET /api/disks/{disk}` and [`GET /api/disks/{disk}/source`](#get-apidisksdisksource) |
| `result-source-changed` | a page of a job's results has `summary.source_changed: true`, and a note first in `summary.notes`, where the job's `source_reads` has `changed: true` |
| `source-reads` | a job that has ended has `source_reads`: requests answered, tries that failed, pages that were read before, and whether the source was seen to change |
| `replayed-fast-commits` | `LABEL@replayed` of an ext4 volume has the journal's fast commits in it: `fast_commits_replayed` in `replayed` |
| `replayed-btrfs` | `LABEL@replayed` of a Btrfs volume whose log tree was not replayed |
| `export-left-out` | an export's `left_out`, and an error for a path given that has no contents to copy |
| `index-never-read` | `volumes[].never_read_bytes` |
| `check-volume-btrfs` | `check-volume` on Btrfs, with `integrity` |
| `evtx-audit-policy` | `evtx`'s `summary.audit_policy` and its note: what Windows was set to write to its Security log |
| `find-pages` | `limit`, `offset` and `index_build` of `find`, and its answer's `X-Cdexp-Index-Build` |
| `rock-ridge-owner` | `unix_owner`, the POSIX mode among `attributes`, and `mode=` of `find` on the Rock Ridge tree of an ISO image |
| `find-compressed-end` | `with=compressed-end` of `find`: files compressed by NTFS whose contents were given wrong before 2026-12-28 |
| `logfile-damage-fields` | `log_damage` in the [summary](#analyses) of `logfile`, `check-times` and `recycle-bin` |
| `find-xattrs-btrfs-f2fs-erofs` | `with=ea`, `user-ea` and `acl` of `find`, and the file capabilities of `persistence`, on Btrfs, F2FS and EROFS too |
| `f2fs-erofs-xattrs` | the same as `btrfs-xattrs`, on F2FS and EROFS |
| `fat-orphans-volume-geometry` | `fat-orphans` with unplaced directories gives this volume's own `volume_geometry` |
| `linux-sudo-unmatched` | a Linux finding of `accounts` has `sudo_unmatched` |
| `btrfs-xattrs` | `xattrs` in an `entry`, and `variant` `ea`, on Btrfs |
| `find-xattrs` | `find` takes `with` `ea`, `user-ea` and `acl` on ext and XFS |
| `linux-xattr-download` | `variant` `ea` on ext and XFS |
| `persistence-capabilities` | Linux `persistence` lists programs with file capabilities on ext and XFS: rows of kind `file capabilities` |
| `linux-xattrs` | `xattrs` in an ext or XFS `entry` |
| `qcow2-snapshots` | a `snapshot:ID#IMAGE` source: a qcow2 image at one of its internal snapshots, which a disk's `evidence` lists |
| `check-image-dmg` | `check-image` checks a DMG against its own CRC-32s |
| `volume-missing-bytes` | a volume's `missing_bytes`: how much larger than the volume its file system is, by its own record |
| `unreadable-why` | a finished index job gives `unreadable_why`, the reason for each of its `unreadable_paths` |
| `journal-absence-known` | `journal` fails with "this volume has no change journal: " only where the folder of the journal was read and does not list one; where it could not be looked up, the message starts with "whether this volume has a change journal is not known". Without this feature the first message can stand for damage too |
| `udf-renamed` | `renamed` and `renamed_json` in the rows of `udf-history` |
| `diff-hash-changed` | a `diff` takes `hash_changed` |
| `clock-changes-basis` | `basis`, `explained_by`, `explained_record` and `explained_log` in the rows of `clock-changes`, `stretches` in its summary |
| `srum-clock-corrected` | `srum` takes `clock_corrected` |
| `diff-fetch-limit` | a `diff` takes `fetch_limit`, the most it may ask remote sources for |
| `diff-estimate-kept` | `fetch_pages_kept` in the summary of a `diff`'s `hash_estimate` |
| `diff-held-sizes` | a `diff` with `expect_builds` reads no file past the size its index has |
| `expect-builds` | a `diff` of the index builds it is given, or none |
| `pattern-timeout` | a caller's regular expression has a time limit: a job's `error_code` |
| `index-build` | a volume's `index_build`, and `index_builds` in a `diff`'s summary |
| `xfs-checksums-said` | an XFS file's or folder's inode, list of extents and folder blocks that fail their checksum are in `entry_note`, `X-Cdexp-Damage-Passed` and the index's unreadable folders |
| `btrfs-contents-checked` | `X-Cdexp-Damage-Passed` tells of a Btrfs file's sectors that fail their checksum too, and `sent` in the examination record has `damage_passed` |
| `partial-dirs` | an index job's `partial_dirs` |
| `damage-passed` | the header `X-Cdexp-Damage-Passed` of `download` and `view` |
| `check-volume-xfs` | `check-volume` on XFS version 5; a server without it refuses XFS volumes |
| `search-errors-unexpected` | `grep` and `yara` count the files that ended with an error cdexp did not expect |
| `floppy-data-errors` | a file on sectors that an ImageDisk or Teledisk floppy image holds as read with a data error says so: an entry's `entry_note`, the header `X-Cdexp-Data-Errors`, and the notes of exports, hash sets and bookmarks |
| `job-cancel-requested` | a running job's `cancel_requested`, from the cancel's answer until it has ended; the cancel also ends tries and waits for the source |
| `job-source-trying` | a running job's `source_trying`: a request to the source failed and is tried again, with the longest that can take |
| `diff-csv` | `diff`'s results in the format `csv` too |
| `floppy-never-read` | a file on sectors that an ImageDisk, Teledisk or MSA floppy image lacks has `never_read`, as `never-read` has it for other images |
| `mft-search` | analysis kind `mft-search`: the NTFS MFT records found anywhere on a volume; needs no index and no file system |
| `never-read` | files on sectors the image's acquisition could not read: an entry's `never_read`, the header `X-Cdexp-Never-Read`, the code `never_read` for a bookmark's hash, and `diff`'s change `undetermined`, always among its `counts`, with `summary.never_read` |
| `clock-sessions-log-order` | `clock-changes`' `summary.sessions` in the order the logs' records have the boots: `until` can read earlier than `boot`; `last_logged` on every session where known |
| `ntfs-clusters-shared` | an entry's `clusters_shared_with`: another deleted NTFS file names the same clusters |
| `index-kept-before` | an index job's `kept_before`: the new index was less complete, and the one made before stayed |
| `second-fat-entry-note` | an entry's details give `entry_note` on FAT too, and a bookmark's hash and `hashset`'s `note` say the same: the cluster chain was read from the second FAT |
| `index-unanswered-dirs` | an index job's `unanswered_dirs` |
| `source-failures` | a job's `source_failures`: what the disk's source did not give it, for every kind of job and however it ends; without the key every read was answered |
| `second-fat-said` | a download of a FAT file whose cluster chain was read from the second FAT has the header `X-Cdexp-Second-Fat` |
| `volumes-as-linux` | LVM, MD RAID, DDF and LUKS volumes are read as Linux reads them; what is in doubt, missing or left out is in `volumes[].description`; LVM on a whole disk and inside a RAID1 member is listed; `dissect.volume` 3.18 and `dissect.fve` 4.6 are needed |
| `index-warnings-kept` | `volumes[].problems` has every warning of the index build, on every file system: damaged NTFS records and the folders they cost, `$MFTMirr`, folders and inodes that could not be read |
| `luks2-header-choice` | a LUKS2 volume is opened by the one of its two headers that is whole; an unlock's answer then has `header_note`, and `crypto-inventory` the same in its note |
| `luks2-second-header` | a LUKS2 volume whose first header is not there is `luks`, known and opened by its second; its description says so |
| `slack-inode-fields` | a deleted name `ls` lists on ext or XFS has its inode's size, target and times only in `inode_fields`, on XFS in `xfs_recovery` too |
| `replayed-view-xfs` | an XFS volume can have `LABEL@replayed` too: version 5 since this flag, version 4 since 2026-12-29, without a flag of its own; with `updates_left_out` and `intents_not_finished` in `replayed`; `fast_commits_left_out` is for ext only |
| `replayed-view` | an ext3 or ext4 volume whose journal holds what is not in place has a second volume `LABEL@replayed`, with `volumes[].replayed`; where there is none, `volumes[].not_replayed` says why |
| `disk-start-beside` | `volumes[]` can have `iso`, `iso:TREE`, `rawcd`, `0:KIND`, `0:rdbN` and `0:fs` beside volume `0` on a disk with no partition table |
| `copies-not-whole` | an export job's result has `not_whole`, the manifest a last column `not_whole`, and `GET /api/case/report` has `warnings` |
| `only-zeros` | a deleted file whose clusters read as only zeros is said to: `hashset`'s `note` and `only_zeros`, `X-Cdexp-Only-Zeros` on a download, the manifest's `notes`, `fat-orphans`, `udf-history`, `xfs-deleted` and `xfs-log`; `contents` and `blocks_state` can go on after their old value with `; only zeros: ...` |
| `journal-not-replayed` | `metadata` of an ext or XFS volume has `journal_clean`, `journal_transactions_to_replay`, `journal_blocks_not_in_place` and, on XFS, `journal_inodes_not_in_place`: null where not known |
| `journal-verdict` | `volumes[]` has `journal_not_replayed` |
| `index-problems` | `volumes[]` has `problem_count` and `problems`, and an export's manifest has them in `notes` |
| `boot-sector-copy` | an NTFS, FAT32 or exFAT volume with a damaged boot sector opens by its copy, and the volume's `description` says so |
| `fat-damaged-folders` | a FAT or exFAT folder that is damaged in part is listed but for that part, and is among the folders not read in full |
| `read-failures-always` | `read_failures` and `failed_reads` are on every job that had failed reads, also one that ended with an error or was cancelled |
| `registry-text-utf16` | registry names and values are decoded as Windows gives them; values can have `note` and `data_hex`, and a damaged hive says what it lost |
| `doc-meta-recovery` | `doc-meta` rows have `recovery` |
| `mail-cut-short` | `mail` rows have `cut_short` |
| `mail-windows-db` | `mail` compares with Windows 11's search index too |
| `ext-deleted-file-key` | `ext-deleted` rows have `file_key`, `file_key_note` and `file_copies` |
| `linux-account-logs` | `accounts` on Linux gives `log_lines` and `account_logs` |
| `zipscan-offset-base` | `zipscan` rows have `offset_base` and offsets in the volume |
| `find-type` | `find` takes `type` |
| `refs-log-deleted` | files deleted within ReFS's metadata log are listed under `/$LogOnly` |
| `archive-cut-short` | `cut_short` on a file its archive ends inside |
| `export-cut-short` | an export's message and log count such copies |
| `check-disk-not-readable` | `check-disk` gives what cannot be read as rows `not readable: ...` with `nonzero` null, and says it in the summary |
| `lnk-string-limit` | `lnk` and `jumplists` say in `note` when a string is longer than the format allows |
| `ntfs-damaged-records` | an NTFS index lists what is left around damaged MFT records and counts what is lost |
| `no-rows-everywhere` | every analysis that reads records gives `summary.no_rows` when it has no row |
| `sqlite-wal-left` | `sqlite` reads the frames a `-wal` keeps from before it was started again as older rows, and gives none of a rolled-back transaction as `live` |
| `evtx-values-as-windows` | `evtx` gives an event's GUIDs, SIDs, SYSTEMTIMEs and arrays as Windows does, and its own values keep their names |
| `deleted-clusters-shared` | `fat_recovery` and `exfat_recovery` hold `shared_with`, the path of another deleted entry that claims the same clusters, and `shared_same_time`, true where the two may be one file under two names |
| `hfs-finder-info` | HFS+ files list `com.apple.FinderInfo` among their attributes, and `added` |
| `partition-table-chains` | `partition_table` lists every extended partition's chain and all four entries of each EBR, with `second_extended` and `no_signature` |
| `ext-deleted-modified-from` | `ext-deleted`'s `modified_from`; `modified` can be empty |
| `ext-deleted-overwritten` | `ext-deleted`'s `recovery` says "overwritten:", "an older state of the file:" or "only zeros" |
| `xfs-deleted-log-check` | `xfs-deleted` checks its names and blocks against the log |
| `entry-note` | a live entry's `entry_note` |
| `clock-estimate-bounds` | `clock-changes`: `most_fast_seconds`, `set_clock_read`; no estimate where the log's record order rules it out |
| `clock-after-correction` | `check_times`: verdict `after_correction`, field `estimated` |
| `registry-clock-corrected` | `clock_corrected` for `execution`, `explorer`, `jumplists`, `launched`, `shellbags`, `tasks`, `usb`, accounts, network, system and the registry route |
| `diff-hash-estimate` | `diff`'s `hash_estimate` |
| `launched-first-why` | `launched`'s `note` on a `prefetch_first` after `last_run` |
| `no-rows` | `fsevents` and `sqlite`: a result with no row has `summary.no_rows`, one of four fixed values: `not read` (found, and not or only partly readable), `left out` (read, and every record was outside what was asked for), `not found` (nothing of the kind on the volume), `empty` (read whole, and holding none); with several sources, the first of these in that order |
| `explorer-used-estimate` | `explorer`'s `used_estimate`, `used_not_before`, `used_not_after`, `used_basis` |
| `usb-tied-by` | `usb`: each MountedDevices value's `tied_by` |
| `usb-shared-serial` | `usb`: `device_candidates`, `usb_candidates` |
| `filezilla-queue` | network: FileZilla's `queue` |
| `browser-tor` | `browser-history`: `summary.tor_browsers` |
| `browser-no-ad-hosts` | `browser-history`'s `no_ad_hosts` |
| `exif-copied` | `exif`: `copied`, `copied_basis`, `summary.copies` |
| `fat-orphans-unplaced` | rows `unplaced@BYTE` |
| `fat-orphans-end-check` | `end_check` |
| `check-disk-placed` | `placed`, and `fill_pattern` with `by_sector` and `runs` |
| `gpt-backup` | a damaged or wiped GPT is read from its second copy: `partition_table` entries `in` `GPT backup` |
| `raw-source` | `raw:PATH` opens a local image file's own bytes |
| `zip-beside-volume` | a ZIP near the end of a disk with no partition table is volume `0:zip`, beside the volume the disk starts with |
| `systemd-journal` | the `systemd-journal` analysis: the entries of systemd's journal files, `listed` false for one no list in its file leads to |
| `narrow-panes` | the GUI shows one pane at a time in a narrow window |
| `gui-cloud-key-warnings` | the AWS and Google Cloud views say what reading an encrypted disk takes |
| `refs-log-latest` | ReFS files under `/$LogOnly` have the size and the latest times the volume's log gives |
| `logfile-long-names` | `logfile` paths keep a folder's long name |
| `volume-at-containers` | the volumes of an APFS container or ZFS pool at an offset: labels `at:OFFSET[:SIZE]:apfsN` and `:zfsID`, listed as `volumes` by the place's `metadata` |
| `logins-arm64` | `logins`, `system` and `text-logs` read the 400- and 296-byte login records of 64-bit ARM Linux |
| `packages-dpkg-updates` | `packages` reads the changes an interrupted dpkg left |
| `packages-per-arch` | each architecture of a package has its own state |
| `qnx-deleted-names` | names left in QNX6's cleared directory slots are listed as deleted, kind `other`, with `recovery_note` |
| `gcp-readers-lock` | Google Cloud opens, closes and cleanups in a project take turns across processes; `409 gcp_busy`; `closing` in `/api/gcp/opened` |
| `check-image-sample` | `check-image`'s `sample`, `seed` and `resume` |
| `cloud-key-notes` | `warning` and `kms_key` on the AWS and Google Cloud listings; `customer_key` and `source_customer_key` on Google's |
| `usb-xp-setupapi` | `usb` reads Windows XP's `setupapi.log`, with `setupapi_log`, `setupapi_unfinished_local` and `setupapi_unfinished` on its devices |
| `mail-mime-parts` | `mail`'s `mime_parts` |
| `diff-categories-windows` | `diff`'s `category` `Windows upkeep`, `event logs`, `registry`, `browser history` and `NTFS metadata` |
| `find-filters` | `find`'s `deleted=only`, `under`, `kind`, `exclude` |
| `timezone` | (the name says it) |
| `registry` | (the name says it) |
| `open-inner` | (the name says it) |
| `accounts` | (the name says it) |
| `network` | (the name says it) |
| `system` | (the name says it) |
| `utc-offsets` | exFAT entries' `utc_offsets` and `find`'s `utc_offset` |
| `transient-disks` | (the name says it) |
| `unlock-unsaved` | (the name says it) |
| `raw-read` | `bytes`, `raw-ticket` and `raw` |
| `volume-at` | `at:OFFSET[:SIZE]` volume labels |
| `volume-metadata` | `GET .../metadata` |
| `fat-deleted` | deleted FAT entries indexed, with `fat_recovery` |
| `fat-orphans` | the analysis |
| `diff-filters` | `diff`'s `under`, `exclude`, `deleted`, `hash`, `label_a`, `label_b` and the `only` values `moved` and `deleted`; a server without it ignores those fields |
| `udf-history` | the analysis |
| `times-local` | `times` and `zone` on entries; the zone routes |
| `file-types` | `file_type`, `type_mismatch`; `types` and `type_mismatch` on `ls` and `find` |
| `owner` | the owner analysis |
| `recycle-bin` | the analysis |
| `recycle-bin-shadows` | `recycle-bin` looks for an item not on the volume in its shadow copies |
| `recycle-bin-shadow-records` | and lists records only in a shadow copy, `record_file` as `LABEL@vssN:/path` |
| `owner-cluster` | the owner analysis's `cluster`; a server without it ignores the field and reads the numbers as byte offsets |
| `find-times` | `find`'s `created_after`, `created_before`, `modified_after`, `modified_before`; a server without it ignores them |
| `evtx` | the analysis |
| `journal-under` | the journal analysis's `under`; a server without it ignores the field and lists the whole journal |
| `usb` | `GET .../usb` |
| `usb-pairing` | `usb`'s `portable_devices`, and its volumes paired with devices and mounts |
| `download-range` | `download`'s `offset`, `length` and `tail` |
| `mail` | the analysis |
| `mail-dbx` | `mail` reads Outlook Express `.dbx` folders, with deleted messages whose records are left |
| `mail-mbox` | `mail` reads mbox files, Thunderbird's folders; a message Thunderbird marked deleted has `orphan` true |
| `mail-bodies` | `mail`'s `bodies` and `body_format` and `body` columns; text from HTML and RTF bodies too |
| `journal-closes` | the journal's `closes_only` |
| `evtx-sort` | `evtx`'s `sort` |
| `ext-likely-name` | `ext-deleted`'s names in journal order and its `likely_name` column |
| `journal-renames` | the journal's `name` also keeps the new names of files renamed from a matching one |
| `hashset` | the analysis: files looked up in registered hash sets, named by `sets` |
| `hashsets-list` | `GET /api/hashsets`: the registered sets' names and kinds, never their paths |
| `check-archive-path` | `check-archive`'s `path`: an archive file inside a volume |
| `registry-out-of-sequence` | the registry's `out_of_sequence`, and `replay.out_of_sequence` in its replies |
| `journal-name-lifecycles` | and every record of a file that had a matching name, under its other names too: its whole lifecycle, the delete included |
| `journal-filters` | the journal analysis's `ref` as `"SEGMENT-SEQUENCE"`, `exclude`, `keep_unresolved` and its `renamed_from` column; a server without it ignores the fields |
| `browser-history` | the analysis |
| `browser-index-dat` | `browser-history` reads IE 4 to 9's `index.dat` history and gives search rows from search engines' URLs |
| `lnk` | (the name says it) |
| `jumplists` | (the name says it) |
| `shellbags` | the analyses |
| `shellitems-mtp` | phones' and cameras' MTP storage and folders named, with their times |
| `shellitems-named` | their paths name items inside zip files, Windows 7 libraries and the folders in them, and saved search views, which were `<UNKNOWN ...>` and `<USERS_PROPERTY_VIEW ...>` |
| `exif` | the analysis |
| `zipscan` | the analysis |
| `logins` | the analysis |
| `text-logs` | the analysis: Linux text logs, each line's time in UTC |
| `doc-meta` | the analysis: Office documents' author, last saved by and times |
| `search-index` | the analysis: Windows Search's index |
| `srum` | the analysis: SRUM's network, app and connectivity tables |
| `tasks` | the analysis: scheduled tasks, files and registry compared |
| `tcc` | the analysis: macOS privacy grants |
| `biome` | the analysis: macOS Biome streams |
| `quarantine` | the analysis: macOS downloads' origins |
| `fsevents` | the analysis: macOS FSEvents |
| `persistence` | the analysis: macOS launchd jobs and background items |
| `installs` | the analysis: macOS install history |
| `recent` | the analysis: macOS recent items |
| `ds-store` | the analysis: macOS .DS_Store files |
| `spotlight` | the analysis: macOS Spotlight stores |
| `grep` | the analysis: a content search of the volume's files |
| `xfs-deleted` | the analysis: XFS deleted files |
| `unified-log` | the analysis: macOS unified logs |
| `doc-meta-by-content` | `doc-meta`'s `by_content`, and OLE files with no mini FAT read; a server without it ignores the field |
| `linux-accounts` | Linux findings from `accounts` |
| `ext-owner` | `owner` on ext entries |
| `ext-deleted` | (the name says it) |
| `ext-journal` | the analyses |
| `prefetch` | the analysis |
| `prefetch-files` | `prefetch`'s `files` option; without it `files` is null |
| `jumplist-appids` | `jumplists` names AppIDs computed from programs' paths and AppUserModelIDs |
| `execution` | the analysis |
| `burns` | the analysis: disc burns that left staging files; the burn type not inferred |
| `pcap` | the analysis |
| `evtx-evt` | `evtx` reads Windows NT to XP's `.evt` logs, and `/Windows/System32/config` by default |
| `evtx-decoded` | `evtx`'s `decoded` column |
| `evtx-free` | `evtx`'s `free`: chunks carved from free space |
| `open-inner-nested` | `open-inner` on an image it opened; a server without it answers `404 no_disk` |
| `pcap-http` | `pcap`'s `http exchange` rows and `http` column: HTTP bodies reassembled |
| `journal-lifecycles` | the journal analysis's `lifecycles`: one row per file, with same-name replacements marked |
| `pcap-macs-agents` | `pcap`'s `source_mac`, `destination_mac` and `user_agents`, and captures with no extension found by their signature |
| `separator-safe-lists` | `ext-deleted`'s `names_json`, `ext-journal`'s `changes_json` and `entries_json`, and `udf-history`'s `earlier_names_json`: JSON lists beside the ` | `-joined columns, which a name holding ` | ` can imitate |
| `check-volume-fat` | `check-volume` on FAT12, FAT16 and FAT32; a server without it refuses FAT volumes |
| `check-volume-udf` | and on UDF |
| `check-volume-exfat` | and on exFAT |
| `journal-names` | the journal's `name` takes a list; a server without it answers a list with "name must be text" |
| `timeline-fractions` | `timeline`'s `fractions`; a server without it ignores the field and writes whole seconds |
| `check-times-records` | `check-times`'s `records` check, and its note when no log is left to compare with |
| `slack-layout` | the slack download's `X-Cdexp-Slack` header |
| `ea-values` | `sha256`, and `value_hex` up to 4 KiB, on an entry's extended attributes |
| `timezone-history` | `timezone`'s `history` and each earlier zone's `changed` |
| `clock-changes-windows` | `clock-changes`' `events_in_window` |
| `pcap-request-status` | `pcap`'s `request` and `status` columns: METHOD path, and the response's status line |
| `journal-replacements` | the journal's records carry `took_name_of` and `name_taken_by`, and its lifecycles `file_now` |
| `search-index-on-volume` | `search-index`'s `on_volume` column |
| `volume-metadata-local` | `metadata`'s `KEY_local` beside UDF and ISO 9660 times |
| `find-excludes` | `find`'s `exclude` repeatable |
| `unlock-passwords` | `unlock`'s `passwords` list |
| `preserve-custody-dir` | the preserve endpoints' `custody_dir`, and Azure's `subscription` |
| `download-ea` | `download-ticket`'s `ea` variant |
| `installs-files` | `installs`' `files` and `check`, and the receipts' `paths` column |
| `xfs-log` | the analysis: the XFS log |
| `yara` | the analysis: YARA rules over the volume's files |
| `diff-roots` | `diff`'s `root_a` and `root_b`, the folders compared on each side; a server without it ignores them and compares the whole volumes |
| `read-failures` | a finished analysis's `read_failures`; a server without it does not say when a job read past a failed request |
| `journal-name-times` | the journal's lifecycles carry `name_times`, when each of `names` was first seen |
| `optional-readers` | `optional_readers` below; and a `mail` job that left stores unread says so: its summary's `stores_not_read`, its first note, and `missing_readers` on the job and in the summary when the reason is a reader this install lacks |
| `ext-likely-basis` | `ext-deleted`'s `likely_basis`, a code for the rule that gave `likely_name`; `likely_from` says why whenever names were heard and none was given; `names` always holds the likely name |
| `evtx-decoded-logons` | `evtx`'s `decoded` for Security 4624, 4625, 4634, 4647 and 4648, and for XP's W32Time 35, Workstation 3260 and EventLog 6011 |
| `mail-owner` | `mail`'s `from_owner` column, and its summary's `empty_stores` and `clients_not_read`, with notes naming the stores' own addresses, the empty stores and the other programs' mail not read |
| `browser-host-same-as` | `browser-history`'s `host`, `search_from` and `same_as` columns: XP's copies of one visit in History.IE5's index.dat files marked |
| `exif-video` | `exif` reads MP4 and QuickTime videos' metadata, with `media` and `duration` columns, and names the videos of other formats it does not read |
| `journal-deleted-as` | the journal's lifecycles carry `deleted_as`: a download placeholder, replaced, or deleted |
| `ext-deleted-entries` | on ext, `entry`'s `@N` for a deleted inode, `ls`'s deleted names from a folder's directory blocks, `carved` and `ext_recovery`, and `owner=1` on `ls` and `find` |
| `mail-attachment-hashes` | `mail`'s `attachment_sha256`, and a note on a message whose text speaks of an attachment it does not have, or whose attachment Thunderbird deleted or detached |
| `recycle-bin-contents-info` | `recycle-bin`'s `contents_info`: each item's contents typed and hashed, on the volume or in a shadow copy, `contents_read_from` naming which |
| `browser-url-kind` | `browser-history` rows' `url_kind` and `summary.url_kinds`: what each URL points at |
| `clock-time-estimated` | `time_estimated` beside `time_corrected` and `clock_note` in every analysis that takes `clock_corrected` but `timeline`: the time less the offset estimated or measured for its session; and `estimate_seconds` in `clock-changes`' `summary.sessions` |
| `clock-corrected-journal-lnk` | the journal and `lnk` take `clock_corrected` |
| `clock-changes-slow` | `clock-changes`' `already_past_old`, `slow_since` and `stamped_early` |
| `journal-wipe-renames` | the journal's lifecycles carry `wipe_renames` |
| `journal-overwritten-before-delete` | and `overwritten_before_delete`), `journal-path-before-delete` and `journal-path-now` (the journal's records and lifecycles carry `path_before_delete` and `path_now` |
| `journal-recycled` | and `recycled`: renamed into a Recycle Bin, seen though `exclude` leaves the bin out, with when it was deleted from it |
| `analysis-partial` | a cancelled analysis keeps the rows found before the cancel; free-search's progress gives its speed and the time left |
| `registry-case-duplicates` | the registry key's `notes` and `case_duplicate`, and a key opened by its exact name when another differs only in case |
| `fat-carved-ref` | on FAT, `path=@N` in `entry`, `ls`, `download-ticket` and `download` for an offset the index has no entry at is the 8.3 directory entry at byte N, decoded where it is: fat-orphans' files by `entry_offset`; the entry's `carved` says so; `404` with the reason when no entry can be there |
| `at-ref` | `path=@at:OFFSET` in `entry`, `ls`, `download-ticket` and `download`: on UDF the File Entry at that byte, decoded where it is, udf-history's files by `entry_offset`, the entry's `carved` and `udf_recovery` saying so, and its path `/(file entry at OFFSET)` taken back; on FAT and exFAT the same as `@N`; `404` with the reason otherwise |
| `on-volume-words` | `on_volume` is `live` and `missing` in `search-index`, `spotlight` and `installs` alike, where they had been `yes`/`no`, `yes`/`no` and `not found`, and `missing` named the absent file differently in each; the summary keys follow: `on_volume_live`, `on_volume_missing`, `missing` |
| `recycle-bin-paths` | `recycle-bin`'s `path`: record files anywhere, a loose or renamed `$I` or `INFO2`; a server without it ignores the field |
| `recycle-bin-removed` | `recycle-bin`'s `removed` and `removed_how`: when an item left the bin, purged or restored, from the change journal |
| `diff-by-folder` | `diff`'s `folder_depth` and its summary's `by_folder` |
| `pcap-local` | `pcap`'s `local_side` and `local_from`: which end is the capturing machine's, from the capture's interface record or this volume's adapters |
| `check-archive-folder` | `check-archive`'s `path` may name a folder: every archive under it, each row's `archive` naming its own |
| `evtx-driver-packets` | `evtx`'s `decoded` leaves a driver's empty event packet undecoded, names its severity otherwise, and reads Tcpip 4201 |
| `ref-sequence` | `ls` and `entry` take `path=@SEGMENT-SEQUENCE` on NTFS: that file while its MFT record holds it, else `404` |
| `diff-into-images` | `diff`'s `into_images` |
| `mail-diff` | the analysis: two volumes' mail compared message by message; `other_disk`, `other_volume` |
| `check-times-fat` | `check-times` on FAT and exFAT: entries accessed before they were created |
| `clock-corrected` | `timeline`'s `clock_corrected`; `clock-changes`' `wrong_since` and `logged_again` |
| `accounts-backup` | Linux accounts' `since_backup` and `backup`, against /etc/passwd-, shadow-, group- |
| `nonzero-map` | the analysis: a volume's non-zero ranges |
| `find-allocated` | `allocated=1` on `find` and `ls`: each file's on-disk bytes, null where not known |
| `find-shared-cut` | `shared=1` gives `shared_cut` too |
| `xfs-slack-names` | `ls` on XFS lists the deleted names a folder's directory blocks hold, as on ext |
| `xfs-slack-recovery` | those rows' `carved` and `xfs_recovery` |
| `slack-name-404` | a `404` for the path of such a name, on ext or XFS, has `slack_name: true` and `inode` |
| `slack-name-404-hive` | and the registry's `hive` |
| `exfat-no-bitmap` | exFAT `exfat_recovery.contents` says when no free check was possible |
| `fat-active-copy` | `metadata`'s FAT32 `fat_mirroring` and `active_fat`, and exFAT's `allocation_bitmap` |
| `unread-many` | `GET .../unread` takes `ranges`, several in one request |
| `recovery-unread-rows` | the summaries of `fat-orphans`, `ext-deleted`, `f2fs-deleted` and `reiserfs-deleted` have `rows_with_unread_bytes`, as `udf-history`'s has, where the image keeps a record of unread sectors |
| `find-shared` | `shared=1` on `find` and `ls`: `shared_bytes`, `shared_with` and `shared_with_more`, what of a file's extents other live entries hold too; `409 extents_not_built` until the `owner` analysis has run on the volume |
| `job-busy-seconds` | a running or finished analysis's `busy_seconds`, and `outage_waited_seconds` while it runs |
| `apfs-extents` | APFS files have places on the volume: `allocated`, `owner` and `nonzero-map`'s `live` work there; a server without it gives null, no owner and `live_not_available` |
| `fat-folders-live` | a live FAT or exFAT folder's own clusters have an owner and count in `live_bytes`; without it only files do there |
| `persistence-linux` | `persistence` on a Linux root: cron, systemd, init scripts, upstart, rc.local, ld.so.preload and authorized keys; a server without it lists nothing there |
| `network-linux` | `network`'s Linux finding: host name, configured interfaces, dhclient's leases, resolvers and hosts |
| `accounts-line-moved` | and an account's `line_moved`, `backup_line` and `line`, with `line moved (...)` in `since_backup` and `backup.moved`, when its passwd line is out of the others' order since the backup |
| `system-profiles` | `system`'s `profiles`: ProfileList's last load and unload of each profile |
| `ext-likely-seen` | `ext-deleted`'s `likely_seen`, and its likely name taken only from copies committed after the inode's file was made |
| `doc-meta-text` | `doc-meta`'s `text_preview`: an OOXML document's first 300 characters of text |
| `ext-earlier-files` | `ext-deleted` lists the journal's copies of other files that held an inode's number as rows of their own, `earlier_file` saying so |
| `ext-names-now` | `ext-deleted`'s `names_now`: deleted names in the slack of the live directories' blocks |
| `ext-external-journal` | `ext-deleted` and `ext-journal` take `journal_volume`: the volume of the same disk holding an external journal, checked by its UUID |
| `doc-meta-doc-text` | `doc-meta`'s `text_preview` for Word 97-2003 `.doc` files too |
| `volume-source-waiting` | a volume route that would queue behind a read waiting out an outage answers `503 source_waiting` at once: the volume's parser lock, and the disk's layout when it is not known yet |
| `diff-summary-roots` | `diff`'s summary has `roots`: where each side was compared from; a server without it gives none |
| `diff-root-route` | `GET .../diff-root` |
| `find-unread-anywhere` | `find`'s `X-Cdexp-Unread` and note also when an unread folder lies below `under`, or anywhere with no `under`; a server without it flags only an `under` at or below one |
| `diff-root-deleted` | `diff-root`'s `deleted_files` and `deleted_bytes` |
| `diff-root-bytes` | `diff-root`'s `files` and `bytes`: the live files under the root and their logical sizes' sum |
| `ls-slack-counts` | `ls`'s `X-Cdexp-Indexed`, `X-Cdexp-Slack-Names` and `X-Cdexp-Slack-State` headers on an ext folder |
| `unread-flag` | `X-Cdexp-Unread` on `ls` and `find`, and `unread` on a `404` under a folder the index build could not read: the flag, where a client had only the note's words |
| `source-waiting-retry-after` | `retry_after` on a `503 source_waiting` and beside a disk's `source_waiting`: the seconds until the waiting read tries its source again |
| `evtx-ranges` | `evtx`'s `ranges`: each log's oldest and newest record number and written time, from its headers; a server without it ignores the field and lists every record |
| `ls-slack-paged` | `ls` pages an ext folder's deleted slack names by `offset` and `limit`, after its indexed entries; a server without it adds them all to every page past the indexed entries |
| `raw-lock-per-chunk` | a volume's `bytes` and `raw` take the volume's lock for each piece read, not for the whole download, and answer `503 source_waiting` when it is held by a read waiting out an outage |
| `raw-past-end` | `bytes` and `raw` answer an offset at or past the end with `400 past_end` and `size`, where it had been `bad_request` |
| `doc-meta-xls-ppt-text` | and for Excel 97-2003 `.xls` shared strings and PowerPoint 97-2003 `.ppt` text |
| `explorer-office-mru` | `explorer` lists Office's File MRU and Place MRU, with an `opened` column |
| `diff-sides-order` | `diff`'s `sides_order` and `older_first` |
| `diff-record-reuse` | a move by record needs the same created time too: details `same record and created time`, or `same record (no created time on both sides to check it by)`; `records_reused` |
| `find-unread-note` | `find`'s `X-Cdexp-Note` under an unreadable directory; and an entry whose inode a remote read missed is recorded among `unreadable_paths`, where it had been kind `other` with no gap |
| `read-failures-per-job` | `read_failures` counts this job's own requests, with `failed_reads` |
| `source-unreachable` | `503 source_unreachable` with `retry`, where a source that did not answer was `no_disk`, `open_failed` or a missing segment |
| `lnk-coverage` | `lnk`'s `all`, and its summary's `covered` and `elsewhere` |
| `disk-source-waiting` | `GET /api/disks/{disk}`'s `source_waiting` while a read of it waits out an outage |
| `browser-search-once` | `browser-history`'s `search_once`, `times_seen` and `last_time`; and a Chromium search on another search's URL row timed by its own rows' visits, or not at all |
| `browser-clock-corrected` | `browser-history`'s `clock_corrected`: `time_corrected` and `clock_note` |
| `writer-utc-offsets` | an exFAT entry's `writer_utc_offsets`, macOS's sign set right |
| `mail-message` | `mail`'s `message`: one message's body by its identifier |
| `case-recent` | `GET` and `DELETE /api/case/recent`: the Open case dialog's recent folders |
| `unix-owner` | ext and XFS entries' `unix_owner` and POSIX mode |
| `find-mode` | `find`'s `mode` |
| `webapps` | the analysis kind `webapps`: web applications and their versions |
| `text-logs-mirc` | `text-logs` reads mIRC's logs: rows of kind `mirc`, and every `mIRC/logs` folder with no path |
| `persistence-setuid` | Linux `persistence` lists setuid and setgid files: rows of kind `setuid file`, `setgid file`, `setuid and setgid file` |
| `folders-hidden` | `GET /api/folders`' `hidden=1` |
| `folders-new` | `POST /api/folders`: a new folder from the Open case dialog |
| `prefetch-only-here` | `prefetch`'s `executable_path` and `loaded_only_here` |
| `zipscan-implausible` | `zipscan`'s `implausible` column, `end_records_implausible` and `next_offset`, the cap said before the read, and a `400` naming whether `path` and `disk_offset` were both given or neither |
| `volume-metadata-residue` | `metadata` ends ext's `label` and `last_mounted_on`, and XFS's `label`, at their first NUL, and gives what follows it as `KEY_residue`: an earlier, longer value's tail |
| `raw-outage-wait` | `raw` waits out an outage of the disk's source within 240 s before it cuts the download |
| `job-outage-wait` | an analysis's read waits out an outage of the disk's source, about 4 minutes, before it fails: `source_waiting`, `reads_recovered` |
| `text-logs-utc-year` | with no zone known, `text-logs` gives syslog lines a year from the file's last write in UTC, and their `time_local`; `time` stays null |
| `download-range-to-eof` | a ranged download ends where the whole one does, not at the recorded size |
| `nonzero-bytes-read` | `nonzero-map`'s `bytes_read` |
| `outage-waited-seconds` | a finished analysis's `outage_waited_seconds` |
| `unread-any-case` | unread folders are matched with case folded, on every route |
| `unread-unnamed` | an empty folder or a 404 is flagged when unread folders exist that the index does not name |
| `diff-root-unread` | `diff-root`'s `unread_dirs`, `unread_dirs_unnamed` |
| `source-waiting-all-routes` | every volume route answers `503 source_waiting`, none queues or drops details; a download under way is not cut; `retry_after` is the soonest wait |
| `parse-thread-safe` | analyses that run at the same time do not lose records: a server without it can, silently, through dissect.cstruct's shared state, so a result of a job that ran beside another there should be run again alone |
| `download-kind-header` | `download` answers with `X-Cdexp-Kind`, and `X-Cdexp-Link` for a link |
| `nonzero-live` | `nonzero-map`'s `live` |
| `nonzero-not-live-ranges` | `not_live` and `not_live_ranges` on its rows |
| `download-link-cut` | `X-Cdexp-Link-Cut` |
| `info-commit` | `commit` in this answer |
| `udf-history-unread-bytes` | `udf-history`'s `unread_bytes` |
| `diff-likely-older` | `sides_order.likely_older` |
| `prefetch-list` | `prefetch`'s `list` |
| `unread-route` | `GET .../unread` |
| `recovery-unread-bytes` | `unread_bytes` on the rows of `fat-orphans`, `ext-deleted`, `f2fs-deleted` and `reiserfs-deleted`, as on `udf-history`'s |
| `slack-live-namesake` | `live_namesake` on ext and XFS slack names, and `deleted` on `entry`, `download`, `download-ticket` and `export` |
| `diff-root-allocated` | `allocated=1` on `diff-root` |
| `job-source-waiting-left` | a running job's `source_waiting_left` |
| `clock-changes-past-old-by` | `clock-changes` rows' `past_old_by`, and `logged_again` counted for every set-back |
| `jffs2-deleted` | deleted JFFS2 files whose inode nodes are left are listed with their contents, and `recovery_note` on them |
| `posix-mode` | `attributes` gives the POSIX mode on every Unix file system that keeps one |
| `qnx-deleted` | deleted QNX files listed: QNX6's earlier snapshot and inodes marked deleted, QNX4's entries not in use, with `recovery_note` |
| `xfs-log-forks` | `xfs-log` reads B+tree extent lists and attribute forks: `extents_from`, `attributes`, `attributes_json`, `attributes_from` |
| `jffs2-xattr` | JFFS2 extended attributes as `streams`, read as `PATH:NAME`, and `attribute_history` |
| `info-build` | `build` in this answer |
| `usb-mount-paired-by` | `usb`'s volumes carry `mount_paired_by`, and a label pairing says it is not proven |
| `limits` | `GET /api/limits` |
| `validation` | `GET /api/validation` |
| `nonzero-not-stored` | `nonzero-map`'s `bytes_not_stored` |
| `case-status` | `GET /api/case` |
| `result-provenance` | `GET /api/jobs/{id}/result/provenance`, and a result download's `sha256` in the examination record |
| `known-bad-confirm` | a file a hash-set job matched to a known-bad set is marked `known_bad` in `ls` and `find`, and its download needs `confirm_known_bad` while the setting is on; `GET` and `POST /api/settings` |
| `dedup-in-delete-log` | `dedup`'s `status` value `in delete log`, which was `deleted`: the log lists files rewritten as well as deleted |
| `download-hashes` | every download's line in the examination record, a file's and a byte range's too, has `sent`: the `sha256` and `size` of the bytes sent and `complete` |
| `xfs-log-volume` | `xfs-log`'s `log_volume`, an external log's volume; the option itself is older, from caf9494b, which declared no feature: a client could only infer it from `info-build` |
| `case-notes` | `POST /api/case/note`, `POST .../bookmark`, `GET /api/case/notes` |
| `case-written-by` | their `written_by` |
| `diff-atime` | `diff`'s `atime: true`, listing files whose accessed time alone changed |
| `diff-older-first-likely` | `diff`'s `older_first: "likely"` and `sides_order.swapped_on` |
| `partition-table` | `GET /api/disks/{disk}`'s `partition_table` |
| `evtx-event-pairs` | `evtx`'s `events` |
| `doc-meta-preview` | `doc-meta`'s `preview` |
| `text-logs-collapse` | `text-logs`'s `collapse` |
| `prefetch-list-run-counts` | `prefetch`'s `run_counts` |
| `ext-deleted-names` | `ext-deleted`'s `name`, and `likely_name` from a lone slack name |
| `journal-lifecycle-reason` | `journal`'s `lifecycle_reason` |
| `guest-clock` | `system`'s `guest_clock` on an inner image |
| `launched` | the analysis |
| `forte-agent` | the analysis |
| `diff-root-largest` | `diff-root`'s `largest` |
| `diff-hash-max-size` | `diff`'s `hash_max_size` |
| `registry-java-prefs` | `java_name` and `java_data` under a `JavaSoft\Prefs` key |
| `reuse-unversioned-setting` | the `reuse_unversioned_reads` setting |
| `export-output-identity` | `export`'s `output_identity` |
| `zfs` | ZFS datasets and snapshots as volumes, `fs_type` `zfs` |
| `zpool-source` | a source `zpool:A+B[+...]`: a RAID-Z pool's disks together |
| `zfs-encryption` | a ZFS dataset with native encryption: `encryption` `zfs`, locked until its passphrase is given to `unlock` |
| `zfs-txg` | a ZFS dataset as it stood at an earlier pool state, opened as volume `LABEL@txgN`; the pool's partition names the states kept |
| `zfs-history` | the analysis |
| `zfs-xattrs` | a ZFS file's extended attributes as its streams, read as `PATH:NAME` |
| `deleted-clusters-in-use` | a deleted file's download and `hashset` row say how many of its clusters are in use again |
| `browser-searches` | `browser-history` lists search terms: one row for the visits of one search |
| `recycle-bin-was-empty` | `recycle-bin` says whether a recycled folder was empty when it was deleted |
| `journal-path-before-delete` | the journal's records and lifecycles carry `path_before_delete` |
| `journal-path-now` | the journal's records and lifecycles carry `path_now` |
| `text-logs-address` | `text-logs` takes `address`: every line and login record that names one IP address or host name |
| `system-uninstall-command` | installed programs carry their uninstall command |
| `browser-url-accounts` | `browser-history` gives the accounts that a URL names, in `url_accounts` |
| `clock-changes-guest-clock` | for an inner image, the summary of `clock-changes` has `guest_clock` |
| `clock-changes-check-times` | rows of `check-times` say what is known of a wrong clock |
| `system-against` | `system` compares the installed programs with another volume |
| `job-progress-phase` | a job has `progress_phase`, its current step |
| `text-logs-collapse-repeated` | `collapse` adds "message repeated N times" lines to the row that they repeat |
| `clock-corrected-evtx-prefetch` | `clock_corrected` for `evtx` and `prefetch` |
| `registry-segments` | the registry route takes the key as a list of names, for a name that holds `/` or `\\` |
| `f2fs-deleted` | the recovery of deleted F2FS files |
| `reiserfs-deleted` | the recovery of deleted ReiserFS files |
| `mail-message-store-path` | `mail` takes `STORE#IDENTIFIER` with the path of the store, up to 4,096 characters |
| `file-viewer` | `GET .../view`: the first bytes of a file |
| `ps-history` | the `ps-history` analysis |
| `exif-default-path` | `exif` with no `path` reads every file named as an image |
| `doc-meta-recovered` | `doc-meta` also reads recovered documents (`recovered`) |
| `doc-meta-pdf` | `doc-meta` reads PDF files |
| `explorer` | the `explorer` analysis |
| `sticky-notes` | the `sticky-notes` analysis |
| `google-drive` | the `google-drive` analysis |
| `free-search` | the `free-search` analysis |
| `free-search-ntfs-fat-exfat` | `free-search` on NTFS, FAT, and exFAT |
| `sqlite` | the `sqlite` analysis |
| `packages` | the `packages` analysis |
| `clock-changes` | the `clock-changes` analysis |
| `prefetch-names` | `prefetch` takes `name`: only the programs whose name matches |
| `prefetch-files-matching` | `prefetch` takes `files_matching`: only the files that loaded a matching path |
| `carve` | the `carve` analysis |
| `carve-output-identity` | `carve` takes `output_identity`, as export does |
| `macos-system` | the `system` findings on a macOS volume |
| `case-manage` | open, close, verify, and report cases |
| `diff-root-images` | `diff-root` with `images=1` lists the disk images under the root |
| `hashset-rows` | the rows of a hash set are matched whole |
| `crypto-inventory` | the `crypto-inventory` analysis |
| `folder-classes` | `entry` has `folder_classes` for a `desktop.ini` |
| `text-logs-chat-nicks` | `text-logs` gives the nicks that an mIRC user spoke as |
| `text-logs-mirc-sessions` | `text-logs` gives one summary for each mIRC session |
| `text-logs-chat-identities` | chat identities have one key for every chat program |
| `text-logs-group` | `text-logs` with `group` puts lines that are alike together, wherever they are in a file |
| `text-logs-no-kernel` | `text-logs` with `no_kernel` leaves out kernel lines |
| `ext-deleted-again` | the summary of `ext-deleted` has `deleted_again`: paths that were deleted more than once |
| `ext-deleted-exclude` | `ext-deleted` can leave out a folder, or the earlier files of an inode |
| `ext-deleted-uid` | `ext-deleted` can show only the inodes of some owners |
| `ext-deleted-holder` | `held_now_by`: what holds the blocks now |
| `ext-likely-from` | `likely_from`: why the likely name was chosen |
| `ext-deleted-times` | `ext-deleted` filters by time (`after`, `before`) |
| `journal-under-follows` | lifecycles with `under` follow a file out of the folder |
| `journal-names-outside-bin` | the other names of a recycled file have a column |
| `diff-accessed-named` | `diff` names the files of which only the access time changed |
| `diff-move-hash` | `diff` with `hash` compares the contents of moved files |
| `diff-noise` | `diff` marks the changes that the system makes itself, counts them apart, and can leave them out |
| `find-changed` | `find` takes `changed_after` and `changed_before` |
| `evtx-linked-logon` | the two event records of one logon name each other |
| `logins-remote` | `logins` can show only logins from another computer |
| `shellbags-device` | `shellbags` names a phone and ties it to its USB device |
| `search-index-windows-db` | `search-index` reads `Windows.db` of Windows 11 |
| `mail-message-store` | `message` of `mail` can be `STORE#IDENTIFIER` |
| `mail-message-store-index` | `message` of `mail` can be `N#IDENTIFIER` |
| `mail-message-unused` | `message` of `mail` can be `unused@OFFSET` |
| `mail-owner-oe-accounts` | `mail` marks Outlook Express messages from the user's own mail and news accounts |
| `browser-visits-once` | `browser-history` can leave out the marked copies of Internet Explorer, and counts them |
| `webapps-packaged` | `webapps` lists packaged applications, removed ones too, and the versions of the web server and PHP |
| `linux-system` | `system` reads Linux |
| `persistence-ssh-certs` | `persistence` reads SSH certificates, `cert-authority` lines, and key types that are not on cdexp's list |
| `pcap-tls-hellos` | `pcap` reads TLS hellos whole, and says whether the key exchange is post-quantum |
| `manifest-sha384` | manifests have SHA-384 beside SHA-256 |
| `custody-sha384` | the custody record of `preserve` has SHA-384 |
| `check-image-sha384` | `check-image` gives SHA-384 of the media of the image |
| `case-record-sha384` | the case record has SHA-384 |
| `archive-check-sha384` | `check-archive` gives SHA-384 of the files in L01 and AD1 |
| `hashset-sha384` | hash sets can hold SHA-384 |
| `zfs-sha512` | ZFS SHA-512 block checksums are checked |
| `zfs-blake3` | ZFS BLAKE3 block checksums are checked |
| `zfs-skein` | ZFS Skein block checksums are checked |
| `zfs-edonr` | ZFS Edon-R block checksums are checked |
| `fat-entries` | `GET .../bytes` takes `decode` |
| `containers` | the `containers` analysis |

### GET /api/case

Whether a case is open (`cdexp case open`, in a terminal; feature `case-status`): what this server reads or exports
is recorded in the case's examination record only then. `{"open": false}`, or `{"open": true, "name", "authority",
"record"}` with the record file's path. A case opened or closed while the GUI runs shows on the next request: the
GUI asks every 30 seconds and when its window gets the focus, and shows the answer in its title bar.

### POST /api/case/open, /close, /authority; GET /api/case/verify, /report; GET /api/folders

Feature `case-manage`: what `cdexp case open`, `close`, `authority`, `verify` and `report` do, on the same case
(the examiner's configuration holds which is open). The case's own lines written here carry `"via": "gui"`; none of
these requests is recorded a second time as a `gui` line.

| Request | Body or query | Answer |
|---|---|---|
| `POST /api/case/open` | `{"dir", "name"?, "authority"?}`: `dir` the case folder's full path (made if missing); the other two one line each, up to 200 and 500 characters | `201`, `GET /api/case`'s answer and `"reopened"` (the folder already held a record, which verified). `400 bad_case` (not a full path, a file, a bad name), `409 case_open` (one is open), `409 record_unverified` (the folder's record does not verify: nothing is added to it) |
| `POST /api/case/close` | none | `200 {"open": false, "name", "record", "lines", "last_hash", "problems"}`: the record's check after its closing line. `409 no_case` |
| `GET /api/case/recent` | none | `200 [{"dir", "opened", "record"}]`: the case folders this GUI opened, newest first, at most 10 (`opened` UTC; `record` false when the folder no longer holds a record). Paths only, kept in `gui/recent-cases.json` in the configuration folder; a file that cannot be read gives `[]` (feature `case-recent`) |
| `DELETE /api/case/recent?dir=` | none | `200`, the list without that folder; the folder and its record are not touched. `400 bad_case`: no `dir` |
| `POST /api/case/authority` | `{"text"}` (empty for none) | `200`, `GET /api/case`'s answer. `409 no_case` |
| `GET /api/case/verify` | `dir` (default: the open case) | `200 {"record", "lines", "last_hash", "problems"}`. `404 no_record`, `409 no_case` with neither |
| `GET /api/case/report` | `dir`, `format` (`md`, the default, or `json`) | `200 {"format", "verifies", "body", "name", "warnings"}`: the draft as text, for the client to save. `warnings` is what stands at its top, as a list of sentences: the copies and downloads that are not whole files, those not known to be, the exports not checked; empty for none. Nothing is written by the server |
| `GET /api/folders` | `path` (default: the home folder); `hidden=1` to list names that begin with a dot too (feature `folders-hidden`) | `200 {"path", "parent", "roots", "home", "folders", "cut", "has_record"}`: the names of the folders in one folder of the computer the server runs on (not files, not names starting with a dot, and on Windows not hidden system folders or junctions; at most 2,000, `cut` when there are more), `parent` null at a root, `roots` the drives on Windows, and whether an examination record is in it. `404 no_folder`, `403 no_access`, `400 bad_case` |
| `POST /api/folders` | `{"path", "name"}` | `201`, the listing of `path` with `made`, the new folder's full path: one folder made inside `path`, private to the examiner as a case folder is (feature `folders-new`). `400 bad_name`: not one folder name (`/`, `\`, `:`, a control character, `.` or `..`, or over 255 characters); `400 bad_case`: `path` not a full path, or a file; `409 exists`: something is there already, never replaced |

### POST /api/case/note, POST /api/disks/{disk}/volumes/{label}/bookmark, GET /api/case/notes

The examiner's notes and bookmarks in the open case's record, as `cdexp case note`, `case bookmark` and
`case notes` write and list them (feature `case-notes`; the record's `note` and `bookmark` lines are described in
the [CLI guide](../user-guide/cli.md#case)). `POST /api/case/note` takes `{"text"}` (up to 65,536 characters) and
answers `201` with the line as written. `POST .../bookmark` takes `path`, and `ref` and `deleted` as `entry` takes
them, with `note` (optional) and `hash` (true: the file is read and its `sha256` recorded; `400 not_a_file` for a
folder; `409 never_read` when some of the file lies on sectors the image's acquisition could not read, as the hash would
not be the file's), and answers `201` with the line; `404` when no entry is there. `GET /api/case/notes` lists the record's
note and bookmark lines in order. Each writes its own line and no `gui` line beside it. With no case open each
answers `409 no_case`, before any evidence is read; an empty or too long note is `400 bad_note`. Both POSTs take `written_by` (feature
`case-written-by`): who wrote the line when it is not the examiner the record names, the account the server runs
under (an agent writing through the MCP server, for one); printable text of 1 to 200 characters, recorded as the
line's `written_by` and shown by `case notes`, the GUI's Notes and `case report`. Anything else is `400 bad_note`,
before any evidence is read.

### GET /api/limits

The limitations register of this build, as `cdexp limits --format json` gives it: `build`, `known` (each limit's
`id`, `area`, `limit`, `reported`, `test`, `since`), `unassessed` and `not_reported` (ids), and with `caps=1`,
`caps` (each `MAX_*` bound's `module`, `name`, `value`, `expression`, `line`, `comment`). Feature `limits`.

### GET /api/validation

Each function's requirements with the tests that check them, as `cdexp validation --format json` gives it: `build`,
`functions` (each with `id`, `name`, `commands`, `scope`, `not_validated`, `datasets`, `requirements` (each with
`id`, `requirement`, `expected`, `tests`, `output`), `characteristics` and `limits`), and `not_covered` (the
functions with no report yet, and why). Running the tests is only the CLI's (`cdexp validation --run`, in a source
checkout). Feature `validation`.

### GET /api/disks

Saved disks from `sources.json`, sorted by name.

Response `200`:

```json
[
  {"name": "lab", "description": "/cases/lab.vhd"},
  {"name": "web01", "description": "URL in /home/me/.config/clouddiskexplorer/sas/web01"},
  {"name": "web02", "description": "https://md-xxxx.blob.storage.azure.net/xxxx/abcd"}
]
```

`description` is the URL without its query string or any `user:password@`, `URL in FILE` for a URL file, or the
source as saved for other kinds (an image path, `ebs://...`, `gcp://...`, `optical:...`). A transient disk's URL is
described by neither host nor path (`URL (its host and path are not shown)`), and so is an image open-inner opens on
it: its whole URL is held as a secret, a path can carry a token (a share link), and a host can name a storage account
or bucket. Each disk also has a
`placement` (where it lives, for the Explorer tree): see
[The Explorer tree](#the-explorer-tree-where-each-disk-lives).

### POST /api/disks

Save a disk under a name, like `cdexp add`. An existing name is replaced, and if it was open, it is
closed so the next request reopens it with the new value.

Request body:

```json
{"name": "web01", "url": "https://...?sv=...&sig=..."}
```

| Field | Rules |
|---|---|
| `name` | 1 to 100 characters, with no `/`, `\` or control characters, and not `.` or `..` (after trimming whitespace); the same rule as `cdexp add` and the cloud `open` commands |
| `url` | One of: an `http://` or `https://` URL; `@PATH` where `PATH` (with `~` expanded) is a readable file containing a single URL with no whitespace; the path of an existing local file (an image: raw, VHD, ISO/UDF, raw CD, DMG); `ebs://SNAPSHOT?region=R&profile=P` (checked for a valid snapshot ID); `optical:DATA[+DESCRIPTOR][#TRACK]`; or `chain:`, `parents:`, `parts:`, `spaces:`, `snapshot:` and `inner:` sources, as in [cli.md](../user-guide/cli.md#the-disk-argument) (not empty, spaces only inside paths, as below; the parts are resolved when the disk is opened). `gcp://` sources are refused: `gcp open` makes them, with the reader VM's token A source made of paths (`optical:`, `chain:`, `parents:`, `spaces:`, `md:`, `vg:`, `ldm:`, `zpool:`) may have spaces inside its paths; a tab, a line break, or a path beginning or ending with a space is refused (`400 bad_url`). |

Response `201`: `{"name": "web01", "description": "https://.../abcd"}`

| Status | Code | When |
|---|---|---|
| 400 | `bad_name` | Missing or invalid name |
| 400 | `bad_url` | Missing URL, `-`, unreadable `@` file, `@` file that does not contain exactly one http(s) URL, an invalid `ebs://` source, an empty `optical:`, `chain:`, `parents:`, `parts:`, `spaces:`, `snapshot:` or `inner:` source, a `gcp://` source, a path that is neither an existing file nor a sparse bundle folder, or the configuration could not be written |
| 409 | `cloud_opened` | The name was made by `azure open`, `aws open` or `gcp open`; close it with that cloud's `close` first |

The contents of an `@` file are never included in a response, including errors. The URL is not
tested; `GET /api/disks/{disk}` opens it.

**Held in memory only** (feature `transient-disks`): with `"transient": true`, the disk is not saved. Its URL is
written to no file (not `sources.json`, not `sas/`), the disk is opened at once, and it lasts until the server stops
or `DELETE /api/disks/{name}` removes it. For a URL kept in a password manager.

```json
{"name": "web01", "url": "https://...?sv=...&sig=...", "transient": true}
```

- `url` is the source itself, not `@FILE` (`400 bad_url`); the other forms are as above.
- Response `201`: the [disk](#get-apidisksdisk) with `"transient": true`; `GET /api/disks` lists it so.
- `409 name_taken` if a saved disk has the name (and saving a disk under a transient disk's name is refused the same
  way); `409 busy` past 32 transient disks (open-inner's count included); a disk that cannot be opened is not kept
  (`502 open_failed` or `read_failed`).
- Its keys are never saved, whatever `save` says on an unlock: the result says `"saved": false`.
- The whole URL and its query are redacted from every response, error, job message and log line while it is open.
  The `description` shows the scheme, host and path, as for a saved disk, and the disk's cache records the same
  (never the query). Downloaded data is cached as for any disk.

### GET /api/disks/{disk}

Open the disk (if not already open) and return its layout. The first call for a disk sends a `HEAD`
request and reads the partition table and filesystem headers. The volume list is then cached until
a refresh, a successful unlock, or the disk is reopened; `indexed` is recomputed on each call.

While a read of the disk waits out an outage of its source (an analysis job's, or a raw download's: features
`job-outage-wait` and `raw-outage-wait`), the response carries `source_waiting`: what failed, never the host or
file name, and which wait it is on, as a job's status gives it and `retry_after`, the seconds until that read
tries again, as the `503 source_waiting` answers give it (feature `disk-source-waiting`; with the feature, no
`source_waiting` means no read of this disk is waiting). The call then reads nothing and waits on no lock a read
holds: it gives the cached layout, `indexed` from the local index files (left out only where that cannot be
told), or, when the layout is not known yet or is being read,
`layout_skipped: true` and no `volumes`; `refresh` is ignored.

| Query parameter | Default | Meaning |
|---|---|---|
| `refresh` | `0` | `1` (any value other than empty or `0`): resolve the disk's source again (re-reading an `@FILE`) and, if it changed, close and reopen the disk, unless an index or export job on this disk is running. Then re-read the volume list. Use it after `cdexp azure renew`, `cdexp add`, or `cdexp unlock` on the command line. |

Response `200`:

```json
{
  "name": "web01",
  "description": "URL in /home/me/.config/clouddiskexplorer/sas/web01",
  "size": 136367309312,
  "vhd": {"type": "fixed", "size": 136367308800},
  "image": "fixed VHD, 127 GiB",
  "evidence": [],
  "written_bytes": 15247757312,
  "page_ranges": 5021,
  "volumes": [
    {"label": "0", "size": 524288000, "fs_type": "ntfs", "description": "type=0x07 (MBR: NTFS, exFAT or HPFS)",
     "offset": 1048576, "encryption": null, "key_saved": false, "locked": false, "indexed": true},
    {"label": "1", "size": 135840923648, "fs_type": "ntfs",
     "description": "Bitlocker (unlocked with saved key) · type=0x07 (MBR: NTFS, exFAT or HPFS)",
     "offset": 525336576, "encryption": "bitlocker", "key_saved": true, "locked": false, "indexed": false}
  ]
}
```

| Field | Meaning |
|---|---|
| `size` | Blob or file size in bytes; for a DMG, the size of the disk inside; for an `optical:` source, the size of its track's data (or of the disc's address space, for a later-session track) |
| `image` | What the image is, as `cdexp info` says on its `image:` line (a container format, an archive, a floppy container, ...); `disk image; ...` or `FORMAT; ...` when a ZIP, a DMG or a VHD that is no volume here ends the disk; with the disk image whose first bytes the disk starts with, when it was not opened as one |
| `evidence` | For a DMG, `stored checksums` (what `check-image` compares). For an EnCase (E01) image, what it records about its acquisition, as `cdexp info` prints it under `image:`: a list of `{"key", "value"}` in order, for example `{"key": "case number", "value": "case42"}`, `{"key": "stored MD5", "value": "..."}`. Keys: the case details present (`description`, `case number`, `evidence number`, `examiner`, `notes`, `model`, `serial number`, `device label`, `acquired with`, `acquired on`, `acquired`, `system time`; for an optical disc the drive fields are the drive it was read in, as `reading drive's model`, `reading drive's serial number` and `reading drive's label`), then `media`, `segment files`, `set GUID` (when recorded), `stored MD5` and `stored SHA-1` (`none` when not stored), `not read` (sectors the acquisition could not read) and `tables` (tables read from their `table2` copy) when they apply. Values are escaped. An empty list for every other source For a web source with no strong ETag, a last entry `{"key": "source version", "value": "SOURCE: weakly versioned: ..."}` (or `unversioned: ...`): its bytes cannot be tied to one version, and this session's cache is not used again |
| `vhd` | VHD footer `{type, size}` (`type` is `fixed`, `dynamic`, `differencing` or `unknown`), or `null` for a raw image |
| `written_bytes`, `page_ranges` | Total bytes and number of written ranges: Azure page blobs (Get Page Ranges) and EBS snapshots (the blocks `ListSnapshotBlocks` lists), else `null` |
| `partition_table` | The table as it is written (feature `partition-table`): `scheme` (`mbr`, `gpt` or null) and `entries`, each `in` (`MBR`, `EBR at sector N`, `GPT`, or `GPT backup` for the second copy's, listed when the first is damaged or gone), `slot`, `type`, `start` and `size` (bytes); MBR entries `boot`, `extended` (every extended container and each EBR's links down its chain are entries too) and `boot_flag` when neither 0x00 nor 0x80; GPT entries `guid`, `name`, `attributes`; `second_extended: true` on what a second extended partition's chain lists, `no_signature: true` on the entries of an EBR with no 55 AA (left out, with a note, where they make no sense as entries); `past_end` when an entry runs past the disk; `notes` (an EBR chain that loops, followed once; more than 256 EBRs or 1024 GPT entries). The volume list says what cdexp found; this, what the table says Where sector 0 is also a file system's boot sector (exFAT, NTFS, FAT) and every MBR entry starts at 0 or runs past the disk's end, the entries are still listed and each has `likely_boot_code: true` (a whole disk's file system; a note says so). |
| `volumes[].label` | Volume label, as in `cdexp info`. Shadow copies of readable NTFS volumes appear as extra volumes `LABEL@vssN` (with `offset` `null`), and an ext3, ext4, XFS or Btrfs volume whose journal (Btrfs: log tree) holds what is not in place as `LABEL@replayed` ([the volume with its journal replayed](../user-guide/cli.md#a-volume-with-its-journal-replayed)); encode `@` in URLs as is or as `%40`. Optical images have one volume per directory tree (`0`, `0:rockridge`, `0:joliet`, `0:iso9660`; `iso`, `iso:joliet`, ... next to a hybrid ISO's partitions), APFS containers one per APFS volume (`LABEL:apfsN`); a ZIP archive near the end of a disk with no partition table is `0:zip`, beside the volume the disk starts with; what else the first bytes of such a disk belong to is beside it too: a CD image's trees `iso`, `iso:TREE`, a raw CD image's `rawcd`, `rawcd:TREE`, an archive `0:KIND` (`0:tar`, `0:gzip`, ...), Amiga partitions `0:rdbN`, and the file system beside trees that keep `0` is `0:fs`; encode `:` as `%3A`. |
| `volumes[].size` | Bytes |
| `volumes[].fs_type` | `ntfs`, `ext`, `xfs`, `fat`, `exfat`, `iso9660` (the ISO 9660, Joliet and Rock Ridge trees), `udf`, `hfs`, `apfs`, `archive` (an archive, or a disk read as a file tree: Amiga, Commodore), `refs` (ReFS 1.2 and 3.x through Cloud Disk Explorer's readers; when its metadata cannot be read the description says why and indexing fails with that reason), or `null`. For an encrypted volume, the filesystem inside if a saved key unlocks the volume (taken from `volumes.json`, or found by unlocking once with the saved key if nothing is recorded), else `null`. |
| `volumes[].description` | Partition type and name, `LVM logical volume`, `whole disk`, `X tree of the optical image`, `X tree of the raw CD image (2352-byte mode1 sectors)`, `APFS volume 'NAME'`, or `... (APFS container)`. A volume recognized but not readable yet ends with `(not readable yet: REASON)`, `fs_type` `null`; so does one whose first sectors cannot be read (`what it holds is not known: ...`). A damaged part of the disk that could not be asked is named on the first volume (`not all of the disk could be read: ...`). For a ReFS volume it starts with its version, cluster size and serial. Encrypted volumes have a prefix: `Bitlocker (unlocked with saved key) · ` or ``Bitlocker-encrypted, locked: unlock it here or run `cdexp unlock DISK -v LABEL ...` · `` (`Luks` for LUKS). |
| `volumes[].offset` | Absolute byte offset on the disk, or `null` (LVM, shadow copies, replayed volumes, and raw CD tracks, whose data bytes are not contiguous on the disk) |
| `volumes[].encryption` | `bitlocker`, `luks`, `archive` (a password-protected archive: its file list encrypted, or encrypted members), `apfs` (FileVault), `zfs` (a ZFS dataset with native encryption: its passphrase opens it) or `null`. `luks` includes a volume whose LUKS header is detached (Linux Azure Disk Encryption), found as `cdexp unlock` finds it. |
| `volumes[].missing_bytes` | Where the volume's file system is larger than the volume by its own record (an image that was cut short, most often): by how many bytes (feature `volume-missing-bytes`). Absent where it is not, and where nothing is known. The description says it in words, but it can also hold text from the disk, such as a partition's name: go by this field |
| `volumes[].key_saved` | `true` if a key is saved for this volume |
| `volumes[].locked` | `true` for an encrypted volume that cannot be opened: no key is saved, or no filesystem is recorded and the saved key failed when tried. Unlock it with [`POST .../unlock`](#post-apidisksdiskvolumeslabelunlock). |
| `volumes[].indexed` | `true` if a complete index exists |
| `volumes[].index_build` | Once indexed (feature `index-build`): a value that another build of this volume's index does not have, whichever program made it. Compare it, and take nothing from its form: it is random, or for an index made before 2026-12-25 `time-` and the second it was built in |
| `volumes[].journal_not_replayed` | ext, XFS and Btrfs (its log tree), once indexed: `true` when the journal holds changes that are not in place, so that files can be missing here ([more](../user-guide/cli.md#a-journal-that-was-not-replayed)), `false` when it holds none, `null` when that is not known. It is also the first of `problems` when `true` or `null`. Also `null` where nothing was found, but some of the journal lies on sectors the image's acquisition could not read. On a `LABEL@replayed` volume: `true` only where updates of an XFS log were left out, `null` where the view was made from such sectors, and the first of `problems` says what the view is |
| `volumes[].never_read_bytes` | Once indexed, for an image that records sectors its acquisition could not read (feature `index-never-read`): how many bytes of what the list of files was made from lie on them, so that files can be missing here ([more](../user-guide/cli.md#cp)); `0` when the build looked and found none; `null` for an index made before cdexp looked, which building it again answers. When above 0 it is among the `problems` too |
| `volumes[].problem_count` | How many problems were noted when the volume was indexed, such as a part that could not be read or a [journal that was not replayed](../user-guide/cli.md#a-journal-that-was-not-replayed); absent when there are none or no index |
| `volumes[].problems` | The first 20 of them, as text; absent likewise |
| `volumes[].replayed` | Only on a `LABEL@replayed` volume (feature `replayed-view`): `of` (the volume it is made of), `note` (what to say of everything read from it), `transactions` and `blocks` (read from the journal), `different_in_place` (of those blocks), `orphans_not_finished` (files deleted while open, which Linux would then free); ext: `fast_commits_replayed`, and `fast_commits_left_out` (always 0 since feature `replayed-fast-commits`); XFS: `updates_left_out` (when it is not 0, or `fast_commits_left_out` of an older version, this is not yet what Linux would show) `updates_finished` (block map updates that the log had begun, finished in the view as Linux does; there since 2026-12-29) and `intents_not_finished` (work begun in the log that changes no file); Btrfs (feature `replayed-btrfs`): `logged_files_and_folders` and `logged_subvolumes`, with `transactions` and `blocks` `null`, and `different_in_place` counts files and folders |
| `volumes[].not_replayed` | Only on a volume whose journal holds what is not in place when there is no `LABEL@replayed` of it: why |

Errors: `404 no_disk`, `423 image_locked` (an encrypted DMG, sparse image or sparse bundle with no saved password:
the body has `unlock`, the equivalent `cdexp unlock NAME -v image` command; give the password with
[`POST .../unlock-image`](#post-apidisksdiskunlock-image)), `502 open_failed`, `502 read_failed`.

### GET /api/disks/{disk}/source

Whether the source of an open disk was seen to change since the server opened it (feature `disk-source-changed`). It is for what runs no
job: a listing, a file read, a range that a client exports. Ask before and after. It opens no disk, asks a remote source for nothing, and
waits on no read.

Response `200`: `{"source_changed": false}`

| Value | Meaning |
|---|---|
| `true` | A local file of the disk has another size or time than when it was opened (looked at now), or a read of a remote file found another version than the one opened. What was read can be of two versions and may not fit together |
| `false` | No change was seen. A change of a remote file is seen by the next request for it, not by this one |
| `null` | Not known: the disk is not open, a local file of it cannot be looked at, or it has a source with no strong version marker or a device |

`GET /api/disks/{disk}` has the same `source_changed`, except where it gives `source_waiting`. A disk that is closed and opened again starts anew.

### DELETE /api/disks/{disk}

Remove the name from `sources.json` and close the disk if it is open. Cache, index and saved keys are kept; keys
held in memory (`save: false`) are forgotten. Nothing in Azure is changed. A disk opened with
[`open-inner`](#post-apidisksdiskvolumeslabelopen-inner) or added with `transient` is only closed and forgotten,
with its keys: it was never saved.

Response `200`: `{"removed": "web01"}`

Errors: `404 no_disk`, `409 cloud_opened` (the name was made by `azure open`, `aws open` or `gcp open`:
close it with that cloud's `close`, which also revokes its access or deletes its reader VM).

### POST /api/disks/{disk}/volumes/{label}/open-inner

Open a disk image stored as a file on a saved disk's volume (a VM's `.vmdk`, a `.vhd`, an `.E01` in a folder, a
`.dmg`) for browsing, as the source `inner:DISK#LABEL:PATH` would, **without saving it**: nothing is written to
`sources.json`, and the disk lasts until the server stops or it is removed with `DELETE /api/disks/{name}`. The
volume must be indexed, `DISK` is a saved disk or an image opened this way (a zip inside an opened VMDK: feature
`open-inner-nested`; at most 4 levels of `inner:`), and at most 32 images are open this way at once. Opening the same
file again returns the same name. Each image is independent of the image it was opened from (its source names the
saved disk or URL underneath): closing that image leaves it open. Removing the saved disk underneath closes every
image opened from it, at any depth, and the response lists them in `closed`. An image opened from a disk added by
URL keeps that URL redacted in messages for as long as it is open.

Request body: `{"path": "/Users/alice/VM/VM.vmdk"}`

Response `201`: the [disk](#get-apidisksdisk) under its new name, with `"transient": true`:
`{"name": "inner-3f9a1c0e2b7d", "description": "inner:case#0:/Users/alice/VM/VM.vmdk", "transient": true,
"volumes": [...]}`. Use that name with every other route. `GET /api/disks` lists such disks with `"transient": true`.

Errors: common volume errors, `404 no_disk` (not a saved disk or an opened image), `409 not_indexed`, `400
bad_request` (no `path`, not a file, or nested more than 4 deep), `404 not_found`, `409 busy` (32 open), `409 name_taken` (a saved disk has the name this image would get), and the errors of opening a disk (`502 open_failed` when the file
is not an image cdexp reads).

### POST /api/disks/{disk}/unlock-image

Verify the password of an encrypted Apple disk image (a DMG, sparse image or sparse bundle made with `hdiutil create
-encryption`) and save it, like `cdexp unlock NAME -v image` (see [cli.md](../user-guide/cli.md#unlock)). The image is
unlocked as a whole, before any volume; the disk then opens like an unencrypted one. A LUKS-encrypted qcow2 image
(qemu's `encrypt.format=luks`) takes its password here too, in the same body: it is checked by opening the image with
it (its LUKS key derivation takes a few seconds), and a wrong one is `422 bad_key`. Such an image answers
`423 image_locked` until then, as an encrypted Apple image does. An encrypted AFF4 container, an Apple disk image
encrypted to a certificate (`hdiutil create -certificate`), and an AD1, E01 or SMART image FTK Imager encrypted (AD
encryption: `423 image_locked` until then) take a password the same way, or instead the certificate's private key:
`{"keyfile_base64": "..."}` (a PEM, DER or unprotected PKCS#12 RSA private key, not
itself encrypted, at most 1 MiB), given alone, with `"save": false` as for a password; a key that opens none of its
certificate key bags (or the image's certificate key entries) is `422 bad_key`, a key file that cannot be used (itself encrypted, not RSA) `422 unsupported`.

Request body: `{"password": "..."}`, a non-empty string of at most 1024 characters, given alone, and optionally
`"save": false` (below). Response `{"unlocked": true, "encryption": "image", "saved": true}`. The password is never
echoed.

Errors: `400 bad_request`, `404 no_disk`, `409 not_encrypted` (the disk is not an encrypted Apple disk image),
`422 bad_key` (the password unwraps none of the image's passphrase key entries), `422 unsupported` (the image's own
header is refused: a cipher or key wrapping not seen yet, or more key-derivation work than hdiutil asks for),
`429 rate_limited` (5 wrong passwords for the disk in 60 s; `retry_after` says how long to wait), `502 open_failed`.

### POST /api/disks/{disk}/volumes/{label}/unlock

Verify a key for an encrypted volume and save it, like `cdexp unlock` (see
[cli.md](../user-guide/cli.md#unlock)). This is the only volume endpoint that works on a locked
volume. The call is synchronous: it returns when the key has been checked (a Key Vault request can
take a few seconds).

Request body: exactly one of these key fields (`header` may come with a LUKS key), and optionally `"save"`.

**`"save": false`** (feature `unlock-unsaved`, also on `unlock-image`): the key is verified as usual and then held
in this server's memory only: no key file, nothing in `volumes.json`. The volume stays unlocked until the server
stops or the disk is removed, and must be unlocked again after a restart. The rate limit applies as usual. While
held, a key given as text is redacted from every response, error and log line. Every result has `"saved"`: `true`
when the key file was written, `false` when the key is in memory only (always so for a transient disk).

| Field | Volume | Value |
|---|---|---|
| `password` | archive (zip, 7z, RAR), encrypted APFS, ZFS native encryption | The archive's password, the APFS volume's password or recovery key, or the ZFS dataset's passphrase: a non-empty string of at most 1024 characters, given alone (`cdexp unlock --password-file`). Response `{"unlocked": true, "encryption": "archive", "fs_type": "archive"}` (`"apfs"` for an APFS volume) |
| `passwords` | archive, encrypted APFS, ZFS native encryption | Several passwords, tried in order, as `cdexp unlock --password-file` with one per line: a list of 1 to 16 non-empty strings of at most 1024 characters, given alone (feature `unlock-passwords`). An archive is opened with all of them (members of one archive can have different passwords) and they are saved together; on an APFS volume each is tried in turn, each wrong one counting against the rate limit, and the one that opens it is saved |
| `header` | LUKS | `LABEL:/PATH` of a detached LUKS header on another volume of the disk (`unlock --header`), with `passphrase`, `keyfile_base64` or `keyvault` |
| `recovery_password` | BitLocker | The recovery password: a non-empty string of at most 1024 characters |
| `bek_base64` | BitLocker | A BEK file, base64-encoded. Decoded size 1 byte to 64 KiB. |
| `keyfile_base64` (ZFS) | ZFS native encryption with keyformat=raw or hex | The dataset's key file (32 bytes raw, or 64 hexadecimal characters), base64-encoded, given alone: decoded size 1 byte to 64 KiB |
| `passphrase` | LUKS, encrypted APFS, ZFS native encryption | A non-empty string of at most 1024 characters. On an APFS volume or a ZFS dataset, given alone, it is taken as `password` |
| `keyfile_base64` | LUKS | A LUKS key file, base64-encoded. Decoded size 1 byte to 64 KiB. |
| `keyvault` | both | `true`: fetch the Azure Disk Encryption secret from Key Vault with the server user's `az login`, like `cdexp unlock --keyvault` |
| `snapshot` | with `keyvault` only | Optional snapshot name or resource ID. Default: the snapshot recorded by `cdexp azure open` for this disk name. |
| `vault` | with `keyvault` only | Optional Key Vault name (3–24 letters, digits and hyphens). Every Azure Disk Encryption secret in the vault is tried, like `cdexp unlock --vault`. |

```json
{"keyvault": true, "snapshot": "cdexp-web01-os-20240305101500"}
```

The server then:

1. checks the request shape (exactly one key field, no other fields, `snapshot` and `vault` only
   with `keyvault`),
2. refuses the attempt if the volume has had 5 failed attempts in the last 60 seconds,
3. detects the encryption (BitLocker, LUKS, or LUKS with a detached header, as `cdexp unlock`
   does), and checks that the key field suits it,
4. unlocks the volume with the key and looks for a filesystem inside. With `keyvault`, if the
   snapshot has no Azure Disk Encryption settings (a data disk added after encryption was
   enabled), the server follows the snapshot's source disk to its VM, finds the VM's vault, and
   tries every ADE secret in it, as with `vault`. Trying several secrets counts as one attempt
   for the rate limit,
5. only if that worked: saves the key (mode 0600, the same key file the CLI uses), records the
   filesystem in `volumes.json`, and drops the cached volume list so the next
   `GET /api/disks/{disk}` shows the volume unlocked.

Response `200`:

```json
{"unlocked": true, "encryption": "luks", "fs_type": "ext"}
```

`encryption` is `bitlocker`, `luks` or `archive`. `fs_type` is the filesystem inside, or `null` if none was
recognized.

| Status | Code | When |
|---|---|---|
| 400 | `bad_request` | Not exactly one key field, an unknown field, `snapshot` or `vault` without `keyvault`, a malformed `vault`, `keyvault` not `true`, an empty or too long string, invalid base64, or a decoded file that is empty or over 64 KiB |
| 400 | `wrong_method` | The key field does not suit the volume (for example `passphrase` for a BitLocker volume) |
| 400 | `no_snapshot` | `keyvault` without `snapshot`, and no snapshot was recorded by `cdexp azure open` for this disk |
| 400 | `bad_header` | No LUKS header at `header` |
| 404 | `no_disk`, `no_volume` | Unknown disk or volume |
| 409 | `not_encrypted` | The volume is not BitLocker or LUKS encrypted (with `password`: not an archive) |
| 422 | `bad_key` | The key did not unlock the volume (with a vault: none of its keys did). Nothing is saved. Counts toward the rate limit. |
| 422 | `no_vault` | The snapshot has no Azure Disk Encryption settings and its vault could not be found through a VM (the disk is no longer attached). Give `vault`. |
| 422 | `keyvault_failed` | The disk uses a key-encryption key (not supported) |
| 502 | `keyvault_failed` | The `az` CLI failed (the message is its last error line, scrubbed), or Key Vault returned a value that could not be read |
| 429 | `rate_limited` | 5 failed attempts for this volume in the last 60 seconds. The error has `retry_after`: seconds until the next attempt is allowed. |
| 500 | `internal` | An unexpected error. The message is fixed text (`unlock failed unexpectedly`); only the exception type is printed on the server's stderr. |

Plus the request body errors and the other common volume errors (`502 open_failed`,
`502 read_failed`).

Only `bad_key` failures count toward the rate limit. The count is kept in memory per open disk; it
starts again when the server restarts or the disk is reopened.

Key material never appears in responses, error messages or logs: every error message in this
endpoint is fixed text or comes from Azure, never from the key or from the exception raised while
unlocking.

### POST /api/disks/{disk}/volumes/{label}/index

Start building the volume's index in the background. The index file is the same one the CLI uses.

Request body (optional): `{"rebuild": true}`

| Situation | Response `202` |
|---|---|
| A build for this volume is already running | `{"job": JOB}` (the running job) |
| A complete index exists and `rebuild` is not true | `{"job": null, "indexed": true}` |
| Otherwise | `{"job": JOB}` (a new `index` job) |

Errors returned by the request: the request body errors and the common volume errors (including
`423 locked`), and `409 busy`: `rebuild` while an analysis of the volume is running. Errors during the build are reported in the job (`status: "error"`), for example
`volume LABEL has no recognized filesystem`, or `the saved key no longer unlocks volume LABEL;
unlock it again`.

The build holds the volume's parser lock, so downloads and exports on the same volume wait for it.
Browsing the old index is not possible during a rebuild.

### GET /api/disks/{disk}/volumes/{label}/ls

List a directory.

| Query parameter | Default | Meaning |
|---|---|---|
| `path` | `/` | Directory path, or `@N` (the entry whose `ref` is N, deleted or not, as on the command line). Leading and trailing slashes are optional. If several entries share the path, the live one is used. |
| `ref` | — | With a path several entries share: the one whose `ref` this is |
| `deleted` | `1` | `0` to leave out deleted entries; any other value includes them |
| `limit` | `10000` | Entries per page, 1 to `ls_limit` (10,000) |
| `offset` | `0` | Entries to skip: the next page starts at `offset` plus the entries returned |

Response `200`: an array of [Entry](#entry): one page of the directory's children, directories first,
then by name without regard to case (then by row, so pages never overlap or skip an entry). The header
`X-Cdexp-Truncated` is `1` when more entries follow, else `0`. On ext, and on XFS (feature `xfs-slack-names`: names
in the free regions of a folder's directory blocks, with `ref` null; a short-form folder has none), the deleted names a live folder's own
directory blocks still hold follow its indexed entries, at the offsets after them and within `limit` like the rest
(feature `ls-slack-paged`). A page that reaches past the indexed entries also carries `X-Cdexp-Indexed` (the folder's indexed entries),
`X-Cdexp-Slack-Names` (its slack names in all) and `X-Cdexp-Slack-State`: `read`, `capped` (more names or blocks than
are listed) or `not-read` (its directory blocks could not be read) (feature `ls-slack-counts`).
`X-Cdexp-Unread` is `1` when this folder, or one above it, could not be read when the index was built, else `0` (compared with case folded, feature `unread-any-case`: before it a path in another case than the volume's was `0`). With feature `unread-unnamed`, it is also `1` for a folder that lists nothing on a volume where more folders went unread than the index names (it names the first 1,000): the folder may be one of them. A `404` there carries `unread: true` likewise
(feature `unread-flag`): use it, not the note's words, to tell that case, since the note names a folder's path, which
is evidence. A `404 not_found` for the path of a deleted name that `ls` lists from its folder's directory blocks (ext and XFS) has `"slack_name": true` and `inode` (the number it named, or null), and says so (feature `slack-name-404`; the registry's `hive` too, feature `slack-name-404-hive`): such a name is in no index, so the `404` is not an absence. On ext, `@N` with that inode opens it only while the inode is still a deleted one (the name's `ls` row then has that `ref`); otherwise the text says the inode is another file's now, or free, and `@N` does not open the name. `open-inner` answers so too. A `404 not_found` for a path under such a folder has `"unread": true` and says why, from `ls`, `entry`, `download-ticket`, `download`, `open-inner` and the registry's `hive` alike: the file is missing from the index, not known to be absent from the volume. When a folder has both that note and another (an exFAT deleted folder's), `X-Cdexp-Note` holds both, joined by `; `. If `path` is a file, the array holds just
that entry. A deleted directory that lists nothing because its first cluster is in use again (exFAT) comes with
`X-Cdexp-Note` (percent-encoded) saying so, and naming the live directory that starts there now when there is one (a
move, or the Recycle Bin): the entry's `exfat_recovery` holds the same. A live exFAT directory that lists nothing gets a note that starts by saying whether it is empty (`it is empty`, `it is not empty` or `whether it is empty is not known`, from its own first entries, at most 64 KiB, read then), and names its clusters and the first one's volume offset; and one with clusters the allocation bitmap marks free gets a note on every page. A deleted UDF directory whose own file entry
is gone (no times) lists nothing either, and its note points to the `udf-history` analysis, where earlier versions of
the directories may still list it. A directory the index build could not list comes with an `X-Cdexp-Note` saying
that what it holds is missing from the index, not absent from the volume, and why; a path under one that is not
found is a `404` whose `error` says the same.

Errors: common volume errors, `409 not_indexed`, `404 not_found`, `400 bad_request` (`limit` or `offset`
not a whole number in range).

### GET /api/disks/{disk}/volumes/{label}/entry

One entry.

| Query parameter | Default | Meaning |
|---|---|---|
| `path` | `/` | Path, or `@N` for MFT segment or inode `N` when `ref` is absent |
| `ref` | | Integer. Selects the entry at `path` with this number. |
| `deleted` | | `1`: the row asked for is a deleted one. |

Without `ref`, the live entry at `path` is returned if there are several. A deleted row with no `ref` (an ext or XFS name `ls` lists from a folder's directory blocks) has no index entry, and its path may be a live file's (`live_namesake`): with `deleted` and no `ref`, only a deleted entry at `path` is given, and none is a `404 not_found` that says it is a slack name (feature `slack-live-namesake`).
 With `ref`, the entry at
`path` whose number is `ref`.

Response `200`: an [Entry](#entry).

Errors: common volume errors, `409 not_indexed`, `400 bad_ref` (not an integer), `404 not_found`.

### GET /api/disks/{disk}/volumes/{label}/zone and POST /api/disks/{disk}/zone

`GET`: `{"volume": "0", "zone": {"name": "America/Chicago", "source": "set by the examiner for the whole disk"}}`, or
`"zone": null`. `POST` with `{"zone": "America/Chicago", "volume": "0"}` sets the examiner's zone (`volume` absent or
null: the whole disk; `zone` null: clear it), as `cdexp zone`, in `zones.json` beside `sources.json`, where the
command line sees it too. With `"save": false` the zone is held by this GUI process only (gone when it stops, never
written), comes before a saved one, and says so in every `source` and `basis` ("set by the examiner for this session
only, not saved"); `{"zone": null, "save": false}` clears it. A transient disk's zone is never saved. The response:
`{"disk", "volume", "zone", "saved"}`. A zone changes the `times` shown and `timeline`'s conversion of FAT's wall-clock
times to UTC; it never changes indexes, exports, manifests or other analyses. `400 bad_zone` for a name the tz
database does not have. Feature `times-local`.

### GET /api/disks/{disk}/volumes/{label}/diff-root

Where the [`diff`](#analyses) analysis would compare this volume from, read from its index alone (feature
`diff-root-route`). Query: `root`, optional, the folder a `diff` body would give as `root_a` or `root_b`.

Response `200`: `{"root": "/2026-10-20-165427.backup", "chosen": true, "files": 412873, "bytes": 61234567890}`.
`largest` (feature `diff-root-largest`) lists the 5 largest live files under the root, biggest first, each
`{"path", "size", "ref"}` from the index: the files to leave out of a hashed diff that would cost too long. `unread_dirs` (feature `diff-root-unread`) is how many folders at or under the root the index build could not read, and `unread_dirs_unnamed` how many more went unread on the volume without being named (they may be under it): when either is not 0, the totals leave out what those folders hold. `deleted_files` and `deleted_bytes` (feature `diff-root-deleted`) are the same for the deleted file entries under it, which a diff with `deleted` also reads: the sizes are what the entries say, and a deleted file's contents are often not all there. `files` and `bytes` (feature `diff-root-bytes`) count the live files under `root` in the index and the sum of their
logical sizes, each name counted (a hard-linked file once per name; a sparse or compressed file at its full size).
It is not the bytes they take on disk, which the index does not hold. Those are given with `allocated=1` (feature `diff-root-allocated`), read from the volume: `allocated` is `{"bytes", "files_read", "files_unknown", "complete", "limit"}`, the sum of each live file's data runs under the root as `find`'s `allocated` gives them (a hole takes none; a compressed file's runs are the compressed ones), for at most `allocated_limit` files in path order (default 10,000, at most 1,000,000). `complete` is false when more files are under the root than were read; `files_unknown` counts the files read whose runs are not known (contents in their own record, or a reader that gives none), which add nothing to `bytes`. Each name is counted, as in `bytes`: a hard link's runs, and runs a clone shares, count once per file. Each file's runs are read, so this takes as long as `find` with `allocated=1` over the same files. `root` is the folder given; else a Time
Machine backup's own folder, when the volume's top level has exactly one live folder named as a backup
(`YYYY-MM-DD-HHMMSS.backup`, `.previous` or `.inprogress`); else `/`. `chosen` is true when diff picked a folder
other than `/` by itself. It is the rule `diff` uses, so the summary's `roots` of a job run on the same index says
the same. `400 bad_request` when `root` is not a live folder on the volume; `409 not_indexed` without an index.

With `images=1` (feature `diff-root-images`), `images` lists the disk images under the root that a diff with
`into_images` may open: the live files whose names end as diff's do (`names`: `.vmdk`, `.vhd`, `.vhdx`, `.e01`,
`.dd`, `.img`, `.raw`, `.iso`, `.dmg`; diff opens those changed on both sides). `count` is how many there are;
`listed` gives the 100 largest, biggest first, each `{"path", "size", "logical_size", "error"}`. `logical_size` is
the image's own disk size, read by opening it as diff opens it (`inner:SOURCE#VOLUME:PATH`: its headers and tables,
none of its contents), which can be far larger than its file. It says how large the image is, and is **no limit** on what a
hashed `into_images` diff reads: files inside can be sparse, compressed or share clusters, and each is hashed at its own
size. `logical_bytes` sums the sizes read. `unsized` counts the images with none: past
the 100, not opened once 30 seconds of sizing have passed, or failing to open (`error` says which). `bytes` plus
`logical_bytes` is a guess at a side's size, not a bound; with `unsized` above 0 not even that.

### GET /api/disks/{disk}/volumes/{label}/metadata

What the volume records about itself: `cdexp volinfo --json`. No index is needed. Response `200`:

```json
{"volume": "0", "fs_type": "fat",
 "fields": {"subtype": "FAT32", "oem_name": "BSD  4.4", "serial": "CAFE-1234", "boot_sector_label": "THIRTYTWO",
            "type_string": "FAT32", "label": "THIRTYTWO", "hidden_sectors": 0, "backup_boot_sector": 6, "...": "..."},
 "notes": []}
```

`fields` keys depend on `fs_type` (see [`volinfo`](../user-guide/cli.md#volinfo) for each file system); keys whose value
was not recorded are present with `null` or absent. Times are ISO 8601: UTC with `Z`, or as recorded (no `Z`) when the
volume keeps a local time without its offset; `KEY_utc_offset` holds a recorded offset (`"-07:00"`) or `null`; for
UDF and ISO 9660, `KEY_local` is the writer's own clock with that offset (`"2015-03-24T16:53:17-04:00"` beside
`"2015-03-24T20:53:17Z"`), or the time as recorded when no offset was. Values
are the volume's own text, unescaped: escape them before showing them on a terminal. A C string field (ext's `label` and
`last_mounted_on`, XFS's `label`) ends at its first NUL; bytes after it, an earlier and longer value's tail, are
`KEY_residue` (`"/"` and `"arget"`: `/` written over `/target`). `notes` say what disagrees (hidden
sectors, a differing backup boot sector, a bad checksum, a dirty flag, ...). On FAT32, `fat_mirroring` (BPB_ExtFlags) and
`active_fat` (the FAT kept current, 0 for the first, when mirroring is off; else `null`); on exFAT, `allocation_bitmap`
(whether cdexp could read one) beside `active_fat` (feature `fat-active-copy`). cdexp reads the first FAT only: a note
says when another copy is the current one, and when no bitmap could be read (then a deleted contiguous exFAT file is
read with no free check). A volume with no recognized file system,
or one with no reader yet, returns empty `fields` and a note. For a place at an offset (`at:OFFSET[:SIZE]`), `volumes`
lists what is there, in the shape of the disk's own [`volumes`](#get-apidisksdisk): the place itself, then each volume
of an APFS container or a ZFS pool with its label, `encryption`, `locked` and `indexed`. Errors: the common volume errors (`423 locked` for an
encrypted volume not unlocked).

### GET /api/disks/{disk}/volumes/{label}/timezone

The time zone the system on this volume was set to, as [`cdexp timezone`](../user-guide/cli.md#timezone) reads it.
Needs the volume's index.

Response `200`: `{"volume": "2", "fs_type": "ntfs", "found": [FINDING, ...]}`; `found` is empty when no setting
was found. A Windows finding:

```json
{"source": "Windows registry", "artifact": "/Windows/System32/config/SYSTEM", "logs": [".../SYSTEM.LOG1"],
 "key": "ControlSet001\\Control\\TimeZoneInformation", "written": 1672784967000000000, "control_set": 1,
 "name": "Eastern Standard Time", "standard_name": "@tzres.dll,-112", "daylight_name": "@tzres.dll,-111",
 "standard_offset": -300, "daylight_offset": -240, "active_offset": -300,
 "daylight_starts": "the second Sunday of March at 02:00", "standard_starts": "the first Sunday of November at 02:00",
 "dynamic_daylight_disabled": false, "real_time_is_universal": null,
 "replay": {"dirty": true, "format": "new", "applied": 0, "notes": ["..."]}, "notes": []}
```

Offsets are minutes east of UTC; `written` is ns since 1970 (a string above 2^53). A Windows finding also has
`location`: `system` (Windows' own `/Windows` or `/WINNT`), `older installation` (`/Windows.old/...`) or `elsewhere`
(a collection, an archive, or a copy in any folder, which anyone could have put there). Windows' own locations always
come first, and at most 16 hives are read; a hive that cannot be read is a finding with `error` instead of the zone,
and the others are still read. A Windows finding's `earlier` lists the zone values whose data cell still ends in
an earlier, longer value (Windows rewrites a value in place when the new one fits): `value` (`TimeZoneKeyName`,
`StandardName` or `DaylightName`), `remains` (the text left), `covered` (how many characters of it the current value
wrote over), `candidates` (the zones of this installation, from its SOFTWARE hive's `Time Zones`, whose name has that
length and ending: `name`, `standard_offset`, `daylight_offset`) and `zones_read` (whether that list was read). A
Unix finding has `source`
`"Unix zoneinfo"`, `artifact`, `name`, `link`, `rule` (the POSIX TZ rule) and `timezone_file`; an exFAT finding has
`source` `"exFAT timestamps"`, `offsets` (`{"-240": 47, "240": 383}`: minutes east of UTC to the number of
timestamps) and `without_offset`.

An iOS finding has `source` `"iOS"`, `artifact`, `name`, `link`, `written` (ns), `settings` (the plist's path),
`settings_city` and `zone_chosen` (its `timezoneset`). An Android finding has `source` `"Android property"`,
`artifact`, `name`, `written`, `settings` (settings.db or settings_global.xml), `auto_time_zone` and `auto_time`
(booleans, when found) and `settings_wal` (`{"path", "frames", "applied", "pages"}` when settings.db's write-ahead
log was applied). A Unix, iOS or Android finding whose zone the tz database knows also has `standard_offset`,
`daylight_offset` (or null), `offset_then` (the offset when it was written, or null when that date is not real)
and `rules_year`. `notes` says when a write time comes from a clock that was not set (a date before 2008).

Errors: common volume errors, `409 not_indexed`, `422 unreadable` (a damaged hive).

### GET /api/disks/{disk}/volumes/{label}/accounts

The local accounts and groups in each Windows installation's SAM hive on this volume, as
[`cdexp accounts`](../user-guide/cli.md#accounts) reads them. Needs the volume's index. Password hashes are never
read.

On a macOS volume (feature `macos-system`) a finding has `system: "macos"`, `artifact` (the local directory, `/private/var/db/dslocal/nodes/Default`), `users`, `groups`, `deleted_records` and `notes`. A user: `name`, `aliases`, `uid`, `gid`, `primary_group`, `real_name`, `home`, `shell`, `generated_uid`, `service` (one of macOS's own: uid under 500 but not root, or a name starting with `_`), `hidden`, `disabled`, `secure_token`, `password_hashes` (the kinds of hash only: the hashes are never read out), `hint`, `groups` (as `id` gives them, nested groups included), `groups_direct`, `created`, `password_set`, `failed_logins`, `last_failed_login` (ns since 1970), `file` and `file_written`. A group: `name`, `gid`, `users` and `member_uids` (the entries naming an account here: all are kept), `other_users` (names that are no local account, such as a directory server's: the first 1,000) with `other_users_count` and `other_member_uids_count`, `nested` (the GeneratedUIDs of groups here it nests) with `nested_unknown_count`, `generated_uid` and `file`.

Response `200`: `{"volume", "fs_type", "found": [FINDING, ...]}`. With `?clock_corrected=1` (this route, `network`, `system` and `usb`;
NTFS, else `400`) each finding has `clock_times`: each of its times once, as `{"fields", "time", "verdict", "corrected",
"estimated", "note"}` (the verdicts of `clock-changes`' `check_times`), and `clock_notes`. The first call reads the event
logs and can take a minute; kept until the volume is indexed again. A finding:

```json
{"artifact": "/WINDOWS/system32/config/SAM", "location": "system", "logs": [".../SAM.LOG"],
 "replay": {"dirty": false, "format": "old", "applied": 0, "notes": []},
 "machine_sid": "S-1-5-21-2000478354-688789844-1708537768",
 "users": [{"rid": 1003, "sid": "S-1-5-21-...-1003", "name": "Mr. Evil", "names_key": "Mr. Evil",
            "key": "SAM\\Domains\\Account\\Users\\000003EB", "written": 1093619303474474000,
            "names_key_written": 1092956634665634000, "last_logon": 1093619303474473600,
            "password_last_set": 1092956634715707200, "account_expires": null, "last_failed_logon": null,
            "flags": 528, "flag_names": ["normal account", "password does not expire"], "logon_count": 15,
            "failed_logon_count": 0, "groups": ["Administrators"], "notes": []}],
 "groups": [{"rid": 544, "name": "Administrators", "comment": "...", "members": ["S-1-5-21-...-500"],
             "member_count": 2, "key": "SAM\\Domains\\Builtin\\Aliases\\00000220"}],
 "notes": []}
```

Times are ns since 1970, UTC, `null` for none or never. A user can also have `full_name`, `comment`,
`user_comment`, `home_directory`, `home_drive`, `logon_script`, `profile_path`, `workstations`,
`microsoft_account`, `given_name`, `surname` and `password_hint`. `location` and the error handling are as for
`timezone`: a hive that cannot be read is a finding with `error`.

A volume with a Linux root (`/etc/passwd` or `/etc/shadow`) adds one finding with `"system": "linux"` (feature
`linux-accounts`). **The password hash and its salt are never sent**, only the algorithm and markers:

```json
{"system": "linux", "artifact": "/etc/passwd", "location": null, "shadow": "/etc/shadow",
 "sudoers": ["/etc/sudoers", "/etc/sudoers.d/90-cloud-init-users"], "sudo_rules": 3,
 "sudo_unmatched": [{"file": "/etc/sudoers", "line": 23, "who": ["%admin"], "rule": "ALL=(ALL) ALL",
                     "nopasswd": false, "membership_incomplete": false}],
 "users": [{"name": "alice", "uid": 1000, "gid": 1000, "gecos": "Alice,,,", "home": "/home/alice",
            "shell": "/bin/bash", "line": 30, "primary_group": "alice", "groups": ["alice", "adm", "sudo"],
            "login_shell": true,
            "password": {"source": "shadow", "algorithm": "sha512crypt", "locked": false, "empty": false,
                         "set": true, "last_change": "2019-09-20", "must_change": false, "min_days": 0,
                         "max_days": 99999, "warn_days": 7, "inactive_days": null, "expires": null},
            "sudo": [{"file": "/etc/sudoers", "line": 26, "rule": "ALL=(ALL:ALL) ALL", "nopasswd": false,
                      "membership_incomplete": false}],
            "notes": []}],
 "groups": [{"name": "sudo", "gid": 27, "members": ["alice"]}], "notes": []}
```

`password` is `null` when passwd points to shadow and there is none; `source` is `passwd` when passwd holds the
field itself. `algorithm` is `null` when no password is set (`set: false`), `"unrecognized"` for a form it does not
know. Dates are `YYYY-MM-DD` (UTC). `membership_incomplete` marks a rule whose User_Alias was cut at a cap (10,000 names, or a million matching steps in all; a note names it): accounts in the part cut off are not shown it. A Linux root whose files cannot be parsed is a finding with `error`. See
[`accounts`](../user-guide/cli.md#linux-accounts) for what each field means.

A Linux finding also links the lines of `auth.log` and `secure` (feature `linux-account-logs`): each user, each
`backup.removed` account and each `backup.group_changes` entry has `log_lines` (`file`, `line`, `time`, `time_local`,
`year_from`, `program`, `action`, `basis`, and `uid`, `gid`, `home`, `shell`, `by`, `groups` where the line names them;
`log_lines_left_out` past 50), a user may have `log_note`, and the finding has `account_logs` (`files`, `first`,
`last`, `log_only`, `without_creation_line`, `notes`). No line is quoted. A link, not proof.

Errors: common volume errors, `409 not_indexed`.

### GET /api/disks/{disk}/volumes/{label}/network

The computer name, network adapters and remembered networks of each Windows installation on this volume, as
[`cdexp network`](../user-guide/cli.md#network) reads them, from each SYSTEM hive and the SOFTWARE hive beside it.

On a macOS volume (feature `macos-system`) a finding has `system: "macos"`, `artifact`, `computer_name`, `local_host_name`, `host_name`, `services` (in the order macOS tries them: `id`, `name`, `device`, `type`, `hardware`, `hidden`, `ipv4`, `ipv4_addresses`, `ipv4_masks`, `ipv4_router`, `ipv6`, `ipv6_addresses`, `dns`, `search`), `interfaces` (`device`, `mac`, `name`, `type`, `builtin`, `hidden`), `leases` (`interface`, `address`, `start`, `length` in seconds, `end`, `router`, `router_mac`, `file`), `wifi`, `wifi_files` (the Wi-Fi lists read), `wifi_settings` (the older list's settings: `remember_joined`, `admin_for_computer_to_computer`, `admin_for_network_change`, `admin_for_power`, `power`, `auto_hotspot`, `private_mac_mode`, `device_uuid`, `version`, `counter`, `private_mac_rotation_key_time`, and `PrivateMACAddressDeviceKey` and `PrivateMACAddressRotationKey` as `present` and `size` only), `wifi_counts` (null, or from `com.apple.wifi.message-tracer.plist`: `file`, `counts` (`name`, `length` (the name's bytes, null when the key is not a form macOS writes), `partial` (true when macOS kept only the name's start and end: `name` is then `START ... END`), `hex` (the bytes, when not UTF-8 or partial: `START...END`), `associations`, `internal_associations`, `roams`, `failed_joins`), `last_submitted`, `pending` and `keys`) and `notes`. A `wifi` network: `name`, `ssid_hex` (the SSID's bytes, when they are not UTF-8), `key`, `file`, `security`, `added`, `updated`, `joined_by_user`, `joined_by_system`, `last_connected`, `last_auto_join`, `last_manual_join`, `last_discovered`, `last_disconnect`, `captive_login` (ns since 1970), `last_disconnect_reason` (macOS's number), `add_reason`, `hidden`, `possibly_hidden`, `personal_hotspot`, `captive`, `disabled`, `temporarily_disabled`, `auto_join_disabled`, `public`, `moving`, `managed_by_mdm`, `private_mac` (the private MAC address this Mac used on the network) with `private_mac_updated`, `passpoint` (null, or for a Passpoint profile, which has no SSID and so no `name`: `display_name`, `domain`, `realms` (the first 100) and `realms_count`), `system_mode`, `joined_by_system_week`, `two_ghz_seen`, `broken_backhaul` with `broken_backhaul_updated`, `network_id` (`CachedNetworkID` in hex), `profile_uuid`, `private_mac_evaluated`, `roaming_profile`, `user_preferred_names` (`name`, `time`) with `user_preferred_names_count`, `seamless_ssids` with `seamless_ssids_count`, `collocated` (the other networks at the same place) with `collocated_count`, `more` (each other key Apple's CoreWiFi names that the record has: `key`, `type` (`flag`, `number`, `time` in ns since 1970, `text`, `bytes` in hex, `list` or `dictionary`), `value` (a list's first 20 items that are not lists or dictionaries; a dictionary's key names only) and, for a list or dictionary, `count`), `preferred` (its place in the older list's `PreferredOrder`, from 1), `access_points` (`bssid`, `channel`, `channel_flags`, `dhcp_server` (an IPv4 address), `dhcpv6_server` (hex), `ipv4_signature`, `ipv6_signature`, `awdl_time`, `last_associated`, `latitude`, `longitude`, `location_accuracy` in metres, `location_time`; the first 100) with `access_points_count`, `other_bssids` with `other_bssids_count`, `channels` (`channel`, `time`) with `channels_count`, `keys_not_read`, `same_record_as` (the first key whose record this key shares, in a binary plist: its lists are given there, its counts here), and `from_update_history` (true for a network of an earlier version of the older list, kept in its `UpdateHistory`) with `archived` (when that version was archived, ns since 1970) and `archived_version` (its list's `Version`).

Response `200`: `{"volume", "fs_type", "found": [FINDING, ...]}`. A finding has `artifact`, `location`, `logs`,
`replay`, `software` (the SOFTWARE hive's path, or `null`), `control_set`, `computer_name`, `host_name`, `domain`,
`notes`, and:

- `adapters`: `{"guid", "key", "written", "connection_name", "description", "dhcp", "addresses", "subnet_masks",
  "gateways", "dns_servers", "domain", "dhcp_server", "lease_obtained", "lease_expires", "has_address", "notes",
  "earlier_networks": [...]}`, adapters with an address first. Lease times are ns since 1970, UTC.
- `profiles`: `{"guid", "key", "written", "name", "description", "type" ("wired", "wireless", ...), "category"
  ("public", "private", "domain"), "created_local", "last_connected_local", "signatures": [{"gateway_mac",
  "dns_suffix", "first_network", "managed"}], "source": "NetworkList", "value", "bssid", "mode", "active"}`.
  **`created_local` and `last_connected_local` are local time** (`"2023-01-06 09:37:28"`), as Windows writes them.
  Windows XP's wireless networks have `"source": "WZC"`: `guid` is the adapter's, `value` is `Static#NNNN` (or
  `ActiveSettings` when the settings last in use are not in the preferred list), `name` the SSID, `bssid` the access
  point's MAC, `mode` (`"infrastructure"`, `"ad hoc"`, `"automatic"`), `active` whether these were the settings last
  in use, `written` the interface key's last write; the dates, `category` and `signatures` are empty. The `value`,
  `bssid`, `mode` and `active` fields are `null` on NetworkList rows.

A SOFTWARE hive that cannot be read gives `software_error`; the SYSTEM hive's findings are still shown.

A Linux root on the volume gives a finding with `"system": "linux"` (feature `network-linux`): `artifact`,
`host_name`, `host_name_from`, `interfaces` (`name`, `family`, `method`, `address`, `netmask`, `gateway`, `dns`,
`mac`, `at_boot`, `source`, `line`, `options`; a NetworkManager connection also `ssid` and `connection_type`; in
`options` only settings known to hold no key or password have their value, the rest `(not shown: ...)`), `interface_names` (`name`, `mac`, from udev), `leases` (dhclient's: `interface`, `address`, `netmask`, `routers`,
`dns`, `server`, `domain`, `host_name`, `lease_seconds`, `start`, `renew`, `rebind`, `expire` as ISO 8601 UTC,
`source`; oldest first), `lease_addresses`, `resolvers`, `search`, `hosts` (`address`, `names`, `line`) and `notes`.
Without the feature, a Linux volume gives an empty `found`.

A FileZilla profile gives a finding with `"system": "file-transfer"`: `client`, `artifact`, `user`, `servers`, `tabs`,
`notes` and `queue`, the transfers still waiting in queue.sqlite3 (`path`, `said`, `count`, `whole`, `ever`, `ever_read`, `transfers`,
`notes`), or `null` where it was not read (`notes` says why); see [`cdexp network`](../user-guide/cli.md#network).

Errors: common volume errors, `409 not_indexed`.

### GET /api/disks/{disk}/volumes/{label}/system

The product, version, registered owner, install date, last shutdown and installed programs of each Windows
installation on this volume, as [`cdexp system`](../user-guide/cli.md#system) reads them, from each SOFTWARE hive and
the SYSTEM hive beside it.

On a macOS volume (feature `macos-system`) a finding has `system: "macos"`, `artifact`, `product`, `version`, `build`, `computer_name`, `local_host_name`, `host_name`, `model`, `setup_done` (ns since 1970), `os_installs` (`name`, `version`, `time`, `process`), `last_user` and `notes`.

Response `200`: `{"volume", "fs_type", "found": [FINDING, ...]}`. A finding has `artifact`, `location`, `logs`,
`replay`, `system` (the SYSTEM hive's path, or `null`), `notes`, on an inner image's disk `guest_clock` (feature `guest-clock`: `guest_shutdown` and
`host_modified`, ns since 1970; `offset_seconds`, the guest's less the host's; `host_file`, `host_fs` and a `note`: an
anchor, a host's later write of the file makes the guest look behind), with `?against=LABEL` (feature
`system-against`: another volume of this disk, such as a shadow copy `1@vss1`, its index built) `programs_against`,
as `cdexp system --against` gives it (`volume`, `added`, `removed`, `changed`, matched by Uninstall key; or `error`
where that volume has no SOFTWARE hive at the path; the same volume is a `400`), and:

```json
{"key": "Microsoft\\Windows NT\\CurrentVersion", "product_name": "Microsoft Windows XP", "current_version": "5.1",
 "build": "2600", "update_build": null, "service_pack": null, "display_version": null, "edition": null,
 "registered_owner": "Greg Schardt", "registered_organization": "N/A", "system_root": "C:\\WINDOWS",
 "install_date": 1092955707000000000, "install_time": null,
 "control_set": 1, "shutdown_key": "ControlSet001\\Control\\Windows", "shutdown_time": 1093621593109216400,
 "programs": [{"name": "WinPcap 3.01 alpha", "version": null, "publisher": "Politecnico di Torino",
               "install_date": "08/27/2004", "install_location": "C:\\Program Files\\WinPcap",
               "uninstall_command": "\"C:\\Program Files\\WinPcap\\Uninstall.exe\" \"C:\\Program Files\\WinPcap\\install.log\"",
               "display_icon": null,
               "written": 1093619719121321000, "wow64": false,
               "key": "Microsoft\\Windows\\CurrentVersion\\Uninstall\\WinPcapInst"}]}
```

The values in the first block come from `key` in the SOFTWARE hive, `shutdown_time` from `shutdown_key` in the
SYSTEM hive; a value that is missing, or not of the type Windows writes, is `null` (a note says so for the times).
`install_date` is `InstallDate` and `install_time` is `InstallTime` (Windows 10 and later), both ns since 1970, UTC.
A program's `install_date` is the string its installer wrote, as written (usually `YYYYMMDD`); `written` is the key's
last-write time; `uninstall_command` and `display_icon` are its `UninstallString` and `DisplayIcon` as written (feature
`system-uninstall-command`); `wow64` is true for programs under `WOW6432Node`. Subkeys with no `DisplayName` (updates,
components) are not listed: `programs_unnamed` counts them, and `notes` says so per key; at most 10,000 programs are listed, with a note when there were more.

A SYSTEM hive that cannot be read gives `system_error`; the SOFTWARE hive's findings are still shown. Without one,
`control_set`, `shutdown_key` and `shutdown_time` are `null`.

Errors: common volume errors, `409 not_indexed`.

### GET /api/disks/{disk}/volumes/{label}/usb

The USB storage devices of each Windows installation on this volume, as [`cdexp usb`](../user-guide/cli.md#usb) reads
them (feature `usb`). Response `200`: `{"volume", "fs_type", "found": [FINDING, ...]}`; a finding has `artifact`,
`location`, `logs`, `replay`, `software`, `setupapi` (the log's path or `null`), `control_set`, `notes`, and:

On a macOS volume with no Windows `found` is empty: macOS keeps no registry of the USB devices it saw (`cdexp usb` says to look in the unified logs).

- `devices`: `{"key", "class", "type", "vendor", "product", "revision", "serial", "serial_from_device",
  "friendly_name", "parent_id_prefix", "vid", "pid", "usb_candidates", "key_written", "installed", "first_installed", "last_arrival",
  "last_removal", "setupapi_first_install_local"}` (times ns since 1970 UTC, or `null`; the setupapi time is local,
  `"2015-03-24 09:58:32.859"`). Where the log read is Windows XP's `setupapi.log`
  ([what is and is not read](../user-guide/cli.md#usb); checked on one real XP log, which has no USB storage device), each device also has
  `setupapi_log` (`"setupapi.log"`), `setupapi_unfinished_local` and `setupapi_unfinished` (`"error line"`,
  `"no success line"` or `null`), its times have no fraction, and `setupapi_first_install_local` is the first
  install the log both still holds and says finished.
- `mounted`: `{"name", "drive_letter", "volume_guid", "kind": "mbr" | "gpt" | "device" | "unknown", "disk_signature",
  "partition_offset", "partition_guid", "device", "serial", "usbstor", "device_key", "device_candidates", "device_serial", "tied_by", "candidates",
  "this_disk_volume"}` (fields as the kind gives them): `tied_by` says how the value's USB device (`device_serial`) is
  known, or that the value is the examined disk's own (`this_disk_volume`, its volume); `candidates` when it is not.
- `volume_names`: `{"key", "label", "volume_serial", "device_serial", "usbstor", "device_key", "device_candidates", "written", "paired_by", "candidates",
  "volume_guid", "drive_letter", "disk_signature", "partition_offset", "mounted_by", "unpaired", "label_shared_with",
  "this_disk_volume"}`
  (`label_shared_with`: the other serial numbers this label has, or `null`): `paired_by` says how
  `device_serial` was found (`EMDMgmt's key names the device`, `label: ...`, `time, not proven: ...` or `signature, not proven: ...`), or is
  `null`; `candidates` the devices it may be when more than one fits; the mount fields come from a MountPoints2 key
  written within 5 s (feature `usb-pairing`).
- `portable_devices`: `{"key", "friendly_name", "kind": "volume" | "device (MTP)" | "unknown", "device_serial",
  "vid", "pid", "written", "usbstor", "device_key", "device_candidates"}`, and for an MTP device `usb_key`, `device_description`, `installed`,
  `first_installed`, `last_arrival`, `last_removal` (feature `usb-pairing`).
- `mount_points`: `{"user", "key", "volume_guid", "volume_guid_is", "share", "drive_letter", "written", "device_serial",
  "device_key", "device_candidates", "tied_by"}` (`volume_guid_is`: what a GUID made of an MBR signature and an offset, or of a GPT partition's GUID, names).

In all of these `device_key` is the listed device's key, or `null` where several devices have the record's serial number
and nothing tells them apart: `device_candidates` then has each one's key. `usb_candidates` has the `"VID:PID"` a device may
have where its `vid` and `pid` are `null` for the same reason. These and `candidates` list 8 at most:
`device_candidates_more`, `usb_candidates_more` and `candidates_more` count the rest.

### GET /api/disks/{disk}/volumes/{label}/registry

A key of a hive file on this volume, as [`cdexp reg`](../user-guide/cli.md#reg) reads it (transaction logs replayed).
The last four hives read are kept in memory.

| Query parameter | Default | Meaning |
|---|---|---|
| `hive` | required | The hive file's path; on NTFS, FAT, exFAT and ReFS compared ignoring case |
| `key` | root | Key path, with `\\` or `/` |
| `out_of_sequence` | false | `1` or `true`: also apply transaction log entries that do not follow the hive's sequence number, flagged (`replay.out_of_sequence`, and a note): unverified, as they can be older than the hive (`reg --apply-unordered-logs`) |
| `segments` | none | In place of `key`: a JSON list of the key names from the root, each taken as it is, for a name that holds `/` or `\\` (Java preferences write an upper-case letter as `/` and the letter: `["Software","JavaSoft","Prefs","/I/P/Scan"]`); the response then has `segments` too (feature `registry-segments`) |
| `clock_corrected` | false | `1` or `true`: `written_corrected` (ns), `clock_note` and `written_estimated` (never a corrected time) on the key and each subkey, `clock_corrected` (counts) and `clock_notes`, against the clock changes this Windows logged (NTFS, else `400`). The first call reads the event logs as `clock-changes` does, and can take a minute; kept until the volume is indexed again |

Response `200`: `{"hive", "path", "written", "subkeys": [{"name", "written"}], "values": [{"name", "type", "data"}],
"notes", "replay": {...}}`. Subkeys and values whose names differ only in case (a crafted hive: Windows writes none)
carry `"case_duplicate": true`, and each name in `key` is matched as `reg` matches it: exactly first, else ignoring
case, with `notes` naming the others when several match (feature `registry-case-duplicates`). `type` is `REG_SZ`, `REG_DWORD` and so on; `data` is a string, a number, a list of strings
(`REG_MULTI_SZ`) or hex (binary types); a value that cannot be read as its type has `error` instead. Where `data` does
not hold all the value's bytes say (bytes after a string's NUL, half a surrogate pair), where a string's bytes are
8-bit text (`data` is then that text, and `note` what a Windows program reads) or may be (`data` is what Windows reads,
and `note` gives the text), where a key's default value may be group numbers and not text (the SAM's), where a
`REG_MULTI_SZ` ends in more NULs than its strings need, or where there is an `error`,
`data_hex` has the bytes; `note` gives the reason, or how much of the data a damaged hive has lost. The key's default
value has the name `(Default)` and `"default": true`; a value really named so has no `default`. At most 10,000 subkeys
and 10,000 values are returned, and `notes` says when there are more, and what of a damaged key could not be read.

Errors: common volume errors, `409 not_indexed`, `400 bad_request` (no `hive`, or not a file), `404 not_found`,
`404 no_key`, `422 unreadable`.

### GET /api/disks/{disk}/volumes/{label}/find

Search the whole volume by name.

| Query parameter | Default | Meaning |
|---|---|---|
| `pattern` | required | Name pattern. `*` matches any run of characters, `?` one character, everything else is literal. Matched against the name, and against alternate data streams' names (`NAME:STREAM` matches set `stream` in the entry), ignoring the case of ASCII letters. Surrounding whitespace is trimmed. |
| `deleted` | `1` | `0` to leave out deleted entries, `only` for deleted entries only |
| `under` | none | Only entries inside this folder (not the folder itself). Compared ignoring case on NTFS, FAT, exFAT and ReFS |
| `kind` | none | Only entries of these kinds, comma-separated: `file`, `dir`, `symlink`, `junction`, `other` |
| `exclude` | none | Leave out entries whose whole path matches this pattern (`*` and `?`, ignoring ASCII case): `/.Spotlight-V100*` leaves out that folder and everything in it. Repeatable, as `find --exclude` (feature `find-excludes`; up to 64; a server without it uses the last one) |
| `with` | none | Only entries that have all of these, comma-separated: the `--with` values of [`cdexp find`](../user-guide/cli.md#find). Lists entries, not streams. `400` for one that cdexp does not look for on this file system. `ea`, `user-ea` and `acl` on ext and XFS, and on Btrfs, F2FS and EROFS (feature `find-xattrs-btrfs-f2fs-erofs`), read inodes (feature `find-xattrs`): each result has `xattr_names` (the first 32) and `xattr_count`, `X-Cdexp-Note` says what was looked at, and `X-Cdexp-Truncated` is 1 where not all was |
| `created_after`, `created_before`, `modified_after`, `modified_before` | none | Only entries created (modified) at or after, or before, this ISO 8601 time (UTC unless it gives an offset), applied before the limit; an entry without that time is left out; `400 bad_request` for a time that does not parse. FAT wall-clock times are compared as if UTC. Feature `find-times` |
| `utc_offset` | none | exFAT: only entries with a time recorded at this UTC offset (`+04:00`, `-0430`, `UTC-5`, `UTC`), or `none` for a time recorded without one; `400 bad_request` for anything else. Lists entries, not streams. A pattern is not needed with it |
| `mode` | none | The Unix file systems: only entries with every one of these mode bits, `setuid`, `setgid`, `sticky`, `world-writable` or octal (`4000`), as `find --mode`; with no `pattern`, every entry. `400 bad_request` on a file system that keeps no mode or for anything else. Lists entries, not streams (feature `find-mode`) |
| `limit` | `5000` | How many entries one answer gives, 1 to 20000 (feature `find-pages`) |
| `offset` | `0` | How many of the matches to pass by: the next page starts at the offset asked for plus the number of entries given (feature `find-pages`). Each page reads the matches before it again, so a large `limit` costs less than many pages. `limit` and `offset` are a `400 bad_request` with `type` or `type_mismatch`, and with a `with` that reads inodes |
| `index_build` | none | The answer's `X-Cdexp-Index-Build` of the page before (as `volumes[].index_build`): `409 index_changed` where the index was built again since, as its entries, and so the pages, can be others (feature `find-pages`) |

The pattern is matched against each name, and separately against each stream's name: `*:*` matches
only names that contain a colon, not `NAME:STREAM`.

Response `200`: an array of up to `limit` [Entry](#entry) objects, sorted by path; one build of an index gives them in the same order each time. Every filter is applied
before that limit, so the limit counts only entries that pass them all. The response header
`X-Cdexp-Truncated` is `1` if more entries matched, else `0`. `X-Cdexp-Unread` is `1` when a folder the index build could not read could hold matches, else `0` (feature `unread-flag`): `under` is such a folder or below one, or (feature `find-unread-anywhere`) such a folder lies below `under`, or anywhere on the volume with no `under`. With it set, no match is not an absence, and `X-Cdexp-Note` says which folders. With `under` at or below a directory the index build could not list (or an entry whose inode it could not read), an `X-Cdexp-Note` (percent-encoded) says that what it holds is missing from the index, as `ls` does.

The frontend wraps plain text as `*TEXT*` before calling this endpoint; the API does not.

`allocated=1` adds `allocated` to each file found: the bytes its contents take on the volume (for a deleted file,
took: another file may hold those blocks now, and the figure is what its entry still points at), the sum of its data
runs that are on the disk (a sparse file's holes take none; a compressed file's runs are the compressed ones), which
is what reading it whole reads from the disk. It can be more than `size` (the last cluster's end) or far less. `0`
for an empty file; null for a directory, and where it is not known: contents kept in the file's own record (NTFS
resident data, ext inline data, an APFS file compressed into its own attribute), a reader that gives no runs, or contents
that cannot be opened. Each file's runs are
read for it. Checked on 2026-11-20 against each file's bytes on NTFS, ext, XFS, FAT (its cluster chain: null for
every FAT file before then), exFAT, ISO 9660, UDF, HFS+, APFS, ReFS, F2FS, EROFS, ReiserFS, and since then Btrfs
(each extent mapped through the chunk tree; a compressed extent is its whole extent on disk; an inline file has
none), UFS (its fragments, cut to its size) and VMFS (each block resolved and mapped through the LVM; null for a file
kept in its descriptor, one on another LVM device, or one of more than 65,536 blocks, such as a large flat VMDK).
SquashFS, CramFS and JFFS2 files are compressed or scattered in nodes: null. On
F2FS, EROFS and ReiserFS a run is the bytes recorded rounded up to 2 KiB, not the file system's block: a last
block a file fills only in part, or a tail kept in the inode (EROFS), counts short by up to a block. `ls` takes it too (feature `find-allocated`).

`shared=1` adds to each file found what of its extents other live entries hold too (feature `find-shared`; `ls`
takes it too): `shared_bytes`, those bytes of the volume, each once; `shared_with`, up to 5 of the other entries'
paths in order; `shared_with_more`, how many more there are; `shared_cut`, true when more than 100,000 overlapping extents were to be
looked at for the file and the rest were not, so the other three can be short (feature `find-shared-cut`). A clone (APFS, a reflink) shows so, and so do a file's
other hard links (each name is an entry) and cross-linked files; so reading two such files reads those bytes of the
disk once. `0`, an empty list and false for a file that shares none or has no extents; all four null for a directory, a
stream, and an entry not in the index. Deleted entries' extents are not counted. It is read from the volume's extent
table, which the `owner` analysis builds (any offset): `409 extents_not_built` until it has run on the volume as
indexed now. On an encrypted APFS volume, and wherever `allocated` is null, a file has no extents there.

`owner=1` adds `owner` to each ext entry found, as `entry` gives it (uid, gid and their names, mode, permissions,
links, dtime), its inode read for each (feature `ext-deleted-entries`); null on other file systems.

`types=1` adds `file_type` and `type_mismatch` to each file found; `type_mismatch=1` keeps only files whose contents do
not fit their extension (it reads the first bytes of every file the other filters leave, up to 200,000 of them).

`type=` (feature `find-type`) keeps only files whose contents are of the types named (commas between several), as
[`find --type`](../user-guide/cli.md#find-by-type) does: a word (`image`, `zip-based`, `document`, `jpeg`, ...) or a type
as cdexp names it; `pattern` may then be left out. It reads the start of each file the other filters leave, at most
100,000, and `X-Cdexp-Note` says how many were read, matched, could not be read, were empty or were not reached;
`X-Cdexp-Truncated` is `1` when some were not reached or the list is full. Each row has `file_type` and
`type_mismatch`. Alternate data streams are left out. `400 bad_request` for an unknown type.

Errors: common volume errors, `409 not_indexed`, `409 index_changed`, `400 bad_pattern` (empty), `400 bad_request` (an unknown `with`
filter or `kind`, or a `deleted` value other than `0`, `1` or `only`).

### POST /api/disks/{disk}/volumes/{label}/download-ticket

Issue a single-use download ticket.

Request body:

```json
{"path": "/Users/alice/Downloads/invoice.pdf", "ref": 115912, "stream": "Zone.Identifier"}
```

| Field | Required | Meaning |
|---|---|---|
| `path` | yes | Path, or `@N` (when `ref` is absent) |
| `ref` | no | Integer or integer string; selects one of several entries sharing `path` |
| `stream` | no | NTFS alternate data stream name; `""` or absent for the file's contents. With `variant` `ea`: the extended attribute's name, on NTFS in any case, elsewhere as `xattrs` gives it (`user.note`; feature `linux-xattr-download`) |
| `confirm_known_bad` | no | `true`: download a file a finished hash-set job matched to a known-bad set (feature `known-bad-confirm`) |
| `deleted` | no | `true`: the row picked is a deleted one. A deleted row with no `ref` (an ext or XFS name `ls` lists from a folder's directory blocks) has no index entry, and its path may be a live file's (`live_namesake`): with `deleted` and no `ref`, only a deleted entry at `path` is given, and none is a `404 not_found` that says it is a slack name (feature `slack-live-namesake`). |

Response `201`: `{"ticket": "TICKET", "expires_in": 60}`

The ticket is random (24 bytes, URL-safe base64), valid for 60 seconds, usable once, and bound to
this disk, volume, entry (path and number) and stream.

| Status | Code | When |
|---|---|---|
| 404 | `not_found` | No such entry |
| 400 | `is_directory` | The entry is a directory (use export) |
| 404 | `no_stream` | The entry has no stream by that name |
| 400 | `bad_ref` | `ref` is not an integer |
| 409 | `not_indexed` | The volume has no index |
| 409 | `known_bad` | A finished `hashset` job matched the file to a known-bad set, the setting `confirm_known_bad` is on (the default), and the body has no `"confirm_known_bad": true`; `sets` names the sets. A header-authenticated `GET .../download` (no ticket) is refused the same way unless its query has `confirm_known_bad=1` |

Plus the common volume errors.

`ls` and `find` rows of such files carry `known_bad`, the sets that matched (feature `known-bad-confirm`). The matches
are kept while the server runs, by path (a deleted file and a live one at the same path are both asked about).

### GET /api/settings

The GUI's settings, kept in `CONFIG/gui/settings.json` (a missing or damaged file gives the defaults):

| Setting | Fresh configuration | Meaning |
|---|---|---|
| `confirm_known_bad` | `true` | Ask before downloading a file a hash-set job matched to a known-bad set (feature `known-bad-confirm`) |
| `reuse_unversioned_reads` | `false` | For a web source with no strong ETag: give bytes already read in this session again without asking the source. Off, every read asks the source. It applies to a disk when it is opened, and the cdexp commands read it too (feature `reuse-unversioned-setting`; the user guide, "Files, keys and caches") |

### POST /api/settings

Body: the settings to change, such as `{"confirm_known_bad": false}`. Returns them all. An unknown setting or a value of the
wrong type is `400 bad_request`. With a case open, a change is recorded.

### GET /api/disks/{disk}/volumes/{label}/view

A file's first bytes, for the GUI's file viewer (feature `file-viewer`): `path` (and `ref`, `stream`, `deleted`,
`confirm_known_bad`) as for a download, with the session token, no ticket. It reads from the start up to the
setting `viewer_max_bytes` (8 MiB by default, 1 to 100 MiB), and adds `X-Cdexp-Size` (the file's size),
`X-Cdexp-View-Cap` and `X-Cdexp-View-Cut` (`1` when the file is longer than the cap). A file over 100 MiB is
refused with 413 `too_large_to_view`: download it instead. `offset`, `length`, `tail` and `variant` are refused.
An open case records it as `GET view`, with the SHA-256 and size of what was sent.

### GET /api/disks/{disk}/volumes/{label}/download

Stream a file's contents, or an NTFS alternate data stream.

Two ways to call it:

| Form | Authentication | Parameters |
|---|---|---|
| Ticket | none (the ticket) | `ticket`. Any `path`, `ref` or `stream` parameters are ignored. |
| Header | `X-Cdexp-Token` | `path`, optional `ref`, optional `stream`, optional `variant`, optional `deleted=1`, as for `download-ticket` |

Either form also takes `offset` and `length`, or `tail` (bytes; decimal, or hex with `0x`): only that range of the
contents, read from where it starts rather than from the beginning (feature `download-range`; not with a `variant`;
`400 bad_request` for a negative or malformed number, or `tail` with `offset` or `length`).

A range ends where the whole download ends: at the end of the file's data as it is read, not at its recorded size
(feature `download-range-to-eof`). So the ranges of a file, joined,
are byte for byte the whole download, also for a file that gives more bytes than its recorded size; a file whose data
ends before its recorded size is a failed read in both forms. An `offset` at or past the end gives `200` with no
bytes, however large. `tail` counts back from the recorded size.

Response `200`:

| Header | Value |
|---|---|
| `Content-Type` | `application/octet-stream` |
| `Content-Disposition` | `attachment; filename="ASCII-NAME"; filename*=UTF-8''PERCENT-ENCODED-NAME`. The name is the entry name, plus `_STREAM` for a stream and `.VARIANT` for a variant (`NAME.slack`, `NAME.raw`, ...). In the plain `filename`, characters other than letters, digits, `.`, `_`, space and `-` are replaced with `_`. |
| `Cache-Control` | `no-store` |
| `X-Cdexp-Kind` | The entry's `kind` (`file`, `symlink`, ...; feature `download-kind-header`) |
| `X-Cdexp-Link` | Only for an entry with a link target (a symbolic link, whose download is the target's text and not a file's contents): the target, percent-encoded (UTF-8), at most 4,000 characters of it (the same feature) |
| `X-Cdexp-Link-Cut` | With `X-Cdexp-Link`: `1` when the target is longer than the 4,000 characters given, else `0` (feature `download-link-cut`) |
| `X-Cdexp-Cut-Short` | Only for a member of an archive that is cut short inside it: how much of the file is there, percent-encoded (the entry's `cut_short`). `view` gives what is there and ends normally; a download is broken off there |
| `X-Cdexp-Never-Read` | Only when some of the bytes sent lie on sectors the image's acquisition could not read: how many, and where, percent-encoded (the entry's `never_read`; of a range, what is in the range), or, for a file of more than 16 MiB whose place on the disk is not known, that it is not known before it is all read (the open case's line then has it). The download is not broken off: a hash of it is not the file's. An open case's line for it has the same in `not_whole`. Not given for `slack`, `record-slack` and `ea` |
| `X-Cdexp-Damage-Passed` | Only for a file whose place on the volume was read past damage that no other header tells: on NTFS a damaged MFT record, on XFS version 5 an inode or list of extents that fails its checksum, on JFFS2 a damaged or lost node of a file that is not deleted, on Btrfs tree blocks damaged in every copy, or sectors of its contents that fail their checksum (of a file over 16 MiB, those in what was read before the headers were sent: read the entry again after the download, whose `entry_note` then has all that was found). In words, percent-encoded (as the entry's `entry_note`). Its bytes are sent, and they and a hash of them can be wrong (feature `damage-passed`) |
| `X-Cdexp-Data-Errors` | Only for a file on sectors that a floppy image (ImageDisk, Teledisk) holds as read with a data error: how many of the whole file's bytes, and where, percent-encoded. Its bytes are sent and may be right (feature `floppy-data-errors`) |
| `X-Cdexp-Recovery` | Only for a deleted file whose contents are read from clusters: two numbers, `CLUSTERS IN_USE_NOW` (`2 1`: read from 2 clusters, 1 of them in use again, so its bytes there are a later file's), or `unknown` when that cannot be worked out (a deduplicated or cloud file; an extended attribute; a UDF disc with no space bitmap or not closed, or a file on it with a moved packet; a QNX volume whose bitmap cannot be read or does not cover the file's blocks). On UDF, QNX4 and QNX6 the numbers are of blocks. A deleted FAT or exFAT file is read only while all its clusters are free, so its second number is 0; it is `unknown` where another deleted entry names some of the same clusters (`shared_with`). On NTFS it is `unknown` too where the clusters are all free but another deleted file names some of them (`clusters_shared_with`). No header: a live file, or a deleted one that is empty or kept in its MFT record. `0` in use means free now, not proven the file's own. `view` gives it too, and the GUI's viewer shows it (feature `deleted-clusters-in-use`) |
| `X-Cdexp-Only-Zeros` | Only for a deleted file read whole from its clusters, where it reads as zeros: `whole`, or `first N` when only its first N bytes were looked at before the headers were sent (the rest may hold data). Its blocks were discarded (TRIM), never written, zero-filled when used again, or the file held zeros; the disk does not say which (`X-Cdexp-Recovery` says whether its clusters are in use again). `download` only; the contents are sent as they are read (feature `only-zeros`) |
| `X-Cdexp-Second-Fat` | Only for a file on a FAT volume whose first FAT is damaged where the file's cluster chain is: two numbers, `FROM_SECOND LINKS` (`1 3`: 1 of the chain's 3 links was read from the second FAT). Which clusters are the file's then rests on that copy. An export's manifest says the same in `notes`, and `cat` on its error output |

There is **no `Content-Length`**: this is deliberate, so a file whose recorded size is wrong is neither
padded nor cut short. An HTTP/1.1 client gets a chunked body, complete only with its final empty chunk; an
HTTP/1.0 client gets the bytes until the connection closes. A client should read to the end of the stream.

| Status | Code | When |
|---|---|---|
| 401 | `bad_ticket` | Ticket unknown, expired, already used, or issued for another disk or volume. A ticket presented with `GET` for the wrong disk or volume is consumed. |
| 404, 400, 409 | as for `download-ticket` | The entry cannot be downloaded |
| 423 | `locked` | The volume is encrypted and has no saved key, or the saved key does not unlock it |
| 502 | `read_failed` | The first chunk could not be read. An error after the headers have been sent resets the connection (and a chunked body never gets its final chunk), so the client sees an incomplete download, never a complete-looking file; nothing is appended to the body. |
| 422 | `unreadable` | `variant` `ea`, not on NTFS: the attribute is there, and its value could not be read; the message says why |

A `HEAD` request with a ticket checks the ticket (and the entry) but does not consume it, so a
later `GET` with the same ticket still works.

The download holds the volume's parser lock for its whole duration. Other downloads, exports and
index builds on the same volume wait. Browsing (which uses only the index) continues.

### GET /api/disks/{disk}/unread

The parts of a range of the disk, or of a volume, that the disk image says its acquisition could not read (EWF's
error2 section, AFF's missing pages, AFF4's unreadable data, the sectors a floppy image lacks): zeros in the image, not the evidence's bytes. A hash or
an export of any range can then say whether it holds such bytes. It reads nothing of the evidence: the record is the
image's own (feature `unread-route`).

| Query | Meaning |
|---|---|
| `volume` | A volume label: `offset` and the ranges are then the volume's. Without it, the disk's |
| `offset` | Where the range starts (default 0); decimal or `0x` hex |
| `length` | Its length (default: to the end) |
| `ranges` | Several ranges in one request, in place of `offset` and `length` (feature `unread-many`): up to 256 of `OFFSET:LENGTH` joined by commas (`OFFSET+LENGTH` too, the `+` sent as `%2B` or arriving as a space). The response is then `volume`, `known` (true when every range's is), `unread_bytes` (their sum; a byte in two of the ranges asked counts twice; null when not known), `results` (each range's own response, as below, in the order asked) and, when not known, `note` |

Response `200`: `volume`, `offset`, `length` (as used), `known` (false when the image keeps no such record, a raw
image for one, or the volume is not one range of the disk: `note` then says which, and nothing is known either way),
`unread_bytes` (null when not known), `range_count`, `ranges` (`[{"offset", "length"}]`, in order, joined, the first
1,000) and `truncated`. `400 bad_request` for a malformed number, `400 past_end` for an offset past the end.

### GET /api/disks/{disk}/bytes

Raw bytes at a byte offset, as JSON: `cdexp read`. Read-only.

| Parameter | Meaning |
|---|---|
| `offset` | Required. Bytes, decimal or hex with `0x` |
| `length` | Bytes to read, at most 65536 (default 512); decimal or `0x` hex |
| `volume` | A volume label (from the disk's `volumes`, or `at:OFFSET[:SIZE]`): read from its first byte, decrypted when unlocked. Absent: the disk the image describes |
| `decode` | `fat`: also `fat_entries`, the bytes decoded as FAT directory entries (`read --fat-entries`: the same objects as its `--json` lines). Anything else: `400` |

Response `200`:

```json
{"volume": null, "offset": 446, "length": 32, "size": 41943040, "read": 32, "base64": "AAAB...",
 "hex": ["0000000001be  00 00 02 00 0b fe 3f 04  01 00 00 00 ff 3f 01 00  |......?......?..|", "..."]}
```

`read` is less than `length` when the read reaches the end (`size` bytes). `hex` holds `hexdump -C` style lines
(offset of the disk or volume, 16 bytes, printable ASCII, everything else as `.`). The feature `fat-entries` in `GET /api/info` says the server offers `decode`.

| Status | Code | When |
|---|---|---|
| 400 | `bad_request` | `offset` or `length` is not a number, negative, or `length` is over 65536 |
| 400 | `past_end` | `offset` is at or past the end of the disk or volume (with a `length` to read): the body also gives `size`. `raw` answers the same (feature `raw-past-end`; a server without it answers `bad_request`, the message alike) |
| 404 | `no_disk` / `no_volume` | No such disk or volume |
| 423 | `locked` | The volume is encrypted and not unlocked (the disk itself can still be read: ciphertext) |
| 502 | `read_failed` | The source could not be read |
| 503 | `source_waiting` | A volume's read (`volume=`) found the volume held by another read that is waiting out an outage of the disk's source: `retry` true, and `source_waiting` says what that read waits for. It answers within about a second and does not queue behind the wait. `raw` answers the same (feature `raw-lock-per-chunk`), before its first byte only: a download under way waits for the volume, and is not cut (feature `source-waiting-all-routes`) |

### POST /api/disks/{disk}/raw-ticket

A single-use ticket for [`GET .../raw`](#get-apidisksdiskraw), for a range of any length. Body:
`{"offset": 1048576, "length": 4194304, "volume": "1"}` (numbers or strings as in `bytes`; `volume` optional).
The range is checked as in `bytes`, without the length limit. Response `201`: `{"ticket": "TICKET", "expires_in": 60}`.
The ticket is bound to this disk, volume and range, valid for 60 seconds, and spent by its first use, even on another
disk.

### GET /api/disks/{disk}/raw

The bytes as `application/octet-stream`, named `DISK-VOLUME-OFFSET-LENGTH.bin` (`disk` when no volume). Either
`?ticket=TICKET` with no token (the ticket alone decides what is read), or with the token and the `bytes` parameters
(no length limit). The body ends at the end of the disk or volume; it is streamed as the download route's is, so an
error after the first byte resets the connection. What a client received before such a reset is a prefix of the
range (the reset can drop bytes still unsent): ask again from `offset` plus the bytes received. When that offset is the end of the disk or volume, the download is `400 past_end` with `size` (the ticket is still given, as `raw-ticket` does not read): nothing was left to read. A read of a remote
source that fails is waited out first, as an analysis's is (15, 30, 60 and 120 s), but no wait is begun that would end
more than 240 s after the read's first attempt, so a client's read timeout of 600 s is not reached (feature
`raw-outage-wait`).

### POST /api/disks/{disk}/volumes/{label}/export

Start exporting files to a local folder, with hashes and `cdexp-manifest.csv` (the same format as
`cdexp cp`, with `command` set to `gui`). See
[the manifest](../user-guide/cli.md#the-manifest).

Request body:

```json
{
  "paths": ["/Windows/System32/config", {"path": "/Users/a/notes.txt", "ref": 4711}, "@115912"],
  "output": "/cases/42/export",
  "recursive": true,
  "deleted": false
}
```

| Field | Required | Default | Meaning |
|---|---|---|---|
| `paths` | yes | | Non-empty array. Each item is a path string, `"@N"`, or `{"path": ..., "ref": N, "stream": NAME, "deleted": true}` (`ref` may be `null`; `stream` exports one alternate data stream; `deleted` as for `download-ticket`). |
| `output` | yes | | Absolute path of the output folder (`~` is expanded). Created if needed. Must not be an existing non-directory. |
| `recursive` | no | `true` | Export directories recursively (files only). If `false`, a directory item is an error. |
| `deleted` | no | `false` | Include deleted entries found under a directory. Entries named directly in `paths` are copied even when deleted, as `cdexp cp` does. |
| `output_identity` | no | | `{"device": ..., "inode": ...}`: the output folder as the caller checked it, from `os.lstat` (`st_dev` and `st_ino`; on Windows those are the volume serial and file ID), as whole numbers or decimal strings. See below. Feature `export-output-identity` |

Items are resolved when the request is made. Response `202`: `{"job": JOB}` (an `export` job).

**With `output_identity`** the export is tied to one folder, not to a path. A caller that has checked a folder (its
owner, its access list) and then names it by path has checked one moment: the path can name another folder by the
time anything is written. So:

- the folder must exist already: no part of `output` is created;
- it is opened once, before the job starts, without following a link, and must be the object named;
- every folder and file of the export, the manifest included, is made relative to that open folder, one name at a
  time, never through a link, and never over an existing file;
- anything else is refused at once with `409 output_changed`, and nothing has been written.

A link met later, beneath the folder, stops that file (its manifest row says `NOT EXPORTED`) or, for the manifest
itself, the job. Without the field the export is by path, as it always was.

What the export records then says where the files are, not where they were asked to go:

- a manifest row's `output` is the file's place **in the held folder** (`Windows/System32/hello.txt`, with `/`), not
  an absolute path, and its `notes` end `output is relative to the output folder held open, device D inode I`;
- which name a file gets where one of its name is already there is decided by what the held folder holds;
- the job's message says `into the output folder held open (device D, inode I), which was given as PATH`, and adds
  `THAT PATH NO LONGER NAMES THIS FOLDER` when, at the end, the path names another object or nothing. The job's
  `output_identity` and `output_path_names_it` (true or false) say the same for a program.

| Status | Code | When |
|---|---|---|
| 409 | `output_changed` | `output_identity` was given and the output folder is not there, is a link, is not a folder, is not the object named, or could not be opened and identified |
| 400 | `bad_output_identity` | `output_identity` is not `{"device", "inode"}` of whole numbers |
| 501 | `output_identity_unsupported` | this platform or build cannot write relative to an open folder |
| 400 | `bad_paths` | `paths` is missing, empty, or has an item of the wrong type |
| 400 | `bad_output` | `output` is missing, relative, or an existing file |
| 404 | `not_found` | An item does not exist |
| 400 | `is_directory` | A directory item with `recursive: false` |
| 400 | `bad_ref` | A `ref` is not an integer |
| 409 | `not_indexed` | The volume has no index |

Plus the common volume errors.

The job then:

1. prefetches the contents of all files in parallel batches (a failure here is recorded in `errors`
   and the export continues),
2. copies the files one by one, holding the volume's parser lock per file, never overwriting
   (output names come from the same `safe_destination` helper as `cdexp cp`),
3. appends one manifest row per file copied, flushing after each row.

It checks for cancellation before each file. Per-file failures are collected in `errors` and the
export continues. On completion `message` is
`Exported X of Y file(s) to FOLDER`, with `; N not the whole file(s) copied from (first: ...)` appended if any copy is
not (up to 100 of them in `not_whole`; those whose archive is cut short inside them in `cut_short` too), `; N of them matched a known-bad hash set (first: ...)` (up to 100 in `known_bad`), and `; N failed (first: ...)` if any failed.

Alternate data streams are exported with their files as `NAME[STREAM]` (unless `streams` is `false`), or alone with an
item's `stream`.

### GET /api/jobs

All jobs since the server started (or since the last clear), in creation order.

Response `200`: an array of [Job](#job).

### DELETE /api/jobs

Remove every job that is not running.

Response `200`: the remaining jobs, as for `GET /api/jobs`.

### POST /api/jobs/{id}/cancel

Request cancellation of a job. The request has no body.

Response `200`: the [Job](#job), which has `cancel_requested: true` from then on until it has ended (feature
`job-cancel-requested`). Each kind of job below also stops at its next request to the disk's source, and while one that
failed is tried again or waits for an outage to end; a read that had failed by then is in the job's `source_failures`
and `read_failures`. For an export, `status` becomes `cancelled` before the next file is copied (the copy of the file it
was in is removed), and `message` starts with `Cancelled. `. An index build stops at its next progress message (a
compressed file being decompressed to learn its size reports one every GiB); its unfinished index is never
used: an index made before stays as it was, and with none the next open builds it again.
An analysis stops at its next progress message or its next thousand rows. The rows it had found are kept
(feature `analysis-partial`): `GET /api/jobs/{id}/result` and its download serve them, the job's
`partial_rows` counts them, the summary has `cancelled: true`, and the first note says they are not the whole
result and gives the job's last progress message (how far it got). The notes a run gives at its end may be missing.

#### A pattern that takes too long

A caller's regular expression (`grep`'s `regex`, and the `grep` of `text-logs`, `systemd-journal`, `search-index` and
`unified-log`) is matched in a process of its own (feature `pattern-timeout`). When it takes more than 10 seconds on one text (a
log line, a message, an indexed document), or more than 60 seconds on one piece of a file (about 4 MiB) or on 256 matches in
it, the search is stopped: the job's `status` is `error`, its `error_code` is `pattern_timeout`, and `message` says so. **The search
did not end: do not report that something is absent.** The rows found before are kept as those of a cancelled analysis are
(`partial_rows`, `GET /api/jobs/{id}/result`), and the summary has `pattern_timeout: true`. A cancel is heard inside a match too.

Errors: `404 no_job`.

## Parity with the command line

Most commands of the CLI have a GUI equivalent; `—` marks those that have none. The analyses run the same code as the CLI, with
the same options, and save their results in the same formats, byte for byte.

| CLI | GUI | API |
|---|---|---|
| `add`, `sources`, `remove` | Add disk…, the Explorer tree, Remove | `POST /api/disks`, `GET /api/disks`, `DELETE /api/disks/{disk}` |
| `info`, `pageranges` | Disk overview, Page ranges… | `GET /api/disks/{disk}`, analysis `pageranges` |
| `index` | Build index / Rebuild index | `POST .../index` |
| `ls`, `tree`, `stat` | Folder view, tree, Properties | `ls`, `entry` |
| `find [--with FILTER] [--exclude PATTERN]...` | Search, with the filter list | `find?pattern=&with=&exclude=` (`exclude` repeatable) |
| `cat [--raw\|--slack\|--record-slack\|--before-recall\|--ea NAME]`, `cat 'DIR::$DATA'` | Download, and Download file slack / record slack / raw past valid data length / the hidden $DATA / before recall | `download-ticket` with `variant` (`ea`: the name in `stream`) |
| `read` | — | `GET /api/disks/{disk}/bytes`, `raw-ticket` and `raw` |
| `volinfo` | Properties of a volume | `GET .../metadata` |
| `zone`, `timezone` | Time zone (volume menu) | `GET .../zone`, `POST /api/disks/{disk}/zone`, `GET .../timezone` |
| `accounts`, `network`, `system`, `usb` | Accounts…, Network…, System…, USB devices… | `GET .../accounts`, `network`, `system`, `usb` |
| `reg` | Registry… | `GET .../registry` |
| `hashsets list` | Hash sets… (the analysis's list) | `GET /api/hashsets` (names and kinds, never paths) |
| `hashsets add`, `hashsets remove` | — | none, by design: an API client never names a file on this computer for cdexp to open; the examiner registers sets at the terminal |
| `cp [-r] [--deleted] [--no-streams]` | Export… | `POST .../export` (`streams`) |
| `collect [-t] [--deleted] [--no-streams] [--dry-run]` | Collect… | analysis `collect` |
| `unlock` (all key types, `--header`, `--password-file`) | Unlock…, Archive password… | `POST .../unlock` (`header`, `password`, `passwords`) |
| `unlock -v image` | Image password (on the locked disk's page) | `POST /api/disks/{disk}/unlock-image` |
| `diff` | Compare with… | analysis `diff` |
| `timeline` | Timeline… | analysis `timeline` |
| `carve` | — (planned: TODO.md) | analysis `carve` |
| `doctor`, `reproduce` | — | none |
| `check-volume`, `check-times`, `journal`, `index-slack`, `logfile`, `dedup`, `mlog`, `fat-orphans`, `udf-history`, `check-archive` | Analyze menu | analyses of the same names (`check-archive`'s `all` defaults to true over the API, so every member is listed; the CLI lists only the others without `--all`) |
| `azure tenants`, `blobs`, `disks`, `open`, `renew`, `preserve`, `close`, `locate`, `place` | Azure view and the Explorer tree | `/api/azure/...`, `POST /api/disks/{disk}/locate`, `place`; `preserve` takes `subscription` and `custody_dir` (`--subscription`, `--custody-dir`: an absolute folder; feature `preserve-custody-dir`) |
| `aws preserve --custody-dir`, `gcp preserve --custody-dir` | — | the preserve endpoints' `custody_dir` |
| `aws accounts`, `disks`, `open`, `preserve`, `close` | AWS view | `/api/aws/...` |
| `gcp projects`, `disks`, `open`, `preserve`, `close`, `cleanup` | Google Cloud view | `/api/gcp/...` |
| `check-disk` | Check disk… | analysis `check-disk` (disk-level) |
| `check-image` | Check image… (EnCase images) | analysis `check-image` (disk-level) |
| `about` | About (title bar) | `GET /api/info` (`about`) |
| `limits` | — | `GET /api/limits` |
| `validation` | — | `GET /api/validation` (the list; `--run` is the CLI's only) |
| `gui`, `--version` | — (the GUI itself; the title bar shows the version) | `GET /api/info` |
| `case open`, `authority`, `show`, `close`, `verify` | — (the CLI only; while a case is open, the server records its requests that read or export evidence or change state: see [case](../user-guide/cli.md#case)) | — |

### Analyses

`POST /api/disks/{disk}/volumes/{label}/analysis/{kind}` with a JSON body of options (all optional
unless marked), or `POST /api/disks/{disk}/analysis/KIND` with a body for the disk-level kinds
(`pageranges`, `check-disk`, `check-image`, and `carve`, which also runs on a volume). Response `202`:
`{"job": Job}`. The job's `kind` is `analysis` (or `export` for `collect` with an `output`), its
`analysis` field names the kind, and when it is `done`, `result` gives `{"rows": N, "formats": [...]}`.

| Kind | Body (CLI option) | Rows | Formats |
|---|---|---|---|
| `check-volume` | `extract_bad`, `extract_slack`, `extract_unowned`: absolute folders; `ram_slack`: bool (NTFS); `integrity`: bool (ReFS; Btrfs: also check all data that has a checksum) | findings | `txt`, `json` |
| `check-times` | `path` (`PATH`), `only`: list (`--only`), `history`: bool, `also`: list of `NAME[:VOLUME]`, saved disks only (`400 bad_request` otherwise) | findings | `txt`, `json` |
| `journal` | `reason`: list, `since`, `until`: ISO 8601, `name`: glob (also keeps a RENAME_NEW_NAME row whose `renamed_from` ends in a matching name), `ref`: int, or `"SEGMENT-SEQUENCE"`, `under`: a folder path, `keep_unresolved`: bool, `exclude`: list of path globs, `closes_only`: bool (one row per change, its CLOSE record), `lifecycle_reason`: list of reasons, with `lifecycles` true: only the lifecycles holding one, each whole (feature `journal-lifecycle-reason`), `rules`: `"default"`, `summary`: bool, `clock_corrected`: bool (true: `time_corrected` and `clock_note` for each record written on a wrong clock; NTFS; not with `summary` or `lifecycles`; no `bodyfile` then) | records (none with `summary`), among their columns `file_now` (on NTFS: the record's own file, by MFT segment and sequence, `on the volume` now or `deleted`, its record free or holding another file), `path_now` (that file's path today), `path_before_delete`, `took_name_of`, `name_taken_by` and `recycled` (what the record has to do with a Recycle Bin, and on what basis: moved into it, deleted from it and where it was before, or `perhaps a move into the Recycle Bin, not certain`; null otherwise; feature `journal-recycled`); `summary.moved_to_bin` counts the files and folders renamed into a bin in the whole journal | `csv`, `json`, `bodyfile`; with `summary`: `txt`, `json` |
| `logfile` | `record`: int (`--record`); NTFS only | log records | `csv`, `json`, `bodyfile` |
| `dedup` | `extract`: absolute folder (`--extract`), `max_size`: bytes (`--max-size`, default 16 GiB, 0 for none); NTFS only | chunk store streams | `csv`, `json` |
| `mlog` | (none; ReFS only) | events | `csv`, `json`, `bodyfile` |
| `udf-history` | `extract`: absolute folder (`--extract`), `hash`: false (`--no-hash`); UDF only | entries found in earlier versions of the directories and no longer in the current tree: `path`, `kind`, `size`, `file_type`, `type_mismatch`, `earlier_names`, `renamed` and `renamed_json` (when it got another name in its folder; feature `udf-renamed`), `unique_id`, `entry_offset` (the file opens as `path=@at:ENTRY_OFFSET`), `versions`, `contents` (with `; only zeros: ...` after it where all that was hashed is zeros; feature `only-zeros`), `data_runs`, `data_map`, `runs_complete`, `unread_bytes` (feature `udf-history-unread-bytes`: bytes of the runs in sectors the image says its acquisition could not read, which are zeros in the image; null when the image keeps no such record; the summary's `rows_with_unread_bytes` counts the rows that have some), times, `sha256`, `extracted` | `csv`, `json` |
| `recycle-bin` | `path` (optional, a string or a list: record files anywhere, or folders, as the CLI's `PATH`; `recycle-bin-paths`), `contents_info`: true to type and hash each item's contents, on the volume or else in a shadow copy (`recycle-bin-contents-info`); any file system | one row per item the Recycle Bin's records (INFO2, $I) name: `original_path`, `deleted`, `size`, `format`, `user`, `record`, `drive`, `purged`, `contents`, `contents_kind` (on NTFS, an item not on the volume names the shadow copies holding it: `not on the volume; in shadow copy 1@vss1:/$Recycle.Bin/S-1-5-21-.../$R55Z163 (a folder) (read it with -v LABEL@vssN)`, the copy's label and the path in it), `contents_type`, `contents_type_mismatch`, `contents_sha256`, `contents_read_from` (with `contents_info`; else null), `members` and `members_total` (a recycled folder's files on the volume: `path` within it and `size`, at most 100; and their count), `folder_was_empty` (whether a recycled folder was empty when it was deleted: a string starting `no`, `yes` or `cannot be told`, then its basis; null for a file; feature `recycle-bin-was-empty`), `record_file`, `record_file_deleted`, `note` (CLI `recycle-bin`) | `csv`, `json` |
| `evtx` | `path`: a path or a list of them (`.evtx` files, or folders for every `.evtx` under them; default `/Windows/System32/winevt/Logs`), `ids`: list of event IDs (0 to 65535), `providers`: list of names (any case), `events`: list of `"PROVIDER:ID"` pairs, each matched whole (feature `evtx-event-pairs`; a malformed one is `400`), `after` (inclusive), `before` (exclusive): ISO 8601, `sort`: `"record"` (each file in record order, the default) or `"time"` (all rows by `time_created`); any file system | one row per event log record: `file`, `record`, `time_created`, `event_id`, `level`, `provider`, `channel`, `computer`, `user_sid`, `data` (compact JSON), `chunk`, `recovered` (why the file header does not account for it, else `null`); the notes name damaged chunks and records, and the summary counts `files`, `records`, `shown`, `recovered` and `problems` (CLI `evtx`). With `clock_corrected`: true for `time_corrected` and `clock_note` beside each record written on a wrong clock (NTFS; feature `clock-corrected-evtx-prefetch`), as browser-history's; `ranges`: true (feature `evtx-ranges`; no `ids`, `providers`, `after`, `before`, `sort`, `free` or `clock_corrected` with it, else `400`), one row per log instead, from its headers with no record decoded: `file`, `format` (`evtx`, `evt`), `oldest_record`, `oldest_written`, `newest_record`, `newest_written` (UTC; null for a log with no record), `chunks` (the 64 KiB chunks the file's size holds), `chunks_with_records`, `header_chunks` (the file header's count), `next_record` (the file header's: stale on a log not closed cleanly, and the note then says so), `dirty`, `read` (`headers`; `whole file` for an `.evt`; `not read`), `note`; oldest and newest are by record number, not time, and the note says when the oldest was written after the newest; the summary has `ranges`: true, `files`, `with_records`, `not_read`, `dirty`, `written_out_of_order` | `csv`, `json` |
| `browser-history` | `path`: a path or a list of them (history databases, or folders for every `History`, `places.sqlite`, `History.db`, `WebCacheV01.dat` and `History.IE5` `index.dat` under them; default every profile the index has), `kinds`: list of `visit`, `search`, `download`, `host`, `after` (inclusive), `before` (exclusive): ISO 8601, `search_urls`: true for one row per visit of a search's URL; by default the visits of one search are one row (feature `browser-searches`: see `searches` in the results column); `search_once`: true for one search row per terms in each database, the first, with `times_seen` and `last_time` (feature `browser-search-once`; not with `search_urls`); `clock_corrected`: true (NTFS) for `time_corrected` and `clock_note` beside each time Windows wrote on a wrong clock (feature `browser-clock-corrected`); any file system | one row per visit, search or download in Chromium (Chrome, Edge, Brave, ...), Firefox and Safari history, each database's write-ahead log applied in memory, and visit or download in Internet Explorer's `WebCacheV01.dat` (its ESE transaction logs not replayed; a note says when its header says dirty shutdown), visit in IE 4 to 9's `History.IE5` `index.dat` files (freed records marked in `state`; a weekly `MSHist01` file's visits record only local time (in `state`): `time` is it put on UTC with the zone of record, `state` naming the zone, or empty with none; a note counts the cache and cookie `index.dat` files not read), and search rows decoded from search engines' result URLs for all but Chromium (which keeps its own): `browser`, `user`, `profile`, `database`, `kind`, `time`, `url`, `title`, `search_terms`, `search_engine`, `search_from`, `visit_count`, `typed`, `transition`, `visit_id`, `from_visit`, `download_path`, `received_bytes`, `total_bytes`, `state`, `end_time`, `referrer`, `mime_type`, `same_as`, `times_seen`, `last_time`, `search_url_count`, `search_copies` (a search row stands for every visit of the same terms, engine and browser profile, each within 30 minutes of the one before: `times_seen` counts the visits, `search_url_count` their URLs, `search_copies` Internet Explorer's copies of them, `last_time` is the last; null with `search_urls`), `url_accounts` (`PARAMETER=VALUE`, joined by ` | `: the accounts the URL names; feature `browser-url-accounts`; `summary.url_accounts` lists each with `account`, `parameter`, `host`, `rows`, `first` and `last`); a Chromium search whose URL row holds another search takes its times from the URL rows whose own query is its terms, or has none (`state` says which); the notes name unreadable databases and tables and each log applied, and the summary counts `databases`, `events`, `shown`, `wal_applied`, `problems` `search_rows` and `searches` (the search rows read, and the searches given for them; not with `search_urls` or `search_once`), with `search_once` `searches_merged`, with `no_ad_hosts` (true: visits to a short list of advertising and measuring hosts left out, never a search or a download) `ad_hosts_left_out` (rows by domain), and where the volume has a Tor Browser folder `tor_browsers` (each `path`, `user`, `created`, `deleted`, `data_folders`, `started`: true, false or `null` for not known, `written_at_start`, `written_at_start_deleted`, `history`), used or not (CLI `browser-history`) | `csv`, `json` |
| `mail` | `path`: a path or a list of them (`.pst`/`.ost` files, mbox files, or folders for every one under them; default every `.pst`/`.ost` the index has, live and deleted, every mbox beside a Thunderbird `.msf`, and every file that begins as an mbox and is named `NAME.mbox` or `mbox` or is in `/var/mail` or `/var/spool/mail`), `bodies`: true for each message's whole text in `body` (default false); `message`: an identifier or a list of them (a row's `identifier`, at most 1,000 of up to 64 characters, or `STORE#IDENTIFIER` with the store's path, up to 4,096 characters: feature `mail-message-store-path`; a server without it refused one over 64 characters), for only those rows, each with its whole body (feature `mail-message`); needs `libpff-python` (`[mail]`), which runs in a separate process with a 600 s limit | one row per message: `store`, `user`, `deleted`, `folder`, `orphan` (found outside every folder: deleted; or, in the folder `(unused space)`, a PST or OST message recovered from a property block no folder points to, `note` naming its offset), `subject`, `sender`, `from`, `to`, `cc` (the transport headers', else the message's own sender and recipients: sent mail has no headers; SMTP addresses in place of Exchange DNs where the store pairs them), `date` (from the transport headers, UTC), `recipients` (name, address, to/cc/bcc), `delivered`, `submitted`, `created`, `modified` (UTC), `conversation_topic`, `attachments` (names and sizes), `attachment_count`, `attachment_sha256`, `mime_parts` (the types of the message's parts, mbox and `.dbx`) (each attachment's, in that order; `-` for one not hashed; feature `mail-attachment-hashes`), `body_format` (`plain`, `html` or `rtf`: the first form the message keeps its body in), `body_length` and `body_preview` (up to the first 300 characters, cut at a word and ending `…` where the text goes on) of its text, `identifier`, `note`, `body` (the whole text, up to 1 MiB, with `bodies`), `cut_short` (what of the message is not whole in its store and why, else `null`: a size and hash in such a row are of what is there; `attachments` then says `cut short` or `not whole` after the size; feature `mail-cut-short`); the summary counts `stores`, `messages`, `problems` and, where there are any, `cut_short`; where Outlook messages were compared with Windows Search's index (`Windows.edb`, or Windows 11's `Windows.db`: feature `mail-windows-db`), `search_index` is the path of the index read (`null`: none), and `indexed_only` counts the messages only it holds (absent where none was read) (CLI `mail`) | `csv`, `json` |
| `lnk` | `path`: a path or a list of them (`.lnk` files, or folders for every `.lnk` under them; default every user's Recent and Office Recent folders, Desktop and network shortcuts (NetHood), XP's too, live and deleted); `all`: `true` for every `.lnk` on the volume instead (not with `path`); `clock_corrected` (true: `time_corrected`, `lnk_modified` corrected, and `clock_note`; NTFS); any file system | one row per shortcut: `lnk`, `user`, `deleted`, `lnk_created`, `lnk_modified`, `lnk_accessed`, `target_path`, `arguments`, `working_dir`, `target_created`, `target_modified`, `target_accessed`, `target_size`, `drive_type`, `volume_serial`, `volume_label`, `network_share`, `machine_id`, `droid_mac`, `description`, `relative_path`, `id_list_path`, `note`; the summary counts `files` and `unreadable`, and gives `covered` (what was read) and, with the default, `elsewhere` (the other `.lnk` files on the volume) and `elsewhere_by_folder` (the 20 folders with the most; a note names them too) (CLI `lnk`) | `csv`, `json` |
| `jumplists` | `clock_corrected` (true: adds `time_corrected`, `clock_note` and `time_estimated` for the times this Windows wrote; NTFS); `path`: a path or a list of them (jump list files, or folders for every one under them; default every user's AutomaticDestinations and CustomDestinations); any file system | one row per jump list entry: `jumplist`, `user`, `app_id`, `application`, `kind`, `stream`, `entry`, `mru_position`, `last_access`, `pinned`, `access_count`, `netbios_name`, `destlist_path`, then the `lnk` analysis's target columns, `times` (how many entries of that file are the same in every column) and `note`; the summary counts `files`, `problems` and `repeated` (CLI `jumplists`) | `csv`, `json` |
| `ps-history` | `path`: a path or a list of them (PSReadLine history files, or folders for every `*_history.txt` under them; default every user's PSReadLine folder); any file system (Prefetch is looked for on Windows' own) | one row per command: `history`, `user`, `deleted`, `history_modified`, `line`, `command`, `first_word` (`program`, `script`, `cmdlet`, `built-in`, `expression`), `program`, `prefetch_executables`, `prefetch_run_count`, `prefetch_run_times` (a list, newest first), `note`. The history records no times: `prefetch_run_times` are the program's runs, candidates for the line's; the summary counts `files`, `commands`, `programs`, `with_run_times` and `problems` (CLI `ps-history`; feature `ps-history`) | `csv`, `json` |
| `shellbags` | `clock_corrected` (true: adds `time_corrected`, `clock_note` and `time_estimated` for the times this Windows wrote; NTFS); `path`: a path or a list of them (`NTUSER.DAT` or `UsrClass.dat` files, or folders for every one under them; default every user's); any file system | one row per shellbag: `hive`, `user`, `key`, `slot`, `mru_position`, `path`, `item_type`, `key_written`, `folder_written`, `item_modified`, `item_created`, `item_accessed`, `mft_entry`, `mft_sequence`, `note`; the summary counts `hives` and `problems` (CLI `shellbags`) | `csv`, `json` |
| `exif` | `path` (none: every file the index has named as an image, feature `exif-default-path`): a path or a list of them (image files, or folders for every image under them, by extension or by first bytes, deleted ones too); any file system | one row per file: `file`, `deleted`, `make`, `model`, `software`, `datetime_original`, `datetime_digitized`, `datetime` (with their offset when OffsetTime* gives one, else the writer's local clock (the camera's or the software's) without `Z`), `latitude`, `longitude` (signed decimal degrees), `altitude` (metres), `gps_time` (UTC), `map_datum`, `orientation`, `width`, `height`, `note` (damaged EXIF and what was not given), `copied` and `copied_basis` (when a copy that kept its source's modification time, as one from a phone over MTP does, was created on this NTFS volume, and how that shows); the summary counts `files`, `with_exif`, `with_gps`, `unreadable` and `copies` (CLI `exif`) | `csv`, `json` |
| `zipscan` | `path`: one file, with `offset` and `length` (bytes into it), or instead of `path`, `disk_offset` (and `length`) for bytes of the disk; numbers, or strings with `0x` for hex; at most 256 MiB scanned (said by the job's first progress line, before the read; `next_offset` gives where to go on); neither `path` nor `disk_offset`, or both, is `400` naming which; any file system | one row per ZIP member found by its signature, or end record: `offset` (the file's, or the disk's: `offset_base` says which, for `data_offset` and `central_offset` too; a scan of the volume's bytes gives `volume_offset`, `volume_data_offset` and `volume_central_offset` beside them, and the summary `offsets_from`, `next_offset_from` and `next_volume_offset`; feature `zipscan-offset-base`), `record` (`local`, `central`, `both`, `eocd`, `zip64-eocd`, `zip64-locator`), `name`, `method`, `flags`, `encrypted`, `crc`, `compressed_size`, `uncompressed_size`, `dos_time` (as written, local, no zone), `mtime`, `atime`, `ctime` (extra fields, UTC), `data_offset`, `central_offset`, `external_attributes`, `comment`, `mismatch` (where the local header and central entry disagree), `implausible` (on an end record whose fields no archive can have, such as random bytes holding its signature: why), `note`; the summary counts `bytes`, `members`, `paired`, `mismatched`, `end_records` and `end_records_implausible`, and gives `next_offset` when the 256 MiB cap cut the range (CLI `zipscan`; feature `zipscan-implausible`) | `csv`, `json` |
| `logins` | `path`: a path or a list of them (login record files, or folders for those in them; default `/var/log/wtmp*`, `/var/log/btmp*`, `/var/run/utmp`, `/run/utmp`, `/var/log/lastlog`, `/var/lib/lastlog/lastlog2.db`); any file system | one row per Linux login record (utmp, wtmp, btmp, lastlog, lastlog2): `file`, `record`, `type`, `event` (in words: `failed login` for every btmp record, else by type), `time` (UTC), `user`, `uid`, `line`, `host`, `address`, `id`, `pid`, `session`, `exit`, `service`, `note`; the notes name records cut short and files not read, and the summary counts `files`, `records` and `problems` (CLI `logins`) | `csv`, `json` |
| `tasks` | `clock_corrected` (true: adds `time_corrected`, `clock_note` and `time_estimated` for the times this Windows wrote; NTFS) | one row per scheduled task: `path`, `hidden`, `xml_changed`, `enabled`, `hidden_setting`, `author`, `registration_date`, `stored`, `last_run`, `last_result`, `user`, `run_level`, `triggers`, `actions`, `tree_written`, `xml_file`, `guid`, `software_hive`, `note` (`hidden` is null where the registry's task tree could not be read whole and this task's entry was not found in it); the summary counts `tasks`, `hidden`, `removed` and `xml_changed` (CLI `tasks`; feature `tasks`) | `csv`, `json` |
| `tcc` | none | one row per macOS privacy grant: `database`, `scope`, `user`, `table`, `service`, `what`, `client`, `client_type`, `access`, `reason`, `last_modified`, `last_reminded`, `expired_at`, `indirect_object`, `requirement`, `policy`, `auth_version`, `flags`; the summary counts `databases`, `grants`, `allowed`, `denied` and `expired` (CLI `tcc`; feature `tcc`) | `csv`, `json` |
| `biome` | `streams` (list of stream names, any case; none: every stream) | one row per Biome record: `stream`, `owner`, `time`, `end`, `app`, `event`, `detail`, `state`, `written`, `crc_ok`, `record`, `segment`, `tombstone`, `fields`; the summary counts `segments`, `streams`, `records`, `deleted`, `cleared` and `crc_failed` (CLI `biome`; feature `biome`) | `csv`, `json` |
| `quarantine` | `all` (true: every marked file, not only downloads) | one row per download, marked file or event without a file: `kind`, `user`, `path`, `quarantined`, `agent`, `flags`, `event`, `where_froms`, `downloaded`, `event_time`, `event_agent`, `data_url`, `origin_url`, `origin_title`, `sender`, `type`, `created`, `size`, `note`; the summary counts `marked`, `downloads`, `events` and `events_without_file` (CLI `quarantine`; feature `quarantine`) | `csv`, `json` |
| `grep` | `text`, `hex`, `regex` (lists; 64 patterns at most; a regex with nested repetition, an alternation inside a repeat or a back-reference is refused, `400`: one could run without end; one that is not refused is stopped at a [time limit](#a-pattern-that-takes-too-long)), `ignore_case`, `name` (a glob), `under`, `exclude` (a list of whole-path globs), `deleted` (`include`, `exclude` or `only`), `max_size`, `max_bytes`, `max_file_hits`, `max_hits` | one row per match: `path`, `offset`, `pattern`, `encoding`, `context`, `size`, `deleted`, `ref`, `note`; the summary counts `selected`, `searched`, `files_with_hits`, `hits`, `bytes_searched`, `too_big`, `over_max_bytes`, `unreadable` and, where there are any, `errors_unexpected` (of those, the files that ended with an error cdexp did not expect: damage it does not know, or a fault of its own; feature `search-errors-unexpected`) (CLI `grep`; feature `grep`) | `csv`, `json` |
| `yara` | `rules` (the rules' text: required; `include` is refused, as an API client never names a file on this computer; at most what one request holds, 1 MiB), `name`, `under`, `exclude`, `deleted` (as `grep`), `max_size` (at most 4 GiB: each file is read whole into memory), `max_bytes`, `timeout` (seconds per file, at most 3600; default 60) | one row per rule that matched a file: `path`, `rule`, `namespace`, `tags`, `meta` (JSON), `count`, `matches` (`PATTERN@OFFSET+LENGTH` and up to 32 bytes of each, the first 20), `matches_json`, `size`, `deleted`, `sha256`, `ref`, `note`; the summary counts `selected`, `scanned`, `files_matched`, `matches`, `rule_sources`, `bytes_scanned`, `too_big`, `over_max_bytes`, `unreadable`, `timed_out` and `errors_unexpected` (as `grep`'s) (CLI `yara`, which takes rule files and folders; feature `yara`) | `csv`, `json` |
| `spotlight` | `deleted_only` (true: only items whose file is gone), `grep` (paths holding this, any case), `attributes` (true: every value as JSON) | one row per item of each Spotlight store: `scope`, `path`, `name`, `on_volume`, `id`, `parent_id`, `kind`, `content_type`, `app`, `url`, `created`, `modified`, `added`, `last_used`, `use_count`, `used_dates`, `downloaded`, `where_froms`, `size`, `owner_uid`, `updated`, `store`, `copy`, `note`, `attributes`; `on_volume` is `live`, `missing` or `renamed`; the summary counts `stores`, `items` and `on_volume_live`/`missing`/`renamed` (CLI `spotlight`; feature `spotlight`) | `csv`, `json` |
| `ds-store` | `under` (only .DS_Store files under this folder), `records` (true: one row per record) | one row per item recorded in each .DS_Store: `folder`, `name`, `in_folder`, `state` (`live` or `earlier copy`), `modified`, `physical_size`, `logical_size`, `icon_location`, `comment`, `put_back_name`, `put_back_folder`, `other`, `source`, `source_modified`, `note`; with `records`: `folder`, `name`, `in_folder`, `state`, `code`, `meaning`, `type`, `value`, `offset`, `source`, `source_modified`; the summary counts `files`, `records`, `earlier_copies`, `items` and `items_not_in_folder` (CLI `ds-store`; feature `ds-store`) | `csv`, `json` |
| `recent` | none | one row per item of each user's shared file lists and the Finder's recent folders and Go to Folder history: `user`, `list`, `position` (0 is the most recent), `name`, `target`, `url`, `target_created`, `volume_name`, `volume_uuid`, `file_id`, `hidden`, `pinned`, `list_modified`, `source`, `note`; the summary counts `lists` and `items` (CLI `recent`; feature `recent`) | `csv`, `json` |
| `installs` | `files` (a list of package identifiers or patterns, `["*"]` for all), `check` (true: with `files`, read each file of the same size and compare its checksum; 400 without `files`) | one row per install history entry and package receipt, by time: `time`, `kind` (`install` or `receipt`), `name`, `version`, `process`, `content_type`, `packages`, `package_file`, `prefix`, `token`, `paths` (how many its `.bom` lists), `path`, `note`; the summary counts `installs`, `receipts` and `packages_without_receipt`. With `files`, one row per path the packages' bills of materials list: `package`, `path`, `kind`, `mode` (octal), `uid`, `gid`, `size`, `mtime`, `checksum`, `link`, `on_volume` (`same`, `differs`, `missing`, `outside the package's root`), `differences`, `bom`; the summary counts `packages`, `same`, `differs`, `missing`, `outside_root` and `checksums_compared` (CLI `installs`; features `installs`, `installs-files`) | `csv`, `json` |
| `persistence` | `all` (true: Apple's jobs in /System/Library too) | one row per launchd job (and Background Task Management record of it), background item with no plist, override of a job not listed, and login or logout hook: `kind`, `scope`, `user`, `label`, `program`, `run_at_load`, `keep_alive`, `schedule`, `disabled`, `btm_user`, `btm_state`, `btm_type`, `btm_flags`, `developer`, `team_id`, `btm_name`, `executable`, `last_used`, `requirement`, `path`, `created`, `modified`, `changed` (the inode's change time), `note`; the summary counts `jobs`, `background_items`, `developer_records`, `apple_jobs_not_listed` and the rows of each kind ; on a Linux root, the same columns for its cron jobs, anacron jobs, cron scripts, at jobs, systemd units, init scripts, upstart jobs, rc.local commands, ld.so.preload libraries and SSH authorized keys (`kind` names which; `all`: the packages' systemd units too; summary `system: "linux"`, and `kinds`: each kind as the rows spell it (`"cron job"`) with its count, to filter rows by, beside the same counts under names (`cron_job`); feature `persistence-linux`) (CLI `persistence`; feature `persistence`) | `csv`, `json` |
| `fsevents` | `path` (the folder; default `/.fseventsd`), `grep` (paths holding this, any case), `flags` (a list: records with any of `created`, `removed`, `renamed`, `modified`, `inode-metadata`, `mode-or-owner`, `xattr-modified`, `xattr-removed`, `finder-info`, `cloned`, `mount-or-unmount`) | one row per record, in event ID order: `event_id`, `path`, `flags`, `kind`, `node`, `rename_pair`, `previous_page_written`, `page_written`, `page_file`, `flags_hex`, `version`; the summary counts `page_files`, `records`, `shown`, `renames_paired` and `pages_1SLD`/`pages_2SLD`/`pages_3SLD` (records by page version), and with no row `no_rows`: `not found`, `not read`, `empty` or `left out` (CLI `fsevents`; feature `fsevents`) | `csv`, `json` |
| `unified-log` | `path` (a diagnostics or .logarchive folder), `after`, `before` (ISO 8601), `fast` (true: skip parts the catalogs date outside the window; those dates can be edited), `grep` (refused, `400`, as grep's `regex` is, when it could run without end) (a regular expression), `process`, `subsystem`, `kinds` (`log`, `activity`, `signpost`, `statedump`, `simpledump`, `loss`), `levels` (`Default`, `Info`, `Debug`, `Error`, `Fault`) | one row per event: `time`, `kind`, `level`, `process`, `pid`, `euid`, `subsystem`, `category`, `message`, `sender`, `thread`, `activity`, `parent`, `signpost_name`, `signpost_type`, `signpost_scope`, `signpost_id`, `format`, `boot`, `file`; the summary counts `files`, `events`, `shown` and each kind, and with `after` or `before` `without_time` (events otherwise as asked for whose time is not known: not among the rows) (CLI `unified-log`; feature `unified-log`) | `csv`, `json` |
| `srum` | `clock_corrected` (true: adds `time_corrected`, `clock_note` and `time_estimated` for `time` and `connected_since`; NTFS; feature `srum-clock-corrected`), `path`: a path or a list of them (SRUDB.dat files, or folders for every one under them; default `/Windows/System32/sru/SRUDB.dat`), `tables`: a list (`network`, `app`, `connectivity`; default all) | one row per SRUM row: `database`, `table`, `time`, `app`, `app_kind`, `user`, `bytes_sent`, `bytes_received`, `interface`, `profile_id`, `connected_seconds`, `connected_since`, `foreground_cycles`, `background_cycles`, `foreground_bytes_read`, `foreground_bytes_written`, `background_bytes_read`, `background_bytes_written`; the summary counts `databases` and the rows of each table (CLI `srum`; feature `srum`) | `csv`, `json` |
| `search-index` | `path`: a path or a list of them (Windows.edb files, or folders for every one under them; default `/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb`), `stores`: a list (`file`, `mapi15`, `iehistory`, `StickyNotes`, `csc`), `grep`: a regular expression on path, URL, subject and text, `text`: true for the whole indexed text; any file system | one row per indexed item: `database`, `doc_id`, `store`, `path`, `url`, `item_type`, `size`, `created`, `modified`, `accessed`, `indexed`, `owner`, `subject`, `from`, `to`, `cc`, `sent`, `received`, `attachments`, `ie_title`, `ie_visit_count`, `deleted`, `text_length`, `text_preview`, `text`, `on_volume` (`live`, `deleted`, `missing`, or null); the summary counts `databases`, `items`, `shown` and `on_volume` (CLI `search-index`; feature `search-index`) | `csv`, `json` |
| `doc-meta` | `path`: a path or a list of them (documents, or folders for every one under them; default every Office document the index has, live and deleted); `by_content` (true: under the folders named, also files whose names are not a document's but whose first bytes are an OLE file's or an OOXML package's; needs `path`); `recovered` (true: also the documents fat-orphans, udf-history or ext-deleted recovers on this volume (FAT, UDF or ext), read from their data runs; feature `doc-meta-recovered`); PDFs too (feature `doc-meta-pdf`); any file system ; `preview`: characters of each document's text in `text_preview` (1 to 65536; default 300; feature `doc-meta-preview`) | one row per document: `file`, `deleted`, `format` (`OLE`, `OOXML`, `PDF`), `title`, `subject`, `author`, `last_saved_by`, `created`, `last_saved`, `last_printed` (UTC), `editing_time`, `revision`, `application`, `producer`, `company`, `manager`, `template`, `pages`, `words`, `characters`, `slides`, `comments`, `keywords`, `category`, `text_preview` (an OOXML document's text, feature `doc-meta-text`; a Word 97-2003 `.doc`'s, feature `doc-meta-doc-text`, with `note` saying why one has none), `note`, `recovery` (how far a deleted document's bytes can be taken for its own: `stat`'s words, or with `recovered` those of the analysis that recovered it, else `null`; feature `doc-meta-recovery`); the summary counts `documents`, `read` and, with `by_content`, `by_content`, with `recovered`, `recovered` and `recovered_read`; `recovered_not_documents` and `recovered_unread` count the recovered files looked at and left out, each named in a note (CLI `doc-meta`) | `csv`, `json` |
| `systemd-journal` | `path`: a path or a list of them (journal files, or folders for every one under them; default `/var/log/journal` and `/run/log/journal`), `unit`: a name or a list of them (`*` and `?` as wildcards), `grep`: a regular expression on the message (any case, at most 500 characters), `after` (inclusive), `before` (exclusive): ISO 8601, `limit`: stop after this many entries, `fields`: true for every field as JSON; any file system | one row per entry: `file`, `offset`, `sequence`, `time`, `monotonic`, `boot_id`, `source_time`, `host`, `unit`, `user_unit`, `about_unit`, `transport`, `identifier`, `command`, `pid`, `uid`, `priority`, `level`, `message`, `listed`, `fields`, `note`; summary: `files`, `entries`, `shown`, `unlisted`, `entries_with_problems`, `problems`, `journal_files` |
| `text-logs` | `path`: a path or a list of them (log files, or folders for the logs in them; default the usual ones in `/var/log` and its `apache2`, `httpd` and `nginx` folders), `grep`: a regular expression (any case, at most 500 characters), `after` (inclusive), `before` (exclusive): ISO 8601; any file system ; `collapse`: true for one row per run of one message (`collapsed`, `last_time`; feature `text-logs-collapse`; a "message repeated N times" line joins the row it repeats, N added to `repeated`: feature `text-logs-collapse-repeated`); `address`: one IP address or host name, for every line and login record naming it in time order, with `summary.address` (feature `text-logs-address`; not with `collapse` or `group`) | one row per line: `file`, `line`, `time` (UTC), `time_local`, `time_from`, `time_before` (a continuation's upper bound: the next timed line's time), `year_from` (what a syslog line's year rests on: a boot wtmp records, the file's last-write time, or with no zone known the last-write time in UTC, where `time` is null and `time_local` given), `kind` (`syslog`, `iso`, `apache-access`, `apache-error`, or null), `host`, `program`, `pid`, `address`, `user`, `request`, `status`, `size`, `referrer`, `agent`, `message`, `repeated` (N on a syslog "message repeated N times: [...]" line, which stands for N more of the message inside; its `address` and `user` are that message's); the summary counts `repeated_lines` and `repeated_events` too, and `files`, `lines`, `shown`, `without_time` and `problems` (CLI `text-logs`) | `csv`, `json` |
| `prefetch` | `clock_corrected` (true: `time_corrected`, the last run corrected, and `clock_note`, each run time written on a wrong clock; NTFS; not with `list`; feature `clock-corrected-evtx-prefetch`), `list` (true: one row per prefetch file from its name and times in the index, with no file read: `executable`, `prefetch_hash`, `file`, `size`, `file_created`, `file_modified`; not with `files`; feature `prefetch-list`); `run_counts` (true, with `list`: each file also read for `run_count`, `last_run` and `note`; feature `prefetch-list-run-counts`); `path`: a path or a list of them (`.pf` files, or folders for every `.pf` under them; default `/Windows/Prefetch`), `files`: true to list each file's loaded files (default false), `name`: a glob or a list of them, only executables whose name matches, picked by the files' names before any is read (feature `prefetch-names`); `files_matching`: a glob or a list of them, only prefetch files that loaded a file whose path matches (any case; the paths begin with a device, so begin with `*`), those files in a `files_matching` column (feature `prefetch-files-matching`); any file system | one row per prefetch file: `executable`, `executable_path` (its full path among the files it loaded; null, with a note, when not there), `executable_volume` (the device it starts with: `\VOLUME{...}` or `\DEVICE\HARDDISKVOLUMEn`), `executable_volume_serial` (that device's serial, from the file's `volumes`, to match a volume), `executable_relative` (the path within that volume), `prefetch_hash`, `version` (17, 23, 26, 30, 31), `run_count`, `last_run`, `run_times` (list, up to 8, most recent first), `volumes` (list of `serial`, `created`, `device_path`), `loaded_only_here` (up to 20 files this run loaded that no other prefetch file of the same executable name did, which tells apart a host such as rundll32.exe's runs; null with no other; feature `prefetch-only-here`), `files` (list, at most 1024, with `files: true`; else null), `files_total`, `file`, `compressed`, `note`; in CSV the lists are compact JSON; the notes name files not read, and the summary counts `files` and `unreadable` (CLI `prefetch`) | `csv`, `json` |
| `execution` | `clock_corrected` (true: adds `time_corrected`, `clock_note` and `time_estimated` for the times this Windows wrote; NTFS); `sources`: list of `userassist`, `shimcache`, `amcache` (default all); any file system | one row per entry: `source`, `path`, `time` and `time_is` (`last run`, `file last modified` or `key written`), `run_count`, `focus_count`, `focus_time_ms` (UserAssist), `position` (Shimcache order, 0 the most recent), `sha1`, `size`, `link_date` (Amcache; `size` also Shimcache on XP), `user` (the profile folder), `artifact` (the hive), `key`, `note`; the summary counts rows per source and `problems` (CLI `execution`) | `csv`, `json` |
| `launched` | `clock_corrected` (true: adds `time_corrected`, `clock_note` and `time_estimated` for the times this Windows wrote; NTFS); Windows | one row per program Windows recorded as run, across Prefetch, UserAssist, BAM, the Shimcache, Amcache and jump lists, joined by file name: `program`, `ran` (`yes` or `no run recorded`), `last_run`, `last_run_from`, `prefetch_runs`, `prefetch_files`, `prefetch_first`, `userassist_runs`, `bam_last`, `users`, `shimcache`, `amcache`, `jump_list`, `uninstall_entry`, `uninstall_match` (the Uninstall key matched, by folder or name; none: removed, portable or elsewhere), `sources`, `paths`, `note` (also why `prefetch_first` is later than `last_run`, where it is) (feature `launched`) |
| `owner` | `offsets`: 1 to 1000 byte offsets (numbers, or strings: decimal, or hex with `0x`), `disk_offset`: true for the disk's offsets, `cluster`: true for FAT or exFAT cluster numbers instead; any file system | one row per file whose data covers each offset, or one row with `note` when none does: `offset`, `disk_offset`, `cluster` (the number given, with `cluster`; else `null`), `path`, `stream`, `deleted`, `claimed`, `offset_in_file`, `extent`, `mft_record`, `mft_record_is`, `note` (CLI `owner`) | `csv`, `json` |
| `fat-orphans` | `hash`: false to skip reading the files for `sha256`; FAT only | one row per orphaned directory (`name` empty), then one per entry it lists: `directory`, `parent`, `name`, `path` (the folder's path as far as orphans that list each other tell it), `kind`, `size`, `file_type`, `type_mismatch`, `sha256`, `first_cluster`, `data_offset`, `data_runs`, `contents` (with `; only zeros: ...` after it where all that was hashed is zeros, or how many clusters are; feature `only-zeros`), `name_from`, times (local, no `Z`), `entry_offset` (the entry as `path=@ENTRY_OFFSET` in `entry`, `ls` and `download`: `fat-carved-ref`); the job's progress follows the free clusters checked; the summary's `free_clusters`, `free_clusters_read`, `directories_found` and `directories_reachable` say how much was searched, and `impossible_fat_entries` (overwritten entries, searched too), `fsinfo_free_clusters` (FAT32; `null` when unknown) and `fat_copies_differ` (FAT16/32) say how far the FAT can be trusted | `csv`, `json` |
| `burns` | none; NTFS only | one row per disc burn session that left staging files: `session`, `started`, `ended`, `staging_files`, `folder`, `burn_numbers`, `queued_files` (files deleted from a Burn folder during the burn or within 120 s: likely what it wrote, an inference), `queued_detail` (JSON: each one's `name`, `deleted`, `file`, `folder`), `drive_events`, `note` (CLI `burns`; feature `burns`) | `csv`, `json` |
| `clock-changes` | Each row's `basis` (`logged`, `record order`, `before first boot`, `written late`) and the summary's `stretches` are as in the [CLI guide](../user-guide/cli.md#clock-changes) (feature `clock-changes-basis`). `check_times`: up to 200 ISO 8601 times (strings) to judge by the rules `clock_corrected` follows, in the summary's `checked_times`: `time`, `utc`, `verdict` (`corrected`, `after_correction`, `ambiguous`, `inferred`, `slow`, `measured`, `estimated`, `not_known`, `no_wrong_clock_shown`, `not_checked`), `corrected` (or `null`), `estimated` (the time by an offset estimated or measured for its session, or `null`: never a corrected time), `note` (feature `clock-changes-check-times`) | one row per system clock change Windows logged: `logged`, `old_time`, `new_time`, `jump_seconds`, `large`, `wrong_since` and `logged_again` (a clock set back), `already_past_old`, `slow_since`, `stamped_early` and `past_old_by` (a clock set forward over times the log had already written: slow since a boot, feature `clock-changes-slow`; `past_old_by`, a set-back in another log that explains them, feature `clock-changes-past-old-by`), `events_in_window`, `source`, `reason`, `process`, `user`, `log`, `record` (CLI `clock-changes`; feature `clock-changes`) | `csv`, `json` For an inner image, the summary's `guest_clock` (feature `clock-changes-guest-clock`): `offset_seconds`, `guest_shutdown`, `host_modified`, `host_file`, and the times it stands for, `from` and `until`, or `not_offered`, why there are none |
| `explorer` | `clock_corrected` (true: adds `time_corrected`, `clock_note` and `time_estimated` for the times this Windows wrote; NTFS); `path` (hives; default every user's NTUSER.DAT) | one row per entry of Explorer's lists (RecentDocs, RunMRU, typed paths, ...) and Office's File MRU and Place MRU: `hive`, `user`, `list`, `key`, `position`, `value`, `text`, `target`, `key_written`, `opened` (Office's: when the item was last opened, UTC), `note`; for `RecentDocs`, `used_estimate`, `used_not_before`, `used_not_after` (UTC, worked out, never recorded) and `used_basis` (from what) (CLI `explorer`; feature `explorer`; Office's lists and `opened`, feature `explorer-office-mru`) | `csv`, `json` |
| `f2fs-deleted` | `earlier` (true: earlier versions of live files too), `no_hash`; F2FS only | one row per deleted file whose inode copies are left in the node log: `path`, `name`, `kind`, `size`, `state`, `node_id`, `parent_inode`, `copies`, `inode_block`, `modified`, `changed`, `accessed`, `created`, `data` (begins `only zeros` where all that was hashed is zeros), `data_runs`, `data_map`, `runs_complete`, `live_overlap`, `reused_by`, `file_type`, `type_mismatch`, `sha256` (null where the blocks are another's now or since, or part of the file is not known) (CLI `f2fs-deleted`) | `csv`, `json` |
| `nonzero-map` | `live` (true: each row's `live_bytes`, how much of the run lies in the extents of live files (and of folders' own blocks on NTFS, UDF, ext, XFS, FAT and exFAT; a file's blocks count whole, its slack included; APFS and HFS+ folders have no blocks of their own; on a file system whose reader gives no file's place, `live_bytes` stays null and the summary has `live: false` and `live_not_available`), with the summary's `live_bytes`, `not_live_bytes` and `files_not_located`; needs the volume indexed, `409 not_indexed` otherwise; feature `nonzero-live`; `live_bytes` is null without it; with feature `nonzero-not-live-ranges` each row also has `not_live`, the run's parts in no live file as `OFFSET+LENGTH` of the volume joined by `;`, the first 256 of them, and `not_live_ranges`, how many there are; the summary's `not_live_ranges_not_listed` counts those left out); `start`, `min_run` (default 1 MiB), `granularity` (default 4096), `max_runs` (default 1000): numbers, or strings with `0x` for hex (a `granularity` that is not a power of two from 512 to 1 MiB, a `min_run` below it, or a `start` not a multiple of it is `400` at once; a `start` past the volume's end fails the job); any volume, with or without a file system, and **not indexed** is fine (it reads no index; the whole volume is read) | one row per non-zero run of at least `min_run` bytes, joined across shorter zero gaps: `offset`, `length`, `end` (the volume's), `disk_offset`; the summary gives `volume_size`, `volume_disk_offset`, `scanned_from`, `scanned_to`, `runs`, `run_bytes`, `small_runs` and `small_bytes` (shorter runs, not listed), `nonzero_blocks`, `truncated` and `next_offset` (the `start` to go on from), and `bytes_read` (feature `nonzero-bytes-read`: what the scan read from the volume; more than `scanned_to` less `scanned_from` when the run limit ended it, since `scanned_to` is then `next_offset` and the piece that held the run was read whole), and `bytes_not_stored` (feature `nonzero-not-stored`: what was not read because the image never stored it, a VHD, VHDX, qcow2 or VMDK block never written or a hole of a sparse local file; it reads as zeros) (CLI `nonzero-map`; feature `nonzero-map`) | `csv`, `json` |
| `mft-search` | none; any volume, with or without a file system, and no index needed | one row per NTFS MFT record found anywhere on the volume (CLI [`mft-search`](../user-guide/cli.md#mft-search)): `offset`, `disk_offset`, `record_size`, `piece`, `place`, `record`, `sequence`, `state` (`in use`, `not in use`), `kind` (`file`, `dir`, `extension`), `base_record`, `name`, `path`, `path_whole` (true: it reaches the root and begins with `/`; false: it begins with the record that is missing), `path_note`, `other_paths`, `short_name`, `size`, `data` (`in the record`, `in runs`), `clusters`, `runs` (BYTE+LENGTH of the volume, joined by `;`), `streams`, `created` to `accessed`, `fn_created` to `fn_accessed`, `lsn`, `copies`, `by_lsn`, `note`; the volume's own `$MFT` is left out where it opens. The summary has `records`, `in_use`, `not_in_use`, `folders`, `extension_records`, `live_records`, `pieces`, `largest_pieces` (each `piece`, `offset`, `end`, `first_record`, `last_record`, `records`, `in_use`, `record_size`, `place`, `in_runs_of`), `paths_whole`, `paths_not_whole`, `paths_through_pieces`, `formats`, `cluster_size`, `searched_to`, `stopped` (null, or why it ended early), `bytes_read`, `bytes_not_stored`, `unread_bytes`, `unread_places`, `in_unread`, `not_intact`, `not_intact_places`. It reads the whole volume |
| `free-search` | `text`, `hex` (lists; 64 patterns at most), `ignore_case`, `max_bytes`; ext, and with feature `free-search-ntfs-fat-exfat` NTFS, FAT and exFAT | one row per hit in the free space: `offset`, `disk_offset`, `block`, `pattern`, `encoding`, `context` (CLI `free-search`; feature `free-search`) | `csv`, `json` |
| `forte-agent` | none | Forté Agent's news, one row per `account`, subscribed `group`, Agent `folder` and kept `article`: `folder`, `kind`, `group`, `subscribed`, `store`, `articles`, `name`, `address`, `server`, `subject`, `date`, `message_id`, `newsgroups`, `newsreader`, `body`, `from_this_account`, `note` (feature `forte-agent`; a saved password said as saved, never given) |
| `google-drive` | `path` (sync logs or databases; default every user's) | one row per sync log event or database row: `user`, `folder`, `source`, `time`, `event`, `name`, `path`, `doc_id`, `ino`, `mft_entry`, `mft_sequence`, `file_now`, `size`, `modified`, `created`, `checksum`, `shared`, `value`, `state`, `where`, `line`, `note` (CLI `google-drive`; feature `google-drive`) | `csv`, `json` |
| `hashset` | `sets` (required: names of registered sets, never paths), `path` (files or folders; default the volume), `show` (`matches`, `known-bad`, `not-known-good` or `all`), `deleted`, `max_size` | one row per file looked up: `path`, `deleted`, `size`, `md5`, `sha1`, `sha256`, `sha384`, `verdict` (`known-bad`, `known-good`, `conflict`, `md5-only` or empty: a set's rows matched whole, feature `hashset-rows`), `sets`, `note`, `clusters`, `clusters_in_use` (of a deleted file, as the download's `X-Cdexp-Recovery`, null where unknown; feature `deleted-clusters-in-use`); a deleted file whose clusters read as only zeros is matched with no set, its `note` says so, and the summary's `only_zeros` counts them (feature `only-zeros`); the summary counts the files with no hash, for which no match is no answer, by the reason: `not_read`, `cut_short` (their archive ends inside them), `never_read` (partly on sectors that the image's acquisition could not read) and `over_max_size`; with `hashed` they make up `files` (feature `hashset-not-hashed`) (CLI `hashset`; feature `hashset`) | `csv`, `json` |
| `packages` | none | one row per package install, upgrade or removal in dpkg and apt's logs: `source`, `time`, `time_local`, `action`, `package`, `arch`, `version`, `old_version`, `status`, `commandline`, `requested_by`, `note` (CLI `packages`; feature `packages`) | `csv`, `json` |
| `zfs-history` | none; a ZFS dataset's volume (`PART:zfsID`) | one row per record of the pool's history, as `zpool history -il` shows it: `time` (UTC), `txg`, `kind` (`command` or `internal`), `command`, `event`, `detail`, `dataset`, `dataset_id`, `hostname`, `uid`, `zone` (what no column holds is in `detail` as JSON; a call a program made to ZFS has the event `ioctl NAME` and its arguments as JSON in `detail`); the summary counts `records`, `commands`, `internal` and lists `hosts`; records the history ring overwrote are counted in the notes (feature `zfs-history`; CLI `zfs-history`) | `csv`, `json` |
| `crypto-inventory` | none | one row per certificate, private key (its type only), SSH key and SSH algorithm setting: `source`, `kind`, `algorithm`, `size`, `class` (`broken now`, `quantum-vulnerable`, `post-quantum hybrid`, `post-quantum`, `symmetric`, `unknown`), `detail`, `note` (CLI `crypto-inventory`; feature `crypto-inventory`) | `csv`, `json` |
| `containers` | `root` (a list of `ENGINE:PATH`, `ENGINE` one of `docker`, `podman`, `containerd`) | one row per container store, container, pod, image, volume, registry login and leftover of Docker, Podman and containerd: `engine`, `store`, `record`, `id`, `name`, `image`, `image_id`, `state`, `created`, `started`, `finished`, `exit_code`, `command`, `mounts`, `ports`, `network`, `namespaces`, `restart`, `privileged`, `cap_add`, `env_names`, `labels`, `log_path`, `upper_path`, `named_by`, `source`, `note` (CLI `containers`; feature `containers`) | `csv`, `json` |
| `webapps` | none | one row per web application under the roots and aliases Apache and nginx name and the usual web roots, with its version from its own file: `application`, `version`, `folder`, `root`, `named_by`, `marker`, `marker_modified`, `note`; a folder under a root holding no known application is a row with `application` empty (CLI `webapps`) | `csv`, `json` |
| `pcap` | `path` (captures; default every .pcap and .pcapng) | one row per conversation, DNS name, HTTP host or exchange, TLS server name: `file`, `kind`, `first`, `last`, `protocol`, `source`, `source_port`, `destination`, `destination_port`, `packets`, `bytes`, `name`, `detail`, `source_mac`, `destination_mac`, `user_agents`, `http`, `request`, `status` (CLI `pcap`; feature `pcap`) | `csv`, `json` |
| `reiserfs-deleted` | `no_hash`; ReiserFS only | one row per deleted file found in the journal's and leaves' leftovers: `path`, `name`, `kind`, `size`, `object`, `parent_object`, `name_note` (what is uncertain of the name or the folder, whose key may have been given again), `transaction`, `journal_block`, `leaf_block`, `modified`, `changed`, `accessed`, `data` (as `f2fs-deleted`'s), `data_runs`, `data_map`, `runs_complete`, `live_overlap`, `reused_by`, `file_type`, `type_mismatch`, `sha256` (as `f2fs-deleted`'s), `found_in` (CLI `reiserfs-deleted`) | `csv`, `json` |
| `sqlite` | `path` (required: databases), `table` (a list), `state` (a list of `live`, `older copy`, `deleted`) | one row per record: `file`, `table`, `rowid`, `state`, `where`, `values`, `note`; with no row the summary's `no_rows` is `not read`, `left out`, `not found` or `empty` (CLI `sqlite`; feature `sqlite`) | `csv`, `json` |
| `sticky-notes` | `path` (default every user's StickyNotes.snt and plum.sqlite) | one row per note: `path`, `user`, `file_deleted`, `source`, `note_id`, `id_time`, `created`, `modified`, `text`, `rtf`, `note` (CLI `sticky-notes`; feature `sticky-notes`) | `csv`, `json` |
| `xfs-deleted` | `no_hash` (true: do not read free blocks for `file_type` and `blocks_sha256`); XFS only | one row per deleted inode that still holds extents, and per freed directory name whose inode was used again: `inode`, `names`, `deleted`, `modified`, `accessed`, `created`, `blocks`, `size_up_to`, `extents`, `blocks_state` (as `xfs-log`'s, or beginning `not known to be the file's blocks`), `file_type`, `blocks_sha256` (both only where that begins `free now`), `note` (says `only zeros` where all that was hashed is; feature `only-zeros`), `generation` (the file's, as `xfs-log` gives it); a name ending `(a freed entry: perhaps an earlier file with this number)` may be another file's; the summary counts `deleted_inodes`, `free` (`free now`), `used again` (free now, with a later use in the log), `named by another too` (free now, and named by a file that was deleted later), `not compared` (free now, and not compared with those that other deleted files name), `partly free`, `reused`, `named` and `names_only` (CLI `xfs-deleted`; feature `xfs-deleted`) | `csv`, `json` |
| `xfs-log` | `no_hash` (true: do not read the free blocks of files no longer there), `log_volume` (an external log: the label of this disk's volume that holds it, checked by the UUID in its records); XFS only | one row per inode copy, directory block and extent free intent in the log, oldest first, those before the tail too: `lsn`, `state`, `transaction`, `item`, `inode`, `kind`, `mode`, `size`, `links`, `generation`, `modified`, `accessed`, `changed`, `created`, `extents`, `link`, `block`, `directory`, `entries`, `entries_json`, `names` (joined by ` \| `; one ending `(a freed entry: perhaps an earlier file with this number)` or `(a freed entry of a TYPE: ...)` may be another file's; paths are the folders' at the time, and one with `(directory inode N...)` in it has a folder the log does not place), `inode_now`, `blocks_state` (`free now (they may still have been overwritten while free, and the file may have been changed after this copy)` (with `; modified again after this copy: TIME in the freed inode` after it where the log shows that), either `free now` with `; by their own headers, N of M blocks are WHAT of inode I: used again since, or the file's own data made to look so` after it (the hash is given all the same), `free now, but used again later in the log (as metadata: ...)`, `used again later in the log (inode N, generation G)`, or the free space B+tree's `partly free` or `reused`; `; only zeros: ...` after it where all that was hashed is zeros, feature `only-zeros`), `sha256` (only with the first and the third: of what the blocks hold now, which may not be the file's), `extents_from`, `attributes`, `attributes_json` (each attribute's `name`, `size` and `value`: text, or `0x` and hex), `attributes_from` (feature `xfs-log-forks`: B+tree extent lists and attribute forks read); the summary counts `records`, `transactions`, `committed`, `not_committed`, `start_overwritten`, each item type, `inodes_only_in_log` and `clean` (CLI `xfs-log`; feature `xfs-log`) | `csv`, `json` |
| `ext-deleted` | `hash`: false to skip reading the recoverable files for `sha256`; `name`: a glob or a list of them (any case), only inodes one of whose names matches (feature `ext-deleted-names`); `after`, `before`: filter by time; `exclude`: a glob or a list of them, folders to leave out; `uid`: only the inodes of these owners, one number or a list of at most 1,000 (0 to 4294967295; anything else gets `400`); `earlier_files`: false to leave out earlier files of an inode; ext2, ext3 and ext4 only | one row per deleted inode (a mode, and a deletion time or no links), and one per earlier file of its number the journal has a copy of; each row one file, named by `file_key` (`INODE-GENERATION`, `-N` where that alone would not tell files apart, `file_key_note` saying why), with `file_copies` the journal's copies of that file and `journal_copies` those of the number; the summary's `rows`, `files` and `inode_numbers` (feature `ext-deleted-file-key`): `inode`, `kind`, `permissions`, `uid`, `gid`, `size`, `links`, `deleted`, `modified`, `changed`, `accessed`, `created` (RFC 3339, UTC, nanoseconds), `inode_in_use`, `extents_zeroed`, `inline_data`, then what the journal holds: `names` (in journal order; the likely one at deletion marked), `likely_name`, `earlier_name`, `earlier_name_seen`, `earlier_name_basis` (the inode's earlier file's name where every name heard is older than this file: `live-before-reuse` or `latest-deleted-entry-before-reuse`), `parent_dir`, `journal_copies`, `earlier_size`, `earlier_extents`, `earlier_from`, `recovery` (begins `recoverable` when the earlier extents' blocks are all free now; `overwritten` when the journal shows another file had them since; `free now, but used again later in the journal (as metadata: ...)` when it shows only that; `an older state of the file` when its last list of blocks is lost; `only zeros` when all of its data reads as zeros), `data_runs` (volume byte `OFFSET+LENGTH`), `file_type`, `type_mismatch`, `sha256`; the summary's `deleted`, `with_journal_copy` and `transactions`. ext4 zeroes a deleted file's extents, the journal keeps only its last transactions, and free blocks may have been reused. `modified` is the file's own time from before the deletion, or null where that is not known, and `modified_from` says where it is from when not the inode | `csv`, `json` |
| `ext-journal` | none; ext3 and ext4 only | one row per block a journal transaction logged: `sequence`, `committed`, `state` (`intact` or not; `in the log` when it would be replayed on the next mount), `journal_block`, `block`, `block_type` (superblock, group descriptors, bitmaps, inode table, directory, extent tree block, xattr block, other, or `revoked`), `group`, `inodes`, `changes` (inode fields and extents that differ between the copy and the volume now; `changes_json` gives each copy's `generation` too), `entries` (directory entries, with the deleted ones in rec_len slack); the summary's `transactions`, `intact` and counts by type | `csv`, `json` |
| `index-slack` | `path`, `all`: bool; ReFS: `old_pages`: bool, `extract`: absolute folder | entries | `csv`, `json`, `bodyfile` |
| `timeline` | `deleted`: bool (default true; `--no-deleted`) | bodyfile lines | `bodyfile` |
| `collect` | `targets`: list (`-t`), `deleted`, `streams` (default true), `dry_run`, `output`: absolute folder (required unless `dry_run`) | files (dry run) | `txt` |
| `diff` | `other_disk` (required), `other_volume` (required): this volume is A, the other B; `only`: list of `added`, `removed`, `modified`, `moved`, `deleted`, `undetermined` (with `hash`: a file partly on sectors the acquisition could not read, so whether it is the same cannot be told); `root_a`, `root_b`; `under`; `exclude`: list; `deleted`, `hash`: bool; `hash_changed`: bool (feature `diff-hash-changed`; not with `hash`, 400): read only the files whose entries differ already, with the same size, and moved ones, inside images too with `into_images`; a changed image that is compared inside is itself not read (its `hash` says so, and says whether its largest file system was compared inside or not even that). A file whose contents alone changed is not found, and no move is matched by contents; `hash_max_size`: with `hash` or `hash_changed`, files larger than this many bytes are not read (a whole number, at least 1; feature `diff-hash-max-size`), and their `hash` says `not hashed: larger than N bytes (--hash-max-size)`; `expect_builds`: `{"a": ID, "b": ID}` (feature `expect-builds`), the `index_build` of this volume and of the other one, as named in the request whatever `older_first` does: the job looks whether these are the indexes there now before it reads anything of the volumes, and ends with `error_code` `index_changed` when one is not; until it ends, neither can be replaced (a build waits for it). With it and `hash`, no file is read further than one byte past its size in the index, a file without a size being one of 0 (feature `diff-held-sizes`): one that goes on has no digest (the same inside images, by the sizes in the index made of each; this limits a file's contents, not what is fetched for them: a small file costs a whole page, and a member of an archive can need any number of stored bytes, its own or those before it, whatever its size says. So a client that must not read more than was allowed has to ask where a side's volume is an archive, `fs_type` `archive`, and to go by `hash_estimate`'s `fetch` where pages count), and its `hash` says `more than its size in the index on side A` (or `B`, or `on both sides`). Anything else than two such texts is refused (400); `hash_estimate`: bool (feature `diff-hash-estimate`): read no file's contents and compare nothing, and give instead, for each maximum size, what a run with `hash` and these same options would read ([its columns](../user-guide/cli.md#what-a-hashed-diff-would-read): `where`, `max_size` (null: no limit), `files_a`, `bytes_a`, `files_b`, `bytes_b`, `possible_files`, `possible_bytes`, `fetch_a`, `fetch_b`, `fetch_both`, `fetch_unknown_files`, `fetch_unknown_bytes`; the `fetch` ones null where no source is remote); its summary has `estimate` true and those counts for `hash_max_size` (or no limit): `max_size`, `files`, `bytes`, `possible_files`, `possible_bytes`, `fetch_bytes`, `fetch_unknown_files`, `fetch_unknown_bytes`, `fetch_pages_kept` (feature `diff-estimate-kept`: true where the cache keeps what is fetched from every remote source, so that a page is fetched once; false where it does not, and a run can then fetch more than `fetch_bytes`: a source with no strong version marker, one larger than any cloud's disk, a cache whose disk refused a page; null where no source is remote), with `images_if_changed` (images of one size and times on both sides, looked inside only if their contents differ) and `inside_images`; `fetch_limit`: a whole number of bytes, 0 or more (feature `diff-fetch-limit`; null or absent: no limit): the job asks the remote sources for no more than this. Every request for bytes of a disk that the job makes is counted before it is made, by the length it asks for, each try of it: contents, metadata, read-ahead, pages the cache could not keep. The one that would go over is not made: the job's `status` is `error`, its `error_code` is `fetch_limit`, and rows found before are kept as those of a cancelled analysis are (`partial_rows`; the summary has `fetch_limit: true`). **The comparison is then not whole.** Not counted: the lists of a disk's used ranges, and a page that another job is fetching at that moment, which this one waits for; `label_a`, `label_b` (the summary's `a` and `b`); `noise`: `include` (the default), `exclude` or `only`; `folder_depth`: 1 to 64 (default 3); `into_images`: bool (compare inside changed disk images, rows `IMAGE#PATH`, the summary's `inside_images`); `older_first`: bool (swap the sides when the other volume is the earlier), or `"likely"` (also when only `likely_older`, an inference, says so; the summary's `swapped_on` names it) | changes (`from`: a move's old path; the summary's `index_builds` (feature `index-build`, an estimate's too): the `index_build` of the two indexes that were read, `a` and `b` as in the summary, so swapped when `older_first` swapped the sides; the summary's `sides_order`: `older` (`A`, `B` or null), `basis` and `swapped`; `records_reused`: record numbers another file or folder took up, not taken for moves; the summary's `by_folder` lists the folders with the most changes, at most 100, each `folder` (cut to `folder_depth` levels below the root compared), `total`, a count per kind of change, and `noise`; with `hash`, `hash`: `same`, `differs`, `not hashed: sizes differ`, `unreadable on side A`/`B`/`both sides`, `cut short on side A`/`B`/`both sides` (a file whose archive ends inside it: its contents are not compared), or null for rows that are not a pair of files; the summary's `hash` counts them) | `txt`, `json` |
| `pageranges` | — | ranges | `txt` |
| `check-disk` (disk-level, like `pageranges`) | `extract`: absolute folder, `extract_all`: bool | regions | `txt`, `json` |
| `carve` (the disk, or a volume) | `out`: absolute folder (required; the carved files and `cdexp-manifest.csv` go in it), `types`: PhotoRec file type names, comma-separated, `free_only`: bool (a volume's free space only: ext, NTFS, FAT and exFAT), `output_identity` (feature `carve-output-identity`): as export's, the folder must exist and be that object, checked before any work and again after PhotoRec ends (`409 output_changed`), the carved files created and the manifest appended and hashed through it; the rows' `output` is then the names below it, and the job's `output_identity` and `output_path_names_it` say what an export's do. PhotoRec works in a private staging folder in cdexp's cache, never in `out`; each carved file is hashed there and copied into `out`, checked against that hash. Free space must be known and enough for the input copy and 1 GiB, and PhotoRec is stopped under 1 GiB free; a cancel stops it. PhotoRec is `CDEXP_PHOTOREC` or the one on the PATH, never named in the request | carved files, each with its runs on the disk | `csv`, `json` |
| `check-image` (disk-level; EnCase, AFF and AFF4 images, and DMGs: feature `check-image-dmg`, whose summary has `partition checksums`, `master checksum`, `data fork checksum` and `verified`, and which takes no `sample`) | `sample` (percent, above 0 to 100: as `--sample`), `seed` (a whole number, as `--seed`), `resume` (boolean); `seed` and `resume` need `sample`, else `400 bad_request` | findings (damaged chunks, unread sectors, a hash that differs, repaired tables), each damaged range with `files` (per volume it falls in, the files whose data is there; "not indexed" for a volume without an index); the summary has the computed `md5` and `sha1`, `md5 check` and `sha1 check` (`matches`, `DIFFERS (stored ...)` or `not stored in the image`) and `verified`. With `sample`: not a verification; the summary has `result` (begins `A SAMPLE, NOT A VERIFICATION`), `chunks checked`, `chunks in the image`, `chunks with a checksum of their own`, `seed`, `damage found`, `verified` (always false), and no computed hash. A cancelled sample continues with `resume` | `txt`, `json` |
| `check-archive` | `path`: an archive file inside the volume, on any volume (without it, archive volumes only) | members | `txt`, `json`, `csv` |

A result with no row: `summary.no_rows` is `not read`, `left out`, `not found` or `empty`, and the first note starts
`0 rows:` with the reasons (the kinds that do so, and what each word means: "0 rows, and why" in the command-line
reference's output conventions). A result with rows has no `no_rows`. A run that was ended early (`source_failures.stopped`) before it
found a row has `not read`, never another word, and its first note is the one that begins with `INCOMPLETE:`.

Invalid options, or a kind run on a volume it does not apply to (for example `mlog` on NTFS): `400 bad_request` with the CLI's own message. A failure while running (for example
a volume without a change journal) ends the job with `status` `error` and the CLI's message.
A disk-level kind (`check-disk`, `check-image`) asked of a volume: `404 no_route`. `check-image` on a disk that
is none of the images it checks ends the job with `status` `error` (`check-image checks EnCase (E01), AFF and AFF4 images,
and DMGs; this source is not one`). An image that does not verify is still a `done` job: its summary says `"verified": false` (the
CLI exits with status 1 instead).

### GET /api/jobs/{id}/result

Query: `offset` (default 0), `limit` (default 500, at most 5000); `400 bad_request` if either is not an integer. Response `200`:

```json
{"analysis": "journal", "total": 234209, "offset": 0,
 "columns": [{"key": "usn", "label": "USN"}, ...],
 "rows": [{"usn": 2976640, "time": "...", ...}],
 "summary": {"coverage": {...}, "notes": ["..."], "text": "..."},
 "formats": ["csv", "json", "bodyfile"]}
```

`summary` holds what the CLI prints besides the rows: coverage per check, copy windows, counts, and
for `journal --summary` the summary itself. Errors: `404 no_job`, `409 not_ready` (still running,
or failed).

`log_damage` (feature `logfile-damage-fields`), in the summary of `logfile`, of `check-times` where its `logfile` check ran and of
`recycle-bin` where it read the `$LogFile`: null where the log was read whole, else what was not read of it. A note says the same in words.

| Field | Type | Meaning |
|---|---|---|
| `unread_bytes` | number or null | Bytes of the log that cannot be read |
| `broken_pages` | number or null | Damaged log pages: their records are missing |
| `loose_pages` | number or null | Log pages with no record in them that belong to nothing found |
| `skipped_bytes` | number or null | Bytes with older records that were not read, as the log is larger than cdexp reads |
| `newest_missing` | boolean | Records later than the newest one found can be missing |
| `not_read` | boolean | Nothing of the log was read: the numbers are then null |

With `history` or `also`, the numbers are those of all the copies together, and the two booleans are of the volume as it is now.

### POST /api/jobs/{id}/result-ticket

Body `{"format": "csv"}`. Response `201` `{"ticket": "...", "expires_in": 60}`, valid for 60 s, once. Then
`GET /api/jobs/{id}/result/download?ticket=...` returns the file as an attachment
(`{analysis}-{disk}-{volume}.{ext}`), identical to the CLI's output with the same options. It is sent
like a file download: no `Content-Length`, and an error after the first bytes resets the connection.
Errors: `400 bad_format`, `401 bad_ticket`.
With a case open, the download's line in the examination record has `sent`: the `sha256` and `size` of the bytes
sent, and `complete` (false when the download was cut short, and when `view` gave what there is of a file that is cut
short itself), and `damage_passed` where a Btrfs file was read past damage, in words, found in the whole of what was sent. So does
every other download (`download`, `raw`;
feature `download-hashes`), and `cdexp case report` lists them. `sent` is the server's own; the line's `query` is
what the client asked, values it chose included.

### GET /api/jobs/{id}/result/provenance

`?format=csv` (feature `result-provenance`). What `NAME.provenance.json` holds for a result saved in that format,
as the CLI writes beside an `--output` file: `output` (the download's file name), `analysis`, `format`,
`read_from` (each volume the analysis read: `disk`, `volume`, `fs_type`), `job` (`id`, `started`, `finished`,
`status`, `rows`, `partial`), `written_at`, `size` and `sha256` (of the result rendered again from what is stored:
the same bytes a download of it gives), and `build` (as `GET /api/info`'s). The GUI saves it beside each result it
saves. Errors: `400 bad_request` (a format the result does not have), `409 not_ready`.

### GET /api/collect-targets

Response `200`: `[{"name": "windows", "description": "...", "patterns": [...], "default_for": ["ntfs"]}]`.

### Azure

These run `az`, as the CLI does, with the signed-in account.

- `GET /api/azure/subscriptions`: `[{"id", "name", "isDefault"}]`.
- `GET /api/azure/resources?subscription=ID`: `[{"kind": "disk"|"snapshot", "id", "name", "resourceGroup",
  "location", "osType", "sizeGb", "state", "vm", "source", "warning"}]`.
- `GET /api/azure/opened`: `{"NAME": {"snapshot", "created_by_cdexp", "expires"}}`.
- `POST /api/azure/open` `{"target", "name", "snapshot": bool, "duration": "4h", "subscription"}`: a job
  (kind `azure`). `snapshot` must be `true` when the target is a disk (that writes to the subscription:
  an incremental snapshot).
- `POST /api/azure/opened/{name}/renew` `{"duration"}`: `{"expires"}`.
- `POST /api/azure/opened/{name}/preserve` `{"to": "ACCOUNT/CONTAINER[/BLOB]", "create_container", "sha256",
  "compare", "resume": bool, "legal_hold": TAG, "retention_days": 1-146000}` (`azure preserve`): `202 {"job"}`,
  kind `azure`; the finished job carries `custody`, the path of the chain-of-custody record. `404 not_found`
  (no such saved disk), `400 bad_request` (a destination, tag or period that is not valid).
- `POST /api/azure/opened/{name}/close` `{"delete_snapshot": bool}`: `{"closed": name}`. Deleting a
  snapshot Cloud Disk Explorer did not create is refused (`409 not_ours`); `404 not_found` if the name was not
  opened with `azure open`.

Errors: `502 azure` with the `az` message, `400 bad_request`.

### AWS

These use boto3 with the AWS CLI's credential chain, as the CLI does. `profile` and `region` are
optional everywhere (empty: `$AWS_PROFILE` or the default chain, and the profile's region); when given,
each must be 1-64 characters of letters, digits, `_`, `.`, `@`, `+` or `-` (`400 bad_request`).

- `GET /api/aws/profiles`: `{"profiles": [...], "default": "$AWS_PROFILE or null"}` (the profiles in this
  machine's AWS configuration; an empty list when boto3 is not installed).
- `GET /api/aws/identity?profile=&region=`: `{"account", "arn", "profile", "region"}`.
- `GET /api/aws/resources?profile=&region=`: `{"region", "resources": [{"kind": "volume"|"snapshot", "id",
  "name" (Name tag), "sizeGb", "state", "encrypted", "kms_key", "warning", "instance", "instance_name", ...}]}`; volumes add
  `zone`, snapshots `volume`, `started`, `description`, `created_by_cdexp`, `shared`, `owner`. `kms_key` is the ARN AWS
  gives, or null. `warning` is null unless `encrypted`: a sentence that says EBS decrypts at rest if the sign-in may use
  the key (not known from the listing), that a shared snapshot's key has to be shared too, and that BitLocker or LUKS
  inside the guest is separate and not listed.
- `GET /api/aws/opened`: `{"NAME": {"snapshot", "region", "profile", "created_by_cdexp"}}`.
- `POST /api/aws/open` `{"target", "name", "snapshot": bool, "region", "profile"}`: `202 {"job": Job}`
  (kind `aws`). `target` is a snapshot or volume ID or Name tag; `snapshot` must be `true` for a volume
  (that writes to the account: a snapshot tagged `CreatedBy=CloudDiskExplorer`), else the job fails with
  the CLI's message. `400 bad_request` without a target, `400 bad_name`, `409 name_taken` when the name
  is already saved.
- `POST /api/aws/opened/{name}/preserve` `{"to_region": REGION, "kms_key": KEY, "lock_days": 1-36500, "sha256",
  "compare", "resume": bool}`, all optional (`aws preserve`): `202 {"job"}`, kind `aws`; the finished job
  carries `custody`, the path of the chain-of-custody record. `to_region` must look like `eu-central-1`,
  `kms_key` a KMS key ID, ARN or alias, `lock_days` an integer (`400 bad_request` otherwise); `404 not_found`
  for a name not opened with `aws open`. A check that fails, an existing copy without `resume`, or `resume`
  without `compare` (only reading both sides shows an earlier run's copy is the source's) fails the job with
  the CLI's message.
- `POST /api/aws/opened/{name}/close` `{"delete_snapshot": bool}`: `{"closed": name}`. `404 not_found`
  for a name not opened with `aws open`; deleting a snapshot Cloud Disk Explorer did not create is
  refused (`409 not_ours`).

Errors: `502 aws` with the AWS message, `400 bad_request`. `POST /api/disks` also accepts
`ebs://SNAPSHOT?region=R&profile=P` as `url`.

### Google Cloud

These run `gcloud`, as the CLI does. `project` defaults to gcloud's; `project` and `zone`, when given,
must look like `contoso-ir-prod` and `europe-west1-b` (a lower-case letter, then 1-62 lower-case letters,
digits or `-`; `400 bad_request`).

- `GET /api/gcp/projects`: `{"projects": [{"id", "name", "number"}], "default"}`.
- `GET /api/gcp/resources?project=ID`: `{"project", "resources": [{"kind": "disk"|"snapshot", "name", "zone",
  "sizeGb", "state", "instance", "source", "encrypted", "customer_key", "kms_key",
  "source_customer_key", "warning", "created_by_cdexp"}]}`; snapshots also have `id`,
  `sourceZone` and `created`. `encrypted` is `true` for a customer's own key, and `customer_key` its kind:
  `"managed"` (CMEK, with the Cloud KMS key's name in `kms_key`), `"supplied"` (CSEK), `"unknown"`, or null;
  `source_customer_key` is the same for a snapshot's source disk. `warning` is a sentence on what reading it takes, or
  null. Reader disks are left out. `400 bad_request` when no project is given and
  gcloud has no default.
- `GET /api/gcp/opened`: `{"NAME": {"project", "zone", "snapshot", "vm", "disk", "created_by_cdexp", "started"}}`.
- `POST /api/gcp/open` `{"target", "name", "snapshot": bool, "project", "zone", "hours", "spot": bool,
  "new_reader": bool}`: `202 {"job": Job}` (kind `gcp`) that creates the reader (or attaches the disk to a
  running one) and waits until it serves. `target` is a snapshot or disk name (a lower-case letter, then
  up to 62 lower-case letters, digits or `-`; else `400 bad_request`); `snapshot` must be `true` for a
  disk; `hours` a number (`400 bad_request` otherwise; 0.17-168, checked by the job, default 8);
  `400 bad_name`, `409 name_taken` as for AWS. `opened` entries add `expires` (Unix time when Google
  deletes the reader VM), `device` (`evidence`, `evidence-2`, ...) and `spot`, and `closing` (`true`) once a close
  has begun to delete the reader: still there, that close is running, failed or was stopped (close it again).
- `GET /api/gcp/leftovers?project=ID`: `[{"name", "zone", "sizeGb", "created", "made_here", "why"}]`, reader disks that
  no VM uses: left when Google deleted their reader at its time limit. `made_here`: Google's number of it is the one
  kept when this computer made it; else `why` says what is not shown (labels alone prove nothing).
- `POST /api/gcp/cleanup` `{"project"}`: deletes those with `made_here`, forgets the names that read them, and deletes the
  IAP firewall rule when no reader is left (`gcp cleanup --yes`); `200 {"deleted": [disk names]}`.
  `409 gcp_busy` when another open, close or cleanup in the project, in this GUI or another cdexp process, is
  still running after 20 seconds: nothing was deleted; ask again.
- `POST /api/gcp/opened/{name}/preserve` `{"to_project": PROJECT, "snapshot_name": NAME, "storage_location":
  LOCATION, "sha256", "compare", "resume": bool}` (`gcp preserve`): `202 {"job"}`, kind `gcp`; the finished
  job carries `custody`, the path of the chain-of-custody record. `to_project` is required and must be a
  project ID; `snapshot_name` must be a lower-case letter, then up to 62 lower-case letters, digits or `-`;
  `storage_location` a region or multi-region such as `us` (`400 bad_request` otherwise); `404 not_found`
  for a name not opened with `gcp open`. A check that fails, an existing snapshot of that name without
  `resume`, or `resume` without `compare` (its provenance is gone) fails the job with the CLI's message.
- `POST /api/gcp/opened/{name}/close` `{"delete_snapshot": bool}`: `202 {"job": Job}` (kind `gcp`): deletes
  the reader VM and its disk, or only detaches and deletes this disk when the reader serves other names.
  `404 not_found` for a name not opened with `gcp open`; deleting a snapshot Cloud Disk Explorer did not
  create is refused (`409 not_ours`).

Opens, closes and cleanups in one project take turns, across processes: a job that waits says so in its
`message`, and fails after 30 minutes with no reader changed.

Errors: `502 gcp` with the gcloud message, `400 bad_request`. `POST /api/disks` refuses `gcp://`
sources: they are made by `gcp open`, which holds the reader's token.

### The Explorer tree: where each disk lives

`GET /api/disks` gives each disk a `placement`, which the Explorer tree groups by:

```json
{"name": "web01", "description": "...", "placement": {
  "cloud": "azure", "tenant_id": "...", "tenant_name": "Contoso", "subscription_id": "...",
  "subscription_name": "Production", "resource_group": "rg-webfarm",
  "kind": "snapshot", "resource_name": "web01-osdisk-snap", "resource_id": "/subscriptions/.../snapshots/...",
  "source_disk": "web01-osdisk", "vm": "web01"}}
```

| `cloud` | `kind` | Fields | Tree position |
|---|---|---|---|
| `azure` | `snapshot`, `disk` | tenant, subscription, `resource_group`, `resource_name`, `resource_id`, `vm` (disk's VM, or the snapshot's source disk's VM when known), `source_disk` | Azure → tenant → subscription → resource group → Virtual machines → VM (or Disks and snapshots) |
| `azure` | `blob` | tenant, subscription and `resource_group` when known (`null` until located), `storage_account`, `container`, `blob` | … → resource group → Storage accounts → account → container → blob |
| `gcp` | `snapshot` | `project`, `zone`, `resource_name` (snapshot), `instance` (VM of the source disk), `source_disk` | Google Cloud → project → zone → VM instances → VM (or Disks and snapshots) |
| `aws` | `snapshot` | `account`, `region`, `resource_id` (snapshot ID), `resource_name` (Name tag), `instance`, `instance_name`, `volume` | AWS → account → region → Instances → instance (or Volumes and snapshots) |
| `unplaced` | — | `host` | Unplaced SAS URLs (an Azure SAS URL that names no snapshot: a managed disk's or snapshot's, or a blob URL not yet located) |
| `web` | — | `host` | Web URLs (any other HTTP(S) server, for example a distribution's ISO) |
| `local` | — | `path` | Local images |

Placements are saved in `~/.config/clouddiskexplorer/placements.json` when a disk is opened through
Azure, AWS or Google Cloud, and worked out from the source otherwise: from the URL for blob SAS URLs,
from the snapshot ID and region for an `ebs://` source (`account` `null`), from the project and zone
for a `gcp://` source. Any of the tenant and subscription names may be
`null` when `az` is not signed in; the tree then shows the GUIDs.

- `POST /api/disks/{disk}/locate` (no body): find a blob URL's subscription and resource group
  through `az` (`cdexp locate NAME`). Response `200`: the new `placement`.
- `POST /api/disks/{disk}/place` `{"resource_id": "/subscriptions/.../snapshots/NAME"}`: say which
  snapshot or disk an unplaced SAS URL is (`cdexp place NAME RESOURCE_ID`). Response `200`: the
  `placement`.

Browsing what the signed-in account can see (each is the CLI's `azure ...` listing):

| Request | CLI | Response |
|---|---|---|
| `GET /api/azure/tenants` | `azure tenants` | `[{"id", "name", "domain", "subscriptions": [{"id", "name", "isDefault"}]}]` |
| `GET /api/azure/resources?subscription=ID` | `azure disks --subscription ID` | as before; disks carry `vm`, snapshots `source` (the source disk's name) |
| `GET /api/azure/storage-accounts?subscription=ID` | `azure blobs --subscription ID` | `[{"name", "resourceGroup", "id", "kind"}]` |
| `GET /api/azure/containers?subscription=ID&account=NAME` | `azure blobs ACCOUNT` | `["name", ...]` (needs a Storage Blob Data role) |
| `GET /api/azure/blobs?subscription=ID&account=NAME&container=NAME` | `azure blobs ACCOUNT/CONTAINER` | `[{"name", "size", "type"}]`: page blobs and disk images (`.vhd`, `.vhdx`, `.img`, `.raw`, `.dd`, `.bin`, `.iso`, `.udf`, `.dmg`, `.mdf`, `.mds`, `.cue`), at most 5000 |

A storage account's **secondary** access key, held in memory for the session where the sign-in has
no blob data role (`--secondary-key`, `--secondary-key-file`):

- `POST /api/azure/storage-key` `{"subscription", "account", "fetch": true}` (key2 fetched with the
  sign-in) or `{"subscription", "account", "key": "..."}` (accepted only once confirmed to be key2).
  Response `200` `{"account", "key": "secondary (key2), verified", "held": "in memory for this session"}`;
  the key is never sent back. `422 bad_key`: the primary key or another key; `502 bad_key`: the key could not
  be confirmed (Azure's message, scrubbed).
- `GET /api/azure/storage-keys`: the accounts whose key is held (names only).
- `DELETE /api/azure/storage-key/{account}`: forget it; `{"forgotten": ACCOUNT}`.

While a key is held, `containers`, `blobs`, blob `open` and `renew` for that account use it.

`POST /api/azure/open` also takes a blob as `target`: `"ACCOUNT/CONTAINER/BLOB"` (with `subscription`).
It grants a read-only user-delegation SAS (at most 7 days; needs Storage Blob Delegator, or a data
role) instead of a snapshot SAS. As for snapshots, the CLI is `cdexp azure open ACCOUNT/CONTAINER/BLOB`.

### Other additions

- `GET .../find` takes `with`: a comma-separated list of `find --with` filters (`ea`, `mac-dataless`, `mac-hidden`, `metacopy`, `object-id`,
  `odd-short-name`, `recalled`, `short-name`, `truncated-times`, `txf`, `unusual-ea`); `pattern` defaults to `*`
  when `with` is given.
- `POST .../download-ticket` takes `variant`: `slack` (`cat --slack`), `record-slack`
  (`cat --record-slack`), `raw` (`cat --raw`), `dir-data` (a directory's hidden `$DATA`: `cat 'DIR::$DATA'`) or
  `before-recall` (a deduplicated file before it was last written to: `cat --before-recall`), or `ea` (one NTFS
  extended attribute's whole value, named in `stream`, as `cat --ea NAME`; an entry's `ea_values` show only the
  first 4 KiB; feature `download-ea`).
- `POST .../export` takes `streams` (default `true`; `false` is `cp --no-streams`).
- `POST .../unlock` takes `header`: `LABEL:PATH` of a detached LUKS header on another volume
  (`unlock --header`), with `passphrase`, `keyfile_base64` or `keyvault`.

## Static files

`GET` and `HEAD` on any path outside `/api` serve the built frontend from `cdexp/gui/static/`
without a token (the Host check still applies).

| Request | Response |
|---|---|
| `/` | `index.html` |
| A file under `static/` | That file. Paths that resolve outside `static/` are not served. |
| Anything else | `index.html` (single-page app) |
| `index.html` missing | `503`, `text/plain`: `cdexp gui: the frontend is not built (see frontend/README.md)` |

Static responses have `Content-Security-Policy:
default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;
font-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`.
(`'unsafe-inline'` for styles is needed by Fluent UI, which injects `<style>` elements.) Files under
`/assets/` have `Cache-Control: public, max-age=31536000, immutable`; everything else `no-store`.
Text, `.js`, `.json` and `.svg` responses have `charset=utf-8`.

## Error code index

| Code | Status | Meaning |
|---|---|---|
| `bad_host` | 421 | `Host` header is not `127.0.0.1:PORT` or `localhost:PORT` |
| `method` | 405 | `OPTIONS`, `PUT`, `PATCH`, or a non-`GET`/`HEAD` request for a static path |
| `bad_token` | 401 | Missing or wrong `X-Cdexp-Token` |
| `no_route` | 404 | No such API endpoint |
| `known_bad` | 409 | The file matched a known-bad hash set; confirm to download it (`confirm_known_bad`) |
| `too_large` | 413 | Body over 1 MiB |
| `bad_content_type` | 415 | Body is not `application/json` |
| `bad_json` | 400 | Body is not a JSON object |
| `bad_request` | 400 | A request this endpoint cannot accept: a bad `Content-Length`, an invalid body or query parameter (unlock, analysis options, cloud parameters, `variant`, `with`, ...) |
| `busy` | 409 | `rebuild` while an analysis of the volume is running |
| `bad_header` | 400 | Unlock: no LUKS header at `header` |
| `bad_name` | 400 | Invalid disk name |
| `bad_url` | 400 | Invalid disk URL or path |
| `no_disk` | 404 | Unknown disk |
| `open_failed` | 502 | The disk could not be opened |
| `source_unreachable` | 503 | The disk's source did not answer or answered a server error: try again (`retry: true`) |
| `read_failed` | 502 | Reading the disk layout (any disk or volume endpoint) or the first chunk of a download failed |
| `never_read` | 409 | A bookmark's `hash` of a file that lies partly on sectors the image's acquisition could not read: asked again, it is the same |
| `source_waiting` | 503 | Another read of the disk is waiting out an outage of its source, and this request would queue behind it: try again (`retry: true`; `source_waiting` says what it waits for) |
| `no_volume` | 404 | Unknown volume label |
| `index_changed` | 409 | `find` with an `index_build` that is not the index's any more: begin at the first page |
| `not_indexed` | 409 | The volume has no index (`job`: running build ID or `null`) |
| `not_found` | 404 | No such entry |
| `bad_ref` | 400 | `ref` is not an integer |
| `bad_pattern` | 400 | Empty search pattern |
| `is_directory` | 400 | A directory where a file is needed |
| `no_stream` | 404 | No such alternate data stream |
| `bad_ticket` | 401 | Download ticket invalid, expired, used, or for another volume |
| `locked` | 423 | Encrypted volume without a saved key (any volume endpoint except `unlock`), or whose saved key no longer unlocks it (`download`) |
| `image_locked` | 423 | An encrypted Apple disk image with no saved password (`GET /api/disks/{disk}` and every endpoint that opens the disk); `unlock` names the CLI command |
| `wrong_method` | 400 | The unlock key field does not suit the volume's encryption |
| `no_snapshot` | 400 | Key Vault unlock without a snapshot, and none recorded by `cdexp azure open` |
| `not_encrypted` | 409 | Unlock on a volume that is not BitLocker or LUKS; `unlock-image` on a disk that is not an encrypted Apple disk image |
| `bad_key` | 422, 502 | The key did not unlock the volume, nothing saved (422); a storage account key that is not the secondary (422) or could not be confirmed (502) |
| `no_vault` | 422 | Key Vault unlock: no ADE settings on the snapshot and no vault found through the VM |
| `keyvault_failed` | 422, 502 | Key Vault unlock failed: a KEK (422); `az` error or unreadable secret (502) |
| `rate_limited` | 429 | Too many failed unlock attempts for the volume, or for the disk's image password (`retry_after`: seconds) |
| `unsupported` | 422 | `unlock-image`: the image's header is refused (a cipher or key wrapping not seen yet, or too much key-derivation work) |
| `bad_paths` | 400 | Invalid export `paths` |
| `bad_output` | 400 | Invalid export `output` |
| `no_job` | 404 | Unknown job ID |
| `analysis_failed` | — | In an analysis job's `message`: the CLI's own error (bad option values, no change journal, ...) |
| `not_ready` | 409 | Results asked for a job that is running, failed, or is not an analysis |
| `bad_format` | 400 | A result format the analysis does not offer |
| `azure` | 502 | An `az` call failed (its message, scrubbed) |
| `aws` | 502 | An AWS call failed (its message, scrubbed) |
| `gcp` | 502 | A `gcloud` call failed (its message, scrubbed) |
| `gcp_busy` | 409 | `POST /api/gcp/cleanup`: another open, close or cleanup of readers in the project is still running |
| `name_taken` | 409 | `azure open`, `aws open` or `gcp open` with a name that is already saved |
| `not_ours` | 409 | Close with `delete_snapshot` for a snapshot Cloud Disk Explorer did not create |
| `internal` | 500 | Unexpected server error |

Job-level errors (`no_filesystem`, and `locked` when a saved key fails during a build or export)
appear only in the job's `message`, not as HTTP responses.

## Example session

```sh
cdexp gui --no-browser --port 8799
# cdexp gui running at http://127.0.0.1:8799/#token=TOKEN

T=TOKEN
B=http://127.0.0.1:8799/api
H=(-H "X-Cdexp-Token: $T")

curl -s "${H[@]}" $B/disks
curl -s "${H[@]}" $B/disks/web01
curl -s "${H[@]}" "$B/disks/web01?refresh=1"                  # after `cdexp azure renew web01`
curl -s "${H[@]}" -H 'Content-Type: application/json' -X POST $B/disks/web01/volumes/1/unlock -d '{"keyvault": true}'
curl -s "${H[@]}" -H 'Content-Type: application/json' -d '{}' -X POST $B/disks/web01/volumes/1/index
curl -s "${H[@]}" $B/jobs
curl -s "${H[@]}" "$B/disks/web01/volumes/1/ls?path=/Users&deleted=0"
curl -s "${H[@]}" "$B/disks/web01/volumes/1/find?pattern=*.evtx" -D - -o /dev/null | grep -i truncated
curl -s "${H[@]}" "$B/disks/web01/volumes/1/download?path=/Windows/System32/drivers/etc/hosts" -o hosts
curl -s "${H[@]}" -H 'Content-Type: application/json' -X POST $B/disks/web01/volumes/1/export \
     -d '{"paths": ["/Windows/System32/winevt/Logs"], "output": "/cases/42/evtx"}'
```

Avoid putting the token in a command line on a shared machine: other users can read process
arguments. Read it from a file or the environment instead.
