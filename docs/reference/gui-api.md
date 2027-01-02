# GUI HTTP API reference

`cdexp gui` runs a local web server. It serves a JSON API under `/api`, and the graphical interface at every other path.
This reference is for people who write scripts or programs that use the API.

**The API can change between versions.** It has no version guarantee yet. To find out what a server can do, read
`features` from [`GET /api/info`](#get-apiinfo).

## Connecting

| Item | Value |
|---|---|
| Address | `http://127.0.0.1:PORT`. The server accepts connections from this computer only. `PORT` is `--port`, or a free port. |
| Protocol | HTTP/1.1. A connection can carry more than one request (see [Connections](#connections)). An HTTP/1.0 client gets one answer, in HTTP/1.0. |
| Token | `cdexp gui --no-browser` prints it in the address: `http://127.0.0.1:PORT/#token=TOKEN`. A new token is made each time the server starts. |

## Connections

After the answer to a request that has the session token, the connection stays open for your next request (feature `keep-alive`).
A program that makes many requests must use this: each closed connection keeps a port of the computer in use for some time.

- The server closes a connection that waits for 30 seconds. It can close a waiting connection before that, if it needs the place for
  another one. If a `GET` fails on a connection that was open, send it again on a new one. **Do not send a `POST` or `DELETE`
  again**: the server can have done it.
- The answer has `Connection: close` when it is the last one. This is so for a request without the token, a download, a file of the
  page, a request with `Connection: close`, and a request whose body did not come whole.
- A request needs plain headers, one `Content-Length` at most, and no `Transfer-Encoding`. If not: `400`, `bad_request`, and the
  connection closes.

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

One item of the index: a file, a folder, a symbolic link, or another object.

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

Several entries can have the same `path`, for example a deleted file and the file that replaced it. Use `path` with `ref` to
name exactly one.

Times are text in RFC 3339 form, in UTC with `Z`, with up to nine decimal places. They are text because nanosecond numbers are
too large for JavaScript.

#### Name and contents

| Field | Type | Meaning |
|---|---|---|
| `path` | string | Full path in the volume, with `/` |
| `parent_path` | string or null | Path of the folder; `null` for `/` |
| `name` | string | Last part of the path; `""` for `/` |
| `kind` | string | `file`, `dir`, `symlink`, or `other` |
| `size` | integer or null | Size in bytes, as indexed; `0` for folders |
| `ref` | integer or null | The number that `@N` takes (see [Path syntax](../user-guide/cli.md#path-syntax)): the MFT record (NTFS), the inode (ext, XFS), the position of the folder entry (FAT, exFAT), or only the place in cdexp's list (Btrfs, UDF, ISO 9660, archives). `null` for `/$Orphan`. **It belongs to one volume and one index**: to find the file in another volume, use `path` |
| `deleted` | boolean | `true` for a deleted entry, on any file system. On NTFS, that is a record that is not in use |
| `link` | string or null | Target of a symbolic link |
| `streams` | object | NTFS alternate data streams, `{name: size}`; `{}` on other systems |
| `stream` | string | `find` only: set when a stream name matches (`NAME:STREAM`) |

#### Times

| Field | Type | Meaning |
|---|---|---|
| `btime`, `mtime`, `ctime`, `atime` | string or null | Created, modified, metadata changed, accessed. See [Timestamps](../user-guide/cli.md#timestamps) |
| `fn_btime`, `fn_mtime`, `fn_ctime`, `fn_atime` | string or null | The NTFS `$FILE_NAME` times |
| `added` | string or null | APFS, HFS+: when the name was put in its folder; `null` if the volume did not record it |
| `local_times` | bool | FAT only, `true`: the times are the local clock of the writer, sent as if UTC. **The `Z` was not recorded** |
| `times` | object | `ls`, `find`, `entry`: each of `btime`, `mtime`, `ctime`, `atime` as `utc`, `local`, `basis` (what they rest on), and sometimes `note` or `flag`. `utc` is `null` for a FAT time with no zone of record; `local` is `null` for a UTC time with none. `flag` marks an access or change time earlier than the creation time |
| `zone` | object | `entry`: the zone of record `{name, source}`, or `null` |
| `utc_offsets` | object | exFAT: the UTC offset of each time in minutes, such as `{"btime": -240, "mtime": null}`; `null` when none was recorded. Then the time is the local time of the writer, read as UTC. Not on other systems or the root |
| `writer_offsets` | object | exFAT. **Most programs want this one.** For each time, `offset` (minutes, or `null`) and `basis`: the corrected offset where the wrong sign of macOS was identified, else the recorded one |
| `writers` | string or null | exFAT: one line that says which kind of system set which time. It is inferred from the offsets |
| `writer_utc_offsets` | object | exFAT that macOS wrote on: macOS records the offset with the wrong sign. Each time gives the real `offset` and a `basis`: that macOS wrote the entry, or that this is inferred from the volume. In the second case, `times` has a `note` with the other reading |

#### Attributes, owners, and types

| Field | Type | Meaning |
|---|---|---|
| `attributes` | array or null | On NTFS, FAT, exFAT: Windows attribute names (`read-only`, `hidden`, `compressed`, `encrypted (EFS)`, ...). On ext, XFS, HFS+, APFS, Btrfs, F2FS, and other Unix-like systems: one item, the mode, as `mode -rw-r--r-- (0644)`. ISO 9660 and UDF give their flags; else `null` |
| `mac_flags` | array | APFS, HFS+: flags as words, such as `hidden`, `locked (uchg)`, `dataless (its contents are not on this disk)`; `[]` if none |
| `unix_owner` | object | ext, XFS, APFS, HFS+ (live entries), and Rock Ridge ISO images: `{"uid": 501, "gid": 0}` |
| `owner` | object or null | `entry`, ext2, ext3, ext4: `uid`, `gid`, `user`, `group` (names from `/etc/passwd` and `/etc/group`, or `null`), `mode` (four octal digits), `permissions`, `file_type`, `links`, `dtime`. For a deleted entry the inode is read as it is now |
| `file_type`, `type_mismatch` | string or null | What the contents are (`"text"`, `"Word document (Office Open XML)"`), and why the extension does not fit. In `entry`; in `ls` and `find` with `types=1`, which reads the start of each file. `file_type` says `not read: ...` when the source did not give the bytes |
| `reparse` | string or null | NTFS reparse point, such as `symlink (0xa000000c)` |
| `folder_classes` | list | `entry`, a `desktop.ini`: the class IDs that say what Explorer shows the folder as: `key`, `clsid`, `name` |

#### Damage and what could not be read

| Field | Type | Meaning |
|---|---|---|
| `entry_note` | string | What is damaged or odd in the entry, for example a damaged record or a link target that could not be read. Some file systems give it only in `entry` |
| `cut_short` | string | A member of an archive that is cut short: how much of the file is there. A download stops there; an export keeps the copy and marks it `CUT SHORT` |
| `never_read` | array | `entry`: the parts of the file or its streams on sectors that the image's acquisition could not read: `stream`, `bytes`, `said`. Empty when there is nothing to say, **or when the image keeps no such record**. `bytes` is `null` when only reading the contents would tell |
| `valid_data_length` | integer or null | `entry`, NTFS: set when below `size`; bytes after it read as zeros |

#### Deleted and recovered files

**Recovered data can be wrong.** A deleted file's clusters can hold another file's bytes. Read these fields before you trust the
contents.

| Field | Type | Meaning |
|---|---|---|
| `recovery_note` | string | JFFS2 and QNX, deleted entries: what the entry was read from, or that only its name is left |
| `attribute_history` | list | JFFS2: extended attributes that are still on the flash but no longer in effect: `name`, `value`, `state` (`removed` or `replaced by a later value`). Values are cut at 4,096 bytes |
| `clusters_shared_with` | object | `entry`, NTFS deleted files: another deleted file that names some of the same clusters, by stream. **The bytes may be that file's** |
| `fat_recovery` | object | FAT deleted entries: `short_name` (`?` for a lost first character), `name_from`, `long_name`, `first_char`, `cluster`, `cluster_candidates`, `cluster_from`, and `contents`. See below |
| `exfat_recovery` | object | exFAT deleted entries: `cluster`, `contents`, `shared_with`, `shared_same_time`, `shared_unchecked`, and `now_at` (a live folder that starts at that cluster now: the folder was moved) |
| `carved`, `ext_recovery` | string, object | ext: a deleted entry that is not in the index. See below |
| `xfs_recovery` | object | XFS: a deleted name still in a folder's blocks: `inode` (or `null`), `inode_low32`, `offset_in_directory`, `inode_fields`, `live_namesake`. `ref` is `null`. `xfs-deleted` reads the old blocks while they are free |
| `udf_recovery` | object | UDF: a file entry read at a position (`@at:OFFSET`): `entry_offset`, `unique_id`, `contents` |

**FAT and exFAT `contents`:**

- `contiguous and free`: the download reads one run from the first cluster. **This is an assumption**, because the chain is gone.
  With `shared_with`, another deleted entry names some of the same clusters, so the bytes may be its. With `shared_same_time`,
  it may be an earlier name of this file. With `shared_unchecked`, there were too many deleted entries to compare them all, so no
  `shared_with` proves nothing.
- `fragmented: not read ...` (exFAT): the chain is not trusted after a delete, so nothing is read.
- `clusters in use again`, `first cluster ambiguous`, `first cluster outside the data area`: the download fails with `502`,
  `read_failed`, and the reason.
- `empty`, `directory`.
- exFAT only: `read with no free check: ...` (no allocation bitmap, so the bytes may be another file's now), `not read: ...`, and
  for folders the number of clusters that were read, or `first cluster in use again`.

**ext recovery.** `entry` with `path=@N` shows a deleted inode. `ls` of a live folder adds the deleted names that its blocks still
hold. `ext_recovery` has `inode`, `uid`, `gid`, `mode`, `links`, `dtime`, `block`, `offset_in_block`, `inode_names`,
`inode_fields`, `live_namesake`, and `earlier_files` (text or `null`: `ext-deleted` lists earlier files of this inode, and this name can
be one of them).

- **The inode shows only its last file.** So the size and times of a deleted name can be another file's. They are in
  `inode_fields`, and the entry's own size, target, and times are `null`.
- When `inode_names` is over 1, `ref` is `null` too.
- `live_namesake` names a live file of the same folder with the same name: the path opens that file, never the deleted name.
- A deleted file with `size` `null` was empty, or its size was cleared when it was deleted.
- `owner=1` on `ls` and `find` adds `owner` to ext entries.

#### Details in `entry`

| Field | Type | Meaning |
|---|---|---|
| `ntfs` | object | NTFS record details (owner, short name, `$FILE_NAME` times, object ID, extended attributes), as `stat` shows them |
| `dedup` | object or null | A deduplicated NTFS file: `store`, `chunks`, `recalled` (the first 8 ranges written since it was optimized), `recalled_bytes`, `recalled_ranges`; `{"error": ...}` when the file cannot be rebuilt |
| `refs` | object | A ReFS file: `shared_clusters`, `clusters`; a rebuilt deleted file also has `data` |
| `xattrs` | object | Extended attributes on ext, XFS, Btrfs, F2FS, EROFS, and, from `._` files, on any system: `attributes` (`name`, `size`, `where`, `meaning`, `preview`, `sha256`, `value_hex`) and `problems`. `value_hex` is left out over 4,096 bytes. `preview` and `sha256` are `null` for a value that was not read. A deleted entry's inode is read as it is now |
| `archive` | array | In an archive: `[label, value]` pairs, as `stat` shows them |
| `mac_name` | string | The name as a Mac shows it, where macOS wrote another character for one that the file system refuses |
| `mac_link` | string | Where a symbolic link that is kept as a file leads |

### Job

A background task: an index build, an export, or an analysis.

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

#### All jobs

| Field | Type | Meaning |
|---|---|---|
| `id` | string | A number that is unique while the server runs |
| `kind` | string | `index`, `export` (also `collect` with an output folder), `analysis`, `azure`, `aws`, or `gcp` |
| `title` | string | Description for people |
| `status` | string | `running`, `done`, `error`, or `cancelled` |
| `progress` | number or null | 0.0 to 1.0; `null` when not known. For an index build it is set only while chunks are counted; for an export it is the part of the bytes copied |
| `message` | string | The last progress line; at the end a summary or the error. It also says when files cannot be read or a cancel was asked for. Access tokens are removed |
| `started`, `finished` | number or null | Unix time in seconds |
| `cancellable` | boolean | `true` for exports, analyses, and index builds. `azure`, `aws`, and `gcp` jobs cannot be cancelled |
| `cancel_requested` | true | Present after a cancel, until the job ends. It ends as `cancelled`, or as `done` if the work was already finished |
| `disk`, `volume` | string or null | The disk and volume; `null` for a disk-wide analysis (`pageranges`, `check-disk`, `check-image`) |
| `error_code` | string | Some errors: `fetch_limit`, `fetch_limit_not_kept` (the source cannot count requests, so a higher limit does not help), [`pattern_timeout`](#a-pattern-that-takes-too-long), `index_changed` |

#### Analyses and exports

| Field | Type | Meaning |
|---|---|---|
| `analysis` | string | The kind of analysis, as in the URL |
| `result` | object | A finished analysis: `{"rows": N, "formats": [...]}` |
| `output` | string | Export: the output folder |
| `custody` | string | A finished `preserve` job: the path of the custody record |
| `progress_phase` | object or null | The current step: `name`, `done`, `total`, sometimes `bytes_done`, `bytes_total`, `phase`, `phases`, `part` |
| `chunks_not_decoded` | number | In the result summary: event log chunks with a record that could not be decoded |
| `missing_readers` | list | A reader that is not installed left evidence unread, for example `["libpff-python"]`. `status` is still `done`. Install it and run the job again |

#### What could not be read

**A job can end as `done` and still miss data.** Check these fields.

| Field | Type | Meaning |
|---|---|---|
| `old_texts` | object | In the result summary only. The texts that are not in Unicode and do not say their character set: `texts` (how many), `encoding` (the one that they were read in), `basis` (`system`: the code page of the disk's Windows; `copy`: that of a `SYSTEM` file in another folder, `Windows.old` included, or of the Windows on another volume of the disk, which is a guess; `guessed`: no Windows was found), and `source` (the path of the `SYSTEM` file, or `null`). `rows` is the number of rows with `text_encoding`. `rows_not_whole` is `true` if there were too many such words to hold, or if a word was read in two character sets: rows can then lack the mark, or be counted for the other set. Such a row has the less certain of the two. Absent if there are none (feature `old-texts`) |
| `old_lines` | object | In the result summary only. The lines of Linux text files that are not UTF-8: `lines` (how many), `encoding` (the one of the system's `LANG` that they were read in, or `null`: each wrong byte is given as `\xNN`), and `source` (the file that names it, or `null`). `basis` is `system`, or `copy` if that file is on another volume, accounts other than root can change it, or a file that comes before it sets another locale, which makes it a guess. `basis`, `rows` and `rows_not_whole` are there only if `encoding` is not `null`; the last two are as in `old_texts`. Absent if there are none (feature `old-texts`) |
| `text_encoding`, `text_encoding_basis` | string | In a row. A word of this row was read, in this run, from text that is not in Unicode: the character set that it was read in, and how that is known (`system`, `copy` or `guessed`, as in `old_texts`). Only a row with such a word has these fields. They are not in CSV. Rows of `evtx` have them, but its summary has no `old_texts`: a note gives the number of such strings for each log. The mark goes by words: a row that has the same word from a Unicode text has it too, and a row with only a part of such a word does not have it. In `mail`, `forte-agent` and `doc-meta`, a row has `guessed` also if its body or properties name no usable character set, and its `note` says so. In `zipscan` and `check-archive` the two fields are about the name or comment of a member; the basis is `chosen` where the examiner chose the character set. `grep` gives the character set of each match in `encoding`. The value of a registry row is as Windows reads it: a note gives the other text that its bytes can be (feature `row-text-encoding`) |
| `source_failures` | object | The disk's source did not answer: `reads`, `files`, `paths` (the first 100), `index_folders` (folders that the index could not list: build it again with `rebuild`), and `stopped` and `stopped_reason` (`source-gone`, `files-in-a-row`; treat any other word as "ended early"). `files_at_least` marks more than 1,000,000 files, and `later_error` gives an error that came after. After an early end, later data was not looked at, and summary values that are set at the end are **absent, not 0**. The result summary has the same, and its first note starts `INCOMPLETE:`. Damage of the disk is not in this field |
| `read_failures` | number | Reads that failed after every retry: what they held is missing from the rows. Run the job again |
| `failed_reads` | array | With `read_failures`: `source`, `file` (a short code for one file of the set), `offset`, `length`; the first 100 |
| `source_reads` | object | How the reads went, as in the provenance file. `changed: true` means that the source changed after it was opened |
| `source_trying` | text | A failed request is being tried again. For people; `message` ends with the same words |
| `source_waiting` | text | A read waits for the source to return. A cancel ends the wait |
| `source_waiting_left` | integer | Seconds until the next try. It does not mean that the source is back then |
| `reads_recovered` | number | Reads that failed and then worked: their data is in the rows |
| `busy_seconds` | number | Analyses: the time of the job without the time spent waiting. Use it to estimate speed |
| `outage_waited_seconds` | number | The seconds in which at least one read waited |

#### Index builds with gaps

| Field | Type | Meaning |
|---|---|---|
| `incomplete` | true | The index has gaps, although `status` is `done` |
| `unreadable_dirs` | number | Folders that could not be listed, so their contents are missing |
| `unreadable_paths` | array | The first 20 of them |
| `unreadable_why` | object | For each path, why. `in part:` marks a folder that was read, but not whole |
| `partial_dirs` | number | How many were read in part: their entries are listed, and some can be missing or wrong |
| `not_here_dirs` | number | APFS folders whose files are only in iCloud or another service. A new build does not bring them back |
| `unanswered_dirs` | number | Folders that the source did not answer for: a new build can get them. At 0, the rest is damage, and a new build changes nothing. Absent where the file system cannot tell |
| `kept_before` | true | The new index lacked more than the old one, so **the old index stays in use**. `message` starts `Not replaced:` |

#### Exports

| Field | Type | Meaning |
|---|---|---|
| `errors` | array | Up to 100 file errors. If the source is gone, the other files are not tried, and each has the row `NOT EXPORTED` in the manifest |
| `left_out` | object | Entries with no contents to copy, by kind (`symlink`, `junction`, `other`). They have no manifest row |
| `cut_short` | array | Up to 100 copies that are not whole, because their archive is cut short |
| `not_whole` | array | Up to 100 copies that are not the whole files, each with why |
| `known_bad` | array | Up to 100 copies that a finished `hashset` job matched to a known-bad set. The export does not ask first |
| `known_bad_compared` | string | How much of the volume was looked up: `no`, `part`, `live` (live files only), or `all`. **`no` means that an empty `known_bad` says nothing.** A new index sets it back to `no`, and for a disk that is not saved, a server restart too (feature `known-bad-kept`). Alternate data streams are never looked up |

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
| `GET` | [`/api/disks/{disk}/volumes/{label}/encoding`](#get-apidisksdiskvolumeslabelencoding-and-post-apidisksdiskencoding) | 200 | The character set of old names, and those to choose from |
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
| `GET` | [`/api/disks/{disk}/carve-plan`](#get-apidisksdiskcarve-plan) | 200 | What a carve takes: PhotoRec, the copy and the free space |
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

Every route needs the token, except a download with a ticket. `HEAD` works where `GET` does.

**Common volume errors.** Every route for a volume (`/api/disks/{disk}/volumes/{label}/...`) can give these:

| Status | Code | When |
|---|---|---|
| 404 | `no_disk` | `{disk}` is not a saved name, or its source cannot be found |
| 404 | `no_volume` | `{label}` is not a volume of the disk, nor a valid `at:OFFSET[:SIZE]` |
| 423 | `locked` | The volume is encrypted and has no saved key. Only [`unlock`](#post-apidisksdiskvolumeslabelunlock) works |
| 502 | `open_failed` | The disk cannot be opened, for example because the network failed or the URL is too old |
| 502 | `read_failed` | The disk opened, but its layout could not be read |
| 503 | `source_unreachable` | The disk's source did not answer after every retry. **This does not mean that the image is damaged**: try again (feature `source-unreachable`) |
| 503 | `source_waiting` | Another read waits for the source to return, and this request would have to wait behind it. Try again after `retry_after` seconds. The source may not be back by then (feature `volume-source-waiting`) |

The two `503` errors have `retry: true`. A download that has started is not cut for this reason: it waits.

Routes that read the index also give `409 not_indexed` when the volume has no complete index. If a saved key no longer opens a
volume, you can still browse its index, and reading the volume gives `423 locked`: unlock it again.

### GET /api/info

What this server is and what it can do.

```json
{"version": "0.1.0.dev0", "find_limit": 5000, "ls_limit": 10000, "home": "/home/me",
 "about": {"name": "Cloud Disk Explorer", "version": "0.1.0.dev0", "license": "AGPL-3.0-or-later",
           "independence": "Cloud Disk Explorer is an independent open-source project. ...",
           "also_independent": "It is likewise independent of Fox-IT, ...",
           "trademarks": "Microsoft, Azure, Windows, BitLocker and Fluent are trademarks of ..."},
 "features": ["find-filters", "timezone", "registry", "open-inner", "accounts", "network", "system"]}
```

| Field | Meaning |
|---|---|
| `version` | The version of Cloud Disk Explorer |
| `commit` | The source commit that the server runs from, or `null` for an installed package. It does not say if files were changed after that (feature `info-commit`) |
| `build` | The exact build: `version`, `commit`, `dirty` (`true` when files were changed, `null` when not known), and `libraries` (feature `info-build`). See [Version](../user-guide/cli.md#version) |
| `features` | The [feature flags](#feature-flags) of this server |
| `find_limit`, `ls_limit` | The most entries that `find` gives by default, and that one page of `ls` gives |
| `optional_readers` | Packages that a plain install leaves out: `module`, `package`, `extra`, `reads`, `installed`, and `without` (what cdexp does without it). **Check them before an analysis**: without `pypff`, for example, `mail` lists no message of an Outlook file |
| `home` | The home folder of the user who runs the server |
| `about` | The text that `cdexp about` prints |

`features` does not change while the server runs, so ask for it once for each server that you start. Other fields can change.

#### Feature flags

A flag says that this server has something that the first API did not have. Read the flags to find out what a server can do.

| Flag | What it adds |
| --- | --- |
| `evtx-header-time` | `header_time` of an `evtx` row, and `header_times_other` in the summary |
| `browser-profiles` | the `browser-profiles` analysis: the browsers and profiles that a volume has or had |
| `ai-settings` | the `ai-settings` analysis: what the settings of AI agents start, allow and trust |
| `ai-agents` | the `ai-agents` analysis: the AI agents and AI apps that a volume has or had |
| `persistence-windows` | `persistence` reads Windows: Run keys, services and drivers, Winlogon, Startup folders, PowerShell profiles, WMI event subscriptions, COM classes of an account and more, for the machine and for each account. New columns: `registry_key`, `value`, `key_written`, `library`, `target`, `target_state`, `windows_value`. New in the summary: `not_there`, `left_out_on_request`, `left_out_disabled` (whole numbers), `not_read_here` (text), `not_whole` (a list: the paths of the hives and folders that were not read, or not all), `more_hives` (true: there are more hives than cdexp reads). Rows can be missing if `not_whole` is not empty or `more_hives` is true. `systems_not_read` (a list) is there only if the reader of a system failed. `system` names each system that has files on the volume, for example `windows and linux` |
| `ai-settings-instructions` | `ai-settings` rows of the kind `instructions`, and `summary.hidden_text` |
| `row-text-encoding` | `text_encoding` and `text_encoding_basis` of a row with text that is not in Unicode, and `rows` in the summary's `old_texts` and `old_lines` |
| `text-encoding` | `text_encoding` of `GET .../encoding`: the character set of the disk's own system, which the viewer uses |
| `search-encodings` | `encoding` of `grep` and `free-search`: words are found in old character sets too, by default in those of the disk's own system |
| `old-texts` | `old_texts` in the summary of an analysis: text with no character set is read in the code page of the disk's Windows |
| `system-code-pages` | `system`'s `code_pages` of a Windows |
| `name-encoding` | the [character set of old names](#get-apidisksdiskvolumeslabelencoding-and-post-apidisksdiskencoding): its routes |
| `browser-older-copies` | `browser-history` rows' `older_copy`, with `same_as` where a newer database has the event too, and `summary.older_copies` and `summary.only_in_older_copies` |
| `browser-driven-by` | `browser-history` reads the profiles that programs keep for an AI agent or a script: `driven_by`, and `summary.driven_by` |
| `browser-visit-source` | `browser-history` rows' `visit_source` and `from_device`, and `summary.visit_sources` |
| `browser-copied-by` | `browser-history` reads the copy of a person's history that Cursor can leave: `copied_by`, with `same_as` where a history read here has the event too, and `summary.program_copies` and `summary.only_in_program_copies` |
| `browser-page-use` | `browser-history`'s kind `use`, its columns `seconds_open`, `seconds_viewed`, `key_presses`, `seconds_typing`, and `seconds_scrolling`, and `summary.uses` and `summary.uses_without_visit` |
| `browser-safari-tabs` | Kind `tab` of `browser-history` has the tabs of Safari. `from_device` is then the ID of a device of the same iCloud account, and `state` has its name |
| `browser-tabs` | `browser-history`'s kind `tab`, its columns `in_history` and `conversation`, and `summary.tab_pages` and `summary.tab_pages_not_in_history` |
| `search-every-script` | `find`, `grep` with text, and `free-search` ignore the case of letters in every script, and find a letter with an accent in both ways that it can be stored |
| `mail-sender-address` | `mail` rows have `sender_address`: the address of the sender. It is empty when the `From` header of an mbox, `.eml` or Maildir message has no address that cdexp can read, and `null` when the store gives none. In an Outlook store, it can be an Exchange address, which has no `@`. `sender` is the name that the sender wrote, and can be the address of a different person |
| `browser-ai-service` | `browser-history` rows' `ai_service` and `summary.ai_services`: the AI service that a URL is of |
| `collect-linux-browsers` | the `collect` target `linux` takes the histories of Firefox and of the browsers that are made from Chromium |
| `collect-browser-tabs` | the `collect` target `browser-tabs`: the session files of browsers. They can hold cookies and typed text, so no default has it |
| `collect-ai-agents` | the `collect` targets `ai-agents` and `ai-agents-keys`. The job's message names the files with sign-ins and keys that `ai-agents` left out |
| `collect-groups` | `groups` of the `collect` targets. The target `windows` also takes the files of Windows XP, of services and of `Windows.old`, and the job's message says which patterns took no file |
| `search-index-accounts` | `search-index` and `mail` read the Windows Search index that an account has in its own profile |
| `system-own-hive` | `system`, `usb`, `execution` and `crypto-inventory` read SYSTEM's own registry hive (`System32/config/DEFAULT`) as an account's: `user` is `SYSTEM`. `crypto-inventory` also reads the certificate stores of services, and each account's from Group Policy |
| `chromium-by-folders` | `browser-history` reads a Chromium profile of any maker, and of an app's web pages (WebView2): `browser` is `Chromium-based (FOLDER)` |
| `ai-agents-installed` | `ai-agents` also reads Windows' lists of installed programs, for each account and for all: rows of the kind `installed`, and `installed` and `installed_not_read` in the summary |
| `ai-agents-not-known` | `apps_not_known` in the summary of an `ai-agents` job: the apps whose places cdexp does not know |
| `launched-not-compared` | `ran_not_compared` in the summary of a `launched` job: the programs that only a jump list shows. Without it, they are in `ran_not_installed`, also where they are installed |
| `launched-store-package` | `launched` has the column `store_package`, and no longer ties a program to an Uninstall key by the word "Microsoft" alone: such a program is now in `ran_not_installed` |
| `store-packages` | `system` lists the packages of the Microsoft Store, and other MSIX packages, of each account: `store_packages`, `store_packages_not_read`, `store_packages_accounts_left_out` |
| `encrypted-said` | a download or `view` of a file that is encrypted by EFS or fscrypt has the header `X-Cdexp-Encrypted`; the notes of an export, a hash-set match and a bookmark's hash say it for EFS too |
| `program-system-component` | `system_component`, `parent_key` and `release_type` of the programs that `system` lists; the `uninstall_entry` of `launched` says when Windows leaves the entry out of its own list |
| `elsewhere` | `elsewhere` in the summary of an `evtx`, `prefetch`, `srum`, `search-index`, `jumplists`, `shellbags`, `explorer`, `sticky-notes` or `google-drive` job with no `path`, or of a `clock-changes` job: how many files of the kind are not at the usual place (`Windows.old`, a copy) and were not read; a note says where. Also `installations` in the summary of `execution` and `launched`: the folders of the Windows installations that gave rows, where there are more than one |
| `systems-in-folders` | what a command looks for at the root of a volume, and that is there in the folder of a system (a collection's zip), is `not read` with its path, and not `not found`; `system_in_folder` of `accounts`, `network`, `system` and `timezone` |
| `phone-places` | `browser-history` reads the browsers of Android and says who used them (`user`: `Android user N`, or `mobile` on iOS), and counts the databases at unknown places in `other_places`; `tcc` reads the `TCC.db` of iOS; `biome` has `device` and `other_devices` |
| `fscrypt-said` | An entry of ext4 or F2FS that fscrypt encrypts has that in `entry_note`, its contents' hashes have it in their notes, ext4 names are the ones that Linux shows without the key, and `find` has the filter `encrypted` (NTFS and ReFS too) |
| `left-out-no-time` | `left_out_no_time` in the summary of an `evtx`, `browser-history`, `text-logs` or `journal` job: how many rows a filter by time left out because their time is not known |
| `system-user-programs` | the programs installed for one account alone are read too: `user`, `hive` and `profile` of a program, `programs_not_read`, `programs_hives_not_read`, `programs_accounts_left_out`, and `not_compared` of `programs_against` in `system`; `programs_not_read`, `programs_accounts_left_out` and `ran_installed_by_account` in the summary of a `launched` job. Without it, `ran_not_installed` of a `launched` job also lists such programs |
| `hashset-not-hashed` | the `summary` of a `hashset` job counts the files that it did not hash: `not_read`, `cut_short`, `never_read`, `over_max_size` |
| `export-known-bad-compared` | an export says how much of the volume was looked up in a known-bad set: `known_bad_compared` of the job, and of a `hashset` job's `summary` |
| `export-known-bad` | an export names the files that a hash-set job matched to a known-bad set: `known_bad` of the job, and the manifest's notes |
| `appledouble` | what macOS keeps in `._` files, in `xattrs` and in the `quarantine` analysis, on any volume; `mac_name`, `mac_link` |
| `mac-owner` | `unix_owner` on APFS and HFS+ |
| `mac-flags` | `mac_flags` of an entry, and the `find` filters `mac-hidden` and `mac-dataless` |
| `apfs-cloud-folders` | an APFS folder whose files are only in iCloud, or in part, is said to be so: in `ls` by `X-Cdexp-Unread` and `X-Cdexp-Note`, in its `entry_note`, and in the counts of an index build |
| `overlay-metacopy-erofs` | what `overlay-metacopy` says holds on EROFS too, and a file with no block whose attributes cannot all be read is refused on each of these file systems |
| `overlay-metacopy` | a file that overlayfs marks as metadata only, with no block of the disk, is refused where it read as zeros, and the `find` filter `metacopy` |
| `disk-replaced` | A disk whose name was given to another image since it was opened here is refused with `409 disk_replaced` until it is refreshed, and results of the earlier image have `summary.disk_replaced: true` and a note first in `summary.notes` |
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
| `registry-newer-logs` | log entries that do not follow a registry file's sequence number are applied when they are shown to be newer than the file |
| `mail-eudora` | `mail` reads Eudora's `.mbx` files |
| `mail-eml` | `mail` reads `.eml` and `.emlx` files, with `file_ref` |
| `mail-maildir` | `mail` reads Maildir folders. `file_ref` (`@N`) of a row is taken as `message` too |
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
| `lnk-as-windows` | `lnk` and `jumplists` give the arguments, folder and icon that Windows reads where a string before them is longer than it takes; `note` gives the ones by the stored lengths |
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
| `registry-without-logs` | the registry's `without_logs` |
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
| `cache-folders` | `GET /api/cache`, `POST /api/cache/clear` |
| `validation` | `GET /api/validation` |
| `nonzero-not-stored` | `nonzero-map`'s `bytes_not_stored` |
| `case-status` | `GET /api/case` |
| `result-provenance` | `GET /api/jobs/{id}/result/provenance`, and a result download's `sha256` in the examination record |
| `known-bad-kept` | the matches of a saved disk, and `known_bad_compared`, stay after a restart of the server |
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
| `carve-plan` | `GET .../carve-plan` |
| `carve-view` | `GET /api/jobs/{id}/carved` |
| `keep-alive` | A connection carries more than one request (see [Connections](#connections)) |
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
| `linuxaudit` | the `linuxaudit` analysis |

### GET /api/case

Says if a case is open (feature `case-status`). Only then are your reads and exports recorded in the case's examination record.

Response: `{"open": false}`, or `{"open": true, "name", "authority", "record"}`, where `record` is the path of the record file.

### POST /api/case/open, /close, /authority; GET /api/case/verify, /report; GET /api/folders

Manage cases, as the `cdexp case` commands do (feature `case-manage`). The record lines that these write carry `"via": "gui"`.

| Request | Body or query | Answer |
|---|---|---|
| `POST /api/case/open` | `{"dir", "name"?, "authority"?}`. `dir`: full path of the case folder, made if missing. The others: one line, up to 200 and 500 characters | `201`: as `GET /api/case`, with `reopened` (the folder already held a record that verified). `400 bad_case`, `409 case_open`, `409 record_unverified` (**nothing is added to a record that does not verify**) |
| `POST /api/case/close` | none | `200 {"open": false, "name", "record", "lines", "last_hash", "problems"}`, the check of the record. `409 no_case` |
| `GET /api/case/recent` | none | `200 [{"dir", "opened", "record"}]`: up to 10 case folders, newest first (feature `case-recent`) |
| `DELETE /api/case/recent?dir=` | none | The list without that folder. The folder and record stay. `400 bad_case` |
| `POST /api/case/authority` | `{"text"}` (empty for none) | As `GET /api/case`. `409 no_case` |
| `GET /api/case/verify` | `dir` (default: the open case) | `200 {"record", "lines", "last_hash", "problems"}`. `404 no_record`, `409 no_case` |
| `GET /api/case/report` | `dir`, `format` (`md` or `json`) | `200 {"format", "verifies", "body", "name", "warnings"}`. **Read `warnings`**: copies and downloads that are not whole, or not known to be, and exports not checked. The server writes no file |
| `GET /api/folders` | `path` (default: home), `hidden=1` (feature `folders-hidden`) | `200 {"path", "parent", "roots", "home", "folders", "cut", "has_record"}`: folder names on the server's computer, at most 2,000. `404 no_folder`, `403 no_access`, `400 bad_case` |
| `POST /api/folders` | `{"path", "name"}` | `201`: the listing, with `made` (feature `folders-new`). `400 bad_name`, `400 bad_case`, `409 exists` (nothing is replaced) |

### POST /api/case/note, POST /api/disks/{disk}/volumes/{label}/bookmark, GET /api/case/notes

The examiner's notes and bookmarks in the open case (feature `case-notes`; see [case](../user-guide/cli.md#case)).

| Request | Body | Answer |
|---|---|---|
| `POST /api/case/note` | `{"text"}`, up to 65,536 characters | `201`, the line as written |
| `POST .../bookmark` | `path`, `ref`, `deleted` (as for `entry`), `note`, `hash` (true records the file's `sha256`) | `201`, the line. `404`, `400 not_a_file`, `409 never_read` (part of the file is on sectors that could not be read, so a hash would not be the file's) |
| `GET /api/case/notes` | none | The note and bookmark lines, in order |

With no open case: `409 no_case`. An empty or too long note: `400 bad_note`. Both POSTs accept `written_by` (1 to 200
printable characters), for a writer who is not the examiner, such as an agent (feature `case-written-by`).

### GET /api/limits

The known limits of this version, as `cdexp limits --format json` gives them: `build`, `known` (each with `id`,
`area`, `limit`, `reported`, `test`, `since`), `unassessed`, `not_reported`,
and with `caps=1`, `caps` (feature `limits`).

### GET /api/validation

Each function's requirements and the tests that check them, as `cdexp validation --format json` gives them: `build`,
`functions` (each with `id`, `name`, `commands`, `scope`, `not_validated`, `datasets`, `requirements`, `characteristics`,
`limits`), and `not_covered` (functions with no report, and why). The API does not run the tests (feature `validation`).

### GET /api/disks

The saved disks, sorted by name.

```json
[
  {"name": "lab", "description": "/cases/lab.vhd"},
  {"name": "web01", "description": "URL in /home/me/.config/clouddiskexplorer/sas/web01"},
  {"name": "web02", "description": "https://md-xxxx.blob.storage.azure.net/xxxx/abcd"}
]
```

`description` has no query string or password. For a disk held in memory only, it shows no host or path. Each disk also has a
`placement`: see [The Explorer tree](#the-explorer-tree-where-each-disk-lives).

### POST /api/disks

Saves a disk under a name, like `cdexp add`. **A name that exists is replaced.**

```json
{"name": "web01", "url": "https://...?sv=...&sig=..."}
```

| Field | Rules |
|---|---|
| `name` | 1 to 100 characters, no `/`, `\`, or control characters, not `.` or `..` |
| `url` | An `http(s)://` URL; `@PATH` (a file with one URL); the path of an image file; `ebs://SNAPSHOT?region=R&profile=P`; `optical:DATA[+DESCRIPTOR][#TRACK]`; or a `chain:`, `parents:`, `parts:`, `spaces:`, `snapshot:`, or `inner:` source ([the disk argument](../user-guide/cli.md#the-disk-argument)). `gcp://` is refused: use `gcp open` |

Response `201`: `{"name": "web01", "description": "https://.../abcd"}`. The URL is not tested: `GET /api/disks/{disk}` opens it.

| Status | Code | When |
|---|---|---|
| 400 | `bad_name` | Missing or invalid name |
| 400 | `bad_url` | Missing or invalid source |
| 409 | `cloud_opened` | A cloud `open` command made the name: close it with that cloud's `close` first |

**Disks held in memory only** (feature `transient-disks`): with `"transient": true`, the URL is written to no file, and the
disk lasts until the server stops or you remove it. Use this for a URL from a password manager.

- `url` must be the source itself, not `@FILE`.
- The response is the [disk](#get-apidisksdisk), with `"transient": true`.
- `409 name_taken` if a saved disk has the name; `409 busy` above 32 such disks. A disk that cannot be opened is not kept.
- Its keys are never saved.
- The URL is removed from every response and log while it is open. For a disk from a URL, the description is
  `URL (its host and path are not shown)`. A local path is shown.
  Downloaded data is cached as for any disk.
- The cache and the manifest of an export name the URL by the start of its SHA-256, made without the query. So you can compare
  them with the URL. In versions 0.1.0 and 0.1.1 they contain its host and path, but not the query.
  In 0.1.1, the manifest of a `carve` from an image opened inside such a disk contains the full URL, with its query. In 0.1.0,
  the manifest of an export from such an image does.

### GET /api/disks/{disk}

Opens the disk, if it is not open, and returns its layout. The first call reads the partition table and file system headers.

| Query parameter | Default | Meaning |
|---|---|---|
| `refresh` | `0` | `1`: read the source again, reopen the disk if it changed (not while an index or export job runs on it), and list the volumes again. Use it after `azure renew`, `add`, or `unlock` |

While a read waits for the disk's source to return, the response has `source_waiting` and `retry_after`, and reads nothing: you
get the cached layout, or `layout_skipped: true` and no `volumes` (feature `disk-source-waiting`).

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
     "offset": 1048576, "encryption": null, "key_saved": false, "locked": false, "indexed": true}
  ]
}
```

| Field | Meaning |
|---|---|
| `size` | Bytes; for a DMG or an optical track, the size of the data inside |
| `image` | What the image is, as `cdexp info` says |
| `evidence` | What the image records: for an EnCase image, a list of `{"key", "value"}` (case details, stored hashes, sectors that could not be read, and so on). A web source with no strong version marker has a `source version` entry: its bytes cannot be tied to one version |
| `vhd` | `{type, size}` of the VHD footer, or `null` |
| `written_bytes`, `page_ranges` | Azure page blobs and EBS snapshots; else `null` |
| `partition_table` | The table as written (feature `partition-table`): `scheme` (`mbr`, `gpt`, or `null`), `entries`, and `notes`. The volume list says what cdexp found; this says what the table says. **An entry with `likely_boot_code: true` is probably boot code and not a partition** |
| `source_changed` | The source changed since the disk was opened: see [source](#get-apidisksdisksource). Absent when there is `source_waiting` |

Each entry of `volumes`:

| Field | Meaning |
|---|---|
| `label` | The label, as in `cdexp info`. Shadow copies are `LABEL@vssN`, a replayed journal `LABEL@replayed`, APFS volumes `LABEL:apfsN`. Encode `:` as `%3A` |
| `size`, `offset` | Bytes; `offset` is `null` for LVM, shadow copies, replayed volumes, and raw CD tracks |
| `fs_type` | `ntfs`, `ext`, `xfs`, `fat`, `exfat`, `iso9660`, `udf`, `hfs`, `apfs`, `archive`, `refs`, and others, or `null` (not read, or locked) |
| `description` | For people. It names the partition, and says when a volume cannot be read, and why. **It can hold text from the disk** |
| `encryption` | `bitlocker`, `luks`, `archive`, `apfs`, `zfs`, or `null` |
| `key_saved` | A key is saved |
| `locked` | Encrypted and cannot be opened: see [unlock](#post-apidisksdiskvolumeslabelunlock) |
| `indexed` | A complete index exists |
| `index_build` | A value that changes when the index is built again. Only compare it (feature `index-build`) |
| `missing_bytes` | The file system is larger than the volume, often a cut image: by how much (feature `volume-missing-bytes`) |
| `journal_not_replayed` | ext, XFS, Btrfs: `true`, **files can be missing** ([more](../user-guide/cli.md#a-journal-that-was-not-replayed)); `false`, none; `null`, not known |
| `never_read_bytes` | Bytes on sectors that could not be read, so **files can be missing**; `null` for an old index: build it again (feature `index-never-read`) |
| `problem_count`, `problems` | Problems found when indexing (the first 20) |
| `replayed` | On `LABEL@replayed` (feature `replayed-view`): `of`, `note` (say it with everything you read from this view), `transactions`, `blocks`, `different_in_place`, `orphans_not_finished`; ext: `fast_commits_replayed`, `fast_commits_left_out`; XFS: `updates_left_out`, `updates_finished`, `intents_not_finished`; Btrfs: `logged_files_and_folders`, `logged_subvolumes`. `updates_left_out` above 0: the view is not yet what Linux would show |
| `not_replayed` | The journal holds changes and there is no replayed view: why |

Errors: `404 no_disk`, `409 disk_replaced`, `423 image_locked` (an encrypted image: see
[`unlock-image`](#post-apidisksdiskunlock-image)), `502 open_failed`, `502 read_failed`.

**`409 disk_replaced`** (feature `disk-replaced`): another program gave the saved name to another image, for example with
`cdexp remove` and `cdexp add`, or replaced a disk that this one is made of. Every route that reads the disk gives it,
so that nothing of the earlier image is shown as the new one's. `?refresh=1` opens the new image. While a job reads the earlier
one, the refresh gives `409 disk_replaced` too: let the job end, or cancel it. A renewed link (another signature for the same address) is
the same disk. The results of an analysis of the earlier
image keep the name: they have `summary.disk_replaced: true` and a note.

### GET /api/disks/{disk}/source

Says if the disk's source changed since it was opened (feature `disk-source-changed`). It reads nothing and waits for nothing.
Use it before and after you read.

Response: `{"source_changed": false}`

| Value | Meaning |
|---|---|
| `true` | A local file has another size or time, or a read found another version. **What you read can be from two versions** |
| `false` | No change was seen. A change of a remote file shows at the next request for it, not at this one |
| `null` | Not known: the disk is not open, a file cannot be checked, or the source has no version marker |

### DELETE /api/disks/{disk}

Removes a saved name and closes the disk. The cache, index, and saved keys stay. Keys held in memory are forgotten. Nothing in
the cloud changes.

Response: `{"removed": "web01"}`

Errors: `404 no_disk`, `409 cloud_opened` (close it with that cloud's `close`).

### POST /api/disks/{disk}/volumes/{label}/open-inner

Opens a disk image that is stored as a file on the volume (`.vmdk`, `.vhd`, `.E01`, `.dmg`). **It is not saved**: it lasts until
the server stops or you delete it. The volume must be indexed.

Request: `{"path": "/Users/alice/VM/VM.vmdk"}`

Response `201`: the [disk](#get-apidisksdisk) under a new name, with `"transient": true`. Use that name with the other routes.

- The same file gives the same name. At most 32 images are open this way, nested at most 4 levels.
- Closing the outer image leaves the inner one open. Removing the saved disk underneath closes all of them; the response lists
  them in `closed`.

Errors: [common volume errors](#endpoints), `404 no_disk`, `404 not_found`, `409 not_indexed`, `400 bad_request`, `409 busy`,
`409 name_taken`, `502 open_failed`.

### POST /api/disks/{disk}/unlock-image

Checks and saves the password of an encrypted disk image: an Apple disk image, a LUKS qcow2 image, an AFF4 container, or an
image that FTK Imager encrypted. The whole image is unlocked, before any volume. Until then the disk answers `423 image_locked`.

| Body | Meaning |
|---|---|
| `{"password": "..."}` | Up to 1,024 characters |
| `{"keyfile_base64": "..."}` | The private key of the certificate: PEM, DER, or unprotected PKCS#12 RSA, at most 1 MiB |

Give one of them, and optionally `"save": false` (see below). Response: `{"unlocked": true, "encryption": "image", "saved": true}`.
The password is never sent back.

Errors: `400 bad_request`, `404 no_disk`, `409 not_encrypted`, `422 bad_key`, `422 unsupported`, `429 rate_limited` (5 wrong
passwords in 60 s), `502 open_failed`.

### POST /api/disks/{disk}/volumes/{label}/unlock

Checks a key for an encrypted volume and saves it, like [`cdexp unlock`](../user-guide/cli.md#unlock). It answers when the key
has been checked. It is the only volume route that works on a locked volume.

Give exactly one key field (`header` can come with a LUKS key):

| Field | For | Value |
|---|---|---|
| `password` | Encrypted archive, APFS, ZFS | The password, recovery key, or passphrase, up to 1,024 characters |
| `passwords` | Same | 1 to 16 passwords, tried in order. On APFS each wrong one counts against the limit (feature `unlock-passwords`) |
| `recovery_password` | BitLocker | The recovery password |
| `bek_base64` | BitLocker | A BEK file in base64, at most 64 KiB |
| `passphrase` | LUKS, APFS, ZFS | The passphrase |
| `keyfile_base64` | LUKS, ZFS with a raw or hex key | The key file in base64, at most 64 KiB |
| `keyvault` | BitLocker, LUKS | `true`: get the Azure Disk Encryption secret from Key Vault, with your `az login` |
| `snapshot`, `vault` | With `keyvault` | The snapshot (default: the one that `azure open` recorded), or a vault whose secrets are all tried |
| `header` | LUKS | `LABEL:/PATH` of a detached header on another volume |

**`"save": false`** (feature `unlock-unsaved`): the key is held in memory only, until the server stops or the disk is removed.
The result's `saved` says which happened. A disk held in memory never saves keys.

Response: `{"unlocked": true, "encryption": "luks", "fs_type": "ext"}`. `fs_type` is `null` if no file system was found. A key is
saved only when it unlocks the volume. It is the same key file that the command line uses.

| Status | Code | When |
|---|---|---|
| 400 | `bad_request` | Not exactly one key field, an unknown field, or a bad value |
| 400 | `wrong_method` | The field does not suit the volume |
| 400 | `no_snapshot` | `keyvault` with no snapshot known |
| 400 | `bad_header` | No LUKS header at `header` |
| 404 | `no_disk`, `no_volume` | |
| 409 | `not_encrypted` | |
| 422 | `bad_key` | The key did not unlock the volume. Nothing is saved |
| 422 | `no_vault` | The vault could not be found: give `vault` |
| 422, 502 | `keyvault_failed` | A key-encryption key (not supported), or the `az` command failed |
| 429 | `rate_limited` | 5 failed attempts for the volume in 60 s; see `retry_after` |
| 500 | `internal` | |

Also the request body errors and `502 open_failed`, `502 read_failed`. **Keys never appear in responses or logs.**

### POST /api/disks/{disk}/volumes/{label}/index

Starts to build the index of the volume, the same one that the command line uses. Optional body: `{"rebuild": true}`.

| Situation | Response `202` |
|---|---|
| A build already runs | `{"job": JOB}` |
| A complete index exists and `rebuild` is not true | `{"job": null, "indexed": true}` |
| Otherwise | `{"job": JOB}`, a new job |

Errors: request body errors, common volume errors, `409 busy` (a rebuild while an analysis of the volume runs). Errors during the
build are in the job. **During a build, downloads and exports of the volume wait, and you cannot browse the old index.**

### GET /api/disks/{disk}/volumes/{label}/ls

Lists a folder.

| Query parameter | Default | Meaning |
|---|---|---|
| `path` | `/` | A folder, or `@N`. If several entries share the path, the live one |
| `ref` | | Chooses among entries that share the path |
| `deleted` | `1` | `0` leaves out deleted entries |
| `limit` | `10000` | Entries in one page, at most `ls_limit` |
| `offset` | `0` | Entries to skip |

Response `200`: [entries](#entry), folders first, then by name. The header `X-Cdexp-Truncated` is `1` when more follow. For a
file, the list holds that file.

**Deleted names from folder blocks** (ext, and XFS with feature `xfs-slack-names`) follow the indexed entries. A page that reaches
past them has `X-Cdexp-Indexed`, `X-Cdexp-Slack-Names`, and `X-Cdexp-Slack-State`: `read`, `capped` (there are more), or
`not-read` (feature `ls-slack-counts`).

**Is it missing, or not there?**

- `X-Cdexp-Unread: 1`: this folder, or one above it, could not be read when the index was built. A `404` then carries
  `unread: true`: **the file is missing from the index, not known to be absent from the volume.** Use these, not the words of a
  note (features `unread-flag`, `unread-any-case`, `unread-unnamed`).
- A `404` with `slack_name: true`: the path is a deleted name that is in no index, so this is not an absence. `inode` gives its
  number (feature `slack-name-404`).
- `X-Cdexp-Note` (percent-encoded): why a folder lists nothing or only in part, such as a deleted folder whose clusters are in use
  again, or a UDF folder whose entry is gone (see the `udf-history` analysis).
- A live exFAT folder that lists nothing has a note that says if it is empty, not empty, or not known.

Errors: common volume errors, `409 not_indexed`, `404 not_found`, `400 bad_request`.

### GET /api/disks/{disk}/volumes/{label}/entry

One [entry](#entry).

| Query parameter | Meaning |
|---|---|
| `path` | A path, or `@N` when there is no `ref` (default `/`) |
| `ref` | Chooses the entry at `path` with this number |
| `deleted` | `1`: you ask for a deleted entry |

Without `ref`, the live entry is given when several share the path. For a deleted row with no `ref`, send `deleted=1`: **without
it you can get a live file with the same path** (feature `slack-live-namesake`).

Errors: common volume errors, `409 not_indexed`, `400 bad_ref`, `404 not_found`.

### GET /api/disks/{disk}/volumes/{label}/zone and POST /api/disks/{disk}/zone

The examiner's [time zone](../user-guide/cli.md#zone) (feature `times-local`).

- `GET`: `{"volume": "0", "zone": {"name": "America/Chicago", "source": "..."}}`, or `"zone": null`.
- `POST`: `{"zone": "America/Chicago", "volume": "0"}`. Without `volume`, for the whole disk. `"zone": null` clears it. With
  `"save": false`, it lasts only while the server runs. Response: `{"disk", "volume", "zone", "saved"}`. `400 bad_zone`.

A zone changes the `times` shown and the FAT times in a timeline. It never changes indexes, exports, or manifests.

### GET /api/disks/{disk}/volumes/{label}/encoding and POST /api/disks/{disk}/encoding

The [character set of old names](../user-guide/cli.md#encoding) (feature `name-encoding`).

- `GET`: `{"volume": "0", "encoding": "cp866", "has_old_names": true, "encodings": [{"name", "label"}]}`. `encoding` is `null` if none is set.
  `has_old_names` is `false` for a file system whose names are in Unicode: a character set changes nothing there. `encodings` has the usual ones.
  With feature `text-encoding`, `text_encoding` is the character set of the text in files that is not in Unicode: the ANSI code page of the Windows on the disk, or
  the character set of its Linux. `text_encoding_source` is the file that says so. `text_encoding_basis` is `system`, or
  `copy` for a guess: the file is on another volume, or accounts other than root can change it. All three are `null` if no system is known, or if the volume is
  not indexed.
- `POST`: `{"encoding": "shift_jis", "volume": "0"}`. Without `volume`, for the whole disk. `"encoding": null` clears it. With `"save": false`, it
  lasts only while the server runs. Response: `{"disk", "volume", "encoding", "saved"}`, with the name that cdexp uses for it. `400 bad_encoding`.

After a change, a volume with such names is not indexed: index it again.

### GET /api/disks/{disk}/volumes/{label}/diff-root

Says from which folder the [`diff`](#analyses) analysis would compare this volume, from the index (feature `diff-root-route`).
Query: `root`, optional.

```json
{"root": "/2026-10-20-165427.backup", "chosen": true, "files": 412873, "bytes": 61234567890}
```

| Field | Meaning |
|---|---|
| `root`, `chosen` | The folder; `chosen`: diff picked a folder other than `/` itself, such as the one Time Machine backup |
| `files`, `bytes` | Live files under it and their sizes. A file with hard links counts once for each name. **This is not the space they take on disk** |
| `largest` | The 5 largest live files (feature `diff-root-largest`) |
| `deleted_files`, `deleted_bytes` | Deleted entries under it; their contents are often not all there (feature `diff-root-deleted`) |
| `unread_dirs`, `unread_dirs_unnamed` | Folders that could not be indexed. **When not 0, the totals leave out what they hold** (feature `diff-root-unread`) |

With `allocated=1`, `allocated` gives `{"bytes", "files_read", "files_unknown", "complete", "limit"}`: the space on disk, for at
most `allocated_limit` files (default 10,000). This reads every file's data list, so it is slow (feature `diff-root-allocated`).

With `images=1`, `images` lists the disk images that a diff with `into_images` can open: `count`, the 100 largest in `listed`
(`path`, `size`, `logical_size`, `error`), `logical_bytes`, and `unsized`. **These sizes are no limit on what a hashed diff
reads**: files inside an image can be sparse, compressed, or shared (feature `diff-root-images`).

Errors: `400 bad_request` (`root` is not a live folder), `409 not_indexed`.

### GET /api/disks/{disk}/volumes/{label}/metadata

What the volume records about itself, as `cdexp volinfo --json`. No index is needed.

```json
{"volume": "0", "fs_type": "fat", "fields": {"subtype": "FAT32", "serial": "CAFE-1234", "label": "THIRTYTWO"}, "notes": []}
```

- `fields` depends on the file system (see [`volinfo`](../user-guide/cli.md#volinfo)).
- Times end in `Z` when they are UTC. Without `Z`, the volume keeps a local time with no offset.
- **Values are the volume's own text.** Escape them before you show them in a terminal. Text left after the end of a label is in
  `KEY_residue`.
- `notes` say what disagrees, such as a backup boot sector that differs or a dirty flag. cdexp reads the first FAT only, and says
  when another is current (feature `fat-active-copy`).
- For `at:OFFSET`, `volumes` lists what is at that place.

Errors: common volume errors (`423 locked` for a locked volume).

### GET /api/disks/{disk}/volumes/{label}/timezone

The time zone that the system on this volume was set to, as [`cdexp timezone`](../user-guide/cli.md#timezone) reads it.

Response `200`: `{"volume": "2", "fs_type": "ntfs", "found": [FINDING, ...]}`. `found` is empty when no setting was found. A
finding from Windows:

```json
{"source": "Windows registry", "artifact": "/Windows/System32/config/SYSTEM", "logs": [".../SYSTEM.LOG1"],
 "key": "ControlSet001\\Control\\TimeZoneInformation", "written": 1672784967000000000, "control_set": 1,
 "name": "Eastern Standard Time", "standard_name": "@tzres.dll,-112", "daylight_name": "@tzres.dll,-111",
 "standard_offset": -300, "daylight_offset": -240, "active_offset": -300,
 "daylight_starts": "the second Sunday of March at 02:00", "standard_starts": "the first Sunday of November at 02:00",
 "dynamic_daylight_disabled": false, "real_time_is_universal": null,
 "replay": {"dirty": true, "format": "new", "applied": 0, "notes": ["..."]}, "notes": []}
```

Offsets are minutes east of UTC. `written` is in nanoseconds since 1970, as text above 2^53.

| `source` | Other fields |
|---|---|
| `Windows registry` | As above, with `location` and `earlier` |
| `Unix zoneinfo` | `artifact`, `name`, `link`, `rule` (the POSIX rule), `timezone_file` |
| `iOS` | `artifact`, `name`, `link`, `written`, `settings`, `settings_city`, `zone_chosen` |
| `Android property` | `artifact`, `name`, `written`, `settings`, `auto_time_zone`, `auto_time`, `settings_wal` |
| `exFAT timestamps` | `offsets` (each UTC offset in minutes, with the number of times that use it), `without_offset` |

- **`location`** is `system`, `older installation` (`/Windows.old`), or `elsewhere`. Anyone can put a copy of a hive elsewhere.
  Windows' own places come first. At most 16 hives are read.
- **`earlier`** lists zone names that Windows wrote over in place: `value` (`TimeZoneKeyName`, `StandardName`, or `DaylightName`),
  `remains` (the text that is left), `covered` (the
  number of characters written over), `candidates` (zones whose name fits), and `zones_read`.
- Unix, iOS, and Android findings also have `standard_offset`, `daylight_offset`, `offset_then` (the offset when it was
  written), and `rules_year`, when the zone is known.
- **`settings_wal`** (Android) is about the write-ahead log of the settings database: `path`, `frames`, `applied`, `pages`.
- `notes` says when a write time comes from a clock that was not set.
- A hive that cannot be read is a finding with `error`. The others are still read.

Errors: common volume errors, `409 not_indexed`, `422 unreadable` (a damaged hive).

### GET /api/disks/{disk}/volumes/{label}/accounts

The local accounts and groups, as [`cdexp accounts`](../user-guide/cli.md#accounts) reads them. **Password hashes are never
sent.**

Response `200`: `{"volume", "fs_type", "found": [FINDING, ...]}`. Windows times are nanoseconds since 1970 in UTC, or `null` for
none or never.

With `?clock_corrected=1`, each finding also has `clock_times` (`fields`, `time`, `verdict`, `corrected`, `estimated`, `note`)
and `clock_notes`. This works on `accounts`, `network`, `system`, and `usb`, on NTFS only (else `400`). The first call reads the
event logs and can take a minute.

When `found` is empty and the files of a Linux or macOS system are in a folder of the volume, as in a collection's zip, `system_in_folder` is a
text that says where. The same is so for `network`, `system`, and `timezone` (feature `systems-in-folders`).

#### Windows accounts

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

A user can also have `full_name`, `comment`, `user_comment`, `home_directory`, `home_drive`, `logon_script`, `profile_path`,
`workstations`, `microsoft_account`, `given_name`, `surname`, and `password_hint`. `location` and `error` are as for
[`timezone`](#get-apidisksdiskvolumeslabeltimezone).

#### Linux accounts in the API

A volume with `/etc/passwd` or `/etc/shadow` adds a finding with `"system": "linux"` (feature `linux-accounts`):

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

- `password` is `null` when `passwd` points to a `shadow` file that is not there. `algorithm` is `null` when no password is set,
  and `"unrecognized"` for a form that cdexp does not know.
- **`membership_incomplete`** marks a rule whose list of users was too long to read whole. Accounts in the rest do not show it.
- Log lines about an account are in `log_lines` (feature `linux-account-logs`): `file`, `line`, `time`, `time_local`,
  `year_from`, `program`, `action`, `basis`, and what the line names: `uid`, `gid`, `home`, `shell`, `by`, `groups`. The line itself
  is not given. `log_lines` is on each user, each `backup.removed` account, and each `backup.group_changes` entry.
  `log_lines_left_out` counts those after 50. The finding has
  `account_logs`: `files`, `first`, `last`, `log_only`, `without_creation_line`, `notes`. A user can have
  `log_note`. **A link to a line is not proof.**

For what each field means, see [Linux accounts](../user-guide/cli.md#linux-accounts).

#### macOS accounts

A finding has `"system": "macos"`, `artifact`, `users`, `groups`, `deleted_records`, and `notes` (feature `macos-system`).

| Part | Fields |
|---|---|
| A user | `name`, `aliases`, `uid`, `gid`, `primary_group`, `real_name`, `home`, `shell`, `generated_uid`, `service` (one of macOS's own accounts), `hidden`, `disabled`, `secure_token`, `password_hashes` (the kinds only), `hint`, `groups` (nested groups too), `groups_direct`, `created`, `password_set`, `failed_logins`, `last_failed_login`, `file`, `file_written` |
| A group | `name`, `gid`, `users`, `member_uids`, `other_users` (names that are no local account, the first 1,000), `other_users_count`, `other_member_uids_count`, `nested`, `nested_unknown_count`, `generated_uid`, `file` |

Errors: common volume errors, `409 not_indexed`.

### GET /api/disks/{disk}/volumes/{label}/network

The computer name, network adapters, and known networks, as [`cdexp network`](../user-guide/cli.md#network) reads them.

Response `200`: `{"volume", "fs_type", "found": [FINDING, ...]}`

#### Windows networks

A finding has `artifact`, `location`, `logs`, `replay`, `software` (the path of the SOFTWARE hive, or `null`), `control_set`,
`computer_name`, `host_name`, `domain`, `notes`, `adapters`, and `profiles`. If the SOFTWARE hive cannot be read, there is
`software_error`, and the rest is still given.

| Part | Fields |
|---|---|
| `adapters` | `guid`, `key`, `written`, `connection_name`, `description`, `dhcp`, `addresses`, `subnet_masks`, `gateways`, `dns_servers`, `domain`, `dhcp_server`, `lease_obtained`, `lease_expires`, `has_address`, `notes`, `earlier_networks`. Adapters with an address come first |
| `profiles` | `guid`, `key`, `written`, `name`, `description`, `type`, `category` (`public`, `private`, `domain`), `created_local`, `last_connected_local`, `signatures` (`gateway_mac`, `dns_suffix`, `first_network`, `managed`), `source`, `value`, `bssid`, `mode`, `active` |

`type` is the kind of network, such as `wired` or `wireless`.

**`created_local` and `last_connected_local` are local time**, such as `"2023-01-06 09:37:28"`. Windows writes them so.

On Windows XP, wireless networks have `"source": "WZC"`. Then `guid` is the adapter's, `name` the network name, `bssid` the
address of the access point, and `mode` is `infrastructure`, `ad hoc`, or `automatic`. `active` says if these settings were the
last in use. `value` is `Static#NNNN`, or `ActiveSettings` when the settings last in use are not in the preferred list. `written` is
the last write of the interface's key. The dates, `category`, and `signatures` are empty. In other rows (`"source": "NetworkList"`), `value`, `bssid`, `mode`, and `active` are `null`.

#### Linux networks

A finding with `"system": "linux"` (feature `network-linux`) has `artifact`, `host_name`, `host_name_from`, `lease_addresses`,
`resolvers`, `search`, `notes`, and:

| Part | Fields |
|---|---|
| `interfaces` | `name`, `family`, `method`, `address`, `netmask`, `gateway`, `dns`, `mac`, `at_boot`, `source`, `line`, `options`, `ssid`, `connection_type`. An option that can hold a key or password shows `(not shown: ...)` |
| `interface_names` | `name`, `mac` |
| `leases` | `interface`, `address`, `netmask`, `routers`, `dns`, `server`, `domain`, `host_name`, `lease_seconds`, `start`, `renew`, `rebind`, `expire`, `source`; oldest first, in UTC |
| `hosts` | `address`, `names`, `line` |

#### macOS networks

A finding with `"system": "macos"` (feature `macos-system`) has `artifact`, `computer_name`, `local_host_name`, `host_name`,
`notes`, and:

| Part | Fields |
|---|---|
| `services` | In the order that macOS tries them: `id`, `name`, `device`, `type`, `hardware`, `hidden`, `ipv4`, `ipv4_addresses`, `ipv4_masks`, `ipv4_router`, `ipv6`, `ipv6_addresses`, `dns`, `search` |
| `interfaces` | `device`, `mac`, `name`, `type`, `builtin`, `hidden` |
| `leases` | `interface`, `address`, `start`, `length` (seconds), `end`, `router`, `router_mac`, `file` |
| `wifi_files` | The lists of Wi-Fi networks that were read |
| `wifi_settings` | Settings of the older list: `remember_joined`, `admin_for_computer_to_computer`, `admin_for_network_change`, `admin_for_power`, `power`, `auto_hotspot`, `private_mac_mode`, `device_uuid`, `version`, `counter`, `private_mac_rotation_key_time`. Two keys (`PrivateMACAddressDeviceKey`, `PrivateMACAddressRotationKey`) are given as `present` and `size` only |
| `wifi_counts` | `null`, or `file`, `counts`, `last_submitted`, `pending`, `keys`. Each count: `name`, `length`, `partial`, `hex`, `associations`, `internal_associations`, `roams`, `failed_joins`. With `partial`, macOS kept only the start and end of the name |
| `wifi` | The known networks (below) |

Each network in `wifi`. Times are nanoseconds since 1970.

| Group | Fields |
|---|---|
| Name | `name`, `ssid_hex` (when the name is not UTF-8), `key`, `file`, `network_id`, `profile_uuid`, `security`, `preferred` (its place in the older list) |
| Times | `added`, `updated`, `joined_by_user`, `joined_by_system`, `last_connected`, `last_auto_join`, `last_manual_join`, `last_discovered`, `last_disconnect`, `captive_login`, `private_mac_updated`, `private_mac_evaluated`, `broken_backhaul_updated` |
| Reasons and state | `last_disconnect_reason` (a macOS number), `add_reason`, `hidden`, `possibly_hidden`, `personal_hotspot`, `captive`, `disabled`, `temporarily_disabled`, `auto_join_disabled`, `public`, `moving`, `managed_by_mdm`, `system_mode`, `joined_by_system_week`, `two_ghz_seen`, `broken_backhaul`, `roaming_profile` |
| This Mac | `private_mac`: the private address that this Mac used on the network |
| `passpoint` | `null`, or `display_name`, `domain`, `realms` (the first 100), `realms_count`. Such a network has no `name` |
| `access_points` | The first 100: `bssid`, `channel`, `channel_flags`, `dhcp_server`, `dhcpv6_server`, `ipv4_signature`, `ipv6_signature`, `awdl_time`, `last_associated`, `latitude`, `longitude`, `location_accuracy` (metres), `location_time`; with `access_points_count` |
| Lists, each with a `_count` | `other_bssids`, `channels` (`channel`, `time`), `user_preferred_names` (`name`, `time`), `seamless_ssids`, `collocated` (networks at the same place) |
| Other keys | `more`: `key`, `type`, `value`, `count`; `keys_not_read` |
| Older copies | `from_update_history`: from an earlier version of the list, with `archived` and `archived_version`. `same_record_as`: this key shares the record of another, which has the lists |

#### FileZilla

A FileZilla profile adds a finding with `"system": "file-transfer"`: `client`, `artifact`, `user`, `servers`, `tabs`, `notes`,
and `queue` (transfers that still wait: `path`, `said`, `count`, `whole`, `ever`, `ever_read`, `transfers`, `notes`). `queue` is
`null` when it was not read, and `notes` says why.

Errors: common volume errors, `409 not_indexed`.

### GET /api/disks/{disk}/volumes/{label}/system

The product, version, install date, last shutdown, and installed programs, as [`cdexp system`](../user-guide/cli.md#system)
reads them.

Response `200`: `{"volume", "fs_type", "found": [FINDING, ...]}`. A Windows finding has `artifact`, `location`, `logs`, `replay`,
`system` (the path of the SYSTEM hive, or `null`), `notes`, and:

```json
{"key": "Microsoft\\Windows NT\\CurrentVersion", "product_name": "Microsoft Windows XP", "current_version": "5.1",
 "build": "2600", "update_build": null, "service_pack": null, "display_version": null, "edition": null,
 "registered_owner": "Greg Schardt", "registered_organization": "N/A", "system_root": "C:\\WINDOWS",
 "install_date": 1092955707000000000, "install_time": null,
 "control_set": 1, "shutdown_key": "ControlSet001\\Control\\Windows", "shutdown_time": 1093621593109216400,
 "code_pages": {"ansi": 1252, "oem": 437, "mac": 10000, "key": "ControlSet001\\Control\\Nls\\CodePage"},
 "programs": [{"name": "WinPcap 3.01 alpha", "version": null, "publisher": "Politecnico di Torino",
               "install_date": "08/27/2004", "install_location": "C:\\Program Files\\WinPcap",
               "uninstall_command": "\"C:\\Program Files\\WinPcap\\Uninstall.exe\" \"C:\\Program Files\\WinPcap\\install.log\"",
               "display_icon": null, "system_component": false, "parent_key": null, "release_type": null,
               "written": 1093619719121321000, "wow64": false,
               "key": "Microsoft\\Windows\\CurrentVersion\\Uninstall\\WinPcapInst", "user": null, "hive": null, "profile": null}],
 "programs_not_read": [], "programs_hives_not_read": [], "programs_accounts_left_out": false,
 "programs_for_all_not_whole": false,
 "store_packages": [], "store_packages_not_read": [], "store_packages_accounts_left_out": false}
```

- A value that is missing, or not of the type that Windows writes, is `null`.
- `install_date` and `install_time` (Windows 10 and later) are nanoseconds since 1970, in UTC.
- `code_pages`: the character sets of programs with no Unicode (`ansi`), of the command line and of short names on FAT (`oem`), and of old Mac
  files (`mac`). `null` if the `SYSTEM` hive was not read or has none (feature `system-code-pages`).
- A program's `install_date` is text, as its installer wrote it. `written` is the last write of its key. `wow64` marks a 32-bit
  program on 64-bit Windows.
- `system_component` is `true` when the value `SystemComponent` of the key is 1: Windows then leaves the program out of its own list of
  apps. That is usual for a part of another program, and a program can also set the value to hide. `parent_key` and `release_type` are
  the values `ParentKeyName` and `ReleaseType`, which the key of an update can have (feature `program-system-component`).
- `user` is `null` for a program that is installed for all accounts. For one that is installed for one account alone it is the name of
  the profile folder, and `hive` is the path of the `NTUSER.DAT` that has its key. `profile` is the account's folder, such as
  `\\users\\ann`; it is `null` when the `NTUSER.DAT` is not where Windows keeps one. `user` is `SYSTEM` for the hive of that account,
  `System32/config/DEFAULT`, here and in `usb` and `execution` (feature `system-own-hive`). `programs_not_read` names the accounts whose
  `NTUSER.DAT` could not be read, or not in full (500 programs for each): their programs are missing. `programs_hives_not_read` has the
  paths. `programs_accounts_left_out` is `true` when there are more such files than are read. `programs_for_all_not_whole` is `true` when the
  list of the programs for all accounts is not complete: that part of the `SOFTWARE` file is damaged, or has more than are read (feature `system-user-programs`).
- `store_packages` has the packages that are registered for each account, from its `UsrClass.dat`: apps of the Microsoft Store and others, parts
  of Windows, and libraries (feature `store-packages`). Each has `name`, `display_name` (`null` when the registry has only the address of a
  text in the package), `version`, `architecture`, `publisher_id`, `package` (the full name), `location`, `written` (the last write of its
  key), and `user`, `hive` and `profile` as a program has them. At most 1,000 for each account, and 4 MiB of text (less with more than 32 such files). `store_packages_not_read` names the accounts
  whose file could not be read, or not in full. `store_packages_accounts_left_out` is `true` when there are more such files than are read.
- Programs with no display name are only counted, in `programs_unnamed`. At most 10,000 programs are listed.
- If the SYSTEM hive cannot be read, there is `system_error`, and the rest is still given.

**`?against=LABEL`** compares the programs with another indexed volume of the disk, such as `1@vss1` (feature `system-against`).
`programs_against` has `volume`, `added`, `removed`, `changed`, and `not_compared` (the `NTUSER.DAT` files, or the `SOFTWARE` file, that were not read, or not in
full, on one side, each with `why`), or `error`. The same volume gives `400`.

**`guest_clock`**, on a disk inside another source (feature `guest-clock`), compares the last shutdown with the time of the disk
file on the host: `guest_shutdown`, `host_modified`, `offset_seconds` (guest minus host), `host_file`, `host_fs`, `note`. **It is
not a measurement**: if the host wrote the file later, the guest seems to be behind.

**On macOS** (feature `macos-system`): `"system": "macos"`, `artifact`, `product`, `version`, `build`, `computer_name`,
`local_host_name`, `host_name`, `model`, `setup_done`, `os_installs` (`name`, `version`, `time`, `process`), `last_user`, `notes`.

Errors: common volume errors, `409 not_indexed`.

### GET /api/disks/{disk}/volumes/{label}/usb

The USB storage devices that Windows recorded, as [`cdexp usb`](../user-guide/cli.md#usb) reads them (feature `usb`). On macOS
`found` is empty, because macOS keeps no such list: look in the unified logs.

Response `200`: `{"volume", "fs_type", "found": [FINDING, ...]}`. A finding has `artifact`, `location`, `logs`, `replay`,
`software`, `setupapi` (the path of the log, or `null`), `control_set`, `notes`, and these lists:

| List | Fields |
|---|---|
| `devices` | `key`, `class`, `type`, `vendor`, `product`, `revision`, `serial`, `serial_from_device`, `friendly_name`, `parent_id_prefix`, `vid`, `pid`, `usb_candidates`, `key_written`, `installed`, `first_installed`, `last_arrival`, `last_removal`, `setupapi_first_install_local` |
| `mounted` | `name`, `drive_letter`, `volume_guid`, `kind` (`mbr`, `gpt`, `device`, `unknown`), `disk_signature`, `partition_offset`, `partition_guid`, `device`, `serial`, `usbstor`, `device_key`, `device_candidates`, `device_serial`, `tied_by`, `candidates`, `this_disk_volume` |
| `volume_names` | `key`, `label`, `volume_serial`, `device_serial`, `usbstor`, `device_key`, `device_candidates`, `written`, `paired_by`, `candidates`, `volume_guid`, `drive_letter`, `disk_signature`, `partition_offset`, `mounted_by`, `unpaired`, `label_shared_with`, `this_disk_volume` |
| `portable_devices` | `key`, `friendly_name`, `kind` (`volume`, `device (MTP)`, `unknown`), `device_serial`, `vid`, `pid`, `written`, `usbstor`, `device_key`, `device_candidates`; for an MTP device also `usb_key`, `device_description`, `installed`, `first_installed`, `last_arrival`, `last_removal` |
| `mount_points` | `user`, `key`, `volume_guid`, `volume_guid_is`, `share`, `drive_letter`, `written`, `device_serial`, `device_key`, `device_candidates`, `tied_by` |

Times are nanoseconds since 1970 in UTC, or `null`. **Fields that end in `_local` are local time**, such as
`"2015-03-24 09:58:32.859"`.

**How sure is the device?**

- `tied_by` and `paired_by` say how a record was matched to a device. **A value with `not proven` is a guess** by time or
  signature.
- `device_key` is `null` when several devices have the same serial number and nothing tells them apart. `device_candidates` then
  lists them. `usb_candidates` does the same for `vid` and `pid`.
- `candidates` lists the possible devices when more than one fits.
- These lists have at most 8 items. `device_candidates_more`, `usb_candidates_more`, and `candidates_more` count the rest.
- `this_disk_volume`: the record is about the examined disk itself.

With the log of Windows XP, a device also has `setupapi_log`, `setupapi_unfinished_local`, and `setupapi_unfinished`
(`"error line"`, `"no success line"`, or `null`). The first install is then the first one that the log still holds and says was
finished.

### GET /api/disks/{disk}/volumes/{label}/registry

One key of a registry file on this volume, as [`cdexp reg`](../user-guide/cli.md#reg) reads it, with its transaction logs applied.

| Query parameter | Default | Meaning |
|---|---|---|
| `hive` | required | The path of the registry file. Case is ignored on NTFS, FAT, exFAT, and ReFS |
| `key` | root | The key path, with `\\` or `/` |
| `segments` | none | Use it in place of `key` when a name holds `/` or `\\`: a JSON list of names from the root, such as `["Software","JavaSoft","Prefs","/I/P/Scan"]` (feature `registry-segments`) |
| `out_of_sequence` | false | Apply the log entries that are left out by default: the ones that do not follow the file's sequence number and are not shown to be newer than the file, the ones that follow it and are older than the file, or, where entries that follow are applied and newer ones come after a gap, those newer ones in their place. **What is shown can be older than the file.** A note says what was applied. `replay.out_of_sequence` is `true` when entries that do not follow were applied, asked for or not (feature `registry-newer-logs`) |
| `without_logs` | false | Show the file alone, with no logs applied. A note names the logs that were left out. Not with `out_of_sequence` (`400`) (feature `registry-without-logs`) |
| `clock_corrected` | false | Also give `written_corrected`, `written_estimated`, and `clock_note` for each key, from the clock changes that Windows logged. The response then also has `clock_corrected` (counts) and `clock_notes`. NTFS only (else `400`). The first call can take a minute |

Response `200`: `{"hive", "path", "written", "subkeys": [{"name", "written"}], "values": [{"name", "type", "data"}], "notes",
"replay": {...}}`

- `type` is `REG_SZ`, `REG_DWORD`, and so on. `data` is text, a number, a list of texts, or hex.
- **`data_hex` has the bytes when `data` does not show all of them**, for example when text follows the end of a string. `note`
  gives the reason, or how much was lost in a damaged file.
- Some programs write 8-bit text where Windows expects 16-bit text. When the bytes are 8-bit text, `data` is that text, and `note`
  gives what a Windows program reads. When they only **may** be, `data` is what Windows reads, and `note` gives the other text.
- A value that cannot be read as its type has `error`.
- The default value has the name `(Default)` and `"default": true`. A value that really has that name has no `default`.
- `case_duplicate: true` marks names that differ only in case. Windows never writes such names. `key` matches the exact name
  first (feature `registry-case-duplicates`).
- At most 10,000 subkeys and 10,000 values are given. `notes` says when there are more, and what could not be read.

Errors: common volume errors, `409 not_indexed`, `400 bad_request`, `404 not_found`, `404 no_key`, `422 unreadable`.

### GET /api/disks/{disk}/volumes/{label}/find

Searches the whole volume by name.

| Query parameter | Default | Meaning |
|---|---|---|
| `pattern` | required, or `*` with `with` | `*` matches any text and `?` one character. It is compared with each name, and separately with each stream name. The case of letters is ignored, and a letter with an accent matches in both ways that it can be stored. **To find text inside a name, write `*TEXT*`** |
| `deleted` | `1` | `0` leaves out deleted entries; `only` gives only deleted entries |
| `under` | none | Only entries inside this folder |
| `kind` | none | One or more of `file`, `dir`, `symlink`, `junction`, `other`, with commas |
| `exclude` | none | Leave out paths that match. Can be repeated, up to 64 times (feature `find-excludes`) |
| `with` | none | Only entries that have all of these, with commas: `ea`, `encrypted`, `mac-dataless`, `mac-hidden`, `metacopy`, `object-id`, `odd-short-name`, `recalled`, `short-name`, `truncated-times`, `txf`, `unusual-ea`, and the other `--with` values of [`cdexp find`](../user-guide/cli.md#find). A value that does not apply to the file system gives `400 bad_request` |
| `created_after`, `created_before`, `modified_after`, `modified_before` | none | ISO 8601 times, UTC unless they give an offset. **An entry without that time is left out.** FAT times are compared as if they were UTC (feature `find-times`) |
| `changed_after`, `changed_before` | none | The same for the metadata change time (feature `find-changed`) |
| `utc_offset` | none | exFAT: only entries with a time at this UTC offset (`+04:00`), or `none`. No pattern is needed |
| `mode` | none | Unix file systems: `setuid`, `setgid`, `sticky`, `world-writable`, or octal. No pattern is needed (feature `find-mode`) |
| `type` | none | Only files whose contents are of these types, as [`find --type`](../user-guide/cli.md#find-by-type). No pattern is needed (feature `find-type`) |
| `limit` | `5000` | Entries in one answer, 1 to 20000 (feature `find-pages`) |
| `offset` | `0` | Entries to skip. For the next page, add the number of entries that you got. A large `limit` costs less than many pages |
| `index_build` | none | The `X-Cdexp-Index-Build` of the page before. `409 index_changed` if the index was built again, because the pages can then differ |

`limit` and `offset` cannot be used with `type`, with `type_mismatch`, or with a `with` value that reads inodes (`ea`, `user-ea`,
`acl`).

These parameters add fields. Each one reads more of the disk:

| Parameter | Adds |
|---|---|
| `types=1` | `file_type` and `type_mismatch` |
| `type_mismatch=1` | The same, and keeps only files whose contents do not fit their extension (reads at most 200,000 files) |
| `owner=1` | `owner`, on ext |
| `allocated=1` | `allocated`: the bytes that the file takes on the volume. `null` when not known, for example for contents kept in the file's own record. Holes take no space. It can be more than `size`, and is 0 for an empty file. On F2FS, EROFS, and ReiserFS it can be up to a block too small. **For a deleted file, another file can hold those blocks now** (feature `find-allocated`) |
| `shared=1` | `shared_bytes`, `shared_with` (up to 5 paths), `shared_with_more`, `shared_cut` (the count is not complete): what other live entries share, such as clones and hard links. Deleted entries are not counted. All four are `null` for a folder, a stream, an entry that is not in the index, and encrypted APFS. Run the `owner` analysis first, or you get `409 extents_not_built` (feature `find-shared`) |

`ls` takes `types`, `owner`, `allocated`, and `shared` too.

Response `200`: [entries](#entry), sorted by path. With `ea`, `user-ea`, or `acl`, each has `xattr_names` (the first 32) and
`xattr_count`.

| Header | Meaning |
|---|---|
| `X-Cdexp-Truncated` | `1`: more entries matched, or not all files were read |
| `X-Cdexp-Unread` | `1`: a folder that could not be read when the index was built can hold matches. **No match is then not an absence** |
| `X-Cdexp-Note` | Which folders those are, or how many files were read and matched (percent-encoded) |
| `X-Cdexp-Index-Build` | The build of the index, for `index_build` |

`type` reads at most 100,000 files and leaves out alternate data streams.

Errors: common volume errors, `409 not_indexed`, `409 index_changed`, `409 extents_not_built`, `400 bad_pattern`,
`400 bad_request`.

### POST /api/disks/{disk}/volumes/{label}/download-ticket

Makes a ticket for one download.

```json
{"path": "/Users/alice/Downloads/invoice.pdf", "ref": 115912, "stream": "Zone.Identifier"}
```

| Field | Required | Meaning |
|---|---|---|
| `path` | yes | A path, or `@N` |
| `ref` | no | Chooses among entries that share the path |
| `stream` | no | An NTFS stream. With `variant` `ea`: the name of the extended attribute (feature `linux-xattr-download`) |
| `variant` | no | See [download](#get-apidisksdiskvolumeslabeldownload) |
| `deleted` | no | `true`: the entry is a deleted one. **Send it for a deleted row with no `ref`**, or you can get a live file with the same path (feature `slack-live-namesake`) |
| `confirm_known_bad` | no | `true`: download a file that a `hashset` job matched to a known-bad set (feature `known-bad-confirm`) |

Response `201`: `{"ticket": "TICKET", "expires_in": 60}`. A ticket is good for 60 seconds, one use, and this one file.

| Status | Code | When |
|---|---|---|
| 404 | `not_found`, `no_stream` | No such entry or stream |
| 400 | `is_directory` | A folder: use export |
| 400 | `bad_ref` | `ref` is not a whole number |
| 409 | `not_indexed` | The volume has no index |
| 409 | `known_bad` | The file matched a known-bad set, and you did not confirm. `sets` names the sets. With `marks_unread` in place of `sets`, the marks kept for the disk could not be read, and each of its files is asked about. A download with the token needs `confirm_known_bad=1` |

Also the common volume errors. In `ls` and `find`, such files have `known_bad`, with the sets. The server keeps the
matches of a saved disk until the disk is removed, and those of another disk until it stops.

### GET /api/settings

The settings of the graphical interface.

| Setting | Default | Meaning |
|---|---|---|
| `confirm_known_bad` | `true` | Ask before you download a file that matched a known-bad set (feature `known-bad-confirm`) |
| `reuse_unversioned_reads` | `false` | For a web source with no strong version marker: use bytes that were read before, without asking the source again. It applies when a disk is opened, and to the command line too (feature `reuse-unversioned-setting`). See [Files, keys and caches](../user-guide/cli.md#files-keys-and-caches) |

### POST /api/settings

Changes settings: `{"confirm_known_bad": false}`. The response has all of them. A wrong setting or value gives `400 bad_request`.
With a case open, the change is recorded.

### GET /api/cache and POST /api/cache/clear

The folders that the cache keeps for local images, as [`cdexp cache`](../user-guide/cli.md#cache) gives them (feature
`cache-folders`). `GET` gives `cache`, the folder of the cache, and `states`: for each state its `meaning`, the number of `folders`,
their `bytes`, and `can_be_cleared`. It changes nothing.

`POST /api/cache/clear` with `{"state": "missing"}` deletes the folders of one state: `missing`, `changed`, or `old`. The response
has `deleted`, `deleted_bytes`, the new `states`, and `left`: the number of folders that are in use, were written to in the last
hour, or could not be removed whole. `leftovers` is the number of names in the cache that begin with `deleting-local-` and could not
be removed. Another state gives `400 bad_request`. With a case open, the deletion is recorded.

### GET /api/disks/{disk}/volumes/{label}/view

The first bytes of a file, for a viewer (feature `file-viewer`). It takes `path`, `ref`, `stream`, `deleted`, and
`confirm_known_bad`, and needs the token, not a ticket.

It reads up to the setting `viewer_max_bytes` (default 8 MiB, at most 100 MiB). `X-Cdexp-Size` gives the size of the file,
`X-Cdexp-View-Cap` the limit, and `X-Cdexp-View-Cut` is `1` when the file is longer. A file over 100 MiB gives
`413 too_large_to_view`: download it. An open case records the SHA-256 and size of what was sent.

### GET /api/disks/{disk}/volumes/{label}/download

Downloads a file or an NTFS stream.

| Form | Parameters |
|---|---|
| With a ticket | `ticket`. Other parameters that name a file are ignored |
| With the token | `path`, and optionally `ref`, `stream`, `variant`, `deleted=1`, as for a [ticket](#post-apidisksdiskvolumeslabeldownload-ticket) |

**To download a part**, add `offset` and `length`, or `tail`, in bytes (decimal, or hex with `0x`). This does not work with a
`variant` (feature `download-range`). The parts of a file, joined, are the same as the whole download. An `offset` after the end
gives no bytes. `tail` counts from the recorded size. If the data ends before that size, the read fails.

**Read to the end of the stream.** There is no `Content-Length`, because the recorded size of a file can be wrong. An HTTP/1.1
download is complete only when its last, empty chunk comes. If a read fails, the server cuts the connection, so you never get a
file that only looks complete.

#### Other contents of a file

`variant` asks for something else than the normal contents, as the options of [`cat`](../user-guide/cli.md#cat) do:

| `variant` | What you get |
|---|---|
| `slack` | The bytes after the end of the file, in its last cluster |
| `record-slack` | The unused bytes of its file record |
| `raw` | The clusters as they are on the disk. The part that the file never wrote often holds data of a deleted file |
| `dir-data` | The hidden `$DATA` of a folder |
| `before-recall` | A deduplicated file as it was before it was last written to |
| `ea` | One extended attribute, named in `stream`. An entry's `ea_values` show only the first 4 KiB (feature `download-ea`) |

#### Headers that qualify the contents

**Read these before you use the contents or their hash as evidence.** Text in them is percent-encoded.

| Header | When | Meaning |
|---|---|---|
| `X-Cdexp-Kind`, `X-Cdexp-Link`, `X-Cdexp-Link-Cut` | A link | For a symbolic link, the download is the text of the target, not a file's contents. The target is given up to 4,000 characters |
| `X-Cdexp-Encrypted` | A file that is encrypted | `efs` (NTFS and ReFS) or `fscrypt` (ext4 and F2FS). **The bytes are the encrypted ones, as they are stored.** A hash of them is not the hash of the file's own contents, and a search in them finds nothing. Not given for `slack`, `record-slack`, and `ea` (feature `encrypted-said`) |
| `X-Cdexp-Cut-Short` | A cut archive | How much of the file is there. A download is broken off there: the connection is cut. `view` ends normally |
| `X-Cdexp-Never-Read` | Sectors that could not be read at acquisition | How many bytes, and where. **A hash of the download is not the file's.** For a file over 16 MiB it can say that this is not known yet. Not given for `slack`, `record-slack`, and `ea` |
| `X-Cdexp-Damage-Passed` | Damage on the volume | The file was found or read past damage, or it is a compressed EROFS file whose whole index is zeros. **Its bytes and hash can be wrong.** For a large file on Btrfs, read the entry again after the download (feature `damage-passed`) |
| `X-Cdexp-Data-Errors` | A floppy image | Bytes that were read with an error. They can be right (feature `floppy-data-errors`) |
| `X-Cdexp-Recovery` | A deleted file | Two numbers: the clusters read, and how many are in use again, so that those bytes are a later file's. Or `unknown`, also when another deleted file names the same free clusters. **0 in use means free now, not proven to be this file's.** No header: the file is not deleted, or it is a deleted file that is empty or kept in its MFT record (feature `deleted-clusters-in-use`) |
| `X-Cdexp-Only-Zeros` | A deleted file | It reads as zeros: `whole`, or `first N` bytes that were looked at. The disk does not say why (feature `only-zeros`) |
| `X-Cdexp-Second-Fat` | A damaged FAT | Two numbers: the links of the file's chain that came from the second FAT, and all its links |

The file name is in `Content-Disposition`, with `_STREAM` or `.VARIANT` added.

| Status | Code | When |
|---|---|---|
| 401 | `bad_ticket` | The ticket is unknown, too old, used, or for another disk or volume. A wrong use spends it |
| 404, 400, 409 | as for a ticket | The entry cannot be downloaded |
| 423 | `locked` | No saved key opens the volume |
| 502 | `read_failed` | The first part could not be read |
| 422 | `unreadable` | `variant` `ea`: the value of the attribute could not be read |

`HEAD` checks a ticket and does not spend it. During a download, other downloads, exports, and index builds of the volume wait.

### GET /api/disks/{disk}/unread

The parts of a range that the disk image says could not be read at acquisition. The image has zeros there, **not the bytes of the
evidence**. Use it to check a range before you rely on its hash. It reads nothing from the evidence (feature `unread-route`).

| Query | Meaning |
|---|---|
| `volume` | A volume. Then all offsets are the volume's |
| `offset`, `length` | The range (default: all) |
| `ranges` | Up to 256 ranges, as `OFFSET:LENGTH` with commas (feature `unread-many`) |

Response `200`: `volume`, `offset`, `length`, `known`, `unread_bytes`, `range_count`, `ranges` (the first 1,000), `truncated`. With
`ranges`: `volume`, `known`, `unread_bytes`, and `results`, one for each range.

**`known: false` means that nothing is known**, and `unread_bytes` is then `null`. It does not mean that everything was read. `note`
says why: for example, a raw image keeps no such record, or the volume is not one range of the disk (LVM, a storage space, a shadow
copy). With `ranges`, bytes that are in two ranges count twice.

Errors: `400 bad_request`, `400 past_end`.

### GET /api/disks/{disk}/carve-plan

What a carve of the disk takes, to say it before the carve starts (feature `carve-plan`). It reads no data of the disk for this and
writes nothing.

| Query | Meaning |
|---|---|
| `volume` | A volume. Without it, the whole disk |

| Field | Meaning |
|---|---|
| `photorec` | The version of PhotoRec, or `null` |
| `problem` | Why PhotoRec cannot be used (it is not installed, or it does not run), or `null` |
| `size` | The size of the disk or of the volume, in bytes |
| `copied` | The size of the copy that is first made on this computer. `0`: PhotoRec reads the image file itself. The data for the copy of a cloud disk is downloaded. That is usually less than this number: areas that were never stored are not read, and neither are blocks that are in the cache |
| `needed` | The bytes that must be free for this: `copied`, and 1 GiB |
| `free` | The bytes that are free where the copy goes, or `null` if this cannot be read. The carve is then refused |
| `types` | The file types that a carve looks for when `types` is not given |

Errors: `404 no_disk`, `404 no_volume`, `423 locked`.

### GET /api/disks/{disk}/bytes

Raw bytes at an offset, as JSON, like `cdexp read`.

| Parameter | Meaning |
|---|---|
| `offset` | Required. Decimal, or hex with `0x` |
| `length` | At most 65536 (default 512) |
| `volume` | A volume, or `at:OFFSET[:SIZE]`. The bytes are decrypted when the volume is unlocked. Without it, the disk |
| `decode` | `fat`: also give `fat_entries`, the bytes read as FAT folder entries (feature `fat-entries`) |

```json
{"volume": null, "offset": 446, "length": 32, "size": 41943040, "read": 32, "base64": "AAAB...",
 "hex": ["0000000001be  00 00 02 00 0b fe 3f 04  01 00 00 00 ff 3f 01 00  |......?......?..|", "..."]}
```

`read` is less than `length` at the end of the disk or volume.

| Status | Code | When |
|---|---|---|
| 400 | `bad_request` | A wrong number, or a `length` over 65536 |
| 400 | `past_end` | `offset` is at or after the end; `size` is given (feature `raw-past-end`) |
| 404 | `no_disk`, `no_volume` | |
| 423 | `locked` | The volume is locked. You can still read the disk itself, which is encrypted there |
| 502 | `read_failed` | The source could not be read |
| 503 | `source_waiting` | Another read waits for the source to return. Try again later |

### POST /api/disks/{disk}/raw-ticket

Makes a ticket for [`GET .../raw`](#get-apidisksdiskraw): `{"offset": 1048576, "length": 4194304, "volume": "1"}`. There is no
limit on the length. Response `201`: `{"ticket": "TICKET", "expires_in": 60}`. The first use spends it, even on another disk.

### GET /api/disks/{disk}/raw

Downloads raw bytes, with `ticket`, or with the token and the parameters of [`bytes`](#get-apidisksdiskbytes) and no length limit.
The download ends at the end of the disk or volume.

If a read fails after the first byte, the connection is cut. **To go on, ask again from `offset` plus the bytes that you have.**
If that is the end, you get `400 past_end`: nothing was left to read. The server waits up to 240 seconds for a source that does not
answer, so set a longer timeout in your program, for example 600 seconds (feature `raw-outage-wait`).

### POST /api/disks/{disk}/volumes/{label}/export

Copies files to a folder on the server's computer, with their hashes and a manifest, like `cdexp cp`. See
[the manifest](../user-guide/cli.md#the-manifest).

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
| `paths` | yes | | A list. Each item is a path, `"@N"`, or `{"path", "ref", "stream", "deleted"}`. `stream` exports one alternate data stream. For `deleted`, see [download-ticket](#post-apidisksdiskvolumeslabeldownload-ticket) |
| `output` | yes | | The full path of the output folder, made if missing |
| `recursive` | no | `true` | Export folders with their contents. If `false`, a folder is an error |
| `deleted` | no | `false` | Also deleted entries inside folders. An entry that you name is copied even when it is deleted |
| `streams` | no | `true` | Also alternate data streams, as `NAME[STREAM]` |
| `output_identity` | no | | `{"device", "inode"}`: the folder that you checked. See below (feature `export-output-identity`) |

Response `202`: `{"job": JOB}`.

The job never overwrites a file. **It goes on when a file fails**: look in the job's `errors`, `not_whole`, `cut_short`,
`known_bad`, and `left_out` (see [Job](#job)). The message has the counts: `Exported X of Y file(s) to FOLDER`.

#### Write only to a folder that you checked

A path can name another folder a moment after you check it. With `output_identity`, the export is tied to one folder: give its
device number and file number (`st_dev` and `st_ino`), as whole numbers or text.

- The folder must exist. It is opened once, before the job starts, and never through a link.
- Each file is made inside that open folder, never through a link and never over a file. If a link is found later under the folder,
  that file is not exported (`NOT EXPORTED`). If the link is in place of the manifest, the job stops.
- If it is not the folder that you named, you get `409 output_changed`, and nothing is written.
- In the manifest, `output` is then the place **inside the folder**, not a full path.
- The job has `output_identity` and `output_path_names_it`. **`false` means that the path names another folder now, or nothing**;
  the message says so too.

| Status | Code | When |
|---|---|---|
| 409 | `output_changed` | The folder is not there, is a link, or is not the one that you named |
| 400 | `bad_output_identity` | `output_identity` is not two whole numbers |
| 501 | `output_identity_unsupported` | This computer cannot write in that way |
| 400 | `bad_paths`, `bad_output` | A wrong `paths` or `output` |
| 404 | `not_found` | An item does not exist |
| 400 | `is_directory` | A folder with `recursive: false` |
| 400 | `bad_ref` | A `ref` is not a whole number |
| 409 | `not_indexed` | The volume has no index |

Also the common volume errors.

### GET /api/jobs

All [jobs](#job) since the server started or the list was cleared, oldest first.

### DELETE /api/jobs

Removes the jobs that do not run. The response has the jobs that are left.

### POST /api/jobs/{id}/cancel

Asks a job to stop. There is no body. The response is the [job](#job), with `cancel_requested: true` until it ends.

- **Export:** stops before the next file. The file that was being copied is removed.
- **Index build:** the unfinished index is never used. An older index stays.
- **Analysis:** the rows found so far are kept, and `partial_rows` counts them. The summary has `cancelled: true`, and the first
  note says how far the job got. **They are not the whole result**, and notes that a full run gives at its end can be missing
  (feature `analysis-partial`).

Errors: `404 no_job`.

#### A pattern that takes too long

A regular expression that you give (to `grep`, `text-logs`, `systemd-journal`, `search-index`, or `unified-log`) is stopped after 10
seconds on one text, or 60 seconds on one piece of a file (about 4 MiB) or on 256 matches in it (feature `pattern-timeout`). The
job then has `status` `error` and `error_code` `pattern_timeout`, and the summary has `pattern_timeout: true`. Rows found before
that are kept.

**The search did not end. Do not report that something is absent.**

## Parity with the command line

Where to find each command in the graphical interface and in the API. The analyses use the same code and options as the command
line, and save the same files. `—` means that there is none.

| Command | Graphical interface | API |
|---|---|---|
| `add`, `sources`, `remove` | Add disk…, the Explorer tree, Remove | `POST /api/disks`, `GET /api/disks`, `DELETE /api/disks/{disk}` |
| `info`, `pageranges` | Disk overview, Page ranges… | `GET /api/disks/{disk}`, analysis `pageranges` |
| `index` | Build index, Rebuild index | `POST .../index` |
| `ls`, `tree`, `stat` | Folder view, tree, Properties | `ls`, `entry` |
| `find` | Search | `find` |
| `cat` | Download, and the other Download commands | `download-ticket`, with `variant` |
| `read` | — | `GET /api/disks/{disk}/bytes`, `raw-ticket`, `raw` |
| `volinfo` | Properties of a volume | `GET .../metadata` |
| `encoding` | Character set of old names (Properties of a disk) | `GET .../encoding`, `POST /api/disks/{disk}/encoding` |
| `zone`, `timezone` | Time zone (volume menu) | `GET .../zone`, `POST /api/disks/{disk}/zone`, `GET .../timezone` |
| `accounts`, `network`, `system`, `usb` | Accounts…, Network…, System…, USB devices… | `GET .../accounts`, `network`, `system`, `usb` |
| `reg` | Registry… | `GET .../registry` |
| `hashsets list` | Hash sets… | `GET /api/hashsets` (names and kinds, not paths) |
| `hashsets add`, `hashsets remove` | — | —. Register sets on the command line: an API program cannot name a file on this computer for cdexp to open |
| `cp` | Export… | `POST .../export` |
| `collect` | Collect… | Analysis `collect` |
| `unlock` | Unlock…, Archive password… | `POST .../unlock` |
| `unlock -v image` | Image password (on the page of the locked disk) | `POST /api/disks/{disk}/unlock-image` |
| `diff` | Compare with… | Analysis `diff` |
| `timeline` | Timeline… | Analysis `timeline` |
| `carve` | — | Analysis `carve` |
| `doctor`, `reproduce` | — | — |
| `check-volume`, `check-times`, `journal`, `index-slack`, `logfile`, `dedup`, `mlog`, `fat-orphans`, `udf-history`, `check-archive` | Analyze menu | Analyses of the same names. In the API, `check-archive` lists every member unless `all` is false |
| `azure tenants`, `blobs`, `disks`, `open`, `renew`, `preserve`, `close`, `locate`, `place` | Azure view and the Explorer tree | `/api/azure/...`, `POST /api/disks/{disk}/locate`, `place` |
| `aws accounts`, `disks`, `open`, `preserve`, `close` | AWS view | `/api/aws/...` |
| `gcp projects`, `disks`, `open`, `preserve`, `close`, `cleanup` | Google Cloud view | `/api/gcp/...` |
| `check-disk`, `check-image` | Check disk…, Check image… | Analyses for the whole disk |
| `about` | About (title bar) | `GET /api/info` |
| `limits` | — | `GET /api/limits` |
| `cache` | `--clear STATE --yes`: `state` | `GET /api/cache`, `POST /api/cache/clear` |
| `validation` | — | `GET /api/validation` |
| `gui`, `--version` | The title bar shows the version | `GET /api/info` |
| `case open`, `authority`, `close`, `verify`, `report` | The case button (title bar) | `/api/case/...` |

### Analyses

Start an analysis with `POST /api/disks/{disk}/volumes/{label}/analysis/{kind}` and a JSON body of options. All options are
optional unless marked. For the whole disk, use `POST /api/disks/{disk}/analysis/{kind}` (`pageranges`, `check-disk`,
`check-image`, and `carve`, which also works on a volume).

Response `202`: `{"job": Job}`. When the [job](#job) is done, get the rows with [`GET /api/jobs/{id}/result`](#get-apijobsidresult).

**When there are no rows**, `summary.no_rows` says why: `not read`, `left out`, `not found`, or `empty`. The first note starts
`0 rows:`. See [No rows, and why](../user-guide/cli.md#no-rows-and-why). A job that ended early before it found a row has `not read`,
and its first note starts `INCOMPLETE:`.

- `clock_corrected: true` (NTFS) adds `time_corrected`, `clock_note`, and `time_estimated` for times that this Windows wrote while its
  clock was wrong. See [`clock-changes`](../user-guide/cli.md#clock-changes).
- Wrong options, or a volume that the analysis does not support, give `400 bad_request` with a message.
- A failure during the job gives `status` `error` and the same message as the command line.
- **An image that does not verify is still a `done` job**: its summary has `"verified": false`.

| For | Analyses |
|---|---|
| Windows | [`burns`](#burns), [`clock-changes`](#clock-changes), [`evtx`](#evtx), [`execution`](#execution), [`explorer`](#explorer), [`jumplists`](#jumplists), [`launched`](#launched), [`lnk`](#lnk), [`prefetch`](#prefetch), [`ps-history`](#ps-history), [`recycle-bin`](#recycle-bin), [`search-index`](#search-index), [`shellbags`](#shellbags), [`srum`](#srum), [`sticky-notes`](#sticky-notes), [`tasks`](#tasks) |
| NTFS and ReFS | [`check-times`](#check-times), [`check-volume`](#check-volume), [`dedup`](#dedup), [`index-slack`](#index-slack), [`journal`](#journal), [`logfile`](#logfile), [`mft-search`](#mft-search), [`mlog`](#mlog) |
| Linux and servers | [`containers`](#containers), [`linuxaudit`](#linuxaudit), [`logins`](#logins), [`packages`](#packages), [`systemd-journal`](#systemd-journal), [`text-logs`](#text-logs), [`webapps`](#webapps) |
| macOS | [`biome`](#biome), [`ds-store`](#ds-store), [`fsevents`](#fsevents), [`installs`](#installs), [`persistence`](#persistence), [`quarantine`](#quarantine), [`recent`](#recent), [`spotlight`](#spotlight), [`tcc`](#tcc), [`unified-log`](#unified-log) |
| Deleted data on other file systems | [`ext-deleted`](#ext-deleted), [`ext-journal`](#ext-journal), [`f2fs-deleted`](#f2fs-deleted), [`fat-orphans`](#fat-orphans), [`free-search`](#free-search), [`reiserfs-deleted`](#reiserfs-deleted), [`udf-history`](#udf-history), [`xfs-deleted`](#xfs-deleted), [`xfs-log`](#xfs-log), [`zfs-history`](#zfs-history) |
| Mail, browsers, and programs | [`ai-agents`](#ai-agents), [`ai-settings`](#ai-settings), [`browser-history`](#browser-history), [`browser-profiles`](#browser-profiles), [`forte-agent`](#forte-agent), [`google-drive`](#google-drive), [`mail`](#mail), [`pcap`](#pcap), [`sqlite`](#sqlite) |
| Files and contents | [`check-archive`](#check-archive), [`collect`](#collect), [`crypto-inventory`](#crypto-inventory), [`diff`](#diff), [`doc-meta`](#doc-meta), [`exif`](#exif), [`grep`](#grep), [`hashset`](#hashset), [`owner`](#owner), [`timeline`](#timeline), [`yara`](#yara), [`zipscan`](#zipscan) |
| Whole disk or volume | [`carve`](#carve), [`check-disk`](#check-disk), [`check-image`](#check-image), [`nonzero-map`](#nonzero-map), [`pageranges`](#pageranges) |

#### check-volume

**Options:**

- `extract_bad`, `extract_slack`, `extract_unowned`: the full path of a folders
- `ram_slack`: `true` or `false` (NTFS)
- `integrity`: `true` or `false` (ReFS; Btrfs: also check all data that has a checksum)

**Rows:** findings

**Formats:** `txt`, `json`

#### check-times

**Options:** `path` (`PATH`), `only`: list (`--only`), `history`: `true` or `false`, `also`: list of `NAME[:VOLUME]`, saved disks only (`400 bad_request` otherwise)

**Rows:** findings

**Formats:** `txt`, `json`

#### journal

**Options:**

- `reason`: list
- `since`
- `until`: ISO 8601
- `name`: glob (also keeps a RENAME_NEW_NAME row whose `renamed_from` ends in a matching name)
- `ref`: int, or `"SEGMENT-SEQUENCE"`
- `under`: a folder path
- `keep_unresolved`: `true` or `false`
- `exclude`: list of path globs
- `closes_only`: `true` or `false` (one row per change, its CLOSE record)
- `lifecycle_reason`: list of reasons, with `lifecycles` true: only the lifecycles holding one, each whole (feature `journal-lifecycle-reason`)
- `rules`: `"default"`
- `summary`: `true` or `false`
- `clock_corrected`: `true` or `false` (true: `time_corrected` and `clock_note` for each record written on a wrong clock; NTFS; not with `summary` or `lifecycles`; no `bodyfile` then)

**Rows:** records (none with `summary`), among their columns `file_now` (on NTFS: the record's own file, by MFT segment and sequence, `on the volume` now or `deleted`, its record free or holding another file), `path_now` (that file's path today), `path_before_delete`, `took_name_of`, `name_taken_by` and `recycled` (what the record has to do with a Recycle Bin, and on what basis: moved into it, deleted from it and where it was before, or `perhaps a move into the Recycle Bin, not certain`; null otherwise; feature `journal-recycled`)

- `summary.moved_to_bin` counts the files and folders renamed into a bin in the whole journal
- With `since` or `until`, `summary.left_out_no_time` when that is not 0: the records that fit the other filters and have no time known in UTC, not among the rows (feature `left-out-no-time`)

**Formats:** `csv`, `json`, `bodyfile`; with `summary`: `txt`, `json`

#### logfile

**Options:**

- `record`: int (`--record`)
- NTFS only

**Rows:** log records

**Formats:** `csv`, `json`, `bodyfile`

#### dedup

**Options:**

- `extract`: the full path of a folder (`--extract`), `max_size`: bytes (`--max-size`, default 16 GiB, 0 for none)
- NTFS only

**Rows:** chunk store streams

**Formats:** `csv`, `json`

#### mlog

**Options:** (none; ReFS only)

**Rows:** events

**Formats:** `csv`, `json`, `bodyfile`

#### udf-history

**Options:**

- `extract`: the full path of a folder (`--extract`), `hash`: false (`--no-hash`)
- UDF only

**Rows:** entries found in earlier versions of the directories and no longer in the current tree: `path`, `kind`, `size`, `file_type`, `type_mismatch`, `earlier_names`, `renamed` and `renamed_json` (when it got another name in its folder; feature `udf-renamed`), `unique_id`, `entry_offset` (the file opens as `path=@at:ENTRY_OFFSET`), `versions`, `contents` (with `; only zeros: ...` after it where all that was hashed is zeros; feature `only-zeros`), `data_runs`, `data_map`, `runs_complete`, `unread_bytes` (feature `udf-history-unread-bytes`: bytes of the runs in sectors the image says its acquisition could not read, which are zeros in the image; null when the image keeps no such record; the summary's `rows_with_unread_bytes` counts the rows that have some), times, `sha256`, `extracted`

**Formats:** `csv`, `json`

#### recycle-bin

**Options:**

- `path` (optional, a string or a list: record files anywhere, or folders, as the CLI's `PATH`; `recycle-bin-paths`)
- `contents_info`: true to type and hash each item's contents, on the volume or else in a shadow copy (`recycle-bin-contents-info`)
- Works on any file system

**Rows:** One row per item the Recycle Bin's records (INFO2, $I) name, with `original_path`, `deleted`, `size`, `format`, `user`, `record`, `drive`, `purged`, `contents`, `contents_type`, `contents_type_mismatch`, `contents_sha256`, `record_file`, `record_file_deleted`, and:

- `contents_kind` (on NTFS, an item not on the volume names the shadow copies holding it: `not on the volume; in shadow copy 1@vss1:/$Recycle.Bin/S-1-5-21-.../$R55Z163 (a folder) (read it with -v LABEL@vssN)`, the copy's label and the path in it)
- `contents_read_from` (with `contents_info`; else null)
- `members` and `members_total` (a recycled folder's files on the volume: `path` within it and `size`, at most 100; and their count)
- `folder_was_empty` (whether a recycled folder was empty when it was deleted: a string starting `no`, `yes` or `cannot be told`, then its basis; null for a file; feature `recycle-bin-was-empty`)
- `note`

**Formats:** `csv`, `json`

#### evtx

Windows event logs. Works on any file system.

| Option | Meaning |
|---|---|
| `path` | A log file, a folder with logs, or a list of them. Default: `/Windows/System32/winevt/Logs` |
| `ids` | A list of event IDs, 0 to 65535 |
| `providers` | A list of provider names, in any case |
| `events` | A list of `"PROVIDER:ID"`: only these pairs (feature `evtx-event-pairs`) |
| `after`, `before` | ISO 8601 times. `after` is included, `before` is not |
| `sort` | `"record"` (default): each file in the order of its records. `"time"`: all rows by `time_created` |
| `free` | `true`, on NTFS and ext: also look for pieces of event logs in the free space. It reads all of the free space |
| `clock_corrected` | `true`, on NTFS: add `time_corrected` and `clock_note` for records written on a wrong clock (feature `clock-corrected-evtx-prefetch`) |
| `ranges` | `true`: one row for each log, not for each record. See below (feature `evtx-ranges`) |

**Rows:** One row per record: `file`, `record`, `time_created`, `event_id`, `level`, `provider`, `channel`, `computer`, `user_sid`,
`data` (JSON), `chunk`, `recovered`, `header_time`. `recovered` says why the header of the file does not count this record, or is `null`.
`header_time` is the time in the header of the record, when that is not `time_created`; else `null` (feature `evtx-header-time`).

The notes name damaged chunks and records. The summary has `files`, `records`, `shown`, `recovered`, `problems`, and `audit_policy`:
for each Security log, what Windows was set to write to it (feature `evtx-audit-policy`). With `after` or `before`, it also has
`left_out_no_time` when that is not 0: the records that fit the other filters and have no time known in UTC. They are not among the
rows, and a note says so (feature `left-out-no-time`). `header_times_other` counts the records read that have a `header_time`, and is absent
when there are none.

**With `ranges`,** the rows come from the headers of each log: `file`, `format` (`evtx` or `evt`), `oldest_record`, `oldest_written`,
`newest_record`, `newest_written`, `chunks` (how many 64 KiB chunks the file has room for), `chunks_with_records`, `header_chunks` (the
count in the file's header), `next_record`, `dirty`, `read` (`headers`, `whole file`, or `not read`), and `note`.

- `oldest_written` and `newest_written` are UTC, and `null` for a log with no record.
- **Oldest and newest are by record number, not by time.** A note says when the oldest was written after the newest.
- `next_record` can be out of date when the log was not closed correctly. The note then says so.
- The summary has `ranges`, `files`, `with_records`, `not_read`, `dirty`, and `written_out_of_order`.
- You cannot use `ids`, `providers`, `after`, `before`, `sort`, `free`, or `clock_corrected` with it (`400`).

**Formats:** `csv`, `json`

#### browser-history

Visits, searches, and downloads from Chromium browsers (Chrome, Edge, Brave, and others), Firefox, Safari, and Internet Explorer.
Works on any file system.

| Option | Meaning |
|---|---|
| `path` | A history database, a folder that has some, or a list of them. Default: every browser profile that the index has |
| `kinds` | A list of `visit`, `search`, `download`, `host`, `use`, `tab` |
| `after`, `before` | ISO 8601 times. `after` is included, `before` is not |
| `search_urls` | `true`: one row for each visit of a search's URL. By default, the visits of one search are one row (feature `browser-searches`) |
| `search_once` | `true`: one row for the same search terms in each database. It is the first search, so `time` is the first time. Later ones are merged into it: see `times_seen` and `last_time`. Not with `search_urls` (feature `browser-search-once`) |
| `no_ad_hosts` | `true`: leave out visits to a short list of advertising and measuring hosts. Searches and downloads always stay |
| `clock_corrected` | `true`, on NTFS: add `time_corrected` and `clock_note` for times that Windows wrote on a wrong clock (feature `browser-clock-corrected`) |

**Rows:** One row per event, with `browser`, `user`, `profile`, `database`, `kind`, `time`, `url`, `title`, `search_terms`,
`search_engine`, `search_from`, `visit_count`, `typed`, `transition`, `visit_id`, `from_visit`, `download_path`, `received_bytes`,
`total_bytes`, `state`, `end_time`, `referrer`, `mime_type`, `same_as`, `url_kind` (what the URL points at, such as `web`; feature
`browser-url-kind`), `ai_service` (the AI service that the URL is of, such as `Claude`; feature `browser-ai-service`), and:

| Column | Meaning |
|---|---|
| `times_seen`, `last_time` | The number of visits of this search, and the last one. Visits count as one search when they have the same terms, engine, and profile, and each is within 30 minutes of the one before |
| `search_url_count` | How many URLs those visits have |
| `search_copies` | Internet Explorer's own copies of those visits |
| `older_copy` | The version of the browser that the database is an older copy from. `null` for a database in use. An event that a newer database has too has `same_as`. One without `same_as` was removed since (feature `browser-older-copies`) |
| `driven_by` | The program that keeps this profile for an AI agent or a script, such as `Playwright MCP`, by the names of its folders. `null` is no proof that no agent used the profile (feature `browser-driven-by`) |
| `visit_source` | How a visit came into the history, where the browser says so: `synced from another device`, `made by Chrome's own AI agent`, `added by an extension`, `imported from Firefox`, and others. For Safari, the synced value has its basis in brackets. `null` is no proof that a person made the visit (feature `browser-visit-source`) |
| `from_device` | The sync ID of the device that the visit was made on, where a Chromium browser keeps it. It is no name |
| `copied_by` | The program that made this database as a copy of a person's history: `Cursor`. An event that a history of this account has too has `same_as` (feature `browser-copied-by`) |
| `seconds_open` | For a visit of a Chromium browser: how long the page was open, in front or not |
| `seconds_viewed` | How long the page was in front. Chromium: for a visit. Firefox: for a row of kind `use` |
| `key_presses`, `seconds_typing`, `seconds_scrolling` | Firefox, kind `use`: the keys pressed on the page, and the time spent on typing and on scrolling (feature `browser-page-use`) |
| `conversation` | For a page in the browser of Codex: the ID of the chat that it was open in (feature `browser-tabs`) |
| `in_history` | For a page of a tab: `true` when the history of the same profile has a visit of this address, `false` when it has none. `null` when that is not known, or for a page that no history records, such as `about:config` (feature `browser-tabs`) |
| `url_accounts` | The accounts that the URL names, as `PARAMETER=VALUE`, with ` \| ` between them (feature `browser-url-accounts`) |

The first four are `null` with `search_urls`.

With `after` or `before`, the summary has `left_out_no_time` when that is not 0: the events that fit the other filters and have no time
known in UTC. They are not among the rows, and a note says so (feature `left-out-no-time`).

The summary has `older_copies` (databases), `only_in_older_copies` (events), and `driven_by` (the count of databases for each program), and `visit_sources` (the count of visits for each `visit_source`), `program_copies` (databases), and `only_in_program_copies` (events), and `uses` (rows of kind `use`) with `uses_without_visit`, and `tab_pages` with `tab_pages_not_in_history`, each only where
there are some.

`other_places` in the summary, when that is not 0: SQLite databases named `History` or `History.db` at places that are no browser's known
here. They are not read unless `path` names them (feature `phone-places`).

**What to know about the times and the searches:**

- **Internet Explorer 4 to 9:** a weekly `MSHist01` file has only local times. `time` is then changed to UTC with the time zone of
  record, and `state` names that zone. With no zone of record, `time` is empty. `state` also marks freed records.
- **`WebCacheV01.dat`:** its transaction logs are not applied. A note says when the database was not closed correctly, because recent
  events can then be missing.
- **Other browsers:** the write-ahead log of each database is applied in memory.
- **Searches** come from the URLs of search engines, except in Chromium, which keeps its own list. If a Chromium search has lost its
  URL, its times come from other URLs with the same terms, or it has none. `state` says which.
- A note counts the cache and cookie `index.dat` files that were not read.

**The summary** has `databases`, `events`, `shown`, `wal_applied`, `problems`, and:

| Field | Meaning |
|---|---|
| `search_rows`, `searches` | The search rows that were read, and the searches given for them. Not with `search_urls` or `search_once` |
| `searches_merged` | With `search_once` |
| `ad_hosts_left_out` | With `no_ad_hosts`: the rows left out, by domain |
| `url_accounts` | Each account: `account`, `parameter`, `host`, `rows`, `first`, `last` |
| `url_kinds` | The count of each `url_kind` |
| `ai_services` | The count of each `ai_service`, without the copies that have `same_as`. It is left out where there is none |
| `tor_browsers` | Each Tor Browser folder, used or not: `path`, `user`, `created`, `deleted`, `data_folders`, `started` (`null`: not known), `written_at_start`, `written_at_start_deleted`, `history` |

Its notes name each database and table that could not be read, and each log that was applied.

**Formats:** `csv`, `json`

#### mail

**Options:**

- `path`: a path or a list of them (`.pst`/`.ost` files, mbox files, or folders for every one under them; default every `.pst`/`.ost` the index has, live and deleted, every mbox beside a Thunderbird `.msf`, and every file that begins as an mbox and is named `NAME.mbox`, `NAME.mbx` or `mbox` or is in `/var/mail` or `/var/spool/mail`, every Maildir, and every `.eml` and `.emlx`)
- `bodies`: true for each message's whole text in `body` (default false)
- `message`: an identifier or a list of them (a row's `identifier`, at most 1,000 of up to 800 characters (64 before feature `mail-maildir`), a `file_ref`, or `STORE#IDENTIFIER` with the store's path, up to 4,096 characters: feature `mail-message-store-path`; a server without it refused one over 64 characters), for only those rows, each with its whole body (feature `mail-message`)
- Outlook stores need `libpff-python` (`[mail]`), which runs in a separate process with a 600 s limit. Without it they are not read:
  the first note says so, and the summary has `missing_readers`

**Rows:** One row per message, with `store`, `store_index`, `user`, `deleted`, `folder`, `orphan_basis`, `kind`, `newsgroups`, `subject`, `sender`, `from`, `sender_address`, `to`, `delivered`, `submitted`, `created`, `conversation_topic`, `attachment_count`, `attachment_mentioned`, `attachments_removed`, `message_id`, `from_owner`, `filled_from_index`, `identifier`, `file_ref`, `note`, and:

- `orphan` (found outside every folder: deleted; or, in the folder `(unused space)`, a PST or OST message recovered from a property block no folder points to, `note` naming its offset)
- `cc` (the transport headers', else the message's own sender and recipients: sent mail has no headers; SMTP addresses in place of Exchange DNs where the store pairs them)
- `date` (from the transport headers, UTC)
- `recipients` (name, address, to/cc/bcc)
- `modified` (UTC)
- `attachments` (names and sizes)
- `attachment_sha256` (each attachment's, in that order; `-` for one not hashed; feature `mail-attachment-hashes`)
- `mime_parts` (the types of the message's parts, mbox and `.dbx`)
- `body_format` (`plain`, `html` or `rtf`: the first form the message keeps its body in)
- `body_length` and `body_preview` (up to the first 300 characters, cut at a word and ending `…` where the text goes on) of its text
- `body` (the whole text, up to 1 MiB, with `bodies`)
- `cut_short` (what of the message is not whole in its store and why, else `null`: a size and hash in such a row are of what is there; `attachments` then says `cut short` or `not whole` after the size; feature `mail-cut-short`)

- The summary counts `stores`, `messages`, `problems` and, where there are any, `cut_short`
- Where Outlook messages were compared with Windows Search's index (`Windows.edb`, or Windows 11's `Windows.db`: feature `mail-windows-db`), `search_index` is the path of the index read (`null`: none), and `indexed_only` counts the messages only it holds (absent where none was read)

**Formats:** `csv`, `json`

#### lnk

**Options:**

- `path`: a path or a list of them (`.lnk` files, or folders for every `.lnk` under them; default every user's Recent and Office Recent folders, Desktop and network shortcuts (NetHood), XP's too, live and deleted)
- `all`: `true` for every `.lnk` on the volume instead (not with `path`)
- `clock_corrected` (true: `time_corrected`, `lnk_modified` corrected, and `clock_note`; NTFS)
- Works on any file system

**Rows:** One row per shortcut: `lnk`, `user`, `deleted`, `lnk_created`, `lnk_modified`, `lnk_accessed`, `target_path`, `arguments`, `working_dir`, `target_created`, `target_modified`, `target_accessed`, `target_size`, `drive_type`, `volume_serial`, `volume_label`, `network_share`, `machine_id`, `droid_mac`, `description`, `relative_path`, `id_list_path`, `note`

- The summary counts `files` and `unreadable`, and gives `covered` (what was read) and, with the default, `elsewhere` (the other `.lnk` files on the volume) and `elsewhere_by_folder` (the 20 folders with the most; a note names them too)

**Formats:** `csv`, `json`

#### jumplists

**Options:**

- `clock_corrected`: see [above](#analyses)
- `path`: a path or a list of them (jump list files, or folders for every one under them; default every user's AutomaticDestinations and CustomDestinations)
- Works on any file system

**Rows:** One row per jump list entry: `jumplist`, `user`, `app_id`, `application`, `kind`, `stream`, `entry`, `mru_position`, `last_access`, `pinned`, `access_count`, `netbios_name`, `destlist_path`, then the `lnk` analysis's target columns, `times` (how many entries of that file are the same in every column) and `note`

- The summary counts `files`, `problems` and `repeated`

**Formats:** `csv`, `json`

#### ps-history

**Options:**

- `path`: a path or a list of them (PSReadLine history files, or folders for every `*_history.txt` under them; default every user's PSReadLine folder)
- Works on any file system (Prefetch is looked for on Windows' own)

**Rows:** One row per command: `history`, `user`, `deleted`, `history_modified`, `line`, `command`, `first_word` (`program`, `script`, `cmdlet`, `built-in`, `expression`), `program`, `prefetch_executables`, `prefetch_run_count`, `prefetch_run_times` (a list, newest first), `note`. The history records no times: `prefetch_run_times` are the program's runs, candidates for the line's

- The summary counts `files`, `commands`, `programs`, `with_run_times` and `problems` (feature `ps-history`)

**Formats:** `csv`, `json`

#### shellbags

**Options:**

- `clock_corrected`: see [above](#analyses)
- `path`: a path or a list of them (`NTUSER.DAT` or `UsrClass.dat` files, or folders for every one under them; default every user's)
- Works on any file system

**Rows:** One row per shellbag: `hive`, `user`, `key`, `slot`, `mru_position`, `path`, `item_type`, `key_written`, `folder_written`, `item_modified`, `item_created`, `item_accessed`, `mft_entry`, `mft_sequence`, `note`

- The summary counts `hives` and `problems`

**Formats:** `csv`, `json`

#### exif

**Options:**

- `path` (none: every file the index has named as an image, feature `exif-default-path`): a path or a list of them (image files, or folders for every image under them, by extension or by first bytes, deleted ones too)
- Works on any file system

**Rows:** One row per file, with `file`, `deleted`, `make`, `model`, `software`, `datetime_original`, `datetime_digitized`, `latitude`, `map_datum`, `orientation`, `width`, `height`, and:

- `datetime` (with their offset when OffsetTime* gives one, else the writer's local clock (the camera's or the software's) without `Z`)
- `longitude` (signed decimal degrees)
- `altitude` (metres)
- `gps_time` (UTC)
- `note` (damaged EXIF and what was not given)
- `copied` and `copied_basis` (when a copy that kept its source's modification time, as one from a phone over MTP does, was created on this NTFS volume, and how that shows)

- The summary counts `files`, `with_exif`, `with_gps`, `unreadable` and `copies`

**Formats:** `csv`, `json`

#### zipscan

**Options:**

- `path`: one file, with `offset` and `length` (bytes into it), or instead of `path`, `disk_offset` (and `length`) for bytes of the disk
- numbers, or strings with `0x` for hex
- at most 256 MiB scanned (said by the job's first progress line, before the read; `next_offset` gives where to go on)
- neither `path` nor `disk_offset`, or both, is `400` naming which
- Works on any file system

**Rows:** One row per ZIP member found by its signature, or end record, with `name`, `method`, `flags`, `encrypted`, `crc`, `compressed_size`, `uncompressed_size`, `mtime`, `atime`, `data_offset`, `central_offset`, `external_attributes`, `comment`, `note`, and:

- `offset` (the file's, or the disk's: `offset_base` says which, for `data_offset` and `central_offset` too; a scan of the volume's bytes gives `volume_offset`, `volume_data_offset` and `volume_central_offset` beside them, and the summary `offsets_from`, `next_offset_from` and `next_volume_offset`; feature `zipscan-offset-base`)
- `record` (`local`, `central`, `both`, `eocd`, `zip64-eocd`, `zip64-locator`)
- `dos_time` (as written, local, no zone)
- `ctime` (extra fields, UTC)
- `mismatch` (where the local header and central entry disagree)
- `implausible` (on an end record whose fields no archive can have, such as random bytes holding its signature: why)

- The summary counts `bytes`, `members`, `paired`, `mismatched`, `end_records` and `end_records_implausible`, and gives `next_offset` when the 256 MiB cap cut the range (feature `zipscan-implausible`)

**Formats:** `csv`, `json`

#### logins

**Options:**

- `path`: a path or a list of them (login record files, or folders for those in them; default `/var/log/wtmp*`, `/var/log/btmp*`, `/var/run/utmp`, `/run/utmp`, `/var/log/lastlog`, `/var/lib/lastlog/lastlog2.db`)
- Works on any file system

**Rows:** One row per Linux login record (utmp, wtmp, btmp, lastlog, lastlog2): `file`, `record`, `type`, `event` (in words: `failed login` for every btmp record, else by type), `time` (UTC), `user`, `uid`, `line`, `host`, `address`, `id`, `pid`, `session`, `exit`, `service`, `note`

- The notes name records cut short and files not read, and the summary counts `files`, `records` and `problems`

**Formats:** `csv`, `json`

#### tasks

**Options:** `clock_corrected`: see [above](#analyses)

**Rows:** One row per scheduled task: `path`, `hidden`, `xml_changed`, `enabled`, `hidden_setting`, `author`, `registration_date`, `stored`, `last_run`, `last_result`, `user`, `run_level`, `triggers`, `actions`, `tree_written`, `xml_file`, `guid`, `software_hive`, `note` (`hidden` is null where the registry's task tree could not be read whole and this task's entry was not found in it)

- The summary counts `tasks`, `hidden`, `removed` and `xml_changed` (feature `tasks`)

**Formats:** `csv`, `json`

#### tcc

**Options:** none

**Rows:** One row per macOS privacy grant: `database`, `scope`, `user`, `table`, `service`, `what`, `client`, `client_type`, `access`, `reason`, `last_modified`, `last_reminded`, `expired_at`, `indirect_object`, `requirement`, `policy`, `auth_version`, `flags`

- The summary counts `databases`, `grants`, `allowed`, `denied` and `expired` (feature `tcc`)

**Formats:** `csv`, `json`

#### biome

**Options:** `streams` (list of stream names, any case; none: every stream)

**Rows:** One row per Biome record: `stream`, `owner`, `time`, `end`, `app`, `event`, `detail`, `state`, `written`, `crc_ok`, `record`, `segment`, `tombstone`, `device` (the other device of the account that the record is of, or `null`; feature `phone-places`), `fields`

- The summary counts `segments`, `streams`, `records`, `deleted`, `cleared` and `crc_failed` (feature `biome`), and `other_devices` when that is not 0: the records with a `device`

**Formats:** `csv`, `json`

#### quarantine

**Options:** `all` (true: every marked file, not only downloads)

**Rows:** One row per download, marked file or event without a file: `kind`, `user`, `path`, `quarantined`, `agent`, `flags`, `event`, `where_froms`, `downloaded`, `event_time`, `event_agent`, `data_url`, `origin_url`, `origin_title`, `sender`, `type`, `created`, `size`, `note`

- The summary counts `marked`, `downloads`, `events` and `events_without_file` (feature `quarantine`)

**Formats:** `csv`, `json`

#### grep

**Options:**

- `text`, `hex`, `regex`: lists of patterns, at most 64 (a regex with nested repetition, an alternation inside a repeat or a back-reference is refused, `400`: one could run without end; one that is not refused is stopped at a [time limit](#a-pattern-that-takes-too-long))
- `ignore_case`: `true` to ignore the case of letters
- `encoding`: names of character sets (at most 16) in which each `text` is searched for, beside UTF-8 and UTF-16LE. Without it, a text with letters outside ASCII is searched for in those of the disk's own system. A name that is not known, or a character set that changes its state inside a text, gives `400` (feature `search-encodings`)
- `name` (a glob)
- `under`: only files in this folder
- `exclude` (a list of whole-path globs)
- `deleted` (`include`, `exclude` or `only`)
- `max_size`
- `max_bytes`
- `max_file_hits`
- `max_hits`

**Rows:** One row per match: `path`, `offset`, `pattern`, `encoding`, `context`, `size`, `deleted`, `ref`, `note`

- The summary gives `encodings`, the character sets that text was searched for in (feature `search-encodings`). It counts `selected`, `searched`, `files_with_hits`, `hits`, `bytes_searched`, `too_big`, `over_max_bytes`, `unreadable` and, where there are any, `errors_unexpected` (of those, the files that ended with an error cdexp did not expect: damage it does not know, or a fault of its own; feature `search-errors-unexpected`) (feature `grep`)

**Formats:** `csv`, `json`

#### yara

**Options:**

- `rules` (the rules' text: required; `include` is refused, as an API client never names a file on this computer; at most what one request holds, 1 MiB)
- `name`
- `under`, `exclude`, `deleted`: as for `grep`
- `max_size` (at most 4 GiB: each file is read whole into memory)
- `max_bytes`
- `timeout` (seconds per file, at most 3600; default 60)

**Rows:** One row per rule that matched a file: `path`, `rule`, `namespace`, `tags`, `meta` (JSON), `count`, `matches` (`PATTERN@OFFSET+LENGTH` and up to 32 bytes of each, the first 20), `matches_json`, `size`, `deleted`, `sha256`, `ref`, `note`

- The summary counts `selected`, `scanned`, `files_matched`, `matches`, `rule_sources`, `bytes_scanned`, `too_big`, `over_max_bytes`, `unreadable`, `timed_out` and `errors_unexpected` (as `grep`'s) (CLI `yara`, which takes rule files and folders; feature `yara`)

**Formats:** `csv`, `json`

#### spotlight

**Options:** `deleted_only` (true: only items whose file is gone), `grep` (paths holding this, any case), `attributes` (true: every value as JSON)

**Rows:** One row per item of each Spotlight store: `scope`, `path`, `name`, `on_volume`, `id`, `parent_id`, `kind`, `content_type`, `app`, `url`, `created`, `modified`, `added`, `last_used`, `use_count`, `used_dates`, `downloaded`, `where_froms`, `size`, `owner_uid`, `updated`, `store`, `copy`, `note`, `attributes`

- `on_volume` is `live`, `missing` or `renamed`
- The summary counts `stores`, `items` and `on_volume_live`/`missing`/`renamed` (feature `spotlight`)

**Formats:** `csv`, `json`

#### ds-store

**Options:** `under` (only .DS_Store files under this folder), `records` (true: one row per record)

**Rows:** One row per item recorded in each .DS_Store: `folder`, `name`, `in_folder`, `state` (`live` or `earlier copy`), `modified`, `physical_size`, `logical_size`, `icon_location`, `comment`, `put_back_name`, `put_back_folder`, `other`, `source`, `source_modified`, `note`

- With `records`: `folder`, `name`, `in_folder`, `state`, `code`, `meaning`, `type`, `value`, `offset`, `source`, `source_modified`
- The summary counts `files`, `records`, `earlier_copies`, `items` and `items_not_in_folder` (feature `ds-store`)

**Formats:** `csv`, `json`

#### recent

**Options:** none

**Rows:** One row per item of each user's shared file lists and the Finder's recent folders and Go to Folder history: `user`, `list`, `position` (0 is the most recent), `name`, `target`, `url`, `target_created`, `volume_name`, `volume_uuid`, `file_id`, `hidden`, `pinned`, `list_modified`, `source`, `note`

- The summary counts `lists` and `items` (feature `recent`)

**Formats:** `csv`, `json`

#### installs

**Options:**

- `files` (a list of package identifiers or patterns, `["*"]` for all)
- `check` (true: with `files`, read each file of the same size and compare its checksum; 400 without `files`)

**Rows:** One row per install history entry and package receipt, by time: `time`, `kind` (`install` or `receipt`), `name`, `version`, `process`, `content_type`, `packages`, `package_file`, `prefix`, `token`, `paths` (how many its `.bom` lists), `path`, `note`

- The summary counts `installs`, `receipts` and `packages_without_receipt`. With `files`, one row per path the packages' bills of materials list: `package`, `path`, `kind`, `mode` (octal), `uid`, `gid`, `size`, `mtime`, `checksum`, `link`, `on_volume` (`same`, `differs`, `missing`, `outside the package's root`), `differences`, `bom`
- The summary counts `packages`, `same`, `differs`, `missing`, `outside_root` and `checksums_compared` (features `installs`, `installs-files`)

**Formats:** `csv`, `json`

#### persistence

**Options:** `all` (true: Apple's jobs in /System/Library too)

**Rows:** One row per launchd job (and Background Task Management record of it), background item with no plist, override of a job not listed, and login or logout hook: `kind`, `scope`, `user`, `label`, `program`, `run_at_load`, `keep_alive`, `schedule`, `disabled`, `btm_user`, `btm_state`, `btm_type`, `btm_flags`, `developer`, `team_id`, `btm_name`, `executable`, `last_used`, `requirement`, `path`, `created`, `modified`, `changed` (the inode's change time), `note`

- The summary counts `jobs`, `background_items`, `developer_records`, `apple_jobs_not_listed` and the rows of each kind
- on a Linux root, the same columns for its cron jobs, anacron jobs, cron scripts, at jobs, systemd units, init scripts, upstart jobs, rc.local commands, ld.so.preload libraries and SSH authorized keys (`kind` names which; `all`: the packages' systemd units too; summary `system: "linux"`, and `kinds`: each kind as the rows spell it (`"cron job"`) with its count, to filter rows by, beside the same counts under names (`cron_job`); feature `persistence-linux`) (feature `persistence`)

**Formats:** `csv`, `json`

#### fsevents

**Options:**

- `path` (the folder; default `/.fseventsd`)
- `grep` (paths holding this, any case)
- `flags` (a list: records with any of `created`, `removed`, `renamed`, `modified`, `inode-metadata`, `mode-or-owner`, `xattr-modified`, `xattr-removed`, `finder-info`, `cloned`, `mount-or-unmount`)

**Rows:** One row per record, in event ID order: `event_id`, `path`, `flags`, `kind`, `node`, `rename_pair`, `previous_page_written`, `page_written`, `page_file`, `flags_hex`, `version`

- The summary counts `page_files`, `records`, `shown`, `renames_paired` and `pages_1SLD`/`pages_2SLD`/`pages_3SLD` (records by page version), and with no row `no_rows`: `not found`, `not read`, `empty` or `left out` (feature `fsevents`)

**Formats:** `csv`, `json`

#### unified-log

**Options:**

- `path` (a diagnostics or .logarchive folder)
- `after`, `before`: ISO 8601 times
- `fast` (true: skip parts the catalogs date outside the window; those dates can be edited)
- `grep`: a regular expression. One that could run without end is refused with `400`
- `process`, `subsystem`: only entries from these
- `kinds` (`log`, `activity`, `signpost`, `statedump`, `simpledump`, `loss`)
- `levels` (`Default`, `Info`, `Debug`, `Error`, `Fault`)

**Rows:** One row per event: `time`, `kind`, `level`, `process`, `pid`, `euid`, `subsystem`, `category`, `message`, `sender`, `thread`, `activity`, `parent`, `signpost_name`, `signpost_type`, `signpost_scope`, `signpost_id`, `format`, `boot`, `file`

- The summary counts `files`, `events`, `shown` and each kind, and with `after` or `before` `without_time` (events otherwise as asked for whose time is not known: not among the rows) (feature `unified-log`)

**Formats:** `csv`, `json`

#### srum

**Options:**

- `clock_corrected` (true: adds `time_corrected`, `clock_note` and `time_estimated` for `time` and `connected_since`; NTFS; feature `srum-clock-corrected`)
- `path`: a path or a list of them (SRUDB.dat files, or folders for every one under them; default `/Windows/System32/sru/SRUDB.dat`)
- `tables`: a list (`network`, `app`, `connectivity`; default all)

**Rows:** One row per SRUM row: `database`, `table`, `time`, `app`, `app_kind`, `user`, `bytes_sent`, `bytes_received`, `interface`, `profile_id`, `connected_seconds`, `connected_since`, `foreground_cycles`, `background_cycles`, `foreground_bytes_read`, `foreground_bytes_written`, `background_bytes_read`, `background_bytes_written`

- The summary counts `databases` and the rows of each table (feature `srum`)

**Formats:** `csv`, `json`

#### search-index

**Options:**

- `path`: a path or a list of them (Windows.edb files, or folders for every one under them; default `/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb` or `Windows.db`, and the index of each account, `SID.edb` or `SID.db` in its profile)
- `stores`: a list (`file`, `mapi15`, `iehistory`, `StickyNotes`, `csc`)
- `grep`: a regular expression on path, URL, subject and text
- `text`: true for the whole indexed text
- Works on any file system

**Rows:** One row per indexed item: `database`, `doc_id`, `store`, `path`, `url`, `item_type`, `size`, `created`, `modified`, `accessed`, `indexed`, `owner`, `subject`, `from`, `to`, `cc`, `sent`, `received`, `attachments`, `ie_title`, `ie_visit_count`, `deleted`, `text_length`, `text_preview`, `text`, `on_volume` (`live`, `deleted`, `missing`, or null)

- The summary counts `databases`, `items`, `shown` and `on_volume` (feature `search-index`)

**Formats:** `csv`, `json`

#### doc-meta

**Options:**

- `path`: a path or a list of them (documents, or folders for every one under them; default every Office document the index has, live and deleted)
- `by_content` (true: under the folders named, also files whose names are not a document's but whose first bytes are an OLE file's or an OOXML package's; needs `path`)
- `recovered` (true: also the documents fat-orphans, udf-history or ext-deleted recovers on this volume (FAT, UDF or ext), read from their data runs; feature `doc-meta-recovered`)
- PDFs too (feature `doc-meta-pdf`)
- Works on any file system
- `preview`: characters of each document's text in `text_preview` (1 to 65536; default 300; feature `doc-meta-preview`)

**Rows:** One row per document, with `file`, `deleted`, `title`, `subject`, `author`, `last_saved_by`, `created`, `last_saved`, `editing_time`, `revision`, `application`, `producer`, `company`, `manager`, `template`, `pages`, `words`, `characters`, `slides`, `comments`, `keywords`, `category`, `note`, and:

- `format` (`OLE`, `OOXML`, `PDF`)
- `last_printed` (UTC)
- `text_preview` (an OOXML document's text, feature `doc-meta-text`; a Word 97-2003 `.doc`'s, feature `doc-meta-doc-text`, with `note` saying why one has none)
- `recovery` (how far a deleted document's bytes can be taken for its own: `stat`'s words, or with `recovered` those of the analysis that recovered it, else `null`; feature `doc-meta-recovery`)

- The summary counts `documents`, `read` and, with `by_content`, `by_content`, with `recovered`, `recovered` and `recovered_read`
- `recovered_not_documents` and `recovered_unread` count the recovered files looked at and left out, each named in a note

**Formats:** `csv`, `json`

#### systemd-journal

**Options:**

- `path`: a path or a list of them (journal files, or folders for every one under them; default `/var/log/journal` and `/run/log/journal`)
- `unit`: a name or a list of them (`*` and `?` as wildcards)
- `grep`: a regular expression on the message (any case, at most 500 characters)
- `after` (included), `before` (not included): ISO 8601 times
- `limit`: stop after this many entries
- `fields`: true for every field as JSON
- Works on any file system

**Rows:** One row per entry: `file`, `offset`, `sequence`, `time`, `monotonic`, `boot_id`, `source_time`, `host`, `unit`, `user_unit`, `about_unit`, `transport`, `identifier`, `command`, `pid`, `uid`, `priority`, `level`, `message`, `listed`, `fields`, `note`

- summary: `files`, `entries`, `shown`, `unlisted`, `entries_with_problems`, `problems`, `journal_files`

**Formats:** `csv`, `json`

#### linuxaudit

**Options:**

- `path`: a path or a list of them (audit logs, or folders for those in them; default `/var/log/audit`)
- `kind`: a name or a list of them, of `typed input`, `denied`, `audit settings`, `command`, `login`, `logout`, `sign-in check`, `session`, `account change`, `service`, `boot or shutdown`, `software`, `kernel module`, `clock`, `network`, `file`, `anomaly`, `integrity`, `virtual machine`, `security policy`, `lost records`, `other`
- `all`: true for the kinds `file` and `other` too, which are left out otherwise and counted in `summary.left_out`
- `records`: true for one row per record of the log
- `grep`: a regular expression on the row (any case, at most 500 characters)
- `after` (included), `before` (not included): ISO 8601 times
- Works on any file system

**Rows:** One row per event: `time`, `serial`, `node`, `kind`, `types`, `result`, `auid`, `auid_name`, `uid`, `uid_name`, `euid`, `account`, `session`, `tty`, `address`, `pid`, `ppid`, `comm`, `exe`, `command`, `command_from`, `cwd`, `paths`, `syscall`, `exit`, `key`, `message`, `records`, `source`, `line`, `note`. With `records`, one per record: `time`, `serial`, `node`, `type`, `fields`, `source`, `line`, `note`

- `time` is UTC. `auid` and `session` can be `not set`
- Typed text (the records TTY and USER_TTY) is never in a row, only its length
- A row of the kind `lost records` stands for serial numbers that are not in the log: `serial` is the first of them, and `records` is 0
- summary: `files`, `lines`, `events`, `not_records`, `again`, `restarts`, `lost_records`, `deleted_not_read`, `kinds`, `left_out`, `problems`

**Formats:** `csv`, `json`

#### text-logs

**Options:**

- `path`: a path or a list of them (log files, or folders for the logs in them; default the usual ones in `/var/log` and its `apache2`, `httpd` and `nginx` folders)
- `grep`: a regular expression (any case, at most 500 characters)
- `after` (included), `before` (not included): ISO 8601 times
- Works on any file system
- `collapse`: true for one row per run of one message (`collapsed`, `last_time`; feature `text-logs-collapse`; a "message repeated N times" line joins the row it repeats, N added to `repeated`: feature `text-logs-collapse-repeated`)
- `address`: one IP address or host name, for every line and login record naming it in time order, with `summary.address` (feature `text-logs-address`; not with `collapse` or `group`)

**Rows:** One row per line, with `file`, `line`, `time_local`, `time_from`, `host`, `program`, `pid`, `address`, `user`, `request`, `status`, `size`, `referrer`, `agent`, `message`, and:

- `time` (UTC)
- `time_before` (a continuation's upper bound: the next timed line's time)
- `year_from` (what a syslog line's year rests on: a boot wtmp records, the file's last-write time, or with no zone known the last-write time in UTC, where `time` is null and `time_local` given)
- `kind` (`syslog`, `iso`, `apache-access`, `apache-error`, or null)
- `repeated` (N on a syslog "message repeated N times: [...]" line, which stands for N more of the message inside; its `address` and `user` are that message's)

- The summary counts `repeated_lines` and `repeated_events` too, and `files`, `lines`, `shown`, `without_time` and `problems`
- With `after` or `before`, `left_out_no_time` when that is not 0: the lines that fit the other filters and have no time known in UTC, not among the rows (feature `left-out-no-time`)

**Formats:** `csv`, `json`

#### prefetch

Windows Prefetch files: which programs ran, and when. Works on any file system.

| Option | Meaning |
|---|---|
| `path` | A `.pf` file, a folder with them, or a list. Default: `/Windows/Prefetch` |
| `name` | A pattern or a list: only these executables (feature `prefetch-names`) |
| `files` | `true`: also list the files that each program loaded |
| `files_matching` | A pattern or a list: only programs that loaded a matching file. Start the pattern with `*`, because these paths start with a device (feature `prefetch-files-matching`) |
| `list` | `true`: only names and times from the index, and no file is read. Not with `files` (feature `prefetch-list`) |
| `run_counts` | With `list`: also read `run_count`, `last_run`, and `note` (feature `prefetch-list-run-counts`) |
| `clock_corrected` | `true`, on NTFS: add `time_corrected` (the last run) and `clock_note`. Not with `list` (feature `clock-corrected-evtx-prefetch`) |

**Rows:** One row per prefetch file. In CSV, the lists are JSON.

| Column | Meaning |
|---|---|
| `executable`, `prefetch_hash` | The name and hash in the file |
| `run_count`, `last_run` | How often it ran, and the last time |
| `run_times` | Up to 8 run times, newest first |
| `executable_path` | Its full path, from the files that it loaded. `null` with a note when the path is not there |
| `executable_volume`, `executable_volume_serial`, `executable_relative` | The device in that path, the serial number of that volume, and the path inside it |
| `executable_on_this_volume`, `executable_path_here` | If that volume is this one, by its serial number (`null`: not known), and the path as this volume's index has it |
| `executable_candidates_here` | When `executable_path` is `null`: files with that name on this volume |
| `volumes` | Each volume: `serial`, `created`, `device_path` |
| `files_total`, `files` | How many files it loaded, and with `files: true` up to 1024 of them |
| `files_matching` | With that option: the files that matched |
| `loaded_only_here` | Up to 20 files that no other prefetch file of the same program has. It tells apart the runs of a host program such as `rundll32.exe`. `null` when there is no other prefetch file of that program (feature `prefetch-only-here`) |
| `file`, `version`, `compressed`, `note` | The prefetch file, its format version (17, 23, 26, 30, or 31), and if it is compressed |

With `list`, the columns are `executable`, `prefetch_hash`, `file`, `size`, `file_created`, and `file_modified`.

The notes name the files that were not read. The summary has `files` and `unreadable`.

**Formats:** `csv`, `json`

#### execution

**Options:**

- `clock_corrected`: see [above](#analyses)
- `sources`: list of `userassist`, `shimcache`, `amcache` (default all)
- Works on any file system

**Rows:** One row per entry: `source`, `path`, `time` and `time_is` (`last run`, `file last modified` or `key written`), `run_count`, `focus_count`, `focus_time_ms` (UserAssist), `position` (Shimcache order, 0 the most recent), `sha1`, `size`, `link_date` (Amcache; `size` also Shimcache on XP), `user` (the profile folder), `artifact` (the hive), `key`, `note`

- The summary counts rows per source and `problems`

**Formats:** `csv`, `json`

#### launched

**Options:**

- `clock_corrected`: see [above](#analyses)
- Windows

**Rows:** One row per program Windows recorded as run, across Prefetch, UserAssist, BAM, the Shimcache, Amcache and jump lists, joined by file name, with `program`, `last_run`, `last_run_from`, `prefetch_runs`, `prefetch_files`, `prefetch_first`, `userassist_runs`, `bam_last`, `users`, `shimcache`, `amcache`, `jump_list`, `uninstall_entry`, `sources`, `paths`, and:

- `ran` (`yes` or `no run recorded`)
- `uninstall_match` (the Uninstall key matched, by folder or name; none: removed, portable or elsewhere)
- `store_package` (the Microsoft Store package, or other MSIX package, whose folder in `C:\Program Files\WindowsApps` the program is in, and
  the accounts it is registered for now). A package has no Uninstall key, so such a program stays in `ran_not_installed`
- `note` (also why `prefetch_first` is later than `last_run`, where it is) (feature `launched`)

**Summary:** where the Uninstall keys were read, `ran_not_installed` has the programs that ran and match no such key.
`ran_not_compared` has those that only a jump list shows: it has an AppID and no path, so cdexp compares the name alone (feature
`launched-not-compared`). `programs_not_read` has the accounts whose own installed programs could not be read, or not in full:
theirs can be in `ran_not_installed`.
`programs_accounts_left_out` says that there are more accounts than are read, and `programs_for_all_not_whole` that the list for all
accounts is not complete. `ran_installed_by_account` has the programs that match
only a key of one account: that account can write such a key itself, so the key does not prove an installation (feature
`system-user-programs`).

**Formats:** `csv`, `json`

#### owner

**Options:**

- `offsets`: 1 to 1000 byte offsets (numbers, or strings: decimal, or hex with `0x`)
- `disk_offset`: true for the disk's offsets
- `cluster`: true for FAT or exFAT cluster numbers instead
- Works on any file system

**Rows:** One row per file whose data covers each offset, or one row with `note` when none does: `offset`, `disk_offset`, `cluster` (the number given, with `cluster`; else `null`), `path`, `stream`, `deleted`, `claimed`, `offset_in_file`, `extent`, `mft_record`, `mft_record_is`, `note`

**Formats:** `csv`, `json`

#### fat-orphans

**Options:**

- `hash`: false to skip reading the files for `sha256`
- FAT only

**Rows:** One row per orphaned directory (`name` empty), then one per entry it lists: `directory`, `parent`, `name`, `path` (the folder's path as far as orphans that list each other tell it), `kind`, `size`, `file_type`, `type_mismatch`, `sha256`, `first_cluster`, `data_offset`, `data_runs`, `contents` (with `; only zeros: ...` after it where all that was hashed is zeros, or how many clusters are; feature `only-zeros`), `name_from`, times (local, no `Z`), `entry_offset` (the entry as `path=@ENTRY_OFFSET` in `entry`, `ls` and `download`: `fat-carved-ref`)

- The job's progress follows the free clusters checked
- The summary's `free_clusters`, `free_clusters_read`, `directories_found` and `directories_reachable` say how much was searched, and `impossible_fat_entries` (overwritten entries, searched too), `fsinfo_free_clusters` (FAT32; `null` when unknown) and `fat_copies_differ` (FAT16/32) say how far the FAT can be trusted

**Formats:** `csv`, `json`

#### burns

**Options:**

- none
- NTFS only

**Rows:** One row per disc burn session that left staging files: `session`, `started`, `ended`, `staging_files`, `folder`, `burn_numbers`, `queued_files` (files deleted from a Burn folder during the burn or within 120 s: likely what it wrote, an inference), `queued_detail` (JSON: each one's `name`, `deleted`, `file`, `folder`), `drive_events`, `note` (feature `burns`)

**Formats:** `csv`, `json`

#### clock-changes

**Options:** Each row's `basis` (`logged`, `record order`, `before first boot`, `written late`) and the summary's `stretches` are as in the [CLI guide](../user-guide/cli.md#clock-changes) (feature `clock-changes-basis`). `check_times`: up to 200 ISO 8601 times (strings) to judge by the rules `clock_corrected` follows, in the summary's `checked_times`: `time`, `utc`, `verdict` (`corrected`, `after_correction`, `ambiguous`, `inferred`, `slow`, `measured`, `estimated`, `not_known`, `no_wrong_clock_shown`, `not_checked`), `corrected` (or `null`), `estimated` (the time by an offset estimated or measured for its session, or `null`: never a corrected time), `note` (feature `clock-changes-check-times`)

**Rows:** One row per system clock change Windows logged, with `logged`, `old_time`, `new_time`, `jump_seconds`, `large`, `already_past_old`, `slow_since`, `events_in_window`, `source`, `reason`, `process`, `user`, `log`, and:

- `wrong_since` and `logged_again` (a clock set back)
- `stamped_early` and `past_old_by` (a clock set forward over times the log had already written: slow since a boot, feature `clock-changes-slow`; `past_old_by`, a set-back in another log that explains them, feature `clock-changes-past-old-by`)
- `record` (feature `clock-changes`)

**Formats:** `csv`, `json` For an inner image, the summary's `guest_clock` (feature `clock-changes-guest-clock`): `offset_seconds`, `guest_shutdown`, `host_modified`, `host_file`, and the times it stands for, `from` and `until`, or `not_offered`, why there are none

#### explorer

**Options:**

- `clock_corrected`: see [above](#analyses)
- `path` (hives; default every user's NTUSER.DAT)

**Rows:** One row per entry of Explorer's lists (RecentDocs, RunMRU, typed paths, ...) and Office's File MRU and Place MRU: `hive`, `user`, `list`, `key`, `position`, `value`, `text`, `target`, `key_written`, `opened` (Office's: when the item was last opened, UTC), `note`

- for `RecentDocs`, `used_estimate`, `used_not_before`, `used_not_after` (UTC, worked out, never recorded) and `used_basis` (from what) (feature `explorer`; Office's lists and `opened`, feature `explorer-office-mru`)

**Formats:** `csv`, `json`

#### f2fs-deleted

**Options:**

- `earlier` (true: earlier versions of live files too), `no_hash`
- F2FS only

**Rows:** One row per deleted file whose inode copies are left in the node log, with `path`, `name`, `kind`, `size`, `state`, `node_id`, `parent_inode`, `copies`, `inode_block`, `modified`, `changed`, `accessed`, `created`, `data_runs`, `data_map`, `runs_complete`, `live_overlap`, `reused_by`, `file_type`, `type_mismatch`, and:

- `data` (begins `only zeros` where all that was hashed is zeros)
- `sha256` (null where the blocks are another's now or since, or part of the file is not known)

**Formats:** `csv`, `json`

#### nonzero-map

Shows which parts of a volume have data that is not zero. It needs no file system and no index, and **reads the whole volume**.

| Option | Default | Meaning |
|---|---|---|
| `start` | 0 | Where to begin, a multiple of `granularity`. After the end of the volume, the job fails |
| `min_run` | 1 MiB | The shortest run to list. Not less than `granularity` |
| `granularity` | 4096 | The block size: a power of two from 512 to 1 MiB |
| `max_runs` | 1000 | The most runs to list |
| `live` | `false` | `true`: also say how much of each run is in files that exist. It needs the index (`409 not_indexed`) (feature `nonzero-live`) |

Numbers can be text with `0x` for hexadecimal.

**Rows:** One row per run, with shorter gaps of zeros included: `offset`, `length`, `end`, `disk_offset`. With `live`, also:

- `live_bytes`: the bytes of the run that are in live files, and in folders on NTFS, UDF, ext, XFS, FAT, and exFAT. Whole blocks
  count, thus slack is included. Without `live` it is `null`.
- `not_live`: the parts in no live file, as `OFFSET+LENGTH` with `;` between them, at most 256. `not_live_ranges` is how many there
  are (feature `nonzero-not-live-ranges`).

**The summary:**

| Field | Meaning |
|---|---|
| `volume_size`, `volume_disk_offset` | The volume |
| `scanned_from`, `scanned_to` | The part that was scanned |
| `truncated`, `next_offset` | `true` when `max_runs` ended the scan, and the `start` to continue from |
| `runs`, `run_bytes`, `nonzero_blocks` | What was found |
| `small_runs`, `small_bytes` | Runs shorter than `min_run`, which are not listed |
| `bytes_read` | What was read. It can be more than the scanned part when `max_runs` ended the scan (feature `nonzero-bytes-read`) |
| `bytes_not_stored` | What was not read because the image never stored it. **It reads as zeros** (feature `nonzero-not-stored`) |
| `live_bytes`, `not_live_bytes`, `files_not_located` | With `live` |
| `not_live_ranges_not_listed` | With `live`: the ranges left out of `not_live` |
| `live: false`, `live_not_available` | cdexp cannot find where the files are on this file system, and `live_bytes` is `null` |

**Formats:** `csv`, `json`

#### mft-search

**Options:**

- none
- any volume, with or without a file system, and no index needed

**Rows:** One row per NTFS MFT record found anywhere on the volume (see [`mft-search`](../user-guide/cli.md#mft-search)): `offset`, `disk_offset`, `record_size`, `piece`, `place`, `record`, `sequence`, `state` (`in use`, `not in use`), `kind` (`file`, `dir`, `extension`), `base_record`, `name`, `path`, `path_whole` (true: it reaches the root and begins with `/`; false: it begins with the record that is missing), `path_note`, `other_paths`, `short_name`, `size`, `data` (`in the record`, `in runs`), `clusters`, `runs` (BYTE+LENGTH of the volume, joined by `;`), `streams`, `created` to `accessed`, `fn_created` to `fn_accessed`, `lsn`, `copies`, `by_lsn`, `note`

- The volume's own `$MFT` is left out where it opens. The summary has `records`, `in_use`, `not_in_use`, `folders`, `extension_records`, `live_records`, `pieces`, `largest_pieces` (each `piece`, `offset`, `end`, `first_record`, `last_record`, `records`, `in_use`, `record_size`, `place`, `in_runs_of`), `paths_whole`, `paths_not_whole`, `paths_through_pieces`, `formats`, `cluster_size`, `searched_to`, `stopped` (null, or why it ended early), `bytes_read`, `bytes_not_stored`, `unread_bytes`, `unread_places`, `in_unread`, `not_intact`, `not_intact_places`. It reads the whole volume

**Formats:** `csv`, `json`

#### free-search

**Options:**

- `text`, `hex` (lists; 64 patterns at most), `ignore_case`, `max_bytes`
- `encoding`, and `encodings` in the summary: as for [`grep`](#grep) (feature `search-encodings`)
- ext, and with feature `free-search-ntfs-fat-exfat` NTFS, FAT and exFAT

**Rows:** One row per hit in the free space: `offset`, `disk_offset`, `block`, `pattern`, `encoding`, `context` (feature `free-search`)

**Formats:** `csv`, `json`

#### forte-agent

**Options:** none

**Rows:** Forté Agent's news, one row per `account`, subscribed `group`, Agent `folder` and kept `article`: `folder`, `kind`, `group`, `subscribed`, `store`, `articles`, `name`, `address`, `server`, `subject`, `date`, `message_id`, `newsgroups`, `newsreader`, `body`, `from_this_account`, `note` (feature `forte-agent`; a saved password said as saved, never given)

**Formats:** `csv`, `json`

#### google-drive

**Options:** `path` (sync logs or databases; default every user's)

**Rows:** One row per sync log event or database row: `user`, `folder`, `source`, `time`, `event`, `name`, `path`, `doc_id`, `ino`, `mft_entry`, `mft_sequence`, `file_now`, `size`, `modified`, `created`, `checksum`, `shared`, `value`, `state`, `where`, `line`, `note` (feature `google-drive`)

**Formats:** `csv`, `json`

#### hashset

**Options:**

- `sets` (required: names of registered sets, never paths)
- `path` (files or folders; default the volume)
- `show` (`matches`, `known-bad`, `not-known-good` or `all`)
- `deleted`
- `max_size`

**Rows:** One row per file looked up: `path`, `deleted`, `size`, `md5`, `sha1`, `sha256`, `sha384`, `verdict` (`known-bad`, `known-good`, `conflict`, `md5-only` or empty: a set's rows matched whole, feature `hashset-rows`), `sets`, `note`, `clusters`, `clusters_in_use` (of a deleted file, as the download's `X-Cdexp-Recovery`, null where unknown; feature `deleted-clusters-in-use`)

- A deleted file whose clusters read as only zeros is matched with no set, its `note` says so, and the summary's `only_zeros` counts them (feature `only-zeros`)
- The summary counts the files with no hash, for which no match is no answer, by the reason: `not_read`, `cut_short` (their archive ends inside them), `never_read` (partly on sectors that the image's acquisition could not read) and `over_max_size`
- With `hashed` they make up `files` (feature `hashset-not-hashed`) (feature `hashset`)

**Formats:** `csv`, `json`

#### packages

**Options:** none

**Rows:** One row per package install, upgrade or removal in dpkg and apt's logs: `source`, `time`, `time_local`, `action`, `package`, `arch`, `version`, `old_version`, `status`, `commandline`, `requested_by`, `note` (feature `packages`)

**Formats:** `csv`, `json`

#### zfs-history

**Options:**

- none
- A ZFS dataset's volume (`PART:zfsID`)

**Rows:** One row per record of the pool's history, as `zpool history -il` shows it: `time` (UTC), `txg`, `kind` (`command` or `internal`), `command`, `event`, `detail`, `dataset`, `dataset_id`, `hostname`, `uid`, `zone` (what no column holds is in `detail` as JSON; a call a program made to ZFS has the event `ioctl NAME` and its arguments as JSON in `detail`)

- The summary counts `records`, `commands`, `internal` and lists `hosts`
- records the history ring overwrote are counted in the notes (feature `zfs-history`; CLI `zfs-history`)

**Formats:** `csv`, `json`

#### crypto-inventory

**Options:** none

**Rows:** One row per certificate, private key (its type only), SSH key and SSH algorithm setting: `source`, `kind`, `algorithm`, `size`, `class` (`broken now`, `quantum-vulnerable`, `post-quantum hybrid`, `post-quantum`, `symmetric`, `unknown`), `detail`, `note` (feature `crypto-inventory`)

**Formats:** `csv`, `json`

#### containers

**Options:** `root` (a list of `ENGINE:PATH`, `ENGINE` one of `docker`, `podman`, `containerd`)

**Rows:** One row per container store, container, pod, image, volume, registry login and leftover of Docker, Podman and containerd: `engine`, `store`, `record`, `id`, `name`, `image`, `image_id`, `state`, `created`, `started`, `finished`, `exit_code`, `command`, `mounts`, `ports`, `network`, `namespaces`, `restart`, `privileged`, `cap_add`, `env_names`, `labels`, `log_path`, `upper_path`, `named_by`, `source`, `note` (feature `containers`)

**Formats:** `csv`, `json`

#### ai-agents

**Options:** none

**Rows:** One row per place of an AI agent or AI app that the volume has: `application`, `vendor`, `kind`, `user`, `path`, `version`, `state`, `files`, `deleted_files`, `size`, `first_written`, `last_written`, `note` (feature `ai-agents`)

- `kind` is one of `installed` (feature `ai-agents-installed`), `program`, `data`, `sessions`, `prompts`, `copies`, `settings`, `steering`, `schedule`, `policy`, `logs`, `keys`
- `path` can have `*` for a name, where many files are counted in one row
- An `installed` row is an entry in Windows' lists of installed programs: `path` is the registry hive, `last_written` the time of the key, and `files`, `deleted_files`, `size` and `first_written` are null
- The summary has `installed` (the apps with such an entry) and `installed_not_read` (the hives that were not read, or not whole: entries can be missing), both with feature `ai-agents-installed`
- The summary has `apps_not_known` (feature `ai-agents-not-known`), `applications`, `with_a_program`, `without_a_program`, `users`, and `kinds` with the rows of each

**Formats:** `csv`, `json`

#### browser-profiles

**Options:** none

**Rows:** One row per profile of a browser: `browser`, `user`, `profile`, `profile_name`, `signed_in`, `version`, `made_with`, `state`, `driven_by`, `created`, `last_used`, `last_written`, `holds`, `older_copies`, `path`, `note` (feature `browser-profiles`)

- `state` is one of `there`, `deleted`, `only an older copy`, `listed, not there`
- `holds` is a text with the kinds of data, separated by `; `: for example `history; tabs; cookies; sign-ins`. `older_copies` is a text with versions, in the same form
- `driven_by` is the tool of an AI agent, or the script library, that made the profile. It is null where no folder name tells that
- `signed_in` has the accounts of the browser's own sync, and `profile_name` the name that the browser shows
- `last_used` is the browser's own record, and never the time of a file. cdexp reads it for Chromium browsers alone (`active_time` in `Local State`), and it is null for the others. `last_written` is always the time of a file
- The summary has `browsers`, `states`, and `driven` with the rows of each, `users`, `files_not_read`, and `profiles_not_whole`. That one counts the profiles with a file of their own that could not be read

**Formats:** `csv`, `json`

#### ai-settings

**Options:** none

**Rows:** One row per setting of an AI agent that starts, allows, or trusts something: `application`, `kind`, `user`, `scope`, `project`, `event`, `name`, `command`, `address`, `variables`, `value`, `flag`, `path`, `where`, `modified`, `note` (feature `ai-settings`)

- `kind` is one of `hook`, `command`, `mcp-server`, `plugin`, `permission`, `allowed`, `trusted`, `address`, `environment`, `instructions`
- `scope` is one of `account`, `project`, `plugin`, `all accounts`
- `flag` has a value only where a setting lets an agent act without a question, or outside its limits, and where a file of instructions has hidden text
- A row of the kind `instructions` is a file that steers an agent (feature `ai-settings-instructions`). `value` is one of `rule`, `skill`, `command`, `subagent`, `memory`, and `where` is the line of the first hidden text. What the file says is not in the row
- `variables` has the names of variables and headers, and never their values
- `path` is the file, `where` is the place in it, and `modified` is the time of the file
- The summary has `applications`, `users`, `kinds` with the rows of each, `checks_off` with the number of settings that are flagged, `hidden_text` with the number of files that have hidden text, `files_read`, `files_not_read`, `files_not_whole`, `places_not_known`, `files_deleted`, and `links_not_followed`
- `places_not_known` counts the places with a command, an argument, or an address that no row gives. A note names them for each file

**Formats:** `csv`, `json`

#### webapps

**Options:** none

**Rows:** One row per web application under the roots and aliases Apache and nginx name and the usual web roots, with its version from its own file: `application`, `version`, `folder`, `root`, `named_by`, `marker`, `marker_modified`, `note`

- A folder under a root holding no known application is a row with `application` empty

**Formats:** `csv`, `json`

#### pcap

**Options:** `path` (captures; default every .pcap and .pcapng)

**Rows:** One row per conversation, DNS name, HTTP host or exchange, TLS server name: `file`, `kind`, `first`, `last`, `protocol`, `source`, `source_port`, `destination`, `destination_port`, `packets`, `bytes`, `name`, `detail`, `source_mac`, `destination_mac`, `user_agents`, `http`, `request`, `status` (feature `pcap`)

**Formats:** `csv`, `json`

#### reiserfs-deleted

**Options:**

- `no_hash`
- ReiserFS only

**Rows:** One row per deleted file found in the journal's and leaves' leftovers, with `path`, `name`, `kind`, `size`, `object`, `parent_object`, `transaction`, `journal_block`, `leaf_block`, `modified`, `changed`, `accessed`, `data_runs`, `data_map`, `runs_complete`, `live_overlap`, `reused_by`, `file_type`, `type_mismatch`, and:

- `name_note` (what is uncertain of the name or the folder, whose key may have been given again)
- `data` (as `f2fs-deleted`'s)
- `sha256` (as `f2fs-deleted`'s)
- `found_in`

**Formats:** `csv`, `json`

#### sqlite

**Options:** `path` (required: databases), `table` (a list), `state` (a list of `live`, `older copy`, `deleted`)

**Rows:** One row per record: `file`, `table`, `rowid`, `state`, `where`, `values`, `note`

- With no row the summary's `no_rows` is `not read`, `left out`, `not found` or `empty` (feature `sqlite`)

**Formats:** `csv`, `json`

#### sticky-notes

**Options:** `path` (default every user's StickyNotes.snt and plum.sqlite)

**Rows:** One row per note: `path`, `user`, `file_deleted`, `source`, `note_id`, `id_time`, `created`, `modified`, `text`, `rtf`, `note` (feature `sticky-notes`)

**Formats:** `csv`, `json`

#### xfs-deleted

**Options:**

- `no_hash` (true: do not read free blocks for `file_type` and `blocks_sha256`)
- XFS only

**Rows:** One row per deleted inode that still holds extents, and per freed directory name whose inode was used again, with `inode`, `names`, `deleted`, `modified`, `accessed`, `created`, `blocks`, `size_up_to`, `extents`, `file_type`, and:

- `blocks_state` (as `xfs-log`'s, or beginning `not known to be the file's blocks`)
- `blocks_sha256` (both only where that begins `free now`)
- `note` (says `only zeros` where all that was hashed is; feature `only-zeros`)
- `generation` (the file's, as `xfs-log` gives it)

- A name ending `(a freed entry: perhaps an earlier file with this number)` may be another file's
- The summary counts `deleted_inodes`, `free` (`free now`), `used again` (free now, with a later use in the log), `named by another too` (free now, and named by a file that was deleted later), `not compared` (free now, and not compared with those that other deleted files name), `partly free`, `reused`, `named` and `names_only` (feature `xfs-deleted`)

**Formats:** `csv`, `json`

#### xfs-log

Older copies of files and folders in the log of an XFS file system.

| Option | Meaning |
|---|---|
| `no_hash` | `true`: do not read the free blocks of files that are gone |
| `log_volume` | For an external log: the label of the volume on this disk that has it. cdexp checks its UUID |

**Rows:** One row per inode copy, folder block, or note of freed space in the log, oldest first. Records from before the log's tail
are included: they are older than what the volume still needs. The columns are `lsn`, `state`,
`transaction`, `item`, `inode`, `kind`, `mode`, `size`, `links`, `generation`, `modified`, `accessed`, `changed`, `created`, `extents`,
`extents_from`, `link`, `block`, `directory`, `entries`, `entries_json`, `inode_now`, `attributes`, and:

| Column | Meaning |
|---|---|
| `names` | The names, with ` \| ` between them and the folder paths of that time. **A name that ends `(a freed entry: ...)` or `(a freed entry of a TYPE: ...)` can be another file's.** `(directory inode N...)` is a folder that the log does not place |
| `blocks_state` | What became of the file's blocks. See below |
| `sha256` | The hash of what the blocks have **now**, which may not be the file's data. Only when `blocks_state` begins with `free now` |
| `attributes_json`, `attributes_from` | Each attribute with `name`, `size`, and `value` (text, or `0x` and hexadecimal), and where they were read (feature `xfs-log-forks`) |

| `blocks_state` begins | Meaning |
|---|---|
| `free now (they may still have been overwritten ...)` | Free. The data can still have been written over, and the file can have changed after this copy. Text after it says when the log shows such a change |
| `free now ...; by their own headers, N of M blocks are ...` | Free, but some blocks look like another inode's: used again since, or the file's own data made to look so. The hash is still given |
| `free now, but used again later in the log` | Something else had the blocks after this |
| `used again later in the log (inode N, generation G)` | Another file has had them |
| `partly free`, `reused` | Some or all of the blocks are in use now |

`; only zeros: ...` at the end means that all the data that was hashed is zeros (feature `only-zeros`).

The summary has `records`, `transactions`, `committed`, `not_committed`, `start_overwritten`, a count for each item type,
`inodes_only_in_log`, and `clean` (feature `xfs-log`).

**Formats:** `csv`, `json`

#### ext-deleted

Deleted files on ext2, ext3, and ext4, with what the journal still has of them.

| Option | Meaning |
|---|---|
| `name` | A pattern or a list, in any case: only files with a matching name (feature `ext-deleted-names`) |
| `after`, `before` | Only this time range |
| `exclude` | A pattern or a list: folders to leave out |
| `uid` | Only files of this owner: a number, or a list of at most 1,000 (0 to 4294967295) |
| `earlier_files` | `false`: leave out earlier files that had the same inode number |
| `hash` | `false`: do not read the files that can be recovered. There is then no `sha256` |

**Rows:** One row per deleted file, and one per earlier file of the same inode number that the journal has. A file is deleted when
its inode has a deletion time **or** no links, so `deleted` can be empty.

| Columns | Meaning |
|---|---|
| `file_key`, `file_key_note` | Identifies the file: `INODE-GENERATION`, with `-N` when that is not enough. The note says why |
| `file_copies`, `journal_copies` | Copies in the journal of this file, and of this inode number |
| `inode`, `kind`, `permissions`, `uid`, `gid`, `size`, `links` | From the inode |
| `deleted`, `modified`, `changed`, `accessed`, `created` | UTC. `modified` is the time from before the deletion, or `null` when it is not known. `modified_from` says where it comes from when it is not from the inode |
| `inode_in_use`, `extents_zeroed`, `inline_data` | The state of the inode now |
| `names`, `likely_name` | Names in the journal, in order, and the likely one at the deletion |
| `earlier_name`, `earlier_name_seen`, `earlier_name_basis` | The name of an **earlier** file, when every known name is older than this file. The basis is `live-before-reuse` or `latest-deleted-entry-before-reuse` |
| `parent_dir` | The folder |
| `earlier_size`, `earlier_extents`, `earlier_from` | From an older copy in the journal |
| `recovery` | If the data can be recovered. See below |
| `data_runs` | Where the data is on the volume, as `OFFSET+LENGTH` |
| `file_type`, `type_mismatch`, `sha256` | From the recovered data |

| `recovery` begins | Meaning |
|---|---|
| `recoverable` | All of the blocks are free now. **They can still have been used again after the deletion** |
| `overwritten` | The journal shows that another file had them since |
| `free now, but used again later in the journal` | The journal shows a later use, for example as metadata |
| `an older state of the file` | The last list of blocks is lost |
| `only zeros` | All of the data reads as zeros |

ext4 removes the list of blocks of a deleted file, and the journal keeps only its last transactions. Thus many files have no row
with data.

The summary has `rows`, `files`, `inode_numbers` (feature `ext-deleted-file-key`), `deleted`, `with_journal_copy`, and `transactions`.

**Formats:** `csv`, `json`

#### ext-journal

**Options:**

- none
- ext3 and ext4 only

**Rows:** One row per block a journal transaction logged, with `sequence`, `committed`, `journal_block`, `block`, `group`, `inodes`, and:

- `state` (`intact` or not; `in the log` when it would be replayed on the next mount)
- `block_type` (superblock, group descriptors, bitmaps, inode table, directory, extent tree block, xattr block, other, or `revoked`)
- `changes` (inode fields and extents that differ between the copy and the volume now; `changes_json` gives each copy's `generation` too)
- `entries` (directory entries, with the deleted ones in rec_len slack)

- The summary's `transactions`, `intact` and counts by type

**Formats:** `csv`, `json`

#### index-slack

**Options:**

- `path`, `all`: bool
- ReFS: `old_pages`: `true` or `false`, `extract`: the full path of a folder

**Rows:** entries

**Formats:** `csv`, `json`, `bodyfile`

#### timeline

**Options:** `deleted`: `true` or `false` (default true; `--no-deleted`)

**Rows:** bodyfile lines

**Formats:** `bodyfile`

#### collect

**Options:** `targets`: list (`-t`), `deleted`, `streams` (default true), `dry_run`, `output`: the full path of a folder (required unless `dry_run`)

**Rows:** files (dry run)

**Formats:** `txt`

#### diff

Compares this volume (A) with another (B).

**What to compare:**

| Option | Meaning |
|---|---|
| `other_disk`, `other_volume` | Required: the other volume |
| `root_a`, `root_b` | The folder to compare on each side |
| `under`, `exclude` | Only this folder; paths to leave out (a list) |
| `only` | A list of `added`, `removed`, `modified`, `moved`, `deleted`, `undetermined` |
| `deleted` | `true`: also deleted entries |
| `into_images` | `true`: also look inside disk images that changed. Rows are `IMAGE#PATH`, and the summary has `inside_images` |
| `noise` | The system's own changes: `include` (default), `exclude`, or `only` |
| `older_first` | `true`: swap the sides when the other volume is older. `"likely"`: also when that is only inferred (`likely_older`); the summary's `swapped_on` says why |
| `folder_depth` | 1 to 64 (default 3), for `by_folder` in the summary |
| `label_a`, `label_b` | Names for the sides |

**Comparing contents:**

| Option | Meaning |
|---|---|
| `hash` | `true`: read the files and compare their contents |
| `hash_changed` | `true`: read only files whose entries differ with the same size, and moved files. **A file whose contents alone changed is then not found**, and no move is found by contents. Not with `hash` (feature `diff-hash-changed`) |
| `hash_max_size` | Do not read files larger than this many bytes. Their `hash` says so (feature `diff-hash-max-size`) |
| `hash_estimate` | `true`: read nothing, and say what a run with these options would read. See [the columns](../user-guide/cli.md#what-a-hashed-diff-would-read) (feature `diff-hash-estimate`) |
| `fetch_limit` | The most bytes to ask from remote sources. The job stops before it goes over, with `error_code` `fetch_limit`. Rows found before are kept, and **the comparison is not whole** (feature `diff-fetch-limit`) |
| `expect_builds` | `{"a": ID, "b": ID}`: the `index_build` of this volume and of the other. The job ends with `index_changed` when one is not the index there now. Until it ends, neither index can be replaced (feature `expect-builds`) |

- `fetch_limit` counts every try of a request, for contents, metadata, and data read ahead. It does not count the lists of a disk's
  used ranges, or data that another job is getting at that moment.
- With `expect_builds` and `hash`, a file is not read past its size in the index (feature `diff-held-sizes`). If it goes on, it has no
  hash, and `hash` says `more than its size in the index on side A` (or `B`, or `on both sides`). **This limits a file's contents, not
  what is downloaded**: a small file costs a whole page, and a file in an archive can need much more.
- The summary of an estimate has `estimate`, `max_size`, `files`, `bytes`, `possible_files`, `possible_bytes`, `fetch_bytes`,
  `fetch_unknown_files`, `fetch_unknown_bytes`, `fetch_pages_kept`, `images_if_changed`, and `inside_images`. **With
  `fetch_pages_kept: false`, a run can download more than `fetch_bytes`** (feature `diff-estimate-kept`). Its rows have `where`,
  `max_size`, `files_a`, `bytes_a`, `files_b`, `bytes_b`, `possible_files`, `possible_bytes`, `fetch_a`, `fetch_b`, `fetch_both`,
  `fetch_unknown_files`, and `fetch_unknown_bytes`. `max_size` is `null` for no limit. The `fetch` values are `null` when no source is
  remote.
- `images_if_changed` counts disk images with the same size and times on both sides. cdexp looks inside them only if their contents
  differ. **The estimate does not include that reading.**

**Rows:** One row per change. `from` is the old path of a moved file. With `hash`, each row has `hash`:

| `hash` | Meaning |
|---|---|
| `same`, `differs` | The contents were compared |
| `not hashed: sizes differ` | Not read, because the sizes differ |
| `unreadable on side A` (`B`, `both sides`) | The contents could not be read |
| `cut short on side A` (`B`, `both sides`) | The archive ends inside the file, so it was not compared |
| `null` | The row is not a pair of files |

`undetermined` rows are files that are partly on sectors that could not be read: cdexp cannot tell if they are the same.

With `hash`, a changed disk image is read as any other file. With `hash_changed` and `into_images`, it is not: `hash` says that its
largest file system was compared inside, or `not hashed: an image that was not compared inside either, so its contents are not
checked (--hash reads it)`.

**The summary** also has:

- `index_builds`: the builds of the two indexes that were read, as `a` and `b`. They are swapped when the sides were.
- `sides_order`: `older` (`A`, `B`, or `null`), `basis`, `swapped`.
- `records_reused`: record numbers that another file took. They are not called moves.
- `by_folder`: at most 100 folders with the most changes: `folder`, `total`, a count for each kind of change, `noise`.
- `hash`: the count of each `hash` value.

**Formats:** `txt`, `json`

#### pageranges

**Options:** none

**Rows:** ranges

**Formats:** `txt`

#### check-disk

Runs on: the whole disk, like `pageranges`

**Options:** `extract`: the full path of a folder, `extract_all`: bool

**Rows:** regions

**Formats:** `txt`, `json`

#### carve

Runs on: the disk, or a volume

**Options:**

- `out`: the full path of a folder (required; the carved files and `cdexp-manifest.csv` go in it)
- `types`: PhotoRec file type names, comma-separated
- `free_only`: `true` or `false` (a volume's free space only: ext, NTFS, FAT and exFAT)
- `output_identity` (feature `carve-output-identity`): as export's, the folder must exist and be that object, checked before any work and again after PhotoRec ends (`409 output_changed`), the carved files created and the manifest appended and hashed through it
- The rows' `output` is then the names below it, and the job's `output_identity` and `output_path_names_it` say what an export's do. PhotoRec works in a private staging folder in cdexp's cache, never in `out`
- Each carved file is hashed there and copied into `out`, checked against that hash. Free space must be known and enough for the input copy and 1 GiB, and PhotoRec is stopped under 1 GiB free
- A cancel stops it. PhotoRec is `CDEXP_PHOTOREC` or the one on the PATH, never named in the request

**Rows:** carved files, each with its runs on the disk

**Formats:** `csv`, `json`

#### check-image

Runs on: the whole disk; EnCase, AFF and AFF4 images, and DMGs: feature `check-image-dmg`, whose summary has `partition checksums`, `master checksum`, `data fork checksum` and `verified`, and which takes no `sample`

**Options:**

- `sample` (percent, above 0 to 100: as `--sample`), `seed` (a whole number, as `--seed`), `resume` (boolean)
- `seed` and `resume` need `sample`, else `400 bad_request`

**Rows:** findings (damaged chunks, unread sectors, a hash that differs, repaired tables), each damaged range with `files` (per volume it falls in, the files whose data is there; "not indexed" for a volume without an index)

- The summary has the computed `md5` and `sha1`, `md5 check` and `sha1 check` (`matches`, `DIFFERS (stored ...)` or `not stored in the image`) and `verified`. With `sample`: not a verification
- The summary has `result` (begins `A SAMPLE, NOT A VERIFICATION`), `chunks checked`, `chunks in the image`, `chunks with a checksum of their own`, `seed`, `damage found`, `verified` (always false), and no computed hash. A cancelled sample continues with `resume`

**Formats:** `txt`, `json`

#### check-archive

**Options:** `path`: an archive file inside the volume, on any volume (without it, archive volumes only)

**Rows:** members

**Formats:** `txt`, `json`, `csv`

### GET /api/jobs/{id}/result

The rows of an analysis, a page at a time. Query: `offset` (default 0), `limit` (default 500, at most 5000).

```json
{"analysis": "journal", "total": 234209, "offset": 0,
 "columns": [{"key": "usn", "label": "USN"}],
 "rows": [{"usn": 2976640, "time": "..."}],
 "summary": {"coverage": {}, "notes": ["..."], "text": "..."},
 "formats": ["csv", "json", "bodyfile"]}
```

`summary` has what the command line prints beside the rows. **Read its `notes`**: they say what was not read.

Errors: `400 bad_request`, `404 no_job`, `409 not_ready` (the job runs, or failed).

**`log_damage`** in the summary of `logfile`, `check-times`, and `recycle-bin` says what was not read of the NTFS log (feature
`logfile-damage-fields`). `null` means that the log was read whole. **If the field is not there, the log was not examined**: for example
`check-times` without its check of the log, or a `recycle-bin` that did not read it.

| Field | Type | Meaning |
|---|---|---|
| `unread_bytes` | number or null | Bytes that cannot be read |
| `broken_pages` | number or null | Damaged pages: their records are missing |
| `loose_pages` | number or null | Pages with no record that belong to nothing found |
| `skipped_bytes` | number or null | Older records that were not read, because the log is larger than cdexp reads |
| `newest_missing` | boolean | The newest records can be missing |
| `not_read` | boolean | Nothing of the log was read, and the numbers are `null` |

With `history` or `also`, the numbers are for all copies together, and the two booleans are for the volume as it is now.

### POST /api/jobs/{id}/result-ticket

Makes a ticket to save a result: `{"format": "csv"}`. Response `201`: `{"ticket": "...", "expires_in": 60}`. Then
`GET /api/jobs/{id}/result/download?ticket=...` gives the same file as the command line. It has no `Content-Length`, and an error
cuts the connection.

Errors: `400 bad_format`, `401 bad_ticket`.

With a case open, the record has `sent` for each download: the `sha256` and `size` of the bytes sent, and `complete`. `complete` is
false when the download was cut short. `damage_passed` says that a file was read past damage (feature `download-hashes`).

### GET /api/jobs/{id}/carved

The first bytes of a file that the job carved, for the viewer (feature `carve-view`). An open case records it.

| Query | Meaning |
|---|---|
| `row` | The row of the results, from `0` |
| `confirm_known_bad` | `1`: give a file whose contents a `hashset` job matched to a known-bad set, on any volume of the disk |

Response `200`: the bytes, up to the limit of the viewer, with the headers `X-Cdexp-Size`, `X-Cdexp-View-Cap` and
`X-Cdexp-View-Cut`, as [`view`](#get-apidisksdiskvolumeslabelview) gives them.

The request names a row, never a path. cdexp reads the file below the output folder of the job and follows no link. **It gives the
file only if its SHA-256 is still the one in the row.**

Errors: `404 not_found` (not a carve, or no such row), `409 output_changed` (the folder or the file is gone, or is not the same
any more), `409 known_bad` (see `confirm_known_bad`; `sets` names the sets), `413 too_large_to_view`.

### GET /api/jobs/{id}/result/provenance

What a saved result came from, with `?format=csv` (feature `result-provenance`): `output`, `analysis`, `format`, `read_from` (each
volume that was read), `job`, `written_at`, `size`, `sha256`, and `build`. It is the same as the `NAME.provenance.json` file that
the command line writes. `sha256` is that of the bytes that a download gives.

Errors: `400 bad_request`, `409 not_ready`.

### GET /api/collect-targets

The targets of `collect`: `[{"name": "windows", "description": "...", "patterns": [...], "groups": {...}, "default_for": ["ntfs"]}]`

`groups` says what a name in braces in a pattern stands for: `{"{system}": ["", "Windows.old*"], ...}`. An empty text is no folder. Only
the names that the target has are there, so it is empty when the patterns have no such name (feature `collect-groups`).

### Azure

These use the account that is signed in to the `az` command.

| Request | Body or query | Response |
|---|---|---|
| `GET /api/azure/subscriptions` | | `[{"id", "name", "isDefault"}]` |
| `GET /api/azure/resources` | `subscription` | `[{"kind", "id", "name", "resourceGroup", "location", "osType", "sizeGb", "state", "vm", "source", "warning"}]`; `kind` is `disk` or `snapshot` |
| `GET /api/azure/opened` | | `{"NAME": {"snapshot", "created_by_cdexp", "expires"}}` |
| `POST /api/azure/open` | `{"target", "name", "snapshot", "duration": "4h", "subscription"}` | `202`, a job. For a disk, `snapshot` must be `true`. **This makes a snapshot in the subscription.** `target` can also be a blob, `ACCOUNT/CONTAINER/BLOB`, with read access for at most 7 days |
| `POST /api/azure/opened/{name}/renew` | `{"duration"}` | `{"expires"}` |
| `POST /api/azure/opened/{name}/preserve` | `{"to": "ACCOUNT/CONTAINER[/BLOB]", "create_container", "sha256", "compare", "resume", "legal_hold", "retention_days", "subscription", "custody_dir"}` | `202`, a job. When it is finished, `custody` is the path of the custody record |
| `POST /api/azure/opened/{name}/close` | `{"delete_snapshot"}` | `{"closed": name}`. A snapshot that cdexp did not make is not deleted (`409 not_ours`) |

`retention_days` is 1 to 146000. `custody_dir` is a full path (feature `preserve-custody-dir`).

Errors: `502 azure` with the message of `az`, `400 bad_request`, `404 not_found`.

### AWS

These use the sign-in of the AWS command line. `profile` and `region` are optional.

| Request | Body or query | Response |
|---|---|---|
| `GET /api/aws/profiles` | | `{"profiles": [...], "default"}`. Empty when boto3 is not installed |
| `GET /api/aws/identity` | `profile`, `region` | `{"account", "arn", "profile", "region"}` |
| `GET /api/aws/resources` | `profile`, `region` | `{"region", "resources": [...]}`. Each has `kind` (`volume` or `snapshot`), `id`, `name`, `sizeGb`, `state`, `encrypted`, `kms_key`, `warning`, `instance`, `instance_name`. Volumes also have `zone`; snapshots have `volume`, `started`, `description`, `created_by_cdexp`, `shared`, `owner` |
| `GET /api/aws/opened` | | `{"NAME": {"snapshot", "region", "profile", "created_by_cdexp"}}` |
| `POST /api/aws/open` | `{"target", "name", "snapshot", "region", "profile"}` | `202`, a job. `target` is an ID or a Name tag. For a volume, `snapshot` must be `true`. **This makes a snapshot in the account** |
| `POST /api/aws/opened/{name}/preserve` | `{"to_region", "kms_key", "lock_days", "sha256", "compare", "resume", "custody_dir"}` | `202`, a job, with `custody` when it is finished. `resume` needs `compare` |
| `POST /api/aws/opened/{name}/close` | `{"delete_snapshot"}` | `{"closed": name}`. A snapshot that cdexp did not make is not deleted (`409 not_ours`) |

- `warning` tells you what an encrypted disk needs: the sign-in must be allowed to use the key, and a shared snapshot's key must be
  shared too. BitLocker or LUKS inside the disk is separate and is not listed.
- `lock_days` is 1 to 36500.

Errors: `502 aws` with the message of AWS, `400 bad_request`, `400 bad_name`, `404 not_found`, `409 name_taken`.

### Google Cloud

These use the `gcloud` command. `project` is optional when gcloud has a default. cdexp reads a disk through a small virtual machine,
the **reader**.

| Request | Body or query | Response |
|---|---|---|
| `GET /api/gcp/projects` | | `{"projects": [{"id", "name", "number"}], "default"}` |
| `GET /api/gcp/resources` | `project` | `{"project", "resources": [...]}`. Each has `kind` (`disk` or `snapshot`), `name`, `zone`, `sizeGb`, `state`, `instance`, `source`, `encrypted`, `customer_key`, `kms_key`, `source_customer_key`, `warning`, `created_by_cdexp`. Snapshots also have `id`, `sourceZone`, `created` |
| `GET /api/gcp/opened` | | `{"NAME": {"project", "zone", "snapshot", "vm", "disk", "created_by_cdexp", "started", "expires", "device", "spot", "closing"}}` |
| `POST /api/gcp/open` | `{"target", "name", "snapshot", "project", "zone", "hours", "spot", "new_reader"}` | `202`, a job that starts a reader, or adds the disk to one. For a disk, `snapshot` must be `true`. **This makes a snapshot in the project.** `hours`: 0.17 to 168, default 8 |
| `POST /api/gcp/opened/{name}/preserve` | `{"to_project", "snapshot_name", "storage_location", "sha256", "compare", "resume", "custody_dir"}` | `202`, a job, with `custody` when it is finished. `to_project` is required. `resume` needs `compare` |
| `POST /api/gcp/opened/{name}/close` | `{"delete_snapshot"}` | `202`, a job that deletes the reader and its disk, or only this disk when the reader serves others. `409 not_ours` for a snapshot that cdexp did not make |
| `GET /api/gcp/leftovers` | `project` | `[{"name", "zone", "sizeGb", "created", "made_here", "why"}]`: reader disks that no machine uses |
| `POST /api/gcp/cleanup` | `{"project"}` | `{"deleted": [...]}`. **It deletes the leftover disks with `made_here`**, and the firewall rule when no reader is left |

- `customer_key` is `managed` (a key in Cloud KMS), `supplied`, `unknown`, or `null`. `warning` says what you need to read the disk.
- `closing: true` means that a close began. If the reader is still there, that close runs, failed, or was stopped: close it again.
- **Google deletes a reader at its time limit (`expires`) but leaves its disk, which costs money.** Use `leftovers` and `cleanup`.
- Opens, closes, and cleanups in one project take turns. A job that waits says so, and fails after 30 minutes. A cleanup gives
  `409 gcp_busy` after 20 seconds, and deletes nothing.

Errors: `502 gcp` with the message of gcloud, `400 bad_request`, `400 bad_name`, `404 not_found`, `409 name_taken`.

### The Explorer tree: where each disk lives

`GET /api/disks` gives each disk a `placement`:

```json
{"name": "web01", "description": "...", "placement": {
  "cloud": "azure", "tenant_id": "...", "tenant_name": "Contoso", "subscription_id": "...",
  "subscription_name": "Production", "resource_group": "rg-webfarm",
  "kind": "snapshot", "resource_name": "web01-osdisk-snap", "resource_id": "/subscriptions/.../snapshots/...",
  "source_disk": "web01-osdisk", "vm": "web01"}}
```

| `cloud` | `kind` | Fields |
|---|---|---|
| `azure` | `snapshot`, `disk` | The tenant and subscription, `resource_group`, `resource_name`, `resource_id`, `vm`, `source_disk` |
| `azure` | `blob` | The tenant, subscription, and `resource_group` (`null` until located), `storage_account`, `container`, `blob` |
| `gcp` | `snapshot` | `project`, `zone`, `resource_name`, `instance`, `source_disk` |
| `aws` | `snapshot` | `account`, `region`, `resource_id`, `resource_name`, `instance`, `instance_name`, `volume` |
| `unplaced` | | `host`: an Azure URL that does not say which snapshot, disk, or place it is |
| `web` | | `host`: another web server |
| `local` | | `path` |

Names of tenants and subscriptions can be `null` when `az` is not signed in.

| Request | Meaning |
|---|---|
| `POST /api/disks/{disk}/locate` | Finds the subscription and resource group of a blob URL. The response is the `placement` |
| `POST /api/disks/{disk}/place` | `{"resource_id": "/subscriptions/.../snapshots/NAME"}`: you say which snapshot or disk it is |

What the Azure account can see:

| Request | Query | Response |
|---|---|---|
| `GET /api/azure/tenants` | | `[{"id", "name", "domain", "subscriptions": [{"id", "name", "isDefault"}]}]` |
| `GET /api/azure/storage-accounts` | `subscription` | `[{"name", "resourceGroup", "id", "kind"}]` |
| `GET /api/azure/containers` | `subscription`, `account` | `["name", ...]`. Needs a Storage Blob Data role |
| `GET /api/azure/blobs` | `subscription`, `account`, `container` | `[{"name", "size", "type"}]`: page blobs and disk images, at most 5000 |

**Without a blob data role**, you can use the **secondary** access key of the storage account. It is held in memory until the server
stops, and is never sent back.

| Request | Meaning |
|---|---|
| `POST /api/azure/storage-key` | `{"subscription", "account", "fetch": true}` gets the key with your sign-in. Or give `"key"`: it is accepted only when it is confirmed to be the secondary key. `422 bad_key`: it is another key. `502 bad_key`: it could not be confirmed |
| `GET /api/azure/storage-keys` | The accounts whose key is held |
| `DELETE /api/azure/storage-key/{account}` | Forgets the key |

## Static files

`GET` and `HEAD` outside `/api` give the graphical interface, with no token. The [host check](#request-processing) still applies. A
path that is not a file gives `index.html`. If the interface was not built, you get `503`.

These responses have a `Content-Security-Policy` that allows only the server's own files. Files under `/assets/` can be cached;
the others have `no-store`.

## Error code index

| Code | Status | Meaning |
|---|---|---|
| `analysis_failed` | — | In a job's `message`: the analysis failed, for example with wrong options |
| `aws`, `azure`, `gcp` | 502 | A call to the cloud failed. The message is the cloud's |
| `bad_content_type` | 415 | The body is not `application/json` |
| `bad_format` | 400 | The analysis does not have that format |
| `bad_header` | 400 | Unlock: no LUKS header at `header` |
| `bad_host` | 421 | The `Host` header is wrong |
| `bad_json` | 400 | The body is not a JSON object |
| `bad_key` | 422, 502 | The key did not unlock the volume. For a storage key: it is not the secondary key (422), or could not be confirmed (502) |
| `bad_name` | 400 | Invalid name |
| `bad_output`, `bad_paths` | 400 | Export: invalid `output` or `paths` |
| `bad_pattern` | 400 | Empty search pattern |
| `bad_ref` | 400 | `ref` is not a whole number |
| `bad_request` | 400 | A value in the request is not accepted |
| `bad_ticket` | 401 | The ticket is invalid, too old, used, or for another volume |
| `bad_token` | 401 | The token is missing or wrong |
| `bad_url` | 400 | Invalid disk URL or path |
| `busy` | 409 | An analysis of the volume runs, or too many images are open |
| `disk_replaced` | 409 | The name stands for another image than the one opened here: [refresh the disk](#get-apidisksdisk) |
| `gcp_busy` | 409 | Another open, close, or cleanup runs in the project |
| `image_locked` | 423 | An encrypted image with no saved password: see [`unlock-image`](#post-apidisksdiskunlock-image) |
| `index_changed` | 409 | The index was built again: start at the first page |
| `internal` | 500 | Unexpected error |
| `is_directory` | 400 | A folder where a file is needed |
| `keyvault_failed` | 422, 502 | Key Vault: a key-encryption key is not supported (422), or the call failed (502) |
| `known_bad` | 409 | The file matched a known-bad set: confirm to download it |
| `locked` | 423 | The volume is encrypted and no saved key opens it |
| `method` | 405 | The method is not allowed |
| `name_taken` | 409 | The name is already saved |
| `never_read` | 409 | A hash of a file that is partly on sectors that could not be read. **Asking again does not help** |
| `no_disk`, `no_volume` | 404 | Unknown disk or volume |
| `no_job` | 404 | Unknown job |
| `no_route` | 404 | No such route |
| `no_snapshot` | 400 | Key Vault: no snapshot is known |
| `no_stream` | 404 | No such stream |
| `no_vault` | 422 | Key Vault: the vault could not be found |
| `not_encrypted` | 409 | The volume or image is not encrypted |
| `not_found` | 404 | No such entry |
| `not_indexed` | 409 | The volume has no index. `job` is the build that runs, or `null` |
| `not_ours` | 409 | cdexp did not make that snapshot, so it does not delete it |
| `not_ready` | 409 | The job runs, failed, or is not an analysis |
| `open_failed` | 502 | The disk could not be opened |
| `rate_limited` | 429 | Too many wrong keys: wait `retry_after` seconds |
| `read_failed` | 502 | The disk's layout or the start of a download could not be read |
| `source_unreachable` | 503 | The disk's source did not answer: **try again** |
| `source_waiting` | 503 | Another read waits for the source: **try again** |
| `too_large` | 413 | The body is over 1 MiB |
| `unsupported` | 422 | `unlock-image`: the image or key uses something that cdexp does not support |
| `wrong_method` | 400 | That key does not suit the volume |

`no_filesystem`, and `locked` when a saved key fails during a job, appear only in the job's `message`.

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
