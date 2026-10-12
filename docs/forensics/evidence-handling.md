# Evidence handling with Cloud Disk Explorer

This page is for investigators who need to explain and defend how they acquired and examined
evidence with Cloud Disk Explorer.

## What touches the evidence

| Action | Effect on the source |
|---|---|
| Browsing, indexing, extracting, collecting | HTTP `HEAD` and `GET` only, through a read-only SAS. Nothing can be written |
| `cdexp azure open --snapshot` | Creates a new snapshot. The source disk isn't modified |
| `cdexp azure open`, `renew` | Grants read access on a snapshot (its state becomes `ActiveSAS`) |
| `cdexp azure close` | Revokes access. With `--delete-snapshot`, deletes a snapshot that Cloud Disk Explorer created, and nothing else |

Record the snapshot's resource ID and creation time in your notes. They identify the evidence.

## Audit trail

Each disk's cache directory (`cdexp info` shows the path) contains `audit.jsonl`, with one line per
HTTP request:

```json
{"t": 1791791529.79, "method": "GET", "status": 206, "seconds": 0.21, "range": [593494016, 594018303]}
```

- The SAS token never appears in it. URLs are redacted everywhere Cloud Disk Explorer stores them.
- `source.json` records the redacted URL, size, ETag and Last-Modified time of the blob that was
  read.

## Hashes and the manifest

`cp` and `collect` append one row per file to `cdexp-manifest.csv` in the output directory:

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
| `command` | `cp`, or `collect <targets>` |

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
- **Decryption sanity.** Watch the orphan and corrupt-record counts. An unusual number can mean
  a damaged or tampered volume, or a parsing problem; see the BitLocker finding in
  [../findings/dissect-fve-eow.md](../findings/dissect-fve-eow.md).

## Timeline

`cdexp timeline DISK -o disk.body` writes a Sleuth Kit **bodyfile** (`mactime -b disk.body`).
Deleted entries are marked `(deleted)`. Times are whole seconds, as the format requires; the index
keeps nanoseconds.

## Reproducibility

- The index (`index-*.sqlite`) can be rebuilt from the cache at any time with `cdexp index`.
- The page cache holds the exact bytes that were read, laid out at their disk offsets
  (`chunks.bin` with a presence bitmap). Hashes of extracted files can be recomputed from it
  without contacting Azure.
