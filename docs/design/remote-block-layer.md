# Design: the remote block layer

`cdexp/blob.py` turns a SAS URL into a seekable, read-only file object. Everything above it (the
partition parsers, LVM, BitLocker, the filesystems) sees an ordinary file. This document explains
how the layer works and why.

## Constraints

- **Latency dominates.** A cold range request costs between about 0.3 s (same continent) and 1.3 s
  (across an ocean) before the first byte. Bandwidth from a home connection is a few MB/s.
- **Azure limits.** The published targets for one page blob are up to 500 requests/s and 60 MiB/s.
  Throttling returns HTTP 500, 503 or 429.
- **Evidence integrity.** We must never write to the source, and we must be able to show exactly
  what was read and when.
- **Most of the disk was never written.** Typically only 4 to 10% of an Azure OS disk has ever been
  written.

## Structure

```
RemoteDisk (file object: read/seek)
  ├─ pages: 64 KiB, the unit of caching
  │    memory LRU (4,096 pages) → PageStore on disk → page map (zeros) → network
  ├─ requests: runs of adjacent missing pages, up to 4 MiB, in parallel
  ├─ page map: Get Page Ranges, fetched once in parallel 1 GiB windows
  └─ audit log: one JSONL line per HTTP request
```

### Pages are not requests

The first version cached and requested 1 MiB chunks. That works for bulk metadata. But a
fragmented registry hive turned 92.6 MB of files into 214 MiB of downloads, because every small
fragment pulled a whole megabyte (see the [research log](../research-log.md) §8).

The current design separates the two:

- **Cache granularity:** 64 KiB pages. A small fragment costs one page.
- **Request size:** `_ensure()` groups the *missing* pages it is asked for into runs of consecutive
  pages, each capped at 4 MiB, and fetches the runs in parallel (16 workers).
- **Read-ahead:** a cold `read()` adds up to 1 MiB of following pages that aren't cached yet. Only
  the plain read path does this; prefetch planners ask for exact ranges.

The result: the same extraction downloads 102.9 MiB instead of 214 MiB, and bulk prefetches still
use large parallel requests.

### Concurrency

- `requests.Session` is not thread-safe, so each thread has its own session.
- A page that is being fetched has an `Event` in `_inflight`. Other readers of that page wait for it
  instead of fetching it again.
- `PageStore` writes the data first and only then sets the page's bit in the map, so a crash
  can't mark garbage as present. Processes that share a cache share the map, and write under a lock. A held page
  that reads as zeros without having been stored as zeros is fetched again.

### Persistent cache

Each disk gets a directory under `~/.cache/clouddiskexplorer/<identity>/`. The identity is a SHA-256 of the
redacted URL (no SAS token; query parameters that are not credentials are kept), the size, the ETag and
Last-Modified. It contains:

| File | Contents |
|---|---|
| `chunks.bin` | Sparse file laid out like the disk |
| `pages-65536.map` | One bit per page that is present, then one per page stored as zeros |
| `pageranges-v2.json` | The page map (every `NextMarker` continuation followed; the older `pageranges.json` is not reused) |
| `audit.jsonl` | Every HTTP request |
| `source.json` | Redacted URL, size, ETag |
| `volumes.json` | Detected filesystem per volume |
| `index-*.sqlite` | File indexes |

We keep the URL path in the identity on purpose. Keying on the ETag alone would reuse a cache after
a SAS is re-granted, but it would risk mixing up two snapshots' caches, which is unacceptable for
evidence. Re-granting a SAS on an active snapshot keeps the same URL path, so in practice the cache
survives renewals.

v0.1 caches (a 1 MiB chunk bitmap) are adopted on load: each chunk bit becomes 16 page bits.

### Never-written pages

If the blob is a page blob, the layer calls Get Page Ranges (`comp=pagelist`) once, in parallel
1 GiB windows, and caches the result. A page with no overlap with a written range reads as zeros
without a request. On the test disks this skips 90 to 96% of the address space.

### Retries and errors

Each request is retried up to 5 times with exponential backoff (0.5 s, 1 s, 2 s, …) on connection
errors and on HTTP 429, 500 and 503. A range response must be `206 Partial Content` with exactly
the requested length; anything else is an error. Timeouts are 10 s to connect and 30 s between
bytes.

### Audit log

`audit.jsonl` records every request, including the HEAD and Get Page Ranges calls made before the
cache directory exists (they are buffered and flushed). Each line has the time, the method, the
range, the status and the duration. It never contains the SAS token. The tool sends only `HEAD`
and `GET`.

## Layers above

- **`disk.SubFile`** gives each partition a zero-based window onto the disk.
- **LVM:** linear single-segment LVs get an absolute offset. Other LVs read through dissect's LV
  stream.
- **BitLocker and LUKS:** `disk.unlock()` replaces the volume's stream with a decrypting stream.
  Both map sectors linearly. BitLocker keeps the same positions, and LUKS shifts them by its data
  segment offset. So planners can still prefetch ciphertext by absolute offset.

## Why not FUSE or NBD underneath?

Exposing the remote disk as a block device (nbdkit, FUSE, WinFsp) is useful for interoperability.
We plan to add it as a front end. It is not the core design, for two reasons:

- A kernel filesystem driver reads metadata one dependent block at a time, which is exactly the
  pattern that makes remote browsing slow.
- Parsing in user space lets the planners fetch whole metadata structures in parallel, and lets
  the tool see deleted records.
