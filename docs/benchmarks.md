# Benchmarks

Measured on 2026-10-12 against real Azure managed-disk snapshots, read through read-only SAS URLs.
Every number is a **cold cache** (a fresh, empty cache directory per measurement). Raw results:
[`bench/results/`](../bench/results/). Script: [`bench/cdexp_bench.py`](../bench/cdexp_bench.py).

## Environments

| | Home | Azure |
|---|---|---|
| Client | MacBook, home internet (about 7 MB/s when healthy) | Standard_D4s_v4 VM (4 vCPU), Ubuntu 22.04, Python 3.12 |
| Region | US West Coast | Central US, the same region as most of the test snapshots |

## Latency (time to first byte, 4 KiB reads, median of 20)

| Snapshot region | From home | From Azure (Central US) |
|---|---|---|
| Central US | 303 ms | **28–29 ms** |
| North Europe | (not measured) | 410 ms |

## Throughput (one snapshot, 1 GiB of written data)

| Request size × parallel requests | Central US → Central US | North Europe → Central US |
|---|---|---|
| 1 MiB × 1 | 32.7 MiB/s | 7.5 MiB/s |
| 4 MiB × 1 | 50.7 MiB/s | 13.0 MiB/s |
| 4 MiB × 8 | **198.6 MiB/s** | 95.2 MiB/s |
| 4 MiB × 16 (Cloud Disk Explorer default) | 197.9 MiB/s | 147.4 MiB/s |
| 4 MiB × 32 | 179.5 MiB/s | 150.6 MiB/s |
| 16 MiB × 32 | 191.6 MiB/s | 168.6 MiB/s |

A single snapshot delivered about **190–200 MiB/s**, which is well above the 60 MiB/s documented
target for one page blob. Parallel requests matter a lot: a single stream reached only 33–51 MiB/s
in-region and 8–13 MiB/s across the Atlantic. From home, every configuration was limited by the
home link (about 6–7 MiB/s).

## Cold index (full file index of one volume)

| Disk / volume | Filesystem | Entries | Downloaded | From home | From Azure |
|---|---|---|---|---|---|
| Windows Server 2019 C: | NTFS | 158,074 | 129 MiB | ~20 s | **6.1 s** |
| Windows Server 2016 C: (North Europe) | NTFS | 152,475 | 118 MiB | 58 s | **11.1 s** |
| Ubuntu 20.04 root | ext4 | 69,221 | 64 MiB | 16–32 s | **9.3 s** |
| RHEL 9 `/usr` (LVM) | XFS | 57,555 | 63 MiB | 17 s | **6.9 s** |
| Windows Server 2022 C: (ADE) | BitLocker + NTFS | 147,411 | 127 MiB | 24 s | **6.8 s** (17.4 s before native XTS) |
| Ubuntu 22.04 root (ADE) | LUKS2 + ext4 | 76,107 | 112 MiB | 94 s (before native XTS) | **18.0 s** (141.7 s before native XTS) |

Home figures are from the [research log](research-log.md). Home throughput varied during the
night, so treat those figures as approximate.

## Extraction

| Task | From home | From Azure |
|---|---|---|
| SYSTEM + SOFTWARE hives + Security.evtx (92.6 MB, fragmented) | 26.7 s | **1.6 s** (57.5 MiB/s) |
| `cdexp collect` Windows triage, 695 files, 650 MB, cold cache, index included | 53 s (with a warm cache) | **16.4 s** total (5.4 s index + 8.1 s copy) |

Peak memory for the full `collect` run was 767 MB resident.

## Takeaways

- **Run Cloud Disk Explorer in the same region as the evidence** when you can. In-region latency is 10× lower
  and throughput is about 30× higher than from a typical home or office connection. A full
  Windows triage collection takes about 16 seconds.
- **Parallel requests are essential.** Even in-region, a single stream reaches only a quarter of
  the available throughput.
- **CPU becomes the limit inside Azure.** The prefetch planners reduce the network work to 1–4
  round trips. After that, parsing and decryption dominate, which is why the native AES-XTS fix
  (64 s → 5.4 s locally for LUKS) mattered most in the cloud.

## Other clouds and image formats (spot measurements, 2026-10-13)

Not benchmark runs like the tables above: single measurements recorded in the design documents, from the
same home connection (about 6-7 MiB/s).

| What | Result | Source |
|---|---|---|
| AWS: `info` of a 1 GiB EBS snapshot made from the multi-filesystem fixture (us-east-2) | 5 requests, 2.5 MiB | Not recorded in another document |
| Google Cloud: reader VM ready after `gcp open` | 58-68 s for a new reader, 29 s when one is running | [design/gcp.md](design/gcp.md) |
| Google Cloud: reads through the IAP tunnel | 6-7 MiB/s, the same with 1-16 parallel requests, 1-8 tunnels, and a direct connection: the home link is the limit | [design/gcp.md](design/gcp.md) |
| Google Cloud: index of a Windows Server 2022 C: (410,080 MFT records) through a reader | 91 s, cold | [design/gcp.md](design/gcp.md) |
| Ubuntu 24.04.5 server ISO (4.1 GB) over HTTP: `info` | 3 s | [design/optical-and-apple-images.md](design/optical-and-apple-images.md) |
| Windows Server 2025 ISO (5.6 GiB) over HTTP: UDF index and structural checks | 6.8 MiB fetched | same |
| A 201 MiB compressed (UDZO) DMG over HTTP: index and one small file | 3.1 MiB with `cdexp/udif.py` (requests not recorded); the earlier prototype (libmodi + libfshfs) read one 10-byte file with 6 requests, 4.1 MiB | same |

## Optical and Apple images over HTTPS: prefetch planners (2026-10-14)

Index of one tree of large public images, read over HTTPS from their publishers' servers from the home connection,
cold cache each time (a new cache folder per run), by `cdexp index URL -v LABEL`. "Warm" deletes only the index:
the page cache keeps every byte, so it measures the parsing alone. Round trip: the median of five 4 KiB range
requests to that server.

| Image (tree) | Entries | Round trip | Cold, before | Cold, with planner | Warm |
|---|---|---|---|---|---|
| LibreOffice 26.8.1 for macOS, DMG with HFS+ in LZFSE chunks, 299 MB (HFS+) | 18,549 | 0.19 s | 16.3 s, 55 requests, 35.4 MiB | **7.2 s**, 60 requests, 13.1 MiB | 0.7 s |
| Ubuntu 24.04.5 live server ISO, 4.1 GB (Rock Ridge) | 1,195 | 0.47 s | 4.9 s, 8 requests, 4.5 MiB | **2.4 s**, 7 requests, 3.9 MiB | 0.6 s |
| Debian 13.7 DVD-1 ISO, 4.0 GB (Rock Ridge) | 9,460 | 0.59 s | 7.4 s, 19 requests, 12.8 MiB | 7.5 s, 11 requests, 12.8 MiB | 1.1 s |
| Windows Server 2025 evaluation ISO, 6.0 GB (UDF; no planner) | 1,167 | 0.09 s | 1.1 s, 7 requests, 4.9 MiB | 1.3 s | |

Cold indexing was almost all waiting: sequential round trips while pycdlib read directories one by one and
libfshfs walked the catalog. The planners (`cdexp/planners.py`) fetch that metadata in parallel batches first.
The DMG gains most, and downloads less: only the chunks holding the catalog are fetched, where reading node by node
pulled 1 MiB of read-ahead each time. The Debian DVD's directories are 12.8 MiB; a single 12 MiB range from that
server takes 3.9 s, so its index is now bound by the transfer, not by round trips. UDF images already read in a
few requests (the Windows ISO: 7), so UDF has no planner.

## APFS prefetch planner (2026-10-17)

Index of an APFS volume in a DMG, cold cache each time, planner off and on alternately (`cdexp index URL -v
0:apfs0`); "index built" is the time `cdexp` reports for building the index after the image is open. Warm deletes
only the index, so it measures parsing (and LZFSE decompression) alone. Both indexes are identical in every run.

| Image | Entries | Round trip | Planner off | Planner on | Warm |
|---|---|---|---|---|---|
| A DMG made with `hdiutil create -fs APFS -format ULFO` from 39,829 small files in 1,000 folders, 175 MB, served from this Mac with 200 ms added to every request (3 runs each) | 40,869 | 0.2 s | 13.0-13.1 s total (index built in 11.3-11.4 s), 20.1 MiB | **7.9-8.2 s** (6.2-6.5 s), 10.6 MiB | 5.2-5.3 s |
| calibre 7.20.0 for macOS, 1.2 GB, from download.calibre-ebook.com (3 runs each) | 1,664 | 0.51 s | index built in 3.1-4.3 s, 9.6 MiB | **1.8-2.2 s**, 5.7 MiB | 0.2 s |

Without the planner, about 6 s of the large image's 11.3 s was waiting for the tree a node at a time; with it, about
1 s. The download halves because nodes are fetched once, where node-by-node reading pulled 1 MiB of read-ahead each
time. calibre's total time (5.9-14.2 s) is dominated by opening the image on that server, and varied too much
between runs to compare; the index build time and the bytes are steady. Most vendor DMGs are still HFS+ (of nine
tried on 2026-10-17, calibre's and Apple's SF Pro font image were APFS).

## Rock Ridge continuation areas (2026-10-17)

pycdlib reads each Rock Ridge continuation area (CE) with a read of its own, after the directories. To see whether
a planner for them would help, a tree of 6,000 files in 40 folders, each with a 210-character name (so every file's
Rock Ridge entries continue in a CE area: 6,001 of them), was mastered with xorriso 1.5.4 (`-as mkisofs -R -J
-joliet-long`) and with genisoimage (Debian 12), and indexed cold from this Mac with 200 ms added to every request:

| Image | Entries | Index built (after opening) | Requests, downloaded |
|---|---|---|---|
| xorriso, 16.4 MB | 6,040 | 0.1 s (1.7 s in all) | 7, 4.7 MiB |
| genisoimage, 16.6 MB | 6,040 | 0.1 s | 5, 4.8 MiB |

Both tools write the continuation areas in a block right after the directories, so the 1 MiB read-ahead that
brings the directories brings them too (6,259 cache hits). No planner was built for them.

## Extended attributes on HFS+ and APFS (2026-10-18)

The cost of listing every file's extended attributes while indexing: cold index (`cdexp index URL -v LABEL`) of two
ULFO DMGs made with `hdiutil create -srcfolder` from 39,829 small files in 1,000 folders (each file with one
attribute, `com.apple.provenance`, as macOS adds), served from this Mac with 200 ms added to every request; the code
before the change against the code after it, alternately, 2 runs each.

| Volume | Entries | Before | After | Downloaded |
|---|---|---|---|---|
| APFS, 280 MB DMG | 40,829 | 8.9 s total (index built in 7.1 s) | 9.6 s (7.7 s) | 38.7 MiB both |
| HFS+, 181 MB DMG | 40,831 | 5.8-5.9 s (0.5 s) | 5.9-6.0 s (0.6 s) | 28.0 MiB both |

No more is downloaded and no more requests are made: the attribute records sit in the trees the planners already
fetch (APFS's file system tree, HFS+'s attributes file). The 0.6 s on APFS is parsing them.

The HFS+ catalog walk added later (which files are marked compressed, and which resource forks continue in the extents
overflow file), the same way, 3 runs each: 5.8-5.9 s total before, 6.0-6.1 s after, index built in 0.6 s both, 26.6
MiB downloaded both; the catalog is in the planner's prefetch.

## Reproducing

```sh
python bench/cdexp_bench.py --out results.json \
  --latency DISK --throughput DISK \
  --index DISK:LABEL --index DISK:lvm:VG/LV \
  --extract "DISK:LABEL:/path/one,/path/two"
```

Save the disks with `cdexp add` (or `cdexp azure open`) and unlock encrypted volumes first.
