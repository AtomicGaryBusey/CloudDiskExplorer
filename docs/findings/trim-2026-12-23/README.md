# Deleted files on a TRIM-enabled disk, Windows 11 (2026-12-23)

Made and measured on Windows 11 Pro 10.0.26300, laptop, by `trim-images.ps1` (elevated) and `trim_read.py`.
`fsutil behavior query DisableDeleteNotify`: NTFS 0 and ReFS 0 (TRIM sent): `disabledeletenotify.txt`.

Each volume is a dynamic VHDX (NTFS and exFAT 256 MB, ReFS a 50 GB Dev Drive, all 4 KiB clusters). Twelve files were
written, each 4 KiB block tagged with the file's and the block's number (`trim_files.py`), their clusters taken from
`fsutil file queryextents`, then the six even ones deleted (1,093 clusters; one of them fragmented). The image was
copied after the delete (detached), then attached again, `Optimize-Volume -ReTrim` run, and copied again.
`trim-*-after-retrim.vhdx.xz` are those last images; `trim-*/` hold the files' clusters (`files.json`), which were
deleted, the volume's offset and cluster size, ReTrim's own output, and every cluster read back (`readback.json`).

| volume | after the delete: deleted clusters own / zeros / other | after ReTrim | ReTrim says |
|---|---|---|---|
| NTFS | 1,093 / 0 / 0 | 1,092 / 0 / 1 | 3 allocations, 96 MB trimmed |
| exFAT | 1,093 / 0 / 0 | 1,088 / 4 / 1 | "This volume cannot be optimized" |
| ReFS (Dev Drive) | 1,093 / 0 / 0 | 1,093 / 0 / 0 | 8 allocations, 256 MB trimmed |

The 3,220 clusters of the six live files read as their own on every image.

- No deleted cluster read as zeros because of TRIM, at once or after ReTrim, on any of the three. The likely reason,
  not tested: a dynamic VHDX keeps the data of a trimmed range smaller than its 32 MiB blocks, as these files' ranges were.
  A larger range, a compacted VHDX, a physical SSD and a thin-provisioned disk can behave otherwise: not measured here.
- The clusters that changed on exFAT after the second mount are all allocated again (checked in its allocation bitmap:
  clusters 8 and 25-28): Windows reused them at the mount, the 4 zero clusters newly allocated and zero-filled. One
  deleted file was so "zeroed in part" on exFAT, by reuse, not by TRIM. The NTFS cluster that changed is the deleted
  4 KiB file's one cluster; whether it is allocated again was not checked.
- exFAT: `Optimize-Volume -ReTrim` refuses the volume.
