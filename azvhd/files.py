"""Open files by index entry and stream them out, prefetching their extents in parallel."""

from __future__ import annotations

import hashlib
from typing import BinaryIO, Iterator

from .disk import Volume

WINDOW = 64 << 20   # prefetch this much of a file at a time
READ = 4 << 20


def open_entry(volume: Volume, entry, stream: str = "") -> tuple[BinaryIO, list[tuple[int | None, int]], int]:
    """Return (file object, extents in filesystem units, unit size) for an index entry.

    `stream` names an NTFS alternate data stream; "" is the file's main contents.
    """
    fs = volume.fs
    if volume.fs_type == "ntfs":
        record = fs.mft.get(entry["ref"])
        try:
            runs = record.dataruns(stream)
        except Exception:
            runs = []  # resident or unusual data; read through the parser only
        return record.open(stream), runs, fs.cluster_size
    if stream:
        raise ValueError("alternate data streams exist only on NTFS")
    if volume.fs_type in ("ext", "xfs") and entry["ref"] is not None:
        node = fs.get_inode(entry["ref"])
        try:
            runs = node.dataruns()
        except Exception:
            runs = []
        return node.open(), runs, fs.block_size
    node = fs.get(entry["path"])
    return node.open(), [], 1


def _disk_ranges(volume: Volume, runs, unit: int, start: int, end: int):
    """Absolute disk ranges backing file bytes [start, end)."""
    if not volume.is_contiguous:
        return
    position = 0
    for lcn, count in runs:
        length = count * unit
        run_start, run_end = position, position + length
        position = run_end
        if lcn is None or run_end <= start or run_start >= end:
            continue
        lo, hi = max(start, run_start), min(end, run_end)
        yield volume.offset + lcn * unit + (lo - run_start), hi - lo


def stream(volume: Volume, disk, entry, size: int | None = None, ads: str = "") -> Iterator[bytes]:
    fh, runs, unit = open_entry(volume, entry, ads)
    size = size if size is not None else (entry["size"] or 0)
    offset = 0
    prefetched_to = 0
    while True:
        if runs and offset >= prefetched_to and offset < size:
            window_end = min(size, offset + WINDOW)
            disk.prefetch_ranges(list(_disk_ranges(volume, runs, unit, offset, window_end)))
            prefetched_to = window_end
        data = fh.read(READ)
        if not data:
            break
        offset += len(data)
        yield data


def extract(volume: Volume, disk, entry, out: BinaryIO) -> dict:
    """Copy one file to `out`, returning its size and hashes."""
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    total = 0
    for data in stream(volume, disk, entry):
        out.write(data)
        md5.update(data)
        sha1.update(data)
        sha256.update(data)
        total += len(data)
    return {"size": total, "md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}
