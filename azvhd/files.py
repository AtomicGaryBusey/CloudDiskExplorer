"""Open files by index entry and stream them out, prefetching their extents in parallel."""

from __future__ import annotations

import hashlib
import io
import re
from pathlib import Path
from typing import BinaryIO, Iterator

from .disk import Volume

WINDOW = 64 << 20   # prefetch this much of a file at a time
READ = 4 << 20


def node_runs(node) -> list:
    """Extents of a dissect inode: `dataruns` is a method in dissect.extfs but a property in dissect.xfs."""
    runs = node.dataruns
    return runs() if callable(runs) else runs


def open_entry(volume: Volume, entry, stream: str = "") -> tuple[BinaryIO, list[tuple[int | None, int]], int]:
    """Return (file object, extents in filesystem units, unit size) for an index entry.

    `stream` names an NTFS alternate data stream; "" is the file's main contents.
    """
    fs = volume.fs
    if volume.fs_type == "ntfs":
        record = fs.mft.get(entry["ref"])
        if not stream and not record.has_stream(""):
            # Some system files ($Extend/$Quota, $Reparse, ...) hold only index attributes and no
            # unnamed $DATA stream; their contents are empty.
            return io.BytesIO(b""), [], fs.cluster_size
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
            runs = node_runs(node)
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


def prefetch_entries(volume: Volume, disk, entries, batch: int = 256 << 20, progress=None) -> None:
    """Prefetch the contents of many files in parallel batches before copying them one by one.

    Without this, each small file costs at least one sequential round trip. Files larger than
    `batch` are left to stream()'s own windowed prefetch.
    """
    if not volume.is_contiguous:
        return
    pending, pending_bytes, done = [], 0, 0
    entries = list(entries)
    for entry in entries:
        done += 1
        size = entry["size"] or 0
        if size == 0 or size > batch:
            continue
        try:
            _, runs, unit = open_entry(volume, entry)
        except Exception:
            continue
        ranges = list(_disk_ranges(volume, runs, unit, 0, size))
        pending.extend(ranges)
        pending_bytes += sum(length for _, length in ranges)
        if pending_bytes >= batch:
            disk.prefetch_ranges(pending)
            pending, pending_bytes = [], 0
            if progress:
                progress(done, len(entries))
    if pending:
        disk.prefetch_ranges(pending)
    if progress:
        progress(len(entries), len(entries))


def extract(volume: Volume, disk, entry, out: BinaryIO, size: int | None = None, ads: str = "") -> dict:
    """Copy one file (or NTFS alternate data stream) to `out`, returning its size and hashes."""
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    total = 0
    for data in stream(volume, disk, entry, size=size, ads=ads):
        out.write(data)
        md5.update(data)
        sha1.update(data)
        sha256.update(data)
        total += len(data)
    return {"size": total, "md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


_UNSAFE = re.compile(r"[\x00-\x1f\x7f/\\]")


def _safe_component(name: str) -> str:
    name = _UNSAFE.sub("_", name)
    if name in ("", ".", ".."):
        name = name.replace(".", "_") or "_"
    return name


def safe_destination(out_dir: Path, entry, taken: set) -> Path:
    """Where to write `entry` under `out_dir`, without ever escaping it or reusing a path.

    Names come from the evidence and may be hostile ("..", slashes, control characters), so each
    component is sanitized. Different entries can share a path (a deleted file and its live
    replacement, hard links, orphans), so a path already written in this export, or already on
    disk, gets a suffix instead of being overwritten: " (deleted, ref N)" / " (ref N)", then a counter.
    `taken` collects the paths written so far in this export.
    """
    root = Path(out_dir).resolve()
    parts = [_safe_component(p) for p in str(entry["path"]).split("/") if p]
    if not parts:
        parts = ["_"]
    candidate = root.joinpath(*parts)
    if candidate in taken or candidate.exists():
        stem, dot, ext = parts[-1].partition(".") if not parts[-1].startswith(".") else (parts[-1], "", "")
        label = f"{'deleted, ' if entry['deleted'] else ''}ref {entry['ref']}" if entry["ref"] is not None else (
            "deleted" if entry["deleted"] else "")
        base = f"{stem} ({label})" if label else stem
        n = 1
        while True:
            name = f"{base}{'' if n == 1 and label else f' {n}'}{dot}{ext}"
            candidate = root.joinpath(*parts[:-1], name)
            if candidate not in taken and not candidate.exists():
                break
            n += 1
    if not candidate.resolve().is_relative_to(root):  # defense in depth against symlinked dirs
        raise ValueError(f"refusing to write outside {root}: {entry['path']}")
    taken.add(candidate)
    return candidate
