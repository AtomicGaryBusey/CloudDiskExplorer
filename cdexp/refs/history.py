"""Deleted, renamed and moved ReFS entries, from node slack and from old copies of directory tables.

Two sources, measured on our test volumes (Windows Server 2019, 2022, 2025):

- **Node slack.** A directory's live pages keep rows that are no longer in their key index. When Windows deletes a
  file it first truncates it, so the copy left there usually has its name, times and size but no extents: small
  files whose data is inline in the record are recoverable from it, others are not.
- **Old pages** (opt-in: reads every cluster of the volume). ReFS writes a changed page to a new place (copy on
  write) and leaves the old copy where it was until the space is reused. Each page header names its table (the
  directory's object ID) and the clock it was written at. Older copies still hold the file as it was before the
  deletion, with its extents. On the four test volumes this recovered 18 of 20 deleted files byte for byte (the
  contents of a deleted directory included); the data is read from the clusters the old record names, which may
  have been reused since, so a recovered file is checked, not trusted (its SHA-256 is reported). A page found inside
  the data of a live file is that file's content, not an old directory table (a file can hold anything, a ReFS
  image too), and is skipped.
"""

from __future__ import annotations

import bisect
import hashlib
import struct
from dataclasses import dataclass, field

from .fs import ROOT, Entry, RefsFS, Stream
from .minstore import RefsError

IN_MEMORY = 64 << 20     # recovered data up to this size is kept in Hit.content; larger files are read in chunks()


@dataclass
class Hit:
    directory: int                  # object ID of the directory the row belongs to
    entry: Entry
    source: str                     # "node slack" or "old page"
    page_cluster: int               # physical cluster of the page in the volume
    page_clock: int
    status: str = ""                # deleted, renamed, moved, stale copy
    now: str | None = None          # the file's current path, if it still exists
    copies: int = 1
    content: bytes | None = None    # recovered data (deleted files up to IN_MEMORY bytes, when scan read it)
    path: str = ""
    stream: Stream | None = None    # where the recovered data is (deleted files): see chunks()


@dataclass
class History:
    hits: list[Hit] = field(default_factory=list)
    pages_scanned: int = 0
    directories: int = 0
    unreadable: int = 0
    inside_live_data: int = 0       # old-page candidates skipped: they lie inside a live file's data


def _directory_pages(fs: RefsFS, oid: int):
    obj = fs.store.objects().get(oid)
    if obj is None:
        return
    yield from fs.store.leaf_pages(obj.root)


def scan(fs: RefsFS, old_pages: bool = False, log=lambda *_: None, content: bool = True) -> History:
    """content=False: find where each deleted file's data is, but do not read it (the index lists names only)."""
    out = History()
    files: list[Entry] = []
    # The live tree: directory paths, and where each live file ID is.
    paths: dict[int, str] = {ROOT: ""}
    live: dict[tuple[int, int], str] = {}
    names: dict[int, dict[tuple[int, int], set[str]]] = {}   # directory -> file ID -> its names (hard links)
    stack = [ROOT]
    while stack:
        oid = stack.pop()
        try:
            entries = fs.list(oid)
        except RefsError:
            out.unreadable += 1
            continue
        out.directories += 1
        names[oid] = {}
        for e in entries:
            names[oid].setdefault(e.file_id, set()).add(e.name)
        for e in entries:
            p = f"{paths[oid]}/{e.name}"
            live.setdefault(e.file_id, p)
            if not e.is_dir:
                files.append(e)
            if e.is_dir and e.file_id[0] not in paths:
                paths[e.file_id[0]] = p
                stack.append(e.file_id[0])

    candidates: list[Hit] = []

    def collect(oid: int, page: bytes, source: str, only_slack: bool, physical: int | None = None):
        where, clock = fs.page_position(page)
        cluster = where if physical is None else physical
        for is_live, key, value in fs.page_rows(page):
            if only_slack and is_live:
                continue
            try:
                entry = fs._entry(oid, key, value, deleted=True)
            except (RefsError, struct.error, UnicodeDecodeError):
                continue
            if entry is not None:
                candidates.append(Hit(oid, entry, source, cluster, clock))

    for oid in list(names):
        try:
            for page in _directory_pages(fs, oid):
                out.pages_scanned += 1
                collect(oid, page, "node slack", only_slack=True)
        except RefsError:
            out.unreadable += 1
    if old_pages:
        live_data = _live_data(fs, files)
        log("reading every cluster for old copies of directory tables")
        for table, page, physical in fs.old_table_pages(list(names), log):
            if _inside(live_data, physical):
                out.inside_live_data += 1
                continue
            out.pages_scanned += 1
            collect(table, page, "old page", only_slack=False, physical=physical)

    # Directories known only from deleted rows get a path too, so their recovered contents can be placed.
    for hit in candidates:
        if hit.entry.is_dir and hit.entry.file_id[0] not in paths:
            parent = paths.get(hit.directory, f"<directory {hit.directory:#x}>")
            paths[hit.entry.file_id[0]] = f"{parent}/{hit.entry.name}"

    # One hit per (directory, name, file ID): the best copy is the newest one that still has data.
    grouped: dict[tuple, list[Hit]] = {}
    for hit in candidates:
        grouped.setdefault((hit.directory, hit.entry.name, hit.entry.file_id, hit.entry.is_dir), []).append(hit)
    for (oid, name, file_id, is_dir), hits in grouped.items():
        here = names.get(oid, {})
        if file_id in here and name in here[file_id]:
            status, now = "stale copy", live.get(file_id)
        elif file_id in here:
            status, now = "renamed", live.get(file_id)
        elif file_id in live:
            status, now = "moved", live[file_id]
        else:
            status, now = "deleted", None
        best = None
        for hit in sorted(hits, key=lambda h: h.page_clock, reverse=True):
            if is_dir or status != "deleted":
                best = best or hit
                continue
            stream = _recoverable(fs, hit.entry)
            if stream is not None and (stream.size or not hit.entry.size):
                if content and stream.size <= IN_MEMORY:
                    try:
                        hit.content = fs.read(stream)
                    except (RefsError, struct.error, ValueError, MemoryError):
                        best = best or hit
                        continue
                hit.stream = stream
                best = hit
                break
            best = best or hit
        best.status, best.now, best.copies = status, now, len(hits)
        best.path = f"{paths.get(oid, f'<directory {oid:#x}>')}/{name}"
        out.hits.append(best)
    out.hits.sort(key=lambda h: (h.path, h.status))
    return out


def _recoverable(fs: RefsFS, entry: Entry) -> Stream | None:
    """The data stream of a deleted file's copy, or None if this copy no longer says where it is, or what it says
    cannot be this volume's: a run past the volume's end, or a size larger than the volume (a crafted size would
    otherwise be read, or written out, in full)."""
    if entry.record is None:
        return None
    try:
        stream = {s.name: s for s in fs.streams(entry)}.get("")
        if stream is None or stream.inline is not None:
            return stream
        if not stream.extents and stream.size:
            return None
        units = fs.store.readable_clusters
        if stream.size > units * fs.cluster:
            return None
        if any(at is not None and at + n > units for at, n in fs.physical_runs(stream)):
            return None
        return stream
    except (RefsError, struct.error, ValueError):
        return None


def chunks(fs: RefsFS, hit: Hit, size: int = 16 << 20):
    """A recovered file's data in pieces: Hit.content if scan kept it, else read from its stream (a large deleted
    file is never held in memory whole). Raises RefsError if a cluster cannot be read."""
    if hit.content is not None:
        yield hit.content
        return
    if hit.stream is None:
        return
    for offset in range(0, hit.stream.size, size):
        yield fs.read(hit.stream, offset, size)


def _live_data(fs: RefsFS, files: list[Entry]) -> list[tuple[int, int]]:
    """Where live files' data is, in physical clusters (1.x: blocks): sorted, merged (start, end) runs."""
    runs = []
    for e in files:
        try:
            for s in fs.streams(e):
                if s.inline is None:
                    runs.extend((at, at + n) for at, n in fs.physical_runs(s) if at is not None)
        except (RefsError, struct.error, ValueError):
            continue
    merged: list[tuple[int, int]] = []
    for start, end in sorted(runs):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _inside(runs: list[tuple[int, int]], unit: int) -> bool:
    i = bisect.bisect_right(runs, (unit, float("inf"))) - 1
    return i >= 0 and runs[i][0] <= unit < runs[i][1]


def sha256(data: bytes | None) -> str | None:
    return hashlib.sha256(data).hexdigest() if data is not None else None
