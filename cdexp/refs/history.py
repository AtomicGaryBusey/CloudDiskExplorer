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
  have been reused since, so a recovered file is checked, not trusted (its SHA-256 is reported).
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

from .fs import ROOT, Entry, RefsFS
from .minstore import RefsError, all_rows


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
    content: bytes | None = None    # recovered data (deleted files)
    path: str = ""


@dataclass
class History:
    hits: list[Hit] = field(default_factory=list)
    pages_scanned: int = 0
    directories: int = 0
    unreadable: int = 0


def _directory_pages(fs: RefsFS, oid: int):
    obj = fs.store.objects().get(oid)
    if obj is None:
        return
    for page in fs.store.leaf_pages(obj.root):
        yield page


def scan(fs: RefsFS, old_pages: bool = False, log=lambda *_: None) -> History:
    store = fs.store
    out = History()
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
            if e.is_dir and e.file_id[0] not in paths:
                paths[e.file_id[0]] = p
                stack.append(e.file_id[0])

    candidates: list[Hit] = []

    def collect(oid: int, page: bytes, source: str, only_slack: bool, physical: int | None = None):
        if physical is None:                 # a live page: its header names its own (virtual) first cluster
            try:
                physical = store.translate(struct.unpack_from("<Q", page, 0x20)[0])
            except RefsError:
                physical = -1
        cluster = physical
        clock, = struct.unpack_from("<Q", page, 0x10)
        for is_live, key, value in all_rows(page, 0x50):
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
        log("reading every cluster for old copies of directory tables")
        live_pages = set()
        for oid in names:
            obj = store.objects().get(oid)
            if obj:
                live_pages.update(store.translate(lcn) for lcn in obj.root.lcns[:store.slots] if lcn)
        total = store.boot.clusters
        for lcn in range(0, total - store.slots + 1):
            if lcn and lcn % 262144 == 0:
                log(f"  {lcn * store.cluster >> 20} of {total * store.cluster >> 20} MiB")
            try:
                head = store.read(lcn * store.cluster, 0x50)
            except RefsError:
                break
            if head[:4] != b"MSB+":
                continue
            table, = struct.unpack_from("<Q", head, 0x48)
            if table < ROOT or table >= 1 << 40 or lcn in live_pages:
                continue
            page = store.read_clusters(lcn, store.slots)
            header = 0x50 + struct.unpack_from("<I", page, 0x50)[0]
            if header + 0x10 > len(page) or page[header + 0x0C]:
                continue                                     # index pages hold no names
            out.pages_scanned += 1
            collect(table, page, "old page", only_slack=False, physical=lcn)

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
            data = _content(fs, hit.entry)
            if data is not None and (data or not hit.entry.size):
                hit.content = data
                best = hit
                break
            best = best or hit
        best.status, best.now, best.copies = status, now, len(hits)
        best.path = f"{paths.get(oid, f'<directory {oid:#x}>')}/{name}"
        out.hits.append(best)
    out.hits.sort(key=lambda h: (h.path, h.status))
    return out


def _content(fs: RefsFS, entry: Entry) -> bytes | None:
    """The data of a deleted file's copy, or None if this copy no longer says where it is."""
    if entry.record is None:
        return None
    try:
        streams = {s.name: s for s in fs.streams(entry)}
        if "" not in streams:
            return None
        stream = streams[""]
        if stream.inline is None and not stream.extents and stream.size:
            return None
        return fs.read(stream)
    except (RefsError, struct.error, ValueError):
        return None


def sha256(data: bytes | None) -> str | None:
    return hashlib.sha256(data).hexdigest() if data is not None else None
