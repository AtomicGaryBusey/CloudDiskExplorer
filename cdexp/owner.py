"""Which file's data is at a byte offset of a volume (or of the disk holding it).

`build` reads where every indexed file keeps its data (each NTFS $DATA stream and directory $I30 index allocation,
read from the MFT record's own data runs; on other file systems the extents `files.open_entry` gives) into a table
beside the index, once. `lookup` answers from it: every extent that covers the offset, with the entry, the stream
and the offset within that file. A byte of the $MFT also names the record it falls in and the entry that record is.
Deleted entries are listed too, marked: their clusters may since belong to a live file, and both are then given.
Where no extent covers the offset, FAT and exFAT also say whether the cluster is free or before the data area.
Nothing here writes to the evidence; the table is a cache file next to the index.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import sqlite3
from pathlib import Path

from . import bounded, proclock, unread
from .winpath import io_path, sqlite_path
from .account import NOT_READ
from .extdeleted import INLINE_DATA_FL

TABLE_VERSION = "10"        # 3: an ext folder's own blocks; 4: an XFS folder's; 5: APFS files' extents;
                            # 6: FAT and exFAT folders' clusters; 7: an index by entry (shared);
                            # 8: none from a source that stopped answering (NotBuilt): an older one may lack files
                            # 9: how many live entries of an ext volume have no place in it (not_covered)
                            # 10: a long ext symlink's block
MAX_OWNERS = 32            # extents listed for one offset (a hostile volume can point many files at one cluster)
SHARED_NAMES = 5             # live entries named in a note about a byte they share
BATCH = 5000

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS extents (start INTEGER, end INTEGER, entry INTEGER, stream TEXT, file_offset INTEGER,
                                    reach INTEGER);
"""


class NotBuilt(OSError):
    """The table was not built, as the disk's source did not answer: a file whose place could not be read would be missing
    from it, and its bytes said to be no file's, in every later answer too."""


def _source_key(index) -> str:
    """What the table was built from: an index built again (other rows) builds the table again."""
    count, top = index.db.execute("SELECT count(*), max(rowid) FROM entries").fetchone()
    meta = index.meta()
    return f"{TABLE_VERSION}:{meta.get('schema')}:{meta.get('volume')}:{count}:{top}"


def table_path(index) -> Path:
    return Path(index.path).with_suffix(".extents.sqlite")


def _ntfs_runs(volume, row):
    """(stream label, runs, unit) of each data attribute an NTFS record holds, as its own data runs give them."""
    fs = volume.fs
    record = fs.mft.get(row["ref"])
    if row["kind"] == "dir":
        from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

        try:
            yield "$I30", record.dataruns("$I30", ATTRIBUTE_TYPE_CODE(0xA0)), fs.cluster_size
        except Exception:
            pass
        return
    for name in [""] + sorted(json.loads(row["streams"] or "{}")):
        try:
            yield name, record.dataruns(name), fs.cluster_size
        except Exception:
            continue    # resident (inside the MFT record) or unreadable


CLAIMED = "#claimed"       # the stream label of a deleted FAT/exFAT entry's extent from its first cluster and size
FILE_ENTRY = "(file entry)"   # the stream label of a UDF entry's own (Extended) File Entry block
SHOWN = {CLAIMED: None, "": None}


def _claimed(volume, row):
    """A deleted FAT or exFAT entry's extent as its directory entry gives it (first cluster, size, contiguous: the
    chain is gone), when its contents cannot be read because a live file has the clusters now."""
    from .cli import _ntfs_extra

    extra = _ntfs_extra(row)
    state = extra.get("exfat_deleted") if volume.fs_type == "exfat" else extra.get("fat_deleted")
    cluster = (state or {}).get("cluster")
    if not isinstance(cluster, int) or cluster < 2:
        return None
    fs = volume.fs
    if volume.fs_type == "exfat":
        start = fs.cluster_offset(cluster)
    else:
        from . import fatdeleted

        start = fatdeleted.cluster_offset(fs, cluster)
    if start is None:
        return None
    return [(start, -(-row["size"] // fs.cluster_size) * fs.cluster_size)], 1     # in bytes


def _udf_runs(volume, row, seen: set):
    """A UDF entry's File Entry block, its data (a directory's: its file identifiers), its named streams with their
    file entries, and its stream directory and extended attribute file, in bytes. The reader's own runs: those
    files.open_entry gives are 2 KiB prefetch units, which leave out runs of a disc with smaller blocks."""
    fs = volume.fs
    fs.entries()
    found = fs.root_entry if row["path"] == "/" else fs.entry(row["ref"])
    if found.fe_offset is not None:
        yield FILE_ENTRY, [(found.fe_offset, fs.block)], 1
    if found.kind == "dir" and found.dir_runs:
        yield "", found.dir_runs, 1
    elif found.kind == "file" and found.runs:
        yield "", found.runs, 1
    for stream in found.streams:
        # A stream directory several entries name gives them one list (udf.py): its streams are written once
        if not stream.deleted and id(stream) not in seen:
            seen.add(id(stream))
            yield stream.name, stream.runs, 1
            if stream.fe_offset is not None:
                yield f"{stream.name} {FILE_ENTRY}", [(stream.fe_offset, fs.block)], 1
    for what, offset, length in found.structures:
        yield what, [(offset, length)], 1


MAX_FOLDER_CLUSTERS = 1 << 17   # clusters of one FAT or exFAT folder followed (exFAT's 256 MiB at 2 KiB clusters)


def _fat_folder_runs(volume, row) -> list[tuple[int, int]]:
    """(volume byte offset, length) of a live FAT or exFAT folder's own clusters: its FAT chain to the end marker (a
    FAT folder records no size), or, for FAT12 and FAT16's root, its fixed region before the data area. Empty where
    they cannot be followed (a chain leaving the data area or looping is cut there)."""
    fs = volume.fs
    if volume.fs_type == "exfat":
        if row["path"] == "/":
            clusters = fs._chain(fs.root_cluster, MAX_FOLDER_CLUSTERS)
            return [(fs.cluster_offset(c), fs.cluster_size) for c in clusters]
        return fs.runs(fs.entry_at(row["ref"]))
    from dissect.fat.c_fat import c_fat

    from . import fatdeleted

    if row["path"] == "/":
        if fs.bpb.BPB_RootEntCnt:       # FAT12 and FAT16: a fixed region after the FATs
            start = (fs.bpb.BPB_RsvdSecCnt + fs.fat_size * fs.bpb.BPB_NumFATs) * fs.sector_size
            return [(start, fs.bpb.BPB_RootEntCnt * 32)]
        cluster = fs.bpb_ext.BPB_RootClus
    else:
        fs.fh.seek(row["ref"])
        raw = fs.fh.read(32)
        if len(raw) < 32 or raw[0] in (0x00, 0xE5):
            return []
        dirent = c_fat.Dirent(raw)
        if not dirent.DIR_Attr & c_fat.ATTR_DIRECTORY:
            return []
        cluster = (dirent.DIR_FstClusHI << 16) | dirent.DIR_FstClusLO
    limit = fatdeleted.data_clusters(fs)
    base, size = fatdeleted.cluster_offset(fs, 2), fs.cluster_size
    runs: list[list[int]] = []
    seen: set = set()
    while 2 <= cluster < limit and cluster not in seen and len(seen) < MAX_FOLDER_CLUSTERS:
        seen.add(cluster)
        offset = base + (cluster - 2) * size
        if runs and runs[-1][0] + runs[-1][1] == offset:
            runs[-1][1] += size
        else:
            runs.append([offset, size])
        cluster = fs.fat.get(cluster)
    return [(o, n) for o, n in runs]


def _other_runs(volume, row, seen: set):
    from . import files

    if row["kind"] == "dir" and volume.fs_type in ("fat", "exfat") and not row["deleted"] \
            and (row["ref"] is not None or row["path"] == "/"):
        # a live FAT or exFAT folder's own clusters: they had no owner, and the non-zero map's live figure counted
        # them as in no live file (TODO, 2026-11-12)
        try:
            runs = _fat_folder_runs(volume, row)
        except Exception:
            return
        if runs:
            yield "", runs, 1
        return

    if volume.fs_type == "udf" and hasattr(volume.fs, "space_at"):
        yield from list(_udf_runs(volume, row, seen))
        return
    if row["kind"] == "dir" and volume.fs_type == "xfs" and row["ref"] is not None and not row["deleted"]:
        # an XFS folder's own blocks too (block and B+tree directories; a short one is in its inode and has none),
        # by the same run reader its files are opened with
        try:
            runs = [(start, count) for start, count in files.node_runs(volume.fs.get_inode(row["ref"]))
                    if start is not None]
        except Exception:
            return
        if runs:
            yield "", runs, volume.fs.block_size
        return
    if row["kind"] in ("dir", "symlink") and volume.fs_type == "ext" and row["ref"] is not None and not row["deleted"]:
        # a long symlink's block (its target), and a live folder's own directory blocks: without them a byte of one had no owner, and the non-zero map's
        # live figure counted every folder's blocks as in no live file (found 2026-11-12, checking that figure
        # against the library's own walk of the ext4 test image: 4,096 bytes live where 22,528 are)
        try:
            runs = [(start, count) for start, count in volume.fs.get_inode(row["ref"]).dataruns()
                    if start is not None]
        except Exception:
            return
        yield "", runs, volume.fs.block_size
        return
    if row["kind"] != "file" or not row["size"]:
        return
    try:
        fh, runs, unit = files.open_entry(volume, row)
        if volume.fs_type == "fat":
            # A FAT file is read through runs of the data area ((cluster - 2, count), files._fat_runs), which need
            # not start on a cluster boundary of the volume: given in bytes
            from . import fatdeleted

            base, size = fatdeleted.cluster_offset(volume.fs, 2), volume.fs.cluster_size
            runs = [(base + start * size, count * size) for start, count in getattr(fh, "runlist", None) or []]
            unit = 1
    except Exception:
        claimed = _claimed(volume, row) if row["deleted"] and volume.fs_type in ("fat", "exfat") else None
        if claimed:
            yield CLAIMED, *claimed
        return
    yield "", runs, unit


def _place_not_known(volume, row, found: list) -> bool:
    """Whether a live entry of an ext volume has blocks, or can have, that `found` does not tell: all of its places that
    could be read. False for one that is known to have none (an empty file, holes only, data held in its inode)."""
    if row["deleted"] or (row["kind"] == "file" and row["size"] == 0):      # (blocks set aside for one hold no contents)
        return False
    if any(runs for _, runs, _ in found):       # a hole is a run too
        return False
    try:
        return not volume.fs.get_inode(row["ref"] if row["ref"] is not None else 2).inode.i_flags & INLINE_DATA_FL
    except Exception:       # noqa: BLE001 - an inode that cannot be read: its blocks are not known
        return True


def _fill(db, volume, index, key: str, log) -> None:
    """The extent table of a new owner table, written into `db` (build's .partial file) and committed."""
    db.executescript(SCHEMA)
    seen: set = set()     # UDF streams already written
    runs_of = _ntfs_runs if volume.fs_type == "ntfs" else lambda volume, row: _other_runs(volume, row, seen)
    # The root's ref is NULL on UDF (its own file entry and directory are still where they are)
    query = ("SELECT rowid AS entry_rowid, * FROM entries WHERE (ref IS NOT NULL OR path = '/') "
             "AND (kind = 'file' OR kind = 'dir'"
             # a symlink of 60 bytes or more has a block of its own on ext: a shorter one is in its inode
             + (" OR (kind = 'symlink' AND NOT deleted AND (size IS NULL OR size >= 60)))" if volume.fs_type == "ext" else ")"))
    total = index.db.execute(f"SELECT count(*) FROM ({query})").fetchone()[0]
    rows, unknown, live_unknown = [], 0, 0
    # each row as the cursor gives it, not all of them in memory first (fetchall held every file and folder of a
    # large volume at once: D-601)
    for done, row in enumerate(index.db.execute(query), 1):
        located = False
        try:
            with unread.answered():     # also when what reads the runs made "none" of a read that got no answer
                found = list(runs_of(volume, row))
        except Exception as exc:
            if unread.unanswered(exc) is not None:
                raise NotBuilt(f"which file holds which bytes is not known: the disk's source did not answer after "
                               f"{done - 1} of {total} entries' locations were read ({exc}). Nothing is kept of them: "
                               f"run it again") from exc
            found = []          # a damaged record: its location unknown, and counted so
        if volume.fs_type == "ext" and _place_not_known(volume, row, found):
            live_unknown += 1
        for stream, runs, unit in found:
            position = 0
            for lcn, count in runs or []:
                length = count * unit
                if lcn is not None and length > 0:
                    rows.append((lcn * unit, lcn * unit + length, row["entry_rowid"], stream, position))
                    located = True
                position += length
        if not located and row["kind"] == "file" and row["size"]:
            unknown += 1
        if len(rows) >= BATCH:
            db.executemany("INSERT INTO extents (start, end, entry, stream, file_offset) VALUES (?, ?, ?, ?, ?)", rows)
            rows = []
        if done % BATCH == 0:
            log(f"read {done} of {total} entries' locations")
    db.executemany("INSERT INTO extents (start, end, entry, stream, file_offset) VALUES (?, ?, ?, ?, ?)", rows)
    log("sorting the extents")
    # reach: the furthest end of this extent and every one starting before it, so a lookup walks back from the last
    # extent starting at or before the offset and stops once nothing earlier can reach it.
    db.execute("CREATE TABLE sorted AS SELECT start, end, entry, stream, file_offset, "
               "max(end) OVER (ORDER BY start, rowid ROWS UNBOUNDED PRECEDING) AS reach FROM extents ORDER BY start")
    db.execute("DROP TABLE extents")
    db.execute("ALTER TABLE sorted RENAME TO extents")
    db.execute("CREATE INDEX extents_start ON extents (start)")
    db.execute("CREATE INDEX extents_entry ON extents (entry)")
    db.executemany("INSERT OR REPLACE INTO meta VALUES (?, ?)",
                   [("source", key), ("unknown", str(unknown)), ("live_unknown", str(live_unknown)),
                    ("fs_type", volume.fs_type or ""), ("complete", "1")])
    db.commit()


def ready(index) -> Path | None:
    """The extent table of this index if it is built and current (build would return it at once), else None."""
    path = table_path(index)
    if not path.exists():
        return None
    try:
        db = sqlite3.connect(sqlite_path(path))
        try:
            found = dict(db.execute("SELECT key, value FROM meta"))
        finally:
            db.close()
    except sqlite3.Error:
        return None
    now = index.meta().get("fs_type")
    if now and found.get("fs_type") and now != found["fs_type"]:
        return None             # of what an earlier build took the volume for (index.other_kind), with as many entries
    return path if found.get("source") == _source_key(index) and found.get("complete") == "1" else None


WAIT_SAID = 10.0     # seconds between a waiting build's messages; the log is also where a job's cancel is noticed


@contextlib.contextmanager
def _one_builder(path: Path, log):
    """Held while the table at `path` is built, by one build of one cdexp process; a second waits for it. Yields False
    where the file system has no locks: then each builds a table of its own."""
    lock = path.with_suffix(".lock")
    with os.fdopen(os.open(io_path(lock), os.O_RDWR | os.O_CREAT, 0o600), "r+b") as fh:
        try:
            held, waited = proclock.hold(fh, 0.2), 0.0
            while not held:
                log("waiting for another cdexp process that is reading the entries' locations"
                    + (f" ({waited:.0f} seconds)" if waited else ""))
                held = proclock.hold(fh, WAIT_SAID)
                waited += WAIT_SAID
        except OSError:
            held = False
        try:
            yield held
        finally:
            if held:
                proclock.release(fh)


def build(volume, index, log=lambda message: None) -> Path:
    """The extent table for this index (built now if missing or from another index); its path."""
    path = table_path(index)
    if ready(index):
        return path
    with _one_builder(path, log) as alone:
        if ready(index):                # built meanwhile, by the one waited for
            return path
        if alone:                       # what a killed build left
            for left in path.parent.iterdir():
                if left.name.startswith(path.stem + ".") and ".partial" in left.name:
                    left.unlink(missing_ok=True)
        # A name of its own: a second build that took the first's file away ended both with an SQLite error
        partial = path.with_suffix(f".{secrets.token_hex(4)}.partial")
        db = sqlite3.connect(sqlite_path(partial))
        try:
            _fill(db, volume, index, _source_key(index), log)
        except BaseException:
            # closed, and the half-built table removed: left open, Windows kept the .partial file locked (the
            # engineering review's D-601)
            db.close()
            partial.unlink(missing_ok=True)
            raise
        db.close()
        partial.replace(path)           # over an older index's table, if there is one
    return path


MAX_SHARED_EXTENTS = 100_000    # overlapping extents looked at for one entry


def shared(index, path: Path, entry: int, limit: int = 5) -> dict:
    """What of an entry's extents other live entries hold too: {"shared_bytes", "shared_with", "shared_with_more",
    "shared_cut"}. shared_cut is true when more than MAX_SHARED_EXTENTS overlapping extents were to be looked at:
    the rest were not, so shared_bytes and shared_with can be short (asked by the MCP server, 2026-11-19).
    shared_bytes counts each shared byte of the volume once; shared_with is up to `limit` of the others' paths, in
    order, shared_with_more how many more there are. Clones (APFS, reflinks), a file's other hard links (each name
    is an entry), and cross-linked files all show so. A deleted entry's extents, and a deleted FAT or exFAT entry's
    claimed one, are not counted: nothing reads them with a live file's."""
    db = sqlite3.connect(sqlite_path(path))
    try:
        mine = db.execute("SELECT start, end FROM extents WHERE entry = ? AND stream != ?", (entry, CLAIMED)).fetchall()
        spans, looked, cut = [], 0, False
        for lo, hi in mine:
            if cut:
                break
            for start, end, other, stream, reach in db.execute(
                    "SELECT start, end, entry, stream, reach FROM extents WHERE start < ? ORDER BY start DESC", (hi,)):
                if reach <= lo:
                    break
                looked += 1
                if looked > MAX_SHARED_EXTENTS:
                    cut = True
                    break
                if end > lo and other != entry and stream != CLAIMED:
                    spans.append((max(lo, start), min(hi, end), other))
    finally:
        db.close()
    others = sorted({other for _, _, other in spans})
    live: dict = {}
    for at in range(0, len(others), 500):
        part = others[at:at + 500]
        live.update((rowid, found) for rowid, found, deleted in index.db.execute(
            f"SELECT rowid, path, deleted FROM entries WHERE rowid IN ({','.join('?' * len(part))})", part)
            if not deleted)
    total, reached = 0, None
    for start, end, other in sorted(spans):
        if other not in live:
            continue
        if reached is None or start >= reached:
            total += end - start
            reached = end
        elif end > reached:
            total += end - reached
            reached = end
    paths = sorted(live.values())
    return {"shared_bytes": total, "shared_with": paths[:limit], "shared_with_more": max(0, len(paths) - limit),
            "shared_cut": cut}


def _record_size(volume) -> int | None:
    return getattr(volume.fs, "_record_size", None) if volume.fs_type == "ntfs" else None


def cluster_start(volume, cluster: int) -> int | None:
    """FAT and exFAT: the volume byte offset where a cluster starts; None outside the data area (cluster heap)."""
    fs = volume.fs
    if volume.fs_type == "exfat":
        try:
            return fs.cluster_offset(cluster)
        except Exception:
            return None
    if volume.fs_type == "fat":
        from . import fatdeleted

        return fatdeleted.cluster_offset(fs, cluster)
    return None


def _free_space(volume, offset: int) -> str | None:
    """FAT, exFAT and UDF: what the space outside every file is (free, in use, or a file system structure)."""
    fs = volume.fs
    try:
        if volume.fs_type == "udf" and hasattr(fs, "space_at"):
            return fs.space_at(offset)
        if volume.fs_type == "fat":
            from . import fatdeleted

            first = fatdeleted.cluster_offset(fs, 2)
            if first is not None and offset < first:
                return "before the data area: the boot sector, the FATs or the root directory"
            cluster = 2 + (offset - first) // fs.cluster_size
            return f"cluster {cluster}, " + ("free" if fatdeleted.cluster_is_free(fs, cluster) else
                                            "in use by no indexed file (a directory, or lost)")
        if volume.fs_type == "exfat":
            if offset < fs.heap:
                return "before the cluster heap: the boot region or the FAT"
            cluster = 2 + (offset - fs.heap) // fs.cluster_size
            return f"cluster {cluster}, " + ("free" if fs.is_free(cluster) else
                                            "in use by no indexed file (a directory, the bitmap or the up-case table)")
    except Exception as exc:
        return f"no indexed file's data is here; whether it is free space: {NOT_READ}" if unread.unanswered(exc) else None
    return None


def lookup(volume, index, path: Path, offset: int) -> dict:
    """What holds volume byte `offset`: {"owners": [...], "note": ...}."""
    db = sqlite3.connect(sqlite_path(path))
    try:
        owners = []
        for start, end, entry, stream, file_offset, reach in db.execute(
                "SELECT start, end, entry, stream, file_offset, reach FROM extents WHERE start <= ? "
                "ORDER BY start DESC", (offset,)):
            if reach <= offset:
                break
            if end > offset:
                owners.append((start, end, entry, stream, file_offset))
                if len(owners) > MAX_OWNERS:
                    break
        unknown = int(dict(db.execute("SELECT key, value FROM meta")).get("unknown") or 0)
    finally:
        db.close()
    found = []
    for start, end, entry, stream, file_offset in owners[:MAX_OWNERS]:
        row = index.db.execute("SELECT * FROM entries WHERE rowid = ?", (entry,)).fetchone()
        if row is None:
            continue
        item = {"path": row["path"], "ref": row["ref"], "kind": row["kind"], "deleted": bool(row["deleted"]),
                "stream": SHOWN.get(stream, stream), "claimed": stream == CLAIMED,
                "offset_in_file": file_offset + offset - start,
                "extent": f"{start}+{end - start}"}
        size = _record_size(volume)
        if volume.fs_type == "ntfs" and row["ref"] == 0 and not stream and size:   # inside the $MFT: which record
            number = item["offset_in_file"] // size
            item["mft_record"] = number
            holder = index.db.execute("SELECT path FROM entries WHERE ref = ? ORDER BY deleted LIMIT 1",
                                      (number,)).fetchone()
            item["mft_record_is"] = holder["path"] if holder else None
        found.append(item)
    found.sort(key=lambda item: (item["deleted"], item["path"]))
    note = None
    if not found:
        note = _free_space(volume, offset) or "no indexed file's data is here: free space or file system metadata"
        if unknown:
            note += (f" ({unknown} file's location could not be read and is not covered)" if unknown == 1 else
                     f" ({unknown} files' locations could not be read and are not covered)")
    elif len(owners) > MAX_OWNERS:
        note = f"more than {MAX_OWNERS} extents cover this offset; the first {MAX_OWNERS} are listed"
    elif len({item['deleted'] for item in found}) == 2:
        note = ("a deleted entry's extent and a live one's: the clusters are now in the live file's runs, and the "
                "deleted entry's record still lists them (reused after the deletion, or a stale run list)")
    also = _shared_note(found)
    if also:
        note = f"{note}; {also}" if note else also
    if any(item["claimed"] for item in found):
        note = ", ".join(filter(None, [note, "a deleted entry's extent is its first cluster and size, contiguous: "
                                             "deleting it freed its FAT chain"]))
    return {"owners": found, "note": note}


def _shared_note(found: list) -> str | None:
    """Which live entries share the byte looked up, when more than one does: their rows stand apart and did not say so."""
    live = bounded.Distinct(SHARED_NAMES)
    for item in found:
        if not item["deleted"]:
            live.add(item["path"])
    if len(live) < 2:
        return None
    return (f"shared: this byte is in the data of more than one live entry ({live.said()}), each with a row: names "
            f"of one file (hard links), clones that share blocks, or cross-linked files")


def live_spans(index, path: Path, lo: int, hi: int) -> list[tuple[int, int]]:
    """The parts of the volume's bytes [lo, hi) that are in the extents of live entries (files, and folders' own blocks where the table has them: NTFS, UDF and ext; not
    deleted, by the index), as (start, end) in order, joined where they touch or overlap. A deleted FAT or exFAT
    entry's claimed extent is not one."""
    spans = []
    db = sqlite3.connect(sqlite_path(path))
    try:
        for start, end, entry, stream, reach in db.execute(
                "SELECT start, end, entry, stream, reach FROM extents WHERE start < ? ORDER BY start DESC", (hi,)):
            if reach <= lo:
                break
            if end > lo and stream != CLAIMED:
                spans.append((max(lo, start), min(hi, end), entry))
    finally:
        db.close()
    if not spans:
        return []
    deleted = {}
    entries = sorted({entry for _, _, entry in spans})
    for at in range(0, len(entries), 500):
        part = entries[at:at + 500]
        deleted.update(index.db.execute(
            f"SELECT rowid, deleted FROM entries WHERE rowid IN ({','.join('?' * len(part))})", part).fetchall())
    joined: list = []
    for start, end, entry in sorted(spans):
        if deleted.get(entry, 1):       # deleted, or no longer in the index: not a live file's
            continue
        if joined and start <= joined[-1][1]:
            joined[-1][1] = max(joined[-1][1], end)
        else:
            joined.append([start, end])
    return [(start, end) for start, end in joined]


def not_covered(index, path: Path) -> int:
    """How many live files and folders of an ext volume have blocks that the table does not tell, because their place, or
    the folder they are in, could not be read. Above 0, a byte in no entry's extent can still be a live file's."""
    db = sqlite3.connect(sqlite_path(path))
    try:
        meta = index.meta()
        return int(dict(db.execute("SELECT key, value FROM meta"))["live_unknown"]) + int(
            meta.get("unreadable_dirs") or 0) + int(meta.get("unreadable_inodes") or 0)
    finally:
        db.close()


def live_bytes(index, path: Path, lo: int, hi: int) -> int:
    """How many of the volume's bytes [lo, hi) are in live entries' extents (live_spans), shared bytes once."""
    return sum(end - start for start, end in live_spans(index, path, lo, hi))


def overlapping(index, path: Path, lo: int, hi: int, limit: int = 20) -> tuple[list[dict], int]:
    """Entries whose data overlaps volume bytes [lo, hi): up to `limit` of them ({path, stream, deleted, claimed}, one
    per entry and stream), and how many more there are."""
    db = sqlite3.connect(sqlite_path(path))
    try:
        seen: dict = {}
        for start, end, entry, stream, reach in db.execute(
                "SELECT start, end, entry, stream, reach FROM extents WHERE start < ? ORDER BY start DESC", (hi,)):
            if reach <= lo:
                break
            if end > lo:
                seen.setdefault((entry, stream), None)
    finally:
        db.close()
    found = []
    for entry, stream in list(seen)[:limit]:
        row = index.db.execute("SELECT path, deleted FROM entries WHERE rowid = ?", (entry,)).fetchone()
        if row is not None:
            found.append({"path": row["path"], "stream": SHOWN.get(stream, stream),
                          "deleted": bool(row["deleted"]), "claimed": stream == CLAIMED})
    found.sort(key=lambda item: (item["deleted"], item["path"]))
    return found, max(0, len(seen) - limit)
