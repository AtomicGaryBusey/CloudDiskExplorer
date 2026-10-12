"""Build a local SQLite index of a volume's files, then browse it without touching the network.

Each filesystem has a planner that prefetches its core metadata in a few large parallel batches
(the NTFS $MFT; ext inode tables then directory blocks) before parsing. Without a planner the
index is built by walking directories, which works for any filesystem but is much slower over
the network.
"""

from __future__ import annotations

import json
import sqlite3
import stat
import time
from pathlib import Path

from .disk import Volume

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS entries (
    id INTEGER PRIMARY KEY,
    path TEXT NOT NULL,
    parent_path TEXT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,          -- file | dir | symlink | other
    size INTEGER,
    ref INTEGER,                 -- MFT segment or inode number
    deleted INTEGER NOT NULL DEFAULT 0,
    btime INTEGER, mtime INTEGER, ctime INTEGER, atime INTEGER,      -- ns since epoch
    fn_btime INTEGER, fn_mtime INTEGER,                              -- NTFS $FILE_NAME times
    link TEXT,
    streams TEXT                 -- JSON {name: size} of NTFS alternate data streams
);
CREATE INDEX IF NOT EXISTS entries_parent ON entries(parent_path);
CREATE INDEX IF NOT EXISTS entries_path ON entries(path);
"""

ORPHAN_DIR = "/$Orphan"
SCHEMA_VERSION = "2"
BATCH = 5000


def _ns(value) -> int | None:
    """Convert a datetime (or ns int) to integer nanoseconds since the epoch."""
    if value is None:
        return None
    if isinstance(value, int):
        return value
    try:
        return int(value.timestamp() * 1_000_000_000)
    except (ValueError, OverflowError, OSError):
        return None


def _join(parent: str, name: str) -> str:
    return f"/{name}" if parent == "/" else f"{parent}/{name}"


class Index:
    def __init__(self, path: Path):
        self.path = path
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)

    @property
    def complete(self) -> bool:
        meta = dict(self.db.execute("SELECT key, value FROM meta WHERE key IN ('complete', 'schema')"))
        return meta.get("complete") == "1" and meta.get("schema") == SCHEMA_VERSION

    def meta(self) -> dict:
        return dict(self.db.execute("SELECT key, value FROM meta"))

    def lookup(self, path: str):
        path = "/" + path.strip("/") if path.strip("/") else "/"
        return self.db.execute(
            "SELECT * FROM entries WHERE path = ? ORDER BY deleted LIMIT 1", (path,)
        ).fetchone()

    def lookup_all(self, path: str):
        path = "/" + path.strip("/") if path.strip("/") else "/"
        return self.db.execute("SELECT * FROM entries WHERE path = ? ORDER BY deleted, ref", (path,)).fetchall()

    def lookup_ref(self, ref: int):
        return self.db.execute("SELECT * FROM entries WHERE ref = ? ORDER BY deleted LIMIT 1", (ref,)).fetchone()

    def children(self, path: str, include_deleted: bool = True):
        path = "/" + path.strip("/") if path.strip("/") else "/"
        query = "SELECT * FROM entries WHERE parent_path = ?"
        if not include_deleted:
            query += " AND deleted = 0"
        return self.db.execute(query + " ORDER BY kind != 'dir', name COLLATE NOCASE", (path,)).fetchall()

    def walk(self, path: str = "/"):
        stack = [path]
        while stack:
            current = stack.pop()
            for row in self.children(current):
                yield row
                if row["kind"] == "dir":
                    stack.append(row["path"])

    def find(self, pattern: str, include_deleted: bool = True):
        query = "SELECT * FROM entries WHERE name LIKE ? ESCAPE '\\'"
        if not include_deleted:
            query += " AND deleted = 0"
        like = pattern.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_").replace("*", "%").replace("?", "_")
        return self.db.execute(query + " ORDER BY path", (like,)).fetchall()

    def timeline(self, include_deleted: bool = True):
        query = "SELECT * FROM entries"
        if not include_deleted:
            query += " WHERE deleted = 0"
        return self.db.execute(query)

    def _reset(self):
        self.db.executescript("DROP TABLE IF EXISTS entries; DROP TABLE IF EXISTS meta;")
        self.db.executescript(SCHEMA)

    def _insert(self, rows):
        self.db.executemany(
            "INSERT INTO entries (path, parent_path, name, kind, size, ref, deleted, btime, mtime, ctime, atime,"
            " fn_btime, fn_mtime, link, streams) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [row if len(row) == 15 else (*row, None) for row in rows],
        )

    def _finish(self, info: dict):
        info["complete"] = "1"
        info["schema"] = SCHEMA_VERSION
        info["built_at"] = str(int(time.time()))
        self.db.executemany("INSERT OR REPLACE INTO meta VALUES (?, ?)", [(k, str(v)) for k, v in info.items()])
        self.db.commit()
        self.db.row_factory = sqlite3.Row


def open_index(path: Path) -> Index:
    index = Index(path)
    index.db.row_factory = sqlite3.Row
    return index


def build_index(volume: Volume, disk, path: Path, log=print) -> Index:
    index = Index(path)
    index._reset()
    builders = {"ntfs": _build_ntfs, "ext": _build_ext}
    builder = builders.get(volume.fs_type, _build_walk)
    start = time.perf_counter()
    info = builder(volume, disk, index, log)
    info.update(fs_type=volume.fs_type, volume=volume.label, seconds=round(time.perf_counter() - start, 1))
    index._finish(info)
    return index


def _progress(log, label):
    last = [0.0]

    def report(done, total):
        now = time.perf_counter()
        if done == total or now - last[0] > 2:
            last[0] = now
            log(f"  {label}: {done}/{total} chunks")

    return report


# -- NTFS ------------------------------------------------------------------------------------

def _build_ntfs(volume: Volume, disk, index: Index, log) -> dict:
    from .mftfast import FILE_NAME_DOS, parse_mft

    fs = volume.fs
    mft = fs.mft.get(0)
    if volume.is_contiguous:
        ranges = [(volume.offset + lcn * fs.cluster_size, count * fs.cluster_size)
                  for lcn, count in mft.dataruns() if lcn is not None]
        total = sum(length for _, length in ranges)
        log(f"prefetching $MFT ({total / 2**20:.0f} MiB)")
        disk.prefetch_ranges(ranges, _progress(log, "$MFT"))

    log("parsing $MFT")
    # segment -> (sequence, in_use, is_dir); names as (segment, parent_segment, parent_seq, name, fn)
    records: dict[int, tuple[int, bool, bool]] = {}
    names = []
    info_rows = {}
    streams: dict[int, str] = {}
    corrupt: list[int] = []
    for segment, record in parse_mft(mft.open(), fs._record_size, corrupt=corrupt).items():
        records[segment] = (record.sequence, record.in_use, record.is_dir)
        si = record.si or (None, None, None, None)
        info_rows[segment] = (0 if record.is_dir else record.size, *si)
        if record.streams:
            streams[segment] = json.dumps(record.streams)
        for fn in record.names:
            if fn.namespace == FILE_NAME_DOS:
                continue
            names.append((segment, fn.parent, fn.parent_seq, fn.name, fn.btime, fn.mtime))

    # Resolve each segment's primary path through its first (non-DOS) name.
    primary = {}
    for segment, parent, parent_seq, name, *_ in names:
        primary.setdefault(segment, (parent, parent_seq, name))

    paths: dict[int, str] = {5: "/"}

    def resolve(segment: int) -> str:
        chain = []
        current = segment
        while current not in paths:
            if current in chain or current not in primary:
                paths[current] = ORPHAN_DIR  # cycle or missing parent
                break
            chain.append(current)
            parent, parent_seq, _ = primary[current]
            parent_record = records.get(parent)
            if parent_record is None or parent_record[0] != parent_seq or not parent_record[2]:
                paths[current] = _join(ORPHAN_DIR, primary[current][2])  # parent was deleted or reused
                chain.pop()
                break
            current = parent
        for seg in reversed(chain):
            parent, _, name = primary[seg]
            paths[seg] = _join(paths[parent], name)
        return paths[segment]

    rows = []
    orphans = 0
    for segment, parent, parent_seq, name, fn_btime, fn_mtime in names:
        if segment == 5:
            continue
        sequence, in_use, is_dir = records[segment]
        parent_record = records.get(parent)
        if parent_record is None or parent_record[0] != parent_seq or not parent_record[2]:
            parent_path = ORPHAN_DIR
            orphans += 1
        else:
            parent_path = resolve(parent)
        size, btime, mtime, ctime, atime = info_rows[segment]
        rows.append((_join(parent_path, name), parent_path, name, "dir" if is_dir else "file", size, segment,
                     0 if in_use else 1, btime, mtime, ctime, atime, fn_btime, fn_mtime, None, streams.get(segment)))
        if len(rows) >= BATCH:
            index._insert(rows)
            rows.clear()
    root = info_rows.get(5, (0, None, None, None, None))
    rows.append(("/", None, "", "dir", 0, 5, 0, *root[1:], None, None, None))
    if orphans:
        rows.append((ORPHAN_DIR, "/", ORPHAN_DIR[1:], "dir", 0, None, 0, None, None, None, None, None, None, None))
    index._insert(rows)
    deleted = sum(1 for _, in_use, _ in records.values() if not in_use)
    log(f"indexed {len(names)} names from {len(records)} MFT records ({deleted} not in use, {orphans} orphaned)")
    if corrupt:
        log(f"warning: {len(corrupt)} MFT records could not be parsed (segments {corrupt[:10]}"
            f"{'...' if len(corrupt) > 10 else ''})")
    return {"records": len(records), "names": len(names), "deleted_records": deleted, "orphans": orphans,
            "corrupt_records": len(corrupt)}


# -- ext2/3/4 --------------------------------------------------------------------------------

def _ext_used_groups(fs):
    ipg = fs.sb.s_inodes_per_group
    for group in range(fs.groups_count):
        gd = fs._read_group_desc(group)
        table = gd.bg_inode_table_lo | (getattr(gd, "bg_inode_table_hi", 0) << 32)
        unused = gd.bg_itable_unused_lo | (getattr(gd, "bg_itable_unused_hi", 0) << 16)
        used = 0 if gd.bg_flags & 0x1 else ipg - unused  # EXT4_BG_INODE_UNINIT
        if used:
            yield group, table, used


def _build_ext(volume: Volume, disk, index: Index, log) -> dict:
    fs = volume.fs
    bs, ipg, isz = fs.block_size, fs.sb.s_inodes_per_group, fs.sb.s_inode_size
    if volume.is_contiguous:
        groups = list(_ext_used_groups(fs))
        ranges = [(volume.offset + table * bs, used * isz) for _, table, used in groups]
        log(f"prefetching inode tables ({sum(u for *_, u in groups)} inodes)")
        disk.prefetch_ranges(ranges, _progress(log, "inode tables"))

        ranges = []
        for group, _, used in groups:
            for i in range(used):
                try:
                    node = fs.get_inode(group * ipg + i + 1)
                    raw = node.inode
                    if raw.i_links_count == 0 or not stat.S_ISDIR(raw.i_mode):
                        continue
                    ranges.extend((volume.offset + block * bs, count * bs)
                                  for block, count in node.dataruns() if block is not None)
                except Exception:
                    continue
        log(f"prefetching directory blocks ({len(ranges)} extents)")
        disk.prefetch_ranges(ranges, _progress(log, "directories"))
    return _walk(fs.root, index, log, kind_of=_ext_kind)


def _ext_kind(node):
    mode = node.inode.i_mode
    if stat.S_ISDIR(mode):
        return "dir"
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISLNK(mode):
        return "symlink"
    return "other"


# -- generic directory walk ------------------------------------------------------------------

def _build_walk(volume: Volume, disk, index: Index, log) -> dict:
    log(f"no prefetch planner for {volume.fs_type}; walking directories")
    fs = volume.fs
    root = fs.get("/")
    return _walk(root, index, log, kind_of=_generic_kind)


def _generic_kind(node):
    if hasattr(node, "is_directory"):
        return "dir" if node.is_directory() else "file"
    filetype = getattr(node, "filetype", None)
    if filetype is not None:
        if stat.S_ISDIR(filetype):
            return "dir"
        if stat.S_ISLNK(filetype):
            return "symlink"
        if stat.S_ISREG(filetype):
            return "file"
    return "other"


def _children(node):
    if hasattr(node, "iterdir"):
        for child in node.iterdir():
            name = getattr(child, "filename", None) or getattr(child, "name", None)
            if name in (None, ".", ".."):
                continue
            yield name, child


def _walk(root, index: Index, log, kind_of) -> dict:
    rows = [("/", None, "", "dir", 0, getattr(root, "inum", None), 0, None, None, None, None, None, None, None)]
    count, errors = 0, 0
    stack = [("/", root)]
    while stack:
        path, node = stack.pop()
        try:
            children = list(_children(node))
        except Exception:
            errors += 1
            continue
        for name, child in children:
            child_path = _join(path, name)
            try:
                kind = kind_of(child)
            except Exception:
                kind = "other"
            link = None
            if kind == "symlink":
                try:
                    link = child.link
                except Exception:
                    pass
            rows.append((
                child_path, path, name, kind,
                _safe(lambda: child.size) if kind != "dir" else 0,
                getattr(child, "inum", None), 0,
                _time(child, "crtime", "ctime"), _time(child, "mtime"),
                _time(child, "ctime") if not _is_fat(child) else None, _time(child, "atime"),
                None, None, link,
            ))
            count += 1
            if kind == "dir":
                stack.append((child_path, child))
            if len(rows) >= BATCH:
                index._insert(rows)
                rows.clear()
                log(f"  indexed {count} entries")
    index._insert(rows)
    log(f"indexed {count} entries ({errors} unreadable directories)")
    return {"names": count, "unreadable_dirs": errors}


def _is_fat(node) -> bool:
    return hasattr(node, "is_directory")  # dissect.fat entries; their ctime is the creation time


def _time(node, *names) -> int | None:
    """First available timestamp among names, preferring the *_ns variant, as ns since epoch."""
    for name in names:
        if name == "crtime" and _is_fat(node):
            continue
        value = _safe(lambda: getattr(node, f"{name}_ns"))
        if value is None:
            value = _safe(lambda: getattr(node, name))
        if value is not None:
            return _ns(value)
    return None


def _safe(getter):
    try:
        value = getter()
        return value() if callable(value) else value
    except Exception:
        return None
