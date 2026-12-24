"""The ReFS redo log (MLog) as a timeline of name operations: what was created, renamed, moved and deleted.

Record layout (forefst, docs/structures/mlog.md; component layout and the classification checked here against
Windows' own change journal and our seeding manifests): a 4 KiB log record holds a chain of up to 15 redo
blocks; each holds redo entries. A redo entry: u32 size at +0x00, u32 opcode at +0x04, u32 flags at +0x2C (bit 0:
a transaction starts here), and at +0x0C the offset of an array of (u32 offset, u32 length) component
descriptors, +0x10 their count. Components of the row operations seen on our volumes:

- the target table: schema 0xE030 at +0x00 (u32), 0x130 at +0x04, the directory's object ID at +0x14;
- the row's key: a name row is (u16 0x30, u16 flags, UTF-16 name), as in the directory itself;
- the row's value (insert and update), in the directory's own format: an embedded record or an index entry.

Classification (forefst's rules, which match the change journal on our volumes): a transaction that inserts a
name and removes none creates it; one that removes a name and inserts one for the same file renames it (same
directory) or moves it (another directory); a transaction that removes a name and destroys a table (opcode
0x0F) deletes it. A name removed with no table destroyed and no insert is reported as a name removal. MLog
records have no clock of their own: times come from the records' own timestamps where an insert carries them.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from ..unread import needed
from .fs import RefsFS

OPCODES = {0x00: "open table", 0x01: "insert row", 0x02: "delete row", 0x03: "update row",
           0x04: "update data with root", 0x05: "reparent table", 0x06: "allocate", 0x07: "free",
           0x0A: "duplicate extents", 0x0B: "modify stream extent", 0x0E: "set parent id", 0x0F: "delete table",
           0x10: "set object record payload"}


@dataclass
class Op:
    opcode: int
    directory: int | None = None         # the directory table the operation is on (path[0])
    nested: str | None = None            # a file's own table inside it (path[1]: its name), if any
    key: bytes = b""                     # the row key (value[0]) of a row operation
    value: bytes | None = None           # the row value (value[1]) of an insert or update
    new_directory: int | None = None     # reparent table (0x05): the new parent table (value[0], a table path)
    new_name: str | None = None          # reparent table: the new key, when it is a name row (value[1])

    @property
    def name(self) -> str | None:
        """The name, if the row is a name row (type 0x30) in the directory table itself."""
        if self.nested is None and len(self.key) >= 6 and struct.unpack_from("<H", self.key)[0] == 0x30:
            name = self.key[4:].decode("utf-16-le", "replace")
            return name if name and all(ch.isprintable() for ch in name) else None
        return None

    @property
    def reverse_name(self) -> str | None:
        """The name a reverse-index row (type 0x20) records: ReFS 3.4 logs a file's creation this way, with the
        name at the u16 offset and length at value+0x08 (measured on Server 2019)."""
        if (self.nested is None and len(self.key) >= 4 and struct.unpack_from("<H", self.key)[0] == 0x20
                and self.value is not None and len(self.value) >= 0x0C):
            off, length = struct.unpack_from("<HH", self.value, 0x08)
            if off + length <= len(self.value) and length and length % 2 == 0:
                name = self.value[off:off + length].decode("utf-16-le", "replace")
                if name and all(ch.isprintable() for ch in name):
                    return name
        return None


@dataclass
class Event:
    lsn: int
    action: str                          # create, rename, move, delete, name removed
    path: str
    old_path: str | None
    file_id: tuple[int, int] | None
    is_dir: bool
    times: tuple | None                  # (created, modified, changed, accessed) FILETIMEs, from the record
    opcodes: list[int] = field(default_factory=list)
    in_checkpoint: bool = True           # False: logged after the checkpoint the reader shows (not applied yet)
    size: int | None = None              # a file's latest logged size (ReFS 3.14 and later), when the log has one
    latest_times: tuple | None = None    # its latest logged times, as `times` (ReFS 3.14 and later), when logged


PAGE = 4096
SCAN = 4 << 20      # bytes read at a time (a read per 4 KiB page: 13 million reads for a 50 GiB volume)


def _pages(data: bytes, base: int, out: list) -> None:
    """The MLog data records among the 4 KiB pages of `data` (which starts at volume byte `base`, page-aligned)."""
    at = data.find(b"MLog")
    while at >= 0:
        if at % PAGE:
            at = data.find(b"MLog", at - at % PAGE + PAGE)
            continue
        page = data[at:at + PAGE]
        if len(page) == PAGE and struct.unpack_from("<I", page, 0xA8)[0] == 2:
            out.append((struct.unpack_from("<Q", page, 0x28)[0], page))
        at = data.find(b"MLog", at + PAGE)


@needed()
def _records(store):
    """(LSN, record bytes) of every MLog data record in the volume, in LSN order: each 4 KiB page that starts with
    "MLog" and has version 2 at +0xA8. Up to the first page that cannot be read (an image cut short). A piece the
    image never stored (an unwritten VHDX block: sparse.data_ranges) reads as zeros and holds no page: not read."""
    from ..sparse import data_ranges

    out = []
    end = store.boot.clusters * store.cluster
    fh, place = getattr(store, "fh", None), getattr(store, "offset", 0)
    for base in range(0, end, SCAN):
        size = min(SCAN, end - base)
        if not data_ranges(fh, place + base, size):     # asked per piece: the answer stays as small as the piece
            continue
        try:
            data = store.read(base, size)
        except Exception:
            # Page by page, to keep what precedes the first unreadable one.
            for page in range(base, base + size, PAGE):
                try:
                    _pages(store.read(page, PAGE), page, out)
                except Exception:
                    return sorted(out, key=lambda r: r[0])
            continue
        _pages(data, base, out)
    return sorted(out, key=lambda r: r[0])


def _entries(rec: bytes):
    plen, = struct.unpack_from("<I", rec, 0x98)
    block = 0x78 + struct.unpack_from("<I", rec, 0xA0)[0]
    remaining = plen
    for _ in range(15):
        if remaining < 8 or block + 8 > len(rec):
            return
        tsize, first = struct.unpack_from("<II", rec, block)
        if not tsize or tsize > remaining or tsize < 0x38:
            return
        pos, budget = block + first, tsize
        while 0x38 <= budget and pos + 0x38 <= len(rec):
            size, = struct.unpack_from("<I", rec, pos)
            if not size or size > budget or pos + size > len(rec):
                break
            yield rec[pos:pos + size]
            budget -= size
            pos += size
        remaining -= first + tsize
        block += first + tsize


def _components(entry: bytes, count_at: int) -> list[bytes]:
    count, at = struct.unpack_from("<II", entry, count_at)
    if count > 32 or at + 8 * count > len(entry):
        return []
    out = []
    for i in range(count):
        off, length = struct.unpack_from("<II", entry, at + 8 * i)
        out.append(entry[off:off + length] if off + length <= len(entry) else b"")
    return out


def _decode(entry: bytes) -> Op:
    """A redo entry: the table path (count at +0x08, descriptors at +0x0C) and the values (+0x10, +0x14)."""
    op = Op(struct.unpack_from("<I", entry, 4)[0])
    path, values = _components(entry, 0x08), _components(entry, 0x10)
    if path and len(path[0]) >= 0x1C and struct.unpack_from("<II", path[0], 0) == (0xE030, 0x130):
        op.directory, = struct.unpack_from("<Q", path[0], 0x14)
    if len(path) >= 2 and len(path[1]) > 16:      # 12-byte prefix, then the file's name key in the directory
        nested_key = path[1][12:]
        if struct.unpack_from("<H", nested_key)[0] == 0x30:
            op.nested = nested_key[4:].decode("utf-16-le", "replace")
    if op.opcode == 0x05 and len(values) >= 2:
        # A file's own table re-keyed: value[0] is the new parent's table path (serialized: u32 count, u32 offset of
        # the descriptors, then (u32 offset, u32 length) each, offsets from the value's start), value[1] the new key.
        parent = values[0]
        if len(parent) >= 16:
            count, at = struct.unpack_from("<II", parent, 0)
            if count >= 1 and at + 8 <= len(parent):
                off, length = struct.unpack_from("<II", parent, at)
                comp = parent[off:off + length]
                if len(comp) >= 0x1C and struct.unpack_from("<II", comp, 0) == (0xE030, 0x130):
                    op.new_directory, = struct.unpack_from("<Q", comp, 0x14)
        key = values[1]
        if len(key) >= 6 and struct.unpack_from("<H", key, 0)[0] == 0x30:
            op.new_name = key[4:].decode("utf-16-le", "replace")
        return op
    if values:
        op.key = values[0]
        if len(values) >= 2 and op.opcode in (0x01, 0x03):
            op.value = values[1]
    return op


def timeline(fs: RefsFS, paths: dict[int, str] | None = None) -> list[Event]:
    """Name operations in the log, oldest first. paths: directory object ID -> path (the live tree)."""
    paths = dict(paths or {0x600: ""})
    paths.setdefault(0x520, "<metadata>")
    known: dict = {}                         # file ID -> its first path, to tell a hard link from a create
    events: list[Event] = []
    destroyed: dict[int, int] = {}          # directory object ID -> LSN where its own table was destroyed
    destroyed_named: dict = {}              # (directory, name) -> LSN where that name's own table was destroyed
    rekeyed_named: dict = {}                # (directory, name) -> LSNs where that name's table left the names
    sizes: dict = {}                        # (directory, name) -> [(LSN, size)] logged for that name's data
    stamps: dict = {}                       # (directory, name) -> [(LSN, times)] logged for that name
    log_sizes = (fs.store.boot.major, fs.store.boot.minor) >= (3, 14)
    for lsn, rec in _records(fs.store):
        transaction: list[Op] = []
        groups = []
        for raw in _entries(rec):
            flags, = struct.unpack_from("<I", raw, 0x2C)
            if flags & 1 and transaction:
                groups.append(transaction)
                transaction = []
            transaction.append(_decode(raw))
        if transaction:
            groups.append(transaction)
        for ops in groups:
            events.extend(_classify(fs, lsn, ops, paths, known))
            for o in ops:
                # A row update in a file's own table with a 40-byte value: its data stream's sizes, the size at
                # +0x10 and the valid length at +0x18 (ReFS 3.14: on the 2025 test volume 2,006 of the 2,008 files
                # still there have the size their last such row logs; not seen on 3.4, and not this layout on 3.7)
                if (log_sizes and o.opcode == 0x03 and o.nested is not None and o.directory
                        and o.value is not None and len(o.value) == 40):
                    sizes.setdefault((o.directory, o.nested), []).append(
                        (lsn, struct.unpack_from("<Q", o.value, 0x10)[0]))
                # A file's own table given a new root (0x04): its 124-byte record, the four times at +0x00, the
                # attributes at +0x20, the size at +0x30 and the allocated size at +0x38. A file whose data is not
                # kept in its record logs its size only here (Windows 11 Dev Drive, 2026-12-23: the size of each of
                # the 108 live files with such a row, against Windows' own)
                elif (log_sizes and o.opcode == 0x04 and o.nested is not None and o.directory
                        and len(o.key) == 124):
                    sizes.setdefault((o.directory, o.nested), []).append(
                        (lsn, struct.unpack_from("<Q", o.key, 0x30)[0]))
                    stamps.setdefault((o.directory, o.nested), []).append((lsn, struct.unpack_from("<4Q", o.key, 0)))
                if o.opcode == 0x05 and o.new_name is None and o.nested is not None and o.directory:
                    rekeyed_named.setdefault((o.directory, o.nested), []).append(lsn)
                if o.opcode == 0x0F and o.nested is None and o.directory:
                    destroyed.setdefault(o.directory, lsn)
                elif o.opcode == 0x0F and o.nested is not None and o.directory:
                    destroyed_named.setdefault((o.directory, o.nested), lsn)
    # Records at or past the checkpoint's log LSN (checkpoint +0x70) are not in the tree the reader shows: on a
    # volume detached without a final checkpoint, Windows would replay them on the next mount. On cleanly detached
    # volumes (Server 2019, 2022, 2025) the checkpoint LSN is the last record's LSN plus one.
    since = fs.store.checkpoint.log_lsn
    for e in events:
        e.in_checkpoint = not since or e.lsn < since
    by_name = {f"{paths.get(d, '')}/{n}": logged for (d, n), logged in sizes.items() if d in paths}
    times_by_name = {f"{paths.get(d, '')}/{n}": logged for (d, n), logged in stamps.items() if d in paths}
    # Each file's latest: what is logged for its name from its event up to the next file given that name (a name
    # deleted and created again was given the later file's size and times)
    arrivals: dict = {}
    for e in events:
        if not e.is_dir and e.action in ("create", "hard link", "rename", "move"):
            arrivals.setdefault(e.path, []).append(e.lsn)

    def latest(logged, e):
        later = [a for a in arrivals.get(e.path, ()) if a > e.lsn]
        until = min(later) if later else None
        found = [value for at, value in logged if (until is None or at < until) and at >= e.lsn] or (
            [] if later else [value for _at, value in logged])
        return found[-1] if found else None

    def before(logged, e):
        found = [value for at, value in logged if at <= e.lsn]
        return found[-1] if found else None

    for e in events:
        if not e.is_dir and e.action != "delete":
            e.size = latest(by_name.get(e.path, ()), e)
            e.latest_times = latest(times_by_name.get(e.path, ()), e)
            if e.size is None and e.old_path and e.action in ("hard link", "rename", "move"):
                # the same file under another name: its data is logged under the name its own table has
                e.size = before(by_name.get(e.old_path, ()), e)
    # A directory's own table may be destroyed in a later transaction than the removal of its name.
    by_path = {p: oid for oid, p in paths.items()}
    renamed_away = {e.old_path for e in events if e.action in ("rename", "move")}
    created: dict = {}
    links: dict = {}                        # path -> the file's other names, from hard links
    removed_at: dict = {}                   # path -> the LSN its name was first removed at
    for e in events:
        if e.action in ("create", "hard link", "rename", "move"):
            created.setdefault(e.path, []).append(e)
        if e.action == "hard link" and e.old_path:
            links.setdefault(e.path, set()).add(e.old_path)
            links.setdefault(e.old_path, set()).add(e.path)
        if e.action in ("delete", "name removed"):
            removed_at.setdefault(e.path, e.lsn)
    for e in events:
        if e.action == "name removed":
            oid = by_path.get(e.path)
            parent, _, name = e.path.rpartition("/")
            if oid is not None and (destroyed.get(oid, -1) >= e.lsn or e.path not in renamed_away):
                # A directory's name removed and not given back (directories have no hard links; a rename or a move
                # shows as a pair): deleted. On ReFS 3.7 and later its own table is not destroyed in the log.
                e.action, e.is_dir = "delete", True
            elif destroyed_named.get((by_path.get(parent), name), -1) >= e.lsn:
                e.action = "delete"
            elif any(r <= e.lsn and not any(c.lsn > r and c.lsn < e.lsn for c in created.get(e.path, ()))
                     for r in rekeyed_named.get((by_path.get(parent), name), ())) and not any(
                    removed_at.get(other, e.lsn + 1) > e.lsn for other in links.get(e.path, ())):
                # (a second link re-keys the table too: with another of its names still there, a name is removed)
                e.action, e.size, e.latest_times = "delete", None, None   # its table had left the names: see _classify
    return events


def _classify(fs: RefsFS, lsn: int, ops: list[Op], paths: dict[int, str], known: dict) -> list[Event]:
    inserts = [o for o in ops if o.opcode == 0x01 and o.name is not None and o.directory is not None]
    removes = [o for o in ops if o.opcode == 0x02 and o.name is not None and o.directory is not None]
    named = {(o.directory, o.name) for o in inserts}
    # A reverse-index insert is a creation only in a transaction that renames or moves nothing (a rename or a move
    # inserts the new name's reverse-index row too).
    moving = any(o.opcode == 0x05 for o in ops) or bool(removes)
    reverse_creates = [] if moving else [(o.directory, o.reverse_name) for o in ops
                                          if o.opcode == 0x01 and o.directory is not None and o.reverse_name
                                          and (o.directory, o.reverse_name) not in named]
    # The same name inserted and removed in one transaction is a rewrite of the row (embedded record to index
    # entry, as ReFS does when a file is moved or hard-linked), not a create or a removal.
    rewritten = {(o.directory, o.name) for o in inserts} & {(o.directory, o.name) for o in removes}
    # A file whose delete must wait (a handle still open: Windows 11 Dev Drive, 2026-12-23) has its own table
    # re-keyed out of the folder's names (0x05 with no new name) and its name row rewritten in the same transaction:
    # that is no create; the name's removal after it is the delete (timeline)
    rekeyed = {(o.directory, o.nested) for o in ops if o.opcode == 0x05 and o.new_name is None and o.nested is not None}
    rewrites = [o for o in inserts if (o.directory, o.name) in rekeyed]
    inserts = [o for o in inserts if (o.directory, o.name) not in rewritten | rekeyed]
    removes = [o for o in removes if (o.directory, o.name) not in rewritten]
    destroyed_files = {(o.directory, o.nested) for o in ops if o.opcode == 0x0F and o.nested is not None}
    destroyed_tables = {o.directory for o in ops if o.opcode == 0x0F and o.nested is None and o.directory}
    reparents = [o for o in ops if o.opcode == 0x05 and o.new_name is not None and o.directory is not None]
    codes = sorted({o.opcode for o in ops})
    by_path = {p: oid for oid, p in paths.items()}
    out = []

    def where(directory: int, name: str) -> str:
        return f"{paths.get(directory, f'<directory {directory:#x}>')}/{name}"

    def entry_of(op: Op):
        try:
            return fs._entry(op.directory, op.key, op.value, deleted=True) if op.value is not None else None
        except Exception:
            return None

    for rp in reparents:                     # a file's table re-keyed under a new name: rename or move
        new_dir = rp.new_directory or rp.directory
        old, new = where(rp.directory, rp.nested), where(new_dir, rp.new_name)
        if old != new:
            out.append(Event(lsn, "rename" if new_dir == rp.directory else "move", new, old, None, False, None,
                             codes))
    for ins in rewrites:                     # no event, but the log's word for which file has that name
        e = entry_of(ins)
        if e is not None and not e.is_dir:
            known.setdefault(e.file_id, where(ins.directory, ins.name))
    pending = list(removes)
    for ins in inserts:
        e = entry_of(ins)
        if e is not None and e.is_dir:
            paths.setdefault(e.file_id[0], where(ins.directory, ins.name))
        times = (e.created, e.modified, e.changed, e.accessed) if e else None
        old = next((r for r in pending if (r.directory, r.name) not in destroyed_files), None)
        if old is not None:
            pending.remove(old)
            action = "rename" if old.directory == ins.directory else "move"
            out.append(Event(lsn, action, where(ins.directory, ins.name), where(old.directory, old.name),
                             e.file_id if e else None, bool(e and e.is_dir), times, codes))
        else:
            here = where(ins.directory, ins.name)
            fid = e.file_id if e else None
            action = "hard link" if fid in known and not (e and e.is_dir) and known[fid] != here else "create"
            if fid is not None:
                known.setdefault(fid, here)
            out.append(Event(lsn, action, here, known.get(fid) if action == "hard link" else None, fid,
                             bool(e and e.is_dir), times, codes))
    for directory, name in reverse_creates:
        out.append(Event(lsn, "create", where(directory, name), None, None, False, None, codes))
    for r in pending:
        path = where(r.directory, r.name)
        gone_dir = by_path.get(path) in destroyed_tables
        action = "delete" if (r.directory, r.name) in destroyed_files or gone_dir else "name removed"
        out.append(Event(lsn, action, path, None, None, gone_dir, None, codes))
    return out
