"""ReFS 3.x files and directories, on top of minstore.Minstore.

Layout (worked out on our own Windows Server fixtures, tests/azure/seed-refs.ps1, against forefst's notes in
docs/structures/directory_entries.md and extent_descriptors.md):

- Each directory is an object (the object table maps its ID to its own B+ tree). The root is 0x600; user
  directories start at 0x701. Its rows: 0x10 (the directory's own record), 0x20 (reverse index), 0x30 (one
  per name) and 0x40 (records of files split out of a name row).
- A 0x30 key is (u16 type, u16 flags, UTF-16LE name). flags 1: the value is the file's record. flags 2: an
  index entry: u64 ordinal, u64 home directory, four times, sizes, attributes. A directory's index entry
  names its own object ID at +0x08; a file's (hard-linked or moved) points to the 0x40 row (ordinal, home)
  in the home directory, which holds the record.
- A record starts with a B+ tree node (the file's attributes). Its rows: inline data (marker 0x80000001,
  type 0x80), extent-backed data (0x80000002, 0x000E0080, sub-stream 0x1000 = the live stream), named
  streams (type 0xB0: name in the key), links (0x39) and others. An attribute node can be an index node
  whose rows point at pages elsewhere.
- Extent-backed data: sizes in the value; at its start, the offset of an extent node. Extent rows are bare
  24-byte records (virtual cluster, flags, record size, file cluster, run length); flags 0x10 written,
  0x20 sparse hole, 0x80 checksums per cluster follow (integrity streams; see RefsFS.cluster_ok).

File IDs: Windows reports (directory object ID, ordinal) as a 128-bit ID; a directory's is (its object ID, 0).
A record moved to another directory without being split (ReFS 3.4) keeps its original ID at +0x88 (ordinal)
and +0x90 (directory); both are zero otherwise.

ReFS 3.7 (Server 2022) uses the marker form for data, and chunks inline named streams as 3.4 does (the
marker sits at key+0x08, the chunk offset at key+0x04, the name from key+0x10).

ReFS 3.4 (Server 2019) writes the older attribute layout: no marker word in the key, the type (0x80 data,
0xB0 named stream) at key+0x08 and the stream name from key+0x0C; data is always extent-backed, with its
sizes 4 bytes later than on 3.10 and later; a named stream is kept inline in rows of at most 4,072 bytes,
keyed by their offset (u32 at key+0x04), the first starting with the usual 60-byte header.
"""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass, field

from ..names import escape_component, escape_lone_surrogates
from .minstore import Minstore, PageRef, RefsError, all_rows, crc32c, crc64_nvme, parse_rows

ROOT = 0x600
NAME, RECORD, LINKED = 0x30, 0x40, 0x10
INLINE_MARKER, MULTI_MARKER = 0x80000001, 0x80000002
LIVE_STREAM = 0x1000
DIRECTORY_FLAG = 0x10000000
NONRESIDENT_STREAM = 0x10000000


@dataclass
class Extent:
    vcn: int          # first cluster in the file
    vlcn: int         # virtual cluster on the volume
    length: int       # clusters
    flags: int
    digests: tuple[bytes, ...] = ()    # per cluster (integrity streams, flag 0x80); see RefsFS.cluster_ok

    @property
    def sparse(self) -> bool:
        return bool(self.flags & 0x20)

    @property
    def unwritten(self) -> bool:
        """Allocated, not written as of this record: reads as zeros (flags known and bit 0x10 clear)."""
        return bool(self.flags) and not self.flags & 0x10 and not self.sparse


@dataclass
class Stream:
    name: str                   # "" for the file's data
    size: int
    valid: int                  # valid data length (bytes past it read as zeros)
    inline: bytes | None = None
    extents: list[Extent] = field(default_factory=list)
    rebuilt: bool = False       # a deleted file truncated before the delete: size from the entry; 1.x runs from the
                                # data attribute's slack, 3.x runs the record still holds


@dataclass
class Entry:
    name: str
    is_dir: bool
    file_id: tuple[int, int]    # (directory object ID, ordinal); a directory: (its object ID, 0)
    created: int
    modified: int
    changed: int
    accessed: int
    attributes: int
    size: int
    record: bytes | None        # the file's record (None for a directory)
    split: bool                 # the name row is an index entry (moved or hard-linked file)
    deleted: bool = False       # recovered from node slack: the name row is no longer in its directory


def entry_name(raw: bytes) -> str:
    """A name from a directory row, safe to join into a path. ReFS forbids "/" and NUL in names (and "\\", so the
    escape cannot be mistaken for a real name); a crafted row that has them would otherwise make an index path that
    names another file. They are shown as \\x2f and \\x00, as on every file system (names.escape_component)."""
    return escape_component(escape_lone_surrogates(raw.decode("utf-16-le", "surrogatepass")))


def win32_attributes(stored: int) -> int:
    """ReFS stores the directory bit as 0x10000000; Windows reports FILE_ATTRIBUTE_DIRECTORY (0x10)."""
    return (stored & ~DIRECTORY_FLAG) | 0x10 if stored & DIRECTORY_FLAG else stored


class RefsFS:
    def __init__(self, fh, offset: int = 0):
        self.store = Minstore(fh, offset)
        self.cluster = self.store.cluster
        self._dirs: dict[int, list] = {}
        self.data_checksums_ok = 0
        self.data_checksums_bad: list[int] = []      # virtual clusters of integrity streams that failed

    @property
    def version(self) -> str:
        return f"{self.store.boot.major}.{self.store.boot.minor}"

    @property
    def problems(self) -> list[str]:
        """What this version holds that is not read, said once per volume (the index logs each as a note). Neither
        can be told file by file: no volume with ReFS compression could be made to learn how a file is marked."""
        major, minor = self.store.boot.major, self.store.boot.minor
        if major == 1:          # limit refs1x-refcounts
            return [f"ReFS {self.version}: block reference counts are not read"]
        if (major, minor) >= (3, 9):      # limit refs-compression
            return [f"ReFS {self.version} can compress files (LZ4, ZSTD), which is not decoded: a compressed file's "
                    "contents would be read as stored"]
        return []

    def describe(self) -> str:
        bad = len(self.store.stats.checksums_bad)
        return (f"ReFS {self.version}, {self.cluster // 1024} KiB clusters, serial {self.store.boot.serial:016x}"
                + (f"; {bad} metadata page(s) failed their checksum" if bad else ""))

    @staticmethod
    def pack_id(file_id: tuple[int, int]) -> int:
        """(directory object ID, ordinal) as one integer for the index's ref column (@N)."""
        return file_id[0] << 32 | file_id[1]

    def physical_runs(self, stream: "Stream") -> list[tuple[int | None, int]]:
        """(physical cluster or None for zeros, count) in file order, split at container boundaries."""
        runs, position = [], 0
        cpc = self.store.container_clusters
        for e in stream.extents:
            if e.vcn > position:
                runs.append((None, e.vcn - position))
            if e.sparse or e.unwritten:
                runs.append((None, e.length))
            else:
                done = 0
                while done < e.length:
                    vlcn = e.vlcn + done
                    n = min(e.length - done, cpc - (vlcn & (cpc - 1)))
                    runs.append((self.store.translate(vlcn), n))
                    done += n
            position = e.vcn + e.length
        return runs

    # -- directories --------------------------------------------------------------------------------

    def _rows(self, oid: int) -> list[tuple[bytes, bytes]]:
        if oid not in self._dirs:
            obj = self.store.objects().get(oid)
            if obj is None:
                raise RefsError(f"directory object {oid:#x} is not in the object table")
            self._dirs[oid] = list(self.store.walk(obj.root))
        return self._dirs[oid]

    def _record(self, home: int, ordinal: int, include_slack: bool = False) -> bytes:
        def match(key):
            return len(key) >= 24 and struct.unpack_from("<H", key)[0] == RECORD and \
                struct.unpack_from("<QQ", key, 8) == (ordinal, home)
        for key, value in self._rows(home):
            if match(key):
                return value
        if include_slack and home in self.store.objects():
            for page in self.store.leaf_pages(self.store.objects()[home].root):
                for _live, key, value in all_rows(page, 0x50):
                    if match(key):
                        return value
        raise RefsError(f"no record for file {ordinal:#x} in directory {home:#x}")

    def _entry(self, oid: int, key: bytes, value: bytes, deleted: bool = False) -> Entry | None:
        """An Entry from a name (0x30) row of directory oid."""
        if len(key) < 4 or struct.unpack_from("<H", key)[0] != NAME:
            return None
        flags, = struct.unpack_from("<H", key, 2)
        name = entry_name(key[4:])
        if flags == 1:                                   # the record is the value
            if len(value) < 0x98:
                return None
            c, m, ch, a = struct.unpack_from("<4Q", value, 0x28)
            attributes, = struct.unpack_from("<I", value, 0x48)
            size, = struct.unpack_from("<Q", value, 0x58)
            ordinal, first_ordinal, first_dir = struct.unpack_from("<3Q", value, 0x80)
            file_id = (first_dir, first_ordinal) if first_dir else (oid, ordinal)
            return Entry(name, False, file_id, c, m, ch, a, win32_attributes(attributes), size, value, False, deleted)
        if len(value) < 0x44:                            # an index entry
            return None
        ordinal, home = struct.unpack_from("<QQ", value, 0)
        c, m, ch, a, _allocated, size = struct.unpack_from("<6Q", value, 0x10)
        attributes, = struct.unpack_from("<I", value, 0x40)
        if attributes & DIRECTORY_FLAG:
            return Entry(name, True, (home, 0), c, m, ch, a, win32_attributes(attributes), 0, None, True, deleted)
        try:
            record = self._record(home, ordinal, deleted)
        except RefsError:
            if not deleted:
                raise
            record = None                                # a deleted name whose record is gone too
        return Entry(name, False, (home, ordinal), c, m, ch, a, win32_attributes(attributes), size, record, True,
                     deleted)

    def list(self, oid: int = ROOT) -> list[Entry]:
        out = []
        for key, value in self._rows(oid):
            entry = self._entry(oid, key, value)
            if entry is not None:
                out.append(entry)
        return out

    # -- what deleted-entry recovery (history.py) needs, per format version -----------------------------------------

    @staticmethod
    def page_rows(page: bytes):
        """Every row a directory page holds, live or not: (live, key, value)."""
        return all_rows(page, 0x50)

    def page_position(self, page: bytes) -> tuple[int, int]:
        """(physical first cluster, clock) of a page, from its header."""
        try:
            physical = self.store.translate(struct.unpack_from("<Q", page, 0x20)[0])
        except RefsError:
            physical = -1
        return physical, struct.unpack_from("<Q", page, 0x10)[0]

    def live_table_pages(self, directories: list[int]) -> set[int]:
        """The physical cluster of every page of these directories' live tables, index and leaf pages alike. Only each
        root's was taken before, so in a table of more than one level every live leaf page was yielded as an old one,
        its live names reported as stale copies from old pages (on the test volumes about 70% of the old pages: the
        engineering review's D-510). A table that cannot be walked keeps the pages read before the fault.

        A page counts as live only once it was read through the walk (its clusters translated, its checksum checked),
        recorded as it is read: one the walk reached but could not read stays an old page to be scanned, and a cluster
        that cannot be translated never ends the scan (our commit security review of f41b9170). A page the walk reads
        is the live table's: its names are listed as live entries, and its node slack is what deleted() reports."""
        store = self.store
        live: set = set()
        read_page = store.read_page

        def recording(ref, physical=False):
            page = read_page(ref, physical)
            if not physical:
                live.update(store.translate(lcn) for lcn in ref.lcns[:store.slots] if lcn)
            return page

        store.read_page = recording
        try:
            for oid in directories:
                obj = store.objects().get(oid)
                if not obj:
                    continue
                try:
                    for _page in store.leaf_pages(obj.root):
                        pass
                except (RefsError, struct.error):
                    pass                                      # the pages read before the fault are still live
        finally:
            store.read_page = read_page
        return live

    def old_table_pages(self, directories: list[int], log=lambda *_: None):
        """Leaf pages of directory tables anywhere on the volume that are not the live ones (old copy-on-write
        copies): (directory object ID, page, physical cluster). Reads every cluster."""
        store = self.store
        live_pages = self.live_table_pages(directories)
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
            if len(page) < 0x54:                             # cut short at the volume's end
                continue
            header = 0x50 + struct.unpack_from("<I", page, 0x50)[0]
            if header + 0x10 > len(page) or page[header + 0x0C]:
                continue                                     # index pages hold no names
            yield table, page, lcn

    def deleted(self, oid: int, live_ids: set | None = None) -> list[Entry]:
        """Name rows still in the directory's pages but no longer in its key index (node slack): deleted, renamed
        or moved entries. A row whose file ID still has a live name is an older copy (a rename, or a move: pass
        live_ids, every live file ID on the volume, to recognize moves to other directories), not a deletion, and
        is left out; so are duplicates of the same name and ID."""
        obj = self.store.objects().get(oid)
        if obj is None:
            return []
        live_ids = (live_ids or set()) | {e.file_id for e in self.list(oid)}
        out, seen = [], set()
        for page in self.store.leaf_pages(obj.root):
            for live, key, value in self.page_rows(page):
                if live:
                    continue
                try:
                    entry = self._entry(oid, key, value, deleted=True)
                except (RefsError, struct.error):
                    continue
                if entry is None or entry.file_id in live_ids or (entry.name, entry.file_id) in seen:
                    continue
                seen.add((entry.name, entry.file_id))
                out.append(entry)
        return out

    def lookup(self, path: str, ref: int | None = None) -> Entry | None:
        """The entry at path. Names compare without case (as Windows does), but an exact match wins, and every
        component but the last must be a directory: a file "DOCS" next to a directory "Docs" must not hide
        /Docs/x. With ref (the index's packed file ID), the last component must also be that file, so two names
        that differ only in case each open their own data."""
        parts = [p for p in path.split("/") if p]
        oid, entry = ROOT, None
        for n, part in enumerate(parts):
            last = n == len(parts) - 1
            matches = [e for e in self.list(oid) if e.name.lower() == part.lower()
                       and (e.is_dir if not last else ref is None or self.pack_id(e.file_id) == ref)]
            entry = next((e for e in matches if e.name == part), matches[0] if matches else None)
            if entry is None:
                return None
            oid = entry.file_id[0]
        return entry

    # -- reparse points ------------------------------------------------------------------------------

    def reparse(self, entry: Entry) -> tuple[int, str | None] | None:
        """(reparse tag, target) of a symbolic link or junction, from its reparse attribute (type 0xC0): a value
        whose content (at the offset in +0x08) is the Windows REPARSE_DATA_BUFFER. A directory keeps it in its
        own record (its 0x10 row). The target is the print name, or the substitute name without its \\??\\
        prefix; None for other tags."""
        record = entry.record
        if record is None and entry.is_dir:
            record = next((v for k, v in self._rows(entry.file_id[0]) if k[:2] == b"\x10\x00"), None)
        if record is None:
            return None
        for key, value in self.attributes(record):
            if len(key) < 12:
                continue
            marker = struct.unpack_from("<I", key, 8)[0]
            kind = struct.unpack_from("<H", key, 12 if marker & 0x80000000 else 8)[0]
            if kind != 0xC0:
                continue
            start, = struct.unpack_from("<I", value, 0x08)
            buf = value[start:]
            if len(buf) < 8:
                return None
            tag, length = struct.unpack_from("<IH", buf, 0)
            body = buf[8:8 + length]
            if tag in (0xA000000C, 0xA0000003) and len(body) >= 8:
                sub_off, sub_len, print_off, print_len = struct.unpack_from("<4H", body, 0)
                names = body[(12 if tag == 0xA000000C else 8):]
                printed = names[print_off:print_off + print_len].decode("utf-16-le", "surrogatepass")
                sub = names[sub_off:sub_off + sub_len].decode("utf-16-le", "surrogatepass")
                target = printed or (sub[4:] if sub.startswith("\\??\\") else sub)
                return tag, escape_lone_surrogates(target)
            return tag, None
        return None

    # -- attributes and streams ---------------------------------------------------------------------

    def attributes(self, record: bytes) -> list[tuple[bytes, bytes]]:
        """The rows of a file record's attribute tree, following index nodes to their pages."""
        level, rows = parse_rows(record, 0)
        if level == 0:
            return rows
        out, seen = [], set()      # one tree: no page twice, however many rows point at it
        for _key, value in rows:
            out.extend(self.store.walk(PageRef.parse(value), seen=seen))
        return out

    def efs_metadata(self, entry: Entry) -> bytes | None:
        """An EFS-encrypted file's key blobs (DDF/DRF), or None. ReFS keeps them in an attribute row of type
        0x100 named "$EFS" (NTFS's $LOGGED_UTILITY_STREAM type): a 12-byte header (+0x04 length, +0x08 offset of
        the data) and then the same EFS metadata NTFS keeps in its $EFS attribute (seen on ReFS 3.14, Server 2025)."""
        if entry.record is None:
            return None
        for key, value in self.attributes(entry.record):
            if len(key) >= 0x18 and struct.unpack_from("<IH", key, 8) == (MULTI_MARKER, 0x100) \
                    and key[0x10:].decode("utf-16-le", "replace") == "$EFS":
                length, offset = struct.unpack_from("<II", value, 4) if len(value) >= 12 else (0, 0)
                return value[offset:offset + length] if 12 <= offset and offset + length <= len(value) else value
        return None

    def streams(self, entry: Entry) -> list[Stream]:
        """The file's data ("") and its named streams."""
        if entry.record is None:
            return []
        attrs = self.attributes(entry.record)
        legacy = [(k, v) for k, v in attrs if len(k) >= 12 and not struct.unpack_from("<I", k, 8)[0] & 0x80000000
                  and struct.unpack_from("<H", k, 8)[0] in (0x80, 0xB0)]
        if legacy:
            return self._legacy_streams(entry, legacy)
        data_rows = {}
        for key, value in attrs:
            if len(key) >= 0x14 and struct.unpack_from("<II", key, 8) == (MULTI_MARKER, 0x000E0080):
                data_rows[(0, struct.unpack_from("<I", key, 0x10)[0])] = value
            elif len(key) >= 0x40 and struct.unpack_from("<I", key, 8)[0] == 3:
                # A named stream's data rows: (stream id at +0x30, sub-stream at +0x38)
                data_rows[(struct.unpack_from("<I", key, 0x30)[0], struct.unpack_from("<Q", key, 0x38)[0])] = value
        out, chunks = [], {}
        for key, value in attrs:
            if len(key) < 0x10:
                continue
            marker, kind = struct.unpack_from("<IH", key, 8)
            if marker == INLINE_MARKER and kind == 0x80:
                out.append(self._inline("", value))
            elif kind == 0xB0 and marker == MULTI_MARKER:
                name = escape_lone_surrogates(key[0x10:].decode("utf-16-le", "surrogatepass"))
                chunks.setdefault(name, []).append((struct.unpack_from("<I", key, 4)[0], value))
        out.extend(self._named_streams(chunks, data_rows))
        live = data_rows.get((0, LIVE_STREAM))
        if live is not None and not any(s.name == "" for s in out):
            out.insert(0, self._extent_stream("", live, entry.size, entry.deleted))
        return out

    def _legacy_streams(self, entry: Entry, attrs) -> list[Stream]:
        out, chunks = [], {}
        for key, value in attrs:
            kind, = struct.unpack_from("<H", key, 8)
            if kind == 0x80 and len(key) <= 14:
                out.insert(0, self._extent_stream("", value, entry.size, entry.deleted))
            elif kind == 0xB0:
                name = escape_lone_surrogates(key[12:].decode("utf-16-le", "surrogatepass"))
                chunks.setdefault(name, []).append((struct.unpack_from("<I", key, 4)[0], value))
        out.extend(self._named_streams(chunks, {}))
        return out

    def _named_streams(self, chunks: dict, data_rows: dict) -> list[Stream]:
        """Named streams from their rows. A stream kept inline may span several rows of at most 4,072 bytes
        (ReFS 3.4 and 3.7), keyed by their offset (u32 at key+0x04); the first starts with the 60-byte header.
        An extent-backed one (flag 0x10000000) names, at +0x3C, the stream id of its data rows."""
        out = []
        for name, parts in chunks.items():
            parts.sort(key=lambda p: p[0])
            first = parts[0][1]
            size, = struct.unpack_from("<Q", first, 0x20)
            if struct.unpack_from("<I", first, 0)[0] & NONRESIDENT_STREAM:
                stream_id, = struct.unpack_from("<I", first, 0x3C)
                data = data_rows.get((stream_id, LIVE_STREAM))
                if data is None:
                    raise RefsError(f"stream {name!r}: no data row for stream id {stream_id:#x}")
                out.append(self._extent_stream(name, data, size))
                continue
            content_offset, summary = struct.unpack_from("<II", first, 0x08)
            start = content_offset + summary
            data = b"".join(v for _, v in parts)[start:start + size]
            if len(data) != size:
                raise RefsError(f"stream {name!r}: {len(data)} of {size} bytes in its rows")
            out.append(Stream(name, size, size, inline=data))
        return out

    @staticmethod
    def _inline(name: str, value: bytes) -> Stream:
        content_offset, summary = struct.unpack_from("<II", value, 0x08)
        size, = struct.unpack_from("<Q", value, 0x20)
        start = content_offset + summary
        return Stream(name, size, size, inline=bytes(value[start:start + size]))

    def _extent_stream(self, name: str, value: bytes, size: int, deleted: bool = False) -> Stream:
        # Stream size and valid data length: at +0x38/+0x40 from ReFS 3.7 on, 4 bytes later on 3.4. Take the
        # layout whose size field agrees with the size the directory entry records. A deleted file's record may be
        # a copy from mid-deletion whose stream size no longer agrees: then the stream's own size is used.
        listed = size                           # the directory entry's
        at = 0x38 if struct.unpack_from("<Q", value, 0x38)[0] == size else 0x3C
        if struct.unpack_from("<Q", value, at)[0] != size:
            # A size of 0 in the directory entry with data in the stream: system files such as the change
            # journal (/$Extend's "Change Journal" in object 0x520) keep their size only in the stream.
            if not deleted and size != 0:
                raise RefsError(f"stream {name or '(data)'!r}: its record does not state the size {size}")
            at = 0x3C if self.store.boot.minor <= 4 else 0x38
            size, = struct.unpack_from("<Q", value, at)
        valid, = struct.unpack_from("<Q", value, at + 8)
        if valid > size:
            valid = size
        extents = sorted(self._extents(value, 0), key=lambda e: e.vcn)
        if deleted and size == 0 and listed and extents:
            # Windows truncates a file before it deletes it (3.14 on Windows 11, as 1.x): the stream says 0 bytes
            # while the record keeps its extents and the directory entry its size. When the extents cover that
            # size, the file is read with them (the clusters may since hold other data).
            covered = max(e.vcn + e.length for e in extents) * self.cluster
            if covered >= listed:
                return Stream(name, listed, listed, extents=extents, rebuilt=True)
        return Stream(name, size, valid, extents=extents)

    def _extents(self, buf: bytes, base: int, depth: int = 0, seen: set | None = None) -> list[Extent]:
        header = base + struct.unpack_from("<I", buf, base)[0]
        if header + 0x24 > len(buf):
            raise RefsError("extent node header outside its buffer")
        if buf[header + 0x0C]:          # an index node: ordinary rows whose values are references to pages
            if depth > 8:
                raise RefsError("extent tree deeper than 8 levels (a loop?)")
            seen = set() if seen is None else seen
            out = []
            for _key, value in parse_rows(buf, base)[1]:
                ref = PageRef.parse(value)
                self.store.visit(seen, ref)
                out.extend(self._extents(self.store.read_page(ref), 0x50, depth + 1, seen))
            return out
        start, count = struct.unpack_from("<II", buf, header + 0x10)
        end, = struct.unpack_from("<I", buf, header + 0x20)
        if end < start or (end - start) // 4 != count or header + end > len(buf):
            raise RefsError("extent node with an inconsistent key index")
        out = []
        for i in range(count):
            row = header + struct.unpack_from("<H", buf, header + start + 4 * i)[0]
            vlcn, flags, record_size, vcn, _pad, length = struct.unpack_from("<QHHIII", buf, row)
            digests = ()
            per = (record_size - 24) // length if flags & 0x80 and length else 0
            if per and row + 24 + per * length <= len(buf):
                trailer = buf[row + 24:row + 24 + per * length]
                digests = tuple(bytes(trailer[i * per:(i + 1) * per]) for i in range(length))
            out.append(Extent(vcn, vlcn, length, flags, digests))
        return out

    def sharing(self, entry: Entry) -> tuple[int, int]:
        """(clusters of the file's data that other files also point at, clusters of its data)."""
        shared = sorted(self.store.shared())     # the shared clusters, not each cluster of each extent
        total = hits = 0
        for stream in self.streams(entry):
            for e in stream.extents:
                if e.sparse or e.unwritten:
                    continue
                total += e.length
                if shared:
                    hits += bisect.bisect_left(shared, e.vlcn + e.length) - bisect.bisect_left(shared, e.vlcn)
        return hits, total

    def cluster_ok(self, data: bytes, digest: bytes) -> bool | None:
        """Check one cluster of an integrity stream against its stored checksum. Measured on Windows Server
        2019, 2022 and 2025: with 4 KiB clusters, a CRC-32C of the cluster (4 bytes); with 64 KiB clusters, four
        CRC-64/NVME values, one per 16 KiB (32 bytes). Other layouts: None (not checked)."""
        if len(digest) == 4:
            return struct.pack("<I", crc32c(data)) == digest
        if len(digest) % 8 == 0 and len(data) % (len(digest) // 8) == 0:
            part = len(data) // (len(digest) // 8)
            return b"".join(struct.pack("<Q", crc64_nvme(data[i:i + part])) for i in range(0, len(data), part)) == digest
        return None

    def read(self, stream: Stream, offset: int = 0, length: int | None = None) -> bytes:
        end = stream.size if length is None else min(stream.size, offset + length)
        if offset >= end:
            return b""
        if stream.inline is not None:
            return stream.inline[offset:end]
        out = bytearray(end - offset)
        c = self.cluster
        for e in stream.extents:
            run_start, run_end = e.vcn * c, (e.vcn + e.length) * c
            lo, hi = max(run_start, offset), min(run_end, end, stream.valid)
            if lo >= hi or e.sparse or e.unwritten:
                continue
            first = (lo - run_start) // c
            clusters = []
            for i in range((hi - run_start + c - 1) // c - first):
                cluster = self.store.read_clusters(self.store.translate(e.vlcn + first + i))
                if e.digests:
                    verdict = self.cluster_ok(cluster, e.digests[first + i])
                    if verdict is True:
                        self.data_checksums_ok += 1
                    elif verdict is False:
                        self.data_checksums_bad.append(e.vlcn + first + i)
                clusters.append(cluster)
            data = b"".join(clusters)
            skip = lo - run_start - first * c
            out[lo - offset:hi - offset] = data[skip:skip + hi - lo]
        return bytes(out)
