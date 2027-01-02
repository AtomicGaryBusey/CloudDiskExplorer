"""Optical disc file systems: ISO 9660 with Joliet and Rock Ridge, and UDF, through pycdlib.

An image can carry up to four directory trees over the same data, written by the mastering tool:
ISO 9660 (8.3-style upper-case names), Joliet (UCS-2/UTF-16 names, Windows), Rock Ridge (POSIX names and
modes, Unix) and UDF (Unicode names; DVDs, Blu-ray, Windows install media). They usually agree, but they
need not: a file can be left out of one tree, or named differently in each. Each tree is offered as its
own volume, the richest (UDF, then Rock Ridge where it has names, then Joliet) by default.

pycdlib (Chris Lalancette, LGPL-2.1) parses the descriptors and directory records; file data is read
here, from each file's extents, so it goes through Cloud Disk Explorer's page cache and prefetch.
Files over 4 GiB in ISO 9660 are several records with the same name ("multi-extent"); UDF files can be
fragmented (several allocation descriptors) or held inside their file entry ("embedded").
"""

from __future__ import annotations

import collections
import io
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .names import entry_name, escape_lone_surrogates
from . import bounded, seeking
from .unread import unanswered

TREES = ("udf", "rockridge", "joliet", "iso9660")
TREE_NAMES = {"udf": "UDF", "rockridge": "Rock Ridge", "joliet": "Joliet", "iso9660": "ISO 9660"}
SECTOR = 2048
MAX_FOLDERS_SAID = 20           # folders read in part that are named among the problems


class OpticalError(Exception):
    pass


def recognize(fh) -> list[str]:
    """The volume structures at sector 16 onward: "iso9660" (CD001) and/or "udf" (NSR02/NSR03)."""
    from .unread import soft

    fh = soft(fh)
    found = []
    for sector in range(16, 64):
        fh.seek(sector * SECTOR)
        head = fh.read(8)
        if len(head) < 6:
            if fh.missed(sector * SECTOR, 8):       # one descriptor that cannot be read hides none after it
                continue
            break
        ident = head[1:6]
        if ident == b"CD001" and "iso9660" not in found:
            found.append("iso9660")
            if head[0] == 255:  # volume descriptor set terminator: the UDF sequence may follow
                continue
        elif ident in (b"NSR02", b"NSR03"):
            found.append("udf")
            break
        elif ident not in (b"CD001", b"BEA01", b"TEA01", b"BOOT2", b"CDW02"):
            if found or sector > 20:
                break
    return found


MAX_ROOT_LOOKED = 1 << 20       # a root folder larger than this is not looked through for Rock Ridge names


def _rock_ridge_names(fh, vd: bytes) -> bool:
    """Whether an entry of the primary tree's root folder has a Rock Ridge name (NM, or a CE that can lead to one). True
    also where that cannot be told: nothing in it, a damaged record, or a folder too large to look through."""
    size = int.from_bytes(vd[156 + 10:156 + 14], "little")
    fh.seek(int.from_bytes(vd[156 + 2:156 + 6], "little") * SECTOR)
    data = fh.read(size) if size <= MAX_ROOT_LOOKED else b""
    if len(data) < size:
        return True
    at, seen = 0, False
    while at < size:
        length = data[at]
        if not length:                      # a record does not cross a sector: the rest of this one is empty
            at += SECTOR - at % SECTOR
            continue
        record = data[at:at + length]
        name = record[32] if 33 < length == len(record) else 0      # (a damaged one can go on past the folder's end)
        if not name or 33 + name > length:
            return True
        if record[33:33 + name] not in (b"\0", b"\1"):         # not "." or ".."
            seen = True
            if re.search(rb"(?s)(NM|CE).\x01", record[33 + name:]):
                return True
        at += length
    return not seen


def trees(fh) -> list[str]:
    """The directory trees an image carries, best first, from its descriptors and its root folder only. Joliet comes before a
    Rock Ridge tree that has the mark but no names, as macOS's `hdiutil makehybrid` writes it: that one has only the ISO 9660
    names, "RSUM.DOC" for a file whose Joliet name is "résumé.doc"."""
    from .unread import soft

    fh = soft(fh)
    kinds = recognize(fh)
    if not kinds:
        return []
    found = {"udf"} if "udf" in kinds else set()
    primary = b""
    for sector in range(16, 64):
        fh.seek(sector * SECTOR)
        vd = fh.read(SECTOR)
        if len(vd) < SECTOR and fh.missed(sector * SECTOR, SECTOR):
            continue
        if len(vd) < SECTOR:
            break
        if vd[1:6] != b"CD001":
            if sector > 20 or found - {"udf"}:
                break
            continue                    # one damaged descriptor hides none after it
        if vd[0] == 1:  # primary: ISO 9660, and Rock Ridge if the root's "." record carries SUSP "SP"
            found.add("iso9660")
            root_extent = int.from_bytes(vd[156 + 2:156 + 6], "little")
            fh.seek(root_extent * SECTOR)
            first = fh.read(256)
            if first and first[0] >= 34:
                system_use = first[34:first[0]]
                if b"SP\x07\x01\xbe\xef" in system_use:
                    found.add("rockridge")
                    primary = vd
        elif vd[0] == 2 and vd[88:91] in (b"%/@", b"%/C", b"%/E"):  # supplementary with Joliet escapes
            found.add("joliet")
        elif vd[0] == 255:
            break
    order = [t for t in TREES if t in found]
    if {"rockridge", "joliet"} <= found and not _rock_ridge_names(fh, primary):
        order.remove("rockridge")
        order.insert(order.index("joliet") + 1, "rockridge")
    return order


@dataclass
class Entry:
    path: str
    name: str
    kind: str                     # file | dir | symlink
    size: int
    runs: list = field(default_factory=list)   # (byte offset in the volume, length)
    btime: int | None = None      # ns since 1970
    mtime: int | None = None
    ctime: int | None = None
    atime: int | None = None
    link: str | None = None
    attributes: int | None = None  # ISO 9660 file flags, or UDF file characteristics
    ref: int = 0                   # position in the walk (a stable key while the image is unchanged)
    embedded: bytes | None = None  # UDF data held in the file entry
    unix: tuple | None = None      # Rock Ridge's POSIX (mode, owner's ID, group's ID)


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _ns(dt: datetime | None) -> int | None:
    """Exact: dt.timestamp() * 1e9 goes through a float, and gave 44,747 of 100,000 UDF times with microseconds 1 µs
    early (1988-04-15T06:47:17.596853 came out .596852992)."""
    if dt is None:
        return None
    delta = dt - _EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000


def _long_time(date) -> int | None:
    """An ISO 9660 volume descriptor's date, which a TF entry can hold too: to the hundredth of a second."""
    try:
        if not date.year:
            return None
        hundredths = date.hundredthsofsecond if date.hundredthsofsecond < 100 else 0       # MagicISO writes no digits
        return _ns(datetime(date.year, date.month, date.dayofmonth, date.hour, date.minute, date.second,
                            hundredths * 10_000, tzinfo=timezone(timedelta(minutes=15 * date.gmtoffset))))
    except Exception:
        return None


def _dr_time(date) -> int | None:
    """ISO 9660 directory record date: years since 1900, ..., GMT offset in 15-minute units."""
    try:
        if not date.month:
            return None
        offset = date.gmtoffset - 256 if date.gmtoffset > 127 else date.gmtoffset
        return _ns(datetime(1900 + date.years_since_1900, date.month, date.day_of_month, date.hour, date.minute,
                            date.second, tzinfo=timezone(timedelta(minutes=15 * offset))))
    except Exception:
        return None


def _udf_time(ts) -> int | None:
    """UDF timestamp (ECMA-167 1/7.3): local time with a signed offset in minutes (-2047: unspecified)."""
    try:
        if not ts.year:
            return None
        tz = ts.tz
        tz = tz - 4096 if tz > 2047 else tz
        offset = timezone.utc if tz == -2047 else timezone(timedelta(minutes=tz))
        micro = ts.centiseconds * 10000 + ts.hundreds_microseconds * 100 + ts.microseconds
        return _ns(datetime(ts.year, ts.month, ts.day, ts.hour, ts.minute, ts.second, min(micro, 999999), tzinfo=offset))
    except Exception:
        return None


def _is_plain(record) -> bool:
    """Whether pycdlib's record is a file's, and neither a folder's nor one that stands for a moved folder (Rock Ridge CL)."""
    try:
        return not record.is_dir() and not (record.rock_ridge is not None and record.rock_ridge.child_link_record_exists())
    except Exception:
        return False


def _iso_name(raw: bytes, encoding: str) -> str:
    """A directory record identifier without its ";1" version (other versions are kept: "A;2")."""
    if encoding == "utf-16-be":
        whole = len(raw) & ~1           # a damaged record can end a name inside a letter: that byte is shown as one
        name = escape_lone_surrogates(raw[:whole].decode("utf-16-be", "surrogatepass")) + "".join(f"\\x{b:02x}" for b in raw[whole:])
    else:
        name = raw.decode(encoding)
    base, sep, version = name.rpartition(";")
    if sep and version.isdigit():
        name = base if version == "1" else name
        if name.endswith(".") and len(name) > 1:  # "README.;1": an empty extension
            name = name[:-1]
    return name


def _bytes_name(raw: bytes) -> str:
    """Rock Ridge names are bytes (normally UTF-8); others are kept visible as \\xNN, as for ext."""
    name = raw.decode("utf-8", "surrogateescape")
    if any("\udc80" <= c <= "\udcff" for c in name):
        name = name.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")
    return name


def _any_version(module) -> None:
    """Have pycdlib open a disc whatever follows a ";" in its names. For its writer it works out each name's
    interchange level, and a version that is no number ended the whole disc there with a ValueError: macOS's
    `hdiutil makehybrid` writes a file "7;é b.gz" as "7;D5BB...". The level is used for nothing cdexp reads."""
    level = getattr(module, "_interchange_level_from_filename", None)
    if level is None or getattr(level, "any_version", False):
        return

    def tolerant(fullname):
        try:
            return level(fullname)
        except ValueError:
            return 4                    # no restriction on names

    tolerant.any_version = True
    module._interchange_level_from_filename = tolerant


def _reader(base):
    """pycdlib's reader, giving each file the size its directory record states. Its own shortens the files that run past
    the end of the image: in a copy cut short, a file was listed with the bytes left as its whole size, hashed with
    nothing said, and those after it had negative sizes."""
    class Reader(base):
        def _link_file_record(self, new_record, is_symlink, data_length, extent_to_inode, vd, iso_file_length, lastbyte):
            super()._link_file_record(new_record, is_symlink, data_length, extent_to_inode, vd, 1 << 62, lastbyte)
            return lastbyte     # (for its writer: where the last file ends)

    return Reader()


class OpticalFS:
    """One directory tree of an ISO 9660 / UDF image."""

    plain_names = "latin-1"     # the codec of names in neither Joliet nor Rock Ridge: none is recorded
    walk = None             # isowalk.IsoWalk, for a disc that pycdlib refuses

    def __init__(self, fh, tree: str | None = None):
        try:
            import pycdlib
        except ImportError:
            raise OpticalError("reading ISO and UDF images needs pycdlib (pip install pycdlib)") from None
        _any_version(pycdlib.pycdlib)
        self.fh = fh
        self.iso = _reader(pycdlib.PyCdlib)
        try:   # every directory in two parallel batches, before pycdlib reads them one by one (planners.py)
            from .planners import iso_directories

            iso_directories(fh)
        except Exception:
            pass
        fh.seek(0)
        try:
            self.iso.open_fp(fh)
        except Exception as exc:
            if unanswered(exc) is not None:
                raise OpticalError(f"not a readable ISO 9660/UDF image: {exc}") from None
            self._tolerant(tree, exc)
            return
        self.block = self.iso.logical_block_size
        self.trees = [t for t in TREES if self._has(t)]
        if not self.trees:
            raise OpticalError("no directory tree found")
        self.tree = tree if tree in self.trees else self.trees[0]
        self._entries: list[Entry] | None = None
        self.rr_names = 0  # Rock Ridge names found (some images carry only the marker)
        self.problems: list[str] = bounded.Notes()
        self.unreadable: dict[str, str] = {}    # folders read in part, or not, and why
        self._relocated: list = []      # (record, path, name, times) of RE directories, listed only if no CL leads there
        self._followed: set = set()     # extents of the relocated directories CL entries led to
        self.label = self._label()

    def read_names_as(self, encoding: str) -> None:
        """Read the names that say no character set in this one (nameencoding.apply)."""
        from .nameencoding import tolerant

        self.plain_names, self._entries = tolerant(encoding), None
        if self.walk is None:
            self.label = self._label()
        else:
            self.walk.plain_names = self.plain_names
            self.label = self.walk.label

    def _tolerant(self, tree: str | None, refused: Exception) -> None:
        """Read by isowalk.py, where pycdlib refused the disc for `refused`."""
        from .isowalk import IsoWalk

        self.trees = [t for t in trees(self.fh) if t != "udf"]
        self.tree = tree if tree in self.trees else self.trees[0] if self.trees else ""
        why = " ".join(str(refused).split())[:200] or type(refused).__name__
        try:
            if not self.tree:
                raise ValueError("no directory tree found")
            self.walk = IsoWalk(self.fh, self.tree)
        except ValueError as exc:
            raise OpticalError(f"not a readable ISO 9660/UDF image: {why}; nor by its folders: {exc}") from None
        self.block, self.label = self.walk.block, self.walk.label
        self._entries, self.rr_names, self.unreadable = None, 0, self.walk.unreadable
        self.problems = bounded.Notes()
        self.problems += [f"this disc is damaged, or was changed after it was written ({why}). Its folders were read one by one, "
                         f"passing over what is damaged"
                         + ("; what is missing from this tree can be in another of the disc's trees, each a volume of its own"
                            if len(self.trees) > 1 else "")]

    def _has(self, tree: str) -> bool:
        iso = self.iso
        return {"udf": iso.has_udf, "rockridge": iso.has_rock_ridge, "joliet": iso.has_joliet,
                "iso9660": lambda: iso.pvd is not None}[tree]()

    def _label(self) -> str:
        try:
            if self.tree == "joliet":
                return _iso_name(self.iso.joliet_vd.volume_identifier.rstrip(b"\x00 "), "utf-16-be").strip()
            return self.iso.pvd.volume_identifier.decode(self.plain_names).strip("\x00 ")
        except Exception:
            return ""

    def describe(self) -> str:
        others = [TREE_NAMES[t] for t in self.trees if t != self.tree]
        bare = self.tree == "rockridge" and self._entries is not None and not self.rr_names
        return (f"{TREE_NAMES[self.tree]} tree" + (" (no Rock Ridge names: the ISO 9660 names)" if bare else "") + (f" (also: {', '.join(others)})" if others else "")
                + (f", label {self.label!r}" if self.label else ""))

    # -- the walk -------------------------------------------------------------------------------

    def entries(self) -> list[Entry]:
        if self._entries is None:
            out: list[Entry] = []
            if self.walk is not None:
                out = self.walk.entries()
                self.rr_names = self.walk.rr_names
                self.problems += self.walk.problems
            elif self.tree == "udf":
                self._walk_udf(self.iso.udf_root, "/", out, set())
            else:
                root = (self.iso.joliet_vd if self.tree == "joliet" else self.iso.pvd).root_directory_record()
                seen: set = set()
                self._walk_iso(root, "/", out, seen)
                # A directory marked relocated (RE) that no CL entry led to is listed where it is, not hidden (the
                # commit security review: a crafted image could hide a directory by marking it RE)
                for record, path, name, times in self._relocated:
                    if record.extent_location() in self._followed:
                        continue
                    self.problems.append(f"{path}: a directory marked relocated (Rock Ridge RE) that no CL entry "
                                         f"leads to: listed where it is")
                    out.append(Entry(path, name, "dir", 0, attributes=record.file_flags, **times))
                    self._walk_iso(record, path, out, seen)
                out = self._looked_again(out)
            end = self.fh.seek(0, io.SEEK_END)
            beyond = 0
            for i, entry in enumerate(out):
                entry.ref = i + 1
                beyond += any(at is not None and at + n > end for at, n in entry.runs or () if n)
            if beyond:
                self.problems.always(f"{beyond} file(s) run past the end of the image ({end} bytes): the image is cut "
                                     f"short, or their records are damaged; those cannot be read whole")
            self._entries = out
        return self._entries

    def _looked_again(self, out: list) -> list:
        """What pycdlib lists, with what it passes over in silence: it takes a record whose length is damaged for the end of the
        folder's names, and those after it are not listed; and it joins files of one name into one. Neither is said by it.
        Rock Ridge's times, mode and owner are taken from here alone: pycdlib passes over those of discs made by macOS, and
        takes the times of access and modification for each other."""
        from .isowalk import IsoWalk

        try:
            walk = IsoWalk(self.fh, self.tree)
            walk.plain_names = self.plain_names
        except ValueError as exc:
            self.problems.always(f"the folders of this tree could not be read a second time, one by one: {exc}. What is listed can "
                                 f"be incomplete")
            return out
        def key(e):         # what it leads to, and not its path alone: two records of a crafted disc can have one name
            return e.path, e.kind == "dir", e.size, tuple(e.runs)

        found, left, missed = walk.entries(), collections.Counter(map(key, out)), []
        listed = collections.defaultdict(collections.deque)
        for e in out:
            listed[key(e)].append(e)
        for e in found:
            if left[key(e)] > 0:
                left[key(e)] -= 1
                same = listed[key(e)].popleft()
                same.btime, same.mtime, same.ctime, same.atime, same.unix = e.btime, e.mtime, e.ctime, e.atime, e.unix
            else:
                missed.append(e)
        self.unreadable = walk.unreadable
        if missed:
            self.problems.always(f"{len(missed)} entr{'y' if len(missed) == 1 else 'ies'} of this tree are behind damage, or of a name or place that another has, and were "
                                 f"found by reading its folders one by one, the first {missed[0].path}: this disc is damaged, or was "
                                 f"changed after it was written")
            self.problems += walk.problems
            # pycdlib joins files of one name into one, and gives two that start at one place the first one's size: such an
            # entry of its list is in `found` as it is on the disc (of the same size: both take the little-endian one). One
            # that leads anywhere else is kept
            starts = collections.defaultdict(set, {path: set(at) for path, at in walk.promoted.items()})
            for e in found:
                starts[e.path].update(at for at, _ in e.runs)
            for e in out:
                if left[key(e)] > 0:
                    left[key(e)] -= 1
                    if not e.runs or not {at for at, _ in e.runs} <= starts[e.path]:
                        found.append(e)
            return found
        self.problems += [f"{path}: {why}" for path, why in list(walk.unreadable.items())[:MAX_FOLDERS_SAID]]
        return out

    def _walk_iso(self, directory, path: str, out: list, seen: set) -> None:
        if id(directory) in seen:
            return
        seen.add(id(directory))
        encoding = "utf-16-be" if self.tree == "joliet" else self.plain_names
        records = [r for r in directory.children if r is not None and not (r.is_dot() or r.is_dotdot())]
        i = 0
        while i < len(records):
            record = records[i]
            # A multi-extent file: records with the same identifier, all but the last flagged.
            pieces = [record]
            while pieces[-1].file_flags & 0x80 and i + 1 < len(records) and \
                    records[i + 1].file_identifier() == record.file_identifier() and \
                    _is_plain(record) and _is_plain(records[i + 1]):
                i += 1
                pieces.append(records[i])
            i += 1
            name = None
            link = None
            moved = None            # a deep directory Rock Ridge relocated: where it is (its CL entry's target)
            relocated = False
            if self.tree == "rockridge" and record.rock_ridge is not None:
                try:
                    relocated = record.is_dir() and record.rock_ridge.relocated_record()
                    name = _bytes_name(record.rock_ridge.name())
                    self.rr_names += bool(name)
                    if record.rock_ridge.is_symlink():
                        link = _bytes_name(record.rock_ridge.symlink_path())
                    if record.rock_ridge.child_link_record_exists() and not record.is_dir():
                        moved = record.rock_ridge.cl_to_moved_dr
                except Exception:
                    name = None
            if not name:
                name = _iso_name(record.file_identifier(), encoding)
            name, odd = entry_name(name)  # a '/' in a name, or one of dots, must not place it in another directory
            child_path = f"{path}{name}" if path == "/" else f"{path}/{name}"
            if odd:
                self.problems.append(f"{child_path}: {odd}")
            times = {"mtime": _dr_time(record.date)}
            if relocated:           # RE: listed at its real place, where a CL entry leads (or, if none does, here)
                self._relocated.append((record, child_path, name, times))
                continue
            if moved is not None:   # ISO 9660 nests at most 8 deep: mkisofs moves deeper directories to rr_moved
                # Followed only to a directory marked relocated (RE), once (the commit security review)
                try:
                    target_ok = moved.is_dir() and moved.rock_ridge is not None and moved.rock_ridge.relocated_record()
                except Exception:
                    target_ok = False
                if target_ok and moved.extent_location() not in self._followed:
                    self._followed.add(moved.extent_location())
                    out.append(Entry(child_path, name, "dir", 0, attributes=moved.file_flags,
                                     mtime=_dr_time(moved.date)))
                    self._walk_iso(moved, child_path, out, seen)
                    continue
                self.problems.append(f"{child_path}: a Rock Ridge CL entry whose target is not a relocated directory, "
                                     f"or one another CL entry leads to already: listed as it is")
            if record.is_dir():
                out.append(Entry(child_path, name, "dir", 0, attributes=record.file_flags, **times))
                self._walk_iso(record, child_path, out, seen)
                continue
            runs = [(p.extent_location() * self.block, p.get_data_length()) for p in pieces]
            out.append(Entry(child_path, name, "symlink" if link else "file", sum(n for _, n in runs), runs, link=link,
                             attributes=record.file_flags, **times))

    def _walk_udf(self, file_entry, path: str, out: list, seen: set) -> None:
        if file_entry is None or id(file_entry) in seen:
            return
        seen.add(id(file_entry))
        for fid in list(file_entry.fi_descs.values()):
            if fid.is_parent() or fid.file_entry is None:
                continue
            raw = fid.fi
            if fid.encoding.replace("_", "-") == "utf-16-be":
                name = escape_lone_surrogates(raw.decode("utf-16-be", "surrogatepass"))
            else:
                name = raw.decode("latin-1")
            name, odd = entry_name(name)
            fe = fid.file_entry
            child_path = f"{path}{name}" if path == "/" else f"{path}/{name}"
            if odd:
                self.problems.append(f"{child_path}: {odd}")
            times = dict(mtime=_udf_time(fe.mod_time), atime=_udf_time(fe.access_time), ctime=_udf_time(fe.attr_time))
            if fid.is_dir():
                out.append(Entry(child_path, name, "dir", 0, attributes=fid.file_characteristics, **times))
                self._walk_udf(fe, child_path, out, seen)
                continue
            entry = Entry(child_path, name, "file", fe.info_len, attributes=fid.file_characteristics, **times)
            entry.runs, entry.embedded = self._udf_runs(fe)
            out.append(entry)

    def _udf_runs(self, fe):
        kind = fe.icb_tag.flags & 7  # 0 short, 1 long, 2 extended allocation descriptors, 3 embedded
        if kind == 3:
            data = getattr(fe, "inline_data", None) or b""
            return [], bytes(data)
        start = self.iso.udf_main_descs.partitions[0].part_start_location
        runs, remaining = [], fe.info_len
        for ad in fe.alloc_descs:
            length = ad.extent_length & 0x3FFFFFFF
            if (ad.extent_length >> 30) == 3:  # the next extent of allocation descriptors: not followed here
                raise OpticalError("UDF allocation descriptor continuation is not supported yet")
            take = min(length, remaining)
            runs.append(((start + ad.log_block_num) * self.block, take))
            remaining -= take
            if remaining <= 0:
                break
        return runs, None

    def entry(self, ref: int) -> Entry:
        entries = self.entries()
        if not 1 <= ref <= len(entries):
            raise OpticalError(f"no entry {ref}")
        return entries[ref - 1]

    def open(self, entry: Entry):
        if entry.embedded is not None:
            return io.BytesIO(entry.embedded[: entry.size])
        return RunStream(self.fh, entry.runs, entry.size)


class RunStream(io.RawIOBase):
    """A file made of (offset, length) runs of the volume, read on demand."""

    def __init__(self, fh, runs, size: int):
        self.fh, self.runs, self.size, self.pos = fh, runs, size, 0
        self.run_list = runs

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def readinto(self, buffer):
        """Runs with offset None are unrecorded or sparse (UDF): zeros."""
        want = min(len(buffer), max(0, self.size - self.pos))
        done = 0
        position = 0
        for offset, length in self.runs:
            if done >= want:
                break
            start = self.pos + done
            if start < position + length:
                inside = start - position
                n = min(want - done, length - inside)
                if offset is None:
                    chunk = bytes(n)
                else:
                    self.fh.seek(offset + inside)
                    chunk = self.fh.read(n)
                buffer[done:done + len(chunk)] = chunk
                done += len(chunk)
                if len(chunk) < n:
                    break
            position += length
        self.pos += done
        return done
