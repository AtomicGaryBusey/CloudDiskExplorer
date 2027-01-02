"""A tolerant reader of ISO 9660, Joliet and Rock Ridge directories, for a disc that pycdlib refuses.

pycdlib checks a disc as its writer needs it, and one bad field ends the whole: a single byte of one directory record, a folder
that leads back to one above it, or no terminator after the volume descriptors, and no file of the disc was listed. That is
what a scratched disc looks like, and what somebody who wants a disc not to be read can make of it with one byte. Here only
the damaged record is passed over: the next one that can be nothing else is looked for in the same sector, and each such place
is said (`problems`), with the folder it is in (`unreadable`). optical.OpticalFS turns to it only where pycdlib fails.

A number is on the disc twice, in each byte order. Where the two places of a file or folder differ, the one that leads to a
folder that names itself, or that lies on the disc, is taken, the little-endian one first (as Linux and Windows read it); of
two sizes of a file, always the little-endian one. Both numbers are said.
"""

from __future__ import annotations

import collections
import io
import re
import struct
import types
from dataclasses import dataclass, field

from . import bounded
from .names import entry_name
from .unread import soft

SECTOR = 2048
MAX_DIRECTORY = 64 << 20        # bytes of one folder that are read: about a million names
MAX_READ = 1 << 30              # and of all folders, with the Rock Ridge fields kept outside them
MAX_TABLE = 16 << 20            # and of the list of all folders (the path table)
MAX_TRIED = 1000                # folders of that list tried for one that is there, where the root folder is not
MAX_PROBLEMS = 200
MAX_TARGET = 4096               # bytes of a link's target (Linux's PATH_MAX)
MAX_CONTINUED = 32              # areas one record's Rock Ridge fields go on in
IN_PART = "in part: "           # (index.IN_PART: a folder read, but not whole)


@dataclass
class Record:
    extent: tuple[int, int]     # little-endian, big-endian
    size: tuple[int, int]
    date: types.SimpleNamespace
    flags: int
    name: bytes
    use: bytes                  # the system use area: Rock Ridge's fields
    facts: dict = field(default_factory=dict)       # the times, and the mode and owner, that those hold (`_posix`)

    @property
    def is_dir(self) -> bool:
        return bool(self.flags & 2)


def parse(data: bytes, at: int, strict: bool = False) -> tuple[Record, int] | None:
    """The directory record at `at` of a sector, and its length; None where there is none. Of its three numbers that are
    written in both byte orders one may differ: with `strict` (after damage, where a record is looked for) none."""
    length = data[at]
    if length < 34 or at + length > len(data):
        return None
    raw = data[at:at + length]
    size = raw[32]
    if not size or 33 + size > length or strict and (length % 2 or raw[19] > 12):
        return None
    extent, held = (tuple(struct.unpack_from(order + "I", raw, place)[0] for order, place in (("<", n), (">", n + 4)))
                    for n in (2, 10))
    volume = struct.unpack_from("<H", raw, 28) == struct.unpack_from(">H", raw, 30)
    agree = (extent[0] == extent[1]) + (held[0] == held[1]) + volume
    if agree < (3 if strict else 2):
        return None
    return Record(extent, held, _short_date(raw[18:25]), raw[25], raw[33:33 + size], raw[33 + size + (size % 2 == 0):]), length


def _times(data: bytes) -> dict:
    """The times of a Rock Ridge TF field: its flags name them, in this order, and say whether they are text."""
    from .optical import _dr_time, _long_time

    out, at, size = {}, 1, 17 if data[0] & 0x80 else 7
    for bit, name in enumerate(("btime", "mtime", "atime", "ctime")):
        if data[0] & 1 << bit:
            raw = data[at:at + size]
            at += size
            if len(raw) < size:
                break
            when = _dr_time(_short_date(raw)) if size == 7 else _long_time(_long_date(raw))
            if when is not None:
                out[name] = when
    return out


def _short_date(raw: bytes) -> types.SimpleNamespace:
    return types.SimpleNamespace(years_since_1900=raw[0], month=raw[1], day_of_month=raw[2], hour=raw[3], minute=raw[4],
                                 second=raw[5], gmtoffset=raw[6])


def _long_date(raw: bytes) -> types.SimpleNamespace:
    def number(start: int, end: int) -> int:
        return int(raw[start:end]) if raw[start:end].isdigit() else 0

    return types.SimpleNamespace(year=number(0, 4), month=number(4, 6), dayofmonth=number(6, 8), hour=number(8, 10),
                                 minute=number(10, 12), second=number(12, 14), hundredthsofsecond=number(14, 16),
                                 gmtoffset=raw[16] - 256 if raw[16] > 127 else raw[16])


class IsoWalk:
    """One directory tree of a disc: `entries()` as optical.OpticalFS gives them, with `problems` and `unreadable`."""

    plain_names = "latin-1"             # the codec of names in neither Joliet nor Rock Ridge (OpticalFS.read_names_as)

    def __init__(self, fh, tree: str):
        self.fh, self.tree = soft(fh), tree
        self.end = self.fh.seek(0, io.SEEK_END)
        self.problems = bounded.Notes(MAX_PROBLEMS)
        self.unreadable: dict[str, str] = {}
        self.rr_names = 0
        self.promoted: dict[str, set[int]] = {}         # folders whose record is marked as a file's: where they start
        self._blocks, self._paths = bounded.Blocks(), bounded.Paths(longest=32767 + 4 * MAX_TARGET)
        self._left = MAX_READ
        self._cut = False                       # whether fields were left out for want of room
        self._walked: dict[int, tuple] = {}     # the folders gone into, by their block: (block, path, the one above)
        self._skip = 0                          # bytes before Rock Ridge's fields in each record (SP)
        self.descriptor = self._descriptor()
        block, = struct.unpack_from("<H", self.descriptor, 128)
        self.block = block if block in (512, 1024, 2048) else SECTOR
        found = parse(self.descriptor[:190], 156)
        if found is None:
            raise ValueError("the record of its root folder is damaged")
        self.root = found[0]
        at = self._folder(self.root, "/")
        first = self._itself(at)
        self._table = self._path_table()
        self._folders = {block for block, _, _ in self._table}
        if first is None and not self._sector(self._read(at * self.block, SECTOR), 0, True, bounded.Capped(0)) and \
                not any(self._itself(block) for block, _, _ in self._table[1:MAX_TRIED]):
            raise ValueError("its root folder is not where its volume descriptor says")
        if first is not None and tree == "rockridge" and (mark := re.search(rb"(?s)SP\x07\x01\xbe\xef(.)", first.use)):
            self._skip = mark[1][0]

    def _descriptor(self) -> bytes:
        for sector in range(16, 64):
            data = self._read(sector * SECTOR, SECTOR)
            if len(data) == SECTOR and data[1:6] == b"CD001" and (
                    data[0] == 2 and data[88:91] in (b"%/@", b"%/C", b"%/E") if self.tree == "joliet" else data[0] == 1):
                return data
        raise ValueError("its volume descriptor cannot be read")

    def _read(self, at: int, length: int) -> bytes:
        self.fh.seek(at)
        return self.fh.read(length)

    @property
    def label(self) -> str:
        return self.descriptor[40:72].decode("utf-16-be" if self.tree == "joliet" else self.plain_names, "replace").strip("\0 ")

    # -- where a record leads ---------------------------------------------------------------------

    def _itself(self, extent: int) -> Record | None:
        """The "." record of the folder at `extent`: the first there, and it names that place."""
        found = parse(self._read(extent * self.block, SECTOR).ljust(1, b"\0"), 0)
        return found[0] if found and found[0].name == b"\0" and extent in found[0].extent else None

    def _folder(self, record: Record, path: str) -> int:
        first, second = record.extent
        if first == second:
            return first
        taken = next((n for n in record.extent if self._itself(n) is not None), first)
        self.problems.append(f"{path}: its record gives two places for the folder, blocks {first} and {second}: {taken} was read")
        return taken

    def _file(self, record: Record, path: str) -> tuple[int, int]:
        def one(pair, what, fits) -> int:
            if pair[0] == pair[1]:
                return pair[0]
            taken = next((n for n in pair if fits(n)), pair[0])
            self.problems.append(f"{path}: its record gives two {what}, {pair[0]} and {pair[1]}: {taken} was taken, so what is "
                                 f"read as the file may not be it")
            return taken
        # Of two sizes always the one Linux, Windows and pycdlib take: a crafted 0 beside one too large hides no contents
        size = one(record.size, "sizes", lambda n: True)
        return one(record.extent, "places (blocks)", lambda n: n * self.block + size <= self.end) * self.block, size

    def _path_table(self) -> list[tuple[int, int, bytes]]:
        """(block, the number of the folder above, name) of every folder, from the disc's second list of them."""
        size, = struct.unpack_from("<I", self.descriptor, 132)
        place, = struct.unpack_from("<I", self.descriptor, 140)
        data, at, out = self._read(place * self.block, min(size, MAX_TABLE)), 0, []
        while at + 8 <= len(data) and data[at]:
            length = data[at]
            out.append((*struct.unpack_from("<IH", data, at + 2), data[at + 8:at + 8 + length]))
            at += 8 + length + length % 2
        return out

    # -- the records of one folder ----------------------------------------------------------------

    def _records(self, record: Record, extent: int, path: str) -> list[Record]:
        """The records of the folder at `extent`, those that can be read."""
        lost = bounded.Capped(3)
        itself = self._itself(extent)
        if itself is None:
            lost.add("it does not begin with a record of its own")
        held = (itself or record).size
        size = held[0] if held[0] == held[1] else next((n for n in held if n in record.size and n), held[0])
        if itself is not None and not set(itself.size) & set(record.size):
            lost.add(f"it gives its size as {itself.size[0]} bytes, and the folder above as {record.size[0]}")
        start, stop = extent * self.block, extent * self.block + min(size, MAX_DIRECTORY)
        if size > MAX_DIRECTORY:
            lost.add(f"only the first {MAX_DIRECTORY} of its {size} bytes were read")
        if stop > self.end:
            lost.add(f"it goes on past the end of the image ({self.end} bytes)")
            stop = self.end
        out = []
        for at in range(start, stop, SECTOR):
            if self._blocks.spent or self._left <= 0:
                lost.add("not all of it was read, as the folders of this disc come to more than a disc has")
                break
            if not self._blocks.take(at, path):
                continue
            self._left -= SECTOR
            data = self._read(at, min(SECTOR, stop - at))
            if len(data) < min(SECTOR, stop - at):
                lost.add(f"byte {at} of the volume could not be read")
            out += self._sector(data, at, itself is None, lost)
        if lost.items:
            why = lost.said("; ")
            self.unreadable[path] = IN_PART + why
            self.problems.append(f"{path}: read in part: {why}")
        return out

    @staticmethod
    def _sector(data: bytes, base: int, strict: bool, lost) -> list[Record]:
        out, at = [], 0
        while at < len(data):
            found = parse(data, at, strict)
            if found is None:
                if not any(data[at:]) and at:       # the rest of a sector is zeros
                    break
                # From here the next that can be nothing but a record: they start on even bytes
                following = next((n for n in range(at + 2 - at % 2, len(data)) if n % 2 == 0 and parse(data, n, True)), None)
                lost.add(f"a damaged record at byte {base + at} of the volume"
                         + ("" if following is not None else ", and none after it in its sector"))
                if following is None:
                    break
                at = following
                continue
            record, length = found
            # A record with a length too large holds the next ones: nothing else in it reads as a whole record. Its fields
            # (Rock Ridge's, or none) are passed over first, so that a sound record costs no search.
            start = length - len(record.use)
            while start + 4 <= length and data[at + start:at + start + 2].isalpha() and data[at + start + 2] >= 4:
                start += data[at + start + 2]
            within = next((n for n in range(at + start + start % 2, at + length - 33, 2) if parse(data, n, True)), None)
            if within is not None:
                lost.add(f"the record at byte {base + at} of the volume has a damaged length: it was taken to end where the next begins")
                length = within - at
            out.append(record)
            at += length
        return out

    # -- Rock Ridge -------------------------------------------------------------------------------

    def _fields(self, record: Record):
        """(signature, data) of a record's Rock Ridge fields, those it goes on with elsewhere (CE) with them."""
        area = record.use[self._skip:]
        for _ in range(MAX_CONTINUED):
            at, more = 0, None
            while at + 4 <= len(area):
                kind, length = area[at:at + 2], area[at + 2]
                if length < 4 or at + length > len(area) or kind == b"ST":
                    break
                if kind == b"CE" and length >= 28:
                    more = tuple(struct.unpack_from("<I", area, at + n)[0] for n in (4, 12, 20))
                else:
                    yield kind, area[at + 4:at + length]
                at += length
            if more is None:
                return
            if self._left <= 0:
                if not self._cut:
                    self.problems.always("not all Rock Ridge fields were read, as those of this disc come to more than a disc has: "
                                         "names and link targets can be cut")
                self._cut = True
                return
            area = self._read(more[0] * self.block + more[1], min(more[2], SECTOR))
            self._left -= max(256, len(area))

    def _posix(self, record: Record) -> tuple[bytes, bytes, int | None, bool]:
        """A record's Rock Ridge name, link target, the block of the folder it stands for (CL), and whether it is a folder
        that was moved from its place (RE)."""
        name, parts, joined, child, moved, linked = b"", [], False, None, False, False
        for kind, data in self._fields(record):
            if kind == b"NM" and data and not data[0] & 6:
                name += data[1:]
            elif kind == b"SL" and data:
                linked, at = True, 1
                while at + 2 <= len(data):
                    flags, length = data[at], data[at + 1]
                    part = b".." if flags & 4 else b"." if flags & 2 else b"" if flags & 8 else data[at + 2:at + 2 + length]
                    if joined and parts:
                        parts[-1] += part
                    else:
                        parts.append(part)
                    joined = bool(flags & 1)
                    at += 2 + length
            elif kind == b"CL" and len(data) >= 4:
                child, = struct.unpack_from("<I", data)
            elif kind == b"RE":
                moved = True
            elif kind == b"PX" and len(data) >= 32:         # each number in both byte orders; the second is the links'
                record.facts["unix"] = tuple(struct.unpack_from("<I", data, at)[0] for at in (0, 16, 24))    # of two, the last, as Linux
            elif kind == b"TF" and data:
                record.facts.update(_times(data))
        return name, (b"/".join(parts) or b"/") if linked else b"", child, moved

    def _is_folder(self, record: Record) -> bool:
        """Whether it leads to a folder: marked so, or one by the path table and by what is there."""
        return record.is_dir or record.extent[0] in self._folders and any(record.size) and self._itself(record.extent[0]) is not None

    def _is_plain(self, record: Record) -> bool:
        """Whether it is a file's, and neither a folder's nor one that stands for a moved folder (CL)."""
        return not self._is_folder(record) and (self.tree != "rockridge" or self._posix(record)[2] is None)

    # -- the walk ---------------------------------------------------------------------------------

    def entries(self) -> list:
        out: list = []
        moved: dict[int, tuple] = {}            # folders marked as moved (RE), by their block
        stands: collections.deque = collections.deque()         # the entries that stand for one of them (CL)
        self._walk(self.root, "/", None, out, moved, stands)
        self._settle(out, moved, stands)
        self._from_table(out, moved, stands)
        while stands or moved:          # a folder gone into can hold more of both: until none of either is left
            self._settle(out, moved, stands)
            if not moved:
                break
            # one that nothing leads to is listed where it is, not hidden
            target, path, name, above = moved.pop(next(iter(moved)))
            self.problems.append(f"{path}: a directory marked relocated (Rock Ridge RE) that no CL entry leads to: listed where it is")
            out.append(self._entry(target, path, name, "dir"))
            self._walk(target, path, above, out, moved, stands)
        for note in [*self._blocks.notes(), *self._paths.notes()]:
            self.problems.always(note)
        return out

    def _settle(self, out: list, moved: dict, stands: collections.deque) -> None:
        """List each entry that stands for a moved folder (CL) as that folder, or as it is where it leads to none."""
        while stands:
            record, path, name, above, block = stands.popleft()
            if block in moved:
                target = moved.pop(block)[0]
                out.append(self._entry(target, path, name, "dir"))
                self._walk(target, path, above, out, moved, stands)
            else:
                self.problems.append(f"{path}: a Rock Ridge CL entry whose target is not a relocated directory, or one another CL "
                                     f"entry leads to already: listed as it is")
                out.append(self._entry(record, path, name, "file", [self._file(record, path)]))

    def _from_table(self, out: list, moved: dict, stands) -> None:
        """The folders that only the path table still names: the record that led to each is damaged."""
        from .optical import _iso_name

        for number, (block, above, name) in enumerate(self._table):
            if block in self._walked or block in moved or not number or not 0 < above <= len(self._table):
                continue
            itself, over = self._itself(block), self._walked.get(self._table[above - 1][0])
            if itself is None or over is None:
                continue
            shown, odd = entry_name(_iso_name(name, "utf-16-be" if self.tree == "joliet" else self.plain_names))
            path = f"{over[1]}{shown}" if over[1] == "/" else f"{over[1]}/{shown}"
            if self._paths.take(path):
                if odd:
                    self.problems.append(f"{path}: {odd}")
                if self.tree == "rockridge":
                    self._posix(itself)         # a folder's own record (".") has its times and owner too
                self.problems.append(f"{path}: only the disc's path table names this folder: its record in the folder above is damaged")
                out.append(self._entry(itself, path, shown, "dir"))
                self._walk(itself, path, over, out, moved, stands)

    @staticmethod
    def _entry(record: Record, path: str, name: str, kind: str, runs=(), link=None):
        from .optical import Entry, _dr_time

        return Entry(path, name, kind, sum(n for _, n in runs), list(runs), link=link, attributes=record.flags,
                     **{"mtime": _dr_time(record.date), **record.facts})

    def _walk(self, folder: Record, path: str, above, out: list, moved: dict, stands: collections.deque) -> None:
        from .optical import _bytes_name, _iso_name

        encoding = "utf-16-be" if self.tree == "joliet" else self.plain_names
        stack = [(folder, path, above)]         # above: (block, path, the one above it), for a folder that leads back
        while stack:
            folder, path, above = stack.pop()
            extent = self._folder(folder, path)
            over = above
            while over is not None and over[0] != extent:
                over = over[2]
            if over is not None:
                self.unreadable[path] = f"it leads back to {over[1]}, a folder above it: not gone into again"
                self.problems.append(f"{path}: {self.unreadable[path]}")
                continue
            here = extent, path, above
            self._walked.setdefault(extent, here)
            records = [r for r in self._records(folder, extent, path) if r.name not in (b"\0", b"\1")]
            deeper, i = [], 0
            while i < len(records):
                record, pieces = records[i], [records[i]]
                # A file in several extents: records of one name, all but the last flagged. A folder has one extent
                while pieces[-1].flags & 0x80 and i + 1 < len(records) and records[i + 1].name == record.name and \
                        self._is_plain(record) and self._is_plain(records[i + 1]):
                    i += 1
                    pieces.append(records[i])
                i += 1
                is_dir = self._is_folder(record)
                if is_dir and not record.is_dir:
                    self.problems.append(f"{path}: the record at block {record.extent[0]} is marked as a file, and is a folder by the "
                                         f"disc's path table and its own contents: read as a folder")
                name, link, child, relocated = self._posix(record) if self.tree == "rockridge" else (b"", b"", None, False)
                self.rr_names += bool(name)
                shown, odd = entry_name(_bytes_name(name) if name else _iso_name(record.name, encoding))
                full = f"{path}{shown}" if path == "/" else f"{path}/{shown}"
                if len(link) > MAX_TARGET:
                    self.problems.append(f"{full}: its link target is over {MAX_TARGET} bytes: cut there")
                target = _bytes_name(link[:MAX_TARGET])
                if not self._paths.take(full + target):
                    continue
                if is_dir and not record.is_dir:
                    self.promoted.setdefault(full, set()).add(record.extent[0] * self.block)
                if odd:
                    self.problems.append(f"{full}: {odd}")
                if is_dir and record.flags & 0x80:
                    self.problems.append(f"{full}: a folder marked as going on in the next record, as only a file can")
                if relocated and is_dir and record.extent[0] not in moved:
                    moved[record.extent[0]] = record, full, shown, here
                elif child is not None and not is_dir:
                    stands.append((record, full, shown, here, child))
                elif is_dir:
                    out.append(self._entry(record, full, shown, "dir"))
                    deeper.append((record, full, here))
                else:
                    out.append(self._entry(record, full, shown, "symlink" if link else "file", [self._file(p, full) for p in pieces],
                                           target or None))
            stack += reversed(deeper)
