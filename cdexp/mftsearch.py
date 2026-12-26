"""The FILE records of an NTFS volume, looked for over all of it (`cdexp mft-search`): what is left of an $MFT whose place
is lost (record 0 gone from $MFT and $MFTMirr), or of an older one from before a format.

The volume is read in order, in pieces. A record is looked for at every multiple of 512 bytes: it begins with FILE, says
of itself that it is 1, 2 or 4 KiB long, and every sector of it ends in its update sequence number (mftmirror.intact). One
that a hole in the image lies in is no record. mftfast.parse_record reads it. What was found is kept in a database in a
private folder, not in memory, and removed at the end.

Which records are of one table is not written in them. What is known:

- Records that follow each other with numbers that rise as their places do are one *piece* of a table: in each,
  its place less its number times its size is the same.
- A path goes from a record to the one its name gives as its folder, by number and sequence number. That record is looked
  for in the place the record's own piece gives it. If nothing was found there, one in another piece is taken, only if
  it can be of the same table: the two pieces have no record number in common, or the other one has this very file too
  (its number, sequence number, name and creation time), as a copy of the table in a shadow copy's storage has; both were
  last changed in the time of the same format; and all copies that fit give the same name and folder. The row says that it was so.
- A folder made after the record was last changed is not its folder: a new $MFT is written over the old one's first records, and
  the records of both then lie in one piece, with numbers and sequence numbers that fit. But a program can set a file's times
  back (Windows' own setup does). The folder is taken, and the row says that it is likely, where only one format was found,
  its system files are in this piece, and a record of a file made since then lies at the row's place or behind it: a table is
  written in the order of its numbers, so no older record is left before that one.
- A file whose attributes do not fit in its record has others that continue it ($ATTRIBUTE_LIST). Names and the main data are
  taken from those that name it by number and sequence number, and that its list names, in its own piece or in another that can be
  of the same table (_join). The row says which.
- Where that finds nothing, the path stops: it begins with the number of the folder that is missing, and not with "/".

A sequence number alone proves less than it does in a live table: every format starts them at 1 again.
"""

from __future__ import annotations

import contextlib
import json
import shutil
import sqlite3
import struct
import tempfile
import time
from bisect import bisect_right
from collections import OrderedDict
from pathlib import Path

from . import damaged, mftfast, mftmirror, private, proclock
from .account import Stopped
from .allocation import COMPRESSED, ENCRYPTED, SPARSE, decode_runs
from .bounded import Capped
from .names import escape_component, escape_lone_surrogates
from .sparse import data_ranges
from .unread import SECTOR, damage, unanswered
from .winpath import remove_tree, sqlite_path

READ = 4 << 20                  # bytes read at a time
SIZES = (1024, 2048, 4096)      # of a record
NUMBERED = 0x30                 # where the update sequence array of a record that has its own number begins (Windows XP on)
BATCH = 5000                    # records written at a time
PREFIX = "cdexp-mft-"            # of a search's folder in the cache
EXTENT_BATCH = 100_000          # runs held before they are written: a record can have over a thousand
MAX_PATH = 32767                # characters, as index.MAX_PATH
MAX_DEPTH = 1000                # folders above a record
MAX_KEPT = 16 << 20             # characters of folders' paths kept in memory
MAX_COPIES = 32                 # records of one number and sequence that are looked at for one path
MAX_PARTS = 1024                # records that continue one file, of its own piece, that are looked at
MAX_PIECES = 100                # pieces of the summary: the largest
MAX_PLACES = 20                 # places named in the summary
MAX_COVERS = 3                  # records named whose runs hold a piece
MAX_FORMATS = 1000
ONE_FORMAT = 3600 * 10 ** 9     # ns: the system files of one format are not made further apart
FREE_LEFT = 1 << 30             # bytes left free where the database is
LARGEST = (1 << 63) - 1         # an SQLite integer
CROSSED, SHORT, LIKELY = 1, 2, 4        # what is to be said of a path, as bits
SAID = {CROSSED: "a folder of it was found in another piece, taken to be of the same table",
        SHORT: "a name in it is the short (8.3) one: the long one was not found",
        LIKELY: "a folder of it was made after what it holds was last changed, by their times: likely a program set those, as "
                "only one format was found"}
SYSTEM = {0: "$MFT", 1: "$MFTMirr", 2: "$LogFile", 3: "$Volume", 4: "$AttrDef", 6: "$Bitmap", 7: "$Boot", 8: "$BadClus",
          9: "$Secure", 10: "$UpCase", 11: "$Extend"}

SCHEMA = """
PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF; PRAGMA cache_size = -65536;
CREATE TABLE record (at INTEGER PRIMARY KEY, size INT, number INT, sequence INT, lsn INT, in_use INT, is_dir INT,
                     own INT, base_at INT, piece INT, name TEXT, parent INT, parent_seq INT, born INT, changed INT, more TEXT,
                     base INT, base_seq INT, split INT, tells INT, short INT);
CREATE TABLE piece (id INTEGER PRIMARY KEY, first_at INT, end INT, first INT, last INT, records INT, in_use INT,
                    base_at INT, size INT);
CREATE TABLE extent (start INT, end INT, at INT);
CREATE TABLE reach (base_at INT, size INT, number INT, PRIMARY KEY (base_at, size));
"""
INDEXES = """
CREATE INDEX by_number ON record (number, sequence);
CREATE TABLE span AS SELECT base_at, size, min(first) AS low, max(last) AS high FROM piece WHERE base_at IS NOT NULL
                     GROUP BY base_at, size;
CREATE INDEX by_base ON span (base_at, size);
CREATE TABLE copies AS SELECT number, count(*) AS n, min(lsn) AS low, max(lsn) AS high FROM record
                       WHERE number IS NOT NULL GROUP BY number HAVING n > 1;
CREATE INDEX by_copy ON copies (number);
CREATE INDEX splits ON record (at) WHERE split;
CREATE INDEX parts ON record (base, base_seq) WHERE tells;
"""


def size_of(head: bytes) -> int | None:
    """The size a record says it has, from its first 48 bytes; None when it is none of a record's, or its update sequence
    array is not one for that size."""
    if len(head) < 48:
        return None
    array, count = struct.unpack_from("<HH", head, 4)
    size, = struct.unpack_from("<I", head, 0x1C)
    if size not in SIZES or count != size // SECTOR + 1 or not 0x2A <= array <= SECTOR - 2 - 2 * count:
        return None
    return size


class Ranges:
    """Sorted, disjoint [start, end) ranges, asked about by place."""

    def __init__(self, ranges):
        self.ranges = damaged.Gaps(ranges).parts
        self.starts = [start for start, _ in self.ranges]

    def holds(self, at: int) -> bool:
        found = bisect_right(self.starts, at)
        return found > 0 and at < self.ranges[found - 1][1]


class Known:
    """What is known of the volume from elsewhere than the records found: `cluster` (bytes) and `mirror` (where $MFTMirr
    is) from its boot sector or that one's copy; and of a volume that opens, the places of its own $MFT, of its
    $LogFile and of its free clusters."""

    def __init__(self, volume):
        self.cluster = self.mirror = self.live = self.log = self.free = None
        self.mirrored, self.notes = 0, []
        geometry = self._geometry(volume)
        if geometry is not None:
            self.cluster, self.mirror = geometry.cluster, geometry.mirror
            self.mirrored = max(mftmirror.MIRROR_RECORDS, geometry.cluster // geometry.record)
        if volume.fs_type == "ntfs":
            self._opened(volume)

    @staticmethod
    def _geometry(volume):
        try:
            found = mftmirror.layout(volume.fh)
        except OSError as exc:
            if damage(exc) is None:
                raise
            found = None
        if found is None and (copy := mftmirror.backup_boot(volume.fh, volume.size)) is not None:
            found = mftmirror.layout(mftmirror.Patched(volume.fh, [(0, copy[1])]))
        return found

    def _opened(self, volume) -> None:
        from .files import valid_data_length
        from .freesearch import ntfs_free_runs

        def ranges(number: int, whole: bool):
            record = volume.fs.mft.get(number)
            stream = record.open()
            unit, at, out = stream.block_size, 0, []
            valid = None if whole else valid_data_length(record)
            end = stream.size if valid is None else min(valid, stream.size)
            for block, count in stream.runlist:
                if at >= end:
                    break
                if block is not None:
                    out.append((block * unit, block * unit + min(count * unit, end - at)))
                at += count * unit
            return Ranges(out)

        def free():
            runs, unit = ntfs_free_runs(volume, self.notes)
            return Ranges((first * unit, (first + count) * unit) for first, count in runs)

        for name, what, ask in (("live", "where this volume's own $MFT lies is not known, so its records are listed too",
                                 lambda: ranges(0, False)),
                                ("log", "where $LogFile lies is not known", lambda: ranges(2, True)),
                                ("free", "which clusters are free is not known", free)):
            try:
                setattr(self, name, ask())
            except Exception as exc:
                if unanswered(exc) is not None:
                    raise
                self.notes.append(f"{what}: {str(exc)[:200] or type(exc).__name__}")

    def place(self, at: int, size: int, number: int | None) -> str | None:
        """In what a record at `at` lies, as far as that is known."""
        if self.mirror is not None and number is not None and number < self.mirrored and at == self.mirror + number * size:
            return "$MFTMirr"
        if self.log is not None and self.log.holds(at):
            return "$LogFile"
        if self.free is not None:
            return "free clusters" if self.free.holds(at) else "clusters in use"
        return None


class Search:
    """One search: `scan` finds the records, `rows` gives them. `totals` is what the scan did."""

    def __init__(self, volume, folder: Path, log=lambda message: None, prefetch=None):
        self.volume, self.folder, self.log, self.prefetch = volume, folder, log, prefetch
        self.known = Known(volume)
        self.db = sqlite3.connect(sqlite_path(folder / "records.sqlite"))
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.totals = {"searched_to": 0, "bytes_read": 0, "bytes_not_stored": 0, "unread_bytes": 0,
                       "records": 0, "in_use": 0, "not_in_use": 0, "folders": 0, "extension_records": 0, "live_records": 0,
                       "not_intact": 0, "in_unread": 0, "pieces": 0, "stopped": None}
        self._unread, self._torn = Capped(MAX_PLACES), Capped(MAX_PLACES)      # [offset, length]; offsets
        self._records, self._extents, self._pieces = [], [], []
        self._piece = None              # the one being built, as a list of its columns
        self._formats: list[int] = []
        self._paths: OrderedDict = OrderedDict()
        self._kept = 0

    def close(self) -> None:
        self.db.close()

    # -- the scan ----------------------------------------------------------------------------------------------------

    def scan(self) -> None:
        """Read the volume and keep the records found. A source that does not answer ends it there (`stopped`)."""
        totals = self.totals
        try:
            self._read()
        except (Exception, Stopped) as exc:
            gone = isinstance(exc, Stopped) and not exc.needed or unanswered(exc) is not None
            if not gone:
                raise
            totals["stopped"] = "the disk's source did not answer"
        totals.update(unread_places=self._unread.items, not_intact_places=self._torn.items)
        self._end_piece()
        self._flush()
        self.log(f"putting {totals['records']} records in order")
        self.db.executescript(INDEXES)
        self._join()
        self._formats = self._formats_found()
        self._reach()

    def _read(self) -> None:
        fh, size, totals = self.volume.fh, self.volume.size, self.totals
        budget = damaged.Budget(damaged.MAX_FAILED)
        rest, at, pieces = b"", 0, 0        # the end of the last piece, in which a record may begin
        gaps = damaged.Gaps(())
        while at < size:
            want = min(READ, size - at)
            if not data_ranges(fh, at, want):       # never stored: zeros, by the image's own map
                self._look(rest, at - len(rest), gaps, True)
                rest, gaps = b"", damaged.Gaps(())
                totals["bytes_not_stored"] += want
                data = None
            else:
                if self.prefetch is not None:
                    self.prefetch([(at, want)])
                data, bad = damaged.around(fh, at, want, budget)
                totals["bytes_read"] += len(data)
                self._not_read(bad)
                gaps = damaged.Gaps([*(part for part in gaps.parts if part[1] > at - len(rest)), *bad])
                last = len(data) < want or at + want >= size
                rest = self._look(rest + data, at - len(rest), gaps, last)
            at += want if data is None else len(data)
            totals["searched_to"] = at
            pieces += 1
            if pieces % 16 == 0 or at >= size:
                self.log(f"read {at} of {size} bytes: {totals['records']} records")
                self._room()
                if totals["stopped"]:
                    break
            if data is not None and len(data) < want:
                totals["stopped"] = "the image ends there"
                break

    def _not_read(self, bad) -> None:
        places = self._unread.items
        for start, end in bad:
            self.totals["unread_bytes"] += end - start
            if places and places[-1][0] + places[-1][1] == start:
                places[-1][1] += end - start
            else:
                self._unread.add([start, end - start])

    def _room(self) -> None:
        self._flush()
        if shutil.disk_usage(self.folder).free < FREE_LEFT:
            self.totals["stopped"] = (f"less than {FREE_LEFT >> 30} GiB is free in the cache folder, where the records found are "
                                      f"kept (CDEXP_CACHE sets another)")

    def _look(self, data: bytes, base: int, gaps, last: bool) -> bytes:
        """Look for records in `data`, which lies at `base`. Gives back its end, where a record may begin whose end is in
        the next piece, unless this is the `last`."""
        done = len(data) if last else max(0, (len(data) - SIZES[-1]) // SECTOR + 1) * SECTOR
        firsts = data[:done:SECTOR]             # every sector's first byte: only those are looked at one by one
        found = firsts.find(b"F")
        while found >= 0:
            at = found * SECTOR
            if data[at:at + 4] == b"FILE":
                self._candidate(data, at, base + at, gaps)
            found = firsts.find(b"F", found + 1)
        return data[done:]

    def _candidate(self, data: bytes, at: int, place: int, gaps) -> None:
        totals = self.totals
        if self.known.live is not None and self.known.live.holds(place):
            totals["live_records"] += 1
            return
        size = size_of(data[at:at + 48])
        if gaps and gaps.over(place, place + (size or SECTOR)):
            totals["in_unread"] += 1
            return
        raw = data[at:at + size] if size else b""
        if not size or len(raw) < size or not mftmirror.intact(raw):
            totals["not_intact"] += 1
            self._torn.add(place)
            return
        self._keep(raw, place)

    def _keep(self, raw: bytes, at: int) -> None:
        size, totals = len(raw), self.totals
        head = mftfast._HEADER.unpack_from(raw)
        lsn, sequence, flags, (base, base_seq) = head[3], head[4], head[7], mftfast.split_ref(head[10])
        number = struct.unpack_from("<I", raw, 0x2C)[0] if head[1] >= NUMBERED else None
        data: list = []
        problem = None
        try:
            record = mftfast.parse_record(number or 0, raw, runs=data)
        except (struct.error, ValueError, IndexError) as exc:
            record, data = None, []
            problem = f"its attributes cannot be read ({str(exc)[:100] or type(exc).__name__})"
        if record is None:
            record = mftfast.Record(number or 0, sequence, bool(flags & 1), bool(flags & 2), base, base_seq)
        own = not (base or base_seq)
        # mkntfs numbers none of the records it leaves unused: a 0 there is no $MFT, which is never without its name
        unnumbered = number == 0 and not record.in_use and not record.names
        number = None if unnumbered else number
        more = {"lsn": lsn, "si": record.si, "size": record.size, "streams": record.streams, "link": record.link,
                "names": [[n.name, n.namespace, n.parent, n.parent_seq, n.btime, n.mtime, n.ctime, n.atime]
                          for n in record.names],
                "problem": problem or record.damaged, "base": None if own else [base, base_seq],
                "elsewhere": record.attr_list and (sorted(record.attr_list_segments or ()) or True),
                "unnumbered": unnumbered, **self._data(record, data, at)}
        named = _named(more)
        base_at = None if number is None else at - number * size
        self._into_piece(at, size, number, base_at, record.in_use, unnumbered)
        self._records.append((at, size, number, sequence, _kept(lsn), record.in_use, record.is_dir, own, base_at,
                              totals["pieces"], *(named[name] for name in NAMED[:-1]), json.dumps(more), base, base_seq,
                              own and record.in_use and record.attr_list,
                              not own and record.in_use and bool(record.names or record.size is not None), named["short"]))
        totals["records"] += 1
        totals["in_use" if record.in_use else "not_in_use"] += 1
        totals["folders"] += record.is_dir and own
        totals["extension_records"] += not own
        if len(self._records) >= BATCH or len(self._extents) >= EXTENT_BATCH:
            self._flush()

    def _data(self, record, data: list, at: int) -> dict:
        """Where a record says its main data is: `data`, and for runs `clusters` (as LCN+COUNT), `runs` (as BYTE+LENGTH of
        the volume) and `said`, what is to be said of them."""
        if not data:
            return {"data": "in the record" if record.size is not None else None}
        low, high, flags, allocated, pairs = data[0]
        runs = list(decode_runs(pairs, 0, len(pairs)))
        count, said = sum(n for _, n in runs), []
        clusters = ";".join(f"{'hole' if lcn is None else lcn}+{n}" for lcn, n in runs)
        # The record itself tells the size of a cluster, where all of the attribute is in it: the volume's boot sector
        # may be of a later format
        split = record.attr_list or record.base or record.base_seq
        cluster = allocated // count if not (split or low) and count and high + 1 == count \
            and allocated % count == 0 else None
        if cluster is not None and (cluster & cluster - 1 or not 512 <= cluster <= 2 << 20):
            cluster = None
        if cluster is not None and self.known.cluster not in (None, cluster):
            said.append(f"its clusters are of {cluster} bytes, by its own sizes, and the volume's of {self.known.cluster}")
        if cluster is None and self.known.cluster is not None:
            cluster = self.known.cluster
            said.append("the size of its clusters is taken from the volume's boot sector")
        if low:
            said.append(f"these runs are of the data from cluster {low} of the file on")
        elif split and (cluster is None or allocated != count * cluster):
            said.append("the rest of its runs may be in other records ($ATTRIBUTE_LIST)")
        elif high != (1 << 64) - 1 and high + 1 != count:
            said.append(f"its runs hold {count} clusters where the record says {high + 1}")
        said += [words for bit, words in ((COMPRESSED, "compressed: the runs hold compressed units"),
                                          (ENCRYPTED, "encrypted (EFS): the runs hold ciphertext"),
                                          (SPARSE, "sparse")) if flags & bit]
        if len(data) > 1:
            said.append(f"{len(data) - 1} more main data attribute(s) in the record are not given")
        out = {"data": "in runs", "clusters": clusters or None, "said": said}
        if cluster is None:
            said.append("the size of a cluster is not known, so neither is the place of its runs in bytes")
            return out
        places = [(lcn, None if lcn is None else lcn * cluster, n * cluster) for lcn, n in runs]
        out["runs"] = ";".join(f"{'hole' if lcn is None else start}+{length}" for lcn, start, length in places) or None
        inside = [(start, start + length) for lcn, start, length in places
                  if lcn is not None and length and 0 <= start and start + length <= self.volume.size]
        if len(inside) < sum(lcn is not None for lcn, _ in runs):
            said.append("some of its runs do not lie in this volume")
        if record.in_use:
            self._extents += [(start, end, at) for start, end in inside]
        return out

    def _into_piece(self, at: int, size: int, number: int | None, base_at: int | None, in_use: bool,
                    unnumbered: bool) -> None:
        piece = self._piece
        if unnumbered and piece is not None and piece[1] == at and piece[7] == size:
            number, base_at = piece[3], piece[6]            # an unused record right behind the piece is of it
        if piece is None or piece[7] != size or piece[6] != base_at or base_at is None and piece[1] != at:
            self._end_piece()
            self.totals["pieces"] += 1
            piece = self._piece = [at, 0, number, number, 0, 0, base_at, size]
        piece[1], piece[3] = at + size, number
        piece[4] += 1
        piece[5] += in_use

    def _end_piece(self) -> None:
        if self._piece is not None:
            self._pieces.append((self.totals["pieces"], *self._piece))
            self._piece = None

    def _flush(self) -> None:
        marks = lambda n: ", ".join("?" * n)  # noqa: E731
        self.db.executemany(f"INSERT INTO record VALUES ({marks(21)})", self._records)
        self.db.executemany(f"INSERT INTO piece VALUES ({marks(9)})", self._pieces)
        self.db.executemany(f"INSERT INTO extent VALUES ({marks(3)})", self._extents)
        self.db.commit()
        self._records, self._pieces, self._extents = [], [], []

    # -- what the records say together ----------------------------------------------------------------------------------

    def _join(self) -> None:
        """Give each record that others continue ($ATTRIBUTE_LIST) the names and the main data that they have of it."""
        at = -1
        while (row := self.db.execute("SELECT * FROM record WHERE split AND at > ? ORDER BY at LIMIT 1", (at,)).fetchone()):
            at, more = row["at"], json.loads(row["more"])
            taken, names = [], {tuple(name) for name in more["names"]}      # looked up, not searched for in the list
            for part, crossed in self._parts(row, more["elsewhere"]):
                theirs, what = json.loads(part["more"]), []
                if new := [name for name in theirs["names"] if tuple(name) not in names]:
                    more["names"] += new
                    names.update(map(tuple, new))
                    what.append("names")
                if theirs["size"] is not None and more["size"] is None:
                    more.update({name: theirs.get(name) for name in ("size", "data", "clusters", "runs")})
                    more["said"] = [*more.get("said", ()), *theirs.get("said", ())]
                    what.append("main data")
                if what:
                    taken.append(f"{' and '.join(what)} taken from record {part['number']} at byte {part['at']}" + (
                        ", in another piece, taken to be of the same table" if crossed else ""))
            if not taken:
                continue
            more["taken"] = taken
            named = _named(more)
            self.db.execute(f"UPDATE record SET more = ?, {', '.join(name + ' = ?' for name in NAMED)} WHERE at = ?",
                            (json.dumps(more), *(named[name] for name in NAMED), at))
        self.db.commit()

    def _parts(self, row, listed) -> list:
        """[(a record that continues `row` and has a name or the beginning of the main data, whether it is in another
        piece)], in the order of their numbers. Of several copies of one in other pieces none is taken, unless they agree."""
        ask = "SELECT * FROM record WHERE tells AND base = ? AND base_seq = ? AND "
        fits = lambda part: part["number"] is not None and (listed is True or part["number"] in listed)  # noqa: E731
        key = row["number"], row["sequence"]
        out = {part["number"]: (part, False) for part in self.db.execute(
            ask + "base_at = ? AND size = ? LIMIT ?", (*key, row["base_at"], row["size"], MAX_PARTS)) if fits(part)}
        others = self.db.execute(ask + "base_at IS NOT ? LIMIT ?", (*key, row["base_at"], MAX_COPIES + 1)).fetchall()
        copies: dict = {}
        for part in others if len(others) <= MAX_COPIES else ():
            if part["number"] not in out and fits(part) and self._one_table(part, row):
                copies.setdefault(part["number"], []).append(part)
        for number, found in copies.items():
            if len({json.dumps([json.loads(part["more"]).get(name) for name in ("names", "size", "data", "clusters")])
                    for part in found}) == 1:
                out[number] = found[0], True
        return [out[number] for number in sorted(out)]

    def _reach(self) -> None:
        """Of each piece that has system files of the one format found: the highest number of a record of a file made since."""
        if len(self._formats) == 1:
            names = [name.encode() for name in SYSTEM.values()]
            self.db.execute("INSERT INTO reach SELECT base_at, size, max(number) FROM record WHERE base_at IS NOT NULL AND own "
                            "AND in_use AND born >= ? GROUP BY base_at, size HAVING max(number BETWEEN 1 AND 11 AND name IN "
                            f"({', '.join('?' * len(names))}))", (self._formats[0], *names))
            self.db.commit()

    def _since_the_format(self, row) -> bool:
        """Whether the record is of the only format found, whatever its times say (see the module's head)."""
        found = self.db.execute("SELECT number FROM reach WHERE base_at = ? AND size = ?", (row["base_at"], row["size"])).fetchone()
        return found is not None and row["number"] <= found["number"]

    def _formats_found(self) -> list[int]:
        """The times of the formats that the records of system files tell of (each is made by one), in order."""
        found = Capped(MAX_FORMATS)
        for row in self.db.execute("SELECT number, name, born FROM record WHERE number <= 11 AND own AND in_use AND "
                                   "born IS NOT NULL ORDER BY born"):
            if _text(row["name"]) == SYSTEM.get(row["number"]) and (not found.items or row["born"] - found.items[-1] > ONE_FORMAT):
                found.add(row["born"])
        return found.items

    def _format(self, changed: int) -> int:
        return bisect_right(self._formats, changed)

    def _one_table(self, a, b) -> bool:
        """Whether the pieces of the folder `a` and of `b` can be of one table: they have no record number in common, or
        a's has the file of `b` too (a copy of the table, of another time)."""
        spans = [self.db.execute("SELECT low, high FROM span WHERE base_at = ? AND size = ?",
                                 (row["base_at"], row["size"])).fetchone() for row in (a, b)]
        if a["size"] != b["size"] or None in spans:
            return False
        if spans[0]["high"] < spans[1]["low"] or spans[1]["high"] < spans[0]["low"]:
            return True
        same = self.db.execute("SELECT number, sequence, name, born FROM record WHERE at = ?",
                               (a["base_at"] + b["number"] * b["size"],)).fetchone()
        return same is not None and None not in tuple(same) and tuple(same) == tuple(
            b[name] for name in ("number", "sequence", "name", "born"))

    def _parent(self, row, parent: int, sequence: int):
        """(the record of the folder that `row` names by number and sequence number, None, what is to be said of it: CROSSED,
        LIKELY or 0); (None, why there is none, 0)."""
        name = f"record {parent} with sequence {sequence}"
        if row["base_at"] is not None:
            there = self.db.execute("SELECT * FROM record WHERE at = ?", (row["base_at"] + parent * row["size"],)).fetchone() \
                if 0 <= row["base_at"] + parent * row["size"] <= LARGEST else None
            if there is not None and there["number"] == parent and there["size"] == row["size"]:
                if there["sequence"] != sequence:
                    gone = there["sequence"] == sequence + 1 and not there["in_use"] and there["is_dir"]
                    return None, (f"record {parent} has sequence {there['sequence']}, not {sequence}: " + (
                        f"the folder was deleted (its name was {_shown(there['name'])})" if gone and there["name"] else
                        "the folder was deleted" if gone else "it is another file's now")), 0
                if not there["is_dir"] or not there["own"]:
                    return None, f"{name} is no folder", 0
                if self._made_after(there, row):
                    if self._since_the_format(row):
                        return there, None, LIKELY
                    called = _shown(there["name"]) if there["name"] else "without a name"
                    return None, (f"{name} ({called}) was made after this record was last changed: it is of a later format, "
                                  f"the clock was set back, or a program set the file's times"), 0
                return there, None, 0
        found = self.db.execute("SELECT * FROM record WHERE number = ? AND sequence = ? AND own AND is_dir LIMIT ?",
                                (parent, sequence, MAX_COPIES + 1)).fetchall()
        if not found:
            return None, f"{name} was not found", 0
        if len(found) > MAX_COPIES:
            return None, f"more than {MAX_COPIES} copies of {name} were found", 0
        fit = [there for there in found if row["changed"] is not None and there["changed"] is not None
               and there["born"] is not None and not self._made_after(there, row)
               and self._format(there["changed"]) == self._format(row["changed"]) and self._one_table(there, row)]
        if not fit:
            return None, f"{name} was found only where it can be of another table", 0
        if len({(there["name"], there["parent"], there["parent_seq"]) for there in fit}) > 1:
            return None, f"{len(fit)} copies of {name} were found, with different names or folders", 0
        return max(fit, key=lambda there: there["lsn"]), None, CROSSED

    @staticmethod
    def _made_after(folder, row) -> bool:
        return None not in (folder["born"], row["changed"]) and folder["born"] > row["changed"]

    def _folder(self, row, parent: int, sequence: int) -> tuple[str, str | None, int, int]:
        """(path, why it does not reach the root, what is to be said of it (SAID), folders in it) of the folder
        that `row` names. One that does not reach the root begins with the record that is missing."""
        chain, on_chain = [], set()             # (the place of a folder's record, its name, SAID of the step to it, of its name)
        while True:
            if (parent, sequence) == (5, 5):
                found = "", None, 0, 0
                break
            there, why, step = self._parent(row, parent, sequence)
            if there is None or there["name"] is None:
                found = (f"(MFT record {parent}, sequence {sequence})", why or f"record {parent} has no name in it", 0, 0)
                break
            if there["at"] in on_chain:
                found = f"(MFT record {parent}, sequence {sequence})", "its folders name one another", 0, 0
                break
            chain.append((there["at"], _shown(there["name"]), step, SHORT if there["short"] else 0))
            on_chain.add(there["at"])
            if there["at"] in self._paths:
                self._paths.move_to_end(there["at"])
                found = self._paths[there["at"]]
                chain[-1] = (None, None, step, 0)
                break
            if len(chain) >= 2 * MAX_DEPTH:     # the lower half is then past the bound, wherever the upper one ends
                found = f"(MFT record {parent}, sequence {sequence})", None, 0, MAX_DEPTH + 1
                chain = chain[:MAX_DEPTH]
                break
            row, parent, sequence = there, there["parent"], there["parent_seq"]
        for at, name, step, own in reversed(chain):
            path, why, over, depth = found
            if at is None:                      # a folder whose path was kept
                found = path, why, over | step, depth
                continue
            if depth >= MAX_DEPTH or len(path) + len(name) + 1 > MAX_PATH:
                found = "(too deep)", f"more than {MAX_DEPTH} folders or {MAX_PATH} characters", 0, MAX_DEPTH + 1
            else:
                found = f"{path}/{name}", why, over | own, depth + 1
            self._keep_path(at, found)
            found = found[0], found[1], found[2] | step, found[3]
        return found

    def _keep_path(self, at: int, found) -> None:
        self._paths[at] = found
        self._kept += len(found[0]) + 100
        while self._kept > MAX_KEPT and len(self._paths) > 1:
            self._kept -= len(self._paths.popitem(last=False)[1][0]) + 100

    def path(self, row, name: str, parent: int, sequence: int) -> tuple[str, str | None, int]:
        """(path, why it does not reach the root, what is to be said of it (SAID)) of one name of a record."""
        if (row["number"], parent, sequence) == (5, 5, 5):
            return "/", None, 0
        folder, why, say, _ = self._folder(row, parent, sequence)
        return f"{folder}/{_shown(name)}", why, say | (SHORT if row["short"] else 0)

    # -- the rows ------------------------------------------------------------------------------------------------------

    def rows(self):
        """The records, in the order of their places: ops.MFT_SEARCH_COLUMNS' values, with the times in ns."""
        copies = "SELECT record.*, copies.n, copies.low, copies.high FROM record LEFT JOIN copies USING (number) ORDER BY at"
        self.logs = self._found_logs()
        for done, row in enumerate(self.db.execute(copies), 1):
            yield self._row(row)
            if done % 10000 == 0:
                self.log(f"checked {done} of {self.totals['records']} records")

    def _found_logs(self) -> list:
        """Where the records found of $LogFile say it is, for a volume that does not open: [(ranges, the record's place)]."""
        if self.known.log is not None:
            return []
        found = self.db.execute("SELECT at, name FROM record WHERE number = 2 AND own AND in_use LIMIT ?", (MAX_COPIES,))
        return [(Ranges(self.db.execute("SELECT start, end FROM extent WHERE at = ?", (row["at"],)).fetchall()), row["at"])
                for row in found.fetchall() if _text(row["name"]) == SYSTEM[2]]

    def _place(self, row) -> str | None:
        found = self.known.place(row["at"], row["size"], row["number"])
        if found is None:
            return next((f"$LogFile, as the record at byte {at} has it" for ranges, at in self.logs
                         if ranges.holds(row["at"])), None)
        return found

    def _row(self, row) -> dict:
        more = json.loads(row["more"])
        names = [n for n in more["names"] if n[1] != mftfast.FILE_NAME_DOS] or more["names"]
        short = next((n[0] for n in more["names"] if n[1] == mftfast.FILE_NAME_DOS), None)
        paths = [self.path(row, n[0], n[2], n[3]) for n in names]
        path, why, say = paths[0] if paths else (None, None, 0)
        said = [more["problem"], *more.get("taken", ()), *more.get("said", ())]
        if not names and row["own"]:
            said.append("its names are in other records ($ATTRIBUTE_LIST)" if more["elsewhere"] else "it has no name")
        if row["short"]:
            said.append("the name is the short (8.3) one" + (
                ": the long one is in another record, which was not found" if more["elsewhere"] else ""))
        if row["own"] and not row["is_dir"] and more["elsewhere"] and more["size"] is None:
            said.append("no main data is in this record: what there is of it is in others, which were not found")
        if row["number"] is None:
            said.append("the record gives no number of its own" + (
                ": 0, as a formatting tool left it, unused" if more["unnumbered"] else " (written before Windows XP)"))
        if more["link"] is not None:
            said.append(f"a link to {_shown(more['link'])}")
        path_note = "; ".join(filter(None, (why, *(words for bit, words in SAID.items() if say & bit)))) or None
        si, fn = more["si"] or [None] * 4, names[0][4:] if names else [None] * 4
        by_lsn = None
        if row["n"] and row["low"] > 0:
            by_lsn = "same" if row["low"] == row["high"] else "highest" if row["lsn"] == row["high"] else "lower"
        return {"offset": row["at"], "record_size": row["size"], "piece": row["piece"], "place": self._place(row),
                "record": row["number"], "sequence": row["sequence"], "state": "in use" if row["in_use"] else "not in use",
                "kind": "extension" if not row["own"] else "dir" if row["is_dir"] else "file",
                "base_record": "{}-{}".format(*more["base"]) if more["base"] else None,
                "name": _shown(names[0][0]) if names else None, "path": path,
                "path_whole": why is None if paths else None, "path_note": path_note,
                "other_paths": " | ".join(p for p, _, _ in paths[1:]) or None, "short_name": _shown(short) if short else None,
                "size": more["size"], "data": more["data"], "clusters": more.get("clusters"), "runs": more.get("runs"),
                "streams": " | ".join(f"{_shown(name)} ({size})" for name, size in more["streams"].items()) or None,
                "created": si[0], "modified": si[1], "changed": si[2], "accessed": si[3],
                "fn_created": fn[0], "fn_modified": fn[1], "fn_changed": fn[2], "fn_accessed": fn[3],
                "lsn": more["lsn"], "copies": row["n"] or 1, "by_lsn": by_lsn,
                "note": "; ".join(filter(None, said)) or None}

    def pieces(self) -> list[dict]:
        """The largest pieces, in the order of their places."""
        out = []
        for piece in self.db.execute("SELECT * FROM (SELECT * FROM piece ORDER BY records DESC, id LIMIT ?) ORDER BY id",
                                     (MAX_PIECES,)).fetchall():
            first = self.db.execute("SELECT * FROM record WHERE at = ?", (piece["first_at"],)).fetchone()
            covers = self.db.execute(
                "SELECT record.at, number, name FROM extent JOIN record USING (at) WHERE start <= ? AND end >= ? LIMIT ?",
                (piece["first_at"], piece["first_at"] + piece["size"], MAX_COVERS)).fetchall()
            out.append({"piece": piece["id"], "offset": piece["first_at"], "end": piece["end"], "first_record": piece["first"],
                        "last_record": piece["last"], "records": piece["records"], "in_use": piece["in_use"],
                        "record_size": piece["size"], "place": self._place(first),
                        "in_runs_of": [{"offset": row["at"], "record": row["number"],
                                        "name": None if row["name"] is None else _shown(row["name"])} for row in covers]})
        return out


NAMED = ("name", "parent", "parent_seq", "born", "changed", "short")       # the columns _named gives


def _kept(value):
    return None if value is None else max(-LARGEST, min(LARGEST, value))


def _named(more: dict) -> dict:
    """What a record's names and times say: its first name that is no short one and that name's folder, when it was made
    (the earliest of its times of that), and when it was last changed (the latest of its times of that and of its
    names' creation: a program that sets a file's times back sets those of $STANDARD_INFORMATION)."""
    names, si = more["names"], more["si"]
    first = next((n for n in names if n[1] != mftfast.FILE_NAME_DOS), None) or next(iter(names), None)
    born = [t for t in (si and si[0], first and first[4]) if t is not None]
    changed = [t for t in (si and si[2], *(t for n in names for t in (n[4], n[6]))) if t is not None]
    return {"name": first and first[0].encode("utf-8", "surrogatepass"), "parent": first and first[2],
            "parent_seq": first and first[3], "born": _kept(min(born, default=None)), "changed": _kept(max(changed, default=None)),
            "short": first is not None and first[1] == mftfast.FILE_NAME_DOS}


def _text(name) -> str | None:
    return name.decode("utf-8", "surrogatepass") if isinstance(name, bytes) else name


def _shown(name) -> str:
    """A name, as stored or as text, as the index has it: no '/' or NUL in it, a lone surrogate escaped."""
    return escape_component(escape_lone_surrogates(_text(name)))


YOUNG = 60                      # seconds: a folder changed since is not looked at: a cdexp before SEARCHES_LOCK may not hold its lock yet
SEARCHES_LOCK = "searches.lock"  # of the folder of searches: held while one gets its lock, and while those left behind are looked for
SEARCHES_WAIT = 10.0            # seconds
LOCK = "in-use"                 # a file in a search's folder, whose lock the search holds as long as its process lives


def _held(folder: Path):
    """The open lock file of a folder whose search has it now (or None): no other process then takes the folder for one
    left behind. Where the file system has no locks the file goes again, and the folder is never taken for one."""
    path = folder / LOCK
    fh = None
    try:
        fh = open(path, "xb")
        if proclock.try_hold(fh):
            return fh
    except OSError:
        pass
    if fh is not None:
        fh.close()
        with contextlib.suppress(OSError):
            path.unlink()
    return None


def _remove(folder: Path, lock) -> bool:
    """The database first, while the lock is held; then the lock, which Windows does not remove while it is open. False where
    something of it is still there: on Windows another program can hold the database open (the Windows x64 engineer,
    2026-12-24). The lock's file then stays with it, let go: it is what tells the next search that the folder is left over."""
    whole = True
    for path in list(folder.iterdir()):
        if path.name != LOCK:
            try:
                path.unlink()
            except OSError:
                whole = False
    if lock is not None:
        with contextlib.suppress(OSError):
            proclock.release(lock)
        lock.close()
    if whole or lock is None:
        remove_tree(folder)
    return not folder.exists()


def _left(root: Path) -> list:
    """The folders of searches whose process ended without removing its own (it was killed), each with its lock, taken. One
    whose lock is held, or that has none, or that is YOUNG, is let be. Asked with SEARCHES_LOCK held."""
    found = []
    for folder in root.glob(PREFIX + "*"):
        try:
            if folder.is_symlink() or not (folder / LOCK).is_file() or (folder / LOCK).is_symlink() \
                    or time.time() - folder.stat().st_mtime < YOUNG:
                continue
            lock = open(folder / LOCK, "r+b")
        except OSError:
            continue
        try:
            dead = proclock.try_hold(lock)
        except OSError:
            dead = False
        if dead:
            found.append((folder, lock))
        else:
            lock.close()
    return found


def remove_left(root: Path, folder: Path | None = None):
    """Remove what searches that were killed left: it has names from the evidence in it. Returns how many folders went, and the
    lock of `folder`, a new search's own (None where it could not be had: no search then takes the folder for one left).

    A search's lock file was made and then held, and only a folder's age kept another search from taking it in between for one
    left behind: a search that stood still for a minute there, or a clock set forward, lost its folder (the Daybreak review)."""
    left, lock, gone = [], None, 0
    try:
        with proclock.alone(root / SEARCHES_LOCK, SEARCHES_WAIT) as alone:
            if alone:
                left = _left(root)
                lock = _held(folder) if folder is not None else None
    except OSError:                         # a file system without locks
        pass
    for each, its in left:                  # their locks are held here now: the removing keeps nobody waiting
        with contextlib.suppress(OSError):
            gone += _remove(each, its)
        its.close()
    return gone, lock


@contextlib.contextmanager
def opened(volume, cache: Path, log=lambda message: None, prefetch=None):
    """A Search whose database is in a private folder of its own in `cache`, removed at the end; what searches that were
    killed left there is removed first."""
    root = Path(cache) / "mft-search"
    private.make_dirs(root)
    folder = Path(tempfile.mkdtemp(prefix=PREFIX, dir=root))
    lock = search = None
    try:
        gone, lock = remove_left(root, folder)
        if gone:
            log(f"removed what {gone} search(es) left in the cache folder whose process was killed")
        search = Search(volume, folder, log, prefetch)
        yield search
    finally:
        if search is not None:
            search.close()
        if not _remove(folder, lock):
            log(f"warning: this search's folder in the cache could not be removed, as another program has a file of it open: "
                f"{folder}. It has names from the evidence in it. "
                + ("The next search removes it, once it is a minute old" if lock is not None else "Remove it by hand"))
