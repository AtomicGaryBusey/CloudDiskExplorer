"""Bytes of a disk image that nobody read: the sectors its acquisition could not read, as the image itself records them
(EWF's error table, AFF's missing pages, AFF4's unreadable data).

Reading them succeeds. The image gives something in their place (zeros, mostly), so a file on them is copied and hashed
like any other, and nothing in its bytes says that some are not the evidence's. Here a file's place on the disk is
held against the image's record, so whoever copies or hashes it can say so. This is not cdexp/unread.py, nor
cdexp/account.py, which are about reads that fail (a damaged part of an image, a source that does not answer): there the
reader gets an error, here it gets bytes. A failed read may be answered when it is made again; a sector the acquisition
could not read is lost to this image for good. So neither counts as the other, and the words differ: "not read" is a
failed read, "never read" is this.
"""

from __future__ import annotations

import io
import json
import re
import threading
import weakref
from contextvars import ContextVar
from array import array
from bisect import bisect_right
from collections import deque
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import islice
from types import ModuleType

from dissect.util.stream import AlignedStream

from .bounded import Capped

MAX_SPOTS = 8               # places named of one file; the rest are counted


def _sector(disk) -> int | None:
    found = getattr(disk, "sector_size", None) or getattr(getattr(getattr(disk, "evidence", None), "media", None),
                                                          "bytes_per_sector", None)
    return found if isinstance(found, int) and found > 0 else None


class Record:
    """The byte ranges of a disk nobody read: in order, joined where they touch or overlap, none past the disk's end."""

    def __init__(self, ranges, size: int | None = None):
        self.starts, self.ends = array("Q"), array("Q")
        for start, length in sorted(ranges):
            end = start + length if size is None else min(start + length, size)
            if start < 0 or end <= start:
                continue
            if self.ends and start <= self.ends[-1]:
                self.ends[-1] = max(self.ends[-1], end)
            else:
                self.starts.append(start)
                self.ends.append(end)

    def __bool__(self):
        return bool(self.starts)

    def within(self, offset: int, length: int):
        """(offset, length) of each part of [offset, offset + length) nobody read."""
        end = offset + length
        for i in range(bisect_right(self.ends, offset) if length > 0 else len(self.ends), len(self.ends)):
            if self.starts[i] >= end:
                return
            start = max(self.starts[i], offset)
            yield start, min(self.ends[i], end) - start


def recorded(disk) -> Record | None:
    """What the disk's image records as not read, asked of it once; None when it keeps no such record (a raw image),
    which is not the same as an empty one."""
    found = getattr(disk, "cdexp_never_read", None)
    if isinstance(found, Record):
        return found
    ask, sector = getattr(disk, "unread_sectors", None), _sector(disk)
    if ask is None or sector is None:
        return None
    size = getattr(disk, "size", None)
    size = size if isinstance(size, int) else 1 << 62
    found = Record(((first * sector, count * sector) for first, count in ask(0, size)), size)
    try:
        disk.cdexp_never_read = found
    except AttributeError:
        pass
    return found


@dataclass
class Gap:
    """What of one file nobody read."""

    bytes: int = 0
    of: int = 0                 # the file's size
    stored: bool = False        # counted in the file as it is stored (compressed), whose places are not the file's
    watched: bool = False       # counted in what was read to get at it, by a Look: at most this many
    # (offset in the file or None, offset on the disk, length), and how many more there were
    spots: Capped = field(default_factory=lambda: Capped(MAX_SPOTS))
    names: list = field(default_factory=list)       # of each spot: the image it is in, "" for the disk itself
    part: bool = False          # of a range of the file that was read, not of all of it

    def add(self, at: int | None, disk_at: int, length: int, name: str = "") -> None:
        self.bytes += length
        if self.names:
            last = self.spots.items[-1]
            if last[1] + last[2] == disk_at and self.names[-1] == name and (
                    at is None if last[0] is None else at == last[0] + last[2]):
                self.spots.items[-1] = (last[0], last[1], last[2] + length)
                return
        if self.spots.add((at, disk_at, length)):
            self.names.append(name)

    def said(self) -> str:
        """In words, with no "; " in them (a manifest's notes are parted by it) and nothing on what is there instead:
        zeros in the image, but noise once an encrypted volume is decrypted. files.NOT_WHOLE_NOTES knows how it
        begins."""
        places = ", ".join((f"file bytes {at}-{at + n - 1} at " if at is not None else "") +
                           (f"bytes {disk_at}-{disk_at + n - 1} of {name}" if name else
                            f"disk bytes {disk_at}-{disk_at + n - 1}")
                           for (at, disk_at, n), name in zip(self.spots, self.names))
        more = f", and {self.spots.dropped} more places" if self.spots.dropped else ""
        if self.watched:
            return (f"up to {self.bytes} of the bytes read for it lie on sectors the acquisition could not read, so "
                    f"are not the evidence's: {places}" + more)
        what = "the bytes it is stored in" if self.stored else f"the {self.of} bytes read" if self.part else \
            f"its {self.of} bytes"
        return (f"{self.bytes} of {what} lie on sectors the acquisition could not read, so are not the evidence's: "
                f"{places}" + more)


def of_file(volume, disk, entry, stream: str = "", size: int | None = None, attr_type: int | None = None,
            start: int = 0, length: int | None = None, raw: bool = False) -> Gap | None:
    """What of a file's contents (or a stream's) nobody read, from where its data lies: none of it is read. With
    `start` and `length`, of that range of it (of all it is stored in, where that cannot be told apart). None for
    nothing, for an image with no record, and where the file's place on the disk is not known (Look tells which)."""
    return Look(volume, disk, entry, stream, size, attr_type, start, length, raw).gap


class Look:
    """What of a file nobody read: at once where its place on the disk is known (files.placed), and where it is not
    (a volume put together from several places, a compressed or packed file, an image inside another), from what the
    images under it are asked for while it is read: `over` the chunks of files.stream, then `gap`.

    `pending`: only reading it, which has not ended, will tell. What is asked for while a file is read is at least all
    it is made of, and mostly a little more (a whole block, or the file system's own maps), so that gap says "up to"."""

    def __init__(self, volume, disk, entry, stream: str = "", size: int | None = None, attr_type: int | None = None,
                 start: int = 0, length: int | None = None, raw: bool = False, before_recall: bool = False):
        self.gap: Gap | None = None
        self.pending = False
        images = _beneath(disk)
        if not images:
            return
        from . import files

        self._own = _own(disk)
        found = None if before_recall or not recorded(disk) else \
            files.placed(volume, entry, stream, size, attr_type, raw)
        # the disk itself needs no watching where the file's place on it is known; an image it is kept in does
        self._watch(volume, [d for d in images if found is None or d is not self._own])
        if found is not None:
            self.gap = _placed_gap(recorded(disk), found, start, length)
            if self.gap and getattr(volume, "fs_type", None) == "btrfs" and volume.fs.has_second_copy(entry["ref"]):
                # what is on the lost sectors is read from another copy, and only reading tells whether that is sound
                self.gap = None
                self._watch(volume, images)

    def _watch(self, volume, images) -> None:
        self._watched = {id(d): d for d in images}
        self.pending = bool(self._watched)
        self._seen: dict[int, list] = {}    # by id() of the image: (offset, length) of what was asked for and lost
        self._room: dict[int, int] = {}
        self._lock = threading.Lock()
        self._volume = volume
        self.caches: dict = {}              # its own of each _Apart

    def over(self, chunks):
        """The chunks, each read with the images watched, and the gap told once they end."""
        if not self.pending:
            yield from chunks
            return
        chunks, end = iter(chunks), object()
        _ready(self._volume)
        try:
            while (chunk := self._watching(lambda: next(chunks, end))) is not end:
                yield chunk
        finally:
            self._told()

    def during(self, read):
        """What `read` returns, called with the images watched, and the gap told."""
        if not self.pending:
            return read()
        _ready(self._volume)
        try:
            return self._watching(read)
        finally:
            self._told()

    @property
    def top(self):
        return self

    def _watching(self, read):
        """In this thread, and those it hands reads to (account.handed): what another reads meanwhile is not this
        file's."""
        token = _reading.set(self)
        try:
            return read()
        finally:
            _reading.reset(token)

    def _told(self) -> None:
        self.pending = False
        self.caches = {}
        if self.gap is not None or not self._seen:
            return
        self.gap = Gap(watched=True)
        for key, ranges in self._seen.items():
            image = self._watched[key]
            joined = Record(ranges)
            for start, end in zip(joined.starts, joined.ends):
                self.gap.add(None, start, end - start, "" if image is self._own else _name(image))

    def asked(self, disk, offset: int, length: int) -> None:
        key = id(disk)
        if key not in self._watched:
            return
        lost = list(recorded(disk).within(offset, length))
        if not lost:
            return
        with self._lock:
            seen = self._seen.setdefault(key, [])
            seen.extend(lost)
            if len(seen) > self._room.get(key, KEPT):   # joined, they are no more than the image's record has
                joined = Record(seen)
                seen[:] = [(start, end - start) for start, end in zip(joined.starts, joined.ends)]
                self._room[key] = max(KEPT, 2 * len(seen))


def keeps(disk) -> bool:
    """Whether an image the disk is read from records sectors that were not read."""
    return bool(_beneath(disk))


def only_its_own(disk) -> bool:
    """Whether the disk itself is the only image under it that keeps such a record."""
    return all(image is _own(disk) for image in _beneath(disk))


def of_places(disk, places, size: int) -> Gap | None:
    """What nobody read of these places of the disk: (offset in the file, offset on the disk, length)."""
    return _placed_gap(recorded(disk), (places, True, size), 0, None)


class Listing(Look):
    """What nobody read of all that the list of a volume's files is made from: its folders, inodes, maps, and the MFT. An
    image gives zeros there, mostly, and a folder of zeros can look like an empty one."""

    def __init__(self, volume, disk):
        self.gap = None
        self._own = _own(disk)
        self._watch(volume, _beneath(disk))

    def said(self) -> str:
        """For the index's problems, or ""."""
        return "" if self.gap is None else (
            f"of what the list of files is made from, {self.gap.said()}. Files can be missing from it, or listed with "
            "wrong facts, and nothing else may say so")


class Aside(Look):
    """What nobody read of what a volume's journal is judged or replayed by. The disk is found from the volume."""

    def __init__(self, volume):
        self.gap = None
        fh = getattr(volume, "fh", None) or volume.fs.fh
        disk = getattr(fh, "parent", None) or fh
        self._own = _own(disk)
        self._watch(volume, _beneath(disk))


def watched(volume, disk, read) -> tuple[object, Gap | None]:
    """(what `read()` gives, what nobody read of what it was made from), for a journal of `volume` on `disk`."""
    if not keeps(disk):
        return read(), None
    look = Aside(volume)
    return look.during(read), look.gap


def journal_said(gap: Gap | None, what: str) -> str:
    """For who lists what a journal holds, or "": lost sectors of it read as zeros, mostly, which are no record."""
    return "" if gap is None else (f"{what} was not read whole: of it, {gap.said()}. What it recorded there is missing here, "
                                   "and nothing else says so")


KEPT = 4096                 # places kept of one file before they are joined
_reading: ContextVar = ContextVar("cdexp_never_read_look", default=None)    # who hears of reads here: a Look or a making


def note(disk, offset: int, length: int) -> None:
    """Called by an image that keeps a record of what was not read, for each read it answered: the file being looked at
    hears of it, and so does what is made of it to be kept."""
    asker = _reading.get()
    if asker is not None:
        asker.asked(disk, offset, length)


# What readers keep in memory. A file read from there asks nothing of the image, so what is kept says itself which reads
# with lost sectors it was made from: whoever is given it hears of them as if they were made again. Nothing is dropped
# for a file being looked at: volumes on one disk share these, and another could put a block back at any moment.

MADE_FROM = 16              # reads remembered of one kept thing; more are joined to one that spans them
KEPT_THINGS = 4096          # of one reader, with lost sectors; past them, all the others are said to be made from all


class _MadeFrom:
    """Of what a reader keeps, by key: the reads with lost sectors it was made from, (image, offset, length)."""

    def __init__(self):
        self.reads: dict = {}
        self.rest: list = []        # of the keys past KEPT_THINGS
        self.lock = threading.Lock()

    def add(self, key, disk, offset: int, length: int) -> None:
        with self.lock:
            reads = self.reads.get(key)
            if reads is None:
                reads = self.rest if len(self.reads) >= KEPT_THINGS else self.reads.setdefault(key, [])
            if (disk, offset, length) in reads:
                return
            if len(reads) >= MADE_FROM:
                for i, (other, at, n) in enumerate(reads):
                    if other is disk:
                        start = min(at, offset)
                        reads[i] = (disk, start, max(at + n, offset + length) - start)
                        return
            reads.append((disk, offset, length))

    def of(self, key) -> list:
        with self.lock:
            return [*self.reads.get(key, ()), *self.rest]


class making:
    """`with making(reader, key):` around the reads that make what `reader` keeps under `key`."""

    __slots__ = ("reader", "key", "asker", "caches", "token")

    def __init__(self, reader, key):
        self.reader, self.key = reader, key

    def __enter__(self):
        self.asker = _reading.get()
        self.caches: dict = {}
        self.token = _reading.set(self)

    def __exit__(self, *_):
        _reading.reset(self.token)

    @property
    def top(self):      # (not kept: an object that holds itself would hold the reader, and its open file, past its use)
        return self if self.asker is None else self.asker.top

    def asked(self, disk, offset: int, length: int) -> None:
        # before it is kept, so whoever finds it there finds this too
        record = recorded(disk)
        if record and next(record.within(offset, length), None):
            vars(self.reader).setdefault("cdexp_made_from", _MadeFrom()).add(self.key, disk, offset, length)
        if self.asker is not None:
            self.asker.asked(disk, offset, length)


class proving:
    """`with proving() as proof:` around reads whose bytes are then held against a checksum the volume keeps. Where they
    are right (`proof.right = True`), they are what was written there, whichever copy they came from, and no one hears of a
    lost sector among them; else all is told as the block ends."""

    __slots__ = ("right", "asker", "caches", "token", "heard")

    def __enter__(self):
        self.right, self.heard = False, []
        self.asker = _reading.get()
        self.caches: dict = {}
        self.token = _reading.set(self) if self.asker is not None else None
        return self

    def __exit__(self, *_):
        if self.token is None:
            return
        _reading.reset(self.token)
        if not self.right:
            for read in self.heard:
                self.asker.asked(*read)

    @property
    def top(self):
        return self if self.asker is None else self.asker.top

    def asked(self, disk, offset: int, length: int) -> None:
        record = recorded(disk)
        if record and next(record.within(offset, length), None):
            self.heard.append((disk, offset, length))


def again(reader, key) -> None:
    """Called where a reader gives what it kept under `key`: the reads it was made from are told again."""
    made = reader.__dict__.get("cdexp_made_from")
    if made is None:
        return
    asker = _reading.get()
    if asker is not None:
        for read in made.of(key):
            asker.asked(*read)


def _placed_gap(record: Record, found, start: int, length: int | None) -> Gap | None:
    places, logical, size = found
    end = size if length is None else min(size, start + length)
    gap = Gap(of=max(0, end - start), stored=not logical, part=start > 0 or end < size)
    for at, disk_at, count in places:
        if logical:             # the part of this place in the range
            lo, hi = max(at, start), min(at + count, end)
            at, disk_at, count = lo, disk_at + lo - at, hi - lo
        for lost, n in record.within(disk_at, count):
            gap.add(at + lost - disk_at if logical else None, lost, n)
    return gap if gap.bytes else None


# The walks below ask what a thing is of its type, never of it: a file system's structures are among what they meet, and
# one of those (cstruct's pointers) follows itself on the disk for a name it does not know, and raises.
_CACHE = type(lru_cache(len))
_WALKED = 5000              # objects looked through for the images a disk is read from
_HELD = 256                 # and of one list


def _held(thing) -> list:
    """The objects another holds in its attributes, those in its lists and tables too."""
    values = list(getattr(thing, "__dict__", {}).values())
    raw = getattr(thing, "raw", None) if isinstance(thing, io.BufferedReader) else None
    out = [] if raw is None else [raw]
    for value in values:
        if isinstance(value, dict):
            value = list(islice(value.values(), _HELD))
        many = value[:_HELD] if isinstance(value, (list, tuple)) else (value,)
        out.extend(v for v in many if type(v).__dictoffset__ and not isinstance(v, (type, ModuleType))
                   or isinstance(v, io.BufferedReader))
    return out


def _reached(first, without=()) -> list:
    """`first` and every object it is made of, a bounded number of them."""
    out, seen, waiting = [], set(), deque([first])
    while waiting and len(out) < _WALKED:
        at = waiting.popleft()
        if id(at) not in seen and not isinstance(at, without):
            seen.add(id(at))
            out.append(at)
            waiting.extend(_held(at))
    return out


def _own(disk):
    """The image that keeps the record a disk gives: itself, or the one a wrapper (the GUI's DiskView) passes on."""
    return getattr(getattr(disk, "unread_sectors", None), "__self__", disk)


def _beneath(disk) -> list:
    """The images a disk is read from, itself among them, that record sectors not read: a set's members, an image
    inside another. Found once, through the objects each reads from."""
    found = getattr(disk, "__dict__", {}).get("cdexp_images_beneath")      # its own: a wrapper passes on its disk's, whose
    if isinstance(found, list):                                             # None is not the wrapper
        return [disk if at is None else at for at in found]
    first = _own(disk)
    found = [at for at in _reached(disk)
             if (at is first or hasattr(type(at), "unread_sectors") or "unread_sectors" in vars(at)) and recorded(at)]
    try:
        # (None for itself: a disk that holds itself, dropped without close(), keeps its file open until the garbage
        # collector runs, and on Windows an open file cannot be deleted)
        disk.cdexp_images_beneath = [None if at is disk else at for at in found]
    except AttributeError:
        pass
    return found


class _Apart:
    """A cache (functools') of a file system's records or nodes, of which each file looked at has one of its own. What is
    in them can read more of the disk later, so it cannot say what it was made from: with one cache for all, a file whose
    record is on a lost sector was said to be the first time it was read, and not again."""

    def __init__(self, cache):
        self.cache = cache

    def __call__(self, *args, **kwargs):
        asker = _reading.get()
        if asker is None:
            return self.cache(*args, **kwargs)
        caches = asker.top.caches
        own = caches.get(id(self))
        if own is None:
            own = caches.setdefault(id(self), lru_cache(self.cache.cache_parameters()["maxsize"])(self.cache.__wrapped__))
        return own(*args, **kwargs)

    def __getattr__(self, name):
        return getattr(self.cache, name)


def _telling(stream) -> None:
    """Have a stream (dissect's) say of the block it keeps what that was made from. A RAID's is under every volume on
    it, so all is done with its lock held, as its reads are."""
    with stream._lock:
        if "_fill_buf" in vars(stream):
            return
        stream._buf, fill, held = None, type(stream)._fill_buf, weakref.ref(stream)

        def telling():
            stream = held()         # (it is reading: alive. Not held by its own function, as in _beneath)
            if stream._buf:
                again(stream, 0)
            else:
                vars(stream).pop("cdexp_made_from", None)       # it keeps one block
                with making(stream, 0):
                    fill(stream)

        stream._fill_buf = telling


_readying = threading.Lock()


def _ready(volume) -> None:
    """Have what the volume's readers keep tell of its reads, before a file is looked at: the block of a RAID's, a logical
    volume's or a shadow copy's stream, and the caches of its file system (_Apart). Images do so by themselves (making,
    again). What only this volume's reader has, and only one thread at a time uses, is dropped: EROFS's packed file, and
    the chunks of a deduplicated volume's stores."""
    fs = getattr(volume, "fs", None)
    with _readying:
        endless = getattr(volume, "cdexp_streams", None)
        if endless is None:
            streams = [at for first in (volume.fh, fs) for at in _reached(first) if isinstance(at, AlignedStream)]
            for stream in streams:
                _telling(stream)
            for at in _reached(fs):
                held = getattr(at, "__dict__", {})
                for name, value in list(held.items()):
                    if isinstance(value, _CACHE):       # not emptied: a read under way may still fill the old one
                        held[name] = _Apart(lru_cache(value.cache_parameters()["maxsize"])(value.__wrapped__))
            endless = volume.cdexp_streams = [stream for stream in streams if stream.size is None]
    for stream in endless:                  # read to their end, these give their block without asking for it
        with stream._lock:
            stream._buf = None
    if getattr(fs, "_packed_ino", None) is not None:
        fs._packed_ino = None               # with it go the packed file's map and the block of it last unpacked
    for store in (getattr(fs, "_cdexp_dedup_stores", None) or {}).values():
        if store:
            store._chunks.clear()


def _name(image) -> str:
    """What an image under the disk is called, for the places in it."""
    files = (getattr(image, held, None) for held in ("segments", "files", "containers"))
    for first in (*(held[0] for held in files if held), image):
        name = getattr(getattr(first, "fh", first), "name", None)
        if isinstance(name, str) and name:
            return re.sub(r"[;,\s]+", " ", re.split(r"[/\\]", name)[-1])
    return "an image under this one"


NOT_KNOWN = ("not known without reading it: the image has sectors its acquisition could not read, and whether this "
             "is read from them is not known")


def of_entry(volume, disk, entry) -> list[tuple[str, Gap | None]]:
    """The gaps of a file and of its alternate streams, as (stream name, "" for the contents; its Gap, or None where
    only reading it would tell: NOT_KNOWN)."""
    if entry["kind"] != "file" or not _beneath(disk):
        return []
    looks = [(name, Look(volume, disk, entry, name)) for name in ("", *json.loads(entry["streams"] or "{}"))]
    return [(name, look.gap) for name, look in looks if look.gap or look.pending]


def said_with(gap: Gap, volume, entry) -> str:
    """The gap in words, and after it, as everywhere, that the file's place was read from the second FAT."""
    from . import files

    return "; ".join(filter(None, (gap.said(), files.damage_passed_said(volume, entry))))


def hash_of(volume, disk, entry) -> str:
    """The SHA-256 of a file's contents; files.NeverRead where it would not be the file's."""
    from . import case, files

    look = Look(volume, disk, entry)
    found = "" if look.gap else look.during(lambda: case.sha256_of(files.open_entry(volume, entry)[0]))
    if look.gap:
        raise files.NeverRead(f"not hashed: {said_with(look.gap, volume, entry)}")
    return found
