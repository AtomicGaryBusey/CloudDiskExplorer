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
from contextvars import ContextVar
from array import array
from bisect import bisect_right
from collections import deque
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import islice
from types import ModuleType

from dissect.util.stream import AlignedStream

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
    spots: list = field(default_factory=list)       # (offset in the file or None, offset on the disk, length)
    names: list = field(default_factory=list)       # of each spot: the image it is in, "" for the disk itself
    more: int = 0               # places past MAX_SPOTS
    part: bool = False          # of a range of the file that was read, not of all of it

    def add(self, at: int | None, disk_at: int, length: int, name: str = "") -> None:
        self.bytes += length
        if self.spots:
            last = self.spots[-1]
            if last[1] + last[2] == disk_at and self.names[-1] == name and (
                    at is None if last[0] is None else at == last[0] + last[2]):
                self.spots[-1] = (last[0], last[1], last[2] + length)
                return
        if len(self.spots) < MAX_SPOTS:
            self.spots.append((at, disk_at, length))
            self.names.append(name)
        else:
            self.more += 1

    def said(self) -> str:
        """In words, with no "; " in them (a manifest's notes are parted by it) and nothing on what is there instead:
        zeros in the image, but noise once an encrypted volume is decrypted. files.NOT_WHOLE_NOTES knows how it
        begins."""
        places = ", ".join((f"file bytes {at}-{at + n - 1} at " if at is not None else "") +
                           (f"bytes {disk_at}-{disk_at + n - 1} of {name}" if name else
                            f"disk bytes {disk_at}-{disk_at + n - 1}")
                           for (at, disk_at, n), name in zip(self.spots, self.names))
        if self.watched:
            return (f"up to {self.bytes} of the bytes read for it lie on sectors the acquisition could not read, so "
                    f"are not the evidence's: {places}" + (f", and {self.more} more places" if self.more else ""))
        what = "the bytes it is stored in" if self.stored else f"the {self.of} bytes read" if self.part else \
            f"its {self.of} bytes"
        return (f"{self.bytes} of {what} lie on sectors the acquisition could not read, so are not the evidence's: "
                f"{places}" + (f", and {self.more} more places" if self.more else ""))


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
        self._watched = {id(d): d for d in images if found is None or d is not self._own}
        self.pending = bool(self._watched)
        self._seen: dict[int, list] = {}    # by id() of the image: (offset, length) of what was asked for and lost
        self._room: dict[int, int] = {}
        self._lock = threading.Lock()
        self._volume = volume
        if found is not None:
            self.gap = _placed_gap(recorded(disk), found, start, length)

    def over(self, chunks):
        """The chunks, each read with the images watched, and the gap told once they end."""
        if not self.pending:
            yield from chunks
            return
        chunks, end = iter(chunks), object()
        _forget(self._volume)
        try:
            while (chunk := self._watching(lambda: next(chunks, end))) is not end:
                yield chunk
        finally:
            self._told()

    def during(self, read):
        """What `read` returns, called with the images watched, and the gap told."""
        if not self.pending:
            return read()
        _forget(self._volume)
        try:
            return self._watching(read)
        finally:
            self._told()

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


KEPT = 4096                 # places kept of one file before they are joined
_reading: ContextVar = ContextVar("cdexp_never_read_look", default=None)


def note(disk, offset: int, length: int) -> None:
    """Called by an image that keeps a record of what was not read, for each read it answered: the file being looked at
    hears of it."""
    look = _reading.get()
    if look is not None:
        look.asked(disk, offset, length)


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
    found = getattr(disk, "cdexp_images_beneath", None)
    if isinstance(found, list):
        return found
    first = _own(disk)
    found = [at for at in _reached(disk)
             if (at is first or hasattr(type(at), "unread_sectors") or "unread_sectors" in vars(at)) and recorded(at)]
    try:
        disk.cdexp_images_beneath = found
    except AttributeError:
        pass
    return found


def _forget(volume) -> None:
    """Drop what the volume's readers keep of data read before: a file read from there would ask nothing of the image.
    That is a block of a RAID's, a logical volume's or a shadow copy's stream (dissect's), EROFS's packed file, the
    chunks of a deduplicated volume's stores, and the records and nodes a file system's reader keeps (functools'
    caches): with those kept, a file whose record is on such a sector was said to be the first time it was read, and
    not again."""
    fs = getattr(volume, "fs", None)
    kept = getattr(volume, "cdexp_streams", None)
    if kept is None:
        kept = volume.cdexp_streams = (
            [at for first in (volume.fh, fs) for at in _reached(first) if isinstance(at, AlignedStream)],
            [value for at in _reached(fs) for value in list(getattr(at, "__dict__", {}).values())
             if isinstance(value, _CACHE)])
    for stream in kept[0]:
        with stream._lock:                  # a RAID's stream is under every volume on it, and another may be reading
            stream._buf = None
    for cache in kept[1]:
        cache.cache_clear()
    if getattr(fs, "_packed_ino", None) is not None:
        fs._packed_ino = None               # with it go the packed file's map and the block of it last unpacked
    for cache in (*(store._chunks for store in (getattr(fs, "_cdexp_dedup_stores", None) or {}).values()),):
        if cache:
            cache.clear()


def _name(image) -> str:
    """What an image under the disk is called, for the places in it."""
    files = (getattr(image, held, None) for held in ("segments", "files", "containers"))
    for first in (*(held[0] for held in files if held), image):
        name = getattr(getattr(first, "fh", first), "name", None)
        if isinstance(name, str) and name:
            return re.sub(r"[;,\s]+", " ", re.split(r"[/\\]", name)[-1])
    return "an image under this one"


NOT_KNOWN = ("not known without reading it: the image has sectors its acquisition could not read, and where this "
             "lies on the disk is not known")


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

    return "; ".join(filter(None, (gap.said(), files.second_fat_said(volume, entry))))


def hash_of(volume, disk, entry) -> str:
    """The SHA-256 of a file's contents; files.NeverRead where it would not be the file's."""
    from . import case, files

    look = Look(volume, disk, entry)
    found = "" if look.gap else look.during(lambda: case.sha256_of(files.open_entry(volume, entry)[0]))
    if look.gap:
        raise files.NeverRead(f"not hashed: {said_with(look.gap, volume, entry)}")
    return found
