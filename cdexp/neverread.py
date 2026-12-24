"""Bytes of a disk image that nobody read: the sectors its acquisition could not read, as the image itself records them
(EWF's error table, AFF's missing pages, AFF4's unreadable data).

Reading them succeeds. The image gives something in their place (zeros, mostly), so a file on them is copied and hashed
like any other, and nothing in its bytes says that some are not the evidence's. Here a file's place on the disk is
held against the image's record, so whoever copies or hashes it can say so. This is not cdexp/unread.py, which is about
reads that fail (a damaged part of an image, a bad sector of a local drive): there the reader gets an error, here it
gets bytes. The two know nothing of each other.
"""

from __future__ import annotations

import json
from array import array
from bisect import bisect_right
from dataclasses import dataclass, field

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
    spots: list = field(default_factory=list)       # (offset in the file or None, offset on the disk, length)
    more: int = 0               # places past MAX_SPOTS
    part: bool = False          # of a range of the file that was read, not of all of it

    def add(self, at: int | None, disk_at: int, length: int) -> None:
        self.bytes += length
        if self.spots:
            last = self.spots[-1]
            if last[1] + last[2] == disk_at and (at is None if last[0] is None else at == last[0] + last[2]):
                self.spots[-1] = (last[0], last[1], last[2] + length)
                return
        if len(self.spots) < MAX_SPOTS:
            self.spots.append((at, disk_at, length))
        else:
            self.more += 1

    def said(self) -> str:
        """In words, with no "; " in them (a manifest's notes are parted by it) and nothing on what is there instead:
        zeros in the image, but noise once an encrypted volume is decrypted. files.NOT_WHOLE_NOTES knows how it
        begins."""
        places = ", ".join((f"file bytes {at}-{at + n - 1} at " if at is not None else "") +
                           f"disk bytes {disk_at}-{disk_at + n - 1}" for at, disk_at, n in self.spots)
        what = "the bytes it is stored in" if self.stored else f"the {self.of} bytes read" if self.part else \
            f"its {self.of} bytes"
        return (f"{self.bytes} of {what} lie on sectors the acquisition could not read, so are not the evidence's: "
                f"{places}" + (f", and {self.more} more places" if self.more else ""))


def of_file(volume, disk, entry, stream: str = "", size: int | None = None, attr_type: int | None = None,
            start: int = 0, length: int | None = None, raw: bool = False) -> Gap | None:
    """What of a file's contents (or a stream's) nobody read, from where its data lies: none of it is read. With
    `start` and `length`, of that range of it (of all it is stored in, where that cannot be told apart). None for
    nothing, for an image with no record, and where the file's place on the disk is not known (files.placed)."""
    record = recorded(disk)
    if not record:
        return None
    from . import files

    found = files.placed(volume, entry, stream, size, attr_type, raw)
    if found is None:
        return None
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


def of_entry(volume, disk, entry) -> list[tuple[str, Gap]]:
    """The gaps of a file and of its alternate streams, as (stream name, "" for the contents; its Gap)."""
    if entry["kind"] != "file" or not recorded(disk):
        return []
    found = [(name, of_file(volume, disk, entry, name)) for name in ("", *json.loads(entry["streams"] or "{}"))]
    return [(name, gap) for name, gap in found if gap]


def refuse_hash(volume, disk, entry) -> None:
    """Raise files.NeverRead where a hash of the contents would not be the file's."""
    gap = of_file(volume, disk, entry)
    if gap:
        from . import files

        raise files.NeverRead(f"not hashed: {gap.said()}")
