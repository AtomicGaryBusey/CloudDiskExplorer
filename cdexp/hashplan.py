"""What `diff --hash` would read, counted before it is run (diff --hash-estimate): files and bytes under each maximum
size, for the two volumes and for each disk image inside them, from the indexes and the files' runs. No file's contents
are read.

diff itself decides what is compared, by the same code as a real run: where that would hash a file it tells a Place
instead. Two kinds of reads are kept apart. A pair of the same size at one path is always hashed ("sure"). A file that
left one path is hashed against files of its size that appeared elsewhere, and which of them are read depends on what
the contents turn out to be: those are "possible", each counted once, the most a run can read (a run reads each once).

What is fetched is known for a remote source only, and only for files whose place on the disk is known: each file's
ranges go through the disk's own prefetch with nothing fetched (blob.planning), and the pages it would ask for that
are not in the cache yet are counted, each once however many files share it."""

from __future__ import annotations

from . import blob, files
from .ops import DIFF_ESTIMATE_COLUMNS

KIB, MIB, GIB = 1 << 10, 1 << 20, 1 << 30
# The maximum sizes shown. With the caller's own and "no maximum" at most 15, as a page's mark is 4 bits a side
LIMITS = (4 * KIB, 64 * KIB, MIB, 4 * MIB, 16 * MIB, 64 * MIB, 256 * MIB, GIB, 4 * GIB, 16 * GIB, 64 * GIB)
MAX_PLACED = 200_000            # files whose runs are read for the fetch, over the whole estimate
MAX_PAGE_VISITS = 50_000_000    # pages looked at for it: crafted files can each name the whole disk
CHUNK = 1 << 12                 # pages in one piece of a reader's marks


def keeps_pages(reader) -> bool:
    """Whether what a remote reader fetches is kept, so that a page is fetched once: not from a source with no strong
    version marker, one larger than any cloud's disk, or once the cache's disk refused a page."""
    return reader.reuse and reader.store is not None and reader.store.failed is None


class _Pages:
    """For each page of the remote readers, the smallest limit (its number in Plan.limits, from 1) that fetches it for
    side A (the low 4 bits) and for side B (the high 4), 0 when that side does not."""

    def __init__(self):
        self.marks: dict = {}       # (source, page size) -> {chunk number: bytearray(CHUNK)}
        self.sizes: dict = {}       # (source, page size) -> the source's size

    def mark(self, key, page: int, side: int, limit: int) -> None:
        chunk = self.marks[key].get(page // CHUNK)
        if chunk is None:
            chunk = self.marks[key][page // CHUNK] = bytearray(CHUNK)
        at, shift = page % CHUNK, 4 * side
        now = chunk[at] >> shift & 15
        if not now or limit < now:
            chunk[at] = chunk[at] & ~(15 << shift) | limit << shift

    def merge(self, other: _Pages) -> None:
        for key, chunks in other.marks.items():
            self.marks.setdefault(key, {})
            self.sizes[key] = other.sizes[key]
            for number, chunk in chunks.items():
                for at, mark in enumerate(chunk):
                    for side in (0, 1):
                        if limit := mark >> 4 * side & 15:
                            self.mark(key, number * CHUNK + at, side, limit)

    def bytes_under(self, limits: int) -> list[tuple[int, int, int]]:
        """(A, B, both with a shared page once) fetched under each limit, in order."""
        found = [[0, 0, 0] for _ in range(limits + 1)]
        for key, chunks in self.marks.items():
            page, size = key[1], self.sizes[key]
            for number, chunk in chunks.items():
                for at, mark in enumerate(chunk):
                    if not mark:
                        continue
                    length = min(page, size - (number * CHUNK + at) * page)
                    a, b = mark & 15, mark >> 4
                    if a:
                        found[a][0] += length
                    if b:
                        found[b][1] += length
                    found[min(a or 15, b or 15)][2] += length
        out, total = [], [0, 0, 0]
        for row in found[1:]:
            total = [x + y for x, y in zip(total, row)]
            out.append(tuple(total))
        return out


class Plan:
    """One estimate: its limits, and a Place for the volumes and for each image inside them."""

    def __init__(self, cap: int | None = None):
        self.cap = cap
        self.limits: list = sorted({*LIMITS, *([] if cap is None else [cap])}) + [None]
        self.places: list[Place] = []
        self.pages = _Pages()
        self.placed = self.visits = 0
        self.remote = False         # a remote source was found under a disk
        self.asks_again = False     # one whose pages are not kept: a shared page is fetched each time it is read
        self.not_kept = False       # one that keeps no pages, whatever the reason (look): the same
        self.readers: dict = {}     # id -> each remote reader found under a disk, or asked for a file's pages
        self.stopped = False        # a bound was hit: the rest of the files count as not placed

    def look(self, *readers) -> None:
        """Whether these readers keep their pages; with none given, all seen so far once more, as the cache's disk can
        have refused a page since."""
        for reader in readers:
            self.readers[id(reader)] = reader
        for reader in readers or self.readers.values():
            self.asks_again |= not reader.reuse
            self.not_kept |= not keeps_pages(reader)

    def place(self, where: str) -> Place:
        found = Place(self, where)
        self.places.append(found)
        return found

    def drop(self, where: str) -> None:
        """Leave out a place whose comparison failed part way: what it counted is not what a run would read."""
        self.places = [place for place in self.places if place.where != where]

    def limit_of(self, size: int) -> int:
        """The number, from 1, of the smallest limit a file of `size` bytes is read under."""
        return next(n for n, limit in enumerate(self.limits, 1) if limit is None or size <= limit)

    def rows(self) -> list[dict]:
        """One row per place and limit, up to the first limit that takes every file, and the caller's own; then
        "(all)", the places together, when there are images."""
        self.look()
        top = max([place.top for place in self.places] or [0])
        out = []
        for place in self.places:
            out += self._table(place, top)
        if len(self.places) > 1:
            together = Place(self, "(all)")
            together.counts = [[sum(x) for x in zip(*rows)] for rows in zip(*(place.counts for place in self.places))]
            together.known = [sum(x) for x in zip(*(place.known for place in self.places))]
            together.fetched = self.pages.bytes_under(len(self.limits))
            out += self._table(together, top)
        return out

    def _table(self, place: Place, top: int) -> list[dict]:
        out, total = [], [0] * 8
        for n, limit in enumerate(self.limits, 1):
            total = [x + y for x, y in zip(total, place.counts[n])]
            if n > top and limit is not None and limit != self.cap:
                continue            # every file is under a smaller limit already
            fetch = [None] * 5
            if self.remote:
                # null for a side none of whose files' places are known (a shadow copy's): a 0 would read as free
                a, b, both = place.fetched[n - 1]
                a, b = (None if total[6] and not place.known[side] else x for side, x in enumerate((a, b)))
                fetch = [a, b, both if a is not None or b is not None else None, *total[6:]]
            out.append(dict(zip(DIFF_ESTIMATE_COLUMNS, (place.where, limit, *total[:6], *fetch))))
        return out


class Place:
    """The files one comparison would hash: the two volumes', or those of the image at `where` on each side."""

    def __init__(self, plan: Plan, where: str):
        self.plan, self.where = plan, where
        # by limit number: files and bytes of A, of B, possible, and those whose fetch is not known
        self.counts = [[0] * 8 for _ in range(len(plan.limits) + 1)]
        self.pages = _Pages()
        self.fetched: list = []     # _Pages.bytes_under, once finished
        self.known = [0, 0]         # files of each side whose fetch is known
        self.top = 0                # the largest limit number a file needed
        self.unmapped = False       # set by blob.not_mapped while a file's ranges are mapped
        self._side = self._limit = 0
        self._told = False
        self._remote: dict = {}     # id(disk) -> whether a remote reader is under it

    def add(self, session, row, side: int, judged: int, possible: bool = False) -> None:
        """A file `side` (0: A, 1: B) would read, under every limit of at least `judged` bytes: the size diff holds
        against --hash-max-size, which for a move is the other file's."""
        size, limit = max(0, row["size"] or 0), self.plan.limit_of(max(0, judged or 0))
        self.top = max(self.top, limit)
        at = 4 if possible else 2 * side
        self.counts[limit][at] += 1
        self.counts[limit][at + 1] += size
        if size:
            self._fetch(session, row, side, limit, size)

    def _fetch(self, session, row, side: int, limit: int, size: int) -> None:
        plan, disk = self.plan, session.disk
        remote = self._remote.get(id(disk))
        if remote is None:
            readers, whole = blob.readers_found(disk)
            remote = self._remote[id(disk)] = bool(readers) or not whole     # not all looked at: one can be remote
            plan.remote |= remote
            plan.look(*readers)
        if not remote:
            return
        ranges = None
        if plan.placed < MAX_PLACED and plan.visits < MAX_PAGE_VISITS:
            plan.placed += 1
            ranges = files.fetch_ranges(session.volume, row)
        else:
            plan.stopped = True
        if ranges == []:
            self.known[side] += 1
            return                  # held in its own record, or none of it on the disk
        known = False
        if ranges:
            self._side, self._limit, self._told, self.unmapped = side, limit, False, False
            try:
                with blob.planning(self):
                    disk.prefetch_ranges(ranges)
                known = self._told and not self.unmapped
            except Exception:       # noqa: BLE001 - a damaged image's tables: this file's fetch is not known
                known = False
        if known:
            self.known[side] += 1
        else:
            self.counts[limit][6] += 1
            self.counts[limit][7] += size

    def finish(self) -> None:
        self.fetched = self.pages.bytes_under(len(self.plan.limits))
        self.plan.pages.merge(self.pages)
        self.pages = _Pages()       # counted: given back before the next image

    def wanted(self, reader, spans) -> None:
        """The pages a remote reader would fetch for the file being mapped (blob.planning)."""
        plan = self.plan
        self._told = True
        plan.look(reader)
        key = (getattr(reader, "identity", None) or id(reader), reader.page)
        self.pages.marks.setdefault(key, {})
        self.pages.sizes[key] = reader.size
        for first, stop in spans:
            for page in range(first, stop):
                plan.visits += 1
                if plan.visits > MAX_PAGE_VISITS:
                    plan.stopped = self.unmapped = True
                    return
                if not reader.has_page(page):
                    self.pages.mark(key, page, self._side, self._limit)
