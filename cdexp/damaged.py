"""Reading a table that a damaged place lies in: every sector that can be read, and which cannot.

A damaged part of an image raises an error when it is read, and must: a file's contents are never given with zeros in
their place. A file system's tables are read in large pieces, though, and one bad sector in a piece of 16 MB must cost
the records in that sector, not the volume. `around` reads such a piece again, smaller and smaller, and says which
sectors gave nothing; what the caller does with those is to be said to the user.

A source that does not answer (blob.RemoteError, a network's errors) is not damage (unread.damage): it is raised as ever."""

from __future__ import annotations

from bisect import bisect_left, bisect_right

from dissect.util.stream import RangeStream

from .bounded import Capped
from .unread import SECTOR, damage

MAX_FAILED = 1 << 16        # reads that failed, of one `around` that is given no budget: past it a piece that fails is
                            # given up whole, and those after it are tried
MAX_TABLE = 1 << 20         # of a whole $MFT


class Budget:
    """How many reads may still fail, for every `around` it is given to: a failing disk can take seconds over each, and
    a crafted volume can name one bad place in many folders. When it is spent a piece that fails is not divided, and
    nothing after it in that call is tried: `stopped` is where that was (None: all was tried), `spent` whether it ever
    came to that. What was not looked at is to be said to be so.

    A sector that failed is not asked for again: folders that name one damaged place each had it read, sector by sector,
    and past the budget still a read each (the Daybreak review, 2026-12-25). After as many more failed reads as were
    allowed nothing is read at all: `ended`."""

    def __init__(self, left: int):
        self.left, self.stopped, self.spent = left, None, False
        self.limit = left
        self.divided = 4 * left                 # pieces divided at sectors known to be bad: no read, and still work
        self._known: dict[int, tuple] = {}      # id(stream): (the stream, the starts of its bad parts, their ends)

    @property
    def ended(self) -> bool:
        return self.left <= -self.limit

    def note(self) -> str:
        """What a check says when it is `spent`."""
        return (f"{self.limit} reads failed: after that a place that failed was not divided further, so more is said to be "
                f"unread than the damaged sectors" + (f", and after {2 * self.limit} nothing more was read" if self.ended else ""))

    def failed(self, stream, at: int, size: int) -> None:
        """These bytes of `stream` cannot be read."""
        _, starts, ends = self._known.setdefault(id(stream), (stream, [], []))
        end = at + size
        first, last = bisect_left(ends, at), bisect_right(starts, end)      # those it touches are joined to it
        if first < last:
            at, end = min(at, starts[first]), max(end, ends[last - 1])
        starts[first:last], ends[first:last] = [at], [end]

    def ask(self, stream, at: int, size: int) -> None:
        """Raises _Known if one of these bytes is known not to be readable."""
        if (known := self._known.get(id(stream))) is None:
            return
        _, starts, ends = known
        n = bisect_right(ends, at)
        if n < len(starts) and starts[n] < at + size:
            raise _Known(size if starts[n] <= at and at + size <= ends[n] else 0)


class _Known(Exception):
    """Bytes asked for that failed before. `size`: how many were asked for, if all of them did."""

    def __init__(self, size: int):
        super().__init__(size)
        self.size = size


def exact(stream, at: int, size: int, budget: Budget | None = None) -> bytes:
    """`size` bytes of `stream` at `at`, asking its source for those alone: dissect's streams read whole clusters, so
    that one bad sector took the records beside it."""
    if at < 0 or size <= 0:                     # a negative size would read to the end of what lies under the stream
        return b""
    if type(stream) is RangeStream:             # which reads 8 KiB at a time
        left = size if stream.size is None else min(size, stream.size - at)
        return exact(stream._fh, stream.offset + at, left, budget)
    if not (hasattr(stream, "runlist") and hasattr(stream, "_fh")):
        if budget is None:
            stream.seek(at)
            return stream.read(size)
        budget.ask(stream, at, size)
        try:
            stream.seek(at)
            return stream.read(size)
        except OSError as exc:
            # of a read that lies in two sectors, one may be good: it is divided, or asked for again
            if at // SECTOR == (at + size - 1) // SECTOR and damage(exc) is not None:
                budget.failed(stream, at, size)
            raise
    end = min(at + size, stream.size)
    out, start, unit = [], 0, stream.block_size
    for block, count in stream.runlist:
        stop = start + count * unit
        low, high = max(at, start), min(end, stop)
        if low < high:
            if block is None:
                out.append(bytes(high - low))
            else:
                out.append(exact(stream._fh, block * unit + low - start, high - low, budget))
                if len(out[-1]) < high - low:
                    break                       # the image ends here: nothing after it is in its place
        start = stop
        if start >= end:
            break
    return b"".join(out)


def around(stream, at: int, size: int, budget: Budget | None = None) -> tuple[bytes, list[tuple[int, int]]]:
    """(the bytes, [(first byte, end) of each part that cannot be read]), those parts as zeros in the bytes. Offsets
    are the stream's. Shorter than `size` where the stream ends. The last part is one not looked at when `budget`, which
    each read that fails is charged to, says that it `stopped`."""
    given = budget is not None
    budget = budget if given else Budget(MAX_FAILED)
    budget.stopped = None
    if given and budget.ended and size > 0:
        budget.stopped = at
        return bytes(size), [(at, at + size)]
    out, bad = [], []
    pieces = [(at, size)]
    while pieces:
        start, length = pieces.pop()
        if budget.stopped is not None:
            out.append(bytes(length))
            bad[-1] = bad[-1][0], start + length
            continue
        try:
            data = exact(stream, start, length, budget)
        except (OSError, _Known) as exc:
            half = (start + length // 2) // SECTOR * SECTOR
            if half <= start and (start // SECTOR + 1) * SECTOR < start + length:
                half = (start // SECTOR + 1) * SECTOR       # less than two sectors, and yet in two
            known = isinstance(exc, _Known)
            if known:
                left = 1
                if exc.size != length and start < half:
                    left = budget.divided = budget.divided - 1
                else:
                    half = start                # all of it failed before: nothing to divide, and nothing is charged
            elif damage(exc) is None:
                raise
            else:
                left = budget.left = budget.left - 1
            if start < half and left > 0:
                pieces += [(half, start + length - half), (start, half - start)]
                continue
            if given and left <= 0:
                budget.stopped, budget.spent = start, True
            data = bytes(length)
            if bad and bad[-1][1] == start:
                bad[-1] = bad[-1][0], start + length
            else:
                bad.append((start, start + length))
        out.append(data)
        if len(data) < length:
            break
    return b"".join(out), bad


class Ends:
    """The folders of a volume whose entries end where a whole sector of zeros begins. One whose last sector was overwritten
    looks so, and one that only ends there: alone it says nothing, beside clusters that nothing names it does."""

    def __init__(self):
        self.folders = Capped(20)

    def met(self, path: str, data, at: int | None) -> None:
        """`at`: where the folder's entries end in `data`; None at the end of it."""
        if at is not None and at % 512 == 0 and not any(data[at:at + 512]):
            self.folders.add(path)

    def said(self, also: str = "") -> str:
        """`also`: which other sound folders look so on this file system."""
        count = len(self.folders) + self.folders.dropped
        return (f"what named the clusters that nothing reaches can have been in {count} folder(s) whose entries end where a "
                f"whole sector of zeros begins, as they do when that sector was overwritten (about one sound folder in 16 "
                f"ends so too{also}): {self.folders.said()}")


class Gaps:
    """The parts of some bytes that could not be read (around's), joined, and asked about by place."""

    def __init__(self, parts):
        self.parts: list[tuple[int, int]] = []
        for start, end in sorted(parts):
            if self.parts and start <= self.parts[-1][1]:
                self.parts[-1] = self.parts[-1][0], max(end, self.parts[-1][1])
            elif start < end:
                self.parts.append((start, end))
        self.starts = [start for start, _ in self.parts]
        self.size = sum(end - start for start, end in self.parts)

    def __bool__(self):
        return bool(self.parts)

    def over(self, start: int, end: int) -> bool:
        """Whether any of [start, end) could not be read."""
        found = bisect_left(self.starts, end)
        return found > 0 and self.parts[found - 1][1] > start

    def without(self, other: Gaps) -> Gaps:
        """What is in these parts and not in `other`'s, in one pass over both."""
        out, at = [], 0
        for start, end in self.parts:
            while at < len(other.parts) and other.parts[at][1] <= start:
                at += 1
            here = at
            while here < len(other.parts) and other.parts[here][0] < end:
                if start < other.parts[here][0]:
                    out.append((start, other.parts[here][0]))
                start = other.parts[here][1]
                here += 1
            at = max(at, here - 1)                  # the last one can reach into the next part
            if start < end:
                out.append((start, end))
        return Gaps(out)


def pieces(stream, places, size: int, budget: Budget) -> tuple[bytes, Gaps]:
    """(the `size` bytes at each of `places`, one after another, what of them could not be read), as `around`. The gaps
    count from the first byte given."""
    out, gaps, length = [], [], 0
    for place in places:
        data, bad = around(stream, place, size, budget)
        gaps += [(start - place + length, end - place + length) for start, end in bad]
        out.append(data)
        length += len(data)
    return b"".join(out), Gaps(gaps)


class Exactly:
    """A stream whose read, when it meets damage, asks for its own bytes alone (see exact) before it fails."""

    def __init__(self, stream):
        self.stream = stream

    def __getattr__(self, name):
        if name == "stream":
            raise AttributeError(name)
        return getattr(self.stream, name)

    def read(self, n: int = -1) -> bytes:
        at = self.stream.tell()
        try:
            return self.stream.read(n)
        except OSError as exc:
            if damage(exc) is None or n is None or n < 0:
                raise
        data = exact(self.stream, at, n)
        self.stream.seek(at + len(data))
        return data
