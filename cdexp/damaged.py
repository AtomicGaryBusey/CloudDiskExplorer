"""Reading a table that a damaged place lies in: every sector that can be read, and which cannot.

A damaged part of an image raises an error when it is read, and must: a file's contents are never given with zeros in
their place. A file system's tables are read in large pieces, though, and one bad sector in a piece of 16 MB must cost
the records in that sector, not the volume. `around` reads such a piece again, smaller and smaller, and says which
sectors gave nothing; what the caller does with those is to be said to the user.

A source that does not answer (blob.RemoteError, a network's errors) is not damage (unread.damage): it is raised as ever."""

from __future__ import annotations

from bisect import bisect_left

from dissect.util.stream import RangeStream

from .unread import SECTOR, damage

MAX_FAILED = 1 << 16        # reads that failed, of one `around` that is given no budget: past it a piece that fails is
                            # given up whole, and those after it are tried
MAX_TABLE = 1 << 20         # of a whole $MFT


class Budget:
    """How many reads may still fail, for every `around` it is given to: a failing disk can take seconds over each, and
    a crafted volume can name one bad place in many folders. When it is spent a piece that fails is not divided, and
    nothing after it in that call is tried: `stopped` is where that was (None: all was tried), `spent` whether it ever
    came to that. What was not looked at is to be said to be so."""

    def __init__(self, left: int):
        self.left, self.stopped, self.spent = left, None, False


def exact(stream, at: int, size: int) -> bytes:
    """`size` bytes of `stream` at `at`, asking its source for those alone: dissect's streams read whole clusters, so
    that one bad sector took the records beside it."""
    if at < 0 or size <= 0:                     # a negative size would read to the end of what lies under the stream
        return b""
    if type(stream) is RangeStream:             # which reads 8 KiB at a time
        left = size if stream.size is None else min(size, stream.size - at)
        return exact(stream._fh, stream.offset + at, left)
    if not (hasattr(stream, "runlist") and hasattr(stream, "_fh")):
        stream.seek(at)
        return stream.read(size)
    end = min(at + size, stream.size)
    out, start, unit = [], 0, stream.block_size
    for block, count in stream.runlist:
        stop = start + count * unit
        low, high = max(at, start), min(end, stop)
        if low < high:
            if block is None:
                out.append(bytes(high - low))
            else:
                out.append(exact(stream._fh, block * unit + low - start, high - low))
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
    out, bad = [], []
    pieces = [(at, size)]
    while pieces:
        start, length = pieces.pop()
        if budget.stopped is not None:
            out.append(bytes(length))
            bad[-1] = bad[-1][0], start + length
            continue
        try:
            data = exact(stream, start, length)
        except OSError as exc:
            if damage(exc) is None:
                raise
            budget.left -= 1
            half = (start + length // 2) // SECTOR * SECTOR
            if start < half and budget.left > 0:
                pieces += [(half, start + length - half), (start, half - start)]
                continue
            if given and budget.left <= 0:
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
