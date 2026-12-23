"""Reading what may be damaged while looking for what a disk holds: the bytes, or why not.

A damaged part of a disk image (a qcow2 table, a VHDX block, a DMG chunk, a bad sector of a local drive) raises an
error when it is read, and must: zeros in its place would be evidence made up. But a detector asks many places what
they hold, and one it cannot read is no answer about the others. `Soft` is the view a detector reads through: a read
that meets damage gives the bytes before it, as a read at the end of a file does, never zeros, and `lost` keeps the
place and the reason, so that whoever says what was found can say what is not known. Only detectors read through it:
what opens a file system or a partition is given the disk itself (`hard`), whose reads stay errors.

A source that does not answer (blob.RemoteError, a network file system's errors) is not damage: it is raised as ever.
"""

from __future__ import annotations

import errno
import io
import re

from .bounded import Capped

SECTOR = 512
MAX_PLACES = 16             # places kept of one volume; those past them are counted
MAX_SAID = 3
# What a local drive or file system gives for a place it cannot read. Every other number is about the file as a whole or
# the network (ESTALE, ETIMEDOUT, EACCES, ...), and says nothing of the bytes.
_ERRNOS = {None, errno.EIO, *(getattr(errno, name) for name in ("ENODATA", "EILSEQ", "EUCLEAN", "EBADMSG")
                              if hasattr(errno, name))}
_WINDOWS = {23, 27, 483, 1117}      # a cyclic redundancy check, a sector not found, a device's hardware or I/O error


def damage(exc: BaseException) -> OSError | None:
    """The read error of a damaged place behind `exc` (itself, or what a parser made another error of), or None: a
    source that did not answer, or an error that is no read's."""
    seen, found = set(), None
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, OSError):
            from .blob import RemoteError

            if isinstance(exc, (RemoteError, TimeoutError, ConnectionError)) or \
                    type(exc).__module__.partition(".")[0] in ("requests", "urllib3", "botocore", "ssl", "socket"):
                return None
            if found is None and (getattr(exc, "winerror", None) in _WINDOWS or exc.errno in _ERRNOS):
                found = exc
        exc = exc.__cause__ or exc.__context__
    return found


class Lost:
    """The places of a disk or a volume that could not be read, with why."""

    def __init__(self):
        self.kept = Capped(MAX_PLACES)          # (first byte on the disk, end, reason)

    @property
    def places(self) -> list[tuple[int | None, int | None, str]]:
        return self.kept.items

    def __bool__(self):
        return bool(self.places)

    def add(self, at: int | None, length: int, exc: BaseException) -> None:
        """Keep [at, at + length), by whole sectors, joined to what is kept beside it for the same reason."""
        reason = " ".join(str(exc).split())[:200] or type(exc).__name__
        start, end = (None, None) if at is None else (at - at % SECTOR, at + max(1, length))
        end = None if end is None else -(-end // SECTOR) * SECTOR
        if at is None and any(why == reason for _, _, why in self.places):
            return
        for place in [p for p in self.places if p[2] == reason and p[0] is not None and at is not None
                      and p[0] <= end and start <= p[1]]:
            start, end = min(start, place[0]), max(end, place[1])
            self.places.remove(place)
        self.kept.add((start, end, reason))

    def join(self, other: Lost | None) -> None:
        for start, end, reason in list(other.places) if other else ():
            self.add(start, (end or 0) - (start or 0), Exception(reason))

    def said(self, already: str = "") -> str:
        """The places and the reasons, in words, but for the places the text `already` names; "" for none."""
        by_reason: dict[str, list[str]] = {}
        for start, end, reason in sorted(self.places, key=lambda p: (p[0] is None, p[0] or 0)):
            text = "a place" if start is None else f"{end - start} bytes at byte {start}"
            if not (reason in already and (start is None or re.search(rf"\b{text}\b", already))):
                by_reason.setdefault(reason, []).append(text)
        if not by_reason:
            return ""
        out = []
        for reason, places in list(by_reason.items())[:MAX_SAID]:
            more = f" and {len(places) - MAX_SAID} more" if len(places) > MAX_SAID else ""
            out.append(f"{', '.join(places[:MAX_SAID])}{more} ({'for the same reason' if reason in already else reason})")
        left = self.kept.dropped + sum(len(p) for p in list(by_reason.values())[MAX_SAID:])
        return "; ".join(out) + (f"; and {left} more" if left else "")


class Soft:
    """`fh` for a detector: see the module. `lost` is kept on `fh` itself (`lost_of`), so every detector asked about
    one volume adds to one account; with `own`, in an account of its own."""

    def __init__(self, fh, own: Lost | None = None):
        self.fh, self._pos = fh, 0
        self.lost = own if own is not None else lost_of(fh, make=True)

    def __getattr__(self, name):            # size, logical_sector, a note left on the disk, ...
        if name in ("fh", "lost"):
            raise AttributeError(name)
        return getattr(self.fh, name)

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        if whence == io.SEEK_CUR:
            offset, whence = self._pos + offset, io.SEEK_SET
        self.fh.seek(offset, whence)
        self._pos = self.fh.tell()
        return self._pos

    def _at(self, at: int, n: int) -> bytes:
        self.fh.seek(at)
        return self.fh.read(n)

    def read(self, n=-1):
        at = self._pos
        try:
            data = self._at(at, n)
        except OSError as exc:
            if damage(exc) is None:
                raise
            data = self._before(at, n, exc)
        self._pos = at + len(data)
        return data

    def _before(self, at: int, n: int, exc: OSError) -> bytes:
        """The bytes from `at` up to the damaged sector, whose place is noted."""
        if n is None or n < 0:
            n = max(0, self.seek(0, io.SEEK_END) - at)
        data, low, high = b"", 0, -(-(at % SECTOR + n) // SECTOR)       # sectors known to read; the first that is not
        while high - low > 1:
            middle = (low + high) // 2
            try:
                data = self._at(at, middle * SECTOR - at % SECTOR)
                low = middle
            except OSError as again:
                if damage(again) is None:
                    raise
                high, exc = middle, again
        first = at - at % SECTOR + low * SECTOR
        base = _base(self.fh)
        self.lost.add(None if base is None else base + first, SECTOR, damage(exc))
        return data

    def end(self, n: int) -> tuple[int, bytes]:
        """(where they start, the bytes) of the last `n` bytes, or of those after the last damaged sector in them."""
        size = self.seek(0, io.SEEK_END)
        start = max(0, size - n)
        self.seek(start)
        data = self.read(size - start)
        if len(data) == size - start or not self.missed(start, size - start):
            return start, data
        bad, good, data = start // SECTOR, -(-size // SECTOR), b""      # sectors: not all from `bad` reads, all from `good`
        while good - bad > 1:
            middle = (good + bad) // 2
            try:
                data = self._at(middle * SECTOR, size - middle * SECTOR)
                good = middle
            except OSError as exc:
                if damage(exc) is None:
                    raise
                bad = middle
        return min(size, good * SECTOR), data

    def missed(self, at: int, length: int) -> bool:
        """Whether [at, at + length) was asked for in vain, wholly or in part."""
        base = _base(self.fh)
        return base is not None and any(start is not None and start < base + at + length and base + at < end
                                        for start, end, _ in self.lost.places)

    def note(self, exc: BaseException) -> bool:
        """Keep the damage behind `exc`, met by a parser that reads the disk itself. False when it is no damage."""
        found = damage(exc)
        if found is None:
            return False
        at, length = getattr(found, "cdexp_place", None) or (None, 0)
        base = _base(self.fh)
        if at is not None and base is not None and at >= base:      # asked for again, to know which sector it was
            kept, before = self.tell(), self.fh.tell()
            self.seek(at - base)
            self.read(length)
            self.seek(kept)
            self.fh.seek(before)
            if self.missed(at - base, max(1, length)):
                return True
        self.lost.add(at, length, found)
        return True


def _base(fh) -> int | None:
    """Where on the disk `fh` starts, through windows onto it; None for a stream with an order of its own."""
    from .disk import SubFile

    base = 0
    while isinstance(fh, (SubFile, Soft)):
        base, fh = base + getattr(fh, "offset", 0) if isinstance(fh, SubFile) else base, \
            fh.parent if isinstance(fh, SubFile) else fh.fh
    return base


def place(exc: OSError, at: int, length: int) -> None:
    """Note on a read error where it was met, the first time (the innermost window's place is the disk's)."""
    if getattr(exc, "cdexp_place", None) is None:
        try:
            exc.cdexp_place = at, length
        except AttributeError:
            pass


def soft(fh) -> Soft:
    return fh if isinstance(fh, Soft) else Soft(fh)


def hard(fh):
    """What `soft` was given: every read of it that meets damage is an error."""
    while isinstance(fh, Soft):
        fh = fh.fh
    return fh


def lost_of(fh, make: bool = False) -> Lost | None:
    """What of `fh` its detectors could not read, or None."""
    found = getattr(hard(fh), "cdexp_lost", None)
    if found is None and make:
        found = Lost()
        try:
            hard(fh).cdexp_lost = found
        except AttributeError:
            pass
    return found
