"""A limit on the bytes that one piece of work asks its remote sources for.

An estimate (hashplan.py) is a count made before: a page that several files share is fetched again when the cache could not
keep it, a request that fails is made again, and what is read ahead comes on top. So whoever has to stay under an amount
gives it as a limit, and each request for bytes of a disk is counted before it is made, every try of it, by the length it
asks for: a source sends no more than that (blob.ask). The request that would go over is not made, and the work ends there.

`Reached` is not an Exception: code that reports per-item errors and goes on would list every file after it as unreadable.

Not counted: requests that ask for no bytes of the disk (its size, the lists of its ranges in use), and a page that other
work was fetching already."""

from __future__ import annotations

import contextlib
import contextvars
import threading


class Reached(BaseException):
    """The next request would go over the limit. The work is not whole."""


class NotKept(Reached):
    """What a source is asked for cannot be counted, so no limit, however high, would be kept."""


class Limit:
    """At most `most` bytes. Every thread that reads for the work counts in it (account.handed, a copied context)."""

    def __init__(self, most: int):
        self.most, self.asked, self.reached, self.why = most, 0, False, ""
        self._lock = threading.Lock()

    def take(self, length: int) -> None:
        with self._lock:
            if not self.reached and self.asked + length <= self.most:
                self.asked += length
                return
            self.reached = True         # and nothing after it is asked for either, however small
        raise self.ended()

    def ended(self) -> Reached:
        if self.why:
            return NotKept(f"stopped, as the limit of {self.most} bytes could not be kept: {self.why}")
        return Reached(f"stopped before it asked the remote source for more than the {self.most} bytes allowed "
                       f"({self.asked} asked for)")

    @contextlib.contextmanager
    def held(self):
        """Around the whole work. It ends as Reached also where something on the way (a parser, a library in C) made an
        error of its own of that, or nothing at all."""
        token = _limit.set(self)
        try:
            yield self
        except (Exception, SystemExit) as exc:
            if self.reached:
                raise self.ended() from exc
            raise
        finally:
            _limit.reset(token)
        if self.reached:
            raise self.ended()


_limit: contextvars.ContextVar[Limit | None] = contextvars.ContextVar("cdexp_fetch_limit", default=None)


def held(most: int | None):
    """Limit(most).held(), or nothing where there is no limit."""
    return contextlib.nullcontext() if most is None else Limit(most).held()


def still_there() -> None:
    """Raise Reached where the limit was: see account.still_there."""
    limit = _limit.get()
    if limit is not None and limit.reached:
        raise limit.ended()


def cannot_count(why: str) -> None:
    """What a source is asked for cannot be counted: under a limit the work ends here, as nothing would hold it."""
    limit = _limit.get()
    if limit is not None:
        with limit._lock:
            if not limit.reached:
                limit.reached, limit.why = True, why
        raise limit.ended()


def take(length: int) -> None:
    """`length` bytes are about to be asked for."""
    limit = _limit.get()
    if limit is not None:
        limit.take(length)
