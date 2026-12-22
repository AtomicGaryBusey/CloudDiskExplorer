"""Bounded work over evidence, in one place: what the commit security reviews kept finding, by hand, each time.

Evidence is the attacker's input. Three patterns came back again and again (15 of 78 commits on 2026-12-19 were
review follow-ups of them): a cap that drops what is past it without a word, a cap on the wrong count (entries
gathered, not distinct values, or groups, not rows held), and a time from the evidence converted to a date without a
guard, so one forged value ends the whole run. These helpers make the bounded form the easy one:

- `Capped`: keeps the first `limit` items, counts the rest, and says so (`more()`, `said()`).
- `Distinct`: keeps the first `limit` distinct values in order, counts the distinct ones past it.
- `local_time`: a nanosecond time from the evidence as a datetime, or None (with the reason) where no clock
  holds it; `utc` and `utc_text` take seconds. All count from the epoch, as Windows' fromtimestamp refuses any time
  before 1970 or past January 3001 with OSError.
- `wildcard`: a * and ? pattern as a compiled regex whose work grows with the text, not with a power of its stars.

tests/test_bounded.py holds the raw forms (`len(x) < MAX_...` caps, bare `fromtimestamp`) at their count of
2026-12-19: new code uses these helpers, and the count only goes down as old code moves over.
"""
from __future__ import annotations

import datetime
import re


class Capped:
    """The first `limit` items, and a count of those past it: nothing dropped in silence."""

    __slots__ = ("items", "limit", "dropped")

    def __init__(self, limit: int):
        self.items: list = []
        self.limit = limit
        self.dropped = 0

    def add(self, item) -> bool:
        """Keep `item` if there is room; count it otherwise. True when kept."""
        if len(self.items) < self.limit:
            self.items.append(item)
            return True
        self.dropped += 1
        return False

    def __len__(self) -> int:
        return len(self.items)

    def __iter__(self):
        return iter(self.items)

    def more(self) -> str:
        """" and N more" where some were dropped, else ""."""
        return f" and {self.dropped} more" if self.dropped else ""

    def said(self, sep: str = ", ", show=str) -> str:
        """The items kept, joined, and how many more there were."""
        return sep.join(show(item) for item in self.items) + self.more()


class Distinct:
    """The first `limit` distinct values, in the order first seen, and a count of the distinct ones past it (a value
    seen again is never counted twice). Its memory is bounded by `limit`, as values past it are only counted: a
    value past the cap seen twice is counted twice, said as "at least"."""

    __slots__ = ("values", "limit", "dropped")

    def __init__(self, limit: int):
        self.values: dict = {}
        self.limit = limit
        self.dropped = 0

    def add(self, value) -> bool:
        if value in self.values:
            return True
        if len(self.values) < self.limit:
            self.values[value] = None
            return True
        self.dropped += 1
        return False

    def __len__(self) -> int:
        return len(self.values)

    def __iter__(self):
        return iter(self.values)

    def more(self) -> str:
        return f" and at least {self.dropped} more" if self.dropped else ""

    def said(self, sep: str = ", ", show=str) -> str:
        return sep.join(show(value) for value in self.values) + self.more()


def wildcard(pattern: str) -> re.Pattern:
    """`pattern` (* any text, ? one character, all else itself, ignoring case) for fullmatch. Each piece between two
    stars is taken at its first place and never tried again ((?>...)): a later place can match nothing the first
    cannot. With a plain ".*" per star every further star made a path that does not match some ten times slower."""
    first, *rest = ("".join("." if c == "?" else re.escape(c) for c in piece) for piece in pattern.split("*"))
    if rest:
        first += "".join(f"(?>.*?{piece})" for piece in rest[:-1] if piece) + ".*" + rest[-1]
    return re.compile(first, re.IGNORECASE | re.DOTALL)


EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def utc(seconds) -> datetime.datetime:
    """`seconds` since 1970 UTC as a datetime, the same on every platform: by arithmetic, as Windows' fromtimestamp
    refuses any time before 1970 or past January 3001 with OSError. Raises OverflowError outside years 1 to 9999."""
    return EPOCH + datetime.timedelta(seconds=seconds)


def utc_text(seconds, form: str = "%Y-%m-%dT%H:%M:%SZ") -> str:
    """The same as text; a value no clock holds is given as it is, so a forged one is seen and stops nothing."""
    try:
        return utc(seconds).strftime(form)
    except (OverflowError, ValueError):
        return f"{seconds} s since 1970 (out of range)"


def local_time(ns, zone=None) -> tuple[datetime.datetime | None, str | None]:
    """A time from the evidence, nanoseconds since 1970 UTC, as a datetime on `zone`'s clock (UTC where None):
    (the datetime, None), or (None, why) where it cannot be held: outside years 1 to 9999, or not a
    number. Never raises for the evidence's value."""
    if ns is None:
        return None, "no time recorded"
    try:
        at = utc(int(ns) / 1e9)
        return (at.astimezone(zone) if zone is not None else at), None
    except (OverflowError, ValueError, OSError, TypeError) as exc:
        return None, f"out of range ({ns}): {type(exc).__name__}"
