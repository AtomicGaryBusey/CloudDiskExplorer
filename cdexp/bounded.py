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
- `Notes`: a reader's notes, the first `limit` of them and a count; `always` for one that must be seen.
- `Blocks`: a volume's folder blocks, each read once and a few times more; `Paths`: room for a listing's paths. A
  crafted image names one block in many folders, and nests long names, so that a few kilobytes fill the memory.
- `wildcard`: a * and ? pattern as a compiled regex whose work grows with the text, not with a power of its stars.

tests/test_bounded.py holds the raw forms (`len(x) < MAX_...` caps, bare `fromtimestamp`) at their count of
2026-12-19: new code uses these helpers, and the count only goes down as old code moves over.
"""
from __future__ import annotations

import bisect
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


class Table(dict):
    """A mapping of at most `limit` keys: `put` sets a value, or is False (and `full` True) where a new key has no
    room, `others` counting what shares the limit."""

    def __init__(self, limit: int):
        super().__init__()
        self.limit, self.full = limit, False

    def put(self, key, value, others: int = 0) -> bool:
        if key not in self and len(self) + others >= self.limit:
            self.full = True
            return False
        self[key] = value
        return True


MAX_JSON = 2_000_000            # values of one JSON text of evidence: about 200 MB of memory at most, but for its texts


def too_many_values(data: bytes | str, most: int) -> bool:
    """Whether a JSON text can hold more than `most` values, told before it is parsed: a list of `{},` takes 27 times its own size in memory. A comma in a
    text is counted as well, so a limit must be far above what real files have."""
    return sum(data.count(sign) for sign in ((",", "{", "[") if isinstance(data, str) else (b",", b"{", b"["))) > most


def short(text: str, most: int = 2000) -> str:
    """`text`, or its start and end when it is longer than `most`: a note that names a path thousands long."""
    return text if len(text) <= most else f"{text[:most // 2]} [...] {text[-(most // 2):]}"


class Notes(list):
    """A reader's notes for the examiner: the first `limit` as they come, then one line that counts the rest, so an
    image with a million damaged entries does not give a million notes. `always` adds one whatever came before: a
    listing that stopped early must not be lost among the notes that filled the list."""

    def __init__(self, limit: int = 1000):
        super().__init__()
        self.limit, self.kept, self.dropped, self.counted_at = limit, 0, 0, 0

    def append(self, text: str) -> None:
        if self.kept < self.limit:
            self.kept += 1
            super().append(short(text))
            return
        self.dropped += 1
        if self.dropped == 1:
            self.counted_at = len(self)
            super().append("")
        self[self.counted_at] = f"and {self.dropped} more notes, not listed"

    def always(self, text: str) -> None:
        super().append(text)


class Blocks:
    """The blocks of a volume's folders. A real volume gives each block to one folder, once; a crafted one can name a
    block of names in every folder it has, or a thousand times in one. The first `again` repeats are read again (the
    names are listed in each place that holds them), those past it are not: `take` says which, `notes` tells both."""

    __slots__ = ("first", "again", "repeats", "example")

    def __init__(self, again: int = 256):
        self.first: dict = {}
        self.again, self.repeats, self.example = again, 0, None

    def take(self, block, folder: str) -> bool:
        """Whether to read `block` for the folder at path `folder`."""
        before = self.first.get(block)
        if before is None:
            self.first[block] = folder
            return True
        self.repeats += 1
        if self.example is None:
            self.example = (block, before, folder)
        return self.repeats <= self.again

    @property
    def spent(self) -> bool:
        """Whether the repeats are so many that a folder made of them is no longer gone through."""
        return self.repeats > 1_000_000

    def notes(self) -> list[str]:
        if not self.repeats:
            return []
        block, before, folder = self.example
        return [f"{self.repeats} time(s) a folder names a block another folder has, or the same block twice, as no "
                f"undamaged volume does; the first: block {block} of {before}, named again by {folder}"
                + (f". Past the first {self.again} they were not read again: the names in them are listed only where "
                   f"the block was read first" if self.repeats > self.again else "")]


class Paths:
    """Room for the paths of one listing, in characters. A path is kept whole for each entry, so folders nested
    `n` deep hold n * n / 2 names: 3,000 of them in an image of 752 KB held 862 MB. A path longer than `longest`
    (Windows' limit, and the index's: such an entry was never shown) is refused, and those over 4,096 characters
    (Linux's PATH_MAX) have a room of their own, so a chain of long names does not use up the other entries'. The
    room is that of 10 million entries whose paths average 107 characters, ten times a phone's."""

    LONG = 4096

    __slots__ = ("longest", "room", "long_room", "refused", "example")

    def __init__(self, longest: int = 32767, room: int = 1 << 30, long_room: int = 1 << 27):
        self.longest, self.room, self.long_room = longest, room, long_room
        self.refused, self.example = 0, ""

    def take(self, path: str) -> bool:
        """Whether an entry with this path is listed."""
        size = len(path)
        if size > self.LONG:
            fits = size <= self.longest and size <= self.long_room
            self.long_room -= size if fits else 0
        else:
            fits = size <= self.room
            self.room -= size if fits else 0
        if not fits:
            self.refused += 1
            self.example = self.example or path[:120]
        return fits

    def notes(self) -> list[str]:
        return [f"{self.refused} entries are not listed, nor what is below them: their paths are over {self.longest} "
                f"characters, or past the room kept for all paths; the first starts {self.example!r}"
                ] if self.refused else []


def in_order(values: list[int]) -> set[int]:
    """The positions of the most values that rise from one to the next: where each entry of a folder says where its
    name starts, one after another, the others are the damaged ones. (Taking the first that breaks the order would
    blame every entry after one whose damaged value is too far on.)"""
    if all(a < b for a, b in zip(values, values[1:])):
        return set(range(len(values)))
    ends, last, before = [], [], [-1] * len(values)     # ends[n]: the least value that ends a run of n + 1
    for i, value in enumerate(values):
        n = bisect.bisect_left(ends, value)
        before[i] = last[n - 1] if n else -1
        ends[n:n + 1], last[n:n + 1] = [value], [i]
    kept, i = set(), last[-1]
    while i >= 0:
        kept.add(i)
        i = before[i]
    return kept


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
