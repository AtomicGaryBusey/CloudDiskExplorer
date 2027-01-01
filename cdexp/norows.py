"""Why an analysis gives no row, said one way by all of them: the first note, and the summary's `no_rows`.

An analysis says what it looked at (a Looked for each kind of thing it reads); the reason is worked out here, so that no
analysis can call a volume empty of something while a file of it, or a folder that may hold one, was not read."""

from __future__ import annotations

import itertools
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from . import cli

# not read: found, and not or only partly readable, or a folder it may be in was not; left out: read, and what it holds
# is outside what was asked for; not found: nothing of the kind on the volume; empty: read whole, and holding none.
# In this order the first that any part has is the whole's: one file not read is told before another that is empty
NO_ROWS = ("not read", "left out", "not found", "empty")
SHOWN = 5               # troubles given by their words; the notes after have each
MAX_WORDS = 300


@dataclass
class Looked:
    """What was looked at of one kind."""
    what: str                               # "Prefetch file(s)"
    found: int = 0                          # how many of them there were
    trouble: Iterable = ()                  # what was not read, or not whole: any at all, and it is not called empty
    passed: int = 0                         # records read, and left out by what was asked for
    aside: int = 0                          # others of the kind that are here, not read as they are outside what was asked for
    asked: str | None = None                # what was asked for, where it can leave some out
    uncounted: bool = False                 # what was left out was not counted in `passed`: only what was asked for was read
    missing: Iterable = ()                  # paths asked for, or usual, that gave nothing to read
    places: Iterable | None = None          # the folders looked in; None: the whole volume
    hint: str = ""                          # where else to look, when there is none


def no_time(result, count: int, what: str, options: str = "--after and --before") -> None:
    """Rows otherwise as asked for whose time in UTC is not known, which a filter by time leaves out: counted and said, as they can be
    from the time asked for."""
    if count:
        result.summary["left_out_no_time"] = count
        result.notes.append(f"{count} {what} otherwise as asked for have no time known in UTC: {options} leave them out, and they can be "
                            f"from the time asked for. Run without these options to see them")


def asked_places(path) -> list[str] | None:
    """The folders an analysis' `path` or `under` option names, one or several; None for the whole volume, and for a pattern."""
    paths = [path] if isinstance(path, str) else [p for p in path or () if isinstance(p, str)]
    return None if not paths or any("*" in p or "?" in p for p in paths) else [p.replace("\\", "/") for p in paths]


def trouble_of(told: Iterable[str]) -> list[str]:
    """What readers told, without what leaves nothing unread: a -wal applied, a file of no bytes, and a key or table that is
    not there ("no BAM key in ..."). Each is known by how the reader's own words begin, and one that says anything of
    reading is kept: a name from the evidence can stand first ("NAME: value ... cannot be read")."""
    return [t for t in told if not (t.startswith("write-ahead log applied") or t == "empty file"
                                    or t.startswith("no ") and "read" not in t)]


def no_rows(result, reasons: list) -> None:
    """Put the reasons, (one of NO_ROWS, words) each, first in a result that has no row. With none known it is not called
    empty."""
    reasons = reasons or [("not read", "what was read gave no reason")]
    result.summary["no_rows"] = min((what for what, _ in reasons), key=NO_ROWS.index)
    shown = "; ".join(words for _, words in reasons[:20])
    result.notes.insert(0, f"0 rows: {shown}" + (f"; and {len(reasons) - 20} more" if len(reasons) > 20 else ""))


def of_missing(session, missing: Iterable) -> list[tuple[str, str]]:
    """The reason for each path that gave nothing to read. One in a folder the index could not list may be there."""
    from . import ops

    missing, reasons = list(missing), []
    for path, said in zip(missing, ops.not_read_paths(session, missing)):
        if said.startswith("not found") and (above := session.index.unread_above(path)) is not None:
            said = (f"not read: {cli._printable(path)} is in {cli._printable(above[0])}, a folder that could not be read, or not whole "
                    f"({cli._printable(str(above[1]))[:200]}): whether it is there is not known")
        reasons.append((said.split(":")[0], said))
    return reasons


def of_folders(session, places: Iterable | None) -> list[tuple[str, str]]:
    """The reason that is always there when a folder looked in, one above it or one in it could not be listed."""
    index = session.index
    named, unnamed = index.unreadable(), index.unread_unnamed()
    if places is not None and named:
        folded = [("/" + p.strip("/")).casefold().rstrip("/") for p in places]
        within = {name: why for name, why in named.items() if any(
            (name.casefold().rstrip("/") + "/").startswith(p + "/") for p in folded)}
        for place in folded:
            if (above := index.unread_above(place or "/")) is not None:
                within[above[0]] = above[1]
        named = within
    if not named and not unnamed:
        return []
    shown = ", ".join(f"{cli._printable(name)} ({cli._printable(str(why))[:100]})" for name, why in
                      itertools.islice(named.items(), 3)) or "their names not kept"
    return [("not read", f"{len(named) + unnamed} folder(s) could not be read, or not whole, when the volume was indexed ({shown}), so "
                         f"whether one holds any is not known")]


def reasons_for(session, looked: list[Looked]) -> list[tuple[str, str]]:
    if not looked:
        return []
    reasons, places, everywhere = [], [], False
    for one in looked:
        absent = of_missing(session, one.missing)
        trouble = [str(t) for t in itertools.islice(one.trouble, SHOWN + 1)]
        if trouble:
            more = " and more" if len(trouble) > SHOWN else ""
            reasons.append(("not read", f"{one.what}: {one.found} found, not all of it read, or not surely whole: "
                            + "; ".join(t[:MAX_WORDS] for t in trouble[:SHOWN]) + more))
        if one.passed:
            reasons.append(("left out", f"{one.what}: {one.found} read, and {one.passed} record(s) in them, none of them what "
                                        f"was asked for" + (f" ({one.asked})" if one.asked else "")))
        elif one.found and one.uncounted:
            reasons.append(("left out", f"{one.what}: {one.found} read, and none of what was asked for in them "
                                        f"({one.asked}): what else they hold was not looked at"))
        elif one.found and not trouble:
            reasons.append(("empty", f"{one.what}: {one.found} read, and no record in them"))
        if one.aside:
            reasons.append(("left out", f"{one.what}: {one.aside} not read, as outside what was asked for ({one.asked})"))
        elif not one.found and not trouble and not absent and not one.passed:
            reasons.append(("not found", f"{one.what}: none found" + (f" ({one.hint})" if one.hint else "")))
        reasons += absent
        everywhere |= one.places is None
        places += one.places or ()
    return reasons + of_folders(session, None if everywhere else places)


def explained(session, result, looked: Callable[[], list[Looked]], said: Iterable = ()):
    """`result`, which says why when its rows turn out to be none. `looked` is asked once they are read; `said` is the
    reasons known apart from it, as no_rows takes them."""
    source = result.rows

    def rows():
        given = False
        for row in source:
            given = True
            yield row
        if not given:
            no_rows(result, [*said, *reasons_for(session, looked())])
    result.rows = rows()
    return result


def of_result(name: str, result) -> list[tuple[str, str]]:
    """The reason another analysis gave for having no row, for one put together from several; [] when it had rows."""
    what = (getattr(result, "summary", None) or {}).get("no_rows")
    if what is None:
        return []
    return [(what, f"{name}: {result.notes[0].removeprefix('0 rows: ')}")]
