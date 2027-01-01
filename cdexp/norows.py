"""Why an analysis gives no row, said one way by all of them: the first note, and the summary's `no_rows`.

An analysis says what it looked at (a Looked for each kind of thing it reads); the reason is worked out here, so that no
analysis can call a volume empty of something while a file of it, or a folder that may hold one, was not read."""

from __future__ import annotations

import itertools
import re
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


# how a system is known that is in a folder: its name, the kind of the entry, and where it is
_BELOW = (("Windows", "dir", re.compile(r"(/.+)/(?:windows|winnt)/system32/config", re.IGNORECASE)),
          ("macOS", "dir", re.compile(r"(/.+?)(?:/system)?/library/launchdaemons", re.IGNORECASE)),
          ("macOS", "file", re.compile(r"(/.+)/private/etc/(?:passwd|crontab)", re.IGNORECASE)),
          ("Linux", "file", re.compile(r"(/.+)/etc/(?:passwd|crontab)", re.IGNORECASE)),
          ("Linux", "dir", re.compile(r"(/.+)/etc/(?:systemd|init\.d)", re.IGNORECASE)))
_A_MACS_OWN = re.compile(r"/(?:private|system)(?:/volumes/[^/]+(?:/private)?)?", re.IGNORECASE)


def systems_below(index, mac_root: bool = False) -> list[tuple[str, str]]:
    """(system, folder) of each system whose files are in a folder of the volume and not at its root, as a collection's zip
    has them (C/Windows/..., uploads/auto/C%3A/Windows/...). Of a Mac's own volume: no macOS, as what looks like another one
    there is a part of it or of Xcode's simulators, and not its own /private."""
    found: dict = {}
    for row in index.db.execute("SELECT path, kind FROM entries WHERE deleted = 0 AND name COLLATE NOCASE IN ('config', 'launchdaemons', "
                                "'passwd', 'crontab', 'systemd', 'init.d') ORDER BY path"):
        for system, kind, place in _BELOW:
            if row["kind"] == kind and (match := place.fullmatch(row["path"])):
                if not (_A_MACS_OWN.fullmatch(match[1]) or mac_root and system == "macOS"):
                    found[system, match[1]] = None
                break
    return list(found)          # all of them: with a limit, made-up folders hid the one that counts (the commit security review)


def said_below(below: list[tuple[str, str]]) -> str:
    first = list({system: (system, folder) for system, folder in reversed(below)}.values())[::-1]        # one of each system is always told
    shown = ", ".join(f"{system} in {cli._printable(folder)}" for system, folder in list(dict.fromkeys(first + below))[:5])
    return (f"this command looks at the root of a volume only, and here the files of a system are in a folder "
            f"({shown}{' and more' if len(below) > 5 else ''})")


def here_below(index, path: str, below: list[tuple[str, str]]) -> str | None:
    """Where a path that is not on the volume is, in the folder of a system; None when in none."""
    folders, tail = {folder.lower() for _, folder in below}, "/" + path.replace("\\", "/").strip("/").lower()
    if folders and len(tail) > 1:
        for row in index.db.execute("SELECT path FROM entries WHERE deleted = 0 AND name = ? COLLATE NOCASE ORDER BY path", (tail.rpartition("/")[2],)):
            if (found := row["path"].lower()).endswith(tail) and found[:-len(tail)] in folders:
                return row["path"]
    return None


def unix_below(index) -> str | None:
    """Why a view that finds a Windows anywhere, and Linux and macOS at the root alone, may have found nothing."""
    from . import macsys

    below = [(system, folder) for system, folder in systems_below(index, macsys.is_macos(index)) if system != "Windows"]
    return said_below(below).replace("only, and", "only for Linux and macOS, and", 1) + ": not read" if below else None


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
    reasons, places, everywhere, below = [], [], False, None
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
            if one.places:          # fixed places: the same ones in the folder of a system were passed by with no word
                below = systems_below(session.index) if below is None else below
                here = [at for place in itertools.islice(one.places, 20) if (at := here_below(session.index, place, below))]
                if here:
                    reasons.append(("not read", f"{one.what}: looked for at the root of the volume only, and {', '.join(map(cli._printable, here[:3]))}"
                                                f"{' and more' if len(here) > 3 else ''} is here, of a system in a folder"))
                    places += one.places
                    continue
            reasons.append(("not found", f"{one.what}: none found" + (f" ({one.hint})" if one.hint else "")))
        reasons += absent
        everywhere |= one.places is None
        places += one.places or ()
    return reasons + of_folders(session, None if everywhere else places)


NOT_USUAL = "not read, as that is not the usual place"
_WINDOWS_FILE = re.compile(r"(?is)^(.*)/(windows|winnt)/(?:system32/config|appcompat|serviceprofiles)/")
_PROFILE_HIVE = re.compile(r"(?is)^(.*)/(?:users|documents and settings)/[^/]+/ntuser\.dat$")


def installations(paths: Iterable[str]) -> list[str]:
    """The folders that hold the Windows, or the copies of one, which these hives and cache files are of, in order: "/" for the root of the
    volume. Two Windows folders side by side are given by their own paths; a file at no place of Windows is of the folder it is in."""
    roots: dict = {}            # the folder: its Windows folders that a file was of, by name in any case (a collection's zip can mix them)
    for path in paths:
        if found := _WINDOWS_FILE.match(path):
            roots.setdefault(found.group(1), {}).setdefault(found.group(2).lower(), found.group(2))
        elif found := _PROFILE_HIVE.match(path):
            roots.setdefault(found.group(1), {})
        else:
            roots.setdefault(path.rpartition("/")[0], {})
    return [place for root, windows in roots.items() for place in ([f"{root}/{name}" for name in windows.values()] if len(windows) > 1 else [root or "/"])]


def elsewhere(session, opts, what: str, usual, read: Iterable[str], wide: re.Pattern | None = None, ends: tuple = (),
              then: str = "Give a path to read them") -> tuple[list[str], str] | None:
    """(the live paths of the kind that an analysis does not look at, the words for them), where no path was given: its usual
    places (paths, or the pattern of its files from the root) at the root or below another folder, such as Windows.old or a copy of a disk's
    files, and those of `wide` in place of the usual. `read` has the paths that it did look at, so that a second folder of one name in
    another case is not taken for read. A pattern with more than one open end would take a time that grows with the
    square of a path's length, on paths that the disk's writer chose: `ends` has the ends of the files' names instead."""
    if getattr(opts, "path", None):
        return None
    db, found, looked_at = session.index.db, [], set(read)
    if isinstance(usual, re.Pattern):
        begins = "(?i)^"
        if not usual.pattern.startswith(begins):
            raise ValueError("the pattern must be from the root")
        below = re.compile("(?is)(?:/.+)?" + (wide or usual).pattern[len(begins):])          # s: a name can hold a line end
        found = [r["path"] for r in db.execute("SELECT path FROM entries WHERE kind = 'file' AND deleted = 0 ORDER BY path")
                 if (not ends or r["path"].lower().endswith(ends)) and r["path"] not in looked_at and below.match(r["path"])]
    else:
        for tail in {path.lower() for path in usual}:
            found += [r["path"] for r in db.execute("SELECT path FROM entries WHERE kind = 'file' AND deleted = 0 AND name = ? COLLATE NOCASE ORDER BY path",
                                                    (tail.rpartition("/")[2],))
                      if r["path"].lower().endswith(tail) and r["path"] not in looked_at]
    if not found:
        return None
    found.sort()
    places = found if len(found) <= 3 else list(dict.fromkeys(path.rpartition("/")[0] or "/" for path in found))
    shown = ", ".join(cli._printable(path) for path in places[:3]) + (f" and {len(places) - 3} more" if len(places) > 3 else "")
    return found, (f"{what} are also at {shown}: {NOT_USUAL} (an older installation in Windows.old, another Windows folder, or a copy). "
                   f"{then}")


def explained(session, result, looked: Callable[[], list[Looked]], said: Iterable = (), beside: Callable = lambda: None):
    """`result`, which says why when its rows turn out to be none. `looked` is asked once they are read; `said` is the
    reasons known apart from it, as no_rows takes them; `beside` is asked then too, for what was not read (elsewhere): a note
    beside the rows, and one of the reasons when there are none."""
    source = result.rows

    def rows():
        given = False
        for row in source:
            given = True
            yield row
        other = beside()
        if other is not None:
            result.summary["elsewhere"] = len(other[0])
        if given:
            result.notes.extend([other[1]] if other else [])
            return
        reasons = [*said, *reasons_for(session, looked())]
        if other:           # also where a reason names one of the places: another one can be beside it
            reasons.append(("not read", other[1]))
        no_rows(result, reasons)
    result.rows = rows()
    return result


def of_result(name: str, result) -> list[tuple[str, str]]:
    """The reason another analysis gave for having no row, for one put together from several; [] when it had rows."""
    what = (getattr(result, "summary", None) or {}).get("no_rows")
    if what is None:
        return []
    return [(what, f"{name}: {result.notes[0].removeprefix('0 rows: ')}")]
