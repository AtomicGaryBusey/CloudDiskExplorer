"""One row per web search a person made, from browser history's search rows (browser-history's default).

A search on a web search engine leaves several URLs: the address bar's and the results page it became, further pages of
results, the same terms among images or videos, a reload, going back. browsers.py gives a search row for each visit of
each. Here the rows of one search are put together, and each group keeps its first row with the counts of the rest.

One search is: the same terms (upper and lower case alike, runs of spaces as one), the same engine (Google's sites are
one engine, whatever the country), the same browser profile, and each visit at most SEARCH_GAP_NS after the one before.
So the same terms a day later are another search. Terms that differ are never put together, one typed as part of the
other included: which of them the person meant is not cdexp's to say. A row with no time or no terms stays alone.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import browsers

SEARCH_GAP_NS = 30 * 60 * 1_000_000_000     # between two visits of one search
MAX_SEARCHES_HELD = 200_000                 # search rows held to be put together; those past it are listed singly
_NUMBERS = re.compile(r"\d+")
# the engines of browsers.SEARCH_ENGINES, in its order
ENGINE_NAMES = ("Bing", "Google", "Yahoo", "DuckDuckGo", "MSN and Live Search", "Ask", "Baidu", "Yandex")


@dataclass
class Row:
    """A search row as browser-history reads it: the event, its database's particulars, and the row it copies."""
    event: browsers.Event
    source: tuple                   # (browser, database path)
    profile: str                    # profile_of the database
    same_as: str | None = None      # Internet Explorer: where the visit this is a copy of is listed
    original: browsers.Event | None = None      # and that visit's own event


@dataclass
class Search:
    first: Row
    visits: int = 1                 # rows that are no copy of another
    copies: int = 0
    last_ns: int | None = None
    urls: set = field(default_factory=set)      # one for each row held at most
    differ: int = 0                 # rows whose state or source of the terms is not the first row's


def engine_of(url: str | None) -> str | None:
    """The search engine a search row's URL is of: its name where browsers.py knows it, else the host (YouTube's own
    search is in Chromium's table of searches too); None with no URL."""
    host = browsers.host_of(url)
    if host:
        for (pattern, _, _), name in zip(browsers.SEARCH_ENGINES, ENGINE_NAMES):
            if pattern.search(host):
                return name
    return host


def profile_of(path: str, kind: str | None) -> str:
    """What tells one browser profile's database from another's: its path; but Internet Explorer 5 to 9 keep one user's
    history in several index.dat files, daily and weekly ones and those of Protected Mode's Low folder."""
    if kind != "index.dat":
        return path
    return re.sub(r"(?:/low)?/history\.ie5(?:/.*)?$", "", path.lower())


def searches(rows: list[Row]) -> tuple[list[Search], set[int]]:
    """The searches `rows` stand for, by first time, and the id() of every event that is some search's but not its
    first."""
    alone, by_key, groups = [], {}, []
    copies = []
    for r in rows:
        e = r.event
        if r.original is not None:
            copies.append(r)
            continue
        terms = " ".join((e.search_terms or "").split()).casefold()
        if e.time_ns is None or not terms:
            alone.append(Search(r, last_ns=e.time_ns, urls={e.url}))
            continue
        by_key.setdefault((r.source[0], r.profile, e.user, engine_of(e.url), terms, e.visit_source, e.from_device), []).append(r)
    of_event: dict[int, Search] = {}
    for same in by_key.values():
        same.sort(key=lambda r: r.event.time_ns)
        search = None
        for r in same:
            e = r.event
            if search is None or e.time_ns - search.last_ns > SEARCH_GAP_NS:
                search = Search(r)
                groups.append(search)
            else:
                search.visits += 1
                _count_other(search, r)
            search.last_ns = e.time_ns
            search.urls.add(e.url)
            of_event[id(e)] = search
    by_event = {id(r.event): r for r in copies}
    for r in copies:
        # a copy goes with the visit it is a copy of, whatever its own time (a weekly file's is when the week was rolled
        # up); that one may be a copy itself, of a third
        at, steps = r.original, 0
        while id(at) in by_event and steps < 4:
            at, steps = by_event[id(at)].original, steps + 1
        search = of_event.get(id(at))
        if search is None:                      # its original is not among these rows: listed, marked, by itself
            alone.append(Search(r, visits=0, copies=1, last_ns=r.event.time_ns, urls={r.event.url}))
            continue
        search.copies += 1
        search.urls.add(r.event.url)
        of_event[id(r.event)] = search
    groups += alone
    groups.sort(key=lambda s: (s.first.event.time_ns is None, s.first.event.time_ns or 0))
    heads = {id(s.first.event) for s in groups}
    return groups, {id(r.event) for r in rows} - heads


def _count_other(search: Search, row: Row) -> None:
    # the numbers aside: Internet Explorer's state is mostly each entry's own times
    first, e = search.first.event, row.event
    search.differ += (_NUMBERS.sub("", e.state or ""), e.search_from) != (_NUMBERS.sub("", first.state or ""),
                                                                          first.search_from)


def state_of(search: Search) -> str | None:
    """The first row's state, with what the reader of this one row must know of the others."""
    e = search.first.event
    said = [e.state]
    transition = e.transition or ""
    if "RELOAD" in transition or "FORWARD_BACK" in transition:
        said.append("its first visit reloaded or went back to a results page, so the search itself may be an earlier one")
    if search.differ:
        said.append(f"{search.differ} of its other visits have another state or source of the terms (--search-urls "
                    f"lists them)")
    return "; ".join(filter(None, said)) or None
