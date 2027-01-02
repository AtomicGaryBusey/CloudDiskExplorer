"""The tabs that a browser was showing, and those closed a short time ago, from the files that bring them back at its next start. They can hold pages that the
history does not.

Firefox (browser/components/sessionstore/): sessionstore.jsonlz4 when it was closed in order; while it runs, and after a crash, sessionstore-backups/
recovery.jsonlz4 and recovery.baklz4; previous.jsonlz4 and upgrade.jsonlz4-BUILD are older. Each is JSON in one LZ4 block after "mozLz40\\0" and a length.
Firefox does not write private windows there. The files can also hold cookies and what was typed in forms: neither is read from them here, and a note says that.

Chromium (components/sessions/core/): Sessions/Session_TIME (windows and tabs; Apps_TIME for those of web apps) and Tabs_TIME (closed a short time before); before 2021
"Current Session", "Last Session", "Current Tabs" and "Last Tabs" in the profile. Each is a log of commands after "SNSS" and a version, and is replayed here as the browser
does it, with one difference: a page that the log took out of a tab again is given too. A page can hold form data (its page state), which is not read. No incognito window is there.

Codex, the app for an AI agent, has a browser beside its chats, and keeps in browser-sidebar-page-states.json which pages were open in which conversation. What it holds was read
from the app's own check of it (version 26.1218), not seen in use: what is around the pages, and whether a time is a number or a text, is not known, so each form is taken.

Safari (fields as macOS 27.3.1 has them, their meaning as mac_apt and iLEAPP take it; Apple documents none): SafariTabs.db has its tabs, CloudTabs.db those that iCloud lists for the
devices of the account, RecentlyClosedTabs.plist those closed a short time before. LastSession.plist is of older ones, BrowserState.db of iOS. The pages before and after the one that
a tab showed are in data of their own (SessionState), which is not read.
"""

from __future__ import annotations

import datetime
import json
import re

from .bounded import MAX_JSON, Capped, too_many_values

MOZ_LZ4 = b"mozLz40\0"
MAX_SESSION = 64 << 20          # bytes of JSON read from one file (Firefox's are seldom over 30 MiB)
MAX_PAGES = 200_000             # pages given of one file
MAX_VALUES = MAX_JSON         # lists, objects and values of a JSON session: a page of a tab has about 15
MAX_ID = 200                    # signs given of a conversation's ID (they have 36)
MAX_DEPTH = 8                   # of windows, groups and tabs in one another
# A session file of Firefox by its path: the profile's own one, and those in sessionstore-backups
FIREFOX = re.compile(r"/(?:sessionstore\.jsonlz4|sessionstore-backups/(?:recovery\.(?:jsonlz4|baklz4)|previous\.jsonlz4|upgrade\.jsonlz4-[^/]*))$", re.IGNORECASE)
CHROMIUM = re.compile(r"/(?:sessions(?:_encrypted)?/(session|tabs|apps)_([0-9]{1,20})|(current|last) (session|tabs))$", re.IGNORECASE)
CODEX = re.compile(r"/browser-sidebar-page-states\.json$", re.IGNORECASE)
# of Safari, in the folder of the app's container too
SAFARI = re.compile(r"/library/safari/(safaritabs\.db|cloudtabs\.db|browserstate\.db|recentlyclosedtabs\.plist|lastsession\.plist)$", re.IGNORECASE)
CONTAINER = re.compile(r"/library/containers/com\.apple\.safari/data(?=/library/safari$)", re.IGNORECASE)
MAX_ATTRIBUTES = 1 << 20        # bytes of one tab's attributes
MAX_NAME = 200                  # signs given of a tab group's or a device's name, which stands in each of its rows
# The same files for `collect`, on any system, with what SQLite keeps beside a database; and Firefox's from before version 56, which are not read here
PATTERNS = ("/**/sessionstore.jsonlz4", "/**/sessionstore-backups/*", "/**/sessionstore.js", "/**/sessionstore.bak",
            "/**/Sessions/Session_*", "/**/Sessions/Tabs_*", "/**/Sessions/Apps_*", "/**/Sessions_Encrypted/*",
            "/**/Current Session", "/**/Current Tabs", "/**/Last Session", "/**/Last Tabs", "/**/browser-sidebar-page-states.json",
            "/**/Library/Safari/SafariTabs.db*", "/**/Library/Safari/CloudTabs.db*", "/**/Library/Safari/BrowserState.db*",
            "/**/Library/Safari/RecentlyClosedTabs.plist", "/**/Library/Safari/LastSession.plist")
SNSS = b"SNSS"
PAGE, WINDOW_OF, PRUNED_BACK, SELECTED, PRUNED_FRONT, CLOSED, WINDOW_CLOSED, LAST_ACTIVE, PRUNED = 6, 0, 5, 7, 11, 16, 17, 21, 24        # Session_'s commands
CLOSED_PAGE, RESTORED, OLD_CLOSED_WINDOW, CLOSED_TAB, CLOSED_WINDOW = 1, 2, 3, 4, 9           # those of Tabs_
MAX_HELD = 200_000              # of windows in one file, and of moves of a tab to another window
MAX_MOVED = 20_000_000          # pages gone through, in all, for the commands that take some out of a tab
NEWEST_FIRST = ("/sessionstore.jsonlz4", "/recovery.jsonlz4", "/recovery.baklz4", "/previous.jsonlz4")      # then those of an upgrade


def rank(path: str) -> int:
    """Where this file is among those of one profile, the newest first."""
    low = path.lower()
    if found := CHROMIUM.search(path):
        return -int(found[2]) if found[2] else 0 if found[3].lower() == "current" else 1
    return next((n for n, end in enumerate(NEWEST_FIRST) if low.endswith(end)), len(NEWEST_FIRST))


def profile_of(path: str) -> str:
    """The folder of the profile that a session file is of."""
    folder = CONTAINER.sub("", path.rsplit("/", 1)[0])
    return folder.rsplit("/", 1)[0] if folder.lower().endswith(("/sessionstore-backups", "/sessions", "/sessions_encrypted")) else folder


def is_session(path: str) -> bool:
    return bool(FIREFOX.search(path) or CHROMIUM.search(path) or CODEX.search(path) or SAFARI.search(path))


class _Full(Exception):
    """More than is read of one file."""


class _Pickle:
    """Chromium's base::Pickle: a length, then values that each begin at a multiple of four bytes."""

    def __init__(self, data: bytes):
        self.data, self.at = data, 4

    def take(self, size: int) -> bytes:
        if size < 0 or self.at + size > len(self.data):
            raise ValueError("a value runs past the end of its record")
        found = self.data[self.at:self.at + size]
        self.at += size + -size % 4
        return found

    def int32(self) -> int:
        return int.from_bytes(self.take(4), "little", signed=True)

    def text(self) -> str:
        return self.take(self.int32()).decode("utf-8", "replace")

    def text16(self) -> str:
        return self.take(2 * self.int32()).decode("utf-16-le", "replace")


def _page(data: bytes) -> tuple[int, int, dict]:
    """(the tab's number, the page's place in it, the page) of a record of one (SerializedNavigationEntry::WriteToPickle)."""
    p = _Pickle(data)
    tab, index, page = p.int32(), p.int32(), {"url": p.text(), "title": p.text16(), "referrer": None, "time": None}
    p.take(p.int32())                   # the page state
    page["transition"] = p.int32()
    try:                                # older versions ended here, or after each of these
        p.int32()
        page["referrer"] = p.text() or None
        p.int32()
        p.text()
        p.int32()
        page["time"] = int.from_bytes(p.take(8), "little", signed=True) or None
    except ValueError:
        pass
    return tab, index, page


def chromium(data: bytes, notes: list[str], closed_ones: bool) -> list:
    """An event of kind tab for each page of each tab in a session file of a Chromium browser. `closed_ones`: it is a Tabs_ file, whose commands are others."""
    if len(data) > MAX_SESSION:
        notes.append(f"it has {len(data)} bytes, more than the {MAX_SESSION} that are read")
        return []
    version = int.from_bytes(data[4:8], "little")
    if version in (2, 4, 5):
        notes.append("its tabs are encrypted with a key of the account, so they cannot be read. As a rule the browser writes them to the folder Sessions too, not encrypted")
        return []
    if version not in (1, 3):
        notes.append(f"its version, {version}, is not known, so it cannot be read")
        return []
    bad = pages = 0

    def commands():
        at = 8
        while at + 3 <= len(data):
            size = int.from_bytes(data[at:at + 2], "little")
            if not size or at + 2 + size > len(data):
                break
            yield data[at + 2], data[at + 3:at + 2 + size]
            at += 2 + size
        if at < len(data):
            notes.append(f"its last {len(data) - at} byte(s) cannot be read as a record: it was cut short, or is damaged")

    tabs: list = []                     # {"pages": {place: page}, "gone": [page], "selected", "closed", "window", "active", "what"}
    moved = 0

    def new(what: str) -> dict:
        if len(tabs) == MAX_PAGES:
            raise _Full(f"only the first {MAX_PAGES} tabs read: what comes after is not")
        tabs.append({"pages": {}, "gone": [], "selected": None, "closed": None, "window": None, "active": None, "what": what})
        return tabs[-1]

    def numbers(content: bytes, count: int) -> list[int]:
        if len(content) < 4 * count:
            raise ValueError("a record is too short")
        return [int.from_bytes(content[4 * n:4 * n + 4], "little", signed=True) for n in range(count)]

    def when(content: bytes) -> int | None:
        return int.from_bytes(content[-8:], "little", signed=True) or None if len(content) >= 12 else None

    by_number: dict = {}
    by_window: dict = {}
    held_windows = 0
    current, window_left = None, [0, None, None]            # of a closed window: its tabs still to come, its number, the time
    for number, content in commands():
        try:
            if number == (CLOSED_PAGE if closed_ones else PAGE):
                pages += 1
                if pages > MAX_PAGES:
                    raise _Full(f"only the first {MAX_PAGES} pages read: what comes after is not")
            if closed_ones:
                if number == CLOSED_TAB:
                    tab, selected = numbers(content, 2)
                    current = new("tab of a closed window" if window_left[0] else "closed tab")
                    current["selected"], current["closed"] = selected, when(content) if len(content) >= 16 else None
                    by_number[tab] = [current]
                    if window_left[0]:
                        window_left[0] -= 1
                        current["closed"] = current["closed"] or window_left[2]
                        by_number.setdefault(window_left[1], []).append(current)
                elif number in (CLOSED_WINDOW, OLD_CLOSED_WINDOW):
                    window, _, count = numbers(content[4 * (number == CLOSED_WINDOW):], 3)
                    held_windows += 1
                    if held_windows > MAX_HELD:
                        raise _Full(f"only the first {MAX_HELD} closed windows read: what comes after is not")
                    window_left = [max(count, 0), window, int.from_bytes(content[16:24], "little", signed=True) or None if len(content) >= 24 else None]
                    by_number[window], current = [], None
                elif number == CLOSED_PAGE and current is not None:
                    _, _, page = _page(content)         # the places have gaps, and are counted again, as the browser does it
                    current["pages"][len(current["pages"])] = page
                elif number == RESTORED:
                    tab, = numbers(content, 1)
                    current = None
                    for held in by_number.pop(tab, ()):         # a window's number stands for its tabs
                        held["what"] += ", opened again"
                continue
            if number == PAGE:
                tab, place, page = _page(content)
                held = by_number.get(tab) or by_number.setdefault(tab, new("open tab"))
                before = held["pages"].get(place)
                if before is not None and (before["url"], before["time"]) != (page["url"], page["time"]):
                    held["gone"].append(before)
                held["pages"][place] = page
            elif number in (WINDOW_CLOSED, CLOSED):
                which, closed = numbers(content, 1)[0], when(content)
                for held in [by_number[which]] if number == CLOSED and which in by_number else by_window.pop(which, ()) if number == WINDOW_CLOSED else ():
                    if held["closed"] is None and (number == CLOSED or held["window"] == which):            # not one that was moved to another window
                        held["what"], held["closed"] = "closed tab" if number == CLOSED else "tab of a closed window", closed
            elif number == WINDOW_OF:
                window, tab = numbers(content, 2)
                held = by_number.get(tab) or by_number.setdefault(tab, new("open tab"))
                if held["window"] != window:
                    held_windows += 1
                    if held_windows > MAX_HELD:
                        raise _Full(f"only the first {MAX_HELD} moves of a tab to a window read: what comes after is not")
                    held["window"] = window
                    by_window.setdefault(window, []).append(held)
            elif number == SELECTED:
                tab, place = numbers(content, 2)
                if tab in by_number:
                    by_number[tab]["selected"] = place
            elif number == LAST_ACTIVE:
                tab = numbers(content, 1)[0]
                if tab in by_number:
                    by_number[tab]["active"] = when(content)
            elif number in (PRUNED, PRUNED_BACK, PRUNED_FRONT):
                tab, first = numbers(content, 2)
                count = numbers(content, 3)[2] if number == PRUNED else first if number == PRUNED_FRONT else 1 << 32
                first = 0 if number == PRUNED_FRONT else first
                if count <= 0 or number == PRUNED and first < 0:        # where the browser itself ends: CreateTabsAndWindows
                    raise ValueError("no such pages")
                held = by_number.get(tab)
                if held is None:
                    continue
                moved += len(held["pages"])
                if moved > MAX_MOVED:
                    notes.append("it takes pages out of its tabs more often than is followed: what comes after is not read")
                    break
                held["gone"] += [page for place, page in sorted(held["pages"].items()) if first <= place < first + count]
                held["pages"] = {place if place < first else place - count: page for place, page in held["pages"].items() if not first <= place < first + count}
                if held["selected"] is not None and held["selected"] >= first:
                    held["selected"] = first - 1 if held["selected"] < first + count else held["selected"] - count
        except _Full as exc:
            notes.append(str(exc))
            break
        except ValueError:
            bad += 1
    if bad:
        notes.append(f"{bad} record(s) cannot be read: each is shorter than what it holds, or has a number that cannot be. The browser itself reads nothing behind the first of them")
    return _chromium_events(tabs)


def _chromium_events(tabs: list) -> list:
    from .browsers import Event, transition_name, webkit_ns

    events = []
    for tab in tabs:
        places = sorted(tab["pages"])
        # the page that was selected, or the one nearest before it, as some are not written; with none said, the last
        shown = next((p for p in reversed(places) if tab["selected"] is None or p <= tab["selected"]), places[0] if places else None)
        closed = webkit_ns(tab["closed"])
        for n, (place, page) in enumerate([(p, tab["pages"][p]) for p in places] + [(None, page) for page in tab["gone"]], 1):
            where = ("a page that the tab did not have any more" if place is None else "the page shown" if place == shown else
                     f"page {n} of {len(places)} in the tab's history, {'before' if place < shown else 'after'} the one shown")
            events.append(Event("tab", webkit_ns(page["time"]), url=page["url"], title=page["title"] or None, referrer=page["referrer"], transition=transition_name(page["transition"]),
                             state=f"{tab['what']}: {where}", last_ns=closed or (webkit_ns(tab["active"]) if place is not None and place == shown else None)))
    return events


def _list(value) -> list:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _ms(value) -> int | None:
    """Milliseconds since 1970, as nanoseconds."""
    return int(value) * 10**6 if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value < 2**53 else None


def _when(value) -> int | None:
    """A time as JSON can hold it: milliseconds or seconds since 1970, or a text in ISO 8601 with its zone."""
    if isinstance(value, str):
        try:
            found = datetime.datetime.fromisoformat(value)
            return round(found.timestamp() * 1000) * 10**6 if found.tzinfo is not None else None
        except (ValueError, OverflowError):
            return None
    found = _ms(value)
    return found if found is None or value >= 10**11 else found * 1000


def codex(data: bytes, notes: list[str]) -> list:
    """An event of kind tab for each page that Codex keeps for a conversation, with the conversation's number. Its pageState, which can hold typed text, is not read."""
    from .browsers import Event

    if len(data) > MAX_SESSION:
        notes.append(f"it has {len(data)} bytes, more than the {MAX_SESSION} that are read")
        return []
    if too_many_values(data, MAX_VALUES):
        notes.append(f"it is not read: its JSON can have more than {MAX_VALUES} values")
        return []
    try:
        level = [json.loads(data.decode("utf-8-sig", "replace"))]
    except (ValueError, RecursionError) as exc:
        notes.append(f"its JSON cannot be read ({type(exc).__name__}: {exc})"[:300])
        return []
    events, odd = Capped(MAX_PAGES), 0
    for _ in range(MAX_DEPTH):
        below: list = []
        for held in level:
            page = held.get("page") if isinstance(held, dict) else None
            if not isinstance(page, dict) or "conversationId" not in held:
                below += held.values() if isinstance(held, dict) else held if isinstance(held, list) else ()
                continue
            number = held["conversationId"]         # made text once: it is in the row of each page
            if isinstance(number, int) and not isinstance(number, bool) and number.bit_length() < 64:
                number = str(number)
            if not isinstance(number, str) or len(number) > MAX_ID:
                odd += 1
                number = number[:MAX_ID] + "..." if isinstance(number, str) else None
            navigation = page.get("navigation")
            others = [p for p in _list(navigation.get("entries") if isinstance(navigation, dict) else None) if p.get("url") != page.get("url")]
            events.add(Event("tab", _when(page.get("updatedAt")), url=page.get("url"), title=page.get("title"), state="page of a conversation: the page shown", conversation=number))
            for other in others:
                events.add(Event("tab", None, url=other.get("url"), title=other.get("title"), conversation=number,
                                 state="page of a conversation: another page in the tab's history; its own time is not kept"))
        level = below
    if odd:
        notes.append(f"the ID of {odd} conversation(s) is not given, or not whole: it is no text or number, or has more than {MAX_ID} signs")
    if level:
        notes.append(f"what is more than {MAX_DEPTH} deep in its JSON is not read")
    if events.dropped:
        notes.append(f"only the first {MAX_PAGES} pages read: {events.dropped} more are not given")
    return events.items


def firefox(data: bytes, notes: list[str]) -> list:
    """An event of kind tab for each page that each tab of a session file holds: the one that it showed, and those before and after it."""
    from .browsers import Event
    from .erofs import lz4_block

    if len(data) > MAX_SESSION:
        notes.append(f"it has {len(data)} bytes, more than the {MAX_SESSION} that are read")
        return []
    size = int.from_bytes(data[8:12], "little")
    if size > MAX_SESSION:
        notes.append(f"it holds {size} bytes of text, more than the {MAX_SESSION} that are read")
        return []
    try:
        text = lz4_block(data[12:], size)
    except Exception as exc:
        notes.append(f"its LZ4 data cannot be read ({type(exc).__name__}: {exc})"[:300])
        return []
    if len(text) < size:
        notes.append(f"its data is cut short: {len(text)} bytes of text where its header says {size}")
    if too_many_values(text, MAX_VALUES):
        notes.append(f"it is not read: its JSON can have more than {MAX_VALUES} values")
        return []
    try:
        state = json.loads(text.decode("utf-8", "replace"))
    except (ValueError, RecursionError) as exc:
        notes.append(f"its JSON cannot be read ({type(exc).__name__}: {exc})"[:300])
        return []
    if not isinstance(state, dict):
        notes.append("its JSON cannot be read as a session: it is no object")
        return []
    events = Capped(MAX_PAGES)
    left = {"forms": False, "deep": False}

    def tab(holder: dict, what: str, closed=None) -> None:
        # a closed tab is {"state": TAB, "closedAt": ...}
        inner = holder.get("state") if isinstance(holder.get("state"), dict) else holder
        closed = _ms(holder.get("closedAt")) or closed
        pages = _list(inner.get("entries"))
        left["forms"] = left["forms"] or any(inner.get(k) for k in ("formdata", "userTypedValue")) or any(p.get("formdata") for p in pages)
        index = next((v for k in ("requestedIndex", "index") if isinstance(v := inner.get(k), int) and not isinstance(v, bool) and v), len(pages))
        shown = min(max(index, 1), len(pages))          # as Firefox takes it (SessionStore's historyIndex and restoreTab)
        for n, page in enumerate(pages, 1):
            last = _ms(inner.get("lastAccessed"))
            where = "the page shown" if n == shown else f"page {n} of {len(pages)} in the tab's history, {'before' if n < shown else 'after'} the one shown; its own time is not kept"
            events.add(Event("tab", (closed or last) if n == shown else None, url=page.get("url"), title=page.get("title"), referrer=page.get("referrer") or None,
                             state=f"{what}: {where}", last_ns=last if n == shown and closed else None))

    def window(holder: dict, what: str, closed=None, depth: int = 0) -> None:
        if depth > MAX_DEPTH:
            left["deep"] = True
            return
        for t in _list(holder.get("tabs")):
            tab(t, what, closed)
        for t in _list(holder.get("_closedTabs")):
            tab(t, "closed tab")
        for group in _list(holder.get("closedGroups")):
            window(group, "tab of a closed group", _ms(group.get("closedAt")), depth + 1)

    for w in _list(state.get("windows")):
        window(w, "open tab of an AI window" if w.get("isAIWindow") is True else "open tab")
    for w in _list(state.get("_closedWindows")):
        window(w, "tab of a closed window", _ms(w.get("closedAt")))
    for group in _list(state.get("savedGroups")):
        window(group, "tab of a saved group", _ms(group.get("closedAt")))
    if events.dropped:
        notes.append(f"only the first {MAX_PAGES} pages read: {events.dropped} more are not given")
    if left["deep"]:
        notes.append(f"groups of tabs more than {MAX_DEPTH} deep in one another are not read")
    held = [name for name, there in (("cookies", bool(state.get("cookies"))), ("text typed in forms or in the address bar", left["forms"])) if there]
    if held:
        notes.append(f"no value is shown of what else it holds: {' and '.join(held)}")
    return events.items


def _apple(value) -> int | None:
    """A time of Safari's: a date of a property list, or seconds since 2001 (0: none)."""
    from .browsers import mac_ns

    if isinstance(value, datetime.datetime):
        return (value.replace(tzinfo=None) - datetime.datetime(1970, 1, 1)) // datetime.timedelta(microseconds=1) * 1000
    return mac_ns(value) if value else None


def _named(value) -> str:
    return " ".join(str(value or "").split())[:MAX_NAME]


def safari(data: bytes, wal: bytes | None, path: str, notes: list[str]) -> list:
    """An event of kind tab for each tab of one of Safari's files."""
    from . import browsers, plists

    events = Capped(MAX_PAGES)
    left = {"bytes": MAX_SESSION, "attributes": 0, "odd": 0}

    def add(what: str, url, title, closed=None, seen=None, **more) -> None:
        if isinstance(url, str) and url:
            events.add(browsers.Event("tab", closed or seen, url=url, title=title if isinstance(title, str) else None, state=what, last_ns=seen if closed else None, **more))

    def attributes(blob) -> dict:
        if not isinstance(blob, bytes) or not blob:
            return {}
        if len(blob) > min(MAX_ATTRIBUTES, left["bytes"]):
            left["attributes"] += 1
            return {}
        left["bytes"] -= len(blob)
        try:
            found = plists.loads(blob)
        except Exception:           # noqa: BLE001 - a damaged one
            found = None
        if not isinstance(found, dict):
            left["attributes"] += 1
            return {}
        return found

    name = path.rsplit("/", 1)[-1].lower()
    if name.endswith(".plist"):
        try:
            state = plists.loads(data)
        except Exception as exc:            # noqa: BLE001
            notes.append(f"its property list cannot be read ({type(exc).__name__}: {exc})"[:300])
            return []
        # a binary property list can hold one list, or one text, at any number of places: the work and the text are counted, not only the rows
        closed_ones, entries, letters = name.startswith("recently"), MAX_PAGES, MAX_SESSION
        held = state.get("ClosedTabOrWindowPersistentStates" if closed_ones else "SessionWindows") if isinstance(state, dict) else None
        if not isinstance(held, list):
            notes.append("its property list cannot be read as one of Safari's tabs")
            return []
        for one in held:
            entries -= 1
            if entries < 0 or letters < 0:
                break
            one = one.get("PersistentState") if closed_ones and isinstance(one, dict) else one
            if not isinstance(one, dict):
                left["odd"] += 1
                continue
            private = one.get("IsPrivateWindow") is True
            window = isinstance(one.get("TabStates"), list)
            if not window and not one.get("TabURL"):
                left["odd"] += 1
            for tab in one["TabStates"] if window else [one]:
                entries -= window
                if entries < 0 or letters < 0:
                    break
                if not isinstance(tab, dict):
                    continue
                letters -= sum(len(text) for key in ("TabURL", "TabTitle") if isinstance(text := tab.get(key), str))
                if letters < 0:
                    break
                when = _apple(tab.get("DateClosed"))
                if closed_ones:
                    add(f"tab of a closed {'private ' if private else ''}window" if window else "closed tab" + (" of a private window" if private else ""), tab.get("TabURL"), tab.get("TabTitle"), when or _apple(one.get("DateClosed")), _apple(tab.get("LastVisitTime")))
                else:
                    add("tab of the last session" + (", of a private window" if private else ""), tab.get("TabURL"), tab.get("TabTitle"), None, _apple(tab.get("LastVisitTime")), end_ns=when)
        if entries < 0 or letters < 0:
            notes.append(f"only a part of it read: it has more than {MAX_PAGES} entries, or more than {MAX_SESSION} letters of addresses and titles")
    else:
        db = browsers.open_database(data, wal, notes)
        if db is None:
            return []
        before = len(notes)
        if name == "safaritabs.db":
            rows = browsers._rows(db, "bookmarks", notes, ("id", "parent", "title", "url", "date_closed", "deleted", "extra_attributes", "local_attributes"))
            above = {r.get("id"): (r.get("parent"), _named(r.get("title"))) for r in rows if not r.get("url")}           # groups, windows and profiles

            def group(at) -> tuple[str, bool]:
                """(the name of the group, whether it or one above it is that of private tabs)."""
                first, private = above.get(at, (None, ""))[1], False
                for _ in range(MAX_DEPTH):
                    if at not in above:
                        break
                    at, title = above[at]
                    private = private or title.lower() in ("private", "privatepinned")
                return first, private

            groups: dict = {}
            for r in rows:
                if not r.get("url"):
                    continue
                own, more = attributes(r.get("local_attributes")), attributes(r.get("extra_attributes"))
                closed, parent = _apple(r.get("date_closed")), r.get("parent")
                if parent not in groups:
                    groups[parent] = group(parent)
                title, private = groups[parent]
                add(("closed tab" if closed else "tab") + (" of a private window" if private else "") + (f", in {title!r}" if title else "") + ("; marked as deleted" if r.get("deleted") else ""),
                    r.get("url"), r.get("title"), closed, _apple(own.get("LastVisitTime")) or _apple(more.get("DateLastViewed")), end_ns=None if closed else _apple(own.get("DateClosed")))
        elif name == "cloudtabs.db":
            devices = {r.get("device_uuid"): _named(r.get("device_name")) for r in browsers._rows(db, "cloud_tab_devices", notes, ("device_uuid", "device_name"))}
            for r in browsers._rows(db, "cloud_tabs", notes, ("device_uuid", "title", "url", "last_viewed_time")):
                device = r.get("device_uuid")
                add(f"tab that iCloud lists for the device {devices[device]!r}" if devices.get(device) else "tab that iCloud lists for a device with no name here",
                    r.get("url"), r.get("title"), None, _apple(r.get("last_viewed_time")), from_device=_named(device) or None)
        else:
            for r in browsers._rows(db, "tabs", notes, ("title", "url", "last_viewed_time", "private_browsing")):
                add("tab of a private window" if r.get("private_browsing") else "tab", r.get("url"), r.get("title"), None, _apple(r.get("last_viewed_time")))
        if not events.items and len(notes) == before:
            notes.append("no tab is in it")
    if events.dropped:
        notes.append(f"only the first {MAX_PAGES} pages read: {events.dropped} more are not given")
    if left["attributes"]:
        notes.append(f"the attributes of {left['attributes']} of its tabs could not be read (damaged, or too large): their times are not given")
    if left["odd"]:
        notes.append(f"{left['odd']} of its entries could not be read as a tab or a window")
    return events.items
