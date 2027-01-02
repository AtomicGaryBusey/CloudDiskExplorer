"""The tabs that a browser was showing, and those closed a short time ago, from the files that bring them back at its next start. They can hold pages that the
history does not.

Firefox (browser/components/sessionstore/): sessionstore.jsonlz4 when it was closed in order; while it runs, and after a crash, sessionstore-backups/
recovery.jsonlz4 and recovery.baklz4; previous.jsonlz4 and upgrade.jsonlz4-BUILD are older. Each is JSON in one LZ4 block after "mozLz40\\0" and a length.
Firefox does not write private windows there. The files can also hold cookies and what was typed in forms: neither is read from them here, and a note says that.
"""

from __future__ import annotations

import json
import re

from .bounded import Capped

MOZ_LZ4 = b"mozLz40\0"
MAX_SESSION = 64 << 20          # bytes of JSON read from one file (Firefox's are seldom over 30 MiB)
MAX_PAGES = 200_000             # pages given of one file
MAX_DEPTH = 8                   # of windows, groups and tabs in one another
# A session file of Firefox by its path: the profile's own one, and those in sessionstore-backups
FIREFOX = re.compile(r"/(?:sessionstore\.jsonlz4|sessionstore-backups/(?:recovery\.(?:jsonlz4|baklz4)|previous\.jsonlz4|upgrade\.jsonlz4-[^/]*))$", re.IGNORECASE)
NEWEST_FIRST = ("/sessionstore.jsonlz4", "/recovery.jsonlz4", "/recovery.baklz4", "/previous.jsonlz4")      # then those of an upgrade


def rank(path: str) -> int:
    """Where this file is among those of one profile, the newest first."""
    low = path.lower()
    return next((n for n, end in enumerate(NEWEST_FIRST) if low.endswith(end)), len(NEWEST_FIRST))


def profile_of(path: str) -> str:
    """The folder of the profile that a session file is of."""
    folder = path.rsplit("/", 1)[0]
    return folder.rsplit("/", 1)[0] if folder.lower().endswith("/sessionstore-backups") else folder


def _list(value) -> list:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _ms(value) -> int | None:
    """Milliseconds since 1970, as nanoseconds."""
    return int(value) * 10**6 if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value < 2**53 else None


def firefox(data: bytes, notes: list[str]) -> list:
    """An event of kind tab for each page that each tab of a session file holds: the one that it showed, and those before and after it."""
    from .browsers import Event
    from .erofs import lz4_block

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
