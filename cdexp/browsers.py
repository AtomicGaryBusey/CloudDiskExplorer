"""Browser history: the visits, searches and downloads in Chromium's History (Chrome, Edge, Brave, ...), Firefox's
places.sqlite and Safari's History.db, as one row per event.

Each database is read by dissect.database (Fox-IT, Apache-2.0), which reads SQLite pages from a file object and,
given the write-ahead log beside the database (DB-wal), takes each page from the log's last valid commit that holds
it, as SQLite does on opening it. A browser that was running when the copy was made keeps its newest visits in the
log only, so the log matters: the notes say when one was applied. Nothing is written: the database and its log are
read from the evidence into memory, never into a file.

Schemas (the tables and columns read):

- Chromium History: urls (id, url, title, visit_count, typed_count, last_visit_time), visits (id, url, visit_time,
  from_visit, transition), keyword_search_terms (url_id, term), downloads (id, target_path or full_path, start_time,
  end_time, received_bytes, total_bytes, state, referrer, mime_type) with downloads_url_chains (id, chain_index, url);
  before Chrome 26 or so, downloads held url and full_path itself and its times were Unix seconds.
- Firefox places.sqlite: moz_places (id, url, title, visit_count, typed, last_visit_date), moz_historyvisits (id,
  from_visit, place_id, visit_date, visit_type); downloads (Firefox 26 on) as annotations of the source URL's place:
  moz_annos (place_id, anno_attribute_id, content, dateAdded) named by moz_anno_attributes (id, name):
  downloads/destinationFileURI and downloads/metaData (JSON: state, endTime, fileSize).
- Safari History.db: history_items (id, url, visit_count), history_visits (id, history_item, visit_time, title,
  redirect_source).

Times: Chromium's are microseconds since 1601 (WebKit/FILETIME epoch), Firefox's microseconds since 1970 (PRTime),
Safari's seconds since 2001 (Mac absolute time, a double); all are UTC.

Records SQLite has freed (deleted history) are not recovered: dissect.database reads the b-trees only.
"""

from __future__ import annotations

import io
import json
import re
from dataclasses import dataclass

SQLITE_MAGIC = b"SQLite format 3\x00"
MAX_DATABASE = 1 << 30          # bytes: a larger database (or log) is not read into memory
MAX_TABLE_ROWS = 2_000_000      # rows read from one table, at most
WEBKIT_EPOCH = 11_644_473_600   # seconds from 1601-01-01 to 1970-01-01
MAC_EPOCH = 978_307_200         # seconds from 1970-01-01 to 2001-01-01
KINDS = ("visit", "search", "download")

# The core of a Chromium page transition (its low byte), and its qualifier bits (ui/base/page_transition_types.h)
CORE_TRANSITIONS = ["LINK", "TYPED", "AUTO_BOOKMARK", "AUTO_SUBFRAME", "MANUAL_SUBFRAME", "GENERATED",
                    "AUTO_TOPLEVEL", "FORM_SUBMIT", "RELOAD", "KEYWORD", "KEYWORD_GENERATED"]
TRANSITION_QUALIFIERS = [(0x00800000, "BLOCKED"), (0x01000000, "FORWARD_BACK"), (0x02000000, "FROM_ADDRESS_BAR"),
                         (0x04000000, "HOME_PAGE"), (0x08000000, "FROM_API"), (0x10000000, "CHAIN_START"),
                         (0x20000000, "CHAIN_END"), (0x40000000, "CLIENT_REDIRECT"), (0x80000000, "SERVER_REDIRECT")]
CHROMIUM_STATES = {0: "in progress", 1: "complete", 2: "cancelled", 3: "interrupted", 4: "interrupted"}
# Firefox's nsINavHistoryService TRANSITION_* values, and its download states (DownloadHistory.sys.mjs)
FIREFOX_VISITS = {1: "LINK", 2: "TYPED", 3: "BOOKMARK", 4: "EMBED", 5: "REDIRECT_PERMANENT", 6: "REDIRECT_TEMPORARY",
                  7: "DOWNLOAD", 8: "FRAMED_LINK", 9: "RELOAD"}
FIREFOX_STATES = {0: "in progress", 1: "complete", 2: "failed", 3: "cancelled", 4: "paused", 5: "blocked (parental)",
                  6: "blocked (policy)", 7: "dirty", 8: "blocked (content analysis)"}

# Where browsers keep their history: (lower-case path fragment, browser) for a Chromium "History" file
CHROMIUM_VENDORS = [("/microsoft/edge", "Edge"), ("/microsoft edge", "Edge"), ("/microsoft-edge", "Edge"),
                    ("/google/chrome", "Chrome"), ("/google-chrome", "Chrome"), ("/bravesoftware/", "Brave"),
                    ("/chromium/", "Chromium"), ("/opera software/", "Opera"), ("/com.operasoftware.", "Opera"),
                    ("/.config/opera", "Opera"), ("/vivaldi/", "Vivaldi")]
NAMES = ("History", "places.sqlite", "History.db")
USER = re.compile(r"^/(?:users|documents and settings|home)/([^/]+)/", re.IGNORECASE)


@dataclass
class Event:
    kind: str                       # visit, search, download
    time_ns: int | None             # UTC, ns since 1970
    url: str | None = None
    title: str | None = None
    search_terms: str | None = None
    visit_count: int | None = None
    typed: int | None = None
    transition: str | None = None
    visit_id: int | None = None
    from_visit: int | None = None
    download_path: str | None = None
    received_bytes: int | None = None
    total_bytes: int | None = None
    state: str | None = None
    end_ns: int | None = None
    referrer: str | None = None
    mime_type: str | None = None


def browser_of(path: str) -> str | None:
    """Which browser a history database's path says it is, from its name and folders (None: not a known place)."""
    lower = path.lower()
    name = lower.rsplit("/", 1)[-1]
    if name == "history":
        return next((browser for fragment, browser in CHROMIUM_VENDORS if fragment in lower), None)
    if name == "places.sqlite":
        return "Thunderbird" if "/thunderbird/" in lower else "Firefox"
    if name == "history.db" and "/library/safari/" in lower:
        return "Safari"
    return None


def user_of(path: str) -> str | None:
    """The user folder a path is under (Users/NAME, Documents and Settings/NAME, home/NAME), or root's."""
    found = USER.match(path)
    if found:
        return found.group(1)
    return "root" if path.lower().startswith("/root/") else None


# -- times -----------------------------------------------------------------------------------------------

def _int(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def webkit_ns(value) -> int | None:
    """Microseconds since 1601 (Chromium), as ns since 1970; 0 (never) is None."""
    value = _int(value)
    return None if not value else (value - WEBKIT_EPOCH * 1_000_000) * 1000


def prtime_ns(value) -> int | None:
    """Microseconds since 1970 (Firefox's PRTime), as ns since 1970; 0 is None."""
    value = _int(value)
    return None if not value else value * 1000


def mac_ns(value) -> int | None:
    """Seconds since 2001 (Mac absolute time, a double), as ns since 1970."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value or abs(value) > 1e11:
        return None
    return (int(round(value * 1_000_000)) + MAC_EPOCH * 1_000_000) * 1000


def unix_or_webkit_ns(value) -> int | None:
    """Old Chromium downloads (url in the downloads table) keep Unix seconds; later ones WebKit microseconds."""
    value = _int(value)
    if not value:
        return None
    return value * 1_000_000_000 if value < 1 << 34 else webkit_ns(value)


def transition_name(value) -> str | None:
    """A Chromium transition as its core type and qualifiers, as TYPED|FROM_ADDRESS_BAR|CHAIN_START|CHAIN_END."""
    value = _int(value)
    if value is None:
        return None
    value &= 0xFFFFFFFF
    core = value & 0xFF
    names = [CORE_TRANSITIONS[core] if core < len(CORE_TRANSITIONS) else f"CORE_{core}"]
    names += [name for bit, name in TRANSITION_QUALIFIERS if value & bit]
    return "|".join(names)


# -- reading ---------------------------------------------------------------------------------------------

def open_database(data: bytes, wal: bytes | None, notes: list[str]):
    """The database (dissect.database SQLite3) over the bytes, with the log applied when it can be; None when the
    bytes are not a SQLite database. What was done with the log goes in `notes`."""
    from dissect.database.sqlite3 import SQLite3, WAL

    if len(data) < 100 or data[:16] != SQLITE_MAGIC:
        notes.append("not a SQLite database (no SQLite header)" if data else "empty file")
        return None
    log = None
    if wal:
        try:
            log = WAL(io.BytesIO(wal))
            commits = log.commits
            frames = sum(1 for commit in commits for frame in commit.frames if frame.valid)
            if not frames:
                raise ValueError("no committed frames")
            notes.append(f"write-ahead log applied: {frames} committed frame(s) in {len(commits)} commit(s) "
                         f"({len(wal)} bytes)")
        except Exception as exc:
            notes.append(f"write-ahead log ({len(wal)} bytes) not applied: {type(exc).__name__}: {exc}"[:300])
            log = None
    try:
        return SQLite3(io.BytesIO(data), wal=log)
    except Exception as exc:
        notes.append(f"not readable as SQLite: {type(exc).__name__}: {exc}"[:300])
        return None


def _rows(db, name: str, notes: list[str]) -> list[dict]:
    """A table's rows as dicts (empty when it is missing or unreadable, with a note for the latter)."""
    out = []
    try:
        table = db.table(name)
        if table is None:
            return out
        for row in table.rows():
            if len(out) >= MAX_TABLE_ROWS:
                notes.append(f"table {name}: only the first {MAX_TABLE_ROWS} rows read")
                break
            out.append(dict(list(iter(row))))     # (dict(row) would take Row.keys, which is a column lookup)
    except RecursionError:
        notes.append(f"table {name}: its b-tree loops; {len(out)} row(s) read")
    except Exception as exc:
        notes.append(f"table {name}: damaged after {len(out)} row(s) ({type(exc).__name__}: {exc})"[:300])
    return out


def family(db) -> str | None:
    """chromium, firefox or safari, by the tables the database has (None for none of them)."""
    try:
        names = {t.name for t in db.tables()}
    except Exception:
        return None
    if {"urls", "visits"} <= names:
        return "chromium"
    if "moz_places" in names:
        return "firefox"
    if "history_items" in names:
        return "safari"
    return None


def read(data: bytes, wal: bytes | None, notes: list[str], kinds=KINDS) -> tuple[str | None, list[Event]]:
    """The events of one history database (and its log), sorted by time, and which kind of history it is. What
    cannot be read goes in `notes`; nothing raises."""
    db = open_database(data, wal, notes)
    if db is None:
        return None, []
    kind = family(db)
    if kind is None:
        notes.append("no browser history tables (urls and visits, moz_places, history_items) could be read")
        return None, []
    reader = {"chromium": _chromium, "firefox": _firefox, "safari": _safari}[kind]
    events = []
    try:
        events = list(reader(db, notes, set(kinds)))
    except Exception as exc:
        notes.append(f"stopped reading: {type(exc).__name__}: {exc}"[:300])
    for e in events:
        _clean(e)
    events.sort(key=lambda e: (e.time_ns is None, e.time_ns or 0))
    return kind, events


TEXT_FIELDS = ("url", "title", "search_terms", "transition", "download_path", "state", "referrer", "mime_type")
NUMBER_FIELDS = ("visit_count", "typed", "visit_id", "from_visit", "received_bytes", "total_bytes")


def _clean(event: Event) -> None:
    """Values as the columns promise them, whatever type a damaged or odd row stored: text as text (bytes decoded
    as UTF-8, bad bytes replaced), counts as integers or None."""
    for name in TEXT_FIELDS:
        value = getattr(event, name)
        if isinstance(value, (bytes, bytearray)):
            setattr(event, name, bytes(value).decode("utf-8", "replace"))
        elif value is not None and not isinstance(value, str):
            setattr(event, name, str(value))
    for name in NUMBER_FIELDS:
        setattr(event, name, _int(getattr(event, name)))


def _chromium(db, notes, kinds):
    urls = {r.get("id"): r for r in _rows(db, "urls", notes)}
    visits = _rows(db, "visits", notes) if kinds & {"visit", "search"} else []
    if "visit" in kinds:
        for v in visits:
            u = urls.get(v.get("url"), {})
            yield Event("visit", webkit_ns(v.get("visit_time")), url=u.get("url"), title=u.get("title"),
                        visit_count=u.get("visit_count"), typed=u.get("typed_count"),
                        transition=transition_name(v.get("transition")), visit_id=v.get("id"),
                        from_visit=v.get("from_visit") or None)
    if "search" in kinds:
        times = {}
        for v in visits:
            times.setdefault(v.get("url"), []).append(v)
        for term in _rows(db, "keyword_search_terms", notes):
            u = urls.get(term.get("url_id"), {})
            seen = times.get(term.get("url_id")) or [None]     # one row per visit of the search's URL
            for v in seen:
                yield Event("search", webkit_ns(v.get("visit_time") if v else u.get("last_visit_time")),
                            url=u.get("url"), title=u.get("title"), search_terms=term.get("term"),
                            visit_count=u.get("visit_count"), typed=u.get("typed_count"),
                            transition=transition_name(v.get("transition")) if v else None,
                            visit_id=v.get("id") if v else None)
    if "download" in kinds:
        chains = {}
        for link in _rows(db, "downloads_url_chains", notes):
            chains.setdefault(link.get("id"), []).append(link)
        for d in _rows(db, "downloads", notes):
            chain = sorted(chains.get(d.get("id"), []), key=lambda c: c.get("chain_index") or 0)
            old = "url" in d          # before downloads_url_chains: the URL, and Unix times, in the row
            url = d.get("url") if old else (chain[-1].get("url") if chain else d.get("tab_url"))
            state = _int(d.get("state"))
            yield Event("download", unix_or_webkit_ns(d.get("start_time")) if old else webkit_ns(d.get("start_time")),
                        url=url, download_path=d.get("target_path") or d.get("full_path") or d.get("current_path"),
                        received_bytes=d.get("received_bytes"), total_bytes=d.get("total_bytes"),
                        state=CHROMIUM_STATES.get(state, None if state is None else f"state {state}"),
                        end_ns=unix_or_webkit_ns(d.get("end_time")) if old else webkit_ns(d.get("end_time")),
                        referrer=d.get("referrer") or None, mime_type=d.get("mime_type") or None)


def _firefox(db, notes, kinds):
    places = {r.get("id"): r for r in _rows(db, "moz_places", notes)}
    if "visit" in kinds:
        for v in _rows(db, "moz_historyvisits", notes):
            p = places.get(v.get("place_id"), {})
            visit_type = _int(v.get("visit_type"))
            yield Event("visit", prtime_ns(v.get("visit_date")), url=p.get("url"), title=p.get("title"),
                        visit_count=p.get("visit_count"), typed=p.get("typed"),
                        transition=FIREFOX_VISITS.get(visit_type, None if visit_type is None else f"TYPE_{visit_type}"),
                        visit_id=v.get("id"), from_visit=v.get("from_visit") or None)
    if "download" in kinds:
        names = {r.get("id"): r.get("name") for r in _rows(db, "moz_anno_attributes", notes)}
        found = {}
        for a in _rows(db, "moz_annos", notes):
            name = names.get(a.get("anno_attribute_id"))
            if name in ("downloads/destinationFileURI", "downloads/metaData"):
                found.setdefault(a.get("place_id"), {})[name] = a
        for place_id, annos in found.items():
            p = places.get(place_id, {})
            target = annos.get("downloads/destinationFileURI", {})
            meta = {}
            try:
                meta = json.loads(annos.get("downloads/metaData", {}).get("content") or "{}")
            except (ValueError, TypeError):
                notes.append(f"place {place_id}: its download metadata is not JSON")
            meta = meta if isinstance(meta, dict) else {}
            state = _int(meta.get("state"))
            end = _int(meta.get("endTime"))         # milliseconds since 1970
            size = _int(meta.get("fileSize"))
            yield Event("download", prtime_ns(target.get("dateAdded")), url=p.get("url"), title=p.get("title"),
                        download_path=target.get("content"), total_bytes=size,
                        received_bytes=size if state == 1 else None,
                        state=FIREFOX_STATES.get(state, None if state is None else f"state {state}"),
                        end_ns=end * 1_000_000 if end else None)


def _safari(db, notes, kinds):
    if "visit" not in kinds:
        return
    items = {r.get("id"): r for r in _rows(db, "history_items", notes)}
    for v in _rows(db, "history_visits", notes):
        item = items.get(v.get("history_item"), {})
        yield Event("visit", mac_ns(v.get("visit_time")), url=item.get("url"), title=v.get("title"),
                    visit_count=item.get("visit_count"), visit_id=v.get("id"),
                    from_visit=v.get("redirect_source") or None,
                    transition="REDIRECT_SOURCE" if v.get("redirect_destination") else None)
