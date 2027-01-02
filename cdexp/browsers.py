"""Browser history: the visits, searches and downloads in Chromium's History (Chrome, Edge, Brave, ...), Firefox's
places.sqlite, Safari's History.db and Internet Explorer's WebCacheV01.dat (IE 10 and 11, and Edge before it was
Chromium), as one row per event.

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

- Internet Explorer WebCacheV01.dat (an ESE database, read by dissect.database's ESE reader): Containers
  (ContainerId, Name, Directory, PartitionId) names each Container_N table. Those named History (and the daily and
  weekly MSHist01... ones) hold the visits: Url ("Visited: USER@URL", or ":YYYYMMDDYYYYMMDD: USER@URL" in MSHist),
  AccessedTime, ModifiedTime, ExpiryTime, SyncTime, AccessCount, EntryId and ResponseHeaders, a serialized property
  store (1SPS) whose FMTID_InternetSite property 16 is the page's title. Those named iedownload hold the downloads:
  ResponseHeaders ends in UTF-16 strings (referrer, MIME type, cache path, URL, saved path). The mapping follows
  dissect.target's WebCache plugin (Fox-IT, AGPL-3.0, dissect/target/plugins/apps/browser/iexplore.py at commit
  b983c57245d9e5c09822a59ebe29f0311827205d); the code here is written anew, and adds titles, the MSHist containers and
  the other times.

- Internet Explorer 4 to 9 index.dat ("Client UrlCache MMF Ver 5.2") in History.IE5 and its MSHist01... folders:
  after a 16 KiB header (file size at 0x1C, block count at 0x24, allocation bitmap from 0x250), 128-byte blocks hold
  records found by their signatures. A "URL " record gives the URL at the offset at 0x34 ("Visited: USER@URL", or
  ":YYYYMMDDYYYYMMDD: USER@URL" in the daily and weekly MSHist files), FILETIMEs at 0x10 and 0x08, the hit count at
  0x54. In the main file and a daily MSHist file, 0x10 is the visit in UTC (0x08 is the same in the main file, the
  same visit in local time in a daily one). In a weekly MSHist file, 0x10 is when the file was written, the same for
  every record, and 0x08 is the visit in local time: no UTC time is given for those, and a data area (offset and
  size at 0x44) whose properties hold the page's title (property 0x10, UTF-16). Records in blocks the bitmap marks
  free are listed too, marked freed. Written from libyal's MSIE Cache File format documentation (Joachim Metz,
  libmsiecf) and checked against the CFReDS Hacking Case. The other index.dat files (Content.IE5's cache, Cookies)
  are not history and are not read.

Search terms: Chromium keeps them (keyword_search_terms). For the others, a visit to a search engine's results page
(Bing, Google, Yahoo, DuckDuckGo, MSN and Live Search, Ask, Baidu, Yandex) gives a search row with the terms decoded
from its URL.

Times: Chromium's are microseconds since 1601 (WebKit/FILETIME epoch), Firefox's microseconds since 1970 (PRTime),
Safari's seconds since 2001 (Mac absolute time, a double), WebCache's FILETIMEs (100 ns since 1601); all are UTC,
except the ModifiedTime of an MSHist container's entry, which is local time.

Records SQLite has freed (deleted history) are not recovered: dissect.database reads the b-trees only. Nor are ESE
transaction logs (V01*.log) replayed: a WebCache copied while its database was open (dirty shutdown) can lack its
newest changes, and a note says when its header says so.
"""

from __future__ import annotations

import datetime
import io
import json
import re
from dataclasses import dataclass

from . import ansi, codepages, names, tabs
from .bounded import Distinct

SQLITE_MAGIC = b"SQLite format 3\x00"
ESE_MAGIC = b"\xef\xcd\xab\x89"     # ulMagic, at offset 4 of an ESE database's header
MAX_DATABASE = 1 << 30          # bytes: a larger database (or log) is not read into memory
MAX_METADATA = 1 << 16          # letters of what Firefox noted of one download
MAX_TABLE_ROWS = 2_000_000      # rows read from one table, at most
WEBKIT_EPOCH = 11_644_473_600   # seconds from 1601-01-01 to 1970-01-01
MAC_EPOCH = 978_307_200         # seconds from 1970-01-01 to 2001-01-01
KINDS = ("visit", "search", "download", "host", "use", "tab")     # host: IE's ":Host:" records, one per site a day, not visits; use: Firefox's times on a page; tab: tabs.py
ESE_STATES = {1: "just created", 2: "dirty shutdown", 3: "clean shutdown", 4: "being converted", 5: "force detach"}
FMTID_INTERNET_SITE = bytes.fromhex("a114020000000000c000000000000046")     # {000214A1-0000-0000-C000-000000000046}
PID_INTSITE_TITLE = 16
VT_LPWSTR = 0x1F

# The core of a Chromium page transition (its low byte), and its qualifier bits (ui/base/page_transition_types.h)
CORE_TRANSITIONS = ["LINK", "TYPED", "AUTO_BOOKMARK", "AUTO_SUBFRAME", "MANUAL_SUBFRAME", "GENERATED",
                    "AUTO_TOPLEVEL", "FORM_SUBMIT", "RELOAD", "KEYWORD", "KEYWORD_GENERATED"]
TRANSITION_QUALIFIERS = [(0x00800000, "BLOCKED"), (0x01000000, "FORWARD_BACK"), (0x02000000, "FROM_ADDRESS_BAR"),
                         (0x04000000, "HOME_PAGE"), (0x08000000, "FROM_API"), (0x10000000, "CHAIN_START"),
                         (0x20000000, "CHAIN_END"), (0x40000000, "CLIENT_REDIRECT"), (0x80000000, "SERVER_REDIRECT")]
# Chromium's visit_source table (components/history/core/browser/history_types.h); a visit without a row there was made in this browser, by a person or a program
SYNCED = "synced from another device"
CHROMIUM_SOURCES = {0: SYNCED, 1: "made in this browser", 2: "added by an extension", 3: "imported from Firefox", 4: "imported from Internet Explorer", 5: "imported from Safari",
                    6: "made by Chrome's own AI agent", 7: "imported when the system was moved"}
# Safari's history_visits.origin. Apple documents no meaning
SAFARI_SYNCED = "synced from another device (origin 1, as APOLLO reads it)"
KNOWN_SOURCES = frozenset((*CHROMIUM_SOURCES.values(), SAFARI_SYNCED))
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
                    ("/.config/opera", "Opera"), ("/vivaldi/", "Vivaldi"), ("/microsoft/copilot/", "Microsoft Copilot")]
NAMES = ("History", "places.sqlite", "History.db", "WebCacheV01.dat", "index.dat", "history.sqlite")
# Cursor copies the history of Chrome, Edge, Brave, Arc and Firefox to the temporary folder to count the visits to known web apps, and deletes the copy, or one
# that was left, an hour later at the earliest (read in the program, 3.37.9, 2027-01-02). The browser that it is from is not in the name
COPIED = [(re.compile(r"/cursor-browser-history-[^/]+/history\.sqlite$", re.IGNORECASE), "Cursor")]
USER = re.compile(r"^/(?:users|documents and settings|home)/([^/]+)/", re.IGNORECASE)
# Android keeps an app's data in /data/data/PACKAGE (account 0) and /data/user/N/PACKAGE, or without /data on an image of that volume
# alone. A Chromium browser's profiles are in its app_chrome, app_sbrowser (Samsung), app_opera or the like
ANDROID = re.compile(r"/([a-z]\w*(?:\.\w+)+)/app_\w+/(?:[^/]+/){0,2}history$")
ANDROID_BROWSERS = {"com.android.chrome": "Chrome", "com.chrome.beta": "Chrome", "com.chrome.dev": "Chrome", "com.chrome.canary": "Chrome",
                    "com.sec.android.app.sbrowser": "Samsung Internet", "com.sec.android.app.sbrowser.beta": "Samsung Internet",
                    "com.microsoft.emmx": "Edge", "com.brave.browser": "Brave", "com.opera.browser": "Opera", "com.vivaldi.browser": "Vivaldi"}
ANDROID_USER = re.compile(r"(?:/data)?/(?:user(?:_de)?/([0-9]{1,10})|data)/[a-z]\w*(?:\.\w+)+/", re.IGNORECASE)
IOS_USER = re.compile(r"^(?:/private/var)?/mobile/(?:library|containers)/", re.IGNORECASE)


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
    user: str | None = None         # the account the record names (WebCache's Visited: USER@), when it names one
    search_from: str | None = None  # a search's terms: the browser's own search table, or decoded from its URL
    times_seen: int | None = None   # with searches_once: how many search rows of these terms were merged into this one
    last_ns: int | None = None      # and the latest of their times
    state_local_ns: int | None = None   # a local time `state` gives, as if UTC: the caller adds its UTC to state
    modified_ns: int | None = None  # a WebCache History container's ModifiedTime (UTC): the visit, kept alike in the
                                    # Low and Medium History containers when IE copies one to the other
    visit_source: str | None = None     # how the visit came into the history, where the browser says so
    from_device: str | None = None  # the sync ID of the device that the visit was made on
    conversation: str | None = None  # tab: the number of the chat with an AI agent that the page was open in
    seconds_open: float | None = None       # until the tab went to another page or was closed (Chromium)
    seconds_viewed: float | None = None     # in front, in the window in use
    key_presses: int | None = None          # on the page
    seconds_typing: float | None = None
    seconds_scrolling: float | None = None
    local_ns: int | None = None     # with no time_ns: the time on the machine's clock (as if UTC), for the caller to
                                    # put on UTC with the zone of record (a weekly MSHist file's visit)


# The older copies that a Chromium browser makes of a profile's databases at each new major version, three of them as a rule:
# PROFILES/Snapshots/VERSION/PROFILE (chrome/browser/downgrade/; seen on Edge). What was deleted since can still be in one
SNAPSHOT = re.compile(r"^(.*)/snapshots/([0-9][0-9.]{0,39})/([^/]+)/(history)$", re.IGNORECASE | re.DOTALL)
# Where programs that let an AI agent or a script drive a browser keep its profile, apart from the person's (read in their sources, 2027-01-02,
# except Antigravity's, whose name is in its program). The folder's name is all that tells it
DRIVEN = [("/ms-playwright-mcp/", "Playwright MCP"), ("/ms-playwright/daemon/", "Playwright"), ("/playwright_chromiumdev_profile-", "Playwright"),
          ("/playwright_firefoxdev_profile-", "Playwright"), ("/chrome-devtools-mcp/", "Chrome DevTools MCP"), ("/chrome-devtools-mcp-cli/", "Chrome DevTools MCP"),
          ("/puppeteer_dev_chrome_profile-", "Puppeteer"), ("/browser-use-chrome-", "browser-use"), ("/agent-browser-chrome-", "agent-browser"),
          ("/agent-browser-profile-", "agent-browser"), ("/antigravity-browser-profile/", "Antigravity")]
COPIES_A_PERSON = ("browser-use",)      # these can begin with a copy of a person's profile, its History too


def snapshot_of(path: str) -> tuple[str, str] | None:
    """(the path of the database that `path` is an older copy of, the browser's version that it was made from), where it is in a folder of such copies."""
    found = SNAPSHOT.match(path)
    return (f"{found[1]}/{found[3]}/{found[4]}", found[2]) if found else None


def copied_by(path: str) -> str | None:
    """The program that made this database as a copy of a person's history, as its folder and name say."""
    return next((program for pattern, program in COPIED if pattern.search(path)), None)


def driven_by(path: str) -> str | None:
    """The program that keeps this profile for an AI agent or a script, as the names of its folders say."""
    lower = path.lower()
    return next((program for fragment, program in DRIVEN if fragment in lower), None)


def browser_of(path: str, profile: bool = False) -> str | None:
    """Which browser a history's path says it is, from its name and folders (None: not a known place). `profile`: what is
    beside it is a Chromium profile's, so it is one wherever it is."""
    if copy := snapshot_of(path):
        path = copy[0]
    if tabs.CHROMIUM.search(path):          # a session file is of the browser whose history is in the profile's folder
        path = tabs.profile_of(path) + "/History"
    lower = path.lower()
    name = lower.rsplit("/", 1)[-1]
    if tabs.CODEX.search(path):
        return "Codex"
    if tabs.SAFARI.search(path):
        return "Safari"
    if name == "history":
        known = next((browser for fragment, browser in CHROMIUM_VENDORS if fragment in lower), None)
        if known is None and (app := ANDROID.search(lower)):        # an app that is not listed here is read too, by its package's name
            return ANDROID_BROWSERS.get(app[1], f"Chromium-based ({app[1]})")
        # a Chromium browser's profiles are in PRODUCT/User Data/PROFILE, and those of a web page in another app (WebView2: Teams,
        # Copilot and others) in APP/EBWebView/PROFILE: one that is not listed above is named by that folder
        folders = path.rsplit("/", 4)
        if known is None and len(folders) == 5 and folders[2].lower() in ("user data", "ebwebview"):
            return f"Chromium-based ({folders[1]})"
        if known is None and (program := driven_by(path)):
            return f"Chromium-based ({program})"
        if known is None and profile:
            return f"Chromium-based ({folders[-3]})" if len(folders) > 3 and folders[-3] else "Chromium-based"
        return known
    if name == "places.sqlite" or tabs.FIREFOX.search(path):
        return ("Thunderbird" if "/thunderbird/" in lower else "Tor Browser" if "/torbrowser/data/" in lower
                else "Firefox")
    if name == "history.sqlite" and (program := copied_by(path)):
        return f"copied by {program}"
    if name == "history.db" and "/library/safari/" in lower:
        return "Safari"
    if name == "webcachev01.dat":
        return "Internet Explorer"
    if name == "index.dat" and "/history.ie5/" in lower:   # not Content.IE5's cache or Cookies: those are not history
        return "Internet Explorer"
    return None


# What Firefox writes in a profile, and Tor in its data folder, as they start: none is in Tor Browser's installer, whose
# profile has only bookmarks.html and an extension (seen on a Windows 10 image, installed and never started)
TOR_STARTED = {"places.sqlite", "prefs.js", "times.json", "compatibility.ini", "cookies.sqlite", "state", "lock",
               "cached-certs", "cached-microdesc-consensus"}
MAX_TOR = 20                    # Tor Browser folders looked at on one volume
MAX_TOR_ENTRIES = 5000          # entries looked at under one's TorBrowser/Data


def tor_browsers(index, under=None) -> tuple[list[dict], bool]:
    """Each Tor Browser folder of the index (its Browser/TorBrowser/Data), and whether its profile was ever started:
    history lists nothing for one that was not, and that was not said (the MCP server's round r1224). `under`: only
    those the function takes. Also whether there were more than MAX_TOR."""
    found, taken = [], Distinct(MAX_TOR)
    for row in index.db.execute("SELECT * FROM entries WHERE kind = 'dir' AND name = 'TorBrowser' COLLATE NOCASE "
                                "ORDER BY path, deleted"):
        path = row["path"]
        if (under is not None and not under(path)) or path in taken.values:
            continue
        # every folder of that name: one beside "Data" that differs only in case, as a case-sensitive folder can hold,
        # must not stand in for the one used. All of them, and the search for them, share one budget
        folders, looked = Distinct(MAX_TOR), 0
        for child in index.children(path):
            looked += 1
            if looked > MAX_TOR_ENTRIES:
                break
            if child["kind"] == "dir" and child["name"].lower() == "data":
                folders.add(child["path"])
        if not len(folders):
            continue
        if not taken.add(path):
            return found, True
        started, gone = set(), set()
        for entry in (e for folder in folders for e in index.walk(folder)):
            looked += 1
            if looked > MAX_TOR_ENTRIES:
                break
            if entry["kind"] == "file" and entry["name"].lower() in TOR_STARTED:
                (gone if entry["deleted"] else started).add(entry["name"].lower())
        found.append({"path": path, "deleted": bool(row["deleted"]), "user": user_of(path),
                      "created": iso_ns(index_ns(row["btime"])),
                      "data_folders": len(folders) + folders.dropped,
                      "started": True if started else
                      None if gone or looked > MAX_TOR_ENTRIES or folders.dropped else False,
                      "written_at_start": sorted(started), "written_at_start_deleted": sorted(gone),
                      "history": "places.sqlite" in started})
    return found, False


def tor_said(tor: dict) -> str:
    """One tor_browsers entry in words."""
    where = f"Tor Browser at {tor['path']}" + (" (deleted)" if tor["deleted"] else "") \
        + (f", created {tor['created']}" if tor["created"] else "") \
        + (f", with {tor['data_folders']} folders named Data, by case, read together" if tor["data_folders"] > 1 else "")
    if tor["started"]:
        return (f"{where}: started at least once ({', '.join(tor['written_at_start'])} written). It keeps no history "
                f"unless set to, so " + ("few visits in its database say" if tor["history"] else "having no history database says")
                + " nothing of how it was used")
    if tor["started"] is None:
        return (f"{where}: " + (f"only deleted files show it was started ({', '.join(tor['written_at_start_deleted'])})"
                                if tor["written_at_start_deleted"] else
                                f"more than {MAX_TOR_ENTRIES} entries, and none of the first shows whether it was started"))
    return (f"{where}: its profile was not used. It has none of the files Firefox and Tor write as they start "
            f"(places.sqlite, prefs.js, state and the like), so there is no history to read; `launched` has what Windows "
            f"recorded of its runs. A copy deleted and unpacked again looks the same")


def user_of(path: str) -> str | None:
    """The user folder a path is under (Users/NAME, Documents and Settings/NAME, home/NAME), or root's. On a phone: "Android user N"
    (0 is the owner; a work profile or a second person has another number), or iOS's one account, "mobile"."""
    found = USER.match(path)
    if found:
        return found.group(1)
    if found := ANDROID_USER.match(path):
        return f"Android user {found[1] or 0}"
    if IOS_USER.match(path):
        return "mobile"
    return "root" if path.lower().startswith("/root/") else None


# -- times -----------------------------------------------------------------------------------------------

def _int(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def seconds(value, per: int) -> float | None:
    """A length of time in `per`ths of a second. A negative one is how Chromium says that it was not recorded."""
    value = _int(value)
    return None if value is None or value < 0 else round(value / per, 3)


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


def filetime_ns(value) -> int | None:
    """A FILETIME (100 ns since 1601), as ns since 1970; 0 (never) and values past the year 9999 are None."""
    value = _int(value)
    return None if not value or value < 0 or value > 2_650_467_743_999_999_999 else (
        value - WEBKIT_EPOCH * 10_000_000) * 100


def iso_ns(ns: int | None) -> str | None:
    """ns since 1970 as 2024-03-01T12:00:00.000000Z (None stays None)."""
    if ns is None:
        return None
    seconds, rest = divmod(ns, 1_000_000_000)
    try:
        # from the epoch by arithmetic, not fromtimestamp: Windows' raises OSError before 1970, and a FILETIME of
        # 1601-1970 made one index.dat's whole read fail there (the engineering review's D-412)
        when = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(seconds=seconds)
    except (OverflowError, OSError, ValueError):
        return None
    return when.strftime("%Y-%m-%dT%H:%M:%S") + f".{rest // 1000:06d}Z"


def index_ns(value) -> int | None:
    """An index time as int ns since 1970: one outside 64 bits is kept as decimal text, or comes back a float. None for
    what is no number."""
    try:
        return None if value is None else int(value)
    except (TypeError, ValueError, OverflowError):
        return None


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
    from dissect.database.sqlite3 import WAL

    from .sqlitefix import opened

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
        return opened(io.BytesIO(data), log)
    except Exception as exc:
        notes.append(f"not readable as SQLite: {type(exc).__name__}: {exc}"[:300])
        return None


def _rows(db, name: str, notes: list[str], only: tuple, most: int | None = None) -> list[dict]:
    """A table's rows as dicts of `only` those columns (empty when it is missing or unreadable, with a note for the latter)."""
    from . import sqlitefix

    out, most = [], most or MAX_TABLE_ROWS
    try:
        table = sqlitefix.table(db, name)
        if table is None:
            return out
        for row in table.rows(only):
            if len(out) >= most:
                notes.append(f"table {name}: only the first {most} rows read")
                break
            out.append(row)
    except RecursionError:
        notes.append(f"table {name}: its b-tree loops; {len(out)} row(s) read")
    except Exception as exc:
        notes.append(f"table {name}: damaged after {len(out)} row(s) ({type(exc).__name__}: {exc})"[:300])
    return out


def family(db, notes: list[str]) -> str | None:
    """chromium, firefox or safari, by the tables the database has (None for none of them)."""
    from .sqlitefix import table_names

    names, failed = table_names(db)
    if failed is not None:
        notes.append(f"its list of tables was not read whole: {type(failed).__name__}: {failed}"[:300])
    if {"urls", "visits"} <= names:
        return "chromium"
    if "moz_places" in names:
        return "firefox"
    if "history_items" in names:
        return "safari"
    return None


def read(data: bytes, wal: bytes | None, notes: list[str], kinds=KINDS, path: str = "") -> tuple[str | None, list[Event]]:
    """The events of one history database (and its log), sorted by time, and which kind of history it is. `path` is
    needed for a session file of Chromium, whose name says what its records are, and for the files of Codex and Safari. What
    cannot be read goes in `notes`; nothing raises."""
    wanted = set(kinds)
    derive = "search" in wanted                   # searches decoded from visits' URLs need the visits read
    if data.startswith(INDEX_DAT_MAGIC):
        try:
            return "index.dat", _finish(read_index_dat(data, notes, wanted | {"visit"} if derive else wanted), wanted)
        except Exception as exc:
            notes.append(f"stopped reading: {type(exc).__name__}: {exc}"[:300])
            return "index.dat", []
    if data.startswith(tabs.MOZ_LZ4):
        try:
            return "firefox-session", _finish(tabs.firefox(data, notes), wanted, False)
        except Exception as exc:
            notes.append(f"stopped reading: {type(exc).__name__}: {exc}"[:300])
            return "firefox-session", []
    if tabs.CODEX.search(path):
        try:
            return "codex-pages", _finish(tabs.codex(data, notes), wanted, False)
        except Exception as exc:
            notes.append(f"stopped reading: {type(exc).__name__}: {exc}"[:300])
            return "codex-pages", []
    if tabs.SAFARI.search(path):
        try:
            return "safari-tabs", _finish(tabs.safari(data, wal, path, notes), wanted, False)
        except Exception as exc:
            notes.append(f"stopped reading: {type(exc).__name__}: {exc}"[:300])
            return "safari-tabs", []
    if data.startswith(tabs.SNSS):
        try:
            return "chromium-session", _finish(tabs.chromium(data, notes, "tabs" in path.rsplit("/", 1)[-1].lower()), wanted, False)
        except Exception as exc:
            notes.append(f"stopped reading: {type(exc).__name__}: {exc}"[:300])
            return "chromium-session", []
    if data[4:8] == ESE_MAGIC:
        db, kind = open_webcache(data, notes), "webcache"
    else:
        db = open_database(data, wal, notes)
        kind = family(db, notes) if db is not None else None
        if db is not None and kind is None:
            notes.append("no browser history tables (urls and visits, moz_places, history_items) could be read")
    if db is None or kind is None:
        return None, []
    reader = {"chromium": _chromium, "firefox": _firefox, "safari": _safari, "webcache": _webcache}[kind]
    fragment_only = False
    if kind == "chromium":
        # its own keyword_search_terms give the searches typed in the address bar; a search run on the results page
        # itself (Google Instant: #q= in the fragment) is in no keyword row, and is derived from its visit (the MCP
        # server's round r1217: search_terms empty on every such Chrome row of the Data Leakage PC)
        fragment_only = True
    events = []
    try:
        events = list(reader(db, notes, wanted | {"visit"} if derive else wanted))
    except Exception as exc:
        notes.append(f"stopped reading: {type(exc).__name__}: {exc}"[:300])
    try:
        return kind, _finish(events, wanted, derive, fragment_only)
    except Exception as exc:
        notes.append(f"stopped reading: {type(exc).__name__}: {exc}"[:300])
        return kind, []


def searches_once(events: list[Event]) -> list[Event]:
    """One search row per terms (compared casefolded): the first, with times_seen and last_ns, in place of one per page
    load of the results (the MCP server's round r1110, item 7: the omnibox's and the results page's rows, and each
    reload, came as near-duplicates). The other kinds are left as they are. `events` are in time order, untimed last,
    so the first kept has the earliest time."""
    kept, out = {}, []
    for e in events:
        if e.kind != "search":
            out.append(e)
            continue
        key = (e.search_terms or "").casefold().strip(), e.visit_source, e.from_device      # one made on another device is another search
        first = kept.get(key)
        if first is None:
            e.times_seen, e.last_ns = 1, e.time_ns
            kept[key] = e
            out.append(e)
            continue
        first.times_seen += 1
        if e.time_ns is not None and (first.last_ns is None or e.time_ns > first.last_ns):
            first.last_ns = e.time_ns
        if e.state and e.state not in (first.state or ""):
            first.state = "; ".join(filter(None, [first.state, e.state]))[:2000]
    return out


def _finish(events: list[Event], wanted: set, derive: bool = True, fragment_only: bool = False) -> list[Event]:
    """The events cleaned, with a search for each visit to a search engine's results (when searches are wanted and
    the history has no search table of its own; with fragment_only, a search kept in the URL's fragment that no
    search row of the history's own gives already), only the kinds wanted, sorted by time."""
    for e in events:
        _clean(e)
    if derive and "search" in wanted:
        found = []
        given = {(e.url, (e.search_terms or "").casefold().strip()) for e in events if e.kind == "search"}
        for e in events:
            terms, where = search_match(e.url) if e.kind == "visit" else (None, None)
            if terms and fragment_only and (not (where or "").endswith("fragment")
                                            or (e.url, terms.casefold().strip()) in given):
                continue
            if terms:
                found.append(Event("search", e.time_ns, url=e.url, title=e.title, search_terms=terms,
                                   transition=e.transition, state=e.state, user=e.user, local_ns=e.local_ns,
                                   modified_ns=e.modified_ns, state_local_ns=e.state_local_ns,
                                   visit_source=e.visit_source, from_device=e.from_device,
                                   search_from=f"decoded from the visit's URL: {where}"))
        events += found
    events = [e for e in events if e.kind in wanted]
    events.sort(key=lambda e: (e.time_ns is None, e.time_ns or 0))
    return events


# Search engines' results pages: (host pattern, paths, the parameters holding the terms)
SEARCH_ENGINES = [
    (re.compile(r"(?:^|\.)bing\.com$"), ("/search", "/images/search", "/videos/search", "/news/search", "/shop"), ("q",)),
    (re.compile(r"(?:^|\.)google(?:\.com?)?\.[a-z]{2,3}$|(?:^|\.)google\.com$"), ("/search", "/webhp", "/images", "/"),
     ("q", "as_q")),
    (re.compile(r"(?:^|\.)search\.yahoo\.(?:com|co\.[a-z]{2}|[a-z]{2})$"), ("/search", "/web", "/bin/search"), ("p",)),
    (re.compile(r"(?:^|\.)duckduckgo\.com$"), ("/", "/html", "/lite"), ("q",)),
    (re.compile(r"(?:^|\.)search\.(?:msn|live)\.com$"), ("/results.aspx", "/results.asp", "/default.aspx"), ("q",)),
    (re.compile(r"(?:^|\.)ask\.com$"), ("/web", "/search"), ("q",)),
    (re.compile(r"(?:^|\.)baidu\.com$"), ("/s",), ("wd", "word")),
    (re.compile(r"(?:^|\.)yandex\.(?:ru|com|com\.tr|by|kz|ua)$"), ("/search", "/yandsearch"), ("text",)),
]


# The character set of an address that names none, at engines that long had another than UTF-8 in their country
OLD_PAGES = ((re.compile(r"(?:^|\.)baidu\.com$"), "gb18030"), (re.compile(r"(?:^|\.)yandex\."), "cp1251"), (re.compile(r"(?:^|\.)yahoo\.co\.jp$"), "euc_jp"))
NAMES_ENCODING = ("ie", "ei", "enc", "charset")         # parameters that name the character set of a search's words; ei is something else at Google


# Registrable domains that serve advertisements or measure visits, and nothing a person goes to: a browser that records a
# page's frames as visits (Internet Explorer) fills with them. Kept short: a company whose site people also visit at the
# same domain (criteo.com, outbrain.com, taboola.com) is here only by a host name of its ad service, if at all.
AD_DOMAINS = frozenset((
    "doubleclick.net", "googlesyndication.com", "googleadservices.com", "googletagservices.com", "googletagmanager.com",
    "google-analytics.com", "2mdn.net", "adnxs.com", "adsrvr.org", "criteo.net", "rubiconproject.com", "openx.net",
    "casalemedia.com", "scorecardresearch.com", "quantserve.com", "amazon-adsystem.com", "smartadserver.com",
    "serving-sys.com", "atdmt.com", "mathtag.com", "bluekai.com", "demdex.net", "everesttech.net", "2o7.net",
    "omtrdc.net", "moatads.com", "sitescoutadserver.com", "agkn.com", "adsafeprotected.com",
    "betrad.com", "trc.taboola.com", "ad.turn.com", "cdn.turn.com"))


AD_LABELS = max(name.count(".") + 1 for name in AD_DOMAINS)
MAX_HOST = 253                  # characters of a DNS name: a longer host is none


def ad_domain(host: str | None) -> str | None:
    """The AD_DOMAINS entry `host` is, or is under: by whole labels, so notdoubleclick.net and doubleclick.net.example.org
    are neither. Only its last few labels are looked at, as many as the longest entry has."""
    host = (host or "").rstrip(".")
    if len(host) > MAX_HOST:
        return None
    labels = host.lower().rsplit(".", AD_LABELS)[-AD_LABELS:]
    return next((name for n in range(len(labels)) if (name := ".".join(labels[n:])) in AD_DOMAINS), None)


# Services where a person writes to an AI, by their host, with what is under it; `/` and more: that page of a site that has much else. Each was opened on
# 2027-01-01 and gave the service or sent on to it, except oaiusercontent.com, which OpenAI's help names as the place of files, and twitter.com, the former
# name of x.com
AI_SITES = {
    "claude.ai": "Claude", "claudeusercontent.com": "Claude", "chatgpt.com": "ChatGPT", "chat.openai.com": "ChatGPT", "oaiusercontent.com": "ChatGPT",
    "gemini.google.com": "Gemini", "bard.google.com": "Gemini", "aistudio.google.com": "Google AI Studio", "notebooklm.google.com": "NotebookLM",
    "notebook.google.com": "NotebookLM", "copilot.microsoft.com": "Microsoft Copilot", "copilot.com": "Microsoft Copilot", "bing.com/chat": "Microsoft Copilot",
    "copilot.cloud.microsoft": "Microsoft 365 Copilot", "m365.cloud.microsoft/chat": "Microsoft 365 Copilot", "github.com/copilot": "GitHub Copilot",
    "perplexity.ai": "Perplexity", "chat.deepseek.com": "DeepSeek", "chat.qwen.ai": "Qwen", "chat.qwenlm.ai": "Qwen", "kimi.com": "Kimi", "kimi.ai": "Kimi",
    "kimi.moonshot.cn": "Kimi", "chat.z.ai": "Z.ai", "chat.mistral.ai": "Mistral", "grok.com": "Grok", "x.com/i/grok": "Grok", "twitter.com/i/grok": "Grok", "meta.ai": "Meta AI", "poe.com": "Poe",
    "duck.ai": "Duck.ai", "huggingface.co/chat": "HuggingChat"}
AI_PAGES = [(*place.split("/", 1), name) for place, name in AI_SITES.items() if "/" in place]


def ai_site(url: str | None) -> str | None:
    """The AI service that a URL is of (AI_SITES), by whole names: notclaude.ai and claude.ai.example.org are none."""
    host = (host_of(url) or "").rstrip(".")
    if not host or len(host) > MAX_HOST or url_kind(url) not in ("web", "host record"):
        return None
    labels = host.split(".")
    for n in range(max(0, len(labels) - 3), len(labels) - 1):
        if "/" not in (place := ".".join(labels[n:])) and (found := AI_SITES.get(place)):
            return found
    path = re.split(r"[?#]", url[:8192].partition("://")[2], maxsplit=1)[0].partition("/")[2].strip().lower() + "/"
    return next((name for site, page, name in AI_PAGES if host in (site, f"www.{site}", f"mobile.{site}") and path.startswith(f"{page}/")), None)


def host_of(url: str | None) -> str | None:
    """A URL's host, lower case, without its port or user (None: no host, as in file:///C:/...)."""
    if not url:
        return None
    if url.startswith(":Host: "):
        # Internet Explorer's host records name the site after the prefix, no URL to parse (the MCP server's round
        # r1219: they made most of the rows with a null host); "My Computer" (local files) is kept as written
        name = url[len(":Host: "):].strip()[:255]
        return (name.lower() if name and " " not in name else name) or None
    from urllib.parse import urlsplit

    scheme, _, rest = url[:8192].partition(":")
    if scheme.lower() == "file":
        return _share_of(rest)
    if scheme.lower() in PROGRAM_SCHEMES:       # res://C:\WINDOWS\...: a file of the program's, whose drive read as "c"
        return None
    try:
        return urlsplit(url[:8192]).hostname or None
    except ValueError:
        return None


# a browser's own pages, scripts and help files: no site and no document of the user's
PROGRAM_SCHEMES = frozenset("about res mk its ms-its javascript vbscript chrome edge brave opera vivaldi resource "
                            "chrome-extension chrome-search devtools moz-extension safari-resource view-source data "
                            "blob".split())
LOCAL_HOST_RECORDS = frozenset(("my computer", "computer"))     # what IE's host records call local files (XP; 7)


def _share_of(rest: str) -> str | None:
    """The computer a file: URL names (`rest` follows "file:"): file://SERVER/SHARE/... (Internet Explorer) or
    file://///SERVER/SHARE/... (Firefox); None for this computer's own files (file:///C:/..., file://C:/...). Windows
    writes a WebDAV server as SERVER@SSL, SERVER@PORT or SERVER@SSL@PORT: the name is what comes before them. Any
    other @ is kept, as it is no user name here, and never makes a name this computer's (the commit security review
    of 7620a9b7)."""
    from urllib.parse import unquote

    rest = rest.replace("\\", "/")
    slashes = len(rest) - len(rest.lstrip("/"))
    name = unquote(rest.lstrip("/").split("/", 1)[0]).lower()
    # two slashes: the host; four or more: an empty host, then a UNC path. One or three: a path here.
    if slashes < 2 or slashes == 3 or not name or re.match(r"[a-z][:|](?!\d+$)", name):       # C: or C|, not a port
        return None
    name = re.sub(r"(?:(?:@ssl)?@\d{1,5}|@ssl|:\d{1,5})$", "", name) or name
    return None if name in ("localhost", ".", "127.0.0.1") else name[:255]


def url_kind(url: str | None) -> str | None:
    """What a history URL points at, so that web sites can be told from the rest (the MCP server's round r1225: file:
    and outlook: rows listed among the sites): web, ftp, file (this computer's), file share (another computer's),
    mail (Outlook's), program (a browser's own page, script or help file), host record (a name alone: a site, or a
    computer whose files were opened), other."""
    if not url:
        return None
    if url.startswith(":Host: "):
        return "file" if url[len(":Host: "):].strip().lower() in LOCAL_HOST_RECORDS else "host record"
    scheme, colon, rest = url[:8192].partition(":")
    scheme = scheme.strip().lower()
    if not colon:
        return "other"
    if scheme == "file":
        return "file share" if _share_of(rest) else "file"
    return ("web" if scheme in ("http", "https") else "ftp" if scheme in ("ftp", "ftps") else
            "mail" if scheme in ("outlook", "mailto", "mid", "cid") else
            "program" if scheme in PROGRAM_SCHEMES else "other")


# URL parameters that name an account, compared in lower case without a leading dot or its - and _ (Yahoo's .id is
# taken with its dot: a bare id is anything's number, as uid is an ad tracker's; measured on three real disks)
ACCOUNT_PARAMETERS = frozenset(
    "login loginid loginname loginemail loginhint logon logonname user userid username useremail usr uname email "
    "emailaddress emailid mail account accountname accountid acct memberid membername identifier screenname nick "
    "nickname yid".split())
EMAIL = re.compile(r"[^\s@/?&=:;,<>\"']{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8}")
NOT_ACCOUNTS = frozenset(("true", "false", "yes", "no", "on", "off", "null", "none", "undefined", "0", "1"))
MAX_URL_ACCOUNTS = 16           # given for one URL
MAX_URL_FIELDS = 1000           # parameters looked at in one


def url_accounts(url: str | None) -> list[tuple[str, str]]:
    """The accounts a URL names, as (parameter, value): each value of a parameter called for one (ACCOUNT_PARAMETERS),
    each value of any other that is an email address, and the URL's own user name (ftp://NAME@host). Its password is
    never given, nor any other parameter. The query and the fragment are read, once decoded; a URL inside a parameter
    (continue=https...) is not. What a page's address names, not proof anyone signed in to it."""
    if not url or not ("=" in url or "@" in url):
        return []
    from urllib.parse import unquote, unquote_plus, urlsplit

    try:
        parts = urlsplit(url[:65536])
    except ValueError:
        return []
    found = []

    def add(name, value):
        value = value.strip()
        if 2 <= len(value) <= 128 and value.isprintable() and value.lower() not in NOT_ACCOUNTS and \
                "://" not in value and (name, value) not in found and len(found) < MAX_URL_ACCOUNTS:
            found.append((name, value))

    if parts.scheme.lower() in ("http", "https", "ftp", "ftps", "sftp", "ssh", "smb") and "@" in parts.netloc:
        add("(user)", unquote(parts.netloc.rpartition("@")[0].partition(":")[0]))
    for text in (parts.query, parts.fragment.rpartition("?")[2]):
        for field in text.split("&", MAX_URL_FIELDS)[:MAX_URL_FIELDS]:
            name, equals, value = field.partition("=")
            if not equals or not value or len(value) > 1024 or len(name) > 64:
                continue
            name, value = unquote_plus(name), unquote_plus(value).strip()
            plain = name.lower().replace("-", "").replace("_", "")
            if plain == ".id" or plain.lstrip(".") in ACCOUNT_PARAMETERS or EMAIL.fullmatch(value):
                add(name if name.isprintable() else "?", value)
    return found


def search_terms(url: str | None) -> str | None:
    """The terms of a search, when `url` is a known search engine's results page; else None."""
    return search_match(url)[0]


def earlier_in_query(url: str | None) -> str | None:
    """For a results page whose fragment holds the search (Google Instant: search?q=EARLIER...#q=THIS): a line that
    says so, since the URL begins with the earlier search's terms and a URL shown cut loses the fragment (the cdexp
    MCP server's round r1112: "intellectual property theft" beside ...q=information+leakage+cases... read as a
    wrong pairing). None for any other URL."""
    terms, where = search_match(url)
    if not terms or ", in the fragment" not in (where or ""):
        return None
    from urllib.parse import urlsplit

    before = search_match(urlsplit(url[:8192])._replace(fragment="").geturl())[0]
    if not before or before.casefold() == terms.casefold():
        return None
    return (f"this search is in the URL's fragment (#...={terms!r}); its query string still holds the search before "
            f"it ({before!r}), which the page was first opened for")


# A results page's title, "TERMS - ENGINE": Chromium keeps one title per URL row, the last the page had, and a page
# searched again in place (Google Instant) took the later search's
_RESULTS_TITLE = re.compile(r"^(.+?) (?:- Google Search|- Google-Suche|- Recherche Google|- Bing|- Yahoo Search Results|"
                            r"at DuckDuckGo)$", re.S)


def title_of_another_search(title: str | None, terms: str | None) -> str | None:
    """A line saying the title is a results page for other terms than the search's, or None (the MCP server's round
    r1217: "intellectual property theft" titled "how to leak a secret - Google Search" read as a wrong pairing)."""
    # text only: SQLite gives what a file holds, and a crafted title of bytes or a number raised TypeError here, ending
    # the keyword rows (the commit security review of 4b3e9d80)
    if not isinstance(title, str) or not isinstance(terms, str):
        return None
    found = _RESULTS_TITLE.match(title[:2000])
    if not found or not terms or " ".join(found[1].split()).casefold() == " ".join(terms.split()).casefold():
        return None
    return (f"its title is a results page for other terms ({found[1][:200]!r}): Chromium keeps the URL row's last "
            f"title, which a later search in the same page set")


def _query_fields(query: str) -> dict[str, bytes]:
    """{name: the bytes of its first value that is not empty} of a query string; ValueError where it has more than 200 fields."""
    from urllib.parse import unquote_plus, unquote_to_bytes

    if query.count("&") >= 200:
        raise ValueError("more fields than a search page's query has")
    out: dict[str, bytes] = {}
    for field in query.split("&"):
        name, _, value = field.partition("=")
        if value:
            out.setdefault(unquote_plus(name), unquote_to_bytes(value.replace("+", " ").encode("utf-8", "replace")))
    return out


def _search_words(raw: bytes, host: str, fields: dict[str, bytes]) -> tuple[str, str]:
    """(the words of a search, how their character set is known, "" for UTF-8). Each engine and each time had its own: the address names it (ie=), or
    the bytes are UTF-8 throughout, or it is a guess."""
    if raw.isascii() and b"\x1b" not in raw:           # (ISO-2022-JP is ASCII with escapes)
        return raw.decode("ascii"), ""
    for name in NAMES_ENCODING:
        codec = codepages.codec(fields.get(name, b"").decode("ascii", "replace"))
        if codec and codec != "utf-8":
            try:
                words = codepages.HALF.sub("\ufffd", raw.decode(codec))
            except ValueError:
                break                       # the address is wrong about it
            if re.search("[\uf8f0-\uf8f3]", words):         # Python's private letters for bytes that are none
                break
            return words, f", read as {codec}, which the address names"
    text, guess = codepages.guessed(raw)
    if not guess:
        return text, ""
    codec = next((codec for pattern, codec in OLD_PAGES if pattern.search(host)), None)
    return (codepages.text(raw, codec) if codec else text), f", read as {codec or 'cp1252'}, which is a guess: the address names no character set"


def search_match(url: str | None) -> tuple[str | None, str | None]:
    """(the terms of a search, where in `url` they are: "HOST's NAME parameter, in the query" or "... the fragment"),
    when `url` is a known search engine's results page; else (None, None)."""
    if not url or "?" not in url and "#" not in url:
        return None, None
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(url[:8192])
        host = (parts.hostname or "").lower()
    except ValueError:
        return None, None
    for pattern, paths, names in SEARCH_ENGINES:
        if not pattern.search(host) or (parts.path or "/") not in paths:
            continue
        # The fragment first: Google Instant keeps the search actually run there and the one before it in the
        # query string (search?q=earlier...#q=latest, the cdexp MCP server's round 32 on the Data Leakage PC)
        for query, part in ((parts.fragment, "fragment"), (parts.query, "query")):
            try:
                values = _query_fields(query)
            except ValueError:            # more fields than that: not a search page's query
                continue
            for name in names:
                words, known = _search_words(values.get(name, b""), host, values)
                terms = " ".join(words.split())
                if terms:
                    return terms[:1000], f"{host}'s {name} parameter, in the {part}{known}"
    return None, None


TEXT_FIELDS = ("url", "title", "search_terms", "transition", "download_path", "state", "referrer", "mime_type",
               "user", "visit_source", "from_device", "conversation")
NUMBER_FIELDS = ("visit_count", "typed", "visit_id", "from_visit", "received_bytes", "total_bytes", "key_presses")


def _clean(event: Event) -> None:
    """Values as the columns promise them, whatever type a damaged or odd row stored: text as text (bytes decoded
    as UTF-8, bad bytes replaced), counts as integers or None."""
    for name in TEXT_FIELDS:
        value = getattr(event, name)
        if isinstance(value, (bytes, bytearray)):
            setattr(event, name, bytes(value).decode("utf-8", "replace"))
        elif value is not None:         # JSON can name half of a pair of UTF-16, which no output can write
            setattr(event, name, names.escape_lone_surrogates(str(value)))
    for name in NUMBER_FIELDS:
        setattr(event, name, _int(getattr(event, name)))


def _chromium(db, notes, kinds):
    urls = {r.get("id"): r for r in _rows(db, "urls", notes, ("id", "url", "title", "visit_count", "typed_count", "last_visit_time"))}
    visits = _rows(db, "visits", notes, ("id", "url", "visit_time", "transition", "from_visit", "originator_cache_guid", "visit_duration")) if kinds & {"visit", "search"} else []
    sources = {r.get("id"): _int(r.get("source")) for r in _rows(db, "visit_source", notes, ("id", "source"))} if visits else {}

    def came(v) -> dict:
        number, device = sources.get(v.get("id")), v.get("originator_cache_guid") or None
        return {"from_device": device, "visit_source": CHROMIUM_SOURCES.get(number, f"source {number}, which cdexp does not know") if number is not None else SYNCED if device else None}

    if "visit" in kinds:
        viewed = {r.get("visit_id"): r.get("total_foreground_duration") for r in _rows(db, "context_annotations", notes, ("visit_id", "total_foreground_duration"))}
        for v in visits:
            u = urls.get(v.get("url"), {})
            yield Event("visit", webkit_ns(v.get("visit_time")), url=u.get("url"), title=u.get("title"),
                        visit_count=u.get("visit_count"), typed=u.get("typed_count"),
                        transition=transition_name(v.get("transition")), visit_id=v.get("id"),
                        from_visit=v.get("from_visit") or None, seconds_open=seconds(v.get("visit_duration"), 10**6) or None,      # 0: not known
                        seconds_viewed=seconds(viewed.get(v.get("id")), 10**6), **came(v))
    if "search" in kinds:
        times = {}
        for v in visits:
            times.setdefault(v.get("url"), []).append(v)
        by_query = None         # the URL rows whose own query decodes to each term, worked out when first needed

        def own_rows(said):
            nonlocal by_query
            if by_query is None:
                by_query = {}
                for uid, row in urls.items():
                    decoded = search_terms(row.get("url"))
                    if decoded:
                        by_query.setdefault(decoded.casefold().strip(), []).append(uid)
            key = frozenset(said)
            if key not in own_cache:            # split once for the terms: N stale rows of them over N URL rows
                found = sorted({uid for t in said for uid in by_query.get(t, ())})
                listed = {uid for uid in found if any((uid, t) in keyed for t in said)}
                own_cache[key] = [uid for uid in found if uid not in listed], sorted(listed)
            return own_cache[key]

        own_cache: dict = {}
        given: set = set()      # the terms whose own rows' visits were given already, by an earlier stale row

        terms = _rows(db, "keyword_search_terms", notes, ("url_id", "term", "normalized_term"))
        keyed = {(t.get("url_id"), str(t.get(k) or "").casefold().strip()) for t in terms
                 for k in ("term", "normalized_term")}
        for term in terms:
            u = urls.get(term.get("url_id"), {})
            # The URL row the term names may not be its own (the cdexp MCP server's round 32): gone, or, its id
            # reused since (Chrome before AUTOINCREMENT on urls), another search whose own terms differ
            state, seen = None, None
            if not u:
                state = f"its URL row ({term.get('url_id')}) is gone: the search's URL and visits are not kept"
            else:
                decoded = search_terms(u.get("url"))
                said = {str(term.get(k) or "").casefold().strip() for k in ("term", "normalized_term")} - {""}
                if decoded and decoded.casefold().strip() not in said:
                    # Its times are another search's (the MCP server's round r1110, item 7: on the Data Leakage PC,
                    # "how to leak a secret" and "cloud storage" both timed by a results page for "information
                    # leakage cases"). The term's own results pages, by their query, give its times; with none, it
                    # has no time rather than that other search's
                    own, listed = own_rows(said)        # `listed` give their visits under their own keyword row
                    if own and frozenset(said) in given:
                        # a second stale row of the same terms: its own rows' visits were given with the first, and
                        # are not given again (the adversarial review of 2026-11-12: N such rows over N URL rows
                        # made N x N events, 4 million from a 236 KiB file)
                        seen = []
                        state = (f"its URL row ({term.get('url_id')}) holds another search now ({decoded!r}); this "
                                 f"search's times are given with an earlier row of the same terms")
                        yield Event("search", None, url=u.get("url"), title=u.get("title"),
                                    search_terms=term.get("term"), state=state,
                                    search_from="the browser's keyword_search_terms table: the terms as typed")
                    elif listed and not own:
                        seen = []
                        state = (f"its URL row ({term.get('url_id')}) holds another search now ({decoded!r}); the "
                                 f"URL row(s) whose own query is these terms ({', '.join(map(str, listed[:10]))}) "
                                 f"are listed with their own keyword rows, which give this search's times")
                        yield Event("search", None, url=u.get("url"), title=u.get("title"),
                                    search_terms=term.get("term"), state=state,
                                    search_from="the browser's keyword_search_terms table: the terms as typed")
                    elif own:
                        given.add(frozenset(said))
                        u = urls[own[0]]
                        seen = [v for uid in own for v in times.get(uid, ())] or [None]
                        state = (f"its URL row ({term.get('url_id')}) holds another search now ({decoded!r}): the "
                                 f"URL, title and times given are those of the URL row(s) whose own query is these "
                                 f"terms ({', '.join(map(str, own[:10]))})")
                    else:
                        seen = []
                        state = (f"its URL row ({term.get('url_id')}) holds another search now ({decoded!r}), and "
                                 f"no URL row's query is these terms: the URL and title given are that other "
                                 f"search's, and the search has no time")
                        yield Event("search", None, url=u.get("url"), title=u.get("title"),
                                    search_terms=term.get("term"), state=state,
                                    search_from="the browser's keyword_search_terms table: the terms as typed")
            if seen is None:
                seen = times.get(term.get("url_id")) or [None]     # one row per visit of the search's URL
            if state is None and u:
                state = earlier_in_query(u.get("url"))
            other = title_of_another_search(u.get("title") if u else None, term.get("term"))
            if other:
                state = "; ".join(filter(None, [state, other]))
            for v in seen:
                yield Event("search", webkit_ns(v.get("visit_time") if v else u.get("last_visit_time")),
                            url=u.get("url"), title=u.get("title"), search_terms=term.get("term"),
                            visit_count=u.get("visit_count"), typed=u.get("typed_count"),
                            transition=transition_name(v.get("transition")) if v else None,
                            visit_id=v.get("id") if v else None, state=state,
                            search_from="the browser's keyword_search_terms table: the terms as typed", **(came(v) if v else {}))
    if "download" in kinds:
        chains = {}
        for link in _rows(db, "downloads_url_chains", notes, ("id", "chain_index", "url")):
            chains.setdefault(link.get("id"), []).append(link)
        for d in _rows(db, "downloads", notes, (
                "id", "url", "tab_url", "start_time", "end_time", "state", "target_path", "full_path", "current_path", "received_bytes", "total_bytes",
                "referrer", "mime_type")):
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


NO_VISIT = "no visit of this page is in the history"


def _firefox(db, notes, kinds):
    places = {r.get("id"): r for r in _rows(db, "moz_places", notes, ("id", "url", "title", "visit_count", "typed"))}
    before = len(notes)
    visits = _rows(db, "moz_historyvisits", notes, ("id", "place_id", "visit_type", "visit_date", "from_visit")) if kinds & {"visit", "use"} else []
    whole = len(notes) == before        # with a part of the visits not read, a page can have one of those
    if "visit" in kinds:
        for v in visits:
            p = places.get(v.get("place_id"), {})
            visit_type = _int(v.get("visit_type"))
            yield Event("visit", prtime_ns(v.get("visit_date")), url=p.get("url"), title=p.get("title"),
                        visit_count=p.get("visit_count"), typed=p.get("typed"),
                        transition=FIREFOX_VISITS.get(visit_type, None if visit_type is None else f"TYPE_{visit_type}"),
                        visit_id=v.get("id"), from_visit=v.get("from_visit") or None)
    if "use" in kinds:
        # how long a page was looked at, and the keys pressed on it, each time that it came to the front (browser/components/places/Interactions.sys.mjs:
        # milliseconds, and times since 1970 in them). No record is made in a private window, or while history is off
        visited = {v.get("place_id") for v in visits}
        for u in _rows(db, "moz_places_metadata", notes, ("place_id", "created_at", "updated_at", "total_view_time", "typing_time", "key_presses", "scrolling_time")):
            p = places.get(u.get("place_id"), {})
            began, last = _int(u.get("created_at")), _int(u.get("updated_at"))
            yield Event("use", began * 10**6 if began else None, url=p.get("url"), title=p.get("title"), visit_count=p.get("visit_count"), typed=p.get("typed"),
                        end_ns=last * 10**6 if last else None, seconds_viewed=seconds(u.get("total_view_time"), 1000), key_presses=u.get("key_presses"),
                        seconds_typing=seconds(u.get("typing_time"), 1000), seconds_scrolling=seconds(u.get("scrolling_time"), 1000),
                        state=NO_VISIT if whole and u.get("place_id") not in visited else None)
    if "download" in kinds:
        names = {r.get("id"): r.get("name") for r in _rows(db, "moz_anno_attributes", notes, ("id", "name"))}
        found = {}
        for a in _rows(db, "moz_annos", notes, ("place_id", "anno_attribute_id", "content", "dateAdded")):
            name = names.get(a.get("anno_attribute_id"))
            if name in ("downloads/destinationFileURI", "downloads/metaData"):
                found.setdefault(a.get("place_id"), {})[name] = a
        for place_id, annos in found.items():
            p = places.get(place_id, {})
            target = annos.get("downloads/destinationFileURI", {})
            meta = {}
            try:
                said = annos.get("downloads/metaData", {}).get("content") or "{}"
                if len(said) > MAX_METADATA:            # Firefox's own has about 60 letters
                    raise ValueError
                meta = json.loads(said)
            except (ValueError, TypeError, RecursionError):
                notes.append(f"place {place_id}: its download metadata is not JSON, or longer than {MAX_METADATA}")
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
    items = {r.get("id"): r for r in _rows(db, "history_items", notes, ("id", "url", "visit_count"))}
    for v in _rows(db, "history_visits", notes, ("id", "history_item", "visit_time", "title", "redirect_source", "redirect_destination", "origin")):
        item = items.get(v.get("history_item"), {})
        yield Event("visit", mac_ns(v.get("visit_time")), url=item.get("url"), title=v.get("title"),
                    visit_count=item.get("visit_count"), visit_id=v.get("id"),
                    from_visit=v.get("redirect_source") or None,
                    transition="REDIRECT_SOURCE" if v.get("redirect_destination") else None,
                    visit_source={0: None, None: None, 1: SAFARI_SYNCED}.get(origin := _int(v.get("origin")), f"origin {origin}, which cdexp does not know"))


# -- Internet Explorer 4 to 9: index.dat (MSIE Cache File 5.2) ------------------------------------------------------

INDEX_DAT_MAGIC = b"Client UrlCache MMF Ver 5.2\x00"
INDEX_HEADER = 0x4000           # the header and allocation bitmap; 128-byte blocks follow
INDEX_BLOCK = 0x80
INDEX_BITMAP = 0x250
MAX_INDEX_RECORDS = 1_000_000
MAX_INDEX_RECORD = 64 << 10      # bytes of one record read (its block count can claim the whole file)
MAX_INDEX_URL = 8192
MSHIST_URL = re.compile(r"^:(\d{4})(\d{2})(\d{2})(\d{4})(\d{2})(\d{2}):")


def _index_title(data: bytes) -> str | None:
    """The page title in a history record's data area: after 16 bytes, entries of (size, property, type); property
    0x10 of type 0x1F (VT_LPWSTR) is the title, in UTF-16."""
    pos, steps = 16, 0
    while pos + 4 <= len(data) and steps < 64:
        size, pid, vtype = data[pos] | data[pos + 1] << 8, data[pos + 2], data[pos + 3]
        if size < 4:
            return None
        if pid == 0x10 and vtype == VT_LPWSTR:
            raw = data[pos + 4:pos + size]
            return raw[:len(raw) & ~1].decode("utf-16-le", "replace").split("\x00", 1)[0] or None
        pos, steps = pos + size, steps + 1
    return None


def _date(year: str, month: str, day: str) -> str | None:
    try:
        return datetime.date(int(year), int(month), int(day)).isoformat()
    except ValueError:
        return None


def read_index_dat(data: bytes, notes: list[str], kinds) -> list[Event]:
    """The visits of an IE5 history index.dat (History.IE5's own, or a daily or weekly MSHist one): every URL
    record found by its signature, in allocated blocks or (marked freed) in free ones."""
    if not set(kinds) & {"visit", "host"}:
        return []
    size = min(int.from_bytes(data[0x1C:0x20], "little") or len(data), len(data))
    blocks = int.from_bytes(data[0x24:0x28], "little")
    bitmap = data[INDEX_BITMAP:INDEX_HEADER]
    if size < len(data):
        notes.append(f"the header gives a size of {size} bytes; the {len(data) - size} after it are not read")
    out, freed = [], 0
    for at in range(INDEX_HEADER, size - INDEX_BLOCK + 1, INDEX_BLOCK):
        if data[at:at + 4] != b"URL ":
            continue
        if len(out) >= MAX_INDEX_RECORDS:
            notes.append(f"more than {MAX_INDEX_RECORDS} URL records: the rest are not read")
            break
        count = int.from_bytes(data[at + 4:at + 8], "little")
        end = min(at + min(max(count, 1) * INDEX_BLOCK, MAX_INDEX_RECORD), size)
        record = data[at:end]
        if len(record) < 0x58:
            continue
        where = int.from_bytes(record[0x34:0x38], "little")
        if not 0x58 <= where < len(record):
            continue
        stop = record.find(b"\x00", where, where + MAX_INDEX_URL)
        url, user = webcache_url(ansi.text(record[where:stop if stop >= 0 else where + MAX_INDEX_URL]))
        if not url:
            continue
        number = (at - INDEX_HEADER) // INDEX_BLOCK
        allocated = number < blocks and number // 8 < len(bitmap) and bool(bitmap[number // 8] >> (number % 8) & 1)
        freed += not allocated
        offset, length = (int.from_bytes(record[i:i + 4], "little") for i in (0x44, 0x48))
        title = _index_title(record[offset:offset + length]) if offset and length and offset < len(record) else None
        when = filetime_ns(int.from_bytes(record[0x10:0x18], "little"))
        other = filetime_ns(int.from_bytes(record[0x08:0x10], "little"))
        local = iso_ns(other)
        local = local[:-1] if local else None
        raw = record[where:where + 18].decode("ascii", "replace")
        span = MSHIST_URL.match(raw)
        local_ns = None
        if span:                            # a daily or weekly MSHist file: the second time is local
            first, last = _date(*span.groups()[:3]), _date(*span.groups()[3:])
            source = f"MSHist {first} to {last}"
            if first and last and (datetime.date.fromisoformat(last) - datetime.date.fromisoformat(first)).days > 1:
                # A weekly file: its first time is when the file was written, the same for every record (CFReDS
                # Hacking Case); the visit is the second, local, time, which the caller puts on UTC with the zone
                # of record (local_ns). No UTC time is given rather than a wrong one.
                state = f"visited {local} (local time); the weekly file was written {iso_ns(when)}" if local \
                    else None
                when, local_ns = None, other
            else:
                state = f"the same visit in local time: {local}" if local else None
        else:
            source = "History.IE5 index.dat"
            state = f"modified {iso_ns(other)}" if other is not None else None
        if url.startswith(":Host: "):
            state = "; ".join(filter(None, ["a host entry, not a page", state]))
        if not allocated:
            state = "; ".join(filter(None, ["freed record (the bitmap marks its block free)", state]))
        # a ":Host:" record is a site's, not a page's visit: kind host, so a count of visits leaves it out (the MCP
        # server's round r1204: the Hacking Case's 34 such rows were counted as visits, beside the copies)
        out.append(Event("host" if url.startswith(":Host: ") else "visit", when, url=url, title=title,
                         visit_count=int.from_bytes(record[0x54:0x58], "little"),
                         transition=f"{source}, record at 0x{at:x}", state=state, user=user, local_ns=local_ns))
    if freed:
        notes.append(f"{freed} URL record(s) in blocks the bitmap marks free (deleted entries): marked freed")
    return out


# -- Internet Explorer WebCacheV01.dat (ESE) ----------------------------------------------------------------

WEBCACHE_URL = re.compile(r"^(?:Visited|:\d{16}):\s*([^@]*)@(.*)$", re.DOTALL)
WINDOWS_PATH = re.compile(r"^(?:[A-Za-z]:\\|\\\\)")
WEBCACHE_COLUMNS = ("EntryId", "Url", "AccessCount", "AccessedTime", "ModifiedTime", "ExpiryTime", "SyncTime",
                    "ResponseHeaders")


def open_webcache(data: bytes, notes: list[str]):
    """The ESE database (dissect.database) over the bytes, or None with a note. A header that does not say the
    database was shut down cleanly is noted too, as its transaction logs are not replayed."""
    from dissect.database.ese import ESE

    try:
        db = ESE(io.BytesIO(data))
        db.table("Containers")
    except Exception as exc:
        notes.append(f"not readable as a WebCache (ESE) database: {type(exc).__name__}: {exc}"[:300])
        return None
    state = _int(getattr(db.header, "dbstate", None))
    if state != 3:
        notes.append(f"ESE database state: {ESE_STATES.get(state, f'state {state}')}; its transaction logs "
                     f"(V01*.log) are not replayed, so its newest changes may be missing")
    return db


def _ese_rows(table, columns, notes: list[str]) -> list[dict]:
    """The named columns of a table's records as dicts (a column the table lacks is None), up to any damage."""
    out = []
    name = getattr(table, "name", "?")
    try:
        have = [c for c in columns if c in set(table.column_names)]
        for record in table.records():
            if len(out) >= MAX_TABLE_ROWS:
                notes.append(f"table {name}: only the first {MAX_TABLE_ROWS} rows read")
                break
            row = dict.fromkeys(columns)
            for column in have:
                try:
                    row[column] = record.get(column)
                except Exception:
                    pass        # one damaged value (a long value whose page is gone, ...) leaves its column empty
            out.append(row)
    except RecursionError:
        notes.append(f"table {name}: its b-tree loops; {len(out)} row(s) read")
    except Exception as exc:
        notes.append(f"table {name}: damaged after {len(out)} row(s) ({type(exc).__name__}: {exc})"[:300])
    return out


def _text(value) -> str | None:
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-16-le", "replace")
    return value.rstrip("\x00") if isinstance(value, str) else None


def webcache_url(value) -> tuple[str | None, str | None]:
    """A History entry's Url as (url, user): "Visited: USER@URL" and MSHist's ":YYYYMMDDYYYYMMDD: USER@URL" lose
    their prefix; anything else is kept whole, with no user."""
    text = _text(value)
    if not text:
        return None, None
    found = WEBCACHE_URL.match(text)
    return (found.group(2), found.group(1) or None) if found else (text, None)


def property_title(blob) -> str | None:
    """The page title in a History entry's ResponseHeaders: a serialized property store ("1SPS", MS-PROPSTORE) whose
    FMTID_InternetSite storage holds PID_INTSITE_TITLE (16) as a VT_LPWSTR. None when it is not there."""
    if not isinstance(blob, (bytes, bytearray)):
        return None
    blob = bytes(blob)
    at = 4 if blob[8:12] == b"1SPS" else 0      # the store's own size, when it comes first
    while at + 24 <= len(blob):                 # storages: size, "1SPS", FMTID, then values; size 0 ends them
        size = int.from_bytes(blob[at:at + 4], "little")
        if size < 24 or at + size > len(blob) or blob[at + 4:at + 8] != b"1SPS":
            return None
        if blob[at + 8:at + 24] == FMTID_INTERNET_SITE:
            pos, end = at + 24, at + size
            while pos + 4 <= end:               # values: size, id, a reserved byte, type and padding, data
                vsize = int.from_bytes(blob[pos:pos + 4], "little")
                if vsize < 13 or pos + vsize > end:
                    break
                pid = int.from_bytes(blob[pos + 4:pos + 8], "little")
                vtype = int.from_bytes(blob[pos + 9:pos + 11], "little")
                if pid == PID_INTSITE_TITLE and vtype == VT_LPWSTR and vsize >= 17:
                    chars = int.from_bytes(blob[pos + 13:pos + 17], "little")
                    raw = blob[pos + 17:min(pos + 17 + 2 * chars, pos + vsize)]
                    return raw.decode("utf-16-le", "replace").split("\x00", 1)[0] or None
                pos += vsize
        at += size
    return None


def download_strings(blob) -> dict | None:
    """What an iedownload entry's ResponseHeaders ends with: UTF-16 strings, the referrer, MIME type, cache path, URL
    and the path saved to (the last five, as dissect.target reads them). None when they do not look like that."""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < 10:
        return None
    blob = bytes(blob)
    parts = blob[:len(blob) & ~1].decode("utf-16-le", "replace").split("\x00")
    while parts and not parts[-1]:
        parts.pop()
    if len(parts) < 5:
        return None
    referrer, mime, _cache, url, path = parts[-5:]
    if "://" not in url and not url.lower().startswith("file:") or not WINDOWS_PATH.match(path):
        return None
    return {"url": url, "path": path, "mime_type": mime if "/" in mime else None,
            "referrer": referrer if "://" in referrer else None}


def _webcache(db, notes, kinds):
    containers = _ese_rows(db.table("Containers"), ("ContainerId", "Name", "PartitionId"), notes)
    read, total, undecoded = set(), 0, 0
    for c in sorted(containers, key=lambda c: _int(c["ContainerId"]) or 0):
        cid, name = _int(c["ContainerId"]), _text(c["Name"]) or ""
        lower = name.lower()
        history = lower == "history" or lower.startswith("mshist")
        if cid is None or not (history and {"visit", "host"} & set(kinds) or lower == "iedownload" and "download" in kinds):
            continue
        if cid in read:         # a crafted Containers table can name one container many times: read it once
            continue
        read.add(cid)
        if total > MAX_TABLE_ROWS:
            break
        try:
            table = db.table(f"Container_{cid}")
        except Exception:
            notes.append(f"container {cid} ({name}): no table Container_{cid}")
            continue
        where = f"{name} (container {cid}, partition {_text(c['PartitionId']) or '?'})"
        for r in _ese_rows(table, WEBCACHE_COLUMNS, notes):
            total += 1
            if total > MAX_TABLE_ROWS:
                notes.append(f"more than {MAX_TABLE_ROWS} entries in the WebCache's containers: the rest are not read")
                break
            accessed = filetime_ns(r["AccessedTime"])
            if history:
                url, user = webcache_url(r["Url"])
                if url is None:
                    continue
                modified_utc = None
                if lower == "history":
                    modified_utc = filetime_ns(r["ModifiedTime"])
                    times = [("modified", modified_utc), ("expires", filetime_ns(r["ExpiryTime"])),
                             ("synced", filetime_ns(r["SyncTime"]))]
                    state = "; ".join(f"{label} {iso_ns(t)}" for label, t in times if t is not None) or None
                else:       # in the daily and weekly containers, ModifiedTime is local time
                    stated = filetime_ns(r["ModifiedTime"])
                    modified = iso_ns(stated)
                    state = f"modified {modified[:-1]} (local time)" if modified else None
                # a ":Host:" record is a site's, not a page's visit, as in an index.dat (the MCP server's round r1216:
                # a WebCache's were counted as visits)
                host = url.startswith(":Host: ")
                if host:
                    state = "; ".join(filter(None, ["a host entry, not a page", state]))
                yield Event("host" if host else "visit", accessed, url=url, title=property_title(r["ResponseHeaders"]),
                            visit_count=r["AccessCount"], transition=where, visit_id=r["EntryId"], state=state,
                            user=user, state_local_ns=stated if lower != "history" and modified else None,
                            modified_ns=modified_utc)
            else:
                found = download_strings(r["ResponseHeaders"])
                if found is None:
                    undecoded += 1          # counted, one note at the end: not a note per entry
                    found = {"url": _text(r["Url"])}
                yield Event("download", accessed, url=found.get("url"), download_path=found.get("path"),
                            referrer=found.get("referrer"), mime_type=found.get("mime_type"), transition=where,
                            visit_id=r["EntryId"])
    if undecoded:
        notes.append(f"{undecoded} download entr{'y' if undecoded == 1 else 'ies'}: the download data could not be "
                     f"decoded (only the URL is given)")
