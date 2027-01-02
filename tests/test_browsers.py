"""Browser history (cdexp/browsers.py; cdexp browser-history and the browser-history analysis).

The databases are made here with Python's sqlite3, with the tables and columns the browsers create (Chromium's
history_database.cc and download_database.cc, Firefox's nsPlacesTables.h, Safari's History.db as it is on macOS 14),
a few rows each, at known times.

tests/fixtures/webcache-dissect.dat.xz is WebCacheV01.dat from dissect.target's own tests
(tests/_data/plugins/apps/browser/iexplore/WebCacheV01.dat.gz, Fox-IT, AGPL-3.0), recompressed with xz: Internet
Explorer 11's WebCache of a Windows 10 test machine, user John, on 2023-02-24 (the only ESE database here; nothing on
macOS writes one)."""

import contextlib
import lzma
from collections import Counter
import random
import shutil
from pathlib import Path
import sqlite3
import struct
import types

import pytest
from urllib.parse import quote
from workcount import at_most

from cdexp import browsers, cli, files, ops
from cdexp.index import Index

# 2024-03-01T12:00:00Z in each browser's clock
UNIX = 1709294400
WEBKIT = (UNIX + 11644473600) * 1_000_000
PRTIME = UNIX * 1_000_000
MAC = UNIX - 978307200
FIXTURES = Path(__file__).parent / "fixtures"

CHROME_SCHEMA = """
CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,title LONGVARCHAR,visit_count INTEGER DEFAULT 0
  NOT NULL,typed_count INTEGER DEFAULT 0 NOT NULL,last_visit_time INTEGER NOT NULL,hidden INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,visit_time INTEGER NOT NULL,from_visit
  INTEGER,transition INTEGER DEFAULT 0 NOT NULL,segment_id INTEGER,visit_duration INTEGER DEFAULT 0 NOT NULL,
  incremented_omnibox_typed_score BOOLEAN DEFAULT FALSE NOT NULL,opener_visit INTEGER);
CREATE TABLE keyword_search_terms (keyword_id INTEGER NOT NULL,url_id INTEGER NOT NULL,term LONGVARCHAR NOT NULL,
  normalized_term LONGVARCHAR NOT NULL);
CREATE TABLE downloads (id INTEGER PRIMARY KEY,guid VARCHAR NOT NULL,current_path LONGVARCHAR NOT NULL,target_path
  LONGVARCHAR NOT NULL,start_time INTEGER NOT NULL,received_bytes INTEGER NOT NULL,total_bytes INTEGER NOT NULL,state
  INTEGER NOT NULL,danger_type INTEGER NOT NULL,interrupt_reason INTEGER NOT NULL,hash BLOB NOT NULL,end_time INTEGER
  NOT NULL,opened INTEGER NOT NULL,last_access_time INTEGER NOT NULL,transient INTEGER NOT NULL,referrer VARCHAR NOT
  NULL,site_url VARCHAR NOT NULL,tab_url VARCHAR NOT NULL,tab_referrer_url VARCHAR NOT NULL,http_method VARCHAR NOT
  NULL,by_ext_id VARCHAR NOT NULL,by_ext_name VARCHAR NOT NULL,etag VARCHAR NOT NULL,last_modified VARCHAR NOT NULL,
  mime_type VARCHAR(255) NOT NULL,original_mime_type VARCHAR(255) NOT NULL);
CREATE TABLE downloads_url_chains (id INTEGER NOT NULL,chain_index INTEGER NOT NULL,url LONGVARCHAR NOT NULL,
  PRIMARY KEY (id, chain_index));
"""

FIREFOX_SCHEMA = """
CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR,
  visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL, typed INTEGER DEFAULT 0 NOT NULL, frecency INTEGER
  DEFAULT -1 NOT NULL, last_visit_date INTEGER , guid TEXT, foreign_count INTEGER DEFAULT 0 NOT NULL, url_hash INTEGER
  DEFAULT 0 NOT NULL , description TEXT, preview_image_url TEXT, origin_id INTEGER);
CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER,
  visit_type INTEGER, session INTEGER, source INTEGER DEFAULT 0 NOT NULL, triggeringPlaceId INTEGER);
CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name VARCHAR(32) UNIQUE NOT NULL);
CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL, anno_attribute_id INTEGER, content
  LONGVARCHAR, flags INTEGER DEFAULT 0, expiration INTEGER DEFAULT 0, type INTEGER DEFAULT 0, dateAdded INTEGER
  DEFAULT 0, lastModified INTEGER DEFAULT 0);
"""

SAFARI_SCHEMA = """
CREATE TABLE history_items (id INTEGER PRIMARY KEY AUTOINCREMENT,url TEXT NOT NULL UNIQUE,domain_expansion TEXT NULL,
  visit_count INTEGER NOT NULL,daily_visit_counts BLOB NOT NULL,weekly_visit_counts BLOB NULL,autocomplete_triggers
  BLOB NULL,should_recompute_derived_visit_counts INTEGER NOT NULL,visit_count_score INTEGER NOT NULL,
  status_code INTEGER NOT NULL DEFAULT 0);
CREATE TABLE history_visits (id INTEGER PRIMARY KEY AUTOINCREMENT,history_item INTEGER NOT NULL REFERENCES
  history_items(id) ON DELETE CASCADE,visit_time REAL NOT NULL,title TEXT NULL,load_successful BOOLEAN NOT NULL
  DEFAULT 1,http_non_get BOOLEAN NOT NULL DEFAULT 0,synthesized BOOLEAN NOT NULL DEFAULT 0,redirect_source INTEGER NULL
  UNIQUE REFERENCES history_visits(id) ON DELETE CASCADE,redirect_destination INTEGER NULL UNIQUE REFERENCES
  history_visits(id) ON DELETE CASCADE,origin INTEGER NOT NULL DEFAULT 0,generation INTEGER NOT NULL DEFAULT 0,
  attributes INTEGER NOT NULL DEFAULT 0,score INTEGER NOT NULL DEFAULT 0);
"""


def _download(con, id, path, url, start, end, state, size):
    con.execute("INSERT INTO downloads VALUES (?,?,?,?,?,?,?,?,0,0,x'',?,0,0,0,?,'','','','GET','','','','',"
                "'application/zip','application/zip')",
                (id, f"guid-{id}", path, path, start, size, size, state, end, "https://example.org/"))
    con.execute("INSERT INTO downloads_url_chains VALUES (?,0,?)", (id, "https://example.org/redirect"))
    con.execute("INSERT INTO downloads_url_chains VALUES (?,1,?)", (id, url))


def make_chrome(path):
    con = sqlite3.connect(path)
    con.executescript(CHROME_SCHEMA)
    con.execute("INSERT INTO urls VALUES (1,'https://example.com/','Example',2,1,?,0)", (WEBKIT + 60_000_000,))
    con.execute("INSERT INTO urls VALUES (2,'https://www.google.com/search?q=cdexp+forensics','cdexp forensics - "
                "Google Search',1,0,?,0)", (WEBKIT + 30_000_000,))
    # typed into the address bar (TYPED | FROM_ADDRESS_BAR | CHAIN_START | CHAIN_END), then a link from the search
    con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (1,1,?,0,?)",
                (WEBKIT, 1 | 0x02000000 | 0x30000000))
    con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (2,2,?,0,?)",
                (WEBKIT + 30_000_000, 5 | 0x30000000))
    con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (3,1,?,2,?)",
                (WEBKIT + 60_000_000, 0 | 0x30000000))
    con.execute("INSERT INTO keyword_search_terms VALUES (2,2,'cdexp forensics','cdexp forensics')")
    _download(con, 1, r"C:\Users\alice\Downloads\tool.zip", "https://example.com/tool.zip", WEBKIT + 90_000_000,
              WEBKIT + 95_000_000, 1, 12345)
    con.commit()
    con.close()


def make_firefox(path):
    con = sqlite3.connect(path)
    con.executescript(FIREFOX_SCHEMA)
    con.execute("INSERT INTO moz_places (id,url,title,visit_count,typed,last_visit_date) VALUES "
                "(1,'https://mozilla.org/','Mozilla',1,1,?)", (PRTIME,))
    con.execute("INSERT INTO moz_places (id,url,title,visit_count,typed,last_visit_date) VALUES "
                "(2,'https://mozilla.org/file.pdf','file.pdf',0,0,NULL)")
    con.execute("INSERT INTO moz_historyvisits (id,from_visit,place_id,visit_date,visit_type) VALUES (1,0,1,?,2)",
                (PRTIME,))
    con.execute("INSERT INTO moz_anno_attributes VALUES (1,'downloads/destinationFileURI')")
    con.execute("INSERT INTO moz_anno_attributes VALUES (2,'downloads/metaData')")
    con.execute("INSERT INTO moz_annos (place_id,anno_attribute_id,content,dateAdded) VALUES "
                "(2,1,'file:///home/bob/Downloads/file.pdf',?)", (PRTIME + 5_000_000,))
    con.execute("INSERT INTO moz_annos (place_id,anno_attribute_id,content,dateAdded) VALUES "
                "(2,2,'{\"state\":1,\"endTime\":1709294410000,\"fileSize\":4242}',?)", (PRTIME + 10_000_000,))
    con.commit()
    con.close()


def make_safari(path):
    con = sqlite3.connect(path)
    con.executescript(SAFARI_SCHEMA)
    con.execute("INSERT INTO history_items (id,url,visit_count,daily_visit_counts,should_recompute_derived_visit_counts,"
                "visit_count_score) VALUES (1,'https://apple.com/',1,x'',0,0)")
    con.execute("INSERT INTO history_visits (id,history_item,visit_time,title) VALUES (1,1,?,'Apple')",
                (MAC + 0.25,))
    con.commit()
    con.close()


def _read(path, wal=None, kinds=browsers.KINDS):
    notes = []
    kind, events = browsers.read(path.read_bytes(), wal, notes, kinds)
    return kind, events, notes


def test_chrome_visits_searches_and_downloads(tmp_path):
    make_chrome(tmp_path / "History")
    kind, events, notes = _read(tmp_path / "History")
    assert kind == "chromium" and notes == []
    assert [(e.kind, e.time_ns // 10**9) for e in events] == [("visit", UNIX), ("visit", UNIX + 30),
                                                               ("search", UNIX + 30), ("visit", UNIX + 60),
                                                               ("download", UNIX + 90)]
    typed = events[0]
    assert (typed.url, typed.title, typed.visit_count, typed.typed, typed.visit_id) == (
        "https://example.com/", "Example", 2, 1, 1)
    assert typed.transition == "TYPED|FROM_ADDRESS_BAR|CHAIN_START|CHAIN_END"
    assert events[1].transition == "GENERATED|CHAIN_START|CHAIN_END" and events[3].from_visit == 2
    search = events[2]
    assert (search.search_terms, search.url, search.visit_id) == (
        "cdexp forensics", "https://www.google.com/search?q=cdexp+forensics", 2)
    down = events[4]
    assert (down.url, down.download_path, down.received_bytes, down.total_bytes, down.state, down.mime_type,
            down.referrer) == ("https://example.com/tool.zip", r"C:\Users\alice\Downloads\tool.zip", 12345, 12345,
                               "complete", "application/zip", "https://example.org/")
    assert down.end_ns == (UNIX + 95) * 10**9
    assert [e.kind for e in _read(tmp_path / "History", kinds=["search"])[1]] == ["search"]


def test_firefox_and_safari(tmp_path):
    make_firefox(tmp_path / "places.sqlite")
    kind, events, notes = _read(tmp_path / "places.sqlite")
    assert kind == "firefox" and notes == []
    visit, download = events
    assert (visit.kind, visit.time_ns, visit.url, visit.title, visit.typed, visit.transition) == (
        "visit", UNIX * 10**9, "https://mozilla.org/", "Mozilla", 1, "TYPED")
    assert (download.kind, download.time_ns, download.url, download.download_path, download.total_bytes,
            download.state, download.end_ns) == ("download", (UNIX + 5) * 10**9, "https://mozilla.org/file.pdf",
                                                 "file:///home/bob/Downloads/file.pdf", 4242, "complete",
                                                 (UNIX + 10) * 10**9)
    make_safari(tmp_path / "History.db")
    kind, events, notes = _read(tmp_path / "History.db")
    assert kind == "safari" and notes == []
    assert [(e.kind, e.time_ns, e.url, e.title, e.visit_count) for e in events] == [
        ("visit", UNIX * 10**9 + 250_000_000, "https://apple.com/", "Apple", 1)]


def test_times():
    assert browsers.webkit_ns(WEBKIT) == UNIX * 10**9 and browsers.webkit_ns(0) is None
    assert browsers.prtime_ns(PRTIME) == UNIX * 10**9
    assert browsers.mac_ns(float(MAC)) == UNIX * 10**9 and browsers.mac_ns("x") is None
    assert browsers.unix_or_webkit_ns(UNIX) == UNIX * 10**9 == browsers.unix_or_webkit_ns(WEBKIT)


def test_the_write_ahead_log_is_applied(tmp_path):
    """Rows written in WAL mode and never checkpointed are only in History-wal: they are read from it."""
    db = tmp_path / "History"
    make_chrome(db)
    con = sqlite3.connect(db)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute("INSERT INTO urls VALUES (3,'https://only-in-the-wal.example/','WAL',1,0,?,0)",
                (WEBKIT + 120_000_000,))
    con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (4,3,?,0,1)",
                (WEBKIT + 120_000_000,))
    con.commit()
    # copy the database and its log while the connection is still open (closing it would checkpoint)
    copy = tmp_path / "copy"
    copy.mkdir()
    shutil.copy(db, copy / "History")
    shutil.copy(tmp_path / "History-wal", copy / "History-wal")
    con.close()
    wal = (copy / "History-wal").read_bytes()
    assert len(wal) > 32
    _, without, _ = _read(copy / "History")
    assert "https://only-in-the-wal.example/" not in {e.url for e in without}
    _, events, notes = _read(copy / "History", wal)
    assert events[-1].url == "https://only-in-the-wal.example/" and events[-1].time_ns // 10**9 == UNIX + 120
    assert any(n.startswith("write-ahead log applied: ") for n in notes)
    # a log that is not one is noted and the database read without it
    _, events, notes = _read(copy / "History", b"\x00" * 64)
    assert len(events) == len(without) and any("not applied" in n for n in notes)


@pytest.mark.parametrize("size", [0, 50, 100, 4096, 8192, 12288])
def test_a_truncated_or_damaged_database_does_not_raise(tmp_path, size):
    make_chrome(tmp_path / "History")
    data = (tmp_path / "History").read_bytes()
    notes = []
    kind, events = browsers.read(data[:size], None, notes)
    assert isinstance(events, list) and (notes or events)
    damaged = bytearray(data)
    for i in range(4096, len(damaged), 7):     # every page after the first, scribbled on
        damaged[i] ^= 0x5A
    notes = []
    kind, events = browsers.read(bytes(damaged), None, notes)     # what is left is read; the rest is noted
    assert kind == "chromium" and any(n.startswith("table urls: damaged after 0 row(s)") for n in notes)


def test_where_profiles_are():
    assert browsers.browser_of("/Users/alice/AppData/Local/Google/Chrome/User Data/Default/History") == "Chrome"
    assert browsers.browser_of("/Users/alice/AppData/Local/Microsoft/Edge/User Data/Profile 1/History") == "Edge"
    assert browsers.browser_of("/home/bob/.config/google-chrome/Default/History") == "Chrome"
    assert browsers.browser_of("/Users/carol/Library/Application Support/Google/Chrome/Default/History") == "Chrome"
    assert browsers.browser_of("/home/bob/.mozilla/firefox/x.default/places.sqlite") == "Firefox"
    assert browsers.browser_of("/Users/carol/Library/Safari/History.db") == "Safari"
    assert browsers.browser_of("/Users/alice/Documents/History") is None
    assert browsers.user_of("/Documents and Settings/dave/Local Settings/x") == "dave"
    assert browsers.user_of("/home/bob/.mozilla") == "bob" and browsers.user_of("/Windows/x") is None


def _session(tmp_path, monkeypatch, contents):
    rows = [("/", None, "", "dir", 0, 5, 0)]
    dirs = set()
    for path in contents:
        parts = path.strip("/").split("/")
        for n in range(1, len(parts)):
            d = "/" + "/".join(parts[:n])
            if d not in dirs:
                dirs.add(d)
                rows.append((d, d.rsplit("/", 1)[0] or "/", parts[n - 1], "dir", 0, 10 + len(rows), 0))
    for path, data in contents.items():
        parent, name = path.rsplit("/", 1)
        rows.append((path, parent or "/", name, "file", len(data), 10 + len(rows), 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    return types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                 volume=types.SimpleNamespace(fs_type="ntfs", label="0"))


def _opts(path=None, kinds=None, after=None, before=None, search_once=False, visits_once=False, search_urls=False):
    return types.SimpleNamespace(path=path, kinds=kinds, after=after, before=before, search_once=search_once,
                                 visits_once=visits_once, search_urls=search_urls)


CHROME = "/Users/alice/AppData/Local/Google/Chrome/User Data/Default/History"
FIREFOX = "/Users/alice/AppData/Roaming/Mozilla/Firefox/Profiles/abc.default-release/places.sqlite"
SAFARI = "/Users/carol/Library/Safari/History.db"


def test_the_command_finds_every_profile(tmp_path, monkeypatch):
    for make, name in ((make_chrome, "History"), (make_firefox, "places.sqlite"), (make_safari, "History.db")):
        make(tmp_path / name)
    contents = {CHROME: (tmp_path / "History").read_bytes(), FIREFOX: (tmp_path / "places.sqlite").read_bytes(),
                SAFARI: (tmp_path / "History.db").read_bytes(),
                "/Users/alice/Documents/History": b"not a browser's",
                "/Users/bob/AppData/Local/Microsoft/Edge/User Data/Default/History": b"\x1b[31m damaged"}
    session = _session(tmp_path, monkeypatch, contents)

    def run(**kw):
        result = ops.run_browser_history(session, _opts(**kw), lambda m: None)
        return list(result.rows), result

    rows, result = run()
    assert {(r["browser"], r["user"], r["profile"]) for r in rows} == {
        ("Chrome", "alice", "Default"), ("Firefox", "alice", "abc.default-release"), ("Safari", "carol", "Safari")}
    assert len(rows) == 5 + 2 + 1 and result.summary["databases"] == 4
    chrome = [r for r in rows if r["browser"] == "Chrome"]
    assert chrome[0]["time"] == "2024-03-01T12:00:00.000000Z" and chrome[0]["kind"] == "visit"
    assert any(n.startswith("/Users/bob/AppData/Local/Microsoft/Edge/User Data/Default/History: not a SQLite")
               for n in result.notes)
    assert all("\x1b" not in n for n in result.notes)
    rows, _ = run(kinds=["download"])
    assert {r["browser"] for r in rows} == {"Chrome", "Firefox"} and {r["kind"] for r in rows} == {"download"}
    rows, _ = run(after="2024-03-01T12:00:30Z", before="2024-03-01T12:01:00Z")
    assert [(r["browser"], r["kind"]) for r in rows] == [("Chrome", "visit"), ("Chrome", "search")]
    rows, result = run(path=["/users/alice/appdata/local/google"])     # a folder, any case
    assert {r["browser"] for r in rows} == {"Chrome"}
    rows, result = run(path=["/nowhere/History"])
    assert rows == [] and "not found: /nowhere/History" in result.notes
    csv = "".join(result.renderers["csv"](run(path=[CHROME])[0], {}))
    assert csv.splitlines()[0] == ",".join(ops.BROWSER_COLUMNS) and "cdexp forensics" in csv


PHONE = {"/data/data/com.android.chrome/app_chrome/Default/History": ("Chrome", "Android user 0"),
         "/data/user/10/com.android.chrome/app_chrome/Profile 1/History": ("Chrome", "Android user 10"),
         "/data/com.sec.android.app.sbrowser/app_sbrowser/Default/History": ("Samsung Internet", "Android user 0"),     # the volume alone
         "/data/data/com.opera.browser/app_opera/History": ("Opera", "Android user 0"),
         "/data/data/org.example.web/app_chromium/Default/History": ("Chromium-based (org.example.web)", "Android user 0"),
         "/private/var/mobile/Library/Safari/History.db": ("Safari", "mobile"),
         "/private/var/mobile/Containers/Data/Application/0A/Library/Application Support/Google/Chrome/Default/History": ("Chrome", "mobile")}


def test_browsers_on_phones_are_found(tmp_path, monkeypatch):
    """The answer was "none found" for every Android browser. Places as Android and iOS have them; the databases are made up."""
    make_chrome(tmp_path / "History")
    make_safari(tmp_path / "History.db")
    session = _session(tmp_path, monkeypatch, {path: (tmp_path / path.rsplit("/", 1)[1]).read_bytes() for path in PHONE})
    result = ops.run_browser_history(session, _opts(), lambda m: None)
    assert {(r["database"], r["browser"], r["user"]) for r in result.rows} == {(path, *who) for path, who in PHONE.items()}
    assert "other_places" not in result.summary


@pytest.mark.parametrize("path", ["/srv/data/com.example.x/app_chrome/History", "/home/bob/data/com.example.x/app_chrome/History"])
def test_android_accounts_are_only_told_where_android_keeps_them(path):
    assert browsers.user_of(path) == ("bob" if "bob" in path else None)


def test_a_folder_of_thousands_of_digits_is_no_account():
    """int() refuses more than 4,300 of them, and ended the analysis (an archive's names can be that long)."""
    assert browsers.user_of(f"/data/user/{'9' * 5000}/com.android.chrome/app_chrome/Default/History") is None


def test_history_databases_at_places_not_known_are_told_of(tmp_path, monkeypatch):
    make_chrome(tmp_path / "History")
    data = (tmp_path / "History").read_bytes()
    contents = {"/opt/kiosk/profile/History": data, "/usr/share/doc/pkg/HISTORY": b"1.0 first release\n" * 40, CHROME: data}
    session = _session(tmp_path, monkeypatch, contents)
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, length=None: iter([contents[row["path"]][:length]]))
    result = ops.run_browser_history(session, _opts(), lambda m: None)
    assert {r["database"] for r in result.rows} == {CHROME} and result.summary["other_places"] == 1
    assert [n for n in result.notes if "/opt/kiosk/profile/History" in n and "with the path given" in n]
    monkeypatch.setattr("cdexp.analyses.records.MAX_ELSEWHERE", 1)
    result = ops.run_browser_history(session, _opts(), lambda m: None)
    list(result.rows)
    assert any(n.startswith("1 more file(s) named History or History.db") for n in result.notes)


def test_events_without_a_time_that_a_filter_leaves_out_are_counted(tmp_path, monkeypatch):
    make_chrome(tmp_path / "History")
    with contextlib.closing(sqlite3.connect(tmp_path / "History")) as con:
        con.execute("INSERT INTO urls VALUES (8,'https://ad.doubleclick.net/x','',1,0,0,0)")
        con.executemany("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (?,?,0,0,0)", [(8, 1), (9, 8)])
        con.commit()
    session = _session(tmp_path, monkeypatch, {CHROME: (tmp_path / "History").read_bytes()})

    def run(no_ad_hosts=False, **kw):
        opts = _opts(**kw)
        opts.no_ad_hosts = no_ad_hosts
        result = ops.run_browser_history(session, opts, lambda m: None)
        return [r["time"] for r in result.rows], result.summary.get("left_out_no_time"), sum(
            "have no time known in UTC: --after and --before leave them out" in n for n in result.notes)

    times, left, notes = run()
    assert times.count(None) == 2 and (left, notes) == (None, 0)
    for window in ({"after": "2000-01-01T00:00:00Z"}, {"before": "2030-01-01T00:00:00Z"}):
        given, left, notes = run(**window)
        assert given == [t for t in times if t] and (left, notes) == (2, 1)
        assert run(no_ad_hosts=True, **window)[1:] == (1, 1)        # that host's is left out for another reason
        assert run(kinds=["download"], **window)[1:] == (None, 0)


def test_the_command_applies_the_wal_beside_the_database(tmp_path, monkeypatch):
    db = tmp_path / "History"
    make_chrome(db)
    con = sqlite3.connect(db)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute("INSERT INTO urls VALUES (3,'https://only-in-the-wal.example/','WAL',1,0,?,0)", (WEBKIT,))
    con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (4,3,?,0,1)", (WEBKIT,))
    con.commit()
    contents = {CHROME: db.read_bytes(), CHROME + "-wal": (tmp_path / "History-wal").read_bytes()}
    con.close()
    session = _session(tmp_path, monkeypatch, contents)
    result = ops.run_browser_history(session, _opts(kinds=["visit"]), lambda m: None)
    rows = list(result.rows)
    assert "https://only-in-the-wal.example/" in {r["url"] for r in rows} and result.summary["wal_applied"] == 1
    assert any("write-ahead log applied" in n for n in result.notes)


def test_gui_kind_and_feature():
    from cdexp.gui import analysis
    from cdexp.gui import server as gui_server
    from cdexp.gui.state import ApiError

    assert "browser-history" in gui_server.FEATURES and analysis.KINDS["browser-history"][0] is None
    opts = analysis.Analyses._options("browser-history", {"path": CHROME, "kinds": ["visit", "search"],
                                                          "after": "2024-01-01T00:00:00Z"})
    assert (opts.path, opts.kinds, opts.after, opts.before) == ([CHROME], ["visit", "search"],
                                                                "2024-01-01T00:00:00Z", None)
    assert analysis.Analyses._options("browser-history", {}).path is None
    for bad in ({"kinds": ["cookie"]}, {"kinds": "visit"}, {"after": "yesterday"}, {"path": 3}):
        with pytest.raises(ApiError):
            analysis.Analyses._options("browser-history", bad)


WEBCACHE = "/Users/John/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat"


def _webcache() -> bytes:
    return lzma.decompress((FIXTURES / "webcache-dissect.dat.xz").read_bytes())


def test_internet_explorer_webcache():
    """dissect.target's WebCacheV01.dat: IE 11 on Windows 10, user John, 2023-02-24; its History containers hold the
    41 entries dissect.target's own test counts, and its iedownload container the one download it checks."""
    notes = []
    kind, events = browsers.read(_webcache(), None, notes)
    assert kind == "webcache" and notes == []
    visits = [e for e in events if e.kind == "visit"]
    assert len([e for e in visits if e.transition.startswith("History ")]) == 41
    # its 18 MSHist01 entries: 10 visits and 8 ":Host:" records, a site's and not a page's (the MCP server's round
    # r1216: a WebCache's were counted as visits)
    assert len([e for e in visits if e.transition.startswith("MSHist01")]) == 10
    hosts = [e for e in events if e.kind == "host"]
    assert len(hosts) == 8 and all(e.url.startswith(":Host: ") and e.state.startswith("a host entry") for e in hosts)
    assert {e.user for e in visits} == {"John"} and all(not e.url.startswith("Visited:") for e in visits)
    search = next(e for e in visits if e.visit_id == 22 and e.transition.startswith("History (container 2,"))
    assert search.url == ("https://www.bing.com/search?q=download+archlinux+iso&src=IE-SearchBox&FORM=IESR4A"
                          "&pc=EUPP_")
    assert (search.title, search.visit_count) == ("download archlinux iso - Zoeken", 7)
    assert search.transition == "History (container 2, partition M)"
    assert browsers.iso_ns(search.time_ns) == "2023-02-24T13:35:06.668202Z"
    assert search.state == ("modified 2023-02-24T13:35:06.652723Z; expires 2023-03-22T13:27:57.156517Z; "
                            "synced 2023-02-24T13:35:06.668202Z")
    daily = next(e for e in visits if e.url == "https://github.com/fox-it/dissect" and e.transition.startswith("MSHist"))
    assert daily.state == "modified 2023-02-24T14:34:43.063000 (local time)"    # an hour ahead of UTC: CET
    # ... and its UTC is said with it, by the zone of record, where there is one (the MCP server's round r1113:
    # "(local time)" beside UTC rows read as two events)
    import zoneinfo

    from cdexp import zoneofrecord

    assert daily.state_local_ns is not None and search.state_local_ns is None
    ops._state_in_utc(daily, zoneofrecord.Zone("Europe/Amsterdam", "a test", _tz=zoneinfo.ZoneInfo("Europe/Amsterdam")))
    assert daily.state == ("modified 2023-02-24T14:34:43.063000 (local time); = 2023-02-24T13:34:43.063000Z in UTC, "
                           "by the zone of record, Europe/Amsterdam (a test)")
    ops._state_in_utc(daily, None)                              # once: not said twice
    assert daily.state.count("; = ") == 1
    other = next(e for e in visits if e.transition.startswith("MSHist") and e is not daily)
    ops._state_in_utc(other, None)
    assert other.state.endswith("; = no UTC given: the volume has no zone of record to put that local time on")
    assert browsers.iso_ns(daily.time_ns) == "2023-02-24T13:34:43.063167Z"
    download, = [e for e in events if e.kind == "download"]
    assert (download.url, download.download_path, download.referrer, download.mime_type) == (
        "https://mirror.cj2.nl/archlinux/iso/2023.02.01/archlinux-2023.02.01-x86_64.iso",
        r"C:\Users\John\Downloads\archlinux-2023.02.01-x86_64.iso", "https://mirror.cj2.nl/archlinux/iso/2023.02.01/",
        "application/octet-stream")
    assert browsers.iso_ns(download.time_ns) == "2023-02-24T13:38:04.225983Z"
    assert [e.kind for e in browsers.read(_webcache(), None, [], ["download"])[1]] == ["download"]
    searches = browsers.read(_webcache(), None, [], ["search"])[1]   # from the Bing visits' URLs, per container
    assert sorted({e.search_terms for e in searches}) == ["download archlinux iso", "fox-it github dissect"]
    assert len(searches) == 6 and {e.kind for e in searches} == {"search"}


def test_a_dirty_webcache_is_noted():
    data = bytearray(_webcache())
    data[52:56] = (2).to_bytes(4, "little")         # DBFILEHDR.dbstate: dirty shutdown
    notes = []
    kind, events = browsers.read(bytes(data), None, notes)
    assert kind == "webcache" and len(events) == 60 + 6           # visits and downloads, and searches from them
    assert notes == ["ESE database state: dirty shutdown; its transaction logs (V01*.log) are not replayed, so its "
                     "newest changes may be missing"]


@pytest.mark.parametrize("size", [8, 4096, 65536, 32768 * 5, 32768 * 40])
def test_a_truncated_or_random_webcache_does_not_raise(size):
    data = _webcache()
    notes = []
    kind, events = browsers.read(data[:size], None, notes)
    assert isinstance(events, list) and notes
    noise = bytearray(random.Random(size).randbytes(size))
    noise[4:8] = browsers.ESE_MAGIC
    notes = []
    kind, events = browsers.read(bytes(noise), None, notes)
    assert events == [] and notes and notes[0].startswith("not readable as a WebCache (ESE) database")
    damaged = bytearray(data)
    for i in range(32768 * 4, len(damaged), 11):     # every page after the catalog's first, scribbled on
        damaged[i] ^= 0x5A
    kind, events = browsers.read(bytes(damaged), None, [])
    assert isinstance(events, list)


def test_webcache_values():
    assert browsers.webcache_url("Visited: alice@https://example.com/a@b") == ("https://example.com/a@b", "alice")
    assert browsers.webcache_url(":2023022420230225: bob@file:///C:/x.html") == ("file:///C:/x.html", "bob")
    assert browsers.webcache_url("Cookie:carol@example.com/\x00") == ("Cookie:carol@example.com/", None)
    assert browsers.webcache_url(None) == (None, None) and browsers.webcache_url(b"") == (None, None)
    assert browsers.filetime_ns(WEBKIT * 10) == UNIX * 10**9 and browsers.filetime_ns(0) is None
    assert browsers.filetime_ns(-1) is None and browsers.filetime_ns(1 << 63) is None
    assert browsers.iso_ns(UNIX * 10**9 + 1500) == "2024-03-01T12:00:00.000001Z"
    title = "Example".encode("utf-16-le") + b"\x00\x00"
    value = (17 + len(title)).to_bytes(4, "little") + (16).to_bytes(4, "little") + b"\x00\x1f\x00\x00\x00" + \
        (len(title) // 2).to_bytes(4, "little") + title
    storage = (24 + len(value)).to_bytes(4, "little") + b"1SPS" + browsers.FMTID_INTERNET_SITE + value
    assert browsers.property_title(storage) == "Example"
    assert browsers.property_title((len(storage) + 8).to_bytes(4, "little") + storage + b"\x00" * 4) == "Example"
    for bad in (None, b"", b"\xff" * 40, storage[:30], storage[:4] + b"2SPS" + storage[8:],
                b"\xff\xff\xff\xff" + storage[4:]):
        assert browsers.property_title(bad) is None
    strings = "\x00".join(["https://ref.example/", "text/plain", r"C:\cache\a[1].txt", "https://ref.example/a.txt",
                           r"C:\Users\alice\Downloads\a.txt", ""]).encode("utf-16-le")
    assert browsers.download_strings(b"\x00" * 64 + strings) == {
        "url": "https://ref.example/a.txt", "path": r"C:\Users\alice\Downloads\a.txt", "mime_type": "text/plain",
        "referrer": "https://ref.example/"}
    assert browsers.download_strings(b"\x00" * 64) is None and browsers.download_strings("text") is None
    assert browsers.download_strings("a\x00b\x00c\x00d\x00e".encode("utf-16-le")) is None


def test_the_command_reads_a_webcache(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {WEBCACHE: _webcache(), CHROME: b"not read"})
    result = ops.run_browser_history(session, _opts(kinds=["download"]), lambda m: None)
    rows = list(result.rows)
    assert [(r["browser"], r["user"], r["profile"], r["database"], r["kind"], r["time"]) for r in rows] == [
        ("Internet Explorer", "John", "WebCache", WEBCACHE, "download",
         "2023-02-24T13:38:04.225983Z")]
    rows = list(ops.run_browser_history(session, _opts(path=["/users/john"], search_urls=True), lambda m: None).rows)
    assert len(rows) == 60 + 6 and {r["browser"] for r in rows} == {"Internet Explorer"}
    # The MCP server's round r1216: the History container's visits are also in the daily MSHist one, in the same
    # file, and were listed twice with nothing to say so. The MSHist copies name the History container
    copies = [r for r in rows if r["same_as"]]
    # 10 visits in the daily MSHist container; 15 in the Medium History container that IE copied from the Low one
    # (Protected Mode), the same ModifiedTime in both; and the searches decoded from those visits, 2 of each (the
    # MCP server's round r1217: same_as was never set on kind search rows)
    low = f"{WEBCACHE} (History (container 20, partition L))"
    assert Counter((r["kind"], r["same_as"]) for r in copies) == {
        ("visit", f"{WEBCACHE} (History)"): 10, ("visit", low): 15, ("search", f"{WEBCACHE} (History)"): 2,
        ("search", low): 2}
    assert {r["transition"] for r in copies if r["same_as"] == low} == {"History (container 2, partition M)"}
    assert browsers.browser_of(WEBCACHE) == "Internet Explorer"


def test_the_cli_parses_the_command():
    args = cli.build_parser().parse_args(["browser-history", "disk", "--kind", "visit", "--kind", "download",
                                          "--after", "2024-01-01", "/Users/alice"])
    assert (args.func, args.kinds, args.path, args.after) == (cli.cmd_browser_history, ["visit", "download"],
                                                              ["/Users/alice"], "2024-01-01")


def test_a_crafted_containers_table_reads_each_container_once(monkeypatch):
    """A Containers table naming one container many times reads it once, entries are capped in total, and undecoded
    downloads give one note, not one each (security review)."""
    from types import SimpleNamespace

    class Table:
        def __init__(self, name, columns, rows):
            self.name, self.column_names, self._rows = name, columns, rows

        def records(self):
            return [SimpleNamespace(get=row.get) for row in self._rows]

    reads = []
    entries = [{"EntryId": i, "Url": f"Visited: bob@https://x.example/{i}", "AccessedTime": 0} for i in range(15)]
    downloads = [{"EntryId": i, "Url": "https://x.example/f", "ResponseHeaders": b"\xff"} for i in range(5)]
    tables = {"Containers": Table("Containers", ["ContainerId", "Name", "PartitionId"],
                                  [{"ContainerId": 1, "Name": "History"}] * 10
                                  + [{"ContainerId": 2, "Name": "iedownload"}, {"ContainerId": 3, "Name": "MSHist01"}]),
              "Container_1": Table("Container_1", list(browsers.WEBCACHE_COLUMNS), entries),
              "Container_3": Table("Container_3", list(browsers.WEBCACHE_COLUMNS), entries),
              "Container_2": Table("Container_2", list(browsers.WEBCACHE_COLUMNS), downloads)}

    def table(name):
        reads.append(name)
        return tables[name]
    monkeypatch.setattr(browsers, "MAX_TABLE_ROWS", 20)
    notes: list[str] = []
    events = list(browsers._webcache(SimpleNamespace(table=table), notes, ("visit",)))
    assert reads.count("Container_1") == 1 and len(events) == 20          # 15 + 15 over two containers, capped
    assert any("more than 20 entries" in n for n in notes)
    notes.clear()
    monkeypatch.setattr(browsers, "MAX_TABLE_ROWS", 1000)
    events = list(browsers._webcache(SimpleNamespace(table=table), notes, ("download",)))
    assert len(events) == 5 and [n for n in notes if "could not be decoded" in n] == [
        "5 download entries: the download data could not be decoded (only the URL is given)"]


# -- Internet Explorer 4 to 9: index.dat -------------------------------------------------------------------------
# Built with the layout checked against the CFReDS Hacking Case's History.IE5 files (docs/research-log.md).

FT = (UNIX + 11644473600) * 10_000_000         # 2024-03-01T12:00:00Z as a FILETIME
HOUR = 3600 * 10_000_000
IE_HISTORY = "/Documents and Settings/Mr. Evil/Local Settings/History/History.IE5"


def _url_record(url: str, first: int, second: int, hits: int = 1, title: str | None = None) -> bytes:
    data = b""
    if title:
        text = title.encode("utf-16-le") + b"\x00\x00"
        data = bytes(16) + struct.pack("<HBB", 4 + len(text), 0x10, 0x1F) + text
    body = url.encode("cp1252") + b"\x00"
    url_at, data_at = 0x68, 0x68 + len(body)
    size = data_at + len(data)
    blocks = -(-size // 0x80)
    record = bytearray(blocks * 0x80)
    struct.pack_into("<4sIQQ", record, 0, b"URL ", blocks, second, first)
    struct.pack_into("<I", record, 0x34, url_at)
    struct.pack_into("<II", record, 0x44, data_at if data else 0, len(data))
    struct.pack_into("<I", record, 0x54, hits)
    record[url_at:url_at + len(body)] = body
    record[data_at:data_at + len(data)] = data
    return bytes(record)


def _index_dat(records, freed=()) -> bytes:
    """An index.dat holding `records` one after another from 0x5000; those whose positions are in `freed` are in
    blocks the bitmap marks free."""
    body = bytearray(0x1000)                    # where a HASH table would be
    spans = []
    for i, record in enumerate(records):
        spans.append((len(body), len(record), i in freed))
        body += record
    body += bytes(-len(body) % 0x1000)
    data = bytearray(0x4000) + body
    data[:28] = browsers.INDEX_DAT_MAGIC
    struct.pack_into("<III", data, 0x1C, len(data), 0x4000, len(body) // 0x80)
    for start, length, is_freed in [(0, 0x1000, False)] + spans:
        if not is_freed:
            for block in range(start // 0x80, (start + length) // 0x80):
                data[0x250 + block // 8] |= 1 << block % 8
    return bytes(data)


def test_index_dat_visits_titles_and_freed_records():
    data = _index_dat([_url_record("Visited: Mr. Evil@http://www.2600.com/", FT, FT, 3, "2600: The Hacker Quarterly"),
                       _url_record("Visited: Mr. Evil@http://gone.example/", FT + HOUR, FT + HOUR)], freed={1})
    notes = []
    kind, events = browsers.read(data, None, notes)
    assert kind == "index.dat" and [e.kind for e in events] == ["visit", "visit"]
    first, gone = events
    assert (first.url, first.user, first.title, first.visit_count) == (
        "http://www.2600.com/", "Mr. Evil", "2600: The Hacker Quarterly", 3)
    assert browsers.iso_ns(first.time_ns) == "2024-03-01T12:00:00.000000Z" and first.transition.startswith(
        "History.IE5 index.dat, record at 0x5000")
    assert gone.state.startswith("freed record") and any("1 URL record(s) in blocks the bitmap marks free" in n
                                                         for n in notes)


def test_index_dat_daily_and_weekly_times():
    daily = _index_dat([_url_record(":2024030120240302: Mr. Evil@http://a.example/", FT, FT - 5 * HOUR)])
    weekly = _index_dat([_url_record(":2024022620240304: Mr. Evil@http://a.example/", FT + 99 * HOUR,
                                     FT - 5 * HOUR)])
    (day,) = browsers.read(daily, None, [])[1]
    assert browsers.iso_ns(day.time_ns) == "2024-03-01T12:00:00.000000Z"
    assert day.state == "the same visit in local time: 2024-03-01T07:00:00.000000"
    assert day.transition.startswith("MSHist 2024-03-01 to 2024-03-02")
    (week,) = browsers.read(weekly, None, [])[1]
    assert week.time_ns is None         # its first time is when the weekly file was written, not the visit
    assert browsers.iso_ns(week.local_ns) == "2024-03-01T07:00:00.000000Z"     # the visit on the machine's clock
    assert week.state == ("visited 2024-03-01T07:00:00.000000 (local time); the weekly file was written "
                          "2024-03-05T15:00:00.000000Z")


def test_searches_are_decoded_from_search_engine_urls():
    data = _index_dat([_url_record("Visited: bob@https://www.bing.com/search?q=DLP+DRM&form=QBLH", FT, FT),
                       _url_record("Visited: bob@http://www.google.com/url?q=http://x.example/", FT, FT)])
    kind, events = browsers.read(data, None, [], kinds=["search"])
    assert [(e.kind, e.search_terms, e.user) for e in events] == [("search", "DLP DRM", "bob")]
    assert browsers.search_terms("http://search.msn.com/results.aspx?FORM=MSNH&q=download%20rencode%20buddy") == \
        "download rencode buddy"
    assert browsers.search_terms("https://www.google.co.uk/webhp#q=who+am+i") == "who am i"
    assert browsers.search_terms("https://search.yahoo.com/search?p=cd+burning+method") == "cd burning method"
    assert browsers.search_terms("https://www.bing.com/maps?q=Seattle") is None      # not a results page
    assert browsers.search_terms("https://evilbing.com/search?q=x") is None


@pytest.mark.parametrize("damage", ["url offset", "block count", "header size", "truncated", "noise"])
def test_a_damaged_index_dat_does_not_raise(damage):
    data = bytearray(_index_dat([_url_record("Visited: x@http://a.example/", FT, FT, title="t")]))
    if damage == "url offset":
        struct.pack_into("<I", data, 0x5000 + 0x34, 0xFFFFFFF0)
    elif damage == "block count":
        struct.pack_into("<I", data, 0x5000 + 4, 0xFFFFFFFF)
        struct.pack_into("<II", data, 0x5000 + 0x44, 0x60, 0xFFFFFFFF)
    elif damage == "header size":
        struct.pack_into("<II", data, 0x1C, 0xFFFFFFFF, 0)
        struct.pack_into("<I", data, 0x24, 0xFFFFFFFF)
    elif damage == "truncated":
        data = data[:0x5000 + 0x40]
    else:
        data[0x4000:] = random.Random(5).randbytes(len(data) - 0x4000)
    notes = []
    browsers.read(bytes(data), None, notes)


def test_the_command_reads_history_index_dat_and_says_what_it_skipped(tmp_path, monkeypatch):
    history = _index_dat([_url_record("Visited: Mr. Evil@http://search.msn.com/results.aspx?q=hacking", FT, FT)])
    cache = _index_dat([_url_record("http://www.2600.com/logo.gif", FT, FT)])
    session = _session(tmp_path, monkeypatch, {
        f"{IE_HISTORY}/index.dat": history,
        "/Documents and Settings/Mr. Evil/Local Settings/Temporary Internet Files/Content.IE5/index.dat": cache})
    result = ops.run_browser_history(session, _opts(), lambda m: None)
    rows = list(result.rows)
    assert [(r["browser"], r["user"], r["kind"], r["search_terms"]) for r in rows] == [
        ("Internet Explorer", "Mr. Evil", "visit", None), ("Internet Explorer", "Mr. Evil", "search", "hacking")]
    assert any(n.startswith("1 other index.dat file(s) not read") for n in result.notes)
    rows = list(ops.run_browser_history(session, _opts(path=["/Documents and Settings/Mr. Evil"]), lambda m: None).rows)
    assert {r["database"] for r in rows} == {f"{IE_HISTORY}/index.dat"}      # a folder: the cache's is left out


def test_a_crafted_url_or_record_does_not_stop_the_reading():
    """Security review: a query with more fields than parse_qs allows raised ValueError, which stopped the whole
    run; a record whose block count claims the whole file was copied whole, and its URL read to the end."""
    crowded = "Visited: x@https://www.bing.com/search?" + "&".join(f"a{i}=1" for i in range(300)) + "&q=hidden"
    data = _index_dat([_url_record(crowded, FT, FT), _url_record("Visited: x@https://www.bing.com/search?q=ok", FT, FT)])
    notes = []
    kind, events = browsers.read(data, None, notes, kinds=["search"])
    assert [e.search_terms for e in events] == ["ok"] and notes == []
    big = bytearray(_index_dat([_url_record("Visited: x@http://a.example/" + "a" * 20000, FT, FT)]))
    struct.pack_into("<I", big, 0x5000 + 4, 0xFFFFFFFF)
    (event,) = browsers.read(bytes(big), None, [])[1]
    assert len(event.url) < browsers.MAX_INDEX_URL


def test_a_weekly_files_local_times_go_on_utc_with_the_zone_of_record(tmp_path, monkeypatch):
    """The cdexp MCP server's round 19: about 40 Hacking Case rows had no time. They are a weekly MSHist file's,
    which records only local time; the zone of record puts them on UTC (there Central Standard Time, UTC-5 in
    August, as the daily files' own pairs of times agree)."""
    from cdexp import zoneofrecord

    path = "/Documents and Settings/Mr. Evil/Local Settings/History/History.IE5/MSHist012024022620240304/index.dat"
    weekly = _index_dat([_url_record(":2024022620240304: Mr. Evil@http://www.google.com/search?q=wardriving",
                                     FT + 99 * HOUR, FT - 5 * HOUR)])
    session = _session(tmp_path, monkeypatch, {path: weekly})
    session.zone = lambda: zoneofrecord.parse("UTC-05:00", "the examiner")
    result = ops.run_browser_history(session, _opts(), lambda m: None)
    rows = list(result.rows)
    assert [(r["kind"], r["time"]) for r in rows] == [("visit", "2024-03-01T12:00:00.000000Z"),
                                                      ("search", "2024-03-01T12:00:00.000000Z")]
    assert rows[0]["state"].endswith("time: that local time on the zone of record, -05:00 (the examiner), UTC-05:00 "
                                     "then")
    # The offset applied, said outright (the cdexp MCP server's round 31)
    assert any("2 event(s) from weekly MSHist files" in n and "UTC-05:00 for 2" in n for n in result.notes)
    assert result.summary["local_offsets"] == {"-05:00": 2}
    session.zone = lambda: None
    result = ops.run_browser_history(session, _opts(), lambda m: None)
    assert [r["time"] for r in result.rows] == [None, None]
    assert any("no zone of record is known" in n for n in result.notes)


def test_a_keyword_whose_url_row_is_another_search_is_flagged(tmp_path):
    """The cdexp MCP server's round 32: a Chrome keyword row carried a stale URL. Its url_id's row can be gone, or
    (the id reused) hold another search: the row says so; a matching one is left alone."""
    path = tmp_path / "History"
    make_chrome(path)
    con = sqlite3.connect(path)
    con.execute("INSERT INTO keyword_search_terms VALUES (2,1,'old search','old search')")    # url 1: not a search
    con.execute("INSERT INTO urls VALUES (3,'https://www.google.com/search?q=something+else','x',1,0,?,0)", (WEBKIT,))
    con.execute("INSERT INTO keyword_search_terms VALUES (2,3,'what was typed','what was typed')")
    con.execute("INSERT INTO keyword_search_terms VALUES (2,9,'gone','gone')")
    con.commit()
    con.close()
    _, events, _ = _read(path, kinds={"search"})
    found = {e.search_terms: e for e in events}
    assert found["cdexp forensics"].state is None
    assert found["old search"].state is None            # a URL that is no search engine's: cannot be judged
    assert "holds another search now ('something else')" in found["what was typed"].state
    assert "is gone" in found["gone"].state and found["gone"].url is None


def test_a_keyword_on_another_searchs_url_row_takes_its_own_rows_times_or_none(tmp_path):
    """The MCP server's round r1110, item 7: on the Data Leakage PC, "how to leak a secret" and "cloud storage" were
    both timed by the visits of a results page for "information leakage cases", the row their url_id names now. A
    search takes its times from the URL rows whose own query is its terms; with none, it has no time; when those rows
    have keyword rows of their own, this one points at them instead of listing their visits again."""
    path = tmp_path / "History"
    make_chrome(path)
    con = sqlite3.connect(path)
    con.execute("INSERT INTO urls VALUES (3,'https://www.google.com/search?q=information+leakage+cases','x',1,0,?,0)",
                (WEBKIT,))
    con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (10,3,?,0,1)", (WEBKIT + 5,))
    con.execute("INSERT INTO urls VALUES (4,'https://www.google.com/search?q=how+to+leak+a+secret&oq=how','y',1,0,?,0)",
                (WEBKIT,))
    con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (11,4,?,0,1)", (WEBKIT + 7_000_000,))
    con.execute("INSERT INTO urls VALUES (5,'https://www.google.com/search?q=listed','z',1,0,?,0)", (WEBKIT,))
    con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (12,5,?,0,1)", (WEBKIT + 9_000_000,))
    con.execute("INSERT INTO keyword_search_terms VALUES (2,5,'listed','listed')")
    for term in ("how to leak a secret", "cloud storage", "listed"):
        con.execute("INSERT INTO keyword_search_terms VALUES (2,3,?,?)", (term, term))
    con.commit()
    con.close()
    _, events, _ = _read(path, kinds={"search"})
    by = {}
    for e in events:
        by.setdefault(e.search_terms, []).append(e)
    (leak,) = by["how to leak a secret"]
    assert leak.visit_id == 11 and leak.time_ns == browsers.webkit_ns(WEBKIT + 7_000_000) and "q=how+to+leak" in leak.url
    assert "whose own query is these terms (4)" in leak.state
    (cloud,) = by["cloud storage"]
    assert cloud.time_ns is None and "no URL row's query is these terms" in cloud.state
    assert sorted((e.visit_id or 0, e.time_ns is None) for e in by["listed"]) == [(0, True), (12, False)]
    assert any("listed with their own keyword rows" in (e.state or "") for e in by["listed"])


def test_search_once_gives_one_row_per_terms(tmp_path, monkeypatch):
    """The MCP server's round r1110, item 7: one search row per page load of the results (the omnibox's and the
    results page's, each reload) came as near-duplicates. search_once keeps the first, with times_seen and
    last_time."""
    path = tmp_path / "History"
    make_chrome(path)
    con = sqlite3.connect(path)
    con.execute("INSERT INTO urls VALUES (3,'https://www.google.com/search?q=cdexp+forensics&oq=c','r',1,0,?,0)",
                (WEBKIT,))
    con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (10,3,?,0,1)",
                (WEBKIT + 31_000_000,))
    con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (11,2,?,0,1)",
                (WEBKIT + 400_000_000,))
    con.execute("INSERT INTO keyword_search_terms VALUES (2,3,'CDEXP forensics','cdexp forensics')")
    con.commit()
    con.close()
    session = _session(tmp_path, monkeypatch, {CHROME: path.read_bytes()})
    every = [r for r in ops.run_browser_history(session, _opts(kinds=["search"], search_urls=True), lambda m: None).rows]
    assert len(every) == 3 and all(r["times_seen"] is None for r in every)
    result = ops.run_browser_history(session, _opts(kinds=["search"], search_once=True), lambda m: None)
    (row,) = list(result.rows)
    assert row["times_seen"] == 3 and row["time"] < row["last_time"] and row["visit_id"] == 2
    assert result.summary["searches_merged"] == 2 and any("3 search row(s) read as 1" in n for n in result.notes)


def test_a_google_instant_url_gives_the_search_in_its_fragment():
    """Google Instant keeps the search actually run in the fragment and the one before in the query string: the
    fragment's is the search (the Data Leakage PC's keyword rows read as stale before)."""
    url = ("https://www.google.com/search?q=information+leakage+cases&hl=en&tbm=vid#hl=en&q=intellectual+property"
           "+theft")
    assert browsers.search_terms(url) == "intellectual property theft"
    assert browsers.search_terms("https://www.google.com/search?q=only+here") == "only here"
    # and a row with such a URL says so: the URL begins with the earlier search's terms, and shown cut it read as a
    # wrong pairing (the MCP server's round r1112)
    said = browsers.earlier_in_query(url)
    assert "'intellectual property theft'" in said and "the search before it ('information leakage cases')" in said
    for plain in ("https://www.google.com/search?q=cats", "https://www.google.com/search?q=cats#q=cats",
                  "https://example.com/#q=x", None, ""):
        assert browsers.earlier_in_query(plain) is None


def test_the_host_the_search_terms_source_and_xps_copies_of_one_visit(tmp_path, monkeypatch):
    """The cdexp MCP server's eval runs of 2026-11-04 on the Hacking Case: a host column; where search_terms came
    from; and XP's History.IE5 keeps one visit in its index.dat and its daily MSHist file, listed twice. The copy is
    marked, not dropped: same_as names the file that listed it first, History.IE5's own."""
    url = "http://search.msn.com:80/results.aspx?q=hacking"
    main = _index_dat([_url_record(f"Visited: Mr. Evil@{url}", FT, FT),
                       _url_record("Visited: Mr. Evil@file:///C:/boot.ini", FT, FT)])
    daily = _index_dat([_url_record(f":2024030120240302: Mr. Evil@{url}", FT, FT - 5 * HOUR),
                        _url_record(":2024030120240302: Mr. Evil@http://other.example/", FT, FT - 5 * HOUR)])
    session = _session(tmp_path, monkeypatch, {f"{IE_HISTORY}/MSHist012024030120240302/index.dat": daily,
                                               f"{IE_HISTORY}/index.dat": main})
    result = ops.run_browser_history(session, _opts(search_urls=True), lambda m: None)
    rows = list(result.rows)
    first = [r for r in rows if r["database"] == f"{IE_HISTORY}/index.dat"]
    copies = [r for r in rows if r["database"] != f"{IE_HISTORY}/index.dat"]
    assert all(r["same_as"] is None for r in first) and len(first) == 3        # the main file is read first
    assert {(r["kind"], r["host"], r["same_as"]) for r in copies} == {
        ("visit", "search.msn.com", f"{IE_HISTORY}/index.dat"), ("search", "search.msn.com", f"{IE_HISTORY}/index.dat"),
        ("visit", "other.example", None)}
    assert next(r for r in first if r["url"].startswith("file:"))["host"] is None
    search = next(r for r in first if r["kind"] == "search")
    assert search["search_from"] == "decoded from the visit's URL: search.msn.com's q parameter, in the query"
    assert result.summary["same_as"] == {"visit": 1, "search": 1}
    assert any(n.startswith("2 Internet Explorer event(s) are taken as copies of the same visit") for n in result.notes)
    assert set(rows[0]) == set(ops.BROWSER_COLUMNS)
    # search_once leaves the copy of the search out (the Hacking Case's 8 search rows are its 4 searches)
    once = ops.run_browser_history(session, _opts(kinds=["search"], search_once=True), lambda m: None)
    assert [(r["database"], r["times_seen"]) for r in once.rows] == [(f"{IE_HISTORY}/index.dat", 1)]
    assert once.summary["searches_merged"] == 1 and any("1 more left out as copies" in n for n in once.notes)


def test_a_chromium_search_says_it_is_from_the_browsers_own_table(tmp_path):
    make_chrome(tmp_path / "History")
    _, events, _ = _read(tmp_path / "History", kinds=["search"])
    assert events and all(e.search_from == "the browser's keyword_search_terms table: the terms as typed"
                          for e in events)


def test_a_weekly_copy_written_milliseconds_later_is_the_same_visit(tmp_path, monkeypatch):
    """On the CFReDS Hacking Case (read from NIST on 2026-11-04), 18 weekly MSHist copies of a visit were 10 to 151 ms
    later than History.IE5's own: XP writes each copy's time apart. Matched to within a second; a visit two days later
    is another visit."""
    url = "http://www.example.com/"
    main = _index_dat([_url_record(f"Visited: Mr. Evil@{url}", FT, FT)])
    copy = _index_dat([_url_record(f":2024030120240302: Mr. Evil@{url}", FT + 151 * 10_000, FT - 5 * HOUR)])
    later = _index_dat([_url_record(f":2024030320240304: Mr. Evil@{url}", FT + 48 * HOUR, FT + 43 * HOUR)])
    session = _session(tmp_path, monkeypatch, {f"{IE_HISTORY}/MSHist012024030120240302/index.dat": copy,
                                               f"{IE_HISTORY}/MSHist012024030320240304/index.dat": later,
                                               f"{IE_HISTORY}/index.dat": main})
    rows = list(ops.run_browser_history(session, _opts(), lambda m: None).rows)
    marked = {r["database"].rsplit("/", 2)[-2]: r["same_as"] for r in rows if r["kind"] == "visit"}
    assert marked == {"History.IE5": None, "MSHist012024030120240302": f"{IE_HISTORY}/index.dat",
                      "MSHist012024030320240304": None}


def test_many_stale_keyword_rows_of_one_search_give_its_visits_once(tmp_path):
    """The adversarial review of 2026-11-12: N keyword rows of one term, each naming a URL row that holds another
    search, each gave every visit of the term's N own URL rows: N x N events (4 million from a 236 KiB file, 2 GB of
    memory). The visits are given once, with the first such row."""
    path = tmp_path / "History"
    make_chrome(path)
    con = sqlite3.connect(path)
    con.execute("INSERT INTO urls VALUES (50,'https://www.google.com/search?q=other','o',1,0,?,0)", (WEBKIT,))
    for n in range(1500):
        con.execute("INSERT INTO urls VALUES (?,?,'x',1,0,?,0)", (100 + n, f"https://www.google.com/search?q=x&n={n}",
                                                                   WEBKIT))
        con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (?,?,?,0,1)",
                    (100 + n, 100 + n, WEBKIT + n))
        con.execute("INSERT INTO keyword_search_terms VALUES (2,50,'x','x')")
    con.commit()
    con.close()
    with at_most(2_000_000, browsers):     # a count, not a time: given for every stale row, 2,249,999 events
        _, events, _ = _read(path, kinds={"search"})
    mine = [e for e in events if e.search_terms == "x"]
    assert len([e for e in mine if e.visit_id is not None]) == 1500        # each visit once
    assert len(mine) == 1500 + 1499 and any("given with an earlier row of the same terms" in (e.state or "")
                                            for e in mine)


def test_a_host_record_is_kind_host_and_still_listed():
    """The MCP server's round r1204: the Hacking Case's 34 ":Host:" rows, one per site a day, were counted as visits.
    They are kind host, given by default (left out, they would be hidden), and alone with --kind host."""
    data = _index_dat([_url_record("Visited: Mr. Evil@http://www.2600.com/", FT, FT, 1),
                       _url_record("Visited: Mr. Evil@:Host: www.2600.org", FT + HOUR, FT + HOUR)])
    _, events = browsers.read(data, None, [])
    assert [(e.kind, e.url) for e in events] == [("visit", "http://www.2600.com/"), ("host", ":Host: www.2600.org")]
    assert events[1].state.startswith("a host entry, not a page")
    _, only = browsers.read(data, None, [], kinds={"host"})
    assert [e.kind for e in only] == ["host"]
    _, visits = browsers.read(data, None, [], kinds={"visit"})
    assert [e.kind for e in visits] == ["visit"]
    # its host is the site it names (the MCP server's round r1219: such rows made most of those with a null host)
    assert browsers.host_of(events[1].url) == "www.2600.org" and browsers.host_of(":Host: WWW.Site.COM") == "www.site.com"
    assert browsers.host_of(":Host: My Computer") == "My Computer" and browsers.host_of(":Host: ") is None
    assert browsers.host_of("https://user@Example.com:8080/a") == "example.com"


@pytest.mark.parametrize("url, kind, host", [
    ("http://Site.example/a", "web", "site.example"), ("HTTPS://site.example/", "web", "site.example"),
    ("ftp://ftp.example/a", "ftp", "ftp.example"), ("file:///C:/a.txt", "file", None),
    ("file://C:/a.txt", "file", None), ("file:///C|/a.txt", "file", None), ("file://localhost/C:/a", "file", None),
    ("file:C:/a.txt", "file", None), ("file:///home/x/a.txt", "file", None),
    ("file://192.0.2.7/Temp/x.bmp", "file share", "192.0.2.7"), ("file://NAS/s/x.doc", "file share", "nas"),
    ("file://///NAS/s/x.doc", "file share", "nas"), ("file:\\\\NAS\\s\\x.doc", "file share", "nas"),
    ("file://dav.example@SSL/d/x", "file share", "dav.example"),
    ("file://dav.example@SSL@8443/d/x", "file share", "dav.example"),
    ("file://dav.example@8080/d/x", "file share", "dav.example"),
    ("file://dav.example%40SSL/d/x", "file share", "dav.example"),
    ("file://evil.example@localhost/d/x", "file share", "evil.example@localhost"),
    ("file://evil.example@c:/d/x", "file share", "evil.example@c:"),
    ("file://x/s/a.doc", "file share", "x"), ("file://nas:445/s/a", "file share", "nas"),
    ("file://x:445/s/a", "file share", "x"), ("file://C%7C/a.txt", "file", None), ("file:///", "file", None),
    ("outlook:0000ABCD", "mail", None), ("res://C:\\WINDOWS\\System32\\shdoclc.dll/dnserror.htm", "program", None),
    ("about:blank", "program", None), ("mk:@MSITStore:C:\\a.chm::/x.htm", "program", None),
    (":Host: My Computer", "file", "My Computer"), (":Host: Computer", "file", "computer"),
    (":Host: www.site.example", "host record", "www.site.example"), ("steam://run/1", "other", "run"),
    ("no scheme", "other", None), (None, None, None), ("", None, None)])
def test_what_a_history_url_points_at(url, kind, host):
    """The MCP server's round r1225: file: and outlook: rows were listed among the web sites. url_kind tells them
    apart; a file opened from another computer names it in host, and a browser's own page (res://C:...) names none:
    it gave the drive letter, "c"."""
    assert (browsers.url_kind(url), browsers.host_of(url)) == (kind, host)


@pytest.mark.parametrize("url, service", [
    ("https://claude.ai/chat/1", "Claude"), ("https://www.Claude.ai.:443/", "Claude"), ("https://chatgpt.com/c/1", "ChatGPT"), ("https://files.oaiusercontent.com/a", "ChatGPT"),
    ("https://copilot.cloud.microsoft/", "Microsoft 365 Copilot"), ("https://m365.cloud.microsoft/chat?a=1", "Microsoft 365 Copilot"), ("https://m365.cloud.microsoft/apps", None),
    ("https://github.com/copilot", "GitHub Copilot"), ("https://github.com/Copilot/c/1", "GitHub Copilot"), ("https://github.com/copilot-x/y", None), ("https://github.com/a/copilot", None),
    ("https://x.com/i/grok?a=b", "Grok"), ("https://x.com/i/groks", None), ("https://huggingface.co/chat#a", "HuggingChat"), (":Host: claude.ai", "Claude"), ("http://notclaude.ai/", None),
    ("https://claude.ai.example.org/", None), ("https://a.b.c.claude.ai/", "Claude"), ("https://ai/", None), ("https://openai.com/", None), ("ftp://claude.ai/", None),
    ("https://h.example/?u=https://claude.ai/", None), ("https://" + "a." * 200 + "claude.ai/", None), ("file:///C:/claude.ai", None), ("https://[bad", None), ("", None), (None, None),
    ("https://github.com?x=/copilot", None), ("https://github.com:443#a/copilot", None), ("https://user:pass@github.com?x=/copilot", None), ("https://x.com?next=/i/grok", None),
    ("https://huggingface.co#a?b=/chat", None), ("https://github.com/copilot?x=/a#b", "GitHub Copilot"), (":Host: www.bing.com/chat", None), (":Host: foo.github.com/copilot", None), (":Host: github.com/copilot", None),
    ("https://foo.github.com/copilot", None), ("https://bing.com/chat", "Microsoft Copilot"), ("https://www.bing.com/chat/", "Microsoft Copilot"), ("https://www.github.com/copilot", "GitHub Copilot"),
    ("https://mobile.x.com/i/grok", "Grok"), ("https://twitter.com/i/grok", "Grok"), ("https://github.com/copilot\n", "GitHub Copilot"), ("https://evil-github.com/copilot", None)])
def test_the_ai_service_of_an_address(url, service):
    assert browsers.ai_site(url) == service


def test_the_visits_to_ai_services_are_counted(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {"/Users/a/AppData/Local/Google/Chrome/User Data/Default/History": b"x"})
    events = [browsers.Event("visit", 10**18, url=u) for u in ("https://claude.ai/", "https://claude.ai/new", "https://grok.com/", "https://h.example/")]
    monkeypatch.setattr(browsers, "read", lambda *a, **k: ("History", events))
    result = ops.run_browser_history(session, _opts(), lambda m: None)
    assert [r["ai_service"] for r in result.rows] == ["Claude", "Claude", "Grok", None] and result.summary["ai_services"] == {"Claude": 2, "Grok": 1}
    assert any(n.startswith("rows with an address of an AI service, by ai_service: 2 Claude, 1 Grok. ") for n in result.notes)
    monkeypatch.setattr(browsers, "read", lambda *a, **k: ("History", events[3:]))
    result = ops.run_browser_history(session, _opts(), lambda m: None)
    assert [r["ai_service"] for r in result.rows] == [None]
    assert "ai_services" not in result.summary and not any("ai_service" in n for n in result.notes)


def test_a_copy_of_a_visit_to_an_ai_service_is_not_counted(tmp_path, monkeypatch):
    main, copy = (_index_dat([_url_record(f"{start} Mr. Evil@https://claude.ai/", FT, local)]) for start, local in (("Visited:", FT), (":2024030120240302:", FT - 5 * HOUR)))
    result = ops.run_browser_history(_session(tmp_path, monkeypatch, {f"{IE_HISTORY}/index.dat": main, f"{IE_HISTORY}/MSHist012024030120240302/index.dat": copy}), _opts(), lambda m: None)
    rows = [r for r in result.rows if r["ai_service"]]
    assert [bool(r["same_as"]) for r in rows] == [False, True] and result.summary["ai_services"] == {"Claude": 1}


def test_the_kinds_of_the_urls_are_counted(tmp_path, monkeypatch):
    """url_kind is on each row, counted in the summary, and a note names what is not a web site."""
    session = _session(tmp_path, monkeypatch, {"/Users/a/AppData/Local/Google/Chrome/User Data/Default/History": b"x"})
    events = [browsers.Event("visit", 10**18, url=u) for u in
              ("http://a.example/", "http://b.example/", "file:///C:/x", "file://nas/s/y")]
    monkeypatch.setattr(browsers, "read", lambda *a, **k: ("History", events))
    result = ops.run_browser_history(session, _opts(), lambda m: None)
    assert [r["url_kind"] for r in result.rows] == ["web", "web", "file", "file share"]
    assert result.summary["url_kinds"] == {"web": 2, "file": 1, "file share": 1}
    assert any(n.startswith("not web sites, by url_kind: 1 file, 1 file share.") for n in result.notes)


def test_a_visit_outside_the_years_that_can_be_read_is_listed_with_clock_corrected(tmp_path, monkeypatch):
    """The commit security review of a6da1186: a visit time past the year 9999 in a Chromium history ended the whole
    analysis with --clock-corrected; and without it, the time was printed with its end cut off."""
    db = tmp_path / "History"
    make_chrome(db)
    con = sqlite3.connect(db)
    con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (9,1,?,0,1)", (2**63 - 1,))
    con.commit()
    con.close()
    (tmp_path / "s").mkdir()
    session = _session(tmp_path / "s", monkeypatch, {CHROME: db.read_bytes()})
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: types.SimpleNamespace(rows=[]))
    plain = list(ops.run_browser_history(session, _opts(), lambda m: None).rows)
    opts = _opts()
    opts.clock_corrected = True
    rows = list(ops.run_browser_history(session, opts, lambda m: None).rows)
    assert len(rows) == len(plain) > 1
    far = [r for r in rows if r["time"] and r["time"].startswith("(out of range")]
    assert far and all(r["time"].endswith("ns since 1970)") for r in far)
    assert all(f"time: {ops.UNREAD_TIME}" in r["clock_note"] and r["time_corrected"] is None for r in far)


def test_clock_corrected_puts_the_corrected_time_beside_the_recorded_one(tmp_path, monkeypatch):
    """The MCP server's eval round r1204: browser-history had no --clock-corrected. A visit written while Windows'
    clock ran an hour fast keeps its recorded time, with the corrected one beside it; one outside the stretch is
    untouched; and the option is refused off NTFS, as timeline's is."""
    url = "http://search.msn.com:80/results.aspx?q=hacking"
    main = _index_dat([_url_record(f"Visited: Mr. Evil@{url}", FT, FT),
                       _url_record("Visited: Mr. Evil@http://later.example/", FT + 48 * HOUR, FT + 48 * HOUR)])
    session = _session(tmp_path, monkeypatch, {f"{IE_HISTORY}/index.dat": main})
    change = {"large": True, "wrong_since": "2024-03-01T06:00:00Z", "old_time": "2024-03-01T18:00:00Z",
              "jump_seconds": -3600.0, "logged_again": 0, "record": 7, "log": "System"}
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: types.SimpleNamespace(rows=[change]))
    opts = _opts()
    opts.clock_corrected = True
    result = ops.run_browser_history(session, opts, lambda m: None)
    rows = list(result.rows)
    inside = next(r for r in rows if r["host"] == "search.msn.com" and r["kind"] == "visit")
    later = next(r for r in rows if r["host"] == "later.example")
    assert inside["time"].startswith("2024-03-01T12:00:00") and inside["time_corrected"].startswith("2024-03-01T11:00:00")
    assert inside["clock_note"].startswith("time -3600 s (clock change, record 7)")
    # outside the stretch: not corrected, and said to be on a clock not known, as the volume shows a wrong one
    # elsewhere (the owner's choice of 2026-12-17, on the MCP server's round r1217)
    assert later["time_corrected"] is None and later["clock_note"].startswith("time: the clock here is not known")
    assert result.summary["clock_corrected"]["not known"] >= 1
    assert result.summary["clock_corrected"]["corrected"] >= 1
    assert "time_corrected" in next(iter(result.renderers["csv"](iter(()), {})))
    plain = list(ops.run_browser_history(session, _opts(), lambda m: None).rows)
    assert set(plain[0]) == set(ops.BROWSER_COLUMNS)                  # without the option: the columns as before
    session.volume.fs_type = "fat"
    with pytest.raises(SystemExit, match="NTFS"):
        ops.run_browser_history(session, opts, lambda m: None)


def test_a_time_before_1970_is_written_on_every_platform():
    """The engineering review's D-412 (2026-12-15): iso_ns used datetime.fromtimestamp, which Windows refuses before
    1970 (OSError), so a FILETIME between 1601 and 1970 came back None, and read_index_dat sliced that None: one
    such time lost the whole index.dat on Windows. Times are now made from the epoch by arithmetic, on every
    platform, and None is never sliced."""
    from cdexp import browsers

    assert browsers.iso_ns(-86_400 * 10**9) == "1969-12-31T00:00:00.000000Z"
    assert browsers.iso_ns(browsers.filetime_ns(1)) == "1601-01-01T00:00:00.000000Z"
    assert browsers.iso_ns(0) == "1970-01-01T00:00:00.000000Z"
    import datetime

    real = datetime.datetime

    class Windows(real):                 # Windows' fromtimestamp before 1970
        @classmethod
        def fromtimestamp(cls, t, tz=None):
            if t < 0:
                raise OSError(22, "Invalid argument")
            return real.fromtimestamp(t, tz)

    browsers.datetime.datetime = Windows
    try:
        assert browsers.iso_ns(-1_000_000_000) == "1969-12-31T23:59:59.000000Z"
    finally:
        browsers.datetime.datetime = real


def test_a_dirty_webcache_names_its_logs_and_how_recent_they_are(tmp_path, monkeypatch):
    """The MCP server's round r1216: a WebCache not shut down cleanly was read without its transaction logs, and the
    note said only that its newest changes may be missing. It now names the logs beside it and when the newest was
    written, so a reader can tell how far the missing changes may reach."""
    data = bytearray(_webcache())
    data[52:56] = (2).to_bytes(4, "little")         # DBFILEHDR.dbstate: dirty shutdown
    folder = WEBCACHE.rsplit("/", 1)[0]
    session = _session(tmp_path, monkeypatch, {WEBCACHE: bytes(data), folder + "/V01.log": bytes(4096),
                                               folder + "/V0100003.log": bytes(4096), folder + "/V01.chk": b"x"})
    session.index.db.execute("UPDATE entries SET mtime = ? WHERE name = 'V0100003.log'", (1_700_000_000 * 10 ** 9,))
    result = ops.run_browser_history(session, _opts(kinds=["download"]), lambda m: None)
    list(result.rows)
    said = " ".join(result.notes)
    assert "its 2 transaction log(s) beside it (V01*.log, 8192 bytes), not read" in said
    assert "V0100003.log, 2023-11-14T22:13:20" in said
    (tmp_path / "b").mkdir()
    clean = _session(tmp_path / "b", monkeypatch, {WEBCACHE: bytes(data)})
    result = ops.run_browser_history(clean, _opts(kinds=["download"]), lambda m: None)
    list(result.rows)
    assert "no transaction log (V01*.log) beside it in the index" in " ".join(result.notes)
    # our commit security review: found by name in a folder of many files, and a deleted log is said, not hidden
    (tmp_path / "c").mkdir()
    many = {WEBCACHE: bytes(data), **{f"{folder}/A{n:05d}.tmp": b"" for n in range(10_050)},
            folder + "/V01.log": bytes(10)}
    crowded = _session(tmp_path / "c", monkeypatch, many)
    crowded.index.db.execute("UPDATE entries SET deleted = 1 WHERE name = 'V01.log'")
    result = ops.run_browser_history(crowded, _opts(kinds=["download"]), lambda m: None)
    list(result.rows)
    assert "1 deleted one(s) listed there too" in " ".join(result.notes)


def test_the_accounts_a_url_names():
    """The MCP server's round r1224: a Yahoo sign-up page's address held the account ID, and only reading every URL
    found it. Strict: a bare id or an ad tracker's uid is no account."""
    named = browsers.url_accounts
    assert named("http://edit.yahoo.com/config/id_check?.fn=Greg&.ln=E&.id=mrevil2000&.u=8g") == [(".id", "mrevil2000")]
    assert named("https://accounts.google.com/ServiceLogin?continue=x&Email=a.b%40gmail.com#identifier") == \
        [("Email", "a.b@gmail.com")]
    assert named("https://x.test/a?login_hint=bob&User-Name=al+b&q=carol@example.org") == \
        [("login_hint", "bob"), ("User-Name", "al b"), ("q", "carol@example.org")]
    assert named("https://x.test/#/signin?user=dave") == [("user", "dave")]
    assert named("ftp://erin:secret@files.test/a") == [("(user)", "erin")]              # never the password
    for url in ("http://x.test/?id=3365&uid=4516626952305582421&client_id=99", "http://x.test/?login=true&user=1&email=",
                "http://x.test/?password=hunter2&pass=a", "http://x.test/login?returnTo=/a", "http://[bad?user=bob",
                "http://x.test/?user=https://y.test/", "file:///C:/a@b.txt", None, "", "user=bob\x00"):
        assert not [v for _, v in named(url) if v != "bob"], url
    assert named("http://x.test/?user=a%0Ab") == []                                     # a control character
    assert len(named("http://x.test/?" + "&".join(f"user=n{i}" for i in range(50_000)))) == browsers.MAX_URL_ACCOUNTS
    assert named("http://x.test/?q=" + "a@" * 30_000) == []


def test_the_accounts_are_summed_once_a_visit(tmp_path, monkeypatch):
    path = "/Users/alice/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat"
    at = 1_700_000_000 * 10**9
    events = [browsers.Event(kind, at + n * 10**10, url=url) for n, (kind, url) in enumerate((
        ("visit", "https://m.test/?login=Bob"), ("visit", "https://m.test/a?login=bob"),
        ("search", "https://m.test/a?login=bob"), ("visit", "https://m.test/?q=1"), ("visit", "https://n.test/?user=eve"), ("visit", "https://n.test/?q=eve%20|%20user=bob&nick=a%20|%20user=bob")))]
    monkeypatch.setattr(browsers, "read", lambda data, wal, told, kinds, path="": ("webcache", list(events)))

    def run():
        folder = tmp_path / str(len(list(tmp_path.iterdir())))
        folder.mkdir()
        result = ops.run_browser_history(_session(folder, monkeypatch, {path: b"webcache"}), _opts(), lambda m: None)
        return list(result.rows), result
    rows, result = run()
    assert [r["url_accounts"] for r in rows] == ["login=Bob", "login=bob", "login=bob", None, "user=eve",
                                                 "nick=a %7C user=bob"]      # a value's own bar makes no second account
    assert result.summary["url_accounts"] == [
        {"account": "Bob", "parameter": "login", "host": "m.test", "rows": 2, "first": "2023-11-14T22:13:20.000000Z",
         "last": "2023-11-14T22:13:30.000000Z"},
        {"account": "a | user=bob", "parameter": "nick", "host": "n.test", "rows": 1,
         "first": "2023-11-14T22:14:10.000000Z", "last": "2023-11-14T22:14:10.000000Z"},
        {"account": "eve", "parameter": "user", "host": "n.test", "rows": 1, "first": "2023-11-14T22:14:00.000000Z",
         "last": "2023-11-14T22:14:00.000000Z"}]
    assert any(n.startswith("3 account name(s)") and "not proof" in n for n in result.notes)
    monkeypatch.setattr(ops, "MAX_ACCOUNTS_COUNTED", 1)
    rows, result = run()
    assert len(result.summary["url_accounts"]) == 1 and any("2 more row(s) name others" in n for n in result.notes)


def test_visits_once_leaves_the_marked_copies_out(tmp_path, monkeypatch):
    """The MCP server's round r1216: each IE visit was listed up to three times (History and the daily and weekly
    MSHist copies) with no switch to see each once. --visits-once leaves the rows marked same_as out, and says how
    many; without it every copy is listed, marked."""
    session = _session(tmp_path, monkeypatch, {WEBCACHE: _webcache()})
    every = ops.run_browser_history(session, _opts(path=["/users/john"], search_urls=True), lambda m: None)
    all_rows = list(every.rows)
    once = ops.run_browser_history(session, _opts(path=["/users/john"], visits_once=True, search_urls=True), lambda m: None)
    rows = list(once.rows)
    assert len(all_rows) - len(rows) == 10 + 15 + 4 and not any(r["same_as"] for r in rows)  # MSHist, Low/Medium, searches
    assert any("visits_once: 29 of them left out" in n for n in once.notes)
    assert any("(visits_once leaves them out)" in n for n in every.notes)


def test_a_webcache_containers_local_time_is_put_on_utc(tmp_path, monkeypatch):
    """The engineering review's D-435 (2026-12-15): run_browser_history called localised() only when a visit had a
    local time and no UTC one, but WebCache's daily and weekly visits carry a UTC time and keep their container's
    local ModifiedTime in state_local_ns: a WebCacheV01.dat never had that time's UTC said. It is said (here, that
    no zone of record is known to give it)."""
    path = "/Users/alice/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat"
    session = _session(tmp_path, monkeypatch, {path: b"webcache"})
    session.zone = lambda: None
    visit = browsers.Event("visit", 1_700_000_000 * 10**9, url="https://example.test/",
                           state="daily container, modified 2023-11-14T22:13:20Z (local)",
                           state_local_ns=1_700_000_000 * 10**9)
    monkeypatch.setattr(browsers, "read", lambda data, wal, told, kinds, path="": ("webcache", [visit]))
    rows = list(ops.run_browser_history(session, _opts(), lambda m: None).rows)
    assert len(rows) == 1 and "no UTC given" in rows[0]["state"], rows


def test_a_visit_in_the_low_and_medium_history_containers_is_one(tmp_path, monkeypatch):
    """The MCP server's round r1217, on a Windows 7 PC with IE in Protected Mode: one WebCache holds two History
    containers, partition L (Low integrity, History\\Low\\History.IE5) and M (Medium), and IE copies a visit from one
    to the other. Both named History, they were taken for one container and never matched, and their AccessedTime is
    when the copy was made, 1.7 s apart. The visit's ModifiedTime matches: the Medium copy names the Low one
    (same_as); a URL whose two ModifiedTimes are 16 s apart is two visits, both kept."""
    path = "/Users/alice/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat"
    session = _session(tmp_path, monkeypatch, {path: b"webcache"})
    session.zone = lambda: None
    s = 10**9
    low, medium = "History (container 6, partition L)", "History (container 2, partition M)"

    def visit(where, url, accessed, modified):
        return browsers.Event("visit", accessed, url=url, transition=where, user="alice", modified_ns=modified)
    events = [visit(low, "https://a.test/", 1000 * s, 500 * s), visit(medium, "https://a.test/", 1000 * s + 1_700_000_000,
                                                                      500 * s + 16_000_000),
              visit(low, "https://b.test/", 1000 * s, 600 * s), visit(medium, "https://b.test/", 1000 * s + 1_700_000_000,
                                                                      616 * s)]
    monkeypatch.setattr(browsers, "read", lambda data, wal, told, kinds, path="": ("webcache", events))
    rows = list(ops.run_browser_history(session, _opts(), lambda m: None).rows)
    marked = {(r["url"], r["transition"]): r["same_as"] for r in rows}
    assert marked[("https://a.test/", medium)] == f"{path} ({low})" and marked[("https://a.test/", low)] is None
    assert marked[("https://b.test/", medium)] is None and marked[("https://b.test/", low)] is None


def test_a_weekly_mshist_copy_is_matched_on_its_modified_time_put_on_utc(tmp_path, monkeypatch):
    """The MCP server's round r1217: a weekly MSHist container's AccessedTime is when the week was rolled up, a day
    after the visit, so its copy of a History visit was never matched; its ModifiedTime is the visit on the
    machine's clock. Put on UTC by the zone of record it matches the History row's ModifiedTime, and the copy names
    History's Low container. With no zone of record nothing is matched on a guess."""
    import zoneinfo

    from cdexp import zoneofrecord

    path = "/Users/alice/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat"
    s = 10**9
    low, weekly = "History (container 6, partition L)", "MSHist012015031620150323 (container 15, partition M)"

    def run(zone):
        session = _session(tmp_path / str(zone is None), monkeypatch, {path: b"webcache"})
        session.zone = lambda: zone
        visit = 1_426_950_000 * s          # 2015-03-21T15:00Z, a day the weekly container's name holds
        history = browsers.Event("visit", visit + 900 * s, url="https://a.test/", transition=low, user="alice",
                                 modified_ns=visit)
        rolled = browsers.Event("visit", visit + 90_000 * s, url="https://a.test/", transition=weekly, user="alice",
                                state="modified (local time)", state_local_ns=visit - 4 * 3600 * s)   # New York, EDT
        # and one in a container whose name's days do not hold it: not taken for a copy (the commit security review
        # of bb0a26cb: a ModifiedTime alone can be changed)
        stray = browsers.Event("visit", visit + 95_000 * s, url="https://a.test/", user="alice",
                               transition="MSHist012014010620140113 (container 16, partition M)",
                               state="modified (local time)", state_local_ns=visit - 4 * 3600 * s)
        monkeypatch.setattr(browsers, "read", lambda data, wal, told, kinds, path="": ("webcache", [history, rolled, stray]))
        return {r["transition"]: r["same_as"] for r in ops.run_browser_history(session, _opts(), lambda m: None).rows}

    (tmp_path / "False").mkdir()
    (tmp_path / "True").mkdir()
    eastern = zoneofrecord.Zone("America/New_York", "a test", zoneinfo.ZoneInfo("America/New_York"))
    found = run(eastern)
    assert found[weekly] == f"{path} ({low})" and found[low] is None
    assert found["MSHist012014010620140113 (container 16, partition M)"] is None
    assert run(None)[weekly] is None


def test_a_search_titled_with_another_searchs_results_says_so():
    """The MCP server's round r1217, on a Windows 7 PC's Chrome: "intellectual property theft" came titled "how to
    leak a secret - Google Search", read as a wrong pairing. Chromium keeps one title per URL row, the page's last,
    which a later search in the same page (Google Instant) set: said in state. A title for these terms, or not a
    results page's, says nothing."""
    other = browsers.title_of_another_search("how to leak a secret - Google Search", "intellectual property theft")
    assert other.startswith("its title is a results page for other terms ('how to leak a secret')")
    assert browsers.title_of_another_search("Intellectual  Property Theft - Google Search", "intellectual property theft") is None
    assert browsers.title_of_another_search("A news story", "intellectual property theft") is None
    assert browsers.title_of_another_search("cats - Bing", "dogs") is not None
    # what a crafted History file can hold instead of text: nothing said, nothing raised (the commit security review)
    for title, terms in ((b"x - Google Search", "y"), (7, "y"), ("x - Google Search", b"y"), ("x - Google Search", 3)):
        assert browsers.title_of_another_search(title, terms) is None


def test_the_clock_is_said_not_known_only_where_the_volume_shows_it_wrong_somewhere():
    """The owner's choice of 2026-12-17: outside every stretch a volume shows on a wrong clock, a time is said to be
    on a clock not known, never corrected; on a volume that shows no wrong clock at all, nothing is said."""
    assert ops.clock_unknown([]) is None
    said = ops.clock_unknown([{"error": 10_794 * 10**9, "log": "System", "inferred": False},
                              {"error": -60 * 10**9, "log": "System", "inferred": True}])
    assert said.startswith("the clock here is not known") and "+10794 s, logged in System" in said
    assert said.endswith("not corrected")


def test_a_chrome_search_in_the_url_fragment_is_derived_from_its_visit(tmp_path):
    """The MCP server's round r1217 (Data Leakage PC): search_terms was empty on every Chrome search run on Google's
    page itself (https://www.google.com/#q=...): Chrome keeps only address-bar searches in keyword_search_terms, and
    cdexp derived none from Chrome's visits. A fragment search is derived from its visit; the keyword table's search
    (whose terms are in the query) is not given twice, and a query-only results page with no keyword row is not
    derived (Chrome's own table speaks for those)."""
    path = tmp_path / "History"
    make_chrome(path)
    con = sqlite3.connect(path)
    con.execute("INSERT INTO urls VALUES (3,'https://www.google.com/#q=security+checkpoint+cd-r','',1,0,?,0)",
                (WEBKIT + 70_000_000,))
    con.execute("INSERT INTO urls VALUES (4,'https://www.google.com/search?q=no+keyword+row','',1,0,?,0)",
                (WEBKIT + 80_000_000,))
    con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (4,3,?,0,?)",
                (WEBKIT + 70_000_000, 0 | 0x30000000))
    con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (5,4,?,0,?)",
                (WEBKIT + 80_000_000, 0 | 0x30000000))
    con.commit()
    con.close()
    _, events, _ = _read(path, kinds=["search"])
    by_terms = {}
    for e in events:
        by_terms.setdefault(e.search_terms, []).append(e)
    assert set(by_terms) == {"cdexp forensics", "security checkpoint cd-r"}
    assert len(by_terms["cdexp forensics"]) == 1
    (fragment,) = by_terms["security checkpoint cd-r"]
    assert fragment.search_from == "decoded from the visit's URL: www.google.com's q parameter, in the fragment"


def test_a_webcache_local_time_takes_the_zone_the_system_log_names_for_then():
    """The MCP server's round r1218 (W10, 3 of 3 runs): WebCache local times written under Pacific time were put on UTC
    by today's zone of record (UTC), 7 hours off and against the row's own time. The zone the System log's uptime
    events name for then is used; where they name none for that time, the zone of record, said as possibly not the
    one in force."""
    import types
    import zoneinfo

    from cdexp import browsers, zoneofrecord

    day = 86_400 * 10**9
    import datetime

    local = int(datetime.datetime(2021, 4, 25, 7, 59, tzinfo=datetime.timezone.utc).timestamp()) * 10**9
    pacific = {"zone": "Pacific Standard Time", "offset": -420, "first": local + 7 * 3600 * 10**9 - 3 * day,
               "last": local + 7 * 3600 * 10**9 + 3 * day, "first_record": 1, "last_record": 9, "events": 7}
    utc_zone = zoneofrecord.Zone("UTC", "the volume's registry", _tz=zoneinfo.ZoneInfo("UTC"))

    def event():
        return types.SimpleNamespace(state="modified 2021-04-25T07:59:00.000000 (local time)", state_local_ns=local,
                                     modified_ns=None)
    seen = event()
    ops._state_in_utc(seen, utc_zone, [pacific])
    assert seen.modified_ns == local + 7 * 3600 * 10**9
    assert "= 2021-04-25T14:59:00.000000Z in UTC, by the zone the System log names for then, Pacific Standard " \
           "Time (UTC-07:00; its uptime" in seen.state
    # outside every run the log names: the zone of record, said as possibly not the one in force
    later = dict(pacific, first=pacific["first"] + 400 * day, last=pacific["last"] + 400 * day)
    other = event()
    ops._state_in_utc(other, utc_zone, [later])
    assert other.state.endswith("by the zone of record, UTC (the volume's registry; the System log names no zone for "
                                "then, so it may not be the one in force)")
    assert other.modified_ns == local
    # the uptime events give the standard bias only (480 for Pacific): with the zone's own rules, summer time is applied
    # (on the W10 image the bias alone put 2021-04-25 an hour off)
    standard_only = dict(pacific, offset=-480, rules=zoneofrecord.parse("America/Los_Angeles", "a test"))
    summer = event()
    ops._state_in_utc(summer, utc_zone, [standard_only])
    assert summer.modified_ns == local + 7 * 3600 * 10**9 
    assert "Pacific Standard Time (UTC-07:00 in daylight saving time; its uptime events" in summer.state
    # a run stamped by a clock set back since is not used
    jumped = event()
    ops._state_in_utc(jumped, utc_zone, [dict(pacific, out_of_order=5)])
    assert jumped.modified_ns == local


def _history(path, urls):
    """A Chromium History with one visit for each address, a minute apart by the number in front of it; an address with q= is a search."""
    con = sqlite3.connect(path)
    con.executescript(CHROME_SCHEMA)
    for n, url in urls:
        con.execute("INSERT INTO urls VALUES (?,?,?,1,0,?,0)", (n, url, "t", WEBKIT + n * 60_000_000))
        con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (?,?,?,0,0)", (n, n, WEBKIT + n * 60_000_000))
        if "q=" in url:
            con.execute("INSERT INTO keyword_search_terms VALUES (2,?,?,?)", (n, url.split("q=")[1], url.split("q=")[1]))
    con.commit()
    con.close()
    return path.read_bytes()


EDGE = "/Users/alice/AppData/Local/Microsoft/Edge/User Data"
A, B, C_, D = (1, "https://a.test/"), (2, "https://b.test/"), (3, "https://www.google.com/search?q=gone"), (4, "https://www.google.com/search?q=here")


def _older(tmp_path, monkeypatch, **options):
    made = {f"{EDGE}/Default/History": [A, D], f"{EDGE}/Snapshots/99.0.1.2/Default/History": [A, B], f"{EDGE}/Snapshots/158.0.1.2/Default/History": [A, B, C_, D],
            f"{EDGE}/Profile 1/History": [B]}
    folder = tmp_path / str(len(list(tmp_path.iterdir())))
    folder.mkdir()
    session = _session(folder, monkeypatch, {path: _history(folder / f"h{n}", urls) for n, (path, urls) in enumerate(made.items())})
    opts = _opts(**{k: v for k, v in options.items() if k != "limit"})
    result = ops.run_browser_history(session, opts, lambda m: None)
    return list(result.rows), result


def test_a_visit_in_an_older_copy_of_the_history_is_listed_once_and_what_was_removed_since_stands_out(tmp_path, monkeypatch):
    """Edge keeps three older copies of a profile's files. They were listed as if each were a history of its own, so one visit came four times."""
    rows, result = _older(tmp_path, monkeypatch)
    live, newer, old = f"{EDGE}/Default/History", f"{EDGE}/Snapshots/158.0.1.2/Default/History", f"{EDGE}/Snapshots/99.0.1.2/Default/History"
    got = {(r["database"], r["kind"], r["url"]): (r["same_as"], r["older_copy"]) for r in rows}
    assert {r["browser"] for r in rows} == {"Edge"} and {r["profile"] for r in rows} == {"Default", "Profile 1"}
    assert got[live, "visit", A[1]] == (None, None) and got[f"{EDGE}/Profile 1/History", "visit", B[1]] == (None, None)
    assert got[newer, "visit", A[1]] == (live, "158.0.1.2") and got[newer, "visit", B[1]] == (None, "158.0.1.2") and got[newer, "visit", C_[1]] == (None, "158.0.1.2")
    assert got[old, "visit", A[1]] == (live, "99.0.1.2") and got[old, "visit", B[1]] == (newer, "99.0.1.2")          # 158 is newer than 99
    assert got[newer, "search", C_[1]] == (None, "158.0.1.2") and got[newer, "search", D[1]] == (live, "158.0.1.2")
    assert result.summary["older_copies"] == 2 and result.summary["only_in_older_copies"] == 3 and "same_as" not in result.summary
    assert any(f"{newer}: 3 event(s) that are in no newer one" in n and f"{old}: 0 event(s)" in n for n in result.notes)
    assert not any("Internet Explorer event(s)" in n for n in result.notes)
    rows, result = _older(tmp_path, monkeypatch, visits_once=True)
    assert sorted((r["kind"], r["url"]) for r in rows if "/Snapshots/" in r["database"]) == [("search", C_[1]), ("visit", B[1]), ("visit", C_[1])]
    assert any("5 of them left out" in n for n in result.notes)
    monkeypatch.setattr("cdexp.analyses.records.MAX_COPY_KEYS", 1)
    rows, result = _older(tmp_path, monkeypatch)
    assert any("past the first 1 of profiles with older copies were not compared" in n for n in result.notes)


def _places(tmp_path, monkeypatch, made):
    """The databases whose rows are no copy of another, with each one's addresses."""
    session = _session(tmp_path, monkeypatch, {path: _history(tmp_path / f"h{n}", urls) for n, (path, urls) in enumerate(made.items())})
    result = ops.run_browser_history(session, _opts(kinds=["visit"]), lambda m: None)
    return sorted((r["database"].removeprefix(EDGE), r["url"]) for r in result.rows if not r["same_as"]), result


def test_the_newest_older_copy_comes_first(tmp_path, monkeypatch):
    made = {f"{EDGE}/Snapshots/{version}/Default/History": [A] for version in ("99.0.9", "158.0.9", "158.0.10", "157.0.11")}
    assert _places(tmp_path, monkeypatch, made)[0] == [("/Snapshots/158.0.10/Default/History", A[1])]


def test_only_the_same_visit_of_the_same_profile_is_a_copy(tmp_path, monkeypatch):
    other = (A[0], "https://other.test/")
    made = {f"{EDGE}/Default/History": [other], f"{EDGE}/Profile 1/History": [A], f"{EDGE}/Snapshots/158.0/Default/History": [A, B], f"{EDGE}/Snapshots/158.0/Profile 1/History": [A]}
    assert _places(tmp_path, monkeypatch, made)[0] == [("/Default/History", other[1]), ("/Profile 1/History", A[1]),
                                                       ("/Snapshots/158.0/Default/History", A[1]), ("/Snapshots/158.0/Default/History", B[1])]


def test_a_visit_that_an_older_copy_has_twice_is_no_copy_of_itself(tmp_path, monkeypatch):
    path = f"{EDGE}/Snapshots/158.0/Default/History"
    _history(tmp_path / "twice", [A])
    con = sqlite3.connect(tmp_path / "twice")
    con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (9,1,?,0,0)", (WEBKIT + 60_000_000,))
    con.commit()
    con.close()
    session = _session(tmp_path, monkeypatch, {path: (tmp_path / "twice").read_bytes()})
    assert [r["same_as"] for r in ops.run_browser_history(session, _opts(), lambda m: None).rows] == [None, None]


def test_a_profile_with_no_older_copy_holds_nothing_to_compare(tmp_path, monkeypatch):
    monkeypatch.setattr("cdexp.analyses.records.MAX_COPY_KEYS", 0)
    got, result = _places(tmp_path, monkeypatch, {f"{EDGE}/Default/History": [A]})
    assert len(got) == 1 and not any("were not compared" in n for n in result.notes) and "older_copies" not in result.summary


def test_an_older_copy_has_the_name_of_its_browser():
    assert browsers.browser_of("/Users/ann/AppData/Local/Packages/MSTeams_8/LocalCache/MSTeams/EBWebView/Snapshots/158.0/Default/History") == "Chromium-based (MSTeams)"
    assert browsers.browser_of("/Default/History", profile=True) == "Chromium-based" and browsers.browser_of("/History", profile=True) == "Chromium-based"


def test_a_search_that_was_removed_is_not_hidden_in_one_that_is_still_there(tmp_path, monkeypatch):
    still, gone = (1, "https://www.google.com/search?q=same"), (2, "https://www.google.com/search?q=same")
    session = _session(tmp_path, monkeypatch, {f"{EDGE}/Default/History": _history(tmp_path / "a", [still]),
                                               f"{EDGE}/Snapshots/158.0/Default/History": _history(tmp_path / "b", [still, gone])})
    rows = [r for r in ops.run_browser_history(session, _opts(kinds=["search"]), lambda m: None).rows if r["older_copy"]]
    assert sorted(bool(r["same_as"]) for r in rows) == [False, True]


def test_search_once_does_not_hide_a_removed_search(tmp_path, monkeypatch):
    """From a commit's security review: the older copy's two searches became one before they were compared, and that one had the time of the one still there."""
    first, second = (1, "https://www.google.com/search?q=same"), (5, "https://www.google.com/search?q=same")
    session = _session(tmp_path, monkeypatch, {f"{EDGE}/Default/History": _history(tmp_path / "a", [first]), f"{EDGE}/Snapshots/158.0/Default/History": _history(tmp_path / "b", [first, second])})
    result = ops.run_browser_history(session, _opts(kinds=["search"], search_once=True), lambda m: None)
    rows = list(result.rows)
    assert [(bool(r["older_copy"]), r["time"], r["times_seen"]) for r in rows] == [(False, "2024-03-01T12:01:00.000000Z", 1), (True, "2024-03-01T12:05:00.000000Z", 1)]
    assert result.summary["only_in_older_copies"] == 1 and result.summary["searches_merged"] == 1


@pytest.mark.parametrize(("path", "program"), [
    ("/Users/ann/AppData/Local/ms-playwright-mcp/mcp-chrome-1a2b3c4/Default/History", "Playwright MCP"), ("/home/ann/.cache/ms-playwright-mcp/mcp-chrome/Default/History", "Playwright MCP"),
    ("/Users/ann/.cache/chrome-devtools-mcp/chrome-profile/Default/History", "Chrome DevTools MCP"), ("/Users/ann/AppData/Local/Temp/browser-use-chrome-x1/Default/History", "browser-use"),
    ("/Users/ann/.gemini/antigravity-browser-profile/Default/History", "Antigravity"), ("/tmp/puppeteer_dev_chrome_profile-a/Default/History", "Puppeteer"),
    ("/tmp/playwright_chromiumdev_profile-a/Default/History", "Playwright")])
def test_the_history_of_an_agent_s_own_browser_is_read_and_named(tmp_path, monkeypatch, path, program):
    session = _session(tmp_path, monkeypatch, {path: _history(tmp_path / "h", [A]), f"{EDGE}/Default/History": _history(tmp_path / "i", [B])})
    result = ops.run_browser_history(session, _opts(), lambda m: None)
    assert {(r["url"], r["browser"], r["driven_by"]) for r in result.rows} == {(A[1], f"Chromium-based ({program})", program), (B[1], "Edge", None)}
    assert result.summary["driven_by"] == {program: 1} and "other_places" not in result.summary
    assert any("copy of a person's profile" in n for n in result.notes) is (program == "browser-use")


def test_the_agent_s_firefox_is_firefox():
    path = "/Users/ann/AppData/Local/ms-playwright-mcp/mcp-firefox-1a2b3c4/places.sqlite"
    assert browsers.browser_of(path) == "Firefox" and browsers.driven_by(path) == "Playwright MCP" and browsers.driven_by(CHROME) is None
    assert browsers.driven_by("/Users/ann/not-ms-playwright-mcp/x/History") is None


@pytest.mark.parametrize(("beside", "browser"), [(("Preferences", "Favicons"), "Chromium-based (kiosk)"), (("preferences", "WEB DATA"), "Chromium-based (kiosk)"),
                                                 (("Preferences",), None), (("Preferences", "notes.txt"), None), ((), None),
                                                 (("Preferences", "Favicons/x"), None), (("Preferences", "PREFERENCES"), None)])
def test_a_profile_at_an_unknown_place_is_known_by_the_files_beside_its_history(tmp_path, monkeypatch, beside, browser):
    session = _session(tmp_path, monkeypatch, {"/opt/kiosk/Default/History": _history(tmp_path / "h", [A]), **{f"/opt/kiosk/Default/{name}": b"x" for name in beside}})
    result = ops.run_browser_history(session, _opts(), lambda m: None)
    assert [r["browser"] for r in result.rows] == ([browser] if browser else []) and any("/opt/kiosk" in n or "not looked at" in n for n in result.notes) is (browser is None)


@pytest.mark.parametrize(("path", "copy"), [("/a/Snapshots/158.0.1/Default/History", ("/a/Default/History", "158.0.1")), ("/a/SNAPSHOTS/9/P 1/history", ("/a/P 1/history", "9")),
                                            ("/a/Snapshots/x/Default/History", None), ("/a/Snapshots/158/History", None), ("/a/Snapshots/158.0/Default/b/History", None)])
def test_what_is_an_older_copy(path, copy):
    assert browsers.snapshot_of(path) == copy


TOR = "/Users/alice/Desktop/Tor Browser/Browser/TorBrowser"


@pytest.mark.parametrize("path,browser", [
    ("/Users/ann/AppData/Local/Packages/TheBrowserCompany.Arc_x/LocalCache/Local/Arc/User Data/Default/History", "Chromium-based (Arc)"),
    ("/Users/ann/AppData/Local/Packages/MSTeams_8wekyb3d8bbwe/LocalCache/Microsoft/MSTeams/EBWebView/WV2Profile_tfw/History", "Chromium-based (MSTeams)"),
    ("/Users/ann/AppData/Local/Microsoft/Copilot/User Data/Profile 1/History", "Microsoft Copilot"),
    ("/Users/ann/AppData/Local/Microsoft/Copilot/Other/Default/History", "Microsoft Copilot"), ("/Users/ann/Microsoft/Copilots/x/Default/History", None),
    ("/App/User Data/Default/History", "Chromium-based (App)"), ("/Users/ann/AppData/Local/Google/Chrome/User Data/Default/History", "Chrome"),
    ("/User Data/Default/History", None), ("/Users/ann/User Data/History", None), ("/Users/ann/App/User Data/a/b/History", None), ("/History", None)])
def test_a_chromium_profile_of_an_unknown_maker_is_known_by_its_folders(path, browser):
    """The Windows audit of 2027-01-01: Arc's history and that of a page in Teams were named and not read."""
    assert browsers.browser_of(path) == browser


def _tor(tmp_path, monkeypatch, extra, name, **kw):
    contents = {f"{TOR}/Data/Browser/profile.default/bookmarks.html": b"x", f"{TOR}/Data/Tor/torrc": b""} | extra
    folder = tmp_path / name
    folder.mkdir()
    session = _session(folder, monkeypatch, contents)
    if kw.pop("deleted", None):
        session.index.db.execute("UPDATE entries SET deleted = 1 WHERE name = 'prefs.js'")
    result = ops.run_browser_history(session, _opts(**kw), lambda m: None)
    rows = list(result.rows)
    return rows, result.summary.get("tor_browsers"), [n for n in result.notes if "Tor Browser at" in n]


def test_a_tor_browser_that_was_never_started_is_said(tmp_path, monkeypatch):
    """The MCP server's round r1224: Tor Browser was installed on the Windows 10 image and never started, and
    browser-history said nothing of it."""
    rows, (tor,), (note,) = _tor(tmp_path, monkeypatch, {}, "unused")
    assert rows == [] and (tor["path"], tor["user"], tor["started"], tor["history"]) == (TOR, "alice", False, False)
    assert "its profile was not used" in note
    prefs = {f"{TOR}/Data/Browser/profile.default/prefs.js": b"x", f"{TOR}/Data/Tor/state": b"x"}
    _, (tor,), (note,) = _tor(tmp_path, monkeypatch, prefs, "started")
    assert tor["started"] is True and tor["written_at_start"] == ["prefs.js", "state"]
    assert "started at least once (prefs.js, state written)" in note and "no history database says" in note
    del prefs[f"{TOR}/Data/Tor/state"]
    _, (tor,), (note,) = _tor(tmp_path, monkeypatch, prefs, "gone", deleted=True)
    assert tor["started"] is None and "only deleted files show it was started (prefs.js)" in note
    make_firefox(tmp_path / "places.sqlite")
    history = {f"{TOR}/Data/Browser/profile.default/places.sqlite": (tmp_path / "places.sqlite").read_bytes()}
    rows, (tor,), (note,) = _tor(tmp_path, monkeypatch, history, "history")
    assert {r["browser"] for r in rows} == {"Tor Browser"} and tor["history"] and "few visits in its database" in note
    # a folder named: only those under it; a TorBrowser folder with no Data is not one
    assert _tor(tmp_path, monkeypatch, {}, "under", path=["/users/ALICE/Desktop"])[1]
    assert _tor(tmp_path, monkeypatch, {"/Users/bob/x": b""}, "elsewhere", path=["/Users/bob"])[1] is None
    monkeypatch.setattr(browsers, "MAX_TOR_ENTRIES", 1)
    assert _tor(tmp_path, monkeypatch, {}, "many")[1][0]["started"] is None


def test_ad_hosts_are_matched_by_whole_names():
    for host, want in (("googleads.g.doubleclick.net", "doubleclick.net"), ("DoubleClick.net.", "doubleclick.net"),
                       ("notdoubleclick.net", None), ("doubleclick.net.example.org", None), ("trc.taboola.com", "trc.taboola.com"),
                       ("www.taboola.com", None), ("ad.turn.com", "ad.turn.com"), ("turn.com", None), ("net", None),
                       ("", None), (None, None), ("192.168.1.1", None)):
        assert browsers.ad_domain(host) == want, host
    guide = (Path(__file__).resolve().parents[1] / "docs" / "user-guide" / "cli.md").read_text(encoding="utf-8")
    assert not [d for d in browsers.AD_DOMAINS if f"`{d}`" not in guide]          # what is left out is listed


def test_ad_hosts_are_left_out_only_when_asked_and_counted(tmp_path, monkeypatch):
    """The MCP server's round r1224: a filter for browser-history's advertising and tracking hosts, on Windows 7's Internet
    Explorer 37 of 618 rows."""
    db = tmp_path / "History"
    make_chrome(db)
    con = sqlite3.connect(db)
    con.execute("INSERT INTO urls VALUES (30,'https://ad.doubleclick.net/click','Ad',1,0,?,0)", (WEBKIT,))
    con.execute("INSERT INTO urls VALUES (31,'https://notdoubleclick.net/','Not',1,0,?,0)", (WEBKIT,))
    con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (40,30,?,0,1)", (WEBKIT,))
    con.execute("INSERT INTO visits (id,url,visit_time,from_visit,transition) VALUES (41,31,?,0,1)", (WEBKIT,))
    con.execute("UPDATE downloads SET tab_url = 'https://ad.doubleclick.net/file.exe'")
    con.execute("UPDATE downloads_url_chains SET url = 'https://ad.doubleclick.net/file.exe'")
    con.commit()
    con.close()
    session = _session(tmp_path, monkeypatch, {CHROME: db.read_bytes()})

    def run(**kw):
        opts = _opts()
        opts.__dict__.update(kw)
        result = ops.run_browser_history(session, opts, lambda m: None)
        return list(result.rows), result
    every, plain = run()
    assert "ad_hosts_left_out" not in plain.summary and not any("no_ad_hosts" in n for n in plain.notes)
    rows, result = run(no_ad_hosts=True)
    assert len(rows) == len(every) - 1 == result.summary["shown"]
    assert {(r["kind"], r["host"]) for r in rows if "doubleclick" in (r["host"] or "")} == {
        ("visit", "notdoubleclick.net"), ("download", "ad.doubleclick.net")}      # a download is evidence whatever its host
    assert result.summary["ad_hosts_left_out"] == {"doubleclick.net": 1}
    assert any("no_ad_hosts: 1 visit(s)" in n and "(1 doubleclick.net)" in n for n in result.notes)


def test_no_ad_hosts_is_an_option_of_both():
    from cdexp import cli
    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    assert cli.build_parser().parse_args(["browser-history", "--no-ad-hosts", "d"]).no_ad_hosts is True
    assert cli.build_parser().parse_args(["browser-history", "d"]).no_ad_hosts is False
    assert analysis.Analyses._options("browser-history", {"no_ad_hosts": True}).no_ad_hosts is True
    assert analysis.Analyses._options("browser-history", {}).no_ad_hosts is False
    with pytest.raises(ApiError):
        analysis.Analyses._options("browser-history", {"no_ad_hosts": "yes"})


def test_a_time_past_64_bits_does_not_end_the_history(tmp_path, monkeypatch):
    """The commit review of the Tor Browser note: the index keeps such a time as text, and iso_ns raised on it."""
    make_chrome(tmp_path / "History")
    contents = {f"{TOR}/Data/Tor/torrc": b"", CHROME: (tmp_path / "History").read_bytes()}
    session = _session(tmp_path, monkeypatch, contents)
    for value in (str(1 << 70), 1e30, "junk"):
        session.index.db.execute("UPDATE entries SET btime = ? WHERE name = 'TorBrowser'", (value,))
        result = ops.run_browser_history(session, _opts(), lambda m: None)
        assert len(list(result.rows)) == 5 and result.summary["tor_browsers"][0]["started"] is False, value
    monkeypatch.setattr(browsers, "tor_browsers", lambda *a: (_ for _ in ()).throw(ValueError("crafted")))
    result = ops.run_browser_history(session, _opts(), lambda m: None)
    assert len(list(result.rows)) == 5 and any("Tor Browser folders were not looked for: " in n for n in result.notes)


def test_a_second_data_folder_hides_no_use_of_tor(tmp_path, monkeypatch):
    """A folder "DATA" beside "Data", which a case-sensitive folder can hold: the first was the only one walked."""
    for n, (empty, used) in enumerate((("DATA", "Data"), ("Data", "data"))):
        extra = {f"{TOR}/{empty}/x": b"", f"{TOR}/{used}/Tor/state": b"x"}
        _, (tor,), (note,) = _tor(tmp_path, monkeypatch, extra, f"twice{n}")
        assert tor["started"] is True and tor["data_folders"] == 2 and "2 folders named Data" in note


def test_a_host_of_many_labels_costs_no_more():
    """The commit review of --no-ad-hosts: every suffix of the host was joined, quadratic in its labels."""
    class Counted(frozenset):
        asked = 0

        def __contains__(self, item):
            Counted.asked += 1
            return super().__contains__(item)
    counted = Counted(browsers.AD_DOMAINS)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(browsers, "AD_DOMAINS", counted)
        assert browsers.ad_domain("a." * 100 + "doubleclick.net") == "doubleclick.net"
        assert browsers.ad_domain("a." * 100 + "example.org") is None and Counted.asked <= 6
        asked = Counted.asked
        assert browsers.ad_domain("a." * 5000 + "doubleclick.net") is None and Counted.asked == asked   # no DNS name
    assert browsers.ad_domain("x." * 119 + "doubleclick.net") == "doubleclick.net"                      # 253 characters


def test_tor_folders_are_a_few_and_each_once(tmp_path, monkeypatch):
    second = TOR.replace("TorBrowser", "Other/TorBrowser")
    session = _session(tmp_path, monkeypatch, {f"{TOR}/Data/Tor/torrc": b"", f"{second}/Data/Tor/torrc": b""})
    index = session.index
    columns = [c[1] for c in index.db.execute("PRAGMA table_info(entries)")]
    row = dict(index.db.execute("SELECT * FROM entries WHERE name = 'TorBrowser' ORDER BY path").fetchone())
    row |= {"deleted": 1} | ({"id": 10**6} if "id" in columns else {})          # a deleted entry of the same path
    index.db.execute(f"INSERT INTO entries ({', '.join(columns)}) VALUES ({', '.join('?' * len(columns))})",
                     [row[c] for c in columns])
    found, more = browsers.tor_browsers(index)
    assert len(found) == 2 and len({f["path"] for f in found}) == 2 and more is False
    monkeypatch.setattr(browsers, "MAX_TOR", 1)
    found, more = browsers.tor_browsers(index)
    assert len(found) == 1 and more is True


@pytest.mark.parametrize(("url", "terms", "known"), [
    ("https://www.google.co.jp/search?ie=Shift_JIS&q={}".format(quote("日本語 検索".encode("cp932"))), "日本語 検索", "read as cp932, which the address names"),
    ("https://search.yahoo.co.jp/search?p={}&ei=EUC-JP".format(quote("日本語".encode("euc_jp"))), "日本語", "read as euc_jp, which the address names"),
    ("https://www.google.co.jp/search?ie=ISO-2022-JP&q={}".format(quote("日本語".encode("iso2022_jp"))), "日本語", "read as iso2022_jp"),
    ("http://www.baidu.com/s?wd={}".format(quote("电脑 取证".encode("gbk"))), "电脑 取证", "read as gb18030, which is a guess"),
    ("http://www.baidu.com/s?ie=utf-8&wd={}".format(quote("电脑")), "电脑", None),
    ("http://yandex.ru/yandsearch?text={}".format(quote("отчёт".encode("cp1251"))), "отчёт", "read as cp1251, which is a guess"),
    ("http://yandex.ru/yandsearch?text={}".format(quote("отчёт")), "отчёт", None),
    ("http://www.google.de/search?q=caf%E9", "café", "read as cp1252, which is a guess"),
    ("https://www.google.com/search?ei=AbCdEf-12&q=caf%C3%A9+au+lait", "café au lait", None),
    ("https://www.google.com/search?ie=ISO-8859-1&q=plain", "plain", None),
    ("https://www.google.com/search?ie=Shift_JIS&q=%E3%81%82%E3%81%82%FF", "ああ\ufffd", None),                    # not that, and UTF-8 but for one byte
    ("https://www.google.com/search?ie=windows-1253&q=%D2x", "Òx", "read as cp1252, which is a guess"),   # cp1253 has no such letter
    ("https://www.google.com/search?ie=utf-7&q=%2BAGEA&x=1", "+AGEA", None), ("https://www.google.com/search?q=&q=b&q=c", "b", None),
    ("https://www.google.com/search?ie=Shift_JIS&q=a#ie=windows-1251&q={}".format(quote("отчёт".encode("cp1251"))), "отчёт", "in the fragment, read as cp1251")])
def test_the_words_of_a_search_in_the_character_set_of_its_address(url, terms, known):
    found, where = browsers.search_match(url)
    assert found == terms and (known in where if known else "read as" not in where)
    "\n".join((found, where)).encode("utf-8")


def test_a_search_in_the_fragment_in_an_old_character_set_still_names_the_earlier_one():
    url = "https://www.google.com/search?q=before#ie=windows-1251&q={}".format(quote("отчёт".encode("cp1251")))
    assert "'before'" in browsers.earlier_in_query(url) and "'отчёт'" in browsers.earlier_in_query(url)
    assert browsers.search_match("https://www.google.com/search?" + "a=1&" * 200 + "q=x") == (None, None)


def _sourced(path, marks, devices=(), *, columns=True):
    """A Chromium history with the visits 1, 2, ... of which `marks` {visit: source} have a row in visit_source, and `devices` {visit: sync ID}."""
    path.write_bytes(_history(path.with_suffix(".made"), [(n, f"https://site{n}.example/") for n in range(1, 10)]))
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE visit_source(id INTEGER PRIMARY KEY,source INTEGER NOT NULL)")
    con.executemany("INSERT INTO visit_source VALUES (?,?)", marks.items())
    if columns:
        con.execute("ALTER TABLE visits ADD COLUMN originator_cache_guid TEXT")
        con.executemany("UPDATE visits SET originator_cache_guid=? WHERE id=?", [(guid, n) for n, guid in dict(devices).items()])
    con.commit()
    con.close()
    return path.read_bytes()


def test_how_a_visit_came_into_chromium_s_history(tmp_path, monkeypatch):
    data = _sourced(tmp_path / "h", {1: 0, 2: 6, 3: 2, 4: 3, 5: 1, 6: 99, 7: 98}, {1: "phone==", 8: "tablet==", 9: ""})
    result = ops.run_browser_history(_session(tmp_path, monkeypatch, {CHROME: data}), _opts(kinds=["visit"]), lambda m: None)
    rows = {r["visit_id"]: (r["visit_source"], r["from_device"]) for r in result.rows}
    assert rows == {1: ("synced from another device", "phone=="), 2: ("made by Chrome's own AI agent", None), 3: ("added by an extension", None), 4: ("imported from Firefox", None),
                    5: ("made in this browser", None), 6: ("source 99, which cdexp does not know", None), 7: ("source 98, which cdexp does not know", None),
                    8: ("synced from another device", "tablet=="), 9: (None, None)}
    assert result.summary["visit_sources"] == {"synced from another device": 2, "another value, which cdexp does not know": 2, "made by Chrome's own AI agent": 1, "added by an extension": 1,
                                               "imported from Firefox": 1, "made in this browser": 1}
    note = next(n for n in result.notes if "by visit_source" in n)
    assert "2 synced from another device" in note and "; 2 other device(s), by from_device." in note


def test_a_synced_visit_that_an_older_copy_has_too_is_counted_once(tmp_path, monkeypatch):
    data = _sourced(tmp_path / "h", {1: 0})
    session = _session(tmp_path, monkeypatch, {f"{EDGE}/Default/History": data, f"{EDGE}/Snapshots/158.0/Default/History": data})
    result = ops.run_browser_history(session, _opts(kinds=["visit"]), lambda m: None)
    assert sum(r["visit_source"] == browsers.SYNCED for r in result.rows) == 2 and result.summary["visit_sources"] == {browsers.SYNCED: 1}


def test_a_history_without_marks_has_none(tmp_path, monkeypatch):
    for n, data in enumerate((_history(tmp_path / "a", [A]), _sourced(tmp_path / "b", {}, columns=False))):
        (tmp_path / str(n)).mkdir()
        result = ops.run_browser_history(_session(tmp_path / str(n), monkeypatch, {CHROME: data}), _opts(), lambda m: None)
        assert {(r["visit_source"], r["from_device"]) for r in result.rows} == {(None, None)} and "visit_sources" not in result.summary


def test_a_search_on_another_device_says_so(tmp_path):
    make_chrome(tmp_path / "History")
    con = sqlite3.connect(tmp_path / "History")
    con.execute("CREATE TABLE visit_source(id INTEGER PRIMARY KEY,source INTEGER NOT NULL)")
    con.execute("INSERT INTO visit_source VALUES (2,0)")
    con.commit()
    con.close()
    _, events, _ = _read(tmp_path / "History")
    assert {(e.kind, e.visit_id): e.visit_source for e in events} == {("visit", 1): None, ("visit", 2): browsers.SYNCED, ("visit", 3): None, ("search", 2): browsers.SYNCED, ("download", None): None}


def test_safari_s_synced_visits_are_named_with_the_basis(tmp_path):
    make_safari(tmp_path / "History.db")
    con = sqlite3.connect(tmp_path / "History.db")
    con.executemany("INSERT INTO history_visits (id,history_item,visit_time,title,origin) VALUES (?,1,?,'x',?)", [(2, MAC + 1, 1), (3, MAC + 2, 7)])
    con.commit()
    con.close()
    _, events, _ = _read(tmp_path / "History.db")
    assert [e.visit_source for e in events] == [None, "synced from another device (origin 1, as APOLLO reads it)", "origin 7, which cdexp does not know"]


@pytest.mark.parametrize("options", [{}, {"search_once": True}])
def test_a_search_of_the_phone_does_not_take_in_the_same_search_made_here(tmp_path, monkeypatch, options):
    url = "https://www.google.com/search?q=same"
    path = tmp_path / "h"
    path.write_bytes(_history(tmp_path / "made", [(1, url), (2, url), (3, url)]))
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE visit_source(id INTEGER PRIMARY KEY,source INTEGER NOT NULL)")
    con.execute("INSERT INTO visit_source VALUES (1,0)")
    con.commit()
    con.close()
    result = ops.run_browser_history(_session(tmp_path, monkeypatch, {CHROME: path.read_bytes()}), _opts(kinds=["search"], **options), lambda m: None)
    assert [(r["time"], r["visit_source"], r["times_seen"]) for r in result.rows] == [("2024-03-01T12:01:00.000000Z", browsers.SYNCED, 1), ("2024-03-01T12:02:00.000000Z", None, 2)]


def test_the_time_of_a_synced_visit_is_not_corrected_by_this_computer_s_clock(tmp_path, monkeypatch):
    data = _sourced(tmp_path / "h", {1: 0})
    session = _session(tmp_path, monkeypatch, {CHROME: data})
    change = {"large": True, "wrong_since": "2024-03-01T06:00:00Z", "old_time": "2024-03-01T18:00:00Z", "jump_seconds": -3600.0, "logged_again": 0, "record": 7, "log": "System"}
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: types.SimpleNamespace(rows=[change]))
    opts = _opts(kinds=["visit"])
    opts.clock_corrected = True
    rows = {r["visit_id"]: r for r in ops.run_browser_history(session, opts, lambda m: None).rows}
    assert rows[1]["time_corrected"] is None and rows[1]["time_estimated"] is None and rows[1]["clock_note"].startswith("not corrected: the visit was made on another device")
    assert rows[2]["time_corrected"].startswith("2024-03-01T11:02:00")


def test_a_synced_search_is_one_visit_in_the_count(tmp_path, monkeypatch):
    path = tmp_path / "h"
    path.write_bytes(_history(tmp_path / "made", [(1, "https://www.google.com/search?q=same")]))
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE visit_source(id INTEGER PRIMARY KEY,source INTEGER NOT NULL)")
    con.execute("INSERT INTO visit_source VALUES (1,0)")
    con.commit()
    con.close()
    result = ops.run_browser_history(_session(tmp_path, monkeypatch, {CHROME: path.read_bytes()}), _opts(), lambda m: None)
    assert [(r["kind"], r["visit_source"]) for r in result.rows] == [("visit", browsers.SYNCED), ("search", browsers.SYNCED)] and result.summary["visit_sources"] == {browsers.SYNCED: 1}


@pytest.mark.parametrize("url", ["https://www.google.com/search?q=words", "https://www.google.com/#q=words"])
def test_a_search_decoded_from_an_address_keeps_the_mark_of_its_visit(tmp_path, monkeypatch, url):
    """From a commit's security review: the search was given as one made here."""
    make_safari(tmp_path / "s")
    con = sqlite3.connect(tmp_path / "s")
    con.execute("UPDATE history_items SET url=?", (url,))
    con.execute("UPDATE history_visits SET origin=1")
    con.commit()
    con.close()
    (tmp_path / "c").write_bytes(_history(tmp_path / "made", [(1, url)]))
    con = sqlite3.connect(tmp_path / "c")
    con.execute("DELETE FROM keyword_search_terms")
    con.execute("CREATE TABLE visit_source(id INTEGER PRIMARY KEY,source INTEGER NOT NULL)")
    con.execute("INSERT INTO visit_source VALUES (1,0)")
    con.execute("ALTER TABLE visits ADD COLUMN originator_cache_guid TEXT")
    con.execute("UPDATE visits SET originator_cache_guid='phone=='")
    con.commit()
    con.close()
    _, safari, _ = _read(tmp_path / "s")
    _, chrome, _ = _read(tmp_path / "c")
    assert [(e.kind, e.visit_source, e.from_device) for e in safari] == [(kind, browsers.SAFARI_SYNCED, None) for kind in ("visit", "search")]
    assert [(e.kind, e.visit_source, e.from_device) for e in chrome] == [(kind, browsers.SYNCED, "phone==") for kind in (("visit", "search") if "#" in url else ("visit",))]     # Chromium keeps the words of the other kind itself


TEMP = "/Users/ann/AppData/Local/Temp/cursor-browser-history-Ab12Cd/history.sqlite"


def test_the_copy_of_a_history_that_cursor_left(tmp_path, monkeypatch):
    """The visits that Ann's own histories have too are marked, whichever browser they are of; Bob's history does not count."""
    made = {"/Users/ann/AppData/Local/Google/Chrome/User Data/Default/History": [A], "/Users/bob/AppData/Local/Google/Chrome/User Data/Default/History": [B], TEMP: [A, B]}
    session = _session(tmp_path, monkeypatch, {path: _history(tmp_path / f"h{n}", urls) for n, (path, urls) in enumerate(made.items())})
    result = ops.run_browser_history(session, _opts(kinds=["visit"]), lambda m: None)
    rows = [(r["url"], r["browser"], r["user"], r["same_as"]) for r in result.rows if r["copied_by"] == "Cursor"]
    assert rows == [(A[1], "Chromium-based (copied by Cursor)", "ann", list(made)[0]), (B[1], "Chromium-based (copied by Cursor)", "ann", None)]
    assert (result.summary["program_copies"], result.summary["only_in_program_copies"]) == (1, 1) and "older_copies" not in result.summary and "same_as" not in result.summary
    assert any("by Cursor: 1 event(s) that are in no history read here" in n for n in result.notes) and "driven_by" not in result.summary
    once = [r["url"] for r in ops.run_browser_history(session, _opts(kinds=["visit"], visits_once=True), lambda m: None).rows if r["copied_by"]]
    assert once == [B[1]]


def test_the_copy_in_a_mac_s_temporary_folder_can_be_of_any_account(tmp_path, monkeypatch):
    made = {"/Users/bob/Library/Application Support/Google/Chrome/Default/History": [A], "/private/var/folders/ab/cd/T/cursor-browser-history-x/history.sqlite": [A, B]}
    session = _session(tmp_path, monkeypatch, {path: _history(tmp_path / f"h{n}", urls) for n, (path, urls) in enumerate(made.items())})
    rows = [(r["url"], r["user"], r["same_as"]) for r in ops.run_browser_history(session, _opts(kinds=["visit"]), lambda m: None).rows if r["copied_by"]]
    assert rows == [(A[1], None, list(made)[0]), (B[1], None, None)]


def test_cursor_s_copy_of_firefox_and_other_files_of_that_name(tmp_path, monkeypatch):
    make_firefox(tmp_path / "f")
    session = _session(tmp_path, monkeypatch, {TEMP: (tmp_path / "f").read_bytes(), "/Users/ann/app/history.sqlite": _history(tmp_path / "h", [A])})
    result = ops.run_browser_history(session, _opts(), lambda m: None)
    assert {(r["browser"], r["copied_by"]) for r in result.rows} == {("Firefox (copied by Cursor)", "Cursor")} and result.summary["databases"] == 1


def test_what_is_left_out_is_counted_for_each_kind_of_copy(tmp_path, monkeypatch):
    made = {f"{EDGE}/Default/History": [A], f"{EDGE}/Snapshots/158.0/Default/History": [A, B], TEMP.replace("/ann/", f"/{browsers.user_of(EDGE + '/')}/"): [A, B]}
    session = _session(tmp_path, monkeypatch, {path: _history(tmp_path / f"h{n}", urls) for n, (path, urls) in enumerate(made.items())})
    result = ops.run_browser_history(session, _opts(kinds=["visit"], visits_once=True), lambda m: None)
    assert len(list(result.rows)) == 2
    older, copied = (next(n for n in result.notes if words in n) for words in ("older copies that the browser made", "copies of a person's history"))
    assert older.endswith("; visits_once: 1 of them left out") and copied.endswith("; visits_once: 2 of them left out")


def test_a_search_that_only_the_program_s_copy_has_is_not_put_with_one_that_is_still_there(tmp_path, monkeypatch):
    url = "https://www.google.com/search?q=same"
    made = {"/Users/ann/AppData/Local/Google/Chrome/User Data/Default/History": [(1, url)], TEMP: [(1, url), (2, url)]}
    session = _session(tmp_path, monkeypatch, {path: _history(tmp_path / f"h{n}", urls) for n, (path, urls) in enumerate(made.items())})
    rows = [bool(r["same_as"]) for r in ops.run_browser_history(session, _opts(kinds=["search"]), lambda m: None).rows if r["copied_by"]]
    assert sorted(rows) == [False, True]


def test_a_folder_that_is_named_gives_no_other_program_s_history_sqlite(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {TEMP: _history(tmp_path / "a", [A]), "/Users/ann/app/history.sqlite": _history(tmp_path / "b", [B])})
    rows = list(ops.run_browser_history(session, _opts(path=["/Users/ann"]), lambda m: None).rows)
    assert {r["url"] for r in rows} == {A[1]}


METADATA = ("CREATE TABLE moz_places_metadata (id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL, referrer_place_id INTEGER, created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, "
            "total_view_time INTEGER NOT NULL DEFAULT 0, typing_time INTEGER NOT NULL DEFAULT 0, key_presses INTEGER NOT NULL DEFAULT 0, scrolling_time INTEGER NOT NULL DEFAULT 0, "
            "scrolling_distance INTEGER NOT NULL DEFAULT 0, document_type INTEGER NOT NULL DEFAULT 0, search_query_id INTEGER)")


def _used(path):
    """make_firefox's history (place 1 has a visit, place 2 none) with a page used at each."""
    make_firefox(path)
    con = sqlite3.connect(path)
    con.execute(METADATA)
    con.executemany("INSERT INTO moz_places_metadata (place_id,created_at,updated_at,total_view_time,typing_time,key_presses,scrolling_time) VALUES (?,?,?,?,?,?,?)",
                    [(1, UNIX * 1000 + 5, UNIX * 1000 + 65_005, 42_500, 3_250, 17, 900), (2, UNIX * 1000 + 90_000, 0, 1000, 0, 0, 0)])
    con.commit()
    con.close()
    return path.read_bytes()


def test_how_long_a_page_of_firefox_was_looked_at_and_the_keys_pressed(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {"/home/bob/.mozilla/firefox/x.default/places.sqlite": _used(tmp_path / "f")})
    result = ops.run_browser_history(session, _opts(kinds=["use"]), lambda m: None)
    assert [(r["kind"], r["url"], r["time"], r["end_time"], r["seconds_viewed"], r["seconds_typing"], r["key_presses"], r["seconds_scrolling"], r["state"]) for r in result.rows] == [
        ("use", "https://mozilla.org/", "2024-03-01T12:00:00.005000Z", "2024-03-01T12:01:05.005000Z", 42.5, 3.25, 17, 0.9, None),
        ("use", "https://mozilla.org/file.pdf", "2024-03-01T12:01:30.000000Z", None, 1.0, 0.0, 0, 0.0, "no visit of this page is in the history")]
    assert (result.summary["uses"], result.summary["uses_without_visit"]) == (2, 1)
    assert any("1 of them are of a page with no visit in the history" in n for n in result.notes)
    assert "use" not in {r["kind"] for r in ops.run_browser_history(session, _opts(kinds=["visit"]), lambda m: None).rows}


def test_visits_that_could_not_all_be_read_make_no_page_one_without_a_visit(tmp_path, monkeypatch):
    data = _used(tmp_path / "f")
    real = browsers._rows

    def damaged(db, name, notes, only, most=None):
        rows = real(db, name, notes, only, most)
        if name == "moz_historyvisits":
            notes.append(f"table {name}: damaged after 0 row(s)")
            return []
        return rows
    monkeypatch.setattr(browsers, "_rows", damaged)
    _, events = browsers.read(data, None, [], {"use"})
    assert [e.state for e in events] == [None, None]


def test_how_long_a_page_of_chromium_was_open_and_in_front(tmp_path):
    make_chrome(tmp_path / "History")
    con = sqlite3.connect(tmp_path / "History")
    con.execute("CREATE TABLE context_annotations(visit_id INTEGER PRIMARY KEY,context_annotation_flags INTEGER NOT NULL,total_foreground_duration INTEGER)")
    con.executemany("INSERT INTO context_annotations VALUES (?,0,?)", [(1, 2_500_000), (2, -1_000_000)])
    con.execute("UPDATE visits SET visit_duration=9000000 WHERE id=1")
    con.commit()
    con.close()
    _, events, _ = _read(tmp_path / "History", kinds={"visit"})
    assert [(e.visit_id, e.seconds_open, e.seconds_viewed) for e in events] == [(1, 9.0, 2.5), (2, None, None), (3, None, None)]


LINUX_HISTORIES = [f"{home}/{tail}" for home in ("/home/ann", "/root") for tail in (
    ".mozilla/firefox/x.default/places.sqlite", ".mozilla/firefox/x.default/places.sqlite-wal", ".config/mozilla/firefox/x.default/places.sqlite",
    "snap/firefox/common/.mozilla/firefox/x.default/places.sqlite", ".var/app/org.mozilla.firefox/.mozilla/firefox/x.default/places.sqlite",
    ".var/app/org.mozilla.firefox/config/mozilla/firefox/x.default/places.sqlite", ".var/app/org.mozilla.firefox/.config/mozilla/firefox/x.default/places.sqlite",
    ".config/google-chrome/Default/History", ".config/google-chrome/Profile 1/History-journal", ".config/BraveSoftware/Brave-Browser/Default/History",
    ".config/google-chrome/Snapshots/158.0/Default/History", ".config/BraveSoftware/Brave-Browser/Snapshots/158.0/Default/History", ".config/opera/Default/History",
    "snap/chromium/common/chromium/Default/History", "snap/chromium/1234/.config/chromium/Default/History", ".var/app/com.google.Chrome/config/google-chrome/Default/History",
    ".cache/ms-playwright-mcp/mcp-chrome/Default/History", ".cache/ms-playwright-mcp/mcp-firefox/places.sqlite", ".cache/ms-playwright/daemon/a/b/Default/History",
    ".cache/chrome-devtools-mcp/chrome-profile/Default/History", ".gemini/antigravity/antigravity-browser-profile/Default/History")]


def test_the_linux_set_takes_the_histories_of_browsers(tmp_path):
    """The sets of Windows and macOS did, and that of Linux had no browser at all."""
    from cdexp import browsers
    from test_aitargets import _collect

    others = ["/home/ann/.config/google-chrome/Default/Cookies", "/home/ann/.config/google-chrome/Default/Login Data", "/home/ann/.config/google-chrome/Default/Sessions/Session_1",
              "/home/ann/.mozilla/firefox/x.default/logins.json", "/home/ann/.mozilla/firefox/x.default/cookies.sqlite", "/home/ann/work/places.sqlite", "/home/ann/.cache/thumbnails/History"]
    assert _collect(tmp_path, [*LINUX_HISTORIES, *others], ["linux"], "ext") == (sorted(LINUX_HISTORIES), "")
    assert all(path.rsplit("/", 1)[1].partition("-")[0] in browsers.NAMES for path in LINUX_HISTORIES)


@pytest.mark.parametrize(("content", "read"), [('{"state":1,"fileSize":4242,"x":"%s"}' % ("y" * 1000), True), ('{"state":1,"fileSize":4242,"x":"%s"}' % ("y" * (1 << 16)), False),
                                               ("[" * 60_000, False), ("no JSON", False), (7, False)], ids=["usual", "long", "deep", "text", "number"])
def test_what_firefox_noted_of_a_download_has_a_limit(tmp_path, content, read):
    """One that is read no more still gives its download. `[[[...` ended the whole reading of the history."""
    path = tmp_path / "places.sqlite"
    make_firefox(path)
    con = sqlite3.connect(path)
    con.execute("UPDATE moz_annos SET content = ? WHERE anno_attribute_id = 2", (content,))
    con.commit()
    con.close()
    notes = []
    (row,) = [e for e in browsers.read(path.read_bytes(), None, notes)[1] if e.kind == "download"]
    assert row.download_path == "file:///home/bob/Downloads/file.pdf" and row.total_bytes == (4242 if read else None)
    assert ("place 2: its download metadata is not JSON, or longer than 65536" in notes) == (not read and content != 7)
