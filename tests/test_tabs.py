"""The tabs of a browser's session files (cdexp/tabs.py), on made-up sessions."""

import json
import sqlite3

import pytest

from cdexp import browsers, ops, tabs
from test_browsers import UNIX, _opts, _session, make_firefox

PROFILE = "/home/ann/.mozilla/firefox/x.default"
MAIN, BACKUPS = f"{PROFILE}/sessionstore.jsonlz4", f"{PROFILE}/sessionstore-backups"
MS = UNIX * 1000


def packed(state, *, size=None) -> bytes:
    """`state` as Firefox stores it, its LZ4 block being literals alone."""
    text = state if isinstance(state, bytes) else json.dumps(state).encode()
    rest, extra = len(text) - 15, b""
    if rest >= 0:
        extra = b"\xff" * (rest // 255) + bytes([rest % 255])
    return tabs.MOZ_LZ4 + (len(text) if size is None else size).to_bytes(4, "little") + bytes([min(len(text), 15) << 4]) + extra + text


def tab(*urls, index=None, seen=MS, **more):
    return {"entries": [{"url": u, "title": u[-5:]} for u in urls], "lastAccessed": seen, **({} if index is None else {"index": index}), **more}


def read(state, **more):
    notes = []
    kind, events = browsers.read(packed(state, **more), None, notes)
    assert kind == "firefox-session"
    return [(e.url, e.time_ns and e.time_ns // 10**6 - MS, e.state) for e in events], notes


def test_the_pages_of_open_and_closed_tabs_windows_and_groups():
    state = {"windows": [{"tabs": [tab("https://a.test/1", "https://a.test/2", "https://a.test/3", index=2)],
                          "_closedTabs": [{"state": tab("https://closed.test/"), "closedAt": MS + 10}],
                          "closedGroups": [{"closedAt": MS + 20, "tabs": [{"state": tab("https://group.test/")}]}]},
                         {"isAIWindow": True, "tabs": [tab("https://ai.test/", seen=MS + 5)]}],
             "_closedWindows": [{"closedAt": MS + 30, "tabs": [tab("https://window.test/")]}], "savedGroups": [{"tabs": [tab("https://saved.test/", seen=MS + 40)]}]}
    rows, notes = read(state)
    its = "its own time is not kept"
    assert rows == [("https://a.test/2", 0, "open tab: the page shown"), ("https://ai.test/", 5, "open tab of an AI window: the page shown"), ("https://closed.test/", 10, "closed tab: the page shown"),
                    ("https://group.test/", 20, "tab of a closed group: the page shown"), ("https://window.test/", 30, "tab of a closed window: the page shown"),
                    ("https://saved.test/", 40, "tab of a saved group: the page shown"), ("https://a.test/1", None, f"open tab: page 1 of 3 in the tab's history, before the one shown; {its}"),
                    ("https://a.test/3", None, f"open tab: page 3 of 3 in the tab's history, after the one shown; {its}")]
    assert notes == []


@pytest.mark.parametrize(("index", "requested", "shown"), [(None, None, 2), (1, None, 1), (9, None, 2), (-4, None, 1), (2, 1, 1), ("1", None, 2), (True, None, 2)])
def test_the_page_that_a_tab_showed_is_found_as_firefox_finds_it(index, requested, shown):
    more = {} if requested is None else {"requestedIndex": requested}
    rows, _ = read({"windows": [{"tabs": [tab("https://a.test/1", "https://a.test/2", index=index, **more)]}]})
    assert [u[-1] for u, time, _ in rows if time is not None] == [str(shown)]


def test_cookies_and_typed_text_are_named_and_not_shown(tmp_path, monkeypatch):
    state = {"cookies": [{"host": "a.test", "name": "sid", "value": "SECRET1"}], "windows": [{"tabs": [tab("https://a.test/", formdata={"id": {"q": "SECRET2"}})]}]}
    session = _session(tmp_path, monkeypatch, {MAIN: packed(state)})
    result = ops.run_browser_history(session, _opts(), lambda m: None)
    rows = list(result.rows)
    assert len(rows) == 1 and "SECRET" not in repr((rows, result.notes, result.summary))
    assert any(n.endswith("no value is shown of what else it holds: cookies and text typed in forms or in the address bar") for n in result.notes)


def test_a_page_of_a_tab_that_the_history_does_not_have(tmp_path, monkeypatch):
    make_firefox(tmp_path / "f")
    state = {"windows": [{"tabs": [tab("https://mozilla.org/", "https://gone.test/", "about:config", "https://mozilla.org/file.pdf")]}]}
    files = {f"{PROFILE}/places.sqlite": (tmp_path / "f").read_bytes(), MAIN: packed(state), "/home/bob/.mozilla/firefox/y/sessionstore.jsonlz4": packed(state)}
    session = _session(tmp_path, monkeypatch, files)
    for kinds in (["tab"], None):           # the visits are compared whether they are asked for or not
        result = ops.run_browser_history(session, _opts(kinds=kinds), lambda m: None)
        rows = list(result.rows)
        ann = {r["url"]: (r["in_history"], r["profile"], r["browser"], r["user"]) for r in rows if r["kind"] == "tab" and r["user"] == "ann"}
        assert ann == {"https://mozilla.org/": (True, "x.default", "Firefox", "ann"), "https://gone.test/": (False, "x.default", "Firefox", "ann"),
                       "about:config": (None, "x.default", "Firefox", "ann"), "https://mozilla.org/file.pdf": (False, "x.default", "Firefox", "ann")}       # a place with no visit
        assert {r["in_history"] for r in rows if r["user"] == "bob"} == {None}          # no history beside it
        assert (result.summary["tab_pages"], result.summary["tab_pages_not_in_history"]) == (8, 2)
        assert ({r["kind"] for r in rows} == {"tab"}) is (kinds is not None)


def test_a_history_that_was_not_read_whole_says_of_no_page_that_it_is_not_there(tmp_path, monkeypatch):
    make_firefox(tmp_path / "f")
    real = browsers._rows

    def damaged(db, name, notes, only, most=None):
        if name == "moz_historyvisits":
            notes.append(f"table {name}: damaged after 0 row(s)")
            return []
        return real(db, name, notes, only, most)
    monkeypatch.setattr(browsers, "_rows", damaged)
    session = _session(tmp_path, monkeypatch, {f"{PROFILE}/places.sqlite": (tmp_path / "f").read_bytes(), MAIN: packed({"windows": [{"tabs": [tab("https://gone.test/")]}]})})
    assert [r["in_history"] for r in ops.run_browser_history(session, _opts(kinds=["tab"]), lambda m: None).rows] == [None]


def test_past_the_limit_of_what_is_compared_no_page_is_said_to_be_missing(tmp_path, monkeypatch):
    monkeypatch.setattr("cdexp.analyses.records.MAX_COPY_KEYS", 1)
    make_firefox(tmp_path / "f")
    con = sqlite3.connect(tmp_path / "f")
    con.execute("INSERT INTO moz_historyvisits (id,from_visit,place_id,visit_date,visit_type) VALUES (2,0,2,?,2)", ((UNIX + 60) * 10**6,))
    con.commit()
    con.close()
    state = {"windows": [{"tabs": [tab("https://mozilla.org/", "https://mozilla.org/file.pdf", "https://gone.test/")]}]}
    session = _session(tmp_path, monkeypatch, {f"{PROFILE}/places.sqlite": (tmp_path / "f").read_bytes(), MAIN: packed(state)})
    rows = {r["url"]: r["in_history"] for r in ops.run_browser_history(session, _opts(kinds=["tab"]), lambda m: None).rows}
    assert rows == {"https://mozilla.org/": True, "https://mozilla.org/file.pdf": None, "https://gone.test/": None}


def test_the_same_tab_in_two_profiles_is_two_tabs_beside_a_copy_of_cursor_s_too(tmp_path, monkeypatch):
    state = packed({"windows": [{"tabs": [tab("https://a.test/")]}]})
    make_firefox(tmp_path / "f")
    session = _session(tmp_path, monkeypatch, {MAIN: state, f"{PROFILE}2/sessionstore.jsonlz4": state, "/home/ann/tmp/cursor-browser-history-x/history.sqlite": (tmp_path / "f").read_bytes()})
    assert [r["same_as"] for r in ops.run_browser_history(session, _opts(kinds=["tab"]), lambda m: None).rows] == [None, None]


def test_the_same_tab_in_more_than_one_file_is_marked_and_the_newest_file_comes_first(tmp_path, monkeypatch):
    both, old = tab("https://a.test/0", "https://a.test/"), tab("https://old.test/")
    made = {f"{BACKUPS}/upgrade.jsonlz4-20270101": [both, old], f"{BACKUPS}/previous.jsonlz4": [both, old], f"{BACKUPS}/recovery.baklz4": [both], f"{BACKUPS}/recovery.jsonlz4": [both, both],
            f"{PROFILE}2/sessionstore.jsonlz4": [both]}
    session = _session(tmp_path, monkeypatch, {path: packed({"windows": [{"tabs": held}]}) for path, held in made.items()})
    result = ops.run_browser_history(session, _opts(), lambda m: None)
    own = sorted((r["database"].rsplit("/", 1)[-1], r["profile"], r["url"]) for r in result.rows if not r["same_as"])
    twice = [("recovery.jsonlz4", "x.default", url) for url in ("https://a.test/", "https://a.test/0") for _ in range(2)]
    assert own == [("previous.jsonlz4", "x.default", "https://old.test/"), *twice, ("sessionstore.jsonlz4", "x.default2", "https://a.test/"), ("sessionstore.jsonlz4", "x.default2", "https://a.test/0")]
    assert result.summary["databases"] == 5 and result.summary["tab_pages"] == 7 and "older_copies" not in result.summary and "same_as" not in result.summary


@pytest.mark.parametrize(("data", "said"), [
    (packed(b"{" * 30), "its JSON cannot be read"), (packed(b"[" * 200_000), "its JSON cannot be read"), (packed(b"[1]"), "it is no object"),
    (packed({"windows": []}, size=tabs.MAX_SESSION + 1), "more than the"), (packed({"windows": []}, size=900), "its data is cut short"),
    (tabs.MOZ_LZ4 + b"\x40\0\0\0\x14a\xff\xff", "its LZ4 data cannot be read"), (tabs.MOZ_LZ4, "its JSON cannot be read")])
def test_a_damaged_session_says_so(data, said):
    notes = []
    assert browsers.read(data, None, notes)[1] == [] and any(said in n for n in notes)


def test_odd_values_end_nothing():
    state = {"windows": [7, {"tabs": "x"}, {"tabs": [None, {"entries": {}}, {"entries": [3, {"url": ["u"], "title": {"a": 1}}], "lastAccessed": "x"}], "_closedTabs": [{"state": 4, "closedAt": 1e300}]}],
             "_closedWindows": {"a": 1}, "savedGroups": None}
    rows, notes = read(state)
    assert rows == [("['u']", None, "open tab: the page shown")] and notes == []


def test_the_pages_and_the_depth_of_groups_are_limited(monkeypatch):
    monkeypatch.setattr(tabs, "MAX_PAGES", 2)
    deep = {"tabs": []}
    for _ in range(tabs.MAX_DEPTH + 2):
        deep = {"closedGroups": [deep]}
    rows, notes = read({"windows": [{"tabs": [tab(*[f"https://a.test/{n}" for n in range(5)])]}, deep]})
    assert len(rows) == 2 and any("only the first 2 pages read: 3 more" in n for n in notes) and any("deep in one another are not read" in n for n in notes)


def test_a_file_of_that_name_elsewhere_is_no_session_of_firefox():
    assert browsers.browser_of(f"{BACKUPS}/recovery.jsonlz4") == browsers.browser_of(MAIN) == "Firefox" and browsers.browser_of("/home/ann/recovery.jsonlz4") is None
    assert tabs.profile_of(f"{BACKUPS}/recovery.jsonlz4") == tabs.profile_of(MAIN) == tabs.profile_of(f"{PROFILE}/places.sqlite") == PROFILE
