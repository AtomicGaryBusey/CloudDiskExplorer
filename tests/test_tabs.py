"""The tabs of a browser's session files (cdexp/tabs.py), on made-up sessions."""

import datetime
import json
import plistlib
import sqlite3

import pytest

from cdexp import browsers, ops, tabs
from test_browsers import UNIX, _opts, _session, make_chrome, make_firefox, make_safari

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


# -- Chromium: records as components/sessions/core/ writes them --

CHROME = "/Users/ann/AppData/Local/Google/Chrome/User Data/Default"
NOW = (UNIX + 11_644_473_600) * 10**6


def i32(*values) -> bytes:
    return b"".join(v.to_bytes(4, "little", signed=True) for v in values)


def i64(value) -> bytes:
    return value.to_bytes(8, "little", signed=True)


def text(value, wide=False) -> bytes:
    data = value.encode("utf-16-le" if wide else "utf-8")
    return i32(len(value) if wide else len(data)) + data + bytes(-len(data) % 4)


def pickle(*parts) -> bytes:
    return len(b"".join(parts)).to_bytes(4, "little") + b"".join(parts)


def page(tab, place, url, at=0, *, number=tabs.PAGE, state="SECRET", old=False) -> tuple[int, bytes]:
    parts = [i32(tab, place), text(url), text(url[-3:], True), text(state), i32(0x38000001)]
    if not old:
        parts += [i32(0), text("https://from.test/"), i32(0), text(url), i32(0), i64(NOW + at * 10**6), text("", True), i32(200)]
    return number, pickle(*parts)


def log(*records, version=3) -> bytes:
    return tabs.SNSS + i32(version) + b"".join((len(content) + 1).to_bytes(2, "little") + bytes([number]) + content for number, content in records)


def closing(number, which, at) -> tuple[int, bytes]:
    return number, i32(which, 0) + i64(NOW + at * 10**6)


def chromium(data, name="Session_1"):
    notes = []
    kind, events = browsers.read(data, None, notes, path=f"{CHROME}/Sessions/{name}")
    assert kind == "chromium-session"

    def ago(ns):
        return ns and ns // 10**9 - UNIX
    return sorted(((e.url or "")[-1:], ago(e.time_ns), ago(e.last_ns), e.state) for e in events), notes


def test_the_tabs_of_a_chromium_session_with_what_was_taken_out_of_them():
    u = "https://a.test/"
    rows, notes = chromium(log(
        (tabs.WINDOW_OF, i32(1, 10)), page(10, 0, u + "0", 1), page(10, 1, u + "1", 2), page(10, 2, u + "2", 3), page(10, 3, u + "3", 4), (tabs.SELECTED, i32(10, 3)),
        (tabs.PRUNED, i32(10, 1, 1)),                       # 0, 2, 3: the third is shown, at place 2
        page(10, 2, u + "4", 5), closing(tabs.LAST_ACTIVE, 10, 50),          # takes the place of 3
        (tabs.WINDOW_OF, i32(1, 11)), page(11, 0, u + "5", 6), closing(tabs.CLOSED, 11, 60),
        (tabs.WINDOW_OF, i32(2, 12)), page(12, 0, u + "6", 7), (tabs.WINDOW_OF, i32(2, 13)), page(13, 0, u + "7", 8), (tabs.WINDOW_OF, i32(1, 13)), closing(tabs.WINDOW_CLOSED, 2, 70)))
    gone = "a page that the tab did not have any more"
    assert rows == [("0", 1, None, "open tab: page 1 of 3 in the tab's history, before the one shown"), ("1", 2, None, f"open tab: {gone}"),
                    ("2", 3, None, "open tab: page 2 of 3 in the tab's history, before the one shown"), ("3", 4, None, f"open tab: {gone}"), ("4", 5, 50, "open tab: the page shown"),
                    ("5", 6, 60, "closed tab: the page shown"), ("6", 7, 70, "tab of a closed window: the page shown"), ("7", 8, None, "open tab: the page shown")]
    assert notes == []


@pytest.mark.parametrize(("command", "left", "shown"), [((tabs.PRUNED_BACK, i32(1, 2)), "01", "1"), ((tabs.PRUNED_FRONT, i32(1, 2)), "23", "3"), ((tabs.PRUNED, i32(1, 2, 2)), "01", "1"),
                                                          ((tabs.PRUNED, i32(1, 0, 1)), "123", "3"), ((tabs.PRUNED, i32(1, 0, -1)), "0123", "3")])
def test_pages_are_taken_out_as_chromium_does_it(command, left, shown):
    rows, _ = chromium(log(*[page(1, n, f"https://a.test/{n}", n) for n in range(4)], (tabs.SELECTED, i32(1, 3)), command))
    assert "".join(u for u, *_, state in rows if "any more" not in state) == left and [u for u, *_, state in rows if state.endswith("the page shown")] == [shown]


@pytest.mark.parametrize(("selected", "shown"), [(0, "0"), (1, "0"), (2, "2"), (3, "3")])
def test_the_page_shown_moves_with_the_pages_before_it(selected, shown):
    """Taking out the page that was shown leaves the one before it."""
    rows, _ = chromium(log(*[page(1, n, f"https://a.test/{n}", n) for n in range(5)], (tabs.SELECTED, i32(1, selected)), (tabs.PRUNED, i32(1, 1, 1))))
    assert [u for u, *_, state in rows if state.endswith("the page shown")] == [shown]


def test_the_closed_tabs_of_chromium_and_those_opened_again():
    def closed(tab, at, *urls):
        return [(tabs.CLOSED_TAB, i32(tab, len(urls) - 1) + i64(NOW + at * 10**6)), *[page(tab, n * 3, f"https://a.test/{u}", n, number=tabs.CLOSED_PAGE) for n, u in enumerate(urls)]]
    window = pickle(i32(90, 0, 2), i64(NOW + 30 * 10**6), i32(0, 0, 1, 1, 1), text(""), i32(0))
    rows, notes = chromium(log(*closed(1, 10, "a", "b"), *closed(2, 20, "c"), (tabs.RESTORED, i32(2)), (tabs.CLOSED_WINDOW, window), *closed(3, 0, "d"),
                               (tabs.CLOSED_TAB, i32(4, 0)), page(4, 0, "https://a.test/e", number=tabs.CLOSED_PAGE), *closed(5, 50, "f"),
                               (tabs.OLD_CLOSED_WINDOW, i32(91, 0, 1, 0) + i64(NOW + 60 * 10**6)), (tabs.CLOSED_TAB, i32(6, 0)), page(6, 0, "https://a.test/g", number=tabs.CLOSED_PAGE),
                               (tabs.RESTORED, i32(91))), "Tabs_7")
    assert [(u, last, state) for u, _, last, state in rows] == [
        ("a", 10, "closed tab: page 1 of 2 in the tab's history, before the one shown"), ("b", 10, "closed tab: the page shown"), ("c", 20, "closed tab, opened again: the page shown"),
        ("d", 0, "tab of a closed window: the page shown"), ("e", 30, "tab of a closed window: the page shown"), ("f", 50, "closed tab: the page shown"),
        ("g", 60, "tab of a closed window, opened again: the page shown")]
    assert notes == []


def test_chromium_s_tabs_beside_the_history(tmp_path, monkeypatch):
    make_chrome(tmp_path / "h")
    data = log(page(1, 0, "https://example.com/", 1), page(1, 1, "https://gone.test/", 2), page(1, 2, "chrome://settings/", 3))
    files = {f"{CHROME}/History": (tmp_path / "h").read_bytes(), f"{CHROME}/Sessions/Session_20": data, f"{CHROME}/Sessions/Session_100": data,
             "/Users/ann/x/Sessions/Session_1": data, "/Users/ann/x/Session_1": data, f"{CHROME}/Tabs_notes": data, f"{CHROME}/Sessions/Session_x": data}
    result = ops.run_browser_history(_session(tmp_path, monkeypatch, files), _opts(kinds=["tab"]), lambda m: None)
    rows = list(result.rows)
    own = [r for r in rows if not r["same_as"]]
    assert [(r["url"], r["in_history"], r["time"][:19], r["transition"], r["referrer"]) for r in own] == [
        ("https://example.com/", True, "2024-03-01T12:00:01", "TYPED|FROM_API|CHAIN_START|CHAIN_END", "https://from.test/"), ("https://gone.test/", False, "2024-03-01T12:00:02", own[0]["transition"], "https://from.test/"),
        ("chrome://settings/", None, "2024-03-01T12:00:03", own[0]["transition"], "https://from.test/")]
    assert {(r["database"][-11:], r["browser"], r["profile"], r["user"]) for r in own} == {("Session_100", "Chrome", "Default", "ann")} and len(rows) == 6        # the newest first
    assert result.summary["databases"] == 3 and "SECRET" not in repr((rows, result.notes))


def test_an_unknown_chromium_browser_s_tabs_are_known_by_its_profile(tmp_path, monkeypatch):
    folder = "/Users/ann/odd/Default"
    files = {f"{folder}/Sessions/Tabs_1": log((tabs.CLOSED_TAB, i32(1, 0) + i64(NOW)), page(1, 0, "https://a.test/", number=tabs.CLOSED_PAGE)), f"{folder}/Preferences": b"{}", f"{folder}/Web Data": b"x",
             f"{folder}/Current Session": log(page(1, 0, "https://b.test/", old=True), version=1)}
    rows = list(ops.run_browser_history(_session(tmp_path, monkeypatch, files), _opts(), lambda m: None).rows)
    assert sorted((r["url"], r["browser"], r["time"] and r["time"][:10]) for r in rows) == [("https://a.test/", "Chromium-based (odd)", "2024-03-01"), ("https://b.test/", "Chromium-based (odd)", None)]


@pytest.mark.parametrize(("data", "said"), [
    (log(version=5), "encrypted with a key of the account"), (log(version=9), "its version, 9, is not known"), (log(page(1, 0, "https://a.test/"))[:-4], "byte(s) cannot be read as a record"),
    (log((tabs.PAGE, pickle(i32(1, 0), i32(500)))), "1 record(s) cannot be read"), (log((tabs.PAGE, pickle(i32(1, 0), i32(-5)))), "1 record(s) cannot be read"), (log((tabs.SELECTED, b"ab")), "1 record(s) cannot be read"),
    (tabs.SNSS, "its version, 0, is not known")])
def test_a_damaged_session_of_chromium_says_so(data, said):
    rows, notes = chromium(data)
    assert rows == [] and any(said in n for n in notes)


def test_what_is_read_of_one_chromium_session_is_limited(monkeypatch):
    many = [page(n, 0, f"https://a.test/{n}") for n in range(5)]
    monkeypatch.setattr(tabs, "MAX_PAGES", 3)
    rows, notes = chromium(log(*many))
    assert len(rows) == 3 and "only the first 3 pages read: what comes after is not" in notes
    _, notes = chromium(log(*[(tabs.WINDOW_OF, i32(1, n)) for n in range(5)]))
    assert "only the first 3 tabs read: what comes after is not" in notes
    monkeypatch.setattr(tabs, "MAX_MOVED", 4)
    rows, notes = chromium(log(*many[:3], *[(tabs.PRUNED, i32(0, 9, 1))] * 9, (tabs.PRUNED, i32(1, 0, 1))))
    assert any("more often than is followed" in n for n in notes) and not any("any more" in state for *_, state in rows)
    monkeypatch.setattr(tabs, "MAX_SESSION", 10)
    assert chromium(log(*many))[1] == [f"it has {len(log(*many))} bytes, more than the 10 that are read"]


def test_half_of_a_pair_in_a_title_can_be_written(tmp_path, monkeypatch):
    """From a commit's security review: JSON can name one, and the whole CSV could then not be written."""
    session = _session(tmp_path, monkeypatch, {MAIN: packed(b'{"windows":[{"tabs":[{"entries":[{"url":"https://a.test/\\ud800","title":"t\\udc00"}]}]}]}')})
    result = ops.run_browser_history(session, _opts(), lambda m: None)
    rows = list(result.rows)
    assert (rows[0]["url"], rows[0]["title"]) == ("https://a.test/\\uD800", "t\\uDC00")
    "".join(result.renderers["csv"](iter(rows), result.summary)).encode()


CODEX = "/Users/ann/AppData/Roaming/Codex/browser-sidebar-page-states.json"


def _chat(number, url, when=None, *entries):
    return {"conversationId": number, "browserTabId": "t", "page": {"url": url, "title": "T", "updatedAt": when, "navigation": {"entries": [{"url": u, "title": "E", "pageState": "SECRET"} for u in entries]}}}


@pytest.mark.parametrize("around", [lambda chats: chats, lambda chats: {"version": 1, "pages": chats}, lambda chats: {"pages": {str(n): c for n, c in enumerate(chats)}}])
def test_the_pages_of_a_conversation_with_codex(tmp_path, monkeypatch, around):
    chats = [_chat("c1", "https://a.test/", MS, "https://a.test/0", "https://a.test/"), _chat("c2", "https://a.test/", "2024-03-01T12:00:05.000Z"), _chat("c3", "https://b.test/", UNIX),
             _chat("c4", "https://d.test/", "2024-03-01T12:00:05"), _chat("c5", 7, "x")]
    result = ops.run_browser_history(_session(tmp_path, monkeypatch, {CODEX: json.dumps(around(chats)).encode()}), _opts(), lambda m: None)
    rows = list(result.rows)
    assert sorted((r["conversation"], r["url"], r["time"] and r["time"][:19], r["state"].split("; ")[0]) for r in rows) == [
        ("c1", "https://a.test/", "2024-03-01T12:00:00", "page of a conversation: the page shown"), ("c1", "https://a.test/0", None, "page of a conversation: another page in the tab's history"),
        ("c2", "https://a.test/", "2024-03-01T12:00:05", "page of a conversation: the page shown"), ("c3", "https://b.test/", "2024-03-01T12:00:00", "page of a conversation: the page shown"),
        ("c4", "https://d.test/", None, "page of a conversation: the page shown"), ("c5", "7", None, "page of a conversation: the page shown")]
    assert {(r["browser"], r["user"]) for r in rows} == {("Codex", "ann")} and "SECRET" not in repr((rows, result.notes))


@pytest.mark.parametrize(("data", "said"), [(b"{", "its JSON cannot be read"), (b"[" * 200_000, "its JSON cannot be read"), (b"[" * 20 + b"1" + b"]" * 20, "deep in its JSON is not read"), (b" " * 300, "its JSON cannot be read")])
def test_damaged_pages_of_codex_say_so(data, said):
    notes = []
    assert browsers.read(data, None, notes, path=CODEX) == ("codex-pages", []) and any(said in n for n in notes)


def test_the_pages_of_codex_are_limited(monkeypatch):
    monkeypatch.setattr(tabs, "MAX_PAGES", 2)
    data, notes = json.dumps([_chat(str(n), f"https://a.test/{n}") for n in range(5)]).encode(), []
    assert len(browsers.read(data, None, notes, path=CODEX)[1]) == 2 and notes == ["only the first 2 pages read: 3 more are not given"]
    monkeypatch.setattr(tabs, "MAX_SESSION", 10)
    assert tabs.codex(data, notes) == [] and "more than the 10 that are read" in notes[-1]


def test_a_page_of_codex_with_no_conversation_is_looked_into_and_a_number_is_given_as_text():
    data, notes = json.dumps({"page": {"url": "https://none.test/", "chats": [_chat(5, "https://a.test/")]}}).encode(), []
    assert [(e.url, e.conversation) for e in browsers.read(data, None, notes, path=CODEX)[1]] == [("https://a.test/", "5")]


def test_the_number_of_a_conversation_is_made_text_once_and_has_a_limit():
    """From a commit's security review: it is in the row of each of its pages, and a large one was made again for each."""
    pages = [f"https://a.test/{n}" for n in range(50)]
    for number, given in (("x" * 5_000_000, "x" * tabs.MAX_ID + "..."), (["x"] * 1_000_000, None), (10**4000, None), ("y" * tabs.MAX_ID, "y" * tabs.MAX_ID)):
        notes = []
        events = tabs.codex(json.dumps([_chat(number, "https://a.test/", MS, *pages)]).encode(), notes)
        assert len(events) == 51 and {e.conversation for e in events} == {given} and len({id(e.conversation) for e in events}) == 1
        assert bool(notes) is (given is None or given.endswith("...")) and all("the ID of 1 conversation(s) is not given, or not whole" in n for n in notes)


def test_a_made_up_session_file_holds_little_memory(monkeypatch):
    monkeypatch.setattr(tabs, "MAX_HELD", 3)
    first = page(1, 0, "https://a.test/a")
    for records, name, said in (([(tabs.WINDOW_OF, i32(n, 1)) for n in range(5)], "Session_1", "the first 3 moves of a tab"),
                                ([(tabs.CLOSED_WINDOW, i32(0, n, 0, 0)) for n in range(5)], "Tabs_1", "the first 3 closed windows")):
        rows, notes = chromium(log(first, *records), name)
        assert any(said in note for note in notes) and len(rows) == (name == "Session_1")
        assert not chromium(log(first, *records[:3]), name)[1]
    same = [(tabs.WINDOW_OF, i32(7, 1))] * 9                # the same window again is no move
    assert not chromium(log(first, *same))[1]


@pytest.mark.parametrize("command", [(tabs.PRUNED, i32(1, -10, 5)), (tabs.PRUNED, i32(1, 0, 0)), (tabs.PRUNED_FRONT, i32(1, 0))])
def test_pages_that_cannot_be_taken_out_change_nothing(command):
    rows, notes = chromium(log(*[page(1, n, f"https://a.test/{n}", n) for n in range(2)], command, page(1, 2, "https://a.test/2", 2)))
    assert [row[0] for row in rows] == ["0", "1", "2"] and "page 1 of 3" in rows[0][3]
    assert len(notes) == 1 and notes[0].startswith("1 record(s) cannot be read") and "The browser itself reads nothing behind" in notes[0]


def test_a_true_is_no_number_of_a_conversation():
    notes = []
    event, = tabs.codex(json.dumps([_chat(True, "https://a.test/", MS)]).encode(), notes)
    assert event.conversation is None and "the ID of 1 conversation(s)" in notes[0]


def test_a_session_file_that_is_too_large_is_not_read(tmp_path, monkeypatch):
    import test_browsers
    monkeypatch.setattr(tabs, "MAX_SESSION", 40)
    notes = []
    assert tabs.firefox(b"mozLz40\0" + (5).to_bytes(4, "little") + b"x" * 60, notes) == [] and "more than the 40 that are read" in notes[0]
    session = test_browsers._session(tmp_path, monkeypatch, {f"{CHROME}/Sessions/Session_1": log(page(1, 0, "https://a.test/"))})
    from cdexp import files, ops
    monkeypatch.setattr(files, "stream", lambda *a: pytest.fail("it was read"))
    result = ops.run_browser_history(session, test_browsers._opts(kinds=["tab"]), lambda m: None)
    assert list(result.rows) == [] and any("larger than 40" in note for note in result.notes)


# -- Safari ----------------------------------------------------------------------------------------------------------

LIBRARY = "/Users/ann/Library/Safari"
CONTAINER = "/Users/ann/Library/Containers/com.apple.Safari/Data/Library/Safari"
MAC = UNIX - 978307200


def day(after=0):
    return datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=UNIX + after)


def database(path, *tables) -> bytes:
    """A database of (name, columns, rows) tables."""
    db = sqlite3.connect(path)
    for name, columns, rows in tables:
        db.execute(f"CREATE TABLE {name} ({columns})")
        db.executemany(f"INSERT INTO {name} VALUES ({','.join('?' * len(columns.split(',')))})", rows)
    db.commit()
    db.close()
    return path.read_bytes()


def of_safari(data, path):
    notes = []
    kind, events = browsers.read(data, None, notes, path=path)
    assert kind == "safari-tabs"
    return [(e.url, e.title, e.time_ns and e.time_ns // 10**9 - UNIX, e.last_ns and e.last_ns // 10**9 - UNIX, e.end_ns and e.end_ns // 10**9 - UNIX, e.state) for e in events], notes


def bookmarks(path, rows) -> bytes:
    return database(path, ("bookmarks", "id INTEGER PRIMARY KEY, parent INTEGER, title TEXT, url TEXT, date_closed REAL, deleted INTEGER, extra_attributes BLOB, local_attributes BLOB", rows))


def test_the_tabs_of_safari(tmp_path):
    own = plistlib.dumps({"LastVisitTime": day(5), "DateClosed": day(9)}, fmt=plistlib.FMT_BINARY)
    rows, notes = of_safari(bookmarks(tmp_path / "a", [
        (1, 0, "Recipes  and\nmore", "", 0, 0, None, None), (2, 0, "private", None, None, 0, None, None), (3, 2, "Group", None, None, 0, None, None),
        (4, 1, "open", "https://open.test/", 0, 0, None, own), (5, 1, "closed", "https://closed.test/", MAC + 7.0, 0, None, own), (6, 3, "secret", "https://private.test/", None, 0, None, None),
        (7, 99, "x", "https://gone.test/", None, 1, plistlib.dumps({"DateLastViewed": day(6)}), b""), (8, 8, "loop", "https://loop.test/", None, 0, None, b"bplist00damaged")]), f"{CONTAINER}/SafariTabs.db")
    assert rows == [("https://open.test/", "open", 5, None, 9, "tab, in 'Recipes and more'"), ("https://gone.test/", "x", 6, None, None, "tab; marked as deleted"),
                    ("https://closed.test/", "closed", 7, 5, None, "closed tab, in 'Recipes and more'"), ("https://private.test/", "secret", None, None, None, "tab of a private window, in 'Group'"),
                    ("https://loop.test/", "loop", None, None, None, "tab")]
    assert notes == ["the attributes of 1 of its tabs could not be read (damaged, or too large): their times are not given"]


def test_groups_in_a_ring_and_long_names(tmp_path):
    rows, _ = of_safari(bookmarks(tmp_path / "a", [(1, 2, "a" * 1000, None, 0, 0, None, None), (2, 1, "b", None, 0, 0, None, None), (3, 1, "t", "https://a.test/", 0, 0, None, None)]), f"{CONTAINER}/SafariTabs.db")
    assert rows[0][5] == f"tab, in '{'a' * tabs.MAX_NAME}'"


def test_the_tabs_of_other_devices(tmp_path):
    data = database(tmp_path / "a", ("cloud_tab_devices", "device_uuid TEXT, device_name TEXT", [("U1", "Ann's phone")]),
                    ("cloud_tabs", "tab_uuid TEXT, device_uuid TEXT, title TEXT, url TEXT, last_viewed_time REAL", [("t", "U1", "a", "https://a.test/", MAC + 3.0), ("u", "U2", "b", "https://b.test/", None)]))
    rows, notes = of_safari(data, f"{CONTAINER}/CloudTabs.db")
    assert rows == [("https://a.test/", "a", 3, None, None, 'tab that iCloud lists for the device "Ann\'s phone"'), ("https://b.test/", "b", None, None, None, "tab that iCloud lists for a device with no name here")]
    assert notes == [] and [e.from_device for e in browsers.read(data, None, [], path=f"{CONTAINER}/CloudTabs.db")[1]] == ["U1", "U2"]


def test_closed_tabs_and_the_last_session():
    tab_ = {"TabURL": "https://a.test/", "TabTitle": "a", "LastVisitTime": day(1), "DateClosed": day(2)}
    state = {"ClosedTabOrWindowPersistentStates": [{"PersistentStateType": 0, "PersistentState": tab_},
             {"PersistentStateType": 1, "PersistentState": {"IsPrivateWindow": True, "DateClosed": day(4), "TabStates": [{"TabURL": "https://b.test/", "TabTitle": 5}, "odd"]}}, "odd", {"PersistentState": {}}]}
    rows, notes = of_safari(plistlib.dumps(state, fmt=plistlib.FMT_BINARY), f"{LIBRARY}/RecentlyClosedTabs.plist")
    assert rows == [("https://a.test/", "a", 2, 1, None, "closed tab"), ("https://b.test/", None, 4, None, None, "tab of a closed private window")]
    assert notes == ["2 of its entries could not be read as a tab or a window"]
    rows, notes = of_safari(plistlib.dumps({"SessionWindows": [{"TabStates": [tab_]}]}), f"{LIBRARY}/LastSession.plist")
    assert rows == [("https://a.test/", "a", 1, None, 2, "tab of the last session")] and notes == []


def test_the_tabs_of_ios(tmp_path):
    data = database(tmp_path / "a", ("tabs", "title TEXT, url TEXT, last_viewed_time REAL, private_browsing INTEGER", [("a", "https://a.test/", MAC + 1.0, 0), ("b", "https://b.test/", MAC + 2.0, 1)]))
    rows, _ = of_safari(data, "/private/var/mobile/Containers/Data/Application/X/Library/Safari/BrowserState.db")
    assert [(r[2], r[5]) for r in rows] == [(1, "tab"), (2, "tab of a private window")]


@pytest.mark.parametrize("name, data, said", [("RecentlyClosedTabs.plist", b"bplist00xx", "cannot be read"), ("LastSession.plist", plistlib.dumps([1]), "cannot be read as one of Safari's tabs"),
                                              ("SafariTabs.db", b"", "empty file"), ("CloudTabs.db", b"x" * 200, "not a SQLite database")])
def test_damaged_files_of_safari_say_so(name, data, said):
    rows, notes = of_safari(data, f"{CONTAINER}/{name}")
    assert rows == [] and len(notes) == 1 and said in notes[0]


def test_attributes_have_a_limit_for_all_tabs_together(tmp_path, monkeypatch):
    own = plistlib.dumps({"LastVisitTime": day(5)}, fmt=plistlib.FMT_BINARY)
    data = bookmarks(tmp_path / "a", [(n, 0, "t", f"https://{n}.test/", 0, 0, None, own) for n in range(1, 4)])
    monkeypatch.setattr(tabs, "MAX_SESSION", 2 * len(own))
    rows, notes = of_safari(data, f"{CONTAINER}/SafariTabs.db")
    assert [r[2] for r in rows] == [5, 5, None] and notes[0].startswith("the attributes of 1 of its tabs")


def test_safari_in_the_analysis(tmp_path, monkeypatch):
    make_safari(tmp_path / "h")
    shut = {"ClosedTabOrWindowPersistentStates": [{"PersistentState": {"TabURL": "https://closed.test/", "DateClosed": day(7)}}]}
    cloud = database(tmp_path / "c", ("cloud_tab_devices", "device_uuid TEXT, device_name TEXT", [("U1", "one"), ("U2", "two")]),
                     ("cloud_tabs", "device_uuid TEXT, title TEXT, url TEXT, last_viewed_time REAL", [("U1", "a", "https://same.test/", None), ("U2", "a", "https://same.test/", None)]))
    files = {f"{LIBRARY}/History.db": (tmp_path / "h").read_bytes(), f"{LIBRARY}/RecentlyClosedTabs.plist": plistlib.dumps(shut), f"{CONTAINER}/CloudTabs.db": cloud,
             f"{CONTAINER}/SafariTabs.db": bookmarks(tmp_path / "b", [(1, 0, "c", "https://closed.test/", MAC + 7.0, 0, None, None), (2, 0, "s", "https://same.test/", 0, 0, None, None)]),
             "/Users/ann/Documents/SafariTabs.db": b"x"}
    result = ops.run_browser_history(_session(tmp_path, monkeypatch, files), _opts(kinds=["tab"]), lambda m: None)
    rows = list(result.rows)
    assert {(r["browser"], r["user"], r["profile"], r["in_history"]) for r in rows} == {("Safari", "ann", "Safari", None)} and len(rows) == 5
    assert [bool(r["same_as"]) for r in rows if r["url"] == "https://closed.test/"] == [False, True]           # one tab, in two files
    assert not any(r["same_as"] for r in rows if r["url"] == "https://same.test/")           # three devices' tabs of one page
    assert result.summary["tab_pages"] == 4 and result.summary["tab_pages_not_in_history"] == 0


def _aliased(window, times) -> bytes:
    """A binary property list whose windows are one and the same object."""
    return plistlib.dumps({"SessionWindows": [window] * times}, fmt=plistlib.FMT_BINARY)


def test_one_list_at_many_places_does_not_multiply_the_work(monkeypatch):
    """The commit security review of 17384b20: the rows had a limit, and the loop over the tabs had none."""
    class Counted(dict):
        looked = 0

        def get(self, *args):
            Counted.looked += 1
            return super().get(*args)

    for tab_ in ({"TabURL": ""}, "no tab"):
        Counted.looked = 0
        window = {"TabStates": [Counted(tab_) if isinstance(tab_, dict) else tab_] * 2000}
        monkeypatch.setattr("cdexp.plists.loads", lambda data, window=window: {"SessionWindows": [window] * 2000})
        monkeypatch.setattr(tabs, "MAX_PAGES", 3000)
        rows, notes = of_safari(b"", f"{LIBRARY}/LastSession.plist")
        assert rows == [] and Counted.looked < 20_000 and len(notes) == 1 and notes[0].startswith("only a part of it read: it has more than 3000 entries")


def test_one_text_at_many_places_does_not_multiply_the_output(monkeypatch):
    monkeypatch.setattr(tabs, "MAX_SESSION", 10_000)
    data = _aliased({"TabStates": [{"TabURL": "https://a.test/", "TabTitle": "x" * 1000}]}, 500)
    rows, notes = of_safari(data, f"{LIBRARY}/LastSession.plist")
    assert len(rows) == 9 and "only a part of it read" in notes[0]
    monkeypatch.setattr(tabs, "MAX_SESSION", 1 << 20)
    assert len(of_safari(data, f"{LIBRARY}/LastSession.plist")[0]) == 500 and of_safari(data, f"{LIBRARY}/LastSession.plist")[1] == []


def test_many_empty_windows_have_the_limit_too(monkeypatch):
    monkeypatch.setattr(tabs, "MAX_PAGES", 50)
    assert "only a part of it read" in of_safari(_aliased({"TabStates": []}, 51), f"{LIBRARY}/LastSession.plist")[1][0]
    assert of_safari(_aliased({"TabStates": []}, 50), f"{LIBRARY}/LastSession.plist")[1] == []


@pytest.mark.parametrize("unit", ["{},", "[],", "1,"])
def test_json_of_very_many_values_is_not_parsed(monkeypatch, unit):
    """The engineering review of 2027-01-02: 250 KB of a session file could take more than 1 GB of memory."""
    monkeypatch.setattr(tabs, "MAX_VALUES", 1000)
    monkeypatch.setattr(tabs.json, "loads", lambda *a: pytest.fail("parsed"))
    data, notes = ("[" + unit * (1001 if unit == "1," else 501) + "1]").encode(), []         # (a list or an object counts by itself, as does its comma)
    assert tabs.codex(data, notes) == [] and tabs.firefox(packed(data), notes) == []
    assert notes == ["it is not read: its JSON can have more than 1000 values"] * 2


def test_json_at_the_limit_of_values_is_read(monkeypatch):
    data = json.dumps([_chat("c", "https://a.test/")]).encode()
    monkeypatch.setattr(tabs, "MAX_VALUES", sum(data.count(c) for c in (b",", b"{", b"[")))
    notes = []
    assert [e.url for e in tabs.codex(data, notes)] == ["https://a.test/"] and notes == []


def test_a_negative_number_of_pages_taken_from_the_end_takes_all():
    """As the browser has it (CreateTabsAndWindows, kCommandTabNavigationPathPrunedFromBack): it refuses such a number for the two other commands only."""
    data, notes = log(page(1, 0, "https://a.test/0"), (tabs.PRUNED_BACK, i32(1, -10))), []
    assert [e.state for e in tabs.chromium(data, notes, False)] == ["open tab: a page that the tab did not have any more"] and notes == []


SESSION_FILES = [
    *(f"{PROFILE}/{name}" for name in ("sessionstore.jsonlz4", "sessionstore-backups/recovery.jsonlz4", "sessionstore-backups/recovery.baklz4", "sessionstore-backups/previous.jsonlz4",
                                       "sessionstore-backups/upgrade.jsonlz4-20260101000000")),
    *(f"{CHROME}/{name}" for name in ("Sessions/Session_13350000000000000", "Sessions/Tabs_13350000000000000", "Sessions/Apps_13350000000000000", "Sessions_Encrypted/Session_13350000000000000",
                                      "Current Session", "Current Tabs", "Last Session", "Last Tabs")),
    CODEX, *(f"{folder}/{name}" for folder in (LIBRARY, CONTAINER) for name in ("SafariTabs.db", "CloudTabs.db", "BrowserState.db", "RecentlyClosedTabs.plist", "LastSession.plist"))]


@pytest.mark.parametrize("fs_type", ["ntfs", "ext"])
def test_the_set_of_session_files_takes_each_that_is_read_and_is_not_taken_unasked(tmp_path, fs_type):
    """On ext the capitals count: a pattern must have those of the browser."""
    from cdexp import targets
    from test_aitargets import _collect

    beside = [f"{LIBRARY}/SafariTabs.db-wal", f"{PROFILE}/sessionstore.js"]
    others = [f"{PROFILE}/places.sqlite", f"{PROFILE}/cookies.sqlite", f"{CHROME}/History", f"{CHROME}/Cookies", f"{CHROME}/Login Data", f"{LIBRARY}/History.db"]
    assert all(tabs.is_session(path) for path in SESSION_FILES)
    assert _collect(tmp_path, [*SESSION_FILES, *beside, *others], ["browser-tabs"], fs_type) == (sorted([*SESSION_FILES, *beside]), "")
    assert not any("browser-tabs" in names for names in targets.DEFAULTS.values())
