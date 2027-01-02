"""browser-history's search rows: one per search a person made (cdexp/websearch.py), or one per URL's visit."""

import json

import pytest

from cdexp import browsers, cli, ops, websearch
from cdexp.gui import analysis

from test_browsers import CHROME, FT, IE_HISTORY, _index_dat, _opts, _session, _url_record

AT = 1_709_294_400 * 10**9          # 2024-03-01T12:00:00Z
MINUTE = 60 * 10**9
GOOGLE = "https://www.google.com/search?q="


def _search(minutes, terms="Red shoes", url=None, **more):
    return browsers.Event("search", None if minutes is None else AT + int(minutes * MINUTE), search_terms=terms,
                          url=url or GOOGLE + terms.replace(" ", "+"), search_from="the table", **more)


def _run(tmp_path, monkeypatch, databases, kind="chromium", **opts):
    """browser-history over {path: events}, browsers.read standing in for the databases."""
    contents = {path: str(n).encode() for n, path in enumerate(databases)}
    by_data = {str(n).encode(): events for n, events in enumerate(databases.values())}
    monkeypatch.setattr(browsers, "read", lambda data, wal, told, kinds, path="": (
        kind, [browsers.Event(**vars(e)) for e in by_data[data] if e.kind in kinds]))
    folder = tmp_path / str(len(list(tmp_path.iterdir())))
    folder.mkdir()
    options = _opts(kinds=opts.pop("kinds", None))
    vars(options).update(opts)
    result = ops.run_browser_history(_session(folder, monkeypatch, contents), options, lambda m: None)
    return list(result.rows), result


def _said(rows):
    return [(r["search_terms"], r["time"][11:19], r["last_time"][11:19], r["times_seen"], r["search_url_count"])
            for r in rows if r["kind"] == "search"]


def test_every_engine_has_its_name():
    assert len(websearch.ENGINE_NAMES) == len(browsers.SEARCH_ENGINES)
    for url, name in {"https://www.bing.com/search?q=a": "Bing", "https://www.google.co.uk/search?q=a": "Google",
                      "https://uk.search.yahoo.com/search?p=a": "Yahoo", "https://duckduckgo.com/?q=a": "DuckDuckGo",
                      "http://search.msn.com/results.aspx?q=a": "MSN and Live Search", "https://www.ask.com/web?q=a": "Ask",
                      "https://www.baidu.com/s?wd=a": "Baidu", "https://yandex.ru/search?text=a": "Yandex",
                      "https://www.youtube.com/results?search_query=a": "www.youtube.com", None: None}.items():
        assert websearch.engine_of(url) == name, url


def test_a_searchs_urls_are_one_row(tmp_path, monkeypatch):
    """The address bar's URL, the results page it became, its second page, the same terms among images, a reload:
    five rows were read as five searches."""
    events = [_search(0, transition="GENERATED|FROM_ADDRESS_BAR|CHAIN_START|CHAIN_END", visit_id=7),
              _search(0.02, "red  shoes", GOOGLE + "red+shoes"), _search(1, url=GOOGLE + "Red+shoes&start=10"),
              browsers.Event("visit", AT + MINUTE, url="https://shop.example/"),
              _search(20, "RED SHOES", GOOGLE + "RED+SHOES&tbm=isch"), _search(49, transition="RELOAD")]
    rows, result = _run(tmp_path, monkeypatch, {CHROME: events})
    assert _said(rows) == [("Red shoes", "12:00:00", "12:49:00", 5, 4)]
    assert [r["kind"] for r in rows] == ["search", "visit"] and rows[0]["visit_id"] == 7
    assert rows[0]["search_engine"] == "Google" and rows[0]["search_copies"] == 0 and rows[0]["state"] is None
    assert rows[1]["search_engine"] is rows[1]["times_seen"] is rows[1]["search_url_count"] is None
    assert result.summary["search_rows"] == 5 and result.summary["searches"] == 1 and result.summary["shown"] == 2
    (note,) = [n for n in result.notes if n.startswith("5 search row(s)")]
    assert "given as 1 search(es)" in note and "--search-urls" in note
    # every URL as before, on request
    rows, result = _run(tmp_path, monkeypatch, {CHROME: events}, search_urls=True)
    assert [r["kind"] for r in rows] == ["search"] * 3 + ["visit"] + ["search"] * 2
    assert not any(r["times_seen"] or r["search_url_count"] for r in rows) and "searches" not in result.summary
    assert not any("search row(s)" in n for n in result.notes)


def test_what_makes_another_search(tmp_path, monkeypatch):
    """The same terms a day later, or more than 30 minutes after their last visit, on another engine or in another
    profile, and other terms however alike."""
    edge = "/Users/alice/AppData/Local/Microsoft/Edge/User Data/Default/History"
    rows, _ = _run(tmp_path, monkeypatch, {
        CHROME: [_search(0), _search(1, "Red shoes size 9"), _search(2, url="https://www.bing.com/search?q=Red+shoes"),
                 _search(30), _search(60.01), _search(24 * 60)],
        edge: [_search(3)], CHROME.replace("Default", "Profile 1"): [_search(4)]})
    assert [(r["browser"], r["search_engine"], r["search_terms"], r["time"][8:16], r["times_seen"]) for r in rows] == [
        ("Chrome", "Google", "Red shoes", "01T12:00", 2), ("Chrome", "Google", "Red shoes size 9", "01T12:01", 1),
        ("Chrome", "Bing", "Red shoes", "01T12:02", 1), ("Chrome", "Google", "Red shoes", "01T13:00", 1),
        ("Chrome", "Google", "Red shoes", "02T12:00", 1), ("Chrome", "Google", "Red shoes", "01T12:04", 1),
        ("Edge", "Google", "Red shoes", "01T12:03", 1)]


def test_a_search_with_no_time_or_no_terms_stays_its_own_row(tmp_path, monkeypatch):
    rows, _ = _run(tmp_path, monkeypatch, {CHROME: [_search(0), _search(None), _search(None), _search(1, " "),
                                                    _search(2, " ")]})
    assert len(rows) == 5 and [r["times_seen"] for r in rows] == [1] * 5


def test_what_the_one_row_says_of_the_others(tmp_path, monkeypatch):
    events = [_search(0, state="modified 2024-03-01T12:00:00Z", transition="RELOAD|CHAIN_START"),
              _search(1, state="modified 2024-03-01T12:01:00Z"), _search(2, state="freed record")]
    (row,), _ = _run(tmp_path, monkeypatch, {CHROME: events})
    assert "its first visit reloaded or went back to a results page" in row["state"]
    assert "1 of its other visits have another state" in row["state"]       # not the one whose numbers alone differ


def test_the_time_limits_come_before_the_searches(tmp_path, monkeypatch):
    rows, _ = _run(tmp_path, monkeypatch, {CHROME: [_search(0), _search(5), _search(10)]}, after="2024-03-01T12:01:00Z")
    assert _said(rows) == [("Red shoes", "12:05:00", "12:10:00", 2, 1)]


def test_internet_explorers_copies_go_with_their_visit(tmp_path, monkeypatch):
    """XP keeps a visit in History.IE5's index.dat and in daily and weekly files, read one by one: one search, its copies
    counted apart from its visits, and never mixed with another day's."""
    url = "http://search.msn.com/results.aspx?q=red+shoes"
    minute = 60 * 10_000_000

    def record(at, prefix="Visited: "):
        return _url_record(f"{prefix}Mr. Evil@{url}", at, at)
    main = _index_dat([record(FT), record(FT + 24 * 60 * minute)])
    daily = _index_dat([record(FT, ":2024030120240302: "), record(FT + 5 * minute, ":2024030120240302: ")])
    contents = {f"{IE_HISTORY}/index.dat": main, f"{IE_HISTORY}/MSHist012024030120240302/index.dat": daily}
    session = _session(tmp_path, monkeypatch, contents)
    result = ops.run_browser_history(session, _opts(kinds=["search"]), lambda m: None)
    rows = list(result.rows)
    assert [(r["time"][8:16], r["times_seen"], r["search_copies"], r["same_as"]) for r in rows] == [
        ("01T12:00", 2, 1, None), ("02T12:00", 1, 0, None)]
    assert result.summary["search_rows"] == 4 and result.summary["shown"] == 2
    once = list(ops.run_browser_history(session, _opts(kinds=["search"], visits_once=True), lambda m: None).rows)
    assert [(r["times_seen"], r["search_copies"]) for r in once] == [(2, 0), (1, 0)]


def test_a_copys_copy_and_a_copy_whose_visit_is_not_held():
    def row(event, original=None):
        return websearch.Row(event, ("Internet Explorer", "/x"), "/x", "/x (History)" if original else None, original)
    low, medium, weekly, other = _search(0), _search(1), _search(9000), _search(5)
    groups, folded = websearch.searches([row(low), row(weekly, medium), row(medium, low), row(other, _search(5))])
    assert [(s.first.event, s.visits, s.copies) for s in groups] == [(low, 1, 2), (other, 0, 1)]
    assert folded == {id(medium), id(weekly)}
    a, b = _search(0), _search(1)               # copies of each other, as nothing should make them: they end
    assert len(websearch.searches([row(a, b), row(b, a)])[0]) == 2


def test_internet_explorers_files_are_one_profile_and_other_databases_are_not():
    history = "/Users/a/AppData/Local/Microsoft/Windows/History"
    assert len({websearch.profile_of(p, "index.dat") for p in (
        f"{history}/History.IE5/index.dat", f"{history}/Low/History.IE5/MSHist012024030120240302/index.dat")}) == 1
    assert websearch.profile_of(f"{history}/History.IE5/index.dat", "index.dat") != websearch.profile_of(
        f"{history.replace('/a/', '/b/')}/History.IE5/index.dat", "index.dat")
    assert websearch.profile_of(CHROME, "chromium") == CHROME


@pytest.mark.parametrize("path,kind", [(CHROME, "chromium"), (f"{IE_HISTORY}/index.dat", "index.dat")])
def test_rows_past_the_most_held_are_listed_singly_and_said(tmp_path, monkeypatch, path, kind):
    monkeypatch.setattr(websearch, "MAX_SEARCHES_HELD", 2)
    rows, result = _run(tmp_path, monkeypatch, {path: [_search(n) for n in range(5)]}, kind=kind)
    assert sorted(r["times_seen"] or 0 for r in rows) == [0, 0, 0, 2]
    assert any("3 row(s) past the first 2 held at once are listed one by one" in n for n in result.notes)
    assert result.summary["search_rows"] == 5


def test_many_searches_take_time_by_their_number(tmp_path):
    """Crafted: one search's 200,000 rows, each a copy of the one before."""
    import time
    rows, before = [], None
    for n in range(200_000):
        e = _search(n / 1000)
        rows.append(websearch.Row(e, ("IE", "/x"), "/x", "/x" if before else None, before))
        before = e
    began = time.monotonic()
    websearch.searches(rows)
    assert time.monotonic() - began < 20


def test_search_once_is_as_it_was_and_not_with_search_urls(tmp_path, monkeypatch, capsys):
    rows, result = _run(tmp_path, monkeypatch, {CHROME: [_search(0), _search(24 * 60)]}, search_once=True)
    assert [(r["times_seen"], r["search_url_count"]) for r in rows] == [(2, None)] and "searches" not in result.summary
    with pytest.raises(SystemExit):
        cli.main(["browser-history", "--search-once", "--search-urls", "disk"])
    assert "not allowed with" in capsys.readouterr().err
    assert analysis.KINDS["browser-history"][1]["search_urls"] is False


def test_the_rows_columns_are_the_ones_listed(tmp_path, monkeypatch):
    rows, result = _run(tmp_path, monkeypatch, {CHROME: [_search(0)]})
    assert list(rows[0]) == ops.BROWSER_COLUMNS
    assert json.loads(next(iter(result.renderers["json"](rows, {}))))["search_engine"] == "Google"


def test_the_api_takes_search_urls():
    options = analysis.Analyses._options
    assert options("browser-history", {"search_urls": True}).search_urls is True
    assert options("browser-history", {}).search_urls is False
    with pytest.raises(Exception, match="search_urls must be true or false"):
        options("browser-history", {"search_urls": "yes"})
    with pytest.raises(Exception, match="cannot both be given"):
        options("browser-history", {"search_urls": True, "search_once": True})


def test_two_users_internet_explorer_searches_are_two(tmp_path, monkeypatch):
    """index.dat files are read one by one and their searches put together after: not those of two people, though the
    records name no user."""
    other = IE_HISTORY.replace("/History.IE5", "x/History.IE5")
    assert other != IE_HISTORY
    rows, _ = _run(tmp_path, monkeypatch, {f"{IE_HISTORY}/index.dat": [_search(0)], f"{other}/index.dat": [_search(5)]},
                   kind="index.dat")
    assert _said(rows) == [("Red shoes", "12:00:00", "12:00:00", 1, 1), ("Red shoes", "12:05:00", "12:05:00", 1, 1)]


def test_a_webcaches_copy_of_a_search_is_no_visit_of_its_own(tmp_path, monkeypatch):
    """Protected Mode's Low container and the Medium one hold one visit with one ModifiedTime, their AccessedTimes
    apart: one search, seen once, with a copy; and with the copies left out, none."""
    events = [_search(0, transition="History (partition L)", modified_ns=AT),
              _search(20, transition="History (partition M)", modified_ns=AT)]
    path = "/Users/a/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat"
    for visits_once, copies in ((False, 1), (True, 0)):
        rows, _ = _run(tmp_path, monkeypatch, {path: events}, kind="webcache", visits_once=visits_once)
        assert [(r["times_seen"], r["search_copies"], r["last_time"][11:19]) for r in rows] == [(1, copies, "12:00:00")]
