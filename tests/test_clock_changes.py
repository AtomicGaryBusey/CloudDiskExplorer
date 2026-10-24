"""clock-changes: the System log's Kernel-General 1 and the Security log's 4616, with the jump and large ones flagged
(the cdexp MCP server's round 26: guest clock-set events surfaced)."""

import datetime
import types

from cdexp import evtx, ops

UTC = datetime.timezone.utc


def _rec(n, provider, event_id, data):
    return evtx.Record(record=n, time_created=datetime.datetime(2015, 3, 23, 19, 8, 15, tzinfo=UTC),
                       event_id=event_id, level=4, provider=provider, channel=None, computer=None, user_sid=None,
                       data=data, chunk=0)


def test_changes_their_jump_and_who_made_them(monkeypatch):
    logs = {"/Windows/System32/winevt/Logs/System.evtx": [
                _rec(1, "Microsoft-Windows-Kernel-General", 1,
                     {"OldTime": datetime.datetime(2015, 3, 23, 18, 57, 1, tzinfo=UTC),
                      "NewTime": datetime.datetime(2015, 3, 23, 19, 8, 15, tzinfo=UTC), "Reason": 2}),
                _rec(2, "Microsoft-Windows-Kernel-General", 12, {}),                       # not a clock change
                _rec(3, "Microsoft-Windows-Kernel-General", 1,
                     {"OldTime": "2015-03-23T17:25:47.1925980Z", "NewTime": "2015-03-23T17:25:47.1919990Z"})],
            "/Windows/System32/winevt/Logs/Security.evtx": [
                _rec(4, "Microsoft-Windows-Security-Auditing", 4616,
                     {"PreviousTime": "2015-03-25T10:34:25Z", "NewTime": "2015-03-22T14:33:53Z",
                      "ProcessName": "C:\\Windows\\System32\\oobe\\msoobe.exe", "SubjectUserName": "PC$"})]}
    index = types.SimpleNamespace(lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    rows = {r["record"]: r for r in result.rows}
    assert set(rows) == {1, 3, 4}
    assert rows[1]["jump_seconds"] == 674.0 and rows[1]["large"] and rows[1]["reason"] == 2
    assert rows[3]["jump_seconds"] == -0.001 and not rows[3]["large"]
    assert rows[4]["jump_seconds"] == -244832.0 and rows[4]["process"].endswith("msoobe.exe")
    assert {k: result.summary[k] for k in ("changes", "large", "logs")} == {"changes": 3, "large": 2, "logs": 2}


def test_logons_and_shutdowns_inside_a_jumps_window_are_flagged(monkeypatch):
    """The cdexp MCP server's round 27: link clock changes to other times. The clock set back from 12:00 to 09:00
    ran 09:00-12:00 twice: a logon logged at 10:00 may come from before or after the change. A logon at 13:00 and
    events outside every large jump are not flagged."""
    def at(hour, minute=0):
        return datetime.datetime(2015, 3, 23, hour, minute, tzinfo=UTC)

    def event(n, provider, event_id, when):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data={}, chunk=0)
    system = [_rec(1, "Microsoft-Windows-Kernel-General", 1, {"OldTime": at(12), "NewTime": at(9)}),
              event(2, "EventLog", 6005, at(9, 30)), event(3, "User32", 1074, at(14))]
    security = [_rec(4, "Microsoft-Windows-Security-Auditing", 4616, {"PreviousTime": "2015-03-23T12:00:00Z",
                                                                     "NewTime": "2015-03-23T09:00:00Z"}),
                event(5, "Microsoft-Windows-Security-Auditing", 4624, at(10)),
                event(6, "Microsoft-Windows-Security-Auditing", 4624, at(13)),
                event(7, "Some-Other-Provider", 4624, at(10, 5))]          # the ID alone is not the event
    logs = {"/Windows/System32/winevt/Logs/System.evtx": system, "/Windows/System32/winevt/Logs/Security.evtx": security}
    index = types.SimpleNamespace(lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    assert all(r["events_in_window"].startswith("2: ") for r in rows)          # the jump, as each log records it
    assert "event log started (6005) at 2015-03-23T09:30" in rows[0]["events_in_window"]
    assert "logon (4624) at 2015-03-23T10:00" in rows[0]["events_in_window"]
    assert "13:00" not in rows[0]["events_in_window"] and "10:05" not in rows[0]["events_in_window"]
    assert result.summary["events_in_windows"] == 2                            # each event once


def test_windows_are_found_by_bisection_and_the_cap_is_said(monkeypatch):
    """The commit security review: each jump scanned every event (changes x events), and events past the cap were
    dropped silently. 3,000 jumps over 50,000 events finish at once now, and a cap reached is a note."""
    import time

    base = datetime.datetime(2015, 3, 23, tzinfo=UTC)
    jumps = [_rec(i, "Microsoft-Windows-Kernel-General", 1,
                  {"OldTime": base + datetime.timedelta(hours=2), "NewTime": base}) for i in range(3000)]
    logons = [evtx.Record(record=i, time_created=base + datetime.timedelta(seconds=i % 7000), event_id=4624, level=4,
                          provider="Microsoft-Windows-Security-Auditing", channel=None, computer=None, user_sid=None,
                          data={}, chunk=0) for i in range(50_000)]
    logs = {"/Windows/System32/winevt/Logs/System.evtx": jumps,
            "/Windows/System32/winevt/Logs/Security.evtx": logons}
    index = types.SimpleNamespace(lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    monkeypatch.setattr(ops, "MAX_WINDOW_EVENTS", 40_000)
    began = time.perf_counter()
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    assert time.perf_counter() - began < 10 and len(rows) == 3000
    assert any("only the first 40000 read are checked" in n for n in result.notes)
    assert result.summary["events_in_windows"] <= 40_000
