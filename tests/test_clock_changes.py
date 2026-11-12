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


def test_wrong_since_and_the_timeline_corrected(monkeypatch, tmp_path):
    """The cdexp MCP server's carried-over ask (clock-corrected times): a guest booted 3 h fast (its boot logged at
    06:00 on that clock, 03:00 real) and set back at 12:00 (to 09:00). wrong_since is the boot. A time written at 07:00
    on that clock is corrected to 04:00. One at 10:00: the clock ran 09:00-12:00 again after the change, and the log
    wrote a record at 10:30 then, so it may be either: kept, its corrected time in the name; without that record it is
    corrected. One at 13:00 is after the change, as written. A clock set forward (stopped while a VM was paused) gets
    no wrong_since."""
    from cdexp.index import Index

    def at(hour, minute=0):
        return datetime.datetime(2015, 3, 23, hour, minute, tzinfo=UTC)

    def event(n, provider, event_id, when):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data={}, chunk=0)
    boot = event(1, "EventLog", 6005, at(6))
    change = _rec(2, "Microsoft-Windows-Kernel-General", 1, {"OldTime": at(12), "NewTime": at(9)})
    later = event(3, "User32", 1074, at(10, 30))
    forward = _rec(4, "Microsoft-Windows-Kernel-General", 1, {"OldTime": at(14), "NewTime": at(15)})
    logs = {"/Windows/System32/winevt/Logs/System.evtx": [boot, change, later, forward]}
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 1, 0), ("/a.txt", "/", "a.txt", "file", 1, 2, 0)])
    ix._finish({})
    ns = lambda h: int(at(h).timestamp()) * 1_000_000_000      # noqa: E731
    ix.db.execute("UPDATE entries SET btime = ?, mtime = ?, ctime = ?, atime = ? WHERE path = '/a.txt'",
                  (ns(7), ns(10), ns(13), ns(7)))
    ix.db.commit()
    real_lookup = ix.lookup
    ix.lookup = lambda p: {"path": p, "kind": "file"} if p in logs else real_lookup(p)
    session = types.SimpleNamespace(index=ix, volume=types.SimpleNamespace(fs_type="ntfs", label="0"))

    changes = {r["record"]: r for r in ops.run_clock_changes(session, None, lambda m: None).rows}
    assert changes[2]["wrong_since"].startswith("2015-03-23T06:00:00") and changes[2]["logged_again"] == 1
    assert changes[4]["large"] and changes[4]["wrong_since"] is None

    def timeline():
        result = ops.run_timeline(session, types.SimpleNamespace(no_deleted=False, clock_corrected=True))
        rows = list(result.rows)                                               # all read: the notes are said
        return next(r for r in rows if r["name"].startswith("/a.txt")), result.notes

    row, notes = timeline()
    assert row["crtime"] == ns(4) // 10**9 and row["atime"] == ns(4) // 10**9     # 07:00 on the fast clock
    assert row["mtime"] == ns(10) // 10**9 and "mtime may be on a clock +10800 s off, then 2015-03-23T07:00" in row["name"]
    assert row["ctime"] == ns(13) // 10**9 and "ctime" not in row["name"]
    assert "2 corrected, 1 left as written" in notes[0]

    logs["/Windows/System32/winevt/Logs/System.evtx"] = [boot, change, forward]   # nothing logged in 09:00-12:00 again
    row, notes = timeline()
    assert row["mtime"] == ns(7) // 10**9 and "mtime -10800 s" in row["name"] and "3 corrected, 0 left" in notes[0]

    plain = next(r for r in ops.run_timeline(session, types.SimpleNamespace(no_deleted=False)).rows
                 if r["name"].startswith("/a.txt"))
    assert plain["name"] == "/a.txt" and plain["crtime"] == ns(7) // 10**9
    fat = types.SimpleNamespace(index=ix, volume=types.SimpleNamespace(fs_type="fat", label="0"))
    import pytest
    with pytest.raises(SystemExit, match="NTFS"):
        ops.run_timeline(fat, types.SimpleNamespace(no_deleted=False, clock_corrected=True))


def test_an_unknown_count_corrects_nothing(monkeypatch):
    """The commit security review of 4d42d62: logged_again was counted over capped records, so a stretch run again
    late in a long log read as 0 and its times were corrected. Counted over every record now; and a count not made
    (None) is taken as run again: the stretch stays ambiguous, never corrected."""
    def change(again):
        return {"large": True, "wrong_since": "2015-03-23T06:00:00Z", "old_time": "2015-03-23T12:00:00Z",
                "jump_seconds": -10800.0, "logged_again": again, "record": 2, "log": "System"}

    for again, corrected in ((None, False), (0, True), (3, False)):
        monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l, c=change(again): types.SimpleNamespace(rows=[c]))
        (window,) = ops.clock_windows(types.SimpleNamespace())
        assert (window["both"] == (1, 0)) == corrected, again


def test_a_forward_jump_over_times_already_written_was_a_slow_clock_set_right(monkeypatch):
    """The MCP server's round r1110, item 10: on the Windows 10 desktop a jump from 19:58 to 00:58 came after records
    stamped 00:17 and 00:46. The clock had been set 5 h back at boot, with no change logged (a hardware clock read in
    the wrong zone), and the jump set it right. already_past_old counts those records; slow_since is the boot before
    the change in the log's order, and stamped_early what the log wrote from it to the change. Not wrong_since:
    timeline --clock-corrected leaves a slow clock's times alone. A forward jump over no such records has none."""
    def at(day, hour, minute=0):
        return datetime.datetime(2021, 4, day, hour, minute, tzinfo=UTC)

    def event(n, provider, event_id, when):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data={}, chunk=0)
    system = [event(1, "EventLog", 6005, at(29, 12)),                           # an earlier boot, on the right clock
              event(2, "Service Control Manager", 7036, at(30, 0, 17)),
              event(3, "Service Control Manager", 7036, at(30, 0, 46)),
              event(4, "EventLog", 6006, at(30, 0, 47)),
              event(5, "Microsoft-Windows-Kernel-General", 12, at(29, 19, 55)),   # booted 5 h slow
              event(6, "Service Control Manager", 7036, at(29, 19, 56)),
              _rec(7, "Microsoft-Windows-Kernel-General", 1, {"OldTime": at(29, 19, 58), "NewTime": at(30, 0, 58)}),
              _rec(8, "Microsoft-Windows-Kernel-General", 1, {"OldTime": at(30, 3), "NewTime": at(30, 4)})]
    logs = {"/Windows/System32/winevt/Logs/System.evtx": system}
    index = types.SimpleNamespace(lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    rows = {r["record"]: r for r in result.rows}
    jump = rows[7]
    assert jump["already_past_old"] == 3 and jump["slow_since"].startswith("2021-04-29T19:55:00")
    assert jump["stamped_early"] == 2 and jump["wrong_since"] is None
    assert rows[8]["already_past_old"] == 0 and rows[8]["slow_since"] is None
    assert any("already_past_old, for a clock set forward" in n for n in result.notes)


def test_slow_clock_claims_only_what_the_log_shows(monkeypatch):
    """The adversarial review of 2026-11-12. A fast clock a logged change set back leaves records past a later
    forward jump's old time: they are before that logged change, and say nothing of a slow clock. A boot that came
    before the past-old records is not when the clock went slow. A record with no record number aborted the
    analysis. And each change looked at every record of its log."""
    import time

    def at(day, hour, minute=0):
        return datetime.datetime(2021, 4, day, hour, minute, tzinfo=UTC)

    def event(n, provider, event_id, when):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data={}, chunk=0)

    def run(records):
        logs = {"/Windows/System32/winevt/Logs/System.evtx": records}
        index = types.SimpleNamespace(lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
        monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
        monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
        result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
        return {r["record"]: r for r in result.rows}

    change = "Microsoft-Windows-Kernel-General"
    fast = [event(1, "EventLog", 6005, at(30, 10)), event(2, "Service Control Manager", 7036, at(30, 10, 5)),
            event(3, "Service Control Manager", 7036, at(30, 10, 8)),
            _rec(4, change, 1, {"OldTime": at(30, 10, 10), "NewTime": at(29, 10, 10)}),      # set back, logged
            event(5, "EventLog", 6005, at(29, 10, 15)), event(6, "Service Control Manager", 7036, at(29, 10, 30)),
            _rec(8, change, 1, {"OldTime": at(29, 11), "NewTime": at(29, 13)})]              # a resume, 2 h forward
    rows = run(fast)
    assert rows[4]["wrong_since"] and rows[8]["already_past_old"] == 0 and rows[8]["slow_since"] is None
    early_boot = [event(1, "EventLog", 6005, at(29, 12)), event(2, "Service Control Manager", 7036, at(30, 0, 17)),
                  event(3, "Service Control Manager", 7036, at(30, 0, 46)),
                  event(4, "Service Control Manager", 7036, at(29, 19, 56)),
                  _rec(5, change, 1, {"OldTime": at(29, 19, 58), "NewTime": at(30, 0, 58)})]
    rows = run(early_boot)
    assert rows[5]["already_past_old"] == 2 and rows[5]["slow_since"] is None and rows[5]["stamped_early"] is None
    nameless = [event(None, "EventLog", 6005, at(29, 9)), event(1, "EventLog", 6005, at(29, 10)),
                event(None, "Service Control Manager", 7036, at(29, 12)),
                _rec(2, change, 1, {"OldTime": at(29, 11), "NewTime": at(29, 13)})]
    assert run(nameless)[2]["large"]                                # no TypeError: the nameless records are passed by
    many = [_rec(n, change, 1, {"OldTime": at(1, 1), "NewTime": at(1, 3)}) for n in range(1, 20_001)]
    began = time.monotonic()
    assert len(run(many)) == 20_000 and time.monotonic() - began < 20
