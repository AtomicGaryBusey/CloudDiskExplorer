"""clock-changes: the System log's Kernel-General 1 and the Security log's 4616, with the jump and large ones flagged
(the cdexp MCP server's round 26: guest clock-set events surfaced)."""

import dataclasses
import datetime
import time
import types

import pytest
from workcount import at_most

from cdexp import cli, evtx, ops
from cdexp.analyses import winruns

UTC = datetime.timezone.utc

NO_ENTRIES = types.SimpleNamespace(execute=lambda *_: [])       # a stand-in index's, for norows.elsewhere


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
    index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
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
    index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    # the logged changes (record 7's 10:05 after record 6's 13:00 is a step back of its own, said apart)
    rows = [r for r in result.rows if not r["source"].startswith("no change logged")]
    assert all(r["events_in_window"].startswith("2: ") for r in rows)          # the jump, as each log records it
    assert "event log started (6005) at 2015-03-23T09:30" in rows[0]["events_in_window"]
    assert "logon (4624) at 2015-03-23T10:00" in rows[0]["events_in_window"]
    assert "13:00" not in rows[0]["events_in_window"] and "10:05" not in rows[0]["events_in_window"]
    assert result.summary["events_in_windows"] == 2                            # each event once


def test_a_logon_with_two_records_is_one_event_in_a_jumps_window(monkeypatch):
    """Windows logs a 4624 for each of the two sessions of one logon: events_in_window listed and counted both."""
    def at(hour, second=0):
        return datetime.datetime(2015, 3, 23, hour, 0, second, tzinfo=UTC)

    def logon(n, own, when, **more):
        return evtx.Record(record=n, time_created=when, event_id=4624, level=0, channel=None, computer=None,
                           provider="Microsoft-Windows-Security-Auditing", user_sid=None, chunk=0, data={
                               "TargetUserName": "informant", "TargetDomainName": "PC", "LogonType": 2,
                               "ProcessId": "0x194", "TargetLogonId": own, **more})
    security = [logon(5, "0xa", at(10)), logon(6, "0xb", at(10)),               # one logon, before Windows 10
                logon(7, "0xc", at(11), TargetLinkedLogonId="0xd"),             # one logon, Windows 10
                logon(8, "0xd", at(11, 1), TargetLinkedLogonId="0xc"),
                logon(9, "0xe", at(11, 2), TargetLinkedLogonId="0x0")]          # a logon of its own
    logs = {"/Windows/System32/winevt/Logs/System.evtx": [
                _rec(1, "Microsoft-Windows-Kernel-General", 1, {"OldTime": at(12), "NewTime": at(9)})],
            "/Windows/System32/winevt/Logs/Security.evtx": security}
    index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    row = next(r for r in result.rows if r["events_in_window"])
    assert row["events_in_window"].startswith("3 (and 2 second record(s) of a logon): ")
    assert row["events_in_window"].count("logon (4624)") == 3
    assert row["events_in_window"].count("logon, second record (4624)") == 2           # listed, never left out
    list(result.rows)
    assert result.summary["events_in_windows"] == 3
    assert any("counts once (2 second record(s) in these windows" in n for n in result.notes)


def test_windows_are_found_by_bisection_and_the_cap_is_said(monkeypatch):
    """The commit security review: each jump scanned every event (changes x events), and events past the cap were
    dropped silently. 3,000 jumps over 50,000 events finish at once now, and a cap reached is a note."""

    base = datetime.datetime(2015, 3, 23, tzinfo=UTC)
    jumps = [_rec(i, "Microsoft-Windows-Kernel-General", 1,
                  {"OldTime": base + datetime.timedelta(hours=2), "NewTime": base}) for i in range(3000)]
    logons = [evtx.Record(record=i, time_created=base + datetime.timedelta(seconds=i % 7000), event_id=4624, level=4,
                          provider="Microsoft-Windows-Security-Auditing", channel=None, computer=None, user_sid=None,
                          data={}, chunk=0) for i in range(50_000)]
    logs = {"/Windows/System32/winevt/Logs/System.evtx": jumps,
            "/Windows/System32/winevt/Logs/Security.evtx": logons}
    index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    monkeypatch.setattr(ops, "MAX_WINDOW_EVENTS", 40_000)
    with at_most(10_000_000, winruns):          # a count, not a time: every change over every event is 240 million
        result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
        rows = [r for r in result.rows if r["logged"]]                 # the logged changes; steps are rows too
    assert len(rows) == 3000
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
    # each change's record stamped at its new time, as Windows writes it just after the change (stamped 19:08, they
    # made the log step back 19:08 -> 10:30 with no change logged, which is now a window of its own: r1216)
    change = _rec(2, "Microsoft-Windows-Kernel-General", 1, {"OldTime": at(12), "NewTime": at(9)})
    change = dataclasses.replace(change, time_created=at(9))
    later = event(3, "User32", 1074, at(10, 30))
    forward = _rec(4, "Microsoft-Windows-Kernel-General", 1, {"OldTime": at(14), "NewTime": at(15)})
    forward = dataclasses.replace(forward, time_created=at(15))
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
    # The MCP server's rounds r1215 and r1216: a short verdict per stretch, as a report needs it
    result = ops.run_clock_changes(session, None, lambda m: None)
    list(result.rows)
    (verdict,) = result.summary["verdicts"]
    assert verdict.startswith("times between 2015-03-23T06:00:00") and "were written on a clock 10800 s fast" in verdict
    assert "each reads that much later than the real time; except from 2015-03-23T09:00:00" in verdict
    assert "(1 record(s) logged then): a time there may be either" in verdict
    assert any("summary.verdicts" in n for n in result.notes)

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
    index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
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

    def at(day, hour, minute=0):
        return datetime.datetime(2021, 4, day, hour, minute, tzinfo=UTC)

    def event(n, provider, event_id, when):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data={}, chunk=0)

    def run(records):
        logs = {"/Windows/System32/winevt/Logs/System.evtx": records}
        index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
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
    # linear in the jumps: 4 times as many take 4 times the work, and quadratic code 16 times. The lines run are
    # counted, not the time: the growth in seconds passed one quadratic run in three on Windows ARM64
    def work(count):
        many = [_rec(n, change, 1, {"OldTime": at(1, 1), "NewTime": at(1, 3)}) for n in range(1, count + 1)]
        with at_most(10_000_000, winruns) as done:
            assert len(run(many)) == count
        return done[0]
    small, large = work(2_000), work(8_000)
    assert large < 5 * small, (small, large)


def _hour(n):
    return datetime.datetime(2021, 4, 1, tzinfo=UTC) + datetime.timedelta(hours=n)


def _changes(monkeypatch, **named):
    """clock-changes over made logs, each a list of (record, kind, hour, hour set to): the logged changes' rows."""
    logs = {f"/Windows/System32/winevt/Logs/{name}.evtx": [
        dataclasses.replace(_rec(n, "Microsoft-Windows-Kernel-General" if kind == "set" else "EventLog",
                                 {"boot": 6005, "set": 1}.get(kind, 7036),
                                 {"OldTime": at if at is None else _hour(at), "NewTime": to if to is None else _hour(to)}
                                 if kind == "set" else {}), time_created=None if at is None else _hour(at))
        for n, kind, at, to in records] for name, records in named.items()}
    index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    return [r for r in result.rows if r["source"].startswith(("System log", "Security log"))]


def test_wrong_since_and_slow_since_are_what_the_guide_says_on_any_log(monkeypatch):
    """Both are looked up, not searched for, since many changes over many boots were quadratic. Here each is worked out
    as docs/user-guide/cli.md words it, on small random logs: the same times again and again, records with no number,
    no time or a number used twice, changes that lack a time, boots stamped after the time a clock was set back from."""
    import random

    rnd, wrong, slow = random.Random(20261223), 0, 0
    for _ in range(400):
        made = {}
        for name in ("System", "Security")[:rnd.choice((1, 1, 2))]:
            made[name], n = [], 0
            kinds = rnd.choice((("boot", "set", "set", "other"), ("set", "other")))         # some logs have no boots
            for _ in range(rnd.randrange(2, 14)):
                n += rnd.choice((0, 1, 1, 1, 1, 3))
                made[name].append((None if rnd.random() < 0.05 else n, rnd.choice(kinds),
                                   None if rnd.random() < 0.05 else rnd.randrange(8),
                                   None if rnd.random() < 0.05 else rnd.randrange(8)))
            for _ in range(rnd.randrange(3)):       # a slow session: a boot after later times, a boot or so more, set right
                late, slow_at = rnd.randrange(4, 8), rnd.randrange(4)
                for kind, at in (("other", late), ("boot", slow_at), (rnd.choice(("boot", "other")), rnd.randrange(8)),
                                 ("set", rnd.randrange(8))):
                    n += rnd.choice((0, 1, 1, 1, 1, 2))
                    made[name].append((n, kind, at, rnd.randrange(8) if kind == "set" else None))
        boots = [at for records in made.values() for _, kind, at, _ in records if kind == "boot" and at is not None]
        expected = []
        for name, records in made.items():
            numbered = [r for r in records if r[0] is not None]
            sets = [(n, at, to) for n, kind, at, to in numbered if kind == "set" and None not in (at, to) and at != to]
            own = [(n, at) for n, kind, at, _ in numbered if kind == "boot" and at is not None]
            for n, kind, old, new in records:
                if kind != "set":
                    continue
                since = began = None
                if None not in (n, old, new) and new < old:
                    since = max([at for r, at in own if r < n and at <= old] if own else [b for b in boots if b <= old],
                                default=None)
                    since = max([since, *(to for r, _, to in sets if r < n and to <= old and to != new)],
                                key=lambda v: -1 if v is None else v)
                elif None not in (n, old, new) and new > old:
                    last = max((r for r, _, _ in sets if r < n), default=-1)
                    past = [r for r, _, at, _ in numbered if last < r < n and at is not None and at > old]
                    began = min(((r, at) for r, at in own if past and max(past) < r < n and at <= old),
                                default=(None, None))[1]
                expected.append((n, old, new, since, began))
        rows = _changes(monkeypatch, **made)
        got = [(r["record"], r["old_time"], r["new_time"], r["wrong_since"], r["slow_since"]) for r in rows]

        def text(hour):
            return None if hour is None else ops._ns_text(int(_hour(hour).timestamp()) * 10**9)
        # where the other log's change explains the records past old_time, nothing is inferred (past_old_by)
        explained = {(r["log"], r["record"], r["old_time"], r["new_time"]) for r in rows if r["past_old_by"]}
        wanted = [(n, text(old), text(new), text(since), None if any(e[1:] == (n, text(old), text(new)) for e in explained)
                   else text(began)) for n, old, new, since, began in expected]
        if len(made) == 1:                          # two logs' records of one change are made one row
            assert got == wanted, made
        else:
            assert set(got) <= set(wanted), made
        wrong += sum(w[3] is not None for w in wanted)
        slow += sum(w[4] is not None for w in wanted)
    assert wrong > 200 and slow > 20, (wrong, slow)             # the logs held what is asked about


@pytest.mark.parametrize("shape", ["set back", "set forward"])
def test_many_changes_over_many_boots_are_linear(monkeypatch, shape):
    """Each set-back read through all of its log's boots, and each forward jump over records already past its old time:
    4 times as many of both took 16 times the work. Counted, not timed; and with the boots' times in falling order,
    where a sorted list with each inserted moves every one after it (C's work, which no count of lines sees)."""
    def work(count):
        if shape == "set back":
            records = [(n, "boot", count - n, None) for n in range(count)]
            records += [(count + n, "set", count + 2, count + 1) for n in range(count)]
        else:       # a record past the jump's old time, a boot, the jump: each jump's stretch is its own
            records = [r for n in range(0, 3 * count, 3) for r in ((n, "other", 5, None), (n + 1, "boot", 1, None),
                                                                    (n + 2, "set", 2, 4))]
        with at_most(20_000_000, winruns) as done:
            rows = _changes(monkeypatch, System=records)
        assert len(rows) == count and all(r["wrong_since" if shape == "set back" else "slow_since"] for r in rows)
        return done[0]
    small, large = work(500), work(2_000)
    assert large < 6 * small, (small, large)


def test_the_latest_time_before_a_record_inserts_nothing_into_a_long_list():
    """400,000 times in falling order: a sorted list with each put at its front moves 640 GB, about half a minute. A clock,
    as the moving is inside one call; well under 2 s now."""
    count = 400_000
    found = [(n, count - n) for n in range(count)]
    began = time.process_time()
    assert winruns._latest_before(found, [(count, count, None), (count, count, count), (1, count, None), (0, count, None),
                                          (count, 0, None)]) == [count, count - 1, count, None, None]
    assert time.process_time() - began < 8


def test_logged_again_is_counted_exactly_for_every_set_back(monkeypatch):
    """The adversarial review of 2026-11-12, reproduced 2026-11-20: logged_again looked at every record after each
    set-back, within a budget of 5 million in all, so about 25 set-backs on a 200,000-record log left the later ones
    uncounted (null), and `timeline --clock-corrected` corrected nothing on them. Each is now counted exactly, and
    the count agrees with a plain one on random logs."""
    import random

    def at(seconds):
        return datetime.datetime(2021, 1, 1, tzinfo=UTC) + datetime.timedelta(seconds=seconds)

    def event(n, when):
        return evtx.Record(record=n, time_created=when, event_id=7036, level=4, provider="Service Control Manager",
                           channel=None, computer=None, user_sid=None, data={}, chunk=0)

    def run(records):
        logs = {"/Windows/System32/winevt/Logs/System.evtx": records}
        index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
        monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
        monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
        return ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)

    change = "Microsoft-Windows-Kernel-General"
    # 120 set-backs of an hour each, early in a 60,000-record log: 120 x ~60,000 records after them is past 5 million
    records = [evtx.Record(record=1, time_created=at(0), event_id=6005, level=4, provider="EventLog", channel=None,
                           computer=None, user_sid=None, data={}, chunk=0)]
    clock, n = 0, 2
    for _ in range(120):
        for _ in range(5):
            clock += 60
            records.append(event(n, at(clock)))
            n += 1
        records.append(_rec(n, change, 1, {"OldTime": at(clock + 1), "NewTime": at(clock + 1 - 3600)}))
        clock += 1 - 3600
        n += 1
    while n <= 60_000:
        clock += 1
        records.append(event(n, at(clock)))
        n += 1
    rows = [r for r in run(records).rows if r["large"] and r["logged"]]       # the logged changes (each of their
    assert len(rows) == 120 and all(r["wrong_since"] for r in rows)       # step backs is a row too, explained)
    assert all(isinstance(r["logged_again"], int) for r in rows)              # none left uncounted

    def plain(found, low, high):
        return sum(1 for _, t in found if low <= t <= high)
    rng = random.Random(7)
    for _ in range(200):
        found = [(i, rng.randrange(50)) for i in range(rng.randrange(1, 40))]
        asked = [(rng.randrange(len(found) + 1), rng.randrange(50), rng.randrange(50), None) for _ in range(10)]
        assert ops._count_after(found, asked) == [plain(found[f:], lo, hi) for f, lo, hi, _ in asked]


def test_a_set_back_logged_only_in_security_explains_a_later_forward_jumps_records(monkeypatch):
    """The review of the repairs, 2026-11-12, reproduced 2026-11-20: a fast clock set back with the change logged in
    Security only (System's record of it rolled over, or never written) left System's fast-clock records past a later
    forward jump's old time, and they were read as a slow clock set right: a false slow_since and stamped_early. A
    large set-back in another log that reached past those records and came back before the jump's old time can
    explain them, so nothing is inferred, and the row says which change."""
    def at(day, hour, minute=0):
        return datetime.datetime(2021, 4, day, hour, minute, tzinfo=UTC)

    def event(n, provider, event_id, when):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data={}, chunk=0)

    def run(system, security):
        logs = {"/Windows/System32/winevt/Logs/System.evtx": system,
                "/Windows/System32/winevt/Logs/Security.evtx": security}
        index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
        monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
        monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
        result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
        return {(r["log"].rsplit("/", 1)[-1], r["record"]): r for r in result.rows}

    system = [event(1, "EventLog", 6005, at(30, 10)), event(2, "Service Control Manager", 7036, at(30, 10, 5)),
              event(3, "Service Control Manager", 7036, at(30, 10, 8)),
              event(5, "EventLog", 6005, at(29, 10, 15)), event(6, "Service Control Manager", 7036, at(29, 10, 30)),
              _rec(8, "Microsoft-Windows-Kernel-General", 1, {"OldTime": at(29, 11), "NewTime": at(29, 13)})]
    set_back = _rec(40, "Microsoft-Windows-Security-Auditing", 4616,
                    {"PreviousTime": at(30, 10, 10), "NewTime": at(29, 10, 10)})
    rows = run(system, [set_back])
    jump = rows[("System.evtx", 8)]
    assert jump["already_past_old"] == 3                                    # the records are there, as before
    assert jump["slow_since"] is None and jump["stamped_early"] is None
    assert rows[("Security.evtx", 40)]["large"]
    assert "Security.evtx" in (jump["past_old_by"] or "") and "record 40" in jump["past_old_by"]
    # with no such change anywhere, the inference is made as before
    rows = run(system, [])
    assert rows[("System.evtx", 8)]["slow_since"].startswith("2021-04-29T10:15:00")
    assert rows[("System.evtx", 8)]["past_old_by"] is None


def test_one_change_from_both_logs_is_one_row_and_the_windows_are_given(monkeypatch):
    """The MCP server's round r1212: the Data Leakage PC's change read as two rows (System's Kernel-General 1 and
    Security's 4616), and the Windows 10 runs could not tell which of their times a jump touched. One change logged by
    both is one row (also_in names the other record, its process and account taken in); summary.affected_windows
    gives each large change's window, to the next large change, with how far the clock moved."""
    old, new = "2021-04-29T19:58:39Z", "2021-04-30T00:58:42Z"
    later_old, later_new = "2021-05-01T10:00:00Z", "2021-05-01T08:00:00Z"
    logs = {"/Windows/System32/winevt/Logs/System.evtx": [
                _rec(1, "Microsoft-Windows-Kernel-General", 1, {"OldTime": old, "NewTime": new, "Reason": 3}),
                _rec(2, "Microsoft-Windows-Kernel-General", 1, {"OldTime": later_old, "NewTime": later_new})],
            "/Windows/System32/winevt/Logs/Security.evtx": [
                _rec(7, "Microsoft-Windows-Security-Auditing", 4616,
                     {"PreviousTime": "2021-04-29T19:58:40Z", "NewTime": "2021-04-30T00:58:42Z",
                      "ProcessName": "C:\\Windows\\System32\\VBoxService.exe", "SubjectUserName": "SYSTEM"})]}
    index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    rows = {r["record"]: r for r in result.rows}
    # both kept, each naming the other, neither's fields taken for the other's (the commit security review of
    # 1b7f1faa: a crafted record timed to match a real change must not hide, or lend, a process or account)
    assert set(rows) == {1, 2, 7} and result.summary["changes_distinct"] == 2
    assert rows[1]["also_in"] == "Security log, 4616 (record 7)"
    assert rows[7]["also_in"] == "System log, Kernel-General 1 (record 1)"
    assert rows[1]["process"] is None and rows[7]["process"].endswith("VBoxService.exe")
    assert rows[1]["reason"] == 3 and rows[2]["also_in"] is None
    first, second = result.summary["affected_windows"]
    assert first["from"].startswith("2021-04-30T00:58:42") and first["until"].startswith("2021-05-01T10:00:00")
    assert first["clock_moved_seconds"] == 18003 and second["clock_moved_seconds"] == -7200 and second["until"] is None
    assert any("both rows kept, each naming the other in also_in" in n for n in result.notes)


def test_a_session_that_ran_fast_and_was_set_right_with_no_change_logged(monkeypatch):
    """The MCP server's rounds r1212 and r1214: a guest VM's sessions that ran fast with no logged correction. A log
    writes its records in order, so a later record stamped well before the one before it is a set-back no change
    logged; at a boot (event log started), the session before most likely ran fast. A logged change that set the
    clock to about then explains a step, which is then not listed."""
    def at(hour, minute=0):
        return datetime.datetime(2021, 7, 3, hour, minute, tzinfo=UTC)

    def event(n, provider, event_id, when, data=None):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data=data or {}, chunk=0)
    system = [event(1, "EventLog", 6005, at(9)), event(2, "Service Control Manager", 7036, at(11)),
              event(3, "EventLog", 6006, at(12)),                       # the session ran to 12:00, 2 h fast
              event(4, "EventLog", 6005, at(10)),                       # the next boot: 10:00, set right silently
              event(5, "Service Control Manager", 7036, at(10, 5)),
              event(6, "Microsoft-Windows-Kernel-General", 1, at(9, 50),  # a logged set-back to 09:50:
                    {"OldTime": at(10, 6), "NewTime": at(9, 50)}),       # explains the next step
              event(7, "Service Control Manager", 7036, at(9, 51))]
    logs = {"/Windows/System32/winevt/Logs/System.evtx": system}
    index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    (step,) = [r for r in rows if r["source"] == "no change logged: the log's own records step back"]
    assert (step["old_time"][:19], step["new_time"][:19], step["jump_seconds"]) == (
        "2021-07-03T12:00:00", "2021-07-03T10:00:00", -7200.0)
    assert "at a boot, so the session before it ran fast and was set right as it started, or the one it starts " \
           "began slow" in step["reason"] and "which is not known" in step["reason"]
    assert "record 3 is stamped" in step["reason"] and step["record"] is None
    assert result.summary["unlogged_steps"] == 1
    windows = {w["from"][:16]: w for w in result.summary["inferred_windows"]}
    assert windows["2021-07-03T10:00"]["explained_by"] is None and windows["2021-07-03T10:00"]["clock_moved_seconds"] \
        == -7200
    assert windows["2021-07-03T09:50"]["explained_by"].endswith("(record 6)")      # kept, said explained
    assert not any(w["change"].startswith("no change logged") for w in result.summary["affected_windows"])
    # its verdict (the MCP server's round r1216): an inference, the start of the fast clock not known
    inferred = [v for v in result.summary["verdicts"] if "may have been written" in v]
    assert len(inferred) == 1 and inferred[0].startswith("times between 2021-07-03T10:00:00")
    assert "clock 7200 s fast: /Windows/System32/winevt/Logs/System.evtx's records step back" in inferred[0]
    # the step the logged set-back explains is still listed, naming it (the commit security review of 1f082e16)
    (said,) = [r for r in rows if r["source"].startswith("the log's own records step back, as a logged change")]
    assert said["source"].endswith("System log, Kernel-General 1 (record 6)")
    # what each row rests on, in fields (the MCP server counted each step as a change of its own)
    assert (said["basis"], said["explained_by"], said["explained_record"], said["explained_log"]) == (
        "record order", "System log, Kernel-General 1", 6, "/Windows/System32/winevt/Logs/System.evtx")
    assert (step["basis"], step["explained_by"], step["explained_record"], step["explained_log"]) == (
        "record order", None, None, None)
    (change,) = [r for r in rows if r["basis"] == "logged"]
    assert (change["record"], change["explained_by"]) == (6, None)
    stretches = result.summary["stretches"]
    assert len(stretches) == len(result.summary["verdicts"])
    (perhaps,) = [s for s in stretches if s["basis"] == "record order"]
    assert (perhaps["from"], perhaps["until"], perhaps["clock_off_seconds"], perhaps["verdict"]) == (
        step["new_time"], step["old_time"], 7200, "perhaps 7200 s fast; no change logged")
    (sure,) = [s for s in stretches if s["basis"] == "logged"]
    assert (sure["until"], sure["clock_off_seconds"]) == (change["old_time"], 960)
    assert sure["verdict"].startswith("960 s fast; set back by a logged change")
    # a logged change that is not a set-back to about then explains nothing: a forward one stays out of it
    forward = [event(1, "EventLog", 6005, at(12)), event(2, "EventLog", 6005, at(10)),
               event(3, "Microsoft-Windows-Kernel-General", 1, at(10, 1), {"OldTime": at(9, 0), "NewTime": at(10)})]
    logs["/Windows/System32/winevt/Logs/System.evtx"] = forward
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    list(result.rows)
    assert result.summary["unlogged_steps"] == 1
    # a set-back from a clock earlier than the step's first record does not fit it (the commit security review of
    # 3927c8b6): one to 10:00 from 11:00 does not explain records going from 12:00 to 10:00
    early = [event(1, "EventLog", 6005, at(12)), event(2, "EventLog", 6005, at(10)),
             event(3, "Microsoft-Windows-Kernel-General", 1, at(10, 1), {"OldTime": at(11), "NewTime": at(10)})]
    logs["/Windows/System32/winevt/Logs/System.evtx"] = early
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    list(result.rows)
    assert result.summary["unlogged_steps"] == 1
    # one change explains one step: the second step of the same size stays unexplained; a change whose jump differs
    # from the step's by more than two minutes explains nothing (the commit security review of ace078ff)
    twice = [event(1, "EventLog", 6005, at(14)), event(2, "EventLog", 6005, at(10)),
             event(3, "EventLog", 6005, at(14, 1)), event(4, "EventLog", 6005, at(10, 1)),
             event(5, "Microsoft-Windows-Kernel-General", 1, at(10, 2), {"OldTime": at(14), "NewTime": at(10)})]
    logs["/Windows/System32/winevt/Logs/System.evtx"] = twice
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    assert result.summary["unlogged_steps"] == 1
    assert len([r for r in rows if r["source"].startswith("the log's own records step back, as")]) == 1
    other_size = [event(1, "EventLog", 6005, at(14)), event(2, "EventLog", 6005, at(10)),
                  event(3, "Microsoft-Windows-Kernel-General", 1, at(10, 2), {"OldTime": at(15), "NewTime": at(10)})]
    logs["/Windows/System32/winevt/Logs/System.evtx"] = other_size
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    list(result.rows)
    assert result.summary["unlogged_steps"] == 1             # a 5-hour set-back does not explain a 4-hour step
    # each kind its own cap, and every unexplained step counted past it
    monkeypatch.setattr(ops, "MAX_UNLOGGED_STEPS", 1)
    many = [event(n, "EventLog", 6005, at(12 if n % 2 else 9, n)) for n in range(1, 8)]
    logs["/Windows/System32/winevt/Logs/System.evtx"] = many
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    rows = [r for r in result.rows if r["source"].startswith("no change logged")]
    assert len(rows) == 1 and result.summary["unlogged_steps"] == 3
    assert any("2 more step(s) back with no change logged not listed" in n for n in result.notes)
    monkeypatch.setattr(ops, "MAX_UNLOGGED_STEPS", 200)
    # nor does a set-back to a time an hour off the step's: only one to within two minutes of the later record
    far = [event(1, "EventLog", 6005, at(12)), event(2, "EventLog", 6005, at(10)),
           event(3, "Microsoft-Windows-Kernel-General", 1, at(10, 1), {"OldTime": at(11, 30), "NewTime": at(11)})]
    logs["/Windows/System32/winevt/Logs/System.evtx"] = far
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    list(result.rows)
    assert result.summary["unlogged_steps"] == 1
    assert any("1 step(s) back in a log's own record order" in n for n in result.notes)


def test_many_set_backs_to_one_time_are_not_looked_through_again_for_every_step(monkeypatch):
    """The commit security review of ace078ff: a crafted log of many set-backs to one time made each step look through
    all of them again. The used ones are skipped and at most MAX_STEP_CANDIDATES are looked at for a step, said."""

    def at(minute):
        return datetime.datetime(2021, 7, 3, 10, 0, tzinfo=UTC) + datetime.timedelta(minutes=minute)

    def event(n, provider, event_id, when, data=None):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data=data or {}, chunk=0)
    records, n = [], 1
    # 3,000 set-backs, no two the same change, of half an hour to an hour to about 10:00: none the size of the steps
    for i in range(3000):
        records.append(event(n, "Microsoft-Windows-Kernel-General", 1, at(0),
                             {"OldTime": at(60 - (i % 600) / 20), "NewTime": at((i // 600) / 20)}))
        n += 1
    for _ in range(3000):                 # 3,000 steps of two hours back to 10:00
        records.append(event(n, "EventLog", 6005, at(120)))
        records.append(event(n + 1, "EventLog", 6005, at(0)))
        n += 2
    logs = {"/Windows/System32/winevt/Logs/System.evtx": records}
    index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    # A count, not a time: 64 candidates a step is under two million lines; all 3,000 of them are tens of millions.
    # (The 30 seconds this was passed with the cap's break removed: the note below was still given.)
    with at_most(15_000_000, winruns):
        result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
        list(result.rows)
    assert result.summary["unlogged_steps"] == 3000           # none of an hour explains a step of two
    assert any(f"more than {ops.MAX_STEP_CANDIDATES} logged set-backs" in n for n in result.notes)


def test_evtx_and_prefetch_times_are_clock_corrected_as_browser_history_is(monkeypatch):
    """The MCP server's round r1215 (the owner's choice, 2026-12-14): agents wrote each clock window's caveat by hand
    for evtx and Prefetch times, which had no --clock-corrected. Both now take it: the first time keeps what was
    recorded, time_corrected beside it, clock_note each correction, a Prefetch row's run times checked one by one.
    Off NTFS it is refused, and with --ranges or --list, which read no records."""
    import pytest

    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    change = {"large": True, "wrong_since": "2024-03-01T06:00:00Z", "old_time": "2024-03-01T18:00:00Z",
              "jump_seconds": -3600.0, "logged_again": 0, "record": 7, "log": "System"}
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: types.SimpleNamespace(rows=[change]))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs"))
    result = types.SimpleNamespace(summary={}, notes=[])
    rows = [{"time_created": "2024-03-01T12:00:00.0000000Z"}, {"time_created": "2024-03-02T12:00:00.0000000Z"},
            {"last_run": "2024-03-01T12:00:00.0000000Z",
             "run_times": ["2024-03-01T12:00:00.0000000Z", "2024-02-01T00:00:00.0000000Z"]}]
    out = list(ops.clock_corrected(session, rows[:2], ("time_created",), result, lambda m: None, "the log"))
    assert out[0]["time_corrected"].startswith("2024-03-01T11:00:00") and out[0]["time_created"].startswith(
        "2024-03-01T12:00:00")
    assert out[0]["clock_note"].startswith("time_created -3600 s (clock change, record 7)")
    assert out[1]["time_corrected"] is None and out[1]["clock_note"].startswith("time_created: the clock here is not known")
    pf = list(ops.clock_corrected(session, rows[2:], ("last_run", "run_times"), result, lambda m: None, "it"))[0]
    assert pf["time_corrected"].startswith("2024-03-01T11:00:00")
    assert "run_times 2024-03-01T12:00:00.0000000Z: -3600 s" in pf["clock_note"] and "2024-02-01" not in pf["clock_note"]
    assert result.summary["clock_corrected"]["corrected"] == 2 and "--clock-corrected" in result.notes[-1]   # last_run, one run time
    session.volume.fs_type = "fat"
    with pytest.raises(SystemExit, match="NTFS"):
        list(ops.clock_corrected(session, rows[:1], ("time_created",), result, lambda m: None, "the log"))
    assert analysis.Analyses._options("evtx", {"clock_corrected": True}).clock_corrected is True
    assert analysis.Analyses._options("prefetch", {"clock_corrected": True}).clock_corrected is True
    with pytest.raises(ApiError, match="clock_corrected"):
        analysis.Analyses._options("evtx", {"ranges": True, "clock_corrected": True})
    with pytest.raises(ApiError, match="clock_corrected"):
        analysis.Analyses._options("prefetch", {"list": True, "clock_corrected": True})
    with pytest.raises(ApiError, match="true or false"):
        analysis.Analyses._options("evtx", {"clock_corrected": "yes"})


def test_a_time_outside_the_years_that_can_be_read_does_not_end_a_corrected_run(monkeypatch):
    """The commit security review of a6da1186: evidence can hold any time, and one past the year 9999 ended the whole
    analysis with "not an ISO 8601 time". The row is listed with a note, and the rows after it are corrected."""
    change = {"large": True, "wrong_since": "2024-03-01T06:00:00Z", "old_time": "2024-03-01T18:00:00Z",
              "jump_seconds": -3600.0, "logged_again": 0, "record": 7, "log": "System"}
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: types.SimpleNamespace(rows=[change]))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs"))
    result = types.SimpleNamespace(summary={}, notes=[])
    late, early = ops._ns_text(253402300800 * 10**9), ops._ns_text(-62135596801 * 10**9)
    noon, zero = "2024-03-01T12:00:00.0000000Z", ops._ns_text(-11644473600 * 10**9)        # FILETIME 0
    rows = [{"time": late}, {"time": early}, {"time": zero}, {"time": None}, {"time": noon},
            {"time": noon, "runs": [late, noon]}]
    out = list(ops.clock_corrected(session, rows, ("time", "runs"), result, lambda m: None, "the log"))
    assert [r["time"] for r in out] == [late, early, zero, None, noon, noon]
    assert out[0]["clock_note"] == out[1]["clock_note"] == f"time: {ops.UNREAD_TIME}"
    assert "clock here is not known" in out[2]["clock_note"] and out[3]["clock_note"] is None
    assert out[4]["time_corrected"].startswith("2024-03-01T11:00:00")
    assert f"runs {late}: {ops.UNREAD_TIME}" in out[5]["clock_note"] and f"runs {noon}: -3600 s" in out[5]["clock_note"]
    assert result.summary["clock_corrected"]["not checked"] == 3
    # the first time's own warning stays, whatever a second time holds (the commit security review of 19915f8a)
    after = "2024-03-05T00:00:00.0000000Z"
    rows = [{"time": after, "end": late}, {"time": after, "end": noon}, {"time": late, "end": after}]
    second = types.SimpleNamespace(summary={}, notes=[])
    out = list(ops.clock_corrected(session, rows, ("time", "end"), second, lambda m: None, "the log"))
    for row, end in zip(out, (f"end: {ops.UNREAD_TIME}", "end -3600 s")):
        assert row["clock_note"].startswith("time: the clock here is not known") and end in row["clock_note"]
        assert row["time_corrected"] is None
    assert out[2]["clock_note"] == f"time: {ops.UNREAD_TIME}"
    assert second.summary["clock_corrected"] == {"not checked": 2, "corrected": 1, "not known": 2}
    # a session whose end cannot be read is not taken as one that never ended
    session_row = {"boot": "2024-03-01T00:00:00Z", "until": late, "corrections": None, "estimate": "about 60 s fast"}
    assert ops.estimated_note([session_row], cli._when(noon)) is None
    assert "about 60 s fast" in ops.estimated_note([dict(session_row, until=None)], cli._when(noon))
    assert ops.estimated_note([dict(session_row, boot=late, until=None)], cli._when(noon)) is None


def test_wrong_since_is_a_boot_before_the_change_in_record_order(monkeypatch, tmp_path):
    """The engineering review's D-402 (2026-12-15): wrong_since took the last boot whose time was at or before the old
    time, whatever its place in the log, so a reboot logged just after a fast clock was set back (its real time below
    the old one) was taken for the boot that set the clock wrong. The boots counted are those before the change in
    its own log's record order."""
    from cdexp.index import Index

    def at(hour, minute=0):
        return datetime.datetime(2015, 3, 23, hour, minute, tzinfo=UTC)

    def event(n, provider, event_id, when):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data={}, chunk=0)
    boot = event(1, "EventLog", 6005, at(6))                  # booted 3 h fast
    change = _rec(2, "Microsoft-Windows-Kernel-General", 1, {"OldTime": at(12), "NewTime": at(9)})
    reboot = event(3, "EventLog", 6005, at(10))                # after the change: a real 10:00, below the old 12:00
    logs = {"/Windows/System32/winevt/Logs/System.evtx": [boot, change, reboot]}
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 1, 0)])
    ix._finish({})
    real_lookup = ix.lookup
    ix.lookup = lambda p: {"path": p, "kind": "file"} if p in logs else real_lookup(p)
    session = types.SimpleNamespace(index=ix, volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    changes = {r["record"]: r for r in ops.run_clock_changes(session, None, lambda m: None).rows}
    assert changes[2]["wrong_since"].startswith("2015-03-23T06:00:00")


def test_a_step_back_no_change_logged_flags_the_times_it_ran_twice(monkeypatch):
    """The MCP server's round r1216: --clock-corrected used only logged changes, so a session whose clock was set
    back with nothing logged (a step back in a log's record order) left its rows unflagged. The stretch the clock ran
    twice is now a window of its own: its times are flagged, never corrected (when the wrong clock began is not
    known), and the summary note counts such windows."""
    step = {"logged": None, "large": True, "wrong_since": None, "old_time": "2024-03-01T18:00:00.0000000Z",
            "new_time": "2024-03-01T17:00:00.0000000Z", "jump_seconds": -3600.0, "logged_again": None, "record": None,
            "log": "/Windows/System32/winevt/Logs/System.evtx",
            "source": "no change logged: the log's own records step back"}
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: types.SimpleNamespace(rows=[step]))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs"))
    result = types.SimpleNamespace(summary={}, notes=[])
    rows = [{"time": "2024-03-01T17:30:00.0000000Z"}, {"time": "2024-03-01T19:00:00.0000000Z"}]
    out = list(ops.clock_corrected(session, rows, ("time",), result, lambda m: None, "the history"))
    assert out[0]["time_corrected"] is None and out[0]["time"].startswith("2024-03-01T17:30")
    assert out[0]["clock_note"].startswith("time may be on a clock +3600 s fast, then 2024-03-01T16:30")
    assert "inferred from /Windows/System32/winevt/Logs/System.evtx's record order" in out[0]["clock_note"]
    assert out[1]["clock_note"].startswith("time: the clock here is not known")   # outside it: not known, not corrected
    assert result.summary["clock_corrected"] == {"ambiguous": 1, "not known": 1}
    assert "1 of them inferred from a log's record order" in result.notes[-1]


def test_a_logged_window_is_applied_before_an_inferred_one(monkeypatch):
    """Our commit security review of 495e3a57: windows were taken in time order, so an inferred step back (one crafted
    record stamped far off makes one) covering a logged change's window kept its times from being corrected. The
    logged windows are checked first."""
    logged = {"large": True, "wrong_since": "2024-03-01T06:00:00Z", "old_time": "2024-03-01T18:00:00Z",
              "jump_seconds": -3600.0, "logged_again": 0, "record": 7, "log": "System"}
    crafted = {"logged": None, "large": True, "wrong_since": None, "old_time": "2024-03-05T00:00:00.0000000Z",
               "new_time": "2024-02-25T00:00:00.0000000Z", "jump_seconds": -777600.0, "logged_again": None,
               "record": None, "log": "System", "source": "no change logged: the log's own records step back"}
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: types.SimpleNamespace(rows=[crafted, logged]))
    windows = ops.clock_windows(types.SimpleNamespace())
    fixed, said = ops.clock_fix(windows, cli._when("2024-03-01T12:00:00Z"))
    assert said.startswith("-3600 s (clock change, record 7)") and fixed == cli._when("2024-03-01T11:00:00Z")
    assert ops.clock_fix(windows, cli._when("2024-02-28T00:00:00Z"))[1].startswith("may be on a clock +777600 s fast")


def test_one_change_logged_twice_is_one_verdict_naming_both_logs(monkeypatch):
    """The MCP server's round r1217 (Data Leakage PC): a set-back logged by both System's Kernel-General 1 and
    Security's 4616 gave two verdicts for one stretch, the same seconds fast, each from its own log's boot. One
    verdict now, naming the other record, and the other log's start of the wrong clock where it differs."""
    def at(hour, minute=0):
        return datetime.datetime(2021, 7, 3, hour, minute, tzinfo=UTC)

    def event(n, provider, event_id, when, data=None):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data=data or {}, chunk=0)
    change = {"OldTime": at(15), "NewTime": at(10)}
    logs = {"/Windows/System32/winevt/Logs/System.evtx": [
                event(1, "EventLog", 6005, at(12)), event(2, "Service Control Manager", 7036, at(13)),
                event(3, "Microsoft-Windows-Kernel-General", 1, at(10), change)],
            "/Windows/System32/winevt/Logs/Security.evtx": [
                event(6, "Microsoft-Windows-Eventlog", 4608, at(11, 30)),
                event(7, "Microsoft-Windows-Security-Auditing", 4616, at(10),
                      {"PreviousTime": at(15), "NewTime": at(10)})]}
    index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    fast = [v for v in result.summary.get("verdicts", []) if "18000 s fast" in v]
    assert len(fast) == 1, result.summary.get("verdicts")
    assert "also Security log, 4616 (record 7)" in fast[0] or "also System log, Kernel-General 1" in fast[0], fast


def test_a_pair_whose_kept_record_has_no_start_still_gives_its_verdict(monkeypatch):
    """The commit security review of dbb10424: the pair's merged twin was skipped whatever its partner held, so when
    only the twin's log dated the wrong clock (a boot logged there and not in the other), no verdict was given. It is
    built from the record that has the start."""
    def at(hour, minute=0):
        return datetime.datetime(2021, 7, 3, hour, minute, tzinfo=UTC)

    def event(n, provider, event_id, when, data=None):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data=data or {}, chunk=0)
    # System's own boot comes after its change in record order, so System dates no start; Security, with no boots
    # of its own, takes the boots by time and dates one
    logs = {"/Windows/System32/winevt/Logs/System.evtx": [
                event(3, "Microsoft-Windows-Kernel-General", 1, at(10), {"OldTime": at(15), "NewTime": at(10)}),
                event(4, "EventLog", 6005, at(12))],
            "/Windows/System32/winevt/Logs/Security.evtx": [
                event(7, "Microsoft-Windows-Security-Auditing", 4616, at(10),
                      {"PreviousTime": at(15), "NewTime": at(10)})]}
    index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    rows = {r["record"]: r for r in result.rows}
    assert rows[3]["also_in"] and rows[7]["also_in"]
    assert rows[3]["wrong_since"] is None and rows[7]["wrong_since"], rows
    fast = [v for v in result.summary.get("verdicts", []) if "18000 s fast" in v]
    assert len(fast) == 1 and fast[0].startswith(f"times between {rows[7]['wrong_since']} "), result.summary["verdicts"]


def test_a_pair_where_only_the_twin_is_large_keeps_its_verdict(monkeypatch):
    """The commit security review of 364537c5: a pair is matched within CLOCK_SAME_NS, so one record's jump can be
    just under CLOCK_JUMP and its twin's just over; the kept record not large, the twin was skipped with it and no
    verdict given. A pair is large if either record is; the verdict comes from the large one."""
    def at(hour, minute=0, second=0):
        return datetime.datetime(2021, 7, 3, hour, minute, second, tzinfo=UTC)

    def event(n, provider, event_id, when, data=None):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data=data or {}, chunk=0)
    limit = ops.CLOCK_JUMP
    under, over = at(15) - datetime.timedelta(seconds=limit - 0.5), at(15) - datetime.timedelta(seconds=limit + 0.5)
    logs = {"/Windows/System32/winevt/Logs/System.evtx": [
                event(1, "EventLog", 6005, at(12)),
                event(3, "Microsoft-Windows-Kernel-General", 1, under, {"OldTime": at(15), "NewTime": under})],
            "/Windows/System32/winevt/Logs/Security.evtx": [
                event(7, "Microsoft-Windows-Security-Auditing", 4616, over, {"PreviousTime": at(15), "NewTime": over})]}
    index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    rows = {r["record"]: r for r in result.rows}
    assert rows[3]["also_in"] and not rows[3]["large"] and rows[7]["large"], rows
    assert len([v for v in result.summary.get("verdicts", []) if "s fast" in v and "Kernel-General" in v]) == 1, \
        result.summary.get("verdicts")


def test_a_step_at_a_boot_beside_a_logged_change_says_what_it_most_likely_is(monkeypatch):
    """The MCP server's round r1217 (a Windows 10 VM): at each boot its clock came up five hours slow and VirtualBox
    set it forward seconds later, logged; the records step back at the boot, read as "the session before ran
    17,554 s fast" beside the logged "+18,002 s" for one stretch. A step whose low side is moments before a logged
    set-forward is said to be most likely the slow boot clock; the step and its verdict stay (one end near a change
    is a reading, and a crafted change must not hide a step)."""
    def at(hour, minute=0, second=0):
        return datetime.datetime(2021, 7, 3, hour, minute, second, tzinfo=UTC)

    def event(n, provider, event_id, when, data=None):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data=data or {}, chunk=0)
    logs = {"/Windows/System32/winevt/Logs/System.evtx": [
        event(1, "EventLog", 6005, at(13)), event(2, "Service Control Manager", 7036, at(14)),
        event(3, "EventLog", 6005, at(9, 0, 1)),                       # the next boot, the clock five hours slow
        event(4, "Microsoft-Windows-Kernel-General", 1, at(14, 0, 8),
              {"OldTime": at(9, 0, 6), "NewTime": at(14, 0, 8)})]}      # set forward 5 s after the boot
    index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    steps = [r for r in rows if r["source"].startswith("no change logged")]
    assert len(steps) == 1, rows
    (line,) = [v for v in result.summary["verdicts"] if "may have been written" in v]
    assert "its low side is 5.0 s before System log, Kernel-General 1 (record 4) set the clock forward 18002 s" in line
    assert "most likely the clock came up slow at the boot" in line
    (short,) = [s for s in result.summary["stretches"] if s["basis"] == "record order"]
    assert short["verdict"] == "most likely not 17999 s fast: a logged change seconds away explains one end"
    assert [s["clock_off_seconds"] for s in result.summary["stretches"] if s["basis"] == "logged"] == [-18002]


def test_the_measured_last_session_is_offered_never_applied(monkeypatch):
    """The owner's choice of 2026-12-17 (the MCP server's round r1217: a VM on a USB drive, guest_clock measured
    about 3 h fast): for an inner image, the last session, from its last boot to the guest's ShutdownTime, carries
    guest_clock's offset as an offer beside each of its times, never applied; a time outside it gets none, and a
    source that is not an inner image has no measured session."""
    from cdexp import cli, winsys

    boot, shutdown = "2012-07-03T18:00:00Z", cli._when("2012-07-03T21:00:00Z")
    session = types.SimpleNamespace(source="inner:usb:/VM.vmdk", volume=None, disk=None, index=None)
    real = cli.outer_modified
    monkeypatch.setattr(cli, "outer_modified", lambda source: {"modified": shutdown - 10_794 * 10**9,
                                                                "volume": "0", "path": "/VM.vmdk", "fs_type": "ntfs"}
                        if source.startswith("inner:") else real(source))
    monkeypatch.setattr(winsys, "find_system", lambda volume, disk, index: [{"shutdown_time": shutdown}])
    monkeypatch.setattr(ops, "run_clock_changes",
                        lambda s, o, l: types.SimpleNamespace(summary={"last_session": {
                            "boot": boot, "shutdown_logged": "2012-07-03T20:59:58Z"}}, rows=iter(())))
    measured = ops.measured_session(session)
    assert measured["offset_ns"] == 10_794 * 10**9 and measured["from"] == cli._when(boot)
    inside = ops.measured_note(measured, cli._when("2012-07-03T20:00:00Z"))
    assert "offered, not applied: 2012-07-03T17:00:06" in inside and "guest_clock: +10794 s" in inside
    assert ops.measured_note(measured, cli._when("2012-07-05T21:10:00Z")) is None
    session.source = "/images/plain.E01"
    assert ops.measured_session(session) is None


def test_the_measured_session_is_read_from_the_logs_own_order(monkeypatch, tmp_path):
    """Found 2026-12-22 on the virtual machine of the 2012 USB scenario: the offer of 2026-12-17 was never made on
    evidence, as the summary it read is filled only as the rows are read (its test gave a ready one); and with that,
    the latest boot by time was one on a clock 3 h fast, "after" the shutdown. The last session is the last boot by
    record number, and the offset holds only from the last time the clock was set in it."""
    from cdexp import cli, winsys
    from cdexp.index import Index

    system, security = (f"/Windows/System32/winevt/Logs/{name}.evtx" for name in ("System", "Security"))

    def at(hour, minute=0):
        return datetime.datetime(2012, 7, 12, hour, minute, tzinfo=UTC)

    def event(n, provider, event_id, when, data=None):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data=data or {}, chunk=0)

    def boot(n, when):
        return event(n, "EventLog", 6005, when)

    def change(n, old, new):
        return event(n, "Microsoft-Windows-Kernel-General", 1, new, {"OldTime": old, "NewTime": new})

    def audited(n, old, new):
        return event(n, "Microsoft-Windows-Security-Auditing", 4616, new, {"PreviousTime": old, "NewTime": new})

    def started(n, when):
        return event(n, "Microsoft-Windows-Security-Auditing", 4608, when)

    def measured(records, shutdown, stopped=True, other=None):
        if stopped:
            records = records + [event(len(records) + 1, "EventLog", 6006, shutdown - datetime.timedelta(seconds=2))]
        logs = {system: records, security: other or [started(1, at(0))]}
        ix.lookup = lambda p: {"path": p, "kind": "file"} if p in logs else real_lookup(p)
        monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
        ns = cli._when(shutdown.strftime("%Y-%m-%dT%H:%M:%SZ"))
        monkeypatch.setattr(winsys, "find_system", lambda volume, disk, index: [{"shutdown_time": ns}])
        monkeypatch.setattr(cli, "outer_modified", lambda source: {"modified": ns + 3 * 10**9, "volume": "0",
                                                                    "path": "/VM.vmdk", "fs_type": "ntfs"})
        found = ops.measured_session(session)
        return found and (ops._ns_text(found["from"])[11:16], found["offset_ns"] // 10**9)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 1, 0)])
    ix._finish({})
    real_lookup = ix.lookup
    session = types.SimpleNamespace(source="inner:usb:/VM.vmdk", index=ix, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    # booted 3 h fast, set back, shut down: "before" its own boot
    assert measured([boot(1, at(18, 57)), change(2, at(19, 3), at(16, 3))], at(16, 11)) == ("16:03", -3)
    # booted 5 h slow, set forward: nothing before the change is offered the offset at the shutdown
    assert measured([boot(1, at(8)), change(2, at(8, 5), at(13, 5))], at(15)) == ("13:05", -3)
    # a later boot on the right clock is the last session, though the fast one's boot has the later time
    assert measured([boot(1, at(18, 57)), change(2, at(19, 3), at(16, 3)), boot(3, at(17))], at(17, 30)) == ("17:00", -3)
    # set back with no change logged: from the step
    assert measured([boot(1, at(12)), event(2, "Service Control Manager", 7036, at(14)),
                     event(3, "Service Control Manager", 7036, at(13))], at(13, 40)) == ("13:00", -3)
    # one boot's several start events: from the first of them
    assert measured([boot(1, at(12)), event(2, "Microsoft-Windows-Kernel-General", 12, at(14)), boot(3, at(14, 1))],
                    at(15)) == ("14:00", -3)

    # the commit security review of 51938fdf. ShutdownTime is an earlier session's, after a crash or in an image of a
    # running machine: no shutdown in the last session, one at another time, or one with a start after it
    assert measured([boot(1, at(12))], at(15), stopped=False) is None
    assert measured([boot(1, at(12)), event(2, "EventLog", 6006, at(14))], at(15), stopped=False) is None
    late = event(3, "Microsoft-Windows-Kernel-General", 13, at(14, 59))         # the session before's, logged late
    assert measured([boot(1, at(8)), boot(2, at(12)), late, event(4, "Microsoft-Windows-Kernel-General", 12, at(12, 1))],
                    at(15), stopped=False) is None

    # a change only the Security log has: even with the step back it left in the System log ...
    # a change whose old time is not read: from its new one, however far it moved the clock
    unread = event(2, "Microsoft-Windows-Kernel-General", 1, at(13), {"NewTime": at(13)})
    assert measured([boot(1, at(12)), unread], at(15)) == ("13:00", -3)
    # a step back in the Security log's last session that an earlier session's change in the System log would explain
    earlier = [boot(1, at(8)), change(2, at(14), at(12)), boot(3, at(12, 1))]
    assert measured(earlier, at(15), other=[started(1, at(12, 1)), event(2, "x", 1, at(14)), event(3, "x", 1, at(12))]) is None
    # ... or an earlier session's own change (the commit security review of f9df2095)
    alone = [boot(1, at(8)), boot(2, at(12, 1))]
    audit = [event(1, "x", 1, at(11, 59)), audited(2, at(14), at(12)), started(3, at(12, 1))]
    assert measured(alone, at(15), other=audit) == ("12:01", -3)
    assert measured(alone, at(15), other=audit + [event(4, "x", 1, at(14)), event(5, "x", 1, at(12))]) is None
    assert measured(earlier, at(15), other=[event(1, "x", 1, at(14)), event(2, "x", 1, at(12)), started(3, at(12, 1))]) == \
        ("12:01", -3)
    ran = [boot(1, at(12)), event(2, "Service Control Manager", 7036, at(14))]
    changes = [started(1, at(12)), audited(2, at(14), at(13))]
    assert measured(ran + [event(3, "Service Control Manager", 7036, at(13))], at(13, 40), other=changes) is None
    # ... and set forward it leaves no step: not offered, unless it is before that log's last start
    assert measured(ran, at(18), other=[started(1, at(12)), audited(2, at(14), at(17))]) is None
    assert measured(ran, at(18), other=[audited(1, at(8), at(11)), started(2, at(12))]) == ("12:00", -3)
    # one both logs have is placed by the System log's record of it
    assert measured([boot(1, at(12)), change(2, at(14), at(17))], at(18),
                    other=[started(1, at(12)), audited(2, at(14), at(17))]) == ("17:00", -3)
    # the last session's events past the cap on events kept are still read
    monkeypatch.setattr(ops, "MAX_WINDOW_EVENTS", 1)
    assert measured([boot(1, at(8)), change(2, at(9), at(12)), boot(3, at(13))], at(15)) == ("13:00", -3)


def test_one_row_per_session_with_its_offset_or_the_others_as_an_estimate(monkeypatch, tmp_path):
    """The MCP server's round r1218 (USB r1 item 1, r2 item 7; W10 r3 item 7; DL PC r1 item 9): 18 verdict lines, some
    read as contradicting each other, where a report wanted per session: boot, offset at boot, corrected or not. Three
    boots on a clock about 3 h fast: the first two set back (about 3 h), the third not corrected, which is offered the
    others' offset as an estimate."""
    from cdexp.index import Index

    def at(day, hour, minute=0):
        return datetime.datetime(2012, 7, day, hour, minute, tzinfo=UTC)

    def event(n, provider, event_id, when, data=None):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data=data or {}, chunk=0)

    def set_back(n, day, old_hour, seconds):
        old = at(day, old_hour)
        new = old - datetime.timedelta(seconds=seconds)
        return event(n, "Microsoft-Windows-Kernel-General", 1, new, {"OldTime": old, "NewTime": new})
    logs = {"/Windows/System32/winevt/Logs/System.evtx": [
        event(1, "EventLog", 6005, at(2, 19)), set_back(2, 2, 20, 10_798),
        event(3, "EventLog", 6005, at(5, 23)),
        event(4, "EventLog", 6005, at(9, 19)), set_back(5, 9, 20, 10_800)]}
    logs["/Windows/System32/winevt/Logs/System.evtx"].sort(key=lambda r: r.record)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 1, 0)])
    ix._finish({})
    real_lookup = ix.lookup
    ix.lookup = lambda p: {"path": p, "kind": "file"} if p in logs else real_lookup(p)
    session = types.SimpleNamespace(index=ix, volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    result = ops.run_clock_changes(session, None, lambda m: None)
    list(result.rows)
    sessions = result.summary["sessions"]
    assert [s["boot"][:10] for s in sessions] == ["2012-07-02", "2012-07-05", "2012-07-09"]
    first, uncorrected, third = sessions
    assert first["offset_at_boot"].startswith("10798 s fast, until 2012-07-02T20:00")
    assert third["corrections"][0]["seconds"] == 10_800 and third["corrections"][0]["clock_was"] == "fast"
    assert uncorrected["offset_at_boot"] == "not known: no correction logged"
    assert uncorrected["estimate"].startswith("about 10799 s fast, as 2 of the 2 corrected sessions") and \
        "an estimate, not measured" in uncorrected["estimate"]
    assert uncorrected["estimate_seconds"] == 10799 and "estimate_seconds" not in first
    assert "estimate" not in first and result.notes[1].startswith("3 session(s) from one boot to the next")
    # the one-line-a-session table first (the MCP server's round r1221)
    assert result.notes[0].startswith("per session, one verdict each (summary.sessions[].verdict): 1) ")
    assert "estimated about 10799 s fast (no correction logged)" in result.notes[0]


def test_one_boots_several_start_events_are_one_session():
    """On the Data Leakage PC each boot logs Kernel-General 12, EventLog 6005 and Security 4608 seconds apart: one
    session, not three."""
    s = 1_000_000_000
    sessions = ops._clock_sessions([0, 14 * s, 16 * s, 3600 * s, 3610 * s], [])
    assert [row["boot"] for row in sessions] == [ops._ns_text(0), ops._ns_text(3600 * s)]


def test_a_boot_step_the_next_session_corrects_forward_is_its_slow_start(monkeypatch):
    """The MCP server's round r1219 (W10's 04-30 boot): a step back at a boot read as "the session before ran fast",
    while the session it starts was set forward 18002 s later: the step is that session's slow start, and the step and
    the correction together give how long the machine was off (18002 - 17554 = 448 s there)."""
    def at(hour, minute=0):
        return datetime.datetime(2021, 7, 3, hour, minute, tzinfo=UTC)

    def event(n, provider, event_id, when, data=None):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data=data or {}, chunk=0)
    system = [event(1, "EventLog", 6005, at(9)), event(2, "Service Control Manager", 7036, at(11)),
              event(3, "EventLog", 6006, at(12)),                       # the session ends at 12:00, right
              event(4, "EventLog", 6005, at(10)),                       # the next boots 2 h 5 min slow, 5 min later
              event(5, "Service Control Manager", 7036, at(10, 5)),
              event(6, "Microsoft-Windows-Kernel-General", 1, at(12, 15),   # set forward 7500 s at 10:10
                    {"OldTime": at(10, 10), "NewTime": at(12, 15)})]
    logs = {"/Windows/System32/winevt/Logs/System.evtx": system}
    index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))
    result = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None)
    (step,) = [r for r in result.rows if r["source"] == "no change logged: the log's own records step back"]
    assert "consistent with the session it starts beginning slow: its clock was set forward 7500 s" in step["reason"]
    assert "(record 6, the same log, before its next boot)" in step["reason"]
    assert "the machine off about 300 s" in step["reason"] and "can be altered" in step["reason"]
    # the commit security review of f1512feb: a correction after the log's next boot is another session's
    system.insert(5, event(7, "EventLog", 6005, at(10, 7)))
    system[6] = event(8, "Microsoft-Windows-Kernel-General", 1, at(12, 15),
                      {"OldTime": at(10, 10), "NewTime": at(12, 15)})
    (step,) = [r for r in ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(),
                                                lambda m: None).rows
               if r["source"] == "no change logged: the log's own records step back" and "record 3 " in r["reason"]]
    assert "which is not known" in step["reason"] and "beginning slow" not in step["reason"]
    del system[5]
    # a correction smaller than the step does not fit (the machine cannot have been off a negative time)
    system[5] = event(6, "Microsoft-Windows-Kernel-General", 1, at(11, 0),
                      {"OldTime": at(10, 10), "NewTime": at(11, 0)})
    assert len(system) == 6
    (step,) = [r for r in ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(),
                                                lambda m: None).rows
               if r["source"] == "no change logged: the log's own records step back"]
    assert "which is not known" in step["reason"] and "beginning slow" not in step["reason"]


def test_a_slow_starts_search_is_capped(monkeypatch):
    """The commit security review of 24986eb5: the corrections looked through for a boot's slow start were not
    counted, and each log's start events were sorted again for every step. They are sorted once, and past
    MAX_STEP_CANDIDATES candidates the search stops, the step left "not known"."""
    def at(hour, minute=0, second=0):
        return datetime.datetime(2021, 7, 3, hour, minute, second, tzinfo=UTC)

    def event(n, provider, event_id, when, data=None):
        return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                           computer=None, user_sid=None, data=data or {}, chunk=0)
    # three corrections from the Security log come first by time: none fits (another log), each one looked at
    others = [event(100 + k, "Microsoft-Windows-Security-Auditing", 4616, at(12, 20 + k),
                    {"PreviousTime": at(10, 6, k), "NewTime": at(12, 20 + k)}) for k in range(3)]
    system = [event(1, "EventLog", 6005, at(9)), event(2, "Service Control Manager", 7036, at(11)),
              event(3, "EventLog", 6006, at(12)), event(4, "EventLog", 6005, at(10)),
              event(5, "Service Control Manager", 7036, at(10, 5)),
              event(6, "Microsoft-Windows-Kernel-General", 1, at(12, 15),
                    {"OldTime": at(10, 10), "NewTime": at(12, 15)})]
    logs = {"/Windows/System32/winevt/Logs/System.evtx": system, "/Windows/System32/winevt/Logs/Security.evtx": others}
    index = types.SimpleNamespace(db=NO_ENTRIES, lookup=lambda p: {"path": p, "kind": "file"} if p in logs else None)
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(logs[path]))

    def step_reason():
        rows = ops.run_clock_changes(types.SimpleNamespace(index=index), types.SimpleNamespace(), lambda m: None).rows
        (step,) = [r for r in rows if r["source"] == "no change logged: the log's own records step back"]
        return step["reason"]
    assert "beginning slow" in step_reason()                     # found past the three
    monkeypatch.setattr(ops, "MAX_STEP_CANDIDATES", 2)
    assert "which is not known" in step_reason()                 # the cap reached first


def test_a_time_in_a_session_with_an_estimate_gets_it_offered():
    """The MCP server's round r1219: prefetch and browser-history left the times of sessions with no correction logged
    "not known", while clock-changes' summary.sessions estimated them from the other sessions. The estimate is offered,
    labelled as one, never applied; a corrected session, one with no estimate, and a time outside every session get
    none."""
    sessions = [{"boot": "2021-04-29T10:00:00Z", "until": "2021-04-29T20:00:00Z", "corrections": [
                    {"seconds": 7198, "at": "2021-04-29T10:00:00Z", "clock_was": "fast", "by": "a change"}],
                 "estimate": "about 1 s fast"},          # measured: its correction rules, an estimate never shown
                {"boot": "2021-04-30T01:00:00Z", "until": "2021-04-30T05:00:00Z", "corrections": [],
                 "estimate": "about 7198 s fast, as 3 of the 4 corrected sessions were at their boot: an estimate"},
                {"boot": "2021-04-30T05:00:00Z", "until": None, "corrections": [], "estimate": None}]
    from cdexp import cli

    note = ops.estimated_note(sessions, cli._when("2021-04-30T01:12:04Z"))
    assert note.startswith("in the session from its boot at 2021-04-30T01:00:00Z, which logged no correction: about "
                           "7198 s fast") and note.endswith("(clock-changes' summary.sessions); offered, not applied")
    assert ops.estimated_note(sessions, cli._when("2021-04-29T12:00:00Z")) is None       # a corrected session
    assert ops.estimated_note(sessions, cli._when("2021-04-30T06:00:00Z")) is None       # no estimate
    assert ops.estimated_note(sessions, cli._when("2021-04-28T06:00:00Z")) is None       # before every session
    assert ops.estimated_note(sessions, None) is None
    # round r1225: the estimated time a field of its own, in whole seconds, and only where the note offers one
    from collections import Counter

    sessions[1]["estimate_seconds"], sessions[0]["estimate_seconds"] = 7198, 1
    offered = lambda time, measured=None: ops.clock_checked(        # noqa: E731
        {"time": time}, ("time",), types.SimpleNamespace(
            windows=[], unknown="not known here", measured=measured, estimates=ops.Estimates(sessions), slow=[],
            after=ops.SetClocks([])), Counter())
    assert offered("2021-04-30T01:12:04.5Z")[0] is None
    assert offered("2021-04-30T01:12:04.5Z")[2] == "2021-04-29T23:12:06Z"
    for time in ("2021-04-29T12:00:00Z", "2021-04-30T06:00:00Z", "2021-04-28T06:00:00Z", None, "(out of range)"):
        assert offered(time)[2] is None, time
    # a session whose clock was measured: that offset, before any estimate
    clock = {"from": cli._when("2021-04-30T01:00:00Z"), "until": cli._when("2021-04-30T05:00:00Z"),
             "offset_ns": -60 * 10**9, "said": "60 s slow"}
    assert offered("2021-04-30T01:12:04Z", clock)[2] == "2021-04-30T01:13:04Z"
    # a crafted offset that leaves the calendar: the note alone, and no error
    clock["offset_ns"] = 3000 * 366 * 86400 * 10**9
    assert offered("2021-04-30T01:12:04Z", clock)[2] is None


def test_each_session_has_one_verdict_and_a_set_at_boot_is_said_as_one():
    """The MCP server's round r1221: 8 runs found the verdicts long or self-contradicting, and a change seconds after a
    boot read as a clock 18002 s slow. Each session has one verdict, given first as a table; a first correction
    within two minutes of the boot is the clock set at boot."""
    s = 1_000_000_000
    change = {"source": "System log, Kernel-General 1", "record": 1}
    bigs = [(5 * s, 5 * s + 18002 * s, change),                      # 5 s after boot 0: set forward at boot
            (4000 * s + 600 * s, 4000 * s + 600 * s - 7198 * s, change)]   # 10 minutes after boot 2: fast till then
    sessions = ops._clock_sessions([0, 4000 * s, 9000 * s], bigs)
    assert sessions[0]["verdict"] == (f"set forward 18002 s at boot ({ops._ns_text(5 * s)}): its times after that on "
                                      f"the corrected clock")
    assert sessions[1]["verdict"] == f"7198 s fast from boot until {ops._ns_text(4600 * s)}, then corrected"
    assert sessions[2]["verdict"] == "unknown: no correction logged"


def _clock_session(monkeypatch, tmp_path, logs):
    """A session whose System and Security logs are `logs`: name to its records."""
    from cdexp.index import Index

    paths = {f"/Windows/System32/winevt/Logs/{name}.evtx": records for name, records in logs.items()}
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, cap: row["path"])
    monkeypatch.setattr(evtx, "read", lambda path, problems: iter(paths[path]))
    ix = Index(tmp_path / "ix")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 1, 0)])
    ix._finish({})
    real = ix.lookup
    ix.lookup = lambda p: {"path": p, "kind": "file"} if p in paths else real(p)
    return types.SimpleNamespace(index=ix, volume=types.SimpleNamespace(fs_type="ntfs", label="0"))


def _clock_record(n, provider, event_id, when, data=None):
    return evtx.Record(record=n, time_created=when, event_id=event_id, level=4, provider=provider, channel=None,
                       computer=None, user_sid=None, data=data or {}, chunk=0)


def test_records_the_log_service_wrote_late_at_a_boot_are_no_clock_change(monkeypatch, tmp_path):
    """Found 2026-12-22 on three images: the event log service writes its own start (6005, 6013), then the session
    before's last records, which waited for it, then the boot's Kernel-General 12. All 12 steps back "no change
    logged" of the 2012 USB scenario's virtual machine that no logged change made, and 6 of the Data Leakage PC's 8,
    were this, and read as a session that ran fast."""
    def at(day, hour, minute=0, second=0):
        return datetime.datetime(2012, 7, day, hour, minute, second, tzinfo=UTC)

    def run(kernel_at, folder, more=()):
        (tmp_path / folder).mkdir()
        records = [_clock_record(1, "Service Control Manager", 7036, at(5, 21, 40)),
                   _clock_record(2, "EventLog", 6005, at(6, 21, 2, 58)), _clock_record(3, "EventLog", 6013, at(6, 21, 2, 58)),
                   _clock_record(4, "Microsoft-Windows-Kernel-General", 13, at(5, 21, 46)), *more,
                   _clock_record(6, "Microsoft-Windows-Kernel-General", 12, kernel_at),
                   _clock_record(7, "Service Control Manager", 7036, kernel_at + datetime.timedelta(seconds=13))]
        result = ops.run_clock_changes(_clock_session(monkeypatch, tmp_path / folder, {"System": records}), None,
                                       lambda m: None)
        return list(result.rows), result

    (row,), result = run(at(6, 21, 2, 45), "late")
    assert row["source"] == ops.WRITTEN_LATE and row["large"] is False and "record 6" in row["reason"]
    assert (row["basis"], row["explained_by"]) == ("written late", None)
    assert result.summary["unlogged_steps"] == 0 and result.summary["steps_written_late"] == 1
    assert result.summary["inferred_windows"] == [] and "verdicts" not in result.summary
    assert "stretches" not in result.summary
    assert result.summary["last_session"]["clock_set"] is None
    assert any("no sign the session before ran fast" in n for n in result.notes)
    # the boot's start on another clock than the service's: the clock did move
    for n, kernel_at in enumerate((at(5, 21, 47), at(6, 20, 50), at(6, 21, 4))):
        rows, result = run(kernel_at, f"moved{n}")
        assert result.summary["unlogged_steps"] == 1 and result.summary["steps_written_late"] == 0, kernel_at
    # the commit security review of 88f2d4a5: the records between must carry on the session before. A clock set back a
    # day, with a 12 put after it, is no such order; nor are records past the boot's start
    for n, when in enumerate((at(4, 21), at(6, 21, 2, 50))):
        rows, result = run(at(6, 21, 2, 45), f"other{n}", [_clock_record(5, "Service Control Manager", 7036, when)])
        assert result.summary["steps_written_late"] == 0 and result.summary["unlogged_steps"] >= 1, when
    # a logged change that fits the step explains it first
    logged = _clock_record(5, "Microsoft-Windows-Kernel-General", 1, at(5, 21, 46, 1),
                           {"OldTime": at(6, 21, 2, 59), "NewTime": at(5, 21, 46, 1)})
    rows, result = run(at(6, 21, 2, 45), "logged", [logged])
    assert result.summary["steps_written_late"] == 0
    assert any("as a logged change set back" in r["source"] for r in rows)
    # the commit security review of 29395c00: a log that begins at this start has no session before to compare with
    from cdexp.analyses import winruns

    class Records(list):
        def __iter__(self):
            raise AssertionError("walked from the start, for each boot of the log")
    day = 86_400 * 10**9
    records = [(1, 0), (2, day), (3, day), (4, 10**9), (5, day - 10**9)]
    assert winruns._written_late(Records(records), 3, [(2, day)], [(5, day - 10**9)]) == (5, day - 10**9, True)
    near = [(1, 0), (2, day), (3, day), (4, day - 150 * 10**9), (5, day - 100 * 10**9)]
    assert winruns._written_late(Records(near), 3, [(2, day)], [near[4]]) == (*near[4], True)
    assert winruns._written_late(Records(near[1:]), 2, [(2, day)], [near[4]]) == (*near[4], False)
    # such a step is counted, but says nothing of any other time (the Data Leakage PC's records of 2010, from the
    # installed image, made every time read as one on a clock four years fast)
    (tmp_path / "first").mkdir()
    records = [_clock_record(2, "EventLog", 6005, at(6, 21, 2, 58)),
               _clock_record(3, "Microsoft-Windows-Kernel-General", 13, datetime.datetime(2010, 11, 21, tzinfo=UTC)),
               _clock_record(4, "Microsoft-Windows-Kernel-General", 12, at(6, 21, 2, 45))]
    session = _clock_session(monkeypatch, tmp_path / "first", {"System": records})
    result = ops.run_clock_changes(session, None, lambda m: None)
    assert [(r["source"], r["basis"]) for r in result.rows] == [(ops.BEFORE_FIRST_BOOT, "before first boot")]
    assert result.summary["unlogged_steps"] == 1 and result.summary["steps_written_late"] == 0
    assert result.summary["inferred_windows"] == [] and ops.clock_windows(session) == []
    # a start of the next boot's is not this one's
    rows, result = run(at(6, 21, 2, 45), "next", [_clock_record(5, "EventLog", 6005, at(5, 21, 50))])
    assert result.summary["steps_written_late"] == 0
    # nor is a step far after the service's start one at it
    rows = [_clock_record(n, "Service Control Manager", 7036, at(6, 21, 3)) for n in range(3, 9)]
    records = [_clock_record(2, "EventLog", 6005, at(6, 21, 2, 58)), *rows,
               _clock_record(9, "Service Control Manager", 7036, at(6, 20)),
               _clock_record(10, "Microsoft-Windows-Kernel-General", 12, at(6, 21, 2, 45))]
    (tmp_path / "far").mkdir()
    result = ops.run_clock_changes(_clock_session(monkeypatch, tmp_path / "far", {"System": records}), None,
                                   lambda m: None)
    list(result.rows)
    assert result.summary["unlogged_steps"] == 1 and result.summary["steps_written_late"] == 0


def test_one_logged_set_back_explains_one_step_of_a_log(monkeypatch, tmp_path):
    """The commit security review of 2026-12-22: a step onto a set-back's own record is that change's, so the same
    change must not explain a step before it too, nor must the other log's record of it."""
    def at(hour, minute=0, second=0):
        return datetime.datetime(2012, 7, 5, hour, minute, second, tzinfo=UTC)

    def other(n, when):
        return _clock_record(n, "Service Control Manager", 7036, when)
    data = {"OldTime": at(16), "NewTime": at(13)}
    system = [other(1, at(16)), other(2, at(13)), other(3, at(15, 59)),        # an unlogged step of 3 h ...
              _clock_record(4, "Microsoft-Windows-Kernel-General", 1, at(13), data), other(5, at(13, 1))]
    security = [_clock_record(1, "Microsoft-Windows-Security-Auditing", 4624, at(15, 50)),   # quiet for 10 minutes
                _clock_record(2, "Microsoft-Windows-Security-Auditing", 4616, at(13), {"PreviousTime": at(16),
                                                                                     "NewTime": at(13)})]
    for n, logs in enumerate(({"System": system}, {"System": system, "Security": security})):
        (tmp_path / str(n)).mkdir()
        result = ops.run_clock_changes(_clock_session(monkeypatch, tmp_path / str(n), logs), None, lambda m: None)
        steps = [r for r in result.rows if r["logged"] is None]
        assert result.summary["unlogged_steps"] == 1, n
        assert ["record 1 is" in r["reason"] for r in steps if r["source"].startswith("no change logged")] == [True]
        assert len([r for r in steps if "as a logged change set back" in r["source"]]) == n + 1


def test_a_clock_change_with_no_place_in_the_last_session_refuses_it(monkeypatch):
    """The commit security review of 2026-12-22: a change with no record number, and one whose other record is of an
    earlier session, were passed over; and the last start was looked for again for each change (quadratic)."""
    from cdexp.analyses import winruns

    system, security = "/x/System.evtx", "/x/Security.evtx"
    starts, stops = {system: [(10, 10**12)], security: [(5, 10**12)]}, {system: [(20, 2 * 10**12)]}

    def elsewhere(*unplaced):
        return winruns._last_session(starts, stops, {}, list(unplaced))["clock_set_elsewhere"]
    assert elsewhere((system, 15, "own", None)) is None                         # placed by its record
    assert elsewhere((system, None, "no number", None)) == "no number"
    assert elsewhere((security, 7, "alone", None)) == "alone" and elsewhere((security, 4, "before", None)) is None
    assert elsewhere((security, 7, "both", (system, 15))) is None
    assert elsewhere((security, 7, "earlier twin", (system, 3))) == "earlier twin"
    looks = [0]                                     # times the log's starts are read through, not how long it takes

    class Starts(list):
        def __iter__(self):
            looks[0] += 1
            assert looks[0] <= 2, "the last start is looked for again for each change"
            return super().__iter__()
    many = Starts((n, n) for n in range(20_000))
    winruns._last_session({system: [(1, 1)], security: many}, {}, {}, [(security, 5, "x", None)] * 20_000)
    assert looks[0] == 1


def test_a_log_not_read_whole_refuses_the_measured_session(monkeypatch, tmp_path):
    """The commit security review of 2026-12-22: a damaged Security log can have held a change of the clock."""
    from cdexp import cli, winsys

    boot, stop = (datetime.datetime(2012, 7, 5, hour, tzinfo=UTC) for hour in (12, 15))
    logs = {"System": [_clock_record(1, "EventLog", 6005, boot), _clock_record(2, "EventLog", 6006, stop)],
            "Security": [_clock_record(1, "Microsoft-Windows-Security-Auditing", 4608, boot)]}
    session = _clock_session(monkeypatch, tmp_path, logs)
    session.source, session.disk = "inner:usb:/VM.vmdk", None
    ns = cli._when("2012-07-05T15:00:01Z")
    monkeypatch.setattr(winsys, "find_system", lambda volume, disk, index: [{"shutdown_time": ns}])
    monkeypatch.setattr(cli, "outer_modified", lambda source: {"modified": ns, "volume": "0", "path": "/VM.vmdk",
                                                               "fs_type": "ntfs"})
    whole, said = evtx.read, []

    def damaged(path, problems):
        if "Security" in path:
            problems.append("chunk 2: not read")
        return whole(path, problems)

    def failing(path, problems):
        if "Security" in path:
            raise ValueError("no header")
        return whole(path, problems)

    def dirty(path, problems):
        problems.append(evtx.DIRTY_NOTE)
        return whole(path, problems)
    for read, offered in ((whole, True), (damaged, False), (failing, False), (dirty, True)):
        monkeypatch.setattr(evtx, "read", read)
        assert (ops.measured_session(session, said.append) is not None) is offered, read.__name__
    assert sum("Security.evtx" in m and "not read whole" in m for m in said) == 2
    (tmp_path / "gone").mkdir()         # and one that is not there at all
    del logs["Security"]
    gone = _clock_session(monkeypatch, tmp_path / "gone", logs)
    gone.source, gone.disk = session.source, None
    assert ops.measured_session(gone, said.append) is None and "Security.evtx" in said.pop()


def test_a_change_logged_before_a_step_does_not_explain_it(monkeypatch, tmp_path):
    """The commit security review of 64f43afb: a set-back the log has at record 2 explained a like step at record 4,
    and so did the Security log's record of the same change: the second set-back is one no change logged."""
    def at(hour, minute=0):
        return datetime.datetime(2012, 7, 5, hour, minute, tzinfo=UTC)

    def plain(n, when):
        return _clock_record(n, "Service Control Manager", 7036, when)
    data = {"OldTime": at(16), "NewTime": at(13)}
    # the change came as the log was at 12:59, so its own record is no step
    system = [plain(1, at(12, 59)), _clock_record(2, "Microsoft-Windows-Kernel-General", 1, at(13), data),
              plain(3, at(16)), plain(4, at(13)), plain(5, at(13, 1))]
    security = [_clock_record(1, "Microsoft-Windows-Security-Auditing", 4616, at(13),
                              {"PreviousTime": at(16), "NewTime": at(13)})]
    for n, logs in enumerate(({"System": system}, {"System": system, "Security": security})):
        (tmp_path / str(n)).mkdir()
        result = ops.run_clock_changes(_clock_session(monkeypatch, tmp_path / str(n), logs), None, lambda m: None)
        assert [r["source"][:16] for r in result.rows if r["logged"] is None] == ["no change logged"], n
        assert result.summary["unlogged_steps"] == 1


def test_given_times_are_judged_by_the_same_rules(monkeypatch, tmp_path):
    """The MCP server's round r1224 (section 4a, item 6): which of the times a report is about to state were written
    on a wrong clock, for times no clock_corrected covers (the registry's, a file's, mail's): a fixed verdict each."""
    def at(day, hour, minute=0):
        return datetime.datetime(2012, 7, day, hour, minute, tzinfo=UTC)

    def boot(n, when):
        return _clock_record(n, "EventLog", 6005, when)

    def change(n, old, new):
        return _clock_record(n, "Microsoft-Windows-Kernel-General", 1, new, {"OldTime": old, "NewTime": new})

    def plain(n, when):
        return _clock_record(n, "Service Control Manager", 7036, when)
    # two sessions 3 h fast and set right, the second's clock running its stretch again; one with no correction;
    # one set back with no change logged
    records = [boot(1, at(2, 19)), change(2, at(2, 20), at(2, 17)),
               boot(3, at(4, 19)), change(4, at(4, 20), at(4, 17)), plain(5, at(4, 19, 30)),
               boot(6, at(6, 12)), plain(7, at(6, 13)),
               boot(8, at(8, 12)), plain(9, at(8, 14)), plain(10, at(8, 13))]

    audit = {"Security": [_clock_record(1, "Microsoft-Windows-Security-Auditing", 4608, at(2, 19))]}

    def run(records, times, folder, other=audit):
        (tmp_path / folder).mkdir()
        session = _clock_session(monkeypatch, tmp_path / folder, {"System": records, **other})
        result = ops.run_clock_changes(session, types.SimpleNamespace(check_times=times), lambda m: None)
        rows = list(result.rows)
        assert len(rows) == len(list(ops.run_clock_changes(session, None, lambda m: None).rows))
        return result, result.summary["checked_times"]
    asked = ["2012-07-02T19:30:00Z", "2012-07-02T21:30:00+02:00", "2012-07-04T19:45:00Z", "2012-07-08T13:30:00Z",
             "2012-07-06T12:30:00Z", "2012-06-01T00:00:00Z"]
    result, checked = run(records, asked, "a")
    assert [c["verdict"] for c in checked] == ["corrected", "corrected", "ambiguous", "inferred", "estimated", "not_known"]
    assert [c["time"] for c in checked] == asked and checked[1]["utc"] == checked[0]["utc"]
    assert checked[0]["corrected"].startswith("2012-07-02T16:30:00") and "record 2" in checked[0]["note"]
    assert all(c["corrected"] is None and c["note"] for c in checked[2:])
    assert result.notes[0].startswith("checked: 2012-07-02T19:30:00Z: corrected, 2012-07-02T16:30:00")
    # the same answers clock_corrected gives a row
    rows = [{"time": t} for t in asked]
    session = _clock_session(monkeypatch, tmp_path, {"System": records})
    session.source = "/plain.E01"
    done = types.SimpleNamespace(summary={}, notes=[])
    corrected = list(ops.clock_corrected(session, rows, ("time",), done, lambda m: None, "x"))
    assert [bool(r["time_corrected"]) for r in corrected] == [c["verdict"] == "corrected" for c in checked]
    assert all(c["note"] in r["clock_note"] for c, r in zip(checked, corrected))
    # an inner image's last session is measured; a volume whose logs show no wrong clock says only that
    monkeypatch.setattr(ops, "measured_session", lambda session, log=None, changes=None: {
        "from": 0, "until": 2 * 10**18, "offset_ns": 3 * 10**9, "said": "guest_clock"})
    assert [c["verdict"] for c in run(records, asked[-1:], "b")[1]] == ["measured"]
    monkeypatch.setattr(ops, "measured_session", lambda session, log=None, changes=None: None)
    (none,) = run([boot(1, at(2, 19)), plain(2, at(2, 20))], asked[:1], "c")[1]
    assert none["verdict"] == "no_wrong_clock_shown" and "not proof" in none["note"]
    # the commit security review of bc64b126: a clock set forward, by a change that dates the slow clock or not
    right = [boot(1, at(2, 19)), plain(2, at(2, 23)), boot(3, at(2, 18)), change(4, at(2, 20), at(3, 1))]
    judged = run(right, ["2012-07-02T19:30:00Z", "2012-07-01T00:00:00Z"], "d")[1]
    assert [c["verdict"] for c in judged] == ["slow", "not_known"] and all(c["corrected"] is None for c in judged)
    assert "18000 s slow, then 2012-07-03T00:30:00" in judged[0]["note"]
    forward = [boot(1, at(2, 19)), change(2, at(2, 20), at(3, 1))]
    (undated,) = run(forward, asked[-1:], "forward")[1]
    assert undated["verdict"] == "not_known" and "1 clock change record(s), large" in undated["note"]
    # a log whose only step is at its first boot (the commit security review of 3b549474)
    first = [boot(2, at(2, 19)), _clock_record(3, "Microsoft-Windows-Kernel-General", 13, at(1, 1)),
             _clock_record(4, "Microsoft-Windows-Kernel-General", 12, at(2, 18, 59))]
    (one,) = run(first, asked[:1], "first")[1]
    assert one["verdict"] == "not_known" and "1 step(s) back" in one["note"]
    # a log that is not there
    (gone,) = run([boot(1, at(2, 19))], asked[:1], "e", {})[1]
    assert gone["verdict"] == "not_known" and "Security.evtx" in gone["note"]
    # a crafted time no date can hold, and a check that fails: the rows are given all the same
    with monkeypatch.context() as patched:
        real = ops._printed_ns
        patched.setattr(ops, "_printed_ns", lambda text: None if str(text).startswith("2012-07-02T20") else real(text))
        assert run(records, asked[:1], "f")[1][0]["verdict"] == "not_known"
    assert ops._printed_ns("30828-09-14T02:48:05Z") is None and ops._printed_ns(None) is None
    for error in (ValueError("bad"), SystemExit("bad")):
        with monkeypatch.context() as patched:
            def failing(*args, error=error, **more):
                raise error
            patched.setattr(ops, "check_times", failing)
            result, (one,) = run(records, asked[:1], f"g{type(error).__name__}")
            assert one["verdict"] == "not_checked" and "bad" in one["note"] and one["corrected"] is None
    # refused before a log is read
    for bad in (["yesterday"], asked[:1] * 201):
        with pytest.raises(SystemExit):
            ops.run_clock_changes(None, types.SimpleNamespace(check_times=bad), None)
    assert "checked_times" not in ops.run_clock_changes(session, None, lambda m: None).summary


def test_every_record_of_one_change_goes_to_the_step_it_is_at(monkeypatch, tmp_path):
    """The commit security review of 78ec5d21: two Security records of one change explained a step each; a change
    logged long after a step explained it; and each candidate was searched for its other copies, for every step."""
    def at(hour, minute=0):
        return datetime.datetime(2012, 7, 5, hour, minute, tzinfo=UTC)

    def plain(n, when):
        return _clock_record(n, "Service Control Manager", 7036, when)

    def set_back(n, log="System"):
        if log == "System":
            return _clock_record(n, "Microsoft-Windows-Kernel-General", 1, at(13), {"OldTime": at(16), "NewTime": at(13)})
        return _clock_record(n, "Microsoft-Windows-Security-Auditing", 4616, at(13),
                             {"PreviousTime": at(16), "NewTime": at(13)})

    def steps(folder, **logs):
        (tmp_path / folder).mkdir()
        result = ops.run_clock_changes(_clock_session(monkeypatch, tmp_path / folder, logs), None, lambda m: None)
        return [r["source"].startswith("no change logged") for r in result.rows if r["logged"] is None]
    twice = [plain(1, at(16)), plain(2, at(13)), plain(3, at(16)), plain(4, at(13))]
    # only the Security log has the change, in two records: one of the System log's two steps is it
    assert steps("two", System=twice, Security=[set_back(1, "s"), set_back(2, "s")]) == [False, True]
    # the change's own record long after the step, with no step at it
    late = [*twice[:2], *(plain(n, at(13, n)) for n in range(3, 9)), set_back(9)]
    late[-1] = set_back(9)
    assert steps("late", System=[*late[:2], *[plain(n, at(12, 59)) for n in range(3, 9)], late[-1]]) == [True]
    # one with no record number has no place, so it explains no step (the commit security review of bc64b126)
    assert steps("unnumbered", System=[*twice[:2], set_back(None)]) == [True]
    # a few records after it, as Windows writes it
    assert steps("few", System=[*twice[:2], set_back(3)]) == [False]
    # many candidates, none at any step: looked through once a step, up to the cap
    many = [set_back(n) for n in range(1, 3000)] + [plain(3000 + n, at(16 if n % 2 else 13)) for n in range(1, 3000)]
    # A count, not a time: the 6,000 records are one change, grouped once; searched again at every step they are
    # millions of lines. (The 5 seconds this was passed with the candidates' cap removed.)
    with at_most(6_000_000, winruns):
        assert all(steps("many", System=many, Security=[set_back(n, "s") for n in range(1, 3000)]))


def test_a_slow_start_flags_its_own_stretch_not_the_session_before(monkeypatch, tmp_path):
    """Found 2026-12-22 on the Windows 10 image: the 04-30 boot's step back read, in its own reason, as that session's
    slow start, while --clock-corrected still flagged the evening before as 17554 s fast. Windows 10's Security log has
    the boot's first processes before its 4608, so its step was not known to be at a boot."""
    def at(hour, minute=0, second=0):
        return datetime.datetime(2012, 7, 5, hour, minute, second, tzinfo=UTC)
    audit = "Microsoft-Windows-Security-Auditing"
    session_before = [_clock_record(1, audit, 4608, at(12)), _clock_record(2, audit, 4624, at(20))]

    def security(gap, late=0):
        n = 3 + gap
        return [*session_before, *(_clock_record(k, audit, 4688, at(15, 5)) for k in range(3, n)),
                _clock_record(n, audit, 4608, at(15, 5, 2) + datetime.timedelta(seconds=late)),
                _clock_record(n + 1, audit, 4616, at(20, 10), {"PreviousTime": at(15, 7), "NewTime": at(20, 10)})]
    system = [_clock_record(1, "EventLog", 6005, at(12))]

    def windows(folder, records):
        (tmp_path / folder).mkdir()
        return ops.clock_windows(_clock_session(monkeypatch, tmp_path / folder, {"System": system, "Security": records}))
    slow, doubt = windows("near", security(20))
    assert (ops._ns_text(slow["since"])[11:19], ops._ns_text(slow["old"])[11:19]) == ("15:05:00", "15:07:00")
    fixed, said = ops.clock_fix([slow], cli._when("2012-07-05T15:06:00Z"))
    assert fixed is None and "18180 s slow, then 2012-07-05T20:09:00" in said
    assert ops.clock_fix([slow], cli._when("2012-07-05T18:00:00Z"))[1] is None
    # the session before: most likely right, the other reading said and never applied (the commit security review of
    # ec8ac10a: one later record of a change forward took it away)
    fixed, said = ops.clock_fix([slow, doubt], cli._when("2012-07-05T18:00:00Z"))
    assert fixed is None and "not known: most likely right" in said and "+17700 s fast, then 2012-07-05T13:05:00" in said
    (tmp_path / "check").mkdir()
    session = _clock_session(monkeypatch, tmp_path / "check", {"System": system, "Security": security(20)})
    result = ops.run_clock_changes(session, types.SimpleNamespace(check_times=["2012-07-05T18:00:00Z"]), lambda m: None)
    list(result.rows)
    assert [c["verdict"] for c in result.summary["checked_times"]] == ["not_known"]
    # a slow stretch that cannot be placed leaves the inferred one
    step = {"logged": None, "source": "no change logged: x", "old_time": "2012-07-05T20:00:00Z", "log": "s",
            "new_time": "2012-07-05T15:05:00Z", "_slow_until": "2012-07-05T15:00:00Z", "_slow_by": 60}
    (only,) = ops.clock_windows(session, changes=types.SimpleNamespace(rows=[step]))
    assert only["error"] > 0 and not only["doubt"]
    # one step in two logs, read as a slow start in one of them: the firm reading answers, whichever comes first (the
    # commit security review of 7debb660)
    firm, soft = {**step, "_slow_until": None}, {**step, "_slow_until": "2012-07-05T15:07:00Z", "log": "t"}
    for rows in ([firm, soft], [soft, firm]):
        found = ops.clock_windows(session, changes=types.SimpleNamespace(rows=rows))
        assert "fast throughout" in ops.clock_fix(found, cli._when("2012-07-05T18:00:00Z"))[1]
    # a start too many records on, or too long after, is not this step's
    for n, records in enumerate((security(40), security(20, late=301))):
        assert [w["error"] > 0 for w in windows(f"far{n}", records)] == [True]


def test_clock_corrected_says_what_the_logs_cannot_show(monkeypatch, tmp_path):
    """The commit security review of 3b549474: a step back at a log's first boot flags no time, and a log not there was
    said nowhere, so --clock-corrected read as if the clock were known to have been right."""
    def at(day, hour, minute=0):
        return datetime.datetime(2012, 7, day, hour, minute, tzinfo=UTC)
    kernel = "Microsoft-Windows-Kernel-General"
    audit = [_clock_record(1, "Microsoft-Windows-Security-Auditing", 4608, at(2, 19))]
    first = [_clock_record(2, "EventLog", 6005, at(2, 19)), _clock_record(3, kernel, 13, at(1, 1)),
             _clock_record(4, kernel, 12, at(2, 18, 59))]

    def notes(folder, **logs):
        (tmp_path / folder).mkdir()
        session = _clock_session(monkeypatch, tmp_path / folder, logs)
        session.volume = types.SimpleNamespace(fs_type="ntfs")
        result = ops.Result("x", [], [], {})
        rows = list(ops.clock_corrected(session, iter([{"t": "2012-07-03T00:00:00Z"}]), ("t",), result,
                                        lambda m: None, "it"))
        assert rows[0]["time_corrected"] is None
        return [n for n in result.notes if n.startswith("clock: ")]
    (one,) = notes("first", System=first, Security=audit)
    assert "1 step(s) back at a log's first boot" in one
    (one,) = notes("gone", System=first[:1])
    assert "not there, or not read whole" in one and "Security.evtx" in one
    assert notes("right", System=first[:1], Security=audit) == []
    # the commit security review of ad259652: a logged change that gives no stretch, and steps past those listed
    forward = _clock_record(3, kernel, 1, at(3, 1), {"OldTime": at(2, 20), "NewTime": at(3, 1)})
    (one,) = notes("forward", System=[first[0], forward], Security=audit)
    assert "1 clock change record(s), large" in one and "record 3" in one
    # the commit security review of e21146d0: one with no time of its own, or an old time not read
    for n, record in enumerate((_clock_record(3, kernel, 1, None, {"OldTime": at(2, 20), "NewTime": at(3, 1)}),
                                _clock_record(3, kernel, 1, at(3, 1), {"OldTime": "x", "NewTime": at(3, 1)}))):
        (one,) = notes(f"unread{n}", System=[first[0], record], Security=audit)
        assert "1 clock change record(s), large or of a size not read" in one
    step = {"logged": None, "source": "no change logged: x", "old_time": "2012-07-05T20:00:00Z", "log": "s",
            "new_time": "2012-07-05T15:05:00Z"}
    late = {**step, "source": ops.WRITTEN_LATE}
    explained = {**step, "source": "the log's own records step back, as a logged change set back: x (record 1)"}
    for unlogged, said in ((3, ["clock: 2 more step(s) back"]), (1, [])):
        found: list = []
        ops.clock_windows(None, changes=types.SimpleNamespace(rows=[step, late, explained], summary={"unlogged_steps": unlogged}),
                          notes=found)
        assert [n[:26] for n in found] == said


def test_timeline_counts_each_inferred_stretch_apart(monkeypatch):
    """Found 2026-12-22: inferred stretches have no record number, and the timeline counted by it, so each was said to
    have the times of all of them."""
    second = 10**9
    start = cli._when("2012-07-05T10:00:00Z")
    windows = [{"since": start + k * 86400 * second, "old": start + (k * 86400 + 3600) * second, "error": 3600 * second,
                "record": None, "again": None, "log": "System.evtx", "inferred": True, "doubt": k == 1,
                "both": (start + k * 86400 * second, start + (k * 86400 + 3600) * second)} for k in (0, 1)]
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: types.SimpleNamespace(rows=[]))
    monkeypatch.setattr(ops, "clock_windows", lambda session, log, found, changes=None, notes=None: windows)
    inside = start + 60 * second
    row = {"path": "/a", "deleted": 0, "kind": "file", "ref": 5, "size": 1, "atime": inside, "mtime": inside,
           "ctime": inside, "btime": inside + 86400 * second, "fn_atime": None, "fn_mtime": None, "fn_ctime": None,
           "fn_btime": None}
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs"),
                                    index=types.SimpleNamespace(timeline=lambda include_deleted: iter([row])))
    result = ops.run_timeline(session, types.SimpleNamespace(clock_corrected=True, no_deleted=False))
    (named,) = list(result.rows)
    assert "crtime clock not known, most likely right" in named["name"] and "atime may be on a clock" in named["name"]
    (note,) = [n for n in result.notes if n.startswith("--clock-corrected")]
    assert "0 corrected, 3 left as written" in note and "0 corrected, 1 left as written" in note
    assert "inferred from record order" in note and "record None" not in note


def test_a_log_read_past_its_header_was_read_whole(monkeypatch, tmp_path):
    """Found 2026-12-22 on the Windows 10 image, taken while it ran: 74 records more than the header counts were read,
    and the log was called not read whole, which also refused a virtual machine's measured session."""
    beyond = f"74 {evtx.BEYOND_NOTE} (recovered)"
    for notes, partly in (([evtx.DIRTY_NOTE, beyond], False), ([beyond, "chunk 2: its records fail their checksum"], True)):
        folder = tmp_path / str(partly)
        folder.mkdir()
        records = [_clock_record(1, "EventLog", 6005, datetime.datetime(2012, 7, 2, 19, tzinfo=UTC))]
        session = _clock_session(monkeypatch, folder, {"System": records, "Security": records})
        real = evtx.read
        with monkeypatch.context() as patched:
            patched.setattr(evtx, "read", lambda data, problems, real=real, notes=notes: (problems.extend(notes),
                                                                                            real(data, problems))[1])
            result = ops.run_clock_changes(session, None, lambda m: None)
            list(result.rows)
        assert bool(result.summary["logs_not_read_whole"]) == partly


def test_clock_changes_gives_the_guest_clock_with_the_times_it_stands_for(monkeypatch, tmp_path):
    """The MCP server's round r1224: `system` gave guest_clock and clock-changes gave the sessions, apart, and the two
    were read as contradicting each other. The one's offset is in the other now, with its session, or why it has none."""
    from cdexp import winsys

    def at(hour, minute=0):
        return datetime.datetime(2012, 7, 12, hour, minute, tzinfo=UTC)
    audit = [_clock_record(1, "Microsoft-Windows-Security-Auditing", 4608, at(16))]
    records = [_clock_record(1, "EventLog", 6005, at(16)), _clock_record(2, "EventLog", 6006, at(17))]
    down = cli._when("2012-07-12T17:00:00Z")
    monkeypatch.setattr(winsys, "find_system", lambda volume, disk, index: [{"shutdown_time": down}])
    monkeypatch.setattr(cli, "outer_modified", lambda source: {"modified": down + 3 * 10**9, "volume": "0",
                                                                "path": "/VM.vmdk", "fs_type": "ntfs"})

    def run(folder, records, source="inner:usb:/VM.vmdk", opts=types.SimpleNamespace()):
        (tmp_path / folder).mkdir()
        session = _clock_session(monkeypatch, tmp_path / folder, {"System": records, "Security": audit})
        session.source, session.disk = source, None
        result = ops.run_clock_changes(session, opts, lambda m: None)
        list(result.rows)
        return result.summary.get("guest_clock"), [n for n in result.notes if n.startswith("guest clock:")]
    clock, (note,) = run("a", records)
    assert (clock["offset_seconds"], clock["from"][11:19], clock["until"][11:19]) == (-3, "16:00:00", "17:00:00")
    assert clock["not_offered"] is None and not any(k.startswith("_") for k in clock)
    assert "-3 s against the host" in note and "for times from 2012-07-12T16:00:00" in note
    # a crash, or a machine imaged running: the offset is given, and stands for nothing
    clock, (note,) = run("b", records[:1])
    assert clock["offset_seconds"] == -3 and clock["from"] is None and clock["until"] is None
    assert "no shutdown" in clock["not_offered"] and "stands for no session's times" in note
    # a disk that is not inside another, and the internal readers, which ask for nothing
    assert run("c", records, source="/images/a.E01") == (None, []) and run("d", records, opts=None) == (None, [])

    def failing(source):
        raise SystemExit("gone")
    monkeypatch.setattr(cli, "outer_modified", failing)
    assert run("e", records) == (None, ["guest clock: not read: gone"])


def _stepped(monkeypatch, folder, more=()):
    """A log in the order a machine writes it: booted 2 h fast and set right, restarted (nothing to correct), booted 2 h
    fast and set right; then `more`. All times 2012-07; its Security log has a start and no change."""
    kernel, plain = "Microsoft-Windows-Kernel-General", "Service Control Manager"
    folder.mkdir()
    records = [("EventLog", 6005, _july(2, 19)), (kernel, 12, _july(2, 18, 59)), (plain, 7036, _july(2, 19, 1)),
               (kernel, 1, _july(2, 17, 2), {"OldTime": _july(2, 19, 2), "NewTime": _july(2, 17, 2)}),
               (plain, 7036, _july(2, 18)),
               ("EventLog", 6005, _july(2, 18, 10)), (kernel, 12, _july(2, 18, 10)), (plain, 7036, _july(2, 18, 40)),
               ("EventLog", 6005, _july(4, 19)), (kernel, 12, _july(4, 19)),
               (kernel, 1, _july(4, 17, 2), {"OldTime": _july(4, 19, 2), "NewTime": _july(4, 17, 2)}),
               (plain, 7036, _july(4, 20)), *more]
    audit = [_clock_record(1, "Microsoft-Windows-Security-Auditing", 4608, _july(2, 19))]
    return _clock_session(monkeypatch, folder, {
        "System": [_clock_record(n, *record) for n, record in enumerate(records, 1)], "Security": audit})


def _july(day, hour, minute=0):
    return datetime.datetime(2012, 7, day, hour, minute, tzinfo=UTC)


def _checked(session, *times):
    result = ops.run_clock_changes(session, types.SimpleNamespace(check_times=list(times)), lambda m: None)
    list(result.rows)
    return result.summary["checked_times"], result


def test_an_estimate_that_would_run_time_backwards_is_not_offered(monkeypatch, tmp_path):
    """Found 2026-12-23 on the Windows 10 image: each of its four sessions with no correction logged was "estimated
    7198 s fast", by the sessions a correction set right, though each booted seconds after a clock already set right:
    two hours less put its boot before the shutdown it followed. Such a session gets the bound the log does give."""
    session = _stepped(monkeypatch, tmp_path / "a")
    (inside,), result = _checked(session, "2012-07-02T18:30:00Z")
    restarted = next(s for s in result.summary["sessions"] if s["boot"].startswith("2012-07-02T18:10"))
    assert "estimate" not in restarted and "estimate_seconds" not in restarted
    assert restarted["most_fast_seconds"] == 600 and restarted["set_clock_read"].startswith("2012-07-02T18:00:00")
    assert restarted["verdict"] == "unknown: no correction logged, at most 600 s fast by the clock set before it"
    assert inside["verdict"] == "not_known" and inside["estimated"] is None
    assert "at most 600 s fast: the session from its boot at 2012-07-02T18:10:00" in inside["note"]
    # one booted days later can be off as the others were: estimated still, and to within what
    later = _stepped(monkeypatch, tmp_path / "b", [("EventLog", 6005, _july(6, 19)),
                                                   ("Service Control Manager", 7036, _july(6, 21))])
    (after, ), result = _checked(later, "2012-07-06T20:00:00Z")
    assert after["verdict"] == "estimated" and after["estimated"] == "2012-07-06T18:00:00Z" and after["corrected"] is None
    last = result.summary["sessions"][-1]
    assert last["estimate_seconds"] == 7200 and last["estimate_within_seconds"] == 1
    assert "(to within 1 s)" in last["estimate"]
    assert any(n.startswith("checked: ") and "2012-07-06T18:00:00Z by an estimate" in n for n in result.notes)
    # the boot itself before what a set clock had read: slow, whatever the others were
    back = _stepped(monkeypatch, tmp_path / "c", [("EventLog", 6005, _july(3, 12))])
    result = ops.run_clock_changes(back, None, lambda m: None)
    list(result.rows)
    row = next(s for s in result.summary["sessions"] if s["boot"].startswith("2012-07-03"))
    assert row["most_fast_seconds"] == -32 * 3600 and f"at least {32 * 3600} s slow" in row["verdict"]


def test_a_time_after_its_sessions_correction_is_said_so(monkeypatch, tmp_path):
    """The MCP server's evaluation rounds: the session table said "then corrected" and a check of a time after the
    correction said "not_known", in one output. The two now agree, and where they cannot the check says why."""
    session = _stepped(monkeypatch, tmp_path / "a")
    asked = ["2012-07-02T17:30:00Z", "2012-07-02T19:01:00Z", "2012-07-04T19:30:00Z", "2012-07-05T12:00:00Z",
             "2012-07-09T00:00:00Z", "2012-07-03T12:00:00Z"]
    checked, _ = _checked(session, *asked)
    assert [c["verdict"] for c in checked] == ["after_correction", "corrected", "after_correction", "after_correction",
                                               "not_known", "not_known"]
    assert "(record 4) set back 7200 s to 2012-07-02T17:02" in checked[0]["note"]
    assert "to its last record, 2012-07-02T18:00:00.0000000Z, then the next boot" in checked[0]["note"]
    assert "the log's end" in checked[2]["note"]
    assert all(c["corrected"] is None for c in checked if c["verdict"] != "corrected")
    # a row's note is the check's
    session.source = "/plain.E01"
    done = types.SimpleNamespace(summary={}, notes=[])
    rows = list(ops.clock_corrected(session, [{"t": t, "u": t} for t in asked], ("t", "u"), done, lambda m: None, "x"))
    assert all(c["note"] in r["clock_note"] for c, r in zip(checked, rows))
    assert done.summary["clock_corrected"]["after a correction"] == 3 and "3 written after" in done.notes[-1]
    assert "u" not in rows[0]["clock_note"].split(":")[0] and "; u" not in rows[0]["clock_note"]
    # a clock set forward: before it, the table reads it slow from the boot, which nothing shows; after it, set
    kernel = "Microsoft-Windows-Kernel-General"
    forward = _stepped(monkeypatch, tmp_path / "b", [
        ("EventLog", 6005, _july(6, 10)),
        (kernel, 1, _july(6, 13), {"OldTime": _july(6, 12), "NewTime": _july(6, 13)}),
        ("Service Control Manager", 7036, _july(6, 15))])
    checked, _ = _checked(forward, "2012-07-06T11:00:00Z", "2012-07-06T12:30:00Z", "2012-07-06T14:00:00Z")
    assert [c["verdict"] for c in checked] == ["not_known", "not_known", "after_correction"]
    assert "2012-07-06T12:00:00.0000000Z, if it had been slow since that boot" in checked[0]["note"]
    assert "not a time the logs show that session's clock reading" in checked[1]["note"]
    # moved again with no boot between: which of the two was right is not known
    twice = _stepped(monkeypatch, tmp_path / "c", [
        (kernel, 1, _july(4, 23), {"OldTime": _july(4, 21), "NewTime": _july(4, 23)})])
    (between, end), _ = _checked(twice, "2012-07-04T20:30:00Z", "2012-07-04T23:30:00Z")
    assert between["verdict"] == "not_known" and "then moved +7200 s with no boot between" in between["note"]
    assert end["verdict"] == "after_correction"


def test_a_time_two_sessions_ran_is_ambiguous_not_estimated(monkeypatch, tmp_path):
    """A session with no correction that a set clock's stretch overlaps by time: neither the estimate nor "no
    correction applies" is given for a time both ran."""
    kernel, plain = "Microsoft-Windows-Kernel-General", "Service Control Manager"
    records = [("EventLog", 6005, _july(2, 17)), (plain, 7036, _july(2, 18, 30)),       # fast, no correction logged
               ("EventLog", 6005, _july(2, 19)),
               (kernel, 1, _july(2, 17, 2), {"OldTime": _july(2, 19, 2), "NewTime": _july(2, 17, 2)}),
               (plain, 7036, _july(2, 18, 50)),
               ("EventLog", 6005, _july(4, 19)),
               (kernel, 1, _july(4, 17, 2), {"OldTime": _july(4, 19, 2), "NewTime": _july(4, 17, 2)})]
    session = _clock_session(monkeypatch, tmp_path, {
        "System": [_clock_record(n, *r) for n, r in enumerate(records, 1)],
        "Security": [_clock_record(1, "Microsoft-Windows-Security-Auditing", 4608, _july(2, 17))]})
    (both, ended), _ = _checked(session, "2012-07-02T18:00:00Z", "2012-07-02T18:40:00Z")
    assert both["verdict"] == "ambiguous" and both["estimated"] is None and "about 7200 s fast" in both["note"]
    assert ended["verdict"] == "after_correction"               # the first session's last record was before it


def test_a_start_event_after_a_change_is_the_same_boot():
    """Kernel-General 12 and EventLog 6005 are one boot's, though a change between them moves the clock."""
    change = {"large": True}
    records = [(1, 100 * 10**9), (2, 7200 * 10**9), (3, 7210 * 10**9), (4, 9000 * 10**9), (5, 9500 * 10**9)]
    numbers = [n for n, _ in records]
    sets = [(2, 105 * 10**9, 7200 * 10**9, change)]
    starts = [(1, 100 * 10**9, "system start"), (3, 7210 * 10**9, "event log started")]
    (one,), said = ops_runs(records, numbers, starts, sets)
    assert one["from"] == 7200 * 10**9 and one["until"] == 9500 * 10**9 and one["ended"] == "log end"
    assert said[100 * 10**9][0] is None
    # the same kind of start again is another boot, however soon: it follows what the set clock had reached
    soon = 7250 * 10**9
    (one,), said = ops_runs([(1, 100 * 10**9), (2, 7200 * 10**9), (3, soon)], [1, 2, 3],
                            [(1, 100 * 10**9, "system start"), (3, soon, "system start")], sets)
    assert one["ended"] == "boot" and one["until"] == soon and said[soon][0] == 7200 * 10**9
    # a clock set back again says the one before it was wrong: only the later one is what a boot must follow
    back = [*sets, (3, 9000 * 10**9, 5000 * 10**9, change)]
    (_, one), said = ops_runs([(1, 100 * 10**9), (2, 7200 * 10**9), (3, 5000 * 10**9), (4, 5100 * 10**9)], [1, 2, 3, 4],
                              [(1, 100 * 10**9, "system start"), (4, 5100 * 10**9, "system start")], back)
    assert one["from"] == 5000 * 10**9 and said[5100 * 10**9][0] == 5000 * 10**9


def ops_runs(*args):
    from cdexp.analyses import winruns

    return winruns._clock_runs(*args)


def test_the_timeline_names_an_estimated_time_as_one(monkeypatch, tmp_path):
    """A time in a session only estimated had nothing in its name, beside corrected ones: read as one that needed no
    correction. It keeps the recorded time and says the estimate."""
    session = _stepped(monkeypatch, tmp_path / "a", [("EventLog", 6005, _july(6, 19)),
                                                     ("Service Control Manager", 7036, _july(6, 21))])
    ns = {k: int(at.timestamp()) * 10**9 for k, at in
          (("est", _july(6, 20)), ("fast", _july(2, 19, 1)), ("after", _july(2, 17, 30)), ("old", _july(1, 1)))}
    row = {"path": "/a", "deleted": 0, "kind": "file", "ref": 5, "size": 1, "atime": ns["est"], "mtime": ns["fast"],
           "ctime": ns["after"], "btime": ns["old"], "fn_atime": None, "fn_mtime": None, "fn_ctime": None, "fn_btime": None}
    real = session.index
    session.index = types.SimpleNamespace(timeline=lambda include_deleted: iter([row]), lookup=real.lookup, db=real.db)
    result = ops.run_timeline(session, types.SimpleNamespace(clock_corrected=True, no_deleted=False))
    (named,) = list(result.rows)
    assert named["name"] == "/a (clock-corrected: atime not corrected, estimated 2012-07-06T18:00:00Z, mtime -7200 s)"
    assert named["atime"] == ns["est"] // 10**9 and named["mtime"] == ns["fast"] // 10**9 - 7200
    (note,) = [n for n in result.notes if n.startswith("--clock-corrected")]
    assert "1 time(s) in a session whose correction is only estimated or measured" in note
    assert "1 on a clock not known, left as written and not marked" in note


def test_the_registrys_analyses_take_clock_corrected(monkeypatch):
    """The MCP server's evaluation rounds: a registry time had no corrected time beside it, and was compared with event
    times that had. Each analysis of them takes the option, its own columns unchanged and the clock's at the end."""
    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    change = {"large": True, "wrong_since": "2024-03-01T06:00:00Z", "old_time": "2024-03-01T18:00:00Z",
              "jump_seconds": -3600.0, "logged_again": 0, "record": 7, "log": "System"}
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: types.SimpleNamespace(rows=[change], summary={}))
    monkeypatch.setattr(ops, "_artifact_files", lambda *a: ({}, []))
    for kind in analysis.CLOCKED:
        assert analysis.Analyses._options(kind, {"clock_corrected": True}).clock_corrected is True
        assert analysis.Analyses._options(kind, {}).clock_corrected is False
        with pytest.raises(ApiError, match="true or false"):
            analysis.Analyses._options(kind, {"clock_corrected": "yes"})
        args = cli.build_parser().parse_args([kind, "d", "--clock-corrected"])
        assert args.clock_corrected is True and cli.build_parser().parse_args([kind, "d"]).clock_corrected is False

    def source(result):
        yield {"a": "2024-03-01T12:00:00Z", "b": None}
        result.summary["rows"] = 1
        result.notes.append("read")
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs"))
    made = lambda: ops._simple_result("x", ["a", "b"], source)          # noqa: E731
    plain = made()
    assert ops.with_clock(session, types.SimpleNamespace(), print, plain, ("a",), "it") is plain
    asked = types.SimpleNamespace(clock_corrected=True)
    result = ops.with_clock(session, asked, lambda m: None, made(), ("a", "b"), "it", "said")
    text = "".join(result.render("csv"))
    assert text.splitlines()[0] == "a,b,time_corrected,clock_note,time_estimated" and "2024-03-01T11:00:00" in text
    assert [c for c, _ in result.columns][-3:] == ops.CORRECTED_COLUMNS
    assert result.summary["rows"] == 1 and result.summary["clock_corrected"] == {"corrected": 1}
    assert result.notes[0] == "read" and result.notes[-1] == "--clock-corrected: said"
    session.volume.fs_type = "fat"
    with pytest.raises(SystemExit, match="NTFS"):
        ops.with_clock(session, asked, print, made(), ("a",), "it")


def test_a_findings_times_are_judged_each_once(monkeypatch):
    """usb, accounts, network and system give findings, not rows: their times, wherever they are, as a list."""
    change = {"large": True, "wrong_since": "2024-03-01T06:00:00Z", "old_time": "2024-03-01T18:00:00Z",
              "jump_seconds": -3600.0, "logged_again": 0, "record": 7, "log": "System"}
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: types.SimpleNamespace(rows=[change], summary={}))
    clock = ops.clock_known(types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs")))
    noon = cli._when("2024-03-01T12:00:00Z")
    finding = {"written": noon, "devices": [{"last_arrival": noon, "serial": noon, "key_written": None}], "size": 10**18,
               "users": [{"account_expires": noon + 1, "last_logon": noon + 86400 * 10**9, "password_last_set": 10**21}]}
    first, later, far = ops.clock_finding(clock, finding)
    assert first["fields"] == ["devices[0].last_arrival", "written"] and first["verdict"] == "corrected"
    assert first["corrected"].startswith("2024-03-01T11:00:00") and first["estimated"] is None
    assert later["verdict"] == "not_known" and later["fields"] == ["users[0].last_logon"]
    assert far["verdict"] == "not_checked" and far["note"] == ops.UNREAD_TIME
    lines = cli.clock_lines([first, later, far])
    assert "corrected 2024-03-01T11:00:00" in lines[1] and "[clock note 1]" in lines[1]
    assert lines[-3].startswith("clock note 1: ")
    assert cli.clock_lines([]) == []


def test_a_volumes_clock_is_read_once_and_a_log_not_read_is_tried_again(monkeypatch):
    """What the registry routes judge by: the logs read on the first call, kept until the index is rebuilt, and not
    kept from a read that failed."""
    from cdexp.gui import analysis, state

    calls, notes, closed = [], [], []

    class Session:
        def __init__(self, of):
            self.volume = types.SimpleNamespace(fs_type="ntfs")
            self._index = types.SimpleNamespace(db=types.SimpleNamespace(close=lambda: closed.append(1)))
    monkeypatch.setattr(analysis, "GuiSession", Session)

    def changes(session, opts, log):
        calls.append(1)
        return types.SimpleNamespace(rows=[], summary={}, notes=list(notes))
    monkeypatch.setattr(ops, "run_clock_changes", changes)
    volume = state.VolumeState(types.SimpleNamespace(source="/a", disk=None, name="d"), "1")
    volume.index = types.SimpleNamespace(db=types.SimpleNamespace(close=lambda: None))
    notes.append("/Windows/System32/winevt/Logs/System.evtx: not read: the source is gone")
    volume.clock(), volume.clock()
    assert len(calls) == len(closed) == 2
    notes.clear()
    kept, _ = volume.clock()
    assert volume.clock()[0] is kept and len(calls) == 3
    volume.reset_index()
    volume.index = types.SimpleNamespace(db=types.SimpleNamespace(close=lambda: None))
    assert volume.clock()[0] is not kept and len(calls) == 4

    def refuse(session, opts, log):
        raise SystemExit("a FAT volume")
    monkeypatch.setattr(ops, "run_clock_changes", refuse)
    volume._clock = None
    with pytest.raises(state.ApiError, match="a FAT volume"):
        volume.clock()


def test_sessions_are_in_the_order_the_log_wrote_them_not_by_their_clocks_times():
    """A boot on a wrong clock has a time before or after its neighbours'. By time, a session was given another's end,
    so summary.sessions put a time in one session and check_times in another (an evaluation of the cdexp MCP server)."""
    from cdexp.analyses import winruns

    h = 3600 * 10**9
    at = lambda hours: 1_600_000_000 * 10**9 + round(hours * h)
    system, security = "System.evtx", "Security.evtx"
    # boots, by record: 16:00 set back 2 h at once; 24:30 on the right clock; 19:30, 5 h slow, set forward at once
    logs = {system: [(10, at(16.002), "event log started"), (12, at(16), "system start"),
                     (50, at(24.502), "event log started"), (52, at(24.5), "system start"),
                     (90, at(19.502), "event log started"), (92, at(19.5), "system start"),
                     (130, at(25), "event log started"), (131, at(25), "system start")],
            security: [(5, at(24.501), "startup"), (9, at(19.501), "startup"), (12, at(25.001), "startup")]}
    back = {"log": system, "record": 14, "source": "the first",
            "_set": {"ended": "boot", "last": at(23.9)}}
    forward = {"log": system, "record": 94, "source": "the second", "_set": {"ended": "boot", "last": None}}
    bigs = [(at(16.01), at(14.01), back), (at(19.51), at(24.51), forward)]
    known = {at(24.5): [(system, at(23.9), at(24.6))]}
    boots = sorted({start for starts in logs.values() for _, start, _ in starts})
    sessions = ops._clock_sessions(boots, bigs, known, logs)
    text = ops._ns_text
    assert [(s["boot"], s["until"]) for s in sessions] == [
        (text(at(16)), text(at(24.5))), (text(at(24.5)), text(at(19.5))), (text(at(19.5)), text(at(25))),
        (text(at(25)), None)]
    assert [[c["by"] for c in s["corrections"]] for s in sessions] == [
        ["the first (record 14)"], [], ["the second (record 94)"], []]
    assert [s.get("last_logged") for s in sessions] == [text(at(23.9)), text(at(24.6)), None, None]
    # by its record, though by its time it is before every boot
    early = {**back, "record": 60}
    assert ops._clock_sessions(boots, [(at(1), at(0), early)], {}, logs)[1]["corrections"][0]["by"] == "the first (record 60)"
    # a boot only the other log has comes after the one before it there, and one in neither goes by its time
    more = {**logs, security: [(5, at(24.501), "startup"), (7, at(3), "startup"), (9, at(19.501), "startup")]}
    groups, places = winruns._boots_in_order([*boots, at(3), at(17)], more)
    assert [min(g) for g in groups] == [at(16), at(17), at(24.5), at(3), at(19.5), at(25)]
    assert places[security] == ([5, 7, 9], [2, 3, 4])
    # and one before the first both have comes before it
    more = {**logs, security: [(2, at(30), "startup"), (5, at(16.001), "startup")]}
    assert [min(g) for g in winruns._boots_in_order(boots, more)[0]] == [at(30), at(16), at(24.5), at(19.5), at(25)]


def test_two_boots_minutes_apart_are_two_and_one_boots_starts_are_one_whatever_their_clock():
    """The event log service's start can be stamped by a clock not set yet: its own boot's system start, a few records
    on, was taken with the boot before, being nearer to it in time."""
    from cdexp.analyses import winruns

    m = 60 * 10**9
    logs = {"System.evtx": [(3, 51 * m, "event log started"), (29, 50 * m, "system start"),
                            (520, 70 * m, "event log started"), (533, 54 * m, "system start")],
            "Security.evtx": [(1, 51 * m + 1, "startup"), (43, 54 * m + 9, "startup")]}
    boots = [at for starts in logs.values() for _, at, _ in starts]
    groups, _ = winruns._boots_in_order(boots, logs)
    assert [sorted(g) for g in groups] == [[50 * m, 51 * m, 51 * m + 1], [54 * m, 54 * m + 9, 70 * m]]
    sessions = ops._clock_sessions(boots, [], {}, logs)
    assert [s["boot"] for s in sessions] == [ops._ns_text(50 * m), ops._ns_text(54 * m)]


def test_a_time_is_in_the_session_whose_records_ran_past_another_boots_time():
    corrected = {"boot": "2024-03-01T12:00:00Z", "until": "2024-03-01T08:00:00Z", "corrections": [
        {"at": "2024-03-01T12:01:00Z", "seconds": 7200, "clock_was": "fast", "by": "a change"}]}
    ran_on = {"boot": "2024-03-01T08:00:00Z", "until": "2024-03-02T00:00:00Z", "corrections": [],
              "last_logged": "2024-03-01T14:00:00Z", "set_clock_read": "2024-03-01T07:00:00Z", "most_fast_seconds": 60}
    known = ops.Estimates([corrected, ran_on])
    inside, after = cli._when("2024-03-01T13:00:00Z"), cli._when("2024-03-01T15:00:00Z")
    assert known.of(inside) is ran_on and known.corrected(inside) is None
    # past the last by its time, whose own log has a boot after it: no session's
    assert known.of(after) is None and known.corrected(after) is None
    assert known.corrected(cli._when("2024-03-01T12:00:00Z")) is None       # its records ran to 14:00, so either
    assert ops.Estimates([corrected]).corrected(cli._when("2024-03-01T12:00:00Z")) is None
    # with a boot after it by time, the corrected one has the times the other's records do not reach, and only those
    later = {"boot": "2024-03-02T00:00:00Z", "until": None, "corrections": []}
    known = ops.Estimates([corrected, ran_on, later])
    assert known.corrected(inside) is None and known.corrected(after) is corrected


def test_the_session_list_and_check_times_name_the_same_session(monkeypatch, tmp_path):
    """The whole analysis: a boot 2 h fast at 18:59, set right, then one at 18:10 that its log has after it."""
    session = _stepped(monkeypatch, tmp_path / "a", [("EventLog", 6005, _july(5, 19))])
    (inside,), result = _checked(session, "2012-07-02T17:30:00Z")
    first, second, third, last = result.summary["sessions"]
    assert [s["boot"][:16] for s in (first, second, third, last)] == [
        "2012-07-02T18:59", "2012-07-02T18:10", "2012-07-04T19:00", "2012-07-05T19:00"]
    assert first["until"] == second["boot"] < first["boot"] and second["until"] == third["boot"]
    assert first["last_logged"][:16] == "2012-07-02T18:00" and second["last_logged"][:16] == "2012-07-02T18:40"
    assert len(first["corrections"]) == len(third["corrections"]) == 1 and second["corrections"] == []
    assert inside["verdict"] == "after_correction" and first["corrections"][0]["by"] in inside["note"]


def test_a_session_whose_end_reads_earlier_than_its_boot_says_so(monkeypatch, tmp_path):
    """The MCP server's evaluations of 2026-12-24 and 25: boot 10:00, until 08:00 in one row, with no word on it there."""
    s = 1_000_000_000
    logs = {"System.evtx": [(1, 7200 * s, "system start"), (9, 100 * s + 1, "system start"), (20, 9000 * s, "system start")]}
    first, second, last = ops._clock_sessions([100 * s + 1, 7200 * s, 9000 * s], [], logs=logs)
    assert (first["boot"], first["until"]) == (ops._ns_text(7200 * s), ops._ns_text(100 * s + 1))
    assert first["until_earlier_seconds"] == 7100
    assert "until_earlier_seconds" not in second and "until_earlier_seconds" not in last
    # and in the notes' table
    session = _stepped(monkeypatch, tmp_path / "a", [("EventLog", 6005, _july(6, 19)), ("EventLog", 6005, _july(5, 19))])
    _, result = _checked(session, "2012-07-06T20:00:00Z")
    row = result.summary["sessions"][-2]
    assert row["boot"].startswith("2012-07-06T19:00") and row["until_earlier_seconds"] == 86_400
    table = next(n for n in result.notes if n.startswith("per session, one verdict each"))
    assert table.count("(the next boot in the log, though its clock read ") == 2       # 18:59 to 18:10, set back in it, too
    assert "though its clock read 86400 s earlier): " in table
