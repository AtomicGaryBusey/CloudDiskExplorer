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
    assert result.summary == {"changes": 3, "large": 2, "logs": 2}
