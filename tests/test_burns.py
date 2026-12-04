"""`cdexp burns` (ops.run_burns): IMAPI's staging files from the change journal grouped into burns, with the cdrom
driver's events. On the CFReDS Data Leakage PC it gives the four mastered burns of 2015-03-24 at 19:47:47, 19:56:11,
20:24:46 and 20:41:21 UTC (event 133, records 1412, 1416, 1425, 1428); here the same shapes, made up."""

import types

from cdexp import ops


def _journal_rows():
    rows = []
    for file, name, times in (("72040-3", "DAT67383.tmp", ("19:47:47", "19:47:47")), ("72058-3", "DAT34216.tmp", ("19:47:47", "19:49:26")),
                              ("72040-4", "FIL39751.tmp", ("19:47:47", "19:49:26")),
                              ("74311-7", "POST39751.tmp", ("19:47:47", "19:49:26")),
                              ("74754-19", "FIL66692.tmp", ("19:56:11", "19:57:07")),
                              ("74756-4", "POST66692.tmp", ("19:56:11", "19:57:07")),
                              ("9-9", "dat326A.tmp", ("20:00:00",)),          # IE's temp file: not a staging name
                              ("8-8", "DAT55555.tmp", ("21:30:00",))):        # alone: no FIL/POST pair
        for k, t in enumerate(times):
            rows.append({"file": file, "name": name, "path": f"/Users/u/AppData/Local/Temp/{name}",
                         "time": f"2015-03-24T{t}.0000000Z",
                         "reasons": ["FILE_CREATE"] if k == 0 else ["FILE_DELETE", "CLOSE"]})
    # Files the user queued in the Burn folder, deleted once written: two during the first burn, one hours later
    burn = "/Users/u/AppData/Local/Microsoft/Windows/Burn/Burn"
    for name, t in (("plans.docx", "19:49:30"), ("photo.jpg", "19:49:31"), ("later.txt", "23:59:00")):
        rows.append({"file": "1-1", "name": name, "path": f"{burn}/{name}", "time": f"2015-03-24T{t}.0000000Z",
                     "reasons": ["FILE_DELETE", "CLOSE"]})
    return rows


def test_staging_files_grouped_into_burns_with_their_drive_events(monkeypatch):
    events = [{"time_created": "2015-03-24T19:47:47.6574310Z", "event_id": 133, "record": 1412},
              {"time_created": "2015-03-24T19:56:11.9659350Z", "event_id": 133, "record": 1416},
              {"time_created": "2015-03-24T23:00:00.0000000Z", "event_id": 133, "record": 1500}]
    monkeypatch.setattr(ops, "run_journal", lambda session, opts, log: types.SimpleNamespace(rows=_journal_rows()))
    monkeypatch.setattr(ops, "run_evtx", lambda session, opts, log: types.SimpleNamespace(rows=events))
    result = ops.run_burns(types.SimpleNamespace(), types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    burns = [r for r in rows if r["session"]]
    assert [(r["started"], r["ended"], r["burn_numbers"]) for r in burns] == [
        ("2015-03-24T19:47:47Z", "2015-03-24T19:49:26Z", "39751"),
        ("2015-03-24T19:56:11Z", "2015-03-24T19:57:07Z", "66692"),
        ("2015-03-24T21:30:00Z", "2015-03-24T21:30:00Z", None)]
    assert burns[0]["drive_events"] == "2015-03-24T19:47:47.6574310Z event 133 (record 1412)"
    assert burns[0]["staging_files"] == "DAT67383.tmp DAT34216.tmp FIL39751.tmp POST39751.tmp"
    assert burns[0]["note"] == "every staging file deleted by its end"
    # The MCP server's round r1203: the files queued in the Burn folder and deleted as the burn ended, named
    assert burns[0]["queued_files"] == "plans.docx | photo.jpg" and burns[1]["queued_files"] is None
    # each with its deletion record (the MCP server's round r1204, ask 2: a name used again by another file)
    assert [(d["name"], d["deleted"], d["file"], d["folder"]) for d in __import__("json").loads(burns[0]["queued_detail"])] == [
        ("plans.docx", "2015-03-24T19:49:30.0000000Z", "1-1", False),
        ("photo.jpg", "2015-03-24T19:49:31.0000000Z", "1-1", False)]
    assert burns[1]["queued_detail"] is None
    assert any("queued_files: files deleted from a user's Burn folder" in n and "an inference by time" in n
               for n in result.notes)
    assert burns[2]["note"].startswith("no FIL/POST pair")
    assert "mastered" not in " ".join(str(v) for r in rows for v in r.values())       # the burn type not inferred
    assert any("The burn type is not inferred" in n for n in result.notes)
    loose = [r for r in rows if not r["session"]]
    assert len(loose) == 1 and "record 1500" in loose[0]["drive_events"]
    assert result.summary == {"burns": 3, "drive_events": 3, "events_without_staging": 1, "staging_files": 7}


def test_no_journal_is_said(monkeypatch):
    def none(session, opts, log):
        raise SystemExit("journal works on NTFS and ReFS volumes only")
    monkeypatch.setattr(ops, "run_journal", none)
    monkeypatch.setattr(ops, "run_evtx", lambda session, opts, log: types.SimpleNamespace(rows=[]))
    result = ops.run_burns(types.SimpleNamespace(), types.SimpleNamespace(), lambda m: None)
    assert list(result.rows) == [] and any("no change journal read" in n for n in result.notes)


def test_a_flood_of_deletions_crowds_out_nothing_and_a_cap_is_said(monkeypatch):
    """Deletions from a Burn folder outside every burn's window are not kept, so a flood of them before a burn cannot
    push its own out; past the cap during burns, the rest are counted and said, never dropped in silence."""
    burn = "/Users/u/AppData/Local/Microsoft/Windows/Burn/Burn"
    flood = [{"file": "2-2", "name": f"f{n}", "path": f"{burn}/f{n}", "time": "2015-03-24T10:00:00.0000000Z",
              "reasons": ["FILE_DELETE"]} for n in range(50)]
    monkeypatch.setattr(ops, "MAX_BURN_QUEUED", 3)
    monkeypatch.setattr(ops, "run_journal", lambda session, opts, log: types.SimpleNamespace(rows=flood + _journal_rows()))
    monkeypatch.setattr(ops, "run_evtx", lambda session, opts, log: types.SimpleNamespace(rows=[]))
    result = ops.run_burns(types.SimpleNamespace(), types.SimpleNamespace(), lambda m: None)
    burns = [r for r in result.rows if r["session"]]
    assert burns[0]["queued_files"] == "plans.docx | photo.jpg"        # the flood hours before: not kept
    assert "queued_dropped" not in result.summary
    monkeypatch.setattr(ops, "MAX_BURN_QUEUED", 1)
    result = ops.run_burns(types.SimpleNamespace(), types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    assert result.summary["queued_dropped"] == 1
    assert any("1 more deletion(s) from the Burn folders during burns past the first 1" in n for n in result.notes)
