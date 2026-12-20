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


def test_a_name_burned_after_a_copy_of_it_was_binned_is_said_to_be_staged_again(monkeypatch):
    """The MCP server's round r1218: on the DL PC burn 4 deleted de, pd, prog, prop and tr at 20:43:20, while the
    Recycle Bin recorded those names binned at 19:51:47. The journal settles it: those were the first copies (de was
    file 23461-21), moved to the bin; second copies (de 74756-8) were staged at 20:40:55 and burned. Each queued file
    says when it was staged and, when a same-named copy had been binned before that, which file and when."""
    import json

    burn = "/Users/u/AppData/Local/Microsoft/Windows/Burn/Burn"
    binpath = "/$Recycle.Bin/S-1-5-21-1-2-3-1000"
    extra = [
        # the first copy: created as design, renamed de, moved to the Recycle Bin
        ("23461-21", f"{burn}/design", "19:47:50", ["FILE_CREATE"]),
        ("23461-21", f"{burn}/design", "19:47:55", ["RENAME_OLD_NAME"]),
        ("23461-21", f"{burn}/de", "19:47:55", ["RENAME_NEW_NAME"]),
        ("23461-21", f"{burn}/de", "19:48:10", ["RENAME_OLD_NAME"]),
        ("23461-21", f"{binpath}/$RT12FO0", "19:48:10", ["RENAME_NEW_NAME"]),
        # the second copy, staged after it and deleted by the burn
        ("74756-8", f"{burn}/de", "19:48:30", ["FILE_CREATE"]),
        ("74756-8", f"{burn}/de", "19:49:32", ["FILE_DELETE", "CLOSE"]),
        # renamed within the Burn folder only: not binned, so no earlier copy for "notes"
        ("5-5", f"{burn}/notes", "19:48:00", ["RENAME_OLD_NAME"]),
        ("5-5", f"{burn}/notes2", "19:48:00", ["RENAME_NEW_NAME"]),
        ("6-6", f"{burn}/notes", "19:48:40", ["FILE_CREATE"]),
        ("6-6", f"{burn}/notes", "19:49:33", ["FILE_DELETE", "CLOSE"]),
        # binned only after this copy was staged: not an earlier copy
        ("7-7", f"{burn}/late", "19:48:50", ["FILE_CREATE"]),
        ("9-1", f"{burn}/late", "19:49:00", ["RENAME_OLD_NAME"]),
        ("9-1", f"{binpath}/$RX", "19:49:00", ["RENAME_NEW_NAME"]),
        ("7-7", f"{burn}/late", "19:49:34", ["FILE_DELETE", "CLOSE"]),
    ]
    # records with no time, or no file (the commit security review of 4ee1f3d4): skipped, never a crash
    broken = [{"file": None, "name": "de", "path": f"{burn}/de", "time": "2015-03-24T19:48:20.0000000Z",
               "reasons": ["RENAME_OLD_NAME"]},
              {"file": "8-1", "name": "de", "path": f"{burn}/de", "time": None, "reasons": ["RENAME_OLD_NAME"]},
              {"file": "8-1", "name": "$RY", "path": f"{binpath}/$RY", "time": None, "reasons": ["RENAME_NEW_NAME"]}]
    rows = _journal_rows() + [{"file": f, "name": p.rsplit("/", 1)[1], "path": p, "time": f"2015-03-24T{t}.0000000Z",
                               "reasons": r} for f, p, t, r in extra] + broken
    monkeypatch.setattr(ops, "run_journal", lambda session, opts, log: types.SimpleNamespace(rows=rows))
    monkeypatch.setattr(ops, "run_evtx", lambda session, opts, log: types.SimpleNamespace(rows=[]))
    result = ops.run_burns(types.SimpleNamespace(), types.SimpleNamespace(), lambda m: None)
    first = next(r for r in list(result.rows) if r["session"] == 1)
    detail = {d["name"]: d for d in json.loads(first["queued_detail"])}
    assert detail["de"]["staged"] == "2015-03-24T19:48:30.0000000Z"
    assert detail["de"]["earlier_copy_binned"] == {"at": "2015-03-24T19:48:10.0000000Z", "file": "23461-21"}
    assert "earlier_copy_binned" not in detail["notes"] and detail["notes"]["staged"] == "2015-03-24T19:48:40.0000000Z"
    assert "earlier_copy_binned" not in detail["late"]
    assert detail["plans.docx"]["staged"] is None          # its creation is not in the journal
    assert any("a second copy, staged again" in n for n in result.notes)


def test_what_the_burn_folder_held_as_a_burn_began_is_listed(monkeypatch):
    """The MCP server's round r1220 (the DL PC): burn 1 listed no queued files, though five folders were staged in
    Burn\\Burn before it: the user recycled them two minutes after it, so none was "deleted during the burn". Each
    burn lists what the folder held as it began (renames within the folder followed, a file moved in counted), each
    with when and how it left; one made and gone before the burn, or staged after it began, is not listed."""
    burn = "/Users/u/AppData/Local/Microsoft/Windows/Burn/Burn"
    binpath = "/$Recycle.Bin/S-1-5-21-1-2-3-1000"
    extra = [
        ("23461-21", f"{burn}/design", "19:46:16", ["FILE_CREATE"]),       # staged, renamed, recycled after the burn
        ("23461-21", f"{burn}/design", "19:46:36", ["RENAME_OLD_NAME"]),
        ("23461-21", f"{burn}/de", "19:46:36", ["RENAME_NEW_NAME"]),
        ("23461-21", f"{burn}/de", "19:51:47", ["RENAME_OLD_NAME"]),
        ("23461-21", f"{binpath}/$RT12FO0", "19:51:47", ["RENAME_NEW_NAME"]),
        ("30-1", f"/Users/u/Desktop/moved.txt", "19:46:40", ["RENAME_OLD_NAME"]),   # moved in from the desktop
        ("30-1", f"{burn}/moved.txt", "19:46:40", ["RENAME_NEW_NAME"]),
        ("31-1", f"{burn}/flash.jpg", "19:47:00", ["FILE_CREATE"]),         # made and gone before the burn
        ("31-1", f"{burn}/flash.jpg", "19:47:00", ["FILE_DELETE", "CLOSE"]),
        ("32-1", f"{burn}/after.txt", "19:48:00", ["FILE_CREATE"]),         # staged once the burn had begun
    ]
    rows = _journal_rows() + [{"file": f, "name": p.rsplit("/", 1)[1], "path": p, "time": f"2015-03-24T{t}.0000000Z",
                               "reasons": r, "_directory": f == "23461-21"} for f, p, t, r in extra]
    monkeypatch.setattr(ops, "run_journal", lambda session, opts, log: types.SimpleNamespace(rows=rows))
    monkeypatch.setattr(ops, "run_evtx", lambda session, opts, log: types.SimpleNamespace(rows=[]))
    result = ops.run_burns(types.SimpleNamespace(), types.SimpleNamespace(), lambda m: None)
    first = next(r for r in list(result.rows) if r["session"] == 1)
    assert first["in_folder_at_start"] == ("de/ (recycled 2015-03-24T19:51:47Z) | "
                                           "moved.txt (still there, or gone with no record)")


def test_a_file_that_left_the_burn_folder_and_came_back_is_followed(monkeypatch):
    """The commit security review: once an item left the Burn folder it was no longer followed, so a file moved out
    and back before a burn was missed; and arrivals past the cap stopped in silence."""
    burn = "/Users/u/AppData/Local/Microsoft/Windows/Burn/Burn"
    extra = [
        ("40-1", f"{burn}/back.txt", "19:46:00", ["FILE_CREATE"]),
        ("40-1", f"{burn}/back.txt", "19:46:10", ["RENAME_OLD_NAME"]),
        ("40-1", "/Users/u/Desktop/back.txt", "19:46:10", ["RENAME_NEW_NAME"]),     # out
        ("40-1", "/Users/u/Desktop/back.txt", "19:46:20", ["RENAME_OLD_NAME"]),
        ("40-1", f"{burn}/back.txt", "19:46:20", ["RENAME_NEW_NAME"]),             # and back, before the burn
    ]
    rows = _journal_rows() + [{"file": f, "name": p.rsplit("/", 1)[1], "path": p, "time": f"2015-03-24T{t}.0000000Z",
                               "reasons": r} for f, p, t, r in extra]
    monkeypatch.setattr(ops, "run_journal", lambda session, opts, log: types.SimpleNamespace(rows=rows))
    monkeypatch.setattr(ops, "run_evtx", lambda session, opts, log: types.SimpleNamespace(rows=[]))
    first = next(r for r in ops.run_burns(types.SimpleNamespace(), types.SimpleNamespace(), lambda m: None).rows
                 if r["session"] == 1)
    assert first["in_folder_at_start"] == "back.txt (still there, or gone with no record)"
    monkeypatch.setattr(ops, "MAX_BURN_QUEUED", 1)                 # its first stay fills the cap: the second is said
    result = ops.run_burns(types.SimpleNamespace(), types.SimpleNamespace(), lambda m: None)
    list(result.rows)
    assert result.summary["in_folder_dropped"] == 1
    assert any(n.startswith("1 arrival(s) in a Burn folder past the first 1 not followed") for n in result.notes)
