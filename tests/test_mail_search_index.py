"""A message recovered from an OST's unused space, cross-referenced with Windows Search's index (ops.run_mail; the
cdexp MCP server's round 24). On the Data Leakage PC, "RE: Good job, buddy." lost its subnode block, so the OST no
longer says it went to spy.conspirator@nist.gov with space_and_earth.mp4; Windows.edb's item 393 does, sent at the
same 19:19:22.086 UTC."""

import io
import types

from cdexp import files, ops, pstcarve, winsearch

SEC = 1_000_000_000
SENT = 1427138362086000000          # 2015-03-23 19:19:22.086 UTC
URL = "mapi15://{S-1}/iaman@x($e1)/0/Sent Items/abc"


def _item(**kw):
    base = {k: None for k in ("doc_id", "store", "path", "url", "item_type", "size", "indexed", "sent", "received",
                              "subject", "from_name", "from_address", "to_name", "to_address", "cc_address",
                              "attachments", "text")}
    return {**base, **kw}


INDEXED = [
    _item(doc_id=393, store="mapi15", path="/iaman@x/Sent Items/RE: Good job, buddy.", url=URL, sent=SENT,
          received=SENT - 22 * SEC, subject="RE: Good job, buddy.", from_name="iaman", to_name="spy",
          to_address="spy.conspirator@nist.gov", attachments="space_and_earth.mp4", indexed=SENT + 3600 * SEC,
          text="This is a sample. From: spy"),
    _item(doc_id=394, store="mapi15", path="/iaman@x/Sent Items/RE: Good job, buddy. : space_and_earth.mp4",
          url=URL + "/at=1:space_and_earth.mp4", size=1814110, sent=SENT, subject="space_and_earth.mp4 (RE: ...)"),
    _item(doc_id=395, store="mapi15", path="/iaman@x/Inbox/RE: Good job, buddy.", url=URL + "x",
          sent=SENT + 79 * SEC, subject="RE: Good job, buddy.", from_name="spy"),       # spy's answer: not it
    _item(doc_id=7, store="file", path="C:/x.txt", sent=SENT, subject="RE: Good job, buddy."),   # not a message
]


def _carved(**kw):
    m = {"offset": 541696, "how": "compressed", "subject": "RE: Good job, buddy.", "sender": "iaman",
         "display_to": "spy", "submitted": SENT, "delivered": SENT - 22 * SEC, "message_class": "IPM.Note",
         "node": 0x2015E4, "missing": ["its subnode block (overwritten)"]}
    return pstcarve.as_messages([{**m, **kw}])


def _session(monkeypatch, present=True):
    row = {"kind": "file", "deleted": 0, "path": winsearch.DEFAULT}
    index = types.SimpleNamespace(db=types.SimpleNamespace(execute=lambda *_: []), lookup_all=lambda path, case_insensitive=True: [row] if present and path == row["path"]
                                  else [])
    monkeypatch.setattr(files, "open_entry", lambda volume, entry: (io.BytesIO(bytes(16)), None, None))
    monkeypatch.setattr(winsearch, "read", lambda fh, notes, with_text=True: iter(INDEXED))
    return types.SimpleNamespace(index=index, case_insensitive=True, volume=None)


def test_a_recovered_message_names_what_the_index_holds(monkeypatch):
    (m,) = carved = _carved()
    assert m["attachments"] == [] and m["attachments_unknown"] is True     # unknown, not "none"
    ops._cross_reference_search_index(_session(monkeypatch), carved, {}, lambda message: None)
    note = m["note"]
    assert "item 393" in note and "item 395" not in note and "same sent time" in note
    assert "in /iaman@x/Sent Items when indexed" in note and "to spy <spy.conspirator@nist.gov>" in note
    assert "attachments space_and_earth.mp4 (1814110 bytes)" in note and 'its indexed text: "This is a sample.' in note
    # Round 26: what the store lost is filled from the item, and named as filled
    assert m["display_to"] == "spy <spy.conspirator@nist.gov>" and m["recipients"] == []
    assert m["attachments"] == [{"name": "space_and_earth.mp4", "size": 1814110}] and not m["attachments_unknown"]
    assert m["body_format"] == "text (Windows Search's index)" and m["body_preview"].startswith("This is a sample.")
    assert note.endswith("to, attachments, body_preview filled from that item, not from the store")
    # and as a field of its own (the MCP server's round r1221: the attachment read as the store's)
    assert m["filled_from_index"] == ["to", "attachments", "body_preview"] and "filled_from_index" in ops.MAIL_COLUMNS


def test_no_match_without_the_same_time_or_subject(monkeypatch):
    session = _session(monkeypatch)
    for kw in ({"submitted": SENT + 5 * SEC, "delivered": None}, {"subject": "Good job, buddy."}):
        (m,) = carved = _carved(**kw)
        ops._cross_reference_search_index(session, carved, {}, lambda message: None)
        assert "Windows Search" not in m["note"]


def test_the_index_is_read_once_and_a_volume_without_one_is_fine(monkeypatch):
    session = _session(monkeypatch)
    reads = []
    real = winsearch.read
    monkeypatch.setattr(winsearch, "read", lambda fh, notes, with_text=True: reads.append(1) or real(fh, notes))
    indexed: dict = {}
    for _ in range(3):
        ops._cross_reference_search_index(session, _carved(), indexed, lambda message: None)
    assert len(reads) == 1
    (m,) = carved = _carved()
    ops._cross_reference_search_index(_session(monkeypatch, present=False), carved, {}, lambda message: None)
    assert "Windows Search" not in m["note"]


def test_a_whole_recovered_message_keeps_its_attachment_count():
    (m,) = pstcarve.as_messages([{"offset": 1, "how": "raw", "subject": "s", "message_class": "IPM.Note",
                                  "node": 5, "missing": [], "attachments": []}])
    assert m["attachments_unknown"] is False
    (m,) = pstcarve.as_messages([{"offset": 1, "how": "raw", "subject": "s", "message_class": "IPM.Note"}])
    assert m["attachments_unknown"] is True                                  # no node entry: nothing known


def test_a_failing_cross_reference_costs_no_messages(monkeypatch):
    def broken(path, case_insensitive=True):
        raise OSError("the index could not be read")
    session = types.SimpleNamespace(index=types.SimpleNamespace(db=types.SimpleNamespace(execute=lambda *_: []), lookup_all=broken), case_insensitive=True, volume=None)
    (m,) = carved = _carved()
    told = []
    ops._cross_reference_search_index(session, carved, {}, told.append)
    assert "Windows Search" not in m["note"] and any("not cross-referenced" in t for t in told)


def test_messages_only_the_index_holds_are_counted(monkeypatch):
    """The cdexp MCP server's round 27: agents did not know Windows Search held messages the stores no longer do, and
    never ran search-index (on the Data Leakage PC, a "RE: Last request" sent at 13:33:45 that the OST lacks). Item
    393 is listed (the same subject and sent time), 395 is not (79 s later): one message only the index holds."""
    listed = {"re: good job, buddy.": [(SENT, None)]}
    indexed: dict = {}
    (only,) = ops._indexed_only(_session(monkeypatch), listed, indexed, lambda m: None)
    assert only["sent"] == SENT + 79 * SEC
    # Round 28: the message itself, as a row, not just the count
    row = ops._indexed_only_row(indexed["path"], only)
    assert row["store"] == indexed["path"] == only["database"] and row["note"].startswith("only in Windows Search's index")
    assert row["filled_from_index"] == "every field (only in the index)"
    assert row["subject"] == only["subject"] and row["submitted"] == ops._ns_text(SENT + 79 * SEC)
    from cdexp.analyses import mail

    assert row["sender_address"] is None and mail._indexed_only_row("/i", {**only, "from_address": "s@x.test"})["sender_address"] == "s@x.test"
    assert set(row) == set(ops.MAIL_COLUMNS)
    listed["re: good job, buddy."].append((SENT + 79 * SEC, None))
    assert ops._indexed_only(_session(monkeypatch), listed, {}, lambda m: None) == []
    assert ops._indexed_only(_session(monkeypatch, present=False), listed, {}, lambda m: None) is None   # no index


def test_outlook_items_of_other_kinds_are_counted(monkeypatch):
    """The cdexp MCP server's round 31: the index's Outlook items that are not messages (appointments, contacts,
    tasks) are counted by kind, as mail lists messages only; folders and attachments are not."""
    more = INDEXED + [_item(doc_id=500, store="mapi15", url="mapi15://x/Calendar/a", item_type="Appointment"),
                      _item(doc_id=501, store="mapi15", url="mapi15://x/Calendar/b", item_type="Appointment"),
                      _item(doc_id=502, store="mapi15", url="mapi15://x/Contacts/c", item_type="Contact"),
                      _item(doc_id=503, store="mapi15", url="mapi15://x/Inbox", item_type="Outlook Folder")]
    session = _session(monkeypatch)
    monkeypatch.setattr(winsearch, "read", lambda fh, notes, with_text=True: iter(more))
    found = ops._indexed_messages(session, lambda m: None)
    assert found["other"] == {"Appointment": 2, "Contact": 1}
    assert [m["doc_id"] for m in found["messages"]] == [393, 395]


def test_asking_for_one_message_does_not_turn_the_others_into_index_only_ones(monkeypatch):
    """The MCP server's round r1214: mail with `message` set listed 13 extra index-only rows on the Data Leakage PC,
    because the index was compared with the asked-for rows alone. Every message of the store is compared; an
    index-only row is listed under `message` only when it is the one asked for."""
    from cdexp import mailstore

    store = "/Users/informant/AppData/Local/Microsoft/Outlook/iaman.informant@nist.gov.ost"
    messages = [{"folder": "/Root/Sent Items", "subject": "RE: Good job, buddy.", "submitted": SENT,
                 "identifier": 101}, {"folder": "/Root/Inbox", "subject": "Hello", "delivered": SENT, "identifier": 102}]
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: ({(store, 0): {"path": store,
                                                                                                    "deleted": 0}}, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: b"!BDN")
    monkeypatch.setattr(mailstore, "read", lambda data, bodies=False: ({}, [dict(m) for m in messages], []))
    monkeypatch.setattr(pstcarve, "read", lambda data, notes: [])
    session = _session(monkeypatch)
    session.index.db = types.SimpleNamespace(execute=lambda query, *params: [])

    def run(asked):
        result = ops.run_mail(session, types.SimpleNamespace(path=None, message=asked), lambda m: None)
        return list(result.rows), result
    rows, result = run(["102"])
    assert [r["subject"] for r in rows] == ["Hello"]               # 393 is the store's first message: not index-only
    assert result.summary["indexed_only"] == 1                      # 395 alone, and not listed: it was not asked for
    rows, result = run([URL + "x"])                                 # the index-only one itself, by its identifier
    assert [(r["subject"], r["store"]) for r in rows] == [("RE: Good job, buddy.", winsearch.DEFAULT)]
    assert not any("not found:" in n for n in result.notes)


def _run(monkeypatch, tmp_path, places: dict, messages: list):
    """mail over one PST whose messages are `messages`, on a volume with the files `places` ({path: bytes})."""
    from cdexp import mailstore
    from cdexp.index import Index

    rows, folders = [("/", None, "", "dir", 0, 5, 0)], {"/"}
    for n, (path, data) in enumerate(places.items()):
        parts = path.strip("/").split("/")
        for i in range(1, len(parts)):
            folder = "/" + "/".join(parts[:i])
            if folder not in folders:
                folders.add(folder)
                rows.append((folder, folder.rsplit("/", 1)[0] or "/", parts[i - 1], "dir", 0, 10 + len(rows), 0))
        rows.append((path, path.rsplit("/", 1)[0], parts[-1], "file", len(data), 100 + n, 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    store = {"path": "/a.pst", "deleted": 0}
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: ({("/a.pst", 0): store}, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: b"!BDN")
    monkeypatch.setattr(mailstore, "read", lambda data, bodies=False: ({}, [dict(m) for m in messages], []))
    monkeypatch.setattr(pstcarve, "read", lambda data, notes: [])
    monkeypatch.setattr(files, "open_entry", lambda volume, row: (io.BytesIO(places[row["path"]]), None, None))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, volume=None)
    result = ops.run_mail(session, types.SimpleNamespace(path=None), lambda m: None)
    return list(result.rows), result


def _windows_db(path, store="mapi16", items=()):
    """A Windows.db as test_winsearch builds it (the shape sidr, dissect.target and SQLECmd read; no real one of
    Windows 11 is at hand), with Outlook's messages in it: [(subject, sent in ns, attachment name or None)]."""
    import sqlite3

    names = {1: "System.Search.Store", 2: "System.ItemPathDisplay", 3: "System.ItemUrl", 4: "System.Subject",
             5: "System.Message.DateSent", 6: "System.Message.FromName", 7: "System.Size", 8: "System.Search.AutoSummary",
             9: "System.ItemTypeText"}
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE SystemIndex_1_PropertyStore_Metadata (Id INTEGER PRIMARY KEY, UniqueKey TEXT, Name TEXT)")
    con.execute("CREATE TABLE SystemIndex_1_PropertyStore (WorkId INTEGER NOT NULL, ColumnId INTEGER NOT NULL, Value BLOB, "
                "PRIMARY KEY (WorkId, ColumnId)) WITHOUT ROWID")
    con.executemany("INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES (?, ?, ?)",
                    [(i, f"{i}-{n.replace('.', '_')}", n) for i, n in names.items()])
    work = 1
    for subject, sent, attachment in items:
        when = (sent // 100 + winsearch.FILETIME_EPOCH).to_bytes(8, "little")
        url = f"{store}://S-1/box/0/Inbox/{work}"
        rows = [{1: store, 2: f"/box/Inbox/{subject}", 3: url, 4: subject, 5: when, 6: "spy", 8: "the indexed text"}]
        if attachment:
            rows.append({1: store, 2: f"/box/Inbox/{subject} : {attachment}", 3: f"{url}/at=1:{attachment}",
                         7: (4096).to_bytes(8, "little")})
        for row in rows:
            con.executemany("INSERT INTO SystemIndex_1_PropertyStore VALUES (?, ?, ?)", [(work, k, v) for k, v in row.items()])
            work += 1
    con.execute("INSERT INTO SystemIndex_1_PropertyStore VALUES (?, 1, ?)", (work, store))
    con.execute("INSERT INTO SystemIndex_1_PropertyStore VALUES (?, 9, 'Contact')", (work,))
    con.commit()
    con.close()
    return path.read_bytes()


KEPT = {"folder": "/Inbox", "subject": "kept", "submitted": SENT, "identifier": 1}


def test_windows_11s_index_gives_its_messages_too(monkeypatch, tmp_path):
    """mail looked at Windows.edb alone, so on Windows 11, whose index is Windows.db, it gave no index-only rows and said
    nothing (2026-12-23). Outlook's items there are store mapi16."""
    data = _windows_db(tmp_path / "w.db", items=[("kept", SENT, None), ("gone", SENT, "plan.zip")])
    rows, result = _run(monkeypatch, tmp_path, {winsearch.DEFAULT_SQLITE: data}, [KEPT])
    assert [(r["subject"], r["store"]) for r in rows] == [("kept", "/a.pst"), ("gone", winsearch.DEFAULT_SQLITE)]
    assert rows[1]["attachments"] == "plan.zip (4096 bytes)" and rows[1]["body_preview"] == "the indexed text"
    assert result.summary["indexed_only"] == 1 and result.summary["search_index"] == winsearch.DEFAULT_SQLITE
    assert result.summary["indexed_other"] == {"Contact": 1}
    assert f"Windows Search's index looked at: {winsearch.DEFAULT_SQLITE}, 4 item(s), 2 of them Outlook messages" \
        in result.notes


def test_a_recovered_message_is_filled_from_windows_db(monkeypatch, tmp_path):
    data = _windows_db(tmp_path / "w.db", items=[("RE: Good job, buddy.", SENT, "plan.zip")])
    row = {"kind": "file", "deleted": 0, "path": winsearch.DEFAULT_SQLITE, "size": len(data)}
    index = types.SimpleNamespace(db=types.SimpleNamespace(execute=lambda *_: []), lookup_all=lambda path, case_insensitive=True: [row] if path == row["path"] else [])
    monkeypatch.setattr(files, "open_entry", lambda volume, entry: (io.BytesIO(data), None, None))
    (m,) = carved = _carved()
    ops._cross_reference_search_index(types.SimpleNamespace(index=index, case_insensitive=True, volume=None), carved, {},
                                      lambda message: None)
    assert m["filled_from_index"] == ["attachments", "body_preview"]
    assert m["attachments"] == [{"name": "plan.zip", "size": 4096}] and winsearch.DEFAULT_SQLITE in m["note"]


def test_both_indexes_are_looked_at_and_each_row_names_its_own(monkeypatch, tmp_path):
    """An upgrade from Windows 10 can leave Windows.edb beside Windows.db."""
    monkeypatch.setattr(winsearch, "read", lambda fh, notes, with_text=True: notes.append("not shut down cleanly") or iter(
        [_item(doc_id=1, store="mapi16", url="mapi16://a", path="/box/Inbox/old", subject="old", sent=SENT)]))
    data = _windows_db(tmp_path / "w.db", items=[("new", SENT, None)])
    rows, result = _run(monkeypatch, tmp_path, {winsearch.DEFAULT: bytes(16), winsearch.DEFAULT_SQLITE: data}, [KEPT])
    assert [(r["subject"], r["store"]) for r in rows[1:]] == [("old", winsearch.DEFAULT), ("new", winsearch.DEFAULT_SQLITE)]
    assert f"Windows Search's index {winsearch.DEFAULT}: not shut down cleanly" in result.notes


def test_the_notes_say_where_no_index_was_compared(monkeypatch, tmp_path):
    rows, result = _run(monkeypatch, tmp_path, {}, [KEPT])
    assert any(n.startswith("Windows Search's index: none found") for n in result.notes) and len(rows) == 1
    assert "indexed_only" not in result.summary and result.summary["search_index"] is None
    # one that cannot be read: not "no message only the index holds"
    broken = {winsearch.DEFAULT_SQLITE: winsearch.SQLITE_MAGIC + b"?" * 100}
    rows, result = _run(monkeypatch, tmp_path, broken, [KEPT])
    assert "indexed_only" not in result.summary and result.summary["search_index"] is None
    assert any(n.startswith(f"Windows Search's index {winsearch.DEFAULT_SQLITE}: not read: ") for n in result.notes)
    # and no Outlook message to compare: the index is there, and was not looked at
    rows, result = _run(monkeypatch, tmp_path, broken, [])
    assert any(n.startswith("Windows Search's index not looked at, as no Outlook message is listed") and
               winsearch.DEFAULT_SQLITE in n for n in result.notes)
