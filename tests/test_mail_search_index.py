"""A message recovered from an OST's unused space, cross-referenced with Windows Search's index (ops.run_mail; the
cdexp MCP server's round 24). On the Data Leakage PC, "RE: Good job, buddy." lost its subnode block, so the OST no
longer says it went to spy.conspirator@nist.gov with space_and_earth.mp4; Windows.edb's item 393 does, sent at the
same 19:19:22.086 UTC."""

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
    index = types.SimpleNamespace(lookup_all=lambda path, case_insensitive=True: [row] if present else [])
    monkeypatch.setattr(files, "open_entry", lambda volume, entry: (None, None, None))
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
    session = types.SimpleNamespace(index=types.SimpleNamespace(lookup_all=broken), case_insensitive=True, volume=None)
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
    assert row["store"] == indexed["path"] and row["note"].startswith("only in Windows Search's index")
    assert row["filled_from_index"] == "every field (only in the index)"
    assert row["subject"] == only["subject"] and row["submitted"] == ops._ns_text(SENT + 79 * SEC)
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
