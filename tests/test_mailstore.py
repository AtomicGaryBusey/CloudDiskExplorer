"""Outlook mail stores (cdexp/mailstore.py; `cdexp mail`). libpff runs in a separate process. No PST or OST is in
the fixtures (none could be made here), so the mapping is tested on objects shaped as pypff's, and the real path
was checked on CFReDS's Data Leakage PC (docs/research-log.md)."""

import json
import types

import pytest

from cdexp import mailstore, ops
from test_gui import env, server  # noqa: F401 (fixtures)

FT = 130716123838556228                  # 2015-03-23T19:26:23.855Z


class Entry:
    def __init__(self, kind, text=None, number=None):
        self.entry_type, self.data_as_string, self.data_as_integer = kind, text, number


class Record:
    def __init__(self, entries):
        self.entries = entries
        self.number_of_entries = len(entries)

    def get_entry(self, i):
        return self.entries[i]


class _Attachment:
    """pypff's attachment: its name, size, and its bytes by seek_offset and read_buffer."""

    def __init__(self, name, size):
        self.name, self.size, self.data, self.at = name, size, bytes(range(256)) * (size // 256 + 1), 0
        self.data = self.data[:size]

    def seek_offset(self, offset):
        self.at = offset

    def read_buffer(self, length):
        chunk = self.data[self.at:self.at + length]
        self.at += len(chunk)
        return chunk


class Message:
    def __init__(self, subject, sender, headers=None, recipients=(), attachments=()):
        self.subject, self.sender_name, self.transport_headers = subject, sender, headers
        table = [Record([Entry(mailstore.PR_DISPLAY_NAME, name), Entry(mailstore.PR_SMTP_ADDRESS, address),
                         Entry(mailstore.PR_RECIPIENT_TYPE, number=kind)]) for name, address, kind in recipients]
        self.recipients = types.SimpleNamespace(number_of_record_sets=len(table), get_record_set=table.__getitem__)
        self.number_of_attachments = len(attachments)
        self._attachments = [_Attachment(n, s) for n, s in attachments]
        self.plain_text_body = "Hello,\n  the plan   is on.\n" * 20
        self.conversation_topic, self.identifier = subject, 42

    def get_attachment(self, i):
        return self._attachments[i]

    def get_delivery_time_as_integer(self):
        return FT

    def get_client_submit_time_as_integer(self):
        return 0                                     # never: None, not 1601

    get_creation_time_as_integer = get_modification_time_as_integer = get_delivery_time_as_integer


class Folder:
    def __init__(self, name, messages=(), folders=()):
        self.name, self.messages, self.folders = name, list(messages), list(folders)
        self.number_of_sub_messages, self.number_of_sub_folders = len(self.messages), len(self.folders)

    def get_sub_message(self, i):
        return self.messages[i]

    def get_sub_folder(self, i):
        return self.folders[i]


def test_messages_folders_and_orphans():
    headers = "From: spy <spy.conspirator@nist.gov>\nTo: iaman <iaman.informant@nist.gov>\n" \
              "Date: Mon, 23 Mar 2015 19:26:23 +0000\n\n"
    inbox = Folder("Inbox", [Message("Important request", "spy", headers,
                                     [("iaman", "iaman.informant@nist.gov", 1)], [("plan.xlsx", 9000)])])
    root = Folder(None, folders=[Folder("Root - Mailbox", folders=[Folder("IPM_SUBTREE", folders=[inbox])])])
    orphan = Message("deleted draft", "iaman")
    store = types.SimpleNamespace(get_root_folder=lambda: root, number_of_orphan_items=2,
                                  get_orphan_item=[orphan, types.SimpleNamespace(subject=None,
                                                                                  sender_name=None)].__getitem__)
    rows = []
    mailstore._walk(store, rows.append)
    (folders,) = [r for r in rows if "folders" in r]          # node IDs, for a recovered message's folder
    assert folders == {"folders": {}}                          # these fake folders have no identifier
    message, deleted = [r for r in rows if "folders" not in r]
    assert message["folder"] == "/Root - Mailbox/IPM_SUBTREE/Inbox" and not message["orphan"]
    assert message["header_from"] == "spy <spy.conspirator@nist.gov>" and message["header_date_utc"] == \
        "2015-03-23T19:26:23Z"
    assert message["recipients"] == [{"name": "iaman", "address": "iaman.informant@nist.gov", "type": "to"}]
    assert message["delivered"] == (FT - mailstore.FILETIME_EPOCH) * 100 and message["submitted"] is None
    # each attachment hashed (the MCP server's round r1110, carried over: tie a saved file to the mail by hash)
    plan = (bytes(range(256)) * 36)[:9000]
    assert message["attachments"] == [{"name": "plan.xlsx", "size": 9000,
                                       "sha256": __import__("hashlib").sha256(plan).hexdigest()}]
    assert message["body_preview"].startswith("Hello, the plan is on.") and len(message["body_preview"]) <= 301
    assert message["body_format"] == "plain" and message["body"] is None
    assert deleted["orphan"] and deleted["folder"] == "(orphan item)"          # the non-message orphan is skipped
    json.dumps(rows)


def test_the_worker_refuses_what_is_not_a_store_and_is_bounded_in_time():
    pytest.importorskip("pypff")
    with pytest.raises(mailstore.MailstoreError, match="not a PST/OST/PAB"):
        mailstore.read(b"\x00" * 4096)
    with pytest.raises(mailstore.MailstoreError, match="took more than"):
        mailstore.read(b"!BDN" + b"\x00" * 4096, timeout=0.001)


def test_the_command_lists_each_message(monkeypatch):
    row = {"path": "/Users/informant/AppData/Local/Microsoft/Outlook/a.ost", "deleted": 0}
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: ({(row["path"], 0): row}, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: b"store bytes")
    message = {"folder": "/Inbox", "orphan": False, "subject": "Hi", "sender": "spy", "header_from": "spy <s@x>",
               "recipients": [{"name": "iaman", "address": "i@x", "type": "to"}], "delivered": 10 ** 18,
               "attachments": [{"name": "a.zip", "size": 3}], "body_length": 5, "body_preview": "hello"}
    monkeypatch.setattr(mailstore, "read", lambda data, bodies=False: ({}, [message], ["a note"]))
    no_msf = types.SimpleNamespace(db=types.SimpleNamespace(execute=lambda query, *params: []))      # no mbox beside it
    result = ops.run_mail(types.SimpleNamespace(index=no_msf, case_insensitive=True), types.SimpleNamespace(path=None),
                          lambda m: None)
    rows = list(result.rows)
    assert rows[0]["user"] == "informant" and rows[0]["recipients"] == "iaman <i@x> (to)"
    assert rows[0]["attachments"] == "a.zip (3 bytes)" and rows[0]["delivered"].startswith("2001-09-09")
    assert result.summary["messages"] == 1 and any("a note" in n for n in result.notes)



def test_the_workers_output_is_bounded(monkeypatch):
    pytest.importorskip("pypff")
    monkeypatch.setattr(mailstore, "MAX_OUTPUT", 1)          # less than any line the worker writes
    store, messages, notes = mailstore.read(b"\x00" * 4096)
    assert store == {} and messages == [] and any("passed" in n for n in notes)


def test_html_and_rtf_bodies_become_text():
    page = (b'<html><head><meta charset="windows-1252"><style>p.Mso{color:red}</style></head><body>'
            b'<p class=MsoNormal>I confirmed it.<o:p></o:p></p><p>&nbsp;</p><p>But, I need a more&nbsp;data.</p>'
            b'<p>It\x92s done.</p></body></html>')
    assert mailstore.html_text(page) == "I confirmed it.\n\nBut, I need a more data.\n\nIt’s done."
    rtf = (rb"{\rtf1\ansi\deff0{\fonttbl{\f0 Arial;}}{\colortbl\red0\green0\blue0;}{\*\generator Riched20;}"
           rb"\uc1\plain 15:57:30 Synchronizing Mailbox '\f1 iaman\f0 '\par caf\'e9 \u8217? done\tab x \{y\}\par}")
    # (a tab, as all spacing, comes out as one space)
    assert mailstore.rtf_text(rtf) == "15:57:30 Synchronizing Mailbox 'iaman'\ncafé ’ done x {y}"


def test_the_body_comes_from_the_first_form_the_message_has():
    plain = types.SimpleNamespace(plain_text_body=b"Hi  there\r\n", html_body=b"<p>not this</p>")
    html = types.SimpleNamespace(plain_text_body=None, html_body=b"<p>Last request</p>", rtf_body=b"{\\rtf1 no}")
    rtf = types.SimpleNamespace(plain_text_body=None, html_body=None, rtf_body=b"{\\rtf1 Sync log\\par}")
    assert [mailstore.body_of(m) for m in (plain, html, rtf)] == [
        ("plain", "Hi there"), ("html", "Last request"), ("rtf", "Sync log")]
    message = Message("Last request", "spy")
    message.plain_text_body, message.html_body = None, b"<p>This is the last request.</p>"
    short, whole = mailstore._message(message, "/Inbox"), mailstore._message(message, "/Inbox", bodies=True)
    assert (short["body_format"], short["body_length"], short["body"]) == ("html", 25, None)
    assert whole["body"] == "This is the last request."


@pytest.mark.parametrize("raw", [b"{" * 100_000 + b"x", b"}" * 1000 + b"text", b"{\\rtf1 \\u99999999999? \\'zz \\uc9 a}",
                                 b"\\" * 5000, bytes(range(256)) * 50])
def test_hostile_rtf_does_not_raise(raw):
    assert isinstance(mailstore.rtf_text(raw), str)
    assert isinstance(mailstore.html_text(raw), str)


def test_html_with_a_tag_that_is_not_closed_loses_no_text():
    """A page may leave out </head>, and a browser shows its body: until 2026-12-31 such a message was given as empty."""
    for page in "<html><head><title>x</title><body>TEXT</body></html>", "<head><p>TEXT", "<xml><xml>a</xml>TEXT", "<head><style>p{}</style><p>TEXT</p></head>":
        assert mailstore.html_text(page) == "TEXT"
    for page in "<title>x<body>TEXT", "<style>p{}<body>TEXT", "<script>a()<body>TEXT", "<xml>a<p>TEXT":
        assert "TEXT" in mailstore.html_text(page)
    assert mailstore.html_text("<title>a</title><style>b</style><script>c</script><xml>d<p>e</p>g</xml>f") == "f"


DN_SPY = "/o=ExchangeLabs/ou=Exchange Administrative Group (FYDIBOHF23SPDLT)/cn=Recipients/cn=16deb8-spy"
DN_ME = "/o=ExchangeLabs/ou=Exchange Administrative Group (FYDIBOHF23SPDLT)/cn=Recipients/cn=25fb3f-iaman"


def _exchange_message(subject, sender, sender_dn, recipient, recipient_dn, recipient_smtp, sender_smtp=None):
    """A message as Outlook keeps it in an Exchange OST: recipient rows with the Exchange DN before the SMTP address,
    and the sender's own properties (a sent message has its sender's DN only, and no transport headers)."""
    m = Message(subject, sender)
    row = Record([Entry(mailstore.PR_DISPLAY_NAME, recipient), Entry(mailstore.PR_ADDRTYPE, "EX"),
                  Entry(mailstore.PR_EMAIL_ADDRESS, recipient_dn)]
                 + ([Entry(mailstore.PR_SMTP_ADDRESS, recipient_smtp)] if recipient_smtp else [])
                 + [Entry(mailstore.PR_RECIPIENT_TYPE, number=1)])
    m.recipients = types.SimpleNamespace(number_of_record_sets=1, get_record_set=[row].__getitem__)
    own = Record([Entry(mailstore.PR_SENDER_ADDRTYPE, "EX"), Entry(mailstore.PR_SENDER_EMAIL_ADDRESS, sender_dn),
                  Entry(mailstore.PR_DISPLAY_TO, recipient)]
                 + ([Entry(mailstore.PR_SENDER_SMTP_ADDRESS, sender_smtp)] if sender_smtp else []))
    m.number_of_record_sets, m.get_record_set = 1, [own].__getitem__
    return m


def test_exchange_addresses_become_smtp_and_sent_mail_gets_from_and_to(monkeypatch):
    """The cdexp MCP server's round 17: sent and deleted messages had no From or To (no transport headers), and
    recipients showed as Exchange DNs. The SMTP address is preferred, and a sent message's sender DN is put as the
    SMTP address another message in the store pairs with it."""
    received = _exchange_message("Hello", "spy", DN_SPY.upper(), "iaman", DN_ME, "iaman.informant@nist.gov",
                                 sender_smtp="spy.conspirator@nist.gov")
    sent = _exchange_message("RE: Hello", "iaman", DN_ME, "spy", DN_SPY, "spy.conspirator@nist.gov")
    rows = [mailstore._message(received, "/Inbox"), mailstore._message(sent, "/Sent Items")]
    assert rows[0]["recipients"] == [{"name": "iaman", "address": "iaman.informant@nist.gov", "type": "to",
                                      "exchange_dn": DN_ME}]
    assert rows[1]["sender_address"] == DN_ME and rows[1]["display_to"] == "spy"
    notes = []
    mailstore.resolve_exchange(rows, notes)
    assert rows[1]["sender_address"] == "iaman.informant@nist.gov" and rows[1]["sender_resolved"]
    assert rows[0]["sender_address"] == "spy.conspirator@nist.gov" and "1 Exchange address(es)" in notes[0]

    row = {"path": "/Users/informant/AppData/Local/Microsoft/Outlook/a.ost", "deleted": 0}
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: ({(row["path"], 0): row}, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: b"store bytes")
    log = dict(rows[1], recipients=[], display_to="spy", sender="Sync", sender_address=None)
    monkeypatch.setattr(mailstore, "read", lambda data, bodies=False: ({}, [rows[1], log], []))
    no_msf = types.SimpleNamespace(db=types.SimpleNamespace(execute=lambda query, *params: []))
    result = ops.run_mail(types.SimpleNamespace(index=no_msf, case_insensitive=True), types.SimpleNamespace(path=None),
                          lambda m: None)
    found = list(result.rows)
    assert (found[0]["from"], found[0]["to"]) == ("iaman <iaman.informant@nist.gov>", "spy <spy.conspirator@nist.gov>")
    assert (found[1]["from"], found[1]["to"]) == ("Sync", "spy")       # a name only; Outlook's To line with no rows


def test_a_preview_is_cut_at_a_word_and_says_it_goes_on():
    """A preview cut mid-word ("planning a hei") left agents unsure what the message said, so they left it out of
    their reports (the cdexp MCP session's evals): it is cut at a word now, and "…" says the body goes on."""
    from cdexp import mailstore

    body = "We are planning a heist at the museum on Friday night, bring the van. " * 10
    shown = mailstore.preview(body)
    assert shown.endswith("…") and len(shown) <= mailstore.PREVIEW + 1
    assert body.startswith(shown[:-1]) and body[len(shown) - 1] == " "          # a whole word before the cut
    assert mailstore.preview("Short note.\r\n\r\nThanks") == "Short note. Thanks"   # whole: no mark
    assert mailstore.preview("") is None and mailstore.preview(None) is None
    assert mailstore.preview("x" * 400).endswith("…")                          # one long word: cut inside it


def test_an_outlook_store_with_no_libpff_is_evidence_not_read_said_first(monkeypatch):
    """A pip install without the [mail] extra: the MCP server's eval runs over the Data Leakage PC's .ost ended `done`
    with 0 rows, the only sign one note among many. The job now counts the stores not read, names the missing reader,
    and leads its notes with it."""
    import sys
    import time as _time

    from cdexp.gui.analysis import Analyses
    from cdexp.gui.jobs import JobManager
    from cdexp.gui.state import Library

    monkeypatch.setitem(sys.modules, "pypff", None)          # import pypff raises ImportError
    row = {"path": "/Users/informant/AppData/Local/Microsoft/Outlook/a.ost", "deleted": 0}
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: ({(row["path"], 0): row}, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: b"!BDN" + b"\x00" * 600)
    no_msf = types.SimpleNamespace(db=types.SimpleNamespace(execute=lambda query, *params: []), unreadable=dict,
                                   unread_unnamed=lambda: 0)

    class App:
        jobs = JobManager()
        library = Library()

    def build(job, log):
        return ops.run_mail(types.SimpleNamespace(index=no_msf, case_insensitive=True),
                            types.SimpleNamespace(path=None), log)

    analyses = Analyses(App())
    job = App.jobs.jobs[analyses._run("Mail", "mail", "d", "0", build)["job"]["id"]]
    for _ in range(300):
        if job.status != "running":
            break
        _time.sleep(0.01)
    assert job.status == "done" and job.meta["missing_readers"] == ["libpff-python"]
    result = analyses.results[job.id].result
    assert result.summary["stores_not_read"] == 1 and result.summary["messages"] == 0
    assert result.summary["missing_readers"] == ["libpff-python"]
    assert result.notes[1].startswith("1 of 1 mail store(s) not read") and "libpff-python is not installed" in \
        result.notes[1]
    assert result.summary["no_rows"] == "not read" and result.notes[0].startswith("0 rows: mail stores: 1 found, not all")
    assert job.message.startswith("0 row(s). mail stores: 1 found, not all of it read") and \
        "libpff-python is not installed" in job.message


def test_a_store_that_reads_counts_none_not_read(monkeypatch):
    row = {"path": "/Users/u/a.pst", "deleted": 0}
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: ({(row["path"], 0): row}, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: b"store bytes")
    monkeypatch.setattr(mailstore, "read", lambda data, bodies=False: ({}, [], []))
    no_msf = types.SimpleNamespace(db=types.SimpleNamespace(execute=lambda query, *params: []), unreadable=dict,
                                   unread_unnamed=lambda: 0)
    result = ops.run_mail(types.SimpleNamespace(index=no_msf, case_insensitive=True), types.SimpleNamespace(path=None),
                          lambda m: None)
    list(result.rows)
    assert result.summary["stores_not_read"] == 0 and "missing_readers" not in result.summary
    assert result.notes[0] == "0 rows: mail stores: 1 read, and no record in them" and result.summary["no_rows"] == "empty"


def test_the_server_says_which_optional_readers_are_missing(server, monkeypatch):  # noqa: F811
    from cdexp import optional

    real = optional._installed
    monkeypatch.setattr(optional, "_installed", lambda module: module != "pypff" and real(module))
    readers = {r["module"]: r for r in server.json("GET", "/api/info")["optional_readers"]}
    assert set(readers) == {m for m, *_ in optional.READERS}
    assert readers["pypff"]["installed"] is False and readers["pypff"]["extra"] == "mail"
    assert "not read" in readers["pypff"]["without"]
    assert "optional-readers" in server.json("GET", "/api/info")["features"]


def test_the_stores_own_account_empty_stores_and_mail_not_read(monkeypatch):
    """The cdexp MCP server's eval runs of 2026-11-04: which messages the store's own account sent; stores that hold
    nothing; and other programs' mail on the volume, which mail does not read."""
    import fnmatch

    stores = {"/Users/informant/AppData/Local/Microsoft/Outlook/iaman.informant@nist.gov.ost": [
        {"folder": "/Root/Sent Items", "subject": "a", "sender_address": "iaman.informant@nist.gov"},
        {"folder": "/Root/Sent Items", "subject": "b", "header_from": "Iaman <IAMAN.INFORMANT@nist.gov>"},
        {"folder": "/Root/Sent Items", "subject": "c", "sender_address": "spy@example.com"},
        {"folder": "/Root/Inbox", "subject": "d", "header_from": "spy <spy@example.com>"},
        {"folder": "/Root/Inbox", "subject": "e"}],                                # no sender: not known
        "/Users/informant/AppData/Local/Microsoft/Outlook/archive.pst": [],
        "/Users/other/mail/x.pst": [{"folder": "/Root/Inbox", "subject": "f", "sender_address": "a@b.c"}]}
    found = {(p, 0): {"path": p, "deleted": 0} for p in stores}
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: (found, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: row["path"].encode())
    monkeypatch.setattr(mailstore, "read", lambda data, bodies=False: ({}, [dict(m) for m in stores[data.decode()]],
                                                                       []))
    files = ["/Users/u/AppData/Local/Lotus/Notes/Data/1.nsf",
             "/Users/u/AppData/Local/Lotus/Notes/Data/2.nsf", "/Users/u/Eudora/In.mbx"]

    def execute(query, *params):
        patterns = params[0] if params else ()
        return [{"path": f, "deleted": f == gone, "size": 9} for f in files if any(fnmatch.fnmatch(f.lower(), p.replace("%", "*")) for p in patterns)]
    gone = next(f for f in files if f.lower().endswith(".nsf"))
    index = types.SimpleNamespace(db=types.SimpleNamespace(execute=execute))
    result = ops.run_mail(types.SimpleNamespace(index=index, case_insensitive=True), types.SimpleNamespace(path=None),
                          lambda m: None)
    rows = {r["subject"]: r for r in result.rows}
    assert [rows[s]["from_owner"] for s in "abcde"] == [True, True, False, False, None]
    assert rows["f"]["from_owner"] is None                       # no Sent folder, no address in the name
    text = " ".join(result.notes)
    assert "iaman.informant@nist.gov, from sent 2 of the 3 messages" in text
    assert result.summary["empty_stores"] == 1 and "hold no message: /Users/informant/AppData/Local/Microsoft/" \
        "Outlook/archive.pst" in text
    assert result.summary["clients_not_read"] == {"Lotus Notes databases (.nsf)": 2,
                                                  ".mbx files that do not begin as an mbox (Outlook Express 4 kept its mail in such)": 1}
    assert "not read: Lotus Notes databases (.nsf), 2 file(s) (1 deleted), in /Users/u/AppData/Local/" \
        "Lotus/Notes/Data: mail does not parse them" in text


def test_an_ost_named_after_an_address_gives_the_owner_without_a_sent_folder():
    assert ops._store_owner([{"folder": "/Inbox", "sender_address": "x@y.z"}], "/a/Me@Example.com.ost") == (
        "me@example.com", "the store's file name (Outlook names a store after its account's address)")
    assert ops._store_owner([{"folder": "/Inbox"}], "/a/Me@Example.com.mbox") == (None, None)
    split = [{"folder": "/Sent", "sender_address": f"{n}@x.y"} for n in "abc"]           # no address sent half
    assert ops._store_owner(split, "/a/b.pst") == (None, None)


def test_forte_agent_is_named_as_not_read(tmp_path, monkeypatch):
    """The cdexp MCP server's eval round r1104: Forté Agent, the CFReDS Hacking Case laptop's newsreader, left
    AGENT.INI, GROUPS.DAT and numbered .DAT/.IDX files in /Program Files/Agent/Data (15 .DAT files there, seen on the
    image on 2026-11-04), and clients_not_read said nothing. An AGENT.INI with no GROUPS.DAT beside it is another
    program's."""
    from cdexp.index import Index

    folder = "/Program Files/Agent/Data"
    rows = [("/", None, "", "dir", 0, 5, 0), ("/Program Files", "/", "Program Files", "dir", 0, 6, 0),
            ("/Program Files/Agent", "/Program Files", "Agent", "dir", 0, 7, 0),
            (folder, "/Program Files/Agent", "Data", "dir", 0, 8, 0), ("/Other", "/", "Other", "dir", 0, 9, 0),
            ("/Other/agent.ini", "/Other", "agent.ini", "file", 10, 10, 0)]
    for n, name in enumerate(["AGENT.INI", "GROUPS.DAT", "GROUPS.IDX", "00000152.DAT", "00000152.IDX"]):
        rows.append((f"{folder}/{name}", folder, name, "file", 100, 20 + n, 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: ({}, []))
    result = ops.run_mail(types.SimpleNamespace(index=ix, case_insensitive=True), types.SimpleNamespace(path=None),
                          lambda m: None)
    list(result.rows)
    what = "Forté Agent (news and mail: AGENT.INI, GROUPS.DAT and numbered .DAT and .IDX files)"
    assert result.summary["clients_not_read"] == {what: 2}
    assert any(n == f"not read here: {what}, 2 .DAT file(s), in {folder}: its news (account, subscribed groups, "
                    f"articles) is read by forte-agent" for n in result.notes)


def test_attachments_recorded_and_not_opened_are_said():
    """The adversarial review of 2026-11-12: a message recording two attachments that could not be opened was said
    to have "no attachment in this copy", because its text spoke of one. And an empty attachment got the hash of
    nothing."""
    message = Message("Contract", "spy", attachments=(("a.doc", 10), ("b.doc", 10)))
    message.plain_text_body = "The contract is attached."
    message.get_attachment = lambda i: 1 / 0
    row = mailstore._message(message, "Inbox")
    assert row["attachments"] == [] and row["note"].startswith("2 of the 2 attachment(s) the message records could")
    empty = mailstore._message(Message("x", "spy", attachments=(("link", 0),)), "Inbox")
    assert empty["attachments"] == [{"name": "link", "size": 0, "sha256": None}]


def test_the_attachment_note_takes_here_are_those_documents():
    """The MCP server's round r1112: a sent message with no attachment that says "Here are those documents..." had
    no note."""
    from cdexp.mailstore import attachment_note

    for text in ("Here are those documents you asked for", "here is the file", "Here are 3 copies", "see attached"):
        assert attachment_note(text, 0), text
    for text in ("Here is my answer to you", "The report is late. Here we are again", "Here you go"):
        assert attachment_note(text, 0) is None, text
    assert attachment_note("Here are those documents", 2) is None


def test_outlook_express_messages_from_the_users_own_accounts(tmp_path, monkeypatch):
    """The MCP server's round r1212 (the Hacking Case laptop): from_owner was null on every Outlook Express store,
    whose news posts are in no Sent folder. Now the accounts the user set up, mail and news, in their NTUSER.DAT's
    Internet Account Manager, say which messages are the user's own."""
    import sys

    sys.path.insert(0, str(__import__("pathlib").Path(__file__).parent))
    import hivewriter as hw

    from cdexp import dbx, files as cdfiles
    from cdexp.index import Index

    root = hw.Key("NTUSER")
    accounts = root.key("Software").key("Microsoft").key("Internet Account Manager").key("Accounts")
    accounts.key("00000001").value("Account Name", hw.REG_SZ, "news.example.net").value(
        "NNTP Email Address", hw.REG_SZ, "WhoKnowsMe@example.net")
    accounts.key("00000002").value("SMTP Email Address", hw.REG_SZ, "evil@example.org")
    accounts.key("00000003").value("Account Name", hw.REG_SZ, "Active Directory")     # no address: not one
    hive = hw.hive(root)
    user = "/Documents and Settings/Mr. Evil"
    oe = f"{user}/Local Settings/Application Data/Identities/{{X}}/Microsoft/Outlook Express"
    stores = {f"{oe}/alt.2600.dbx": [
        {"folder": "alt.2600", "subject": "mine", "header_from": "Mr. Evil <whoknowsme@example.net>",
         "newsgroups": "alt.2600"},
        {"folder": "alt.2600", "subject": "sent mail", "header_from": "<EVIL@example.org>"},
        {"folder": "alt.2600", "subject": "theirs", "header_from": "Mad <madgal@example.com>"},
        {"folder": "alt.2600", "subject": "no address", "header_from": "Tony"}],
        "/Documents and Settings/Nobody/Local Settings/Inbox.dbx": [
            {"folder": "Inbox", "subject": "elsewhere", "header_from": "<whoknowsme@example.net>"}]}
    rows = [("/", None, "", "dir", 0, 5, 0), ("/Documents and Settings", "/", "Documents and Settings", "dir", 0, 6, 0),
            (user, "/Documents and Settings", "Mr. Evil", "dir", 0, 7, 0),
            (f"{user}/NTUSER.DAT", user, "NTUSER.DAT", "file", len(hive), 8, 0)]
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(cdfiles, "stream", lambda volume, disk, row, **_: iter([hive]))
    found = {(p, 0): {"path": p, "deleted": 0} for p in stores}
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: (found, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: dbx.MAGIC + row["path"].encode())
    monkeypatch.setattr(dbx, "read", lambda data, name, bodies=False: (
        [dict(m) for m in stores[data[len(dbx.MAGIC):].decode()]], []))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    result = ops.run_mail(session, types.SimpleNamespace(path=None), lambda m: None)
    by = {r["subject"]: r["from_owner"] for r in result.rows}
    assert by == {"mine": True, "sent mail": True, "theirs": False, "no address": None, "elsewhere": None}
    (said,) = [n for n in result.notes if n.startswith("from_owner:")]
    # the headline first: how many the owner sent, of those it could be told for (the MCP server's round r1220)
    assert result.summary["sent_by_owner"] == 2
    assert result.notes[0] == ("sent by the stores' own account: 2 of 4 message(s) in stores whose account is known (1 "
                               "from others, 1 with no sender to tell; 1 more in stores whose account is not; "
                               "from_owner, inferred per store)")
    assert "evil@example.org, whoknowsme@example.net, from Outlook Express's accounts in /Documents and Settings/" \
           "Mr. Evil/NTUSER.DAT (Internet Account Manager)" in said


def test_a_messages_own_note_does_not_make_it_a_note(monkeypatch):
    """Found 2026-12-13 on a real PST: every message libpff read has a "note" (null, or why its attachments are not all
    there), and the reader took each for a note of the worker's own: since f7d61f42 (2026-11-11) mail listed no live
    PST or OST message. A row is a note only when it holds a note and nothing else."""
    import io
    import json as _json
    import subprocess

    lines = [{"store": {"encryption": "1"}}, {"folders": {"290": "/"}},
             {"folder": "/Inbox", "subject": "kept", "note": None},
             {"folder": "/Inbox", "subject": "with a note", "note": "1 of the 2 attachment(s) could not be opened"},
             {"note": "more than 100000 messages: the rest are not listed"}]

    class Worker:
        def __init__(self, *a, **k):
            self.stdin, self.stdout = io.BytesIO(), io.BytesIO(b"".join(_json.dumps(x).encode() + b"\n" for x in lines))
            self.returncode = 0

        def wait(self):
            return 0

        def kill(self):
            pass
    monkeypatch.setattr(subprocess, "Popen", Worker)
    store, messages, notes = mailstore.read(b"!BDN")
    assert [m["subject"] for m in messages] == ["kept", "with a note"]
    assert notes == ["more than 100000 messages: the rest are not listed"]


def test_a_date_with_no_offset_gives_no_utc_time_on_any_machine(monkeypatch):
    """The engineering review's D-413 (2026-12-15): a Date: with no offset (or -0000) parses to a time with no zone,
    and astimezone read it in the examiner's own zone and wrote that as UTC: 12:00 became 17:00Z on a New York
    machine. It names no instant, so it gets no date_utc, as mbox's reader already did; one with an offset does."""
    import time

    from cdexp import mailstore

    monkeypatch.setenv("TZ", "America/New_York")
    if hasattr(time, "tzset"):
        time.tzset()
    try:
        headers = "Date: Mon, 01 Jan 2024 12:00:00\r\nFrom: a@x\r\n\r\n"
        assert "date_utc" not in mailstore._headers(headers)
        assert "date_utc" not in mailstore._headers("Date: Mon, 01 Jan 2024 12:00:00 -0000\r\n\r\n")
        assert mailstore._headers("Date: Mon, 01 Jan 2024 12:00:00 +0200\r\n\r\n")["date_utc"] == "2024-01-01T10:00:00Z"
    finally:
        monkeypatch.delenv("TZ")
        if hasattr(time, "tzset"):
            time.tzset()


def test_a_rows_orphan_basis_says_why_and_only_for_an_orphan(monkeypatch):
    """The MCP server's round r1217 (the hacking case's Drafts): `orphan` true beside a note saying "deleted
    (X-Mozilla-Status)" read as two states. The row's orphan_basis gives the store's reason, and only when orphan."""
    row = {"path": "/Users/informant/AppData/Local/Microsoft/Outlook/a.ost", "deleted": 0}
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: ({(row["path"], 0): row}, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: b"store bytes")
    gone = {"folder": "(orphan item)", "orphan": True, "orphan_basis": "an orphan item: no folder lists it",
            "subject": "gone"}
    live = {"folder": "/Inbox", "orphan": False, "orphan_basis": "stale", "subject": "here"}
    monkeypatch.setattr(mailstore, "read", lambda data, bodies=False: ({}, [gone, live], []))
    no_msf = types.SimpleNamespace(db=types.SimpleNamespace(execute=lambda query, *params: []))
    result = ops.run_mail(types.SimpleNamespace(index=no_msf, case_insensitive=True), types.SimpleNamespace(path=None),
                          lambda m: None)
    by = {r["subject"]: r for r in result.rows}
    assert by["gone"]["orphan_basis"] == "an orphan item: no folder lists it" and by["here"]["orphan_basis"] is None
    assert ops.MAIL_COLUMNS.index("orphan_basis") == ops.MAIL_COLUMNS.index("orphan") + 1


def test_a_rows_attachments_removed_comes_from_the_store(monkeypatch):
    """The MCP server's round r1217 (a Sent copy with no attachment: stripped, or sent without?): the mail row gives
    the reader's count of attachments marked deleted or detached; None where a store does not mark them."""
    row = {"path": "/Users/informant/AppData/Local/Microsoft/Outlook/a.ost", "deleted": 0}
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: ({(row["path"], 0): row}, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: b"store bytes")
    marked = {"folder": "/Sent", "orphan": False, "subject": "marked", "attachments_removed": 0, "mime_parts": "text/plain"}
    unmarked = {"folder": "/Sent", "orphan": False, "subject": "pst"}
    monkeypatch.setattr(mailstore, "read", lambda data, bodies=False: ({}, [marked, unmarked], []))
    no_msf = types.SimpleNamespace(db=types.SimpleNamespace(execute=lambda query, *params: []))
    result = ops.run_mail(types.SimpleNamespace(index=no_msf, case_insensitive=True), types.SimpleNamespace(path=None),
                          lambda m: None)
    by = {r["subject"]: r for r in result.rows}
    assert by["marked"]["attachments_removed"] == 0 and by["pst"]["attachments_removed"] is None
    assert by["marked"]["mime_parts"] == "text/plain" and by["pst"]["mime_parts"] is None


def test_each_row_gives_its_stores_number_as_per_store_does(monkeypatch):
    """The MCP server's round r1218 (HC r1 item 1, r2 item 1): rows could be matched to summary.per_store only by the
    store's whole path. store_index is the number per_store's `index` and N#IDENTIFIER give it."""
    stores = {"/Users/a/AppData/Local/Microsoft/Outlook/a.ost": 0, "/Users/b/AppData/Local/Microsoft/Outlook/b.ost": 0}
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: (
        {(p, 0): {"path": p, "deleted": 0} for p in stores}, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: row["path"].encode())
    monkeypatch.setattr(mailstore, "read", lambda data, bodies=False: (
        {}, [{"folder": "/Inbox", "orphan": False, "subject": data.decode()}], []))
    no_msf = types.SimpleNamespace(db=types.SimpleNamespace(execute=lambda query, *params: []))
    result = ops.run_mail(types.SimpleNamespace(index=no_msf, case_insensitive=True), types.SimpleNamespace(path=None),
                          lambda m: None)
    rows = list(result.rows)
    by_path = {s["store"]: s["index"] for s in result.summary["per_store"]}
    assert [r["store_index"] for r in rows] == [1, 2] and all(r["store_index"] == by_path[r["store"]] for r in rows)
    assert ops.MAIL_COLUMNS.index("store_index") == ops.MAIL_COLUMNS.index("store") + 1


def test_stores_of_one_owner_and_basis_are_one_line_in_the_note(monkeypatch):
    """The MCP server's round r1218 (HC r3 item 4): from_owner's note gave each store its own line with the basis's
    whole path, 13 times on the Hacking Case's Outlook Express folders. Stores of one owner and basis are one line,
    by their numbers."""
    paths = [f"/Documents and Settings/Mr. Evil/Outlook/f{n}.pst" for n in range(4)]
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: (
        {(p, 0): {"path": p, "deleted": 0} for p in paths}, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: b"x")
    monkeypatch.setattr(mailstore, "read", lambda data, bodies=False: (
        {}, [{"folder": "/Inbox", "orphan": False, "subject": "s"}], []))
    monkeypatch.setattr(ops, "_store_owner", lambda items, path: ("mrevil@example.com", "a long basis " + "x" * 200))
    no_msf = types.SimpleNamespace(db=types.SimpleNamespace(execute=lambda query, *params: []))
    result = ops.run_mail(types.SimpleNamespace(index=no_msf, case_insensitive=True), types.SimpleNamespace(path=None),
                          lambda m: None)
    list(result.rows)
    (note,) = [n for n in result.notes if n.startswith("from_owner:")]
    assert note.count("a long basis") == 1 and "stores 1-4: mrevil@example.com, from a long basis" in note
