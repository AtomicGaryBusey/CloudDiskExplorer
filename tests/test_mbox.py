"""mbox files (cdexp/mbox.py; Thunderbird's folders in `cdexp mail`). Messages are made here; the real check was
usb-0716's VM (2012 NGDC, Digital Corpora): Coral's Thunderbird Inbox, Sent and Drafts (docs/research-log.md)."""

import types

import pytest

from cdexp import cli, files, mbox, ops
from cdexp.index import Index

PLAIN = (b"From - Tue Jun 19 21:39:00 2012\r\n"
         b"X-Mozilla-Status: 0001\r\n"
         b"From: Perry Patsum <perrypatsum@yahoo.com>\r\nTo: Coral <coralbluetwo@hotmail.com>\r\n"
         b"Subject: Re: ???\r\nDate: Tue, 19 Jun 2012 14:39:34 -0700\r\nMessage-ID: <1@x>\r\n\r\n"
         b"Call me.\r\n>From the office, not home.\r\n\r\n")
DRAFT = (b"From - Mon Jul  2 16:03:49 2012\r\n"
         b"X-Mozilla-Status: 0009\r\n"
         b"From: Coral <coralbluetwo@hotmail.com>\r\nTo: Perry Patsum <perrypatsum@yahoo.com>, b@x.example\r\n"
         b"Subject: Some good news\r\nDate: Mon, 02 Jul 2012 11:03:49 -0500\r\nMIME-Version: 1.0\r\n"
         b"Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n"
         b"--b1\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Perry,</p><p>I think I&nbsp;found it.</p>\r\n"
         b"--b1\r\nContent-Type: audio/mpeg; name=\"Crazydave1.mp3\"\r\nContent-Disposition: attachment; "
         b"filename=\"Crazydave1.mp3\"\r\nContent-Transfer-Encoding: base64\r\n\r\nAAECAw==\r\n--b1--\r\n")


def test_messages_their_fields_and_thunderbirds_deleted_flag():
    rows, notes = mbox.read(PLAIN + DRAFT, "pop3.live.com/Inbox", bodies=True)
    assert notes == [] and len(rows) == 2                # ">From" in a body does not start a message
    first, second = rows
    assert (first["subject"], first["sender"], first["header_date_utc"]) == ("Re: ???", "Perry Patsum",
                                                                             "2012-06-19T21:39:34Z")
    assert first["body"] == "Call me.\n>From the office, not home." and not first["orphan"]
    assert second["orphan"] and second["note"].startswith("deleted (X-Mozilla-Status 0x0008)")
    # why it is an orphan, in words matching the note (the MCP server's round r1217: a Drafts copy read as two states)
    assert second["orphan_basis"].startswith("marked deleted (X-Mozilla-Status 0x0008)")
    assert first["orphan_basis"] is None
    # no Thunderbird mark of a removed attachment: 0, said (the MCP server's round r1217, a Sent copy with none)
    assert first["attachments_removed"] == 0 and second["attachments_removed"] == 0
    assert second["body_format"] == "html" and second["body"] == "Perry,\n\nI think I found it."
    assert second["attachments"] == [{"name": "Crazydave1.mp3", "size": 4,
                                      "sha256": __import__("hashlib").sha256(b"\0\1\2\3").hexdigest()}]
    assert [(r["address"], r["type"]) for r in second["recipients"]] == [("perrypatsum@yahoo.com", "to"),
                                                                         ("b@x.example", "to")]
    assert second["offset"] == len(PLAIN) and rows[0]["body"] is not None
    assert mbox.read(PLAIN, "x")[0][0]["body"] is None   # the whole text only when asked for


def test_damaged_input_does_not_raise():
    for data in (b"From \n", b"From x\n\xff\xfe" * 1000, b"From a\nContent-Type: multipart/mixed; boundary=\n\n--\n",
                 b"From a\nX-Mozilla-Status: zz\nDate: not a date\n\nx"):
        rows, notes = mbox.read(data, "f")
        assert isinstance(rows, list)


def test_the_command_finds_thunderbirds_folders_beside_their_index(tmp_path, monkeypatch):
    base = "/Users/Coral/AppData/Roaming/Thunderbird/Profiles/7rmkl1x3.default/Mail/pop3.live.com"
    contents = {f"{base}/Inbox": PLAIN + DRAFT, f"{base}/Inbox.msf": b"// <!-- <mdb:mork", f"{base}/Trash": b"",
                f"{base}/Trash.msf": b"x", f"{base}/popstate.dat": b"From not a mailbox"}
    rows = [("/", None, "", "dir", 0, 5, 0)]
    for n, d in enumerate(base.strip("/").split("/")):
        path = "/" + "/".join(base.strip("/").split("/")[:n + 1])
        rows.append((path, path.rsplit("/", 1)[0] or "/", d, "dir", 0, 6 + n, 0))
    for path, data in contents.items():
        rows.append((path, base, path.rsplit("/", 1)[1], "file", len(data), 50 + len(rows), 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None, volume=None)
    result = ops.run_mail(session, types.SimpleNamespace(path=None), lambda m: None)
    found = list(result.rows)
    assert [(r["store"].rsplit("/", 1)[1], r["folder"], r["user"]) for r in found] == [
        ("Inbox", "pop3.live.com/Inbox", "Coral")] * 2
    assert found[1]["orphan"] and found[1]["note"].startswith("deleted") and result.summary["stores"] == 2
    # one line per store read (the MCP server's round r1205, item 9): its count, folders, deleted rows, dates
    (inbox,) = [s for s in result.summary["per_store"] if s["store"].endswith("/Inbox")]
    assert inbox["messages"] == 2 and inbox["folders"] == 1 and inbox["orphans"] == 1 and inbox["deleted"] is False
    assert set(inbox) == {"index", "store", "deleted", "messages", "folders", "orphans", "news", "first", "last",
                          "owner"}
    # The MCP server's round r1216: each store numbered, the number usable as N#IDENTIFIER; the kinds and from_owner
    # counted; the per-store notes name "store N", the paths given once
    assert result.summary["kinds"] == {"mail": 2} and sum(result.summary["from_owner"].values()) == 2
    # the folder the stores share given once, each named from it in the note; per_store keeps the whole path (the MCP
    # server's round r1217: Outlook Express's 27 stores under one long identity path, given in full each time)
    folder = result.summary["per_store_folder"]
    assert folder == "/Users/Coral/AppData/Roaming/Thunderbird/Profiles/7rmkl1x3.default/Mail/pop3.live.com"
    shown = inbox["store"][len(folder) + 1:]
    # the numbers as a field, the note short (the MCP server's list of notes it matched by their words, 2026-12-19)
    assert {"number": inbox["index"], "store": shown} in result.summary["store_numbers"]
    assert any(n.startswith(f"{len(result.summary['store_numbers'])} store(s) numbered (summary.store_numbers")
               and f"in {folder} (per_store_folder)" in n and " = " not in n for n in result.notes), result.notes
    assert inbox["store"].startswith("/")
    named = list(ops.run_mail(session, types.SimpleNamespace(path=["/Users/Coral"]), lambda m: None).rows)
    assert len(named) == 2                              # a folder named: the mbox files in it, by their .msf
    # --message: one message by its identifier, with its whole body, and no other message's text (round r1203)
    ids = [r["identifier"] for r in found]
    assert found[0]["body"] is None                     # without --bodies or --message: no body
    one = ops.run_mail(session, types.SimpleNamespace(path=None, message=[str(ids[0])]), lambda m: None)
    (row,) = list(one.rows)
    assert row["identifier"] == ids[0] and row["body"] == "Call me.\n>From the office, not home."
    assert one.summary["messages_asked"] == [str(ids[0])] and any(n.startswith("--message:") for n in one.notes)
    missing = ops.run_mail(session, types.SimpleNamespace(path=None, message=["999999"]), lambda m: None)
    assert list(missing.rows) == [] and any("not found: 999999" in n for n in missing.notes)
    # STORE#ID names one store's message alone: an mbox message's number restarts in each store (round r1214)
    keyed = f"{found[0]['store']}#{ids[0]}"
    exact = list(ops.run_mail(session, types.SimpleNamespace(path=None, message=[keyed]), lambda m: None).rows)
    assert [(r["store"], r["identifier"]) for r in exact] == [(found[0]["store"], ids[0])]
    number = next(st["index"] for st in result.summary["per_store"] if st["store"] == found[0]["store"])
    by_number = list(ops.run_mail(session, types.SimpleNamespace(path=None, message=[f"{number}#{ids[0]}"]),
                                  lambda m: None).rows)
    assert [(r["store"], r["identifier"]) for r in by_number] == [(found[0]["store"], ids[0])]
    from cdexp.gui.server import FEATURES
    assert "mail-message-store-index" in FEATURES          # the MCP server sends N#IDENTIFIER only where declared
    plain = list(ops.run_mail(session, types.SimpleNamespace(path=None, message=[str(ids[0])]), lambda m: None).rows)
    assert (found[0]["store"], ids[0]) in [(r["store"], r["identifier"]) for r in plain]   # every store's, as before
    elsewhere = ops.run_mail(session, types.SimpleNamespace(path=None, message=[f"/no/such/store#{ids[0]}"]),
                             lambda m: None)
    assert list(elsewhere.rows) == [] and any(f"not found: /no/such/store#{ids[0]}" in n for n in elsewhere.notes)



def test_mailboxes_with_no_index_of_thunderbird_are_read(tmp_path, monkeypatch):
    """They were left out with no word of it: each user's mail on Linux, and an export of Apple Mail."""
    read = {"/var/mail/ann": PLAIN, "/x/var/spool/mail/bob": PLAIN, "/Users/a/Old.mbox/mbox": PLAIN, "/a.MBOX": PLAIN, "/spool/mail/c": PLAIN}
    contents = {**read, "/var/mail/ann.lock": b"4711", "/var/mail/none": b"", "/home/ann/saved": PLAIN, "/notes.mbox": b"From: a letter",
                "/lost.mbox": None}
    rows, folders = [("/", None, "", "dir", 0, 5, 0)], set()
    for path, data in contents.items():
        parts = path.strip("/").split("/")
        for n in range(1, len(parts)):
            folder = "/" + "/".join(parts[:n])
            if folder not in folders:
                folders.add(folder)
                rows.append((folder, folder.rsplit("/", 1)[0] or "/", parts[n - 1], "dir", 0, 10 + len(rows), 0))
        rows.append((path, path.rsplit("/", 1)[0] or "/", parts[-1], "file", 9 if data is None else len(data), 50 + len(rows), 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})

    def stream(volume, disk, row):
        if contents[row["path"]] is None:
            raise OSError("a lost sector")
        yield contents[row["path"]]

    monkeypatch.setattr(files, "stream", stream)
    session = types.SimpleNamespace(index=ix, case_insensitive=False, disk=None, volume=None)
    result = ops.run_mail(session, types.SimpleNamespace(path=None), lambda m: None)
    assert {r["store"] for r in result.rows} == set(read)
    # and no other file was taken for a mailbox (a missing import made each one of these names a store that could not be read)
    assert {s["store"] for s in result.summary["per_store"]} | {"/lost.mbox"} == {*read, "/lost.mbox"} and result.summary["stores"] == 6
    assert not any(name in n for n in result.notes for name in ("ann.lock", "notes.mbox", "/var/mail/none", "saved"))
    assert any("/lost.mbox" in n and "a lost sector" in n for n in result.notes)
    result = ops.run_mail(session, types.SimpleNamespace(path=["/var"]), lambda m: None)
    assert {r["store"] for r in result.rows} == {"/var/mail/ann"}


@pytest.mark.parametrize("deleted", [0, 1])
def test_mail_that_is_not_read_is_named_with_its_number_of_files(tmp_path, deleted):
    ix = Index(tmp_path / "i")
    ix._reset()
    rows = [("/", None, "", "dir", 0, 5, 0), ("/m", "/", "m", "dir", 0, 6, 0)]
    rows += [(f"/m/{n}.nsf", "/m", f"{n}.nsf", "file", 9, 100 + n, int(n == 3)) for n in range(3 + deleted)]
    ix._insert(rows)
    ix._finish({})
    session = types.SimpleNamespace(index=ix, case_insensitive=False, disk=None, volume=None)
    result = ops.run_mail(session, types.SimpleNamespace(path=None), lambda m: None)
    assert list(result.rows) == []
    what = "Lotus Notes databases (.nsf)"
    assert result.summary["clients_not_read"] == {what: 3 + deleted}
    (note,) = [n for n in result.notes if n.startswith("not read: ")]
    assert note == f"not read: {what}, " + ("4 file(s) (1 deleted)" if deleted else "3 file(s)") + ", in /m: mail does not parse them"


def test_a_huge_message_is_parsed_only_up_to_the_cap(monkeypatch):
    """Security review: each message was copied whole before the cap applied, and recipients were not capped."""
    monkeypatch.setattr(mbox, "MAX_MESSAGE", 200)
    big = b"From - x\nSubject: big\n\n" + b"y" * 5000 + b"\n"
    rows, _ = mbox.read(big + PLAIN, "f")
    assert rows[0]["note"].startswith(f"{len(big)} bytes: only the first 200") and len(rows) == 2
    monkeypatch.setattr(mbox, "MAX_MESSAGE", 1 << 20)
    monkeypatch.setattr(mbox.mailstore, "MAX_RECIPIENTS", 5)
    crowd = b"From - x\nTo: " + ", ".join(f"r{i}@x.example" for i in range(50)).encode() + b"\n\nhi\n"
    assert len(mbox.read(crowd, "f")[0][0]["recipients"]) == 5


def test_a_news_post_names_its_groups():
    """The cdexp MCP server's round 26: a mail-or-news column. A post has a Newsgroups header; mail has none."""
    post = b"From - x\nNewsgroups: alt.2600.hackerz, alt.test\nSubject: hi\n\nbody\n"
    (row,), _ = mbox.read(post, "News/alt.2600", False)
    assert row["newsgroups"] == "alt.2600.hackerz, alt.test"
    (mail,), _ = mbox.read(PLAIN, "Inbox", False)
    assert mail["newsgroups"] is None


def test_a_message_without_its_attachments_says_why_it_may_be(tmp_path):
    """The MCP server's round r1110, carried over: a Sent copy with attachment_count 0 whose text said documents were
    attached, and nothing said why. Thunderbird marks an attachment deleted (text/x-moz-deleted) or detached
    (X-Mozilla-External-Attachment-URL) in the copy; with neither, a note says the text speaks of an attachment
    this copy does not have."""
    plain = (b"From - Mon Jul  9 14:50:00 2012\r\nFrom: a@b\r\nSubject: things\r\n\r\n"
             b"Here are the documents attached.\r\n")
    row = mbox.message(plain, "Sent", 1, 0)
    assert row["attachments"] == [] and "no attachment in this copy, though its text says 'Here are the documents'" in row["note"]
    from cdexp import mailstore
    assert mailstore.attachment_mentioned(row["note"], 0) is True       # the table's column (round r1205, item 9)
    deleted = (b"From - Mon Jul  9 14:50:00 2012\r\nFrom: a@b\r\nSubject: x\r\nX-Mozilla-Altered: "
               b"AttachmentDeleted; date=\"Mon Jul 09 15:00:00 2012\"\r\nContent-Type: multipart/mixed; "
               b"boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nSee the zip attached.\r\n--b\r\n"
               b"Content-Type: text/x-moz-deleted; name=\"Deleted: docs.zip\"\r\nContent-Disposition: attachment; "
               b"filename=\"Deleted: docs.zip\"\r\n\r\nYou deleted an attachment from this message.\r\n--b\r\n"
               b"Content-Type: application/zip; name=\"other.zip\"\r\nX-Mozilla-External-Attachment-URL: "
               b"file:///C:/Users/coral/Desktop/other.zip\r\nContent-Disposition: attachment; filename=\"other.zip\""
               b"\r\n\r\nYou deleted an attachment from this message.\r\n--b--\r\n")
    row = mbox.message(deleted, "Sent", 2, 0)
    assert [a["sha256"] for a in row["attachments"]] == [None, None]
    assert "Deleted: docs.zip deleted in Thunderbird (text/x-moz-deleted" in row["note"]
    assert "other.zip detached by Thunderbird, saved outside the message at file:///C:/Users/coral/Desktop/" \
        "other.zip" in row["note"]
    assert "no attachment in this copy" not in row["note"]
    assert row["mime_parts"] == "multipart/mixed; text/plain; text/x-moz-deleted; application/zip"
    assert row["attachments_removed"] == 2              # in a column too (the MCP server's round r1217)
    # ("Here are the documents" alone speaks of them too, since the MCP server's round r1112)
    assert mbox.message(plain.replace(b"Here are the documents attached", b"See you on Monday"), "Sent", 3, 0)[
        "note"] is None


def test_an_attachment_cut_short_or_damaged_gets_no_hash(monkeypatch):
    """The adversarial review of 2026-11-12: an attachment in a message longer than the part parsed, and one whose
    base64 has bad characters, were given a size and a SHA-256 as if whole: a hash that matches nothing and reads
    as the file's."""
    import base64

    monkeypatch.setattr(mbox, "MAX_MESSAGE", 2000)
    body = base64.encodebytes(bytes(range(256)) * 20)
    message = (b"From - Mon Jul  9 14:50:00 2012\r\nFrom: a@b\r\nSubject: big\r\nContent-Type: multipart/mixed; "
               b"boundary=\"b\"\r\n\r\n--b\r\nContent-Type: application/zip; name=\"docs.zip\"\r\n"
               b"Content-Disposition: attachment; filename=\"docs.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
               + body + b"--b--\r\n")
    row = mbox.message(message, "Inbox", 1, 0)
    assert row["attachments"] == [{"name": "docs.zip", "size": None, "sha256": None, "cut": "cut short"}]
    assert "not hashed, as the bytes here are not the whole file: docs.zip (the message is cut short)" in row["note"]
    monkeypatch.setattr(mbox, "MAX_MESSAGE", 64 << 20)
    whole = mbox.message(message, "Inbox", 1, 0)["attachments"][0]
    assert whole["size"] == 5120 and whole["sha256"]
    bad = message.replace(body, body[:400] + b"!!" + body[402:])
    row = mbox.message(bad, "Inbox", 2, 0)
    assert row["attachments"][0]["sha256"] is None and "its encoding is damaged" in row["note"]


def test_base64_without_padding_or_with_spaces_is_whole():
    """The second adversarial review of 2026-11-12: an attachment whose base64 lacks its padding, or has a space at
    each line's end, decodes to the same bytes, and lost its size and hash as "damaged"."""
    import base64
    import hashlib

    data = bytes(range(200)) + b"xy"                    # 202 bytes: its base64 ends in one =
    body = base64.encodebytes(data)
    for variant in (body.rstrip(b"=\n") + b"\n", body.replace(b"\n", b" \n")):
        message = (b"From - Mon Jul  9 14:50:00 2012\r\nFrom: a@b\r\nContent-Type: multipart/mixed; boundary=\"b\""
                   b"\r\n\r\n--b\r\nContent-Type: application/zip; name=\"d.zip\"\r\nContent-Disposition: attachment; "
                   b"filename=\"d.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + variant + b"--b--\r\n")
        (found,) = mbox.message(message, "Inbox", 1, 0)["attachments"]
        assert found == {"name": "d.zip", "size": 202, "sha256": hashlib.sha256(data).hexdigest()}


def test_the_attachment_mentioned_column():
    """The mail table's attachment_mentioned: the note's finding as a column (the MCP server's round r1205)."""
    from cdexp import mailstore, ops

    said = mailstore.attachment_note("Please find the report attached.", 0)
    assert mailstore.attachment_mentioned(said, 0) is True
    assert mailstore.attachment_mentioned(None, 0) is False and mailstore.attachment_mentioned("other note", 0) is False
    assert mailstore.attachment_mentioned(said, 2) is None and mailstore.attachment_mentioned(said, None) is None
    assert "attachment_mentioned" in ops.MAIL_COLUMNS


def test_the_api_takes_message_and_refuses_what_is_not_an_identifier():
    import pytest
    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    assert analysis.Analyses._options("mail", {"message": 7}).message == ["7"]
    assert analysis.Analyses._options("mail", {"message": ["7", "8"]}).message == ["7", "8"]
    assert analysis.Analyses._options("mail", {}).message is None
    # STORE#IDENTIFIER names its store by the full path: the MCP server's round r1215 had one refused by the 64-character
    # cap on the whole value (USB r1 #46). The identifier keeps its cap; the store gets a path's
    store = "/Users/someone/AppData/Local/Microsoft/Outlook/" + "deep/" * 20 + "archive.pst"
    assert analysis.Analyses._options("mail", {"message": f"{store}#2097188"}).message == [f"{store}#2097188"]
    for bad in (True, {"a": 1}, ["x" * 801], [None], list(range(1001)), [f"{store}#" + "1" * 801], ["#7"],
                [f"{store}#"], ["/" + "a" * 4096 + "#7"]):
        with pytest.raises(ApiError, match="message must be an identifier"):
            analysis.Analyses._options("mail", {"message": bad})


def test_a_forwarded_message_is_an_attachment_and_never_the_body():
    """The engineering review's D-414 (2026-12-15): a message/rfc822 part is multipart under compat32, so the forwarded
    .eml was no attachment and, where the outer message had only HTML, its inner text became the body; a message with
    no From gave the sender "None". Now the forwarded message is one attachment (its bytes hashed), the body is the
    outer message's, and no From is no sender."""
    import hashlib

    from cdexp import mbox

    inner = b"From: a@x\r\nSubject: inner one\r\nContent-Type: text/plain\r\n\r\ninner text\r\n"
    raw = (b"From a@x Mon Jan  1 00:00:00 2024\n"
           b"Subject: outer\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=B\n\n"
           b"--B\nContent-Type: text/html\n\n<p>outer html</p>\n"
           b"--B\nContent-Type: message/rfc822\n\n" + inner + b"\n--B--\n")
    row = mbox.message(raw, "Inbox", 1, 0, bodies=True)
    (attached,) = row["attachments"]
    assert attached["name"] == "inner one.eml" and attached["size"] and len(attached["sha256"]) == 64
    assert row["body_format"] == "html" and "outer html" in row["body"] and "inner text" not in row["body"]
    assert not row["sender"]                                  # no From: no sender, never the word "None"



def test_the_command_line_prints_the_store_numbers_from_the_summary(monkeypatch, capsys):
    """The numbers left the note for summary.store_numbers (the MCP server's list, 2026-12-19); the command line prints
    them, one a line, so a reader there still has them."""
    result = ops.Result("mail", [("store", "store")], [], {"csv": lambda rows, summary: iter(["store\n"])})
    result.summary["store_numbers"] = [{"number": 1, "store": "Inbox.dbx"}, {"number": 2, "store": "Sent.dbx"}]
    monkeypatch.setattr(ops, "run_mail", lambda session, args, log: result)
    monkeypatch.setattr(cli, "Session", lambda args: types.SimpleNamespace(close=lambda: None))
    cli.cmd_mail(types.SimpleNamespace(format="csv", output=None))
    err = capsys.readouterr().err
    assert "store 1 = Inbox.dbx" in err and "store 2 = Sent.dbx" in err


def test_the_headline_counts_news_apart_from_mail(tmp_path, monkeypatch):
    """The MCP server's round r1224: an XP case's stores held mostly news headers, and the headline's one total hid
    it. With news among them, the headline says how many are mail and how many news, as summary.kinds does."""
    base = "/Users/Coral/AppData/Roaming/Thunderbird/Profiles/7rmkl1x3.default/News/news.example"
    post = b"From - x\nNewsgroups: alt.test\nSubject: hi\n\nbody\n"
    contents = {f"{base}/alt.test": PLAIN + post + post, f"{base}/alt.test.msf": b"// <!-- <mdb:mork"}
    rows = [("/", None, "", "dir", 0, 5, 0)]
    for n, d in enumerate(base.strip("/").split("/")):
        path = "/" + "/".join(base.strip("/").split("/")[:n + 1])
        rows.append((path, path.rsplit("/", 1)[0] or "/", d, "dir", 0, 6 + n, 0))
    for path, data in contents.items():
        rows.append((path, base, path.rsplit("/", 1)[1], "file", len(data), 50 + len(rows), 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=None, volume=None)
    result = ops.run_mail(session, types.SimpleNamespace(path=None), lambda m: None)
    assert len(list(result.rows)) == 3 and result.summary["kinds"] == {"mail": 1, "news": 2}
    assert any("1 mail store(s), 3 message(s) (1 mail, 2 news);" in n for n in result.notes)


def test_a_message_with_no_room_for_an_attachment_says_none_was_likely_attached():
    """The MCP server's round r1224, a repeat: a Sent copy whose text says "Here are those documents", with none. On
    the 2012 NGDC scenario's virtual machine that message is text/plain, and Thunderbird's own index names none."""
    from cdexp import mbox

    def note(kind, body="Here are those documents I talked to you about.", mozilla=True, **more):
        head = b"From - Mon Jul 09 10:34:04 2012\n" + (b"X-Mozilla-Status: 0001\n" if mozilla else b"")
        raw = head + b"Subject: x\nMIME-Version: 1.0\nContent-Type: " + kind + b"\n\n" + body.encode()
        return mbox.message(raw, "Sent", 1, 0, **more)["note"] or ""

    plain = note(b"text/plain; charset=ISO-8859-1")
    assert "most likely none was attached when it was written, as the message is text/plain" in plain
    assert "Not certain" in plain and "global-messages-db.sqlite" in plain
    assert "global-messages-db" not in note(b"text/plain", mozilla=False)               # not Thunderbird's
    said = "Here are those documents"
    alternative = note(b"multipart/alternative; boundary=b", f"--b\nContent-Type: text/plain\n\n{said}\n--b--\n")
    assert "the message is multipart/alternative" in alternative
    # room for one, or not known: neither is called likelier
    mixed = note(b"multipart/mixed; boundary=b", f"--b\nContent-Type: text/plain\n\n{said}\n--b--\n")
    nested = note(b"multipart/alternative; boundary=o", f"--o\nContent-Type: multipart/mixed; boundary=b\n\n--b\n"
                  f"Content-Type: text/plain\n\n{said}\n--b--\n--o--\n")
    old = note(b"text/plain", f"{said}\n\nbegin 644 plan.doc\nM\n`\nend\n")
    cut = note(b"text/plain", size=mbox.MAX_MESSAGE * 2)
    for text in (mixed, nested, old, cut):
        assert "none was attached when it was written, or its parts were taken out" in text and "most likely" not in text
    assert "no attachment in this copy" not in note(b"text/plain", "See you on Monday.")


def test_a_messages_parts_are_named_and_an_alternative_one_can_hold_a_file(monkeypatch):
    """The MCP server's round r1225: whether a sent message had parts removed or never had any, for every message. And
    a real message has two files in its multipart/alternative, so that type does not rule an attachment out."""
    def mail(kind, *parts):
        body = b"".join(b"--b\r\n" + p + b"\r\n" for p in parts)
        return (b"From - Mon Jul  9 14:50:00 2012\r\nFrom: a@b\r\nContent-Type: " + kind + b"; boundary=\"b\"\r\n\r\n"
                + body + b"--b--\r\n")
    text = b"Content-Type: text/plain\r\n\r\nThe file is attached."
    blob = b"Content-Type: application/octet-stream; name=\"a.bin\"\r\n\r\nxyz"
    held = mbox.message(mail(b"multipart/alternative", text, blob), "Inbox", 1, 0)
    assert held["mime_parts"] == "multipart/alternative; text/plain; application/octet-stream" and len(held["attachments"]) == 1
    without = mbox.message(mail(b"multipart/alternative", text), "Sent", 2, 0)
    assert "likely none was attached" in without["note"] and "some programs attach files to such a message" in without["note"]
    assert "no part an attachment could have been in" not in without["note"]
    simple = mbox.message(b"From - x\r\nFrom: a@b\r\n\r\nThe file is attached.\r\n", "Sent", 3, 0)
    assert simple["mime_parts"] == "text/plain" and "no part an attachment could have been in" in simple["note"]
    many = mbox.message(mail(b"multipart/mixed", *[text] * 60), "Inbox", 4, 0)["mime_parts"]
    assert many.count("text/plain") == 49 and many.endswith("; ...")
    raw = mail(b"multipart/mixed", text, blob)
    monkeypatch.setattr(mbox, "MAX_MESSAGE", 150)
    assert mbox.message(raw, "Inbox", 5, 0)["mime_parts"].endswith(" (as far as parsed)")


@pytest.mark.parametrize("charset", ["idna", "undefined", "none-such", "hex", "utf-16", "x" * 5000])
def test_no_character_set_costs_a_message(charset):
    """Python has codecs that are no character set, and some raise whatever is asked of them: the message was left out."""
    rows, notes = mbox.read(b"From - x\nSubject: a\nContent-Type: text/plain; charset=" + charset.encode() + b"\n\nMeet at nine, by the gate.\n", "f", True)
    assert [r["subject"] for r in rows] == ["a"] and not notes and (charset == "utf-16" or "Meet at nine" in rows[0]["body"])


def _part(kind, text):
    return b"--b\nContent-Type: " + kind + b"\n\n" + text + b"\n"


@pytest.mark.parametrize("second", [_part(b"text/plain", b"SECOND"), _part(b"text/html", b"<b>SECOND</b>"), _part(b"text/enriched", b"SECOND"),
                                    b"--b\nContent-Type: multipart/alternative; boundary=c\n\n--c\n\nSECOND\n--c\nContent-Type: text/html\n\nTHIRD\n--c--\n"])
def test_every_text_part_of_a_message_is_shown(second):
    """Only the first was, and nothing said that there were more: text that goes on after an attachment was lost."""
    data = b"From - x\nContent-Type: multipart/mixed; boundary=b\n\n" + _part(b"text/plain", b"first") + _part(b"application/zip; name=a.zip", b"PK") + second + b"--b--\n"
    (row,), _ = mbox.read(data, "f", True)
    assert row["body"].split() == ["first", "SECOND"] and [a["name"] for a in row["attachments"]] == ["a.zip"]
    assert (row["note"] is None) == (b"THIRD" not in second)          # the other form of the text has a word more: said


def _forms(plain, page):
    data = b"From - x\nContent-Type: multipart/alternative; boundary=b\n\n" + _part(b"text/plain", plain) + _part(b"text/html", page) + b"--b--\n"
    return mbox.read(data, "f", True)[0][0]


def test_words_that_only_the_other_form_of_a_text_has_are_named():
    """Mail programs show the HTML form, and the plain one is given: a sender can put other words in each."""
    row = _forms(b"Lunch at 5?", b"<p>Lunch</p> <b>at</b>&nbsp;7? bring the KEYS")
    assert row["body"].strip() == "Lunch at 5?"
    assert row["note"] == "another form of its text (mail programs show the HTML one) has words that the text given here has not (4): 7, bring, the, keys"
    for page in b"<style>p{color:red}</style><title>x y</title><p>LUNCH<br>at 5?</p>", b"<p>at 5</p>":
        assert _forms(b"Lunch at 5?", page)["note"] is None
    note = _forms(b"one", b" ".join(b"word%d" % n for n in range(12)))["note"]
    assert "(12): word0, " in note and note.endswith("word9, ...")
    assert "its HTML is longer than" in _forms(b"one", b"one " * (mbox.mailstore.MAX_BODY_SOURCE // 4 + 1))["note"]


def test_of_the_forms_of_one_text_one_is_shown():
    for first, second, want in ((b"text/plain", b"text/html", "one"), (b"text/html", b"text/plain", "two")):
        data = b"From - x\nContent-Type: multipart/alternative; boundary=b\n\n" + _part(first, b"one") + _part(second, b"two") + b"--b--\n"
        assert mbox.read(data, "f", True)[0][0]["body"].strip() == want
    data = b"From - x\nContent-Type: multipart/alternative; boundary=b\n\n" + _part(b"text/plain", b" ") + _part(b"text/html", b"two") + b"--b--\n"
    assert mbox.read(data, "f", True)[0][0]["body"].strip() == "two"


def test_text_outside_the_parts_is_shown_and_said():
    top = b"From - x\nContent-Type: multipart/mixed; boundary=b\n\n"
    (row,), _ = mbox.read(top + b"BEFORE \xc3\xa9\n" + _part(b"text/plain", b"first") + b"--b--\nAFTER\n", "f", True)
    assert row["body"] == "first\n\n" + mbox.OUTSIDE + "\nBEFORE \u00e9\n\nAFTER" and "13 characters, at the end of the body" in row["note"]
    (row,), _ = mbox.read(top + b"SECRET\n", "f", True)
    assert "SECRET" in row["body"] and "outside its parts" in row["note"] and row["body_format"] == "plain"
    for usual in b"This is a multi-part message in MIME format.\n", b"This is an OpenPGP/MIME signed message (RFC 4880 and 3156)\n", b"\n":
        (row,), _ = mbox.read(top + usual + _part(b"text/plain", b"first") + b"--b--\n", "f", True)
        assert row["body"].strip() == "first" and row["note"] is None


def test_a_message_that_is_a_forwarded_message_lists_it():
    (row,), _ = mbox.read(b"From - x\nContent-Type: message/rfc822\n\nSubject: in\n\nSECRET\n", "f", True)
    assert [a["name"] for a in row["attachments"]] == ["in.eml"] and row["attachments"][0]["sha256"]


@pytest.mark.parametrize("headers, body, want", [
    (b"Content-Type: multipart/mixed; boundary=b", b"This is a multi-part message in MIME format." + b"\n" * 300 + b"SECRET\n" + _part(b"text/plain", b"x") + b"--b--\n", "SECRET"),
    (b"Content-Type: multipart/mixed; charset=idna", b"SECRET \xe9\n", "SECRET"),
    (b"Content-Type: text/plain\nContent-Disposition: \xe9", b"SECRET\n", "SECRET"),
    (b"Content-Type: text/plain\nContent-Disposition: attachment; filename*=undefined''x", b"SECRET\n", ["x"]),
    (b"Content-Type: text/plain; charset*=undefined''x", b"SECRET\n", "SECRET"),
    (b"Content-Type: text/plain\nContent-Transfer-Encoding: \xe9", b"SECRET\n", "SECRET"),
    (b"Content-Type: application/zip; name*=undefined''x\nContent-Transfer-Encoding: \xe9", b"SECRET\n", ["x"]),
    (b"Content-Type: text/plain; name=\"(a name that cannot be read)\"; charset=idna\nContent-Transfer-Encoding: base64", b"SECRET \xe9\n", ["(a name that cannot be read)"]),
    (b"Content-Type: text/plain; charset=idna\nContent-Transfer-Encoding: base64", b"SECRET \xe9\n", "SECRET"),
    (b"Content-Type: text/plain\nContent-Transfer-Encoding: base64", b"SECRET meet at nine\n", "SECRET meet at nine"),
])
def test_no_header_made_to_be_strange_costs_a_message(headers, body, want):
    rows, notes = mbox.read(b"From - x\nSubject: a\n" + headers + b"\n\n" + body, "f", True)
    assert [r["subject"] for r in rows] == ["a"] and not notes
    assert want in rows[0]["body"] if isinstance(want, str) else [a["name"] for a in rows[0]["attachments"]] == want


def test_a_part_that_is_no_text_is_listed_without_a_name():
    data = b"From - x\nContent-Type: multipart/mixed; boundary=b\n\n" + _part(b"text/plain", b"first") + _part(b"application/zip", b"PK") + b"--b--\n"
    (row,), _ = mbox.read(data, "f", True)
    assert [(a["name"], a["size"]) for a in row["attachments"]] == [(None, 2)]


def _whole(headers, body):
    (row,), notes = mbox.read(b"From - x\nSubject: a\n" + headers + b"\n\n" + body, "f", True)
    assert not notes
    return row


def test_base64_with_other_lines_loses_neither():
    import base64

    code, head = base64.encodebytes("The gate at nine, caf\u00e9, and bring the keys of both cars with you.".encode()), b"Content-Transfer-Encoding: base64"
    for data in code, code + b"list footer here\n", code.replace(b"\n", b"\n\n"), code.rstrip(b"=\n"), code[:40] + b"\n" + code[40:]:
        body = _whole(head, data)["body"]
        assert body.startswith("The gate at nine, caf\u00e9, and bring the keys") and ("footer" in body) == (b"footer" in data)
    assert _whole(head, b"SGk=\n")["body"].strip() == "Hi" and _whole(head, b"SGk=\nSECRET\nU0VD\n")["body"].split() == ["Hi", "SECRET", "U0VD"]
    for words in b"meet\nat\nSECRET\n", b"SECRETED\n", b"SECRE\n", b"see SGk= there\n":
        assert _whole(head, words)["body"].split() == words.decode().split()


def test_text_around_uuencoded_lines_is_given():
    body = _whole(b"Content-Transfer-Encoding: x-uuencode", b"BEFORE\nbegin 644 a\n#86)C\n`\nend\nAFTER\n")["body"]
    assert body.split()[0] == "abc" and "BEFORE" in body and "AFTER" in body
    body = _whole(b"Content-Transfer-Encoding: x-uuencode", b"begin with SECRET\nbegin 644 a\n#86)C\n`\nend\n")["body"]
    assert body.split()[0] == "abc" and "begin with SECRET" in body
    assert _whole(b"Content-Transfer-Encoding: x-uuencode", b"no lines of it\n")["body"].strip() == "no lines of it"


def test_text_outside_the_parts_has_a_place_however_long_the_body_is(monkeypatch):
    monkeypatch.setattr(mbox.mailstore, "MAX_BODY", 2000)
    top = b"Content-Type: multipart/mixed; boundary=b"
    row = _whole(top, b"x" * 200 + b"SECRET\n" + _part(b"text/plain", b"y" * 5000) + b"--b--\n")
    assert "SECRET" in row["body"] and row["body"].startswith("yyy") and row["body_length"] > 5200 and len(row["body"]) <= 2010
    row = _whole(top, b"x" * 9000 + b"\n" + _part(b"text/plain", b"y" * 5000) + b"--b--\n")
    assert row["body"].count("y") == 1000 and row["body"].count("x") > 800


def test_what_is_beyond_a_limit_is_said(monkeypatch):
    top = b"Content-Type: multipart/mixed; boundary=b"
    row = _whole(top, _part(b"text/plain", b"") * 999 + _part(b"text/plain", b"SECRET") + b"--b--\n")
    assert "more than 1000 parts: the text and the attachments of the rest are not given" in row["note"]
    row = _whole(top, _part(b"application/zip", b"PK") * (mbox.mailstore.MAX_ATTACHMENTS + 1) + b"--b--\n")
    assert f"it has {mbox.mailstore.MAX_ATTACHMENTS + 1} attachments: {mbox.mailstore.MAX_ATTACHMENTS} are listed" in row["note"]
    monkeypatch.setattr(mbox.mailstore, "MAX_BODY_SOURCE", 100)
    row = _whole(top, _part(b"text/html", b"<p>one " + b"y" * 60) + _part(b"text/html", b"<p>two " + b"z" * 60) + b"--b--\n")
    assert "its HTML is longer than 100 characters" in row["note"] and "two" in row["body"] and row["body"].count("z") == 26


def test_the_fields_of_a_report_and_what_a_deleted_part_holds_are_given():
    top = b"Content-Type: multipart/report; boundary=b"
    row = _whole(top, _part(b"message/delivery-status", b"Reporting-MTA: dns; one\n\nFinal-Recipient: rfc822; bob@x\nAction: failed\n") + b"--b--\n")
    assert "Reporting-MTA: dns; one" in row["body"] and "Action: failed" in row["body"]
    row = _whole(top, _part(b"text/x-moz-deleted; name=a.zip", b"SECRET") + b"--b--\n")
    assert "SECRET" in row["body"] and "what its place holds is in the body" in row["note"]


def test_a_date_at_the_end_of_the_calendar_costs_no_message():
    assert _whole(b"Date: Fri, 31 Dec 9999 23:59:59 -0800", b"Hi\n")["header_date_utc"] is None


def test_a_row_of_mail_says_that_its_character_set_is_a_guess(tmp_path, monkeypatch):
    import test_ansi
    head = b"From a@x Mon Jan  1 00:00:00 2024\r\nFrom: a@x\r\nSubject: s\r\nMessage-ID: <%d@x>\r\n\r\n"
    session = test_ansi._session(tmp_path, monkeypatch, {"/mail/Inbox.mbox": head % 1 + b"caf\xe9\r\n\r\n" + head % 2 + "café\r\n".encode()})
    rows = list(ops.run_mail(session, types.SimpleNamespace(path=None), lambda m: None).rows)
    assert [(r["body_preview"], r.get("text_encoding"), r.get("text_encoding_basis")) for r in rows] == [("café", "cp1252", "guessed"), ("café", None, None)]
