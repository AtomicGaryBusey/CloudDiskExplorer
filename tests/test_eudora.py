"""eudora.py: Eudora's mailboxes, by the rules in its own source. The messages are made up."""

import pytest
from test_maildir import mail, session_of

from cdexp import mbox

AT = "/Users/ann/AppData/Roaming/Qualcomm/Eudora"
LINE = b"From ???@??? Fri Mar 10 09:04:22 1995\r\n"


def message(subject: bytes, headers: bytes, body: bytes) -> bytes:
    return LINE + b"From: Bob <bob@x.example>\r\nTo: ann@x.example\r\nDate: Fri, 10 Mar 1995 09:00:00 -0800\r\nSubject: " + subject + b"\r\n" + headers + b"\r\n" + body


BOX = (message(b"apart", b'Mime-Version: 1.0\r\nContent-Type: multipart/mixed;\r\n boundary="==1"\r\n',
               b'Hello.\r\nFrom here to there.\r\nFrom March on, no more.\r\n\r\nAttachment Converted: "c:\\eudora\\attach\\plan.doc"\r\nAttachment Converted: C:\\b.zip\r\n\r\n')
       + message(b"web", b'Content-Type: multipart/alternative; boundary="==2"\r\n', b"<x-html>\r\n<html><b>Hi</b> there</html>\r\n</x-html>\r\n")
       + message(b"decoded", b"Content-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n", b"<x-flowed>\r\na=20b caf\xe9\r\n</x-flowed>\r\n")
       + message(b"encoded", b"Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n", b"one =\r\nline=21\r\n")
       + message(b"as sent", b'Content-Type: multipart/mixed; boundary="==3"\r\n',
                 b"--==3\r\nContent-Type: text/plain\r\n\r\nSee it.\r\n--==3\r\nContent-Type: application/zip; name=a.zip\r\n\r\nPK\r\n--==3--\r\n"))


def test_a_mailbox_of_eudora_is_read_as_eudora_reads_it(tmp_path, monkeypatch):
    session = session_of(tmp_path, monkeypatch, {f"{AT}/In.mbx": BOX, f"{AT}/Old.mbx": b"JMF6 of another program", f"{AT}/None.mbx": b"", f"{AT}/In.toc": b"1"})
    rows, result = mail(session, bodies=True)
    held = {r["subject"]: r for r in rows}
    assert [r["subject"] for r in rows] == ["apart", "web", "decoded", "encoded", "as sent"]         # and none begins at "From here"
    apart = held["apart"]
    assert "From here to there.\nFrom March on" in apart["body"] and apart["cut_short"] is None and apart["user"] == "ann"
    assert "c:\\eudora\\attach\\plan.doc, C:\\b.zip" in apart["note"] and "a sender can write such a line too" in apart["note"]
    assert "none was attached" not in apart["note"] and apart["mime_parts"].startswith("multipart/mixed (its headers")
    assert "Fri Mar 10 09:04:22 1995, by the computer's own clock" in apart["note"] and apart["delivered"] is None
    assert held["web"]["body"] == "Hi there" and held["web"]["body_format"] == "html" and held["web"]["cut_short"] is None
    assert held["decoded"]["body"] == "a=20b caf\u00e9" and held["encoded"]["body"] == "one line!"
    assert held["as sent"]["attachment_count"] == 1 and held["as sent"]["mime_parts"].startswith("multipart/mixed; text/plain")
    (what,) = result.summary["clients_not_read"]
    assert what.startswith(".mbx files that do not begin as an mbox") and result.summary["clients_not_read"][what] == 1


def test_an_mbox_of_another_program_is_split_as_before():
    rows, _ = mbox.read(b"From - x\nSubject: a\n\nHi\nFrom - y\nSubject: b\n\nHo\n", "f")
    assert [r["subject"] for r in rows] == ["a", "b"]


@pytest.mark.parametrize("hard", [LINE, LINE + b"\r\n\r\n", LINE + b"Content-Type: " + b"a\r\n " * 300_000 + b"\r\n\r\nx", LINE + b"From " * 400_000,
                                  LINE + b"a: b\r\n\r\n" + b"Attachment Converted: x\r\n" * 100_000, LINE * 5000,
                                  LINE + b"Content-Type: x; boundary=" + b"(" * 5000 + b"\r\n\r\n(((("])
def test_a_mailbox_made_to_be_hard_to_read_is_read_in_little_time(hard):
    import time

    begun = time.monotonic()
    rows, _ = mbox.read(hard, "In.mbx")
    assert rows and all(len(r["note"] or "") < 30_000 for r in rows) and time.monotonic() - begun < 20


@pytest.mark.parametrize("kind", [b"multipart/mixed; boundary*=us-ascii''B1", b"multipart/mixed; boundary*0=B; boundary*1=1", b"multipart/mixed; x=\"boundary=no\"; boundary=B1",
                                  b"multipart/mixed;\r\n\tboundary='B1'"])
def test_parts_that_are_there_are_never_hidden(kind):
    """What says that a message was taken apart is what reads it: a boundary written in another way is the same to both."""
    mark = b"'B1'" if b"'B1'" in kind else b"B1"
    body = b"--" + mark + b"\r\nContent-Type: application/zip; name=a.zip\r\n\r\nPK\r\n--" + mark + b"--\r\n"
    (row,), _ = mbox.read(message(b"x", b"Content-Type: " + kind + b"\r\n", body), "In.mbx")
    assert [a["name"] for a in row["attachments"]] == ["a.zip"]


def test_parts_that_the_headers_do_not_account_for_are_said():
    (row,), _ = mbox.read(message(b"x", b"Content-Type: multipart/mixed\r\n", b"--B1\r\nContent-Type: application/zip\r\n\r\nPK\r\n--B1--\r\n"), "In.mbx")
    assert "lines that begin a part of a message" in row["note"] and "application/zip" in row["body_preview"]


def test_a_first_line_that_only_looks_like_eudoras_hides_nothing():
    for line in b"From ???@??? no date\n", b"From ???@??? \n":
        rows, notes = mbox.read(line + b"Subject: a\n\nHi\nFrom x\nSubject: b\n\nHo\n", "f")
        assert [r["subject"] for r in rows] == ["a", "b"] and not notes
    assert mbox.read(b"From ???@??? Fri Mar 10 09:04:22 1995", "f") == ([], ["no message is read: its first line is not whole"])


def test_a_message_longer_than_is_read_says_so_whatever_eudoras_marks_took(monkeypatch):
    monkeypatch.setattr(mbox, "MAX_MESSAGE", 5000)
    marks = b"<x-flowed>\r\n" * 300
    (row,), _ = mbox.read(message(b"long", b"", b"Hello\r\n" + marks + b"x" * 5000), "In.mbx")
    assert "only the first 5000 of its" in row["cut_short"]


@pytest.mark.parametrize("headers", [
    b"Content-Type: multipart/mixed; boundary*=utf-8''%C3%A9\r\n", b"Content-Type: multipart/mixed; boundary=\xe9\r\n", b"X: y\rContent-Type: multipart/mixed; boundary=B1\r\n",
    b"Content-Type: multipart/mixed; boundary=B1\rX: y\r\n", b"Content-Transfer-Encoding: base64\rX: y\r\n", b"X: y\rContent-Transfer-Encoding: base64\r\n",
    b"Content-Type: text/plain; charset=utf-16\r\n", b"Content-Type: text/plain; charset=none-such\r\n",
    b"Content-Type: text/plain; charset=idna\r\n", b"Content-Type: text/plain; charset=undefined\r\n",
    b"no header\r\nContent-Type: multipart/mixed; boundary=B1\r\n", b"Content-Type: multipart/mixed; boundary=B1\r\nContent-Type: multipart/mixed; boundary=B2\r\n",
    b"Content-Type: multipart/mixed; charset*=utf-8''%C3%A9; boundary=B1\r\n", b"Content-Type: multipart/mixed; boundary=B1\r\n\tContent-Type: text/html\r\n"])
def test_the_text_is_shown_whatever_the_headers_are(headers):
    rows, notes = mbox.read(message(b"x", headers, b"Meet at nine, by the gate.\r\n"), "In.mbx", True)
    assert len(rows) == 1 and not notes and "Meet at nine, by the gate." in rows[0]["body"] and rows[0]["cut_short"] is None


@pytest.mark.parametrize("line", [b"--B1 and more", b"--B1x", b"-- B1", b"see --B1", b"--B1--"])
def test_a_line_that_is_like_a_boundary_hides_no_text(line):
    (row,), _ = mbox.read(message(b"x", b"Content-Type: multipart/mixed; boundary=B1\r\n", b"Meet at nine.\r\n" + line + b"\r\nBring the keys.\r\n"), "f", True)
    assert "Meet at nine." in row["body"] and "Bring the keys." in row["body"]


def test_a_fault_in_what_eudora_left_costs_no_message(monkeypatch):
    monkeypatch.setattr(mbox.eudora, "as_kept", lambda raw: 1 / 0)
    rows, notes = mbox.read(message(b"x", b"", b"Hi\r\n"), "In.mbx")
    assert [r["subject"] for r in rows] == ["x"] and not notes


def test_the_text_is_shown_under_random_headers():
    import random

    given = [b"Content-Type: multipart/mixed; boundary=B1", b"Content-Type: text/html", b"Content-Transfer-Encoding: base64", b"Subject: s", b" folded", b"junk",
             b"Content-Transfer-Encoding: quoted-printable", b"Content-Type: multipart/mixed; boundary=\"\xe9\"", b"\tboundary=B1", b"Content-Type:",
             b"content-type : text/plain; charset=utf-16", b"Content-Type: message/rfc822", b"Content-Type: multipart/alternative; boundary*0=B; boundary*1=1"]
    pick = random.Random(3)
    for _ in range(3000):
        headers = b"".join(pick.choice(given) + pick.choice([b"\r\n", b"\n", b"\r"]) for _ in range(pick.randrange(6)))
        rows, notes = mbox.read(LINE + headers + b"\r\nMARK the gate at nine\r\n", "In.mbx", True)
        assert len(rows) == 1 and not notes and "MARK" in rows[0]["body"], headers


def test_text_that_is_still_base64_is_decoded():
    import base64

    (row,), _ = mbox.read(message(b"x", b"Content-Transfer-Encoding: base64\r\n", base64.encodebytes(b"The gate at nine, or the bridge at ten if it rains again.")), "f", True)
    assert row["body"].startswith("The gate at nine")


def one(headers, body, name="f"):
    rows, notes = mbox.read(message(b"x", headers, body), name, True)
    assert len(rows) == 1 and not notes
    return rows[0]


def test_only_what_eudora_marks_as_html_is_read_as_html():
    """One line of a sender's made all of the text HTML, and what stands in <> in it was gone."""
    row = one(b"", b"write to <bob@x.org> now\r\n<x-html>\r\n<b>hi</b>\r\n</x-html>\r\n")
    assert "<bob@x.org>" in row["body"] and row["body_format"] == "plain"
    for after in b"", b"<x-html>\r\n<b>ho</b>\r\n</x-html>\r\n":
        row = one(b"", b"<x-html>\r\n<b>hi</b>\r\n</x-html>\r\nwrite to <bob@x.org>\r\n" + after)
        assert "<bob@x.org>" in row["body"] and row["body_format"] == "plain"
    row = one(b"", b"<x-html>\r\n<b>hi</b> there\r\n</x-html>\r\nAttachment Converted: \"C:\\a.zip\"\r\n")
    assert row["body_format"] == "html" and "hi there" in row["body"] and "<b>" not in row["body"] and "C:\\a.zip" in row["body"]


def test_no_line_of_a_senders_is_taken_for_eudoras_mark():
    row = one(b"", b"<x-flowed>\r\n<x-flowed meet at noon>\r\nhello\r\n</x-flowed>\r\n")
    assert row["body"].split("\n")[0] == "<x-flowed meet at noon>" and "</x-flowed>" not in row["body"]


def test_a_file_that_is_there_is_listed_and_one_that_is_not_is_named():
    import base64
    import hashlib

    data = bytes(range(256)) * 3
    row = one(b"Content-Type: application/pdf; name=a.pdf\r\nContent-Transfer-Encoding: base64\r\n", base64.encodebytes(data))
    assert [(a["name"], a["sha256"]) for a in row["attachments"]] == [("a.pdf", hashlib.sha256(data).hexdigest())]
    row = one(b"Content-Disposition: inline; filename=x.txt\r\n", b"<x-flowed>\r\nSECRET\r\n</x-flowed>\r\n")
    assert row["attachments"] == [] and row["body"].strip() == "SECRET" and "its headers name a file: x.txt" in row["note"]


@pytest.mark.parametrize("headers, body", [
    (b"Content-Transfer-Encoding: base64\r\n", b"A" * 60 + b"\r\nmeet me at noon\r\n"),
    (b"Content-Transfer-Encoding: base64\r\n", (b"A" * 60 + b"\r\n") * 1200 + b"meet me at noon\r\n"),
    (b"Content-Transfer-Encoding: base64\r\n", b"A" * 60 + b"\r\nmeetmeatnoon\r\nsoon\r\n"),
    (b"Content-Transfer-Encoding: quoted-printable\r\n", b"key=41=42 a=b meet me at noon=\r\n"),
    (b"Content-Type: text/plain; charset=utf-7\r\n", b"+SECRETmeet me at noon\r\n"),
    (b"Content-Type: text/plain; charset=unicode_escape\r\n", b"C:\\new meet me at noon\r\n"),
    (b"Content-Type: text/plain; charset=hz\r\n", b"~{ meet me at noon\r\n"),
])
def test_text_that_eudora_decoded_is_not_decoded_again(headers, body):
    row = one(headers, body)
    assert row["body"].split() == body.decode().split() and "given decoded" not in row["note"]


def test_text_given_decoded_says_so():
    row = one(b"Content-Transfer-Encoding: quoted-printable\r\n", b"caf=C3=A9 and more=\r\n of it\r\n")
    assert row["body"].strip() == "caf\u00e9 and more of it" and "has the look of quoted-printable, and is given decoded" in row["note"]


def test_a_message_that_eudora_takes_for_no_new_one_is_seen_in_the_one_before():
    body = b"--b\r\nContent-Type: text/plain\r\n\r\nharmless\r\n--b--\r\nFrom bob@x 2020-01-01\r\nSubject: SECRET\r\n\r\nSECRET text\r\n"
    row = one(b"Content-Type: multipart/mixed; boundary=b\r\n", body)
    assert "SECRET text" in row["body"] and "outside its parts" in row["note"]


def test_lines_of_many_spaces_take_no_time():
    import time

    line = b"From " + b" " * 40 + b"\n"
    began = time.monotonic()
    assert len(mbox.bounds(LINE + b"\r\n" + line * 200_000)) == 1 and time.monotonic() - began < 2          # 9 MB; 2.4 s for as much before


@pytest.mark.parametrize("how, body", [(b"base64", b"QUJD" * 19 + b"\r\n"), (b"quoted-printable", b"a=41 b=\r\n c\r\n")])
def test_an_encoded_file_with_no_name_is_listed(how, body):
    row = one(b"Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: " + how + b"\r\n", body)
    assert [(a["name"], bool(a["sha256"])) for a in row["attachments"]] == [(None, True)]


def test_a_name_that_cannot_be_read_costs_no_attachment():
    row = one(b"Content-Type: multipart/mixed; boundary=b\r\nContent-Disposition: inline; filename*=undefined''x\r\n",
              b"--b\r\nContent-Type: application/zip; name=a.zip\r\n\r\nPK\r\n--b--\r\n")
    assert [a["name"] for a in row["attachments"]] == ["a.zip"]
