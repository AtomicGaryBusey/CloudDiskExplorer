"""mailfiles.py: messages kept one in a file, .eml and Apple Mail's .emlx."""

import plistlib

import pytest
from test_maildir import mail, session_of, text

from cdexp import mailfiles, mbox

MAIL = "/Users/ann/Library/Mail/V10/6D8A/INBOX.mbox/9F21/Data"


def emlx(message: bytes, length=None, **said) -> bytes:
    return b"%-10d\n" % (len(message) if length is None else length) + message + (plistlib.dumps(said) if said else b"")


def by_subject(rows) -> dict:
    return {r["subject"]: r for r in rows}


def test_eml_files_are_read_by_the_folder_they_are_in(tmp_path, monkeypatch):
    at = "/Users/bob/AppData/Local/Microsoft/Windows Live Mail/Example (bob)"
    session = session_of(tmp_path, monkeypatch, {
        f"{at}/Inbox/1A2B.eml": text("one"), f"{at}/Inbox/3C4D.eml": b"\xef\xbb\xbf\r\n" + text("a mark first"), f"{at}/Sent Items/5E.EML": text("sent"),
        f"{at}/Inbox/none.eml": b"\0\1\2", f"{at}/Inbox/lost.eml": OSError("a lost sector"), f"{at}/Inbox/gone.eml": text("gone"),
        "/keep/no.txt": text("no")}, deleted=[f"{at}/Inbox/gone.eml"])
    rows, result = mail(session)
    held = by_subject(rows)
    assert set(held) == {"one", "a mark first", "sent", "gone"}
    assert held["one"]["store"] == f"{at}/Inbox" and held["one"]["folder"] == "Inbox" and held["sent"]["folder"] == "Sent Items"
    assert held["one"]["identifier"] == "1A2B.eml" and held["one"]["user"] == "bob" and held["one"]["file_ref"].startswith("@")
    assert held["gone"]["deleted"] and not held["one"]["deleted"] and not result.summary["clients_not_read"]
    notes = " ".join(result.notes)
    assert "lost.eml: a lost sector" in notes and "does not begin as a message): none.eml" in notes
    assert [r["subject"] for r in mail(session, [f"{at}/Inbox/1A2B.eml"])[0]] == ["one"]
    assert [r["subject"] for r in mail(session, [f"{at}/Sent Items"])[0]] == ["sent"]
    assert [r["subject"] for r in mail(session, message=[held["sent"]["file_ref"]])[0]] == ["sent"]


def test_emlx_files_are_read_with_what_mail_says_of_them(tmp_path, monkeypatch):
    session = session_of(tmp_path, monkeypatch, {
        f"{MAIL}/Messages/1.emlx": emlx(text("read"), flags=1, **{"date-received": 1340141974}),
        f"{MAIL}/3/Messages/3002.emlx": emlx(text("much"), flags=1 << 2 | 1 << 8 | 1 << 1 | 1 << 40),
        f"{MAIL}/Messages/4.emlx": emlx(text("no list")),
        f"{MAIL}/Messages/5.emlx": emlx(text("bad list")) + b"<?xml no",
        f"{MAIL}/Messages/6.emlx": emlx(text("short"), length=5000),
        f"{MAIL}/Messages/7.emlx": emlx(text("odd"), flags="1", **{"date-received": float("inf")}),
        "/Users/ann/Library/Mail/V10/6D8A/Work.mbox/2024.mbox/1/Data/Messages/8.emlx": emlx(text("below"), flags=0),
        "/private/var/mobile/Library/Mail/MessageData/12/full.emlx": text("phone")})
    rows, _ = mail(session)
    held = by_subject(rows)
    assert len(rows) == 8 and held["read"]["delivered"] == "2012-06-19T21:39:34.0000000Z" and held["read"]["note"].startswith("read (Mail's flags: 0x1)")
    assert held["read"]["store"] == MAIL.rsplit("/", 2)[0] == held["much"]["store"] and held["read"]["folder"] == "INBOX"
    assert held["much"]["note"].startswith("not read, answered, passed on, marked deleted (") and held["much"]["orphan"]
    assert "Mail's flags" in held["much"]["orphan_basis"] and not held["read"]["orphan"] and held["no list"]["note"] is None
    assert "the list at the file's end cannot be read" in held["bad list"]["note"]
    assert "its first line says 5000" in held["short"]["cut_short"] and held["odd"]["delivered"] is None
    assert held["below"]["folder"] == "Work/2024" and held["phone"]["store"].endswith("/MessageData") and held["phone"]["identifier"] == "12/full.emlx"
    assert not any("plist" in (r["body_preview"] or "") for r in rows)          # the list is none of the message


PARTS = (b"From: a@x.example\nSubject: with two\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=B\n\n--B\nContent-Type: text/plain\n\nHello\n"
         b"--B\nContent-Type: application/pdf; name=apart.pdf\nContent-Disposition: attachment; filename=apart.pdf\nContent-Transfer-Encoding: base64\n"
         b"X-Apple-Content-Length: 81234\n\n\n--B\nContent-Type: application/pdf; name=here.pdf\nContent-Disposition: attachment; filename=here.pdf\n\n%PDF\n--B--\n")


def test_an_attachment_that_mail_keeps_apart_has_no_size_and_no_hash(tmp_path, monkeypatch):
    """No bytes of it are in the message: 0 bytes, and the hash of nothing, would be said of a file that is there."""
    session = session_of(tmp_path, monkeypatch, {
        f"{MAIL}/3/Messages/77.partial.emlx": emlx(PARTS, flags=1), f"{MAIL}/3/Attachments/77/2/apart.pdf": b"%PDF whole",
        f"{MAIL}/3/Attachments/771/2/another.pdf": b"x", f"{MAIL}/3/Messages/77.2.emlxpart": b"JVBERg==",
        f"{MAIL}/3/Messages/78.partial.emlx": emlx(PARTS.replace(b"with two", b"alone"), flags=1)})
    held = by_subject(mail(session)[0])
    row = held["with two"]
    assert row["attachment_count"] == 2 and row["attachment_sha256"].split("; ")[0] == "-" and len(row["attachment_sha256"].split("; ")[1]) == 64
    assert "apart.pdf (None bytes, kept by Mail in a file of its own)" in row["attachments"]
    assert f"{MAIL}/3/Attachments/77/2/apart.pdf" in row["note"] and "77.2.emlxpart" in row["note"] and "another.pdf" not in row["note"]
    assert "none of them is on this volume" in held["alone"]["note"]


def test_a_folder_can_be_a_maildir_and_hold_eml_files(tmp_path, monkeypatch):
    session = session_of(tmp_path, monkeypatch, {"/m/new/": b"", "/m/cur/1.eml": text("in it"), "/m/2.eml": text("beside it")})
    rows, _ = mail(session)
    assert sorted(r["subject"] for r in rows) == ["beside it", "in it"] and {r["store"] for r in rows} == {"/m"}
    (tmp_path / "2").mkdir()
    session = session_of(tmp_path / "2", monkeypatch, {"/m/new/": b"", "/m/cur/1": OSError("lost"), "/m/2.eml": text("beside it")})
    rows, result = mail(session)
    assert [r["subject"] for r in rows] == ["beside it"] and any("lost" in n for n in result.notes)


def test_a_file_named_eml_that_is_an_mbox_is_read_whole_when_named(tmp_path, monkeypatch):
    both = b"".join(b"From x Tue Jun 19 21:39:00 2012\n" + text(s) + b"\n" for s in ("first", "second"))
    session = session_of(tmp_path, monkeypatch, {"/a/all.eml": both})
    assert [r["subject"] for r in mail(session, ["/a/all.eml"])[0]] == ["first", "second"]
    (row,) = mail(session)[0]
    assert row["subject"] == "first" and "the file holds more than this message: it is an mbox" in row["note"]


def test_what_is_read_in_a_run_is_bounded(tmp_path, monkeypatch):
    long = text("long") + b"x" * 5000
    monkeypatch.setattr(mailfiles, "MAX_BYTES", 6000)
    monkeypatch.setattr(mailfiles.maildir, "HEADERS", 300)
    session = session_of(tmp_path, monkeypatch, {f"/{n}/a.eml": long.replace(b"long", b"n%d" % n) for n in range(4)})
    rows, _ = mail(session)
    assert len(rows) == 4 and sum("bytes are read, as so much" in (r["cut_short"] or "") for r in rows) >= 2
    monkeypatch.setattr(mailfiles, "MAX_FILES", 2)
    rows, result = mail(session)
    assert len(rows) == 2 and any("more than 2 .eml and .emlx files" in n for n in result.notes)


@pytest.mark.parametrize("data", [b"99999999999999999999999\nSubject: x\n\n", b"-5\nSubject: x\n\n", b"5\n", b"", b"0\n<?xml", b"\n" * 50_000])
def test_a_first_line_that_is_no_length_harms_nothing(tmp_path, monkeypatch, data):
    session = session_of(tmp_path, monkeypatch, {f"{MAIL}/Messages/1.emlx": data, f"{MAIL}/Messages/2.emlx": emlx(text("good"), flags=1)})
    assert "good" in by_subject(mail(session)[0]) and mbox.MAX_MESSAGES >= mailfiles.MAX_FILES


def test_a_deleted_folder_of_a_files_path_hides_neither(tmp_path, monkeypatch):
    box = b"From x Tue Jun 19 21:39:00 2012\n" + text("in the file")
    session = session_of(tmp_path, monkeypatch, {"/a/x.mbox": box, "/a/x.mbox/1.eml": text("in the folder")}, deleted=["/a/x.mbox/1.eml"])
    rows, result = mail(session)
    assert {r["subject"] for r in rows} == {"in the file", "in the folder"} and result.summary["stores"] == 2


def test_the_texts_of_one_folder_are_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(mailfiles.maildir, "MAX_BYTES", 900)
    monkeypatch.setattr(mailfiles.maildir, "HEADERS", 300)
    message = text("long") + b"x" * 400
    session = session_of(tmp_path, monkeypatch, {f"/{d}/{n}.eml": message for d in "ab" for n in range(4)})
    rows, _ = mail(session, bodies=True)
    for store in "/a", "/b":                    # the limit of each folder is its own
        held = [r for r in rows if r["store"] == store]
        assert len(held) == 4 and held[0]["body"] and held[-1]["body"] is None and "its body is not given" in held[-1]["note"]
        name = held[-1]["identifier"]
        for asked in {"path": [f"{store}/{name}"], "bodies": True}, {"message": [held[-1]["file_ref"]]}, {"message": [f"{held[-1]['store_index']}#{name}"]}:
            (alone,) = mail(session, **asked)[0]
            assert alone["body"] and "its body is not given" not in (alone["note"] or "") and not alone["cut_short"], asked
