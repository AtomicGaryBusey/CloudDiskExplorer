"""An attachment or a message that is not whole in its store says so (the mail table's cut_short), beside the size and
hash of what is there: mbox, Outlook Express and Outlook. A cut file's hash matches nothing and reads as the file's."""

import base64
import hashlib
import types

import pytest

from cdexp import dbx, mailstore, mbox, ops
from test_dbx import _blocks, _file, _record

ONE, TWO = bytes(range(256)) * 12, b"second file " * 200


def _attachment(name: str, data: bytes) -> bytes:
    return (f"--b\r\nContent-Type: application/zip; name=\"{name}\"\r\nContent-Disposition: attachment; "
            f"filename=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n").encode() + base64.encodebytes(data)


HEAD = (b"From: a@b.example\r\nSubject: files\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n")
BODY = b"--b\r\nContent-Type: text/plain\r\n\r\nthe files are attached\r\n"
WHOLE = HEAD + BODY + _attachment("one.zip", ONE) + _attachment("two.zip", TWO) + b"--b--\r\n"


def _message(text: bytes, **more) -> dict:
    return mbox.message(b"From - x\r\n" + text, "Inbox", 1, 0, **more)


def test_a_whole_message_says_nothing():
    row = _message(WHOLE)
    assert row["cut_short"] is None and [a.get("cut") for a in row["attachments"]] == [None, None]
    assert [a["sha256"] for a in row["attachments"]] == [hashlib.sha256(d).hexdigest() for d in (ONE, TWO)]
    assert _message(b"Subject: x\r\n\r\nno parts, no end mark\r\n")["cut_short"] is None


def test_the_attachment_a_message_ends_inside_is_marked_and_the_one_before_it_is_not():
    row = _message(WHOLE[:-900])
    one, two = row["attachments"]
    assert one == {"name": "one.zip", "size": len(ONE), "sha256": hashlib.sha256(ONE).hexdigest()}
    assert two["cut"] == "cut short" and 0 < two["size"] < len(TWO)
    assert two["sha256"] == hashlib.sha256(TWO[:two["size"]]).hexdigest()             # kept, with the words beside it
    assert "two.zip: cut short, not the whole file: the message ends inside it" in row["cut_short"]
    assert "its size and sha256 are of what is there" in row["cut_short"] and "one.zip" not in row["cut_short"]
    assert row["mime_parts"].endswith("(as far as parsed)")


@pytest.mark.parametrize("text, said", [
    (HEAD + BODY, "it ends with no closing boundary"),                                  # in its text
    (HEAD, "it ends with no closing boundary"),                                         # before its first part
    # after a nested container that is closed: nothing in that is cut
    (HEAD + b"--b\r\nContent-Type: multipart/mixed; boundary=\"c\"\r\n\r\n" + _attachment("in.zip", ONE).replace(
        b"--b\r\n", b"--c\r\n") + b"--c--\r\n", "it ends with no closing boundary")])
def test_a_message_that_ends_early_says_so(text, said):
    row = _message(text)
    assert row["cut_short"].startswith("the message: cut short: ") and said in row["cut_short"]
    assert all("cut" not in a for a in row["attachments"])


def test_no_attachment_is_not_put_down_to_the_writer_where_the_message_is_cut():
    note = _message(HEAD + BODY)["note"]
    assert mailstore.NO_ATTACHMENT_SAID in note and "one may have been in what is missing" in note


def _dbx(text: bytes, size: int, keep: int, freed: bool = False) -> dict:
    """The message of a .dbx whose record gives `size`, with the blocks of the first `keep` bytes of `text`."""
    blocks = _blocks(0x3000, text, freed)[:-(-keep // dbx.BLOCK) * (16 + dbx.BLOCK)]
    record = _record(0x2600, 1, [(0x02, b"\0" * 8), (0x04, 0x3000), (0x07, b"<l@x>\0"), (0x11, size)], freed)
    rows, _ = dbx.read(_file([(0x2600, record), (0x3000, blocks)]), "Inbox")
    return rows[0]


def test_an_outlook_express_message_whose_blocks_are_gone_says_so():
    assert _dbx(WHOLE, len(WHOLE), len(WHOLE))["cut_short"] is None
    assert _dbx(WHOLE, len(WHOLE) + 5, len(WHOLE))["cut_short"] is None      # a news article's size: its end lines
    row = _dbx(WHOLE, len(WHOLE), 6 * dbx.BLOCK)
    assert f"the message: cut short: only {6 * dbx.BLOCK} of its {len(WHOLE)} bytes are read" in row["cut_short"]
    assert row["attachments"][0]["cut"] == "cut short" and row["attachments"][0]["sha256"]
    # a message that is one attachment, with no boundary to miss: its record's size tells
    alone = (b"Subject: x\r\nContent-Type: application/zip; name=\"a.zip\"\r\nContent-Disposition: attachment; "
             b"filename=\"a.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.encodebytes(ONE))
    row = _dbx(alone, len(alone), 1024)
    assert row["attachments"][0]["cut"] == "cut short" and "a.zip: cut short, not the whole file: only" in row["cut_short"]
    short = _dbx(WHOLE, len(WHOLE) + 900, len(WHOLE))
    assert f"only {len(WHOLE)} of its {len(WHOLE) + 900} bytes are in the file" in short["cut_short"]


def test_a_message_from_freed_blocks_is_not_whole():
    row = _dbx(WHOLE, len(WHOLE), len(WHOLE), freed=True)
    assert row["cut_short"].startswith("the message: not whole: its text is from freed blocks, which lose 4 bytes")
    assert row["attachments"][0]["cut"] == "not whole" and row["attachments"][0]["sha256"]
    assert "one.zip: not the whole file: its text is from freed blocks" in row["cut_short"]


def test_an_outlook_attachment_or_body_that_cannot_be_read_whole_says_so():
    class Attachment:
        def __init__(self, name, data, size):
            self.name, self.data, self.size, self.at = name, data, size, 0

        def seek_offset(self, at):
            self.at = at

        def read_buffer(self, length):
            piece = self.data[self.at:self.at + length]
            self.at += len(piece)
            return piece

    class Message:
        subject, number_of_attachments = "files", 3

        def get_attachment(self, i):
            return [Attachment("whole.zip", ONE, len(ONE)), Attachment("cut.zip", ONE[:100], len(ONE)),
                    Attachment("empty", b"", 0)][i]

        @property
        def html_body(self):
            raise OSError("the block is past the end of the file")

    row = mailstore._message(Message(), "/Inbox")
    whole, cut, empty = row["attachments"]
    assert whole["sha256"] == hashlib.sha256(ONE).hexdigest() and "cut" not in whole and "cut" not in empty
    assert cut == {"name": "cut.zip", "size": len(ONE), "sha256": None, "cut": "cut short"}
    assert row["cut_short"] == ("the message: cut short: its body could not be read; cut.zip: cut short, not the whole "
                                f"file: only 100 of its {len(ONE)} bytes could be read, so it is not hashed")
    Message.html_body, Message.number_of_attachments = None, 0           # a message with no body has none to miss
    assert mailstore._message(Message(), "/Inbox")["cut_short"] is None


@pytest.mark.parametrize("version, at, length", [(23, 0xB8, 8), (36, 0xB8, 8), (14, 0xA8, 4)])
def test_an_outlook_store_shorter_than_its_header_says_is_named(version, at, length):
    data = bytearray(2000)
    data[:4], data[10:12], data[at:at + length] = b"!BDN", version.to_bytes(2, "little"), (2000).to_bytes(length, "little")
    assert mailstore._cut_store(bytes(data)) is None
    assert "its header gives 2000 bytes, and 1500 are here" in mailstore._cut_store(bytes(data[:1500]))
    assert mailstore._cut_store(b"From - x") is None


def test_the_table_says_it_in_the_row_and_first_in_the_notes(monkeypatch):
    data = b"From - x\r\n" + WHOLE + b"\r\nFrom - y\r\n" + WHOLE[:-900]
    row = {"path": "/mail/Inbox", "name": "Inbox", "deleted": 0, "size": len(data)}
    monkeypatch.setattr(ops, "_artifact_files", lambda *a, **k: ({("/mail/Inbox", 0): row}, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: data)
    session = types.SimpleNamespace(case_insensitive=False, index=types.SimpleNamespace(lookup_all=lambda *a, **k: []))
    result = ops.run_mail(session, types.SimpleNamespace(path=["/mail/Inbox"]), lambda m: None)
    whole, cut = result.rows
    assert whole["cut_short"] is None and "cut short" not in whole["attachments"]
    assert cut["attachments"].endswith(" bytes, cut short)") and "two.zip: cut short" in cut["cut_short"]
    assert cut["attachment_sha256"].count("; ") == 1 and "-" not in cut["attachment_sha256"]
    assert result.summary["cut_short"] == 1 and result.notes[0].startswith("1 message(s) cut short, not whole")
