"""Mail diff (ops.run_mail_diff; `cdexp mail-diff`): two volumes' mail compared message by message, by Message-ID, else
by subject, sender and time (the cdexp MCP server's carried-over ask). Here two zips holding Thunderbird folders."""

import json
import zipfile

import pytest

from cdexp import cli, mailstore


def _message(ident, subject, when="Mon, 01 Jan 2024 10:00:00 +0000", expunged=False):
    head = f"From - Mon Jan  1 10:00:00 2024\nFrom: Alice <alice@example.com>\nTo: bob@example.com\nDate: {when}\n"
    head += "X-Mozilla-Status: 0009\n" if expunged else ""
    head += f"Message-ID: <{ident}>\n" if ident else ""
    return head + f"Subject: {subject}\n\nHello.\n\n"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def _zip(path, folders: dict):
    with zipfile.ZipFile(path, "w") as z:
        for name, messages in folders.items():
            z.writestr(f"Mail/Local Folders/{name}", "".join(messages))
            z.writestr(f"Mail/Local Folders/{name}.msf", "// mork")


def test_messages_added_removed_moved_and_matched_without_an_id(env, capsys):
    _zip(env / "a.zip", {"Inbox": [_message("1@x", "kept"), _message("2@x", "gone"), _message("3@x", "filed"),
                                   _message(None, "no id"), _message("5@x", "trashed")]})
    _zip(env / "b.zip", {"Inbox": [_message("1@x", "kept"), _message("4@x", "new"),
                                   _message("5@x", "trashed", expunged=True)],
                         "Archive": [_message("3@x", "filed"), _message(None, "no id")]})
    cli.main(["mail-diff", str(env / "a.zip"), str(env / "b.zip"), "--format", "json"])
    captured = capsys.readouterr()
    rows = {(r["change"], r["subject"]): r for r in map(json.loads, captured.out.splitlines())}
    assert set(rows) == {("removed", "gone"), ("added", "new"), ("moved", "filed"), ("moved", "no id"),
                         ("deleted", "trashed")}
    assert "(deleted: the message is marked deleted in its folder" in rows[("deleted", "trashed")]["in_b"]     # Thunderbird marked it expunged
    assert rows[("moved", "filed")]["message_id"] == "3@x" and rows[("moved", "filed")]["matched_by"] == "Message-ID"
    assert rows[("moved", "filed")]["in_a"].endswith(":: Local Folders/Inbox") and rows[("moved", "filed")]["in_b"].endswith(":: Local Folders/Archive")
    assert rows[("moved", "no id")]["matched_by"].startswith("subject, sender and time")
    assert "1 added, 1 removed, 2 moved, 1 deleted, 1 unchanged" in captured.err


def test_the_message_id_comes_from_outlooks_property_first():
    assert mailstore.message_id({"internet_message_id": " <a@b> ", "header_message_id": "<other@b>"}) == "a@b"
    assert mailstore.message_id({"header_message_id": "<h@b>"}) == "h@b"
    assert mailstore.message_id({}) is None and mailstore.message_id({"header_message_id": "  "}) is None


def test_the_api_takes_it():
    from cdexp.gui import analysis, server

    assert analysis.Analyses._options("mail-diff", {"path": "/Users"}).path == ["/Users"]
    assert "mail-diff" in analysis.KINDS and "mail-diff" in server.FEATURES


def test_the_help_says_when_mail_diff_applies():
    """The MCP server's round r1219 (the USB case): the agent could not tell whether mail-diff applied to two images
    of one profile, and compared by hand. The help says it is for the same mailbox at two times."""
    from cdexp import cli

    parser = cli.build_parser()
    choices = next(a for a in parser._actions if a.__class__.__name__ == "_SubParsersAction")
    said = next(c.help for c in choices._choices_actions if c.dest == "mail-diff")
    assert "For the same mailbox at two times: two images of one drive or computer, or a volume and its shadow " \
           "copy" in said
