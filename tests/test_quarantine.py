"""macOS quarantine (cdexp/quarantine.py; `cdexp quarantine`). Values in the forms a macOS 27.0.1 VM held them, where
the reading was checked: Safari's two downloads joined to their events by UUID, the attribute's time equal to the
event's, their URLs only in kMDItemWhereFroms; 4,822 other marked files with no event (sandboxed apps' own)."""

import json
import plistlib
import sqlite3
import types
from datetime import datetime

from cdexp import files, ops, quarantine

from test_execution import _index

UUID = "E553844A-1B2F-45FC-8B93-C7B9E8FA400F"
GONE = "11111111-2222-3333-4444-555555555555"
ATTR = f"0083;6ad80cdc;com.apple.Safari.SandboxBroker.xpc;{UUID}".encode()       # 2026-10-21T00:52:44Z
FROMS = plistlib.dumps(["https://example.org/picture.jpg", "https://example.org/gallery"], fmt=plistlib.FMT_BINARY)
WHEN = plistlib.dumps([datetime(2026, 10, 21, 0, 52, 44, 534726)], fmt=plistlib.FMT_BINARY)


def _events() -> bytes:
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE LSQuarantineEvent (LSQuarantineEventIdentifier TEXT PRIMARY KEY NOT NULL, "
               "LSQuarantineTimeStamp REAL, LSQuarantineAgentBundleIdentifier TEXT, LSQuarantineAgentName TEXT, "
               "LSQuarantineDataURLString TEXT, LSQuarantineSenderName TEXT, LSQuarantineSenderAddress TEXT, "
               "LSQuarantineTypeNumber INTEGER, LSQuarantineOriginTitle TEXT, LSQuarantineOriginURLString TEXT, "
               "LSQuarantineOriginAlias BLOB)")
    db.execute("INSERT INTO LSQuarantineEvent VALUES (?, 814236764.525294, 'com.apple.Safari', "
               "'com.apple.Safari.SandboxBroker.xpc', NULL, NULL, NULL, 0, NULL, NULL, NULL)", (UUID,))
    db.execute("INSERT INTO LSQuarantineEvent VALUES (?, 814236700.0, 'com.apple.mail', 'Mail', NULL, 'Mallory', "
               "'m@example.org', 2, 'invoice', 'https://mail.example.org/', NULL)", (GONE,))
    db.commit()
    data = db.serialize()
    db.close()
    return data


def test_the_attribute():
    assert quarantine.parse_attribute(ATTR) == {"flags": 0x83, "time": 1792543964 * 10 ** 9,
                                                "agent": "com.apple.Safari.SandboxBroker.xpc", "event": UUID}
    assert quarantine.parse_attribute(b"0086;00000000;;") == {"flags": 0x86, "time": None, "agent": None, "event": None}
    assert quarantine.parse_attribute(b"zz;1") is None and quarantine.parse_attribute(b"\xff") is None
    assert quarantine.where_froms(FROMS) == ["https://example.org/picture.jpg", "https://example.org/gallery"]
    assert quarantine.downloaded(WHEN) == 1792543964534726000 and quarantine.downloaded(b"junk") is None
    assert quarantine.user_of("/Users/anone.moose/Downloads/x") == "anone.moose" and quarantine.user_of("/tmp/x") is None


def test_the_quarantine_command(tmp_path, monkeypatch):
    home = "/Users/anone.moose"
    download, marked = home + "/Downloads/picture.jpg", home + "/Library/Caches/x.plist"
    contents = {download: b"jpeg", marked: b"plist", home + quarantine.EVENTS_DB: _events()}
    streams = {download: {quarantine.ATTRIBUTE: ATTR, quarantine.WHERE_FROMS: FROMS, quarantine.DOWNLOADED: WHEN},
               marked: {quarantine.ATTRIBUTE: b"0086;6ad7f4fe;com.apple.parsecd;"}}
    index = _index(tmp_path, contents)
    for path, found in streams.items():
        index.db.execute("UPDATE entries SET streams = ? WHERE path = ?",
                         (json.dumps({k: len(v) for k, v in found.items()}), path))
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, size=None, ads="":
                        iter([streams[row["path"]][ads] if ads else contents[row["path"]]]))
    session = types.SimpleNamespace(index=index, case_insensitive=False, disk=None,
                                    volume=types.SimpleNamespace(fs_type="apfs", label="1:apfs4"))
    result = ops.run_quarantine(session, types.SimpleNamespace(all=False), lambda m: None)
    rows = list(result.rows)
    assert result.summary == {"marked": 2, "downloads": 1, "events": 2, "events_without_file": 1}
    got = {r["kind"]: r for r in rows}
    d = got["download"]
    assert (d["user"], d["path"], d["flags"], d["event"]) == ("anone.moose", download, "0083", UUID)
    assert d["where_froms"] == "https://example.org/picture.jpg | https://example.org/gallery"
    assert d["quarantined"] == "2026-10-21T00:52:44.0000000Z" and d["downloaded"] == "2026-10-21T00:52:44.5347260Z"
    assert d["event_time"] == "2026-10-21T00:52:44.5252940Z" and d["type"] == "web download"
    gone = got["event"]
    assert (gone["event"], gone["sender"], gone["type"], gone["path"]) == \
        (GONE, "Mallory <m@example.org>", "mail attachment", None)
    assert "no file on this volume" in gone["note"]
    every = list(ops.run_quarantine(session, types.SimpleNamespace(all=True), lambda m: None).rows)
    assert [r["kind"] for r in every].count("marked") == 1


def test_cli_and_gui_registration():
    from cdexp import cli
    from cdexp.gui import analysis, server

    args = cli.build_parser().parse_args(["quarantine", "--all", "d"])
    assert args.func is cli.cmd_quarantine and args.all is True
    assert analysis.KINDS["quarantine"][0] is None and "quarantine" in server.FEATURES
    assert analysis.Analyses._options("quarantine", {"all": True}).all is True


def test_an_infinite_time_loses_neither_the_database_nor_the_tcc_analysis():
    """The engineering review's D-423 (2026-12-15): a REAL of infinity in LSQuarantineTimeStamp raised OverflowError
    and lost every event of that database; ops._seconds_text did int(inf), which raised inside tcc's row generator
    and ended the analysis. Such a time is no time; the event is kept."""
    from cdexp import ops

    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE LSQuarantineEvent (LSQuarantineEventIdentifier TEXT, LSQuarantineTimeStamp REAL, "
               "LSQuarantineAgentName TEXT)")
    a, b = "11111111-2222-3333-4444-555555555555", "66666666-7777-8888-9999-AAAAAAAAAAAA"
    db.execute("INSERT INTO LSQuarantineEvent VALUES (?, 9e999, 'Safari')", (a,))      # 9e999 is stored as infinity
    db.execute("INSERT INTO LSQuarantineEvent VALUES (?, 814236700.0, 'Mail')", (b,))
    db.commit()
    data = db.serialize()
    db.close()
    from cdexp import browsers

    found = quarantine.events(browsers.open_database(data, None, []), [])
    assert found[a]["event_time"] is None and found[b]["event_time"] is not None
    assert ops._seconds_text(float("inf")) is None and ops._seconds_text(float("nan")) is None
    assert ops._seconds_text(1_700_000_000) is not None
