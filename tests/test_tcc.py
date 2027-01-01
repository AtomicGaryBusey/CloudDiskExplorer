"""macOS privacy grants (cdexp/tcc.py; `cdexp tcc`). The databases here are built with the schema of a macOS 27.0.1
VM's (admin version 36), where the reading was checked: all 66 grants of its three databases, its users named from
their tccd containers, every code requirement as `csreq -t` printed it. The four requirements below are that VM's
(Apple's daemons and Parallels Tools, signing identities that are public)."""

import contextlib
import plistlib
import sqlite3
import types

import pytest

from cdexp import files, ops, tcc

from test_execution import _index

SCHEMA = """
CREATE TABLE admin (key TEXT PRIMARY KEY NOT NULL, value INTEGER NOT NULL);
CREATE TABLE policies (id INTEGER NOT NULL PRIMARY KEY, bundle_id TEXT NOT NULL, uuid TEXT NOT NULL,
    display TEXT NOT NULL, UNIQUE (bundle_id, uuid));
CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, client_type INTEGER NOT NULL,
    auth_value INTEGER NOT NULL, auth_reason INTEGER NOT NULL, auth_version INTEGER NOT NULL, csreq BLOB,
    policy_id INTEGER, indirect_object_identifier_type INTEGER,
    indirect_object_identifier TEXT NOT NULL DEFAULT 'UNUSED', indirect_object_code_identity BLOB, flags INTEGER,
    last_modified INTEGER NOT NULL, pid INTEGER, pid_version INTEGER, boot_uuid TEXT NOT NULL DEFAULT 'UNUSED',
    last_reminded INTEGER NOT NULL, one_time_reprompt_eligible INTEGER, reminder_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (service, client, client_type, indirect_object_identifier));
CREATE TABLE expired (service TEXT NOT NULL, client TEXT NOT NULL, client_type INTEGER NOT NULL, csreq BLOB,
    last_modified INTEGER NOT NULL, expired_at INTEGER NOT NULL, PRIMARY KEY (service, client, client_type));
"""
REQUIREMENTS = {
    "fade0c00000000300000000100000006000000020000001263"
    "6f6d2e6170706c652e5465726d696e616c000000000003": 'identifier "com.apple.Terminal" and anchor apple',
    "fade0c00000000b000000001000000060000000200000024636f6d2e706172616c6c656c732e6465736b746f702e636f6e736f6c652e636f"
    "6d6d6f6e000000060000000f000000060000000e000000010000000a2a864886f76364060206000000000000000000060000000e000000000"
    "000000a2a864886f7636406010d0000000000000000000b000000000000000a7375626a6563742e4f550000000000010000000a3443363336"
    "34414358540000":
        'identifier "com.parallels.desktop.console.common" and anchor apple generic and certificate '
        "1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] "
        '/* exists */ and certificate leaf[subject.OU] = "4C6364ACXT"',
}
TERMINAL = bytes.fromhex(next(iter(REQUIREMENTS)))
T = 1792521007                          # 2026-10-20T18:30:07Z


def _database(rows, expired=(), policies=()) -> bytes:
    with contextlib.closing(sqlite3.connect(":memory:")) as db:
        return _filled(db, rows, expired, policies)


def _filled(db, rows, expired, policies) -> bytes:
    db.executescript(SCHEMA)
    db.execute("INSERT INTO admin VALUES ('version', 36)")
    db.executemany("INSERT INTO policies VALUES (?, ?, ?, ?)", policies)
    for row in rows:
        db.execute("INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version, csreq, "
                   "policy_id, indirect_object_identifier, flags, last_modified, last_reminded) "
                   "VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, 0, ?, ?)", row)
    db.executemany("INSERT INTO expired VALUES (?, ?, ?, ?, ?, ?)", expired)
    db.commit()
    return db.serialize()


def test_code_requirements_read_as_csreq_prints_them():
    for blob, text in REQUIREMENTS.items():
        assert tcc.requirement(bytes.fromhex(blob)) == text
    # compiled by csreq -b and printed back by csreq -t (macOS 27): or, not, wildcards, hashes, bare and hex strings
    for blob, text in {
        "fade0c00000000280000000100000007000000020000000161000000000000020000000162000000":
            "identifier a or identifier b",
        "fade0c00000000200000000100000009000000020000000678797a2e31320000": '! identifier "xyz.12"',
        "fade0c0000000018000000010000000200000002c3a90000": "identifier 0xc3a9",
        "fade0c000000005000000001000000060000000b000000000000000a7375626a6563742e434e00000000000400000004436f727000000008"
        "000000140123456789abcdef0123456789abcdef01234567":
            'certificate leaf[subject.CN] = *Corp and cdhash H"0123456789abcdef0123456789abcdef01234567"',
        "fade0c00000000300000000100000006000000070000000200000001610000000000000200000001620000000000000f":
            "(identifier a or identifier b) and anchor apple generic",
    }.items():
        assert tcc.requirement(bytes.fromhex(blob)) == text
    assert tcc.requirement(None) is None and tcc.requirement(b"\x00" * 12) == "(not a code requirement)"
    assert tcc.requirement(TERMINAL[:20]).startswith("(code requirement not decoded")    # cut short
    loop = bytes.fromhex("fade0c00") + (12 + 4 * 200).to_bytes(4, "big") + (1).to_bytes(4, "big") + \
        (9).to_bytes(4, "big") * 200                                                   # ! ! ! ... nested too deep
    assert "too deep" in tcc.requirement(loop)


def test_owners_from_containers_and_accounts():
    meta = plistlib.dumps({"MCMMetadataIdentifier": "com.apple.tccd", "MCMMetadataOwnership": {"uid": 501, "gid": 20}})
    assert tcc.container_uid(meta) == 501 and tcc.container_uid(b"junk") is None
    account = plistlib.dumps({"name": ["anone.moose"], "uid": ["501"], "home": ["/Users/anone.moose"]},
                             fmt=plistlib.FMT_BINARY)
    assert tcc.user_record(account) == (501, "anone.moose") and tcc.user_record(b"") is None
    assert tcc.container_of(tcc.CONTAINERS + "ABC/Data" + tcc.SUFFIX) == tcc.CONTAINERS + "ABC"
    assert tcc.service_name("kTCCServiceSystemPolicyAllFiles") == "Full Disk Access"


def test_the_tcc_command(tmp_path, monkeypatch):
    container = tcc.CONTAINERS + "ABEEC9EE-C04E-44C5-9578-89BF5A59D34E"
    contents = {
        tcc.SYSTEM_DB: _database([
            ("kTCCServiceSystemPolicyAllFiles", "com.apple.Terminal", 0, 2, 4, TERMINAL, None, "UNUSED", T, T),
            ("kTCCServiceSystemPolicyAllFiles", "/usr/libexec/sshd-keygen-wrapper", 1, 0, 4, None, None, "UNUSED",
             T, T)]),
        container + "/Data" + tcc.SUFFIX: _database(
            [("kTCCServiceAppleEvents", "com.evil.helper", 0, 2, 2, None, None, "com.apple.finder", T, T),
             ("kTCCServiceCamera", "us.zoom.xos", 0, 2, 6, None, 7, "UNUSED", T, T)],
            expired=[("kTCCServiceMicrophone", "com.old.app", 0, None, T - 86400, T)],
            policies=[(7, "com.corp.mdm", "uuid", "Corp video policy")]),
        container + "/.com.apple.containermanagerd.metadata.plist": plistlib.dumps(
            {"MCMMetadataOwnership": {"uid": 501}}),
        "/Users/carol/Library/Application Support/com.apple.TCC/TCC.db": _database(
            [("kTCCServiceMicrophone", "com.example.rec", 0, 0, 2, None, None, "UNUSED", T, T)]),
        "/private/var/db/dslocal/nodes/Default/users/anone.moose.plist": plistlib.dumps(
            {"name": ["anone.moose"], "uid": ["501"]}),
    }
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=False, disk=None,
                                    volume=types.SimpleNamespace(fs_type="apfs", label="1:apfs4"))
    result = ops.run_tcc(session, types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    assert result.summary == {"databases": 3, "grants": 5, "allowed": 3, "denied": 2, "expired": 1}
    by = {(r["client"], r["table"]): r for r in rows}
    terminal = by["com.apple.Terminal", "access"]
    assert (terminal["scope"], terminal["user"], terminal["what"], terminal["access"], terminal["reason"]) == \
        ("system", None, "Full Disk Access", "allowed", "system set")
    assert terminal["requirement"] == 'identifier "com.apple.Terminal" and anchor apple'
    assert terminal["last_modified"] == "2026-10-20T18:30:07.0000000Z" and terminal["client_type"] == "bundle ID"
    assert by["/usr/libexec/sshd-keygen-wrapper", "access"]["client_type"] == "path"
    helper = by["com.evil.helper", "access"]
    assert helper["user"] == "anone.moose (uid 501)" and helper["indirect_object"] == "com.apple.finder"
    assert helper["what"] == "Automation (controlling another app)" and helper["reason"] == "user consent"
    assert by["us.zoom.xos", "access"]["policy"] == "Corp video policy"
    assert by["com.old.app", "expired"]["expired_at"] == "2026-10-20T18:30:07.0000000Z"
    assert by["com.example.rec", "access"]["user"] == "carol" and by["com.example.rec", "access"]["access"] == "denied"
    assert any("Apple does not document them" in n for n in result.notes)
    assert "".join(result.renderers["csv"](rows[:1], {})).startswith("database,scope,user,table,service,what,")


@pytest.mark.parametrize("path", tcc.IOS_DB)
def test_an_ios_database_is_found(tmp_path, monkeypatch, path):
    """The answer was "none found". The place as iOS has it; the database is made up, with macOS's columns."""
    contents = {path: _database([("kTCCServiceCamera", "com.example.cam", 0, 2, 2, None, None, "UNUSED", T, T)])}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=False, disk=None,
                                    volume=types.SimpleNamespace(fs_type="apfs", label="1:apfs1"))
    row, = ops.run_tcc(session, types.SimpleNamespace(), lambda m: None).rows
    assert (row["client"], row["scope"], row["user"], row["access"]) == ("com.example.cam", "user", "mobile", "allowed")


def test_a_damaged_database_is_noted_not_fatal(tmp_path, monkeypatch):
    contents = {tcc.SYSTEM_DB: b"SQLite format 3\x00" + b"\xff" * 200}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=False, disk=None,
                                    volume=types.SimpleNamespace(fs_type="apfs", label="0"))
    result = ops.run_tcc(session, types.SimpleNamespace(), lambda m: None)
    assert list(result.rows) == [] and result.summary["grants"] == 0
    assert any(n.startswith(tcc.SYSTEM_DB) for n in result.notes)


def test_cli_and_gui_registration():
    from cdexp import cli
    from cdexp.gui import analysis, server

    assert cli.build_parser().parse_args(["tcc", "d"]).func is cli.cmd_tcc
    assert analysis.KINDS["tcc"][0] is None and "tcc" in server.FEATURES


@pytest.mark.parametrize("path", ["/Library/Other/TCC.db", "/Users/x/TCC.db"])
def test_only_tccs_own_files_are_read(path):
    assert not tcc.is_tcc_db(path)


def test_a_merged_views_second_copy_is_read_once(tmp_path, monkeypatch):
    """The engineering review's D-420 (2026-12-15): a merged macOS view shows the Data volume at its firmlinked folders
    and again under /System/Volumes/Data, so each TCC.db was read twice and every grant listed twice (and Biome's
    segments and quarantined files the same; Biome named the second copy's owner by its whole folder)."""
    from cdexp import biome

    db = _database([("kTCCServiceCamera", "us.zoom.xos", 0, 2, 6, None, None, "UNUSED", T, T)])
    contents = {tcc.SYSTEM_DB: db, "/System/Volumes/Data" + tcc.SYSTEM_DB: db}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    from cdexp.apple import DATA_TAG, MOUNT_TAG

    index = _index(tmp_path, contents)
    index.db.execute("UPDATE entries SET ref = ? WHERE path = ?", (77 | DATA_TAG, tcc.SYSTEM_DB))
    index.db.execute("UPDATE entries SET ref = ? WHERE path = ?", (77 | MOUNT_TAG, "/System/Volumes/Data" + tcc.SYSTEM_DB))
    session = types.SimpleNamespace(index=index, case_insensitive=False, disk=None,
                                    volume=types.SimpleNamespace(fs_type="apfs", label="1:apfs4"))
    result = ops.run_tcc(session, types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)                   # (the summary is counted as the rows are read)
    assert result.summary["databases"] == 1 and len(rows) == 1
    # Our commit security review: by path alone, two different files would hide each other. Kept unless the same
    # inode carries both tags
    alone = [{"path": "/System/Volumes/Data/Users/a/x", "ref": 5 | MOUNT_TAG}]
    assert ops._one_copy(alone) == alone       # no twin
    other = [{"path": "/System/Library/x", "ref": 9}, {"path": "/System/Volumes/Data/System/Library/x",
                                                       "ref": 8 | MOUNT_TAG}]
    assert ops._one_copy(other) == other       # the system volume's file and a different Data volume one
    plain = [{"path": "/Users/a/x", "ref": 5}, {"path": "/System/Volumes/Data/Users/a/x", "ref": 5}]
    assert ops._one_copy(plain) == plain       # not a merged view's tags
    untagged = [{"path": "/Users/a/x", "ref": 5 | DATA_TAG}, {"path": "/System/Volumes/Data/Users/a/x", "ref": 5}]
    assert ops._one_copy(untagged) == untagged   # the copy itself must carry MOUNT_TAG
    segment = "/Library/Biome/streams/restricted/App.InFocus/local/7"
    assert biome.place("/System/Volumes/Data/Users/alice" + segment)[1] == "alice"
