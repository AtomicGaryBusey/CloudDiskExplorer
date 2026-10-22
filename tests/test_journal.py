"""cdexp journal: the change journal listed with reasons, reconstructed paths, filters and rules.

Uses tests/fixtures/history.vhd.gz (tests/azure/seed-history.ps1): two folders, churn1 (2,500 files)
and churn2 (1,200), had their files created, renamed and deleted, then were deleted themselves. The
journal has wrapped since churn1 was made: only the end of its burst and its deletion record are left,
and the folder's name survives only in that deletion record, after its files' records.
"""

import csv
import gzip
import io
import json
import struct
from collections import Counter
from pathlib import Path

import pytest

from cdexp import cli, journal
import fixturecopy

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("journal") / "history.vhd"
    with gzip.open(FIX / "history.vhd.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def _csv(capsys, *args) -> list[dict]:
    cli.main(["journal", *args])
    return list(csv.DictReader(io.StringIO(capsys.readouterr().out)))


def _record(major: int, name: str, ref: int, parent: int, reason: int) -> bytes:
    encoded = name.encode("utf-16-le")
    if major == 2:
        head = struct.pack("<IHHQQQQIIIIHH", 0, 2, 0, ref, parent, 1234, 132_000_000_000_000_000, reason, 0, 0,
                           0x20, len(encoded), 0x3C)
    else:
        head = struct.pack("<IHH16s16sQQIIIIHH", 0, 3, 0, struct.pack("<QQ", ref, 0), struct.pack("<QQ", parent, 0),
                           1234, 132_000_000_000_000_000, reason, 0, 0, 0x20, len(encoded), 0x4C)
    body = head + encoded
    body += b"\0" * (-len(body) % 8)
    return struct.pack("<I", len(body)) + body[4:]


def test_versions_2_and_3_are_read_and_4_counted():
    v4 = struct.pack("<IHH16s16sQIIIHH", 0x50, 4, 0, b"\0" * 16, b"\0" * 16, 1, 1, 0, 0, 1, 16) + b"\0" * 16
    buf = (_record(2, "two.txt", (3 << 48) | 40, (1 << 48) | 5, 0x100) + v4
           + _record(3, "three.txt", (2 << 48) | 41, (1 << 48) | 5, 0x80000200))
    counts = Counter()
    records = list(journal.parse(buf, counts))
    assert [(r.name, r.ref, r.parent, r.version) for r in records] == [
        ("two.txt", (40, 3), (5, 1), 2), ("three.txt", (41, 2), (5, 1), 3)]
    assert counts == {2: 1, 3: 1, 4: 1}
    assert journal.flag_names(records[1].reason, journal.REASONS) == ["FILE_DELETE", "CLOSE"]


def test_paths_of_deleted_folders_come_from_the_journal(env, image, capsys):
    rows = _csv(capsys, str(image), "--name", "g1000.txt", "--reason", "FILE_DELETE")
    # Both folders are gone from the volume; churn1 is named only by a record after these.
    assert [r["path"] for r in rows] == ["/churn1/g1000.txt", "/churn2/g1000.txt"]
    assert {r["reasons"] for r in rows} == {"FILE_DELETE|CLOSE"}
    every = _csv(capsys, str(image))
    assert every and not [r for r in every if "<parent" in r["path"]]


def test_filters_and_formats(env, image, capsys):
    created = _csv(capsys, str(image), "--reason", "FILE_CREATE", "--name", "*.TXT")
    assert created and all("FILE_CREATE" in r["reasons"] and r["name"].lower().endswith(".txt") for r in created)
    first = created[len(created) // 2]["time"]
    later = _csv(capsys, str(image), "--reason", "FILE_CREATE", "--name", "*.TXT", "--since", first)
    assert 0 < len(later) < len(created) and all(r["time"] >= first for r in later)
    cli.main(["journal", str(image), "--name", "g1000.txt", "--format", "json"])
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert {tuple(x["reasons"]) for x in lines} == {("RENAME_NEW_NAME",), ("RENAME_NEW_NAME", "CLOSE"),
                                                    ("FILE_DELETE", "CLOSE")}  # g files get their name by rename
    cli.main(["journal", str(image), "--name", "g1000.txt", "--format", "bodyfile"])
    body = capsys.readouterr().out.splitlines()
    assert body and all(line.split("|")[1].split(" (")[0] in ("/churn1/g1000.txt", "/churn2/g1000.txt")
                        and " ($UsnJrnl: " in line for line in body)


def test_summary(env, image, capsys):
    cli.main(["journal", str(image), "--summary", "--format", "json"])
    summary = json.loads(capsys.readouterr().out)
    assert summary["deletions by directory"]["/churn1"] == 2500
    assert summary["deletions by directory"]["/churn2"] == 1200
    assert summary["renames by directory"]["/churn2"] == 1200  # churn1's earlier renames have wrapped away
    assert summary["busiest minutes for deletion"][0] == {
        "minute": summary["busiest minutes for deletion"][0]["minute"], "directory": "/churn1", "deletions": 2500}


def test_rules_in_ntfstool_format_match_ignoring_case(env, image, tmp_path, capsys):
    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps([
        {"id": "churn-delete", "description": "", "severity": "low",
         "rule": {"filename": "G10\\d\\d\\.TXT", "reason": ["+FILE_DELETE", "+CLOSE"]}},
        {"id": "renamed-not-created", "description": "", "severity": "low",
         "rule": {"path": "/churn2/g1\\d\\d\\d\\.txt", "reason": ["+RENAME_NEW_NAME", "-FILE_CREATE", "+CLOSE"]}}]), encoding="utf-8")
    rows = _csv(capsys, str(image), "--rules", str(rules))
    assert Counter(r["rules"] for r in rows) == {"churn-delete": 200, "renamed-not-created": 201}  # g1000-g1200
    with pytest.raises(SystemExit, match='invalid reason "\\+NOPE"'):
        rules.write_text(json.dumps([{"id": "x", "rule": {"reason": ["+NOPE"]}}]), encoding="utf-8")
        cli.main(["journal", str(image), "--rules", str(rules)])


def test_default_rules_load():
    rules = journal.load_rules("default")
    assert len(rules) == 10 and all(rule.reason[1] & 0x80000000 for rule in rules)
    sample = journal.Record(1, 0, 0x80000100, (40, 1), (5, 5), "MIMIKATZ.EXE-1A2B3C4D.pf", 0x20, 0, 0, 2,
                            "/Windows/Prefetch/MIMIKATZ.EXE-1A2B3C4D.pf")
    assert [r.id for r in rules if r.match(sample)] == ["credential-tool-run"]


def test_under_keeps_records_in_a_folder(env, image, capsys):
    """--under keeps records whose reconstructed path is inside a folder, ignoring case (asked in the MCP server's
    round on rm#2, rm#3 and usb-0716)."""
    rows = _csv(capsys, str(image), "--name", "g1000.txt", "--under", "/CHURN2")
    assert rows and {r["path"] for r in rows} == {"/churn2/g1000.txt"}
    assert not _csv(capsys, str(image), "--under", "/no such folder")
