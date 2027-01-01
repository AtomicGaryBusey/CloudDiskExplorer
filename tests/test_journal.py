"""cdexp journal: the change journal listed with reasons, reconstructed paths, filters and rules.

Uses tests/fixtures/history.vhd.gz (tests/azure/seed-history.ps1): two folders, churn1 (2,500 files)
and churn2 (1,200), had their files created, renamed and deleted, then were deleted themselves. The
journal has wrapped since churn1 was made: only the end of its burst and its deletion record are left,
and the folder's name survives only in that deletion record, after its files' records.
"""

import csv
import dataclasses
import gzip
import io
import json
import re
import struct
import types
from collections import Counter
from pathlib import Path

import pytest

from cdexp import cli, journal
from test_gui import server  # noqa: F401 (fixture)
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


def test_records_after_zeros_in_a_page_are_read():
    """A Windows Server 2012 R2's journal had 38 records after 320 zero bytes in one page: passed by without a word."""
    one = _record(2, "one.txt", 40, 5, 0x100)
    page = (bytes(320) + one + one).ljust(4096, b"\0")
    counts = Counter()
    found = list(journal.parse(page + bytes(8192) + bytes(8) + one, counts))
    assert [r.name for r in found] == ["one.txt"] * 3 and counts == {2: 3}
    # a length of 0 with something after it ends, and is no record
    assert list(journal.parse(b"\0\0\0\0\2\0\0\0" * 1024, Counter())) == [] and list(journal.parse(bytes(300) + b"\1", Counter())) == []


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
    # g files get their name by rename: a name filter keeps each matched file's whole lifecycle (the cdexp MCP
    # server's round 37), its create and writes under its earlier name, the rename, and the delete under this one
    reasons = {tuple(x["reasons"]) for x in lines}
    assert {("RENAME_NEW_NAME",), ("RENAME_NEW_NAME", "CLOSE"), ("FILE_DELETE", "CLOSE"),
            ("FILE_CREATE",), ("RENAME_OLD_NAME",)} <= reasons
    files = {x["file"] for x in lines}
    assert all(any(y["file"] == f and y["name"] == "g1000.txt" for y in lines) for f in files)   # each one a g1000
    cli.main(["journal", str(image), "--name", "g1000.txt", "--format", "bodyfile"])
    body = capsys.readouterr().out.splitlines()
    assert body and all(line.split("|")[1].split(" (")[0].rsplit("/", 1)[-1] in ("g1000.txt", "f1000.txt")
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


def test_a_script_in_any_temporary_folder_is_an_alert():
    """The Windows audit of 2027-01-01: the rule knew an account's Temp and Windows/Temp alone."""
    rule, = [r for r in journal.load_rules("default") if r.id == "script-in-temp"]

    def hit(path):
        return rule.path.fullmatch(path) is not None and rule.name.fullmatch(path.rsplit("/", 1)[1]) is not None

    for folder in ("Users/ann/AppData/Local/Temp", "Users/ann/AppData/Local/Temp/2", "Users/Public", "PerfLogs", "Windows/Temp", "Windows/SystemTemp",
                   "Windows/System32/config/systemprofile/AppData/Local/Temp", "Windows/SysWOW64/config/systemprofile/AppData/Local/Temp",
                   "Windows/ServiceProfiles/NetworkService/AppData/Local/Temp", "Documents and Settings/ann/Local Settings/Temp",
                   "Windows.old/Users/ann/AppData/Local/Temp"):
        assert hit(f"/{folder}/a.ps1"), folder
        assert hit(f"/{folder}/line\nbreak.exe"), folder        # a name NTFS can hold
        assert not hit(f"/{folder}/setup/a.ps1") and not hit(f"/{folder}/a.txt"), folder
    assert not hit("/Windows/a.exe") and not hit("/Users/ann/AppData/Local/Templates/a.exe")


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
    assert rows and "/churn2/g1000.txt" in {r["path"] for r in rows}
    assert all(r["path"].startswith("/churn2/") for r in rows)       # its earlier name's records too, same folder
    assert not _csv(capsys, str(image), "--under", "/no such folder")


def test_ref_with_sequence_exclude_and_rename_pairs(env, image, capsys):
    """--ref SEGMENT-SEQUENCE picks one file, not every reuse of its segment; --exclude drops paths; a RENAME_NEW_NAME
    row names the path its RENAME_OLD_NAME record had (the MCP server's round 13)."""
    from cdexp import journal

    renamed = _csv(capsys, str(image), "--name", "g1000.txt", "--reason", "RENAME_NEW_NAME")
    assert renamed and all(r["renamed_from"] for r in renamed)
    assert all(r["renamed_from"] != r["path"] for r in renamed)
    file_ref = renamed[0]["file"]
    segment = file_ref.split("-")[0]
    exact = _csv(capsys, str(image), "--ref", file_ref)
    loose = _csv(capsys, str(image), "--ref", segment)
    assert exact and all(file_ref in (r["file"], r["parent"]) for r in exact) and len(loose) >= len(exact)
    every = _csv(capsys, str(image), "--name", "g1000.txt")
    kept = _csv(capsys, str(image), "--name", "g1000.txt", "--exclude", "*/CHURN1/*")
    assert kept and len(kept) < len(every) and not any("/churn1/" in r["path"] for r in kept)
    assert journal.parse_ref("223154-6") == (223154, 6) and journal.parse_ref("0x10") == (16, None)
    with pytest.raises(ValueError):
        journal.parse_ref("12-x")
    record = journal.Record.__new__(journal.Record)
    record.ref, record.parent, record.reason, record.time, record.name = (223154, 7), (5, 5), 0, None, "x"
    assert not journal.Filter(segment=223154, sequence=6).match(record)       # a reuse of the segment
    assert journal.Filter(segment=223154).match(record)


def test_the_api_takes_a_ref_with_its_sequence(server, image):
    from test_gui import vol_url

    server.json("POST", "/api/disks", {"name": "j", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/j")["volumes"][0]["label"]
    job = server.json("POST", vol_url("j", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    server.json("POST", vol_url("j", label, "analysis/journal"), {"ref": "12-x"}, expect=400)
    server.json("POST", vol_url("j", label, "analysis/journal"), {"ref": True}, expect=400)
    server.json("POST", vol_url("j", label, "analysis/journal"), {"exclude": "not a list"}, expect=400)
    assert "journal-filters" in server.json("GET", "/api/info")["features"]
    # the engineering review's D-305: an API caller never names a file on this computer; the built-in rules only
    refused = server.json("POST", vol_url("j", label, "analysis/journal"), {"rules": "/etc/hosts"}, expect=400)
    assert refused["code"] == "bad_request" and "default" in refused["error"]
    job = server.json("POST", vol_url("j", label, "analysis/journal"), {"rules": "default", "summary": True},
                      expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"


def test_a_name_filter_also_keeps_the_new_name_of_a_file_renamed_from_one(env, image, capsys):
    """The MCP server's round 15: `name: "*secret*"` gave the RENAME_OLD_NAME rows only, and the new names needed a
    second job. A RENAME_NEW_NAME row whose renamed_from matches the name is kept too."""
    renamed = _csv(capsys, str(image), "--reason", "RENAME_NEW_NAME")
    row = next(r for r in renamed if r["renamed_from"] and r["renamed_from"].rsplit("/", 1)[-1] != r["name"])
    old = row["renamed_from"].rsplit("/", 1)[-1]
    found = _csv(capsys, str(image), "--name", old)
    assert any(r["usn"] == row["usn"] and r["name"] == row["name"] for r in found)     # the new name, by the old
    assert any(r["name"] == old for r in found)


def test_closes_only_gives_one_row_per_change(env, image, capsys):
    """The MCP server's round 15: a create is 3 to 5 records; the CLOSE record that ends a change holds all its
    reasons, so --closes-only gives one row per change."""
    every = _csv(capsys, str(image))
    closes = _csv(capsys, str(image), "--closes-only")
    assert closes and len(closes) < len(every) and all("CLOSE" in r["reasons"] for r in closes)
    assert [r["usn"] for r in closes] == [r["usn"] for r in every if "CLOSE" in r["reasons"]]
    renamed = [r for r in closes if "RENAME_NEW_NAME" in r["reasons"]]
    assert renamed and all(r["renamed_from"] for r in renamed)


def test_the_notes_say_why_a_rename_is_two_rows_and_what_exclude_matches(env, image, capsys):
    """The MCP server's round 19 read each rename's two records (the change, then its CLOSE) as a duplicate, and
    expected --exclude to match renamed_from; the notes say what both are."""
    cli.main(["journal", str(image), "--reason", "RENAME_NEW_NAME", "--exclude", "*/CHURN1/*"])
    err = capsys.readouterr().err
    assert "two rows with different USNs" in err and "--closes-only" in err
    assert "renamed or moved out of an excluded folder is kept" in err
    cli.main(["journal", str(image), "--reason", "RENAME_NEW_NAME", "--closes-only"])
    assert "two rows" not in capsys.readouterr().err


def test_file_now_tells_two_files_with_one_path_apart(env, image, capsys):
    """The cdexp MCP server's round 22: a placeholder SDelete.zip was made and deleted as a download started, and
    the download was renamed to that name; the agent read the placeholder's FILE_DELETE as the live file's. file_now
    says whether the record's own file (MFT segment and sequence) is on the volume now."""
    deleted = _csv(capsys, str(image), "--name", "g1000.txt", "--reason", "FILE_DELETE")
    assert deleted and all(r["file_now"].startswith("deleted") for r in deleted)
    cli.main(["journal", str(image), "--closes-only"])
    out = capsys.readouterr()
    every = list(csv.DictReader(io.StringIO(out.out)))
    assert any(r["file_now"] == "on the volume" for r in every)
    assert "file_now says whether the record's file" in out.err


def test_file_now_from_the_mft_record():
    class Fs:
        def __init__(self, records):
            self.mft = types.SimpleNamespace(get=lambda segment: types.SimpleNamespace(
                header=types.SimpleNamespace(SequenceNumber=records[segment][0], Flags=records[segment][1])))

    paths = journal.Paths(Fs({1307: (15, 1), 1179: (10, 1), 50: (4, 0), 60: (9, 0)}), {})
    assert paths.file_now((1179, 10)) == "on the volume"
    assert paths.file_now((1307, 14)) == "deleted; its MFT record now holds another file (sequence 15)"
    assert paths.file_now((50, 4)) == "deleted (its MFT record is free)"
    assert paths.file_now((60, 7)).startswith("deleted; its MFT record was used again since (sequence 9)")
    assert paths.file_now((99, 1)) is None                       # a record the volume cannot give
    assert journal.RefsPaths({}).file_now((0x700, 0)) is None


def test_several_names_in_one_call(env, image, capsys, server):
    """The cdexp MCP server's round 27: an agent wanted several names in one call, as prefetch takes them."""
    from test_gui import vol_url

    one = _csv(capsys, str(image), "--name", "g1000.txt")
    other = _csv(capsys, str(image), "--name", "*.TXT", "--reason", "FILE_CREATE")
    other = [r for r in other if r["name"].lower() != "g1000.txt"][:1]
    assert one and other
    both = _csv(capsys, str(image), "--name", "g1000.txt", "--name", other[0]["name"])
    names = {r["name"].lower() for r in both}
    assert {"g1000.txt", other[0]["name"].lower()} <= names
    matched = {r["file"] for r in both if r["name"].lower() in ("g1000.txt", other[0]["name"].lower())}
    assert all(r["file"] in matched for r in both)          # every row a record of a file that had one of the names
    server.json("POST", "/api/disks", {"name": "j2", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/j2")["volumes"][0]["label"]
    job = server.json("POST", vol_url("j2", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    job = server.json("POST", vol_url("j2", label, "analysis/journal"), {"name": ["g1000.txt", other[0]["name"]]},
                      expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    server.json("POST", vol_url("j2", label, "analysis/journal"), {"name": [3]}, expect=400)


def test_lifecycles_one_row_per_file_and_replacements(env, image, capsys):
    """The cdexp MCP server's round 29: one row per file lifecycle, with a same-name replacement marked, as a browser's
    download leaves it: an empty placeholder named for the download is deleted, and the partial file renamed onto
    its name (the replacement), a fraction of a second later."""
    from cdexp import ops

    def row(file, reasons, name, second, parent="5-5"):
        return {"file": file, "reasons": reasons, "name": name, "parent": parent, "path": f"/Downloads/{name}",
                "time": f"2026-10-24T10:00:{second:02d}Z", "_seconds": 1_793_000_000 + second}
    records = [row("100-1", ["FILE_CREATE"], "report.pdf", 0), row("100-1", ["FILE_CREATE", "CLOSE"], "report.pdf", 0),
               row("101-1", ["FILE_CREATE"], "report.pdf.crdownload", 1),
               row("101-1", ["DATA_EXTEND"], "report.pdf.crdownload", 5),
               row("100-1", ["FILE_DELETE", "CLOSE"], "report.pdf", 9),
               row("101-1", ["RENAME_OLD_NAME"], "report.pdf.crdownload", 9),
               row("101-1", ["RENAME_NEW_NAME"], "report.pdf", 9),
               row("101-1", ["RENAME_NEW_NAME", "CLOSE"], "report.pdf", 9)]
    result = types.SimpleNamespace(summary={}, notes=[])
    lives = {r["file"]: r for r in ops._lifecycles(iter(records), result)}
    placeholder, download = lives["100-1"], lives["101-1"]
    assert placeholder["deleted"] == "2026-10-24T10:00:09Z" and placeholder["records"] == 3
    assert placeholder["name_taken_by"] == "101-1, 0 s after this was deleted"
    assert download["took_name_of"] == "100-1: renamed to its name 0 s after it was deleted"
    assert json.loads(download["names"]) == ["/Downloads/report.pdf.crdownload", "/Downloads/report.pdf"]
    # each name's own time: the rename's is 10:00:09, not the creation's 10:00:01 (agents read that as the rename's)
    assert json.loads(download["name_times"]) == ["2026-10-24T10:00:01Z", "2026-10-24T10:00:09Z"]
    assert download["created"] == "2026-10-24T10:00:01Z" and download["closes"] == 1
    assert result.summary["lifecycles"] == 2
    # deleted_as (the MCP server's eval runs of 2026-11-04): the placeholder was replaced, the download not deleted
    assert placeholder["deleted_as"] == "replaced: its name was taken by 101-1, 0 s after this was deleted"
    assert download["deleted_as"] is None
    given_up = records + [row("102-1", ["FILE_CREATE"], "Unconfirmed 812345.crdownload", 20),
                          row("102-1", ["FILE_DELETE", "CLOSE"], "Unconfirmed 812345.crdownload", 30),
                          row("103-1", ["FILE_CREATE"], "notes.txt", 40), row("103-1", ["FILE_DELETE"], "notes.txt", 50),
                          row("104-1", ["FILE_DELETE"], ".part", 55)]          # the suffix alone is not a download's
    told = types.SimpleNamespace(summary={}, notes=[])
    lives = {r["file"]: r for r in ops._lifecycles(iter(given_up), told)}
    assert lives["102-1"]["deleted_as"] == ("download placeholder: deleted under Chromium (Chrome, Edge, Brave, Opera, "
                                            "Vivaldi)'s partial-download name (.crdownload)")
    assert lives["103-1"]["deleted_as"] == lives["104-1"]["deleted_as"] == "deleted"
    assert told.summary["deleted_as"] == {"replaced": 1, "download placeholder": 1, "deleted": 2}
    assert "is not \"deleted by the user\"" in told.notes[-1]
    # The delete written after the new file took the name, at the same instant (the MCP server's eval round r1104,
    # W10 run 3: Windows 10 frees a deleted name at once and writes FILE_DELETE when the last handle closes)
    reverse = [row("200-1", ["FILE_CREATE"], "notes.txt", 0), row("200-1", ["CLOSE"], "notes.txt", 0),
               row("201-1", ["FILE_CREATE"], "notes.txt", 30), row("200-1", ["FILE_DELETE"], "notes.txt", 30),
               row("200-1", ["FILE_DELETE", "CLOSE"], "notes.txt", 30),
               row("202-1", ["FILE_CREATE"], "notes.txt", 40)]       # a later file: not the old one's taker
    lives = {r["file"]: r for r in ops._lifecycles(iter(reverse), types.SimpleNamespace(summary={}, notes=[]))}
    assert lives["201-1"]["took_name_of"] == ("200-1: created with its name 0 s before its deleted record (written "
                                              "when its last handle closed: the name was already free)")
    assert lives["200-1"]["name_taken_by"] == "201-1, 0 s before this was deleted (the journal's order)"
    assert lives["200-1"]["deleted_as"].startswith("replaced: its name was taken by 201-1")
    assert lives["202-1"]["took_name_of"] is None
    # A name taken back more than a minute later is not a replacement
    late = [dict(r, _seconds=r["_seconds"] + (120 if r["file"] == "101-1" and "RENAME_NEW_NAME" in r["reasons"]
                                                  else 0)) for r in records]
    assert not any(r["took_name_of"] for r in ops._lifecycles(iter(late), types.SimpleNamespace(summary={}, notes=[])))
    # On the history fixture: one row per file, each file's names in order
    cli.main(["journal", str(image), "--lifecycles", "--format", "json"])
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(rows) == len({r["file"] for r in rows}) > 3000
    renamed = next(r for r in rows if len(json.loads(r["names"])) == 2)
    assert "RENAME_NEW_NAME" in renamed["reasons"] and renamed["records"] >= 2
    # --lifecycle-reason (the MCP server's round r1203, ask 7): whole lifecycles, where --reason keeps only the
    # matching records
    cli.main(["journal", str(image), "--lifecycles", "--lifecycle-reason", "rename_new_name", "--format", "json"])
    whole = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert whole and all("RENAME_NEW_NAME" in r["reasons"].split("|") for r in whole)
    assert {r["file"] for r in whole} == {r["file"] for r in rows if "RENAME_NEW_NAME" in r["reasons"].split("|")}
    by_file = {r["file"]: r for r in rows}
    assert all(r["records"] == by_file[r["file"]]["records"] for r in whole)          # every record, not just renames
    cli.main(["journal", str(image), "--lifecycles", "--reason", "RENAME_NEW_NAME", "--format", "json"])
    partial = {json.loads(line)["file"]: json.loads(line) for line in capsys.readouterr().out.splitlines()}
    assert any(partial[r["file"]]["records"] < r["records"] for r in whole)          # what --reason alone gives
    with pytest.raises(SystemExit, match="give --lifecycles"):
        cli.main(["journal", str(image), "--lifecycle-reason", "FILE_DELETE"])
    with pytest.raises(SystemExit, match='unknown reason "NOPE"'):
        cli.main(["journal", str(image), "--lifecycles", "--lifecycle-reason", "NOPE"])
    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    assert analysis.Analyses._options("journal", {"lifecycles": True, "lifecycle_reason": ["file_delete"]}
                                      ).lifecycle_reason == ["file_delete"]
    for bad in ({"lifecycle_reason": ["FILE_DELETE"]}, {"lifecycles": True, "lifecycle_reason": ["NOPE"]}):
        with pytest.raises(ApiError):
            analysis.Analyses._options("journal", bad)


def test_a_file_renamed_into_the_recycle_bin_is_recycled_though_the_bin_is_excluded(monkeypatch):
    """The MCP server's round r1110, item 9: a rename into $Recycle.Bin had no deleted_as "recycled", so an exclude of
    the bin dropped the deletion. The rename into a bin is seen before any filter; the lifecycle says "recycled",
    and whether it was deleted from the bin after."""
    from cdexp import ops

    where = {(5, 5): "/Users/alice/Documents", (9, 9): "/$Recycle.Bin/S-1-5-21-1-2-3-1001", (7, 7): "/RECYCLER/S-1",
             (6, 6): "/Users/alice/AppData/Local/Microsoft/Windows/Burn/Burn"}

    class Paths:
        def __init__(self, fs, live):
            pass

        def learn_ahead(self, record):
            pass

        learn = learn_ahead

        def path(self, record):
            return f"{where[record.parent]}/{record.name}"

        def before_delete(self, record):
            return None

        def file_now(self, ref):
            return None

    def rec(usn, reason, ref, parent, name, second):
        return journal.Record(usn, 1_793_000_000_000_000_000 + second * 10 ** 9, reason, ref, parent, name, 0, 0, 0, 2)
    records = [rec(1, 0x100, (40, 1), (5, 5), "secret.docx", 0),                          # FILE_CREATE
               rec(2, 0x1000, (40, 1), (5, 5), "secret.docx", 60),                        # RENAME_OLD_NAME
               rec(3, 0x2000, (40, 1), (9, 9), "$RAB12CD.docx", 60),                      # RENAME_NEW_NAME
               rec(4, 0x2000 | 0x80000000, (40, 1), (9, 9), "$RAB12CD.docx", 60),
               rec(5, 0x100, (41, 1), (5, 5), "plan.txt", 70),
               rec(6, 0x1000, (41, 1), (5, 5), "plan.txt", 80),
               rec(7, 0x2000, (41, 1), (7, 7), "Dc1.txt", 80),                            # XP's bin
               rec(8, 0x200 | 0x80000000, (41, 1), (7, 7), "Dc1.txt", 90),                # FILE_DELETE: emptied
               rec(9, 0x100, (42, 1), (5, 5), "other.txt", 95),
               rec(10, 0x200, (42, 1), (5, 5), "other.txt", 99),
               # The MCP server's round r1203, ask 7, as on the Data Leakage PC's file 74620-285: one file, two names
               # (a hard link in the Burn folder); the Burn name recycled, the Documents name wiped the next day
               rec(11, 0x100, (43, 1), (5, 5), "pic.jpg", 100),
               rec(12, 0x10000, (43, 1), (5, 5), "pic.jpg", 101),                         # HARD_LINK_CHANGE
               rec(13, 0x1000, (43, 1), (6, 6), "pic.jpg", 110),
               rec(14, 0x2000, (43, 1), (9, 9), "$RKXD1U3.jpg", 110),
               rec(15, 0x1000, (43, 1), (5, 5), "pic.jpg", 200),                          # the other name, renamed
               rec(16, 0x2000, (43, 1), (5, 5), "S9wQm9ff", 200),
               rec(17, 0x10000 | 0x80000000, (43, 1), (9, 9), "$RKXD1U3.jpg", 200),      # that name removed
               rec(18, 0x200 | 0x80000000, (43, 1), (9, 9), "$RKXD1U3.jpg", 260)]
    monkeypatch.setattr(journal, "Paths", Paths)
    monkeypatch.setattr(journal, "read", lambda volume, disk, log, counts: iter(records))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs", fs=types.SimpleNamespace(
        mft=types.SimpleNamespace(get=lambda path: None))), disk=None,
        index=types.SimpleNamespace(db=types.SimpleNamespace(execute=lambda *a: [])))
    for exclude in (None, ["/$Recycle.Bin/*", "/RECYCLER/*"]):
        opts = types.SimpleNamespace(rules=None, ref=None, name=None, reason=None, since=None, until=None,
                                     summary=False, lifecycles=True, exclude=exclude)
        result = ops.run_journal(session, opts, lambda m: None)
        lives = {r["file"]: r for r in result.rows}
        assert lives["40-1"]["deleted_as"].startswith(
            "recycled: moved into the Recycle Bin as /$Recycle.Bin/S-1-5-21-1-2-3-1001/$RAB12CD.docx at ")
        assert lives["40-1"]["deleted_as"].endswith("and not deleted from it in these records")
        assert lives["41-1"]["deleted_as"].endswith("Z (the bin emptied, or the item deleted there)")
        assert "then deleted from it at 2026-" in lives["41-1"]["deleted_as"]
        assert lives["42-1"]["deleted_as"] == "deleted"
        assert "one name only" not in lives["41-1"]["deleted_as"]
        linked = lives["43-1"]["deleted_as"]
        assert linked.startswith("recycled: moved into the Recycle Bin as /$Recycle.Bin/S-1-5-21-1-2-3-1001/"
                                 "$RKXD1U3.jpg at ") and "then deleted from it at " in linked
        assert "one name only: the file had another, a hard link outside the bin" in linked
        # its names there in a column, not in the sentence (the MCP server's round r1224)
        assert "(names_outside_bin: 2 path(s)), so it was not wholly recycled" in linked and "S9wQm9ff" not in linked
        assert json.loads(lives["43-1"]["names_outside_bin"]) == [
            {"path": f"/Users/alice/Documents/{name}", "last_seen": cli._time_full(records[14].time)}
            for name in ("pic.jpg", "S9wQm9ff")]
        assert all(lives[k]["names_outside_bin"] is None for k in ("40-1", "41-1", "42-1"))
        assert result.summary["deleted_as"] == {"recycled": 3, "deleted": 1}


def test_records_without_a_time_that_a_filter_leaves_out_are_counted(env, image, capsys, monkeypatch):
    read = journal.read

    def some_untimed(*args):
        for number, record in enumerate(read(*args)):
            yield dataclasses.replace(record, time=None) if number % 3 == 0 else record

    everything = _csv(capsys, str(image))
    monkeypatch.setattr(journal, "read", some_untimed)
    said = "record(s) otherwise as asked for have no time known in UTC: --since and --until leave them out"

    def run(*args):
        cli.main(["journal", str(image), *args])
        out, err = capsys.readouterr()
        return len(list(csv.DictReader(io.StringIO(out)))), [int(line.split(said)[0].split()[-1]) for line in err.splitlines() if said in line]

    untimed = (len(everything) + 2) // 3
    assert run() == (len(everything), [])
    named = [n for n, r in enumerate(everything) if "DATA_EXTEND" in r["reasons"]]
    gone = sum(n % 3 == 0 for n in named)
    assert 0 < gone < len(named)
    for window in (["--since", "2000-01-01"], ["--until", "2100-01-01"]):
        assert run(*window) == (len(everything) - untimed, [untimed])
        assert run("--reason", "DATA_EXTEND", *window) == (len(named) - gone, [gone])
    name = next(r["name"] for n, r in enumerate(everything) if n % 3 == 0)
    shown, left = run("--name", name, "--since", "2000-01-01")
    assert left and shown + left[0] == run("--name", name)[0]


def test_replacements_are_marked_on_records_outside_lifecycles(env, image, capsys):
    """The cdexp MCP server's round 31: took_name_of and name_taken_by on the journal's own rows too, found in its
    first pass over every record (so a filter does not hide the other file); and file_now on lifecycle rows."""
    from cdexp import ops

    def rec(ref, reason, name, second):
        return types.SimpleNamespace(ref=(ref, 1), parent=(5, 5), name=name, reason=reason,
                                     time=(1_793_000_000 + second) * 1_000_000_000)
    left, pairs = {}, {}
    show = lambda ref: f"{ref[0]}-{ref[1]}"           # noqa: E731
    for r in (rec(100, 0x100, "report.pdf", 0), rec(100, 0x200, "report.pdf", 9),
              rec(101, 0x1000, "report.pdf.crdownload", 9), rec(101, 0x2000, "report.pdf", 9)):
        ops._replacement(r, left, pairs, show)
    spot = ((5, 5), "report.pdf")
    assert pairs[((101, 1), spot, "took")] == "100-1: renamed to its name 0 s after it was deleted"
    assert pairs[((100, 1), spot, "gave")] == "101-1, 0 s after this was deleted"
    late, pairs = {}, {}
    for r in (rec(100, 0x200, "report.pdf", 0), rec(101, 0x100, "report.pdf", 120)):
        ops._replacement(r, late, pairs, show)
    assert pairs == {}                                 # a minute and more later: not a replacement
    # The cdexp MCP server's round 33, as Chrome wrote them on a Windows 10 image (the DFIR CTF 2021 001Win10.E01):
    # a plain download is one file renamed .tmp -> .crdownload -> its name, taking no other file's name; a download
    # again after the first copy was deleted takes the deleted copy's name.
    plain, pairs = {}, {}
    for r in (rec(200, 0x2000, "Unconfirmed 1.crdownload", 0), rec(200, 0x1000, "Unconfirmed 1.crdownload", 30),
              rec(200, 0x2000, "nmap-setup.exe", 30)):
        ops._replacement(r, plain, pairs, show)
    assert pairs == {}
    again, pairs = {}, {}
    for r in (rec(300, 0x200, "rockyou.txt.crdownload", 0), rec(301, 0x2000, "rockyou.txt.crdownload", 18)):
        ops._replacement(r, again, pairs, show)
    assert pairs[((301, 1), ((5, 5), "rockyou.txt.crdownload"), "took")] == \
        "300-1: renamed to its name 18 s after it was deleted"
    # the delete written after the new file took the name (the MCP server's eval round r1104)
    reverse, pairs = {}, {}
    for r in (rec(400, 0x100, "notes.txt", 0), rec(401, 0x100, "notes.txt", 30), rec(400, 0x200, "notes.txt", 30)):
        ops._replacement(r, reverse, pairs, show)
    assert pairs[((401, 1), ((5, 5), "notes.txt"), "took")] == ("400-1: created with its name 0 s before its deleted "
                                                                "record (written when its last handle closed: the "
                                                                "name was already free)")
    assert pairs[((400, 1), ((5, 5), "notes.txt"), "gave")] == "401-1, 0 s before this was deleted (the journal's order)"
    # On the history fixture: the columns are there on every row, and lifecycles say whether each file is there now
    cli.main(["journal", str(image), "--format", "json"])
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert all("took_name_of" in r and "name_taken_by" in r for r in rows)
    cli.main(["journal", str(image), "--lifecycles", "--format", "json"])
    lives = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert all(r["file_now"] for r in lives)


def test_lifecycles_mark_hard_links():
    """The cdexp MCP server's round 37: a file given a second name as a hard link (HARD_LINK_CHANGE), as on the DFIR
    CTF 2021 Windows 10 image: a driver's SET3D10.tmp linked into the driver store as hidusb.sys."""
    import types

    from cdexp import ops

    def row(time, reasons, path, file="45323-1"):
        return {"file": file, "time": f"2021-04-25T18:32:{time}.0000000Z", "_seconds": int(time), "reasons": reasons,
                "path": path, "name": path.rsplit("/", 1)[-1], "parent": "1-1", "file_now": None}
    rows = [row("20", ["FILE_CREATE", "CLOSE"], "/Windows/System32/drivers/SET3D10.tmp"),
            row("24", ["HARD_LINK_CHANGE", "CLOSE"], "/Windows/System32/drivers/SET3D10.tmp"),
            row("30", ["HARD_LINK_CHANGE", "CLOSE"],
                "/Windows/System32/DriverStore/FileRepository/input.inf_amd64_9a5968777b504367/hidusb.sys"),
            row("31", ["FILE_CREATE", "CLOSE"], "/other.txt", file="9-9")]
    result = types.SimpleNamespace(summary={}, notes=[])
    lives = {life["file"]: life for life in ops._lifecycles(rows, result)}
    assert json.loads(lives["45323-1"]["hard_links"]) == [
        "/Windows/System32/drivers/SET3D10.tmp",
        "/Windows/System32/DriverStore/FileRepository/input.inf_amd64_9a5968777b504367/hidusb.sys"]
    assert lives["9-9"]["hard_links"] is None
    assert any("hard_links lists the names its HARD_LINK_CHANGE records give" in n for n in result.notes)


def test_lifecycles_mark_the_renames_of_a_wiping_tool():
    """The cdexp MCP server's round r1224: SDelete renames a file 26 times before it deletes it, and a lifecycle said
    so only in its names."""
    import types

    from cdexp import ops

    def renames(file, names, step=0, parents=None):
        out = []
        for n, name in enumerate(names):
            parent = parents[n] if parents else "5-5"
            for reasons in (["RENAME_NEW_NAME"], ["CLOSE", "RENAME_NEW_NAME"]):
                out.append({"file": file, "time": f"t{n * step}", "_seconds": n * step, "reasons": reasons,
                            "path": f"/d/{name}", "name": name, "parent": parent, "file_now": None})
        return out
    wiped = [c * 6 + "." + c * 3 for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"]
    rows = [*renames("1-1", ["report.doc", *wiped]), *renames("2-1", wiped[:5], step=2),
            *renames("3-1", wiped[:4]),                                         # too few
            *renames("4-1", wiped[:8], step=3),                                 # too slow
            *renames("5-1", [f"app.log.{n}" for n in range(7, 13)]),            # a log's rotation: a length changes
            *renames("6-1", ["a.tmp", "b.tmp"] * 5),                            # two names, back and forth
            *renames("7-1", wiped[:6], parents=[f"{n}-1" for n in range(6)]),   # moved from folder to folder
            *renames("8-1", [*wiped[:7], "kept.txt"])]                          # a later rename does not undo it
    result = types.SimpleNamespace(summary={}, notes=[])
    lives = {life["file"]: life for life in ops._lifecycles(iter(rows), result)}
    assert {file for file, life in lives.items() if life["wipe_renames"]} == {"1-1", "2-1", "8-1"}
    assert lives["1-1"]["wipe_renames"].startswith("27 renames in 0 s, each to a new name of the same length "
                                                   "(report.doc to ZZZZZZ.ZZZ): as SDelete")
    assert lives["8-1"]["wipe_renames"].startswith("7 renames")
    assert result.summary["wipe_renames"] == 3 and any("does not say that a file was not wiped" in n for n in result.notes)
    assert set(lives["1-1"]) == set(ops.LIFECYCLE_COLUMNS)
    clean = types.SimpleNamespace(summary={}, notes=[])
    assert list(ops._lifecycles(iter(renames("3-1", wiped[:4])), clean)) and clean.summary["wipe_renames"] == 0
    assert any("no file was renamed as a wiping tool does" in n and "among the 8 new-name records" in n for n in clean.notes)
    unlooked = types.SimpleNamespace(summary={}, notes=[])          # a filter left the renames out
    rows = [dict(row, reasons=["CLOSE"]) for row in renames("1-1", wiped)]
    assert list(ops._lifecycles(iter(rows), unlooked)) and unlooked.summary["wipe_renames"] is None
    assert any("was not looked for" in n for n in unlooked.notes) and not any("no file was renamed" in n for n in unlooked.notes)


def test_lifecycles_mark_a_file_written_over_and_deleted_next():
    """SDelete wiped a file on a public image without renaming it: two records of an overwrite, then the delete."""
    import types

    from cdexp import ops

    def told(files, **more):
        rows = [{"file": file, "time": f"t{when}", "_seconds": when, "reasons": reasons.split("|"), "path": f"/d/{file}",
                 "name": file, "parent": "5-5", "file_now": None} for file, records in files.items() for when, reasons in records]
        result = types.SimpleNamespace(summary={}, notes=[])
        lives = list(ops._lifecycles(iter(rows), result))
        assert all(set(life) == set(ops.LIFECYCLE_COLUMNS) for life in lives)
        return {life["file"] for life in lives if life["overwritten_before_delete"]}, result
    over, gone = "DATA_OVERWRITE|CLOSE", "FILE_DELETE|CLOSE"
    marked, result = told({
        "sdelete": [(1, "FILE_CREATE|CLOSE"), (9, "DATA_OVERWRITE"), (9, over), (9.5, gone)],
        "closes": [(9, over), (11, gone)], "open": [(9, over), (9, "FILE_DELETE"), (10, gone)],
        "late": [(9, over), (11.5, gone)], "back": [(9, over), (8, gone)],
        "grown": [(9, "DATA_OVERWRITE|DATA_EXTEND|CLOSE"), (9, gone)], "kept": [(9, over)],
        "between": [(9, over), (9, "BASIC_INFO_CHANGE|CLOSE"), (9, gone)],
        "one change": [(9, over), (9, "DATA_TRUNCATION|FILE_DELETE|CLOSE")]})
    assert marked == {"sdelete", "closes", "open"} and result.summary["overwritten_before_delete"] == 3
    assert any(n.startswith("3 file(s) were written over in place") and "installers" in n for n in result.notes)
    marked, result = told({"kept": [(9, over)]})
    assert not marked and result.summary["overwritten_before_delete"] == 0
    assert not any("written over in place" in n for n in result.notes)
    marked, result = told({"a": [(3, "RENAME_NEW_NAME|CLOSE")], "b": [(7, gone)]})
    assert result.summary["overwritten_before_delete"] is None              # none was listed: not looked for
    assert any("the records listed go from t3 to t7" in n for n in result.notes)


def test_no_overwritten_file_is_not_said_where_not_every_file_was_gathered(monkeypatch):
    import types

    from cdexp.analyses import ntfs

    monkeypatch.setattr(ntfs, "MAX_LIFECYCLES", 1)
    rows = [{"file": file, "time": "t", "_seconds": 1, "reasons": reasons, "path": "/d/a", "name": "a", "parent": "5-5",
             "file_now": None} for file, reasons in (("1-1", ["DATA_OVERWRITE", "CLOSE"]), ("2-1", ["DATA_OVERWRITE", "CLOSE"]),
                                                     ("2-1", ["FILE_DELETE", "CLOSE"]))]
    result = types.SimpleNamespace(summary={}, notes=[])
    assert len(list(ntfs._lifecycles(iter(rows), result))) == 1 and result.summary["overwritten_before_delete"] is None


def test_no_wiped_file_is_not_said_of_files_that_were_not_gathered(monkeypatch):
    """Past the most files gathered a wiping tool's renames were dropped, and the summary said 0 (the Daybreak review,
    2026-12-25)."""
    import types

    from cdexp.analyses import ntfs

    wiped = ["secret.doc", *(c * 6 + "." + c * 3 for c in "ABCDEFGH")]

    def told(cap, first, last="RENAME_NEW_NAME"):
        monkeypatch.setattr(ntfs, "MAX_LIFECYCLES", cap)
        rows = [{"file": file, "time": f"t{n}", "_seconds": n, "reasons": [reason], "path": f"/d/{name}", "name": name,
                 "parent": "5-5", "file_now": None}
                for file, names, reason in (("1-1", first, "RENAME_NEW_NAME"), ("2-1", wiped, last)) for n, name in enumerate(names)]
        result = types.SimpleNamespace(summary={}, notes=[])
        assert len(list(ntfs._lifecycles(iter(rows), result))) == min(cap, 2)
        return result.summary["wipe_renames"], " ".join(result.notes)

    assert told(2, ["a"])[0] == 1
    count, notes = told(1, ["a"])
    assert count is None and "none among the files gathered, but more than 1 files have records listed" in notes
    assert "no file was renamed" not in notes and "9 records of files past the first 1 not gathered" in notes
    count, notes = told(1, wiped)
    assert count == 1 and "This is the least there are: more than 1 files" in notes
    count, notes = told(1, ["a"], last="CLOSE")             # the file left out was not renamed: nothing was missed
    assert count == 0 and "no file was renamed as a wiping tool does" in notes


def test_renames_past_the_most_held_are_said(env, image, capsys, monkeypatch):
    from cdexp.analyses import ntfs

    cli.main(["journal", str(image), "-v", "0"])
    assert "past the most held at once" not in capsys.readouterr().err
    monkeypatch.setattr(ntfs, "MAX_PENDING_RENAMES", 0)
    cli.main(["journal", str(image), "-v", "0"])
    assert re.search(r"[1-9][0-9]* rename records are past the most held at once \(0 files", capsys.readouterr().err)


def test_stat_takes_segment_sequence_and_refuses_a_reused_record(env, image, capsys):
    """The cdexp MCP server's eval round r1104: `stat @N` gave whatever MFT segment N held now, though the journal had
    named another file of it (N-SEQUENCE). @N-SEQUENCE is that file only while its record still holds it."""
    import argparse

    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto", rebuild=False))
    try:
        row = next(r for r in session.index.db.execute(
            "SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND ref > 30 ORDER BY ref LIMIT 1"))
        sequence = session.volume.fs.mft.get(row["ref"]).header.SequenceNumber
        assert session.entry(f"@{row['ref']}-{sequence}")["path"] == row["path"]
        with pytest.raises(SystemExit, match=f"MFT segment {row['ref']} now holds sequence {sequence} \\(in use\\), "
                                             f"not {sequence + 3}"):
            session.entry(f"@{row['ref']}-{sequence + 3}")
        assert session.entry_and_stream(f"@{row['ref']}-{sequence}")[0]["path"] == row["path"]
    finally:
        session.close()
    cli.main(["stat", str(image), f"@{row['ref']}-{sequence}"])
    assert row["name"] in capsys.readouterr().out
    with pytest.raises(SystemExit, match="used again since"):
        cli.main(["stat", str(image), f"@{row['ref']}-{sequence + 3}"])


def test_the_api_resolves_segment_sequence_only_with_the_volume(env, image):
    import argparse

    from cdexp.gui.state import ApiError, resolve_entry

    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto", rebuild=False))
    try:
        row = next(r for r in session.index.db.execute(
            "SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND ref > 30 ORDER BY ref LIMIT 1"))
        sequence = session.volume.fs.mft.get(row["ref"]).header.SequenceNumber
        assert resolve_entry(session.index, f"@{row['ref']}-{sequence}", None, session.volume)["path"] == row["path"]
        with pytest.raises(ApiError) as raised:
            resolve_entry(session.index, f"@{row['ref']}-{sequence + 3}", None, session.volume)
        assert raised.value.status == 404 and "used again since" in raised.value.message
        with pytest.raises(ApiError) as raised:
            resolve_entry(session.index, f"@{row['ref']}-{sequence}")          # no volume: refused, never guessed
        assert raised.value.status == 400
    finally:
        session.close()


def test_a_file_gone_with_no_delete_record_says_so():
    """The MCP server's round r1110b, item 5: a wiped file's lifecycle had deleted null though file_now said it was
    deleted, and nothing said why. deleted_as says no delete record is among those listed, and what it is after."""
    from cdexp import ops

    def row(file, reasons, name, second, now=None):
        return {"file": file, "reasons": reasons, "name": name, "parent": "5-5", "path": f"/Downloads/{name}",
                "time": f"2026-10-24T10:00:{second:02d}Z", "_seconds": 1_793_000_000 + second, "file_now": now}
    gone = "deleted; its MFT record now holds another file (sequence 8)"
    records = [row("74418-7", ["FILE_CREATE"], "ie11.exe", 0, gone), row("74418-7", ["DATA_OVERWRITE", "CLOSE"],
                                                                         "ie11.exe", 5, gone),
               row("9-1", ["FILE_CREATE"], "kept.txt", 6, "on the volume")]
    result = types.SimpleNamespace(summary={}, notes=[])
    lives = {r["file"]: r for r in ops._lifecycles(iter(records), result)}
    said = lives["74418-7"]["deleted_as"]
    assert lives["74418-7"]["deleted"] is None and said.startswith("no delete record: the file is gone")
    assert "after 2026-10-24T10:00:05Z, its last record" in said
    assert lives["9-1"]["deleted_as"] is None and result.summary["deleted_as"] == {"no delete record": 1}


def test_a_replacement_is_seen_though_the_other_files_records_are_filtered_out(monkeypatch):
    """The MCP server's round r1110c, item 2: Chrome's zero-length placeholder download.jpg was "deleted" in a
    listing of delete records only, though the download was renamed onto its name the same second: the rename's
    record was not among those listed. The pass over every record, before the filters, knows; the lifecycle uses it."""
    from cdexp import ops

    class Paths:
        def __init__(self, fs, live):
            pass

        def learn_ahead(self, record):
            pass

        learn = learn_ahead

        def path(self, record):
            return f"/Users/u/Downloads/{record.name}"

        def before_delete(self, record):
            return None

        def file_now(self, ref):
            return None

    def rec(usn, reason, ref, name, second):
        return journal.Record(usn, 1_793_000_000_000_000_000 + second * 10 ** 9, reason, ref, (5, 5), name, 0, 0, 0, 2)
    records = [rec(1, 0x100, (32433, 9), "download.jpg", 0),                      # the placeholder
               rec(2, 0x100, (40, 1), "Unconfirmed 1.crdownload", 0),
               rec(3, 0x200 | 0x80000000, (32433, 9), "download.jpg", 1),         # deleted
               rec(4, 0x1000, (40, 1), "Unconfirmed 1.crdownload", 1),
               rec(5, 0x2000 | 0x80000000, (40, 1), "download.jpg", 1)]           # the download takes its name
    monkeypatch.setattr(journal, "Paths", Paths)
    monkeypatch.setattr(journal, "read", lambda volume, disk, log, counts: iter(records))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs", fs=types.SimpleNamespace(
        mft=types.SimpleNamespace(get=lambda path: None))), disk=None,
        index=types.SimpleNamespace(db=types.SimpleNamespace(execute=lambda *a: [])))
    opts = types.SimpleNamespace(rules=None, ref=None, name=None, reason=["FILE_DELETE"], since=None, until=None,
                                 summary=False, lifecycles=True)
    (life,) = list(ops.run_journal(session, opts, lambda m: None).rows)
    assert life["file"] == "32433-9" and life["name_taken_by"].startswith("40-1, 0 s after this was deleted")
    assert life["deleted_as"].startswith("replaced: its name was taken by 40-1")


def test_a_file_restored_from_the_bin_is_not_recycled(monkeypatch):
    """The adversarial review of 2026-11-12: a file moved to the bin, restored ten seconds later and deleted an hour
    after read "recycled ... deleted from it"; one restored and never deleted read "recycled" though it is live."""
    from cdexp import ops

    where = {(5, 5): "/Users/alice/Documents", (9, 9): "/$Recycle.Bin/S-1-5-21-1-2-3-1001"}

    class Paths:
        def __init__(self, fs, live):
            pass

        def learn_ahead(self, record):
            pass

        learn = learn_ahead

        def path(self, record):
            return f"{where[record.parent]}/{record.name}"

        def before_delete(self, record):
            return None

        def file_now(self, ref):
            return "on the volume" if ref == (50, 1) else None

    def rec(usn, reason, ref, parent, name, second):
        return journal.Record(usn, 1_793_000_000_000_000_000 + second * 10 ** 9, reason, ref, parent, name, 0, 0, 0, 2)
    records = []
    for ref, name, deleted in (((40, 1), "secret.docx", True), ((50, 1), "kept.txt", False)):
        records += [rec(len(records) + 1, 0x100, ref, (5, 5), name, 0),
                    rec(len(records) + 2, 0x1000, ref, (5, 5), name, 20),
                    rec(len(records) + 3, 0x2000 | 0x80000000, ref, (9, 9), "$RAB12CD", 20),        # into the bin
                    rec(len(records) + 4, 0x1000, ref, (9, 9), "$RAB12CD", 30),
                    rec(len(records) + 5, 0x2000 | 0x80000000, ref, (5, 5), name, 30)]              # and out again
        if deleted:
            records.append(rec(len(records) + 1, 0x200 | 0x80000000, ref, (5, 5), name, 3630))
    monkeypatch.setattr(journal, "Paths", Paths)
    monkeypatch.setattr(journal, "read", lambda volume, disk, log, counts: iter(records))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs", fs=types.SimpleNamespace(
        mft=types.SimpleNamespace(get=lambda path: None))), disk=None,
        index=types.SimpleNamespace(db=types.SimpleNamespace(execute=lambda *a: [])))
    opts = types.SimpleNamespace(rules=None, ref=None, name=None, reason=None, since=None, until=None,
                                 summary=False, lifecycles=True)
    result = ops.run_journal(session, opts, lambda m: None)
    lives = {r["file"]: r for r in result.rows}
    said = lives["40-1"]["deleted_as"]
    assert said.startswith("deleted: not from the Recycle Bin; it had been in the bin as /$Recycle.Bin/")
    assert "moved out of it to /Users/alice/Documents/secret.docx" in said
    assert {life["names_outside_bin"] for life in lives.values()} == {None}      # back out of the bin: not such names
    assert lives["50-1"]["deleted_as"] is None and result.summary["deleted_as"] == {"deleted": 1}


def test_a_file_deleted_inside_a_recycle_bin_with_no_rename_of_its_own_reads_recycled():
    """The adversarial review's open suspicion (2026-11-12): a recycled folder is renamed into the bin, its files are
    not, so when the bin was emptied they read as a plain "deleted", as if deleted where the user kept them."""
    from cdexp import ops

    def life(path, taken=None):
        return {"path": path, "deleted": "2026-01-02T03:04:05Z", "name_taken_by": taken, "last": None}
    inside = ops._deleted_as(life("/$Recycle.Bin/S-1-5-21-1-2-3-1001/$RABCDEF/plans/notes.txt"))
    assert inside.startswith("recycled: deleted from inside a Recycle Bin") and "the folder was recycled" in inside
    assert "An inference" in inside
    direct = ops._deleted_as(life("/$Recycle.Bin/S-1-5-21-1-2-3-1001/$IABCDEF.txt"))
    assert direct.startswith("recycled:") and "the folder was recycled" not in direct and "$I records" in direct
    # Windows 9x has no owner's folder under RECYCLED; NT to XP has one under RECYCLER
    assert "the folder was recycled" in ops._deleted_as(life("/RECYCLED/DC1/a.txt"))
    assert "the folder was recycled" not in ops._deleted_as(life("/RECYCLED/DC1.txt"))
    assert "the folder was recycled" in ops._deleted_as(life("/RECYCLER/S-1-5-21-1-2-3-500/Dc1/a.txt"))
    # elsewhere it is as before, and a folder merely named like a bin deeper in the tree is not one
    assert ops._deleted_as(life("/Users/a/notes.txt")) == "deleted"
    assert ops._deleted_as(life("/Users/a/Recycled/notes.txt")) == "deleted"
    assert ops._deleted_as(life("/$Recycle.Bin/S-1-5-21-1-2-3-1001/$RA/b.txt", "5-1")).startswith("replaced")
    assert "\x1b" not in ops._deleted_as(life("/$Recycle.Bin/S-1/$RA/a\x1b[31m.txt"))


def test_a_file_gone_with_no_delete_record_says_when_its_last_name_was_in_a_recycle_bin():
    """The MCP server's round r1205, item 11: a recycled folder's files, gone with no FILE_DELETE among the records,
    read as a plain "no delete record", as if they had gone from where the user kept them."""
    from cdexp import ops

    def gone(path):
        return {"path": path, "deleted": None, "file_now": "deleted (record reused)", "name_taken_by": None,
                "last": "2026-01-02T03:04:05Z"}
    inside = ops._deleted_as(gone("/$Recycle.Bin/S-1-5-21-1-2-3-1001/$RABCDEF/plans/notes.txt"))
    assert inside.startswith("no delete record:") and "its last name was in a Recycle Bin" in inside
    assert "the folder was recycled" in inside and inside.endswith("An inference from where it lay")
    item = ops._deleted_as(gone("/$Recycle.Bin/S-1-5-21-1-2-3-1001/$RABCDEF.txt"))
    assert "its last name was in a Recycle Bin" in item and "the folder was recycled" not in item
    assert "the folder was recycled" in ops._deleted_as(gone("/RECYCLED/DC1/a.txt"))
    plain = ops._deleted_as(gone("/Users/a/Recycled/notes.txt"))      # a folder merely named so: as before
    assert plain.startswith("no delete record:") and "Recycle Bin" not in plain
    assert "\x1b" not in ops._deleted_as(gone("/$Recycle.Bin/S-1/$RA/a\x1b[31m.txt"))


def test_lifecycle_reason_counts_only_the_lifecycles_it_keeps():
    """The MCP server's round r1204 (W10 run 3): with lifecycle_reason, summary.deleted_as counted every lifecycle
    gathered, those the filter left out included."""
    from cdexp import ops

    lives = [{"reasons": "FILE_CREATE|FILE_DELETE", "deleted_as": "deleted"},
             {"reasons": "RENAME_NEW_NAME", "deleted_as": "recycled: moved into the Recycle Bin as ..."},
             {"reasons": "FILE_CREATE", "deleted_as": None},
             {"reasons": "RENAME_NEW_NAME|FILE_DELETE", "deleted_as": "replaced: its name was taken by 9-9"}]
    result = types.SimpleNamespace(summary={"deleted_as": {"deleted": 1, "recycled": 1, "replaced": 1}}, notes=[])
    kept = list(ops._lifecycles_with(iter(lives), result, ["file_delete"]))
    assert len(kept) == 2 and result.summary["lifecycles_kept"] == 2
    assert result.summary["deleted_as"] == {"deleted": 1, "replaced": 1}            # not the recycled one left out
    none = types.SimpleNamespace(summary={"deleted_as": {"recycled": 1}}, notes=[])
    list(ops._lifecycles_with(iter(lives[2:3]), none, ["file_create"]))
    assert "deleted_as" not in none.summary


def test_a_short_v3_record_and_a_page_across_two_runs_are_handled():
    """The engineering review's D-411 (2026-12-15): parse unpacked a version 3 record's 76-byte fixed part when its
    length said 60-75 (struct.error, the analysis ended); and read() parsed each cluster run alone, so with clusters
    under 4 KiB a record across two runs was lost. A short record is skipped; runs are read as one stretch."""
    import types

    v2 = _record(2, "a" * 1966, 1, 1, 0x100)                     # 4032 bytes
    short_v3 = struct.pack("<IHH", 64, 3, 0) + b"\0" * 56         # says 64 bytes: shorter than version 3's 76
    counts = Counter()
    assert [r.name for r in journal.parse(v2 + short_v3, counts)] == ["a" * 1966]
    # $J of 8 KiB in 1 KiB clusters, two runs (3 + 5 clusters); a record at 3000 runs across the boundary at 3072
    data = bytearray(8192)
    first = _record(2, "f" * 1470, 6, 5, 0x100)                  # 3000 bytes: records are packed from the page's start
    across = _record(2, "across.txt", 7, 5, 0x100)
    assert len(first) == 3000
    data[:3000] = first
    data[3000:3000 + len(across)] = across
    record = types.SimpleNamespace(dataruns=lambda name: [(100, 3), (500, 5)], open=lambda name: io.BytesIO(bytes(data)))
    fs = types.SimpleNamespace(cluster_size=1024, mft=types.SimpleNamespace(get=lambda path: record))
    volume = types.SimpleNamespace(fs=fs, is_contiguous=False)
    found = [r.name for r in journal.read(volume, None, lambda m: None, Counter())]
    assert found == ["f" * 1470, "across.txt"]


def test_a_refs_own_records_and_its_childrens_are_counted_apart(env, image, capsys):
    """The MCP server's round r1220: --ref of a folder gave its own 3 records and none of its files', with no word
    whether it was empty or the filter does not take children. The note counts the two apart."""
    renamed = _csv(capsys, str(image), "--name", "g1000.txt", "--reason", "RENAME_NEW_NAME")
    folder, file_ref = renamed[0]["parent"], renamed[0]["file"]
    cli.main(["journal", str(image), "--ref", folder])
    out = capsys.readouterr()
    rows = list(csv.DictReader(io.StringIO(out.out)))
    children = sum(1 for r in rows if r["parent"] == folder)
    own = sum(1 for r in rows if r["file"] == folder)
    assert children and f"--ref {folder}: {own} record(s) of the " in out.err
    assert f"; {children} of files in it (records whose parent it is)" in out.err
    assert "no file was made in it" not in out.err
    cli.main(["journal", str(image), "--ref", file_ref])
    err = capsys.readouterr().err
    assert f"--ref {file_ref}: " in err and "of the file itself" in err


def test_a_refs_renames_are_counted_and_none_are_folded(env, image, capsys):
    """The MCP server's round r1220: SDelete's renames, expected and not shown, read as perhaps collapsed. The --ref
    note counts the file's records in the journal and its renames before any filter (by RENAME_OLD_NAME, which is
    not carried onto later records, as RENAME_NEW_NAME is), and says all are listed only when they are (the commit
    security review: a filter it did not name, --under, could leave records out under that claim)."""
    renamed = _csv(capsys, str(image), "--name", "g1000.txt", "--reason", "RENAME_NEW_NAME")
    file_ref = renamed[0]["file"]
    cli.main(["journal", str(image), "--ref", file_ref])
    out = capsys.readouterr()
    rows = list(csv.DictReader(io.StringIO(out.out)))
    own = [r for r in rows if r["file"] == file_ref]
    renames = sum(1 for r in own if "RENAME_OLD_NAME" in r["reasons"])
    assert renames and f"--ref {file_ref}: {len(own)} record(s) of the file itself, of {len(own)} the journal has; " \
        f"{renames} rename(s) in those, counted before any filter; every one is listed" in out.err
    for extra in (["--closes-only"], ["--under", "/no such folder"]):
        cli.main(["journal", str(image), "--ref", file_ref, *extra])
        err = capsys.readouterr().err
        assert f"of {len(own)} the journal has; {renames} rename(s) in those" in err and \
            "the filters leave some out" in err, (extra, err)


def test_the_records_listed_and_in_the_journal_are_fields(env, image):
    """The MCP server's list of notes it still matched by their words (2026-12-19, item 5): "N of M records listed"
    as summary.listed and summary.journal_records."""
    import argparse
    import types as _types

    from cdexp import ops
    from cdexp.gui.analysis import KINDS

    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto", rebuild=False))
    try:
        opts = dict(KINDS["journal"][1], name="g1000.txt")
        result = ops.run_journal(session, _types.SimpleNamespace(**opts), lambda m: None)
        rows = list(result.rows)
    finally:
        session.close()
    assert result.summary["listed"] == len(rows) > 0
    assert result.summary["journal_records"] > len(rows)
    assert f"{len(rows)} of {result.summary['journal_records']} records listed" in result.notes


def test_lifecycles_under_a_folder_follow_its_files_out_of_it(monkeypatch):
    """The MCP server's round r1224 (r1216 before it): with --under, a file moved out of the folder and deleted, or
    one whose folder was recycled and the bin emptied, had a lifecycle that stopped at the folder's edge. The real
    Paths, over made records."""
    from cdexp import ops

    live = [(30, "/Users/a/Documents"), (31, "/$Recycle.Bin/S-1-5-21-1-2-3-1001"), (32, "/Users/a/Desktop")]
    folder = journal.DIRECTORY

    def rec(reason, ref, parent, name, second, attributes=0):
        return journal.Record(second, 1_793_000_000_000_000_000 + second * 10 ** 9, reason, ref, parent, name,
                              attributes, 0, 0, 2)
    docs, binned, desk, plans, sub = (30, 1), (31, 1), (32, 1), (50, 1), (51, 1)
    records = [rec(0x100, plans, docs, "Plans", 1, folder), rec(0x100, sub, plans, "sub", 2, folder),
               rec(0x100, (40, 1), plans, "a.txt", 3), rec(0x100, (41, 1), sub, "b.txt", 4),
               rec(0x100, (42, 1), docs, "moved.txt", 5), rec(0x100, (43, 1), desk, "never.txt", 6),
               rec(0x1000, (42, 1), docs, "moved.txt", 10), rec(0x2000 | 0x80000000, (42, 1), desk, "moved.txt", 10),
               rec(0x200, (42, 1), desk, "moved.txt", 11), rec(0x200, (43, 1), desk, "never.txt", 12),
               rec(0x1000, plans, docs, "Plans", 20, folder),
               rec(0x2000 | 0x80000000, plans, binned, "$RAB12CD", 20, folder),
               rec(0x200, (40, 1), plans, "a.txt", 30),                      # deleted in the bin, with a record
               rec(0x200, (44, 1), sub, "old.txt", 31),                      # its only record: older than the journal
               rec(0x200, (45, 1), binned, "$RZZZZZZ.txt", 32)]              # recycled from where, not known
    monkeypatch.setattr(journal, "read", lambda volume, disk, log, counts: iter(records))
    header = types.SimpleNamespace(header=types.SimpleNamespace(SequenceNumber=1, Flags=1))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs", fs=types.SimpleNamespace(
        mft=types.SimpleNamespace(get=lambda path: header))), disk=None,
        index=types.SimpleNamespace(db=types.SimpleNamespace(
            execute=lambda sql, *a: [] if "ref = ?" in sql else live)))

    def lives(under, lifecycles=True):
        opts = types.SimpleNamespace(rules=None, ref=None, name=None, reason=None, since=None, until=None,
                                     summary=False, lifecycles=lifecycles, under=under)
        result = ops.run_journal(session, opts, lambda m: None)
        return list(result.rows), result

    rows, result = lives("/users/a/documents")
    found = {r["file"]: r for r in rows}
    assert set(found) == {"50-1", "51-1", "40-1", "41-1", "42-1", "44-1"}               # not 43 and 45, never in it
    assert found["42-1"]["path"] == "/Users/a/Desktop/moved.txt" and found["42-1"]["deleted_as"] == "deleted"
    in_bin = "/$Recycle.Bin/S-1-5-21-1-2-3-1001/$RAB12CD"
    for ref, name in (("40-1", "a.txt"), ("44-1", "sub/old.txt")):
        assert found[ref]["path"] == f"{in_bin}/{name}" and found[ref]["deleted"]
        assert found[ref]["deleted_as"].startswith("recycled: deleted from inside a Recycle Bin")
    with_it = found["41-1"]["deleted_as"]
    assert with_it.startswith("recycled with its folder: /Users/a/Documents/Plans was moved into the Recycle Bin at ")
    assert f"puts this file at {in_bin}/sub/b.txt" in with_it and "No record listed deletes it" in with_it
    assert found["50-1"]["deleted_as"].startswith("recycled: moved into the Recycle Bin")
    assert any("followed from then on" in n for n in result.notes)
    assert result.summary["deleted_as"]["recycled with its folder"] == 2                # b.txt and the folder sub
    # the folder named is itself the one recycled; and records, not lifecycles, stay those in the folder
    assert {r["file"] for r in lives("/Users/a/Documents/Plans")[0]} == {"51-1", "40-1", "41-1", "44-1"}
    plain, result = lives("/Users/a/Documents", lifecycles=False)
    assert all(r["path"].startswith("/Users/a/Documents/") for r in plain)
    assert not any("followed from then on" in n for n in result.notes)


def test_the_journals_times_are_clock_corrected(env, image, monkeypatch, capsys):
    """The MCP server's round r1225: journal had no --clock-corrected. A record written on a clock an hour fast keeps
    its time, with the corrected one beside it, in the rows and in the CSV; every other column stays as it was."""
    from cdexp import ops
    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    session = cli.Session(types.SimpleNamespace(disk=str(image), volume="0"))
    base = dict(rules=None, ref=None, name=None, reason=None, since=None, until=None, summary=False)

    def run(**given):
        result = ops.run_journal(session, types.SimpleNamespace(**{**base, **given}), lambda m: None)
        rows = list(result.rows)
        return rows, result
    plain, _ = run()
    # by the image's own times: the first record's second is inside the wrong clock's stretch, the last's is not
    first, last = plain[0]["time"], plain[-1]["time"]
    assert first[:19] < last[:19]
    change = {"large": True, "wrong_since": first[:19] + "Z", "old_time": first, "jump_seconds": -3600.0,
              "logged_again": 0, "record": 7, "log": "System"}
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: types.SimpleNamespace(rows=[change], summary={}))
    rows, result = run(clock_corrected=True)
    assert [{k: v for k, v in r.items() if k not in ops.CORRECTED_COLUMNS} for r in rows] == plain
    assert cli._when(rows[0]["time"]) - cli._when(rows[0]["time_corrected"]) == 3600 * 10**9
    assert rows[0]["clock_note"].startswith("time -3600 s (clock change, record 7)")
    assert rows[-1]["time_corrected"] is None and "clock here is not known" in rows[-1]["clock_note"]
    table = list(csv.DictReader(io.StringIO("".join(result.renderers["csv"](iter(rows), {})))))
    assert table[0]["time_corrected"] == rows[0]["time_corrected"] and table[0]["clock_note"] == rows[0]["clock_note"]
    assert [c for c, _ in result.columns][-3:] == ops.CORRECTED_COLUMNS and "bodyfile" not in result.renderers
    assert result.summary["clock_corrected"]["corrected"] >= 1
    for with_it in ("summary", "lifecycles"):
        with pytest.raises(SystemExit, match="not with --summary or --lifecycles"):
            run(clock_corrected=True, **{with_it: True})
        with pytest.raises(ApiError, match="not with summary or lifecycles"):
            analysis.Analyses._options("journal", {"clock_corrected": True, with_it: True})
    with pytest.raises(ApiError, match="true or false"):
        analysis.Analyses._options("journal", {"clock_corrected": 1})
    assert analysis.Analyses._options("journal", {"clock_corrected": True}).clock_corrected is True
    with pytest.raises(SystemExit, match="bodyfile"):
        cli.main(["journal", str(image), "-v", "0", "--clock-corrected", "--format", "bodyfile"])
    session.close()


def test_a_posix_delete_says_where_the_file_was_and_a_record_where_its_file_is(monkeypatch):
    """The MCP server's round r1225: Windows 10 deletes a file by renaming it into $Extend\\$Deleted under a name of
    digits, so its last records named no file an examiner would know, --under its folder lost them, and deleted_as
    judged the digits. And a file still there had its path of then, not today's."""
    from cdexp import ops

    live = [(30, "/Users/a/Documents"), (31, "/$Recycle.Bin/S-1-5-21-1-2-3-1001"), (11, "/$Extend"),
            (28, "/$Extend/$Deleted")]
    now = {60: ["/Users/a/Documents/new.txt"], 61: ["/A/link.txt", "/Users/a/Documents/same.txt"]}
    folder, close = journal.DIRECTORY, 0x80000000

    def rec(reason, ref, parent, name, second, attributes=0):
        return journal.Record(second, 1_793_000_000_000_000_000 + second * 10 ** 9, reason, ref, parent, name,
                              attributes, 0, 0, 2)

    def unlink(ref, parent, name, second, attributes=0):
        digits = f"0001{ref[0]:020X}"
        return [rec(0x1000, ref, parent, name, second, attributes), rec(0x2000, ref, gone, digits, second, attributes),
                rec(0x2200 | close, ref, gone, digits, second, attributes)]
    docs, binned, gone, sub = (30, 1), (31, 1), (28, 1), (50, 1)
    records = [
        *unlink((40, 1), docs, "a.txt", 1), *unlink((41, 1), docs, "big.iso.crdownload", 2),
        *unlink((42, 1), binned, "$RAB12CD.txt", 3),                                    # its move there: before the journal
        *unlink((43, 1), sub, "inside.txt", 4),                                         # its folder deleted first: below
        rec(0x200 | close, (44, 1), sub, "kept-name.txt", 5), *unlink(sub, docs, "sub", 6, folder),
        rec(0x2200 | close, (45, 1), gone, "0001000000000000000000FF", 7),              # the rename is lost
        rec(0x1, (60, 1), docs, "old.txt", 8), rec(0x1, (61, 1), docs, "same.txt", 9),
        rec(0x1000, (46, 1), docs, "c.txt", 10), rec(0x2000 | close, (46, 1), binned, "$RCCCCCC.txt", 10),
        *unlink((46, 1), binned, "$RCCCCCC.txt", 11)]                                   # recycled, then the bin emptied
    monkeypatch.setattr(journal, "read", lambda volume, disk, log, counts: iter(records))
    header = types.SimpleNamespace(header=types.SimpleNamespace(SequenceNumber=1, Flags=1))
    free = types.SimpleNamespace(header=types.SimpleNamespace(SequenceNumber=2, Flags=0))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs", fs=types.SimpleNamespace(
        mft=types.SimpleNamespace(get=lambda at: free if at in range(40, 60) else header))), disk=None,
        index=types.SimpleNamespace(db=types.SimpleNamespace(
            execute=lambda sql, *a: [(p,) for p in now.get(a[0][0], [])] if "ref = ?" in sql else live)))

    def run(**given):
        opts = types.SimpleNamespace(**{**dict(rules=None, ref=None, name=None, reason=None, since=None, until=None,
                                               summary=False, lifecycles=False, under=None), **given})
        result = ops.run_journal(session, opts, lambda m: None)
        return list(result.rows), result

    rows, result = run()
    last = {r["file"]: r for r in rows}
    was = {ref: r["path_before_delete"] for ref, r in last.items()}
    d = "/Users/a/Documents"
    assert was == {"40-1": f"{d}/a.txt", "41-1": f"{d}/big.iso.crdownload", "43-1": f"{d}/sub/inside.txt",
                   "42-1": "/$Recycle.Bin/S-1-5-21-1-2-3-1001/$RAB12CD.txt", "50-1": f"{d}/sub", "45-1": None,
                   "44-1": f"{d}/sub/kept-name.txt" if last["44-1"]["path"].startswith("/$Extend") else None,
                   "46-1": "/$Recycle.Bin/S-1-5-21-1-2-3-1001/$RCCCCCC.txt", "60-1": None, "61-1": None}
    assert last["40-1"]["path"].startswith("/$Extend/$Deleted/0001") and rows[0]["path_before_delete"] is None
    counts = result.summary["deleted_folder_rows"]
    assert counts["rows"] - counts["path_before_delete"] == 1
    assert any("path_before_delete gives where the file was, for" in n for n in result.notes)
    # where the file is now, the record's own path when it still has that name; none for a deleted file
    assert last["60-1"]["path_now"] == f"{d}/new.txt" and last["61-1"]["path_now"] == f"{d}/same.txt"
    assert last["40-1"]["path_now"] is None
    # its delete is a record of the folder it was in
    assert {r["file"] for r in run(under=d)[0] if "FILE_DELETE" in r["reasons"]} >= {"40-1", "41-1", "43-1", "50-1"}
    # and an exclude of that folder leaves its delete out too: 981 of 994 rows were of the folder left out
    kept, result = run(exclude=[f"{d}/*"])
    assert {r["file"] for r in kept if "FILE_DELETE" in r["reasons"]} == {"42-1", "45-1", "46-1"}
    left_out = len([r for r in rows if (r["path_before_delete"] or "").startswith(d + "/")])
    assert left_out and any(n.startswith(f"{left_out} record(s) with a path in /$Extend/$Deleted left out") for n in result.notes)
    assert not any("left out, as the path" in n for n in run(exclude=["/nowhere/*"])[1].notes)
    lives = {r["file"]: r for r in run(lifecycles=True)[0]}
    assert lives["40-1"]["path_before_delete"] == f"{d}/a.txt" and lives["60-1"]["path_now"] == f"{d}/new.txt"
    assert lives["41-1"]["deleted_as"].startswith("download placeholder")
    assert lives["42-1"]["deleted_as"].startswith("recycled: deleted from inside a Recycle Bin, at /$Recycle.Bin/")
    emptied = lives["46-1"]
    assert "then deleted from it at" in emptied["deleted_as"] and emptied["names_outside_bin"] is None


MFT = 65536 + 68176 * 4096          # where history.vhd's $MFT starts; its records are of 1,024 bytes


def _damaged(image, path, *changes):
    """A copy of the image with (file record, offset in it, or None for the name $UsnJrnl, bytes) put in."""
    raw = bytearray(image.read_bytes())
    for record, at, put in changes:
        start = MFT + record * 1024
        if at is None:
            at = raw[start:start + 1024].index("$UsnJrnl".encode("utf-16-le"))
        raw[start + at:start + at + len(put)] = put
    path.write_bytes(raw)
    return str(path)


def test_a_journal_that_cannot_be_looked_up_is_not_said_to_be_none(image, env):
    """(The cdexp MCP server's list, 2026-12-26, found by reading the code.) Any error of the lookup was taken for "this
    volume has no change journal"."""
    with pytest.raises(SystemExit) as failed:
        cli.main(["journal", _damaged(image, env / "own.vhd", (36, 0, b"XXXX"))])
    assert "is not known: it could not be looked up (Invalid MFT record" in str(failed.value)
    assert "has no change journal" not in str(failed.value)


@pytest.mark.parametrize("change,said", [
    ((11, 0, b"XXXX"), "looking it up in the folder $Extend failed (Invalid MFT record"),
    ((11, 510, b"\x99\x99"), "looking it up in the folder $Extend failed (Fixup"),
    ((11, 0x38, b"\xff" * 8), "looking it up in the folder $Extend failed (No such"),
    ((11, None, b"q"), "the folder $Extend does not list it: the folder's list is damaged or was changed"),
])
def test_a_journal_is_read_by_its_own_record_where_extend_is_damaged(image, env, capsys, change, said):
    cli.main(["journal", str(image)])
    whole = capsys.readouterr()
    path = _damaged(image, env / "extend.vhd", change)
    cli.main(["journal", path])
    got = capsys.readouterr()
    usns = [[r["usn"] for r in csv.DictReader(io.StringIO(o))] for o in (whole.out, got.out)]
    assert usns[0] == usns[1] and len(usns[0]) > 16_000
    assert "read by its own file record, 36, which is in use" in got.err and said in got.err
    assert "its own file record" not in whole.err
    cli.main(["check-times", path, "--only", "usn"])
    got = capsys.readouterr()
    assert "read by its own file record, 36" in got.err and "not readable" not in got.out


def test_a_volume_opened_without_its_journal_says_where_it_is_looked_for(image, env, capsys):
    """(The cdexp MCP server's list, 2026-12-27.) The index said only "not read, the change journal" of one that `journal`
    then read whole."""
    path = _damaged(image, env / "opened.vhd", (11, 0, b"\xff" * 1024))
    cli.main(["index", path])
    said = next(line for line in capsys.readouterr().err.splitlines() if "not read, the change journal ($UsnJrnl): " in line)
    assert said.endswith("; `journal` looks for it by its own file record too")
    cli.main(["journal", path])
    assert len(capsys.readouterr().out.splitlines()) > 900


def test_a_file_elsewhere_with_the_journals_name_is_not_the_journal(image, env, monkeypatch):
    """(The commit security review.) Anyone can call a file $UsnJrnl and give it a stream $J. The two messages are what the
    feature journal-absence-known promises (the Codex review of the MCP server, 2026-12-27)."""
    from cdexp.gui import server

    assert "journal-absence-known" in server.FEATURES
    raw = image.read_bytes()
    own = MFT + 36 * 1024
    name = raw[own:own + 1024].index("$UsnJrnl".encode("utf-16-le"))
    assert struct.unpack_from("<Q", raw, own + name - 66)[0] & 0xFFFFFFFFFFFF == 11
    root = struct.pack("<Q", 5 | 5 << 48)                           # its folder is now the volume's root
    path = _damaged(image, env / "decoy.vhd", (11, None, b"q"), (36, name - 66, root))
    with pytest.raises(SystemExit) as failed:
        cli.main(["journal", path])
    assert str(failed.value).startswith("this volume has no change journal: ")
    assert str(failed.value).endswith("and is not it: /$UsnJrnl")
    monkeypatch.setattr(journal, "MAX_NAMESAKES", 0)                # more of them than are looked at: that is no "none"
    with pytest.raises(SystemExit) as failed:
        cli.main(["journal", path])
    assert "is not known" in str(failed.value) and "has no change journal" not in str(failed.value)
    path = _damaged(image, env / "both.vhd", (11, 0, b"XXXX"), (36, name - 66, root))
    with pytest.raises(SystemExit) as failed:                       # $Extend was not read: it is not known either
        cli.main(["journal", path])
    assert "is not known" in str(failed.value) and "has no change journal" not in str(failed.value)
