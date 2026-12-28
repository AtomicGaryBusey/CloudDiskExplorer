"""`cdexp check-times --history`: journals and logs stitched from older copies of a volume.

The stitching rules are tested on synthetic journals here. The end-to-end test uses
tests/fixtures/history.vhd.gz, a volume Windows Server 2022 made with two Volume Shadow Copies taken
between bursts of activity (tests/azure/seed-history.ps1); see test_shadow_copies_widen_the_lens.
"""

from types import SimpleNamespace

from cdexp import history
import fixturecopy


def _journal(label, journal_id, usns, time=None, live=False, start_ts=1_000):
    copy = history.Copy(label, None, None, time, 1, live=live)
    records = [(1 << 48 | 100 + u, 5, start_ts + u, 0x100, f"f{u}", u) for u in usns]
    journal = history.Journal(copy, journal_id, records)
    if usns:
        journal.first, journal.end = min(usns), max(usns) + 8
    return journal


def test_overlapping_copies_stitch_into_one_continuous_journal():
    shadow = _journal("1@vss1", 7, range(0, 4096, 96), time=10)
    live = _journal("1", 7, range(2048, 8192, 96), live=True)
    stitched = history.stitch_journals([shadow, live])
    assert stitched.gaps == [] and stitched.id_changes == []
    assert stitched.continuous_from == 0  # the shadow copy's older records extend the live journal
    usns = [r[5] for r in stitched.records]
    assert usns == sorted(set(usns)) and usns[0] == 0 and usns[-1] == max(range(2048, 8192, 96))


def test_a_copy_that_continues_on_the_next_page_is_continuous():
    shadow = _journal("1@vss1", 7, [0, 96, 4000], time=10)  # ends inside page 0
    live = _journal("1", 7, [4096, 4200], live=True)          # starts on page 1
    assert history.stitch_journals([shadow, live]).gaps == []


def test_gaps_are_reported_and_not_relied_on():
    shadow = _journal("1@vss1", 7, range(0, 2048, 96), time=10)
    live = _journal("1", 7, range(16384, 20480, 96), live=True)
    stitched = history.stitch_journals([shadow, live])
    assert len(stitched.gaps) == 1 and stitched.gaps[0][1] == 16384
    assert stitched.continuous_from == 16384  # only the live part is continuous up to now
    assert min(r[5] for r in stitched.records) == 16384


def test_a_recreated_journal_is_reported():
    shadow = _journal("1@vss1", 7, range(0, 2048, 96), time=10)
    live = _journal("1", 8, range(0, 2048, 96), live=True)
    stitched = history.stitch_journals([shadow, live])
    assert stitched.id_changes == [("1@vss1", "1")]
    assert {r[5] for r in stitched.records} == set(range(0, 2048, 96))  # only the live journal's records


def test_logs_are_continuous_where_their_lsn_ranges_overlap(monkeypatch):
    logs = {"old": {10: b"a", 20: b"b", 30: b"c"}, "mid": {25: b"c", 40: b"d"}, "live": {35: b"d", 50: b"e"}}

    def fake_read(data):
        found = history.Records(logs[data])
        found.partly, missing = getattr(logs[data], "partly", ""), getattr(logs[data], "missing", ())
        found.missing = history.Gaps(getattr(missing, "parts", missing))
        found.damage = dict(history.NOT_READ, not_read=False) if found.partly else None
        return found

    monkeypatch.setattr(history.timecheck, "read_logfile", fake_read)
    copies = []
    for name in logs:
        logfile = SimpleNamespace(dataruns=lambda: [], open=lambda name=name: name)
        fs = SimpleNamespace(mft=SimpleNamespace(get=lambda _, logfile=logfile: logfile), cluster_size=4096)
        volume = SimpleNamespace(fs=fs, is_contiguous=False, offset=0)
        copies.append(history.Copy(name, volume, None, None, 1, live=name == "live"))
    merged, start, lines = history.stitch_logs(copies, lambda *_: None)
    assert sorted(merged) == [10, 20, 25, 30, 35, 40, 50] and start == 10 and len(lines) == 3
    logs["mid"] = {41: b"x", 42: b"y"}  # now inside the live log's range, and "old" reaches no copy
    merged, start, _ = history.stitch_logs(copies, lambda *_: None)
    assert start == 35  # continuous only from the live log's own oldest record
    assert not merged.partly
    logs["old"] = history.Records(logs["old"])
    logs["old"].partly = "read in part"
    merged = history.stitch_logs(copies, lambda *_: None)[0]
    assert merged.partly == "old: read in part" and not merged.missing
    logs["old"].missing = [(12, 13), (25, 27)]
    assert history.stitch_logs(copies, lambda *_: None)[0].missing.parts == [(12, 13), (25, 27)]
    logs["mid"] = {25: b"c", 40: b"d"}                      # it has the second one's LSNs
    assert history.stitch_logs(copies, lambda *_: None)[0].missing.parts == [(12, 13)]
    logs["mid"] = history.Records(logs["mid"])
    logs["mid"].missing = [(26, 30)]                        # but not if it is damaged there too
    assert history.stitch_logs(copies, lambda *_: None)[0].missing.parts == [(12, 13), (26, 27)]
    logs["live"], said = history.Records(), []              # the live log has nothing left: all of it was lost
    logs["live"].partly, logs["live"].missing = "damaged", [(35, 60)]
    merged, start, _ = history.stitch_logs(copies, said.append)
    assert merged.partly.endswith("live: damaged") and merged.missing.parts[-1] == (41, 60) and start == 41
    assert "live: $LogFile has no record that can be read" in said


# -- end to end on a Windows-made volume with two shadow copies ---------------------------------------

import gzip
import json
from pathlib import Path

import pytest

from cdexp import cli

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def volume(tmp_path_factory):
    path = tmp_path_factory.mktemp("history") / "history.vhd"
    with gzip.open(FIX / "history.vhd.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def _report(capsys, *argv):
    cli.main(["check-times", *argv, "--json"])
    return json.loads(capsys.readouterr().out)


def test_shadow_copies_widen_the_lens(env, volume, tmp_path, capsys):
    from test_timecheck import FORGED, setmace

    clean = _report(capsys, str(volume), "--history")
    assert clean["findings"] == []  # api.txt's API time change is explained by the stitched journal
    assert len(clean["copies"]) == 6  # three journals and three logs: live, 0@vss1, 0@vss2
    live_only = _report(capsys, str(volume))
    stitched_files = clean["coverage"]["usn"]["files created in the journal window"]
    assert stitched_files > live_only["coverage"]["usn"]["files created in the journal window"]

    forged = tmp_path / "forged.vhd"
    fixturecopy.copy(volume, forged)
    targets = ["early.txt", "keep.txt", "mid.txt"]  # created before shadow copy 1 (two) and between the copies
    setmace(forged, targets, FORGED)
    for name in targets:
        without = {f["check"] for f in _report(capsys, str(forged))["findings"] if f["path"] == f"/{name}"}
        # The live journal and log have forgotten these files' creation; the records check sees SetMace's
        # whole-second times without them.
        assert without == {"i30", "records"}, name
    findings = _report(capsys, str(forged), "--history")["findings"]
    for name in targets:
        with_history = {f["check"] for f in findings if f["path"] == f"/{name}"}
        # The stitched journal and the older MFTs now see it too, and shadow copy 1's $LogFile still holds the
        # creation of the two files made before it (mid.txt's is in neither copy's log).
        expected = {"i30", "records", "usn", "history"} | ({"logfile"} if name != "mid.txt" else set())
        assert with_history == expected, name
    assert all(f["severity"] == ("note" if f["check"] == "records" else "inconsistent") for f in findings)
    assert not [f for f in findings if f["path"] == "/api.txt"]


def test_a_journal_whose_every_record_has_no_time_does_not_stop_the_history(monkeypatch):
    """The engineering review's D-431 (2026-12-15): a live copy's time is its newest journal record's, taken with
    max() over the records that have one; when every record's time is zero (a wiped or crafted journal) it raised
    ValueError out of check-times --history, outside the try around reading the journal; and the window line's
    min()/max() did the same. The copy has no time then, and the line says the records have none."""
    from cdexp import timecheck

    monkeypatch.setattr(timecheck, "journal_id", lambda volume: 0x1234)
    monkeypatch.setattr(timecheck, "read_usn", lambda volume, disk, log: iter([(5, 6, None, 0x100, "a.txt", 64),
                                                                              (7, 6, None, 0x200, "b.txt", 128)]))
    copy = history.Copy("live", object(), None, None, None, True)
    (journal,) = history.read_journals([copy], lambda m: None)
    assert copy.time is None and (journal.first, journal.end) == (64, 136)
    (line,) = history._windows([journal])
    assert "no record with a time" in line
