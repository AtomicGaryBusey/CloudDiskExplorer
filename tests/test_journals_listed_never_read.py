"""The commands that list what a journal holds say where the journal lies on sectors that the image's acquisition could not
read: they read as zeros, which are no record, so what was there was left out without a word (2026-12-28)."""

import argparse
import json

import fixturecopy
import pytest
from test_gui import env  # noqa: F401  (fixture)
from test_never_read import recorded  # noqa: F401  (fixture)
from test_not_replayed import FIXTURES, _raw

from cdexp import cli, files, neverread, timecheck

SAID = "was not read whole: of it, "


def _image(env, name):  # noqa: F811
    path = env / f"{name}.img"
    if name.endswith(("-cut", "-deleted")):
        path.write_bytes(bytes(_raw(name)))
    else:
        fixturecopy.unpack(next(p for p in FIXTURES.glob(f"{name}.*.?z") if ".json" not in p.name), path)
    return path


def _session(path):
    return cli.Session(argparse.Namespace(disk=str(path), volume="auto"))


def _places(path, name):
    """The disk bytes of the journal: (offset, length)."""
    session = _session(path)
    try:
        volume, fs = session.volume, session.volume.fs
        if name.startswith("ext"):
            return [(at * fs.block_size, n * fs.block_size) for at, n in fs.get_inode(8).dataruns() if at is not None]
        if name.startswith("xfs"):
            sb = fs.sb
            group, block = sb.sb_logstart >> sb.sb_agblklog, sb.sb_logstart & (1 << sb.sb_agblklog) - 1
            return [((group * sb.sb_agblocks + block) * sb.sb_blocksize, sb.sb_logblocks * sb.sb_blocksize)]
        stream = "$J" if name.endswith("usn") else ""
        where = "name = '$UsnJrnl' AND kind = 'file'" if stream else "ref = 2"
        row = session.index.db.execute(f"SELECT * FROM entries WHERE {where}").fetchone()
        return [(at, n) for _, at, n in files.placed(volume, row, stream)[0]]
    finally:
        session.close()


CASES = [("ext4-cut", "ext-journal", "the journal"), ("ext4-deleted", "ext-deleted", "the journal"), ("xfs-cut", "xfs-log", "the log"),
         ("history", "logfile", "$LogFile"), ("history", "journal", "the change journal")]


@pytest.mark.parametrize("name, command, what", CASES, ids=[c[1] for c in CASES])
def test_a_lost_sector_of_the_journal_is_said_and_one_beside_it_is_not(env, recorded, capsys, name, command, what):  # noqa: F811
    path = _image(env, name)
    recorded.lost[path.name] = [0]          # (none of the journal, so that the image keeps a record)
    at, length = _places(path, name + ("-usn" if command == "journal" else ""))[-1]
    for sector, said in ((at // 512 + 3, True), ((at + length + 511) // 512, False)):
        if not said and command.startswith("ext"):
            sector = path.stat().st_size // 512 - 1
        recorded.lost[path.name] = [sector]
        capsys.readouterr()
        cli.main([command, str(path)])
        err = capsys.readouterr().err
        assert (f"{what} {SAID}" in err) is said, err
        assert not said or f"disk bytes {sector * 512}-{sector * 512 + 511}" in err and "nothing else says so" in err


def test_the_note_is_in_the_jobs_answer(env, recorded):  # noqa: F811
    from cdexp import ops

    path = _image(env, "xfs-cut")
    recorded.lost[path.name] = [_places(path, "xfs-cut")[0][0] // 512]
    session = _session(path)
    try:
        result = ops.run_xfs_log(session, argparse.Namespace(no_hash=True), lambda *_: None)
        list(result.rows)
        assert any(note.startswith("the log " + SAID) for note in result.notes)
        json.dumps(result.notes)
    finally:
        session.close()


@pytest.mark.parametrize("name, command, option, at", [
    ("ext4-external-journal", "ext-journal", "--journal-volume", 17825792 + 4 * 1024),
    ("xfs-log-extlog", "xfs-log", "--log-volume", 657408 * 512)])
def test_a_journal_on_another_volume_is_watched_there(env, recorded, capsys, monkeypatch, name, command, option, at):  # noqa: F811
    """Through that volume, whose own streams (a RAID's, a logical volume's) keep blocks that then tell of their reads."""
    watched, aside = [], neverread.Aside
    monkeypatch.setattr(neverread, "Aside", lambda volume: (watched.append(volume.label), aside(volume))[1])
    path = env / f"{name}.img"
    fixturecopy.unpack(next(FIXTURES.glob(f"{name}.img.?z")), path)
    for lost, said in ((at // 512, True), (3, False)):       # (3: before both volumes)
        recorded.lost[path.name] = [lost]
        capsys.readouterr()
        cli.main([command, str(path), "-v", "0", option, "1"])
        assert (SAID + "up to 512 of the bytes" in capsys.readouterr().err) is said
        assert "1" in watched           # (and "0", for the index of the volume)


def test_check_times_says_it_of_both_its_journals(env, recorded, capsys):  # noqa: F811
    path = _image(env, "history")
    recorded.lost[path.name] = [0]
    log, usn = _places(path, "history")[0][0] // 512, _places(path, "history-usn")[0][0] // 512
    recorded.lost[path.name] = [log, usn]
    for only, said in (([], (True, True)), (["--only", "logfile"], (True, True)), (["--only", "usn"], (False, True)),
                       (["--only", "i30"], (False, False))):
        capsys.readouterr()
        cli.main(["check-times", str(path), *only])
        err = capsys.readouterr().err
        assert ("$LogFile " + SAID in err, "the change journal " + SAID in err) == said


def test_the_change_journal_of_refs(env, recorded, capsys):  # noqa: F811
    from cdexp import journal

    path = _image(env, "refs-2022")
    recorded.lost[path.name] = [0]
    session = _session(path)
    try:
        fs, volume = session.volume.fs, session.volume
        lcn = next(lcn for lcn, _ in fs.physical_runs(journal.refs_journal(fs)) if lcn is not None)
        at = volume.offset + lcn * fs.cluster
        label = volume.label
    finally:
        session.close()
    # the sector before it: in the journal's second run, were the volume's own place on the disk left out
    for sector, said in ((at // 512 + 1, True), (at // 512 - 1, False), (0, False)):
        recorded.lost[path.name] = [sector]
        capsys.readouterr()
        cli.main(["journal", str(path), "-v", label])
        err = capsys.readouterr().err
        assert ("the change journal " + SAID + "512 of its " in err and f"at disk bytes {sector * 512}-" in err) is said


def test_no_change_journal_is_no_note(env, recorded, capsys):  # noqa: F811
    path = _image(env, "ntfs-slack")
    recorded.lost[path.name] = range(4)
    cli.main(["check-times", str(path)])
    assert SAID not in capsys.readouterr().err


def test_where_the_place_is_not_known_the_note_says_so(env, recorded, monkeypatch):  # noqa: F811
    from cdexp import ops

    path = _image(env, "refs-2022")
    recorded.lost[path.name] = [0]
    session = _session(path)
    try:
        assert ops.change_journal_lost(session) == []
        monkeypatch.setattr(neverread, "only_its_own", lambda disk: False)
        assert ops.change_journal_lost(session) == [f"the change journal: {neverread.NOT_KNOWN}"]
    finally:
        session.close()


API_CHANGE = 562972         # history's sector with the only journal record that explains api.txt's created time


@pytest.mark.parametrize("options, check", [(["--history"], "usn"), (["--history", "--only", "history"], "history")])
def test_a_time_whose_explanation_nobody_read_is_not_called_a_change_outside_windows(env, recorded, capsys, options, check):  # noqa: F811
    path = _image(env, "history")
    with open(path, "r+b") as fh:                       # as an acquisition leaves a sector it could not read
        fh.seek(API_CHANGE * 512)
        assert "api.txt".encode("utf-16-le") in fh.read(512)
        fh.seek(API_CHANGE * 512)
        fh.write(bytes(512))
    for lost in ([0], [API_CHANGE]):                    # (elsewhere: whoever wiped it is found out as before)
        recorded.lost[path.name] = lost
        capsys.readouterr()
        cli.main(["check-times", str(path), *options, "--json"])
        said = [f for f in json.loads(capsys.readouterr().out)["findings"] if f["path"] == "/api.txt" and f["check"] == check]
        assert [f["severity"] for f in said] == ["note" if lost[0] else "inconsistent"], said
        assert ("what was read of the" in said[0]["detail"] and timecheck.CAN_BE_UNREAD in said[0]["detail"]) is bool(lost[0])


@pytest.mark.parametrize("name, options, stream", [("normal.txt", [], "-usn"), ("keep.txt", ["--history"], None)], ids=["now", "copies"])
def test_the_logs_word_against_a_time_waits_for_a_journal_that_was_read(env, recorded, capsys, name, options, stream):  # noqa: F811
    from test_timecheck import FORGED, setmace

    path = _image(env, "timecheck" if stream else "history")
    setmace(path, [name], FORGED)
    recorded.lost[path.name] = [0]
    lost = _places(path, "timecheck-usn")[0][0] // 512 if stream else API_CHANGE
    for sector in (0, lost):
        recorded.lost[path.name] = [sector]
        capsys.readouterr()
        cli.main(["check-times", str(path), *options, "--only", "logfile", "--json"])
        said = capsys.readouterr()
        (found,) = [f for f in json.loads(said.out)["findings"] if f["path"] == f"/{name}"]
        assert found["severity"] == ("note" if sector else "inconsistent")
        assert ("nor does what was read of the change journal have one: " + timecheck.CAN_BE_UNREAD in found["detail"]) is bool(sector)
        assert ("the change journal of 0@vss2 " + SAID in said.err) is (sector == API_CHANGE)


def test_the_journals_of_the_other_copies_are_named(env, recorded, capsys):  # noqa: F811
    path = _image(env, "history")
    recorded.lost[path.name] = range(0, path.stat().st_size // 512, 8)       # one of each cluster
    cli.main(["check-times", str(path), "--history"])
    err = capsys.readouterr().err
    for copy in ("0@vss1", "0@vss2"):
        assert f"the change journal of {copy} {SAID}" in err and f"the $LogFile of {copy} {SAID}" in err
    assert err.count("the change journal " + SAID) == err.count("$LogFile " + SAID) == 1       # the volume's own, once
    assert " of 0 " + SAID not in err


def test_burns_does_not_say_there_was_none_over_a_journal_nobody_read_whole(env, recorded):  # noqa: F811
    """No staging file in the change journal was "not found", though a burn's records could be in the lost part."""
    import types

    from cdexp import ops
    from cdexp.gui.analysis import KINDS

    path = _image(env, "history")
    at, length = _places(path, "history-usn")[-1]

    def run(sector):
        recorded.lost[path.name] = [sector]
        session = _session(path)
        try:
            result = ops.run_burns(session, types.SimpleNamespace(**KINDS["burns"][1]), lambda m: None)
            assert list(result.rows) == []
            return result.summary["no_rows"], result.notes
        finally:
            session.close()
    what, notes = run((at + length + 511) // 512)           # beside the journal
    assert "in the time it still covers" in notes[0] and not any(SAID in n for n in notes)
    what, notes = run(at // 512 + 3)
    assert what == "not read" and f"the change journal {SAID}" in notes[0] and "in the time it still covers" not in notes[0]
    assert sum(SAID in n and n.endswith("a burn's files can be among what was not read") for n in notes[1:]) == 1
