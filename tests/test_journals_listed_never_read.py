"""The commands that list what a journal holds say where the journal lies on sectors that the image's acquisition could not
read: they read as zeros, which are no record, so what was there was left out without a word (2026-12-28)."""

import argparse
import json

import fixturecopy
import pytest
from test_gui import env  # noqa: F401  (fixture)
from test_never_read import recorded  # noqa: F401  (fixture)
from test_not_replayed import FIXTURES, _raw

from cdexp import cli, files, neverread

SAID = "was not read whole: of it, "


def _image(env, name):  # noqa: F811
    path = env / f"{name}.img"
    if name.endswith(("-cut", "-deleted")):
        path.write_bytes(bytes(_raw(name)))
    else:
        fixturecopy.unpack(next(FIXTURES.glob(f"{name}.*.?z")), path)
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
