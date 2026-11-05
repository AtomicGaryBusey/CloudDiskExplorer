"""An ext4 whose journal is on another device (tests/fixtures/make-ext4-external-journal.sh): ext-journal and
ext-deleted read it from the volume named with --journal-volume, checked by its UUID; the jbd2 superblock is in the
device's block after its ext superblock, and the journal's block numbers are the device's (the round 14 item)."""

import gzip
import json
from pathlib import Path

import pytest

from cdexp import cli

FIXTURES = Path(__file__).parent / "fixtures"
UUID = "801705f8-4910-4c5a-bf30-c25123f976a5"


@pytest.fixture
def disk(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = tmp_path / "disk.img"
    path.write_bytes(gzip.decompress((FIXTURES / "ext4-external-journal.img.gz").read_bytes()))
    return path


def test_the_journal_is_read_from_the_volume_named(disk, capsys):
    cli.main(["ext-journal", str(disk), "-v", "0", "--journal-volume", "1", "--format", "json"])
    captured = capsys.readouterr()
    rows = [json.loads(line) for line in captured.out.splitlines()]
    assert [(r["sequence"], r["committed"], r["block_type"], r["journal_block"]) for r in rows] == [
        (7, "2019-10-16T14:02:47.250000000Z", "directory", 4)]                    # device block 4: the device's numbers
    assert "a.txt -> 12" in rows[0]["entries"]
    assert f"the journal read from volume 1, an external journal device (UUID {UUID})" in captured.err
    assert "before its stated length" not in captured.err


def test_without_the_volume_a_note_says_where_the_journal_is(disk, capsys):
    cli.main(["ext-journal", str(disk), "-v", "0"])
    captured = capsys.readouterr()
    assert captured.out.count("\n") == 1                                          # the header only
    assert f"the journal is on another device (an external journal, UUID {UUID}), not read: name its volume with " \
           "--journal-volume LABEL" in captured.err


def test_a_volume_that_is_not_the_journal_is_refused(disk, tmp_path):
    with pytest.raises(SystemExit, match="not an ext external journal device"):
        cli.main(["ext-journal", str(disk), "-v", "0", "--journal-volume", "0"])
    other = tmp_path / "other.img"
    data = bytearray(disk.read_bytes())
    at = 17825792 + 1024 + 0x68                                                 # the journal device's UUID
    data[at] ^= 0xFF
    other.write_bytes(bytes(data))
    with pytest.raises(SystemExit, match=f"is not the one this file system's journal has \\({UUID}\\)"):
        cli.main(["ext-journal", str(other), "-v", "0", "--journal-volume", "1"])


def test_ext_deleted_reads_it_too_and_the_api_takes_it(disk, capsys):
    from cdexp.gui import analysis

    cli.main(["ext-deleted", str(disk), "-v", "0", "--journal-volume", "1", "--no-hash"])
    assert "0 deleted inodes" in capsys.readouterr().err        # none here: the journal is read only when some are
    assert analysis.Analyses._options("ext-journal", {"journal_volume": "1"}).journal_volume == "1"
    assert analysis.Analyses._options("ext-deleted", {}).journal_volume is None
