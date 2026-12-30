"""cdexp against macOS itself, on images made and filled at random here (tests/macos/compare.py), and what that found."""

import datetime
import sys
from pathlib import Path

import pytest

from cdexp import apple, cli

sys.path.insert(0, str(Path(__file__).resolve().parent / "macos"))
ON_A_MAC = pytest.mark.skipif(sys.platform != "darwin", reason="compares with macOS")


@pytest.fixture(autouse=True)
def the_log_is_put_back(monkeypatch):
    """The comparison sets cli.log for good, and every later test of a line on stderr failed."""
    monkeypatch.setattr(cli, "log", cli.log)


def test_an_hfs_date_of_zero_is_none():
    assert apple._ns(datetime.datetime(1904, 1, 1)) is None
    assert apple._ns(datetime.datetime(1904, 1, 1, 0, 0, 1)) == -2082844799 * 10**9
    assert apple._ns(datetime.datetime(1970, 1, 1)) == 0


@ON_A_MAC
@pytest.mark.parametrize("kind, seed", [("APFS", 1), ("Case-sensitive APFS", 2), ("Journaled HFS+", 2), ("Case-sensitive HFS+", 2)])
def test_random_volumes_read_as_macos_reads_them(tmp_path, kind, seed):
    import compare

    image, entries = compare.made(tmp_path, kind, seed, 250)
    report = compare.compared(image, entries)
    assert len(entries) > 100 and report.live["entries"] == len(entries)
    assert report.differences == []


@ON_A_MAC
def test_the_resource_fork_of_a_file_no_longer_marked_compressed(tmp_path):
    """Its data is in the fork: macOS shows an empty file and lists the fork, and cdexp showed the empty file alone."""
    import os
    import subprocess

    import compare
    from cdexp import disk, files
    from linuxvm import compare as judged

    image = tmp_path / "one.dmg"
    compare._hdiutil("create", "-size", "20m", "-fs", "Journaled HFS+", "-volname", "CDEXPCMP", "-type", "UDIF", image)
    (tmp_path / "mnt").mkdir()
    (tmp_path / "text").write_bytes(b"kept out of sight\n" * 40_000)
    with compare.mounted(image, tmp_path / "mnt"):
        there = tmp_path / "mnt" / "empty.txt"
        subprocess.run(["/usr/bin/ditto", "--hfsCompression", tmp_path / "text", there], check=True)
        assert there.stat().st_flags & 0x20 and there.stat().st_size
        os.chflags(there, 0)
        assert there.stat().st_size == 0
        fork = compare.xattrs_of(os.fsencode(there))[b"com.apple.ResourceFork".hex()]
    label = next(v.label for v in disk.volumes(cli.open_any(str(image))) if v.fs_type == "hfs")
    session, _ = judged.open_session(image, label)
    row = session.index.lookup("/empty.txt")
    assert row["size"] == 0 and b"".join(files.stream(session.volume, session.disk, row)) == b""
    assert b"".join(files.stream(session.volume, session.disk, row, ads="com.apple.ResourceFork", size=len(fork) // 2)).hex() == fork
