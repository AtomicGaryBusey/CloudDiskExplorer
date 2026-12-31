"""cdexp against macOS itself, on images made and filled at random here (tests/macos/compare.py), and what that found."""

import datetime
import sys

import pytest

from cdexp import apple, cli
from test_dmg import mac_xattrs  # noqa: F401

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
    from macos import compare

    image, entries = compare.made(tmp_path, kind, seed, 250)
    report = compare.compared(image, entries)
    assert len(entries) > 100 and report.live["entries"] == len(entries)
    assert report.differences == []


@ON_A_MAC
@pytest.mark.parametrize("kind", ["MS-DOS FAT12", "MS-DOS FAT16", "MS-DOS FAT32", "ExFAT"])
def test_volumes_with_no_place_for_a_macs_attributes_read_as_macos_reads_them(tmp_path, kind):
    """Links kept as files, attributes in ._ files, and names with characters that these file systems refuse."""
    from macos import compare
    from cdexp import appledouble

    image, entries = compare.made(tmp_path, kind, 1, 200)
    report = compare.compared(image, entries)
    assert report.live["entries"] == len(entries) > 100 and report.differences == []
    paths = [bytes.fromhex(e["path"]).decode() for e in entries]
    assert any("link" in e for e in entries) and any(":" in p for p in paths) and any(appledouble.is_double("/" + p) for p in paths)


@ON_A_MAC
@pytest.mark.parametrize("kind", ["APFS", "MS-DOS FAT32", "ExFAT"])
def test_what_macos_adds_by_itself_is_no_difference(tmp_path, monkeypatch, kind):
    """macOS writes .fseventsd when it likes, so the comparison failed on a busy Mac alone. Any other file it did not list is one."""
    from macos import compare

    fill = compare.fill

    def and_more(top, rng, steps):
        fill(top, rng, steps)
        for name in (".TemporaryItems", "folder"):
            (top / name).mkdir()
            (top / name / "one").write_bytes(b"1")

    monkeypatch.setattr(compare, "fill", and_more)
    image, entries = compare.made(tmp_path, kind, 3, 10)
    assert not any(bytes.fromhex(e["path"]).startswith(b".TemporaryItems") for e in entries)
    assert compare.compared(image, entries).differences == []
    entries = [e for e in entries if bytes.fromhex(e["path"]) != b"folder/one"]
    assert [d[:2] for d in compare.compared(image, entries).differences] == [("SILENT listed, not in Linux", "/folder/one")]


@ON_A_MAC
def test_the_resource_fork_of_a_file_no_longer_marked_compressed(tmp_path):
    """Its data is in the fork: macOS shows an empty file and lists the fork, and cdexp showed the empty file alone."""
    import os
    import subprocess

    from macos import compare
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


@pytest.mark.parametrize("kind", ["hfs", "apfs"])
def test_the_flags_of_files_are_read(mac_xattrs, kind, tmp_path):  # noqa: F811
    """On any platform: the two files that macOS compressed, and no other."""
    from cdexp import disk, index
    from cdexp.gui.state import entry_json

    opened = cli.open_any(str(mac_xattrs / f"{kind}.dmg"))
    volume = next(v for v in disk.volumes(opened) if v.fs_type == kind)
    index.build_index(volume, opened, tmp_path / "index.db", log=lambda *_: None)
    rows = list(index.open_index(tmp_path / "index.db").db.execute("SELECT * FROM entries"))
    said = {r["path"]: entry_json(r, kind)["mac_flags"] for r in rows}
    assert {entry_json(r, kind)["unix_owner"]["uid"] for r in rows if r["path"] in ("/large.z", "/dl.txt")} == {{"hfs": 501, "apfs": 99}[kind]}
    assert {p for p, flags in said.items() if "compressed" in flags} == {"/large.z", "/small.z"}
    assert said["/dl.txt"] == said["/fake.txt"] == []       # the second has the attribute of a compressed file, and no flag


def test_the_words_of_flags():
    assert apple.flag_names(0) == []
    assert apple.flag_names(0x8002) == ["hidden", "locked (uchg)"]
    assert apple.flag_names(0x40000000) == ["dataless (its contents are not on this disk)"]
    assert apple.flag_names(0x20000100) == ["0x20000100"]


@ON_A_MAC
@pytest.mark.parametrize("kind", ["Journaled HFS+", "APFS"])
def test_a_hidden_file_is_found(tmp_path, monkeypatch, capsys, kind):
    import os

    from macos import compare

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    image = tmp_path / "one.dmg"
    compare._hdiutil("create", "-size", "20m", "-fs", kind, "-volname", "CDEXPCMP", "-type", "UDIF", image)
    (tmp_path / "mnt").mkdir()
    with compare.mounted(image, tmp_path / "mnt"):
        (tmp_path / "mnt" / "shown.txt").write_bytes(b"1")
        for name, flags in (("put away.txt", 0x8000), ("locked.txt", 0x2)):
            (tmp_path / "mnt" / name).write_bytes(b"2")
            os.chflags(tmp_path / "mnt" / name, flags)
    cli.main(["find", str(image), "*", "--with", "mac-hidden"])
    out = capsys.readouterr().out
    assert "put away.txt" in out and "shown.txt" not in out and "locked.txt" not in out
    cli.main(["stat", str(image), "/locked.txt"])
    assert "locked (uchg) (0x2)" in capsys.readouterr().out
    cli.main(["stat", str(image), "/shown.txt"])
    assert "flags" not in capsys.readouterr().out


@ON_A_MAC
def test_a_file_whose_contents_are_in_the_cloud_is_not_read_as_zeros(tmp_path, monkeypatch, capsys):
    """No program can set the mark, so it is set here as the inode is read. With blocks recorded, the mark refuses nothing."""
    import os

    from macos import compare
    from cdexp import disk, files
    from linuxvm import compare as judged

    image = tmp_path / "one.dmg"
    compare._hdiutil("create", "-size", "20m", "-fs", "APFS", "-volname", "CDEXPCMP", "-type", "UDIF", image)
    (tmp_path / "mnt").mkdir()
    with compare.mounted(image, tmp_path / "mnt"):
        for name, size in (("cloud.bin", 300_000), ("empty.bin", 0)):
            (tmp_path / "mnt" / name).touch()
            os.truncate(tmp_path / "mnt" / name, size)
        (tmp_path / "mnt" / "here.bin").write_bytes(b"here" * 5000)
    label = next(v.label for v in disk.volumes(cli.open_any(str(image))) if v.fs_type == "apfs")
    session, _ = judged.open_session(image, label)

    def read(name):
        return b"".join(files.stream(session.volume, session.disk, session.index.lookup(name)))

    assert read("/cloud.bin") == bytes(300_000)         # with no mark, a hole
    inode = session.volume.fs.volume.inode

    def marked(*args):
        node = inode(*args)
        node.bsd_flags = apple.SF_DATALESS
        return node

    monkeypatch.setattr(session.volume.fs.volume, "inode", marked)
    for name in ("/cloud.bin", "/empty.bin"):
        with pytest.raises(Exception, match="not on this disk"):
            read(name)
        with pytest.raises(apple.AppleError, match="not on this disk"):
            session.volume.fs.open(session.volume.fs.entry(session.index.lookup(name)["ref"]))
    assert read("/here.bin") == b"here" * 5000

    from dissect.apfs.objects import fs

    monkeypatch.setattr(fs.INode, "bsd_flags", property(lambda node: apple.SF_DATALESS))
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    cli.main(["stat", str(image), "/cloud.bin"])
    out = capsys.readouterr().out
    assert "not known: its contents cannot be read" in out and "not recognized" not in out
    assert f"uid {os.getuid()}, gid " in out
