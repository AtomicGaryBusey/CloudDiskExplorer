"""Linux MD RAID assembly (cdexp/mdraid.py, through dissect.volume.md), on Fox-IT's dissect.volume MD test images
(AGPL; see tests/fixtures/md/SOURCE.txt) — mdadm arrays cannot be built offline here. The images hold a raw
pattern, so the tests check that the array is assembled (and striping/parity reconstructed), not a file system on
it. See docs/forensics/volume-layer-coverage.md."""

import gzip
import shutil
from pathlib import Path

import pytest

from cdexp import cli
from cdexp.mdraid import describe_member, is_md, member_info

FIXTURES = Path(__file__).parent / "fixtures" / "md"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def _members(tmp_path, *names) -> str:
    """Gunzip the named member images to raw files and return an `md:` spec over them."""
    paths = []
    for name in names:
        out = tmp_path / f"{name}.img"
        with gzip.open(FIXTURES / f"{name}.bin.gz", "rb") as src, open(out, "wb") as dst:
            shutil.copyfileobj(src, dst)
        paths.append(str(out))
    return "md:" + "+".join(paths)


def test_raid1_assembles_from_a_single_member(env):
    disk = cli.open_any(_members(env, "md-raid1-1"))
    assert disk.level == 1 and disk.total == 2 and disk.present == 1
    assert "RAID1" in disk.describe()
    assert disk.size == 2097152 and len(disk.read(4096)) == 4096


def test_raid1_assembles_from_both_members(env):
    disk = cli.open_any(_members(env, "md-raid1-1", "md-raid1-2"))
    assert disk.level == 1 and disk.size == 2097152


def test_raid0_needs_all_members(env):
    disk = cli.open_any(_members(env, "md-raid0-1", "md-raid0-2", "md-raid0-3"))
    assert disk.level == 0 and disk.size == 5242880        # three members striped
    with pytest.raises(SystemExit, match="Missing disks"):
        cli.open_any(_members(env, "md-raid0-1", "md-raid0-2"))


def test_raid5_reconstructs_from_its_members(env):
    disk = cli.open_any(_members(env, "md-raid5-1", "md-raid5-2", "md-raid5-3"))
    assert disk.level == 5 and disk.size == 2097152
    disk.seek(1_000_000)
    assert len(disk.read(4096)) == 4096


def test_member_is_recognised_and_described(env):
    out = env / "m.img"
    with gzip.open(FIXTURES / "md-raid5-1.bin.gz", "rb") as src, open(out, "wb") as dst:
        shutil.copyfileobj(src, dst)
    with open(out, "rb") as fh:
        assert is_md(fh)
        assert member_info(fh) == ("fedora:raid5", 5, 3)
    with open(out, "rb") as fh:
        desc = describe_member(fh)
    assert "MD RAID member" in desc and "fedora:raid5" in desc and "RAID5" in desc
    # a non-MD volume is not mistaken for one
    import io
    assert not is_md(io.BytesIO(b"\x00" * 100000))


def test_unknown_array_name_is_an_error(env):
    with pytest.raises(SystemExit, match="no MD array named"):
        cli.open_any(_members(env, "md-raid5-1", "md-raid5-2", "md-raid5-3") + "#nosuch")


def test_an_array_that_does_not_open_closes_its_members(env):
    """Two of a RAID0's three members: the two opened are closed again (on Windows an open file stays locked)."""
    from cdexp import mdraid

    opened = []

    def open_disk(source, cache_dir=None):
        opened.append(cli._open_unwrapped(source, cache_dir=cache_dir))
        return opened[-1]

    with pytest.raises(mdraid.MdError, match="Missing disks"):
        mdraid.open_array(_members(env, "md-raid0-1", "md-raid0-2"), lambda name: name, open_disk)
    assert len(opened) == 2 and all(disk.closed for disk in opened)


def test_a_raid1_member_lists_its_array_beside_it(env):
    """A disk that is a RAID1 member lists the array read from it alone as volume "0:md", the bytes md:DISK reads;
    before 2026-12-03 the listing only said how to open it. A RAID5 member, which needs its other members, does not."""
    from cdexp.disk import volumes

    spec = _members(env, "md-raid1-1")
    path = spec[len("md:"):]
    disk = cli.open_any(path)
    array = cli.open_any(spec)
    try:
        found = {v.label: v for v in volumes(disk)}
        assert "0:md" in found and "RAID1" in found["0:md"].description
        md = found["0:md"]
        assert md.size == array.size
        for offset in (0, 4096, array.size - 4096):
            md.fh.seek(offset)
            array.seek(offset)
            assert md.fh.read(4096) == array.read(4096)
    finally:
        disk.close()
        array.close()
    other = cli.open_any(_members(env, "md-raid5-1")[len("md:"):])
    try:
        assert not any(v.label.endswith(":md") for v in volumes(other))
    finally:
        other.close()
