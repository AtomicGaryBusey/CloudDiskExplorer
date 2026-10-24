"""allocated_ranges() of disk images (VMDK, qcow2, VDI), from their own allocation tables: every non-zero byte of
the disk lies in a range, over snapshot chains and backing files too; a raw backing file cannot tell (None), and
check-disk then scans for non-zero sectors as it does for a raw disk."""

import tarfile
from pathlib import Path

import pytest

from cdexp import cli, diskcheck

FIXTURES = Path(__file__).parent / "fixtures"
TELLS = ["flat.vmdk", "split.vmdk", "base.vmdk", "child.vmdk", "grandchild.vmdk", "v3.qcow2", "v2.qcow2",
         "packed.qcow2", "child.qcow2", "grandchild.qcow2", "snap.qcow2", "dynamic.vdi", "static.vdi"]


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    folder = tmp_path_factory.mktemp("images")
    for kind in ("vmdk", "qcow", "vdi"):
        with tarfile.open(FIXTURES / f"{kind}-sets.tar.gz") as t:
            t.extractall(folder, filter="data")
    return folder


@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")


@pytest.mark.parametrize("name", TELLS)
def test_every_byte_written_is_in_a_range(images, name):
    disk = cli.open_any(str(images / name))
    ranges = disk.allocated_ranges()
    assert ranges is not None and ranges == sorted(ranges)
    position = 0
    for start, end in ranges + [(disk.size, disk.size)]:
        while position < start:                             # outside every range: nothing but zeros
            disk.seek(position)
            data = disk.read(min(1 << 20, start - position))
            assert not any(data), (name, position)
            position += len(data)
        position = max(position, end)
    if name not in ("flat.vmdk", "static.vdi"):
        assert sum(b - a for a, b in ranges) < disk.size // 2  # sparse images say so
    disk.close()


def test_a_raw_backing_file_cannot_tell(images):
    disk = cli.open_any(str(images / "onraw.qcow2"))
    assert disk.allocated_ranges() is None
    disk.close()


def test_check_disk_uses_the_tables(images):
    disk = cli.open_any(str(images / "child.qcow2"))
    report = diskcheck.survey(disk)
    assert report["written_from"] == "the image's allocation tables" and report["page_ranges"]
    disk.close()
    raw = cli.open_any(str(images / "onraw.qcow2"))
    assert diskcheck.survey(raw)["written_from"] == "a scan for non-zero sectors"
    raw.close()
