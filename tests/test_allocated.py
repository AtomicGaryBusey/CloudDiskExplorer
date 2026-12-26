"""allocated_ranges() of disk images (VMDK, qcow2, VDI), from their own allocation tables: every non-zero byte of
the disk lies in a range, over snapshot chains and backing files too; a raw backing file cannot tell (None), and
check-disk then scans for non-zero sectors as it does for a raw disk."""

import tarfile
from pathlib import Path

import pytest

import gcpserver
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


def test_a_google_cloud_disk_says_why_its_unwritten_regions_are_read(images, tmp_path, monkeypatch):
    """Google Cloud does not say which parts of a disk were written (limit gcp-no-allocation): the reader's disk
    carries that, and check-disk's written_from gives it beside the scan it falls back on."""
    from cdexp import blob, gcp, gcptls

    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    certificate, _key = gcpserver.make_certificate("cdexp-snap-vm", 8)
    gcptls.save(gcptls.Reader("case-42", "europe-west1-b", "cdexp-snap-vm", "77", "t" * 43, certificate,
                                 "".join(gcptls.make_client(8))))
    monkeypatch.setattr(gcp, "Tunnel", lambda *a: type("T", (), {"port": 1, "close": lambda self: None})())
    monkeypatch.setattr(blob.RemoteDisk, "__init__", lambda self, *a, **k: self.__dict__.update(store=None, audit=None))
    reader = gcp.open_reader("gcp://case-42/europe-west1-b/cdexp-snap-vm/evidence?snapshot=1")
    assert reader.no_allocation == gcp.NO_ALLOCATION
    reader.close()
    raw = cli.open_any(str(images / "onraw.qcow2"))
    raw.no_allocation = gcp.NO_ALLOCATION
    assert diskcheck.survey(raw)["written_from"] == ("a scan for non-zero sectors (Google Cloud does not say which "
                                                    "parts of a disk were written: unwritten regions are read)")
    raw.close()
