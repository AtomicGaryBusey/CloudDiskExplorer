"""qcow2 images with extended L2 entries, against qemu-img's reading of them (tests/fixtures/make-qcow-subclusters.sh)."""

from __future__ import annotations

import hashlib
import io
import struct
import tarfile
from pathlib import Path

import pytest

from cdexp import cli, qcow
from cdexp.sparse import data_ranges

FIXTURES = Path(__file__).parent / "fixtures"
WANT = [line.split() for line in (FIXTURES / "qcow-subclusters.txt").read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    with tarfile.open(FIXTURES / "qcow-subclusters.tar.gz") as t:
        t.extractall(tmp_path, filter="data")
    return tmp_path


@pytest.mark.parametrize("digest, size, image", WANT)
def test_images_with_subclusters_read_as_qemu_reads_them(folder, digest, size, image):
    disk = cli.open_any(str(folder / f"{image}.qcow2"))
    try:
        data = disk.read()
        assert (hashlib.sha256(data).hexdigest(), disk.size) == (digest, int(size))
        assert f"extended L2 entries ({disk.cluster // 32}-byte subclusters)" in disk.describe()
        for at in (0, 4095, 7 * 1024 + 3, 24 * 1024 - 1, 131072 - 700, 1 << 20, 4190 * 1024 + 5):   # reads that start inside a part
            disk.seek(at)
            assert disk.read(9000) == data[at:at + 9000]
        # what holds data, told two ways: nothing outside it is anything but zeros
        for ranges in (disk.allocated_ranges(), [(a, a + n) for a, n in data_ranges(disk, 0, disk.size)]):
            left, end = bytearray(data), 0
            assert ranges == sorted(ranges)
            for start, stop in ranges:
                left[start:stop] = bytes(stop - start)
            assert not any(left)
            end = sum(stop - start for start, stop in ranges)
            assert end < disk.size
    finally:
        disk.close()


def _one(entry: int, bits: int, cluster_bits: int = 14) -> qcow.QcowDisk:
    """An image of one L2 table whose first entry is this; the cluster at 3 holds 0x55."""
    cluster = 1 << cluster_bits
    data = bytearray(cluster * 4)
    data[:104] = struct.pack(">4sIQIIQIIQQIIQQQQII", qcow.MAGIC, 3, 0, 0, cluster_bits, cluster, 0, 1, cluster, 0, 0, 0, 0,
                             qcow.INCOMPAT_EXTENDED_L2, 0, 0, 4, 104)
    data[cluster:cluster + 8] = struct.pack(">Q", 2 * cluster)
    data[2 * cluster:2 * cluster + 16] = struct.pack(">QQ", entry, bits)
    data[3 * cluster:] = b"\x55" * cluster
    return qcow.QcowDisk(io.BytesIO(bytes(data)))


@pytest.mark.parametrize("entry, bits, said", [
    (3 << 14, 1 << 32 | 1, "contradicts itself"), (0, 1, "contradicts itself"), ((3 << 14) + 512, 1, "not at a whole cluster"),
    (4 << 14, 1, "past the end")])
def test_a_damaged_entry_is_an_error_not_zeros(entry, bits, said):
    disk = _one(entry, bits)
    with pytest.raises(qcow.QcowReadError, match=said):
        disk.read(512)


def test_each_part_is_what_its_own_bits_say():
    disk = _one(3 << 14, 1 | 1 << 31 | 1 << 33)
    assert disk.read() == b"\x55" * 512 + bytes(30 * 512) + b"\x55" * 512
    assert disk.allocated_ranges() == [(0, 512), (31 * 512, 32 * 512)]
    assert _one(1, 0).read(512) == bytes(512)       # the flag that a plain entry has for zeros is not one here


def test_clusters_too_small_for_it_are_refused():
    with pytest.raises(qcow.QcowError, match="16 KiB or more"):
        _one(0, 0, cluster_bits=13)
