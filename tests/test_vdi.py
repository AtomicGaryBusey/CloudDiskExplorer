"""VirtualBox VDI images (cdexp/vdi.py), dynamic and fixed, made by qemu-img 7.2 (a dynamic one written again with
qemu-io: zeroed and patterned blocks) and each read byte for byte as qemu-img convert reads it."""

import hashlib
import io
import struct
import tarfile
from pathlib import Path

import pytest

from cdexp import cli, vdi

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def sets(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    with tarfile.open(FIXTURES / "vdi-sets.tar.gz") as t:
        t.extractall(tmp_path, filter="data")
    want = {}
    for line in (FIXTURES / "vdi-sets.txt").read_text().splitlines():
        digest, size, name = line.split()
        want[name] = (digest, int(size))
    return tmp_path, want


@pytest.mark.parametrize("name", ["dynamic.vdi", "static.vdi"])
def test_images_read_as_qemu_reads_them(sets, name):
    folder, want = sets
    disk = cli.open_any(str(folder / name))
    h = hashlib.sha256()
    disk.seek(0)
    while chunk := disk.read(1 << 24):
        h.update(chunk)
    assert isinstance(disk, vdi.VdiDisk) and (h.hexdigest(), disk.size) == want[name]
    assert ("dynamic" if name.startswith("dynamic") else "fixed") in disk.describe()
    disk.close()


@pytest.mark.parametrize("field,value,message", [
    (0x4C, 4, "differencing image: its parent is named only by UUID"),
    (0x178, 3000, "blocks of 3000 bytes"),
    (0x180, 1 << 29, "not the number it needs"),
    (0x180, 25, "not the number it needs"),                            # one more block than 24 MiB needs
    (0x44, 0x00020000, "version 2"),
])
def test_what_is_refused(sets, field, value, message):
    folder, _ = sets
    data = bytearray((folder / "dynamic.vdi").read_bytes())
    struct.pack_into("<I", data, field, value)
    with pytest.raises(vdi.VdiError, match=message):
        vdi.VdiDisk(io.BytesIO(bytes(data)))


def test_a_block_past_the_image_is_an_error_not_zeros(sets):
    folder, _ = sets
    data = bytearray((folder / "dynamic.vdi").read_bytes())
    map_at = struct.unpack_from("<I", data, 0x154)[0]
    struct.pack_into("<I", data, map_at, 10_000)                       # block 0 stored far past the end
    disk = vdi.VdiDisk(io.BytesIO(bytes(data)))
    with pytest.raises(vdi.VdiReadError, match="past the end"):
        disk.read(512)
