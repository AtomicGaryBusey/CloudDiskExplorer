"""VirtualBox VDI images (cdexp/vdi.py), dynamic and fixed, made by qemu-img 7.2 (a dynamic one written again with
qemu-io: zeroed and patterned blocks) and each read byte for byte as qemu-img convert reads it."""

import hashlib
import json
import shutil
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
    (0x4C, 4, "a differencing image that names no parent"),
    (0x4C, 3, "undo image: not read"),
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


# -- snapshots (differencing images): tests/fixtures/vdi-chain.tar.xz, made by VirtualBox 7.2.22 ------------------

CHAIN = json.loads((FIXTURES / "vdi-chain.json").read_text(encoding="utf-8"))


@pytest.fixture
def chain(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    folder = tmp_path / "vm"
    folder.mkdir()
    with tarfile.open(FIXTURES / "vdi-chain.tar.xz") as t:
        t.extractall(folder, filter="data")
    return folder


def _sha256(disk) -> str:
    disk.seek(0)
    return hashlib.sha256(disk.read()).hexdigest()


@pytest.mark.parametrize("name", ["base.vdi", "child.vdi", "grandchild.vdi"])
def test_a_snapshot_reads_as_virtualbox_flattens_it(chain, name):
    """Each level as VirtualBox's clonemedium --format RAW gives it: the grandchild wrote one 1 MiB block, the rest
    is the child's (which is the base's where the child did not write)."""
    disk = cli.open_any(str(chain / name))
    assert (_sha256(disk), disk.size) == (CHAIN[name]["flat_sha256"], CHAIN[name]["size"])
    assert disk.uuid == CHAIN[name]["uuid"]
    if name != "base.vdi":
        assert "snapshot of" in disk.describe()
    disk.close()


def test_virtualbox_layout_and_an_explicit_chain(chain):
    """VirtualBox keeps snapshots in Snapshots/{UUID}.vdi below the VM's folder, where the base disk is."""
    snapshots = chain / "Snapshots"
    snapshots.mkdir()
    for name in ("child.vdi", "grandchild.vdi"):
        shutil.move(chain / name, snapshots / (CHAIN[name]["uuid"] + ".vdi"))
    grandchild = snapshots / (CHAIN["grandchild.vdi"]["uuid"] + ".vdi")
    disk = cli.open_any(str(grandchild))
    assert _sha256(disk) == CHAIN["grandchild.vdi"]["flat_sha256"]
    disk.close()
    child = snapshots / (CHAIN["child.vdi"]["uuid"] + ".vdi")
    disk = cli.open_any(f"chain:{grandchild}+{child}+{chain / 'base.vdi'}")
    assert _sha256(disk) == CHAIN["grandchild.vdi"]["flat_sha256"]
    disk.close()


def test_a_missing_wrong_or_changed_parent_is_refused(chain, tmp_path):
    alone = tmp_path / "alone"
    alone.mkdir()
    shutil.copy(chain / "grandchild.vdi", alone)
    with pytest.raises(SystemExit, match="whose parent 90e0723a-080f-4643-9dc0-739fd8bbaaeb was not found"):
        cli.open_any(str(alone / "grandchild.vdi"))
    with pytest.raises(SystemExit, match="its UUID is 91e44010.*not the parent 90e0723a"):
        cli.open_any(f"chain:{chain / 'grandchild.vdi'}+{chain / 'base.vdi'}")
    changed = bytearray((chain / "base.vdi").read_bytes())
    changed[0x198:0x1A8] = bytes(16)                    # the base modified after the child was made
    (chain / "base.vdi").write_bytes(bytes(changed))
    with pytest.raises(SystemExit, match="modified after this snapshot was taken"):
        cli.open_any(str(chain / "child.vdi"))
