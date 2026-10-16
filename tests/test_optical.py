"""Optical disc images: ISO 9660 with Joliet and Rock Ridge (pycdlib), and UDF (cdexp/udf.py).

Fixtures from tests/fixtures/make-optical.sh: a macOS hybrid (UDF + Joliet + ISO 9660, emoji as UTF-16
surrogate pairs), an xorriso image (Rock Ridge + Joliet + ISO 9660), a UDF-only image written by the Linux
driver (small files embedded in their file entries, a deleted file) and an empty DVD-R file system (a
virtual partition with a Virtual Allocation Table). Every tree is its own volume.
"""

import gzip
import hashlib
import io
import random
from pathlib import Path
from urllib.parse import quote

import pytest

from cdexp import cli, files, index
from cdexp.blob import LocalDisk
from cdexp.disk import get_volume, volumes
from cdexp.optical import RunStream

from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"
random.seed(11)
RANDOM = random.randbytes(200 * 1024 + 3)
CONTENT = {"/hello.txt": b"hello optical\n", "/random.bin": RANDOM, "/sub/nested.txt": b"nested\n",
           "/sub/rocket \U0001F680.txt": b"emoji\n"}


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    work = tmp_path_factory.mktemp("optical")
    out = {}
    for name in ("optical-mac.iso", "optical-xorriso.iso", "optical-udf.img", "optical-vat.img"):
        with gzip.open(FIXTURES / f"{name}.gz") as src, open(work / name, "wb") as dst:
            fixturecopy.copyfileobj(src, dst)
        out[name.split("-")[1].split(".")[0]] = work / name
    return out


def _read(volume, disk, idx, path) -> bytes:
    entry = idx.lookup(path)
    assert entry is not None, f"{volume.label}: {path!r} missing"
    out = io.BytesIO()
    files.extract(volume, disk, entry, out)
    return out.getvalue()


def _open(image, label, tmp_path):
    disk = LocalDisk(str(image))
    volume = get_volume(disk, label)
    db = tmp_path / f"{label.replace(':', '_')}.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    return disk, volume, index.open_index(db)


def test_each_tree_is_a_volume(images):
    labels = {name: [(v.label, v.fs_type) for v in volumes(LocalDisk(str(path)))] for name, path in images.items()}
    assert labels["mac"] == [("0", "udf"), ("0:rockridge", "iso9660"), ("0:joliet", "iso9660"),
                             ("0:iso9660", "iso9660")]
    assert labels["xorriso"] == [("0", "iso9660"), ("0:joliet", "iso9660"), ("0:iso9660", "iso9660")]
    assert labels["udf"] == [("0", "udf")] and labels["vat"] == [("0", "udf")]


@pytest.mark.parametrize("image,label", [("mac", "0"), ("mac", "0:joliet"), ("xorriso", "0"), ("udf", "0")])
def test_every_file_reads_back(images, image, label, tmp_path):
    disk, volume, idx = _open(images[image], label, tmp_path)
    for path, content in CONTENT.items():
        assert _read(volume, disk, idx, path) == content, f"{image} {label}: {path!r}"


def test_iso9660_names_and_what_each_tree_calls_the_emoji_file(images, tmp_path):
    disk, volume, idx = _open(images["mac"], "0:iso9660", tmp_path)
    assert _read(volume, disk, idx, "/HELLO.TXT") == CONTENT["/hello.txt"]
    assert _read(volume, disk, idx, "/RANDOM.BIN") == RANDOM
    # The trees can name one file differently: xorriso writes "_" for the emoji in Joliet (UCS-2).
    disk, volume, idx = _open(images["xorriso"], "0:joliet", tmp_path)
    assert _read(volume, disk, idx, "/sub/rocket _.txt") == b"emoji\n"


def test_udf_embedded_and_deleted(images, tmp_path):
    disk, volume, idx = _open(images["udf"], "0", tmp_path)
    entries = {e.path: e for e in volume.fs.entries()}
    assert entries["/hello.txt"].embedded is not None and not entries["/hello.txt"].runs
    assert entries["/random.bin"].embedded is None and entries["/random.bin"].runs
    deleted = idx.lookup("/deleted.txt")
    assert deleted is not None and deleted["deleted"] == 1  # its identifier is marked deleted (0x04)
    assert deleted["attributes"] & 0x04
    assert volume.fs.label == "KUDF"


def test_udf_virtual_partition(images):
    volume = volumes(LocalDisk(str(images["vat"])))[0]
    fs = volume.fs
    assert ("virtual", 0) in fs.maps and fs.label == "VATDVDR"
    assert fs.entries() == []  # an empty file system, its root found through the VAT


def test_run_stream_with_unrecorded_extents():
    data = bytes(range(256)) * 64
    stream = RunStream(io.BytesIO(data), [(100, 50), (None, 30), (1000, 20)], 100)
    assert stream.read() == data[100:150] + bytes(30) + data[1000:1020]
    stream.seek(45)
    assert stream.read(10) == data[145:150] + bytes(5)


def test_cli_and_gui(env, images, server, capfdbinary):  # noqa: F811
    cli.main(["add", "disc", str(images["mac"])])
    capfdbinary.readouterr()
    cli.main(["info", "disc"])
    shown = capfdbinary.readouterr().out.decode("utf-8")
    assert "UDF tree" in shown and "Joliet tree" in shown
    cli.main(["cat", "disc", "-v", "0", "/sub/rocket \U0001F680.txt"])
    assert capfdbinary.readouterr().out == b"emoji\n"
    for label in ("0", "0:joliet"):
        server.json("POST", f"/api/disks/disc/volumes/{quote(label, safe='')}/index", {}, expect=202)
    import time
    for label in ("0", "0:joliet"):
        for _ in range(100):
            rows = server.request("GET", vol_url("disc", label, "ls", path="/sub"))
            if rows[0].status == 200:
                break
            time.sleep(0.05)
        names = {row["name"] for row in server.json("GET", vol_url("disc", label, "ls", path="/sub"))}
        assert "rocket \U0001F680.txt" in names
        response, raw = server.request("GET", vol_url("disc", label, "download", path="/random.bin"))
        assert response.status == 200 and hashlib.sha256(raw).digest() == hashlib.sha256(RANDOM).digest()


def test_iso_planner_finds_every_directory(images):
    """The path tables list every directory: the planner's count is the number of directories in the tree (the
    root included) for each of the primary and Joliet descriptors, which keep separate copies of every directory."""
    from cdexp.planners import iso_directories

    with open(images["xorriso"], "rb") as fh:
        found = iso_directories(fh)
    disk = LocalDisk(str(images["xorriso"]))
    tree = [e for e in get_volume(disk, "0").fs.entries() if e.kind == "dir"]
    assert found == 2 * (len(tree) + 1)


def test_iso_planner_batches_remote_reads(images, range_server, tmp_path):
    """Over HTTP, opening the image costs a few requests whatever the number of directories."""
    from cdexp.blob import RemoteDisk

    url = range_server(images["xorriso"])
    disk = RemoteDisk(url, cache_dir=tmp_path / "cache")
    get_volume(disk, "0").fs.entries()
    assert len(range_server.handler.requests_seen) <= 8
