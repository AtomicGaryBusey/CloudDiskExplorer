"""Amiga (ADF: OFS, FFS) and Commodore 1541 (D64) disks (cdexp/archive/retro.py), on images made by amitools'
xdftool and VICE's c1541 (tests/fixtures/make-retro-disks.py; retro.json: each file's SHA-256)."""

import gzip
import hashlib
import json
from pathlib import Path

import pytest

from cdexp import cli
from cdexp.archive import ArchiveError, open_archive, recognize
from cdexp.disk import get_volume

from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

HERE = Path(__file__).parent / "fixtures" / "retro"
MANIFEST = json.loads((HERE / "retro.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    out = tmp_path_factory.mktemp("retro")
    for name in MANIFEST:
        (out / name).write_bytes(gzip.decompress((HERE / f"{name}.gz").read_bytes()))
    return out


@pytest.mark.parametrize("name", sorted(MANIFEST))
def test_every_file_matches(images, name):
    fs = open_archive(open(images / name, "rb"))
    got = {m.path: m for m in fs.entries()}
    assert set(MANIFEST[name]) <= set(got), sorted(got)
    for path, digest in MANIFEST[name].items():
        assert hashlib.sha256(fs.open(got[path]).read()).hexdigest() == digest, path


def test_details(images):
    with open(images / "ofs.adf", "rb") as fh:
        assert recognize(fh) == "adf"
    ofs = open_archive(open(images / "ofs.adf", "rb"))
    assert ofs.summary() == "Amiga disk (OFS; 880 KB)" and ofs.label == "OFS Disk"
    big = ofs.lookup("/big.bin")
    assert big.info["protection"] == "----rw-d" and big.mtime is not None
    assert "gone.txt" not in {m.name for m in ofs.entries()}
    ffs = open_archive(open(images / "ffs.adf", "rb"))
    assert ffs.summary() == "Amiga disk (FFS, directory cache and international names; 880 KB)"
    d64 = open_archive(open(images / "test.d64", "rb"))
    assert d64.summary() == "Commodore 1541 disk (35 tracks; ID '42')" and d64.label == "CDEXP TEST"
    got = {m.path: m for m in d64.entries()}
    assert got["/README"].info["type"] == "SEQ" and got["/PROG"].info["type"] == "PRG"
    assert got["/GONE"].deleted and "scratched" in got["/GONE"].info["note"]


def test_d64_error_bytes(images, tmp_path):
    """A 1541 image with a byte of error information per sector after the data (175,531 bytes)."""
    data = bytearray((images / "test.d64").read_bytes()) + bytes([1] * 683)
    data[-1] = 5   # the last sector: a data block checksum error
    path = tmp_path / "errors.d64"
    path.write_bytes(bytes(data))
    fs = open_archive(open(path, "rb"))
    assert fs.summary().endswith("1 sector(s) recorded with read errors")
    assert hashlib.sha256(fs.open(fs.lookup("/BIG DATA")).read()).hexdigest() == MANIFEST["test.d64"]["/BIG DATA"]


def test_damage_is_reported(images, tmp_path):
    data = bytearray((images / "ofs.adf").read_bytes())
    data[880 * 512 + 0x18:880 * 512 + 0x18 + 4 * 72] = b"\xff" * (4 * 72)   # the root's hash table points off the disk
    bad = tmp_path / "bad.adf"
    bad.write_bytes(bytes(data))
    with pytest.raises(ArchiveError):
        open_archive(open(bad, "rb")).entries()


def test_cli_and_gui(images, env, server, capsys):  # noqa: F811
    cli.main(["cat", str(images / "test.d64"), "/README"])
    assert capsys.readouterr().out.replace("\r", "\n").startswith("cbm dos test file")
    assert get_volume(cli.open_any(str(images / "ofs.adf")), "0").fs_type == "archive"
    server.json("POST", "/api/disks", {"name": "amiga", "url": str(images / "ffs.adf")}, expect=201)
    job = server.json("POST", "/api/disks/amiga/volumes/0/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    names = {row["name"] for row in server.json("GET", vol_url("amiga", "0", "ls", path="/"))}
    assert names == {"big.bin", "Ünïcode"}
