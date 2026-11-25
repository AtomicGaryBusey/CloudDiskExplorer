"""Amiga (ADF: OFS, FFS) and Commodore 1541 (D64) disks (cdexp/archive/retro.py), on images made by amitools'
xdftool and VICE's c1541 (tests/fixtures/make-retro-disks.py; retro.json: each file's SHA-256)."""

import hashlib
import json
from pathlib import Path

import pytest

from cdexp import cli
from cdexp.archive import ArchiveError, open_archive, recognize
from cdexp.disk import get_volume

from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
import fixturecopy

HERE = Path(__file__).parent / "fixtures" / "retro"
MANIFEST = json.loads((HERE / "retro.json").read_text(encoding="utf-8"))


_OPENED: list = []


def _open(path, mode="rb"):
    """A disk file for open_archive (which has no close of its own), closed when the test ends."""
    fh = open(path, mode)
    _OPENED.append(fh)
    return fh


@pytest.fixture(autouse=True)
def _close_disk_files():
    yield
    while _OPENED:
        _OPENED.pop().close()


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    out = tmp_path_factory.mktemp("retro")
    for name in MANIFEST:
        fixturecopy.unpack(HERE / f"{name}.gz", (out / name))
    return out


@pytest.mark.parametrize("name", sorted(MANIFEST))
def test_every_file_matches(images, name, tmp_path):
    """Each file against the manifest: "/path" read from the image as a whole, "LABEL:/path" from that volume (an
    RDB partition, or a FAT volume) through the index, as cdexp cat does."""
    import io

    from cdexp import files, index

    for key, digest in MANIFEST[name].items():
        if ":" in key:
            label, path = key.split(":", 1)
            disk = cli.open_any(str(images / name))
            volume = get_volume(disk, label)
            db = tmp_path / f"{label}.db"
            if not db.exists():
                index.build_index(volume, disk, db, log=lambda *_: None)
            out = io.BytesIO()
            files.extract(volume, disk, index.open_index(db).lookup(path), out)
            data = out.getvalue()
        else:
            fs = open_archive(_open(images / name, "rb"))
            with fs.open(fs.lookup(key)) as member:
                data = member.read()
        assert hashlib.sha256(data).hexdigest() == digest, (name, key)


def test_details(images):
    with open(images / "ofs.adf", "rb") as fh:
        assert recognize(fh) == "adf"
    ofs = open_archive(_open(images / "ofs.adf", "rb"))
    assert ofs.summary() == "Amiga disk (OFS; 880 KB)" and ofs.label == "OFS Disk"
    big = ofs.lookup("/big.bin")
    assert big.info["protection"] == "----rw-d" and big.mtime is not None
    assert "gone.txt" not in {m.name for m in ofs.entries()}
    ffs = open_archive(_open(images / "ffs.adf", "rb"))
    assert ffs.summary() == "Amiga disk (FFS, directory cache and international names; 880 KB)"
    d64 = open_archive(_open(images / "test.d64", "rb"))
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
    fs = open_archive(_open(path, "rb"))
    assert fs.summary().endswith("1 sector(s) recorded with read errors")
    assert hashlib.sha256(fs.open(fs.lookup("/BIG DATA")).read()).hexdigest() == MANIFEST["test.d64"]["/BIG DATA"]


def test_damage_is_reported(images, tmp_path):
    data = bytearray((images / "ofs.adf").read_bytes())
    data[880 * 512 + 0x18:880 * 512 + 0x18 + 4 * 72] = b"\xff" * (4 * 72)   # the root's hash table points off the disk
    bad = tmp_path / "bad.adf"
    bad.write_bytes(bytes(data))
    with pytest.raises(ArchiveError):
        open_archive(_open(bad, "rb")).entries()


def test_cli_and_gui(images, env, server, capsys):  # noqa: F811
    cli.main(["cat", str(images / "test.d64"), "/README"])
    assert capsys.readouterr().out.replace("\r", "\n").startswith("cbm dos test file")
    assert get_volume(cli.open_any(str(images / "ofs.adf")), "0").fs_type == "archive"
    server.json("POST", "/api/disks", {"name": "amiga", "url": str(images / "ffs.adf")}, expect=201)
    job = server.json("POST", "/api/disks/amiga/volumes/0/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    names = {row["name"] for row in server.json("GET", vol_url("amiga", "0", "ls", path="/"))}
    assert names == {"big.bin", "Ünïcode"}


def test_more_disks(images):
    d71 = open_archive(_open(images / "test.d71", "rb"))
    assert d71.summary() == "Commodore 1571 disk (70 tracks; ID '71')"
    huge = d71.lookup("/HUGE")
    tracks = {t for t, _s, _d in d71._chain(*huge.info["_start"], 2000)}
    assert max(tracks) > 35   # the file continues on the disk's second side
    d81 = open_archive(_open(images / "test.d81", "rb"))
    assert d81.summary() == "Commodore 1581 disk (80 tracks; ID '81')" and d81.label == "CDEXP 1581"
    rdb = cli.open_any(str(images / "rdb.hdf"))
    from cdexp.disk import volumes

    vols = volumes(rdb)
    assert [v.description for v in vols] == ["Amiga partition DH0 (DOS\\3)", "Amiga partition DH1 (DOS\\3)"]
    assert get_volume(rdb, "1").fs.label == "Data"
    st = volumes(cli.open_any(str(images / "atari.st")))[0]
    assert st.fs_type == "fat" and "Atari ST disk (68000 boot sector" in st.description
    msa = cli.open_any(str(images / "atari.msa"))
    assert msa.describe().startswith("MSA image (Magic Shadow Archiver, Atari ST; 80 tracks from 0, 2 side(s)")
    assert msa.read(737280) == (images / "atari.st").read_bytes()   # hmsa's file decodes to the disk it came from


def test_msa_header_is_checked():
    """A crafted MSA header (54,793 sectors a track, first track 64,000) is refused before anything is allocated."""
    from cdexp.floppy import FloppyError, read_msa

    with pytest.raises(FloppyError, match="not an MSA image"):
        read_msa(b"\x0e\x0f\xd6\x09\x00\x01\xfa\x00\x00\x4f" + bytes(64))
