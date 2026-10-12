"""exFAT browsing against a Linux-built image (tests/fixtures/make-exfat.sh; exfat.json holds Linux's hashes)."""

import gzip
import io
import json
import shutil
import struct
from pathlib import Path

import pytest

from azvhd import exfat, files
from azvhd.blob import LocalDisk
from azvhd.disk import get_volume
from azvhd.index import build_index

FIX = Path(__file__).parent / "fixtures"
EXPECTED = json.loads((FIX / "exfat.json").read_text())


@pytest.fixture(scope="module")
def volume(tmp_path_factory):
    work = tmp_path_factory.mktemp("exfat")
    image = work / "exfat.img"
    with gzip.open(FIX / "exfat.img.gz") as src, open(image, "wb") as dst:
        shutil.copyfileobj(src, dst)
    disk = LocalDisk(str(image))
    vol = get_volume(disk, "0")
    index = build_index(vol, disk, work / "index.sqlite", log=lambda *_: None)
    return vol, disk, index, image


def _extract(vol, disk, entry):
    out = io.BytesIO()
    return files.extract(vol, disk, entry, out), out.getvalue()


def test_every_file_matches_linux(volume):
    vol, disk, index, _ = volume
    assert vol.fs_type == "exfat"
    live = {r["path"]: r for r in index.db.execute("SELECT * FROM entries WHERE deleted = 0")}
    for path, expected in EXPECTED["files"].items():
        if expected.get("dir"):
            assert live[path.rstrip("/")]["kind"] == "dir"
            continue
        result, _ = _extract(vol, disk, live[path])
        assert (result["size"], result["sha256"]) == (expected["size"], expected["sha256"]), path
    assert len([r for r in live.values() if r["kind"] == "file"]) == len(
        [e for e in EXPECTED["files"].values() if not e.get("dir")])


def test_deleted_file_is_recovered(volume):
    vol, disk, index, _ = volume
    row = index.db.execute("SELECT * FROM entries WHERE path = '/trash/deleted.bin'").fetchone()
    assert row["deleted"] == 1
    result, _ = _extract(vol, disk, row)
    assert result["sha256"] == EXPECTED["deleted"]["/trash/deleted.bin"]["sha256"]


def test_valid_data_length_reads_as_zeros(volume):
    vol, disk, index, _ = volume
    row = index.db.execute("SELECT * FROM entries WHERE path = '/extended.bin'").fetchone()
    result, data = _extract(vol, disk, row)
    assert data[:5000] == b"W" * 5000 and not any(data[5120:])
    assert "valid data length" not in result["notes"]  # exFAT VDL is handled by the reader itself


def test_path_fallback_when_entry_set_cannot_be_reread(volume, monkeypatch):
    vol, disk, index, _ = volume
    row = index.db.execute("SELECT * FROM entries WHERE path = '/a/b/c/nested.txt'").fetchone()

    def refuse(offset):
        raise exfat.ExfatError("crosses a cluster boundary")

    monkeypatch.setattr(vol.fs, "entry_at", refuse)
    _, data = _extract(vol, disk, row)
    assert data == b"nested\n"


def test_fat_chain_loop_is_an_error(volume, tmp_path):
    _, _, _, image = volume
    fs = exfat.ExFAT(open(image, "rb"))
    frag = next(e for e in fs.directory(None) if e.name == "frag-a.bin")
    data = bytearray(image.read_bytes())
    chain = fs._chain(frag.first_cluster)
    # Point the third cluster back to the first: a loop.
    struct.pack_into("<I", data, fs.fat + 4 * chain[2], chain[0])
    broken = exfat.ExFAT(io.BytesIO(bytes(data)))
    with pytest.raises(exfat.ExfatError, match="corrupt FAT chain"):
        broken.runs(next(e for e in broken.directory(None) if e.name == "frag-a.bin"))


def test_not_exfat():
    with pytest.raises(exfat.ExfatError):
        exfat.ExFAT(io.BytesIO(bytes(4096)))
