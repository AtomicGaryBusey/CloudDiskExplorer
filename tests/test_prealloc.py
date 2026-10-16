"""Preallocated space reads as zeros, as the OS shows it, never as the stale data underneath.

Fixtures (tests/fixtures/make-prealloc.sh): XFS and ext4 images with fallocate'd files whose
unwritten extents lie on blocks of deleted files; prealloc.json holds Linux's own hashes. The NTFS
equivalent (ValidDataLength below the file size) was verified against Windows on Azure; see
docs/findings/stale-data-in-preallocated-space.md.
"""

import gzip
import hashlib
import io
import json
from pathlib import Path

import pytest

from cdexp import files
from cdexp.blob import LocalDisk
from cdexp.disk import get_volume
from cdexp.index import build_index
import fixturecopy

FIX = Path(__file__).parent / "fixtures"
EXPECTED = json.loads((FIX / "prealloc.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("fs_type", ["xfs", "ext4"])
def test_unwritten_extents_read_as_zeros(fs_type, tmp_path):
    image = tmp_path / f"{fs_type}.img"
    with gzip.open(FIX / f"prealloc-{fs_type}.img.gz") as src, open(image, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    disk = LocalDisk(str(image))
    volume = get_volume(disk, "0")
    index = build_index(volume, disk, tmp_path / "index.sqlite", log=lambda *_: None)
    for path, expected in EXPECTED[fs_type].items():
        entry = index.db.execute("SELECT * FROM entries WHERE path = ? AND deleted = 0", (path,)).fetchone()
        out = io.BytesIO()
        result = files.extract(volume, disk, entry, out)
        assert result["size"] == expected["size"], path
        assert result["sha256"] == expected["sha256"], path
        assert b"stale data" not in out.getvalue(), path


def test_valid_length_stream():
    raw = io.BytesIO(b"A" * 100 + b"stale" * 20)
    raw.size = 200
    stream = files.ValidLengthStream(raw, 100)
    assert stream.read() == b"A" * 100 + bytes(100)
    stream.seek(98)
    assert stream.read(4) == b"AA\x00\x00"
    stream.seek(150)
    assert stream.read() == bytes(50)
