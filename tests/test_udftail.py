"""UDF files whose size goes past the lengths of their extents: Linux leaves them so when a file grows inside its last
block, and reads the rest from there (tests/fixtures/make-udf-grown.sh). cdexp gave zeros, and said nothing."""

import json

import pytest

import fixturecopy
from cdexp import cli, files, index
from cdexp.disk import volumes

WANT = {"/grown.txt": b"first part, and what was added later\n", "/two-blocks.bin": b"a" * 3000 + b"b" * 500,
        "/truncated.bin": b"a" * 3000 + bytes(500), "/whole.txt": b"written at once\n"}


@pytest.fixture
def grown(tmp_path):
    disk = cli.open_any(str(fixturecopy.gunzip("udf-grown.img.gz", tmp_path / "udf.img")))
    volume = next(v for v in volumes(disk) if v.fs_type == "udf")
    index.build_index(volume, disk, tmp_path / "index.db", log=lambda *_: None).db.close()
    idx = index.open_index(tmp_path / "index.db")
    yield disk, volume, idx
    idx.db.close()
    disk.close()


def test_what_a_file_gained_in_its_last_block_is_read(grown):
    disk, volume, idx = grown
    for path, want in WANT.items():
        assert b"".join(files.stream(volume, disk, idx.lookup(path))) == want, path


def test_and_is_said(grown):
    _, _, idx = grown
    notes = {path: json.loads(idx.lookup(path)["ntfs"] or "{}").get("recovery_note", "") for path in WANT}
    assert "add up to 25 bytes less than its size" in notes["/grown.txt"]
    assert "add up to 500 bytes less" in notes["/two-blocks.bin"]
    assert notes["/whole.txt"] == ""


def test_no_more_than_the_last_block(grown):
    """A size past the block that the last extent ends in: zeros from there, never the next file's data."""
    _, volume, idx = grown
    fs = volume.fs
    entry = next(e for e in fs.entries() if e.path == "/grown.txt")
    fe = bytearray(fs._read(entry.fe_offset, fs.block))
    fe[56:64] = (10_000).to_bytes(8, "little")
    runs = fs._runs(bytes(fe), 0)
    assert [length for _, length in runs] == [2048, 7952] and runs[1][0] is None and runs[0][0] is not None


def test_times_are_exact(grown):
    """Through a float, a time with microseconds was up to 128 ns off."""
    _, _, idx = grown
    times = [row[n] for row in map(idx.lookup, WANT) for n in ("mtime", "ctime", "atime") if row[n] is not None]
    assert len(times) >= 8 and all(t % 1000 == 0 for t in times) and any(t % 1_000_000 for t in times)
