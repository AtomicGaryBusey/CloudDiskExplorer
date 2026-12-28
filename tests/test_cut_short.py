"""A recovered file with fewer bytes than its recorded size says so (the Daybreak review, 2026-12-25): udf-history hashed
and wrote the bytes there were, and gave the recorded size and "recorded" for them; fat-orphans and ext-deleted read
through the same reader."""

import csv
import hashlib
import io
import json
import lzma
import struct
from pathlib import Path

import pytest

import fixturecopy
from cdexp import cli, filetype, udfhistory
from test_fatdeleted import windows  # noqa: F401 (fixture)
from test_gui import env  # noqa: F401 (fixture)

FIXTURES = Path(__file__).parent / "fixtures"
DIARY = "/tr/diary_#1d.txt"
WHY = "bytes could be read (its extents hold fewer, or lie past the end of the volume)"


def _rows(capsys, command, image, *args) -> list[dict]:
    capsys.readouterr()
    cli.main([command, "--format", "json", str(image), *args])
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


def _diary(capsys, disc, *args) -> dict:
    return next(r for r in _rows(capsys, "udf-history", disc, *args) if r["path"] == DIARY)


def _rewrite(disc, at: int, change) -> None:
    """A File Entry changed, with its CRC and checksum made right again."""
    with open(disc, "r+b") as f:
        f.seek(at)
        raw = bytearray(f.read(2048))
        change(raw)
        length, = struct.unpack_from("<H", raw, 10)
        struct.pack_into("<H", raw, 8, udfhistory.crc_itu(bytes(raw[16:16 + length])))
        raw[4] = (sum(raw[:4]) + sum(raw[5:16])) & 0xFF
        assert udfhistory.descriptor_ok(bytes(raw))
        f.seek(at)
        f.write(raw)


@pytest.fixture
def disc(tmp_path):
    path = tmp_path / "disc.img"
    fixturecopy.unpack(FIXTURES / "udf-history-rm3.img.gz", path)
    return path


@pytest.mark.parametrize("hashing", [True, False])
def test_a_udf_file_whose_extent_leaves_the_disc(env, disc, tmp_path, capsys, hashing):  # noqa: F811
    row = _diary(capsys, disc)
    assert row["runs_complete"] is True and "whole" not in row["contents"]
    start, size, blocks = int(row["data_runs"].split("+")[0]), row["size"], 10

    def move(raw):      # its one extent begins ten blocks before the end of the disc
        at = (216 if struct.unpack_from("<H", raw)[0] == 266 else 176)
        at += struct.unpack_from("<I", raw, at - 8)[0]
        block, = struct.unpack_from("<I", raw, at + 4)
        struct.pack_into("<I", raw, at + 4, block + (disc.stat().st_size - start) // 2048 - blocks)
    _rewrite(disc, row["entry_offset"], move)
    held = blocks * 2048
    if not hashing:
        row = _diary(capsys, disc, "--no-hash")
        assert row["sha256"] is None
    else:
        out = tmp_path / "out"
        row = _diary(capsys, disc, "--extract", str(out))
        written = Path(row["extracted"]).read_bytes()
        assert len(written) == held and hashlib.sha256(written).hexdigest() == row["sha256"]
        with open(out / "cdexp-recovered.csv", encoding="utf-8", newline="") as f:
            entries = {r["path"]: r for r in csv.DictReader(f)}
        assert entries[DIARY]["size"] == str(held)
        assert entries[DIARY]["note"] == f"not whole: only {held} of its {size} {WHY}"
        assert [p for p, r in entries.items() if r["note"]] == [DIARY]
    assert row["size"] == size and row["runs_complete"] is False
    assert f"not whole: only {held} of its {size} {WHY}" in row["contents"]
    cli.main(["udf-history", str(disc), "--no-hash"])
    assert "1 file(s) are not whole" in capsys.readouterr().err


def test_a_udf_file_with_extents_shorter_than_its_size(env, disc, capsys):  # noqa: F811
    row = _diary(capsys, disc)
    _rewrite(disc, row["entry_offset"], lambda raw: struct.pack_into("<Q", raw, 56, row["size"] + 50000))
    after = _diary(capsys, disc)
    assert after["runs_complete"] is False and after["contents"].startswith(
        f"not recorded in part: {row['size']} of its {row['size'] + 50000} bytes have a recorded extent")
    past = -row["size"] % 2048          # what Linux reads of the block its extent ends in (ffabd2b4)
    assert f"; {past:,} more, past the end of its extents, are read from the rest of the block" in after["contents"]
    assert past and "more, past the end" not in row["contents"]


def test_a_udf_file_that_grew_inside_its_last_block(env, disc, capsys):  # noqa: F811
    row = _diary(capsys, disc)
    _rewrite(disc, row["entry_offset"], lambda raw: struct.pack_into("<Q", raw, 56, row["size"] + 5))
    after = _diary(capsys, disc)
    assert after["runs_complete"] is True and after["size"] == row["size"] + 5
    assert after["contents"].startswith("recorded; 5 more, past the end of its extents, are read from the rest of the block")
    session = cli.Session(cli.SimpleNamespace(disk=str(disc), volume="auto", rebuild=False))
    try:
        extra = json.loads(cli.carved_udf_entry(session.volume, row["entry_offset"])["ntfs"])
        assert extra["contents"] == after["contents"]
    finally:
        session.close()


def test_an_orphans_file_the_image_ends_inside(env, windows, tmp_path, capsys):  # noqa: F811
    data = (windows / "winorph.vhd").read_bytes()
    first, sectors = struct.unpack_from("<II", data, 446 + 8)
    volume = data[first * 512:(first + sectors) * 512]
    whole = tmp_path / "whole.img"
    whole.write_bytes(volume)
    row, = (r for r in _rows(capsys, "fat-orphans", whole) if r["sha256"])
    assert "whole" not in row["contents"]
    cut = tmp_path / "cut.img"
    cut.write_bytes(volume[:int(row["data_runs"].split("+")[0]) + 5])
    after, = (r for r in _rows(capsys, "fat-orphans", cut) if r["sha256"])
    assert after["contents"] == f"{row['contents']}; not whole: only 5 of its {row['size']} {WHY}"


def test_a_deleted_ext_file_the_image_ends_inside(env, tmp_path, capsys):  # noqa: F811
    data = lzma.decompress((FIXTURES / "kernel-ext4-deleted.img.xz").read_bytes())
    image = tmp_path / "ext.img"
    image.write_bytes(data)
    last = max((r for r in _rows(capsys, "ext-deleted", image) if r["sha256"]),
               key=lambda r: int(r["data_runs"].split("+")[0]))
    assert "whole" not in last["recovery"]
    start, size = map(int, last["data_runs"].split("+"))
    cut = tmp_path / "cut.img"
    cut.write_bytes(data[:start + 700])
    after = next(r for r in _rows(capsys, "ext-deleted", cut) if r["inode"] == last["inode"])
    assert f"; not whole: only 700 of its {size} {WHY}" in after["recovery"]


def test_the_count_is_of_the_bytes_before_the_first_that_is_missing():
    fh = io.BytesIO(bytes(5000))
    assert filetype.runs_held(fh, [(0, 100), (4000, 1000)], 1100) == 1100
    assert filetype.runs_held(fh, [(0, 100), (4000, 3000), (0, 100)], 3200) == 1100
    assert filetype.runs_held(fh, [(5000, 10)], 10) == 0 == filetype.runs_held(fh, [], 10)
    assert filetype.runs_held(fh, [(0, 100)], 60) == 60
    assert filetype.runs_held(fh, [(0, 100), (None, 50), (0, 10)], 160) == 100
    assert filetype.runs_held(fh, [(0, 100), (None, 50), (0, 10)], 160, holes=True) == 160
