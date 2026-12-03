"""bzip2 read by its blocks (cdexp/archive/stream.py, IndexedBzip2): each block's bit offset and decoded size found
once and saved, so a member late in a .tar.bz2 costs its own blocks, not everything before it. NIST publishes its
carving images only as .tbz2: 40 pictures out of the 233 MB archive took 259 s before and 17 s with the index, and
`cdexp carve inner:ARCHIVE#/images/X.dd` over ten minutes before and 5 s after (2026-12-03)."""

import bz2
import io
import json
import os
import random
import tarfile

import pytest

from cdexp import cli
from cdexp.archive import ArchiveError, open_archive
from cdexp.archive import stream as streams
from cdexp.archive.stream import FACTORIES, Decompressed, IndexedBzip2


def _data(seed: int, pieces: int = 300) -> bytes:
    """Runs of random bytes and of one repeated byte: blocks of very different compressed sizes."""
    rng = random.Random(seed)
    return b"".join(rng.randbytes(rng.randint(1, 4000)) + bytes([rng.randint(65, 90)]) * rng.randint(1, 30000)
                    for _ in range(pieces))


@pytest.mark.parametrize("level", [1, 5, 9])
def test_any_range_reads_as_the_data_and_blocks_start_at_any_bit(level):
    data = _data(level)
    indexed = IndexedBzip2(io.BytesIO(bz2.compress(data, level)))
    assert indexed.size == len(data)
    if level == 1:                  # at 9 the runs of one byte pack this data into a single block
        assert len(indexed.blocks) >= 2
        assert any(start % 8 for start, _, _, _ in indexed.blocks)      # not byte-aligned: found bit by bit
    rng = random.Random(level)
    for _ in range(150):
        at, n = rng.randrange(len(data)), rng.randint(1, 400_000)
        indexed.seek(at)
        assert indexed.read(n) == data[at:at + n]
    indexed.seek(0)
    assert indexed.read() == data
    indexed.seek(len(data))
    assert indexed.read(10) == b""


def test_several_streams_an_empty_one_and_trailing_bytes_as_the_plain_reader_counts_them():
    data = _data(11, 120)
    packed = bz2.compress(data[:300_000], 1) + bz2.compress(b"", 9) + bz2.compress(data[300_000:], 3) + b"not bzip2"
    indexed = IndexedBzip2(io.BytesIO(packed))
    plain = Decompressed(io.BytesIO(packed), 0, None, FACTORIES["bzip2"], multi="bzip2")
    indexed.seek(0)
    assert indexed.read() == data
    assert (indexed.size, indexed.members, indexed.trailing) == (plain.size, plain.members, plain.trailing)
    assert indexed.trailing == len(b"not bzip2")


def test_a_magic_that_is_not_a_blocks_start_is_passed_over(monkeypatch):
    """The 48 bits of the block magic can occur inside a block's data. Such a place makes "its block" fail to
    decode, and the block before it then ends at the next magic instead: the data is the same."""
    data = _data(21)
    packed = bz2.compress(data, 1)
    real = streams._magic_offsets
    honest = sorted(real(packed, 0, streams.BLOCK_MAGIC))
    fakes = [(honest[1] + honest[2]) // 2, honest[-1] + 77]             # inside the second block, and the last

    def with_fakes(piece, base, magic):
        found = real(piece, base, magic)
        return found + fakes if magic == streams.BLOCK_MAGIC and base == 0 else found

    monkeypatch.setattr(streams, "_magic_offsets", with_fakes)
    indexed = IndexedBzip2(io.BytesIO(packed))
    indexed.seek(0)
    assert indexed.read() == data
    assert not {start for start, _, _, _ in indexed.blocks} & set(fakes)


def test_a_file_cut_short_or_damaged_is_an_error_not_short_data():
    data = _data(31)
    packed = bz2.compress(data, 1)
    with pytest.raises(ArchiveError, match="cut short|does not decode"):
        IndexedBzip2(io.BytesIO(packed[:len(packed) * 2 // 3])).size
    damaged = bytearray(packed)
    damaged[len(packed) // 2] ^= 0x55                                     # inside a block: its CRC no longer holds
    with pytest.raises(ArchiveError, match="does not decode|cut short"):
        IndexedBzip2(io.BytesIO(bytes(damaged))).size
    with pytest.raises(ArchiveError, match="not a bzip2 stream"):
        IndexedBzip2(io.BytesIO(b"plain text, not bzip2 " * 10)).size


def test_the_index_is_saved_and_reused_and_a_damaged_one_is_built_again(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    data = _data(41)
    path = tmp_path / "data.bz2"
    path.write_bytes(bz2.compress(data, 1))
    with open(path, "rb") as fh:
        first = IndexedBzip2(fh)
        assert not first.reused and first.size == len(data)
        saved = first.index_path
    assert saved.is_file() and json.loads(saved.read_text())["size"] == len(data)
    monkeypatch.setattr(IndexedBzip2, "_build", lambda self: pytest.fail("the saved index was not used"))
    with open(path, "rb") as fh:
        again = IndexedBzip2(fh)
        assert again.reused
        again.seek(len(data) - 5000)
        assert again.read() == data[-5000:]
    monkeypatch.undo()
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    saved.write_text('{"version": 1, "packed": 1, "blocks": "nonsense"')     # cut short: not JSON
    with open(path, "rb") as fh:
        rebuilt = IndexedBzip2(fh)
        assert not rebuilt.reused and rebuilt.size == len(data)


def test_a_tar_bz2_over_the_threshold_lists_and_reads_its_members_through_the_index(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(streams, "BZIP2_INDEX_MIN", 1 << 16)
    files = {f"folder/file-{i}.bin": _data(50 + i, 40) for i in range(6)}
    path = tmp_path / "set.tar.bz2"
    with tarfile.open(path, "w:bz2", compresslevel=1) as tar:
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    with open(path, "rb") as fh:
        fs = open_archive(fh)
        assert isinstance(fs.fh, IndexedBzip2)
        members = {m.stored: m for m in fs.members()}
        for name in reversed(list(files)):                              # last member first: no pass from the start
            with fs.open(members[name]) as member:
                assert member.read() == files[name]
    assert os.listdir(tmp_path / "cache")                               # the index was saved under the cache
