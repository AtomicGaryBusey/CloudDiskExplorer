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


def test_a_file_cut_short_is_said_to_be_and_a_damaged_one_is_an_error():
    """A file that cannot be indexed is read by the one-pass reader, which says what is wrong as it always did."""
    data = _data(31)
    packed = bz2.compress(data, 1)
    cut = IndexedBzip2(io.BytesIO(packed[:len(packed) * 2 // 3]))
    assert 0 < cut.size < len(data) and cut.cut
    assert cut.blocks is None and cut._plain is not None and cut.read() == data[:cut.size]
    damaged = bytearray(packed)
    damaged[len(packed) // 2] ^= 0x55                                     # inside a block: its CRC no longer holds
    with pytest.raises(ArchiveError, match="corrupt compressed data"):
        IndexedBzip2(io.BytesIO(bytes(damaged))).size
    with pytest.raises(ArchiveError):
        IndexedBzip2(io.BytesIO(b"plain text, not bzip2 " * 10)).size


def test_a_file_made_to_cost_too_much_to_index_is_read_in_one_pass_instead(monkeypatch):
    """A commit security review, 2026-12-03: a crafted file can make a block fail to decode at magic after magic,
    each try a decode. A block is tried at no more than BZIP2_TRIES ends; past that the index is given up and the
    file is read as before, in one pass. Here 400 false magics stand inside one block."""
    data = _data(61)
    packed = bz2.compress(data, 1)
    real = streams._magic_offsets
    honest = sorted(real(packed, 0, streams.BLOCK_MAGIC))
    fakes = [honest[1] + 1000 + 97 * i for i in range(400) if honest[1] + 1000 + 97 * i < honest[2]]
    assert len(fakes) > streams.BZIP2_TRIES * 4
    tries = []
    real_block = IndexedBzip2._block

    def counted(self, start, end, level):
        tries.append(start)
        return real_block(self, start, end, level)

    monkeypatch.setattr(streams, "_magic_offsets",
                        lambda piece, base, magic: real(piece, base, magic) + (fakes if magic == streams.BLOCK_MAGIC
                                                                               and base == 0 else []))
    monkeypatch.setattr(IndexedBzip2, "_block", counted)
    indexed = IndexedBzip2(io.BytesIO(packed))
    indexed.seek(0)
    assert indexed.read() == data                       # the same data, by the one-pass reader
    assert indexed.blocks is None and indexed._plain is not None
    assert len(tries) <= streams.BZIP2_BATCH * 2 + streams.BZIP2_TRIES + 8      # not one decode per false magic
    assert (indexed.size, indexed.members, indexed.trailing) == (len(data), 1, 0)


def test_the_progress_hook_is_called_while_the_index_is_built_and_can_stop_it(monkeypatch):
    """The GUI's index job cancels a long decompression through the hook (a decompression bomb costs time, not
    memory): the block index's build calls it too, between batches, on the caller's thread."""
    monkeypatch.setattr(streams, "PROGRESS_EVERY", 1 << 16)
    monkeypatch.setattr(streams, "BZIP2_BATCH", 2)
    data = _data(71)
    seen = []

    class Cancelled(Exception):
        pass

    def stop(done):
        seen.append(done)
        raise Cancelled()

    indexed = IndexedBzip2(io.BytesIO(bz2.compress(data, 1)))
    with streams.progress_hook(stop), pytest.raises(Cancelled):
        indexed.size
    assert len(seen) == 1 and 0 < seen[0] < len(data)
    assert indexed.blocks is None and indexed._plain is None          # nothing half-built is kept
    assert indexed.size == len(data)                                  # and without the hook it builds


def test_the_index_is_saved_and_reused_and_a_damaged_one_is_built_again(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    data = _data(41)
    path = tmp_path / "data.bz2"
    path.write_bytes(bz2.compress(data, 1))
    with open(path, "rb") as fh:
        first = IndexedBzip2(fh)
        assert not first.reused and first.size == len(data)
        saved = first.index_path
    assert saved.is_file() and json.loads(saved.read_text(encoding="utf-8"))["size"] == len(data)
    monkeypatch.setattr(IndexedBzip2, "_build", lambda self: pytest.fail("the saved index was not used"))
    with open(path, "rb") as fh:
        again = IndexedBzip2(fh)
        assert again.reused
        again.seek(len(data) - 5000)
        assert again.read() == data[-5000:]
    monkeypatch.undo()
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    saved.write_text('{"version": 1, "packed": 1, "blocks": "nonsense"', encoding="utf-8")     # cut short: not JSON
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


def test_decodes_thrown_away_count_against_the_budget_and_the_hook_runs_on_work_not_output(monkeypatch):
    """The review of the first bound, 2026-12-03: batch entries decoded and then thrown away (an earlier block's
    end moved) were not counted, and the hook was called on decoded output only, so a file whose decodes all fail
    could not be cancelled. Both count now; and a span larger than a block can have is not decoded at all."""
    data = _data(81)
    packed = bz2.compress(data, 1)
    real = streams._magic_offsets
    honest = sorted(real(packed, 0, streams.BLOCK_MAGIC))
    # one false magic early in every block: every batch loses its alignment, block after block
    fakes = [a + 4000 for a in honest]
    monkeypatch.setattr(streams, "_magic_offsets",
                        lambda piece, base, magic: real(piece, base, magic) + (fakes if magic == streams.BLOCK_MAGIC
                                                                               and base == 0 else []))
    calls = []
    monkeypatch.setattr(streams, "BZIP2_HOOK_DECODES", 4)
    indexed = IndexedBzip2(io.BytesIO(packed))
    with streams.progress_hook(calls.append):
        indexed.seek(0)
        assert indexed.read() == data
    assert calls                                        # called on decodes, with under PROGRESS_EVERY of output
    assert indexed.blocks is not None                   # a few wasted decodes are within the budget: indexed
    monkeypatch.setattr(streams, "BZIP2_FAILS_FREE", 0)
    strict = IndexedBzip2(io.BytesIO(packed))
    strict.seek(0)
    assert strict.read() == data
    assert strict.blocks is None and strict._plain is not None        # the budget ran out: read in one pass
    monkeypatch.setattr(streams, "BZIP2_SPAN_MAX", 1000)
    monkeypatch.setattr(streams.bz2, "BZ2Decompressor", lambda: pytest.fail("a span over the limit was decoded"))
    assert IndexedBzip2(io.BytesIO(packed))._block(honest[0], honest[1], 1) is None


def test_a_stream_whose_blocks_are_not_the_ones_its_crc_names_is_refused_as_bzip2_refuses_it():
    """Every block's own CRC holds, and the stream's does not: a file with its trailer's CRC changed, as it would
    be with a whole block taken out or put in twice. bzip2 refuses it, and so does the index (which had checked the
    blocks only and read such a file as sound, 2026-12-03)."""
    data = _data(91)
    packed = bytearray(bz2.compress(data, 1))
    sound = IndexedBzip2(io.BytesIO(bytes(packed)))
    assert sound.size == len(data) and sound.blocks is not None and len(sound.blocks) >= 2
    end = sound.blocks[-1][1]                               # the end magic's bit offset: the CRC is 48 bits on
    at = (end + 48 + 12) // 8
    packed[at] ^= 0x18                                      # inside the stream's CRC, not in any block
    with pytest.raises(OSError):
        bz2.decompress(bytes(packed))
    wrong = IndexedBzip2(io.BytesIO(bytes(packed)))
    with pytest.raises(ArchiveError, match="corrupt compressed data"):
        wrong.seek(0)
        wrong.read()
    assert wrong.blocks is None


def test_an_index_saved_before_the_streams_crc_was_checked_is_built_again(tmp_path, monkeypatch):
    import json as _json

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    path = tmp_path / "data.bz2"
    path.write_bytes(bz2.compress(_data(95), 1))
    with open(path, "rb") as fh:
        first = IndexedBzip2(fh)
        first.size
        saved = first.index_path
    old = _json.loads(saved.read_text(encoding="utf-8"))
    assert old["version"] == streams.BZIP2_INDEX_VERSION == 2
    old["version"] = 1
    saved.write_text(_json.dumps(old), encoding="utf-8")
    with open(path, "rb") as fh:
        assert not IndexedBzip2(fh).reused
