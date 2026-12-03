"""xz read by its blocks (cdexp/archive/stream.py, IndexedXz): the streams' own indexes place every block, and a
read decodes only the block it is in. Before, a member late in a .tar.xz was reached by decompressing everything
before it, every time (an LZMA decoder cannot be copied, so there were no restart points)."""

import io
import lzma
import random
import struct
import tarfile
import zlib

import pytest

from cdexp import cli
from cdexp.archive import ArchiveError, open_archive
from cdexp.archive import stream as streams
from cdexp.archive.stream import FACTORIES, Decompressed, IndexedXz


def _data(seed: int, pieces: int = 200) -> bytes:
    rng = random.Random(seed)
    return b"".join(rng.randbytes(rng.randint(1, 3000)) + bytes([rng.randint(65, 90)]) * rng.randint(1, 20000)
                    for _ in range(pieces))


def _number(value: int) -> bytes:
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _blocks_of(piece: bytes, check: int) -> tuple[bytes, bytes, int, int]:
    """(stream header, block bytes with padding, unpadded size, decompressed size) of `piece` compressed alone."""
    whole = lzma.compress(piece, format=lzma.FORMAT_XZ, check=check)
    size = (struct.unpack("<I", whole[-8:-4])[0] + 1) * 4
    index = whole[-12 - size:-12]
    assert index[1] == 1                                  # one record
    at, values = 2, []
    for _ in range(2):
        value, shift = 0, 0
        while True:
            byte = index[at]
            at += 1
            value |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                break
        values.append(value)
    unpadded, plain = values
    return whole[:12], whole[12:12 + -(-unpadded // 4) * 4], unpadded, plain


def multi_block(pieces: list[bytes], check: int = lzma.CHECK_CRC64) -> bytes:
    """One xz stream holding each piece as a block of its own, as `xz -T` or xz 5.4 and later write: made here
    from single-block streams, its index and footer written as the format says."""
    parts = [_blocks_of(p, check) for p in pieces]
    header = parts[0][0]
    index = b"\x00" + _number(len(parts)) + b"".join(_number(u) + _number(n) for _, _, u, n in parts)
    index += b"\x00" * (-len(index) % 4)
    index += struct.pack("<I", zlib.crc32(index))
    backward = struct.pack("<I", len(index) // 4 - 1)
    footer = struct.pack("<I", zlib.crc32(backward + header[6:8])) + backward + header[6:8] + b"YZ"
    return header + b"".join(b for _, b, _, _ in parts) + index + footer


class Counting(io.BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.taken = 0

    def read(self, n=-1):
        data = super().read(n)
        self.taken += len(data)
        return data


@pytest.mark.parametrize("check", [lzma.CHECK_CRC32, lzma.CHECK_CRC64, lzma.CHECK_SHA256, lzma.CHECK_NONE])
def test_any_range_reads_as_the_data(check):
    data = _data(check)
    pieces = [data[i:i + 200_000] for i in range(0, len(data), 200_000)]
    packed = multi_block(pieces, check)
    assert lzma.decompress(packed) == data                # a sound xz file: liblzma reads it whole
    indexed = IndexedXz(io.BytesIO(packed))
    assert indexed.size == len(data) and len(indexed.blocks) == len(pieces) >= 4
    rng = random.Random(check)
    for _ in range(120):
        at, n = rng.randrange(len(data)), rng.randint(1, 500_000)
        indexed.seek(at)
        assert indexed.read(n) == data[at:at + n]
    indexed.seek(0)
    assert indexed.read() == data


def test_a_read_late_in_the_file_reads_only_its_block():
    """The point of the index: the last block's bytes, not the whole file. The one-pass reader takes them all."""
    data = _data(7, 400)
    pieces = [data[i:i + 250_000] for i in range(0, len(data), 250_000)]
    packed = multi_block(pieces)
    indexed_fh, plain_fh = Counting(packed), Counting(packed)
    indexed = IndexedXz(indexed_fh)
    plain = Decompressed(plain_fh, 0, None, FACTORIES["xz"], multi="xz", size=len(data))
    for reader, fh in ((indexed, indexed_fh), (plain, plain_fh)):
        fh.taken = 0
        reader.seek(len(data) - 1000)
        assert reader.read(1000) == data[-1000:]
    assert plain_fh.taken > len(packed) * 0.9
    assert indexed_fh.taken < len(packed) / 3


def test_several_streams_with_padding_and_counts_as_the_plain_reader_gives_them():
    data = _data(11, 300)
    one, two = data[:500_000], data[500_000:]
    first = multi_block([one[:250_000], one[250_000:]])
    second = multi_block([two[i:i + 200_000] for i in range(0, len(two), 200_000)], lzma.CHECK_NONE)
    assert lzma.decompress(first) == one and lzma.decompress(second) == two
    # (not lzma.decompress of the whole: Python's stops at the stream padding and returns the first stream alone,
    # without an error; `xz -d` reads both)
    packed = first + b"\x00" * 8 + second
    indexed = IndexedXz(io.BytesIO(packed))
    plain = Decompressed(io.BytesIO(packed), 0, None, FACTORIES["xz"], multi="xz")
    indexed.seek(0)
    assert indexed.read() == data
    assert (indexed.size, indexed.members, indexed.trailing) == (plain.size, plain.members, plain.trailing) == \
        (len(data), 2, 0)
    assert indexed._starts == plain._starts               # the archive check reads the streams' flags there


def _recheck(index: bytes) -> bytes:
    return index[:-4] + struct.pack("<I", zlib.crc32(index[:-4]))


def _with_index(packed: bytes, edit) -> bytes:
    size = (struct.unpack("<I", packed[-8:-4])[0] + 1) * 4
    index = bytearray(packed[-12 - size:-12])
    edit(index)
    return packed[:-12 - size] + _recheck(bytes(index)) + packed[-12:]


@pytest.mark.parametrize("change", [+1, -1])
def test_an_index_that_lies_about_a_blocks_size_is_an_error_not_misplaced_data(change):
    """The index comes from the file. A block given as larger than it decodes to, or smaller, with the index's
    check made to hold: reading across that block is an error, as the one-pass reader's (liblzma checks the
    index against the blocks at the stream's end), never data out of place."""
    data = _data(21)
    pieces = [data[i:i + 200_000] for i in range(0, len(data), 200_000)]
    packed = multi_block(pieces)

    def edit(index):                                      # the first record's decompressed size
        at = 2
        while index[at] & 0x80:
            at += 1
        at += 1
        value, end, shift = 0, at, 0
        while True:
            value |= (index[end] & 0x7F) << shift
            shift += 7
            end += 1
            if not index[end - 1] & 0x80:
                break
        new = _number(value + change)
        assert len(new) == end - at
        index[at:end] = new

    lying = _with_index(packed, edit)
    with pytest.raises(lzma.LZMAError):
        lzma.decompress(lying)
    indexed = IndexedXz(io.BytesIO(lying))
    indexed.listed()
    assert indexed.blocks is not None
    with pytest.raises(ArchiveError, match="corrupt compressed data"):
        indexed.seek(0)
        indexed.read()


def test_a_damaged_block_is_an_error_and_a_damaged_index_falls_back_to_the_one_pass_reader():
    data = _data(31)
    pieces = [data[i:i + 200_000] for i in range(0, len(data), 200_000)]
    packed = bytearray(multi_block(pieces))
    damaged = bytearray(packed)
    damaged[len(packed) // 2] ^= 0x40                     # inside a block
    indexed = IndexedXz(io.BytesIO(bytes(damaged)))
    with pytest.raises(ArchiveError, match="corrupt compressed data"):
        indexed.seek(0)
        indexed.read()
    no_check = bytearray(packed)
    no_check[-13] ^= 0x01                                 # the index's own CRC32
    fallen = IndexedXz(io.BytesIO(bytes(no_check)))
    with pytest.raises(ArchiveError):
        fallen.seek(0)
        fallen.read()
    assert fallen.blocks is None and fallen._plain is not None
    trailing = IndexedXz(io.BytesIO(bytes(packed) + b"not xz"))
    assert trailing.blocks is None and trailing.size == len(data) and trailing.trailing == len(b"not xz")


def test_a_tar_xz_over_the_threshold_lists_and_reads_its_members_through_the_index(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(streams, "XZ_INDEX_MIN", 1 << 16)
    files = {f"folder/file-{i}.bin": _data(50 + i, 40) for i in range(6)}
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    tarred = raw.getvalue()
    path = tmp_path / "set.tar.xz"
    path.write_bytes(multi_block([tarred[i:i + 300_000] for i in range(0, len(tarred), 300_000)]))
    with open(path, "rb") as fh:
        fs = open_archive(fh)
        assert isinstance(fs.fh, IndexedXz) and fs.fh.blocks is not None
        members = {m.stored: m for m in fs.members()}
        for name in reversed(list(files)):
            with fs.open(members[name]) as member:
                assert member.read() == files[name]


@pytest.mark.parametrize("kind, status", [(lzma.CHECK_CRC64, "ok"), (lzma.CHECK_NONE, "unchecked")])
def test_the_archive_check_reads_every_block_and_names_a_stream_without_checks(tmp_path, monkeypatch, kind, status):
    """`cdexp check-archive` decompresses the stream end to end so its checks run: through the index too, each
    block's check and sizes are held to as it is read; a stream made with --check=none is still named."""
    from cdexp.archive.check import check

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(streams, "XZ_INDEX_MIN", 1 << 16)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        body = _data(70, 60)
        info = tarfile.TarInfo("a.bin")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
    tarred = raw.getvalue()
    path = tmp_path / "c.tar.xz"
    path.write_bytes(multi_block([tarred[i:i + 200_000] for i in range(0, len(tarred), 200_000)], kind))
    with open(path, "rb") as fh:
        fs = open_archive(fh)
        assert isinstance(fs.fh, IndexedXz)
        rows = {r["path"]: r for r in check(fs)}
    assert rows["(xz stream)"]["status"] == status and rows["(xz stream)"]["size"] == len(tarred)
    assert [r["status"] for p, r in rows.items() if p.endswith("a.bin")] == ["unchecked"]   # tar keeps no sum


def test_a_block_the_index_calls_empty_is_decoded_not_left_out():
    """A commit security review, 2026-12-03: a block whose index record gives 0 bytes was left out unread, so
    what it held was hidden without a word. It is decoded once; one that holds data is an error."""
    data = _data(43)
    pieces = [data[i:i + 200_000] for i in range(0, len(data), 200_000)]
    packed = multi_block(pieces)

    def edit(index):                                      # the second record's decompressed size, to 0
        at = 2
        for _ in range(3):                                # past the first record's two numbers and the second's first
            while index[at] & 0x80:
                at += 1
            at += 1
        end = at
        while index[end] & 0x80:
            end += 1
        index[at:end + 1] = b"\x00"

    size = (struct.unpack("<I", packed[-8:-4])[0] + 1) * 4
    index = bytearray(packed[-12 - size:-12])
    edit(index)
    body = bytes(index[:-4]).rstrip(b"\x00")           # the old padding (the last record's size is not 0)
    body += b"\x00" * (-len(body) % 4)
    new_index = body + struct.pack("<I", zlib.crc32(body))
    backward = struct.pack("<I", len(new_index) // 4 - 1)
    flags = packed[6:8]
    footer = struct.pack("<I", zlib.crc32(backward + flags)) + backward + flags + b"YZ"
    hiding = packed[:-12 - size] + new_index + footer
    indexed = IndexedXz(io.BytesIO(hiding))
    with pytest.raises(ArchiveError):
        indexed.seek(0)
        indexed.read()
