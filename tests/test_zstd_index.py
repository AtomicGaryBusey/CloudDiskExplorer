"""Zstandard read by its frames (cdexp/archive/stream.py, IndexedZstd): a file of several frames (pzstd, the
seekable format, concatenated files) has each frame found by walking its block headers, and a read decodes only
the frame it is in. Before, a member late in such a .tar.zst was reached by decompressing everything before it."""

import io
import random
import struct
import tarfile

import pytest

from cdexp import cli
from cdexp.archive import ArchiveError, open_archive
from cdexp.archive import stream as streams
from cdexp.archive.stream import FACTORIES, Decompressed, IndexedZstd

zstandard = pytest.importorskip("zstandard")


def _data(seed: int, pieces: int = 200) -> bytes:
    rng = random.Random(seed)
    return b"".join(rng.randbytes(rng.randint(1, 3000)) + bytes([rng.randint(65, 90)]) * rng.randint(1, 20000)
                    for _ in range(pieces))


def frames(data: bytes, every: int, *, size_in_header: bool = True, checksum: bool = True) -> bytes:
    """`data` as one frame per `every` bytes, as pzstd writes it."""
    out = []
    for i in range(0, len(data), every):
        piece = data[i:i + every]
        if size_in_header:
            out.append(zstandard.ZstdCompressor(write_checksum=checksum).compress(piece))
        else:                                             # streamed: the header gives no size
            c = zstandard.ZstdCompressor(write_checksum=checksum, write_content_size=False).compressobj()
            out.append(c.compress(piece) + c.flush())
    return b"".join(out)


def skippable(payload: bytes) -> bytes:
    return b"\x5e\x2a\x4d\x18" + struct.pack("<I", len(payload)) + payload


class Counting(io.BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.taken = 0

    def read(self, n=-1):
        data = super().read(n)
        self.taken += len(data)
        return data


@pytest.mark.parametrize("size_in_header", [True, False])
def test_any_range_reads_as_the_data(size_in_header):
    data = _data(3)
    packed = frames(data, 300_000, size_in_header=size_in_header)
    assert zstandard.ZstdDecompressor().decompressobj().decompress(packed[:0]) == b""
    indexed = IndexedZstd(io.BytesIO(packed))
    assert indexed.size == len(data) and len(indexed.frames) >= 4
    rng = random.Random(4)
    for _ in range(120):
        at, n = rng.randrange(len(data)), rng.randint(1, 500_000)
        indexed.seek(at)
        assert indexed.read(n) == data[at:at + n]
    indexed.seek(0)
    assert indexed.read() == data


def test_a_read_late_in_the_file_reads_only_its_frame():
    data = _data(7, 400)
    packed = frames(data, 250_000)
    indexed_fh, plain_fh = Counting(packed), Counting(packed)
    indexed = IndexedZstd(indexed_fh)
    indexed.listed()
    plain = Decompressed(plain_fh, 0, None, FACTORIES["zstd"], multi="zstd", size=len(data))
    for reader, fh in ((indexed, indexed_fh), (plain, plain_fh)):
        fh.taken = 0
        reader.seek(len(data) - 1000)
        assert reader.read(1000) == data[-1000:]
    assert plain_fh.taken > len(packed) * 0.9
    assert indexed_fh.taken < len(packed) / 3


def test_skippable_frames_are_passed_over_and_the_frames_counted():
    """The seekable format ends with a skippable frame (its seek table); pzstd's frames may be preceded by one.
    zstd passes over them; so does the index. The one-pass reader stops at the first (as trailing data)."""
    data = _data(11, 300)
    packed = skippable(b"before") + frames(data[:600_000], 200_000) + skippable(b"x" * 40) + \
        frames(data[600_000:], 300_000, checksum=False) + skippable(b"seek table")
    indexed = IndexedZstd(io.BytesIO(packed))
    indexed.seek(0)
    assert indexed.read() == data
    assert indexed.trailing == 0 and indexed.members == len(indexed._starts) == len(indexed.frames)


def test_a_header_that_lies_about_a_frames_size_is_an_error_not_misplaced_data():
    data = _data(21)
    packed = bytearray(frames(data, 200_000))
    # the first frame's header: magic, descriptor, a window byte unless single-segment, then its size (4 bytes)
    descriptor = packed[4]
    assert descriptor >> 6 == 2 and not descriptor & 0x03
    at = 5 if descriptor & 0x20 else 6
    assert struct.unpack_from("<I", packed, at)[0] == 200_000
    for change in (+1, -1):
        lying = bytearray(packed)
        struct.pack_into("<I", lying, at, 200_000 + change)
        indexed = IndexedZstd(io.BytesIO(bytes(lying)))
        indexed.listed()
        assert indexed.frames is not None
        with pytest.raises(ArchiveError, match="corrupt compressed data"):
            indexed.seek(0)
            indexed.read()


def test_one_frame_trailing_data_or_a_cut_file_go_to_the_one_pass_reader():
    data = _data(31)
    one = IndexedZstd(io.BytesIO(frames(data, len(data))))
    assert one.size == len(data) and one.frames is None and one._plain is not None
    packed = frames(data, 200_000)
    trailing = IndexedZstd(io.BytesIO(packed + b"not zstd"))
    assert trailing.frames is None and trailing.size == len(data) and trailing.trailing == len(b"not zstd")
    cut = IndexedZstd(io.BytesIO(packed[:len(packed) * 2 // 3]))
    assert 0 < cut.size < len(data) and cut.cut and not trailing.cut
    assert cut.frames is None and cut.read() == data[:cut.size]


def test_a_tar_zst_over_the_threshold_lists_and_reads_its_members_through_the_index(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(streams, "ZSTD_INDEX_MIN", 1 << 16)
    files = {f"folder/file-{i}.bin": _data(50 + i, 40) for i in range(6)}
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    path = tmp_path / "set.tar.zst"
    path.write_bytes(frames(raw.getvalue(), 300_000))
    with open(path, "rb") as fh:
        fs = open_archive(fh)
        assert isinstance(fs.fh, IndexedZstd) and fs.fh.frames is not None
        members = {m.stored: m for m in fs.members()}
        for name in reversed(list(files)):
            with fs.open(members[name]) as member:
                assert member.read() == files[name]


def test_a_frame_declared_empty_is_decoded_and_its_checksum_checked():
    """A commit security review, 2026-12-03. A frame whose header says it holds nothing was left out unread, so
    what it held was hidden without a word; and a read that stopped at a frame's size left its content checksum
    unread. Both are errors now, as the one-pass reader's are."""
    data = _data(41)
    pieces = [data[i:i + 200_000] for i in range(0, len(data), 200_000)]
    framed = [zstandard.ZstdCompressor(write_checksum=True).compress(p) for p in pieces]
    hiding = bytearray(framed[1])
    at = 5 if hiding[4] & 0x20 else 6
    struct.pack_into("<I", hiding, at, 0)                 # "this frame holds nothing"
    packed = b"".join([framed[0], bytes(hiding), *framed[2:]])
    indexed = IndexedZstd(io.BytesIO(packed))
    with pytest.raises(ArchiveError):
        indexed.seek(0)
        indexed.read()
    bad_sum = bytearray(framed[0])
    bad_sum[-1] ^= 0x01                                   # the first frame's content checksum
    packed = b"".join([bytes(bad_sum), *framed[1:]])
    indexed = IndexedZstd(io.BytesIO(packed))
    indexed.seek(0)
    with pytest.raises(ArchiveError, match="corrupt compressed data"):
        indexed.read(len(pieces[0]))                      # exactly the first frame


def test_a_read_that_ends_at_a_frames_size_still_checks_its_checksum():
    """Where a frame's checksum starts on a boundary of the input fed to the decoder, a read that stopped at the
    frame's size never fed it: the checksum went unchecked (a commit security review, 2026-12-03). Made here with
    raw blocks, so the boundary is exact: header 9 bytes, two blocks, checksum from byte 8192, and a wrong one."""
    if streams._Zstd().std is not None:
        pytest.skip("the boundary is that of the zstandard package's 4 KiB feeding")
    first, second = bytes(range(256)) * 15 + b"x" * 160, b"y" * 4177           # 4000 and 4177 bytes
    header = b"\x28\xb5\x2f\xfd" + bytes([0xA4]) + struct.pack("<I", len(first) + len(second))
    block = lambda body, last: (len(body) << 3 | last).to_bytes(3, "little") + body     # noqa: E731 (raw block)
    frame = header + block(first, 0) + block(second, 1)
    assert len(frame) == 8192
    frame += b"\xde\xad\xbe\xef"                          # not the checksum of the data
    rest = zstandard.ZstdCompressor(write_checksum=True).compress(b"z" * 1000)
    indexed = IndexedZstd(io.BytesIO(frame + rest))
    indexed.seek(0)
    with pytest.raises(ArchiveError, match="corrupt compressed data"):
        indexed.read(len(first) + len(second))


def _tar_of(files: dict) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    return raw.getvalue()


@pytest.mark.parametrize("large", [False, True])
def test_skippable_frames_first_between_and_last_as_pzstd_and_the_seekable_format_write_them(tmp_path, monkeypatch,
                                                                                         large):
    """The Windows ARM64 session, 2026-12-03: a .zst that starts with a skippable frame (pzstd puts one before every
    frame) was not taken for Zstandard at all, and under the index's threshold the one-pass reader stopped at a
    skippable frame between frames and called the rest trailing data: a member after it was not found."""
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    if large:
        monkeypatch.setattr(streams, "ZSTD_INDEX_MIN", 1 << 16)
    files = {f"d/f{i}.bin": _data(80 + i, 30) for i in range(5)}
    tarred = _tar_of(files)
    pieces = [tarred[i:i + 300_000] for i in range(0, len(tarred), 300_000)]
    body = b"".join(skippable(struct.pack("<I", len(f))) + f       # pzstd's shape: the frame's size, then it
                    for f in (zstandard.ZstdCompressor(write_checksum=True).compress(p) for p in pieces))
    path = tmp_path / "p.tar.zst"
    path.write_bytes(body + skippable(b"seek table"))
    with open(path, "rb") as fh:
        fs = open_archive(fh)
        assert isinstance(fs.fh, IndexedZstd if large else Decompressed)
        members = {m.stored: m for m in fs.members()}
        assert set(files) <= set(members)
        for name in reversed(list(files)):
            with fs.open(members[name]) as member:
                assert member.read() == files[name]
        assert fs.fh.trailing == 0 and fs.fh.members == len(pieces)


@pytest.mark.parametrize("where", ["between", "first"])
def test_a_long_run_of_skippable_frames_hides_nothing(tmp_path, monkeypatch, where):
    """The Windows ARM64 session, 2026-12-03: 70,000 empty skippable frames (560 kB) in a file under the index's
    threshold. A limit of 65,536 in a row made the one-pass reader stop there and call the rest the end (6 of 8
    members not found, behind "unexpected end of data"), or the file not Zstandard at all when they came first."""
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    files = {f"d/f{i}.bin": _data(90 + i, 20) for i in range(4)}
    tarred = _tar_of(files)
    half = len(tarred) // 2
    one, two = (zstandard.ZstdCompressor().compress(p) for p in (tarred[:half], tarred[half:]))
    run = skippable(b"") * 70_000
    path = tmp_path / "many.tar.zst"
    path.write_bytes(one + run + two if where == "between" else run + one + two)
    with open(path, "rb") as fh:
        fs = open_archive(fh)
        members = {m.stored: m for m in fs.members()}
        for name, body in files.items():
            with fs.open(members[name]) as member:
                assert member.read() == body


def test_a_decoders_own_error_class_is_an_archive_error():
    """Python 3.14's compression.zstd raises ZstdError, which derives from Exception alone: a corrupt .zst escaped as
    it, not as ArchiveError (the Linux ARM64 session, 2026-12-03). Shown here with a stand-in decoder, as this test
    runs where 3.14's module may not exist."""
    class OwnError(Exception):
        pass

    class Decoder:
        def decompress(self, data, limit):
            raise OwnError("Data corruption detected")

    with pytest.raises(ArchiveError, match="corrupt compressed data: Data corruption detected"):
        streams._Std(Decoder(), errors=(OwnError,)).decompress(b"x", 10)
