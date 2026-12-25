"""LZO data (cdexp/lzodata.py): damaged LZO data is an error of that file, on its own and in Btrfs and SquashFS images
(the fixtures of test_btrfs.py and test_squashfs.py)."""

import gzip
import io
from pathlib import Path

import dissect.util.compression as native
import pytest

from cdexp import btrfs, lzodata, squashfs

FIXTURES = Path(__file__).parent / "fixtures"
DAMAGED = b"\x11\x4b\x28"                     # a copy from before the output's start, as the stream's first step
SHORT = b"\x19" + b"some text"[:8] + b"\x11\0\0"     # 8 literal bytes, then the end marker
LONG = b"\x12A\x20" + bytes(200) + b"\x01\0\0\x11\0\0"      # one byte, copied about 51,000 times
BIG = bytes(range(256)) * 4096


def test_valid_data():
    assert lzodata.decompress(SHORT, 8) == b"some tex"
    whole = lzodata.decompress(LONG, 60_000)
    assert len(whole) > 50_000 and set(whole) == {ord("A")}


@pytest.mark.parametrize("data", [DAMAGED, SHORT[:-3], SHORT[:4], b""])
def test_damaged_data_is_a_value_error(data):
    with pytest.raises(ValueError, match="damaged LZO data"):
        lzodata.decompress(data, 4096)


def test_the_python_decoder_s_error_is_the_same_one(monkeypatch):
    """Where dissect.util has no native part."""
    monkeypatch.setattr(native, "lzo", native.lzo_python)
    assert lzodata.decompress(SHORT, 8) == b"some tex"
    with pytest.raises(ValueError, match="damaged LZO data"):
        lzodata.decompress(SHORT[:-3], 8)


def test_no_more_than_the_limit_is_given():
    with pytest.raises(ValueError, match="more than 4096"):
        lzodata.decompress(LONG, 4096)
    with pytest.raises(ValueError, match="more than 7"):
        lzodata.decompress(SHORT, 7)


def test_data_longer_than_the_limit_compresses_to_is_not_decoded(monkeypatch):
    calls = []
    monkeypatch.setattr(native.lzo, "decompress", lambda *a: calls.append(len(a[0])) or b"")
    lzodata.decompress(bytes(4419), 4096)
    with pytest.raises(ValueError, match=r"more than 4096 bytes compress to \(4419\)"):
        lzodata.decompress(bytes(4420), 4096)
    assert calls == [4419]


class _Other(BaseException):
    pass


@pytest.mark.parametrize("kind", [KeyboardInterrupt, SystemExit, GeneratorExit, MemoryError, _Other])
def test_what_is_not_the_data_s_error_is_raised_on(kind, monkeypatch):
    def decode(*args):
        raise kind("stop")
    monkeypatch.setattr(native.lzo, "decompress", decode)
    with pytest.raises(kind) as caught:
        lzodata.decompress(SHORT, 8)
    assert caught.type is kind


def test_only_pyo3_s_own_exception_is_taken_for_damage(monkeypatch):
    def raising(module):
        def decode(*args):
            raise type("PanicException", (BaseException,), {"__module__": module})("index out of bounds")
        return decode
    monkeypatch.setattr(native.lzo, "decompress", raising("pyo3_runtime"))
    with pytest.raises(ValueError, match=r"damaged LZO data \(index out of bounds\)"):
        lzodata.decompress(SHORT, 8)
    monkeypatch.setattr(native.lzo, "decompress", raising("elsewhere"))
    with pytest.raises(BaseException) as caught:
        lzodata.decompress(SHORT, 8)
    assert caught.type.__module__ == "elsewhere"


def _damaged(name: str, start: bytes, skip: int) -> bytes:
    """The fixture with DAMAGED written `skip` bytes into each place that begins with `start`."""
    image = gzip.open(FIXTURES / name).read()
    assert start in image
    return image.replace(start, start[:skip] + DAMAGED + start[skip + len(DAMAGED):])


def _contents(fs, error, problem=None) -> dict:
    out = {}
    for e in fs.entries():
        if e.kind == "file":
            try:
                out[e.path] = fs.open(e).read()
            except error as exc:
                out[e.path] = str(exc)
    assert [p.startswith(problem or "none") for p in fs.problems] == [True] * bool(problem)
    return out


def test_btrfs_damaged_lzo_data_is_an_error_of_that_file():
    whole = _contents(btrfs.BtrfsFS(io.BytesIO(gzip.open(FIXTURES / "btrfs-lzo.img.gz").read())), btrfs.BtrfsError)
    assert whole["/big.bin"] == BIG
    # /repeat.txt's inline extent: a total of 93 bytes, then one segment of 85
    image = _damaged("btrfs-lzo.img.gz", bytes.fromhex("5d00000055000000000d7468"), 8)
    # an inline extent is in a tree block, whose checksum is wrong now, in both copies
    got = _contents(btrfs.BtrfsFS(io.BytesIO(image)), btrfs.BtrfsError, "tree blocks damaged in every copy")
    assert got.pop("/repeat.txt").startswith("damaged LZO data") and whole.pop("/repeat.txt")
    assert got == whole


def test_squashfs_damaged_lzo_data_is_an_error_of_that_file():
    raw = gzip.open(FIXTURES / "squashfs-lzo.img.gz").read()
    whole = _contents(squashfs.SquashFsFS(io.BytesIO(raw)), squashfs.SquashfsError)
    assert whole["/big.bin"] == BIG
    image = _damaged("squashfs-lzo.img.gz", raw[96:112], 0)      # /big.bin's blocks, the first right after the superblock
    got = _contents(squashfs.SquashFsFS(io.BytesIO(image)), squashfs.SquashfsError)
    assert got.pop("/big.bin").startswith("damaged LZO data") and whole.pop("/big.bin")
    assert got == whole


def test_a_btrfs_extent_marked_encrypted_is_refused_before_it_is_decoded(monkeypatch):
    from dissect.btrfs import btrfs as extents, stream

    calls = []
    monkeypatch.setattr(native.lzo, "decompress", lambda *a: calls.append(a) or b"")
    segment = (15).to_bytes(4, "little") + len(SHORT).to_bytes(4, "little") + SHORT + bytes(4)
    for module in (stream, extents):
        with pytest.raises(NotImplementedError, match="encryption"):
            module.decode_extent(segment, 2, 1, 4096)
    assert calls == []
