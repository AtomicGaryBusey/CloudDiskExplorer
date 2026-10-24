"""EROFS (cdexp/erofs.py), on images mkfs.erofs (erofs-utils 1.5) built from one folder and Linux 6.1 read back
(tests/fixtures/make-erofs.sh): uncompressed with inline tails, LZ4HC with compact indexes, chunk-based, and LZ4 with
full (legacy) indexes. Each holds an inline file, files over many blocks and clusters, random data, a 3 MB sparse
file, an empty file, short and long symlinks, a deep folder and a folder of 400 files over several blocks."""

import functools
import gzip
import hashlib
import io
import random
import struct
from pathlib import Path

import pytest

from cdexp import cli
from cdexp.disk import volumes
from cdexp.erofs import ErofsError, ErofsFS, lz4_block

FIXTURES = Path(__file__).parent / "fixtures"
KINDS = ["plain", "lz4hc", "chunked", "legacy"]


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@functools.cache
def _image(name: str) -> bytes:
    return gzip.open(FIXTURES / f"erofs-{name}.img.gz").read()


def _listing() -> dict:
    want = {}
    for line in (FIXTURES / "erofs-files.txt").read_text().splitlines():
        if line.startswith("link "):
            path, target = line[5:].split(" -> ")
            want[path[1:]] = ("symlink", target)
        else:
            digest, path = line.split(" ", 1)
            want[path[1:]] = ("file", digest)
    return want


@pytest.mark.parametrize("name", KINDS)
def test_images_linux_read_back(name):
    fs = ErofsFS(io.BytesIO(_image(name)))
    got = {e.path: e for e in fs.entries()}
    want = _listing()
    assert len(want) == 410 and not fs.problems
    for path, (kind, value) in want.items():
        entry = got[path]
        assert entry.kind == kind
        assert (entry.link if kind == "symlink" else hashlib.sha256(fs.open(entry).read()).hexdigest()) == value, path
    assert {p for p, e in got.items() if e.kind != "dir"} == set(want)
    assert got["/a.txt"].mtime == 1462383899 * 10**9 and got["/docs/long-link"].link == "x" * 300


def test_reading_a_compressed_file_in_pieces(env):
    fs = ErofsFS(io.BytesIO(_image("lz4hc")))
    large = next(e for e in fs.entries() if e.path == "/docs/large.bin")
    whole = fs.open(large).read()
    stream = fs.open(large)
    stream.seek(4_000_001)
    assert stream.read(10_000) == whole[4_000_001:4_010_001] and large.runs == []


def test_through_the_index_and_the_commands(env, capsys):
    path = env / "erofs.img"
    path.write_bytes(_image("lz4hc"))
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type == "erofs" and vol.fs.describe().startswith("EROFS, 4096-byte blocks")
    cli.main(["ls", str(path), "/docs/deep"])
    assert capsys.readouterr().out.split() == ["er/"]
    cli.main(["cat", str(path), "/a.txt"])
    assert capsys.readouterr().out == "hello from a.txt\n"


def test_lz4_blocks():
    assert lz4_block(b"\x50hello", 5) == b"hello"                                   # literals only
    # "ab" then a match of 6 at offset 2: overlapping, "abababab"
    assert lz4_block(b"\x22ab\x02\x00", 8) == b"abababab"
    assert lz4_block(b"\x22ab\x02\x00", 5) == b"ababa"                             # cut where the extent ends
    for bad in (b"\x50hel", b"\x10a\x05\x00", b"\x10a"):
        with pytest.raises(ErofsError):
            lz4_block(bad + (b"" if bad != b"\x10a" else b"\x02"), 100)


def test_a_bad_superblock_is_named_not_read(env):
    data = bytearray(_image("plain"))
    data[1024 + 12] = 40                                                           # blocks of 2 ** 40 bytes
    path = env / "bad.img"
    path.write_bytes(bytes(data))
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type is None and "EROFS, recognised by its superblock but not read" in vol.description


def test_a_compressed_size_past_what_its_blocks_can_give_is_an_error():
    data = bytearray(_image("lz4hc"))
    fs = ErofsFS(io.BytesIO(bytes(data)))
    big = next(e for e in fs.entries() if e.path == "/docs/big.bin")
    at = fs.inode(big.ref)["at"]
    struct.pack_into("<Q", data, at + 8, 1 << 39)                                  # an extended inode's size
    fs = ErofsFS(io.BytesIO(bytes(data)))
    with pytest.raises(ErofsError, match="more than LZ4 can give"):
        fs.open(fs.entry(big.ref)).read(10)


@pytest.mark.parametrize("seed", range(24))
def test_damaged_images_do_not_raise(seed):
    rnd = random.Random(seed)
    data = bytearray(_image(KINDS[seed % 4]))
    for _ in range(rnd.randrange(1, 300)):
        data[rnd.randrange(4096, 4096 * 12)] = rnd.randrange(256)                # inodes, folders, indexes
    try:
        fs = ErofsFS(io.BytesIO(bytes(data)))
        entries = fs.entries()
    except ErofsError:
        return
    for entry in entries:
        if entry.kind == "file":
            try:
                fs.open(entry).read(1 << 16)
            except ErofsError:
                pass


NEWER = ["lzma", "deflate", "bigpcluster", "ztailpacking", "fragments", "all"]


def _newer_listing(name: str = "erofs-newer") -> dict:
    want = {}
    for line in (FIXTURES / f"{name}-files.txt").read_text().splitlines():
        if line.startswith("link "):
            path, target = line[5:].split(" -> ")
            want[path[1:]] = ("symlink", target)
        else:
            digest, path = line.split(" ", 1)
            want[path[1:]] = ("file", digest)
    return want


@pytest.mark.parametrize("name", NEWER)
def test_newer_images_linux_6_12_read_back(name):
    """make-erofs-newer.sh: erofs-utils 1.8 (big physical clusters by default) with LZMA, DEFLATE, -C 65536,
    ztailpacking, fragments, and all at once; every file as Linux 6.12 read it. Before, the fragment images read 403
    files wrong without a word: a whole-file fragment's header was taken for an index."""
    fs = ErofsFS(io.BytesIO(gzip.open(FIXTURES / f"erofs-newer-{name}.img.gz").read()))
    got = {e.path: e for e in fs.entries()}
    want = _newer_listing()
    assert len(want) == 410 and not fs.problems
    for path, (kind, value) in want.items():
        entry = got[path]
        assert entry.kind == kind
        assert (entry.link if kind == "symlink" else hashlib.sha256(fs.open(entry).read()).hexdigest()) == value, path


def test_an_unknown_algorithm_is_refused_by_number_and_extents_are_bounded(monkeypatch):
    fs = ErofsFS(io.BytesIO(gzip.open(FIXTURES / "erofs-newer-lzma.img.gz").read()))
    with pytest.raises(ErofsError, match="compression algorithm 7 is not read"):
        fs._decompress(7, b"\x28\xb5\x2f\xfd", 10, 1)
    from cdexp import erofs

    monkeypatch.setattr(erofs, "MAX_EXTENT", 1024)
    large = next(e for e in fs.entries() if e.path == "/docs/large.bin")
    with pytest.raises(ErofsError, match="a compressed extent of .* more than this reads"):
        fs.open(large).read()


def test_a_packed_inode_cannot_read_itself_or_be_read_from_its_start(monkeypatch):
    """The commit security review (2026-10-24): a packed inode with a fragment of its own sent reads back into itself
    without end, and a flat packed inode was read from its first byte up to the fragment wanted, however far in."""
    fs = ErofsFS(io.BytesIO(gzip.open(FIXTURES / "erofs-newer-fragments.img.gz").read()))
    real = fs._extents

    def with_a_fragment(ino):
        got = real(ino)
        if ino["nid"] == fs.sb["packed_nid"]:
            return got + [(ino["size"], 1, "fragment", 0, 1, None)]
        return got
    monkeypatch.setattr(fs, "_extents", with_a_fragment)
    with pytest.raises(ErofsError, match="has a fragment of its own"):
        fs._packed()
    flat = ErofsFS(io.BytesIO(gzip.open(FIXTURES / "erofs-newer-fragments.img.gz").read()))
    ino = flat.inode(flat.sb["packed_nid"])
    flat._packed_ino, flat._packed_extents, flat._packed_cache = dict(ino, layout=0, u=0), None, {}
    reads = []
    real_read = flat._read
    monkeypatch.setattr(flat, "_read", lambda at, n: reads.append(n) or real_read(at, n))
    flat._fragment(4000, 16, 1)
    assert reads == [16]                                   # only the 16 bytes asked for


@pytest.mark.parametrize("name", ["zstd", "zstd-all"])
def test_zstandard_images_linux_6_12_read_back(name):
    """make-erofs-zstd.sh: erofs-utils 1.8 with Zstandard, by default and with -C 65536, ztailpacking and fragments;
    every file as Linux 6.12 read it (Zstandard is read since Linux 6.10)."""
    pytest.importorskip("zstandard")
    fs = ErofsFS(io.BytesIO(gzip.open(FIXTURES / f"erofs-{name}.img.gz").read()))
    got = {e.path: e for e in fs.entries()}
    want = _newer_listing("erofs-zstd")
    assert len(want) == 410 and not fs.problems
    for path, (kind, value) in want.items():
        entry = got[path]
        assert entry.kind == kind
        assert (entry.link if kind == "symlink" else hashlib.sha256(fs.open(entry).read()).hexdigest()) == value, path


def test_a_zstandard_extent_is_not_expanded_past_its_size():
    """A frame that decompresses to far more than its extent is read only as far as the extent."""
    zstandard = pytest.importorskip("zstandard")
    fs = ErofsFS(io.BytesIO(gzip.open(FIXTURES / "erofs-zstd.img.gz").read()))
    bomb = zstandard.ZstdCompressor().compress(bytes(64 << 20))
    assert fs._decompress(3, bomb, 8192, 1) == bytes(8192)
    with pytest.raises(ErofsError, match="a Zstandard extent does not decode"):
        fs._decompress(3, b"\x28\xb5\x2f\xfd" + b"not a frame", 4096, 1)
