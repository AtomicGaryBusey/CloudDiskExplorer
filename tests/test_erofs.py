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
    for line in (FIXTURES / "erofs-files.txt").read_text(encoding="utf-8").splitlines():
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


def test_a_files_count_of_blocks_hides_nothing():
    """Linux reads by the index alone. A file was refused as more than LZ4 can give from so few blocks, unless the volume's
    superblock said that files may share them."""
    from cdexp import erofs

    fs = ErofsFS(io.BytesIO(_image("dedupe")))
    fs.sb["incompat"] &= ~erofs.INCOMPAT_FRAGMENTS
    ino = next(fs.inode(e.ref) for e in fs.entries() if e.path == "/third")
    assert ino["size"] > max(ino["u"], 1) * 4096 * 255
    assert hashlib.sha256(fs.read_all({**ino, "u": 0})).hexdigest() == DEDUPE["/third"]


def test_an_extent_that_gives_less_than_its_length_is_an_error(monkeypatch):
    """With the count of blocks held against nothing, this is what tells a size that the contents do not reach."""
    fs = ErofsFS(io.BytesIO(_image("lz4hc")))
    ino = next(fs.inode(e.ref) for e in fs.entries() if e.path == "/docs/big.bin")
    whole = fs._decompress
    monkeypatch.setattr(fs, "_decompress", lambda *args: whole(*args)[:-1])
    with pytest.raises(ErofsError, match="an extent at 0 gives [0-9]+ bytes, not"):
        fs.read_all(ino)


def test_a_compressed_size_past_what_is_read_is_an_error():
    data = bytearray(_image("lz4hc"))
    fs = ErofsFS(io.BytesIO(bytes(data)))
    big = next(e for e in fs.entries() if e.path == "/docs/big.bin")
    at = fs.inode(big.ref)["at"]
    struct.pack_into("<Q", data, at + 8, 1 << 39)                                  # an extended inode's size
    fs = ErofsFS(io.BytesIO(bytes(data)))
    with pytest.raises(ErofsError, match="clusters, more than this reads"):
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
    for line in (FIXTURES / f"{name}-files.txt").read_text(encoding="utf-8").splitlines():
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


# Small images written here: 512-byte blocks, 32-byte inodes one after another after the folders' blocks

DIR, REG = 0o40755, 0o100644


def _dirblock(names: list[tuple[bytes, int]]) -> bytes:
    at, heads = 12 * len(names), b""
    for name, nid in names:
        heads += struct.pack("<QHBB", nid, at, 0, 0)
        at += len(name)
    return heads + b"".join(name for name, _ in names)


def _written(nodes: list[tuple], blocks: list[bytes] = ()) -> ErofsFS:
    """`nodes`: (mode, layout, size, u, what follows the inode), the first the root; `blocks` go from block 4 on."""
    head = bytearray((4 + len(blocks)) * 512)
    for i, block in enumerate(blocks):
        head[(4 + i) * 512:(4 + i) * 512 + len(block)] = block
    area = bytearray()
    for mode, layout, size, u, extra in nodes:
        area += bytes(-len(area) % 32)
        area += struct.pack("<HHHHIIIIHH", layout << 1, 0, mode, 1, size, 0, u, 0, 0, 0) + bytes(4) + extra
    image = head + area + bytes(-len(area) % 512)
    struct.pack_into("<I", image, 1024, 0xE0F5E1E2)
    struct.pack_into("<IBBH", image, 1032, 0, 9, 0, 0)
    struct.pack_into("<QQIIII", image, 1040, len(nodes), 0, 0, len(image) // 512, len(head) // 512, 0)
    return ErofsFS(io.BytesIO(bytes(image)))


def _three_blocks(change=lambda blocks: None) -> ErofsFS:
    """A root folder of three blocks of 30 names, all of the file "hi" (nid 2)."""
    blocks = [bytearray(_dirblock([(b"b%df%02d" % (b, i), 2) for i in range(30)])) for b in range(3)]
    change(blocks)
    return _written([(DIR, 4, 1536, 0, struct.pack("<3I", 4, 5, 6)), (REG, 2, 2, 0, b"hi")], blocks)


def test_a_damaged_name_place_costs_only_the_names_that_meet_there():
    """One entry's name offset past its block: none of the folder's 90 names was listed."""
    assert len(_three_blocks().entries()) == 90
    fs = _three_blocks(lambda blocks: struct.pack_into("<H", blocks[1], 12 * 5 + 8, 60000))
    entries = {e.path: e for e in fs.entries()}
    assert len(entries) == 90 and "/b1f04b1f05" in entries and "/b1f06" in entries
    assert entries["/\\(empty)"].ref == 2 and fs.open(entries["/\\(empty)"]).read() == b"hi"
    assert len(fs.problems) == 2 and sum(bool(e.note) for e in entries.values()) == 2


@pytest.mark.parametrize("place", [0, 7, 24, 12 * 41, 60000])
def test_a_damaged_first_place_is_worked_out_from_the_others(place):
    """The first name's place also says how many entries the block has."""
    fs = _three_blocks(lambda blocks: struct.pack_into("<H", blocks[1], 8, place))
    assert {e.name for e in fs.entries()} >= {f"b1f{i:02}" for i in range(30)}
    assert fs.problems


def test_a_folder_block_with_no_names_costs_only_its_own():
    def wipe(blocks):
        blocks[1][:] = bytes(512)

    fs = _three_blocks(wipe)
    assert len(fs.entries()) == 60 and "512 of the 1536 bytes" in fs.unreadable["/"]
    assert fs.problems == [f"/: {fs.unreadable['/']}"]


def test_a_folders_hole_is_said_and_not_built():
    """A folder of 1 GiB that is one hole was made in memory, as zeros, before its first block was refused."""
    import tracemalloc

    fs = _written([(DIR, 4, 1 << 30, 21, struct.pack("<I", 0xFFFFFFFF))])
    tracemalloc.start()
    assert fs.entries() == [] and tracemalloc.get_traced_memory()[1] < 1 << 20
    tracemalloc.stop()
    assert "a hole at byte 0" in fs.unreadable["/"]


def test_erofs_dot_and_repeated_names(env, capsys):
    names = _dirblock([(b".", 0), (b"..", 4), (b"ok", 4), (b"ok", 4)])
    fs = _written([(DIR, 2, len(names), 0, names.ljust(96, b"\0")), (REG, 2, 6, 0, b"secret")])
    assert [(e.path, bool(e.note)) for e in fs.entries()] == [("/\\x2E\\x2E", True), ("/ok", False), ("/ok", True)]
    image, out = env / "dots.img", env / "a" / "out"
    image.write_bytes(fs.fh.getvalue())
    cli.main(["cp", "-r", str(image), "/", "-o", str(out)])
    written = [p for p in env.rglob("*") if p.is_file() and p.read_bytes() == b"secret"]
    assert len(written) == 3 and all(p.is_relative_to(out) for p in written)
    capsys.readouterr()
    cli.main(["cat", str(image), "/\\x2E\\x2E"])
    assert capsys.readouterr().out == "secret"


def test_the_names_of_one_erofs_inode_share_its_runs(monkeypatch):
    """A folder that repeats one block of names, all of one file in scattered chunks."""
    import cdexp.erofs as E

    runs, times = 50, 20
    table = struct.pack(f"<{runs}I", *[2 * i + 10 for i in range(runs)])
    slots = (32 + 4 * times + 31) // 32
    nodes = [(DIR, 4, times * 512, 0, struct.pack(f"<{times}I", *[4] * times)), (REG, 4, runs * 512, 0, table)]
    block = _dirblock([(b"%02d" % i, slots) for i in range(36)])
    entries = _written(nodes, [block]).entries()
    assert len(entries) == 36 * times and {len(e.runs) for e in entries} == {runs}
    assert len({id(e.runs) for e in entries}) == 1
    monkeypatch.setattr(E.bounded.Blocks.__init__, "__defaults__", (3,))
    fs = _written(nodes, [block])
    assert len(fs.entries()) == 36 * 4 and "the same block twice" in fs.problems[-1]
    monkeypatch.setattr(E, "MAX_CHUNKS", runs - 1)
    fs = _written(nodes, [block])
    assert {len(e.runs) for e in fs.entries()} == {0} and "1 file(s) are listed without the place" in fs.problems[-1]


def test_nested_erofs_folders_are_bounded_by_their_paths():
    name = b"d" * 200                                # each inode and its one entry: 8 slots
    nodes = [(DIR, 2, 212, 0, _dirblock([(name, 8 * (i + 1) if i < 199 else 0)])) for i in range(200)]
    fs = _written(nodes)
    longest = max(len(e.path) for e in fs.entries())
    assert 32000 < longest <= 32767 and "1 entries are not listed, nor what is below them" in fs.problems[-1]


@pytest.mark.parametrize("layout, u", [(0, 4), (4, 21)])
def test_a_folder_that_claims_more_than_the_volume_is_gone_through_as_far_as_the_volume(layout, u, monkeypatch):
    """A flat folder of 1 GiB from block 4 on, or one chunk of 1 GiB there, in an image of 4 KB."""
    import cdexp.erofs as E

    taken, take = [], E.bounded.Blocks.take
    monkeypatch.setattr(E.bounded.Blocks, "take",
                        lambda self, block, folder: taken.append(block) or take(self, block, folder))
    block = _dirblock([(b"ok", 0)]).ljust(512, b"\0")
    fs = _written([(DIR, layout, 1 << 30, u, struct.pack("<I", 4))], [block])
    entries = fs.entries()
    assert [e.path for e in entries] == ["/ok"]
    assert 0 < len(taken) <= fs.volume_size // 512
    assert "outside the volume" in fs.unreadable["/"] or "first name" in fs.unreadable["/"]
    assert str(1 << 30) in fs.unreadable["/"]


def test_all_folders_share_one_room(monkeypatch):
    import cdexp.erofs as E

    monkeypatch.setattr(E, "MAX_FOLDERS", 1024)
    fs = _three_blocks()
    fs.entries()
    assert "more than 1024 bytes" in fs.unreadable["/"]
    monkeypatch.setattr(E, "MAX_FOLDERS", 1536)
    assert len(_three_blocks().entries()) == 90


def test_a_links_chunks_are_mapped_only_as_far_as_a_link_goes(monkeypatch):
    """A link of 100,000 chunks, past the chunks mapped for a listing: its target was still read by mapping them all."""
    import cdexp.erofs as E

    count = 100_000
    names = _dirblock([(b"link", 4)]).ljust(96, b"\0")
    monkeypatch.setattr(E, "MAX_CHUNKS", 10)
    mapped, pieces = [], ErofsFS._pieces
    monkeypatch.setattr(ErofsFS, "_pieces", lambda self, ino: mapped.append(ino["size"]) or pieces(self, ino))
    fs = _written([(DIR, 2, 16, 0, names), (0o120777, 4, count * 512, 0, struct.pack("<I", 4) * count)],
                  [b"target".ljust(512, b"\0")])
    [link] = fs.entries()
    assert link.link.startswith("target") and link.runs == [] and max(mapped) <= 4096
    # a compressed one of that size is not read, and it is said
    fs = _written([(DIR, 2, 16, 0, names), (0o120777, 1, 1 << 30, 0, bytes(64))])
    [link] = fs.entries()
    assert link.link is None and "over the 4096 one has at most: not read" in fs.problems[0]


# made of three files of 2026-12-30 by mkfs.erofs 1.7.1: -b 4096 -z lz4 -E fragments. fsck.erofs --extract gives these same bytes
INTERLACED = {"/random0": "2441d1fa56d98f44989764bd99f4a52c76a789a6629042ee66f9c6a4c6558b6e",
              "/random1": "610e9fac7701a18795cdc43a2da9cfe13e5f37ef2ec7bca52e26b8d0d39ebf12",
              "/text1": "0ad59772c3a664f76991d0096d2257042720d45c38fab85d4f56aaa79b8b6674"}


def test_the_end_of_a_file_stored_as_it_is_short_of_its_block_is_read_from_its_place():
    """The packed inode's last extent ends before its block does. It was read from the block's end: wrong bytes, and no word of it."""
    fs = ErofsFS(io.BytesIO(_image("interlaced")))
    packed = fs._packed()
    *_, (start, length, how, _, held, _) = fs._extents(packed)
    assert how == "interlaced" and start % 4096 + length < held == 4096 and start + length == packed["size"]
    assert {e.path: hashlib.sha256(fs.open(e).read()).hexdigest() for e in fs.entries() if e.kind == "file"} == INTERLACED


# made of two files by mkfs.erofs 1.9.4: -b 512 -z lz4 -E ztailpacking,fragments. Linux 7.0 gives these same bytes; fsck.erofs 1.9.4 does not
INLINE_TAIL = {"/first.txt": "ba55de05bcc6bc5c2014ae04cfba1e41007dc5542f61725a3e0c5a257bc0f1c6",
               "/last.bin": "9002f98a2417e613c338ad0cb17ad863988d34e016fb4df0951a9924fa8eeb14"}


def test_an_end_kept_beside_the_index_as_it_is_is_not_rotated():
    """The packed inode's end crosses a block boundary and lies beside its index, not in a block. It was read as a block's
    bytes are, rotated: wrong bytes at the end of a file, and no word of it."""
    fs = ErofsFS(io.BytesIO(_image("inline-tail")))
    packed = fs._packed()
    *_, (start, length, how, _, held, _) = fs._extents(packed)
    assert how == "plain" and held == length and start // 512 < (start + length - 1) // 512 and start + length == packed["size"]
    assert {e.path: hashlib.sha256(fs.open(e).read()).hexdigest() for e in fs.entries() if e.kind == "file"} == INLINE_TAIL


@pytest.mark.parametrize("held", [4096, 8192])
@pytest.mark.parametrize("at", [0, 1, 1596, 4095])
def test_an_interlaced_extent_of_each_length(held, at):
    """Its bytes lie in its blocks from its own place in a block on, up to the end, and go on at their start (Linux's
    z_erofs_transform_plain): one that ends short of that end, at it, one byte past it, and all of its blocks."""
    fs = ErofsFS(io.BytesIO(_image("interlaced")))
    contents = random.Random(at).randbytes(held)
    to_end = 4096 - at
    raw = contents[to_end:] + contents[:to_end]
    fs._read = lambda where, size: raw[:size]
    for length in {1, to_end - 1, to_end, to_end + 1, held - 1, held} - {0}:
        if length <= held:
            ino = {"nid": 1, "size": 4096 + at + length}
            extents = [(4096 + at, length, "interlaced", 0, held, None)]
            assert fs.read_compressed(ino, extents, 4096 + at, length) == contents[:length], length


@pytest.mark.parametrize("flag", [0x2, 0x4])
def test_a_map_header_whose_two_big_cluster_flags_differ_is_said_to_be_damaged(flag):
    """Linux reads none of such a file (-EFSCORRUPTED): mkfs.erofs 1.7.1 writes some inodes over the header of another."""
    raw = bytearray(_image("interlaced"))
    fs = ErofsFS(io.BytesIO(raw))
    ino = next(i for e in fs.entries() if e.kind == "file" and (i := fs.inode(e.ref))["layout"] == 3 and i["size"] > 4096)
    at = -(-ino["tail_at"] // 8) * 8 + 4
    advise, = struct.unpack_from("<H", raw, at)
    assert not advise & 6
    struct.pack_into("<H", raw, at, advise | flag)
    with pytest.raises(ErofsError, match="contradicts itself"):
        fs = ErofsFS(io.BytesIO(raw))
        fs.read_all(fs.inode(ino["nid"]))


# made by mkfs.erofs 1.7.1: -b 4096 -z lz4 -E dedupe, of a text of 12 KiB and two files of 1,500 times that text. fsck.erofs --extract gives these same bytes
DEDUPE = {"/first": "4ef2a677dab8222bc4f235b66e8c9ad4f8b5e9c424b2e9aaeff3e2efcffcfbf5",
          "/again": "0614fa7b7f9c8166dbfff6b8d12a17ed7eadad9f70faaca7c4a2e3658b1eeb98",
          "/third": "0614fa7b7f9c8166dbfff6b8d12a17ed7eadad9f70faaca7c4a2e3658b1eeb98"}


def test_a_file_whose_clusters_are_other_files_too_is_read():
    """dedupe: a file has no blocks of its own for what another file has too, so their number bounds nothing."""
    fs = ErofsFS(io.BytesIO(_image("dedupe")))
    inodes = {e.path: fs.inode(e.ref) for e in fs.entries() if e.kind == "file"}
    assert inodes["/third"]["size"] > max(inodes["/third"]["u"], 1) * 4096 * 256 * 8      # past the bound for a file alone
    assert {path: hashlib.sha256(fs.read_all(i)).hexdigest() for path, i in inodes.items()} == DEDUPE


def test_a_size_past_a_shared_volumes_index_is_an_error():
    data = bytearray(_image("dedupe"))
    fs = ErofsFS(io.BytesIO(bytes(data)))
    ino = next(i for e in fs.entries() if e.path == "/third" and (i := fs.inode(e.ref)))
    extended = data[ino["at"]] & 1
    struct.pack_into("<Q" if extended else "<I", data, ino["at"] + 8, 1 << 39 if extended else 0xFFFFFFFF)
    fs = ErofsFS(io.BytesIO(bytes(data)))
    with pytest.raises(ErofsError):
        fs.read_compressed(fs.inode(ino["nid"]), fs._extents(fs.inode(ino["nid"])), 0, 10)


def test_an_index_made_to_be_endless_is_refused_before_it_is_read(monkeypatch):
    """Its size, block count and flags are the image's own words, and a sparse image has room for any index."""
    data = bytearray(_image("dedupe"))
    fs = ErofsFS(io.BytesIO(bytes(data)))
    ino = next(i for e in fs.entries() if e.path == "/third" and (i := fs.inode(e.ref)))
    monkeypatch.setattr(ErofsFS, "_full", lambda *a: pytest.fail("read"))
    monkeypatch.setattr(ErofsFS, "_compact", lambda *a: pytest.fail("read"))
    from cdexp import erofs
    with pytest.raises(ErofsError, match="clusters, more than this reads"):
        fs._extents({**ino, "size": (erofs.MAX_CLUSTERS + 1) * 4096, "u": 0xFFFFFFFF})


def test_a_file_whose_index_is_all_zeros_says_so(env, capsys):
    """erofs-no-index.img.gz is by mkfs.erofs 1.7.1 (-b 512 -z lz4 -C 4096 -E dedupe) of a text of 12 KiB and one of 200 times
    that: the first file's index was left as zeros. fsck.erofs finds nothing wrong, and extracts these same bytes."""
    from cdexp import files

    path = env / "no-index.img"
    path.write_bytes(_image("no-index"))
    fs = ErofsFS(io.BytesIO(path.read_bytes()))
    inodes = {e.path: fs.inode(e.ref) for e in fs.entries() if e.kind == "file"}
    assert {name: fs.index_never_written(i["nid"]) for name, i in inodes.items()} == {"/first": True, "/second": False}
    given = fs.read_all(inodes["/first"])
    assert len(given) == 12288 and hashlib.sha256(given).hexdigest() != DEDUPE["/first"]
    cli.main(["stat", str(path), "/first"])
    assert files.EROFS_NO_INDEX in capsys.readouterr().out
    cli.main(["cp", str(path), "/first", "-o", str(env / "out")])
    assert next((env / "out").rglob("first")).read_bytes() == given
    assert any(files.EROFS_NO_INDEX in p.read_text(errors="replace", encoding="utf-8") for p in (env / "out").rglob("*") if p.is_file() and p.name != "first")
    cli.main(["stat", str(path), "/"])
    assert files.EROFS_NO_INDEX not in capsys.readouterr().out


def test_an_index_of_zeros_that_is_true_is_not_said_to_be_wrong(env, capsys):
    """erofs-zeros-true.img.gz is by mkfs.erofs 1.7.1 (-b 2048 -z lz4 -C 65536 -E dedupe,noinline_data) of made-up bytes: /g0 is
    its first two blocks five times over, so its true index is blocks 1, 2, 1, 2, ..., which are zeros. Linux reads it right, and so
    does this. Nothing tells it from an index that was never written: what is said may not claim that the bytes are wrong."""
    path = env / "zeros-true.img"
    path.write_bytes(_image("zeros-true"))
    fs = ErofsFS(io.BytesIO(path.read_bytes()))
    [g0] = [e for e in fs.entries() if e.path == "/g0"]
    assert hashlib.sha256(fs.read_all(fs.inode(g0.ref))).hexdigest() == "8f6a2a0b1a21316e01e8e964fb153a7a56eb167fd43e981f38da08f199a37841"
    assert fs.index_never_written(g0.ref)
    cli.main(["stat", str(path), "/g0"])
    said = " ".join(capsys.readouterr().out.split())
    assert "is all zeros" in said and "which need not be what the file held" in said and "not what the file" not in said


def test_a_file_whose_part_of_the_packed_inode_leads_into_the_superblock_says_so(env, capsys):
    """erofs-into-superblock.img.gz is by mkfs.erofs 1.7.1 (-b 512 -z lz4 -E fragments,force-inode-compact) of three files of made-up
    bytes. The packed inode's index begins as zeros and goes on as garbage: /f0 reads as what is beside the superblock. Linux
    gives wrong bytes too; it was given with no word of it."""
    from cdexp import files

    path = env / "into-superblock.img"
    path.write_bytes(_image("into-superblock"))
    fs = ErofsFS(io.BytesIO(path.read_bytes()))
    [f0] = [e for e in fs.entries() if e.path == "/f0"]
    given = fs.read_all(fs.inode(f0.ref))
    assert len(given) == 300 and hashlib.sha256(given).hexdigest() != "cc422bd3baa6efba1b7d8112169b85deecb9a10201b88ef8a0bf4c5b2aab402d"
    assert fs.leads_into_superblock(f0.ref) and not fs.index_never_written(f0.ref)
    cli.main(["stat", str(path), "/f0"])
    assert files.EROFS_INTO_SUPERBLOCK in capsys.readouterr().out
    cli.main(["cp", str(path), "/f0", "-o", str(env / "out")])
    assert any(files.EROFS_INTO_SUPERBLOCK in p.read_text(errors="replace", encoding="utf-8") for p in (env / "out").rglob("*") if p.is_file() and p.name != "f0")


@pytest.mark.parametrize("name", [*KINDS, "dedupe", "interlaced", "inline-tail", "newer-all", "newer-fragments", "newer-ztailpacking",
                                  "newer-bigpcluster", "newer-lzma", "newer-deflate", "zstd", "zstd-all"])
def test_no_sound_file_is_said_to_lead_into_the_superblock(name):
    fs = ErofsFS(io.BytesIO(_image(name)))
    found = [e for e in fs.entries() if e.kind == "file"]
    assert found and not [e.path for e in found if fs.leads_into_superblock(e.ref)]


@pytest.mark.parametrize("own, warned", [
    ([(0, 512, "z", 1151, 512, 0)], True), ([(0, 512, "z", 1152, 512, 0)], False),          # its own extent: the superblock ends at 1152
    ([(0, 512, "z", 4096, 512, 0), (512, 90, "plain", 512, 512, None)], True),
    ([(0, 100, "fragment", 412, 100, None)], False), ([(0, 101, "fragment", 412, 101, None)], True),   # up to the bad part, and into it
    ([(0, 9, "fragment", 1023, 9, None)], True), ([(0, 9, "fragment", 1024, 9, None)], False)])        # its last byte, and past it
def test_only_a_file_that_needs_the_part_in_the_superblock_is_said_to_lead_there(own, warned):
    """The packed inode's bytes 512 to 1023 lie there: a file with its fragment elsewhere is none of it."""
    fs = ErofsFS(io.BytesIO(_image("inline-tail")))
    [nid] = [e.ref for e in fs.entries() if e.path == "/last.bin"]
    fs._packed()
    fs._packed_extents = [(0, 512, "z", 4096, 512, 0), (512, 512, "plain", 1024, 512, None), (1024, 512, "z", 4608, 512, 0)]
    fs._extents = lambda ino: own
    assert fs.leads_into_superblock(nid) is warned


@pytest.mark.parametrize("name", KINDS + ["dedupe"])
def test_no_sound_file_is_said_to_have_no_index(name):
    fs = ErofsFS(io.BytesIO(_image(name)))
    assert not [e.path for e in fs.entries() if e.kind == "file" and fs.index_never_written(e.ref)]


def test_an_index_of_zeros_that_can_be_true_is_not_doubted():
    """Two clusters in a compact index of zeros are blocks 1 and 2: with blocks of 4 KiB a file's own place."""
    fs = ErofsFS(io.BytesIO(bytes(1 << 16)[:1024] + _image("lz4hc")[1024:]))
    fs.inode = lambda nid: {"nid": 1, "layout": 3, "size": size, "u": 2, "tail_at": 0}
    fs._read = lambda at, n: bytes(n)
    size = 8192
    assert not fs.index_never_written(1)
    size = 8192 * 2
    assert fs.index_never_written(1)            # blocks 1 and 2, and 1 and 2 again
    size, fs._read = 1 << 62, lambda at, n: bytes(n) if at == 0 else pytest.fail("an index with no end is read")
    assert not fs.index_never_written(1)
    fs._read = lambda at, n: (b"\1" + bytes(n - 1)) if at == 0 else bytes(n)
    assert not fs.index_never_written(1)        # its map header says something: not one that was never written
