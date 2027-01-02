"""SquashFS (cdexp/squashfs.py, read through dissect.squashfs), on images mksquashfs (squashfs-tools 4.7) built from
one tree with gzip, xz, Zstandard, LZ4 and LZO compression (tests/fixtures/make-squashfs.sh). The tree holds a small text file, a
1 MiB file over several blocks, an empty file, nested folders and a symlink; every inode's mtime is pinned to
1700000000."""

import functools
import gzip
import hashlib
import io
import struct
import zlib
from pathlib import Path

import pytest

from dissect.squashfs import compression

from cdexp import cli, squashfs
from cdexp.disk import volumes
from cdexp.squashfs import SquashfsError, SquashFsFS, is_squashfs

FIXTURES = Path(__file__).parent / "fixtures"
KINDS = ["gzip", "xz", "zstd", "lz4", "lzo"]       # the last three from 2026-12-03 (Zstandard was not read on 3.13)
WHEN_NS = 1700000000 * 10**9


@functools.cache
def _image(comp: str) -> bytes:
    return gzip.open(FIXTURES / f"squashfs-{comp}.img.gz").read()


def _manifest() -> dict:
    want = {}
    for line in (FIXTURES / "squashfs-files.txt").read_text(encoding="utf-8").splitlines():
        if line.startswith("#"):
            continue
        if " -> " in line:
            path = line.split(" -> ")[0]
            want[path] = ("symlink", line.split(" -> ")[1].split(" ")[0])
        else:
            path, size, digest = (p.strip() for p in line.split("|"))
            want[path] = ("file", int(size), digest)
    return want


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@pytest.mark.parametrize("comp", KINDS)
def test_images_read_back(comp):
    fs = SquashFsFS(io.BytesIO(_image(comp)))
    got = {e.path: e for e in fs.entries()}
    assert not fs.problems
    # the directories and the one symlink are present with the right kinds
    assert got["/dir"].kind == "dir" and got["/dir/sub"].kind == "dir"
    assert got["/link"].kind == "symlink" and got["/link"].link == "hello.txt"
    want = _manifest()
    files = {p: v for p, v in want.items() if v[0] == "file"}
    assert {p for p, e in got.items() if e.kind == "file"} == set(files)
    for path, (_, size, digest) in files.items():
        entry = got[path]
        assert entry.kind == "file" and entry.size == size
        assert hashlib.sha256(fs.open(entry).read()).hexdigest() == digest, path
    # mtime pinned by the fixture builder, carried through as nanoseconds
    assert got["/hello.txt"].mtime == WHEN_NS
    # the symlink reads as its target text
    assert fs.open(got["/link"]).read() == b"hello.txt"


@pytest.mark.parametrize("comp", ["lz4", "zstd"])
def test_data_blocks_smaller_than_a_metadata_block(comp, monkeypatch):
    """mksquashfs -b 4096: a metadata block still holds 8 KiB. Zstandard with cdexp's own decoder, as on Python 3.13."""
    if comp == "zstd":
        initialize = compression.initialize
        monkeypatch.setattr(compression, "initialize", lambda id, options:
                            squashfs._Zstd() if id == squashfs.ZSTD_COMPRESSION else initialize(id, options))
    fs = SquashFsFS(io.BytesIO(_image(f"4k-{comp}")))
    files = {e.path: fs.open(e).read() for e in fs.entries() if e.kind == "file"}
    assert files == {f"/dir/f{i:03}.txt": b"file %03d\n" % i for i in range(250)} and not fs.problems


def test_reading_the_big_file_in_pieces():
    fs = SquashFsFS(io.BytesIO(_image("gzip")))
    big = fs.entry(next(e.ref for e in fs.entries() if e.path == "/big.bin"))
    whole = fs.open(big).read()
    assert len(whole) == 1048576
    stream = fs.open(big)
    stream.seek(600_001)
    assert stream.read(5000) == whole[600_001:605_001] and big.runs == []


def test_through_the_index_and_the_commands(env, capsys):
    path = env / "squashfs.img"
    path.write_bytes(_image("gzip"))
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type == "squashfs" and vol.fs.describe() == "SquashFS file system"
    cli.main(["ls", str(path), "/dir"])
    assert sorted(capsys.readouterr().out.split()) == ["nested.txt", "sub/"]
    cli.main(["cat", str(path), "/hello.txt"])
    assert capsys.readouterr().out == "hello squashfs\n"


def test_detect_and_unread_promotion():
    # the SquashFS magic is recognised, and a volume that carries it now opens instead of being named unread
    assert is_squashfs(io.BytesIO(_image("xz")))
    from cdexp.disk import UNREAD_FILESYSTEMS

    assert all(magic != b"hsqs" for _, magic, _ in UNREAD_FILESYSTEMS)


def test_a_bad_superblock_is_named_not_read(env):
    data = bytearray(_image("gzip"))
    data[20] = 99                       # the compression id: not one dissect.squashfs knows
    path = env / "bad.img"
    path.write_bytes(bytes(data))
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type is None and "SquashFS, recognised by its superblock but not read" in vol.description


@pytest.mark.parametrize("seed", range(16))
def test_damaged_images_do_not_crash(seed, env):
    import random

    rnd = random.Random(seed)
    data = bytearray(_image(KINDS[seed % 2]))
    for _ in range(rnd.randrange(1, 40)):
        data[rnd.randrange(4, len(data))] = rnd.randrange(256)
    path = env / "fuzz.img"
    path.write_bytes(bytes(data))
    vol, = volumes(cli.open_any(str(path)))        # must not raise
    if vol.fs_type == "squashfs":
        try:
            for e in vol.fs.entries():             # listing must not raise either
                if e.kind == "file":
                    vol.fs.open(e).read(4096)
        except SquashfsError:
            pass


def _with_inodes(change) -> bytes:
    """The gzip image with a second inode table at its end, stored as it is, that `change` has altered (its one
    metadata block, and the root's offset in it)."""
    image = bytearray(_image("gzip"))
    root, = struct.unpack_from("<Q", image, 32)
    at, = struct.unpack_from("<Q", image, 64)
    size = struct.unpack_from("<H", image, at)[0]
    inodes = bytearray(zlib.decompress(image[at + 2:at + 2 + size]))
    assert root < 1 << 16 and len(inodes) < 8192
    change(inodes, root)
    struct.pack_into("<Q", image, 64, len(image))
    return bytes(image + struct.pack("<H", 0x8000 | len(inodes)) + inodes)


def test_an_inode_of_an_unknown_type_is_refused_not_a_crash(env):
    path = env / "bad.img"
    path.write_bytes(_with_inodes(lambda inodes, root: struct.pack_into("<H", inodes, root, 99)))
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type is None and "SquashFS, recognised by its superblock but not read" in vol.description


@pytest.mark.parametrize("kind", [99, 4])                 # a type there is none of; a block device's
def test_the_other_files_are_listed_where_one_inode_s_type_is_damaged(kind):
    def change(inodes, root):
        at = next(i for i in range(0, len(inodes) - 32, 4)      # /hello.txt: a file (2) of 15 bytes, at its file_size
                  if inodes[i] == 2 and struct.unpack_from("<I", inodes, i + 28)[0] == 15)
        struct.pack_into("<H", inodes, at, kind)
    fs = SquashFsFS(io.BytesIO(_with_inodes(change)))
    got = {e.path: e.kind for e in fs.entries()}
    whole = {e.path: e.kind for e in SquashFsFS(io.BytesIO(_with_inodes(lambda inodes, root: None))).entries()}
    assert whole["/hello.txt"] == "file" and got == {**whole, "/hello.txt": "other"}
    assert len(fs.problems) == 1 and fs.problems[0].startswith("/hello.txt: not read (")


# -- hardening for untrusted/crafted images (security review 2026-10-29) ------------------------------------------

class _FakeNode:
    """A stand-in SquashFS inode: crafting a real cyclic or inode-number-colliding squashfs image by hand is
    impractical, so the walk's guards are exercised against a small inode graph built in memory."""

    def __init__(self, block, offset, inode_number, kind="file", children=None, data=b"", mode=0o644):
        self.block, self.offset, self.inode_number = block, offset, inode_number
        self._kind, self._children, self._data, self.mode = kind, children or [], data, mode
        self.name = ""
        self.uid = self.gid = 0

    def is_dir(self):
        return self._kind == "dir"

    def is_symlink(self):
        return self._kind == "symlink"

    def is_file(self):
        return self._kind == "file"

    @property
    def size(self):
        return len(self._data)

    @property
    def mtime(self):
        return 0

    def iterdir(self):
        return iter(self._children)

    def open(self):
        return io.BytesIO(self._data)


def _fs_over(root):
    fs = SquashFsFS.__new__(SquashFsFS)
    fs.problems, fs.unreadable = [], {}
    fs._root_inode = root
    from cdexp.squashfs import Entry, _loc
    fs.root_entry = Entry("/", "", "dir", 0, _loc(root))
    fs._by_ref = {fs.root_entry.ref: fs.root_entry}
    fs._inodes = {fs.root_entry.ref: root}
    fs._entries = None
    return fs


def test_directory_cycle_is_listed_once_not_followed():
    # /loop is a directory whose only child points back at the root: a cycle a naive walk would follow forever
    child = _FakeNode(5, 0, 7, kind="dir", children=[])
    root = _FakeNode(0, 0, 1, kind="dir", children=[child])
    child._children = [root]            # child -> root -> child -> ...
    # name the inodes as a directory listing would
    child.name, root.name = "loop", ""
    fs = _fs_over(root)
    entries = fs.entries()
    paths = [e.path for e in entries]
    assert paths == ["/loop", "/loop/"]            # listed to one level of repeat, then stopped
    assert any("cycle in the image" in p for p in fs.problems)
    # the root re-appears as /loop/ (name "") but is not descended again: finite, no MAX_ENTRIES blow-up
    assert len(entries) < 10


def test_a_directory_entry_of_a_type_there_is_none_of_is_listed_as_other():
    class Odd(_FakeNode):
        def is_dir(self):
            raise IndexError("list index out of range")          # what dissect.squashfs's type table raises
    odd, whole = Odd(1, 0, 2), _FakeNode(2, 0, 3)
    odd.name, whole.name = "odd", "whole"
    fs = _fs_over(_FakeNode(0, 0, 1, kind="dir", children=[odd, whole]))
    assert [(e.path, e.kind) for e in fs.entries()] == [("/odd", "other"), ("/whole", "file")]
    assert fs.problems == ["/odd: not read (list index out of range)"]


def test_same_inode_number_different_location_not_collapsed():
    # two distinct inodes (different block/offset) share a crafted inode_number; their contents must not be swapped
    a = _FakeNode(10, 0, 42, data=b"contents of A")
    b = _FakeNode(20, 0, 42, data=b"contents of B")        # same inode_number, different location
    a.name, b.name = "a.txt", "b.txt"
    root = _FakeNode(0, 0, 1, kind="dir", children=[a, b])
    fs = _fs_over(root)
    got = {e.path: e for e in fs.entries()}
    assert got["/a.txt"].ref != got["/b.txt"].ref          # distinct refs despite the shared inode number
    assert fs.open(fs.entry(got["/a.txt"].ref)).read() == b"contents of A"
    assert fs.open(fs.entry(got["/b.txt"].ref)).read() == b"contents of B"


def test_depth_cap_stops_a_very_deep_chain():
    from cdexp.squashfs import MAX_DEPTH
    root = _FakeNode(0, 0, 1, kind="dir", children=[])
    node = root
    for i in range(MAX_DEPTH + 50):
        child = _FakeNode(i + 1, 0, i + 2, kind="dir", children=[])
        child.name = "d"
        node._children = [child]
        node = child
    fs = _fs_over(root)
    entries = fs.entries()
    assert any(f"deeper than {MAX_DEPTH}" in p for p in fs.problems)
    assert len([e for e in entries if e.kind == "dir"]) <= MAX_DEPTH + 1


def test_symlink_target_is_capped():
    fs = SquashFsFS.__new__(SquashFsFS)
    fs.problems = []

    class Big:
        size = 50_000
        link = "x" * 50_000

    class Small:
        size = 7
        link = "hello.txt"

    assert fs._link(Big(), "/s") is None
    assert any("symlink target is 50000 bytes" in p for p in fs.problems)
    assert fs._link(Small(), "/s2") == "hello.txt"
