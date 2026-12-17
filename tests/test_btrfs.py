"""Btrfs (cdexp/btrfs.py, read through dissect.btrfs), on an image mkfs.btrfs (btrfs-progs 6.2) populated offline
with `--rootdir` from one tree (tests/fixtures/make-btrfs.sh): a small text file, a 1 MiB file over several blocks,
an empty file, nested folders and a symlink. v1 reads the default subvolume; snapshots and compressed extents are a
follow-up."""

import functools
import gzip
import hashlib
import io
import tracemalloc
import zlib
from pathlib import Path

import pytest

from cdexp import cli
from cdexp.btrfs import BtrfsError, BtrfsFS, Entry, is_btrfs
from cdexp.disk import volumes

FIXTURES = Path(__file__).parent / "fixtures"


@functools.cache
def _image() -> bytes:
    return gzip.open(FIXTURES / "btrfs-plain.img.gz").read()


def _manifest() -> dict:
    want = {}
    for line in (FIXTURES / "btrfs-files.txt").read_text().splitlines():
        if line.startswith("#"):
            continue
        if " -> " in line:
            want[line.split(" -> ")[0]] = ("symlink", line.split(" -> ")[1].split(" ")[0])
        else:
            path, size, digest = (p.strip() for p in line.split("|"))
            want[path] = ("file", int(size), digest)
    return want


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def test_image_reads_back():
    fs = BtrfsFS(io.BytesIO(_image()))
    got = {e.path: e for e in fs.entries()}
    assert not fs.problems
    assert got["/dir"].kind == "dir" and got["/dir/sub"].kind == "dir"
    assert got["/link"].kind == "symlink" and got["/link"].link == "hello.txt"
    want = _manifest()
    files = {p: v for p, v in want.items() if v[0] == "file"}
    assert {p for p, e in got.items() if e.kind == "file"} == set(files)
    for path, (_, size, digest) in files.items():
        entry = got[path]
        assert entry.kind == "file" and entry.size == size
        assert hashlib.sha256(fs.open(entry).read()).hexdigest() == digest, path
    # times come through as nanoseconds; mtime is set (an offline --rootdir image leaves the birth time at epoch 0,
    # so btime is 0 here, but the field is populated, not dropped)
    assert got["/hello.txt"].mtime and got["/hello.txt"].btime is not None
    assert fs.open(got["/link"]).read() == b"hello.txt"


def test_reading_the_big_file_in_pieces():
    fs = BtrfsFS(io.BytesIO(_image()))
    big = fs.entry(next(e.ref for e in fs.entries() if e.path == "/big.bin"))
    whole = fs.open(big).read()
    assert len(whole) == 1048576
    stream = fs.open(big)
    stream.seek(600_001)
    assert stream.read(5000) == whole[600_001:605_001]


def test_through_the_index_and_the_commands(env, capsys):
    path = env / "btrfs.img"
    path.write_bytes(_image())
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type == "btrfs" and vol.fs.describe().startswith("Btrfs file system")
    cli.main(["ls", str(path), "/dir"])
    assert sorted(capsys.readouterr().out.split()) == ["nested.txt", "sub/"]
    cli.main(["cat", str(path), "/hello.txt"])
    assert capsys.readouterr().out == "hello btrfs\n"


def test_detect_and_unread_promotion():
    assert is_btrfs(io.BytesIO(_image()))
    from cdexp.disk import UNREAD_FILESYSTEMS

    assert all(b"BHRfS" not in magic for _, magic, _ in UNREAD_FILESYSTEMS)


def test_a_bad_superblock_is_named_not_read(env):
    data = bytearray(_image())
    # keep the magic (so it is recognised) but corrupt a superblock field dissect.btrfs validates
    data[0x10000 + 0x50] = data[0x10000 + 0x50] ^ 0xFF   # within the superblock, before the magic region's checksum use
    for i in range(0x10000, 0x10000 + 0x1000):           # wreck the rest of the superblock
        if not (0x40 <= i - 0x10000 < 0x48):
            data[i] = 0
    path = env / "bad.img"
    path.write_bytes(bytes(data))
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type is None and "Btrfs, recognised by its superblock but not read" in vol.description


@pytest.mark.parametrize("seed", range(12))
def test_damaged_images_do_not_crash(seed, env):
    import random

    rnd = random.Random(seed)
    data = bytearray(_image())
    for _ in range(rnd.randrange(1, 60)):
        data[rnd.randrange(0x10048, len(data))] = rnd.randrange(256)   # past the magic, so it is still recognised
    path = env / "fuzz.img"
    path.write_bytes(bytes(data))
    vol, = volumes(cli.open_any(str(path)))        # must not raise
    if vol.fs_type == "btrfs":
        try:
            for e in vol.fs.entries():
                if e.kind == "file":
                    vol.fs.open(e).read(4096)
        except BtrfsError:
            pass


# -- hardening for untrusted/crafted images (same guards as the SquashFS reader) ---------------------------------

class _FakeNode:
    """A stand-in dissect.btrfs inode whose iterdir yields (name, inode) tuples, so the walk's cycle/depth guards
    can be exercised without a crafted btrfs image."""

    def __init__(self, inum, kind="file", children=None, data=b"", mode=0o644):
        self.inum, self._kind, self._children, self._data, self.mode = inum, kind, children or [], data, mode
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

    otime_ns = mtime_ns = ctime_ns = atime_ns = 0             # dissect.btrfs's exact times, which cdexp reads

    def iterdir(self):
        yield ".", self
        yield "..", self
        yield from self._children

    def open(self):
        return io.BytesIO(self._data)


def _fs_over(root):
    fs = BtrfsFS.__new__(BtrfsFS)
    fs.problems, fs.unreadable = [], {}
    fs._root_inode = root
    fs.root_entry = Entry("/", "", "dir", 0, 0)
    fs._by_ref = {0: fs.root_entry}
    fs._inodes = {0: root}
    fs._entries = None
    fs.fs = None                    # no dissect tree behind it: no other subvolumes to look for
    return fs


def test_directory_cycle_is_listed_once_not_followed():
    child = _FakeNode(300, kind="dir")
    root = _FakeNode(256, kind="dir", children=[("loop", child)])
    child._children = [("back", root)]           # loop -> back -> loop -> ...
    fs = _fs_over(root)
    entries = fs.entries()
    assert any("cycle in the image" in p for p in fs.problems)
    assert len(entries) < 10                      # finite, no MAX_ENTRIES blow-up


def test_contents_not_swapped_by_a_repeated_inode_number():
    # two files sharing a crafted inode number must still read their own bytes (ref is reader-assigned, not the inum)
    a = _FakeNode(42, data=b"contents of A")
    b = _FakeNode(42, data=b"contents of B")
    root = _FakeNode(256, kind="dir", children=[("a.txt", a), ("b.txt", b)])
    fs = _fs_over(root)
    got = {e.path: e for e in fs.entries()}
    assert got["/a.txt"].ref != got["/b.txt"].ref
    assert fs.open(fs.entry(got["/a.txt"].ref)).read() == b"contents of A"
    assert fs.open(fs.entry(got["/b.txt"].ref)).read() == b"contents of B"


def test_depth_cap_stops_a_very_deep_chain():
    from cdexp.btrfs import MAX_DEPTH

    root = _FakeNode(256, kind="dir")
    node = root
    for i in range(MAX_DEPTH + 50):
        child = _FakeNode(1000 + i, kind="dir")
        node._children = [("d", child)]
        node = child
    fs = _fs_over(root)
    fs.entries()
    assert any(f"deeper than {MAX_DEPTH}" in p for p in fs.problems)


def test_symlink_target_is_capped():
    fs = BtrfsFS.__new__(BtrfsFS)
    fs.problems = []

    class Big:
        size = 50_000
        link = "x" * 50_000

    class Small:
        size = 9
        link = "target.txt"

    assert fs._link(Big(), "/s") is None
    assert any("symlink target is 50000 bytes" in p for p in fs.problems)
    assert fs._link(Small(), "/s2") == "target.txt"


def test_files_have_their_place_on_the_volume(env, capsys):
    """Btrfs files had no runs (allocated null, no owner, nonzero-map --live left them out; found 2026-11-20): each
    extent is now mapped through the chunk tree to this volume. The runs hold the file's bytes; inline files have
    none (their data is in the tree)."""
    import runscheck

    path = env / "btrfs.img"
    path.write_bytes(_image())
    found = runscheck.check(str(path), "0", capsys, {"/big.bin"})
    assert found["/big.bin"] == 1048576


def test_a_crafted_chunk_cannot_make_a_files_runs_endless(monkeypatch):
    """The commit security review of efbfd4d: the cap on a file's runs was checked after each extent, so a chunk with
    a crafted tiny stripe length split one extent into as many pieces as its bytes before the check. Each piece now
    counts against the cap, and a stripe shorter than a sector is refused: no runs, and the file still reads."""
    import io as _io

    from cdexp import btrfs as B
    from cdexp.btrfs import BtrfsFS

    fs = BtrfsFS(_io.BytesIO(_image()))
    big = fs.entry(next(e.ref for e in fs.entries() if e.path == "/big.bin"))
    whole = fs.open(big).read()
    assert big.runs                                                        # mapped on the real image
    chunks = fs.fs._logical_fh
    real = list(chunks.chunks)
    chunks.chunks[:] = [c._replace(stripe_length=1) for c in real]
    assert fs.open(big).read() == whole and big.runs == []                 # refused, and read all the same
    chunks.chunks[:] = real
    monkeypatch.setattr(B, "MAX_RUNS", 3)
    chunks.chunks[:] = [c._replace(stripe_length=fs.fs.sector_size, type=c.type | 0x8) for c in real]   # RAID0
    assert fs.open(big).read() == whole and big.runs == []                 # past the cap within one extent


def test_a_time_keeps_its_nanoseconds(monkeypatch):
    """Each time is dissect.btrfs's exact `*_ns`, not its datetime, which goes through a float and gave
    2024-05-06T07:08:09.123456789 as .123457024 (the timestamp audit after black-box finding 1). The fixture's times
    are whole seconds, so one is set here."""
    import dissect.btrfs.btrfs as d

    when = 1_714_979_289_123_456_789
    monkeypatch.setattr(d.INode, "mtime_ns", property(lambda self: when))
    got = {e.path: e for e in BtrfsFS(io.BytesIO(_image())).entries()}
    assert got["/hello.txt"].mtime == when


@pytest.mark.parametrize(("algo", "kind"), [("zlib", 1), ("lzo", 2), ("zstd", 3)])
def test_compressed_files_read_back(algo, kind):
    """The same tree with every file compressed (mkfs.btrfs --compress, btrfs-progs 6.14): big.bin in compressed
    extents, repeat.txt inline and compressed. Zstandard is read on Python 3.13 too, where dissect.btrfs alone needs
    backports.zstd."""
    fs = BtrfsFS(io.BytesIO(gzip.open(FIXTURES / f"btrfs-{algo}.img.gz").read()))
    got = {e.path: e for e in fs.entries()}
    assert not fs.problems
    for path, (what, *rest) in _manifest().items():
        if what == "file":
            size, digest = rest
            assert hashlib.sha256(fs.open(got[path]).read()).hexdigest() == digest, (algo, path)
    assert fs.open(got["/repeat.txt"]).read() == b"the quick brown fox jumps over the lazy dog\n" * 60
    stream = fs.open(got["/big.bin"])
    assert {extent.compression for extent in stream._inner.extents} == {kind}      # really compressed
    stream.seek(300_007)
    assert stream.read(70_000) == (bytes(range(256)) * 4096)[300_007:370_007]       # across extents


@pytest.mark.parametrize("algo", ["zlib", "zstd"])
def test_a_compressed_extent_is_decoded_no_further_than_btrfs_stores(algo):
    """An extent decoding to more than 128 KiB (BTRFS_MAX_UNCOMPRESSED) is a crafted or damaged one: refused, and
    never decoded whole (a few MiB of zeros can say gigabytes). 128 KiB itself decodes."""
    from dissect.btrfs import btrfs as btrfs_module, stream as stream_module

    from cdexp import btrfs as cdexp_btrfs

    def pack(data: bytes) -> bytes:
        if algo == "zlib":
            return zlib.compress(data)
        import zstandard
        return zstandard.ZstdCompressor().compress(data)

    kind = 1 if algo == "zlib" else 3
    for decode in (stream_module.decode_extent, btrfs_module.decode_extent):
        assert decode(pack(b"a" * cdexp_btrfs.MAX_EXTENT_BYTES), kind, 0, 4096) == b"a" * cdexp_btrfs.MAX_EXTENT_BYTES
        bomb = pack(b"\0" * (64 << 20))
        tracemalloc.start()
        try:
            with pytest.raises(ValueError, match="more than 131072 bytes"):
                decode(bomb, kind, 0, 4096)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert peak < 8 << 20, f"{peak} bytes at the peak: the extent was inflated whole"


def test_files_in_subvolumes_are_listed():
    """Each subvolume numbers its own inodes, its root being 256 in every one. The walk took a subvolume's root for
    a directory already walked (the top level's 256) and listed nothing inside it, calling it a cycle: on a disk
    laid out as Fedora's (root and home subvolumes), almost nothing showed. A read-only subvolume, as a snapshot
    is, is read the same."""
    fs = BtrfsFS(io.BytesIO(gzip.open(FIXTURES / "btrfs-subvols.img.gz").read()))
    got = {e.path: e for e in fs.entries()}
    assert not fs.problems
    assert {p: fs.open(e).read() for p, e in got.items() if e.kind == "file"} == {
        "/top.txt": b"top\n", "/home/a.txt": b"in home\n", "/home/docs/b.txt": b"home doc\n",
        "/archive/old.txt": b"archived\n"}
    assert got["/home"].kind == got["/archive"].kind == got["/home/docs"].kind == "dir"
    assert len({e.ref for e in got.values()}) == len(got)


def test_an_lzo_extent_is_decoded_no_further_than_btrfs_stores(monkeypatch):
    """LZO's segments are decoded one by one and stop once their sum passes the bound (dissect bounds each segment,
    not their sum). With the bound at 16 KiB, big.bin's 128 KiB extents are refused, and nothing past the bound is
    decoded; at 128 KiB they read."""
    from cdexp import btrfs as cdexp_btrfs

    image = gzip.open(FIXTURES / "btrfs-lzo.img.gz").read()
    calls = []
    import dissect.util.compression.lzo as lzo_module
    real = lzo_module.decompress
    monkeypatch.setattr(lzo_module, "decompress", lambda *a, **k: calls.append(1) or real(*a, **k))
    monkeypatch.setattr(cdexp_btrfs, "MAX_EXTENT_BYTES", 16 * 1024)
    fs = BtrfsFS(io.BytesIO(image))
    big = next(e for e in fs.entries() if e.path == "/big.bin")
    calls.clear()
    with pytest.raises(cdexp_btrfs.BtrfsError, match="more than 16384 bytes"):
        fs.open(big).read(4096)
    assert len(calls) <= 5          # 4 KiB segments: 16 KiB is passed on the fifth
    monkeypatch.setattr(cdexp_btrfs, "MAX_EXTENT_BYTES", 128 * 1024)
    assert fs.open(big).read() == bytes(range(256)) * 4096


def test_an_lzo_segment_longer_than_a_sector_compresses_to_is_refused_undecoded(monkeypatch):
    """dissect.util's LZO decoder does not stop at the length it is given, so a long crafted segment is refused
    before it is decoded: the kernel never writes one longer than LZO's worst case for one sector."""
    import dissect.util.compression.lzo as lzo_module

    from cdexp import btrfs as cdexp_btrfs

    calls = []
    monkeypatch.setattr(lzo_module, "decompress", lambda *a, **k: calls.append(1) or b"")
    long_segment = (8 + 1 << 20).to_bytes(4, "little") + (1 << 20).to_bytes(4, "little") + b"\x11" * (1 << 20)
    with pytest.raises(ValueError, match="longer than one sector compresses to"):
        cdexp_btrfs._lzo_extent(long_segment, 4096)
    assert calls == []


def test_subvolumes_no_folder_leads_to_are_listed_as_their_own():
    """As openSUSE's snapper lays a disk out: the default subvolume is @, so the walk from it never reaches the top
    level (5), nor the read-only snapshot under the top level's .snapshots, which holds an earlier state. Each
    subvolume no folder leads to is listed under /(subvolume ID); one met again inside another is listed once. A real
    folder of @ named "(subvolume 5)" (it can be planted) keeps its own contents: the subvolume is listed beside it,
    at "/(subvolume 5) #2", and the listing says why."""
    fs = BtrfsFS(io.BytesIO(gzip.open(FIXTURES / "btrfs-snapper.img.gz").read()))
    got = {e.path: e for e in fs.entries()}
    top = "/(subvolume 5) #2"
    assert fs.problems == [f"/(subvolume 5): a folder of the volume has that name; subvolume 5 is listed at {top}"]
    assert fs.open(got["/etc/hostname"]).read() == b"now\n"
    assert fs.open(got["/(subvolume 5)/planted.txt"]).read() == b"planted\n"
    assert not any(p.startswith("/(subvolume 5)/") and p != "/(subvolume 5)/planted.txt" for p in got)
    assert fs.open(got[f"{top}/top.txt"]).read() == b"top level\n"
    assert fs.open(got[f"{top}/.snapshots/1/snapshot/etc/hostname"]).read() == b"before\n"
    assert got[f"{top}/@"].kind == "dir" and not any(p.startswith(f"{top}/@/") for p in got)
    assert not any(e.deleted for e in got.values())
    assert fs.subvolume_paths == {256: "/", 5: top, 257: f"{top}/.snapshots/1/snapshot"}
    assert fs.readonly == {257}
    assert fs.describe() == "Btrfs file system (default subvolume 256; 2 other subvolumes, 1 read-only)"


def test_a_subvolume_with_no_references_is_listed_as_deleted(monkeypatch):
    """A subvolume deleted and not yet cleaned up is listed under /(deleted subvolume ID), its entries marked
    deleted; a live subvolume reached from one of its folders (the snapshot under the top level) keeps its own,
    live state: deleted is never inherited."""
    fs = BtrfsFS(io.BytesIO(gzip.open(FIXTURES / "btrfs-snapper.img.gz").read()))
    real = fs.subvolume_items
    monkeypatch.setattr(fs, "subvolume_items", lambda: [(oid, ro, oid == 5) for oid, ro, _ in real()])
    got = {e.path: e for e in fs.entries()}
    top = "/(deleted subvolume 5)"
    assert got[top].deleted and got[f"{top}/top.txt"].deleted and got[f"{top}/.snapshots/1"].deleted
    assert not got[f"{top}/.snapshots/1/snapshot"].deleted
    assert not got[f"{top}/.snapshots/1/snapshot/etc/hostname"].deleted
    assert not got["/etc/hostname"].deleted and fs.deleted_subvolumes == {5}


def _root_tree_with(fs, refs_zero: set[int], orphans: set[int]):
    """The image's root tree, with these subvolumes' root items' refs set to 0 and these orphan items."""
    from types import SimpleNamespace

    from dissect.btrfs.c_btrfs import c_btrfs

    items = []
    for item, data in fs.fs._root_tree.cursor().walk(type=c_btrfs.BTRFS_ROOT_ITEM_KEY):
        root_item = c_btrfs.btrfs_root_item(bytes(data))
        if item.key.objectid in refs_zero:
            root_item.refs = 0
        items.append((SimpleNamespace(key=SimpleNamespace(objectid=item.key.objectid)), root_item.dumps()))

    class Cursor:
        def walk(self, objectid=None, type=None, offset=None):
            if type == c_btrfs.BTRFS_ROOT_ITEM_KEY:
                yield from items
            elif type == c_btrfs.BTRFS_ORPHAN_ITEM_KEY:
                yield from ((SimpleNamespace(key=SimpleNamespace(offset=o)), b"") for o in orphans)

    return SimpleNamespace(cursor=Cursor)


def test_a_subvolume_is_deleted_only_when_an_orphan_item_agrees(monkeypatch):
    """refs 0 is a field an image can set, and a deleted entry may be passed over by a copy or a hash: a subvolume
    is taken as deleted only when the root tree also holds the orphan item the kernel adds on deletion. With refs 0
    and no orphan item it is listed as live, and the listing says why."""
    fs = BtrfsFS(io.BytesIO(gzip.open(FIXTURES / "btrfs-snapper.img.gz").read()))
    monkeypatch.setattr(fs.fs, "_root_tree", _root_tree_with(fs, {5}, set()))
    assert [(oid, deleted) for oid, _, deleted in fs.subvolume_items()] == [(5, False), (256, False), (257, False)]
    assert "subvolume 5: its root item has no references but the root tree has no orphan item" in fs.problems[0]
    fs.problems.clear()
    monkeypatch.setattr(fs.fs, "_root_tree", _root_tree_with(fs, {5}, {5}))
    assert [(oid, deleted) for oid, _, deleted in fs.subvolume_items()] == [(5, True), (256, False), (257, False)]
    assert not fs.problems


def _backref_tree(fs, parent_of: dict, names: dict):
    """The image's root tree with ROOT_BACKREF items replaced: each subvolume's parent and name as given, its
    folder in the parent the root folder (dirid 256)."""
    from types import SimpleNamespace

    from dissect.btrfs.c_btrfs import c_btrfs

    real = fs.fs._root_tree

    class Tree:
        def find(self, objectid=None, type=None, offset=None):
            if type == c_btrfs.BTRFS_ROOT_BACKREF_KEY and objectid in parent_of:
                name = names[objectid]
                ref = c_btrfs.btrfs_root_ref(dirid=256, sequence=0, name_len=len(name)).dumps() + name
                return SimpleNamespace(key=SimpleNamespace(offset=parent_of[objectid])), ref
            return real.find(objectid, type, offset)

        def cursor(self):
            return real.cursor()

    return Tree()


def test_a_back_reference_cycle_ends_and_names_are_escaped(monkeypatch):
    """A subvolume's path comes from back-references an image writes: a cycle (257's parent 256, 256's 257) ends
    with an error naming it instead of looping (dissect.btrfs's Subvolume.path never ended), and a name holding '/'
    is shown escaped, as the listing shows it."""
    from cdexp.btrfs import BtrfsError

    fs = BtrfsFS(io.BytesIO(gzip.open(FIXTURES / "btrfs-snapper.img.gz").read()))
    monkeypatch.setattr(fs.fs, "_root_tree", _backref_tree(fs, {257: 256, 256: 257}, {257: b"a", 256: b"b"}))
    with pytest.raises(BtrfsError, match="do not reach the top level"):
        fs.subvolume_path(257)
    monkeypatch.setattr(fs.fs, "_root_tree", _backref_tree(fs, {257: 5}, {257: b"x/y; read-only"}))
    assert fs.subvolume_path(257) == "/x\\x2fy; read-only"


def test_a_subvolume_path_has_one_step_budget(monkeypatch):
    """The snapshot's path (/.snapshots/1/snapshot) takes 3 steps: its back-reference and the 2 folders above it in
    the top level. One budget covers both walks: at 2 it is refused (a cap per walk would have let 1 + 2 through),
    at 3 it reads. And a path longer than MAX_SUBVOLUME_PATH is refused."""
    from cdexp import btrfs as cdexp_btrfs

    fs = BtrfsFS(io.BytesIO(gzip.open(FIXTURES / "btrfs-snapper.img.gz").read()))
    monkeypatch.setattr(cdexp_btrfs, "MAX_DEPTH", 2)
    with pytest.raises(cdexp_btrfs.BtrfsError, match="within 2 steps"):
        fs.subvolume_path(257)
    monkeypatch.setattr(cdexp_btrfs, "MAX_DEPTH", 3)
    assert fs.subvolume_path(257) == "/.snapshots/1/snapshot"
    monkeypatch.setattr(cdexp_btrfs, "MAX_SUBVOLUME_PATH", 10)
    with pytest.raises(cdexp_btrfs.BtrfsError, match="longer than 10 characters"):
        fs.subvolume_path(257)


@pytest.mark.parametrize("raised", ["zstd", "stripes"])
def test_no_zstandard_decoder_and_a_chunk_of_no_stripes_are_btrfs_errors(raised):
    """The engineering review's D-516 (2026-12-15): ZstdUnavailable (a Zstandard extent on a Python without a
    decoder) and ZeroDivisionError (a chunk with 0 stripes) were not among the errors a read turns into BtrfsError,
    so they came out raw. They are."""
    from cdexp import btrfs, zstdframe

    class Inner:
        def read(self, size=-1):
            if raised == "zstd":
                raise zstdframe.ZstdUnavailable("no Zstandard decoder")
            return 1 // 0

    with pytest.raises(btrfs.BtrfsError):
        btrfs._Reader(Inner()).read(10)
