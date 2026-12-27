"""UFS/FFS (cdexp/ufs.py, read through dissect.ffs), on UFS1 and UFS2 images makefs built offline from one tree
(tests/fixtures/make-ufs.sh): a small text file, a 1 MiB file, an empty file, nested folders and a symlink."""

import functools
import gzip
import hashlib
import io
from pathlib import Path

import pytest

from cdexp import bounded, cli
from cdexp.disk import volumes
from cdexp.ufs import Entry, is_ffs, UfsError, UfsFS

FIXTURES = Path(__file__).parent / "fixtures"


@functools.cache
def _image(name: str) -> bytes:
    return gzip.open(FIXTURES / f"{name}.img.gz").read()


def _manifest() -> dict:
    want = {}
    for line in (FIXTURES / "ufs-files.txt").read_text().splitlines():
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


@pytest.mark.parametrize(("name", "version"), [("ufs1", 1), ("ufs2", 2)])
def test_image_reads_back(name, version):
    fs = UfsFS(io.BytesIO(_image(name)))
    assert fs.describe() == f"UFS{version} file system"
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
    assert got["/hello.txt"].mtime and got["/hello.txt"].uid == 0


def test_reading_the_big_file_in_pieces():
    fs = UfsFS(io.BytesIO(_image("ufs2")))
    big = fs.entry(next(e.ref for e in fs.entries() if e.path == "/big.bin"))
    whole = fs.open(big).read()
    assert len(whole) == 1048576
    stream = fs.open(big)
    stream.seek(600_001)
    assert stream.read(5000) == whole[600_001:605_001]


@pytest.mark.parametrize("name", ["ufs1", "ufs2"])
def test_through_the_index_and_the_commands(name, env, capsys):
    path = env / f"{name}.img"
    path.write_bytes(_image(name))
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type == "ufs" and vol.fs.describe().startswith("UFS")
    cli.main(["ls", str(path), "/dir"])
    assert sorted(capsys.readouterr().out.split()) == ["nested.txt", "sub/"]
    cli.main(["cat", str(path), "/hello.txt"])
    assert capsys.readouterr().out == "hello ufs\n"


def test_detect():
    assert is_ffs(io.BytesIO(_image("ufs1")))
    assert is_ffs(io.BytesIO(_image("ufs2")))
    assert not is_ffs(io.BytesIO(b"\x00" * 300000))


def test_a_bad_superblock_is_named_not_read(env):
    # a volume that is not UFS is simply not detected as one
    path = env / "bad.img"
    path.write_bytes(b"\x00" * 300000)
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type != "ufs"


@pytest.mark.parametrize("seed", range(12))
def test_damaged_images_do_not_crash(seed, env):
    import random

    rnd = random.Random(seed)
    data = bytearray(_image("ufs1" if seed % 2 else "ufs2"))
    for _ in range(rnd.randrange(1, 60)):
        data[rnd.randrange(8192, len(data))] = rnd.randrange(256)
    path = env / "fuzz.img"
    path.write_bytes(bytes(data))
    vol, = volumes(cli.open_any(str(path)))        # must not raise
    if vol.fs_type == "ufs":
        try:
            for e in vol.fs.entries():
                if e.kind == "file":
                    vol.fs.open(e).read(4096)
        except UfsError:
            pass


# -- hardening (same guards as the other readers) ----------------------------------------------------------------

class _FakeNode:
    def __init__(self, inum, kind="file", children=None, data=b"", link=None):
        self.inum, self._kind, self._children, self._data, self.link = inum, kind, children or {}, data, link
        self.mode, self.inode = 0o644, type("D", (), {"di_uid": 0, "di_gid": 0})()

    def is_dir(self):
        return self._kind == "dir"

    def is_symlink(self):
        return self._kind == "symlink"

    def is_file(self):
        return self._kind == "file"

    btime_ns = mtime_ns = ctime_ns = atime_ns = 0             # dissect.ffs's exact times, which cdexp reads

    @property
    def size(self):
        return len(self._data) if self._kind != "symlink" else (len(self.link or "") if self.link else 0)

    def listdir(self):
        out = {".": self, "..": self}
        out.update(self._children)
        return out

    def open(self):
        return io.BytesIO(self._data)


def _fs_over(root):
    fs = UfsFS.__new__(UfsFS)
    fs.problems, fs.unreadable = bounded.Notes(), {}
    fs._blocks, fs._paths = bounded.Blocks(), bounded.Paths()
    fs._longest, fs._extensions = {}, 1000
    fs._root_inode = root
    fs.root_entry = Entry("/", "", "dir", 0, root.inum)
    fs._by_ref = {root.inum: fs.root_entry}
    fs._inodes = {root.inum: root}
    fs._entries = None
    fs._listing = lambda node, path, room: (list(node._children.items()), [], None)
    return fs


def test_directory_cycle_is_listed_once_not_followed():
    child = _FakeNode(300, kind="dir")
    root = _FakeNode(2, kind="dir", children={"loop": child})
    child._children = {"back": root}
    fs = _fs_over(root)
    fs.entries()
    assert any("cycle in the image" in p for p in fs.problems)
    assert len(fs._entries) < 10


def test_symlink_target_is_capped():
    fs = UfsFS.__new__(UfsFS)
    fs.problems = []

    class Big:
        size = 50_000
        link = "x" * 50_000

    class Small:
        size = 9
        link = "hello.txt"

    assert fs._link(Big(), "/s") is None
    assert any("symlink target is 50000 bytes" in p for p in fs.problems)
    assert fs._link(Small(), "/s2") == "hello.txt"


def test_depth_cap_stops_a_very_deep_chain():
    from cdexp.ufs import MAX_DEPTH

    root = _FakeNode(2, kind="dir")
    node = root
    for i in range(MAX_DEPTH + 50):
        child = _FakeNode(1000 + i, kind="dir")
        node._children = {"d": child}
        node = child
    fs = _fs_over(root)
    fs.entries()
    assert any(f"deeper than {MAX_DEPTH}" in p for p in fs.problems)


@pytest.mark.parametrize("name", ["ufs1", "ufs2"])
def test_files_have_their_place_on_the_volume(name, env, capsys):
    """UFS files had no runs (allocated null, no owner, nonzero-map --live left them out; found 2026-11-20). Each
    file's fragments now, cut to its size: a run counts whole blocks, and a small file's last block only the
    fragments it uses."""
    import runscheck

    path = env / f"{name}.img"
    path.write_bytes(_image(name))
    found = runscheck.check(str(path), "0", capsys, {"/big.bin", "/hello.txt"})
    fs = UfsFS(io.BytesIO(_image(name)))
    assert found["/hello.txt"] == fs.fs.fragment_size                      # one fragment, not a whole block


def test_a_file_ending_in_a_hole_reads_zeros_there():
    """dissect.ffs gives a hole at a file's end as fragment 0 (a hole stays None only when data follows it), so an
    inode whose size runs past its last block read the volume's first block there. FreeBSD and NetBSD never write
    one (ffs_truncate allocates a grown file's last block): a crafted or damaged inode. Read with holes as holes."""
    import types

    fs = UfsFS.__new__(UfsFS)
    data = bytearray(b"BOOT" * 256) + bytes(1024 * 7) + b"DATA" * 256      # fragment 0 is not zeros
    fs.fs = types.SimpleNamespace(fh=io.BytesIO(bytes(data)), fragment_size=1024)
    fs._entries = []
    inode = types.SimpleNamespace(size=3072, dataruns=lambda: [(8, 1), (0, 2)], open=lambda: None)
    from dissect.util.stream import RunlistStream

    inode.open = lambda: RunlistStream(fs.fs.fh, inode.dataruns(), inode.size, 1024)
    assert inode.open().read()[1024:1028] == b"BOOT"                        # dissect.ffs's own read
    fs._inodes = {5: inode}
    entry = Entry("/x", "x", "file", 3072, 5)
    got = fs.open(entry).read()
    assert got == b"DATA" * 256 + bytes(2048)
    assert entry.runs == [(8 * 1024, 1024), (None, 2048)]


@pytest.mark.parametrize("name", ["ufs1", "ufs2"])
def test_a_time_keeps_its_nanoseconds_and_no_birth_time_stays_none(name, monkeypatch):
    """Each time is dissect.ffs's exact `*_ns`, not its datetime, which goes through a float and gave
    2024-05-06T07:08:09.123456789 as .123457024 (the timestamp audit after black-box finding 1). The fixtures' times
    are whole seconds, so one is set here. A birth time of 0 is none (UFS1 has no field for it; makefs left this UFS2
    image's at 0): None, not 1970, as dissect.ffs gives it."""
    import dissect.ffs.ffs as d

    when = 1_714_979_289_123_456_789
    monkeypatch.setattr(d.INode, "mtime_ns", property(lambda self: when))
    got = {e.path: e for e in UfsFS(io.BytesIO(_image(name))).entries()}
    assert got["/hello.txt"].mtime == when
    assert got["/hello.txt"].btime is None


class _RemoteLike(io.BytesIO):
    """A disk that records what is prefetched and, once `watching`, every read: as a remote disk, but local."""

    def __init__(self, data: bytes):
        super().__init__(data)
        self.prefetched: list[tuple[int, int]] = []
        self.reads: list[tuple[int, int]] = []
        self.watching = False

    def prefetch_ranges(self, ranges, progress=None) -> int:
        self.prefetched += ranges
        return len(ranges)

    def read(self, size=-1):
        at = self.tell()
        data = super().read(size)
        if self.watching and data:
            self.reads.append((at, len(data)))
        return data


@pytest.mark.parametrize("name", ["ufs1-groups", "ufs2-groups"])
def test_planner_prefetches_every_inode_and_directory_the_walk_reads(name):
    """planners.ufs_metadata fetches, before the walk, the inode blocks in use and every directory's blocks, in
    each cylinder group (the images have two, both holding inodes and folders): the walk then reads nothing it did
    not fetch, which over a remote disk is a round trip each, with read-ahead of the files' data around it. The
    volume is a window 1 MiB into the disk, as a partition is."""
    from cdexp.disk import SubFile

    image = _image(name)
    disk = _RemoteLike(b"\0" * (1 << 20) + image)
    fs = UfsFS(SubFile(disk, 1 << 20, len(image)))
    assert fs.fs.sb.fs_ncg == 2
    fetched = sorted(disk.prefetched)
    disk.watching = True
    entries = fs.entries()
    assert len(entries) == 40 * 32 and not fs.problems
    assert {entry.ref // fs.fs.sb.fs_ipg for entry in entries} == {0, 1}

    def covered(at: int, length: int) -> bool:
        return any(start <= at and at + length <= start + size for start, size in fetched)

    missed = [(at, length) for at, length in disk.reads if not covered(at, length)]
    assert disk.reads and not missed, f"{len(missed)} of {len(disk.reads)} reads not prefetched, e.g. {missed[:3]}"
    assert sum(size for _, size in fetched) < len(image) // 4      # the metadata, not the files' data


def test_planner_bounds_a_crafted_superblock():
    """A superblock claiming more cylinder groups than the planner considers is left to the walk: nothing is
    fetched, and the planner reads no group at all."""
    from cdexp.planners import ufs_metadata

    disk = _RemoteLike(_image("ufs2-groups"))
    fs = UfsFS(disk)
    disk.prefetched.clear()
    fs.fs.sb.fs_ncg = (1 << 20) + 1
    disk.watching = True
    assert ufs_metadata(fs.fs) == 0
    assert disk.prefetched == [] and disk.reads == []


class _Batches(_RemoteLike):
    """Each prefetch call's ranges kept apart: the planner's batches."""

    def __init__(self, data: bytes):
        super().__init__(data)
        self.batches: list[list[tuple[int, int]]] = []

    def prefetch_ranges(self, ranges, progress=None) -> int:
        self.batches.append(list(ranges))
        return super().prefetch_ranges(ranges, progress)


def test_planner_bounds_inodes_within_a_group(monkeypatch):
    """The cap on inodes in use is checked as a group's bitmap is read, not only between groups: one group can
    claim millions. With the cap at 100, group 0's 704 inodes in use give at most 8 inode blocks of 16, not 44."""
    from cdexp import planners

    disk = _Batches(_image("ufs2-groups"))
    fs = UfsFS(disk)
    monkeypatch.setattr(planners, "_UFS_MAX_INODES", 100)
    disk.batches.clear()
    planners.ufs_metadata(fs.fs)
    summary, bitmaps, inodes, *rest = disk.batches
    assert len(bitmaps) == 2 and 1 <= len(inodes) <= 8


def test_planner_leaves_an_implausible_group_to_the_walk():
    """A superblock claiming more inodes per group than the planner reads a bitmap for: nothing fetched, nothing
    read."""
    from cdexp import planners

    disk = _RemoteLike(_image("ufs2-groups"))
    fs = UfsFS(disk)
    disk.prefetched.clear()
    fs.fs.sb.fs_ipg = planners._UFS_MAX_PER_GROUP + 1
    disk.watching = True
    assert planners.ufs_metadata(fs.fs) == 0
    assert disk.prefetched == [] and disk.reads == []
