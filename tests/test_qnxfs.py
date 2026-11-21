"""QNX4 and QNX6 (cdexp/qnxfs.py, with dissect.qnxfs's structures), on Fox-IT's dissect.qnxfs test images (see
tests/fixtures/qnx-SOURCE.txt): QNX4, and QNX6 in both byte orders, each holding the same small tree."""

import functools
import gzip
import io
import struct
import time
from pathlib import Path

import pytest

from cdexp import cli
from cdexp.disk import volumes
from cdexp.qnxfs import QnxError, QnxFS, is_qnxfs

FIXTURES = Path(__file__).parent / "fixtures"
IMAGES = ["qnx4", "qnx6-le", "qnx6-be"]
FILES = {"/file.txt": b"wow much qnx\n", "/directory/another.txt": b"very realtime\n",
         "/very_long_file_name_that_will_never_fit_in_a_regular_directory_entry.txt": b"very long file indeed\n",
         "/another_very_long_file_name_to_find_out_how_the_long_entries_work.txt": b"how long?\n"}


@functools.cache
def _image(name: str) -> bytes:
    return gzip.open(FIXTURES / f"{name}.bin.gz").read()


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@pytest.mark.parametrize("name", IMAGES)
def test_image_reads_back(name):
    """The tree dissect.qnxfs's own test names: every file's bytes, both symlinks, the long names."""
    fs = QnxFS(io.BytesIO(_image(name)))
    assert fs.describe() == ("QNX4 file system" if name == "qnx4" else
                             f"QNX6 (Power-Safe) file system, {'big' if name.endswith('be') else 'little'}-endian, "
                             f"1024-byte blocks")
    got = {e.path: e for e in fs.entries()}
    assert not fs.problems and not fs.unreadable
    for path, body in FILES.items():
        assert got[path].kind == "file" and got[path].size == len(body)
        assert fs.open(fs.entry(got[path].ref)).read() == body, path
    assert got["/directory"].kind == "dir"
    assert got["/dir"].kind == "symlink" and got["/dir"].link == "directory"
    assert got["/symlink.txt"].kind == "symlink" and got["/symlink.txt"].link == "directory/another.txt"
    assert "/.boot" in got and (name != "qnx4" or {"/.altboot", "/.bitmap", "/.inodes"} <= set(got))
    assert got["/file.txt"].mtime and got["/file.txt"].attributes is not None
    assert len({e.ref for e in got.values()}) == len(got)                  # one inode per entry


@pytest.mark.parametrize("name", IMAGES)
def test_through_the_index_and_the_commands(name, env, capsys):
    path = env / f"{name}.img"
    path.write_bytes(_image(name))
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type == "qnx" and vol.fs.describe().startswith("QNX")
    cli.main(["ls", str(path), "/directory"])
    assert capsys.readouterr().out.split() == ["another.txt"]
    cli.main(["cat", str(path), "/file.txt"])
    assert capsys.readouterr().out == "wow much qnx\n"


@pytest.mark.parametrize("name", IMAGES)
def test_files_have_their_place_on_the_volume(name, env, capsys):
    """Each file's runs hold its bytes, allocated is their sum, and owner names the file at a byte of them."""
    import runscheck

    path = env / f"{name}.img"
    path.write_bytes(_image(name))
    found = runscheck.check(str(path), "0", capsys, set(FILES))
    assert found["/file.txt"] == (512 if name == "qnx4" else 1024)


def test_detect():
    for name in IMAGES:
        assert is_qnxfs(io.BytesIO(_image(name)))
    assert not is_qnxfs(io.BytesIO(b""))
    assert not is_qnxfs(io.BytesIO(bytes(300000)))


def _qnx4_two_extents() -> tuple[bytes, bytes]:
    """The QNX4 image with /file.txt (inode 31: block 3, slot 7) given two extents: its own block, then one in an
    extent block (xblk), as QNX writes a file it grew in two places. Returns (image, the file's bytes)."""
    data = bytearray(_image("qnx4"))
    at = 3 * 512 + 7 * 64
    assert data[at:at + 8] == b"file.txt"
    first, _ = struct.unpack_from("<II", data, at + 20)
    xblk = 900                                                   # a free block: all zeros
    assert not any(data[xblk * 512:(xblk + 1) * 512])
    struct.pack_into("<I", data, at + 16, 1024)                  # di_size: two blocks
    struct.pack_into("<I", data, at + 28, xblk + 1)              # di_xblk, counted from 1
    struct.pack_into("<H", data, at + 48, 2)                     # di_num_xtnts
    struct.pack_into("<IIB", data, xblk * 512, 0, 0, 1)          # no next or previous, one extent
    struct.pack_into("<II", data, xblk * 512 + 16, 52, 1)        # block 52 (from 1), one block
    data[xblk * 512 + 16 + 60 * 8:xblk * 512 + 16 + 60 * 8 + 8] = b"IamXblk\x00"
    return bytes(data), bytes(data[(first - 1) * 512:first * 512]) + bytes(data[51 * 512:52 * 512])


def test_a_qnx4_file_of_two_extents_is_read():
    """dissect.qnxfs 1.2 reads no QNX4 file of more than one extent: its extent block's signature is read as
    `signature`, which its own structure names `xblk_signature`, and its chain counts the extents down for the first
    only. cdexp walks the chain itself. The canary says when dissect.qnxfs reads such a file."""
    from dissect.qnxfs.qnx4 import QNX4

    data, want = _qnx4_two_extents()
    fs = QnxFS(io.BytesIO(data))
    entry = next(e for e in fs.entries() if e.path == "/file.txt")
    assert fs.open(entry).read() == want
    assert entry.runs == [(43 * 512, 512), (51 * 512, 512)]               # block 44 and block 52, counted from 1
    with pytest.raises(AttributeError, match="signature"):              # canary: still dissect.qnxfs's bug
        QNX4(io.BytesIO(data)).get("file.txt").open().read()


def test_a_qnx4_extent_chain_that_loops_or_ends_early_is_said():
    data, _ = _qnx4_two_extents()
    at = 3 * 512 + 7 * 64
    for count, why in ((3, "loops"), (5, "loops")):
        bad = bytearray(data)
        struct.pack_into("<H", bad, at + 48, count)              # more extents than the chain holds
        struct.pack_into("<I", bad, 900 * 512, 901)              # the extent block names itself as the next
        fs = QnxFS(io.BytesIO(bytes(bad)))
        entry = next(e for e in fs.entries() if e.path == "/file.txt")
        began = time.monotonic()
        with pytest.raises(QnxError, match=why):
            fs.open(entry).read()
        assert time.monotonic() - began < 2
    bad = bytearray(data)
    struct.pack_into("<H", bad, at + 48, 3)                      # next is 0: the chain ends before its count
    fs = QnxFS(io.BytesIO(bytes(bad)))
    with pytest.raises(QnxError, match="ends before its extent count"):
        fs.open(next(e for e in fs.entries() if e.path == "/file.txt")).read()


def _root_slot(data: bytes, name: str, wanted: bytes) -> int:
    """The byte of `wanted`'s entry in a QNX6 image's live root directory, found through the directory's own runs."""
    fs = QnxFS(io.BytesIO(data))
    root = fs._root_inode
    for block, count in fs._runs(root):
        for at in range(block * 1024, (block + count) * 1024, 32):
            if data[at + 4] == len(wanted) and data[at + 5:at + 5 + len(wanted)] == wanted:
                return at
    raise AssertionError(f"{wanted!r} not in {name}'s root")


@pytest.mark.parametrize("name", ["qnx6-le", "qnx6-be"])
def test_a_cleared_qnx6_directory_entry_does_not_end_the_listing(name):
    """dissect.qnxfs 1.2 ends a QNX6 listing at the first entry whose inode is 0; Linux's qnx6 driver passes such an
    entry by and reads on. With /file.txt's slot cleared, the names after it are still listed here."""
    from dissect.qnxfs.qnx6 import QNX6

    data = bytearray(_image(name))
    at = _root_slot(bytes(data), name, b"file.txt")
    struct.pack_into(("<" if name.endswith("le") else ">") + "I", data, at, 0)
    got = {e.path for e in QnxFS(io.BytesIO(bytes(data))).entries()}
    assert "/file.txt" not in got and "/symlink.txt" in got and "/directory/another.txt" in got
    theirs = set(QNX6(io.BytesIO(bytes(data))).get("/").listdir())
    assert "symlink.txt" not in theirs                                  # canary: dissect.qnxfs still stops there


def test_a_crafted_qnx6_block_tree_is_refused_not_walked():
    """A file's block tree of 99 levels, and a block pointer past the volume: refused at once (dissect.qnxfs walks
    the levels as given); the file is not read, the rest of the volume is."""
    data = bytearray(_image("qnx6-le"))
    fs = QnxFS(io.BytesIO(bytes(data)))
    node = fs._inodes[next(e.ref for e in fs.entries() if e.path == "/file.txt")]
    # the inode's di_filelevels: inode N is at (N - 1) * 128 of the inode table, whose runs say where that is
    offset, place = (node.inum - 1) * 128, None
    for block, count in fs.fs._inodes.runlist:
        if offset < count * 1024:
            place = block * 1024 + offset
            break
        offset -= count * 1024
    place += 8 + 6 * 4 + 2 * 2 + 16 * 4                                # size, uid, gid, four times, modes, pointers
    assert data[place] == node.inode.di_filelevels == 0
    for levels, pointer in ((99, None), (0, 10 ** 9)):
        bad = bytearray(data)
        bad[place] = levels
        if pointer is not None:
            struct.pack_into("<I", bad, place - 16 * 4, pointer)
        fs = QnxFS(io.BytesIO(bytes(bad)))
        entry = next(e for e in fs.entries() if e.path == "/file.txt")
        began = time.monotonic()
        with pytest.raises(QnxError):
            fs.open(entry).read()
        assert time.monotonic() - began < 2
        assert fs.open(next(e for e in fs.entries() if e.path == "/symlink.txt")).read() == b"directory/another.txt"


def test_a_bad_volume_is_not_detected(env):
    path = env / "bad.img"
    path.write_bytes(b"\x00" * 300000)
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type != "qnx"


@pytest.mark.parametrize("seed", range(18))
def test_damaged_images_do_not_crash(seed, env):
    import random

    rnd = random.Random(seed)
    data = bytearray(_image(IMAGES[seed % 3]))
    for _ in range(rnd.randrange(1, 80)):
        data[rnd.randrange(512, len(data))] = rnd.randrange(256)
    path = env / "fuzz.img"
    path.write_bytes(bytes(data))
    began = time.monotonic()
    vol, = volumes(cli.open_any(str(path)))        # must not raise
    if vol.fs_type == "qnx":
        for e in vol.fs.entries():
            if e.kind == "file":
                try:
                    vol.fs.open(e).read(1 << 20)
                except QnxError:
                    pass
    assert time.monotonic() - began < 20


def test_a_crafted_superblock_tree_is_named_not_walked(env):
    """The superblock's inode table of 99 levels: dissect.qnxfs's QNX6 walks it as given when it opens the volume.
    Here the volume is recognised and named as not read, at once."""
    data = bytearray(_image("qnx6-le"))
    sb = 0x2000                                                          # after the boot block
    blocks, size = struct.unpack_from("<I", data, sb + 60)[0], struct.unpack_from("<I", data, sb + 48)[0]
    for copy in (sb, sb + 0x1000 + blocks * size):                       # both superblocks: the newer is read
        assert struct.unpack_from("<I", data, copy)[0] == 0x68191122
        levels = copy + 72 + 8 + 16 * 4                                  # the Inode root node's levels
        assert data[levels] <= 5
        data[levels] = 99
    with pytest.raises(QnxError, match="99 levels"):
        QnxFS(io.BytesIO(bytes(data)))
    path = env / "levels.img"
    path.write_bytes(bytes(data))
    began = time.monotonic()
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type is None and "QNX4 or QNX6" in (getattr(vol, "unreadable", None) or str(vars(vol)))
    assert time.monotonic() - began < 5


def test_a_qnx6_tree_of_indirect_blocks_naming_themselves_is_refused():
    """The commit security review of 6b8ee84: only leaf blocks were counted, so a tree of indirect blocks whose
    leaves never came (pointers back to the indirect blocks, five levels) read blocks with no end. An indirect
    block is read once at most, the first unused pointer ends the tree, and a directory's tree is walked only as
    far as the bytes read of it."""
    data = bytearray(_image("qnx6-le"))
    fs = QnxFS(io.BytesIO(bytes(data)))
    node = fs._inodes[next(e.ref for e in fs.entries() if e.path == "/file.txt")]
    offset, place = (node.inum - 1) * 128, None
    for block, count in fs.fs._inodes.runlist:
        if offset < count * 1024:
            place = block * 1024 + offset
            break
        offset -= count * 1024
    free = 400                                                          # a block of the file system holding zeros
    at = (fs.fs._blocks_offset + free) * 1024
    assert not any(data[at:at + 1024])
    struct.pack_into("<256I", data, at, *([free] * 256))               # every pointer names this block again
    struct.pack_into("<16I", data, place + 36, *([free] + [0xFFFFFFFF] * 15))
    data[place + 100] = 5                                               # five levels
    struct.pack_into("<Q", data, place, 1 << 40)                       # and a terabyte to read
    fs = QnxFS(io.BytesIO(bytes(data)))
    entry = next(e for e in fs.entries() if e.path == "/file.txt")
    began = time.monotonic()
    with pytest.raises(QnxError, match="named twice"):
        fs.open(entry).read(10)
    assert time.monotonic() - began < 2
    # the same tree full of unused pointers ends at the first
    struct.pack_into("<256I", data, at, *([0xFFFFFFFF] * 256))
    fs = QnxFS(io.BytesIO(bytes(data)))
    entry = next(e for e in fs.entries() if e.path == "/file.txt")
    began = time.monotonic()
    fs.open(entry)
    assert entry.runs == [] and time.monotonic() - began < 2
