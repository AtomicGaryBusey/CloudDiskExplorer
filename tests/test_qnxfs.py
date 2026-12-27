"""QNX4 and QNX6 (cdexp/qnxfs.py, with dissect.qnxfs's structures), on Fox-IT's dissect.qnxfs test images (see
tests/fixtures/qnx-SOURCE.txt): QNX4, and QNX6 in both byte orders, each holding the same small tree."""

import functools
import gzip
import io
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_ntfs_damage import BadDisk
from workcount import at_most

from cdexp import cli, files, qnxfs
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
        with pytest.raises(QnxError, match=why):
            fs.open(entry).read()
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
    got = {e.path for e in QnxFS(io.BytesIO(bytes(data))).entries() if not e.deleted}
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
    for levels, pointer, why in ((99, None, "99 levels"), (0, 10 ** 9, "past the file system's blocks")):
        bad = bytearray(data)
        bad[place] = levels
        if pointer is not None:
            struct.pack_into("<I", bad, place - 16 * 4, pointer)
        fs = QnxFS(io.BytesIO(bytes(bad)))
        entry = next(e for e in fs.entries() if e.path == "/file.txt")
        with pytest.raises(QnxError, match=why):
            fs.open(entry).read()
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
    with at_most(100_000, qnxfs):                      # a count, not a time: no damage sends a walk round and round
        vol, = volumes(cli.open_any(str(path)))    # must not raise
        if vol.fs_type == "qnx":
            for e in vol.fs.entries():
                if e.kind == "file":
                    try:
                        vol.fs.open(e).read(1 << 20)
                    except QnxError:
                        pass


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
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type is None and "QNX4 or QNX6" in (getattr(vol, "unreadable", None) or str(vars(vol)))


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
    with pytest.raises(QnxError, match="named twice"):
        fs.open(entry).read(10)
    # the same tree full of unused pointers ends at the first
    struct.pack_into("<256I", data, at, *([0xFFFFFFFF] * 256))
    fs = QnxFS(io.BytesIO(bytes(data)))
    entry = next(e for e in fs.entries() if e.path == "/file.txt")
    fs.open(entry)
    assert entry.runs == []


# -- deleted files ---------------------------------------------------------------------------------------------------

from cdexp.qnxfs import DELETED_REF, crc32_be  # noqa: E402

SB1, SB_AREA = 0x2000, 0x1000


def _superblocks(data, endian: str) -> tuple[int, int]:
    blocks, size = struct.unpack_from(endian + "I", data, SB1 + 60)[0], struct.unpack_from(endian + "I", data, SB1 + 48)[0]
    return SB1, SB1 + SB_AREA + blocks * size


def _set_serial(data: bytearray, at: int, serial: int, endian: str) -> None:
    struct.pack_into(endian + "Q", data, at + 8, serial)
    struct.pack_into(endian + "I", data, at + 4, crc32_be(bytes(data[at + 8:at + 512])))


@pytest.mark.parametrize("name", IMAGES)
def test_the_test_images_hold_nothing_deleted(name):
    """Fox-IT's images as QNX wrote them: nothing listed as deleted. The QNX6 ones keep an earlier snapshot (the
    volume as formatted: only .boot, at the same inode), and both superblocks' checksums hold."""
    fs = QnxFS(io.BytesIO(_image(name)))
    assert not any(e.deleted for e in fs.entries()) and not fs.problems
    if name == "qnx4":     # dinit's /lost+found: BUSY (0x04), no mode, a name: reserved, not a deleted file
        assert QnxFS(io.BytesIO(_image(name))).fs.inode(3 * 8 + 6).inode.di_status == 0x04
    else:
        assert fs.fs.older is not None and fs.fs.older.sb_serial == 1 and fs.fs.sb.sb_serial == 2


@pytest.mark.parametrize("name", ["qnx6-le", "qnx6-be"])
def test_files_only_in_the_earlier_qnx6_snapshot_are_listed_as_deleted(name):
    """The superblocks' serials swapped (each checksum made again): the formatted volume becomes the current snapshot
    and the full tree the earlier one, as when everything was deleted since the last snapshot."""
    endian = "<" if name.endswith("le") else ">"
    data = bytearray(_image(name))
    first, second = _superblocks(data, endian)
    _set_serial(data, first, 3, endian)
    fs = QnxFS(io.BytesIO(bytes(data)))
    got = {(e.path, e.deleted): e for e in fs.entries()}
    assert not fs.problems and ("/.boot", False) in got and ("/.boot", True) not in got
    for path, body in FILES.items():
        e = got[(path, True)]
        assert e.ref >= DELETED_REF and fs.open(fs.entry(e.ref)).read() == body, path
        assert e.note.startswith("in the earlier snapshot (superblock serial 2), not in the current one (3): deleted")
        assert "block(s) are free in the current snapshot" in e.note
        blocks, again = fs.in_use_again(e)
        assert again == 0 and blocks == -(-len(body) // fs.fs.block_size), path
    assert got[("/directory", True)].kind == "dir" and got[("/dir", True)].link == "directory"
    # an earlier snapshot whose checksum fails is not read
    struct.pack_into(endian + "I", data, second + 4, 0)
    fs = QnxFS(io.BytesIO(bytes(data)))
    assert fs.fs.older is None and not any(e.deleted for e in fs.entries())


@pytest.mark.parametrize("name", ["qnx6-le", "qnx6-be"])
def test_a_qnx6_inode_named_elsewhere_now_says_where(name):
    """Serials swapped as above, and the current root given a name for file.txt's inode: the earlier snapshot's
    file.txt says where its inode is now."""
    endian = "<" if name.endswith("le") else ">"
    data = bytearray(_image(name))
    inum = next(e.ref for e in QnxFS(io.BytesIO(bytes(data))).entries() if e.path == "/file.txt")
    first, _second = _superblocks(data, endian)
    _set_serial(data, first, 3, endian)
    fs = QnxFS(io.BytesIO(bytes(data)))
    (block, count), = fs._runs(fs._root_inode)
    free = next(at for at in range(block * 1024, (block + count) * 1024, 32) if not any(data[at:at + 32]))
    struct.pack_into(endian + "IB", data, free, inum, 9)
    data[free + 5:free + 14] = b"moved.txt"
    fs = QnxFS(io.BytesIO(bytes(data)))
    got = {(e.path, e.deleted): e for e in fs.entries()}
    assert ("/moved.txt", False) in got
    assert f"inode {inum} is at /moved.txt now (moved, renamed, or its number given again)" in \
        got[("/file.txt", True)].note


@pytest.mark.parametrize("name", ["qnx6-le", "qnx6-be"])
def test_a_qnx6_inode_marked_deleted_that_no_name_reaches(name):
    """file.txt's slot cleared and its inode's status set to QNX6_FILE_DELETED (2): listed at the root."""
    endian = "<" if name.endswith("le") else ">"
    data = bytearray(_image(name))
    fs = QnxFS(io.BytesIO(bytes(data)))
    inum = next(e.ref for e in fs.entries() if e.path == "/file.txt")
    at = _root_slot(bytes(data), name, b"file.txt")
    struct.pack_into(endian + "I", data, at, 0)
    (table, _count), *_ = fs.fs._inodes.runlist
    data[table * 1024 + (inum - 1) * 128 + 101] = 2                     # di_status
    fs = QnxFS(io.BytesIO(bytes(data)))
    e = next(e for e in fs.entries() if e.deleted)
    assert e.path == f"/(inode {inum})" and fs.open(fs.entry(e.ref)).read() == FILES["/file.txt"]
    assert "status is deleted (QNX6_FILE_DELETED)" in e.note and "in use in the current snapshot" in e.note
    blocks, again = fs.in_use_again(fs.entry(e.ref))
    assert blocks == again > 0                                          # nothing freed them
    row = {"deleted": 1, "kind": "file", "ref": e.ref, "size": e.size, "ntfs": None}
    assert files.deleted_clusters(SimpleNamespace(fs_type="qnx", fs=fs), row) == (blocks, again)
    fs._bitmap = b""                                                    # blocks past its end are not counted as free
    assert fs.in_use_again(e) == "unknown"


@pytest.mark.parametrize("name", ["qnx6-le", "qnx6-be"])
@pytest.mark.parametrize("cleared", ["inode", "length"])
def test_a_cleared_qnx6_slot_that_keeps_a_name_is_listed_by_name_alone(name, cleared):
    """file.txt's slot with its inode number (as Linux's qnx6 takes a slot to be cleared) or its length cleared, the
    name left: listed as a deleted name, with nothing claimed about what it named."""
    endian = "<" if name.endswith("le") else ">"
    data = bytearray(_image(name))
    at = _root_slot(bytes(data), name, b"file.txt")
    if cleared == "inode":
        struct.pack_into(endian + "I", data, at, 0)
    else:
        data[at + 4] = 0
    fs = QnxFS(io.BytesIO(bytes(data)))
    e, = [e for e in fs.entries() if e.deleted]
    assert (e.path, e.kind, e.size, e.mtime, e.link) == ("/file.txt", "other", 0, None, None)
    assert e.note.startswith("the name only: a cleared slot of this folder still holds it") and "not known" in e.note
    assert ("length cleared" in e.note) == (cleared == "length")
    assert e.ref >= DELETED_REF and fs.entry(e.ref) is e
    with pytest.raises(QnxError, match="only its name was found"):
        fs.open(e)
    row = {"deleted": 1, "kind": e.kind, "ref": e.ref, "size": 0, "ntfs": None}
    assert files.deleted_clusters(SimpleNamespace(fs_type="qnx", fs=fs), row) is None


def test_a_cleared_qnx6_slot_with_no_usable_name_is_not_listed():
    """A length past a short name's 27 (a long name's slot holds no name), a zero byte inside the length,
    and nothing: none of them is listed (".." is, flagged as a live one is, and a name with a slash), and a live name beside a cleared slot of the same name says so."""
    data = bytearray(_image("qnx6-le"))
    at = _root_slot(bytes(data), "qnx6-le", b"file.txt")
    struct.pack_into("<I", data, at, 0)
    for length, held in ((0xFF, b"file.txt"), (28, b"x" * 27), (8, b"fi\0e.txt"), (0, b"")):
        bad = bytearray(data)
        bad[at + 4] = length
        bad[at + 5:at + 32] = held.ljust(27, b"\0")
        fs = QnxFS(io.BytesIO(bytes(bad)))
        assert not any(e.deleted for e in fs.entries()), (length, held)
    bad = bytearray(data)
    bad[at + 4:at + 32] = b"\x03a/b".ljust(28, b"\0")
    assert [e.path for e in QnxFS(io.BytesIO(bytes(bad))).entries() if e.deleted] == ["/a\\x2fb"]
    bad[at + 4:at + 32] = b"\x02..".ljust(28, b"\0")
    e, = [e for e in QnxFS(io.BytesIO(bytes(bad))).entries() if e.deleted]
    assert e.path == "/\\x2E\\x2E" and "which only a folder itself or its parent has" in e.note
    data = bytearray(_image("qnx6-le"))
    at = _root_slot(bytes(data), "qnx6-le", b"file.txt")
    (block, count), = QnxFS(io.BytesIO(bytes(data)))._runs(QnxFS(io.BytesIO(bytes(data)))._root_inode)
    free = next(p for p in range(block * 1024, (block + count) * 1024, 32) if not any(data[p:p + 32]))
    data[free + 4:free + 13] = b"\x08file.txt"
    entries = [e for e in QnxFS(io.BytesIO(bytes(data))).entries() if e.path == "/file.txt"]
    assert [e.deleted for e in entries] == [False, True] or [e.deleted for e in entries] == [True, False]
    assert "a live entry of this folder has this name too" in next(e for e in entries if e.deleted).note


def test_a_qnx6_name_the_earlier_snapshot_has_whole_is_not_listed_twice():
    """Serials swapped (everything deleted since the snapshot) and a slot of the current root left holding
    "file.txt": one deleted /file.txt, the one with its contents."""
    data = bytearray(_image("qnx6-le"))
    at = _root_slot(bytes(data), "qnx6-le", b"file.txt")
    _set_serial(data, _superblocks(data, "<")[0], 3, "<")
    fs = QnxFS(io.BytesIO(bytes(data)))
    (block, count), = fs._runs(fs._root_inode)
    free = next(p for p in range(block * 1024, (block + count) * 1024, 32) if not any(data[p:p + 32]))
    assert free != at
    data[free + 4:free + 13] = b"\x08file.txt"
    data[free + 36:free + 45] = b"\x08gone.txt"
    got = [e for e in QnxFS(io.BytesIO(bytes(data))).entries() if e.path in ("/file.txt", "/gone.txt")]
    assert sorted((e.path, e.kind) for e in got) == [("/file.txt", "file"), ("/gone.txt", "other")]


def test_a_qnx6_name_cleared_in_the_earlier_snapshot_is_listed():
    data = bytearray(_image("qnx6-le"))
    at = _root_slot(bytes(data), "qnx6-le", b"file.txt")
    struct.pack_into("<I", data, at, 0)
    _set_serial(data, _superblocks(data, "<")[0], 3, "<")                # that root is the earlier snapshot's now
    e, = [e for e in QnxFS(io.BytesIO(bytes(data))).entries() if e.path == "/file.txt"]
    assert e.kind == "other" and "in the earlier snapshot (superblock serial 2)" in e.note


def test_a_qnx6_name_only_entry_through_the_index_and_commands(env, capsys):
    from cdexp.gui.state import entry_json

    data = bytearray(_image("qnx6-le"))
    struct.pack_into("<I", data, _root_slot(bytes(data), "qnx6-le", b"file.txt"), 0)
    path = env / "cleared.img"
    path.write_bytes(bytes(data))
    session = cli.Session(__import__("argparse").Namespace(disk=str(path), volume="auto"))
    row, = session.index.lookup_all("/file.txt")
    assert row["deleted"] and row["kind"] == "other"
    assert entry_json(row, "qnx")["recovery_note"].startswith("the name only")
    session.close()
    with pytest.raises(SystemExit) as stopped:
        cli.main(["cat", str(path), "/file.txt"])
    assert stopped.value.code and capsys.readouterr().out == ""


def _qnx4_slot(data: bytes, wanted: bytes) -> int:
    fs = QnxFS(io.BytesIO(data))
    for block, count in fs._runs(fs._root_inode):
        for at in range(block * 512, (block + count) * 512, 64):
            if data[at:at + len(wanted) + 1] == wanted + b"\x00":
                return at
    raise AssertionError(wanted)


def test_qnx4_entries_not_in_use_that_keep_their_names():
    """file.txt's and directory's status bytes cleared, the rest of each entry kept: both listed as deleted, the
    folder's file under it, with their contents."""
    data = bytearray(_image("qnx4"))
    for name in (b"file.txt", b"directory"):
        data[_qnx4_slot(bytes(data), name) + 63] = 0                    # di_status
    fs = QnxFS(io.BytesIO(bytes(data)))
    got = {(e.path, e.deleted): e for e in fs.entries()}
    assert ("/file.txt", False) not in got and ("/directory", False) not in got
    gone = got[("/file.txt", True)]
    assert fs.open(fs.entry(gone.ref)).read() == FILES["/file.txt"] and "status 0x00" in gone.note
    assert got[("/directory", True)].kind == "dir"
    inner = got[("/directory/another.txt", True)]
    assert fs.open(inner).read() == FILES["/directory/another.txt"] and "in a deleted folder" in inner.note
    refs = [e.ref for e in fs.entries()]
    assert len(refs) == len(set(refs))


def _qnx4_deleted(edit=None) -> tuple[QnxFS, object]:
    """The QNX4 image with /file.txt's entry not in use, `edit(data, its slot, /.bitmap's first byte)` applied."""
    data = bytearray(_image("qnx4"))
    at = _qnx4_slot(bytes(data), b"file.txt")
    data[at + 63] = 0                                                    # di_status
    if edit:
        edit(data, at, 2 * 512)                                          # /.bitmap: block 3, counted from 1
    fs = QnxFS(io.BytesIO(bytes(data)))
    return fs, next(e for e in fs.entries() if e.path == "/file.txt" and e.deleted)


def test_qnx4_bitmap_marks_every_live_block_of_the_image_qnx_made():
    """What the check rests on: bit b of /.bitmap (least significant first) is block b from 0. On QNX's own image
    every live file's blocks are set, and the highest set bit is the highest of them."""
    fs = QnxFS(io.BytesIO(_image("qnx4")))
    entries = fs.entries()
    bitmap = fs.open(next(e for e in entries if e.path == "/.bitmap")).read()
    used = {b for e in entries for start, count in fs._runs(fs._inodes[e.ref]) for b in range(start, start + count)}
    assert all(bitmap[b >> 3] >> (b & 7) & 1 for b in used)
    assert max(b for b in range(len(bitmap) * 8) if bitmap[b >> 3] >> (b & 7) & 1) == max(used) == 52


def test_qnx4_a_deleted_files_blocks_are_looked_up_in_the_bitmap():
    """The image's /file.txt is block 43 (from 0), still set as the edit frees only its entry; with the bit cleared,
    as a delete leaves it, the block is free."""
    fs, gone = _qnx4_deleted()
    assert fs.in_use_again(gone) == (1, 1) and "1 of its 1 block(s) are in use by /.bitmap" in gone.note
    row = {"deleted": 1, "kind": "file", "ref": gone.ref, "size": gone.size, "ntfs": None}
    assert files.deleted_clusters(SimpleNamespace(fs_type="qnx", fs=fs), row) == (1, 1)

    def freed(data, _slot, bitmap):
        data[bitmap + 43 // 8] &= ~(1 << 43 % 8) & 0xFF

    fs, gone = _qnx4_deleted(freed)
    assert fs.in_use_again(gone) == (1, 0) and "its 1 block(s) are free by /.bitmap" in gone.note
    assert not fs.problems


@pytest.mark.parametrize("what", ["no bitmap", "short", "own block free", "outside", "no extents", "short of size",
                                  "chain"])
def test_qnx4_a_bitmap_that_cannot_tell_gives_unknown(what):
    def edit(data, slot, bitmap):
        entry = _qnx4_slot(bytes(data), b".bitmap")
        if what == "no bitmap":
            data[entry] = ord(",")                                       # renamed
        elif what == "short":
            struct.pack_into("<I", data, entry + 16, 5)                  # di_size: blocks 0 to 39, not 43
        elif what == "own block free":
            data[bitmap] &= ~(1 << 2) & 0xFF
        elif what == "outside":
            struct.pack_into("<I", data, entry + 20, 5000)               # its extent, past the 1024 blocks
        elif what == "no extents":
            struct.pack_into("<H", data, slot + 48, 0)                   # the deleted file: a size and no extents
        elif what == "short of size":
            struct.pack_into("<I", data, slot + 16, 4096)                # eight blocks' size, one block's extent
        else:
            struct.pack_into("<H", data, slot + 48, 3)                   # an extent chain that is not there

    fs, gone = _qnx4_deleted(edit)
    row = {"deleted": 1, "kind": "file", "ref": gone.ref, "size": gone.size, "ntfs": None}
    assert files.deleted_clusters(SimpleNamespace(fs_type="qnx", fs=fs), row) == "unknown"
    assert " free by" not in gone.note and "in use by" not in gone.note


def test_qnx4_a_crafted_bitmap_size_is_read_only_as_far_as_the_blocks_need():
    def edit(data, _slot, _bitmap):
        struct.pack_into("<I", data, _qnx4_slot(bytes(data), b".bitmap") + 16, 0xFFFFFFFF)
        struct.pack_into("<I", data, _qnx4_slot(bytes(data), b".bitmap") + 24, 500)    # an extent of 500 blocks

    fs, gone = _qnx4_deleted(edit)
    assert len(fs._bitmap) == 1024 // 8 and fs.in_use_again(gone) == (1, 1)


@pytest.mark.parametrize("name", IMAGES)
def test_deleted_qnx_entries_through_the_index(name, env):
    """Through the index: the deleted entries' notes kept as recovery_note, their contents read by ref."""
    from cdexp import files
    from cdexp.gui.state import entry_json

    data = bytearray(_image(name))
    if name == "qnx4":
        data[_qnx4_slot(bytes(data), b"file.txt") + 63] = 0
    else:
        endian = "<" if name.endswith("le") else ">"
        _set_serial(data, _superblocks(data, endian)[0], 3, endian)
    path = env / f"{name}-deleted.img"
    path.write_bytes(bytes(data))
    session = cli.Session(__import__("argparse").Namespace(disk=str(path), volume="auto"))
    row = next(r for r in session.index.lookup_all("/file.txt") if r["deleted"])
    assert b"".join(files.stream(session.volume, session.disk, row)) == FILES["/file.txt"]
    assert entry_json(row, "qnx")["recovery_note"]
    session.close()


# -- limits on deleted files (the commit security review of 47250202) -------------------------------------------------

def test_bits_set_counts_ranges_as_bit_by_bit_does():
    import random

    from cdexp.qnxfs import _bits_set

    rnd = random.Random(7)
    bitmap = bytes(rnd.randrange(256) for _ in range(64))
    for _ in range(500):
        start, count = rnd.randrange(0, 600), rnd.randrange(0, 200)
        want = sum(1 for b in range(start, start + count) if b < 512 and bitmap[b >> 3] >> (b & 7) & 1)
        assert _bits_set(bitmap, start, count) == want


@pytest.mark.parametrize("name", ["qnx6-le", "qnx6-be"])
def test_a_crafted_bitmap_size_is_read_only_as_far_as_the_blocks_need(name):
    from cdexp.qnxfs import _qnx6_bitmap

    endian = "<" if name.endswith("le") else ">"
    data = bytearray(_image(name))
    for copy in _superblocks(data, endian):
        bitmap_node = copy + 72 + 80                                     # the Bitmap root node, after Inode's 80 bytes
        struct.pack_into(endian + "Q", data, bitmap_node, 1 << 40)       # its size
    fs = QnxFS(io.BytesIO(bytes(data)))
    assert len(_qnx6_bitmap(fs.fs)) == -(-fs.fs.num_blocks // 8)


def test_a_deleted_files_note_says_free_only_where_the_bitmap_covers_its_blocks():
    """A superblock giving a bitmap of no bytes: the note said the blocks were free. It says it is not known."""
    data = bytearray(_image("qnx6-le"))
    for copy in _superblocks(data, "<"):
        struct.pack_into("<Q", data, copy + 72 + 80, 0)                  # the Bitmap root node's size
    for copy, serial in zip(_superblocks(data, "<"), (3, 2)):            # everything deleted since the snapshot
        _set_serial(data, copy, serial, "<")
    e = next(e for e in QnxFS(io.BytesIO(bytes(data))).entries() if e.deleted and e.path == "/file.txt")
    assert "not known (the block bitmap does not cover them)" in e.note and "are free" not in e.note


def test_deleted_entries_count_toward_the_entry_limit(monkeypatch):
    import cdexp.qnxfs as Q

    data = bytearray(_image("qnx6-le"))
    _set_serial(data, _superblocks(data, "<")[0], 3, "<")                # everything deleted since the snapshot
    monkeypatch.setattr(Q, "MAX_ENTRIES", 3)
    fs = QnxFS(io.BytesIO(bytes(data)))
    entries = fs.entries()
    assert len(entries) == 3 and sum("more than 3 entries" in p for p in fs.problems) == 1


def test_the_bitmap_check_has_a_budget_for_all_deleted_files(monkeypatch):
    import cdexp.qnxfs as Q

    data = bytearray(_image("qnx6-le"))
    _set_serial(data, _superblocks(data, "<")[0], 3, "<")
    monkeypatch.setattr(Q, "MAX_MAPPED_BLOCKS", 1)
    fs = QnxFS(io.BytesIO(bytes(data)))
    notes = [e.note for e in fs.entries() if e.deleted and e.kind == "file"]
    assert any("not checked against the bitmap" in n for n in notes)
    assert sum("not checked against the bitmap" in p for p in fs.problems) == 1


def _renamed(name: str, new: bytes) -> bytearray:
    """A QNX6 image whose live /file.txt is given another name."""
    data = bytearray(_image(name))
    at = _root_slot(bytes(data), name, b"file.txt")
    data[at + 4:at + 32] = (bytes([len(new)]) + new).ljust(28, b"\0")
    return data


@pytest.mark.parametrize("name", ["qnx6-le", "qnx6-be"])
def test_qnx6_dot_and_repeated_names_are_listed_and_an_export_stays_in_its_folder(name, env, capsys):
    """A file named as the folder's parent, or as another entry, was not listed, with no note; and /directory, of a
    name given to a file before it, not either, with what is in it."""
    before = {e.path for e in QnxFS(io.BytesIO(_image(name))).entries()}
    for new, shown in ((b"..", "/\\x2E\\x2E"), (b".", "/\\x2E"), (b"directory", "/directory")):
        data = _renamed(name, new)
        fs = QnxFS(io.BytesIO(bytes(data)))
        live = [e for e in fs.entries() if not e.deleted]
        assert len(live) == len(before) and before - {"/file.txt"} <= {e.path for e in live}
        odd, = [e for e in live if e.note]
        assert odd.path == shown and len(fs.problems) == 1
        assert not any(e.deleted for e in fs.entries())
    assert sum(e.path == "/directory" for e in live) == 2 and "another entry of this folder" in odd.note
    data = _renamed(name, b"..")
    image, out = env / "dots.img", env / "a" / "out"
    image.write_bytes(data)
    cli.main(["cat", str(image), "/\\x2E\\x2E"])
    assert capsys.readouterr().out.encode() == FILES["/file.txt"]
    cli.main(["cp", "-r", str(image), "/", "-o", str(out)])
    written = [p for p in env.rglob("*") if p.is_file() and p.read_bytes() == FILES["/file.txt"]]
    assert written and all(p.is_relative_to(out) for p in written)


def test_a_duplicate_name_in_both_qnx6_snapshots_is_not_called_deleted():
    """Both superblocks name one tree, with two entries of one name in it: neither is only in the earlier snapshot."""
    data = _renamed("qnx6-le", b"directory")
    first, second = _superblocks(data, "<")
    data[first + 72:first + 512] = data[second + 72:second + 512]          # the roots of the inodes, bitmap and names
    _set_serial(data, first, 3, "<")
    fs = QnxFS(io.BytesIO(bytes(data)))
    assert fs.fs.older is not None
    entries = fs.entries()
    assert sum(e.path == "/directory" for e in entries) == 2 and not any(e.deleted for e in entries)


def test_qnx6_folder_blocks_named_over_and_over_are_bounded(monkeypatch):
    """Folders of 4 MiB whose every block is one block: 131,072 slots read again for each folder of 128 bytes."""
    import cdexp.qnxfs as Q

    data = bytearray(_image("qnx6-le"))
    fs = QnxFS(io.BytesIO(bytes(data)))
    root, base = fs._root_inode, fs.fs._blocks_offset
    (block, _count), *_ = fs._runs(root)
    (table, _), *_ = fs.fs._inodes.runlist
    names = len([1 for at in range(block * 1024, block * 1024 + 1024, 32) if any(data[at:at + 32])])
    at = table * 1024                                                       # inode 1, the root's
    struct.pack_into("<Q", data, at, 16 * 1024)
    struct.pack_into("<16I", data, at + 36, *[block - base] * 16)
    monkeypatch.setattr(Q.bounded.Blocks.__init__, "__defaults__", (3,))
    fs = QnxFS(io.BytesIO(bytes(data)))
    live = [e for e in fs.entries() if not e.deleted and e.path.count("/") == 1]
    assert 0 < len(live) <= names * 4 and len(live) % 4 == 0
    assert any("Past the first 3" in p for p in fs.problems)


def test_a_name_only_entry_takes_its_path_from_the_same_room(monkeypatch):
    """The names cleared slots hold were listed past the room for paths, and what is refused is said."""
    import cdexp.qnxfs as Q

    data = bytearray(_image("qnx6-le"))
    struct.pack_into("<I", data, _root_slot(bytes(data), "qnx6-le", b"file.txt"), 0)
    room = sum(len(e.path) for e in QnxFS(io.BytesIO(bytes(data))).entries() if not e.deleted)
    monkeypatch.setattr(Q.bounded.Paths.__init__, "__defaults__", (32767, room + len("/file.txt") - 1, 1 << 27))
    fs = QnxFS(io.BytesIO(bytes(data)))
    assert fs.entries() and not any(e.deleted for e in fs.entries())
    assert any(p.startswith("1 entries are not listed") and "/file.txt" in p for p in fs.problems)
    monkeypatch.setattr(Q.bounded.Paths.__init__, "__defaults__", (32767, room + len("/file.txt"), 1 << 27))
    assert [e.path for e in QnxFS(io.BytesIO(bytes(data))).entries() if e.deleted] == ["/file.txt"]


def test_a_path_of_the_earlier_qnx6_snapshot_takes_from_the_same_room(monkeypatch):
    import cdexp.qnxfs as Q

    data = bytearray(_image("qnx6-le"))
    inum = next(e.ref for e in QnxFS(io.BytesIO(bytes(data))).entries() if e.path == "/file.txt")
    _set_serial(data, _superblocks(data, "<")[0], 3, "<")
    fs = QnxFS(io.BytesIO(bytes(data)))
    (block, count), = fs._runs(fs._root_inode)
    free = next(at for at in range(block * 1024, (block + count) * 1024, 32) if not any(data[at:at + 32]))
    struct.pack_into("<IB9s", data, free, inum, 9, b"moved.txt")        # a path the earlier snapshot does not have
    whole = QnxFS(io.BytesIO(bytes(data))).entries()
    room = sum(len(e.path) for e in whole) - 1                 # each snapshot's own listing takes less
    assert any(e.path == "/moved.txt" for e in whole)
    monkeypatch.setattr(Q.bounded.Paths.__init__, "__defaults__", (32767, room, 1 << 27))
    fs = QnxFS(io.BytesIO(bytes(data)))
    assert len(fs.entries()) == len(whole) - 1 and any("1 entries are not listed" in p for p in fs.problems)


def _qnx4_link(name: bytes, slot: int) -> bytes:
    """A QNX4 directory entry that links to the entry in `slot` (its block, from 0, times 8, plus its place)."""
    entry = bytearray(64)
    entry[:len(name)] = name
    struct.pack_into("<IB", entry, 48, slot // 8 + 1, slot % 8)
    entry[63] = 0x08                                                    # QNX4_FILE_LINK
    return bytes(entry)


def test_a_qnx4_dot_entry_that_only_starts_like_its_folder_is_listed():
    """/directory's "." made to name another folder, whose first block is /directory's and which goes on after it: it
    was taken for the folder's own, and what it holds past that block was never listed."""
    data = bytearray(_image("qnx4"))
    data += _qnx4_link(b"more", 31).ljust(512, b"\0")                    # /file.txt's slot, by another name
    extra = len(data) // 512                                            # that block, counted from 1
    other = _qnx4_slot(bytes(data), b"dir")
    struct.pack_into("<I", data, other + 16, 1024)                      # as long as /directory, one block of it shared
    struct.pack_into("<IIII", data, other + 20, 0x2D, 1, 0, 0)
    mode = struct.unpack_from("<H", data, _qnx4_slot(bytes(data), b"directory") + 50)[0]
    struct.pack_into("<HH", data, other + 48, 2, mode)
    # its second extent, in an extent block as in _qnx4_two_extents
    struct.pack_into("<I", data, other + 28, 901)
    assert not any(data[900 * 512:901 * 512])
    struct.pack_into("<IIB", data, 900 * 512, 0, 0, 1)
    struct.pack_into("<II", data, 900 * 512 + 16, extra, 1)
    data[900 * 512 + 16 + 60 * 8:900 * 512 + 16 + 60 * 8 + 8] = b"IamXblk\0"
    at = 44 * 512
    assert data[at:at + 2] == b".\0"
    data[at:at + 64] = _qnx4_link(b".", other // 64)
    fs = QnxFS(io.BytesIO(bytes(data)))
    got = {e.path: e for e in fs.entries()}
    assert "/directory/\\x2E" in got and got["/directory/\\x2E"].note
    assert any(p.endswith("/more") for p in got)


def test_a_live_qnx4_folder_that_a_deleted_one_names_too_is_not_listed_as_deleted():
    """The deleted folder comes after the live one, so it was gone through first, and took the live one's names."""
    data = bytearray(_image("qnx4"))
    live, gone = _qnx4_slot(bytes(data), b"directory"), _qnx4_slot(bytes(data), b"dir")
    data += _qnx4_link(b"too", live // 64).ljust(512, b"\0")
    struct.pack_into("<I", data, gone + 16, 512)
    struct.pack_into("<II", data, gone + 20, len(data) // 512, 1)
    struct.pack_into("<HH", data, gone + 48, 1, struct.unpack_from("<H", data, live + 50)[0])
    data[gone + 63] = 0
    got = {e.path: e for e in QnxFS(io.BytesIO(bytes(data))).entries()}
    assert not got["/directory/another.txt"].deleted and got["/dir"].deleted and got["/dir/too"].deleted
    assert "/dir/too/another.txt" not in got


NAMES = {"/file.txt": 519264, "long": 519392}                           # where the slots of two entries of / are


def _qnx6_changed(name: str, edits, bad=range(0), error=None):
    """What the QNX6 image lists as it is, and with bytes changed (each (at, bytes); an int is one in its byte order)."""
    data, endian = bytearray(_image(name)), ">" if name == "qnx6-be" else "<"
    assert data[NAMES["/file.txt"] + 5:][:8] == b"file.txt" and data[NAMES["long"] + 4] == 0xFF
    whole = {e.path for e in QnxFS(io.BytesIO(bytes(data))).entries()}
    for at, new in edits:
        new = struct.pack(endian + "I", new) if isinstance(new, int) else new
        data[at:at + len(new)] = new
    fs = QnxFS(BadDisk(bytes(data), bad, *([error] if error else [])))
    return whole, fs, {e.path: e for e in fs.entries()}


@pytest.mark.parametrize("name", ["qnx6-le", "qnx6-be"])
def test_a_qnx6_entry_that_names_no_inode_there_is_is_listed(name):
    """It was left out, and what was said of it did not give its name."""
    whole, fs, got = _qnx6_changed(name, [(NAMES["/file.txt"], 65)])
    assert set(got) == whole and got["/file.txt"].kind == "other"
    assert "inode 65, past the 64 there are" in got["/file.txt"].note
    assert any(p.startswith("/file.txt: it names inode 65") for p in fs.problems) and not fs.unreadable
    last = _qnx6_changed(name, [(NAMES["/file.txt"], 64)])[2]["/file.txt"]
    assert "past the" not in last.note                                  # the last there is


@pytest.mark.parametrize("name", ["qnx6-le", "qnx6-be"])
@pytest.mark.parametrize("edits, bad, why", [
    ([(NAMES["long"] + 8, 2)], range(0), "it is to be block 2 of the long-name file, which has 2"),
    ([(37 * 1024, bytes(1024))], range(0), "block 0 of the long-name file holds none"),
    ([], range(37 * 1024, 37 * 1024 + 512), "block 0 of the long-name file cannot be read")])
def test_a_qnx6_file_whose_long_name_is_lost_is_listed_and_read(name, edits, bad, why):
    """Its file was left out, though all of it is there."""
    before = QnxFS(io.BytesIO(_image(name)))
    one = next(e for e in before.entries() if e.ref == 8)
    whole, fs, got = _qnx6_changed(name, edits, bad)
    assert set(got) == whole - {one.path} | {"/(inode 8)"}
    assert why in got["/(inode 8)"].note and got["/(inode 8)"].size == one.size > 0
    assert fs.open(got["/(inode 8)"]).read() == before.open(one).read()


def test_a_source_that_does_not_answer_for_a_long_name_is_raised_not_called_damage():
    from cdexp.blob import RemoteError

    whole, fs, got = _qnx6_changed("qnx6-le", [], range(37 * 1024, 37 * 1024 + 512), lambda at: RemoteError("no answer"))
    assert "/(inode 8)" not in got and "no answer" in fs.unreadable["/"]


@pytest.mark.parametrize("name", ["qnx6-le", "qnx6-be"])
def test_a_qnx6_long_name_that_was_changed_is_said(name):
    _, _, got = _qnx6_changed(name, [(37 * 1024 + 2, b"V")])
    changed = next(e for e in got.values() if e.ref == 8)
    assert changed.name.startswith("Very_long") and "does not fit the checksum" in changed.note
    assert not next(e for e in got.values() if e.ref == 9).note         # the other long name is whole
    _, _, got = _qnx6_changed(name, [(37 * 1024, b"\xff\xff")])
    longer = next(e for e in got.values() if e.ref == 8)
    assert longer.name.endswith("entry.txt") and "65535 bytes long" in longer.note


def test_the_checksum_of_a_long_name_as_linux_may_have_taken_it():
    assert len(qnxfs.long_name_sums(b"plain name" * 5)) == 1
    assert qnxfs.long_name_sums(b"\xc3") == {0xC3, 0xFFFFFFC3}


def test_a_qnx6_volume_of_the_form_without_such_checksums_is_not_said_to_be_damaged():
    fs = QnxFS(io.BytesIO(_image("qnx6-le")))
    raw = bytearray(_image("qnx6-le")[NAMES["long"]:][:32])
    raw[12:16] = bytes(4)
    assert "checksum" in fs._qnx6_long_name(bytes(raw))[1]
    fs.fs._long_file = io.BytesIO(_image("qnx6-le")[37 * 1024:39 * 1024])
    fs.fs._blocks_offset = qnxfs.c_qnx6.QNX6_SUPERBLOCK_AREA // 1024    # its superblock is at the volume's start
    assert fs._qnx6_long_name(bytes(raw))[1] == ""


def test_what_is_there_of_a_qnx6_name_whose_length_is_none_a_name_has():
    whole, fs, got = _qnx6_changed("qnx6-le", [(NAMES["/file.txt"] + 4, b"\x1c")])
    assert set(got) == whole and "gives its name 28 bytes" in got["/file.txt"].note and got["/file.txt"].size
    longest = _qnx6_changed("qnx6-le", [(NAMES["/file.txt"] + 4, b"\x1b" + b"n" * 27)])[2]
    assert not longest["/" + "n" * 27].note


def test_qnx6_entries_with_neither_name_nor_inode_are_counted():
    _, fs, got = _qnx6_changed("qnx6-le", [(NAMES["/file.txt"], b"\xff" * 32)])
    assert fs.unreadable == {"/": "in part: 1 of its entries hold neither a name nor an inode that can be read"}
    assert "/directory/another.txt" in got


def test_a_block_of_a_qnx6_folder_that_cannot_be_read_leaves_the_rest():
    """The folder made two blocks long, its second one unreadable: nothing of the folder was listed."""
    data = bytearray(_image("qnx6-le"))
    fs = QnxFS(io.BytesIO(bytes(data)))
    table = next(iter(qnxfs._qnx6_runs(fs.fs, 128, fs.fs.sb.Inode.ptr, fs.fs.sb.Inode.levels)))[0] * 1024
    base = fs.fs._blocks_offset
    first = fs._runs(fs._root_inode)[0][0]
    assert struct.unpack_from("<I", data, table + 36)[0] == first - base
    struct.pack_into("<Q", data, table, 2048)
    other = 400                                                         # a block nothing else is read from
    struct.pack_into("<I", data, table + 40, other - base)
    fs = QnxFS(BadDisk(bytes(data), range(other * 1024, other * 1024 + 1024)))
    got = {e.path for e in fs.entries()}
    assert {"/file.txt", "/directory/another.txt"} <= got
    assert fs.unreadable == {"/": "in part: 1 of its blocks could not be read: names are missing"}


def test_a_folder_longer_than_is_read_is_said(monkeypatch):
    monkeypatch.setattr(qnxfs, "MAX_DIR_BYTES", 512)
    fs = QnxFS(io.BytesIO(_image("qnx6-le")))
    fs.entries()
    assert fs.unreadable["/"].startswith("in part: only its first 512 bytes were read")


@pytest.mark.parametrize("place", ["none", "past", "slot"])
def test_a_qnx4_link_that_names_no_inode_there_can_be_is_listed(place):
    """One with no block, or a slot no block has, was left out with no word."""
    data = bytearray(_image("qnx4"))
    at = _qnx4_slot(bytes(data), b"file.txt")
    link = bytearray(_qnx4_link(b"linked", 31))
    if place == "slot":
        link[52] = 8
    else:
        struct.pack_into("<I", link, 48, 0 if place == "none" else len(data) // 512 + 1)
    data[at:at + 64] = link
    fs = QnxFS(io.BytesIO(bytes(data)))
    one = {e.path: e for e in fs.entries()}["/linked"]
    assert one.kind == "other" and "as its inode, which there cannot be" in one.note


def test_a_qnx4_link_whose_long_name_cannot_be_read_does_not_hide_its_folder():
    data = bytearray(_image("qnx4"))
    whole = {e.path for e in QnxFS(io.BytesIO(bytes(data))).entries()}
    inode = _qnx4_slot(bytes(data), b"file.txt")
    data += _qnx4_link(b"short", inode // 64).ljust(512, b"\0")
    struct.pack_into("<I", data, len(data) - 512 + 53, 1 << 24)         # its long name is past the end of the volume
    at = _qnx4_slot(bytes(data), b"symlink.txt")
    data[at:at + 64] = data[-512:-448]
    fs = QnxFS(io.BytesIO(bytes(data)))
    got = {e.path: e for e in fs.entries()}
    assert set(got) == whole - {"/symlink.txt"} | {"/short"}
    assert "its long name, in block 16777216, cannot be read" in got["/short"].note and got["/short"].size


def test_a_block_of_a_qnx4_folder_that_cannot_be_read_leaves_the_rest():
    data = _image("qnx4")
    fs = QnxFS(io.BytesIO(data))
    whole, blocks = {e.path for e in fs.entries()}, [s + n for s, c in fs._runs(fs._root_inode) for n in range(c)]
    assert len(blocks) > 1
    lost = _qnx4_slot(data, b"file.txt") // 512
    assert lost in blocks
    fs = QnxFS(BadDisk(data, range(lost * 512, lost * 512 + 512)))
    got = {e.path for e in fs.entries()}
    assert "/file.txt" not in got and got & {p for p in whole if p.count("/") == 1}
    assert "1 of its blocks could not be read" in fs.unreadable["/"]


@pytest.mark.parametrize("why", ["no inode", "not read"])
def test_entries_that_are_not_read_count_toward_the_limit(why, monkeypatch):
    """They were listed past it: a folder of nothing but damaged entries had none."""
    data = bytearray(_image("qnx6-le"))
    fs = QnxFS(io.BytesIO(bytes(data)))
    for n in range(16):                                                 # after the folder's nine entries
        at = 519168 + (9 + n) * 32
        assert not any(data[at:at + 32])
        data[at:at + 32] = struct.pack("<IB", 65, 3) + b"x%02d" % n + bytes(24)
    fs = QnxFS(io.BytesIO(bytes(data)))
    if why == "not read":
        inode, kind = fs.fs.inode, fs._kind
        fs.fs.num_inodes, fs.fs.inode = 65, lambda inum: SimpleNamespace(inum=65) if inum == 65 else inode(inum)
        monkeypatch.setattr(QnxFS, "_kind", staticmethod(
            lambda node: kind(node) if hasattr(node, "mode") else (_ for _ in ()).throw(EOFError("past the end"))))
    whole = fs.entries()
    assert sum(e.kind == "other" and e.ref < 0 for e in whole) == 16
    monkeypatch.setattr(qnxfs, "MAX_ENTRIES", 12)
    fs._entries = None
    assert len(fs.entries()) == 12 and any("more than 12 entries" in p for p in fs.problems)
