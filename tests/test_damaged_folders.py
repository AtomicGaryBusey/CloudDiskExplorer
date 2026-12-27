"""UFS, QNX and F2FS: what an overwritten folder block, inode or superblock takes away is said, never listed as if the
folder or the file were empty (found 2026-12-26 by damaging, one at a time, each block that the readers read)."""

import gzip
import io
import struct
from pathlib import Path

import pytest

from cdexp import cli, qnxfs
from cdexp.f2fs import BLOCK, F2fsFS
from cdexp.qnxfs import QnxFS
from cdexp.ufs import DIRBLK, GONE, UfsFS
from cdexp.unread import EMPTY_INODE, IN_PART, NO_DOT

FIXTURES = Path(__file__).parent / "fixtures"


def _image(name: str) -> bytearray:
    return bytearray(gzip.decompress((FIXTURES / name).read_bytes()))


def _live(fs) -> set:
    return {e.path for e in fs.entries() if not e.deleted}


def _place(fs, path: str) -> int:
    """Where the first block of a UFS folder is."""
    entry = next(e for e in fs.entries() if e.path == path) if path != "/" else fs.root_entry
    return fs._inodes[entry.ref].dataruns()[0][0] * fs.fs.fragment_size


@pytest.mark.parametrize("name", ["ufs1.img.gz", "ufs2.img.gz"])
def test_a_ufs_folder_is_read_past_damage(name):
    data = _image(name)
    whole = UfsFS(io.BytesIO(data))
    assert _live(whole) and not whole.problems and not whole.unreadable
    at = _place(whole, "/dir/sub")
    data[at:at + DIRBLK] = bytes(DIRBLK)
    fs = UfsFS(io.BytesIO(data))
    assert _live(whole) - _live(fs) == {"/dir/sub/deep.txt"}
    assert fs.unreadable["/dir/sub"].startswith(IN_PART) and NO_DOT in fs.unreadable["/dir/sub"]
    assert list(fs.unreadable) == ["/dir/sub"] and any(p.startswith("/dir/sub: ") for p in fs.problems)


def _dirent(ino: int, name: bytes, length: int, kind: int = 8) -> bytes:
    return struct.pack("<IHBB", ino, length, kind, len(name)) + name.ljust(length - 8, b"\0")


def test_ufs_names_after_damage_twice_deleted_and_of_the_old_form():
    data = _image("ufs2.img.gz")
    whole = UfsFS(io.BytesIO(data))
    at, folder = _place(whole, "/dir/sub"), next(e.ref for e in whole.entries() if e.path == "/dir/sub")
    ino = next(e.ref for e in whole.entries() if e.path == "/dir/sub/deep.txt")
    first = (_dirent(folder, b".", 12, 4) + _dirent(whole.root_entry.ref, b"..", 12, 4) + _dirent(ino, b"a.txt", 16)
             + b"\xff" * (DIRBLK - 40))
    second = (_dirent(0, b"gone.txt", 20) + _dirent(ino, b"a.txt", 16)
              + struct.pack("<IHBB", ino, DIRBLK - 36, 7, 0) + b"old.txt".ljust(DIRBLK - 44, b"\0"))
    data[at:at + 2 * DIRBLK] = first + second
    whole._inodes[folder].__dict__["size"] = 2 * DIRBLK
    whole.fs.fh = io.BytesIO(data)
    found, gone, said = whole._listing(whole._inodes[folder])
    assert [n for n, _ in found] == [".", "..", "a.txt", "a.txt", "old.txt"] and gone == ["gone.txt"]
    assert said.startswith("1 of its 512-byte blocks") and NO_DOT not in said
    whole._listing, listed = (lambda n: listed if n.inum == folder else ([], [], None)), (found, gone, said)
    whole._entries, whole._root_inode, whole.root_entry.ref = None, whole._inodes[folder], folder
    entries = whole.entries()
    assert [(e.path, e.deleted) for e in entries] == [("/gone.txt", True), ("/a.txt", False), ("/a.txt", False),
                                                      ("/old.txt", False)]
    assert entries[0].note == GONE and "same name" in entries[2].note and entries[3].note is None
    assert whole.entry(entries[0].ref) is entries[0]


def test_a_ufs_file_whose_inode_was_overwritten_is_not_an_empty_file(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    data = _image("ufs2.img.gz")
    whole = UfsFS(io.BytesIO(data))
    entry = next(e for e in whole.entries() if e.path == "/dir/sub/deep.txt")
    raw = whole._inodes[entry.ref].inode.dumps()
    assert data.count(raw) == 1
    at = data.find(raw)
    data[at:at + len(raw)] = bytes(len(raw))
    image = tmp_path / "disk.img"
    image.write_bytes(data)
    cli.main(["index", str(image)])
    capsys.readouterr()
    cli.main(["stat", str(image), "/dir/sub/deep.txt"])
    assert EMPTY_INODE in capsys.readouterr().out
    data[at:at + 2] = struct.pack("<H", 0o040755)               # a folder's inode under a file's name
    fs = UfsFS(io.BytesIO(data))
    assert "not of the type" in next(e.note for e in fs.entries() if e.path == "/dir/sub/deep.txt")
    assert any("not of the type" in p for p in fs.problems)


@pytest.mark.parametrize("name", ["qnx6-le.bin.gz", "qnx6-be.bin.gz", "qnx4.bin.gz"])
def test_a_qnx_folder_block_of_zeros_is_not_an_empty_folder(name):
    data = _image(name)
    whole = QnxFS(io.BytesIO(data))
    before = _live(whole)
    assert not whole.unreadable
    folder = next(e for e in whole.entries() if e.path == "/directory")
    start, count = whole._runs(whole._inodes[folder.ref])[0]
    size = whole.fs.block_size
    data[start * size:(start + count) * size] = bytes(count * size)
    fs = QnxFS(io.BytesIO(data))
    assert before - _live(fs) == {"/directory/another.txt"}
    assert fs.unreadable == {"/directory": IN_PART + NO_DOT}
    assert f"/directory: {NO_DOT}" in list(fs.problems)


@pytest.mark.parametrize("name", ["qnx6-le.bin.gz", "qnx6-be.bin.gz"])
@pytest.mark.parametrize("how", ["gone", "one byte"])
def test_a_damaged_qnx6_superblock_is_said(name, how):
    data = _image(name)
    whole = QnxFS(io.BytesIO(data))
    assert not whole.problems
    sb = whole.fs.sb1
    first = data.find(sb.dumps()[:16])
    second = first + sb.sb_num_blocks * sb.sb_blocksize + qnxfs.c_qnx6.QNX6_SUPERBLOCK_AREA
    if how == "gone":
        data[second:second + 512] = bytes(512)
        said = "its second superblock was not found"
    else:                       # its serial is now the higher one, and must not decide: Linux takes the sound one
        big = whole.fs._c_qnx.endian == ">"
        data[second + (8 if big else 15)] = 0x7F
        said = "its second superblock fails its checksum"
    fs = QnxFS(io.BytesIO(data))
    assert fs.problems[0].startswith(said) and qnxfs.EARLIER in fs.problems[0]
    assert fs.fs.sb is fs.fs.sb1


def test_a_qnx4_file_whose_inode_was_overwritten_is_said():
    data = _image("qnx4.bin.gz")
    whole = QnxFS(io.BytesIO(data))
    entry = next(e for e in whole.entries() if e.path.startswith("/very_long"))
    data[entry.ref * 64:entry.ref * 64 + 64] = bytes(64)
    fs = QnxFS(io.BytesIO(data))
    assert next(e.note for e in fs.entries() if e.path == entry.path) == EMPTY_INODE
    assert f"{entry.path}: {EMPTY_INODE}" in list(fs.problems)


def test_f2fs_folder_blocks_of_zeros_are_said():
    data = _image("f2fs-default.img.gz")
    whole = F2fsFS(io.BytesIO(data))
    before = {e.path for e in whole.entries()}
    assert not whole.unreadable
    many = next(e.ref for e in whole.entries() if e.path == "/many")
    blocks = [at + n for _, length, at, _ in whole._pieces(many, whole.inode(many)["size"]) if at is not None
              for n in range(0, length, BLOCK)]
    assert len(blocks) > 2
    for at, said in ((blocks[0], NO_DOT), (blocks[2], "1 of its blocks hold nothing")):
        hurt = bytearray(data)
        hurt[at:at + BLOCK] = bytes(BLOCK)
        fs = F2fsFS(io.BytesIO(hurt))
        lost = before - {e.path for e in fs.entries()}
        assert lost and all(p.startswith("/many/") for p in lost)
        assert fs.unreadable["/many"].startswith(IN_PART) and said in fs.unreadable["/many"]
        assert any(p.startswith("/many: ") for p in fs.problems)
