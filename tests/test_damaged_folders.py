"""UFS, QNX, F2FS, EROFS and JFFS2: what an overwritten folder block, inode or superblock takes away is said, never listed as if the
folder or the file were empty (found 2026-12-26 by damaging, one at a time, each block that the readers read)."""

import argparse
import gzip
import io
import json
import lzma
import struct
import types
from pathlib import Path

import pytest
from dissect.ffs import ffs
from workcount import at_most

from cdexp import cli, disk, files, jffs2, linuxusers, qnxfs, ufs
from cdexp.f2fs import BLOCK, INLINE_DENTRY, F2fsFS
from cdexp.qnxfs import QnxFS
from cdexp.ufs import DIRBLK, GONE, UfsFS
from cdexp.unread import EMPTY_INODE, IN_PART, NO_DOT, NO_INODE_TABLE, NO_MODE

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


def _with_folder(blocks: bytes, size: int | None = None) -> bytearray:
    """ufs2.img with /dir/sub made of these bytes: {SUB}, {DIR} and {FILE} inode numbers are those of _numbers."""
    data = _image("ufs2.img.gz")
    whole = UfsFS(io.BytesIO(data))
    at, folder = _place(whole, "/dir/sub"), next(e.ref for e in whole.entries() if e.path == "/dir/sub")
    raw = whole._inodes[folder].inode.dumps()
    assert data.count(raw) == 1 and len(blocks) <= whole.fs.block_size
    data[at:at + len(blocks)] = blocks
    struct.pack_into("<Q", data, data.find(raw) + 16, size or len(blocks))       # di_size
    return data


def _numbers() -> tuple[int, int, int]:
    refs = {e.path: e.ref for e in UfsFS(io.BytesIO(_image("ufs2.img.gz"))).entries()}
    return refs["/dir/sub"], refs["/dir"], refs["/dir/sub/deep.txt"]


def test_ufs_names_after_damage_twice_deleted_and_of_the_old_form():
    sub, above, ino = _numbers()
    dots = _dirent(sub, b".", 12, 4) + _dirent(above, b"..", 12, 4)
    first = dots + _dirent(ino, b"a.txt", 16) + b"\xff" * (DIRBLK - 40)
    second = (_dirent(0, b"gone.txt", 20) + _dirent(ino, b"a.txt", 16)
              + struct.pack("<IHBB", ino, DIRBLK - 36, 7, 0) + b"old.txt".ljust(DIRBLK - 44, b"\0"))
    fs = UfsFS(io.BytesIO(_with_folder(first + second)))
    found = [e for e in fs.entries() if e.path.startswith("/dir/sub/")]
    assert [(e.name, e.deleted) for e in found] == [("gone.txt", True), ("a.txt", False), ("a.txt", False),
                                                    ("old.txt", False)]
    assert found[0].note == GONE and "same name" in found[2].note and found[1].note is found[3].note is None
    assert fs.entry(found[0].ref) is found[0]
    assert fs.unreadable["/dir/sub"].startswith(IN_PART + "1 of its 512-byte") and NO_DOT not in fs.unreadable["/dir/sub"]


def test_a_ufs_file_named_as_the_folder_itself_is_listed():
    """The commit security review of cadf481b: any entry named "." or ".." was passed by, whatever it named."""
    sub, above, ino = _numbers()
    names = (_dirent(sub, b".", 12, 4) + _dirent(above, b"..", 12, 4) + _dirent(ino, b"..", 12) + _dirent(ino, b".", 12)
             + _dirent(ino, b"a\0hidden", DIRBLK - 48))
    fs = UfsFS(io.BytesIO(_with_folder(names)))
    found = {e.name: e.note for e in fs.entries() if e.path.startswith("/dir/sub/")}
    assert list(found) == ["\\x2E\\x2E", "\\x2E", "a\\x00hidden"]
    assert "only a folder itself" in found["\\x2E"] and sum("only a folder itself" in p for p in fs.problems) == 2


def test_ufs_listing_limits(monkeypatch):
    """The same review: every name counts, deleted ones too, a folder is not read past the room left, and a block that
    folders share is read only so many times. A crafted size costs nothing."""
    sub, above, ino = _numbers()
    dots = _dirent(sub, b".", 12, 4) + _dirent(above, b"..", 12, 4)
    names = dots + _dirent(ino, b"live", DIRBLK - 24)
    names += b"".join(_dirent(0, b"g%d" % n, DIRBLK) for n in range(7))
    data = _with_folder(names)
    assert sum(e.deleted for e in UfsFS(io.BytesIO(data)).entries()) == 7
    monkeypatch.setattr(ufs, "MAX_ENTRIES", 9)
    fs = UfsFS(io.BytesIO(data))
    assert len(fs.entries()) == 9 and any("more than 9 entries" in p for p in fs.problems)
    folder = fs.fs.inode(sub)
    found, gone, _ = fs._listing(folder, "/x", 3)
    assert len(found) + len(gone) == 6                          # the two blocks of 512 bytes read last, no more
    fs._blocks.again = 0
    found, gone, said = fs._listing(folder, "/y")               # its block, read before
    assert (found, gone) == ([], []) and "1 of its blocks are other folders' too" in said
    def listed(size: int) -> int:
        folder.__dict__["size"] = size
        found, gone, _ = fs._listing(folder, "/z")
        return len(found) + len(gone)

    fs._longest.clear()
    # only what no folder has read yet, in the 1,024 bytes that it is read by
    assert [listed(n) for n in (20, 512, 700, 1024, 2048, 1024, 2100, 4096)] == [3, 0, 4, 0, 2, 0, 1, 4]
    monkeypatch.undo()
    fs = UfsFS(io.BytesIO(_with_folder(names, 1 << 60)))
    monkeypatch.setattr(ufs, "MAX_FOLDER", 1 << 20)
    with at_most(60_000, ufs, ffs):
        fs.entries()
    assert "only its first 1 MiB are read" in fs.unreadable["/dir/sub"]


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


def test_f2fs_names_lost_with_a_sector_of_their_folder_are_said():
    """Each sector of a folder's block in turn, as zeros: the names in it were missing, and nothing said so (2026-12-29)."""
    data = _image("f2fs-default.img.gz")
    whole = F2fsFS(io.BytesIO(data))
    before = {e.path for e in whole.entries()}
    many = whole.inode(next(e.ref for e in whole.entries() if e.path == "/many"))
    said = []
    for address, _ in list(whole._addresses(many, 3))[:3:2]:                # one with the folder's own ".", and one without
        for at in range(address * BLOCK, (address + 1) * BLOCK, 512):
            hurt = bytearray(data)
            hurt[at:at + 512] = bytes(512)
            fs = F2fsFS(io.BytesIO(bytes(hurt)))
            entries = fs.entries()
            named = [e.note for e in entries if "\\x00" in e.name]             # the sector of the names themselves
            if named:
                assert all("its name has zeros in it" in n for n in named)
                assert any("; its inode has the name 'a-rather-long-file-name-" in n for n in named)
                said.append("names")
            if len(entries) < len(before):
                said.append(fs.unreadable["/many"])
                assert said[-1].startswith(IN_PART) and "names are missing" in said[-1], at
                assert any(p.startswith("/many: ") for p in fs.problems)
    assert any("1 of its blocks hold nothing, or say" in s for s in said)
    assert any("of its places for names are in use and hold none" in s for s in said) and "names" in said, said


def test_f2fs_places_in_use_with_no_name_are_counted_in_a_folder_kept_in_its_inode():
    data = _image("f2fs-default.img.gz")
    whole = F2fsFS(io.BytesIO(data))
    root = whole.inode(next(e.ref for e in whole.entries() if e.path == "/docs/deep"))
    assert root["inline"] & INLINE_DENTRY
    area = whole._inline(root)
    slots = len(area) * 8 // (19 * 8 + 1)
    at = whole.node_address(root["nid"]) * BLOCK + root["raw"].index(area) + len(area) - 19 * slots
    entry = next(n for n in range(slots) if area[len(area) - 8 * slots + 8 * n:][:2] == b"er")
    data[at + 11 * entry:at + 11 * entry + 11] = bytes(11)
    fs = F2fsFS(io.BytesIO(bytes(data)))
    assert {e.path for e in whole.entries()} - {e.path for e in fs.entries()} == {"/docs/deep/er", "/docs/deep/er/file.txt"}
    assert fs.unreadable == {"/docs/deep": IN_PART + "1 of its places for names are in use and hold none, as where they were overwritten: "
                                  "names are missing"}


def _f2fs_with_block(data: bytearray, folder: str, index: int, other: str, from_: int) -> F2fsFS:
    """The volume with block `index` of `folder` taken from `other`'s block `from_`: a changed address in the inode."""
    fs = F2fsFS(io.BytesIO(bytes(data)))
    inodes = {e.path: fs.inode(e.ref) for e in fs.entries()} | {"/": fs.inode(fs.root_entry.ref)}
    (to, _), = list(fs._addresses(inodes[other], from_ + 1))[from_:]
    hurt = bytearray(data)
    struct.pack_into("<I", hurt, fs.node_address(inodes[folder]["nid"]) * BLOCK + inodes[folder]["first"] + 4 * index, to)
    return F2fsFS(io.BytesIO(bytes(hurt)))


@pytest.mark.parametrize("index, other, from_, why", [
    (2, "/many", 4, "by its name's hash it does not belong in this block"),        # another block of the same folder
    (4, "/", 0, "by its name's hash it does not belong in this block"),
    (1, "/", 0, "its inode says that it is in another folder (inode 3)")])         # any hash belongs in a folder's first two
def test_f2fs_names_of_another_folders_block_are_said_to_be_so(index, other, from_, why):
    data = _image("f2fs-default.img.gz")
    whole = F2fsFS(io.BytesIO(data))
    before = {e.path for e in whole.entries()}
    assert not any(e.note for e in whole.entries()) and not whole.unreadable
    fs = _f2fs_with_block(data, "/many", index, other, from_)
    entries = fs.entries()
    lost = before - {e.path for e in entries}
    assert lost and all(p.startswith("/many/") for p in lost)
    said = [e for e in entries if e.note and why in e.note]
    assert len(said) > 1 and all(e.path.startswith("/many/") and "it can be another folder's: " in e.note for e in said)
    assert fs.unreadable["/many"].startswith(IN_PART + "1 of its blocks hold what seems to be another folder's names")
    assert any(p.startswith("/many: 1 of its blocks") for p in fs.problems)
    if other == "/":        # a folder that is in both is listed at its own place, and its files with it
        assert {p for p in before if not p.startswith("/many/")} <= {e.path for e in entries}
        assert next(e for e in entries if e.path == "/docs/deep/er/file.txt").note is None


def test_an_f2fs_file_of_two_names_or_with_no_known_folder_is_not_said_to_be_anothers():
    """Its inode keeps one folder, of the name it was given last; and a flag says where that is not known."""
    data = _image("f2fs-default.img.gz")
    fs = F2fsFS(io.BytesIO(data))
    entry = next(e for e in fs.entries() if e.path == "/a.txt")
    at = fs.node_address(entry.ref) * BLOCK
    for links, advise, said in ((1, 0, True), (2, 0, False), (1, 2, False)):
        hurt = bytearray(data)
        hurt[at + 2] |= advise
        struct.pack_into("<I", hurt, at + 12, links)
        struct.pack_into("<I", hurt, at + 84, 4)                    # the folder it says it is in
        found = next(e for e in F2fsFS(io.BytesIO(bytes(hurt))).entries() if e.path == "/a.txt")
        assert bool(found.note) == said, (links, advise, found.note)


def test_one_f2fs_name_with_a_changed_hash_does_not_speak_for_its_block():
    data = _image("f2fs-default.img.gz")
    fs = F2fsFS(io.BytesIO(data))
    many = fs.inode(next(e.ref for e in fs.entries() if e.path == "/many"))
    at = list(fs._addresses(many, 3))[2][0] * BLOCK
    slot = next(i for i in range(214) if data[at + i // 8] & 1 << i % 8)
    data[at + 30 + 11 * slot] ^= 1
    hurt = F2fsFS(io.BytesIO(bytes(data)))
    assert len([e for e in hurt.entries() if e.note]) == 1 and not hurt.unreadable


def test_an_f2fs_volume_is_listed_as_far_as_the_limit_of_nodes_goes(monkeypatch):
    """(The commit security review.) Wherever the limit is met, what was listed before it stays, and it is said."""
    from cdexp import f2fs

    data = _image("f2fs-default.img.gz")
    fs = F2fsFS(io.BytesIO(data))
    before, need = {e.path for e in fs.entries()}, fs._nodes_read
    for limit in range(1, need):
        monkeypatch.setattr(f2fs, "MAX_NODES", limit)
        fs = F2fsFS(io.BytesIO(data))
        assert {e.path for e in fs.entries()} <= before
        assert any(f"more than {limit} node blocks read" in p for p in fs.problems)


@pytest.mark.parametrize("level, at", [(0, [(1, 0), (1, 0), (2, 0), (2, 0), (2, 1), (2, 1), (4, 0)]), (1, [(2, 0), (2, 0), (2, 1)])])
def test_the_place_of_an_f2fs_name(level, at):
    from cdexp.f2fs import hash_place

    assert [hash_place(i, level) for i in range(len(at))] == at
    assert hash_place(1 << 40, 255)[0] == 1 << 30                   # no level has more, whatever the inode says


def test_an_erofs_folder_whose_inode_was_overwritten_is_said():
    from cdexp.erofs import ErofsFS

    data = _image("erofs-plain.img.gz")
    whole = ErofsFS(io.BytesIO(data))
    before = _paths(whole)
    many = next(e for e in whole.entries() if e.path == "/many")
    at = whole.inode(many.ref)["at"]
    data[at:at + 32] = bytes(32)
    fs = ErofsFS(io.BytesIO(data))
    lost = before - _paths(fs)
    assert lost and all(p.startswith("/many/") for p in lost)
    assert fs.unreadable == {"/many": EMPTY_INODE} and f"/many: {EMPTY_INODE}" in list(fs.problems)
    assert next(e.note for e in fs.entries() if e.path == "/many") == EMPTY_INODE


def _paths(fs) -> set:
    return {e.path for e in fs.entries()}


@pytest.mark.parametrize("name, at, damage", [("jffs2.img.xz", 0, bytes(12)), ("jffs2-be.img.xz", 0, b"\xff\0" * 6),
                                              ("jffs2-deleted.img.xz", 0, b"\xf7")])
def test_a_jffs2_volume_is_read_after_a_damaged_start(name, at, damage):
    """The first node overwritten, or one changed bit where the flash is erased, had the whole volume refused."""
    data = bytearray(lzma.decompress((FIXTURES / name).read_bytes()))
    before = _paths(disk.detect_filesystem(io.BytesIO(data))[1])
    assert data[at:at + len(damage)] != damage
    data[at:at + len(damage)] = damage
    kind, fs = disk.detect_filesystem(io.BytesIO(data))
    left = {p.rsplit("/", 1)[-1] for p in _paths(fs)}           # below "/(inode N)" where the root's names were
    assert kind == "jffs2" and left >= {p.rsplit("/", 1)[-1] for p in before if p.count("/") > 1}
    assert any("no JFFS2 node at the start" in p for p in fs.problems)


def test_a_node_of_the_other_byte_order_does_not_hide_a_flash_image():
    """The commit security review of ca52dc29: the first sound header, of either order, gave the order of all."""
    little = lzma.decompress((FIXTURES / "jffs2.img.xz").read_bytes())
    big = lzma.decompress((FIXTURES / "jffs2-be.img.xz").read_bytes())
    at = jffs2.sound_nodes(big, ">")[0]
    one = big[at:at + struct.unpack_from(">I", big, at + 4)[0]]
    data = bytes(64) + one.ljust(4096, b"\xff") + little
    fh = io.BytesIO(data)
    order, where = jffs2.after_damage(fh)
    assert order == "<" and where >= 4096
    kind, fs = disk.detect_filesystem(fh)
    assert kind == "jffs2" and _paths(fs) >= _paths(disk.detect_filesystem(io.BytesIO(little))[1])
    assert any("1 names and inodes of the other byte order" in p for p in fs.problems)
    far = bytes(64) + one.ljust(jffs2.FIND_IN * 2 - 64, b"\xff") + little       # alone in the first piece read
    assert jffs2.after_damage(io.BytesIO(far))[0] == ">"
    kind, fs = disk.detect_filesystem(io.BytesIO(far))
    assert fs.order == "<" and any("1 names and inodes of the other byte order" in p for p in fs.problems)
    header = little[:12]                                        # a header alone is no flash image
    assert jffs2.after_damage(io.BytesIO(bytes(64) + header + bytes(4096))) is None


def test_costly_nodes_do_not_end_the_search_for_whole_ones(monkeypatch):
    """The reviews of 4f489172 and 38107aa9: nodes that said they were large used up what was put through a CRC."""
    little = lzma.decompress((FIXTURES / "jffs2.img.xz").read_bytes())
    head = struct.pack("<HHI", jffs2.MAGIC, jffs2.INODE, 200_000)
    large = (head + struct.pack("<I", jffs2.crc(head))).ljust(64, b"\0") * 5000
    assert jffs2.after_damage(io.BytesIO(bytes(64) + large.ljust(400_000, b"\0") + little))[0] == "<"
    body = head + struct.pack("<I", jffs2.crc(head)) + bytes(36) + struct.pack("<I", 190_000) + bytes(8)
    body = (body + bytes(4) + struct.pack("<I", jffs2.crc(body))).ljust(80, b"\0")      # sound but for its data
    crafted = (bytes(64) + body * 4000).ljust(400_000, b"\0") + little
    with at_most(500_000, jffs2):
        assert jffs2.sound_nodes(crafted, "<")[1] == 4000 + jffs2.sound_nodes(little, "<")[1]
    kind, fs = disk.detect_filesystem(io.BytesIO(crafted))
    assert kind == "jffs2" and _paths(fs)


def test_nodes_that_the_reader_does_not_take_do_not_choose_the_order():
    """The review of 62c420ef: heads whose CRCs hold, of nodes that are not whole, outvoted the real ones."""
    big = lzma.decompress((FIXTURES / "jffs2-be.img.xz").read_bytes())
    head = struct.pack("<HHI", jffs2.MAGIC, jffs2.INODE, 200_000)
    body = head + struct.pack("<I", jffs2.crc(head)) + bytes(36) + struct.pack("<I", 190_000) + bytes(8)
    body = (body + bytes(4) + struct.pack("<I", jffs2.crc(body))).ljust(80, b"\0")
    crafted = (bytes(64) + body * 4000).ljust(400_000, b"\0") + big
    assert jffs2.after_damage(io.BytesIO(crafted))[0] == "<"
    kind, fs = disk.detect_filesystem(io.BytesIO(crafted))
    assert kind == "jffs2" and fs.order == ">" and _paths(fs) >= _paths(jffs2.JFFS2(io.BytesIO(big)))


def test_a_nand_dump_after_a_damaged_start_is_read_in_the_order_most_nodes_have():
    """The review of 38107aa9: taking the out-of-band bytes out chose the order again, by the first header."""
    big = lzma.decompress((FIXTURES / "jffs2-be.img.xz").read_bytes())
    head = struct.pack("<HHI", jffs2.MAGIC, 0x2003, 12)              # a cleanmarker
    planted = (bytes(16) + head + struct.pack("<I", jffs2.crc(head))).ljust(2048, b"\xff") + big
    dump = b"".join(planted[at:at + 2048].ljust(2048, b"\xff") + b"\xff" * 64 for at in range(0, len(planted), 2048))
    fs = jffs2.JFFS2(io.BytesIO(dump), ">")
    assert fs.nand == (2048, 64) and fs.order == ">"
    kind, fs = disk.detect_filesystem(io.BytesIO(dump))
    assert kind == "jffs2" and fs.order == ">" and _paths(fs) >= _paths(jffs2.JFFS2(io.BytesIO(big)))


def test_a_volume_told_by_what_follows_its_damaged_start_is_less_sure(tmp_path):
    from cdexp.archive.start import _volume_under
    from cdexp.blob import LocalDisk

    image = tmp_path / "flash.img"
    image.write_bytes(bytes(4096) + lzma.decompress((FIXTURES / "jffs2.img.xz").read_bytes()))
    vol, = disk.volumes(LocalDisk(str(image)))
    assert vol.fs_type == "jffs2" and "no JFFS2 node at the start" in vol.trouble and disk.less_sure(vol.fh)
    vol.description = "whole disk"                              # without the note that a listing puts after it
    assert disk._whole_disk_use([vol]) is None
    under = _volume_under(vol.fh, vol.fh, True)
    assert under.sure is False and "damaged start" in under.what


def test_a_flash_image_in_something_else_is_not_the_volume(monkeypatch):
    flash = lzma.decompress((FIXTURES / "jffs2.img.xz").read_bytes())
    assert disk.detect_filesystem(io.BytesIO(bytes(4096) + flash))[0] == "jffs2"
    swap = bytearray(bytes(8192) + flash)
    swap[4086:4096] = b"SWAPSPACE2"
    assert disk.detect_filesystem(io.BytesIO(swap))[0] is None                   # known to be something else
    assert disk.detect_filesystem(io.BytesIO(bytes(jffs2.FIND_IN + 8192) + flash))[0] is None   # too far on, and not erased
    monkeypatch.setattr(jffs2, "MAX_IMAGE", len(flash))
    assert disk.detect_filesystem(io.BytesIO(bytes(4096) + flash))[0] is None    # larger than what is read of one


def _catalog(data: bytes) -> tuple[int, int]:
    """(where the catalog starts, its node size) of an HFS+ volume whose catalog is in one piece."""
    block, = struct.unpack_from(">I", data, 1024 + 0x28)
    start, = struct.unpack_from(">I", data, 1024 + 0x110 + 16)
    return start * block, struct.unpack_from(">H", data, start * block + 32)[0]


@pytest.mark.parametrize("how", ["a record", "the places", "a node"])
def test_damage_in_an_hfs_catalog_is_said(how):
    """libfshfs passes by the records it cannot read, and nothing said that names were missing."""
    pytest.importorskip("pyfshfs")
    from cdexp.apple import HfsFS

    data = _image("hfs-finder.img.gz")
    whole = HfsFS(io.BytesIO(data))
    before = _paths(whole)
    assert before and not whole.unreadable and not whole.problems
    at, node = _catalog(data)
    leaf = at + node * struct.unpack_from(">I", data, at + 14 + 10)[0]
    follow = at + node * struct.unpack_from(">I", data, leaf)[0]
    assert follow > at
    if how == "a record":
        data[follow + 512:follow + 1024] = bytes(512)
    elif how == "the places":
        data[follow + node - 6:follow + node - 2] = bytes(4)
    else:
        data[follow:follow + node] = bytes(node)
    fs = HfsFS(io.BytesIO(data))
    assert _paths(fs) < before
    assert "/" in fs.unreadable and (how != "a record" or fs.unreadable["/"].startswith(IN_PART + "2 records of"))
    assert any("names can be missing from any folder" in p for p in fs.problems)


@pytest.mark.parametrize("name, path, kind", [("ext4-inline.img.gz", "/bytes-1", "file"), ("ext4-inline.img.gz", "/several", "dir"),
                                              ("xattrs-ext2.img.xz", "/etc/acl.txt", "file")])      # (inodes of 128 bytes)
def test_an_ext_entry_whose_inode_was_overwritten_is_not_an_empty_one(tmp_path, monkeypatch, capsys, name, path, kind):
    """A bad sector copied as zeros left the file listed as something other than a file, of 0 bytes and with no word, and
    a copy or hash of it was that of an empty file (2026-12-28)."""
    data, image = _ext(tmp_path, monkeypatch, name)
    volume = disk.volumes(cli.open_any(str(image)))[0]
    node = volume.fs.get(path)
    raw, parent = node.inode.dumps(), path.rpartition("/")[0] or "/"
    others, size = len(list(volume.fs.get(parent).iterdir())) - 2, volume.fs.sb.s_inode_size
    at = data.find(raw[:size])
    assert data.count(raw[:size]) == 1 and node.cdexp_lost() == ""
    assert size > 128 or any(raw[size:])        # past its own bytes dissect gives the next inode's
    raw = raw[:size]
    data[at:at + len(raw)] = bytes(len(raw))
    image.write_bytes(data)
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    try:
        row, = session.index.lookup_all(path)
        assert (row["kind"], row["size"], row["mtime"], row["attributes"]) == (kind, 0, None, None)
        assert json.loads(row["ntfs"])["recovery_note"] == EMPTY_INODE
        assert f"{path}: {EMPTY_INODE}" in json.loads(session.index.meta()["problems"])
        assert (path in session.index.unreadable()) is (kind == "dir")      # what was in it is not listed
        assert linuxusers.ext_owner(session.volume, session.disk, session.index, row) is None     # not root's
        assert len(session.index.db.execute("SELECT * FROM entries WHERE parent_path = ?", (parent,)).fetchall()) == others
        if kind == "file":
            with pytest.raises(files.ContentsUnavailable, match="its inode holds nothing"):
                files.open_entry(session.volume, row)
    finally:
        session.close()
    capsys.readouterr()
    if kind == "file":
        with pytest.raises(SystemExit):
            cli.main(["cat", str(image), path])
        assert EMPTY_INODE in _ending(capsys)
        with pytest.raises(SystemExit):
            cli.main(["cp", str(image), path, "-o", str(tmp_path / "out")])
        assert EMPTY_INODE in _ending(capsys)
        assert not [p for p in (tmp_path / "out").rglob("*") if p.name == path.rpartition("/")[2]]


@pytest.mark.parametrize("path, kind", [("/a.txt", "file"), ("/many", "dir")])
def test_an_f2fs_entry_whose_inode_was_overwritten_is_not_an_empty_one(tmp_path, monkeypatch, capsys, path, kind):
    """The first sector of an inode, with its size and mode, copied as zeros: the file was one of 0 bytes, of an unknown
    type, and nothing was said of it (2026-12-29)."""
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    data = _image("f2fs-default.img.gz")
    whole = F2fsFS(io.BytesIO(bytes(data)))
    entry = next(e for e in whole.entries() if e.path == path)
    at = whole.node_address(entry.ref) * BLOCK
    data[at:at + 512] = bytes(512)
    image = tmp_path / "v.img"
    image.write_bytes(data)
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    try:
        row, = session.index.lookup_all(path)
        assert (row["kind"], row["size"], row["mtime"]) == (kind, 0, None)
        assert json.loads(row["ntfs"])["recovery_note"] == EMPTY_INODE      # (nor that it can be another folder's)
        assert f"{path}: {EMPTY_INODE}" in json.loads(session.index.meta()["problems"])
        assert (path in session.index.unreadable()) is (kind == "dir")
        sound = {e.path for e in whole.entries() if not e.path.startswith("/many/")}
        assert sound <= {r["path"] for r in session.index.db.execute("SELECT path FROM entries")}
        if kind == "file":
            with pytest.raises(files.ContentsUnavailable, match="its inode holds nothing"):
                files.open_entry(session.volume, row)
    finally:
        session.close()
    capsys.readouterr()
    cli.main(["stat", str(image), path])
    said = capsys.readouterr().out
    assert EMPTY_INODE in said and "uid 0" not in said and "1970" not in said


def test_an_ext_group_whose_descriptor_holds_nothing_gives_no_file_another_files_bytes(tmp_path, monkeypatch):
    """Its inodes were read from the volume's first bytes, the superblock among them, and /f700.txt had 31 other ones."""
    data, image = _ext(tmp_path, monkeypatch, "ext4-metabg.img.gz")
    at = 262146 * 512                       # of a later meta group: opening the volume does not need it
    assert any(data[at:at + 512])
    data[at:at + 512] = bytes(512)
    first, groups = at // (8192 * 1024), 1024 // 64         # its copies are in the meta group's second and last group
    for group in (first + 1, first + groups - 1):
        for block in (1, 2):                                # (after a superblock's copy, where the group has one)
            copy = (group * 8192 + block) * 1024
            if copy < len(data) and data[copy + 56:copy + 58] != b"\x53\xef":
                data[copy:copy + 512] = bytes(512)
    image.write_bytes(data)
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    try:
        row, sound = (session.index.lookup_all(p)[0] for p in ("/f700.txt", "/f1.txt"))
        assert (row["kind"], row["size"]) == ("file", 0) and NO_INODE_TABLE in row["ntfs"]
        assert sound["size"] == 7 and "recovery_note" not in sound["ntfs"]
        owners = [linuxusers.ext_owner(session.volume, session.disk, session.index, r) for r in (row, sound)]
        assert owners[0] is None and owners[1]["file_type"] == "file"
        with pytest.raises(files.ContentsUnavailable, match="record of where its inode lies"):
            files.open_entry(session.volume, row)
    finally:
        session.close()


@pytest.mark.parametrize("fs_type", ["ext", "ufs", "qnx", "erofs", "jffs2", "refs"])
def test_a_note_that_quotes_such_words_does_not_have_the_file_refused(fs_type):
    """Notes can quote names from the evidence (the commit security review of 93c19d9d)."""
    row = {"ntfs": json.dumps({"recovery_note": f"a; {EMPTY_INODE}; {NO_INODE_TABLE}"}), "attributes": 0o100644, "deleted": 0, "size": 0}
    assert files._lost_inode(fs_type, row) == ""
    row["attributes"] = 0
    assert files._lost_inode(fs_type, row) == (EMPTY_INODE if fs_type in ("ufs", "qnx", "erofs") else "")
    assert files._lost_inode(fs_type, {**row, "deleted": 1}) == files._lost_inode(fs_type, {**row, "size": 7}) == ""


def test_a_ufs_file_whose_inode_was_overwritten_is_refused(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    data = _image("ufs2.img.gz")
    at = data.find(UfsFS(io.BytesIO(data)).fs.get("/dir/sub/deep.txt").inode.dumps())
    data[at:at + 2] = bytes(2)              # its mode alone: the contents are there, and are given
    (tmp_path / "mode.img").write_bytes(data)
    cli.main(["index", str(tmp_path / "mode.img")])
    assert NO_MODE in _ending(capsys)
    out = tmp_path / "out"
    cli.main(["cp", str(tmp_path / "mode.img"), "/dir/sub/deep.txt", "-o", str(out)])
    assert next(p for p in out.rglob("deep.txt")).read_bytes()
    capsys.readouterr()
    data[at:at + 256] = bytes(256)
    (tmp_path / "disk.img").write_bytes(data)
    with pytest.raises(SystemExit):
        cli.main(["cat", str(tmp_path / "disk.img"), "/dir/sub/deep.txt"])
    assert EMPTY_INODE in _ending(capsys)


def _ext(tmp_path, monkeypatch, name):
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    image = tmp_path / "disk.img"
    data = _image(name) if name.endswith(".gz") else bytearray(lzma.decompress((FIXTURES / name).read_bytes()))
    image.write_bytes(data)
    return data, image


def _ending(capsys) -> str:
    return "".join(capsys.readouterr())
