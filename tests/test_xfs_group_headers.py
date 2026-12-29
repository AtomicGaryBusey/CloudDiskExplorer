"""XFS volumes that lost the sectors at the start of an allocation group. Each hid every file of its group: with the root
folder's group every file of the volume, and with the first group the volume did not open (2026-12-29)."""

import io
import struct
from pathlib import Path

import pytest

import fixturecopy
from cdexp import bootcopy, cli, disk, unread, xfsdeleted
from cdexp.archive.tail import _signature
from cdexp.cli import open_any

FIXTURES = Path(__file__).parent / "fixtures"
SECTOR, GROUP = 512, 20480 * 4096
LOST = "the inode header (AGI) of its first allocation group: the sector at byte 1024 "


@pytest.fixture(scope="module")
def whole(tmp_path_factory):
    path = tmp_path_factory.mktemp("xfs") / "whole.img"
    fixturecopy.unpack(FIXTURES / "kernel-xfs-v5.img.xz", path)
    return path.read_bytes()


def _names(fs):
    return sorted(entry.filename for entry in fs.root.iterdir())


def _root_at(raw):
    """Where the inode of the root folder lies: its number counts inodes from the volume's start (one allocation group)."""
    number, = struct.unpack_from(">Q", raw, 56)
    return number * struct.unpack_from(">H", raw, 104)[0]


def test_files_are_read_whichever_group_lost_its_headers(tmp_path):
    path = tmp_path / "v.img"
    fixturecopy.unpack(FIXTURES / "xfs-deleted.img.xz", path)
    with open_any(str(path)) as opened:
        before = [(p, inode.inum, inode.size) for p, inode in _walk(disk.volumes(opened)[0].fs)]
    with open(path, "r+b") as fh:
        for group in range(1, 4):
            for sector in (0, 2):                                # the superblock's copy and the inode header
                fh.seek(group * GROUP + sector * SECTOR)
                assert fh.read(4) in (b"XFSB", b"XAGI")
                fh.seek(-4, 1)
                fh.write(bytes(SECTOR))
    with open_any(str(path)) as opened:
        volume = disk.volumes(opened)[0]
        after = [(p, inode.inum, inode.size) for p, inode in _walk(volume.fs)]
        assert after == before and len(before) > 100
        assert len({number >> 18 for _, number, _ in before} - {0}) > 1      # 15 bits of block and 3 of inode: files of several groups
        notes = []
        list(xfsdeleted.scan(volume.fs, xfsdeleted.Geometry(volume.fs.sb), notes))
        assert sum("no inode header (AGI) at the start of allocation group" in note for note in notes) == 3
        assert volume.trouble is None


def _walk(fs):
    stack = [("", fs.root)]
    while stack:
        path, node = stack.pop()
        for entry in node.iterdir():
            if entry.filename not in (".", ".."):
                name = f"{path}/{entry.filename}"
                yield name, entry
                if entry.filetype == 0o040000:
                    stack.append((name, entry))


@pytest.mark.parametrize("fill, why", [(b"\0", "is all zeros"), (b"\xa5", "is damaged, or something else")])
def test_a_volume_that_lost_its_first_inode_header_opens_and_says_so(whole, tmp_path, fill, why):
    path = tmp_path / "v.img"
    raw = bytearray(whole)
    raw[1024:1536] = fill * SECTOR
    path.write_bytes(raw)
    with open_any(str(path)) as opened:
        volume, = disk.volumes(opened)
        assert volume.fs_type == "xfs" and f"opened without {LOST}{why}. " in volume.trouble and LOST in volume.description
        assert "something else are here too" not in volume.trouble
        assert _names(volume.fs) == _names(disk.detect_filesystem(io.BytesIO(whole))[1])


def test_one_whose_sector_cannot_be_read_opens_too(whole):
    fs_type, fs = disk.detect_filesystem(_Failing(whole, 1024, OSError(5, "Input/output error")))
    assert fs_type == "xfs" and fs.cdexp_not_opened[0].startswith(f"{LOST}cannot be read. ")


class _Failing(io.BytesIO):
    """A disk with one sector that gives an error."""

    def __init__(self, raw, at, error):
        super().__init__(raw)
        self.at, self.error = at, error

    def _meets(self, at, size):
        return at < self.at + SECTOR and self.at < at + size

    def read(self, size=-1):
        at = self.tell()
        size = len(self.getbuffer()) - at if size is None or size < 0 else size
        if self._meets(at, size):
            raise self.error
        return super().read(size)


def test_a_source_that_does_not_answer_is_not_damage(whole):
    raw = bytearray(whole)
    raw[1024:1536] = bytes(SECTOR)
    with pytest.raises(Exception) as said:
        disk.detect_filesystem(_Failing(bytes(raw), _root_at(raw), TimeoutError("no answer")))
    assert unread.unanswered(said.value) is not None


def test_what_else_is_there_goes_first(whole, tmp_path):
    """An XFS superblock can be left from an earlier use of the disk: HFS+ writes nothing to its first 1,024 bytes."""
    fixturecopy.unpack(next(FIXTURES.glob("hfs*.img.*z")), tmp_path / "hfs.img")
    raw = bytearray((tmp_path / "hfs.img").read_bytes())
    at = _root_at(whole)
    raw[:SECTOR], raw[at:at + 512] = whole[:SECTOR], whole[at:at + 512]
    assert disk.detect_filesystem(io.BytesIO(raw))[0] == "hfs"


def test_the_marks_of_something_else_are_said(whole):
    raw = bytearray(whole)
    raw[1024:1536] = bytes(SECTOR)
    raw[4086:4096] = b"SWAPSPACE2"
    raw[1024:1036] = struct.pack("<III", 1, 1000, 0)             # version 1, its last page: a swap header
    fs_type, fs = disk.detect_filesystem(io.BytesIO(raw))
    assert fs_type == "xfs" and fs.cdexp_not_opened[0].endswith(". The marks of something else are here too")


def test_one_that_lost_its_root_folder_too_does_not_open_and_says_why(whole):
    for change, why in ((bytes(2), "invalid inode magic"), (b"IN\x81\xa4", "its root folder's inode is not a folder's")):
        raw = bytearray(whole)
        raw[1024:1536] = bytes(SECTOR)
        at = _root_at(raw)
        raw[at:at + len(change)] = change
        fh = io.BytesIO(raw)
        held = disk.hard(fh)
        assert disk.detect_filesystem(held) == (None, None)
        assert held.cdexp_note.startswith("an XFS superblock is at its start, but no volume opens by it: ") and why in held.cdexp_note
        assert _signature(held)


@pytest.fixture(scope="module")
def groups(tmp_path_factory):
    path = tmp_path_factory.mktemp("xfs-groups") / "v.img"
    fixturecopy.unpack(FIXTURES / "xattrs-xfs5.img.xz", path)
    return path


@pytest.fixture
def changed(groups):
    """Writes to the volume, and puts back what was there."""
    before = []

    def write(at, data):
        with open(groups, "r+b") as fh:
            fh.seek(at)
            before.append((at, fh.read(len(data))))
            fh.seek(at)
            fh.write(data)
        return groups
    yield write
    for at, data in reversed(before):
        with open(groups, "r+b") as fh:
            fh.seek(at)
            fh.write(data)


@pytest.mark.parametrize("lost", [1, 8])
def test_a_volume_that_lost_its_superblock_opens_by_the_copy_in_the_next_group(groups, changed, lost):
    """8 sectors are the one of a disk with sectors of 4,096 bytes: the headers that say how long a group is go with it."""
    with open_any(str(groups)) as opened:
        whole = [(p, inode.inum, inode.size) for p, inode in _walk(disk.volumes(opened)[0].fs)]
    changed(0, bytes(lost * SECTOR))
    with open_any(str(groups)) as opened:
        volume, = disk.volumes(opened)
        assert volume.fs_type == "xfs" and [(p, inode.inum, inode.size) for p, inode in _walk(volume.fs)] == whole
        assert f"superblock of an XFS volume, at byte 0, is all zeros: opened by the copy of it at byte {GROUP}. " in volume.trouble
        assert ("opened without the inode header (AGI) of its first allocation group" in volume.trouble) == (lost == 8)
        assert disk.less_sure(volume.fh) and not volume.missing_bytes


def test_the_commands_read_the_copy_too(changed, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = str(changed(0, bytes(SECTOR)))
    cli.main(["volinfo", path])
    assert "62aa4450-c76c-48ea-a2e9-67586b1c6b85" in capsys.readouterr().out
    cli.main(["check-volume", path])
    said = capsys.readouterr().out
    assert "allocation group 0's superblock at byte 0 of the volume" in said and "1 finding(s)" in said


def test_a_copy_with_a_wrong_checksum_comes_last(groups, changed):
    changed(0, bytes(SECTOR))
    changed(GROUP + 56, bytes(8))                   # the root folder's inode number in the second group's
    with open(groups, "rb") as fh:
        size = groups.stat().st_size
        assert [at for at, _, own in bootcopy.xfs(fh, size)] == [2 * GROUP, GROUP]
    changed(2 * GROUP + 56, bytes(8))
    with open_any(str(groups)) as opened:
        volume, = disk.volumes(opened)
        assert volume.fs is None and f"A copy of it is at byte {GROUP}, but no volume opens by it: " in volume.description


@pytest.mark.parametrize("at, value", [(4, 512), (84, 20481), (88, 1), (8, 0)])
def test_a_copy_that_does_not_place_itself_is_not_one(groups, changed, at, value):
    """The size of a block, the length of a group, how many there are, and the blocks of the volume."""
    changed(0, bytes(SECTOR))
    for group in (1, 2):
        changed(group * GROUP + at, struct.pack(">Q" if at == 8 else ">I", value))
    with open(groups, "rb") as fh:
        assert not list(bootcopy.xfs(fh, groups.stat().st_size))


def test_a_copy_past_the_last_group_that_it_gives_is_not_one(groups, changed):
    """Left from a longer volume: this one says that the volume has two groups, and lies where a third would begin."""
    changed(0, bytes(SECTOR))
    changed(GROUP, bytes(SECTOR))
    changed(2 * GROUP + 8, struct.pack(">Q", 2 * 20480))
    changed(2 * GROUP + 88, struct.pack(">I", 2))
    with open(groups, "rb") as fh:
        assert not list(bootcopy.xfs(fh, groups.stat().st_size))


def test_few_places_are_looked_at_where_nothing_is_recognised():
    class Watched(io.BytesIO):
        reads = 0

        def read(self, size=-1):
            Watched.reads += 1
            return super().read(size)

    size = 1 << 26
    assert not list(bootcopy.xfs(Watched(bytes(size)), size)) and Watched.reads <= 16
