"""ext2, ext3 and ext4 volumes that lost their superblock or their first group descriptors, read by the copies in other block groups
(2026-12-29: such a volume did not open, or listed nothing)."""

import io
import json
import lzma
import struct
from pathlib import Path

import pytest

import fixturecopy
from cdexp import bootcopy, disk, extdeleted, index, notreplayed, replayed, volmeta
from cdexp.cli import open_any
from cdexp.refs.minstore import crc32c

FIXTURES = Path(__file__).parent / "fixtures"
#          fixture, bytes of a block, where the first two copies of the superblock are
VOLUMES = {"prealloc-ext4": (4096, [32768 * 4096]), "ext4-metabg": (1024, [8193 * 1024, 24577 * 1024]),
           "ext4-bigalloc-groups": (1024, [16384 * 1024])}


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    folder = tmp_path_factory.mktemp("ext")
    for name in VOLUMES:
        fixturecopy.unpack(FIXTURES / f"{name}.img.gz", folder / f"{name}.img")
    return folder


@pytest.fixture
def changed(images):
    """Writes to a volume, and puts back what was there."""
    before = []

    def write(name, at, data):
        with open(images / f"{name}.img", "r+b") as fh:
            fh.seek(at)
            before.append((name, at, fh.read(len(data))))
            fh.seek(at)
            fh.write(data)
        return images / f"{name}.img"
    yield write
    for name, at, data in reversed(before):
        with open(images / f"{name}.img", "r+b") as fh:
            fh.seek(at)
            fh.write(data)


def _listed(path):
    """{path: (inode, size)} of all that is on the volume, and the volume's trouble."""
    out = {}
    with open_any(str(path)) as opened:
        volume, = disk.volumes(opened)
        stack = [("", volume.fs.root)] if volume.fs is not None else []
        while stack:
            above, folder = stack.pop()
            for entry in folder.iterdir():
                if entry.filename not in (".", ".."):
                    name = f"{above}/{entry.filename}"
                    out[name] = entry.inum, entry.size
                    if entry.filetype == 0o040000:
                        stack.append((name, entry))
        return out, volume.trouble or volume.description


@pytest.mark.parametrize("name", VOLUMES)
def test_a_volume_that_lost_its_superblock_opens_by_a_copy(images, changed, name):
    whole, _ = _listed(images / f"{name}.img")
    changed(name, 1024, bytes(1024))
    after, said = _listed(images / f"{name}.img")
    assert after == whole and len(whole) > 3
    assert f"the superblock of an ext2, ext3 or ext4 volume, at byte 1024, is all zeros: opened by the copy of it at byte {VOLUMES[name][1][0]}. " \
        in said


@pytest.mark.parametrize("fill", [b"\0", b"\xa5"])
@pytest.mark.parametrize("name", VOLUMES)
def test_lost_group_descriptors_are_read_from_their_copies(images, changed, tmp_path, name, fill):
    block = VOLUMES[name][0]
    path = images / f"{name}.img"
    whole, _ = _listed(path)
    before = _groups(path)
    changed(name, max(2048, block), fill * block)
    assert _listed(path)[0] == whole
    assert _groups(path) == before
    with open_any(str(path)) as opened:
        volume, = disk.volumes(opened)
        assert all(not getattr(volume.fs._read_group_desc(g), "bg_flags", 0) for g in range(3))   # those of the copy are old
        built = index.build_index(volume, opened, tmp_path / "i.db", log=lambda *_: None)
        said = [p for p in json.loads(built.meta()["problems"]) if "of the group's descriptor, as the first is lost" in p]
        built.db.close()
    assert len(said) == 1 and said[0].startswith("where the inodes of ")


def _groups(path):
    with open_any(str(path)) as opened:
        volume, = disk.volumes(opened)
        return [(g["block_bitmap"], g["inode_bitmap"], g["inode_table"]) for g in extdeleted.Layout(volume.fs, []).groups]


def test_the_copies_of_a_metadata_groups_descriptors(images, changed):
    """With meta_bg they are in the metadata group's second and last block group, not after the superblock's copies."""
    path = images / "ext4-metabg.img"
    with open_any(str(path)) as opened:
        fs = disk.volumes(opened)[0].fs
        per = 1024 // fs._group_desc_size
        group = fs.sb.s_first_meta_bg * per + 3
        assert group < fs.groups_count
        whole = fs._read_group_desc(group).bg_inode_table_lo
        from cdexp.extfix import group_desc_copies, group_desc_offset
        own, copies = group_desc_offset(fs, group), list(group_desc_copies(fs, group))
    for lost in ([], copies[:1]):
        for at in [own, *lost]:
            changed("ext4-metabg", at, bytes(64))
        with open_any(str(path)) as opened:
            assert disk.volumes(opened)[0].fs._read_group_desc(group).bg_inode_table_lo == whole


def test_the_state_in_a_copy_is_not_given_as_the_volumes(changed):
    """Linux does not keep it current there: this one says that the volume was never mounted, and is clean."""
    path = changed("prealloc-ext4", 1024, bytes(1024))
    with open_any(str(path)) as opened:
        said = volmeta.read(disk.volumes(opened)[0], opened)
    fields = said["fields"]
    assert any(note.startswith("read from a copy of the superblock, ") for note in said["notes"])
    assert fields["uuid"] == "ae7b1a18-8aa2-4777-84fb-3bd76ebe5ec8" and fields["created"]
    for name in ("state", "clean_unmount", "last_mount", "last_write", "mount_count", "free_blocks", "free_bytes", "last_mounted_on"):
        assert fields[name] is None, name
    assert "lifetime_kib_written" not in fields


def test_whether_the_journal_is_in_place_is_asked_of_the_journal(changed):
    """A copy does not have the mark that the journal needs recovery."""
    path = changed("prealloc-ext4", 1024, bytes(1024))
    with open_any(str(path)) as opened:
        volume, = disk.volumes(opened)
        assert notreplayed.read(volume).state == "clean"
        with pytest.raises(replayed.NoReplay) as why:
            replayed._ext(volume)
        assert why.value.nothing
        runs = volume.fs.get_inode(volume.fs.sb.s_journal_inum).dataruns()
        at = runs[0][0] * 4096
    with open(path, "rb") as fh:
        fh.seek(at)
        head = bytearray(fh.read(1024))
    head[28:32], head[252:256] = struct.pack(">I", 1), bytes(4)         # s_start: its log begins at block 1; its own checksum
    head[252:256] = struct.pack(">I", crc32c(bytes(head)) ^ 0xFFFFFFFF)
    changed("prealloc-ext4", at, bytes(head))
    with open_any(str(path)) as opened:
        volume, = disk.volumes(opened)
        assert notreplayed.read(volume).state == "pending"
        with pytest.raises(replayed.NoReplay, match="no whole transaction") as why:
            replayed._ext(volume)
        assert why.value.nothing and replayed.offered(volume) == (None, None)


def test_no_view_is_made_from_a_copy_where_the_journal_holds_something(tmp_path):
    path = tmp_path / "v.img"
    path.write_bytes(lzma.decompress((FIXTURES / "kernel-ext4-cut.img.xz").read_bytes()))
    with open_any(str(path)) as opened:
        volume, = disk.volumes(opened)
        assert replayed._ext(volume)[1].differs
        volume.fs.cdexp_by_copy = True                  # (it has one block group, so no copy of its own)
        with pytest.raises(replayed.NoReplay, match="the volume's superblock is lost") as why:
            replayed._ext(volume)
        assert not why.value.nothing and "superblock is lost" in replayed.offered(volume)[1]


def test_a_copy_with_a_wrong_checksum_comes_last_and_one_that_does_not_place_itself_is_none(images, changed):
    name, (first, second) = "ext4-metabg", VOLUMES["ext4-metabg"][1]
    path = images / f"{name}.img"

    def places():
        with open(path, "rb") as fh:
            return [at for at, _, own in bootcopy.ext(fh, path.stat().st_size) if own == 1024]
    assert places() == [first, second]
    changed(name, first + 120, b"other")                            # its label
    assert places() == [second, first]
    for at, value in ((90, struct.pack("<H", 0)), (20, struct.pack("<I", 0)), (24, struct.pack("<I", 2)), (32, struct.pack("<I", 8191))):
        changed(name, first + at, value)
        assert places() == [second], at
        changed(name, first + at, {90: b"\1\0", 20: b"\1\0\0\0", 24: bytes(4), 32: struct.pack("<I", 8192)}[at])
    assert places() == [second, first]


def test_one_whose_root_folder_is_lost_too_does_not_open(images, changed):
    path = images / "prealloc-ext4.img"
    with open_any(str(path)) as opened:
        fs = disk.volumes(opened)[0].fs
        root = fs._read_group_desc(0).bg_inode_table_lo * 4096 + fs.sb.s_inode_size
    changed("prealloc-ext4", 1024, bytes(1024))
    changed("prealloc-ext4", root, bytes(256))
    listed, said = _listed(path)
    assert not listed and "no volume opens by it: its root folder's inode is not a folder's" in said


def test_a_volume_that_claims_many_groups_does_not_have_a_copy_looked_for_each_time(monkeypatch):
    import io
    import types

    from cdexp import extfix

    extfix.patch()
    from dissect.extfs.c_ext import c_ext
    from dissect.extfs.extfs import ExtFS

    looked = []
    monkeypatch.setattr(extfix, "MAX_MISSED", 3)
    monkeypatch.setattr(extfix, "group_desc_copies", lambda fs, group: looked.append(group) or [4096])
    sb = types.SimpleNamespace(s_feature_incompat=0)
    fs = types.SimpleNamespace(groups_count=100, groups_offset=0, _group_desc_size=32, sb=sb, block_size=1024, last_block=100,
                               fh=io.BytesIO(bytes(8192)), _group_desc_struct=c_ext.ext2_group_desc)
    assert not any(ExtFS._read_group_desc(fs, group).bg_inode_table_lo for group in range(10)) and looked == [0, 1, 2]


class _Sparse(io.BytesIO):
    """A volume of zeros but for what is given, {where: bytes}."""

    def __init__(self, held):
        super().__init__()
        self.held, self.at, self.asked = held, 0, []

    def seek(self, at, whence=0):
        self.at = at
        return at

    def read(self, size=-1):
        self.asked.append(self.at)
        return self.held.get(self.at, bytes(size))[:size]


@pytest.mark.parametrize("group", [1, 3])
@pytest.mark.parametrize("first, shift, ratio", [(1, 0, 1), (0, 0, 2), (0, 1, 1), (0, 1, 2), (0, 2, 1), (0, 2, 4), (0, 2, 16), (0, 2, 256), (0, 6, 1), (0, 6, 16)])
def test_the_copies_are_found_for_each_length_of_group(images, first, shift, ratio, group):
    """Blocks of 1024 << shift, and clusters of `ratio` of them (bigalloc): only those of one block each were looked for."""
    per_group = 8 * (1024 << shift) * ratio
    at = (first + group * per_group) * (1024 << shift)
    with open(images / "prealloc-ext4.img", "rb") as fh:
        fh.seek(1024)
        copy = bytearray(fh.read(1024))
    struct.pack_into("<II", copy, 20, first, shift)
    struct.pack_into("<I", copy, 32, per_group)
    struct.pack_into("<H", copy, 90, group)
    struct.pack_into("<I", copy, 100, 0)            # (no checksum)
    volume = _Sparse({at: bytes(copy)})
    assert [(one[0], one[1]) for one in bootcopy.ext(volume, at + 1024)] == [(at, bytes(copy))]
    assert len(volume.asked) < 80 and list(bootcopy.ext(volume, at + 1023)) == []
    struct.pack_into("<I", copy, 32, per_group * 2)        # one whose own numbers place it elsewhere
    assert list(bootcopy.ext(_Sparse({at: bytes(copy)}), 1 << 50)) == []
