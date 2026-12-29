"""Volumes opened by the second copy of their superblock (cdexp/bootcopy.py, f2fs.py), where the first is damaged, or holds
numbers that no volume opens by."""

import argparse
import errno
import gzip
import io
import struct
from pathlib import Path

import pytest

from cdexp import bootcopy, cli, disk, f2fs, files, volcheck
from cdexp.archive.start import volume_under
from test_ntfs_damage import BadDisk

FIXTURES = Path(__file__).parent / "fixtures"
#           fixture, its kind, where its superblock is, where the copy is, how much is damaged
VOLUMES = [("hfs-finder.img.gz", "hfs", 1024, 4193280, 512),
           ("ufs1.img.gz", "ufs", 8192, 16384, 8192), ("ufs2.img.gz", "ufs", 8192, 16384, 8192),
           ("ufs2-groups.img.gz", "ufs", 8192, 16384, 8192),
           ("qnx6-le.bin.gz", "qnx", 8192, 520192, 512), ("qnx6-be.bin.gz", "qnx", 8192, 520192, 512)]


def _image(name: str) -> bytearray:
    return bytearray(gzip.decompress((FIXTURES / name).read_bytes()))


def _listed(fs) -> dict:
    out = {}
    for e in fs.entries():
        try:
            data = fs.open(e).read() if e.kind == "file" and not getattr(e, "deleted", False) else None
        except Exception as exc:
            data = type(exc).__name__
        out[e.path, e.ref] = e.kind, e.size, getattr(e, "deleted", False), data
    return out


@pytest.mark.parametrize("how, why", [("zeros", "is all zeros"), ("other", "is damaged, or something else"),
                                      ("unreadable", "cannot be read")])
@pytest.mark.parametrize("name, kind, own, copy, size", VOLUMES)
def test_a_volume_opens_by_the_copy_of_its_superblock(name, kind, own, copy, size, how, why):
    data = _image(name)
    whole_kind, whole = disk.detect_filesystem(io.BytesIO(bytes(data)))
    assert whole_kind == kind and _live(whole)
    bad = []
    if how == "unreadable":
        bad = range(own, own + size, 512)
    else:
        data[own:own + size] = bytes(size) if how == "zeros" else b"\xa5" * size
    fh = BadDisk(bytes(data), bad) if bad else io.BytesIO(bytes(data))
    fh = _Noted(fh)
    found, fs = disk.detect_filesystem(fh)
    assert found == kind, getattr(fh, "cdexp_note", None)
    assert _live(fs) == _live(whole)       # QNX6's other superblock, now gone, has the files deleted since
    assert f"at byte {own}, {why}: opened by the copy of it at byte {copy}" in fh.cdexp_note
    assert "formatted again" in fh.cdexp_note and disk.less_sure(fh)
    assert ("earlier state" in fh.cdexp_note) == (kind == "qnx")


def _live(fs) -> dict:
    return {path: value for (path, _), value in _listed(fs).items() if not value[2]}


class _Noted(io.RawIOBase):
    """A stream that can be given notes, as a volume's is."""

    def __init__(self, fh):
        self.fh = fh

    def seek(self, offset, whence=0):
        return self.fh.seek(offset, whence)

    def tell(self):
        return self.fh.tell()

    def read(self, n=-1):
        return self.fh.read(n)

    def readable(self):
        return True

    def seekable(self):
        return True


@pytest.mark.parametrize("name, kind, own, copy, field, value, why", [
    ("hfs-finder.img.gz", "hfs", 1024, 4193280, 0x28, b"\xff" * 4, "unable to open volume"),        # the block size
    ("hfs-finder.img.gz", "hfs", 1024, 4193280, 288, bytes(4), "unable to open volume"),            # the catalog's place
    ("ufs1.img.gz", "ufs", 8192, 16384, 16, bytes(4), "the root folder is not where it says"),      # the inodes' place
    ("ufs2.img.gz", "ufs", 8192, 16384, 16, b"\xff" * 4, "negative seek"),
    ("ufs2.img.gz", "ufs", 8192, 16384, 52, bytes(4), "fragments of 0"),
    ("ufs2.img.gz", "ufs", 8192, 16384, 120, bytes(4), "0 inodes in a block"),
    ("ufs2.img.gz", "ufs", 8192, 16384, 184, bytes(4), "0 inodes in a cylinder group"),
    ("ufs2-groups.img.gz", "ufs", 8192, 16384, 188, bytes(4), "its cylinder groups have 0 fragments"),
    ("qnx6-le.bin.gz", "qnx", 8192, 520192, 48, b"\xff" * 4, "block size 4294967295"),
    ("qnx6-le.bin.gz", "qnx", 8192, 520192, 60, bytes(4), "past the file system's")])
def test_a_superblock_with_its_signature_and_wrong_numbers(name, kind, own, copy, field, value, why):
    data = _image(name)
    want = _live(disk.detect_filesystem(io.BytesIO(bytes(data)))[1])
    data[own + field:own + field + 4] = value
    fh = _Noted(io.BytesIO(bytes(data)))
    found, fs = disk.detect_filesystem(fh)
    assert found == kind and _live(fs) == want and not disk.less_sure(fh)        # its own signature is there
    under = volume_under(io.BytesIO(bytes(data)), len(data))
    assert under is not None and under.sure
    assert "formatted again" in fh.cdexp_note and f"at byte {own}, holds numbers that cannot be right (" in fh.cdexp_note and why in fh.cdexp_note
    assert f"opened by the copy at byte {copy}" in fh.cdexp_note and not getattr(fh, "cdexp_unreadable", None)
    data[copy + field:copy + field + 4] = value                 # the copy no better: as without one
    fh = _Noted(io.BytesIO(bytes(data)))
    found, fs = disk.detect_filesystem(fh)
    assert "opened by the copy" not in str(getattr(fh, "cdexp_note", None)) and not disk.less_sure(fh)
    if fs is not None and kind == "ufs":                        # it opens, and what is wrong with it is said all the same
        assert "cannot be right" in fh.cdexp_note and any("no copy of it does better" in p for p in fs.problems)
    assert fs is not None and _live(fs) != want or why in fh.cdexp_unreadable or kind == "hfs" and fh.cdexp_unreadable


def test_a_volume_with_a_damaged_superblock_goes_before_an_old_gpt():
    """(The commit security review.) It took the whole disk, its own signature is there, and a GPT's copy is left at the end:
    the volume stays listed, and what it is does not turn on whether its superblock's numbers are right."""
    from test_gptcheck import _gpt

    data = _image("ufs2.img.gz")
    sectors = len(data) // 512 + 2048
    raw = bytearray(bytes(data) + bytes(_gpt(sectors=sectors, parts=[(0, 100, 900, "old")])[len(data):]))
    whole = [vol.label for vol in disk.volumes(BadDisk(bytes(raw)))]
    raw[8192 + 120:8192 + 124] = bytes(4)
    vols = disk.volumes(BadDisk(bytes(raw)))
    assert [vol.label for vol in vols] == whole == ["0"]
    assert vols[0].fs_type == "ufs" and "opened by the copy" in vols[0].trouble and "a GPT lists 1 partition" in vols[0].description


def test_what_is_there_now_goes_before_an_old_header_and_its_copy(monkeypatch):
    """(The commit security review.) A volume made over an HFS+ one, whose damaged header and whole copy are still there."""
    old, new = _image("hfs-finder.img.gz"), _image("reiserfs-3.6.img.gz")
    old[1024 + 0x28:1024 + 0x2C] = b"\xff" * 4
    data = new.ljust(max(len(new), len(old)), b"\0")
    data[1024:1536], data[-1024:-512] = old[1024:1536], old[-1024:-512]
    if len(data) != len(old):                                   # the copy's own numbers place it
        struct.pack_into(">I", data, len(data) - 1024 + 0x2C, len(data) // struct.unpack_from(">I", old, len(old) - 1024 + 0x28)[0])
    assert list(bootcopy.hfs(io.BytesIO(bytes(data)), len(data)))
    fh = _Noted(io.BytesIO(bytes(data)))
    with monkeypatch.context() as patched:                      # as if enough of the old volume were left for it to open
        patched.setattr(bootcopy, "SUPERBLOCKS", [(*one[:4], lambda fh, found: "the old one") for one in bootcopy.SUPERBLOCKS])
        kind, fs = disk.detect_filesystem(fh)
    assert kind == "reiserfs" and not getattr(fh, "cdexp_note", None)


@pytest.mark.parametrize("name, field, value", [("hfs-finder.img.gz", 0x28, b"\xff" * 4), ("ufs2.img.gz", 16, bytes(4)),
                                                ("qnx6-le.bin.gz", 48, b"\xff" * 4)])
def test_marks_of_something_else_do_not_keep_the_copy_from_being_used(name, field, value):
    """(The commit security review.) Ten bytes of a swap area's mark, which anyone can write, hid the volume's files."""
    data, own = _image(name), 1024 if name.startswith("hfs") else 8192
    want = _live(disk.detect_filesystem(io.BytesIO(bytes(data)))[1])
    data[own + field:own + field + 4] = value
    data[4086:4096] = b"SWAPSPACE2"
    fh = _Noted(io.BytesIO(bytes(data)))
    _, fs = disk.detect_filesystem(fh)
    assert _live(fs) == want and "The marks of something else are here too" in fh.cdexp_note
    assert not disk.less_sure(fh) and volume_under(io.BytesIO(bytes(data)), len(data)).sure


@pytest.mark.parametrize("there", [True, False])
@pytest.mark.parametrize("place", [65536, 0, 262144])
def test_a_false_superblock_at_another_place_does_not_hide_the_volume(place, there):
    """(The commit security review, and what its test found.) A UFS superblock is looked for at 64 KiB first: one put there,
    with numbers that cannot be right, hid a volume whose own, at 8 KiB, was whole (`there`) or gone."""
    data = _image("ufs2.img.gz")
    want = _live(disk.detect_filesystem(io.BytesIO(bytes(data)))[1])
    false = data[8192:8192 + 1376]
    false[16:20] = bytes(4)
    if not there:
        data[8192:8192 + 1376] = bytes(1376)
    kept = data[place:place + 1376]
    data[place:place + 1376] = false
    fh = _Noted(io.BytesIO(bytes(data)))
    kind, fs = disk.detect_filesystem(fh)
    assert kind == "ufs"
    # What is at that place is part of a file on this volume: it is read as it is now
    changed = {path: value for path, value in _live(fs).items() if value != want[path]}
    assert list(_live(fs)) == list(want) and len(changed) <= 1
    assert all(bytes(false) in value[3] and value[3].replace(bytes(false), bytes(kept)) == want[path][3]
               for path, value in changed.items())
    if there and place != 65536:                                # its own is read before that place is
        assert not getattr(fh, "cdexp_note", None)
    else:
        how = "opened by the one at byte 8192" if there else "opened by the copy at byte 16384, of one that belongs at byte 8192"
        assert f"at byte {place}, holds numbers" in fh.cdexp_note and how in fh.cdexp_note
        assert not disk.less_sure(fh) and volume_under(io.BytesIO(bytes(data)), len(data)).sure


def _decoy(data: bytearray) -> bytearray:
    """A UFS superblock with numbers that cannot be right at 64 KiB, which is looked at first."""
    data[65536:65536 + 1376] = data[8192:8192 + 1376]
    data[65536 + 16:65536 + 20] = bytes(4)
    return data


def test_the_superblock_at_its_place_is_tried_after_a_false_one():
    """(The commit security review.) The one at 8 KiB is whole, and no copy of it is left."""
    data = _image("ufs2.img.gz")
    want = list(_live(disk.detect_filesystem(io.BytesIO(bytes(data)))[1]))
    _decoy(data)[16384:16384 + 1376] = bytes(1376)
    fh = _Noted(io.BytesIO(bytes(data)))
    kind, fs = disk.detect_filesystem(fh)
    assert kind == "ufs" and list(_live(fs)) == want and "opened by the one at byte 8192" in fh.cdexp_note


@pytest.mark.parametrize("own", ["zeros", "numbers"])
@pytest.mark.parametrize("field", [16, 120])
def test_a_later_copy_is_tried_where_the_first_does_not_open(own, field, monkeypatch):
    """(The commit security review.) The first copy that its numbers place was the only one tried."""
    monkeypatch.setattr(bootcopy, "FIND_IN", 16 << 20)                             # this image's second group is at 13 MiB
    data = _image("ufs2-groups.img.gz")
    want = _listed(disk.detect_filesystem(io.BytesIO(bytes(data)))[1])
    data[16384 + field:16384 + field + 4] = bytes(4)
    if own == "zeros":
        data[8192:8192 + 1376] = bytes(1376)
    else:
        data[8192 + field:8192 + field + 4] = bytes(4)
    fh = _Noted(io.BytesIO(bytes(data)))
    kind, fs = disk.detect_filesystem(fh)
    assert kind == "ufs" and _listed(fs) == want and "at byte 13713408" in fh.cdexp_note


@pytest.mark.parametrize("how", ["decoy", "marks"])
def test_a_volume_with_a_false_superblock_or_marks_stays_listed_beside_an_old_gpt(how):
    """(The commit security review.) They can be planted, and so can a GPT's copy at the end."""
    from test_gptcheck import _gpt

    data = _image("ufs2.img.gz")
    if how == "decoy":
        _decoy(data)
    else:
        data[8192 + 120:8192 + 124] = bytes(4)
        data[4086:4096] = b"SWAPSPACE2"
    sectors = len(data) // 512 + 2048
    raw = bytes(data) + bytes(_gpt(sectors=sectors, parts=[(0, 100, 900, "old")])[len(data):])
    vol, = disk.volumes(BadDisk(raw))
    assert vol.label == "0" and vol.fs_type == "ufs"
    assert "a GPT lists 1 partition" in vol.description and "holds numbers that cannot be right" in vol.trouble


@pytest.mark.parametrize("copies", [True, False])
def test_a_udf_volume_there_too_does_not_hide_a_damaged_ufs_one(copies, monkeypatch):
    """(The commit security review.) One whose numbers are right goes before UDF, so one opened by its copy does too."""
    from cdexp import udf

    data = _image("ufs2.img.gz")
    want = _live(disk.detect_filesystem(io.BytesIO(bytes(data)))[1])
    data[8192 + 120:8192 + 124] = bytes(4)
    if not copies:
        monkeypatch.setattr(bootcopy, "FIND_IN", 8192)
    monkeypatch.setattr(udf, "UdfFS", lambda fh, **k: "a UDF volume")
    fh = _Noted(io.BytesIO(bytes(data)))
    kind, fs = disk.detect_filesystem(fh)
    if copies:
        assert kind == "ufs" and _live(fs) == want and fh.cdexp_also_udf
    else:
        assert kind == "udf" and "also here: UFS/FFS, recognised by its superblock but not read: " in fh.cdexp_note


def test_many_false_copies_are_cheap_and_do_not_hide_the_right_one(monkeypatch):
    """(The commit security review.) Each one tried cost a walk of the volume's metadata. As many as fit are put here, each
    where its own numbers place it: no limit to how many are tried, which they would use up, but each costs a few reads."""
    from cdexp import planners

    class Counted(io.BytesIO):
        reads = size = 0

        def read(self, n=-1):
            data = super().read(n)
            Counted.reads, Counted.size = Counted.reads + 1, Counted.size + len(data)
            return data

    monkeypatch.setattr(bootcopy, "FIND_IN", 16 << 20)                             # the right one is at 13 MiB
    data, planned = _image("ufs2-groups.img.gz"), []
    false = data[16384:16384 + 1376]
    data[8192 + 16:8192 + 20] = bytes(4)
    false[16:20] = bytes(4)
    for at, value in ((52, 512), (44, 1), (188, 1 << 21)):                         # fragments of 512 bytes, in one group
        struct.pack_into("<i", false, at, value)
    put = range(14 << 20, 15 << 20, 1536)
    for at in put:
        struct.pack_into("<i", false, 8, at // 512)
        data[at:at + 1376] = false
    tried = [at for at, _, own in bootcopy.ufs(io.BytesIO(bytes(data)), len(data)) if at in put]
    assert len(tried) > 600
    monkeypatch.setattr(planners, "ufs_metadata", planned.append)
    fh = Counted(bytes(data))
    found = bootcopy.by_first_that_opens(fh, [(at, bytes(data[at:at + 1376]), 8192) for at in tried]
                                         + [(13713408, bytes(data[13713408:13713408 + 1376]), 8192)], bootcopy.SUPERBLOCKS[1][4])
    assert found[0][0] == 13713408 and found[2] is None and len(planned) == 1
    assert Counted.reads < 20 * len(tried) and Counted.size < 64 << 20


def test_a_source_that_does_not_answer_while_a_copy_is_opened_is_raised():
    """It must not be taken for a copy that no volume opens by."""
    from cdexp.blob import RemoteError

    def no_answer(_fh, _found):
        raise RemoteError("no answer")

    with pytest.raises(RemoteError):
        bootcopy.by_first_that_opens(io.BytesIO(), [(16384, b"", 8192), (32768, b"", 8192)], no_answer)


def test_a_source_that_does_not_answer_for_the_other_superblock_is_raised():
    from cdexp.blob import RemoteError

    data = _image("ufs2.img.gz")
    data[8192 + 120:8192 + 124] = bytes(4)
    with pytest.raises(RemoteError):
        disk.detect_filesystem(BadDisk(bytes(data), range(16384, 16896), lambda at: RemoteError("no answer")))


@pytest.mark.parametrize("name, find, at, value", [
    ("hfs-finder.img.gz", bootcopy.hfs, 4193280 + 0x2C, 5000),                     # more blocks than the volume has
    ("ufs2.img.gz", bootcopy.ufs, 16384 + 8, 24),                                  # it says that it belongs elsewhere
    ("qnx6-le.bin.gz", bootcopy.qnx6, 520192 + 8, 1)])                             # its checksum does not hold
def test_a_copy_that_its_own_numbers_do_not_place_is_not_taken(name, find, at, value):
    data = _image(name)
    before = len([one for one in find(io.BytesIO(bytes(data)), len(data)) if one[0] != one[2]])
    struct.pack_into(">I" if name.startswith("hfs") else "<I", data, at, value)
    assert len([one for one in find(io.BytesIO(bytes(data)), len(data)) if one[0] != one[2]]) == before - 1


def test_a_copy_in_a_later_group_of_a_ufs_volume_is_taken(monkeypatch):
    data = _image("ufs2-groups.img.gz")
    want = _listed(disk.detect_filesystem(io.BytesIO(bytes(data)))[1])
    data[8192:8192 + 1376] = data[16384:16384 + 1376] = bytes(1376)
    assert disk.detect_filesystem(io.BytesIO(bytes(data)))[0] is None              # past the first MiB: not looked for
    monkeypatch.setattr(bootcopy, "FIND_IN", 16 << 20)
    kind, fs = disk.detect_filesystem(_Noted(io.BytesIO(bytes(data))))
    assert kind == "ufs" and _listed(fs) == want


def test_a_volume_formatted_again_is_what_it_is_now():
    """The end of an HFS+ volume and a UFS superblock's copy are still there under another file system."""
    for name, _, own, copy, size in VOLUMES[:4]:
        old, new = _image(name), _image("f2fs-default.img.gz")
        data = new.ljust(max(len(new), len(old)), b"\0")
        data[copy:copy + 1376] = old[copy:copy + 1376]
        fh = _Noted(io.BytesIO(bytes(data)))
        assert disk.detect_filesystem(fh)[0] == "f2fs" and not disk.less_sure(fh)


def test_the_index_the_checks_and_the_files_of_such_a_volume(tmp_path, monkeypatch):
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    for name, kind, own, copy, size in (VOLUMES[0], VOLUMES[2], VOLUMES[4]):
        data = _image(name)
        want = {path: value[3] for (path, _), value in _listed(disk.detect_filesystem(io.BytesIO(bytes(data)))[1]).items()
                if value[0] == "file" and not value[2] and value[1]}
        data[own:own + size] = bytes(size)
        path = tmp_path / f"{name}.img"
        path.write_bytes(data)
        session = cli.Session(argparse.Namespace(disk=str(path), volume="auto"))
        assert session.volume.fs_type == kind and "opened by the copy" in session.volume.trouble
        assert "opened by the copy" in str(session.index.meta())
        read = {p: b"".join(files.stream(session.volume, session.disk, session.entry(p))) for p in want}
        assert read == want and read
        assert volcheck.check_boot(session.volume, session.disk)["status"] == "damaged: opened by its copy"
        session.close()
        under = volume_under(io.BytesIO(bytes(data)), len(data))
        assert under is None or not under.sure and "opened by the copy of its " in under.what


def test_a_source_that_does_not_answer_for_the_copy_is_raised():
    from cdexp.blob import RemoteError

    class Gone(io.BytesIO):
        def read(self, n=-1):
            if self.tell() >= 4193280:
                raise RemoteError("no answer")
            return super().read(n)

    with pytest.raises(RemoteError):
        list(bootcopy.hfs(Gone(bytes(_image("hfs-finder.img.gz"))), 4 << 20))


@pytest.mark.parametrize("how", ["zeros", "numbers", "unreadable"])
def test_f2fs_is_read_by_its_second_superblock(how):
    data = _image("f2fs-default.img.gz")
    want = _listed(f2fs.F2fsFS(io.BytesIO(bytes(data))))
    if how == "zeros":
        data[1024:1024 + 3072] = bytes(3072)
    elif how == "numbers":
        struct.pack_into("<I", data, 1024 + 76, 0xFFFFFFF0)              # its checkpoint's address
    fh = BadDisk(bytes(data), range(1024, 1536)) if how == "unreadable" else io.BytesIO(bytes(data))
    kind, fs = disk.detect_filesystem(fh)
    assert kind == "f2fs" and _listed(fs) == want
    assert any("its first superblock, at byte 1024, is damaged" in p for p in fs.problems)
    data[4096 + 1024 + 76:4096 + 1024 + 80] = b"\xff" * 4
    if how == "numbers":                                                  # neither can be right
        with pytest.raises(f2fs.F2fsError, match="outside the volume"):
            f2fs.F2fsFS(io.BytesIO(bytes(data)))


def test_an_f2fs_superblock_that_lost_the_sector_of_its_feature_bits():
    """Its other numbers can be right. Compressed files were then given as they are stored, and nothing said so (2026-12-29)."""
    data = _image("f2fs-compressed-lz4.img.gz")
    want = _listed(f2fs.F2fsFS(io.BytesIO(bytes(data))))
    hurt = bytearray(data)
    hurt[1024 + 2048:1024 + 2560] = bytes(512)
    fs = f2fs.F2fsFS(io.BytesIO(bytes(hurt)))
    assert _listed(fs) == want and any("at byte 1024, has only zeros from its byte 2" in p for p in fs.problems)
    hurt[5120 + 96] ^= 1                    # the root's inode: who changed the second could have it read in place of the first
    fs = f2fs.F2fsFS(io.BytesIO(bytes(hurt)))
    assert fs.sb["offset"] == 1024 and any("its two superblocks are not the same (from byte 96" in p for p in fs.problems)
    # one changed byte does not tell which is right; and a lost sector of the second is no reason to read by it
    for at, there in ((1024 + 2181, b"\x60"), (5120 + 2181, b"\x60"), (5120 + 2048, bytes(512))):
        hurt = bytearray(data)
        hurt[at:at + len(there)] = there
        assert hurt != data
        fs = f2fs.F2fsFS(io.BytesIO(bytes(hurt)))
        assert fs.sb["offset"] == 1024 and any("its two superblocks are not the same" in p for p in fs.problems)
    assert not any("superblock" in p for p in f2fs.F2fsFS(io.BytesIO(bytes(data))).problems)


@pytest.mark.parametrize("damaged_first", [True, False])
@pytest.mark.parametrize("name, kind, own, copy, field, value", [
    ("hfs-finder.img.gz", "hfs", 1024, 4193280, 0x28, b"\xff" * 4),
    ("ufs2.img.gz", "ufs", 8192, 16384, 120, bytes(4)),
    ("ufs2.img.gz", "ufs", 8192, 16384, 184, bytes(4)),
    ("qnx6-le.bin.gz", "qnx", 8192, 520192, 48, b"\xff" * 4)])
def test_a_whole_volume_beside_a_damaged_one_is_listed(name, kind, own, copy, field, value, damaged_first):
    """Numbers of 0 in a UFS superblock ended the listing of all the disk's volumes (the Codex security review asked for
    a whole volume beside it, 2026-12-27)."""
    damaged, whole = _image(name), _image("f2fs-default.img.gz")
    want = _live(disk.detect_filesystem(io.BytesIO(bytes(whole)))[1])
    assert want
    for at in own, copy:
        damaged[at + field:at + field + 4] = value
    parts = [damaged, whole] if damaged_first else [whole, damaged]
    data, table = bytearray(2048 * 512), []
    for one in parts:
        table.append((len(data) // 512, -(-len(one) // 512)))
        data += one.ljust(-(-len(one) // 512) * 512, b"\0")
    for n, (start, count) in enumerate(table):
        struct.pack_into("<B3xB3xII", data, 446 + 16 * n, 0, 0x83, start, count)
    data[510:512] = b"\x55\xaa"
    vols = disk.volumes(BadDisk(bytes(data)))
    assert [v.offset for v in vols] == [start * 512 for start, _ in table]
    bad, good = vols if damaged_first else vols[::-1]
    assert good.fs_type == "f2fs" and _live(good.fs) == want
    said = f"{getattr(bad.fh, 'cdexp_unreadable', None)} {getattr(bad.fh, 'cdexp_note', None)}"
    assert "cannot be right" in said or bad.fs is None and getattr(bad.fh, "cdexp_unreadable", None), said
