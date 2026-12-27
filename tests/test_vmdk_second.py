"""The second copy of a VMDK's grain directory and tables (cdexp/vmdk.py _mend, compare_tables), on the images that
qemu-img made (vmdk-sets.tar.gz). In VMware's own VM.vmdk (12 GiB) all 384 tables agree and none is taken from the second."""

import io
import struct

import pytest

from cdexp import cli, ops, vmdk
from cdexp.blob import RemoteError

from test_ntfs_damage import BadDisk
from test_gui import env, server  # noqa: F401 (fixtures)
from test_vmdk import _sets, _sha

GD, GT, SECOND_GD, SECOND_GT = 30, 31, 21, 22       # sectors, in base.vmdk and child.vmdk
FAR = struct.pack("<I", 0x7FFFFFF0) * 128           # a sector of places past the file's end


@pytest.fixture
def sets(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    want = _sets(tmp_path)
    return tmp_path, want


def _put(data, sector: int, new: bytes) -> bytes:
    return data[:sector * 512] + new + data[sector * 512 + len(new):]


def _open(data):
    return vmdk.VmdkDisk(io.BytesIO(data))


@pytest.mark.parametrize("what, sector", [("table", GT), ("directory", GD)])
@pytest.mark.parametrize("new", [bytes(512), FAR], ids=["zeros", "past-the-end"])
def test_a_damaged_sector_is_taken_from_the_second_copy(sets, what, sector, new):
    folder, want = sets
    good = (folder / "base.vmdk").read_bytes()
    disk = _open(_put(good, sector, new))
    assert _sha(disk) == want["base.vmdk"][0]                       # as qemu-img reads the undamaged one
    assert disk.mended == {(0 if what == "table" else -1, 0)}
    assert "1 damaged sector of its grain directory or tables read from the image's second copy" in disk.describe()


def test_without_a_second_copy_zeros_read_as_never_written(sets):
    """What the damage does where nothing can be said: the header's flag of the second directory cleared."""
    folder, want = sets
    good = bytearray((folder / "base.vmdk").read_bytes())
    struct.pack_into("<I", good, 8, struct.unpack_from("<I", good, 8)[0] & ~vmdk.FLAG_SECOND)
    assert _sha(_open(bytes(good))) == want["base.vmdk"][0]
    disk = _open(_put(bytes(good), GT, bytes(512)))
    assert _sha(disk) != want["base.vmdk"][0] and not disk.mended and vmdk.compare_tables(disk) is None


@pytest.mark.parametrize("sector", [GT, GD])
def test_a_sector_that_cannot_be_read_is_taken_from_the_second_copy(sets, sector):
    folder, want = sets
    good = (folder / "base.vmdk").read_bytes()
    disk = vmdk.VmdkDisk(BadDisk(good, range(sector * 512, sector * 512 + 512)))
    assert _sha(disk) == want["base.vmdk"][0] and disk.mended


def test_a_source_that_does_not_answer_is_not_the_images_damage(sets):
    folder, _ = sets
    good = (folder / "base.vmdk").read_bytes()
    lost = BadDisk(good, range(GT * 512, GT * 512 + 512), lambda at: RemoteError("no answer"))
    disk = vmdk.VmdkDisk(lost)
    with pytest.raises(RemoteError):
        disk.read(512)
    with pytest.raises(RemoteError):
        vmdk.compare_tables(disk)
    assert not disk.mended


@pytest.mark.parametrize("second", [bytes(512), FAR], ids=["zeros", "past-the-end"])
def test_a_second_copy_that_is_no_better_is_not_used(sets, second):
    folder, _ = sets
    good = (folder / "base.vmdk").read_bytes()
    disk = _open(_put(_put(good, GT, bytes(512)), SECOND_GT, second))
    assert disk.read(512) == bytes(512) and not disk.mended


def test_a_second_directory_that_cannot_be_read_changes_nothing(sets):
    folder, want = sets
    good = bytearray((folder / "base.vmdk").read_bytes())
    struct.pack_into("<Q", good, 48, 1 << 40)                       # rgd, far past the file's end
    assert _sha(_open(bytes(good))) == want["base.vmdk"][0]
    assert vmdk.compare_tables(_open(bytes(good)))["not_read"] == 2


def test_a_whole_image_uses_and_says_nothing(sets, capsys):
    folder, _ = sets
    for name in ("base.vmdk", "child.vmdk", "split.vmdk"):
        cli.main(["check-disk", str(folder / name)])
        out, err = capsys.readouterr()
        assert "grain tables: both copies of its " in out and "second copy" not in err
        assert {"base": " 2 ", "child": " 4 ", "split": " 135 "}[name[:-5]] in out.split("both copies of its")[1][:6]


def test_a_snapshots_damaged_table_does_not_show_its_parents_data(sets):
    folder, want = sets
    path = folder / "child.vmdk"
    path.write_bytes(_put(path.read_bytes(), GT, bytes(512)))
    disk = cli.open_any(str(path))
    assert _sha(disk) == want["child.vmdk"][0]
    disk.close()


def test_tables_that_differ_are_counted_and_the_first_is_read(sets, capsys):
    folder, want = sets
    path = folder / "base.vmdk"
    good = path.read_bytes()
    table = list(struct.unpack_from("<128I", good, GT * 512))
    held = [n for n, sector in enumerate(table) if sector > 1]
    free = next(n for n, sector in enumerate(table) if not sector)
    second = list(table)
    second[held[0]], second[free] = 0, table[held[1]]
    second[held[1]] = table[held[0]]
    path.write_bytes(_put(good, SECOND_GT, struct.pack("<128I", *second)))
    disk = cli.open_any(str(path))
    assert _sha(disk) == want["base.vmdk"][0]
    assert vmdk.compare_tables(disk) == {"tables": 2, "differ": 1, "only_first": 1, "only_second": 1, "other_place": 1,
                                         "not_read": 0}
    disk.close()
    cli.main(["check-disk", str(path)])
    out, err = capsys.readouterr()
    assert "grain tables: 1 of 2 grain tables differ from their second copy (grains only the first has: 1, only the second: 1" in out
    assert "warning" not in err


def test_the_command_and_the_gui_say_that_the_second_copy_was_read(sets, capsys, env, server):  # noqa: F811
    folder, _ = sets
    path = folder / "base.vmdk"
    path.write_bytes(_put(path.read_bytes(), GT, bytes(512)))
    cli.main(["info", str(path)])
    err = capsys.readouterr().err
    assert "warning: 1 damaged sector(s) of a VMDK's grain directory or tables were read from the image's second copy" in err
    server.json("POST", "/api/disks", {"name": "vm", "url": str(path)}, expect=201)
    assert "read from the image's second copy" in server.json("GET", "/api/disks/vm")["image"]


def test_a_file_named_many_times_is_compared_once(sets):
    folder, _ = sets
    size = _open((folder / "base.vmdk").read_bytes()).size // 512
    path = folder / "many.vmdk"
    path.write_text("# Disk DescriptorFile\nversion=1\nCID=12345678\nparentCID=ffffffff\ncreateType=\"twoGbMaxExtentSparse\"\n"
                    + f'RW {size} SPARSE "base.vmdk"\n' * 50)
    disk = cli.open_any(str(path))
    assert len(disk.extents) == 50 and vmdk.compare_tables(disk)["tables"] == 2
    disk.close()


def test_other_disks_have_no_such_line(tmp_path):
    import types

    path = tmp_path / "raw.img"
    path.write_bytes(bytes(1 << 20))
    disk = cli.open_any(str(path))
    result = ops.run_check_disk(disk, types.SimpleNamespace(extract=None, extract_all=False), lambda *_: None, None)
    assert "grain tables" not in result.summary
    disk.close()
