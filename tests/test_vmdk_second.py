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
    assert set(disk.mended) == {(0 if what == "table" else -1, 0)}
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


def test_what_can_be_read_of_the_first_copy_is_still_used(sets):
    """One sector of the directory's or table's cannot be read, and the second copy lacks what another one holds."""
    folder, _ = sets
    good = (folder / "base.vmdk").read_bytes()
    held = [x for x in struct.unpack_from("<128I", good, GT * 512) if x > 1]
    three = _put(good, GT + 2, struct.pack("<I", held[0]).ljust(512, b"\0"))      # a grain that only the first copy has
    disk = vmdk.VmdkDisk(BadDisk(three, range(GT * 512, GT * 512 + 512)))
    assert disk.grain_sector(256) == held[0] and disk.grain_sector(0) == struct.unpack_from("<I", good, GT * 512)[0]
    assert set(disk.mended) == {(0, 0)}


def test_a_table_that_two_entries_name_is_mended_for_each_by_its_own_copy(sets):
    folder, _ = sets
    good = (folder / "base.vmdk").read_bytes()
    first, other = struct.unpack_from("<2I", good, SECOND_GD * 512)
    both = _put(_put(good, GT, bytes(512)), GD, struct.pack("<2I", GT, GT))
    want = [struct.unpack_from("<I", good, at * 512)[0] for at in (first, other)]
    assert want[0] and want[0] != want[1]
    for order in ((0, 1), (1, 0)):
        disk = _open(both)
        assert {n: disk.grain_sector(n * 512) for n in order} == dict(enumerate(want))
        assert {n: disk.grain_sector(n * 512) for n in order} == dict(enumerate(want))      # from the cache


def test_an_entry_whose_copy_is_no_better_does_not_keep_the_other_from_its_own(sets):
    """Two entries name one damaged table; only the second one's copy is good."""
    folder, _ = sets
    good = (folder / "base.vmdk").read_bytes()
    first, other = struct.unpack_from("<2I", good, SECOND_GD * 512)
    both = _put(_put(_put(good, GT, bytes(512)), GD, struct.pack("<2I", GT, GT)), first, bytes(512))
    right = _put(both, other, struct.pack("<I", 128).ljust(512, b"\0"))
    for order in ((0, 1), (1, 0)):
        disk = _open(right)
        assert {n: disk.grain_sector(n * 512) for n in order} == {0: 0, 1: 128}


def test_a_mended_table_from_unread_sectors_is_said_of_every_file(sets):
    """The image's own container could not read the first copy (an E01's zeros): each file read by the table hears of it."""
    from cdexp import neverread

    folder, _ = sets

    class Outer(BadDisk):
        def read(self, n=-1):
            at = self.tell()
            data = super().read(n)
            neverread.note(self, at, len(data))
            return data

    fh = Outer(_put((folder / "base.vmdk").read_bytes(), GT, bytes(512)))
    fh.cdexp_never_read = neverread.Record([(GT * 512, 512)], fh.size)
    disk = vmdk.VmdkDisk(fh)
    heard = []

    class Asker:
        @property
        def top(self):
            return self

        def asked(self, _disk, offset, length):
            if offset <= GT * 512 < offset + length:
                heard[-1].append(offset)

    for _ in range(2):
        heard.append([])
        token = neverread._reading.set(Asker())
        try:
            disk.grain_sector(0)
        finally:
            neverread._reading.reset(token)
    assert heard[0] and heard[1]


def test_what_is_kept_of_a_crafted_image_is_bounded(sets, monkeypatch):
    folder, _ = sets
    monkeypatch.setattr(vmdk, "MAX_MENDED", 1)
    disk = _open(_put(_put((folder / "base.vmdk").read_bytes(), GT, bytes(512)), GT + 5, bytes(512)))
    assert disk.grain_sector(0) > 1 and any(disk._table(1)[128:256]) and len(disk.mended) == 1
    assert "1 or more damaged sector" in disk.describe()
    small = vmdk.VmdkDisk(io.BytesIO((folder / "base.vmdk").read_bytes()), table_bytes=1 << 20)
    assert small._table_limit == (1 << 20) // (2048 + 256)          # what a table costs beside its entries counts too


def test_a_mended_table_is_kept(sets):
    folder, _ = sets
    disk = _open(_put((folder / "base.vmdk").read_bytes(), GT, bytes(512)))
    sector = disk.grain_sector(0)
    disk._read = None                       # nothing is read again
    assert sector > 1 and disk.grain_sector(0) == sector


def test_zeros_of_the_second_copy_in_an_unread_sectors_place_are_said(sets):
    """The first copy's sector cannot be read and the second's holds zeros: never written, as far as can be known."""
    folder, _ = sets
    good = (folder / "base.vmdk").read_bytes()
    assert not any(good[(GT + 3) * 512:(GT + 4) * 512])
    disk = vmdk.VmdkDisk(BadDisk(good, range((GT + 3) * 512, (GT + 4) * 512)))
    assert disk.grain_sector(384) == 0 and set(disk.mended) == {(0, 384)}


def test_a_directory_that_names_one_table_many_times_is_not_compared_each_time(sets, monkeypatch):
    folder, _ = sets
    disk = _open((folder / "base.vmdk").read_bytes())
    reads = []
    count = disk.file_size // 2048 + 5000

    def directory(sector, tables, index=-1):
        if index < 0:
            return [GT] * count
        reads.append(index)
        return [0] * tables

    disk.gd = [GT] * count
    monkeypatch.setattr(disk, "_directory", directory)
    found = vmdk.compare_tables(disk)
    assert len(reads) == 2 * (disk.file_size // 2048) and found["not_read"] == 5000 and found["tables"] == count
    monkeypatch.setattr(vmdk, "MAX_COMPARED", 10 * 2048)
    reads.clear()
    assert vmdk.compare_tables(disk)["not_read"] == count - 10 and len(reads) == 20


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
    first = server.json("GET", "/api/disks/vm")["image"]
    assert "1 damaged sector of its grain directory or tables read from the image's second copy" in first


def test_the_gui_goes_on_describing_an_open_disk_as_it_did(sets, env, server):  # noqa: F811
    """The cdexp MCP server tells disks apart by this text, and an unlock makes it again: damage met since does not change it."""
    folder, _ = sets
    path = folder / "base.vmdk"
    path.write_bytes(_put(path.read_bytes(), GT + 5, bytes(512)))           # in the second table: not read when it is opened
    server.json("POST", "/api/disks", {"name": "vm", "url": str(path)}, expect=201)
    first = server.json("GET", "/api/disks/vm")["image"]
    state = server.app.library.disk("vm")
    disk = getattr(state.disk, "disk", state.disk)
    disk.mended.put((0, 0), True)                 # (as a read of the first table would, were it damaged too)
    state.invalidate()
    assert server.json("GET", "/api/disks/vm")["image"] == first


def test_a_file_named_many_times_is_compared_once(sets):
    folder, _ = sets
    size = _open((folder / "base.vmdk").read_bytes()).size // 512
    path = folder / "many.vmdk"
    path.write_text("# Disk DescriptorFile\nversion=1\nCID=12345678\nparentCID=ffffffff\ncreateType=\"twoGbMaxExtentSparse\"\n"
                    + f'RW {size} SPARSE "base.vmdk"\n' * 50, encoding="utf-8")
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
