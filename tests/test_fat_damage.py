"""FAT and exFAT volumes with a damaged part (cdexp/bootcopy.py, fatfix.py, fatdeleted.py, exfat.py): the copies these
file systems keep are read, a folder loses only what lies in the damage, and what was lost is said."""

import gzip
import io
import struct
from types import SimpleNamespace

import pytest

from cdexp import cli, damaged, exfat, exfatcheck, fatcheck, fatdeleted, fatfix, files, index as indexmod
from cdexp.blob import RemoteError
from cdexp.disk import SubFile, volumes
from cdexp.index import build_index
from test_gui import env, server, vol_url  # noqa: F401
from test_ntfs_damage import FIXTURES, OPEN, BadDisk, closed  # noqa: F401

AT = 512                                # fat32-names' partition; a cluster is a sector, the FATs 630 each from 32
FAT1, FAT2, DATA = AT + 32 * 512, AT + 662 * 512, AT + 1292 * 512
BIG = [100, 102, 104, 106]              # a folder's clusters, 16 entries in each
MANY = 0x20b000                         # exfat's folder of 300 files: its first cluster


def _image(name) -> bytearray:
    return bytearray(gzip.decompress((FIXTURES / f"{name}.img.gz").read_bytes()))


def _cluster(n: int) -> int:
    return DATA + (n - 2) * 512


def _entry(name: bytes, attributes: int, cluster: int, size: int = 0) -> bytes:
    return struct.pack("<11sB8xHHHHI", name.ljust(11), attributes, cluster >> 16, 0, 0x5000, cluster & 0xFFFF, size)


def _link(data: bytearray, chain: list, fats=(FAT1, FAT2)) -> None:
    for fat in fats:
        for this, after in zip(chain, chain[1:] + [0x0FFFFFFF]):
            struct.pack_into("<I", data, fat + 4 * this, after)


def _fat32() -> bytearray:
    """fat32-names with a folder BIG of 62 files, whose four clusters are apart; F61 has two clusters of contents."""
    data = _image("fat32-names")
    root = _cluster(2)
    free = next(at for at in range(root, root + 512, 32) if not data[at])
    data[free:free + 32] = _entry(b"BIG", 0x10, BIG[0])
    slots = [_entry(b".", 0x10, BIG[0]), _entry(b"..", 0x10, 0)]
    slots += [_entry(b"F%02d" % n, 0x20, 200 if n == 61 else 0, 1000 if n == 61 else 0) for n in range(62)]
    for n, cluster in enumerate(BIG):
        data[_cluster(cluster):_cluster(cluster) + 512] = b"".join(slots[16 * n:16 * n + 16])
    _link(data, BIG)
    _link(data, [200, 300])
    data[_cluster(200):_cluster(200) + 512], data[_cluster(300):_cluster(300) + 512] = b"a" * 512, b"b" * 512
    return data


def _damaged(data: bytearray, at: int, how: str, size: int = 512) -> BadDisk:
    if how == "unreadable":
        return BadDisk(bytes(data), range(at, at + size))
    data = bytearray(data)
    data[at:at + size] = bytes(size) if how == "zeros" else bytes((i * 7 + 3) % 251 for i in range(size))
    return BadDisk(bytes(data))


def _built(disk, folder):
    """(the volume, {path: row}, what the build said, the index)."""
    volume = next(v for v in volumes(disk) if v.fs_type)
    said = []
    OPEN.append(build_index(volume, disk, folder / f"{len(OPEN)}.sqlite", log=said.append))
    rows = {r["path"]: r for r in OPEN[-1].db.execute("SELECT * FROM entries")}
    return volume, rows, "\n".join(said), OPEN[-1]


def _same(rows) -> list:
    return [tuple(row) for row in rows.values()]


class Plain(io.BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.size = len(data)


HOW = ["unreadable", "zeros", "random"]


@pytest.mark.parametrize("how", HOW)
@pytest.mark.parametrize("name, start, copy", [("fat32-names", 512, 6 * 512), ("exfat", 0, 12 * 512)])
def test_a_volume_opens_by_the_copy_of_its_boot_sector(tmp_path, name, start, copy, how):
    whole = _built(BadDisk(bytes(_image(name))), tmp_path)
    volume, rows, said, _ = _built(_damaged(_image(name), start, how), tmp_path)
    assert _same(rows) == _same(whole[1]) and volume.fs_type == whole[0].fs_type
    assert whole[0].trouble is None and f"copy of the {'FAT32' if start else 'exFAT'} boot sector at byte {copy}" in volume.trouble
    assert volume.trouble in volume.description and volume.trouble in said
    findings, _ = (fatcheck if start else exfatcheck).check(volume.fh)
    assert volume.trouble in [f["detail"] for f in findings]


@pytest.mark.parametrize("name, start, lost", [("fat32-names", 512, range(11, 40)), ("exfat", 0, range(80, 110)),
                                               ("exfat", 0, range(96, 100))])
def test_a_boot_sector_damaged_in_part_is_read_from_its_copy(name, start, lost):
    data = _image(name)
    data[start + lost.start:start + lost.stop] = bytes(len(lost))       # what the volume's geometry is; its name is kept
    volume = next(v for v in volumes(BadDisk(bytes(data))) if v.fs_type)
    assert "sector 0 is damaged: opened by the copy" in volume.trouble


def test_a_copy_that_does_not_add_up_is_not_used():
    data = _image("exfat")
    data[0:512] = bytes(512)
    data[13 * 512] ^= 1                                     # in the copy of the boot region, not in its first sector
    assert not any(v.fs_type for v in volumes(BadDisk(bytes(data))))
    data = _image("fat32-names")
    data[512:1024] = bytes(512)
    struct.pack_into("<H", data, 512 + 6 * 512 + 50, 7)     # a copy that says that the copy is elsewhere
    assert not any(v.fs_type for v in volumes(BadDisk(bytes(data))))


def test_a_source_that_does_not_answer_for_the_copy_is_raised():
    data = _image("exfat")
    data[0:512] = bytes(512)
    disk = BadDisk(bytes(data), range(12 * 512, 13 * 512), lambda at: RemoteError("no answer"))
    with pytest.raises(RemoteError):
        volumes(disk)


@pytest.mark.parametrize("how", HOW)
def test_the_second_fat_is_read_where_the_first_is_damaged(tmp_path, how):
    whole = _built(BadDisk(bytes(_fat32())), tmp_path)
    for sector in (0, 1):                                   # clusters 0-127, 128-255
        volume, rows, said, _ = _built(_damaged(_fat32(), FAT1 + sector * 512, how), tmp_path)
        assert _same(rows) == _same(whole[1])
        assert files.open_entry(volume, rows["/BIG/F61"])[0].read() == b"a" * 512 + b"b" * 488
        assert ("the second FAT's were used" in said) == (sector == 0)
        assert volume.fs.fat.cdexp_from_second


@pytest.mark.parametrize("how", HOW)
def test_a_file_read_through_the_second_fat_says_so(tmp_path, how):
    """F61's one link is in the FAT's sector 1; the entry of its last cluster (sector 2) is not needed to read it, and
    sector 0 holds other chains."""
    for sector, found in ((None, None), (0, None), (1, (1, 1)), (2, None)):
        data = _fat32()
        disk = BadDisk(bytes(data)) if sector is None else _damaged(data, FAT1 + sector * 512, how)
        volume, rows, _, _ = _built(disk, tmp_path)
        out = io.BytesIO()
        got = files.extract(volume, disk, rows["/BIG/F61"], out)
        assert out.getvalue() == b"a" * 512 + b"b" * 488
        assert volume.fs.fat.link(300) >= 0x0FFFFFF8            # looked up for another reason: still not this file's need
        assert files.second_fat(volume, rows["/BIG/F61"]) == found, sector
        assert ("1 of the 1 links of this file's cluster chain" in got["notes"]) == bool(found) and not got["not_whole"]
        assert files.second_fat(volume, rows["/BIG/F13"]) is None and files.second_fat(volume, rows["/BIG"]) is None


def test_the_entry_of_a_fat12_cluster_can_lie_in_two_sectors():
    fat = SimpleNamespace(bits_per_entry=12, cdexp_from_second={7}, fh=SimpleNamespace(bad={1}))
    assert [n for n in (7, 340, 341, 342, 682, 683) if fatfix.from_second(fat, n)] == [7, 341, 342, 682]
    fat = SimpleNamespace(bits_per_entry=32, cdexp_from_second=set(), fh=SimpleNamespace(bad={1}))
    assert [n for n in (127, 128, 255, 256) if fatfix.from_second(fat, n)] == [128, 255]


def test_cat_and_a_download_say_the_second_fat_was_read(server, env, capsysbinary):  # noqa: F811
    data = _fat32()
    data[FAT1 + 512:FAT1 + 1024] = bytes(512)
    image = env / "damaged.img"
    image.write_bytes(data)
    cli.main(["cat", str(image), "/BIG/F61"])
    out, err = capsysbinary.readouterr()
    assert out == b"a" * 512 + b"b" * 488
    assert b"/BIG/F61: the first FAT is damaged at 1 of the 1 links of this file's cluster chain" in err
    server.json("POST", "/api/disks", {"name": "t", "url": str(image)}, expect=201)
    label = next(v["label"] for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "fat")
    job = server.json("POST", vol_url("t", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    told = {}
    for name in ("F61", "F13"):
        response, body = server.request("GET", vol_url("t", label, "download", path=f"/BIG/{name}"))[:2]
        told[name] = response
    assert body == b""
    assert told["F61"].getheader("X-Cdexp-Second-Fat") == "1 1" and told["F13"].getheader("X-Cdexp-Second-Fat") is None


def test_the_second_fat_is_not_read_where_it_is_not_kept_the_same(tmp_path):
    data = _fat32()
    struct.pack_into("<H", data, AT + 40, 0x80)             # BPB_ExtFlags: no mirroring, the first FAT is current
    volume, rows, said, _ = _built(_damaged(data, FAT1, "zeros"), tmp_path)
    assert "/BIG/F61" not in rows and "/BIG/F13" in rows and "second FAT" not in said


def test_both_fats_unreadable_cost_what_they_alone_say(tmp_path):
    data = _fat32()
    slot = _cluster(BIG[0]) + 5 * 32
    data[slot:slot + 32] = b"\xe5" + _entry(b"F03", 0x20, 110, 700)[1:]
    disk = _damaged(data, FAT1, "unreadable")
    read = disk.read

    def both(n=-1):
        at = disk.tell()
        if n and n > 0 and at < FAT2 + 512 and FAT2 < at + n:
            raise disk.error(FAT2)
        return read(n)
    disk.read = both
    _, rows, said, idx = _built(disk, tmp_path)
    assert "/BIG/F13" in rows and "/BIG/F14" not in rows    # the folder's first cluster, which its entry names
    assert "breaks after 1 cluster" in idx.unreadable()["/BIG"]
    lost, = [r for p, r in rows.items() if r["deleted"] and p.startswith("/BIG/")]
    assert "not known: the FAT" in lost["ntfs"]


@pytest.mark.parametrize("how", HOW)
def test_a_damaged_sector_of_a_fat_folder_costs_what_lies_in_it(tmp_path, how):
    whole = set(_built(BadDisk(bytes(_fat32())), tmp_path)[1])
    for n, cluster in enumerate(BIG[:3]):
        _, rows, said, idx = _built(_damaged(_fat32(), _cluster(cluster), how), tmp_path)
        gone = {f"/BIG/F{k:02d}" for k in range(max(0, 16 * n - 2), 16 * n + 14)}
        assert whole - set(rows) == gone
        assert "in part" in idx.unreadable()["/BIG"] and "/BIG" in said
        assert not idx.unreadable().keys() - {"/BIG"} or how == "random"


def test_a_sector_of_the_fat_that_cannot_be_read_is_asked_for_once():
    disk = _damaged(_fat32(), FAT1, "unreadable")
    fs = next(v for v in volumes(disk) if v.fs_type).fs
    list(fs.fat.chain(BIG[0]))
    asked, raised = [], disk.error
    disk.error = lambda at: asked.append(at) or raised(at)
    assert list(fs.fat.chain(BIG[0])) == BIG and [fs.fat.get(n) for n in range(90, 100)] == [0] * 10
    assert not asked


@pytest.mark.parametrize("kind", ["fat", "exfat"])
def test_a_folder_of_many_holes_is_read_in_one_pass(kind):
    """Crafted: every other sector of zeros. Each hole had the rest of the folder copied, and a line said of it."""
    sectors = 32768                                         # 16 MiB
    entry = _entry(b"F", 0x20, 0) if kind == "fat" else exfat.PASSED_OVER
    data = (entry * 16 + bytes(512)) * (sectors // 2) + entry * 16
    if kind == "fat":
        found, said = fatdeleted.folder_bytes(Plain(data), True)
    else:
        said, boot = [], _image("exfat")
        fs = exfat.ExFAT(Plain(bytes(boot)))
        size = -(-len(data) // fs.cluster_size)
        fs.fh = Plain(bytes(fs.heap) + data.ljust(size * fs.cluster_size, b"\0"))
        folder = SimpleNamespace(first_cluster=2, contiguous=True, allocated=True, size=size * fs.cluster_size)
        fs.clusters = lambda entry: list(range(2, 2 + size))
        found = fs._folder_bytes(folder, said)[1]
    assert found[512] and found[len(data) - 1024 + 512 - 32] and len(said) == 1
    assert f"(and {sectors // 2 - 1} more places)" in said[0]


def test_a_folder_that_ends_is_not_called_damaged(tmp_path):
    data = _fat32()
    data[_cluster(BIG[1]) + 64:_cluster(BIG[1]) + 512] = bytes(448)     # ends there; what follows is from before
    _, rows, _, idx = _built(BadDisk(bytes(data)), tmp_path)
    assert "/BIG/F15" in rows and "/BIG/F16" not in rows and not idx.unreadable()


def test_a_fat_root_that_holds_nothing_is_said(tmp_path):
    _, rows, _, idx = _built(_damaged(_fat32(), _cluster(2), "zeros"), tmp_path)
    assert set(rows) == {"/"} and "other clusters are in use" in idx.unreadable()["/"]


def test_a_broken_chain_gives_the_folder_up_to_the_break(tmp_path):
    data = _fat32()
    _link(data, [BIG[1], 0])                                # both FATs
    _, rows, _, idx = _built(BadDisk(bytes(data)), tmp_path)
    assert "/BIG/F29" in rows and "/BIG/F30" not in rows and "breaks after 2 cluster" in idx.unreadable()["/BIG"]


@pytest.mark.parametrize("how", HOW)
def test_a_damaged_sector_of_an_exfat_folder_costs_what_lies_in_it(tmp_path, how):
    whole = _built(BadDisk(bytes(_image("exfat"))), tmp_path)[1]
    for at in (MANY, MANY + 512, MANY + 7 * 512):
        _, rows, said, idx = _built(_damaged(_image("exfat"), at, how), tmp_path)
        gone = set(whole) - set(rows)
        assert 4 <= len(gone) <= 7 and all(path.startswith("/many/") for path in gone)
        assert "in part" in idx.unreadable()["/many"] and "/many" in said
        assert ("cannot be read" in idx.unreadable()["/many"]) == (how == "unreadable")
        assert ("zeros or hold" in idx.unreadable()["/many"]) == (how == "zeros")


@pytest.mark.parametrize("how", HOW)
def test_a_damaged_exfat_root_is_said_of_the_volume(tmp_path, how):
    volume, rows, said, _ = _built(_damaged(_image("exfat"), 0x203000, how), tmp_path)
    assert "opened without all of its root folder" in volume.trouble and "not read, all of its root folder" in said
    assert any(path.startswith("/many/") for path in rows) or how == "unreadable" and rows


def test_an_exfat_name_that_was_changed_fails_its_checksum(tmp_path):
    data = _image("exfat")
    data[MANY + 64 + 2] ^= 1                                # a letter of the first file's name
    _, rows, _, idx = _built(BadDisk(bytes(data)), tmp_path)
    assert "1 of its entry sets fail their checksum" in idx.unreadable()["/many"]


def test_an_exfat_chain_that_breaks_gives_the_folder_up_to_the_break(tmp_path):
    data = _image("exfat")
    struct.pack_into("<I", data, 0x100000 + 4 * 46, 0)      # /many: clusters 13, 46, 79, ...
    _, rows, _, idx = _built(BadDisk(bytes(data)), tmp_path)
    assert 50 < sum(path.startswith("/many/") for path in rows) < 80
    assert "first 2 cluster(s) only" in idx.unreadable()["/many"]


def test_an_exfat_fat_that_cannot_be_read_costs_the_clusters_after_the_first(tmp_path):
    volume, rows, _, idx = _built(_damaged(_image("exfat"), 0x100000, "unreadable"), tmp_path)
    assert "FAT cannot be read at cluster" in volume.trouble
    assert 20 < sum(path.startswith("/many/") for path in rows) < 40
    assert "first 1 cluster(s) only" in idx.unreadable()["/many"]


def test_what_an_unreadable_bitmap_would_say_is_not_known(tmp_path):
    whole = _built(BadDisk(bytes(_image("exfat-deleted-dirs"))), tmp_path)[1]
    _, rows, _, _ = _built(_damaged(_image("exfat-deleted-dirs"), 0x20000, "unreadable"), tmp_path)
    assert whole["/gone dir"]["deleted"] and "cannot be read there" not in whole["/gone dir"]["ntfs"]
    assert "cannot be read there" in rows["/gone dir"]["ntfs"]


class Once(BadDisk):
    """Request number `fail` of those made once `armed` gets no answer; every request from it on, with `ever`."""

    fail, ever, armed, asked = None, False, False, 0

    def read(self, n=-1):
        if self.armed:
            self.asked += 1
            if self.asked == self.fail or self.ever and self.fail and self.asked > self.fail:
                raise RemoteError("example.org did not answer in time")
        return super().read(n)


def _listing(data, folder, fail=None, ever=False):
    disk = Once(bytes(data))
    volume = next(v for v in volumes(disk) if v.fs_type)
    disk.fail, disk.ever, disk.armed = fail, ever, True
    OPEN.append(build_index(volume, disk, folder / f"{len(OPEN)}.sqlite", log=lambda text: None))
    # by path: a folder asked for once more at the end of the build comes after the others, its rows numbered later
    rows = [tuple(r)[1:] for r in OPEN[-1].db.execute("SELECT * FROM entries ORDER BY path, ref")]
    return rows, OPEN[-1].unreadable(), disk.asked


@pytest.mark.parametrize("name", ["fat", "exfat", "exfat-deleted-dirs"])
def test_a_request_that_fails_never_makes_a_listing_short(tmp_path, monkeypatch, name):
    monkeypatch.setattr(indexmod, "DIR_RETRY_WAITS", (0, 0))
    data = _image(name) if name != "fat" else _fat32()
    if name == "fat":                                       # a deleted file, which asks the FAT too
        slot = _cluster(BIG[0]) + 5 * 32
        data[slot:slot + 32] = b"\xe5" + _entry(b"F03", 0x20, 110, 700)[1:]
    rows, unread, asked = _listing(data, tmp_path)
    assert asked > 5 and not unread
    short = 0
    for fail in range(1, asked + 1):
        try:
            assert _listing(data, tmp_path, fail)[:2] == (rows, {})     # asked again
        except RemoteError:
            pass
        try:
            found, unread, _ = _listing(data, tmp_path, fail, ever=True)
        except RemoteError:
            continue
        short += 1
        assert found == rows or unread
    assert short


class Counted(BadDisk):
    failed = 0

    def read(self, n=-1):
        try:
            return super().read(n)
        except OSError:
            self.failed += 1
            raise


@pytest.mark.parametrize("name, module, at, size, folder, first", [
    ("exfat", exfat, MANY + 512, 3584, "/many", "/many/"),
    ("fat", fatfix, _cluster(BIG[1]), 7 * 512, "/BIG", "/BIG/F13")])
def test_reads_that_fail_are_charged_to_a_volume_not_to_a_place(tmp_path, monkeypatch, name, module, at, size, folder, first):
    """The parts that cannot be read are joined, so one place of a large cluster was thousands of reads."""
    data = _fat32() if name == "fat" else _image(name)
    left = Counted(bytes(data), range(at, at + size))
    all_tried = _built(left, tmp_path)[3].unreadable()[folder]
    assert "not looked at" not in all_tried
    monkeypatch.setattr(module, "MAX_FAILED", 4)
    few = Counted(bytes(data), range(at, at + size))
    _, rows, _, idx = _built(few, tmp_path)
    assert few.failed < left.failed and few.failed <= 2 * (4 + 1) + 4           # the volume is opened twice
    assert "it was not looked at: too many reads of this volume's folders failed" in idx.unreadable()[folder]
    assert any(path.startswith(first) for path in rows)


def test_a_piece_is_not_divided_past_the_budget():
    disk = Counted(bytes(1 << 20), range(4096, 1 << 20))
    budget = damaged.Budget(20)
    data, bad = damaged.around(disk, 0, 1 << 20, budget)
    assert disk.failed == 20 and budget.spent and len(data) == 1 << 20
    assert bad == [(4096, 1 << 20)] and 4096 <= budget.stopped < 1 << 16
    damaged.around(disk, 0, 512, budget)
    assert budget.stopped is None and disk.failed == 20             # what can be read still is
    assert damaged.around(disk, 0, 8192, budget)[1] == [(0, 8192)] and disk.failed == 21


def test_a_bitmap_given_up_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(exfat, "MAX_FAILED", 1)
    _, rows, _, _ = _built(_damaged(_image("exfat-deleted-dirs"), 0x20000, "unreadable"), tmp_path)
    assert "was not looked at" in rows["/gone dir"]["ntfs"]


def test_a_place_neither_fat_has_is_asked_for_once():
    disk = Counted(bytes(_fat32()))
    fs = next(v for v in volumes(disk) if v.fs_type).fs
    asked = []

    def gone(self, n=-1):
        asked.append(n)
        raise OSError(5, "bad")
    for table in (fs.fat.fh.first, fs.fat.fh.second):
        table.read = gone.__get__(table)
        table._fh = SimpleNamespace(seek=lambda at: None, read=gone.__get__(table))
    for cluster in range(20, 40):
        with pytest.raises(OSError):
            fs.fat.get(cluster)
    assert len(asked) <= 4


def test_a_first_fat_given_up_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(damaged, "MAX_FAILED", 1)
    _, rows, said, _ = _built(_damaged(_fat32(), FAT1, "unreadable"), tmp_path)
    assert "/BIG/F61" in rows and "a part of the first FAT was not looked at" in said
