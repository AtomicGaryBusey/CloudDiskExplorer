"""FAT and exFAT volumes with a damaged part (cdexp/bootcopy.py, fatfix.py, fatdeleted.py, exfat.py): the copies these
file systems keep are read, a folder loses only what lies in the damage, and what was lost is said."""

import errno
import gzip
import io
import json
import random
import struct
from types import SimpleNamespace

import pytest
from dissect.util.stream import RangeStream

from cdexp import cli, damaged, exfat, exfatcheck, fatcheck, fatdeleted, fatfix, files, index as indexmod, unnamed
from cdexp.blob import RemoteError
from cdexp.disk import SubFile, volumes
from cdexp.index import build_index
from cdexp.unread import NO_SHORT_ENTRY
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
        assert files.second_fat(volume, rows["/BIG/F13"]) is None
        assert files.second_fat(volume, rows["/BIG"]) == ((4, 4) if sector == 0 else None)   # its own chain: 100 to 106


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


@pytest.mark.parametrize("followed", [False, True])
def test_a_long_name_whose_other_entry_was_overwritten_is_not_an_empty_file_of_1980(tmp_path, monkeypatch, capsys, followed):
    """The sector after the one with the long name, as zeros: the file was one of 0 bytes, changed on 1980-01-01, and
    nothing was said of it (2026-12-29). `followed`: more entries come after that sector."""
    data = _image("floppy-1440")
    row = _built(BadDisk(bytes(data)), tmp_path)[1]["/A long file name.txt"]
    at = row["ref"]
    assert at % 512 == 0 and data[at - 32 + 11] == 0x0F
    data[at:at + 512] = bytes(512)
    if followed:
        data[at + 512:at + 544] = _entry(b"LATER   TXT", 0x20, 0)
    volume, rows, said, index = _built(BadDisk(bytes(data)), tmp_path)
    row = rows["/A long file name.txt"]
    assert (row["kind"], row["size"], row["mtime"], row["btime"], row["atime"]) == ("other", 0, None, None, None)
    assert json.loads(row["ntfs"])["recovery_note"] == NO_SHORT_ENTRY
    assert index.unreadable()["/"].startswith("in part: ") and ("/LATER.TXT" in rows) is followed
    assert ("it ends inside a long name" in index.unreadable()["/"]) is not followed
    assert "(e.g. /A long file name.txt: the 8.3 entry" in said
    with pytest.raises(files.ContentsUnavailable, match="its size, times and contents are not known"):
        files.open_entry(volume, row)
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    (tmp_path / "v.img").write_bytes(data)
    cli.main(["stat", str(tmp_path / "v.img"), "/A long file name.txt"])
    out = capsys.readouterr().out
    assert NO_SHORT_ENTRY in out and "1980" not in out


def test_the_api_gives_the_note_of_an_entry_that_was_lost(env, server, monkeypatch):  # noqa: F811
    """The index had the note and `stat` gave it, but the API gave notes only for a list of file systems, without FAT (found by
    the MCP server's session, 2026-12-29). A second note took the place of the first."""
    data = _image("floppy-1440")
    at = next(r["ref"] for path, r in _built(BadDisk(bytes(data)), env)[1].items() if path == "/A long file name.txt")
    data[at:at + 512] = bytes(512)
    (env / "lost83.img").write_bytes(data)
    server.json("POST", "/api/disks", {"name": "lost83", "url": str(env / "lost83.img")}, expect=201)
    label = next(v["label"] for v in server.json("GET", "/api/disks/lost83")["volumes"] if v["fs_type"] == "fat")
    job = server.json("POST", vol_url("lost83", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    listed = {e["path"]: e for e in server.json("GET", vol_url("lost83", label, "ls", path="/"))}

    def entry(path="/A long file name.txt"):
        return server.json("GET", vol_url("lost83", label, "entry", path=path))
    assert listed["/A long file name.txt"]["entry_note"] == entry()["entry_note"] == NO_SHORT_ENTRY
    other = next(path for path, e in listed.items() if e["kind"] == "file")
    assert not listed[other].get("entry_note") and not entry(other).get("entry_note")
    monkeypatch.setattr(files, "damage_passed_said", lambda volume, row: "read past damage")
    assert entry()["entry_note"] == f"{NO_SHORT_ENTRY}; read past damage" and entry(other)["entry_note"] == "read past damage"
    for said in (NO_SHORT_ENTRY, NO_SHORT_ENTRY[4:40]):             # said there already, whole or as a part of it
        monkeypatch.setattr(files, "damage_passed_said", lambda volume, row, said=said: said)
        assert entry()["entry_note"] == NO_SHORT_ENTRY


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


@pytest.mark.parametrize("name, module, at, size, folder, first, limit", [
    ("exfat", exfat, MANY + 512, 3584, "/many", "/many/", 4),
    ("fat", fatfix, _cluster(BIG[1]), 7 * 512, "/BIG", "/BIG/F13", 2)])
def test_reads_that_fail_are_charged_to_a_volume_not_to_a_place(tmp_path, monkeypatch, name, module, at, size, folder, first,
                                                                          limit):
    """The parts that cannot be read are joined, so one place of a large cluster was thousands of reads."""
    data = _fat32() if name == "fat" else _image(name)
    left = Counted(bytes(data), range(at, at + size))
    all_tried = _built(left, tmp_path)[3].unreadable()[folder]
    assert "not looked at" not in all_tried
    monkeypatch.setattr(module, "MAX_FAILED", limit)
    few = Counted(bytes(data), range(at, at + size))
    _, rows, _, idx = _built(few, tmp_path)
    assert few.failed < left.failed and few.failed <= 2 * (limit + 1) + limit           # the volume is opened twice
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
    assert damaged.around(disk, 0, 1 << 20, budget)[1][-1][1] == 1 << 20 and disk.failed == 21     # a read for the rest


def test_a_bad_sector_is_asked_for_once_whatever_names_it():
    """Each folder that named one damaged place had it read again, sector by sector, and past the budget a read each still
    (the Daybreak review, 2026-12-25)."""
    whole = bytes(range(256)) * 512
    disk, budget = Counted(whole, range(8192, 12288)), damaged.Budget(100)
    first = damaged.around(disk, 0, 65536, budget)
    assert first[1] == [(8192, 12288)] and first[0] == whole[:8192] + bytes(4096) + whole[12288:65536]
    failed, left = disk.failed, budget.left
    for _ in range(3):
        assert damaged.around(disk, 0, 65536, budget) == first          # what lies beside it is still read
        assert damaged.around(disk, 8192, 4096, budget) == (bytes(4096), [(8192, 12288)])
        assert damaged.around(disk, 12288, 512, budget)[1] == []        # up to it, and from its end on
        assert damaged.around(disk, 7680, 512, budget)[1] == []
    chain = SimpleNamespace(runlist=[(24, 1), (16, 2)], _fh=disk, size=1536, block_size=512)    # through a file's runs
    assert damaged.around(chain, 0, 1536, budget)[1] == [(512, 1536)]
    assert disk.failed == failed and budget.left == left and not budget.spent
    again = damaged.around(Counted(whole, range(512)), 0, 1024, budget)
    assert again[1] == [(0, 512)] and budget.left < left                # another stream's bytes are its own


def test_a_read_in_two_sectors_does_not_make_the_good_one_bad():
    """The commit security review, 2026-12-25: the whole of a short read was remembered as bad."""
    disk, budget = Counted(b"\x07" * 4096, range(512)), damaged.Budget(100)
    assert damaged.around(disk, 511, 2, budget) == (b"\0\x07", [(511, 512)])
    assert damaged.around(RangeStream(disk, 100, 2000), 200, 300, budget)[1] == [(200, 500)]    # in one sector of the stream
    assert damaged.around(disk, 512, 512, budget) == (b"\x07" * 512, [])                         # and in two of the disk
    # whatever is asked for, and in whatever order, only bytes of a bad sector are ever given as bad
    class Bad(io.BytesIO):
        def read(self, n=-1):
            if {0, 3, 4, 9, 40} & set(range(self.tell() // 512, (self.tell() + n - 1) // 512 + 1)):
                raise OSError(errno.EIO, "bad sector")
            return super().read(n)

    pick, disk, budget = random.Random(7), Bad(b"\x07" * 65536), damaged.Budget(1 << 16)
    for _ in range(3000):
        at = pick.randrange(65000) if pick.random() < 0.3 else pick.randrange(6000)
        data, bad = damaged.around(disk, at, min(pick.choice((1, 2, 300, 512, 700, 5000)), 65536 - at), budget)
        lost = {n for start, end in bad for n in range(start, end)}
        assert all((at + n in lost) == (byte == 0) for n, byte in enumerate(data)) and \
            {n // 512 for n in lost} <= {0, 3, 4, 9, 40}


def test_nothing_is_read_past_twice_the_budget():
    disk, budget = Counted(bytes(1 << 20), range(0, 1 << 20)), damaged.Budget(4)
    for at in range(0, 64 * 4096, 4096):
        damaged.around(disk, at, 4096, budget)
    assert disk.failed == 8 and budget.ended and "after 8 nothing more was read" in budget.note()
    assert damaged.around(disk, 1 << 19, 1024, budget) == (bytes(1024), [(1 << 19, (1 << 19) + 1024)])
    assert budget.stopped == 1 << 19 and disk.failed == 8
    assert "nothing more" not in damaged.Budget(4).note()


def test_dividing_a_piece_at_what_is_known_ends_too():
    disk, budget = Counted(bytes(1 << 16), range(512, 1024)), damaged.Budget(20)
    damaged.around(disk, 0, 1 << 16, budget)
    failed = disk.failed
    for _ in range(100):
        damaged.around(disk, 0, 1 << 16, budget)
    assert budget.spent and budget.divided <= 0 and disk.failed == failed


def test_the_places_known_to_be_bad_are_joined():
    budget, stream = damaged.Budget(9), object()
    for at in (4096, 0, 1024, 512, 8192, 3584):
        budget.failed(stream, at, 512)
    assert budget._known[id(stream)][1:] == ([0, 3584, 8192], [1536, 4608, 8704])
    for at, size, known in ((1536, 2048, None), (0, 1536, 1536), (0, 2048, 0), (4600, 100, 0), (8704, 9, None)):
        if known is None:
            budget.ask(stream, at, size)
        else:
            with pytest.raises(damaged._Known) as found:
                budget.ask(stream, at, size)
            assert found.value.size == known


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


# -- check-volume goes on past what cannot be read ---------------------------------------------------------------

class BadPlaces(BadDisk):
    """An image with several places that cannot be read."""

    def __init__(self, data, places, **more):
        super().__init__(bytes(data), **more)
        self.places = places

    def read(self, n=-1):
        at = self.tell()
        end = self.size if n is None or n < 0 else at + n
        for place in self.places:
            if at < place.stop and place.start < end:
                raise self.error(max(at, place.start))
        return super().read(n)


def _sector(at: int) -> range:
    return range(at, at + 512)


def _checked(data, *places, **more):
    """(findings, coverage) of the volume in `data`, those places of the disk not readable."""
    disk = BadPlaces(data, [], **more)
    volume = next(v for v in volumes(disk) if v.fs_type)
    disk.places = places
    return (fatcheck if volume.fs_type == "fat" else exfatcheck).check(volume.fh)


def _of(findings, kind):
    return [f for f in findings if f["check"] == kind]


def test_the_check_takes_a_damaged_fats_entries_from_the_other():
    data = _fat32()
    whole, coverage = _checked(data)
    assert not _of(whole, "chain") and not _of(whole, "unread")
    findings, after = _checked(data, _sector(FAT1 + 512))
    (unread,) = _of(findings, "unread")
    assert unread["detail"] == f"512 bytes of FAT 1, from volume byte {FAT1 + 512 - AT}, cannot be read: entries there " \
                               f"are taken from FAT 2"
    assert [f for f in findings if f is not unread] == whole and after == coverage
    findings, after = _checked(data, _sector(FAT2 + 512))
    assert "of FAT 2, " in _of(findings, "unread")[0]["detail"] and after == coverage


def test_a_chain_through_a_damaged_part_of_both_fats_is_not_followed_and_nothing_is_called_lost():
    findings, coverage = _checked(_fat32(), _sector(FAT1 + 512), _sector(FAT2 + 512))
    (chain,) = _of(findings, "chain")
    assert chain["path"] == "/BIG/F61" and "cannot be followed past cluster 200, whose FAT entry cannot be read" in \
        chain["detail"]
    lost = [f for f in _of(findings, "lost")]
    assert [f["severity"] for f in lost] == ["note"] and "cluster 300 (volume byte" in lost[0]["detail"]
    assert "not said to be lost, as 1 chain(s) could not be followed to their end" in lost[0]["detail"]
    assert coverage["clusters in use that no file reaches"].startswith("not known: 1 chain(s)")
    assert coverage["clusters whose FAT entry cannot be read"] == 128 and "128 not known" in coverage["free clusters"]
    assert any("the entries of 128 cluster(s) are not known" in f["detail"] for f in _of(findings, "unread"))
    assert not _of(findings, "fat-copies")


def test_a_file_whose_whole_size_was_found_is_not_a_broken_chain():
    data = _fat32()
    struct.pack_into("<I", data, _cluster(BIG[3]) + 15 * 32 + 28, 512)      # F61: one cluster's bytes, and one cluster
    _link(data, [200])
    struct.pack_into("<I", data, FAT1 + 1200, 0), struct.pack_into("<I", data, FAT2 + 1200, 0)
    findings, coverage = _checked(data, _sector(FAT1 + 512), _sector(FAT2 + 512))
    assert not _of(findings, "chain") and coverage["clusters in use that no file reaches"] == 0


@pytest.mark.parametrize("damaged_part, files", [(1, 46), (3, 46)])
def test_a_folder_that_cannot_be_read_whole_costs_only_what_lies_there(damaged_part, files):
    whole, before = _checked(_fat32())
    at = _cluster(BIG[damaged_part])
    findings, coverage = _checked(_fat32(), _sector(at))
    (unread,) = _of(findings, "unread")
    assert unread["path"] == "/BIG" and f"512 bytes of the folder, from volume byte {at - AT}, " in unread["detail"]
    assert coverage["entries walked"] == before["entries walked"] - 16
    lost = _of(findings, "lost")
    if damaged_part == 3:                       # F61's name was there: its clusters are in use, and not lost
        assert [f["severity"] for f in lost] == ["note"] and "cluster 200 (volume byte" in lost[0]["detail"]
        assert "1 folder(s) could not be read whole" in lost[0]["detail"]
    else:
        assert not lost
    assert coverage["clusters in use that no file reaches"] == "not known: 1 folder(s) could not be read whole"


def test_a_folder_whose_own_folder_was_not_read_is_a_note_with_its_names():
    data = _fat32()
    root = _cluster(2)
    findings, _ = _checked(data, _sector(root))
    folder = next(f for f in _of(findings, "lost-directory") if f"at cluster {BIG[0]} " in f["detail"])
    assert folder["severity"] == "note" and "no other that was read reaches" in folder["detail"]
    assert folder["path"] == f"(directory at cluster {BIG[0]})" and "F00 (0 bytes)" in folder["detail"]
    assert "Its folder may be among what was not read: 1 folder(s)" in folder["detail"]
    assert not [f for f in findings if "lost" in f["check"] and f["severity"] != "note"]


def test_copies_of_the_boot_sector_and_fsinfo_that_cannot_be_read_are_said():
    findings, coverage = _checked(_fat32(), _sector(AT + 6 * 512), _sector(AT + 512))
    said = [f["detail"] for f in _of(findings, "unread")]
    assert len(said) == 2 and "backup boot sector (sector 6)" in said[0] and "FSInfo sector (sector 1)" in said[1]
    assert not _of(findings, "boot") and not _of(findings, "fsinfo")
    assert coverage["backup boot sector"] == "sector 6, cannot be read"


@pytest.mark.parametrize("bits", [12, 16, 32])
@pytest.mark.parametrize("gap", [(0, 512), (512, 1024), (1024, 1536), (512, 1536)])
def test_the_entries_a_damaged_sector_touches_are_the_unread_ones(bits, gap):
    fat = fatcheck.Fat.__new__(fatcheck.Fat)
    fat.bits, fat.end = bits, 1000
    fat._table_bytes = lambda number: (bytes(4096), damaged.Gaps([gap]))
    table, _ = fat.table(0)
    unread = {c for c in range(fat.end) if table[c] == fatcheck.UNREAD}
    size = {12: 2, 16: 2, 32: 4}[bits]
    assert unread == {c for c in range(fat.end) if c * bits // 8 < gap[1] and c * bits // 8 + size > gap[0]}


def _exfat_places(data):
    fs = exfat.ExFAT(io.BytesIO(bytes(data)))
    return fs, fs.cluster_offset(fs._bitmap_at[0]), fs.cluster_offset(fs.root_cluster)


def test_the_check_of_exfat_goes_on_without_its_bitmap():
    data = _image("exfat")
    whole, before = _checked(data)
    _, bitmap, _ = _exfat_places(data)
    findings, coverage = _checked(data, _sector(bitmap))
    (unread,) = _of(findings, "unread")
    assert "of the allocation bitmap, from volume byte" in unread["detail"] and \
        "is not known" in unread["detail"]
    assert coverage["entry sets walked"] == before["entry sets walked"] > 300
    assert "not known" in coverage["clusters in use (bitmap)"]
    assert not _of(findings, "bitmap") and not _of(findings, "lost") and not _of(findings, "percent")


def test_an_exfat_folder_that_cannot_be_read_whole_costs_only_what_lies_there():
    data = _image("exfat")
    _, before = _checked(data)
    findings, coverage = _checked(data, _sector(MANY + 1024))
    (unread,) = _of(findings, "unread")
    assert f"512 bytes of the folder, from volume byte {MANY + 1024}, " in unread["detail"]
    gone = before["entry sets walked"] - coverage["entry sets walked"]
    assert 1 <= gone <= 8                       # a set has three entries or more, a sector sixteen entries
    assert not [f for f in _of(findings, "entry-set") if "SetChecksum" in f["detail"] or "NameHash" in f["detail"]]
    assert all(f["severity"] == "note" for f in _of(findings, "lost"))
    assert coverage["clusters in use that nothing reaches"] == "not known: 1 folder(s) could not be read whole"


def test_the_check_of_exfat_goes_on_past_a_root_or_a_fat_that_cannot_be_read():
    data = _image("exfat")
    fs, _, root = _exfat_places(data)
    findings, coverage = _checked(data, _sector(root))
    assert "of the root directory" in _of(findings, "unread")[0]["detail"] and "entry sets walked" in coverage
    assert "no readable allocation bitmap" in _of(findings, "bitmap")[0]["detail"]
    at, = struct.unpack_from("<I", data, 80)
    findings, coverage = _checked(data, _sector(at * 512))
    assert "bytes of the FAT, from volume byte" in _of(findings, "unread")[0]["detail"]
    assert any(f["path"] == "/" and "whose FAT entry cannot be read" in f["detail"] for f in _of(findings, "chain"))
    assert coverage["clusters in use that nothing reaches"].startswith("not known: ") and coverage["entry sets walked"]


@pytest.mark.parametrize("name", ["fat32-names", "exfat"])
def test_a_source_that_does_not_answer_still_ends_the_check(name):
    data = _image(name)
    at = FAT1 if name == "fat32-names" else MANY
    with pytest.raises(RemoteError):
        _checked(data, _sector(at), error=lambda at: RemoteError("the source did not answer"))


def test_gaps_are_joined_and_asked_for_by_place():
    gaps = damaged.Gaps([(1024, 1536), (0, 512), (512, 600)])
    assert gaps.parts == [(0, 600), (1024, 1536)] and gaps.size == 1112
    assert [gaps.over(*at) for at in ((0, 1), (599, 601), (600, 1024), (1000, 1025), (1535, 1536), (1536, 1600))] == \
        [True, True, False, True, True, False]
    assert not damaged.Gaps([]) and not damaged.Gaps([]).over(0, 1 << 40)


def test_nothing_past_the_end_of_a_range_is_read():
    """The commit security review: a place past the end made the size negative, and all that follows was read."""
    asked = []

    class Under(io.BytesIO):
        def read(self, n=-1):
            asked.append(n)
            return super().read(n)

    volume = RangeStream(Under(b"v" * 4096 + b"another volume's" * 512), 0, 4096)
    assert damaged.exact(volume, 8192, 512) == b"" and damaged.exact(volume, 4096, 512) == b"" and not asked
    assert damaged.exact(volume, 3840, 512) == b"v" * 256 and asked == [256]
    assert damaged.exact(volume, 0, -1) == b"" and damaged.exact(volume, -512, 512) == b""
    data, gaps = damaged.pieces(volume, [8192, 0], 512, damaged.Budget(9))
    assert data == b"v" * 512 and not gaps


def test_no_more_of_a_long_chain_is_read_than_the_length_needs():
    """The commit security review: the up-case table's length said 1 KiB, and its chain went through the volume."""
    data = _image("exfat")
    fs = exfat.ExFAT(io.BytesIO(bytes(data)))
    root = fs.cluster_offset(fs.root_cluster)
    at = next(at for at in range(root, root + fs.cluster_size, 32) if data[at] == 0x82)
    first, = struct.unpack_from("<I", data, at + 20)
    fat, = struct.unpack_from("<I", data, 80)
    chain = [first] + list(range(fs.cluster_count - 200, fs.cluster_count))
    for this, after in zip(chain, chain[1:] + [0xFFFFFFFF]):
        struct.pack_into("<I", data, fat * 512 + 4 * this, after)
    struct.pack_into("<Q", data, at + 24, 1024)
    far, read = fs.cluster_offset(chain[1]), []

    class Counted(BadDisk):
        def read(self, n=-1):
            if self.tell() >= far:
                read.append(self.tell())
            return super().read(n)

    volume = next(v for v in volumes(Counted(bytes(data))) if v.fs_type)
    del read[:]
    findings, _ = exfatcheck.check(volume.fh)
    assert any("goes on past the" in f["detail"] and f["path"] == "(up-case table)" for f in _of(findings, "chain"))
    assert not read


def test_stat_hashes_and_the_details_say_the_second_fat_was_read(server, env, tmp_path, capsys):  # noqa: F811
    """F61's chain needs the FAT's sector 1, the folder BIG's its sector 0; F13 has no clusters."""
    said = {}
    for sector in (0, 1):
        data = _fat32()
        data[FAT1 + sector * 512:FAT1 + (sector + 1) * 512] = bytes(512)
        image = env / f"damaged{sector}.img"
        image.write_bytes(data)
        for path in ("/BIG", "/BIG/F61", "/BIG/F13"):
            cli.main(["stat", str(image), path])
            said[sector, path] = "second FAT" in capsys.readouterr().out
        name = f"t{sector}"
        server.json("POST", "/api/disks", {"name": name, "url": str(image)}, expect=201)
        label = next(v["label"] for v in server.json("GET", f"/api/disks/{name}")["volumes"] if v["fs_type"] == "fat")
        job = server.json("POST", vol_url(name, label, "index"), {}, expect=202)["job"]
        assert job is None or server.wait_job(job["id"])["status"] == "done"
        for path in ("/BIG", "/BIG/F61", "/BIG/F13"):
            note = server.json("GET", vol_url(name, label, "entry", path=path)).get("entry_note") or ""
            assert ("second FAT" in note) == said[sector, path], (sector, path)
            assert not note or ("which entries are the folder's" in note) == (path == "/BIG")
    assert [where for where, found in said.items() if found] == [(0, "/BIG"), (1, "/BIG/F61")]
    known = tmp_path / "set.txt"
    known.write_text("d41d8cd98f00b204e9800998ecf8427e\n", encoding="utf-8")
    capsys.readouterr()
    cli.main(["hashset", str(env / "damaged1.img"), "--known-good", str(known), "--show", "all", "--format", "json"])
    notes = {r["path"]: r["note"] for r in map(json.loads, capsys.readouterr().out.splitlines())}
    assert "1 of the 1 links of this file's cluster chain" in notes["/BIG/F61"]
    assert not any("second FAT" in (note or "") for path, note in notes.items() if path != "/BIG/F61")


def _findings_of(data, kind="fat") -> list:
    volume = next(v for v in volumes(data if isinstance(data, BadDisk) else BadDisk(bytes(data))) if v.fs_type)
    return (fatcheck if kind == "fat" else exfatcheck).check(volume.fh)[0]


def _words(findings, kind) -> str:
    return "\n".join(f"{f['path']}: {f['detail']}" for f in findings if f["check"] == kind)


def test_check_volume_goes_on_after_a_sector_of_zeros_as_the_listing_does():
    """It ended the folder there: F61, which `ls` lists, had its clusters said to be reached by nothing."""
    assert not _words(_findings_of(_fat32()), "folder") + _words(_findings_of(_fat32()), "lost")
    found = _findings_of(_damaged(_fat32(), _cluster(BIG[1]), "zeros"))
    assert "/BIG: bytes 512 to 1024 of it are zeros" in _words(found, "folder")
    assert "cluster 200" not in _words(found, "lost")


def test_check_volume_names_the_folders_whose_end_can_be_a_lost_sector():
    found = _findings_of(_damaged(_fat32(), _cluster(BIG[3]), "zeros"))
    assert "cluster 200" in _words(found, "lost")
    said = _words(found, "folder")
    assert "in 1 folder(s)" in said and said.endswith("/BIG") and [
        f["severity"] for f in found if f["check"] == "folder"] == ["note"]
    data = _fat32()                                         # the same end, with nothing lost: it only ends there
    data[_cluster(BIG[3]):_cluster(BIG[3]) + 512] = bytes(512)
    _link(data, [200, 0])
    _link(data, [300, 0])
    for fat in (FAT1, FAT2):
        struct.pack_into("<2I", data, fat + 4 * 200, 0, 0)
        struct.pack_into("<I", data, fat + 4 * 300, 0)
    assert not _words(_findings_of(data), "folder") + _words(_findings_of(data), "lost")


def test_check_volume_does_not_take_what_it_cannot_read_for_a_folder_s_end():
    found = _findings_of(_damaged(_fat32(), _cluster(BIG[1]), "unreadable"))
    assert "/BIG: 512 bytes of the folder" in _words(found, "unread") and "cluster 200" not in _words(found, "lost")
    assert not _words(found, "folder")


def test_what_cannot_be_read_ends_no_exfat_folder_either():
    found = _findings_of(_damaged(_image("exfat"), MANY + 512, "unreadable"), "exfat")
    assert _words(found, "unread") and "of it are zeros" not in _words(found, "folder")


def test_check_volume_goes_on_after_a_sector_of_zeros_on_exfat():
    whole = _findings_of(_image("exfat"), "exfat")
    assert not _words(whole, "folder") + _words(whole, "lost")
    found = _findings_of(_damaged(_image("exfat"), MANY + 512, "zeros"), "exfat")
    assert "/many: bytes 512 to 1024 of it are zeros" in _words(found, "folder")
    lost = _words(found, "lost")                               # the few files that sector named, not the hundreds after it
    assert not lost or int(lost.split(" cluster(s)")[0].split()[-1]) < 20


def test_check_volume_names_the_exfat_folders_whose_end_can_be_a_lost_sector():
    data = _image("exfat")
    fs = next(v for v in volumes(BadDisk(bytes(data))) if v.fs_type).fs
    folder = next(e for e in fs.directory() if e.name == "many")
    clusters, held = fs._folder_bytes(folder, [])
    used = next(at for at in range(0, len(held), 32) if not held[at])
    start = (used - 1) // 512 * 512                         # the last sector that has entries
    at = fs.cluster_offset(clusters[start // fs.cluster_size]) + start % fs.cluster_size
    found = _findings_of(_damaged(data, at, "zeros"), "exfat")
    assert _words(found, "lost")
    assert "/many" in _words(found, "folder") and "each empty one" in _words(found, "folder")


def test_only_a_whole_sector_of_zeros_can_be_a_lost_one():
    entry = _entry(b"F", 0x20, 0)
    for data, named in ((entry * 16 + bytes(512), 1), (entry * 16 + bytes(32) + entry * 15, 0),
                        (entry * 15 + bytes(544), 0), (entry * 16, 0)):
        ends = damaged.Ends()
        ends.met("/a", data, fatdeleted.past_ends(bytearray(data))[2])
        assert len(ends.folders) == named
    for n in range(30):
        ends.met(f"/{n}", bytes(512), 0)
    assert "in 30 folder(s)" in ends.said() and ends.said().endswith("/19 and 10 more")


MISSING = "in use, and nothing that is listed names them, so names can be missing: "


def _problems(disk, folder) -> list:
    return [p for p in json.loads(_built(disk, folder)[3].meta().get("problems") or "[]") if "names are missing" in p or MISSING in p]


def _last_sector_of_many(data) -> int:
    fs = next(v for v in volumes(BadDisk(bytes(data))) if v.fs_type).fs
    clusters, held = fs._folder_bytes(next(e for e in fs.directory() if e.name == "many"), [])
    start = (next(at for at in range(0, len(held), 32) if not held[at]) - 1) // 512 * 512
    return fs.cluster_offset(clusters[start // fs.cluster_size]) + start % fs.cluster_size


def test_the_index_says_that_the_end_of_a_folder_can_be_lost(tmp_path):
    """The names of a folder's last sector were gone from the listing, and only check-volume said that they can be (2026-12-29)."""
    whole = _fat32()
    assert not _problems(BadDisk(bytes(whole)), tmp_path)
    (said,) = _problems(_damaged(whole, _cluster(BIG[3]), "zeros"), tmp_path)       # F61's name, which has a chain
    assert said.startswith("1 chain(s) of clusters are " + MISSING) and "in 1 folder(s)" in said and "/BIG" in said
    data = _fat32()                                 # the folder ends so and nothing is lost: it only ends there
    data[_cluster(BIG[3]):_cluster(BIG[3]) + 512] = bytes(512)
    for fat in (FAT1, FAT2):
        for cluster in (200, 300):
            struct.pack_into("<I", data, fat + 4 * cluster, 0)
    assert not _problems(BadDisk(bytes(data)), tmp_path)
    data = _fat32()                                 # a chain that nothing names, and no folder that ends so: check-volume's to say
    _link(data, [400])
    assert not _problems(BadDisk(bytes(data)), tmp_path)


def test_an_entry_taken_from_the_second_fat_is_no_lost_chain(tmp_path):
    data = _fat32()
    data[_cluster(BIG[3]):_cluster(BIG[3]) + 512] = bytes(512)
    for fat in (FAT1, FAT2):
        struct.pack_into("<I", data, fat + 4 * 300, 0)
        struct.pack_into("<I", data, fat + 4 * 200, 0)
    struct.pack_into("<I", data, FAT1 + 4 * BIG[0], 0)      # the first FAT's entry of BIG leads nowhere: its next cluster has a name
    assert not _problems(BadDisk(bytes(data)), tmp_path)


def test_the_index_says_it_of_exfat_too(tmp_path):
    whole = _image("exfat")
    assert not _problems(BadDisk(bytes(whole)), tmp_path)
    at = _last_sector_of_many(whole)
    (said,) = _problems(_damaged(whole, at, "zeros"), tmp_path)
    assert "cluster(s) are " + MISSING in said and "/many" in said and "each empty one" in said
    checked = _words(_findings_of(_damaged(whole, at, "zeros"), "exfat"), "lost")
    assert said.split(" ")[0] == checked.split(" cluster(s)")[0].split()[-1]       # as many as check-volume counts


@pytest.mark.parametrize("name", ["fat", "exfat"])
def test_where_what_is_in_use_cannot_be_read_the_index_says_so(tmp_path, monkeypatch, name):
    monkeypatch.setattr(indexmod, "DIR_RETRY_WAITS", (0, 0))
    data = _fat32() if name == "fat" else _image(name)
    disk = _damaged(data, _cluster(BIG[3]) if name == "fat" else _last_sector_of_many(data), "zeros")
    real, asked = getattr(unnamed, name), []

    def fails(times, exc):
        def compare(*args):
            asked.append(1)
            if len(asked) <= times:
                raise exc
            return real(*args)
        asked.clear()
        monkeypatch.setattr(unnamed, name, compare)
    fails(1, RemoteError("example.org did not answer in time"))
    assert MISSING in _problems(disk, tmp_path)[0] and len(asked) == 2      # asked once more
    fails(9, RemoteError("example.org did not answer in time"))
    index = _built(disk, tmp_path)[3]
    assert "whether names are missing is not known" in index.unreadable()["/"] and index.unanswered() and len(asked) == 3
    fails(9, OSError(errno.EIO, "a bad sector"))
    assert _problems(disk, tmp_path)[0].startswith("whether names are missing is not known") and len(asked) == 1


def test_a_volume_of_too_many_clusters_says_that_they_were_not_compared(tmp_path, monkeypatch):
    monkeypatch.setattr(unnamed, "MOST", 100)
    disk = _damaged(_fat32(), _cluster(BIG[3]), "zeros")
    (said,) = [p for p in json.loads(_built(disk, tmp_path)[3].meta()["problems"])]
    assert said.startswith("whether clusters are in use that nothing listed names was not looked at") and "`check-volume` does" in said
    assert "problems" not in _built(BadDisk(bytes(_fat32())), tmp_path)[3].meta()


class Clusters:
    """What unnamed.exfat asks of a volume of 1,000 clusters, all in use; `breaks`: its chains end after one cluster."""

    root_cluster, own_clusters, breaks = 2, [], False

    def __init__(self):
        self.followed = []

    def has_bitmap(self):
        return True

    def allocation_bitmap(self):
        return b"\xff" * 125

    def bitmap_not_read(self):
        return []

    def chain_of(self, first, most):
        self.followed.append(most)
        return ([first], True) if self.breaks and first != 2 else (list(range(first, min(first + most, 1002))), False)


def _named(*runs, chains=()):
    named = unnamed.Named(1000)
    named.ends.met("/a", bytes(512), 0)
    for first, count in runs:
        named.names(first, count)
    for first, count in chains:
        named.names(first, count, chain=True)
    return named


def test_crafted_entries_that_share_clusters_do_not_hide_that_names_can_be_missing():
    """The commit security review: such claims cancelled the warning, or took a very long time to add up."""
    fs = Clusters()
    fs.root_cluster = 1001
    said = unnamed.exfat(fs, _named(chains=[(3, 900)] * 5000))
    assert sum(fs.followed) < 5000 and said.startswith("whether clusters are in use that nothing listed names is not known")
    fs = Clusters()
    fs.root_cluster, fs.breaks = 1001, True
    fs.chain_of = lambda first, most: ([first], first != 1001)
    said = unnamed.exfat(fs, _named(chains=[(3, 900), (4, 900)]))
    assert said.startswith("997 cluster(s) are " + MISSING) and said.endswith("Some can be of the 2 listed entries whose cluster chain breaks")


def test_the_clusters_of_many_entries_are_set_once():
    named = _named((5, 10), (3, 4), (8, 2), (900, 5000), (1002, 1), (1, 7), (0, 3), (20, 0))
    assert [n for n, flag in enumerate(named.flags()) if flag] == [*range(3, 15), *range(900, 1002)] and len(named.flags()) == 1002
    written = []

    class Counting(bytearray):
        def __setitem__(self, at, value):
            written.append(len(value))
            super().__setitem__(at, value)
    unnamed_bytearray, unnamed.bytearray = getattr(unnamed, "bytearray", None), Counting
    try:
        _named(*[(2, 1000)] * 3000).flags()
    finally:
        del unnamed.bytearray
    assert unnamed_bytearray is None and sum(written) == 1000


def test_a_boot_sector_with_no_data_area_ends_no_index(tmp_path):
    """The commit security review: a negative number of clusters raised ValueError, and nothing of the volume was listed."""
    data = _image("floppy-1440")
    whole = _built(BadDisk(bytes(data)), tmp_path)[1]
    struct.pack_into("<H", data, 19, 20)                    # 20 sectors in all, and the root folder alone ends at 33
    volume, rows, _, _ = _built(BadDisk(bytes(data)), tmp_path)
    assert fatdeleted.data_clusters(volume.fs) < 2 and "/A long file name.txt" in rows and len(rows) > len(whole) / 2
    named = unnamed.Named(-5000)
    named.names(0)
    named.names(7)
    assert not named.flags()[2:] and len(named.flags()) == 2


@pytest.mark.parametrize("name", ["floppy-1440", "fat16-zip", "fat32-names"])
def test_a_fat_is_read_whole_as_entry_by_entry(name):
    fs = next(v for v in volumes(BadDisk(bytes(_image(name)))) if v.fs_type == "fat").fs
    end = min(fatdeleted.data_clusters(fs), fs.fat.entry_count)
    assert list(unnamed._entries(fs.fat, end)) == [fs.fat.get(cluster) for cluster in range(end)] and end > 100


def test_what_cannot_be_read_of_the_bitmap_is_not_said_to_be_in_use(tmp_path):
    data = _image("exfat")
    fs = next(v for v in volumes(BadDisk(bytes(data))) if v.fs_type).fs
    bitmap = fs.cluster_offset(fs._bitmap_at[0])
    at = _last_sector_of_many(data)
    data[at:at + 512] = bytes(512)
    (said,) = _problems(BadDisk(bytes(data)), tmp_path)
    assert MISSING in said
    assert not _problems(BadDisk(bytes(data), range(bitmap, bitmap + fs.cluster_size)), tmp_path)


def test_that_names_can_be_missing_comes_before_the_entries_that_are_named(tmp_path):
    """The API gives a volume's first 20 problems, and a volume can have 1,000 entries of which only the name is left."""
    data = _fat32()
    data[_cluster(BIG[3]):_cluster(BIG[3]) + 512] = bytes(512)
    for n in (1, 2):                    # the last slot of a sector has a long name whose 8.3 entry was in the next one
        slot = _cluster(BIG[n]) + 512 - 32
        data[slot:slot + 32] = b"\x41" + "lost".encode("utf-16-le")[:10].ljust(10, b"\0") + b"\x0f\0\0" + b"\0\0" + b"\xff" * 16
    data[_cluster(BIG[2]):_cluster(BIG[2]) + 32] = b"\xe5" + bytes(31)
    problems = json.loads(_built(BadDisk(bytes(data)), tmp_path)[3].meta()["problems"])
    at = [n for n, problem in enumerate(problems) if MISSING in problem]
    assert len(at) == 1 and at[0] < 5 and at[0] < min(n for n, problem in enumerate(problems) if problem.startswith("/BIG/lost: "))
