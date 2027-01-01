"""NTFS volumes with a damaged place: it costs what lies in it, and what was lost is said. One range of a fixture fails
to read, holds zeros or holds other bytes (tools/damage_sweep.py slides such a range over every table)."""

import errno
import gzip
import io
import json
import struct
from pathlib import Path

import pytest

from cdexp import damaged, files, index, mftfast, mftmirror
from cdexp.blob import RemoteError, Stats
from cdexp.disk import SubFile, Volume, detect_filesystem
from cdexp.index import build_index
from test_mftfast import _attr, file_name, make_record

FIXTURES = Path(__file__).parent / "fixtures"
MFT = 0x4000                    # of both fixtures (LCN 4, 4 KiB clusters)


class BadDisk(io.BytesIO):
    """An image a range of which cannot be read."""

    cache_path = allocated = None

    def __init__(self, data: bytes, bad: range = range(0), error=lambda at: OSError(errno.EIO, f"bad sector at {at}")):
        super().__init__(data)
        self.size, self.bad, self.error, self.stats, self.name = len(data), bad, error, Stats(), "bad"

    def read(self, n=-1):
        at = self.tell()
        n = self.size - at if n is None or n < 0 else n
        if self.bad and at < self.bad.stop and self.bad.start < at + n:
            raise self.error(max(at, self.bad.start))
        return super().read(n)

    def prefetch_ranges(self, ranges, progress=None):
        return 0


def _image(name="ntfs-traps") -> bytes:
    return gzip.decompress((FIXTURES / f"{name}.img.gz").read_bytes())


def _built(disk: BadDisk, folder: Path):
    """(the volume, its index, what the build said)."""
    volume = Volume("0", 0, disk.size, "", SubFile(disk, 0, disk.size))
    volume.fs_type, volume.fs = detect_filesystem(volume.fh)
    assert volume.fs_type == "ntfs"
    said = []
    OPEN.append(build_index(volume, disk, folder / "i.sqlite", log=said.append))
    return volume, OPEN[-1], "\n".join(said)


OPEN = []


@pytest.fixture(autouse=True)
def closed():
    yield
    while OPEN:
        OPEN.pop().db.close()


def _paths(idx, where="1") -> dict:
    return {r["path"]: r for r in idx.db.execute(f"SELECT * FROM entries WHERE {where}")}


@pytest.fixture(scope="module")
def whole(tmp_path_factory):
    volume, idx, said = _built(BadDisk(_image()), tmp_path_factory.mktemp("whole"))
    assert "warning" not in said and idx.meta()["lost_records"] == "0"
    folders = {}
    for r in idx.db.execute("SELECT parent_path, count(*) AS n FROM entries GROUP BY parent_path"):
        folders[r["parent_path"]] = r["n"]
    path = max((p for p in folders if p and p != "/" and not p.startswith("/$")), key=folders.get)
    entry = idx.lookup(path)
    found = {"paths": _paths(idx), "folder": path, "record": entry["ref"], "holds": folders[path]}
    OPEN.pop().db.close()
    return found


@pytest.mark.parametrize("how", ["unreadable", "zeros", "random"])
def test_a_lost_folder_record_costs_that_folder_alone(whole, tmp_path, how):
    """One bad sector in $MFT ended the build; a record of zeros or other bytes was not even counted, and what the
    folder held was mixed with what deleted folders held."""
    at = MFT + whole["record"] * 1024
    data = bytearray(_image())
    if how == "zeros":
        data[at:at + 1024] = bytes(1024)
    elif how == "random":
        data[at:at + 512] = bytes(range(1, 256)) * 2 + b"\7\7"
    disk = BadDisk(bytes(data), range(at, at + 512) if how == "unreadable" else range(0))
    _volume, idx, said = _built(disk, tmp_path)
    got, meta = _paths(idx), idx.meta()
    lost = f"/$Orphan/(MFT record {whole['record']}, sequence "
    here = [p for p in got if p.startswith(lost)]
    top, = (p for p in here if p.endswith(")"))
    assert sum(got[p]["parent_path"] == top for p in here) == whole["holds"]
    assert f"MFT record {whole['record']} is damaged" in json.loads(got[top]["ntfs"])["recovery_note"]
    beside = {p for p in whole["paths"] if p != whole["folder"] and not p.startswith(whole["folder"] + "/")}
    assert beside <= set(got)
    assert (meta["lost_records"], meta["lost_folders"], meta["corrupt_records"]) == ("1", "1", "1")
    assert meta["unread_records"] == ("1" if how == "unreadable" else "0")
    assert f"hold nothing that can be read: a file whose record it was is not listed (segments [{whole['record']}])" in said
    # kept with the index, for `info`, `ls`, an export's manifest and the API: only the build's own output said it
    problems = idx.problems()
    assert problems == [line[len("warning: "):] for line in said.splitlines() if line.startswith("warning: ")]
    assert [p for p in problems if "1 folder(s) whose MFT record is damaged" in p] and len(problems) >= 3


def test_a_free_record_of_zeros_is_no_loss(tmp_path):
    """$MFT's own bitmap says whether a record should be there."""
    data = bytearray(_image())
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    mft = mftmirror.open_ntfs(BadDisk(bytes(data)))[0].mft.get(0)
    bitmap = mft.open("", ATTRIBUTE_TYPE_CODE.BITMAP).read()
    free = next(n for n in range(24, mft.size() // 1024) if not bitmap[n >> 3] >> (n & 7) & 1)
    data[MFT + free * 1024:MFT + free * 1024 + 1024] = bytes(1024)
    _, idx, said = _built(BadDisk(bytes(data)), tmp_path)
    assert idx.meta()["lost_records"] == "0" and "could not be parsed" not in said
    assert idx.problems() == []


def test_a_damaged_record_that_holds_no_file_by_design_says_so(whole, tmp_path):
    """Records 12 to 23: which files were lost with them was asked, and none can be."""
    data = bytearray(_image())
    for segment in (15, 23, whole["record"]):
        at = MFT + segment * 1024
        assert data[at:at + 4] == b"FILE"
        data[at + 512:at + 1024] = bytes(512)
    _, idx, said = _built(BadDisk(bytes(data)), tmp_path)
    assert f"3 MFT records could not be parsed (segments [15, 23, {whole['record']}]); 2 of them among 12 to 23" in said
    assert any("puts no file in" in problem for problem in idx.problems())


@pytest.mark.parametrize("how", ["unreadable", "zeros"])
def test_a_record_damaged_in_its_second_half_keeps_its_name(whole, tmp_path, how):
    """The whole record was left out, and for a folder everything in it orphaned."""
    at = MFT + whole["record"] * 1024 + 512
    data = bytearray(_image())
    if how == "zeros":
        data[at:at + 512] = bytes(512)
    _, idx, said = _built(BadDisk(bytes(data), range(at, at + 512) if how == "unreadable" else range(0)), tmp_path)
    got = _paths(idx)
    assert set(got) == set(whole["paths"]) and got[whole["folder"]]["kind"] == "dir"
    note = json.loads(got[whole["folder"]]["ntfs"])["recovery_note"]
    assert ("cannot be read from byte 512 on" if how == "unreadable" else "does not match from byte 512 on") in note
    assert "could not be parsed" in said and "hold nothing" not in said and "among 12 to 23" not in said


def test_the_root_folder_is_record_5_whatever_is_left_of_it(whole, tmp_path):
    at = MFT + 5 * 1024
    _, idx, said = _built(BadDisk(_image(), range(at, at + 512)), tmp_path)
    assert set(whole["paths"]) <= set(_paths(idx)) and "(segments [5])" in said
    assert "not read, the change journal" in said or "not read, $Secure" in said


@pytest.mark.parametrize("record", [0, 1, 3])
def test_the_first_records_come_from_the_mirror(whole, tmp_path, record):
    at = MFT + record * 1024
    _, idx, said = _built(BadDisk(_image(), range(at, at + 1024)), tmp_path)
    assert set(_paths(idx)) == set(whole["paths"])
    assert f"record {record} ({mftmirror.NAMES[record]}): the $MFT copy cannot be read; the mirror's is intact" in said


def test_the_record_beside_a_bad_sector_still_opens(tmp_path):
    """dissect reads $MFT by the cluster, so a bad sector took the contents of the files beside it."""
    data = _image("ntfs-meta")
    volume, idx, _ = _built(BadDisk(data), tmp_path)
    refs = {r["ref"]: r["path"] for r in idx.db.execute("SELECT * FROM entries WHERE kind = 'file' AND ref > 23")}
    ref = next(r for r in sorted(refs) if r // 4 == (r + 1) // 4)
    want = files.open_entry(volume, idx.lookup(refs[ref]))
    want = (want[0] if isinstance(want, tuple) else want).read()
    at = MFT + (ref + 1) * 1024
    volume, idx, _ = _built(BadDisk(data, range(at, at + 512)), tmp_path)
    got = files.open_entry(volume, idx.lookup(refs[ref]))
    assert (got[0] if isinstance(got, tuple) else got).read() == want


def test_a_source_that_does_not_answer_is_no_damage(whole, tmp_path):
    at = MFT + whole["record"] * 1024
    gone = lambda _at: RemoteError("the disk's source did not answer")  # noqa: E731
    with pytest.raises(RemoteError):
        _built(BadDisk(_image(), range(at, at + 512), gone), tmp_path)
    with pytest.raises(RemoteError):
        mftmirror.open_ntfs(BadDisk(_image(), range(MFT, MFT + 1024), gone))
    with pytest.raises(RemoteError):
        mftmirror.compare(BadDisk(_image(), range(MFT, MFT + 1024), gone))


def test_without_a_place_to_say_it_an_unreadable_mft_is_an_error():
    """parse_mft for callers that cannot say what is missing: an error, not a shorter list."""
    records = b"".join(make_record(1, 1, [_attr(0x30, file_name(5, 5, f"f{i}"))]) for i in range(8))
    bad = BadDisk(records, range(3 * 1024, 3 * 1024 + 1))
    with pytest.raises(OSError):
        mftfast.parse_mft(bad, 1024, corrupt=[])
    bad.seek(0)
    corrupt = mftfast.Corrupt()
    assert list(mftfast.parse_mft(bad, 1024, block=4096, corrupt=corrupt)) == [0, 1, 2, 4, 5, 6, 7]
    assert corrupt == [3] and corrupt.unread == {3}


def test_a_file_whose_extension_record_is_lost_says_so_and_keeps_a_place():
    """Its names were in the lost record: it was not listed at all."""
    entry = lambda kind, n: struct.pack("<IHBBQQH", kind, 32, 0, 26, 0, n | 1 << 48, 0).ljust(32, b"\0")  # noqa: E731
    mft = make_record(1, 1, [_attr(0x30, file_name(5, 5, "$MFT"))])
    base = make_record(1, 1, [_attr(0x20, entry(0x30, 2) + entry(0x80, 1))])
    ext = make_record(1, 1, [_attr(0x30, file_name(5, 5, "evidence.docx"))], base_ref=1 | 1 << 48)
    corrupt = mftfast.Corrupt()
    parsed = mftfast.parse_mft(io.BytesIO(mft + base + ext[:510] + b"??" + ext[512:]), 1024, corrupt=corrupt)
    assert corrupt == [2] and index._missing_parts(parsed, {2}) == {1}
    assert "is in record 2, which is lost" in parsed[1].ntfs_extra()["recovery_note"]


def test_around_gives_up_after_so_many_failures(monkeypatch):
    whole = bytes(range(256)) * 64
    disk = BadDisk(whole, range(1024, 1025))
    data, bad = damaged.around(disk, 0, len(whole))
    assert bad == [(1024, 1536)] and data == whole[:1024] + bytes(512) + whole[1536:]
    monkeypatch.setattr(damaged, "MAX_FAILED", 2)
    assert damaged.around(disk, 0, len(whole))[1] == [(0, 8192)]


def test_the_copy_of_the_boot_sector_is_found():
    data = bytearray(_image("ntfs-meta"))
    total, = struct.unpack_from("<Q", data, 0x28)
    at = total * 512
    data = data[:at].ljust(at, b"\0") + data[:512]
    assert mftmirror.backup_boot(io.BytesIO(bytes(data)), len(data)) == (at, bytes(data[:512]))
    assert mftmirror.backup_boot(io.BytesIO(bytes(data) + bytes(512)), len(data) + 512) is None
    data[at + 0x28] ^= 1                                        # its own count does not end there: no copy of this volume
    assert mftmirror.backup_boot(io.BytesIO(bytes(data)), len(data)) is None


def _freed(data: bytearray, record: int, raised: int, in_use: bool = False) -> None:
    """The MFT record as Windows leaves it when it deletes the file: not in use, its sequence `raised`."""
    at = MFT + record * 1024
    assert data[at:at + 4] == b"FILE"
    sequence, flags = struct.unpack_from("<H", data, at + 16)[0], struct.unpack_from("<H", data, at + 22)[0]
    struct.pack_into("<H", data, at + 16, sequence + raised)
    struct.pack_into("<H", data, at + 22, flags | 1 if in_use else flags & ~1)


def test_what_was_deleted_with_its_folder_is_listed_in_it(whole, tmp_path):
    """Windows raises a record's sequence by one as it frees it, and the folder was then taken for another: all it had held was an
    orphan (670 files of a Windows 7 image, 590 of them with their folder's record still there)."""
    # the folder with the most different files: the one of `whole` has one file, under hundreds of names
    within: dict = {}
    for r in whole["paths"].values():
        if r["parent_path"] and r["parent_path"] != "/" and not r["parent_path"].startswith("/$") and r["kind"] == "file" and not r["deleted"]:
            within.setdefault(r["parent_path"], set()).add(r["ref"])
    folder = max(within, key=lambda path: len(within[path]))
    record = whole["paths"][folder]["ref"]
    held = {p: r for p, r in whole["paths"].items() if r["parent_path"] == folder and r["kind"] == "file" and not r["deleted"]}
    assert len(within[folder]) > 2
    once = bytearray(_image())
    _freed(once, record, 1)
    live, here = sorted({r["ref"] for r in held.values()})[0], {r["ref"] for r in held.values()}
    for ref in here - {live}:
        _freed(once, ref, 1)
    _, idx, _ = _built(BadDisk(bytes(once)), tmp_path)
    got = _paths(idx)
    assert got[folder]["deleted"] == 1
    for path, row in held.items():
        if row["ref"] != live:
            assert got[path]["deleted"] == 1 and got[path]["parent_path"] == folder, path
    # one still in use says that its folder was not deleted with it: what it names is not that folder
    assert all(r["path"].startswith("/$Orphan/") for r in idx.db.execute("SELECT path FROM entries WHERE ref = ?", (live,)))
    # the record in use again, with the next number, is another's folder; freed a second time too
    for raised, in_use in ((1, True), (2, False)):
        again = bytearray(once)
        _freed(again, record, raised - 1, in_use)
        (tmp_path / f"{raised}").mkdir()
        _, idx, _ = _built(BadDisk(bytes(again)), tmp_path / f"{raised}")
        assert all(r["path"].startswith("/$Orphan/") for ref in here for r in idx.db.execute("SELECT path FROM entries WHERE ref = ?", (ref,)))


def test_a_folder_whose_number_began_again_keeps_what_was_deleted_with_it(whole, tmp_path):
    """After sequence 65,535 comes 1, as 0 says that a record was never used."""
    within: dict = {}
    for r in whole["paths"].values():
        if r["parent_path"] and r["parent_path"] != "/" and not r["parent_path"].startswith("/$") and r["kind"] == "file" and not r["deleted"]:
            within.setdefault(r["parent_path"], set()).add(r["ref"])
    folder = max(within, key=lambda path: len(within[path]))
    record = whole["paths"][folder]["ref"]
    data = bytearray(_image())
    at = MFT + record * 1024
    named = struct.pack("<IHH", record, 0, struct.unpack_from("<H", data, at + 16)[0])       # the folder, as its files name it
    for ref in within[folder]:
        start = MFT + ref * 1024
        held = bytes(data[start:start + 1024])
        assert named in held
        data[start:start + 1024] = held.replace(named, struct.pack("<IHH", record, 0, 0xFFFF))
        _freed(data, ref, 1)
    _freed(data, record, 0)
    for sequence, kept in ((1, True), (2, False), (0, False)):
        struct.pack_into("<H", data, at + 16, sequence)
        (tmp_path / str(sequence)).mkdir()
        _, idx, _ = _built(BadDisk(bytes(data)), tmp_path / str(sequence))
        found = [r["path"] for ref in within[folder] for r in idx.db.execute("SELECT path FROM entries WHERE ref = ?", (ref,))]
        assert found and all(path.startswith(folder + "/") == kept for path in found), (sequence, found[:3])


def test_an_index_that_left_out_what_lay_beside_damage_is_built_again(whole, tmp_path):
    at = MFT + whole["record"] * 1024
    _, idx, _ = _built(BadDisk(_image(), range(at, at + 512)), tmp_path)
    assert idx.complete
    idx.db.execute("DELETE FROM meta WHERE key = 'ntfs_reader'")
    assert not idx.complete
    idx.db.execute("UPDATE meta SET value = '0' WHERE key IN ('corrupt_records', 'deleted_records')")
    assert idx.complete                                         # no damage and no deleted file counted: it stays


def test_nothing_is_read_from_a_torn_sector():
    """What lies in or runs into the sector that does not check may be another record's, or anything."""
    names = [_attr(0x30, file_name(5, 5, "kept.txt")), _attr(0x100, bytes(400)), _attr(0x30, file_name(5, 5, "later.txt"))]
    record = bytearray(make_record(1, 1, names))
    assert len(mftfast.parse_record(9, bytes(record)).names) == 2
    record[1022:1024] = b"??"
    torn = mftfast.parse_record(9, bytes(record))
    assert [n.name for n in torn.names] == ["kept.txt"] and "from byte 512 on" in torn.damaged


@pytest.mark.parametrize("damage", [False, True])
def test_a_request_that_fails_once_ends_the_build_wherever_it_falls(whole, tmp_path, damage):
    """A listing that is short because one request failed looked whole. It matters most beside damage: $MFT's bitmap,
    which says that a record of zeros is a lost one, was then taken for one that says nothing."""
    data = bytearray(_image())
    if damage:
        for record in (1, whole["record"]):
            data[MFT + record * 1024:MFT + record * 1024 + 1024] = bytes(1024)

    class Once(BadDisk):
        reads, fails = 0, -1

        def read(self, n=-1):
            self.reads += 1
            if self.reads == self.fails:
                raise RemoteError("no answer")
            return super().read(n)

    def build(nth):
        disk = Once(bytes(data))
        volume = Volume("0", 0, disk.size, "", SubFile(disk, 0, disk.size))
        volume.fs_type, volume.fs = detect_filesystem(volume.fh)
        first = disk.reads
        disk.fails = first + nth if nth else -1
        OPEN.append(build_index(volume, disk, tmp_path / f"{nth}.sqlite", log=lambda _: None))
        return disk.reads - first

    during = build(0)
    assert during > 3
    for nth in range(1, during + 1):
        with pytest.raises(RemoteError):
            build(nth)
            pytest.fail(f"read {nth} of {during} failed, and the build did not say so")
