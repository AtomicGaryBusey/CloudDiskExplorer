"""The search for FILE records on an NTFS volume (cdexp/mftsearch.py; `cdexp mft-search`): what is left of a table whose
place is lost, and of one from before a format. Truth: the index of the same volume, whole."""

import gzip
import json
import lzma
import os
import random
import shutil
import struct
import subprocess
import sys
import time
import types
from collections import defaultdict
from pathlib import Path

import pytest
from workcount import at_most

from cdexp import cli, damaged, mftfast, mftmirror, mftsearch, ops
from cdexp.blob import RemoteError
from cdexp.disk import SubFile, Volume, detect_filesystem
from cdexp.index import build_index
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
from test_mftfast import FT_2020, NS_2020, _attr, make_record
from test_ntfs_damage import BadDisk

FIXTURES = Path(__file__).parent / "fixtures"
SECOND = 10 ** 7        # of a FILETIME
BIG = 16 << 20


@pytest.fixture(autouse=True)
def cache(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path / "cache" / "mft-search"


def _fixture(name: str) -> bytes:
    raw = (FIXTURES / name).read_bytes()
    return gzip.decompress(raw) if name.endswith(".gz") else lzma.decompress(raw)


def _volume(disk) -> Volume:
    volume = Volume("0", 0, disk.size, "", SubFile(disk, 0, disk.size))
    volume.fs_type, volume.fs = detect_filesystem(volume.fh)
    return volume


def _search(disk, log=lambda message: None):
    """(the rows, the result) of a search of the whole of `disk`, as one volume."""
    disk = BadDisk(bytes(disk)) if isinstance(disk, (bytes, bytearray)) else disk
    session = types.SimpleNamespace(volume=_volume(disk), disk=disk)
    result = ops.run_mft_search(session, types.SimpleNamespace(), log)
    rows = list(result.rows)
    assert all(set(row) == set(ops.MFT_SEARCH_COLUMNS) for row in rows)
    return rows, result


def _wiped(data: bytes, records: int = 1) -> bytearray:
    """The volume with zeros for the first `records` of $MFT, and for $MFTMirr's copy of the first."""
    data = bytearray(data)
    place = mftmirror.layout(BadDisk(bytes(data)))
    data[place.mirror:place.mirror + place.record] = bytes(place.record)
    data[place.mft:place.mft + records * place.record] = bytes(records * place.record)
    return data


# -- against the index of the whole volume ----------------------------------------------------------------------------

@pytest.fixture(scope="module", params=["ntfs-traps.img.gz", "ntfs-meta.img.gz", "ntfs-tricks.img.gz"])
def whole(request, tmp_path_factory):
    """A volume, and what its index has of each record: [(path, size, kind, deleted, created)]."""
    data = _fixture(request.param)
    disk = BadDisk(data)
    index = build_index(_volume(disk), disk, tmp_path_factory.mktemp("whole") / "i.sqlite", log=lambda message: None)
    truth = defaultdict(list)
    for r in index.db.execute("SELECT * FROM entries WHERE ref IS NOT NULL"):
        truth[r["ref"]].append((r["path"], r["size"], r["kind"], r["deleted"], r["btime"]))
    index.db.close()
    return data, dict(truth)


def _differences(rows, truth) -> list:
    """What the rows say that the index does not: a path that reaches the root and is none of the record's, a name, a size,
    a time or a state."""
    wrong = []
    for row in rows:
        if row["place"] == "$MFTMirr" or row["path"] is None:
            continue
        base = row["base_record"]               # a part of another record: the index has its names there
        known = truth.get(int(base.split("-")[0]) if base else row["record"], [])
        paths = {k[0] for k in known}
        for path in [row["path"], *(row["other_paths"].split(" | ") if row["other_paths"] else [])]:
            fits = path in paths if path.startswith("/") else path.rsplit("/", 1)[1] in {p.rsplit("/", 1)[1] for p in paths}
            if not fits:
                wrong.append((row["record"], path, paths))
        if row["kind"] == "extension":
            continue
        if row["kind"] == "file" and row["size"] not in {k[1] for k in known}:
            wrong.append((row["record"], row["size"], known))
        if (row["state"] == "not in use") not in {bool(k[3]) for k in known}:
            wrong.append((row["record"], row["state"]))
        if row["created"] not in {ops._ns_text(k[4]) for k in known}:
            wrong.append((row["record"], row["created"]))
    return wrong


def test_every_record_is_found_when_the_table_is_lost(whole):
    data, truth = whole
    assert _volume(BadDisk(bytes(_wiped(data)))).fs_type is None
    rows, result = _search(_wiped(data))
    table = [row for row in rows if row["place"] != "$MFTMirr" and row["record"] is not None]
    assert set(truth) - {0} <= {row["record"] for row in table}
    assert len({row["record"] for row in table}) == len(table) and _differences(rows, truth) == []
    # a path stops only where the index has an orphan
    for row in table:
        if row["path_whole"] is False:
            assert row["path_note"] and any(k[0].startswith("/$Orphan") for k in truth[row["record"]]), row
    assert result.summary["paths_whole"] > 20 and result.summary["records"] == len(rows)
    assert [row["record"] for row in rows if row["place"] == "$MFTMirr"] == [1, 2, 3]
    unused = [row for row in rows if row["record"] is None]         # mkntfs's 16 to 23: they say 0, and break no piece
    assert len(unused) == 8 and all("gives no number" in row["note"] and row["copies"] == 1 for row in unused)
    assert result.summary["pieces"] == 2


def test_the_runs_are_where_the_index_reads_the_file(whole):
    data, truth = whole
    fs = _volume(BadDisk(data)).fs
    looked = 0
    for row in _search(_wiped(data))[0]:
        if row["data"] != "in runs" or row["place"] == "$MFTMirr" or row["state"] != "in use" or not row["runs"]:
            continue
        runs = [(lcn, count) for lcn, count in fs.mft.get(row["record"]).dataruns()]
        unit = fs.cluster_size
        assert row["runs"] == ";".join(f"{'hole' if lcn is None else lcn * unit}+{count * unit}" for lcn, count in runs)
        looked += 1
    assert looked >= 5


def test_without_the_first_records_a_path_begins_with_the_folder_that_is_missing(whole):
    data, truth = whole
    if not any(k[0].count("/") > 1 and not k[0].startswith("/$") for known in truth.values() for k in known):
        pytest.skip("no folder with a file in it")
    folders = {k[0]: ref for ref, known in truth.items() for k in known if k[2] == "dir" and not k[3] and ref > 23}
    place = mftmirror.layout(BadDisk(data))
    folder, ref = next((path, ref) for path, ref in sorted(folders.items())
                       if any(k[0].startswith(path + "/") for known in truth.values() for k in known))
    data = _wiped(data, 24)
    data[place.mft + ref * 1024:place.mft + ref * 1024 + 1024] = bytes(1024)
    rows, _ = _search(data)
    assert _differences(rows, truth) == []
    inside = [row for row in rows if any(k[0].startswith(folder + "/") for k in truth.get(row["record"], ()))]
    assert inside
    for row in inside:
        assert not row["path_whole"] and row["path"].startswith(f"(MFT record {ref}, sequence ")
        assert row["path_note"].endswith("was not found")


def test_a_moved_piece_is_a_piece_of_its_own_and_the_row_says_so(whole):
    """The table's records from the middle on, somewhere else, as after a move or in a fragment."""
    data, truth = whole
    last = max(row["record"] or 0 for row in _search(_wiped(data))[0])
    folders = [ref for ref, known in truth.items() if known[0][2] == "dir" and ref > 23]
    middle = min(folders) + 1
    place = mftmirror.layout(BadDisk(data))
    data = _wiped(data)
    start, end = place.mft + middle * 1024, place.mft + (last + 1) * 1024
    moved = bytes(data[start:end])
    data[start:end] = bytes(end - start)
    to = len(data)
    data += moved + bytes(4096)
    rows, result = _search(data)
    assert set(truth) - {0} <= {row["record"] for row in rows} and _differences(rows, truth) == []
    pieces = {p["offset"]: p for p in result.summary["largest_pieces"]}
    assert pieces[to]["first_record"] == middle and pieces[to]["last_record"] == last
    through = [row for row in rows if "another piece" in (row["path_note"] or "")]
    assert all(row["offset"] >= to for row in through)
    assert result.summary["paths_through_pieces"] == len(through)
    folder = truth[middle - 1][0][0]
    inside = {ref for ref, known in truth.items() if ref >= middle and any(k[0].startswith(folder + "/") for k in known)}
    assert inside <= {row["record"] for row in through}


def test_a_hole_costs_the_records_in_it(whole):
    data, truth = whole
    place = mftmirror.layout(BadDisk(data))
    at = place.mft + 30 * 1024
    rows, result = _search(BadDisk(bytes(_wiped(data)), range(at + 512, at + 1024 + 512)))
    lost = set(truth) - {0} - {row["record"] for row in rows if row["place"] != "$MFTMirr"}
    assert lost == {30, 31} & set(truth) and _differences(rows, truth) == []
    assert result.summary["unread_places"] == [[at + 512, 1024]] and result.summary["in_unread"] == 1
    assert any(f"1024 bytes cannot be read, so records in them are not found: 1024 at byte {at + 512}" in note
               for note in result.notes)


def test_a_volume_that_opens_lists_only_what_is_not_its_own_table(whole):
    data, truth = whole
    rows, result = _search(data)
    assert {row["place"] for row in rows} == {"$MFTMirr"} and [row["record"] for row in rows] == [0, 1, 2, 3]
    assert result.summary["live_records"] >= len(truth) and result.summary["not_intact"] == 0
    # an older table's record in a free cluster
    fs = _volume(BadDisk(data)).fs
    known = mftsearch.Known(_volume(BadDisk(data)))
    at = known.free.ranges[-1][0]
    old = Table().file(70, "old.txt", (5, 5)).records[70]
    rows, _ = _search(data[:at] + old + data[at + 1024:])
    assert [(r["offset"], r["path"], r["place"]) for r in rows if r["place"] != "$MFTMirr"] == [
        (at, "/old.txt", "free clusters")]
    assert fs.cluster_size == known.cluster


@pytest.mark.skipif(not shutil.which("mkntfs"), reason="needs mkntfs (ntfs-3g)")
@pytest.mark.parametrize("opens", [True, False])
def test_the_files_from_before_a_quick_format(whole, tmp_path, opens):
    """mkntfs over the volume: the first 27 records are of the new table, and those of the old files lie behind them."""
    data, truth = whole
    image = tmp_path / "again.img"
    image.write_bytes(data)
    subprocess.run(["mkntfs", "-F", "-Q", "-q", str(image)], check=True, capture_output=True)
    new = image.read_bytes()
    rows, _ = _search(new if opens else _wiped(new))
    old = [row for row in rows if (row["record"] or 0) >= 64]
    assert {ref for ref in truth if ref >= 64} <= {row["record"] for row in old} and _differences(old, truth) == []
    assert all(row["path_whole"] for row in old if row["path"])
    assert {row["place"] for row in old} == {"free clusters" if opens else None}


# -- made-up tables: what a real volume does not have --------------------------------------------------------------------

def _time(seconds: int) -> int:
    return FT_2020 + seconds * SECOND


def _name(parent, name: str, made: int, space: int = 1) -> bytes:
    encoded = name.encode("utf-16-le", "surrogatepass")
    return _attr(0x30, struct.pack("<QQQQQQQIIBB", parent[0] | parent[1] << 48, *[_time(made)] * 4, 0, 0, 0, 0,
                                   len(encoded) // 2, space) + encoded)


def _runs(clusters, size: int, allocated: int, low: int = 0, flags: int = 0, high: int | None = None) -> bytes:
    """A non-resident main $DATA attribute: `clusters` as (LCN or None, count)."""
    pairs, last = b"", 0
    for lcn, count in clusters:
        if lcn is None:
            pairs += bytes([0x04]) + struct.pack("<I", count)
        else:
            pairs += bytes([0x84]) + struct.pack("<Iq", count, lcn - last)
            last = lcn
    high = low + sum(n for _, n in clusters) - 1 if high is None else high
    body = struct.pack("<QQHHI", low, high & (1 << 64) - 1, 64, 0, 0) + struct.pack("<QQQ", allocated, size, size) + pairs + b"\0"
    length = 16 + len(body) + 7 & ~7
    return (struct.pack("<IIBBHHH", 0x80, length, 1, 0, 64, flags, 0) + body).ljust(length, b"\0")


class Table:
    """Records with their own numbers, as Windows XP and later write them."""

    def __init__(self, made: int = 0, size: int = 1024):
        self.records, self.made, self.size = {}, made, size

    def put(self, number: int, attributes, sequence: int = 1, flags: int = 1, lsn: int = 0, changed: int | None = None,
            base=(0, 0)):
        changed = self.made if changed is None else changed
        standard = _attr(0x10, struct.pack("<QQQQ", _time(self.made), *[_time(changed)] * 3) + bytes(16))
        raw = bytearray(make_record(sequence, flags, [standard, *attributes], base[0] | base[1] << 48, self.size))
        struct.pack_into("<Q", raw, 8, lsn)
        struct.pack_into("<I", raw, 0x2C, number)
        self.records[number] = bytes(raw)
        return self

    def file(self, number: int, name: str, parent, made: int | None = None, **more):
        return self.put(number, [_name(parent, name, self.made if made is None else made), *more.pop("data", ())], **more)

    def folder(self, number: int, name: str, parent=(5, 5), made: int | None = None, **more):
        return self.file(number, name, parent, made, **{"flags": 3, **more})

    def bytes(self, first: int = 0) -> bytes:
        """The table from its record `first` on; zeros where it has none."""
        return b"".join(self.records.get(n, bytes(self.size)) for n in range(first, max(self.records) + 1))


def _on_a_volume(*pieces, size: int = BIG) -> bytes:
    """No file system: the pieces, [(offset, bytes)], in zeros."""
    data = bytearray(size)
    for at, piece in pieces:
        data[at:at + len(piece)] = piece
    return bytes(data)


def _paths(data) -> dict:
    return {row["offset"]: (row["path"], row["path_note"]) for row in _search(data)[0]}


def test_a_folder_of_a_later_format_is_not_an_older_files_folder():
    """A quick format writes the new $MFT over the old one's first records: record 40, sequence 1 is a new folder, and the
    old file 70 in the same row of records names 40-1 as its own."""
    new = Table(made=1000).folder(40, "new")
    old = Table(made=0).file(70, "old.txt", (40, 1))
    rows = _paths(_on_a_volume((0, new.bytes()), (70 * 1024, old.records[70])))
    path, why = rows[70 * 1024]
    assert path == "(MFT record 40, sequence 1)/old.txt"
    assert why == ("record 40 with sequence 1 (new) was made after this record was last changed: it is of a later format, "
                   "the clock was set back, or a program set the file's times")
    # the same table's: the folder is older than the file
    rows = _paths(_on_a_volume((0, Table(made=0).folder(40, "dir").file(70, "f.txt", (40, 1)).bytes())))
    assert rows[70 * 1024] == ("/dir/f.txt", None)


def test_a_deleted_or_used_again_folder_ends_the_path():
    table = Table().folder(40, "gone", sequence=3, flags=2).folder(41, "other", sequence=9).file(42, "notdir", (5, 5))
    table.file(70, "a", (40, 2)).file(71, "b", (41, 2)).file(72, "c", (42, 1)).file(73, "d", (99, 1))
    rows = _paths(_on_a_volume((0, table.bytes())))
    assert rows[70 * 1024] == ("(MFT record 40, sequence 2)/a",
                               "record 40 has sequence 3, not 2: the folder was deleted (its name was gone)")
    assert rows[71 * 1024] == ("(MFT record 41, sequence 2)/b", "record 41 has sequence 9, not 2: it is another file's now")
    assert rows[72 * 1024] == ("(MFT record 42, sequence 1)/c", "record 42 with sequence 1 is no folder")
    assert rows[73 * 1024] == ("(MFT record 99, sequence 1)/d", "record 99 with sequence 1 was not found")


@pytest.mark.parametrize("other, why", [
    # it has a record number that the file's piece has too: a disk image's table in a file, or another format's
    (Table().folder(40, "dir").file(70, "x", (5, 5)), "was found only where it can be of another table"),
    (Table(made=500).folder(40, "dir"), "was found only where it can be of another table"),      # made later
    (Table().folder(40, "dir"), None)])
def test_a_folder_in_another_piece_is_taken_only_where_it_can_be_of_the_table(other, why):
    at = 1 << 20
    file = Table().file(70, "f.txt", (40, 1), changed=100)
    path, note = _paths(_on_a_volume((0, other.bytes(40)), (at, file.bytes(70))))[at]
    if why:
        assert path == "(MFT record 40, sequence 1)/f.txt" and note == f"record 40 with sequence 1 {why}"
    else:
        assert path == "/dir/f.txt" and "a folder of it was found in another piece" in note


def test_a_copy_of_the_table_gives_the_path_of_its_files():
    """Shadow copies keep blocks of the table as they were: a block has the file, and the table its folder."""
    table = Table().folder(40, "dir").file(70, "f.txt", (40, 1), changed=100)
    block = Table().file(70, "f.txt", (40, 1), changed=50)
    path, note = _paths(_on_a_volume((0, table.bytes(40)), (1 << 20, block.bytes(70))))[1 << 20]
    assert path == "/dir/f.txt" and "another piece" in note
    for other in (Table(made=20).file(70, "f.txt", (40, 1), changed=50), Table().file(70, "g.txt", (40, 1), changed=50),
                  Table().file(70, "f.txt", (40, 1), changed=50, sequence=2)):
        path, note = _paths(_on_a_volume((0, table.bytes(40)), (1 << 20, other.bytes(70))))[1 << 20]
        assert path.startswith("(MFT record 40, sequence 1)/") and "another table" in note


def test_a_folder_last_changed_before_a_format_holds_no_file_from_after_it():
    system = Table(made=10_000).file(3, "$Volume", (5, 5), sequence=3)
    old, new = Table(made=0).folder(40, "old"), Table(made=20_000).file(70, "f.txt", (40, 1))
    pieces = (0, old.bytes(40)), (1 << 20, new.bytes(70))
    assert _paths(_on_a_volume(*pieces))[1 << 20][0] == "/old/f.txt"
    path, note = _paths(_on_a_volume(*pieces, (2 << 20, system.bytes(3))))[1 << 20]
    assert path == "(MFT record 40, sequence 1)/f.txt" and "another table" in note


def test_copies_of_a_folder_that_differ_give_no_path():
    file = 1 << 20, Table().file(70, "f.txt", (40, 1), changed=100).bytes(70)
    one, same, renamed = (Table().folder(40, name).bytes(40) for name in ("dir", "dir", "renamed"))
    assert _paths(_on_a_volume((0, one), (8192, same), file))[1 << 20][0] == "/dir/f.txt"
    path, note = _paths(_on_a_volume((0, one), (8192, renamed), file))[1 << 20]
    assert path == "(MFT record 40, sequence 1)/f.txt"
    assert note == "2 copies of record 40 with sequence 1 were found, with different names or folders"
    many = [(n * 8192, one) for n in range(mftsearch.MAX_COPIES + 1)]
    assert "more than 32 copies" in _paths(_on_a_volume(*many, file))[1 << 20][1]


def test_copies_are_all_listed_and_compared_by_their_log_sequence_number():
    def at(place, lsn, name="f"):
        return place, Table().file(70, name, (5, 5), lsn=lsn).bytes(70)
    rows, _ = _search(_on_a_volume(at(0, 500), at(8192, 900, "later"), at(16384, 500)))
    assert [(r["name"], r["lsn"], r["copies"], r["by_lsn"]) for r in rows] == [
        ("f", 500, 3, "lower"), ("later", 900, 3, "highest"), ("f", 500, 3, "lower")]
    assert [r["by_lsn"] for r in _search(_on_a_volume(at(0, 7), at(8192, 7)))[0]] == ["same", "same"]
    assert [r["by_lsn"] for r in _search(_on_a_volume(at(0, 0), at(8192, 7)))[0]] == [None, None]     # 0 says nothing
    assert [(r["copies"], r["by_lsn"]) for r in _search(_on_a_volume(at(0, 7)))[0]] == [(1, None)]


def test_a_record_tells_the_size_of_its_clusters_and_the_volume_only_where_it_does_not():
    """The volume's boot sector may be of a later format, with other clusters."""
    table = Table()
    table.file(30, "whole", (5, 5), data=[_runs([(100, 3), (None, 2), (50, 1)], 20_000, 6 * 4096)])
    table.file(31, "part", (5, 5), data=[_attr(0x20, bytes(32)), _runs([(100, 3)], 90_000, 99 * 4096, high=98)])
    table.file(32, "beyond", (5, 5), data=[_runs([(1 << 40, 1)], 4096, 4096)])
    table.file(33, "small", (5, 5), data=[_attr(0x80, b"hello")])
    table.file(34, "packed", (5, 5), data=[_runs([(100, 1), (None, 15)], 60_000, 16 * 4096, flags=1)])
    rows = {r["name"]: r for r in _search(_on_a_volume((0, table.bytes())))[0]}
    assert (rows["whole"]["clusters"], rows["whole"]["runs"]) == ("100+3;hole+2;50+1", "409600+12288;hole+8192;204800+4096")
    assert rows["whole"]["size"] == 20_000 and rows["whole"]["note"] is None
    assert rows["part"]["runs"] is None and "the size of a cluster is not known" in rows["part"]["note"]
    assert "some of its runs do not lie in this volume" in rows["beyond"]["note"]
    assert (rows["small"]["data"], rows["small"]["size"], rows["small"]["runs"]) == ("in the record", 5, None)
    assert "compressed: the runs hold compressed units" in rows["packed"]["note"]
    boot = bytearray(512)
    boot[3:11] = b"NTFS    "
    struct.pack_into("<HB", boot, 0x0B, 512, 1)             # clusters of 512 bytes
    struct.pack_into("<QQb", boot, 0x30, 1 << 30, 1 << 30, -10)
    rows = {r["name"]: r for r in _search(_on_a_volume((0, bytes(boot)), (4096, table.bytes())))[0]}
    assert rows["whole"]["runs"].startswith("409600+")
    assert rows["whole"]["note"] == "its clusters are of 4096 bytes, by its own sizes, and the volume's of 512"
    assert rows["part"]["runs"] == "51200+1536" and "taken from the volume's boot sector" in rows["part"]["note"]


def test_a_record_that_continues_another_says_which():
    table = Table().put(30, [_attr(0x20, bytes(32))]).put(31, [_runs([(100, 2)], 0, 0, low=7)], base=(30, 1))
    rows = {r["record"]: r for r in _search(_on_a_volume((0, table.bytes())))[0]}
    assert (rows[30]["kind"], rows[30]["name"], rows[30]["path"]) == ("file", None, None)
    assert rows[30]["note"] == ("its names are in other records ($ATTRIBUTE_LIST); no main data is in this record: what there "
                                "is of it is in others, which were not found")
    assert (rows[31]["kind"], rows[31]["base_record"], rows[31]["clusters"]) == ("extension", "30-1", "100+2")
    assert "from cluster 7 of the file on" in rows[31]["note"]


def _list(*numbers) -> bytes:
    """An $ATTRIBUTE_LIST that names these records."""
    return _attr(0x20, b"".join(struct.pack("<IHBBQQH6x", 0x30, 0x20, 0, 0x1A, 0, n | 1 << 48, 0) for n in numbers))


def _continued(name: str = "DIRNAM~1") -> Table:
    """The folder 40 and the file 50 with their short names in them; files under 40."""
    table = Table().put(40, [_list(40, 41), _name((5, 5), name, 0, 2)], flags=3).file(60, "in it", (40, 1))
    return table.put(50, [_list(50, 51, 52), _name((40, 1), "FILENA~1", 0, 2)])


def _by_number(*pieces) -> dict:
    return {row["record"]: row for row in _search(_on_a_volume(*pieces))[0] if row["kind"] != "extension"}


def test_a_files_names_are_looked_up_and_not_searched_for(monkeypatch):
    """Each name of a record that continues a file was compared with all the names before it: 40,000 names in 4 MiB took
    minutes (the Daybreak review, 2026-12-25)."""
    class Names(list):
        def __contains__(self, name):
            raise AssertionError("the whole list is searched for one name")

    def loads(text):
        found = json.loads(text)
        if isinstance(found, dict) and "names" in found:
            found["names"] = Names(found["names"])
        return found

    monkeypatch.setattr(mftsearch, "json", types.SimpleNamespace(loads=loads, dumps=json.dumps))
    table = _continued().put(51, [_name((40, 1), "file name", 0), _name((5, 5), "other link", 0)], base=(50, 1))
    table.put(52, [_name((40, 1), "file name", 0), _name((5, 5), "third link", 0)], base=(50, 1))
    row, = [r for r in _search(_on_a_volume((0, table.bytes())))[0] if r["record"] == 50]
    assert row["path"].endswith("file name") and "other link" in str(row) and "third link" in str(row)
    assert str(row).count("other link") == 1


def test_names_and_data_come_from_the_records_that_continue_a_file():
    table = _continued().put(41, [_name((5, 5), "directory name", 0)], base=(40, 1))
    table.put(51, [_name((40, 1), "file name", 0), _name((5, 5), "other link", 0)], base=(50, 1))
    table.put(52, [_runs([(100, 3)], 9000, 6 * 4096, high=2)], base=(50, 1))
    rows = _by_number((0, table.bytes()))
    folder, file = rows[40], rows[50]
    assert (folder["name"], folder["path"], folder["short_name"]) == ("directory name", "/directory name", "DIRNAM~1")
    assert folder["note"] == "names taken from record 41 at byte 41984" and folder["path_note"] is None
    assert rows[60]["path"] == "/directory name/in it" and rows[60]["path_note"] is None
    assert (file["path"], file["other_paths"]) == ("/directory name/file name", "/other link")
    assert (file["size"], file["data"], file["clusters"]) == (9000, "in runs", "100+3")
    assert "main data taken from record 52 at byte 53248" in file["note"]
    # half of the file's clusters: that they are twice as large is not concluded
    assert file["runs"] is None and "the rest of its runs may be in other records" in file["note"]


@pytest.mark.parametrize("spoil", [
    {"base": (40, 2)}, {"flags": 0}, {"number": 42}])       # another file's, one no longer in use, one the list does not name
def test_a_record_that_does_not_fit_continues_no_file_and_the_short_name_is_said_to_be_one(spoil):
    number = spoil.pop("number", 41)
    table = _continued().put(number, [_name((5, 5), "directory name", 0)], **{"base": (40, 1), **spoil})
    rows = _by_number((0, table.bytes()))
    assert (rows[40]["name"], rows[40]["path"]) == ("DIRNAM~1", "/DIRNAM~1")
    assert "the long one is in another record, which was not found" in rows[40]["note"]
    assert rows[60]["path"] == "/DIRNAM~1/in it" and rows[60]["path_whole"]
    assert rows[60]["path_note"] == rows[40]["path_note"] == mftsearch.SAID[mftsearch.SHORT]
    assert rows[50]["size"] is None and "no main data is in this record" in rows[50]["note"]


def test_a_record_in_another_piece_continues_a_file_only_where_all_that_fit_agree():
    def part(name):
        return Table().put(41, [_name((5, 5), name, 0)], base=(40, 1)).bytes(41)
    table = Table().put(40, [_list(40, 41), _name((5, 5), "DIRNAM~1", 0, 2)], flags=3).bytes(40)
    one, two = 1 << 20, 2 << 20
    row = _by_number((0, table), (one, part("directory name")))[40]
    assert row["name"] == "directory name" and row["note"].endswith("in another piece, taken to be of the same table")
    assert _by_number((0, table), (one, part("directory name")), (two, part("directory name")))[40]["name"] == "directory name"
    assert _by_number((0, table), (one, part("directory name")), (two, part("another")))[40]["name"] == "DIRNAM~1"
    # a piece with the same numbers in it is another table's
    other = Table().file(40, "x", (5, 5)).put(41, [_name((5, 5), "directory name", 0)], base=(40, 1)).bytes(40)
    rows = _search(_on_a_volume((0, table), (one, other)))[0]
    assert next(row for row in rows if row["offset"] == 0)["name"] == "DIRNAM~1"


def _with_system_files(made: int) -> Table:
    table = Table(made)
    for number, name in mftsearch.SYSTEM.items():
        if number:                                          # record 0 is lost
            table.file(number, name, (5, 5))
    return table


def test_a_files_names_tell_when_it_was_made_where_its_times_were_set_back():
    table = _with_system_files(1000).folder(40, "dir", made=2000)
    table.file(50, "f", (40, 1), made=3000, changed=-5000)
    assert _paths(_on_a_volume((0, table.bytes())))[50 * 1024] == ("/dir/f", None)


@pytest.mark.parametrize("system, later, formats, likely", [
    (True, 3000, 1, True),
    (False, 3000, 0, False),                                # no format is known
    (True, None, 1, False),                                 # nothing shows that the table reached the file's place
    (True, -1, 1, False),                                   # a file from before the format shows nothing
    (True, 3000, 2, False)])
def test_a_folder_made_after_its_file_is_likely_where_one_format_was_found(system, later, formats, likely):
    table = _with_system_files(1000) if system else Table(1000)
    table.folder(40, "dir", made=2000)
    table.records[50] = Table(-5000).file(50, "f", (40, 1)).records[50]
    if later is not None:
        table.records[60] = Table(later).file(60, "later", (5, 5)).records[60]
    pieces = [(0, table.bytes())]
    if formats == 2:
        pieces.append((2 << 20, _with_system_files(90_000).bytes(1)))
    rows, result = _search(_on_a_volume(*pieces))
    assert len(result.summary["formats"]) == formats
    row = next(row for row in rows if row["record"] == 50)
    if likely:
        assert (row["path"], row["path_whole"], row["path_note"]) == ("/dir/f", True, mftsearch.SAID[mftsearch.LIKELY])
    else:
        assert row["path"] == "(MFT record 40, sequence 1)/f" and "a program set the file's times" in row["path_note"]


def test_a_record_of_before_windows_xp_has_no_number_and_none_is_made_up():
    raw = bytearray(Table().file(70, "old.txt", (40, 1)).records[70])
    array = raw[0x30:0x36]                      # the update sequence array where NT 4 and 2000 have it
    raw[0x2A:0x30], raw[0x30:0x36] = array, bytes(6)
    struct.pack_into("<H", raw, 4, 0x2A)
    row, = _search(_on_a_volume((0, Table().folder(40, "dir").bytes()), (1 << 20, bytes(raw))))[0][1:]
    assert (row["record"], row["name"], row["path"]) == (None, "old.txt", "(MFT record 40, sequence 1)/old.txt")
    assert "gives no number of its own (written before Windows XP)" in row["note"]


@pytest.mark.parametrize("size", [1024, 4096])
def test_a_record_is_found_wherever_it_lies(size, monkeypatch):
    """At any sector, over the end of a piece that is read, and at the volume's end."""
    monkeypatch.setattr(mftsearch, "READ", 16384)
    raw = Table(size=size).file(70, "f", (5, 5)).records[70]
    places = [512, 16384 - 512, 3 * 16384 - size + 512, 5 * 16384, 10 * 16384 - size]
    rows, result = _search(_on_a_volume(*((at, raw) for at in places), size=10 * 16384))
    assert [(r["offset"], r["record_size"]) for r in rows] == [(at, size) for at in places]
    assert result.summary["searched_to"] == 10 * 16384


def test_a_torn_record_is_counted_with_its_place_and_not_listed():
    raw = bytearray(Table().file(70, "f", (5, 5)).records[70])
    raw[1022:1024] = b"xx"
    rows, result = _search(_on_a_volume((4096, bytes(raw)), (8192, b"FILE of text")))
    assert rows == [] and result.summary["not_intact"] == 2 and result.summary["not_intact_places"] == [4096, 8192]
    assert any(note.startswith("no FILE record found in the 16777216 bytes searched") for note in result.notes)


def test_records_in_a_found_files_runs_are_told_by_piece():
    """A disk image in a file has records of its own: the file whose runs hold a piece is named."""
    inner = Table().file(30, "inner", (5, 5)).bytes(30)
    outer = Table().file(50, "disk.vhd", (5, 5), data=[_runs([(256, 16)], 65536, 65536)]).bytes(50)
    _, result = _search(_on_a_volume((0, outer), (1 << 20, inner)))
    first, second = result.summary["largest_pieces"]
    assert first["in_runs_of"] == [] and second["in_runs_of"] == [{"offset": 0, "record": 50, "name": "disk.vhd"}]


def test_what_a_found_log_file_record_says_is_its_place():
    log = Table().file(2, "$LogFile", (5, 5), sequence=2, data=[_runs([(256, 16)], 65536, 65536)]).bytes(2)
    rows, _ = _search(_on_a_volume((0, log), (1 << 20, Table().file(30, "logged", (5, 5)).bytes(30))))
    assert [r["place"] for r in rows] == [None, "$LogFile, as the record at byte 0 has it"]


# -- hostile records ------------------------------------------------------------------------------------------------------

def test_names_cannot_leave_their_folder():
    table = Table().folder(40, "..").file(41, "a/b", (40, 1)).file(42, "x\0y", (5, 5)).file(43, "\ud800", (5, 5))
    rows = {r["record"]: r["path"] for r in _search(_on_a_volume((0, table.bytes())))[0]}
    assert rows == {40: "/..", 41: "/../a\\x2fb", 42: "/x\\x00y", 43: "/\\uD800"}


def test_folders_that_name_one_another_and_chains_without_end():
    table = Table().folder(40, "a", (41, 1)).folder(41, "b", (40, 1)).file(42, "f", (40, 1))
    rows = {r["record"]: r for r in _search(_on_a_volume((0, table.bytes())))[0]}
    assert rows[42]["path"] == "(MFT record 41, sequence 1)/a/f" and rows[42]["path_note"] == "its folders name one another"
    assert not rows[40]["path_whole"]


@pytest.mark.parametrize("deepest_first", [False, True])
def test_a_long_chain_costs_a_step_for_each_folder(deepest_first):
    """Each folder's path looked for from the root again was the square of the depth."""
    count, table = 5000, Table()
    for n in range(count):
        parent = n + 1 if deepest_first else n - 1
        table.folder(100 + n, "d", (5, 5) if not 0 <= parent < count else (100 + parent, 1))
    data = _on_a_volume((0, table.bytes(100)))
    with at_most(count * 400, mftsearch):
        rows, _ = _search(data)
    assert sum(r["path_whole"] for r in rows) == mftsearch.MAX_DEPTH + 1
    assert {r["path_note"] for r in rows if not r["path_whole"]} == {"more than 1000 folders or 32767 characters"}


def test_what_is_kept_of_the_paths_is_bounded(monkeypatch):
    monkeypatch.setattr(mftsearch, "MAX_KEPT", 2000)
    table = Table()
    for n in range(200):
        table.folder(100 + n, f"folder{n}").file(400 + n, "f", (100 + n, 1))
    with mftsearch.opened(_volume(BadDisk(_on_a_volume((0, table.bytes())))), cli.CACHE) as search:
        search.scan()
        assert {row["path"] for row in search.rows()} >= {f"/folder{n}/f" for n in range(200)}
        assert len(search._paths) < 20 and search._kept <= 2000


@pytest.mark.parametrize("seed", range(6))
def test_records_that_lie_end_no_search(seed):
    """Every byte of a record may be anything, with an update sequence that checks out."""
    rng = random.Random(seed)
    table = Table().folder(40, "dir").file(41, "f", (40, 1), data=[_runs([(9, 3), (None, 2)], 20_000, 20_480)])
    pieces = []
    for n in range(400):
        raw = bytearray(mftfast_sectors(table.records[rng.choice((40, 41))]))
        for _ in range(rng.randrange(1, 12)):
            at = rng.randrange(6, 400)
            raw[at] = rng.choice((0, 1, 0x7F, 0x80, 0xFF, rng.randrange(256)))
        pieces.append((n * 1024, sealed(raw)))
    rows, result = _search(_on_a_volume(*pieces))
    assert len(rows) + result.summary["not_intact"] == 400 and len(rows) > 200
    list(result.render("csv", rows)), list(result.render("json", rows))


def mftfast_sectors(raw: bytes) -> bytearray:
    buf = bytearray(raw)
    assert mftfast.apply_fixups(buf)
    return buf


def sealed(raw: bytearray) -> bytes:
    """The record with an update sequence array made for it."""
    if not 42 <= struct.unpack_from("<H", raw, 4)[0] <= 500:
        return bytes(raw)
    at = struct.unpack_from("<H", raw, 4)[0]
    raw[at:at + 2] = b"\1\1"
    for i in (1, 2):
        raw[at + 2 * i:at + 2 * i + 2] = raw[i * 512 - 2:i * 512]
        raw[i * 512 - 2:i * 512] = b"\1\1"
    return bytes(raw)


def test_every_sector_with_the_signature_costs_one_look():
    data = b"FILE" * (1 << 20)
    with at_most(8192 * 40, mftsearch):
        rows, result = _search(data)
    assert rows == [] and result.summary["not_intact"] == 8192


# -- the source, the cache, the command and the page ----------------------------------------------------------------------

def test_a_source_that_is_gone_ends_the_search_and_keeps_what_was_found(monkeypatch):
    monkeypatch.setattr(mftsearch, "READ", 1 << 20)
    table = Table().folder(40, "dir").file(41, "f.txt", (40, 1)).bytes()
    data = _on_a_volume((1 << 20, table), (8 << 20, table))
    disk = BadDisk(data, range(4 << 20, 4 << 20 | 1), lambda at: RemoteError("no answer"))
    disk.answers = lambda: False
    volume = Volume("0", 0, disk.size, "", SubFile(disk, 0, disk.size))
    result = ops.run_mft_search(types.SimpleNamespace(volume=volume, disk=disk), types.SimpleNamespace(), lambda m: None)
    assert [row["path"] for row in result.rows] == ["/dir", "/dir/f.txt"]
    assert result.summary["searched_to"] == 4 << 20 and result.summary["stopped"] == "the disk's source did not answer"
    assert result.summary["source_failures"]["reads"] == 1 and result.notes[0].startswith("INCOMPLETE: ")
    assert any("What comes after was not searched" in note for note in result.notes)


def test_what_was_found_is_kept_in_a_private_folder_and_removed(cache):
    seen = []

    def log(message):
        seen.extend((path.stat().st_mode & 0o777, sorted(p.name for p in path.iterdir())) for path in cache.glob("cdexp-mft-*"))
    rows, _ = _search(_on_a_volume((0, Table().folder(40, "dir").bytes())), log)
    assert len(rows) == 1 and seen
    assert (0o700, ["in-use", "records.sqlite"]) in seen or sys.platform == "win32"
    assert _folders(cache) == []

    def cancelled(message):
        if message.startswith("putting"):
            raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        _search(_on_a_volume((0, Table().folder(40, "dir").bytes())), cancelled)
    assert _folders(cache) == []


def test_what_a_killed_search_left_is_removed_by_the_next_and_a_live_ones_is_not(cache):
    """Its database has names from the evidence in it."""
    script = """
import pathlib, sys, time, types
from cdexp import mftsearch
volume = types.SimpleNamespace(fh=open(sys.argv[1], 'rb'), size=1 << 20, fs_type=None)
with mftsearch.opened(volume, pathlib.Path(sys.argv[2])) as search:
    print(search.folder, flush=True)
    time.sleep(120)
"""
    image = cache.parent.parent / "image"
    image.write_bytes(bytes(1 << 20))
    running = subprocess.Popen([sys.executable, "-c", script, str(image), str(cache.parent)], stdout=subprocess.PIPE, text=True)
    try:
        folder = Path(running.stdout.readline().strip())
        assert folder.parent == cache and (folder / "records.sqlite").exists()
        older_than_a_minute = time.time() - 2 * mftsearch.YOUNG
        os.utime(folder, (older_than_a_minute, older_than_a_minute))
        said = []
        _search(_on_a_volume((0, Table().folder(40, "dir").bytes())), said.append)
        assert (folder / "records.sqlite").exists() and not any("killed" in line for line in said)
        older = cache / "cdexp-mft-nolock"      # nothing tells whether its search is alive
        older.mkdir()
    finally:
        running.kill()
        running.wait()
        running.stdout.close()
    os.utime(folder)            # made just now: a living search may not have its lock yet
    _search(_on_a_volume((0, Table().folder(40, "dir").bytes())), said.append)
    assert (folder / "records.sqlite").exists() and not any("killed" in line for line in said)
    os.utime(folder, (older_than_a_minute, older_than_a_minute))
    _search(_on_a_volume((0, Table().folder(40, "dir").bytes())), said.append)
    assert _folders(cache) == [older] and any("removed what 1 search(es)" in line for line in said)


def _folders(cache):
    return [path for path in cache.iterdir() if path.name != mftsearch.SEARCHES_LOCK]


def test_a_search_that_stands_still_before_it_holds_its_lock_keeps_its_folder(cache, monkeypatch):
    """Another cdexp's search came between the lock file's making and its holding, over a minute after the folder's: it took
    the folder for one left behind, and removed it (the Daybreak review)."""
    sweep = [sys.executable, "-c", "import pathlib, sys; from cdexp import mftsearch; mftsearch.SEARCHES_WAIT = 0.2; "
             "print(mftsearch.remove_left(pathlib.Path(sys.argv[1]))[0])", str(cache)]
    real, said = mftsearch.proclock.try_hold, []

    def late(fh):
        if Path(str(getattr(fh, "name", ""))).name == mftsearch.LOCK:       # made, and not held yet
            old = time.time() - 2 * mftsearch.YOUNG
            os.utime(Path(fh.name).parent, (old, old))
            said.append(subprocess.run(sweep, capture_output=True, text=True, timeout=60).stdout.strip())
        return real(fh)
    monkeypatch.setattr(mftsearch.proclock, "try_hold", late)
    rows, _ = _search(_on_a_volume((0, Table().folder(40, "dir").bytes())))
    assert said == ["0"] and len(rows) == 1 and _folders(cache) == []


def test_a_folder_of_searches_that_stays_held_gives_no_lock_that_could_be_taken(cache, monkeypatch):
    cache.mkdir(parents=True, exist_ok=True)
    folder = cache / f"{mftsearch.PREFIX}x"
    folder.mkdir()
    monkeypatch.setattr(mftsearch, "SEARCHES_WAIT", 0.05)
    with mftsearch.proclock.alone(cache / mftsearch.SEARCHES_LOCK, 1) as held:
        assert held and mftsearch.remove_left(cache, folder) == (0, None)
    assert not (folder / mftsearch.LOCK).exists()
    gone, lock = mftsearch.remove_left(cache, folder)
    assert gone == 0 and lock is not None
    lock.close()


def test_a_folder_whose_database_another_program_has_open_is_left_for_the_next_search(cache, monkeypatch):
    """On Windows, where a file that is open does not go: the lock's file went, so no later search took the folder for one
    left over, and its names from the evidence stayed (the Windows x64 engineer, 2026-12-24)."""
    unlink = Path.unlink

    def held(path, *args, **kwargs):
        if path.name == "records.sqlite":
            raise PermissionError(13, "The process cannot access the file because it is being used by another process")
        return unlink(path, *args, **kwargs)
    volume, said = _on_a_volume((0, Table().folder(40, "dir").bytes())), []
    with monkeypatch.context() as other:
        other.setattr(Path, "unlink", held)
        _search(volume, said.append)                        # its own end
        (folder,) = _folders(cache)
        assert sorted(path.name for path in folder.iterdir()) == ["in-use", "records.sqlite"]
        assert any("could not be removed" in line and str(folder) in line for line in said)
        assert mftsearch.remove_left(cache)[0] == 0            # not a minute old
        old = time.time() - 2 * mftsearch.YOUNG
        os.utime(folder, (old, old))
        assert mftsearch.remove_left(cache)[0] == 0 and (folder / "in-use").exists()       # tried, and still held
    os.utime(folder, (old, old))
    assert mftsearch.remove_left(cache)[0] == 1 and _folders(cache) == []


def test_a_full_cache_ends_the_search_and_says_so(monkeypatch):
    monkeypatch.setattr(mftsearch.shutil, "disk_usage", lambda path: types.SimpleNamespace(free=1000))
    rows, result = _search(_on_a_volume((0, Table().folder(40, "dir").bytes()), size=80 << 20))
    assert len(rows) == 1 and result.summary["searched_to"] == 64 << 20
    assert any("less than 1 GiB is free in the cache folder" in note for note in result.notes)


def test_a_disk_of_bad_places_is_given_up_in_bounds(monkeypatch):
    monkeypatch.setattr(damaged, "MAX_FAILED", 10)
    disk = BadDisk(_on_a_volume((0, Table().folder(40, "dir").bytes())), range(4 << 20, 12 << 20))
    reads = []
    real = disk.error
    disk.error = lambda at: reads.append(at) or real(at)
    session = types.SimpleNamespace(volume=Volume("0", 0, disk.size, "", SubFile(disk, 0, disk.size)), disk=disk)
    result = ops.run_mft_search(session, types.SimpleNamespace(), lambda m: None)
    assert len(list(result.rows)) == 1 and len(reads) <= 12 and result.summary["unread_bytes"] >= 8 << 20


def test_the_command_and_the_job_on_a_volume_that_does_not_open(tmp_path, capsys, server):  # noqa: F811
    image = tmp_path / "lost.img"
    image.write_bytes(_wiped(_fixture("ntfs-traps.img.gz")))
    cli.main(["mft-search", "-v", "at:0", "--format", "json", str(image)])
    out = capsys.readouterr()
    rows = [json.loads(line) for line in out.out.splitlines()]
    assert len(rows) > 50 and rows[0]["disk_offset"] == rows[0]["offset"]
    assert out.err.index("reading all of volume at:0") < out.err.index("bytes: ") and "reach the root folder" in out.err
    server.json("POST", "/api/disks", {"name": "z", "url": str(image)}, expect=201)
    job = server.json("POST", vol_url("z", "at:0", "analysis/mft-search"), {}, expect=202)["job"]
    done = server.wait_job(job["id"])
    assert done["status"] == "done" and done["result"]["rows"] == len(rows)
    page = server.json("GET", f"/api/jobs/{job['id']}/result?limit=5")
    assert [c["key"] for c in page["columns"]] == ops.MFT_SEARCH_COLUMNS and page["rows"][0]["record"] == rows[0]["record"]


def test_info_names_the_search_for_a_volume_that_does_not_open(tmp_path, capsys):
    image = tmp_path / "lost.img"
    image.write_bytes(_wiped(_fixture("ntfs-traps.img.gz")))
    cli.main(["info", str(image)])
    assert "`cdexp mft-search` looks for its records all over the volume" in capsys.readouterr().out


def test_the_times_are_the_records_own():
    row, = _search(_on_a_volume((0, Table().file(40, "f", (5, 5), made=60, changed=30).bytes())))[0]
    assert row["created"] == ops._ns_text(NS_2020) and row["changed"] == ops._ns_text(NS_2020 + 30 * 10 ** 9)
    assert row["fn_created"] == ops._ns_text(NS_2020 + 60 * 10 ** 9)


def test_the_runs_held_in_memory_are_bounded_by_their_number(monkeypatch):
    """A record of 4 KiB can name over a thousand runs, so the number of records held bounds nothing."""
    monkeypatch.setattr(mftsearch, "EXTENT_BATCH", 10)
    table = Table()
    for number in range(30, 50):
        table.file(number, f"f{number}", (5, 5), data=[_runs([(100, 1), (200, 1), (300, 1)], 3 * 4096, 3 * 4096)])
    held, keep = [], mftsearch.Search._keep

    def kept(self, raw, at):
        keep(self, raw, at)
        held.append(len(self._extents))

    monkeypatch.setattr(mftsearch.Search, "_keep", kept)
    rows, _ = _search(_on_a_volume((0, table.bytes(30))))
    assert len(rows) == 20 and max(held) < 10 + 3 and sum(held) > 0
