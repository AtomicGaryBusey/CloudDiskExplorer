"""Two deleted NTFS files that name the same clusters: one was written over the other, then deleted too, so $Bitmap has
the clusters as free and nothing said that the bytes read may be the other file's (as on FAT: test_fat_claims).

Uses tests/fixtures/ntfs-meta.img.gz (ntfs-3g); MFT record 70 is a 5,000-byte non-resident file."""

import csv
import io
import sqlite3
import struct

import pytest
from dissect.ntfs import NTFS

from cdexp import cli, files, index, mftfast
from cdexp.blob import LocalDisk
from cdexp.disk import get_volume
from test_allocation import FILE, _data_attribute, _set_bitmap, env, image, patch_record  # noqa: F401 (fixtures)
from test_gui import server, vol_url  # noqa: F401 (fixture)
from test_mftfast import _attr, file_name, make_record


def _delete(raw):
    struct.pack_into("<H", raw, 0x16, struct.unpack_from("<H", raw, 0x16)[0] & ~1)


def _plain_file(fs) -> int:
    """Another live file with one resident, unnamed $DATA."""
    for segment in range(64, 200):
        try:
            record = fs.mft.get(segment)
            data = list(record.attributes.DATA)
        except Exception:
            continue
        if segment != FILE and record.header.Flags & 1 and len(data) == 1 and data[0].header.resident and not data[0].name:
            return segment
    raise AssertionError("no such file")


def two_deleted(image) -> tuple[int, list[int]]:  # noqa: F811
    """Record 70 and another file made deleted, with the same free clusters: (the other's segment, the clusters)."""
    with open(image, "rb") as fh:
        fs = NTFS(fh)
        other = _plain_file(fs)
        clusters = [c for lcn, count in fs.mft.get(FILE).dataruns("") for c in range(lcn, lcn + count)]
    taken = {}

    def take(raw):
        at = _data_attribute(raw)
        taken["attribute"] = bytes(raw[at:at + struct.unpack_from("<I", raw, at + 4)[0]])
        _delete(raw)

    def put(raw):
        at = _data_attribute(raw)
        rest = bytes(raw[at + struct.unpack_from("<I", raw, at + 4)[0]:struct.unpack_from("<I", raw, 0x18)[0]])
        new = taken["attribute"] + rest
        raw[at:at + len(new)] = new
        struct.pack_into("<I", raw, 0x18, at + len(new))
        _delete(raw)
    patch_record(image, FILE, take)
    patch_record(image, other, put)
    _set_bitmap(image, clusters, False)
    return other, clusters


@pytest.fixture
def pair(image):  # noqa: F811
    return image, *two_deleted(image)


def _index(path, tmp_path, name="i.db"):
    disk = LocalDisk(str(path))
    volume = get_volume(disk, "0")
    said = []
    return disk, volume, index.build_index(volume, disk, tmp_path / name, log=said.append), said


def _row(idx, ref):
    return idx.db.execute("SELECT * FROM entries WHERE ref = ? AND deleted = 1", (ref,)).fetchone()


def test_each_names_the_other(pair, tmp_path):
    path, other, _ = pair
    disk, volume, idx, said = _index(path, tmp_path)
    with disk:
        mine, its = _row(idx, FILE), _row(idx, other)
        assert files.ntfs_shared_with(mine, idx) == {"": its["path"]} and files.ntfs_shared_with(its, idx) == {"": mine["path"]}
        assert files.deleted_clusters(volume, mine) == files.deleted_clusters(volume, its) == "unknown"
        assert sum("name clusters that other deleted files name too" in line for line in said) == 1
        marked = idx.db.execute("SELECT COUNT(*) FROM entries WHERE ntfs LIKE '%shared_with%'").fetchone()[0]
        assert marked == 2
        assert "shared_unchecked" not in mine["ntfs"] + its["ntfs"]      # all of it was compared
        idx.db.close()


def test_stat_cat_and_the_manifest_say_so(pair, tmp_path, capsys):
    path, _, _ = pair
    cli.main(["stat", str(path), f"@{FILE}"])
    out = capsys.readouterr().out
    assert "clusters also claimed by" in out and "may be that one's" in out and "most likely still" not in out
    cli.main(["cp", str(path), f"@{FILE}", "--deleted", "-o", str(tmp_path / "out")])
    with open(tmp_path / "out" / "cdexp-manifest.csv", encoding="utf-8", newline="") as fh:
        row, = csv.DictReader(fh)
    assert row["clusters"] == "unknown" and "a later file's bytes" in row["notes"]


def test_clusters_a_live_file_has_now_are_still_counted(pair, tmp_path):
    """What is known to be overwritten is the stronger word."""
    path, _, clusters = pair
    _set_bitmap(path, clusters, True)
    disk, volume, idx, _ = _index(path, tmp_path)
    with disk:
        assert files.deleted_clusters(volume, _row(idx, FILE)) == (len(clusters), len(clusters))
        assert files.ntfs_shared(_row(idx, FILE)) == files.SHARED
        idx.db.close()


def test_a_deleted_file_alone_is_not_marked(image, tmp_path):  # noqa: F811
    with open(image, "rb") as fh:
        clusters = [c for lcn, count in NTFS(fh).mft.get(FILE).dataruns("") for c in range(lcn, lcn + count)]
    patch_record(image, FILE, _delete)
    _set_bitmap(image, clusters, False)
    disk, volume, idx, _ = _index(image, tmp_path)
    with disk:
        assert files.ntfs_shared(_row(idx, FILE)) == ""
        assert files.deleted_clusters(volume, _row(idx, FILE)) == (len(clusters), 0)
        idx.db.close()


def test_the_gui_gives_it(pair, server):  # noqa: F811
    path, other, _ = pair
    server.json("POST", "/api/disks", {"name": "x", "url": str(path)}, expect=201)
    job = server.json("POST", vol_url("x", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    mine, its = (server.json("GET", vol_url("x", "0", "entry", path=f"@{ref}")) for ref in (FILE, other))
    assert mine["clusters_shared_with"] == {"": its["path"]}
    assert "may be that one's" in mine["ntfs_recovery"]["contents"]


@pytest.mark.parametrize("before", ["2", "3"])
def test_an_index_made_before_is_built_again_only_where_files_are_deleted(pair, tmp_path, before):
    disk, _, idx, _ = _index(pair[0], tmp_path)
    with disk:
        assert idx.complete
        idx.db.execute("UPDATE meta SET value = ? WHERE key = 'ntfs_reader'", (before,))
        assert not idx.complete
        idx.db.execute("UPDATE meta SET value = '0' WHERE key IN ('deleted_records', 'corrupt_records')")
        assert idx.complete
        idx.db.close()


def _runs(pairs: bytes, kind=mftfast.DATA, name="", lowest=0) -> bytes:
    text = name.encode("utf-16-le")
    start = (64 + len(text) + 7) & ~7
    length = (start + len(pairs) + 1 + 7) & ~7
    header = struct.pack("<IIBBHHH", kind, length, 1, len(name), 64, 0, 0)
    body = struct.pack("<QQHHI", lowest, 0, start, 0, 0) + struct.pack("<QQQ", 4096, 4096, 4096)
    return ((header + body + text).ljust(start, b"\0") + pairs).ljust(length, b"\0")


class Rows:
    def __init__(self, tmp_path, parsed):
        self.idx = index.Index(tmp_path / "x.db")
        self.idx._insert([(f"/{n}", "/", str(n), "file", 1, n, 1, *[None] * 11, None, None) for n in parsed])
        self.idx.db.row_factory = sqlite3.Row
        self.said = []
        index._mark_claims(self.idx, parsed, self.said.append)

    def of(self, ref):
        return files.ntfs_shared_with(_row(self.idx, ref), self.idx)


def test_streams_folders_and_extension_records_claim_too(tmp_path):
    ten, twelve, far = b"\x11\x04\x0a", b"\x11\x01\x0c", b"\x11\x02\x64"        # 10-13, 12, 100-101
    records = [make_record(1, 1, [_attr(0x30, file_name(5, 5, "live")), _runs(ten)]),
               make_record(4, 0, [_attr(0x30, file_name(5, 5, "a")), _runs(far), _runs(ten, name="s")]),
               make_record(4, 2, [_attr(0x30, file_name(5, 5, "folder")), _runs(twelve, 0xA0, "$I30")]),
               make_record(4, 0, [_attr(0x30, file_name(5, 5, "b")), _runs(b"\x11\x01\x7f")]),
               make_record(3, 0, [_runs(b"\x11\x01\x65", lowest=1)], base_ref=3 | 3 << 48),     # b's, before it was deleted
               make_record(3, 0, [_runs(b"\x11\x01\x7f", lowest=1)], base_ref=3 | 9 << 48)]     # another file's, long gone
    parsed = mftfast.parse_mft(io.BytesIO(b"".join(records)), 1024)
    assert parsed[0].claims == []
    rows = Rows(tmp_path, parsed)
    assert rows.of(1) == {"s": "/2", "": "/3"} and rows.of(3) == {"": "/1"}
    assert rows.of(2) == {}                 # a folder's contents are not read from its record


def test_past_the_number_compared_it_is_not_known(pair, tmp_path, monkeypatch, capsys):
    """Not "free now: most likely still this file's contents": nothing was compared to say so."""
    monkeypatch.setattr(index, "MAX_CLAIMED_RUNS", 1)
    disk, volume, idx, _ = _index(pair[0], tmp_path)
    with disk:
        for ref in (FILE, pair[1]):
            row = _row(idx, ref)
            assert files.ntfs_shared(row) == files.SHARED_UNKNOWN and files.deleted_clusters(volume, row) == "unknown"
        idx.db.close()
    cli.main(["stat", str(pair[0]), f"@{FILE}"])
    out = capsys.readouterr().out
    assert "is not known" in out and "most likely still" not in out and "also claimed by" not in out


def test_a_record_of_very_many_streams_does_not_swell_the_index(tmp_path, monkeypatch):
    monkeypatch.setattr(index, "MAX_SHARED_STREAMS", 2)
    records = [make_record(4, 0, [_attr(0x30, file_name(5, 5, n)), *(_runs(b"\x11\x04\x0a", name=s) for s in "xyz")])
               for n in "ab"]
    rows = Rows(tmp_path, mftfast.parse_mft(io.BytesIO(b"".join(records)), 1024))
    row = _row(rows.idx, 0)
    assert len(rows.of(0)) == 2 and {files.ntfs_shared(row, s) for s in "xyz"} == {files.SHARED, files.SHARED_UNKNOWN}
    assert "/1" not in row["ntfs"]              # the other by its number: paths can be long


def test_more_runs_than_are_compared_are_said(tmp_path, monkeypatch):
    monkeypatch.setattr(index, "MAX_CLAIMED_RUNS", 1)
    records = [make_record(4, 0, [_attr(0x30, file_name(5, 5, n)), _runs(b"\x11\x04\x0a")]) for n in "ab"]
    rows = Rows(tmp_path, mftfast.parse_mft(io.BytesIO(b"".join(records)), 1024))
    assert rows.of(0) == {} and any("the rest are not compared" in line for line in rows.said)


def test_runs_that_are_not_compared_are_counted_too(tmp_path, monkeypatch):
    """Sparse runs, runs of no cluster and runs of no length: 50 records of them had 5,050 looked at for a limit of 2 (the
    Daybreak review)."""
    looked, real = [], mftfast.decode_runs

    def counted(*args):
        for run in real(*args):
            looked.append(run)
            yield run
    monkeypatch.setattr(mftfast, "decode_runs", counted)
    monkeypatch.setattr(index, "MAX_CLAIMED_RUNS", 2)
    records = [make_record(4, 0, [_attr(0x30, file_name(5, 5, f"{n}")), _runs(b"\x01\x01" * 100)]) for n in range(50)]
    records += [make_record(4, 0, [_attr(0x30, file_name(5, 5, n)), _runs(b"\x11\x04\x0a")]) for n in "ab"]
    rows = Rows(tmp_path, mftfast.parse_mft(io.BytesIO(b"".join(records)), 1024))
    assert len(looked) <= index.MOST_DECODED * 2 + 1
    assert any("the rest are not compared" in line for line in rows.said)
    assert {files.ntfs_shared(_row(rows.idx, n)) for n in (0, 50, 51)} == {files.SHARED_UNKNOWN}


@pytest.mark.parametrize("limit, value", [("MAX_CLAIMS", 2), ("MAX_CLAIM_BYTES", 20)])
def test_claims_past_what_is_kept_are_said_to_be_unchecked(tmp_path, monkeypatch, limit, value):
    monkeypatch.setattr(mftfast, limit, value)
    records = [make_record(4, 0, [_attr(0x30, file_name(5, 5, n)), _runs(b"\x11\x04\x0a")]) for n in "abcd"]
    parsed = mftfast.parse_mft(io.BytesIO(b"".join(records)), 1024)
    kept = [mftfast.NOT_KEPT not in record.claims for record in parsed.values()]
    assert kept == [True, True, False, False]
    rows = Rows(tmp_path, parsed)
    assert rows.of(0) == {"": "/1"} and any("the rest are not compared" in line for line in rows.said)
    assert {files.ntfs_shared(_row(rows.idx, n)) for n in (2, 3)} == {files.SHARED_UNKNOWN}


def test_the_names_of_claims_are_counted_with_them(monkeypatch):
    monkeypatch.setattr(mftfast, "MAX_CLAIM_BYTES", 150)
    records = [make_record(4, 0, [_attr(0x30, file_name(5, 5, n)), _runs(b"\x11\x04\x0a", name=n * 50)]) for n in "ab"]
    parsed = mftfast.parse_mft(io.BytesIO(b"".join(records)), 1024)
    assert [mftfast.NOT_KEPT in record.claims for record in parsed.values()] == [False, True]


def test_a_records_own_streams_are_no_other_file(tmp_path):
    records = [make_record(4, 0, [_attr(0x30, file_name(5, 5, "a")), _runs(b"\x11\x04\x0a"), _runs(b"\x11\x04\x0a", name="s")])]
    rows = Rows(tmp_path, mftfast.parse_mft(io.BytesIO(b"".join(records)), 1024))
    assert rows.of(0) == {} and files.ntfs_shared(_row(rows.idx, 0)) == ""
