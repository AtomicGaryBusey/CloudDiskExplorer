"""The workarounds of cdexp/ntfsfix.py: an attribute header near the end of an MFT record (dissect.ntfs#60), and the
last part of a compressed file."""

import hashlib
import io
import lzma
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

from cdexp import ntfsfix

ntfsfix.patch()

from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE  # noqa: E402
from dissect.ntfs.mft import MftRecord  # noqa: E402 (after the patch)
from dissect.ntfs.stream import CompressedRunlistStream  # noqa: E402


def _resident(type_code: int, value: bytes, length: int, name: str = "") -> bytes:
    name_raw = name.encode("utf-16-le")
    header = struct.pack("<IIBBHHHIHBB", type_code, length, 0, len(name), 24, 0, 0, len(value), 24 + len(name_raw), 0, 0)
    return (header + name_raw + value).ljust(length, b"\x00")


def _record(attrs: bytes) -> bytes:
    record = bytearray(1024)
    struct.pack_into("<4sHHQHHHHII", record, 0, b"FILE", 0x30, 3, 0, 1, 1, 0x38, 1, 1000, 1024)
    record[0x38:0x38 + len(attrs)] = attrs
    end = 0x38 + len(attrs)
    if end + 4 <= len(record):
        record[end:end + 4] = b"\xff\xff\xff\xff"
    struct.pack_into("<HHH", record, 0x30, 1, 0, 0)
    record[510:512] = record[1022:1024] = b"\x01\x00"
    return bytes(record)


def test_a_resident_attribute_at_the_end_of_a_record_is_read():
    record = MftRecord.from_bytes(_record(_resident(0x80, b"", 904, "pad") + _resident(0x80, b"hello", 32)))
    assert [a.name for a in record.attributes[0x80]] == ["pad", ""] and record.open().read() == b"hello"


def test_a_non_resident_header_cut_short_is_not_read_as_zeros():
    """Until 2026-10-25 any header of 16 bytes or more was padded, so a non-resident one cut by the record's end
    became an attribute whose run list and sizes were zeros."""
    nonresident = struct.pack("<IIBBHHH", 0x80, 72, 1, 0, 64, 0, 0).ljust(40, b"\x00")
    record = MftRecord.from_bytes(_record(_resident(0x80, b"", 928, "pad") + nonresident))
    assert [a.name for a in record.attributes[0x80]] == ["pad"]


# --- compressed files

FIXTURE = Path(__file__).parent / "fixtures" / "ntfs-compressed"


def test_files_that_windows_compressed_are_read_whole(tmp_path):
    """Until 2026-12-28 the last unit of a file was given as it lies on the disk where its clusters hold as many bytes as the
    file still had: 6 of these 16, with nothing said."""
    from cdexp import cli, files

    image = tmp_path / "ntfs-compressed.vhd"
    image.write_bytes(lzma.decompress(FIXTURE.with_suffix(".vhd.xz").read_bytes()))
    session = cli.Session(SimpleNamespace(disk=str(image), volume="0", rebuild=True))
    wrong, seen = [], 0
    for line in FIXTURE.with_suffix(".txt").read_text(encoding="utf-8").splitlines():
        name, size, digest = line.split()
        entry = session.index.db.execute("SELECT * FROM entries WHERE name = ? AND deleted = 0", (name,)).fetchone()
        data = b"".join(files.stream(session.volume, session.disk, entry))
        seen += 1
        if len(data) != int(size) or hashlib.sha256(data).hexdigest() != digest:
            wrong.append(name)
    session.index.db.close()
    session.disk.close()
    assert seen == 16 and wrong == []


CLUSTER, UNIT = 512, 16 * 512


def _packed(data: bytes) -> bytes:
    """`data` (at most 4 KiB, of one byte) as one LZNT1 chunk: the byte, then a copy of it over the rest."""
    body = b"\x02" + data[:1] + struct.pack("<H", len(data) - 4)     # one back; 12 bits of length while so little is out
    return struct.pack("<H", 0xB000 | len(body) - 1) + body


def _stream(clusters: bytes, runs, size: int, unit: int = 4) -> CompressedRunlistStream:
    return CompressedRunlistStream(io.BytesIO(clusters), runs, size, CLUSTER, unit)


def test_a_last_unit_that_takes_as_many_bytes_as_the_file_has_is_decompressed():
    raw = _packed(b"A" * 512).ljust(CLUSTER, b"\0")
    assert _stream(raw, [(0, 1), (None, 15)], 512).read() == b"A" * 512


def test_a_chunk_that_ends_early_goes_on_in_zeros():
    raw = (_packed(b"A" * 100) + _packed(b"B" * 4096)).ljust(CLUSTER, b"\0")
    assert _stream(raw, [(0, 1), (None, 15)], 8000).read() == b"A" * 100 + b"\0" * 3996 + b"B" * 3904


def test_the_split_of_a_copy_into_place_and_length_moves_after_16_bytes():
    """Up to 16 bytes out, 12 of a copy's 16 bits are its length; from 17 on 11."""
    letters = b"ABCDEFGHIJKLMNOP"
    copy = struct.pack("<H", 1 << 12 | 2)                       # 16 out: two back, five long
    later = struct.pack("<H", 1 << 11 | 1)                      # 21 out: two back, four long
    body = b"\0" + letters[:8] + b"\0" + letters[8:] + b"\x03" + copy + later
    raw = struct.pack("<H", 0xB000 | len(body) - 1) + body
    assert _stream(raw.ljust(CLUSTER, b"\0"), [(0, 1), (None, 15)], 25).read() == letters + b"OPOPO" + b"POPO"


def test_a_read_of_less_than_a_unit_gives_the_whole_unit():
    raw = _packed(b"A" * 4096).ljust(CLUSTER, b"\0")
    assert _stream(raw, [(0, 1), (None, 15)], 4096)._read(0, 100) == (b"A" * 4096).ljust(UNIT, b"\0")


def test_units_are_read_from_anywhere_in_the_file():
    raw = _packed(b"A" * 4096).ljust(CLUSTER, b"\0") + bytes(range(256)) * 32 + _packed(b"C" * 512).ljust(CLUSTER, b"\0")
    whole = (b"A" * 4096).ljust(UNIT, b"\0") + bytes(range(256)) * 32 + bytes(UNIT) + b"C" * 512
    stream = _stream(raw, [(0, 1), (None, 15), (1, 16), (None, 16), (17, 1), (None, 15)], len(whole))
    assert stream.read() == whole
    for at, size in ((4000, 200), (UNIT - 1, 2), (UNIT + 5, UNIT), (3 * UNIT + 100, 9000)):
        stream.seek(at)
        assert stream.read(size) == whole[at:at + size]


def test_clusters_that_hold_no_compressed_data_are_given_as_they_are_only_at_the_end():
    plain = b"plain text of a file".ljust(CLUSTER, b".")
    assert _stream(plain, [(0, 1), (None, 15)], CLUSTER).read() == plain
    with pytest.raises(OSError, match="chunk 0 does not begin as one"):
        _stream(plain, [(0, 1), (None, 15)], CLUSTER + 1).read()


@pytest.mark.parametrize("raw, said", [
    (struct.pack("<H", 0xB000 | 3) + b"\x01\x00\x00\x00", "chunk 0 does not decompress"),       # a copy from before the start
    (_packed(b"A" * 4096) + struct.pack("<H", 0xBFFF), "chunk 1 does not begin as one, or goes on past it"),
    (struct.pack("<H", 0xB000 | 5) + b"\x06A" + struct.pack("<HH", 4092, 90), "chunk 0 does not decompress"),    # over 4 KiB
    (struct.pack("<H", 0xB000 | 5) + b"\x02A" + struct.pack("<H", 4092) + b"BC", "chunk 0 does not decompress"),     # the same
    (struct.pack("<H", 0x8000 | 3) + b"\x02A" + struct.pack("<H", 50), "chunk 0 does not begin as one"),     # not its mark
    (struct.pack("<H", 0xB000 | 2) + b"\x02A\x00", "chunk 0 does not decompress"),       # half a copy
])
def test_a_damaged_unit_is_an_error_not_other_bytes(raw, said):
    with pytest.raises(OSError, match=said):
        _stream(raw.ljust(CLUSTER, b"\0"), [(0, 1), (None, 15)], 8000).read()


def test_a_size_that_a_record_claims_makes_no_list():
    """dissect's list of units: 2 ** 44 clusters of a hole filled the memory."""
    raw = _packed(b"A" * 4096).ljust(CLUSTER, b"\0")
    stream = _stream(raw, [(None, 1 << 44), (0, 1), (None, 15)], (1 << 44) * CLUSTER + 10)
    stream.seek((1 << 44) * CLUSTER - 5)
    assert stream.read(100) == bytes(5) + b"A" * 10


def test_a_run_of_a_negative_length_ends_what_is_read():
    """dissect gives a run's length as a signed number: the units' beginnings were no longer in order, and one of them could
    be of any length."""
    raw = bytes([7]) * (4 * UNIT)
    stream = _stream(raw, [(0, 16), (None, -16), (16, 32)], 2 * UNIT)
    assert stream.read(UNIT) == bytes([7]) * UNIT
    with pytest.raises(OSError, match="runs end before its size"):
        stream.read()


def test_a_unit_of_several_runs_is_read_in_order():
    raw = b"".join(bytes([n]) * CLUSTER for n in range(60))
    stream = _stream(raw, [(4, 3), (None, 0), (0, 2), (15, 40), (7, 3)], 47 * CLUSTER)
    order = [4, 5, 6, 0, 1, *range(15, 55), 7, 8]
    assert stream.read() == b"".join(bytes([n]) * CLUSTER for n in order)


def test_clusters_past_the_end_of_the_volume_are_an_error():
    with pytest.raises(OSError, match="past the end of the volume"):
        _stream(bytes(UNIT - 1), [(0, 16)], UNIT).read()


@pytest.mark.parametrize("runs, size, wrong", [
    ([(0, 1), (None, 15)], CLUSTER, True), ([(0, 1), (None, 15)], CLUSTER - 1, False), ([(0, 1), (None, 15)], CLUSTER + 1, False),
    ([(0, 1), (3, 1), (None, 14)], 2 * CLUSTER, True), ([(0, 2)], 2 * CLUSTER, False), ([(None, 16)], CLUSTER, False),
    ([(0, 16), (20, 1), (None, 15)], 17 * CLUSTER, True), ([(0, 1), (None, 15)], 0, False),
    ([(None, 1), (0, 1), (None, 14)], CLUSTER, False),
])
def test_which_streams_were_given_raw(runs, size, wrong):
    assert ntfsfix.given_raw_before(_stream(bytes(UNIT * 2), runs, size)) is wrong


def test_find_lists_the_files_that_were_read_wrong(tmp_path, monkeypatch, capsys, server):  # noqa: F811
    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    image = tmp_path / "ntfs-compressed.vhd"
    image.write_bytes(lzma.decompress(FIXTURE.with_suffix(".vhd.xz").read_bytes()))
    want = {f"/c/{name}.bin" for name in ("half-1", "half-2", "half-17", "words-1", "words-17", "words-33")}
    cli.main(["find", str(image), "*", "--with", "compressed-end"])
    out, err = capsys.readouterr()
    assert {word for word in out.split() if word.startswith("/")} == want and "[attributes" not in out
    assert f", {len(want)} whose contents cdexp gave wrong before 2026-12-28" in err and "NOT looked at" not in err

    server.json("POST", "/api/disks", {"name": "x", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/x")["volumes"][0]["label"]
    cli.main(["index", "x", "-v", label])
    rows = server.json("GET", vol_url("x", label, "find", **{"with": "compressed-end"}))
    assert {row["path"] for row in rows} == want and all("xattr_names" not in row for row in rows)


def test_what_the_list_did_not_look_at_is_said(monkeypatch):
    class Group(list):
        def open(self):
            return self[0].open()

    class Attributes(dict):
        def find(self, name, code):
            return Group(a for a in self[code] if a.name == name)

    def attribute(name, size, resident=False):
        return SimpleNamespace(name=name, open=lambda: io.BytesIO(bytes(size)) if resident else
                               _stream(bytes(UNIT), [(0, 1), (None, 15)], size))

    from cdexp import files

    def record(fs, ref):
        if ref == 9:
            raise ValueError("no such record")
        if ref == 8:
            raise TimeoutError("no answer")
        held = {1: [attribute("", 5)], 2: [attribute("", 5, True), attribute("s", CLUSTER)], 3: [attribute("", CLUSTER)]}
        return SimpleNamespace(attributes=Attributes({ATTRIBUTE_TYPE_CODE.DATA: held[ref]}))

    asked = []
    monkeypatch.setattr(files, "ntfs_record", lambda fs, ref: asked.append(ref) or record(fs, ref))

    def row(ref, size=CLUSTER, streams=None, kind="file", ntfs=None):
        return {"ref": ref, "size": size, "streams": streams, "path": f"/{ref}", "kind": kind, "ntfs": ntfs, "attributes": 0}
    volume = SimpleNamespace(fs=SimpleNamespace(cluster_size=CLUSTER))
    kept, said, whole = ntfsfix.compressed_ends(volume, [
        row(1), row(2, 5, '{"s": 512}'), row(3), row(3, None), row(None), row(9), row(3, None, None, "dir", '{"dir_data": 512}'),
        row(3, 0, None, "junction", '{"dir_data": 512}'), row(3, 0, None, "symlink", '{"dir_data": 512}'), row(3, 512, None, "dir"),
        row(3, 511), row(3, 0), row(3, 5, '{"s": 7}'), row(3, None, None, "dir")])
    assert set(kept) == {1, 2, 3, 6, 7, 8, 9}, said
    assert asked == [1, 2, 3, 3, 9, 3, 3, 3, 3]                          # not where every stream ends inside a cluster
    assert whole and "14 entries looked at, 7 whose" in said
    assert said.endswith("; 1 more could not be looked at, the first /9: no such record")
    kept, said, whole = ntfsfix.compressed_ends(volume, [row(3)] * 5, stop_after=1)
    assert len(kept) == 2 and not whole and "3 more NOT looked at" in said
    with pytest.raises(TimeoutError):
        ntfsfix.compressed_ends(volume, [row(8)])


def test_a_unit_no_ntfs_volume_has_and_runs_that_end_early_are_refused():
    with pytest.raises(OSError, match="units of 2 \\*\\* 30 clusters"):
        _stream(b"", [(0, 1)], 100, 30).read()
    with pytest.raises(OSError, match="runs end before its size"):
        _stream(bytes(UNIT), [(0, 16)], UNIT + 1).read()
