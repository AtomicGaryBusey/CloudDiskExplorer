"""The workarounds of cdexp/ntfsfix.py: an attribute header near the end of an MFT record (dissect.ntfs#60), and the
last part of a compressed file."""

import hashlib
import io
import lzma
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from cdexp import ntfsfix

ntfsfix.patch()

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
    for line in FIXTURE.with_suffix(".txt").read_text().splitlines():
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


def test_a_unit_no_ntfs_volume_has_and_runs_that_end_early_are_refused():
    with pytest.raises(OSError, match="units of 2 \\*\\* 30 clusters"):
        _stream(b"", [(0, 1)], 100, 30).read()
    with pytest.raises(OSError, match="runs end before its size"):
        _stream(bytes(UNIT), [(0, 16)], UNIT + 1).read()
