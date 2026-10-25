"""dissect.ntfs#60's workaround (cdexp/ntfsfix.py): an attribute header near the end of an MFT record."""

import struct

from cdexp import ntfsfix

ntfsfix.patch()

from dissect.ntfs.mft import MftRecord  # noqa: E402 (after the patch)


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
