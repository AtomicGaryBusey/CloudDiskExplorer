import io
import struct

import pytest

from cdexp import mftfast

FT_2020 = 132223104000000000  # 2020-01-01T00:00:00Z as FILETIME
NS_2020 = 1577836800 * 10**9


def _attr(attr_type, value, name_length=0):
    header_len = 24
    length = (header_len + len(value) + 7) & ~7
    header = struct.pack("<IIBBHHHIHBB", attr_type, length, 0, name_length, 0, 0, 0, len(value), header_len, 0, 0)
    return (header + value).ljust(length, b"\0")


def _nonresident_data(real_size):
    length = 72
    header = struct.pack("<IIBBHHH", mftfast.DATA, length, 1, 0, 0, 0, 0)
    body = struct.pack("<QQHHI", 0, 0, 64, 0, 0) + struct.pack("<QQQ", real_size, real_size, real_size)
    return (header + body).ljust(length, b"\0")


def make_record(segment_seq, flags, attrs, base_ref=0, size=1024):
    usa_offset, usa_count, first_attr = 48, size // 512 + 1, 56
    body = b"".join(attrs) + struct.pack("<I", mftfast.END)
    header = struct.pack("<4sHHQHHHHIIQH", b"FILE", usa_offset, usa_count, 0, segment_seq, 1, first_attr, flags,
                         first_attr + len(body), size, base_ref, 0)
    buf = bytearray(header.ljust(first_attr, b"\0") + body)
    buf = buf.ljust(size, b"\0")
    # Install the update sequence array: USN 0x0101, saving each sector's last two bytes.
    usn = b"\x01\x01"
    buf[usa_offset : usa_offset + 2] = usn
    for i in range(1, usa_count):
        end = i * 512
        buf[usa_offset + 2 * i : usa_offset + 2 * i + 2] = buf[end - 2 : end]
        buf[end - 2 : end] = usn
    return bytes(buf)


def file_name(parent_seg, parent_seq, name, namespace=1):
    encoded = name.encode("utf-16-le")
    return struct.pack("<QQQQQQQIIBB", parent_seg | (parent_seq << 48), FT_2020, FT_2020, 0, 0, 0, 0, 0, 0,
                       len(name), namespace) + encoded


def test_parses_names_times_and_sizes():
    si = struct.pack("<QQQQ", FT_2020, FT_2020 + 10, 0, FT_2020) + b"\0" * 16
    records = [
        make_record(1, 0x3, [_attr(0x10, si), _attr(0x30, file_name(5, 5, "Windows"))]),        # dir
        make_record(7, 0x1, [_attr(0x10, si), _attr(0x30, file_name(0, 1, "SYSTEM")),
                             _attr(0x30, file_name(0, 1, "SYSTEM~1", namespace=2)), _nonresident_data(14680064)]),
        make_record(3, 0x0, [_attr(0x30, file_name(0, 1, "gone.txt")), _attr(0x80, b"abc")]),   # deleted, resident
        b"\0" * 1024,                                                                           # empty slot
    ]
    parsed = mftfast.parse_mft(io.BytesIO(b"".join(records)), 1024)
    assert set(parsed) == {0, 1, 2}
    assert parsed[0].is_dir and parsed[0].in_use and parsed[0].names[0].name == "Windows"
    assert parsed[0].si[0] == NS_2020 and parsed[0].si[1] == NS_2020 + 1000
    assert parsed[1].size == 14680064 and [n.name for n in parsed[1].names] == ["SYSTEM", "SYSTEM~1"]
    assert parsed[1].names[0].parent == 0 and parsed[1].names[0].parent_seq == 1
    assert not parsed[2].in_use and parsed[2].size == 3


def test_a_torn_record_is_counted_not_dropped_silently():
    """Black-box finding 6 (tests/blackbox): a torn record was skipped with no count and no warning."""
    good = make_record(1, 0x1, [_attr(0x30, file_name(5, 5, "a.txt"))])
    record = bytearray(make_record(1, 0x1, [_attr(0x30, file_name(5, 5, "x"))]))
    record[510:512] = b"\x99\x99"  # sector end no longer matches the USN
    with pytest.raises(mftfast.DamagedRecord, match="update sequence"):
        mftfast.parse_record(0, bytes(record))
    corrupt = []
    parsed = mftfast.parse_mft(io.BytesIO(good + bytes(record)), 1024, corrupt=corrupt)
    assert list(parsed) == [0] and corrupt == [1]
    assert mftfast.parse_record(0, bytes(1024)) is None          # no FILE signature: no record, not damage


def test_an_attribute_chain_cut_short_is_counted_and_what_came_before_kept():
    """Black-box finding 6: an attribute whose length runs past the record ended the walk silently, and the file
    vanished from the index."""
    record = bytearray(make_record(1, 0x1, [_attr(0x10, bytes(72)), _attr(0x30, file_name(5, 5, "kept.txt")),
                                             _attr(0x80, b"data")]))
    first = struct.unpack_from("<H", record, 0x14)[0]
    second = first + struct.unpack_from("<I", record, first + 4)[0]
    third = second + struct.unpack_from("<I", record, second + 4)[0]
    struct.pack_into("<I", record, third + 4, 0x00FFFFF0)
    parsed = mftfast.parse_record(1, bytes(record))
    assert [n.name for n in parsed.names] == ["kept.txt"] and "past the record's" in parsed.damaged
    corrupt = []
    assert list(mftfast.parse_mft(io.BytesIO(bytes(record)), 1024, corrupt=corrupt)) == [0] and corrupt == [0]
    clean = mftfast.parse_record(1, make_record(1, 0x1, [_attr(0x30, file_name(5, 5, "a.txt"))]))
    assert clean.damaged is None


def test_extension_record_names_merge_into_base():
    mft = make_record(1, 0x1, [_attr(0x30, file_name(5, 5, "$MFT"))])
    # The base's $ATTRIBUTE_LIST names the extension record (segment 2); see parse_mft's merge checks.
    attr_list = struct.pack("<IHBBQQH", 0x30, 32, 0, 26, 0, 2 | (1 << 48), 0).ljust(32, b"\0")
    base = make_record(1, 0x1, [_attr(0x20, attr_list), _attr(0x30, file_name(5, 5, "a.txt"))])
    ext = make_record(1, 0x1, [_attr(0x30, file_name(5, 5, "hardlink.txt")), _nonresident_data(42)],
                      base_ref=1 | (1 << 48))
    parsed = mftfast.parse_mft(io.BytesIO(mft + base + ext), 1024)
    assert list(parsed) == [0, 1]
    assert [n.name for n in parsed[1].names] == ["a.txt", "hardlink.txt"] and parsed[1].size == 42


def _named_attr(attr_type, name, value):
    encoded = name.encode("utf-16-le")
    header_len = 24
    name_offset = header_len
    value_offset = (header_len + len(encoded) + 7) & ~7
    length = (value_offset + len(value) + 7) & ~7
    header = struct.pack("<IIBBHHHIHBB", attr_type, length, 0, len(name), name_offset, 0, 0, len(value),
                         value_offset, 0, 0)
    return (header + encoded).ljust(value_offset, b"\0") + value.ljust(length - value_offset, b"\0")


def test_alternate_data_streams():
    record = make_record(1, 0x1, [_attr(0x30, file_name(5, 5, "invoice.pdf")), _attr(0x80, b"%PDF"),
                                  _named_attr(0x80, "Zone.Identifier", b"[ZoneTransfer]\r\nZoneId=3\r\n")])
    parsed = mftfast.parse_record(0, record)
    assert parsed.size == 4
    assert parsed.streams == {"Zone.Identifier": 26}


def test_malformed_records_do_not_abort_parsing():
    good = make_record(1, 0x1, [_attr(0x30, file_name(5, 5, "ok.txt"))])
    # A non-resident $DATA header claiming to extend past the record end: struct would read out of bounds.
    bad = bytearray(make_record(1, 0x1, [_nonresident_data(1)]))
    attr_at = 56
    struct.pack_into("<I", bad, attr_at + 4, 1024 - attr_at)  # length to the very end of the record
    struct.pack_into("<I", bad, 24, 1024)                       # bytes in use: whole record
    bad[1016:1024] = bytes(8)
    corrupt = []
    parsed = mftfast.parse_mft(io.BytesIO(bytes(bad) + good + b"FILE" + b"\xff" * 1020), 1024, corrupt=corrupt)
    assert parsed[1].names[0].name == "ok.txt"


def test_fuzzed_records_never_raise():
    import random

    rng = random.Random(1234)
    si = struct.pack("<QQQQ", FT_2020, FT_2020, FT_2020, FT_2020) + b"\0" * 16
    seed = make_record(1, 0x1, [_attr(0x10, si), _attr(0x30, file_name(5, 5, "seed.bin")),
                                _named_attr(0x80, "ads", b"x" * 40), _nonresident_data(12345)])
    blob = bytearray()
    for _ in range(3000):
        mutated = bytearray(seed)
        for _ in range(rng.randint(1, 12)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        blob += mutated
    corrupt = []
    mftfast.parse_mft(io.BytesIO(bytes(blob)), 1024, corrupt=corrupt)  # must not raise


def test_short_reads_keep_segments_aligned():
    """Decrypting streams can return short reads; segment numbers must not drift."""
    records = [make_record(1, 0x1, [_attr(0x30, file_name(5, 5, f"f{i}.txt"))]) for i in range(40)]
    data = b"".join(records)

    class ShortReads(io.BytesIO):
        def read(self, n=-1):
            return super().read(min(n, 1000) if n and n > 0 else n)  # never a whole number of records

    parsed = mftfast.parse_mft(ShortReads(data), 1024, block=4096)
    assert [parsed[i].names[0].name for i in range(40)] == [f"f{i}.txt" for i in range(40)]


def test_an_extension_of_the_mft_itself_merges_and_a_short_attribute_is_damage():
    """The engineering review's D-515 (2026-12-15): an extension was told by `record.base` (its base segment), so one
    of $MFT's (base segment 0, with a sequence) was taken for a record of its own and never merged. And an attribute
    only 16 bytes long passed, its resident fields read from the next attribute's bytes: it is shorter than its own
    header, and said as damage."""
    attr_list = struct.pack("<IHBBQQH", 0x30, 32, 0, 26, 0, 1 | (1 << 48), 0).ljust(32, b"\0")
    mft = make_record(1, 0x1, [_attr(0x20, attr_list), _attr(0x30, file_name(5, 5, "$MFT"))])
    ext = make_record(1, 0x1, [_attr(0x30, file_name(5, 5, "$MFT-more"))], base_ref=0 | (1 << 48))
    parsed = mftfast.parse_mft(io.BytesIO(mft + ext), 1024)
    assert list(parsed) == [0] and [n.name for n in parsed[0].names] == ["$MFT", "$MFT-more"]
    short = struct.pack("<IIBBHHH", 0x10, 16, 0, 0, 0, 0, 0)             # a resident attribute of 16 bytes
    record = mftfast.parse_record(0, make_record(1, 0x1, [short, _attr(0x30, file_name(5, 5, "x"))]))
    assert "shorter than a resident attribute's header" in (record.damaged or ""), record.damaged


@pytest.mark.parametrize("base_ref", [0 | (7 << 48), 40 | (1 << 48)])
def test_a_record_naming_a_base_it_does_not_belong_to_is_kept_flagged(base_ref):
    """The commit security review of 14556d86: a record's base reference is on-disk data. One naming a base it does
    not belong to (here $MFT, with a sequence it does not have, or a segment that is not there), and holding a name,
    was dropped from the index: a file hidden by one field. It is kept as a record of its own, flagged, and counted."""
    mft = make_record(1, 0x1, [_attr(0x30, file_name(5, 5, "$MFT"))])
    hidden = make_record(1, 0x1, [_attr(0x30, file_name(5, 5, "evidence.docx"))], base_ref=base_ref)
    corrupt, unmerged = [], []
    parsed = mftfast.parse_mft(io.BytesIO(mft + hidden), 1024, corrupt=corrupt, unmerged=unmerged)
    assert [n.name for n in parsed[1].names] == ["evidence.docx"] and unmerged == [1] and 1 in corrupt
    assert "listed by itself" in parsed[1].ntfs_extra()["unmerged_extension"]


def test_a_deleted_extension_record_holding_a_name_is_kept_flagged():
    """The same review: a record not in use with a base reference set was skipped before any check, so a deleted
    file's record could be hidden by that one field. Its names are kept, as a deleted record's are, flagged."""
    mft = make_record(1, 0x1, [_attr(0x30, file_name(5, 5, "$MFT"))])
    gone = make_record(1, 0x0, [_attr(0x30, file_name(5, 5, "deleted.txt"))], base_ref=0 | (3 << 48))
    parsed = mftfast.parse_mft(io.BytesIO(mft + gone), 1024)
    assert not parsed[1].in_use and [n.name for n in parsed[1].names] == ["deleted.txt"]
    assert parsed[1].unmerged.startswith("a deleted extension record")
