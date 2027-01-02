"""ZIP records decoded from raw bytes (cdexp/zipscan.py): local headers, data descriptors, central entries, the EOCD
and Zip64, found by signature, paired, and bounded on hostile input.

The archives are built here with Python's zipfile, then cut, edited or embedded in other bytes.
"""

import io
import json
import struct
import types
import zipfile

import pytest
from workcount import Bytes, at_most

from cdexp import cli, files, ops, zipscan
from cdexp.index import Index


class _Unseekable(io.RawIOBase):
    """What zipfile writes to when it cannot seek back: flag bit 3 and data descriptors."""

    def __init__(self):
        self.data = bytearray()

    def writable(self):
        return True

    def write(self, b):
        self.data += b
        return len(b)


def _zip(members, compression=zipfile.ZIP_STORED, **kw):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=compression, **kw) as z:
        for name, data in members:
            info = name if isinstance(name, zipfile.ZipInfo) else zipfile.ZipInfo(name, (2024, 3, 1, 12, 30, 10))
            info.compress_type = compression
            z.writestr(info, data)
    return out.getvalue()


def _streamed():
    out = _Unseekable()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as z:
        with z.open("first.txt", "w") as w:
            w.write(b"streamed data " * 200)
        with z.open("second.bin", "w") as w:
            w.write(bytes(range(256)) * 4)
    return bytes(out.data)


def _rows(data, base=0):
    return list(zipscan.rows(zipscan.scan(data), base))


def _members(data):
    return [r for r in _rows(data) if r["record"] in ("local", "central", "both")]


def test_stored_and_deflated_members_pair_with_the_central_directory():
    data = _zip([("a.txt", b"hello " * 20)]) + b""
    deflated = _zip([("a.txt", b"hello " * 20), ("dir/b.txt", b"x" * 1000)], zipfile.ZIP_DEFLATED)
    for archive, method in ((data, "stored"), (deflated, "deflated")):
        rows = _members(archive)
        assert [r["record"] for r in rows] == ["both"] * len(rows)
        a = rows[0]
        assert (a["name"], a["method"], a["offset"], a["data_offset"]) == ("a.txt", method, 0, 30 + 5)
        assert a["uncompressed_size"] == 120 and a["crc"] == f"{zipfile.crc32(b'hello ' * 20):08x}"
        assert a["dos_time"] == "2024-03-01 12:30:10" and a["mismatch"] is None and a["encrypted"] is False
        with zipfile.ZipFile(io.BytesIO(archive)) as z:
            for row, info in zip(rows, z.infolist()):
                assert (row["offset"], row["compressed_size"], row["name"]) == (
                    info.header_offset, info.compress_size, info.filename)
    eocd = [r for r in _rows(deflated) if r["record"] == "eocd"]
    assert len(eocd) == 1 and eocd[0]["note"].startswith("2 entries")


def test_streamed_members_end_at_their_data_descriptors():
    data = _streamed()
    rows = _members(data)
    assert [r["name"] for r in rows] == ["first.txt", "second.bin"]
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        infos = z.infolist()
    for row, info in zip(rows, infos):
        assert row["flags"] == "0x0008" and row["record"] == "both" and row["mismatch"] is None
        assert (row["compressed_size"], row["uncompressed_size"], row["crc"]) == (
            info.compress_size, info.file_size, f"{info.CRC:08x}")
        assert "end found by the next signature: a signed descriptor" in row["note"]
    # Without the descriptors' signatures (APPNOTE allows that), and without the central directory: the 12 bytes
    # before the next record are the descriptor.
    first_end = rows[0]["data_offset"] + rows[0]["compressed_size"]
    unsigned = data[:first_end] + data[first_end + 4:data.index(b"PK\x01\x02")]
    cut = _members(unsigned)
    assert cut[0]["record"] == "local" and cut[0]["compressed_size"] == rows[0]["compressed_size"]
    assert "unsigned descriptor" in cut[0]["note"]


def test_zip64_records_and_extra_fields(monkeypatch):
    out = io.BytesIO()
    monkeypatch.setattr(zipfile, "ZIP_FILECOUNT_LIMIT", 1)      # so zipfile writes the Zip64 end records
    with zipfile.ZipFile(out, "w") as z:
        with z.open("big.bin", "w", force_zip64=True) as w:
            w.write(b"z" * 5000)
        z.writestr("small.txt", b"s")
    data = out.getvalue()
    rows = _rows(data)
    big = rows[0]
    assert big["name"] == "big.bin" and big["record"] == "both" and big["mismatch"] is None
    assert big["uncompressed_size"] == big["compressed_size"] == 5000
    assert {r["record"] for r in rows} >= {"zip64-eocd", "zip64-locator", "eocd"}
    z64 = next(r for r in rows if r["record"] == "zip64-eocd")
    assert z64["note"].startswith("2 entries")


def test_ntfs_and_unix_times_from_the_extra_field():
    info = zipfile.ZipInfo("t.txt", (2020, 1, 2, 3, 4, 6))
    filetime = 132_223_104_000_000_000 + 1234567        # 2020-01-01T00:00:00.1234567Z
    ntfs = struct.pack("<HHI HH QQQ", 0x000A, 32, 0, 1, 24, filetime, filetime, filetime)
    unix = struct.pack("<HHBi", 0x5455, 5, 1, 1_600_000_000)
    info.extra = ntfs + unix
    row = _members(_zip([(info, b"t")]))[0]
    assert row["mtime"] == row["atime"] == row["ctime"] == "2020-01-01T00:00:00.1234567Z"
    info.extra = unix
    row = _members(_zip([(info, b"t")]))[0]
    assert row["mtime"] == "2020-09-13T12:26:40Z" and row["atime"] is None
    assert row["dos_time"] == "2020-01-02 03:04:06"


def test_names_utf8_with_bit_11_else_cp437():
    data = _zip([("résumé ü.txt", b"r")])
    row = _members(data)[0]
    assert row["name"] == "résumé ü.txt" and row["flags"] == "0x0800"
    # Clear bit 11 in both copies: the same bytes are UTF-8 still, and nothing says so.
    plain = bytearray(data)
    for sig, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        pos = plain.index(sig)
        struct.pack_into("<H", plain, pos + at, 0)
    row = _members(bytes(plain))[0]
    assert row["name"] == "résumé ü.txt" and row["note"] == "name in UTF-8 without the UTF-8 flag" and row["mismatch"] is None


@pytest.mark.parametrize(("name", "page", "comment", "read"), [
    ("日本語テキスト.txt", "cp932", "メモ", "Shift JIS (cp932), because the archive's names have kana in it"), ("RÉSUMÉ.TXT", "cp437", "Größe", "cp437")])
def test_names_and_comments_that_say_no_character_set_are_read_together(name, page, comment, read):
    """Japanese names came as letters and lines of DOS, though the archive's own reader gives them right."""
    data = bytearray(_zip([("a" * len(name.encode(page)), b"r"), ("b" * 5, b"s")]))
    data = bytes(data).replace(b"a" * len(name.encode(page)), name.encode(page))
    data = data[:-2] + struct.pack("<H", len(comment.encode(page))) + comment.encode(page)
    at = data.index(b"PK\x01\x02")          # the first member's comment too: its length, and the text after its name
    after = at + 46 + len(name.encode(page))
    data = data[:at + 32] + struct.pack("<H", len(comment.encode(page))) + data[at + 34:after] + comment.encode(page) + data[after:]
    size = data.index(b"PK\x05\x06") + 12      # of the directory, which the end record gives
    data = data[:size] + struct.pack("<I", size - 12 - at) + data[size + 4:]
    first, second, end = _rows(data)
    assert first["comment"] == comment and f"its comment says no character set: read as {read}" in first["note"]
    assert first["name"] == name and end["comment"] == comment and second["name"] == "bbbbb" and second["note"] is None
    assert [(r.get("text_encoding"), r.get("text_encoding_basis")) for r in (first, second, end)] == [(page, "guessed"), (None, None), (page, "guessed")]
    assert f"its name says no character set: read as {read}, which is a guess" in first["note"] and f"its comment says no character set: read as {read}" in end["note"]


def test_a_truncated_archive_without_its_end_still_lists_its_local_headers():
    data = _zip([("one.txt", b"1" * 100), ("two.txt", b"2" * 100), ("three.txt", b"3" * 100)])
    cut = data[:data.index(b"PK\x01\x02") - 50]           # no central directory, no EOCD, the last data cut short
    with pytest.raises(zipfile.BadZipFile):
        zipfile.ZipFile(io.BytesIO(cut))
    rows = _rows(cut)
    assert [(r["record"], r["name"]) for r in rows] == [("local", "one.txt"), ("local", "two.txt"),
                                                         ("local", "three.txt")]
    assert "runs past the end" in rows[2]["note"]


def test_local_and_central_disagreements_are_flagged():
    data = bytearray(_zip([("report.txt", b"the original"), ("other.txt", b"o")]))
    central = data.index(b"PK\x01\x02")
    struct.pack_into("<I", data, central + 16, 0xDEADBEEF)          # the central CRC
    data[central + 46] = ord("R")                                    # the central name: Report.txt
    struct.pack_into("<I", data, central + 24, 999)                  # the central uncompressed size
    row = _members(bytes(data))[0]
    assert row["record"] == "both"
    assert "name: local 'report.txt', central 'Report.txt'" in row["mismatch"]
    assert "crc: local" in row["mismatch"] and "central 0xdeadbeef" in row["mismatch"]
    assert "uncompressed size: local 12, central 999" in row["mismatch"]
    assert _members(bytes(data))[1]["mismatch"] is None


def test_an_embedded_zip_pairs_and_gives_offsets_in_the_file_or_disk():
    inner = _zip([("word/document.xml", b"<w:document/>" * 10), ("[Content_Types].xml", b"<Types/>")],
                 zipfile.ZIP_DEFLATED)
    data = b"\x00junk before" * 100 + inner + b"trailing bytes" * 50
    start = 1200
    rows = _rows(data, base=1_000_000)
    members = [r for r in rows if r["record"] == "both"]
    assert [r["name"] for r in members] == ["word/document.xml", "[Content_Types].xml"]
    with zipfile.ZipFile(io.BytesIO(inner)) as z:
        offsets = [i.header_offset for i in z.infolist()]
    assert [r["offset"] for r in members] == [1_000_000 + start + o for o in offsets]
    assert members[0]["data_offset"] == 1_000_000 + start + 30 + len("word/document.xml")
    assert members[0]["central_offset"] == 1_000_000 + start + inner.index(b"PK\x01\x02")
    assert next(r for r in rows if r["record"] == "eocd")["offset"] == 1_000_000 + start + inner.index(b"PK\x05\x06")


def test_hostile_inputs_finish_fast_and_never_raise():
    cases = []
    # an EOCD that claims 65535 entries and a central directory past the end
    cases.append(b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFF0, 0xFFFFFFF0, 0xFFFF))
    # a Zip64 EOCD claiming 2**63 entries, and a locator pointing far away
    cases.append(b"PK\x06\x06" + struct.pack("<QHHIIQQQQ", 2**63, 45, 45, 0, 0, 2**63, 2**63, 2**63, 2**63)
                 + b"PK\x06\x07" + struct.pack("<IQI", 0, 2**63, 1))
    # local headers whose name, extra and data lengths run past the end; a streamed one with no descriptor
    cases.append(b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, 0, 0, 0, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFF,
                                               0xFFFF) + b"abc")
    cases.append(b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, 8, 8, 0, 0, 0, 0, 0, 1, 0) + b"n" + b"\xff" * 999)
    # a Zip64 extra field that is too short, a NTFS field with a huge inner length, an extended timestamp of 1 byte
    extra = struct.pack("<HH", 1, 3) + b"abc" + struct.pack("<HHIHH", 0x000A, 8, 0, 1, 0xFFFF) + \
        struct.pack("<HHB", 0x5455, 1, 7)
    cases.append(b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 45, 0, 0, 0, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, 1, len(extra))
                 + b"x" + extra)
    # a central entry pointing at itself, overlapping a local header, and records nested inside each other
    central = b"PK\x01\x02" + struct.pack("<HHHHHHIIIHHHHHII", 20, 20, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0) + b"x"
    cases.append(central + central[:30] + b"PK\x03\x04PK\x01\x02PK\x05\x06" + central)
    # plausible local headers 32 bytes apart, each claiming a 65535-byte name and extra over the ones after it
    overlapping = b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, 0, 0, 0, 0, 0, 0, 0, 0xFFFF, 0xFFFF) + b"\0\0"
    cases.append(overlapping * 20_000)
    cases.append(b"PK\x07\x08" * 1000)
    # streamed members, each of which looks for the signature after its data: in one list, not a search of the whole
    streamed = b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, 8, 0, 0, 0x21, 0, 0, 0, 1, 0) + b"a"
    cases.append(streamed * 2000 + b"PK\x07\x08" * 20_000)
    cases.append(b"PK\x03\x04" * (10 * 1024 * 1024 // 4))           # 10 MB of local header signatures
    cases.append(b"PK\x01\x02" * (1024 * 1024 // 4))
    cases.append(bytes(range(256)) * 4096)
    for data in cases:
        # counts, not times, for each case: the lines run, and the bytes searched or copied (which are one line). A
        # name of up to 1 KiB is given for each header, and one case has a header every 32 bytes: 32 times its size
        with at_most(25_000_000, zipscan):
            result = zipscan.scan(Bytes(data, times=40))
            out = list(zipscan.rows(result))
        assert len(result.members) + len(result.ends) <= zipscan.MAX_MEMBERS
        json.dumps(out)
    flood = zipscan.scan(cases[-3])
    assert any("stopped at byte" in n for n in flood.notes)


def test_the_command_over_a_file_and_the_disk(tmp_path, monkeypatch):
    archive = _zip([("a.txt", b"aaaa"), ("b.txt", b"bbbb")])
    content = b"\0" * 512 + archive
    rows = [("/", None, "", "dir", 0, 5, 0), ("/doc.bin", "/", "doc.bin", "file", len(content), 6, 0)]
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "open_entry", lambda volume, row, *a, **k: (io.BytesIO(content), [], 1))

    class Disk(io.BytesIO):
        size = 4096 + len(archive)

    disk = Disk(b"\x55" * 4096 + archive)
    session = types.SimpleNamespace(index=ix, case_insensitive=True, disk=disk,
                                    volume=types.SimpleNamespace(fs_type="ntfs", label="0"))
    result = ops.run_zipscan(session, types.SimpleNamespace(path="/doc.bin", offset="0x100", length=None,
                                                            disk_offset=None), lambda m: None)
    found = list(result.rows)
    assert [(r["offset"], r["name"]) for r in found if r["record"] == "both"] == [(512, "a.txt"), (512 + 39, "b.txt")]
    assert result.summary["paired"] == 2 and any("offsets are the file's" in n for n in result.notes)
    csv_text = "".join(result.renderers["csv"](found, {}))
    assert csv_text.startswith("offset,record,name,method,flags,encrypted,crc")
    on_disk = ops.run_zipscan(session, types.SimpleNamespace(path=None, offset=None, length=str(len(archive)),
                                                             disk_offset="4096"), lambda m: None)
    assert [r["offset"] for r in on_disk.rows if r["record"] == "both"] == [4096, 4096 + 39]
    # an offset into the volume, without a path (the MCP server's round r1220: the volume's offsets turned into the
    # disk's by hand): read from the volume's start on the disk, the rows' offsets the disk's, the start said
    session.volume = types.SimpleNamespace(fs_type="ntfs", label="0", is_contiguous=True, offset=2048,
                                           size=disk.size - 2048)
    in_volume = ops.run_zipscan(session, types.SimpleNamespace(path=None, offset="2048", length=None,
                                                               disk_offset=None), lambda m: None)
    assert [r["offset"] for r in in_volume.rows if r["record"] == "both"] == [4096, 4096 + 39]
    assert any("(the volume starts at disk byte 2048: subtract it for the volume's offset; volume offset 2048 was "
               "asked for)" in n for n in in_volume.notes)
    # what each offset is counted from, on every row; a volume scan counts them from the volume's start too
    again = ops.run_zipscan(session, types.SimpleNamespace(path=None, offset="2048", length=None, disk_offset=None),
                            lambda m: None)
    both = [r for r in again.rows if r["record"] == "both"]
    assert {r["offset_base"] for r in both} == {"disk"} and again.summary["offsets_from"] == "disk"
    for r in both:
        assert [r[f"volume_{k}"] for k in ("offset", "data_offset", "central_offset")] == \
            [r[k] - 2048 for k in ("offset", "data_offset", "central_offset")]
    assert {(r["offset_base"], r["volume_offset"]) for r in found} == {("file", None)}
    on_disk = ops.run_zipscan(session, types.SimpleNamespace(path=None, offset=None, length=None, disk_offset="4096"),
                              lambda m: None)
    assert {(r["offset_base"], r["volume_offset"]) for r in on_disk.rows} == {("disk", None)}
    session.volume = types.SimpleNamespace(fs_type="ntfs", label="0", is_contiguous=False, offset=None, size=10)
    with pytest.raises(SystemExit, match="does not lie in one piece"):
        ops.run_zipscan(session, types.SimpleNamespace(path=None, offset="0", length=None, disk_offset=None),
                        lambda m: None)
    for bad in (dict(path=None, offset=None, length=None, disk_offset=None),
                dict(path=None, offset="0", length=None, disk_offset="0"),
                dict(path="/doc.bin", offset=None, length=None, disk_offset="0"),
                dict(path="/nowhere", offset=None, length=None, disk_offset=None),
                dict(path=None, offset=None, length=None, disk_offset="99999999")):
        with pytest.raises(SystemExit):
            ops.run_zipscan(session, types.SimpleNamespace(**bad), lambda m: None)


def test_the_parser_gui_kind_and_feature():
    from cdexp.gui import analysis
    from cdexp.gui import server as gui_server
    from cdexp.gui.state import ApiError

    args = cli.build_parser().parse_args(["zipscan", "disk.vhd", "-v", "1", "/x.docx", "--offset", "0x10",
                                          "--length", "100", "--format", "json"])
    assert (args.func, args.path, args.offset, args.length) == (cli.cmd_zipscan, "/x.docx", "0x10", "100")
    args = cli.build_parser().parse_args(["zipscan", "disk.vhd", "--disk-offset", "4096"])
    assert args.path is None and args.disk_offset == "4096"
    assert "zipscan" in gui_server.FEATURES and analysis.KINDS["zipscan"][0] is None
    opts = analysis.Analyses._options("zipscan", {"path": "/a.zip", "offset": 16, "length": "0x20"})
    assert (opts.path, opts.offset, opts.length, opts.disk_offset) == ("/a.zip", "16", "32", None)
    assert analysis.Analyses._options("zipscan", {"disk_offset": "0x1000"}).disk_offset == "4096"
    for bad in ({}, {"path": "/a", "disk_offset": 1}, {"disk_offset": 1, "offset": 2}, {"path": 5},
                {"path": "/a", "offset": -1}, {"path": "/a", "length": True}, {"disk_offset": "x"}):
        with pytest.raises(ApiError):
            analysis.Analyses._options("zipscan", bad)


def test_streamed_members_share_one_signature_search(monkeypatch):
    """Many streamed members before a long run of descriptor signatures: each looks the next signature up in one
    list built once per scan, rather than searching the bytes again (security review)."""

    member = (b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, 8, 0, 0, 0x21, 0, 0, 0, 1, 0) + b"a")
    made: list = []                 # signature lists built: one a scan, not a search again for each member
    ends = zipscan._end_signatures
    monkeypatch.setattr(zipscan, "_end_signatures", lambda data: made.append(1) or ends(data))
    zipscan.scan(member * 20 + b"PK\x07\x08" * 200)      # a small one first: a search per member fails here at once
    assert len(made) == 1
    made.clear()
    found = zipscan.scan(Bytes(member * 20_000 + b"PK\x07\x08" * 200_000))     # nor any other search for each
    assert len(made) == 1 and found.notes is not None


def test_a_central_entry_without_sizes_is_compared_safely():
    local = zipscan.Member("local", crc=None, compressed_size=None, uncompressed_size=5)
    central = zipscan.Member("central", crc=7, compressed_size=3, uncompressed_size=5)
    result = zipscan.Scan()
    zipscan._pair([local], [central], result)          # must not raise on the missing local values


def test_end_records_in_random_bytes_are_marked_implausible():
    """PK 05 06 and PK 06 07 turn up in random data about once in 4 GiB each, with fields that name places no archive
    can have: a locator of disk 7 of 0 disks, an EOCD whose central directory would start before byte 0. Real end
    records, a Zip64 trio included, stay unmarked (the MCP server's round r1110, item 5)."""
    noise = b"\x11" * 64
    locator = b"PK\x06\x07" + struct.pack("<IQI", 7, 0x7FFF_0000_0000, 0)
    eocd = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 3, 3, 0x1000, 0x9000_0000, 0)
    ends = {r["record"]: r for r in _rows(noise + locator + noise + eocd + noise, base=4096)
            if r["record"] in ("zip64-locator", "eocd")}
    assert "disk 7 of 0 disks" in ends["zip64-locator"]["implausible"]
    assert "before byte 0" in ends["eocd"]["implausible"]

    archive = _zip([("a.txt", b"hello")])
    real = [r for r in _rows(archive) if r["record"] == "eocd"]
    assert real and real[0]["implausible"] is None
    # A Zip64 EOCD, its locator and an EOCD of 0xFFFFFFFF, by APPNOTE 4.3.14 to 4.3.16, after the same members
    cd_at = archive.index(b"PK\x01\x02")
    cd = archive[cd_at:archive.index(b"PK\x05\x06")]
    z64 = b"PK\x06\x06" + struct.pack("<QHHIIQQQQ", 44, 45, 45, 0, 0, 1, 1, len(cd), cd_at)
    trio = (archive[:cd_at] + cd + z64 + b"PK\x06\x07" + struct.pack("<IQI", 0, cd_at + len(cd), 1) +
            b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0))
    marks = {r["record"]: r["implausible"] for r in _rows(trio) if r["record"] in ("zip64-eocd", "zip64-locator", "eocd")}
    assert marks == {"zip64-eocd": None, "zip64-locator": None, "eocd": None}
    # A locator whose numbers look impossible only by the offset is confirmed by the Zip64 EOCD ending at it
    shifted = list(_rows(trio[cd_at:]))         # the archive's first bytes cut off: its Zip64 EOCD offset now too big
    assert [r["implausible"] for r in shifted if r["record"] == "zip64-locator"] == [None]


def test_the_scan_cap_is_said_before_the_read_and_names_the_next_offset(monkeypatch):
    monkeypatch.setattr(zipscan, "MAX_SCAN_BYTES", 1024)
    monkeypatch.setattr(ops, "ZIPSCAN_OVERLAP", 64)

    class Disk(io.BytesIO):
        size = 4096

    seen = []
    session = types.SimpleNamespace(disk=Disk(b"\0" * 4096))

    def log(message):
        seen.append((message, session.disk.tell()))

    result = ops.run_zipscan(session, types.SimpleNamespace(path=None, offset=None, length=None, disk_offset="512"),
                             log)
    list(result.rows)
    assert "the first 1024" in seen[0][0] and seen[0][1] == 0           # said before a byte was read
    # a little before the scan's end, so a record lying across it is whole in the next scan
    assert result.summary["next_offset"] == 1536 - 64 and result.summary["bytes"] == 1024
    assert any("scan on from the summary's next_offset" in n for n in result.notes)
    assert (result.summary["offsets_from"], result.summary["next_offset_from"]) == ("disk", "disk")
    assert "next_volume_offset" not in result.summary
    # of the volume: next_offset is the disk's, and --offset takes the volume's, given beside it
    session.volume = types.SimpleNamespace(is_contiguous=True, offset=256, size=3000)
    result = ops.run_zipscan(session, types.SimpleNamespace(path=None, offset="256", length=None, disk_offset=None),
                             lambda m: None)
    list(result.rows)
    assert (result.summary["next_offset"], result.summary["next_volume_offset"]) == (1536 - 64, 1536 - 64 - 256)
    assert any("scan on with --offset 1216, or --disk-offset 1472" in n for n in result.notes)


def test_the_gui_says_which_of_path_and_disk_offset_is_wrong():
    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    with pytest.raises(ApiError, match="none was given"):
        analysis.Analyses._options("zipscan", {})
    with pytest.raises(ApiError, match="not both"):
        analysis.Analyses._options("zipscan", {"path": "/a", "disk_offset": 1})
    with pytest.raises(ApiError, match="not both"):                          # a volume offset and a disk offset
        analysis.Analyses._options("zipscan", {"offset": 0, "disk_offset": 1})
    assert analysis.Analyses._options("zipscan", {"offset": "0x10000"}).offset == "65536"     # the volume's bytes


def test_many_locators_are_checked_in_linear_time():
    """The commit security review of 46f0ae9: each locator was checked against every end record, quadratic in the
    100,000 records a scan keeps. 40,000 impossible locators and as many Zip64 EOCDs took minutes; now about a second."""
    locator = b"PK\x06\x07" + struct.pack("<IQI", 7, 0x7FFF_0000_0000, 0)
    z64 = b"PK\x06\x06" + struct.pack("<QHHIIQQQQ", 1000, 45, 45, 0, 0, 0, 0, 0, 0)    # ending at no locator
    data = (locator + z64) * 40_000
    with at_most(16_000_000, zipscan):       # a count, not a time: every end record looked at for every locator is 1.6e9
        found = [r for r in _rows(data) if r["record"] == "zip64-locator"]
    assert len(found) == 40_000 and all(r["implausible"] for r in found)


def test_a_real_end_record_of_a_partial_archive_is_not_called_implausible():
    """The adversarial review of 2026-11-12: the tail of a real archive (its first bytes not in the range scanned)
    had its EOCD called "not an end record", as its start lies before byte 0. A central directory entry where the
    record says its directory is confirms it; with none there, it is "not confirmed", and why is said both ways."""
    archive = _zip([("a.txt", b"hello" * 100), ("b.txt", b"world" * 100)])
    cut = archive.index(b"PK\x01\x02") - 10            # the members' data gone, the directory and the EOCD left
    (tail,) = [r for r in _rows(archive[cut:]) if r["record"] == "eocd"]
    assert tail["implausible"] is None
    noise = b"\x11" * 64
    lone = b"PK\x05\x06" + struct.pack("<HHHHIIH", 2, 1, 3, 3, 0x1000, 0x9000_0000, 0)
    (alone,) = [r for r in _rows(noise + lone + noise) if r["record"] == "eocd"]
    assert alone["implausible"].startswith("not confirmed") and "disk 2 of a split archive" in alone["implausible"]


def test_a_record_lying_across_the_scan_cap_is_whole_in_the_next_scan(monkeypatch):
    """The same review: a zip beginning 2 bytes before the cap was in neither scan. next_offset is back by a
    record's most, so the next scan holds it whole."""
    monkeypatch.setattr(zipscan, "MAX_SCAN_BYTES", 4096)
    monkeypatch.setattr(ops, "ZIPSCAN_OVERLAP", 512)
    archive = _zip([("across.txt", b"hello")])

    class Disk(io.BytesIO):
        size = 4096 + 4096

    session = types.SimpleNamespace(disk=Disk(bytes(4094) + archive + bytes(4098 - len(archive))))
    first = ops.run_zipscan(session, types.SimpleNamespace(path=None, offset=None, length=None, disk_offset="0"),
                            lambda m: None)
    assert not [r for r in first.rows if r["record"] == "both"]
    again = ops.run_zipscan(session, types.SimpleNamespace(path=None, offset=None, length=None,
                                                           disk_offset=str(first.summary["next_offset"])),
                            lambda m: None)
    assert [(r["offset"], r["name"]) for r in again.rows if r["record"] == "both"] == [(4094, "across.txt")]


def test_a_central_entry_far_away_confirms_no_end_record():
    """The second adversarial review of 2026-11-12: a chance EOCD with a huge directory size made the window the
    whole scan, so a real zip a megabyte earlier confirmed it. A directory larger than the bytes before the record
    cannot be there."""
    real = _zip([("a.txt", b"hello")])
    fake = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 3, 3, 0x7654321, 0x9000_0000, 0)
    ends = [r for r in _rows(real + bytes(1 << 20) + fake) if r["record"] == "eocd"]
    assert ends[0]["implausible"] is None and ends[1]["implausible"].startswith("not confirmed")


def test_the_positions_in_notes_are_counted_as_the_rows_are():
    """A note's "descriptor at N" was the position in the bytes scanned, beside rows counted from the file or disk."""
    data = _streamed()
    base = 1_000_000
    rows = list(zipscan.rows(zipscan.scan(data, base), base, "disk"))
    said = [r["note"] for r in rows if r["note"] and "descriptor at " in r["note"]]
    ends = [r["data_offset"] + r["compressed_size"] for r in rows if r["record"] == "both"]
    assert [int(n.split("descriptor at ")[1].split(";")[0]) for n in said] == ends and len(ends) == 2
    lone = list(zipscan.rows(zipscan.scan(data[data.index(b"PK\x01\x02"):], base), base))
    assert "local header offset 0 from the archive's start" in lone[0]["note"]
