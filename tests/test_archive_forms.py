"""Forms of archives that real tools write, or that damage leaves, which cdexp read wrongly or in part: found by
comparing it with tar, bsdtar, 7-Zip, unzip, gzip, bzip2, xz and zstd (tests/test_archive_tools.py runs such a
comparison). Every archive here is built by the test, byte for byte in the form the tool named beside it writes, so
no tool is needed."""

from __future__ import annotations

import bz2
import gzip
import http.client
import io
import lzma
import struct
import zlib

import pytest

from cdexp import archive, case, cli
from cdexp.archive import open_archive, tar
from cdexp.archive import zip as zip_reader
from cdexp.archive.check import check
from cdexp.files import CutShort
from test_gui import env, server  # noqa: F401  (fixtures)


def _read(fs, member) -> bytes:
    with fs.open(member) as stream:
        return stream.read(member.size + 1)


def _tree(fs) -> dict:
    return {m.path: m for m in fs.entries()}


# -- tar ------------------------------------------------------------------------------------------------------------

GNU, USTAR, V7 = b"ustar  \0", b"ustar\x0000", bytes(8)
END = bytes(1024)


def _tar(name: bytes, data: bytes = b"", kind: bytes = b"0", link: bytes = b"", magic: bytes = GNU, mode: int = 0o644,
         size: int | None = None, **fields) -> bytes:
    """One header block and its data. `fields`: at_OFFSET=bytes, put into the header before its checksum."""
    block = bytearray(512)
    block[:len(name)] = name
    block[100:108], block[108:116], block[116:124] = b"%07o\0" % mode, b"%07o\0" % 1000, b"%07o\0" % 1000
    block[124:136] = b"%011o\0" % (len(data) if size is None else size)
    block[136:148] = b"%011o\0" % 1000
    block[156:157], block[157:157 + len(link)], block[257:265] = kind, link, magic
    for key, value in fields.items():
        at = int(key[3:])
        block[at:at + len(value)] = value
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\0 " % sum(block)
    return bytes(block) + data + bytes(-len(data) % 512)


def _pax(*records: tuple[bytes, bytes], kind: bytes = b"x") -> bytes:
    out = b""
    for key, value in records:
        body = b" " + key + b"=" + value + b"\n"
        length = len(body)
        while length != len(str(length)) + len(body):
            length = len(str(length)) + len(body)
        out += str(length).encode() + body
    return _tar(b"PaxHeaders/x", out, kind, magic=USTAR)


def _open(data: bytes):
    return open_archive(io.BytesIO(data))


def test_gnu_incremental_members_keep_their_names_and_times():
    """GNU tar --listed-incremental keeps a member's access and change times where ustar has its name prefix: they
    were put in front of the name, as a folder (/15313035121/etc/passwd)."""
    times = {"at_345": b"%011o\0" % 1_700_000_000, "at_357": b"%011o\0" % 1_700_000_005}
    fs = _open(_tar(b"etc/passwd", b"root", **times) + _tar(b"etc/link", kind=b"2", link=b"passwd", **times)
               + _tar(b"etc/group", b"wheel") + _tar(b"n", b"ustar", magic=USTAR, at_345=b"pre/fix") + END)
    tree = _tree(fs)
    assert sorted(p for p, m in tree.items() if m.ref is not None) == ["/etc/group", "/etc/link", "/etc/passwd",
                                                                      "/pre/fix/n"]
    passwd = tree["/etc/passwd"]
    assert _read(fs, passwd) == b"root"
    assert (passwd.atime, passwd.ctime) == (1_700_000_000 * 10**9, 1_700_000_005 * 10**9)
    assert tree["/etc/group"].atime is None and tree["/pre/fix/n"].atime is None
    assert fs._member_at(passwd.ref).stored == "etc/passwd"         # one member, without the list


def test_gnu_tar_members_of_other_types():
    """GNU tar's own member types: an incremental archive's directories (D), a multi-volume archive's continued file
    (M), a volume label (V); and a type nobody knows, which POSIX says is an ordinary file. All were listed with no
    size and no contents, and the directories as something else than directories."""
    fs = _open(_tar(b"My label", kind=b"V", mode=0) + _tar(b"d/", b"Yf\0\0", b"D", mode=0o755) + _tar(b"d/f", b"in d")
               + _tar(b"rest", b"of it", b"M", at_369=b"%011o\0" % 5000) + _tar(b"odd", b"kept", b"Q")
               + _tar(b"./", b"\0", b"D") + END)
    tree = _tree(fs)
    assert {p: m.kind for p, m in tree.items()} == {"/My label": "other", "/d": "dir", "/d/f": "file",
                                                    "/rest": "file", "/odd": "file"}
    assert fs.label == "My label" and "label" in tree["/My label"].info["note"]
    assert tree["/d"].ref is not None and tree["/d"].mode == 0o40755
    assert _read(fs, tree["/rest"]) == b"of it" and "from its byte 5000" in tree["/rest"].info["note"]
    assert _read(fs, tree["/odd"]) == b"kept" and "b'Q'" in tree["/odd"].info["note"]


def test_tar_modes_say_the_type_of_the_member():
    """A FIFO or a device was shown with no type ("?rw-r--r--"), and a directory whose writer had put a file's type
    bits in the mode field as a socket."""
    fs = _open(_tar(b"p", kind=b"6") + _tar(b"c", kind=b"3") + _tar(b"b", kind=b"4") + _tar(b"d/", kind=b"5",
               mode=0o100755) + _tar(b"f", b"x", mode=0o100600) + _tar(b"s", kind=b"2", link=b"f", mode=0o777) + END)
    assert {m.name: archive.mode_text(m.mode) for m in fs.entries()} == {
        "p": "prw-r--r--", "c": "crw-r--r--", "b": "brw-r--r--", "d": "drwxr-xr-x", "f": "-rw-------",
        "s": "lrwxrwxrwx"}


def test_tar_hard_links_stand_for_the_member_an_extraction_links_them_to():
    """A name stored twice: a link gave the first copy's contents with the last one's size. A link to a link, or to
    "a" where the archive stores "./a", was "not in the archive"."""
    fs = _open(_tar(b"f", b"one") + _tar(b"h1", kind=b"1", link=b"f") + _tar(b"./f", b"second")
               + _tar(b"h2", kind=b"1", link=b"f") + _tar(b"h3", kind=b"1", link=b"./h2")
               + _tar(b"early", kind=b"1", link=b"late") + _tar(b"late", b"after it")
               + _tar(b"me", kind=b"1", link=b"me") + _tar(b"gone", kind=b"1", link=b"no such") + END)
    tree = _tree(fs)
    assert {n: (tree[n].size, _read(fs, tree[n])) for n in ("/h1", "/h2", "/h3", "/early")} == {
        "/h1": (3, b"one"), "/h2": (6, b"second"), "/h3": (6, b"second"), "/early": (8, b"after it")}
    for name in ("/me", "/gone"):
        assert tree[name].size == 0
        with pytest.raises(archive.ArchiveError, match="which is not in the archive"):
            fs.open(tree[name])
    # opened by its ref alone, before any list
    alone = _open(_tar(b"f", b"one") + _tar(b"h", kind=b"1", link=b"f") + END)
    assert alone.open(alone.entry(1024)).read(9) == b"one"


def test_tar_pax_records_that_say_nothing_leave_the_headers_fields():
    """POSIX: an empty value takes a record back. Such a path was read as an empty name, and a size that is no number
    as 0, which lost the member's data and every member after it."""
    after = _tar(b"after", b"here") + END
    fs = _open(_pax((b"path", b"from global"), (b"mtime", b"77"), kind=b"g") + _tar(b"a", b"1", magic=USTAR)
               + _pax((b"path", b""), (b"mtime", b"")) + _tar(b"b", b"2", magic=USTAR)
               + _pax((b"size", b"x1"), (b"mtime", b"soon"), (b"path", b"c")) + _tar(b"cc", b"3" * 700, magic=USTAR)
               + _pax((b"path", b"")) + after)
    tree = _tree(fs)
    assert {p: (m.size, m.mtime) for p, m in tree.items()} == {
        "/from global": (1, 77 * 10**9), "/b": (1, 1000 * 10**9), "/c": (700, 1000 * 10**9),
        "/after": (4, 77 * 10**9)}
    assert _read(fs, tree["/c"]) == b"3" * 700 and not fs.problems


def test_tar_sparse_member_with_a_pax_size():
    """GNU tar gives the stored size of a sparse member's data in a pax record too, past 8 GiB: it was taken for the
    file's size, and the members after it were lost."""
    data = b"1\n50000\n3\n".ljust(512, b"\0") + b"xyz"
    records = [(b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"), (b"GNU.sparse.name", b"disk.img"),
               (b"GNU.sparse.realsize", b"100000"), (b"size", b"515")]
    for order in (records, records[::-1]):
        fs = _open(_pax(*order) + _tar(b"GNUSparseFile.0/disk.img", data, magic=USTAR) + _tar(b"after", b"it") + END)
        tree = _tree(fs)
        assert _read(fs, tree["/disk.img"]) == bytes(50000) + b"xyz" + bytes(49997)
        assert _read(fs, tree["/after"]) == b"it" and not fs.problems


def test_tar_hard_link_that_holds_the_files_contents():
    """POSIX lets a pax archive store a hard link with the file's contents: the listing took
    the contents for the next header and stopped. An old tar gives the size and stores nothing: still read so."""
    for contents, size in ((b"new" * 300, None), (b"", 900)):
        fs = _open(_tar(b"f", b"old" * 300) + _tar(b"h", contents, b"1", link=b"f", magic=USTAR, size=size)
                   + _tar(b"after", b"it") + END)
        tree = _tree(fs)
        assert list(tree) == ["/f", "/h", "/after"] and not fs.problems
        assert tree["/h"].hardlink and tree["/h"].link == "f"
        assert _read(fs, tree["/h"]) == (contents or b"old" * 300)


def _damaged(member: bytes) -> bytes:
    return bytes([member[0] ^ 1]) + member[1:]


def test_tar_listing_goes_on_after_a_damaged_header(monkeypatch):
    """One damaged header ended the listing: every member after it was missing. tar and bsdtar go on at the next one."""
    a, b, c = _tar(b"a", b"A" * 700), _tar(b"b", _tar(b"inner", b"I"), size=1024), _tar(b"c", b"C")
    fs = _open(a + _damaged(b) + c + END)
    assert [m.stored for m in fs.members()] == ["a", "c"]           # found by b's size: not b's own contents, a tar
    assert len(fs.problems) == 1 and "damaged at tar offset 1536" in fs.problems[0] and "'c'" in fs.problems[0]
    assert "caution" not in _tree(fs)["/c"].info
    # the size gone as well: looked for a block at a time, and what is found is said to be perhaps b's contents
    broken = bytearray(b)
    broken[124:136] = b"\xee" * 12
    fs = _open(a + bytes(broken) + c + END)
    assert [m.stored for m in fs.members()] == ["a", "inner", "c"]
    assert all("damaged one at tar offset 1536" in _tree(fs)[n].info["caution"] for n in ("/inner", "/c"))
    assert _read(fs, _tree(fs)["/c"]) == b"C"
    # a pax record that is none, first in the archive or later: the member it was for keeps its header's name
    bad = _tar(b"x", b"30 path=abc\n", b"x", magic=USTAR)
    for front in (b"", a):
        fs = _open(front + bad + c + END)
        assert [m.stored for m in fs.members()][-1] == "c" and "name may be cut short" in fs.problems[0]
    # a sparse map cut short
    sparse = _pax((b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"), (b"GNU.sparse.name", b"s"),
                  (b"GNU.sparse.realsize", b"9")) + _tar(b"s", b"1\n5\n".ljust(512, b"\0"), magic=USTAR)
    fs = _open(a + sparse + c + END)
    assert [m.stored for m in fs.members()] == ["a", "s", "c"] and len(fs.problems) == 1
    # looked for only so far, and each place named only up to a number
    monkeypatch.setattr(tar, "RESYNC_MAX", 4096)
    fs = _open(a + b"\xee" * 8192 + c + END)
    assert [m.stored for m in fs.members()] == ["a"] and "listing stopped at tar offset 1536" in fs.problems[0]
    monkeypatch.undo()
    fs = _open((a + _damaged(c)) * 30 + END)
    assert len(fs.members()) == 30 and len(fs.problems) == tar.PROBLEMS_KEPT + 1 and fs.problems[-1].startswith("10 more")


def test_tar_archives_joined_together_are_all_listed():
    """`cat a.tar b.tar`: tar and bsdtar stop at the first archive's end mark, and so did cdexp, without a word."""
    first = _pax((b"mtime", b"77"), kind=b"g") + _tar(b"f", b"first") + bytes(10240)
    second = _tar(b"f", b"second") + _tar(b"g", b"more") + END
    fs = _open(first + second + bytes(512) + _tar(b"h", b"third"))
    tree = _tree(fs)
    assert {p: _read(fs, m) for p, m in tree.items()} == {"/f": b"first", "/f;1": b"second", "/g": b"more",
                                                          "/h": b"third"}
    assert "caution" not in tree["/f"].info and "end mark" in tree["/f;1"].info["caution"]
    assert (tree["/f"].mtime, tree["/g"].mtime) == (77 * 10**9, 1000 * 10**9)
    assert len(fs.problems) == 1 and "more members follow, from 12288" in fs.problems[0]
    assert _open(first).members() and not _open(first).problems     # an archive's own padding is no news


def test_tar_directories_marked_by_their_names_slash_alone():
    """An empty file whose name ends in "/" is a directory to tar and bsdtar, whatever says the name: cdexp saw that
    only for the oldest type (NUL) and a name in the header."""
    fs = _open(_tar(b"a/") + _tar(b"b/", kind=b"\0", magic=V7) + _pax((b"path", b"c/")) + _tar(b"c", magic=USTAR)
               + _tar(b"././@LongLink", b"d" * 120 + b"/\0", b"L") + _tar(b"d" * 99) + _tar(b"e/", b"data") + END)
    assert {m.name[:1]: (m.kind, m.mode >> 12) for m in fs.entries()} == {
        "a": ("dir", 4), "b": ("dir", 4), "c": ("dir", 4), "d": ("dir", 4), "e": ("file", 8)}


def test_tar_header_field_that_holds_no_number():
    """A time, owner or device field with something else than a number made the member one that is not listed."""
    fs = _open(_tar(b"a", b"kept", at_136=b"last tuesday") + _tar(b"b", b"too", at_108=b"root\0\0\0\0", at_329=b"junk")
               + _tar(b"c", b"C") + END)
    tree = _tree(fs)
    assert list(tree) == ["/a", "/b", "/c"] and not fs.problems
    assert _read(fs, tree["/a"]) == b"kept" and tree["/a"].mtime is None
    assert tree["/a"].info["caution"].endswith("for its mtime") and tree["/b"].info["caution"].endswith("for its uid")
    assert tree["/b"].mtime == 1000 * 10**9 and "caution" not in tree["/c"].info
    # a size that is none is a damaged header
    fs = _open(_tar(b"a", b"") + _tar(b"b", b"", at_124=b"many\0") + _tar(b"c", b"C") + END)
    assert [m.stored for m in fs.members()] == ["a", "c"] and len(fs.problems) == 1


# -- compressed files -----------------------------------------------------------------------------------------------

def test_xz_streams_with_padding_of_any_length_between_them():
    """The xz format allows zeros between streams, any multiple of four: with 12 or more, cdexp stopped at the first
    stream (in a file under 8 MiB). Zeros after the last one are padding too, not data left over."""
    one, two = lzma.compress(b"first " * 50), lzma.compress(b"second " * 50)
    both = b"first " * 50 + b"second " * 50
    for zeros in (0, 4, 12, 16, 20, 512, 300_000):
        fs = _open(one + bytes(zeros) + two + bytes(zeros))
        member, = fs.entries()
        assert _read(fs, member) == both and not fs.problems, zeros
    for zeros in (3, 6, 513):           # not padding: the format says so, and xz refuses it
        fs = _open(one + bytes(zeros) + two)
        member, = fs.entries()
        assert _read(fs, member) == b"first " * 50 and fs.problems == [
            f"{zeros + len(two)} bytes after the compressed data"]


def test_gzip_names_in_utf8_and_after_a_long_extra_field():
    """gzip stores a file's name as its bytes, UTF-8 on Linux and macOS: it was read as ISO 8859-1 whatever it was.
    A name after an extra field of 1 KiB or more was not seen."""
    body = gzip.compress(b"text", mtime=0)[10:]

    def named(name: bytes, extra: bytes = b"") -> archive.Member:
        flags = 8 | 4 * bool(extra)
        field = len(extra).to_bytes(2, "little") + extra if extra else b""
        fs = _open(b"\x1f\x8b\x08" + bytes([flags]) + bytes(6) + field + name + b"\0" + body)
        member, = fs.entries()
        assert _read(fs, member) == b"text"
        return member

    assert named("r\u00e9sum\u00e9 \u65e5.txt".encode()).name == "r\u00e9sum\u00e9 \u65e5.txt"
    assert named(b"r\xe9sum\xe9.txt").name == "r\u00e9sum\u00e9.txt"
    assert named(b"after.txt", bytes(65535)).name == "after.txt"


def test_zstandard_data_that_needs_a_dictionary_or_a_long_window_is_not_called_corrupt():
    """zstd -D and zstd --long=28: whole files, said to hold "corrupt compressed data"."""
    try:
        from cdexp.archive import stream
        stream.zstd()
    except archive.ArchiveError:
        pytest.skip("no Zstandard here")
    raw_block = (1 | 5 << 3).to_bytes(3, "little") + b"hello"
    needs_dictionary = b"\x28\xb5\x2f\xfd" + b"\x01\x00" + b"\x07" + raw_block
    long_window = b"\x28\xb5\x2f\xfd" + b"\x00" + bytes([(28 - 10) << 3]) + raw_block
    plain = b"\x28\xb5\x2f\xfd" + b"\x00\x00" + raw_block
    fs = _open(plain)
    assert _read(fs, fs.entries()[0]) == b"hello"
    for data, reason in ((needs_dictionary, "with a dictionary"), (long_window, "over 128 MiB"),
                         (plain[:-6] + b"\xff" * 6, "corrupt compressed data")):
        with pytest.raises(archive.ArchiveError, match=reason) as caught:
            _open(data).entries()
        assert ("corrupt" in str(caught.value)) == (reason == "corrupt compressed data")


def test_check_archive_says_what_follows_a_compressed_tar():
    """Bytes after the end of a tar.gz's stream were noted for a plain .gz only: a tar.gz was "ok"."""
    data = gzip.compress(_tar(b"a", b"A") + END)
    for extra, wanted in ((b"", []), (b"hidden", ["6 bytes after the compressed data"])):
        rows = list(check(_open(data + extra)))
        assert [r["detail"] for r in rows if r["path"] == "(archive)"] == wanted
        assert [r["status"] for r in rows if r["path"] == "(gzip stream)"] == ["ok"]


# -- zip ------------------------------------------------------------------------------------------------------------

def _zip(*members: dict, comment: bytes = b"", count: int | None = None, before_end=None) -> bytes:
    """A zip of stored members. Of each: name, data, and made (version and system), flags, extra, local_extra, eattr,
    comment, date, time, crc. `before_end(directory offset, its size, members)`: what goes before the end record."""
    body, directory = b"", b""
    for m in members:
        name, data = m["name"], m.get("data", b"")
        crc = m.get("crc", zlib.crc32(data))
        common = struct.pack("<HHHHIII", m.get("flags", 0), 0, m.get("time", 0), m.get("date", 0x5821), crc, len(data),
                             len(data))
        extra, local = m.get("extra", b""), m.get("local_extra", m.get("extra", b""))
        directory += (b"PK\x01\x02" + struct.pack("<HH", m.get("made", 3 << 8 | 20), 20) + common
                      + struct.pack("<HHHHHII", len(name), len(extra), len(m.get("comment", b"")), 0, 0,
                                    m.get("eattr", 0o100644 << 16), len(body)) + name + extra + m.get("comment", b""))
        body += b"PK\x03\x04" + struct.pack("<H", 20) + common + struct.pack("<HH", len(name), len(local)) + name \
            + local + data
    n = len(members) if count is None else count
    between = before_end(len(body), len(directory), n) if before_end else b""
    return body + directory + between + b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, n, n, len(directory), len(body),
                                                                    len(comment)) + comment


def test_zip64_records_whose_values_fit_the_old_ones():
    """bsdtar's zip:zip64 option writes the Zip64 end records and the plain values too: "no zip central directory"."""
    def records(offset, size, n):
        return (b"PK\x06\x06" + struct.pack("<QHHIIQQQQ", 44, 45, 45, 0, 0, n, n, size, offset)
                + b"PK\x06\x07" + struct.pack("<IQI", 0, offset + size, 1))

    for front in (b"", b"in front of it " * 40):
        fs = _open(front + _zip({"name": b"a", "data": b"A"}, {"name": b"b", "data": b"B"}, before_end=records))
        assert {p: _read(fs, m) for p, m in _tree(fs).items()} == {"/a": b"A", "/b": b"B"}
        assert fs.zip64 and not fs.problems
    # a comment that ends as a Zip64 locator does is only a comment
    fs = _open(_zip({"name": b"a", "data": b"A", "comment": b"PK\x06\x07" + bytes(16)}))
    assert _read(fs, _tree(fs)["/a"]) == b"A" and not fs.zip64


def test_a_zip_of_65535_members_needs_no_zip64_record():
    """65,535 is the count that says "see the Zip64 record", and also a number of members Python's zipfile writes."""
    fs = _open(_zip(*({"name": b"%d" % n} for n in range(65535))))
    assert len(fs.members()) == 65535 and not fs.problems and not fs.zip64


def test_a_zip_whose_directory_offset_is_left_out():
    """Info-ZIP's `zip -fz` to a pipe writes FFFFFFFF as the directory's offset and no Zip64 record that would give
    it; the directory ends where the end record starts, and unzip and 7-Zip read the zip."""
    data = _zip({"name": b"a", "data": b"A"}, {"name": b"b", "data": b"B"})
    fs = _open(data[:-6] + b"\xff" * 4 + data[-2:])
    assert {p: _read(fs, m) for p, m in _tree(fs).items()} == {"/a": b"A", "/b": b"B"} and not fs.problems


def test_zip_unix_times_after_2038():
    """zip, 7-Zip and bsdtar store a time after January 2038 in the 32 bits they have: a file of 2096 was shown as of
    1960. The MS-DOS date beside it tells the two apart."""
    late, early = (2096 - 1980) << 9 | 10 << 5 | 2, 0x21
    stamp = struct.pack("<I", 4_000_000_000)
    fs = _open(_zip({"name": b"late", "date": late, "extra": b"UT\5\0\1" + stamp},
                    {"name": b"early", "date": early, "extra": b"UT\5\0\1" + stamp},
                    {"name": b"old late", "date": late, "extra": b"UX\x08\0" + stamp + stamp},
                    {"name": b"old early", "date": early, "extra": b"UX\x08\0" + stamp + stamp}))
    signed = 4_000_000_000 - 2**32
    assert {m.name: m.mtime // 10**9 for m in fs.entries()} == {
        "late": 4_000_000_000, "early": signed, "old late": 4_000_000_000, "old early": signed}
    assert _tree(fs)["/old late"].atime == 4_000_000_000 * 10**9


def test_zip_comments_are_read_as_names_are():
    """Comments written on Linux or macOS are UTF-8 with no flag to say so (zip -z, 7-Zip): shown in code page 437."""
    text, dos = "r\u00e9sum\u00e9 \u65e5", "r\u00e9sum\u00e9"
    utf8, raw = text.encode(), dos.encode("cp437")
    field = b"\1" + struct.pack("<I", zlib.crc32(raw)) + utf8
    unicode_field = b"uc" + struct.pack("<H", len(field)) + field
    fs = _open(_zip({"name": b"plain", "comment": utf8}, {"name": b"flagged", "comment": utf8, "flags": 0x800},
                    {"name": b"dos", "comment": raw}, {"name": b"field", "comment": raw, "extra": unicode_field},
                    {"name": b"stale", "comment": raw + b"!", "extra": unicode_field},
                    {"name": b"bad", "comment": b"\xff", "flags": 0x800}, comment=utf8))
    assert {m.name: m.info["comment"] for m in fs.entries()} == {
        "plain": text, "flagged": text, "dos": dos, "field": text, "stale": dos + "!", "bad": "\\xff"}
    assert fs.comment == text and _open(_zip({"name": b"a"}, comment=raw)).comment == dos


def test_a_zip_without_its_beginning_lists_and_reads_the_rest():
    """The first member's data then starts before the file does: opening it raised a bare OSError, and check-archive
    ended there."""
    data = _zip({"name": b"a", "data": b"A" * 100}, {"name": b"b", "data": b"B"})
    fs = _open(data[50:])
    assert _read(fs, _tree(fs)["/b"]) == b"B"
    with pytest.raises(archive.ArchiveError, match="starts 50 bytes before the archive does"):
        fs.open(_tree(fs)["/a"])
    rows = {r["path"]: r["status"] for r in check(_open(data[50:]))}
    assert (rows["/a"], rows["/b"]) == ("bad", "ok")


def _warnings(data: bytes) -> list[str]:
    return [r["detail"] for r in check(_open(data)) if r["status"] == "warning"]


def test_check_archive_names_zip_members_the_directory_does_not_list(monkeypatch):
    """A member with a local header and no entry in the central directory is shown by tools that read a zip from its
    start (bsdtar from a pipe) and not by those that go by the directory: check-archive said nothing of it."""
    whole = _zip({"name": b"a", "data": b"A" * 9}, {"name": b"hidden.txt", "data": b"PK\3\4 in its data" + bytes(40)},
                 {"name": b"c", "data": b"C"})
    assert _warnings(whole) == []
    at = whole.index(b"PK\1\2")
    end = whole.index(b"PK\5\6")
    entries = [b"PK\1\2" + e for e in whole[at:end].split(b"PK\1\2")[1:]]

    def listing(*kept: int) -> bytes:
        directory = b"".join(entries[n] for n in kept)
        return whole[:at] + directory + b"PK\5\6" + struct.pack("<HHHHIIH", 0, 0, len(kept), len(kept), len(directory),
                                                               at, 0)

    warned, = _warnings(listing(0, 2))
    assert "at offset 40 for 'hidden.txt'" in warned
    assert [w.split("for ")[1].split(",")[0] for w in _warnings(listing(2))] == ["'a'", "'hidden.txt'"]
    assert ["'c'" in w for w in _warnings(listing(0, 1))] == [True]
    # one zip after another: only the last one's members are listed; and bytes after the end
    assert len(_warnings(whole + _zip({"name": b"z"}))) == 3
    assert _warnings(whole + bytes(5000)) == []         # the filled last block of a zip bsdtar writes to a pipe
    assert _warnings(whole + b"12345") == ["5 bytes after the end of the archive"]
    # a program in front with the signature as a constant is no member; many members are counted
    assert _warnings(b"MZ" + b"PK\3\4" + b"\xff" * 100 + whole) == []
    monkeypatch.setattr(zip_reader, "UNLISTED_NAMED", 1)
    assert _warnings(listing(2))[1] == "1 more local headers of members the central directory does not list"


# -- 7z -------------------------------------------------------------------------------------------------------------

def test_check_archive_says_what_follows_a_7z():
    """Data after a 7z's end (another 7z, say) is "Tail Size" to 7-Zip; check-archive said nothing of it."""
    import pathlib

    data = (pathlib.Path(__file__).parent / "fixtures" / "archives" / "copy.7z").read_bytes()
    assert _warnings(data) == []
    assert _warnings(data + bytes(5000)) == []
    assert _warnings(data + data) == [f"{len(data)} bytes after the end of the archive"]


# a file "a", "hello " 20 times, by 7-Zip 23.01 with the password "pw"
PPMD_AES_ZIP = (
    'P)h>@KL7y$V*qn(mt6n=001ih004LZ000313jkpOnFjy@06|3qVgNYFPupOA;D3!&9grr9#TMNBaNg2)qIXE=Vc~*GE?6@O!_d<;'
    'C}R26^iWFy0zU&k0097F0CQ}YT>t<804o3h0C)fZ0096m000000000WfV6=C0001C3IHGg000000RR{Ph9g3ZC6nC&0000000000'
    '00000000000htE?0suip17ZMBO9ci1000010097A000100000000')
PPMD_AES_7Z = (
    'H+sCUCma9-Nd-z55C8xG00000Y5)KL00000mx_A#-'
    'bKs`oNH9^lJKbJwp|aT0R#pB0SOQQ2MYlJ0wf0U2LTdO5A2;diQc`qG9w6Skgv(!g(Cw50R;vC0096201ORy00;^JFZ%dM000F68'
    '4Caa000000000001*WMVE_OC6bb<Vh9g3ZC6nC&6$SwSAb_-i000')


def test_encrypted_members_in_other_methods_are_unchecked_not_bad():
    """PPMd or Deflate64 under AES is a method cdexp does not decompress: check-archive called such a sound member
    "bad" and spoke of a wrong password or damaged data."""
    import base64

    for text in (PPMD_AES_ZIP, PPMD_AES_7Z):
        fs = archive.open_archive(io.BytesIO(base64.b85decode(text)), password="pw")
        with pytest.raises(archive.ArchiveError, match="PPMd under encryption is not decompressed by cdexp"):
            fs.open(_tree(fs)["/a"])
        row, = check(fs)
        assert row["status"] == "unchecked" and "damaged" not in row["detail"]


# -- archives cut short ---------------------------------------------------------------------------------------------

def _lines(count: int) -> bytes:
    return b"".join(b"line %d of %d\n" % (n, n * n) for n in range(count))


CUT = {"gz": gzip.compress, "bz2": bz2.compress, "xz": lzma.compress}


@pytest.mark.parametrize("kind", CUT)
def test_a_cut_single_file_is_read_as_far_as_it_goes_and_marked(kind):
    """A .gz, .bz2 or .xz cut short was refused whole ("the archive cannot be listed"), so nothing of it could be
    read. It is read as far as it goes, and marked wherever it is shown: its size and its checks are not the file's."""
    data = _lines(150_000)
    packed = CUT[kind](data)
    for cut in (len(packed) // 2, len(packed) - 3):
        fs = _open(packed[:cut])
        member, = fs.entries()
        read = fs.open(member).read()
        assert 0 < len(read) == member.size and data.startswith(read)
        assert "ends before its end mark" in member.info["cut"] and "cut short" in fs.problems[0]
        assert ("cut short", member.info["cut"]) in fs.details(member)
        rows = list(check(fs))
        assert [r["status"] for r in rows] == ["bad", "bad"] and "cut short" in rows[1]["detail"]
    whole = _open(packed)
    assert "cut" not in whole.entries()[0].info and not whole.problems
    assert [r["status"] for r in check(whole)] == ["ok"]


def test_a_gzip_cut_inside_a_joined_one_and_one_cut_in_its_header():
    """What a decompressor still holds where the data ends is given too; the first byte of a second stream shows
    that one was there; and a header alone gives a file of no bytes, marked."""
    data = _lines(3000)
    packed = gzip.compress(data)
    fs = _open(packed + packed[:len(packed) // 2])
    member, = fs.entries()
    read = fs.open(member).read()
    assert len(read) > len(data) and (data + data).startswith(read) and "cut" in member.info
    fs = _open(packed + b"\x1f")
    assert "cut" in fs.entries()[0].info and _read(fs, fs.entries()[0]) == data
    fs = _open(packed[:12])
    assert fs.entries()[0].size == 0 and "cut" in fs.entries()[0].info
    with pytest.raises(archive.ArchiveError, match="corrupt compressed data"):      # damaged is not cut
        _open(packed[:200] + b"\xff" * 300).entries()


def test_a_large_cut_gzip_is_not_taken_for_a_whole_one(monkeypatch):
    """indexed_gzip, which reads the large ones, comes to the end of many a cut file without an error: a .tar.gz of
    32 MiB or more was listed as if it were whole."""
    from cdexp.archive import stream

    pytest.importorskip("indexed_gzip")
    monkeypatch.setattr(stream, "GZIP_INDEX_MIN", 1)
    data = b"".join(_tar(b"f%d" % n, _lines(9000 + n)) for n in range(12)) + END
    packed = gzip.compress(data, 1)
    for cut in range(len(packed) // 2, len(packed) - 1, len(packed) // 40):
        fs = _open(packed[:cut])
        assert type(fs.fh).__name__ == "IndexedGzip"
        members = fs.members()
        assert any("gzip data is cut short" in p for p in fs.problems), cut
        for m in members:
            whole = _lines(9000 + int(m.stored[1:]))
            read = fs.open(m).read()
            assert whole.startswith(read) and (read != whole) == ("cut" in m.info), (cut, m.stored)
        assert "bad" in [r["status"] for r in check(fs) if r["path"] == "(gzip stream)"]
    for whole in (packed, packed + gzip.compress(b""), packed + bytes(100)):        # its last 4 bytes are no size
        fs = _open(whole)
        fs.members()
        assert not fs.fh.cut and not fs.problems


def test_a_member_of_a_cut_tar_is_marked():
    data = _lines(500)
    whole = _tar(b"a", b"whole") + _tar(b"b", data) + _tar(b"l", kind=b"1", link=b"b")
    fs = _open(whole[:512 * 3 + 700])
    a, b = fs.entries()
    assert "cut" not in a.info and b.info["cut"] == f"only 700 of its {len(data)} bytes are here: the archive ends inside it"
    assert b.size == len(data) and _read(fs, b) == data[:700]
    fresh = _open(whole[:512 * 3 + 700])
    assert fresh.open(fresh.entry(b.ref)).cut == b.info["cut"]              # by its ref, without the list


def _cut_gz(tmp_path):
    data = _lines(150_000)
    packed = gzip.compress(data)
    path = tmp_path / "log.txt.gz"
    path.write_bytes(packed[:len(packed) // 2])
    return path, data


def test_a_cut_file_never_looks_whole_on_the_command_line(tmp_path, capsysbinary):
    """ls -l, tree, stat, cat, cp, hashset and the bookmark's hash each say it, or give nothing."""
    import csv
    import hashlib

    path, data = _cut_gz(tmp_path)

    def run(*args):
        try:
            cli.main([str(a) for a in args])
            stopped = ""
        except SystemExit as exc:
            stopped = str(exc.code or "")
        except Exception as exc:
            stopped = f"{type(exc).__name__}: {exc}"
        out, err = capsysbinary.readouterr()
        return out, err.decode(), stopped

    assert "note: cut short: the gzip data ends before its end mark" in run("index", path)[1]
    assert b"[cut short]" in run("ls", "-l", path, "/")[0]
    assert b"log.txt (cut short)" in run("tree", path)[0]
    assert b"the gzip data ends before its end mark" in run("stat", path, "/log.txt")[0]
    out, err, stopped = run("cat", path, "/log.txt")
    assert data.startswith(out) and len(out) > 100_000 and "cut short after" in err + stopped
    assert run("cat", path, "/log.txt", "--length", "100")[::2] == (data[:100], "")
    said = run("info", f"inner:{path}#0:/log.txt")
    assert b"cut short, not the whole file" in said[0] and "warning: /log.txt is cut short" in said[1]
    run("cp", path, "/log.txt", "-o", tmp_path / "out")
    copy, = [p for p in (tmp_path / "out").rglob("log.txt")]
    assert copy.read_bytes() == out
    row, = csv.DictReader((tmp_path / "out" / "cdexp-manifest.csv").read_text(encoding="utf-8").splitlines())
    assert row["notes"].startswith("CUT SHORT, not the whole file") and row["size"] == str(len(out))
    assert row["sha256"] == hashlib.sha256(out).hexdigest()
    assert "check(s) failed" in "".join(run("check-archive", path)[1:]) or b"bad" in run("check-archive", path)[0]
    fs = _open(path.read_bytes())
    with pytest.raises(CutShort, match="not hashed"):
        case.sha256_of(fs.open(fs.entries()[0]))


def test_a_cut_file_is_marked_in_the_api(server, tmp_path):  # noqa: F811
    from urllib.parse import unquote

    from test_gui import vol_url

    path, data = _cut_gz(tmp_path)
    server.json("POST", "/api/disks", {"name": "cut", "url": str(path)}, expect=201)
    job = server.json("POST", vol_url("cut", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    entry, = server.json("GET", vol_url("cut", "0", "ls", path="/"))
    said = entry["cut_short"]
    assert said.startswith("the gzip data ends before its end mark")
    response, raw = server.request("GET", vol_url("cut", "0", "view", path="/log.txt"))
    assert response.status == 200 and len(raw) == entry["size"] and data.startswith(raw)
    assert unquote(response.getheader("X-Cdexp-Cut-Short")) == said
    with pytest.raises((http.client.HTTPException, OSError)):       # a download is broken off: never a whole file
        server.request("GET", vol_url("cut", "0", "download", path="/log.txt"))
