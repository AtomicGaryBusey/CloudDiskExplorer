"""Forms of archives that real tools write, or that damage leaves, which cdexp read wrongly or in part: found by
comparing it with tar, bsdtar, 7-Zip, unzip, gzip, bzip2, xz and zstd (tests/test_archive_tools.py runs such a
comparison). Every archive here is built by the test, byte for byte in the form the tool named beside it writes, so
no tool is needed."""

from __future__ import annotations

import io

import pytest

from cdexp import archive
from cdexp.archive import open_archive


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
