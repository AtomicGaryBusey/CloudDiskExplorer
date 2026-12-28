"""ISO 9660 discs that are damaged: cdexp's own tolerant reader (cdexp/isowalk.py) beside pycdlib.

One wrong byte in one record, and pycdlib refused the whole disc, or ended a folder's list there and said nothing. The two
must agree on every sound disc, and no single damaged byte may lose a file without a word.
"""
import gzip
import io
import struct
import time
from pathlib import Path

import pytest

from cdexp import isowalk, optical
from cdexp.isowalk import IsoWalk
from cdexp.optical import OpticalError, OpticalFS

FIXTURES = Path(__file__).parent / "fixtures"
SOUND = {"optical-xorriso.iso.gz": 3, "optical-mac.iso.gz": 3, "optical-macjoliet.iso.gz": 3, "iso-deep-relocated.iso.gz": 2}


def _disc(name="optical-xorriso.iso.gz") -> bytearray:
    return bytearray(gzip.decompress((FIXTURES / name).read_bytes()))


def _facts(entries) -> list:
    return sorted((e.path, e.kind, e.size, tuple(e.runs), e.mtime, e.link, e.attributes, e.btime or 0, e.atime or 0, e.ctime or 0,
                   e.unix or ()) for e in entries)


def test_times_and_owner_are_kept_on_a_damaged_disc():
    """Where a record is damaged, the list is this reader's own, which gave neither."""
    sound = _open(_disc())[1]
    assert all(e.unix and e.atime and e.ctime for e in sound.values())
    disc = _disc()
    lost = next(e for e in sound.values() if e.kind == "file" and e.path.count("/") == 1)
    disc[next(at for at in _records(disc) if struct.unpack_from("<I", disc, at + 2)[0] * 2048 == lost.runs[0][0])] = 1
    fs, found = _open(disc)
    assert fs.unreadable and set(found) == set(sound) - {lost.path}
    for path, e in found.items():
        assert (e.unix, e.mtime, e.atime, e.ctime) == (sound[path].unix, sound[path].mtime, sound[path].atime, sound[path].ctime)


def test_of_two_owners_the_last_is_taken():
    """As Linux does, which goes through a record's fields in turn (the commit security review)."""
    px = [b"".join(map(_both, (mode, 1, uid, 7))) for mode, uid in ((0o100644, 501), (0o104755, 0))]
    record = isowalk.Record((0, 0), (0, 0), None, 0, b"A", _fields(*((b"PX", data) for data in px)))
    walk = IsoWalk(io.BytesIO(_disc()), "rockridge")
    walk._posix(record)
    assert record.facts == {"unix": (0o104755, 0, 7)}


def _records(disc) -> list[int]:
    """Where the root folder's records are."""
    at, out = _root(disc), []
    while disc[at]:
        out.append(at)
        at += disc[at]
    return out


@pytest.mark.parametrize("flags,dates,want", [
    (0x87, [b"2001020304050625\0", b"2002020304050600\4", b"20030203040506\0\0\0"],
     {"btime": 981173106_250_000_000, "mtime": (1012709106 - 3600) * 10**9, "atime": 1044245106 * 10**9}),
    (0x0a, [bytes([101, 2, 3, 4, 5, 6, 0]), bytes([102, 2, 3, 4, 5, 6, 252])],
     {"mtime": 981173106 * 10**9, "ctime": (1012709106 + 3600) * 10**9}),
    (0x82, [b"0" * 16 + b"\0"], {}), (0x06, [bytes([101, 2, 3, 4, 5, 6, 0]), b"\0"], {"mtime": 981173106 * 10**9})])
def test_the_dates_of_a_time_field(flags, dates, want):
    assert isowalk._times(bytes([flags]) + b"".join(dates)) == want


def _root(disc, sector=16) -> int:
    return struct.unpack_from("<I", disc, sector * 2048 + 158)[0] * 2048


def _record(disc, name: bytes) -> int:
    at = _root(disc)
    while disc[at + 33:at + 33 + disc[at + 32]] != name:
        assert disc[at], name
        at += disc[at]
    return at


def _open(disc, tree="rockridge"):
    fs = OpticalFS(io.BytesIO(disc), tree)
    return fs, {e.path: e for e in fs.entries()}


@pytest.mark.parametrize("name", SOUND)
def test_both_readers_agree_on_a_sound_disc(name):
    disc = _disc(name)
    trees = [t for t in optical.trees(io.BytesIO(disc)) if t != "udf"]
    assert len(trees) == SOUND[name]
    for tree in trees:
        fs, walk = OpticalFS(io.BytesIO(disc), tree), IsoWalk(io.BytesIO(disc), tree)
        assert _facts(fs.entries()) == _facts(walk.entries()) and fs.walk is None and fs.label == walk.label
        assert fs.problems == [] == walk.problems and fs.unreadable == {} == walk.unreadable


@pytest.mark.parametrize("tree,sector", [("rockridge", 16), ("joliet", 17)])
def test_no_damaged_byte_of_the_root_folder_loses_a_file_in_silence(tree, sector):
    disc = _disc()
    sound = _open(disc, tree)[1]
    root = end = _root(disc, sector)
    while disc[end]:
        end += disc[end]
    fewer = 0
    for at in range(root, end + 8):
        for change in (1, 2, 0x80, 0xFF):
            disc[at] ^= change
            fs, found = _open(disc, tree)
            disc[at] ^= change
            if len(found) < len(sound):
                fewer += 1
                assert fs.unreadable and fs.problems, (at - root, change)
    assert fewer < 10


def test_a_damaged_record_costs_that_file_only_and_is_said():
    disc = _disc()
    at = _record(disc, b"HELLO.TXT;1")
    disc[at] = 20
    fs, found = _open(disc)
    assert sorted(found) == ["/random.bin", "/sub", "/sub/nested.txt", "/sub/rocket \U0001F680.txt"]
    assert fs.unreadable == {"/": f"in part: a damaged record at byte {at} of the volume"}
    assert "this disc is damaged" in fs.problems[0] and "another of the disc's trees" in fs.problems[0]


def test_two_places_of_one_file_are_said_and_the_one_on_the_disc_is_taken():
    disc = _disc()
    at, content = _record(disc, b"HELLO.TXT;1"), b"hello optical\n"
    for byte in (at + 2, at + 6):
        for change in (0x40, 0xFF):
            other = bytearray(disc)
            other[byte + (3 if byte == at + 2 else 0)] ^= change            # the high byte: far past the end
            fs, found = _open(other)
            assert fs.open(found["/hello.txt"]).read() == content
            assert any(p.startswith("/hello.txt: its record gives two places (blocks)") for p in fs.problems)


def test_a_folder_that_leads_back_is_listed_once():
    disc = _disc()
    at, root = _record(disc, b"SUB"), _record(disc, b"\0")
    disc[at + 2:at + 18] = disc[root + 2:root + 18]
    fs, found = _open(disc)
    assert "leads back to /" in fs.unreadable["/sub"] and "/sub/hello.txt" not in found
    # its own records are found by the path table all the same
    assert {"/SUB", "/SUB/nested.txt"} <= set(found)


def test_a_folder_marked_as_a_file_or_with_no_record_left_is_found():
    disc = _disc()
    at = _record(disc, b"SUB")
    marked = bytearray(disc)
    marked[at + 25] = 0
    fs, found = _open(marked)
    assert found["/sub"].kind == "dir" and "/sub/nested.txt" in found and any("marked as a file" in p for p in fs.problems)
    disc[at:at + disc[at]] = bytes(disc[at])
    fs, found = _open(disc)
    assert found["/SUB"].kind == "dir" and "/SUB/nested.txt" in found and any("only the disc's path table" in p for p in fs.problems)


def test_a_wiped_root_folder_is_said_and_what_the_path_table_names_is_found():
    """pycdlib opens such a disc, and lists nothing."""
    disc = _disc()
    root, table = _root(disc), struct.unpack_from("<I", disc, 16 * 2048 + 140)[0] * 2048
    disc[root:root + 2048] = bytes(2048)
    fs, found = _open(disc, "iso9660")
    assert {"/SUB", "/SUB/NESTED.TXT"} <= set(found) and "does not begin with a record of its own" in fs.unreadable["/"]
    other, sub = bytearray(disc), _record(_disc(), b"SUB")
    sub = struct.unpack_from("<I", _disc(), sub + 2)[0] * 2048
    other[sub:sub + 2048] = bytes(2048)
    fs, found = _open(other, "iso9660")
    assert found == {} and "its root folder is not where its volume descriptor says" in fs.problems[0]
    disc[table:table + 2048] = bytes(2048)                               # pycdlib refuses it without its path table
    with pytest.raises(OpticalError, match="nor by its folders: its root folder is not where"):
        _open(disc, "iso9660")


def test_moved_folders_whose_marks_are_damaged_are_not_hidden():
    """Rock Ridge's CL (stands for a folder moved elsewhere) and RE (moved from its place), each made unknown."""
    whole = _disc("iso-deep-relocated.iso.gz")
    for mark in (b"RE\x04\x01", b"CL\x0c\x01"):
        fs, found = _open(whole.replace(mark, b"XX" + mark[2:]))
        assert "/rr_moved/h/i/j/k/deep.txt" in found or "/a/b/c/d/e/f/g/h/i/j/k/deep.txt" in found
        walk = IsoWalk(io.BytesIO(whole.replace(mark, b"XX" + mark[2:])), "rockridge")
        found = {e.path: e.kind for e in walk.entries()}
        assert "/rr_moved/h/i/j/k/deep.txt" in found and found["/a/b/c/d/e/f/g/h"] == "file"
        assert any(("not a relocated directory" if mark[:2] == b"RE" else "no CL entry leads to") in p for p in walk.problems)


def test_a_folder_marked_as_going_on_hides_no_record_after_it():
    """(The commit security review.) A record of the folder's name after it was taken for a piece of it, and not listed."""
    disc = _made({20: [(b"AA", 21, 2048), (b"AA", 22, 2048, 0)], 21: [(b"IN", 23, 2048)], 22: [], 23: []})
    disc[_record(disc, b"AA") + 25] |= 0x80
    found = [(e.path, e.kind) for e in IsoWalk(io.BytesIO(disc), "iso9660").entries()]
    assert sorted(found) == [("/AA", "dir"), ("/AA", "file"), ("/AA/IN", "dir")]
    walk = IsoWalk(io.BytesIO(disc), "iso9660")
    walk.entries()
    assert any("marked as going on" in p for p in walk.problems)


def test_what_is_no_plain_file_takes_no_record_after_it_either():
    """(The commit security review.) A folder whose record is marked as a file's, and an entry that stands for a moved
    folder (CL): neither goes on in the next record of its name."""
    disc = _disc()
    sub, hello = _record(disc, b"SUB"), _record(disc, b"HELLO.TXT;1")
    disc[sub + 25] = 0x80                                       # marked as a file's that goes on
    after = sub + disc[sub]
    disc[after:after + 34 + 2] = bytes([36]) + disc[hello + 1:hello + 32] + bytes([3]) + b"SUB"
    disc[after + 25] = 0
    walk = IsoWalk(io.BytesIO(disc), "iso9660")
    assert [e.kind for e in walk.entries() if e.path == "/SUB"] in (["dir", "file"], ["file", "dir"])
    disc = _rock_ridge({20: [(b"MOVED", 21, 2048, 2, _fields((b"RE", b""))), (b"X", 0, 0, 0x80, _fields((b"CL", _both(21)))),
                             (b"X", 30, 5, 0)], 21: [(b"IN", 22, 2048)], 22: []})
    walk = IsoWalk(io.BytesIO(disc), "rockridge")
    assert sorted((e.path, e.kind, e.size) for e in walk.entries()) == [("/X", "dir", 0), ("/X", "file", 5), ("/X/IN", "dir", 0)]


def test_a_flood_of_odd_names_does_not_hide_that_the_disc_is_damaged(monkeypatch):
    """(The commit security review.)"""
    from cdexp import bounded

    monkeypatch.setattr(bounded.Notes.__init__, "__defaults__", (3,))
    disc = _made({20: [(b";%d" % n, 30, 5, 0) for n in range(9)] + [(b"A", 21, 2048), (b"FAR", 5000, 5, 0)], 21: []})
    disc[_record(disc, b"A") + 25] = 0
    table = 50 * 2048                                           # a path table, which still knows A as a folder
    disc[table:table + 20] = struct.pack("<BBIH", 1, 0, 20, 1) + b"\0\0" + struct.pack("<BBIH", 1, 0, 21, 1) + b"A\0"
    struct.pack_into("<I", disc, 16 * 2048 + 132, 20)
    struct.pack_into("<I", disc, 16 * 2048 + 140, 50)
    fs = OpticalFS(io.BytesIO(disc), "iso9660")
    found = fs.entries()
    assert [e.kind for e in found if e.path == "/A"] == ["dir"]
    assert any("are behind damage" in p or "this disc is damaged" in p for p in fs.problems)
    assert any("run past the end of the image" in p for p in fs.problems)
    monkeypatch.setattr(bounded.Notes.__init__, "__defaults__", (0,))        # as if a flood had come before
    disc = _disc()
    disc[_record(disc, b"HELLO.TXT;1") + 12] = 0x7F
    fs, _ = _open(disc, "iso9660")
    assert fs.walk is None and any("run past the end of the image" in p for p in fs.problems)


@pytest.mark.parametrize("name,shown", [(b".", "\\x2E"), (b"..", "\\x2E\\x2E"), (b";1", "\\(empty)")])
def test_a_name_that_only_a_folder_itself_has_does_not_bend_a_path(name, shown):
    disc = _made({20: [(name, 21, 2048)], 21: [(b"IN", 22, 2048)], 22: []})
    for reader in (IsoWalk, OpticalFS):
        read = reader(io.BytesIO(disc), "iso9660")
        assert {e.path for e in read.entries()} == {f"/{shown}", f"/{shown}/IN"}
        assert any(p.startswith(f"/{shown}: it") for p in read.problems)


def _fields(*fields: tuple) -> bytes:
    return b"".join(kind + bytes([4 + len(data), 1]) + data for kind, data in fields)


def _both(n: int) -> bytes:
    return struct.pack("<I", n) + struct.pack(">I", n)


def _rock_ridge(folders) -> bytearray:
    disc = _made(folders)
    at = 20 * 2048                      # the root folder's own record says that the disc has Rock Ridge fields
    mark = b"SP\x07\x01\xbe\xef\0"
    rest = bytes(disc[at + 34:at + 2048 - 8])
    disc[at:at + 2048] = bytes([42]) + bytes(disc[at + 1:at + 34]) + mark + b"\0" + rest
    return disc


def test_a_moved_folder_found_late_and_what_stands_for_it_are_both_listed():
    """(The commit security review.) A folder that no entry leads to was gone into last, and what stands (CL) in it for
    another folder was then never listed."""
    disc = _rock_ridge({20: [(b"LOST", 21, 2048, 2, _fields((b"RE", b"")))],
                        21: [(b"HERE", 0, 0, 0, _fields((b"CL", _both(22)))), (b"DEEP", 22, 2048, 2, _fields((b"RE", b""))),
                             (b"NONE", 0, 0, 0, _fields((b"CL", _both(40))))],
                        22: [(b"FILE", 30, 5, 0)]})
    walk = IsoWalk(io.BytesIO(disc), "rockridge")
    assert {e.path: e.kind for e in walk.entries()} == {
        "/LOST": "dir", "/LOST/HERE": "dir", "/LOST/HERE/FILE": "file", "/LOST/NONE": "file"}
    disc = _rock_ridge({20: [(b"LOST", 21, 2048, 2, _fields((b"RE", b"")))], 21: [(b"NONE", 0, 0, 0, _fields((b"CL", _both(40))))]})
    walk = IsoWalk(io.BytesIO(disc), "rockridge")
    assert {e.path: e.kind for e in walk.entries()} == {"/LOST": "dir", "/LOST/NONE": "file"}


def test_link_targets_have_a_length_and_the_fields_of_all_records_a_total(monkeypatch):
    """(The commit security review.) A link of 64 KiB on each record of a disc took memory that nothing counted."""
    long = _fields(*[(b"SL", b"\0" + bytes([0, 200]) + b"x" * 200)] * 9)
    go_on = b"CE\x1c\x01" + _both(40) + _both(0) + _both(2000)
    disc = _rock_ridge({20: [(b"L%d" % n, 30, 0, 0, go_on) for n in range(8)]})
    disc[40 * 2048:40 * 2048 + len(long)] = long
    disc[40 * 2048 + len(long):40 * 2048 + len(long) + 28] = go_on
    walk = IsoWalk(io.BytesIO(disc), "rockridge")
    links = [e.link for e in walk.entries()]
    assert len(links) == 8 and {len(link) for link in links} == {isowalk.MAX_TARGET}
    assert sum("link target is over 4096 bytes" in p for p in walk.problems) == 8
    monkeypatch.setattr(isowalk, "MAX_READ", 40_000)
    walk = IsoWalk(io.BytesIO(disc), "rockridge")
    reads, read = [], walk._read
    monkeypatch.setattr(walk, "_read", lambda *a: reads.append(a) or read(*a))
    assert len(walk.entries()) == 8 and len(reads) < 60
    assert sum("not all Rock Ridge fields were read" in p for p in walk.problems) == 1


def _made(folders: dict[int, list], sectors: int = 64) -> bytearray:
    """A disc of folders: {block: [(name, block it leads to, size, flags (2: a folder), Rock Ridge fields)]}."""
    def record(name, block, size, flags=2, use=b""):
        use = bytes(len(name) % 2 == 0) + use + bytes(len(use) % 2)
        length = 33 + len(name) + len(use)
        return struct.pack("<BBIIII", length, 0, 0, 0, 0, 0)[:2] + struct.pack("<I", block) + struct.pack(">I", block) + \
            struct.pack("<I", size) + struct.pack(">I", size) + bytes([124, 1, 1, 0, 0, 0, 0, flags, 0, 0]) + \
            struct.pack("<H", 1) + struct.pack(">H", 1) + bytes([len(name)]) + name + use
    disc = bytearray(sectors * 2048)
    first = min(folders)
    disc[16 * 2048:16 * 2048 + 7] = b"\x01CD001\x01"
    struct.pack_into("<H", disc, 16 * 2048 + 128, 2048)
    disc[16 * 2048 + 156:16 * 2048 + 190] = record(b"\0", first, 2048)
    disc[17 * 2048:17 * 2048 + 7] = b"\xffCD001\x01"
    for block, held in folders.items():
        data = b"".join([record(b"\0", block, 2048), record(b"\1", first, 2048), *(record(*one) for one in held)])
        disc[block * 2048:block * 2048 + len(data)] = data
    return disc


def test_a_crafted_disc_costs_little():
    started = time.monotonic()
    # each folder holds 40 that all are the next one: 40 ** 20 of them, if each were gone into
    many = _made({20 + n: [(b"%02d" % i, 21 + n, 2048) for i in range(40)] for n in range(20)} | {40: []})
    walk = IsoWalk(io.BytesIO(many), "iso9660")
    assert len(walk.entries()) < 60_000 and any("names a block another folder has" in p for p in walk.problems)
    # a folder that claims 4 GiB
    large = _made({20: [(b"BIG", 21, 0xFFFFF800)], 21: [(b"A", 22, 2048)], 22: []})
    walk = IsoWalk(io.BytesIO(large), "iso9660")
    assert {"/BIG", "/BIG/A"} <= {e.path for e in walk.entries()} and "gives its size as 2048 bytes" in walk.unreadable["/BIG"]
    assert time.monotonic() - started < 20


def test_rock_ridge_fields_start_where_the_disc_says():
    """SP names how many bytes of each record come before them."""
    disc = _rock_ridge({20: [(b"A", 30, 5, 0, b"zzz" + _fields((b"NM", b"\0long name")))]})
    at = disc.index(b"SP\x07\x01\xbe\xef") + 6
    disc[at] = 3
    [entry] = IsoWalk(io.BytesIO(disc), "rockridge").entries()
    assert entry.path == "/long name"


def test_two_files_of_one_name_with_damage_between_them_are_both_listed():
    """(The security review.) pycdlib takes a damaged length for the folder's end: the second file, of the same name as the
    first, was left out in silence when the two lists were compared by path."""
    disc = _disc()
    at, places = _root(disc, 17), []
    while disc[at]:
        places.append(at)
        at += disc[at]
    hello, lost, sub = places[2:]
    again = bytearray(disc[hello:hello + disc[hello]])
    again[10:18] = struct.pack("<I", 7) + struct.pack(">I", 7)
    disc[sub:sub + disc[sub]] = bytes(disc[sub])
    disc[sub:sub + len(again)] = again
    disc[lost] |= 0x80                                          # it takes in what follows it
    fs, _ = _open(disc, "joliet")
    assert fs.walk is None                                      # pycdlib opens it
    assert sorted(e.size for e in fs.entries() if e.path == "/hello.txt") == [7, 14] and fs.unreadable


def test_a_file_only_pycdlib_lists_is_kept_beside_a_folder_of_its_name(monkeypatch):
    """(The commit security review.) SUB's record is marked as a file's, and is listed once, as the folder it is; another
    file of that name is not taken for it."""
    disc = _disc()
    sub, hello = _record(disc, b"SUB"), _record(disc, b"HELLO.TXT;1")
    disc[sub + 25] = 0
    kinds = [e.kind for e in OpticalFS(io.BytesIO(disc), "iso9660").entries() if e.path == "/SUB"]
    assert kinds == ["dir"]
    at = _record(disc, b"RANDOM.BIN;1")
    disc[at + 32:at + 36] = bytes([3]) + b"SUB"                 # RANDOM.BIN;1 is now a file called SUB
    entries = IsoWalk.entries                                   # (its own list holds both: kept from it here)
    monkeypatch.setattr(IsoWalk, "entries", lambda self: [e for e in entries(self) if (e.path, e.kind) != ("/SUB", "file")])
    fs = OpticalFS(io.BytesIO(disc), "iso9660")
    found = [(e.kind, e.size) for e in fs.entries() if e.path == "/SUB"]
    assert fs.walk is None and sorted(found)[0] == ("dir", 0) and len(found) == 2


def test_two_files_of_one_name_are_two_files_and_two_at_one_place_have_their_own_sizes():
    """pycdlib marks the first of two records of one name as going on in the second, though the disc does not: they were
    listed as one file, of both contents. Two records of one place got the size of the first."""
    disc = _disc()
    hello, sub = _record(disc, b"HELLO.TXT;1"), _record(disc, b"SUB")
    random_at = _record(disc, b"RANDOM.BIN;1")
    disc[random_at + 32:random_at + 36] = bytes([3]) + b"SUB"
    disc[sub + 25] = 0
    disc[sub + 2:sub + 18] = disc[hello + 2:hello + 10] + struct.pack("<I", 5) + struct.pack(">I", 5)     # SUB: 5 bytes of HELLO.TXT
    fs = OpticalFS(io.BytesIO(disc), "iso9660")
    entries = fs.entries()
    assert fs.walk is None
    assert sorted(e.size for e in entries if e.path == "/SUB" and e.kind == "file") == [5, 204803]
    assert next(e.size for e in entries if e.path == "/HELLO.TXT") == 14
    disc = _disc()
    disc[random_at + 2:random_at + 18] = disc[hello + 2:hello + 10] + struct.pack("<I", 5) + struct.pack(">I", 5)
    fs, found = _open(disc, "iso9660")
    assert fs.walk is None and (found["/HELLO.TXT"].size, found["/RANDOM.BIN"].size) == (14, 5)


def test_a_size_of_0_in_the_other_byte_order_hides_no_contents():
    """(The commit security review.) The size Linux and Windows take runs past the image, and the other is 0: the file was
    listed as empty."""
    disc = _disc()
    hello = _record(disc, b"HELLO.TXT;1")
    for damaged, other in ((False, 0), (False, 3), (True, 0), (True, 3)):
        disc = _disc()
        disc[hello + 10:hello + 18] = struct.pack("<I", len(disc) * 2) + struct.pack(">I", other)
        if damaged:
            disc[_record(disc, b"RANDOM.BIN;1") + 6] ^= 0x40        # and pycdlib refuses the disc
        fs, found = _open(disc, "iso9660")
        assert (fs.walk is None) != damaged and found["/HELLO.TXT"].size > 14
        assert fs.open(found["/HELLO.TXT"]).read(14) == b"hello optical\n"
        assert not damaged or any(p.startswith("/HELLO.TXT: its record gives two sizes") for p in fs.problems)


def test_one_damaged_descriptor_hides_none_after_it():
    disc = _disc()
    disc[16 * 2048 + 1] ^= 0xFF
    assert optical.trees(io.BytesIO(disc)) == ["joliet"]
    fs, found = _open(disc, "joliet")
    assert fs.open(found["/hello.txt"]).read() == b"hello optical\n" and "this disc is damaged" in fs.problems[0]


def test_folders_that_come_to_more_than_a_disc_has_are_read_in_part_and_said(monkeypatch):
    disc = _made({20: [(b"A", 21, 2048), (b"B", 22, 2048)], 21: [(b"IN", 23, 2048)], 22: [(b"IN", 24, 2048)], 23: [], 24: []})
    monkeypatch.setattr(isowalk, "MAX_READ", 3 * 2048)
    walk = IsoWalk(io.BytesIO(disc), "iso9660")
    assert len(walk.entries()) == 3
    assert "come to more than a disc has" in walk.unreadable["/B"] and any(p.startswith("/B: read in part") for p in walk.problems)


def test_a_fields_chain_that_never_ends_is_left(monkeypatch):
    disc = _disc()
    here = 60 * 2048
    disc[here:here + 28] = b"CE\x1c\x01" + b"".join(struct.pack(order + "I", n) for n in (60, 0, 28) for order in "<>")
    walk = IsoWalk(io.BytesIO(disc), "rockridge")
    read, reads = walk._read, []
    monkeypatch.setattr(walk, "_read", lambda *a: reads.append(a) or read(*a))
    record = isowalk.Record((0, 0), (0, 0), None, 0, b"A", bytes(disc[here:here + 28]))
    assert list(walk._fields(record)) == [] and len(reads) == isowalk.MAX_CONTINUED == 32
