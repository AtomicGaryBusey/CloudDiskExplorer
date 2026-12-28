"""HFS+'s hard links. The file or folder with several names is kept in a private folder under a number, and each name has
only that number. libfshfs takes it for a catalog ID, which it is where macOS 10.5 or later made the link: those that
Linux and earlier Macs made were empty files to cdexp, and so were all other names of a folder (Time Machine's), with
nothing said (tests/fixtures/make-hfs-links-linux.sh, make-hfs-links-mac.sh)."""

import json
import struct

import pytest

import fixturecopy
from cdexp import apple, cli, files, index
from cdexp.disk import volumes

PRIVATE = "/" + "\u2400" * 4 + "HFS+ Private Data"
FOLDERS = "/.HFS+ Private Directory Data\r"


@pytest.fixture
def opened(tmp_path):
    kept = []

    def go(name, change=None):
        path = fixturecopy.gunzip(name, tmp_path / "v.img")
        if change:
            data = bytearray(path.read_bytes())
            change(data)
            path.write_bytes(data)
        disk = cli.open_any(str(path))
        volume = next(v for v in volumes(disk) if v.fs_type == "hfs")
        index.build_index(volume, disk, tmp_path / "index.db", log=lambda *_: None).db.close()
        idx = index.open_index(tmp_path / "index.db")
        kept.extend([idx.db, disk])
        return disk, volume, idx

    yield go
    for one in kept:
        one.close()


def note(row):
    return json.loads(row["ntfs"] or "{}").get("recovery_note")


def test_the_names_that_linux_gave_a_file_are_that_file(opened):
    disk, volume, idx = opened("hfs-links-linux.img.gz")
    small, big = b"shared by three names\n", b"0123456789" * 10000
    for path, want in {"/one.txt": small, "/folder/two.txt": small, "/folder/three.txt": small, "/big.bin": big,
                       "/folder/big-too.bin": big, "/alone.txt": b"one name only\n"}.items():
        row = idx.lookup(path)
        assert row["size"] == len(want) and b"".join(files.stream(volume, disk, row)) == want, path
    names = [idx.lookup(p) for p in ("/one.txt", "/folder/two.txt", "/folder/three.txt")]
    kept = [r for r in idx.db.execute("SELECT * FROM entries WHERE parent_path = ? AND size = 22", (PRIVATE,))]
    assert len(kept) == 1
    for row in names:
        assert (row["ref"], row["mtime"], row["attributes"]) == (kept[0]["ref"], kept[0]["mtime"], 0o100640)
        assert json.loads(row["streams"])["user.k"] == 5
        assert b"".join(files.stream(volume, disk, row, ads="user.k", size=5)) == b"value"


def test_a_file_is_read_by_any_name_in_a_volume_just_opened(opened):
    """The index is kept, and the volume is opened again: the entry is found by its number alone."""
    disk, volume, idx = opened("hfs-links-linux.img.gz")
    again = apple.HfsFS(volume.fs.fh)
    assert again.open(again.entry(idx.lookup("/folder/two.txt")["ref"])).read() == b"shared by three names\n"


def test_a_folders_other_names_say_where_it_is(opened):
    disk, volume, idx = opened("hfs-links-mac.img.gz")
    for path in ("/first/shared", "/second/deep/again"):
        row = idx.lookup(path)
        assert row["kind"] == "symlink" and row["link"].startswith(f"{FOLDERS}/dir_"), path
        assert f"the folder that the volume keeps at {row['link']}: what it holds is listed there" in note(row)
        inside = idx.lookup(row["link"] + "/inside.txt")
        assert b"".join(files.stream(volume, disk, inside)) == b"inside\n"
    for path in ("/a.txt", "/b.txt"):               # macOS 10.5 and later mark theirs: read as before
        assert b"".join(files.stream(volume, disk, idx.lookup(path))) == b"two names\n" and note(idx.lookup(path)) is None


def renumbered(data, kind, number, times):
    at = found = 0
    while (at := data.find(kind, at)) >= 0:
        if data[at - 48:at - 46] == b"\0\2":        # a file's record, at its Finder information
            data[at - 4:at] = struct.pack(">I", number)
            found += 1
        at += 8
    assert found >= times


@pytest.mark.parametrize("name, kind, paths, what", [
    ("hfs-links-linux.img.gz", b"hlnkhfs+", ("/one.txt", "/big.bin"), "file that the volume keeps as iNode77"),
    ("hfs-links-mac.img.gz", b"fdrpMACS", ("/first/shared",), "folder that the volume keeps as dir_77")])
def test_a_name_whose_file_is_not_there_is_not_an_empty_file(opened, name, kind, paths, what):
    _, _, idx = opened(name, lambda data: renumbered(data, kind, 77, 2))
    for path in paths:
        assert what in note(idx.lookup(path)) and "what it holds is not known" in note(idx.lookup(path))


def finder_type(data, name, kind):
    """The Finder type and creator of a file, set as any program can set them."""
    key = struct.pack(">H", len(name)) + name.encode("utf-16-be") + b"\0\2"
    at = data.find(key)
    assert at > 0 and data.find(key, at + 1) < 0
    at += len(key) - 2
    data[at + 48:at + 56] = kind
    return at


def test_an_empty_file_is_an_empty_file(opened):
    """The same record without a link's type: nothing is said of it, and the other name is the file's still."""
    _, _, idx = opened("hfs-links-linux.img.gz", lambda data: finder_type(data, "one.txt", bytes(8)))
    row, other = idx.lookup("/one.txt"), idx.lookup("/folder/two.txt")
    assert (row["kind"], row["size"], note(row)) == ("file", 0, None)
    assert other["size"] == 22 and other["ref"] != row["ref"]


def test_a_file_with_data_is_no_link_whatever_its_type(opened):
    """The commit security review: contents could be hidden behind another file's by setting a type."""
    def change(data):
        at = finder_type(data, "alone.txt", b"hlnkhfs+")
        number = data[data.find(b"hlnkhfs+", 0) - 4:][:4]
        data[at + 44:at + 48] = number if any(number) else b"\0\0\0\x4d"

    disk, volume, idx = opened("hfs-links-linux.img.gz", change)
    row = idx.lookup("/alone.txt")
    assert b"".join(files.stream(volume, disk, row)) == b"one name only\n" and row["size"] == 14
    assert "its own record holds 14 bytes" in note(row) and "those are what is given here" in note(row)


def test_nor_when_it_is_marked_as_macos_marks_one(opened):
    """libfshfs goes by the mark, and gives the other file: said, with where the record's own data is."""
    def change(data):
        at = finder_type(data, "alone.txt", b"hlnkhfs+")
        data[at + 2:at + 4] = struct.pack(">H", struct.unpack_from(">H", data, at + 2)[0] | 0x20)
        data[at + 44:at + 48] = struct.pack(">I", kept_id(data))

    _, _, idx = opened("hfs-links-linux.img.gz", change)
    row = idx.lookup("/alone.txt")
    assert "its own record holds 14 bytes, from the volume's block " in note(row)
    assert row["size"] == 22 and "not those" in note(row)


@pytest.mark.parametrize("marked", [False, True])
def test_a_compressed_file_is_no_link_either(opened, marked):
    """Its data is in an attribute, and both its forks are empty (the commit security review)."""
    def change(data):
        at = finder_type(data, "one.txt", b"hlnkhfs+")              # a link already: its record alone changes
        flags, = struct.unpack_from(">H", data, at + 2)
        if marked:
            data[at + 2:at + 4] = struct.pack(">H", flags | 0x20)
            data[at + 44:at + 48] = struct.pack(">I", kept_id(data))
        data[at + 41] |= 0x20

    _, _, idx = opened("hfs-links-linux.img.gz", change)
    row = idx.lookup("/one.txt")
    assert "or is marked compressed, as no link is" in note(row)
    assert (row["size"], "is its own" in note(row)) == ((22, False) if marked else (0, True))
    assert note(idx.lookup("/folder/two.txt")) is None


def attribute_of(data, name, own):
    """Gives the attribute `name` to the file with the ID `own`, in its key in the attributes file."""
    at = data.find(struct.pack(">H", len(name)) + name.encode("utf-16-be"))
    assert at > 0
    data[at - 8:at - 4] = struct.pack(">I", own)


@pytest.mark.parametrize("chain", [True, False])
def test_attributes_are_looked_for_where_the_mark_is_cleared(opened, chain):
    """A link that macOS's mark makes libfshfs follow, with neither of the marks for attributes and compression."""
    def change(data):
        at = finder_type(data, "one.txt", b"hlnkhfs+")
        flags, = struct.unpack_from(">H", data, at + 2)
        data[at + 2:at + 4] = struct.pack(">H", flags & ~4 | 0x20)
        data[at + 44:at + 48] = struct.pack(">I", kept_id(data))
        if not chain:                           # and no leaf that the chain leads to
            start, = struct.unpack_from(">I", data, 1024 + 0x160 + 16)
            block, = struct.unpack_from(">I", data, 1024 + 0x28)
            data[start * block + 24:start * block + 28] = bytes(4)
        attribute_of(data, "user.k", struct.unpack_from(">I", data, at + 8)[0])

    _, _, idx = opened("hfs-links-linux.img.gz", change)
    assert "has data or attributes of its own" in note(idx.lookup("/one.txt"))
    assert note(idx.lookup("/folder/two.txt")) is None


@pytest.mark.parametrize("how", ["node size", "a leaf that is none", "a record's place", "a record twice",
                                 "no first leaf", "larger than the volume"])
def test_an_attributes_file_that_cannot_be_gone_through_is_said(opened, how):
    def change(data):
        start, = struct.unpack_from(">I", data, 1024 + 0x160 + 16)
        block, = struct.unpack_from(">I", data, 1024 + 0x28)
        head = start * block
        first, _, size = struct.unpack_from(">IIH", data, head + 24)
        if how == "node size":
            data[head + 32:head + 34] = b"\0\3"
        elif how == "a leaf that is none":
            data[head + first * size + 8] = 0
        elif how == "a record's place":
            data[head + (first + 1) * size - 2:head + (first + 1) * size] = b"\xff\xff"
        elif how == "a record twice":
            end = head + (first + 1) * size
            assert struct.unpack_from(">H", data, head + first * size + 10)[0] == 1
            data[end - 4:end - 2] = data[end - 2:end]
            data[head + first * size + 10:head + first * size + 12] = b"\0\2"
            data[head + 20:head + 24] = struct.pack(">I", 2)
        elif how == "no first leaf":
            data[head + 24:head + 28] = bytes(4)
        else:
            data[1024 + 0x160:1024 + 0x168] = struct.pack(">Q", len(data) + size)
            data[1024 + 0x160 + 20:1024 + 0x160 + 24] = b"\0\xff\xff\xff"

    _, volume, _ = opened("hfs-links-linux.img.gz", change)
    said = [p for p in volume.fs.problems if "whether hard links have attributes of their own is unknown" in p]
    assert len(said) == 1
    if how in ("node size", "larger than the volume"):              # refused before any of it is read
        assert ", node size " in said[0]


@pytest.mark.parametrize("holds", [{"streams": [apple.XattrStream("user.k", 4)]}, {"size": 5}, {"runs": [(4096, 5)]},
                                   {"kind": "dir"}, {"kind": "symlink"}])
@pytest.mark.parametrize("start", ["iNode", "dir_"])
def test_nor_is_one_that_holds_anything(holds, start):
    """The mark that it has attributes can be cleared, and a crafted catalog can give two records one ID."""
    fs = apple.HfsFS.__new__(apple.HfsFS)
    fs.problems, fs._links = [], apple.HfsLinks()
    fs._links.names, fs._links.kept = {9: (start, 5)}, {(start, 5): 7}
    kept, link = apple.Entry("/k", "k", "dir" if start == "dir_" else "file", 3, 7), apple.Entry("/x", "x", "file", 0, 9)
    for name, value in holds.items():
        setattr(link, name, value)
    fs._by_ref, fs._linked = {7: kept, 9: link}, [(link, 9)]
    fs._read_links()
    assert link.ref == 9 and all(getattr(link, n) == v for n, v in holds.items()) and "what is given here is its own" in link.note


def kept_id(data):
    """The catalog ID of the file that the private folder keeps for /one.txt."""
    at = -1
    while (at := data.find("iNode".encode("utf-16-be"), at + 1)) >= 0:
        length, = struct.unpack_from(">H", data, at - 2)
        rec = at + 2 * length
        if data[rec:rec + 2] == b"\0\2" and struct.unpack_from(">Q", data, rec + 88)[0] == 22:
            return struct.unpack_from(">I", data, rec + 8)[0]
    raise AssertionError


def test_a_link_with_another_date_says_so(opened):
    """macOS and Linux show an empty file there: what it names is still given."""
    def change(data):
        at = data.find(struct.pack(">H", 7) + "one.txt".encode("utf-16-be") + b"\0\2") + 16
        data[at + 12:at + 16] = struct.pack(">I", 3_000_000_000)

    disk, volume, idx = opened("hfs-links-linux.img.gz", change)
    row = idx.lookup("/one.txt")
    assert b"".join(files.stream(volume, disk, row)) == b"shared by three names\n"
    assert "not dated as macOS and Linux date one" in note(row)
    assert note(idx.lookup("/folder/two.txt")) is None


def record(kind, own, flags=0, finder=b"", number=0):
    return struct.pack(">HHII", kind, flags, 0, own).ljust(44, b"\0") + struct.pack(">I", number) + finder.ljust(200, b"\0")


def look(links, parent, name, rec):
    key = struct.pack(">IH", parent, len(name)) + name.encode("utf-16-be")
    links.look(key + rec, 0, len(key))


def test_only_the_private_folder_of_the_root_counts():
    links = apple.HfsLinks()
    private = "\0\0\0\0HFS+ Private Data"
    look(links, 30, private, record(1, 31))                 # a folder of that name elsewhere
    look(links, 31, "iNode5", record(2, 40))
    look(links, 2, private, record(1, 18))
    for name, own in (("iNode5", 41), ("iNode05", 42), ("iNode", 43), ("iNode\u0665", 44), ("other", 45),
                      ("iNode" + "9" * 200, 46), ("iNode5", 47)):
        look(links, 18, name, record(2, own))
    assert links.kept == {("iNode", 5): 41}
    look(links, 2, "alias", record(2, 50, 0, b"fdrpMACS", 5))       # an alias file of the user's, not a link
    look(links, 2, "link", record(2, 51, 0x20, b"fdrpMACS", 5))
    look(links, 2, "file", record(2, 52, 0, b"hlnkhfs+", 5))
    look(links, 2, "text", record(2, 53, 0, b"TEXTttxt", 5))
    assert links.names == {51: ("dir_", 5), 52: ("iNode", 5)}


def test_the_attributes_of_many_names_are_bounded(opened, monkeypatch):
    monkeypatch.setattr(apple, "MAX_LINK_STREAMS", 3)
    _, volume, idx = opened("hfs-links-linux.img.gz")
    listed = [json.loads(idx.lookup(p)["streams"] or "{}") for p in ("/one.txt", "/folder/two.txt", "/folder/three.txt")]
    assert [len(one) for one in listed].count(0) == 2
    assert any("attributes of files with several names" in p for p in volume.fs.problems)
