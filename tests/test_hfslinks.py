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
