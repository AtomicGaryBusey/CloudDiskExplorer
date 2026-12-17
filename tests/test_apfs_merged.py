"""The Mac as it boots (cdexp/apple.py MergedMacFS): the system volume with the Data volume at its firmlinks and under
/System/Volumes/Data. Readers stand in for the two volumes; a macOS 27 system disk was checked in research log 36."""

import io
from types import SimpleNamespace

import pytest

from cdexp import apple, disk
from cdexp.apple import DATA_TAG, MOUNT_TAG, Entry, MergedMacFS


class Reader:
    """A stand-in for ApfsFS: entries, and each file's contents by inode number."""

    def __init__(self, label, entries, contents):
        self.label, self._entries, self.contents, self.problems = label, entries, contents, []
        self.root_entry = Entry("/", "", "dir", 0, 2)

    def entries(self):
        return self._entries

    def open(self, entry):
        return io.BytesIO(self.contents[entry.ref])

    def open_ref(self, ref):
        return io.BytesIO(self.contents[ref])

    def open_stream_ref(self, ref, name):
        return io.BytesIO(f"{name} of {ref}".encode())

    def open_stream(self, entry, name):
        return io.BytesIO(f"{name} of {entry.ref}".encode())


def _dir(path, ref, firmlink=None):
    e = Entry(path, path.rsplit("/", 1)[1], "dir", 0, ref)
    if firmlink is not None:
        e.firmlink = firmlink
    return e


def _file(path, ref):
    return Entry(path, path.rsplit("/", 1)[1], "file", 1, ref)


def _merged(system_entries, data_entries):
    fs = object.__new__(MergedMacFS)
    fs.system = Reader("Macintosh HD", system_entries, {10: b"system ls", 11: b"hidden"})
    fs.data = Reader("Data", data_entries, {20: b"alice's notes", 21: b"a cache", 22: b"loose"})
    fs.boot_snapshot, fs.label, fs.encrypted = 1, "Macintosh HD", False
    fs.problems, fs._entries, fs._by_ref, fs.firmlinks = [], None, {}, {}
    fs.root_entry = fs.system.root_entry
    return fs


SYSTEM = [_dir("/Users", 3, "Users"), _dir("/bin", 4), _file("/bin/ls", 10), _dir("/System", 5),
          _dir("/System/Library", 6), _dir("/System/Library/Caches", 7, "System/Library/Caches"),
          _dir("/System/Volumes", 8), _dir("/System/Volumes/Data", 9)]
DATA = [_dir("/Users", 3), _dir("/Users/alice", 30), _file("/Users/alice/notes.txt", 20),
        _dir("/System", 31), _dir("/System/Library", 32), _dir("/System/Library/Caches", 33),
        _file("/System/Library/Caches/c.db", 21), _file("/loose.txt", 22)]


def test_firmlinked_folders_show_the_data_volume():
    fs = _merged(SYSTEM, DATA)
    by_path = {e.path: e for e in fs.entries()}
    assert fs.firmlinks == {"/Users": "/Users", "/System/Library/Caches": "/System/Library/Caches"}
    assert fs.open(by_path["/bin/ls"]).read() == b"system ls"
    assert fs.open(by_path["/Users/alice/notes.txt"]).read() == b"alice's notes"
    assert fs.open(by_path["/System/Library/Caches/c.db"]).read() == b"a cache"
    assert by_path["/Users/alice/notes.txt"].ref == 20 | DATA_TAG
    # the whole Data volume, also under /System/Volumes/Data, each entry its own reference
    assert fs.open(by_path["/System/Volumes/Data/loose.txt"]).read() == b"loose"
    assert by_path["/System/Volumes/Data/Users/alice/notes.txt"].ref == 20 | MOUNT_TAG
    assert "/loose.txt" not in by_path   # not firmlinked: only under /System/Volumes/Data, as on a Mac
    refs = [e.ref for e in fs.entries()]
    assert len(refs) == len(set(refs))
    assert fs.entry(20 | DATA_TAG).path == "/Users/alice/notes.txt" and fs.entry(10).path == "/bin/ls"
    assert fs.origin(20 | DATA_TAG) == ("Data volume 'Data'", 20)
    assert fs.origin(10) == ("system volume 'Macintosh HD'", 10)
    assert fs.open_stream(by_path["/Users/alice/notes.txt"], "x").read() == b"x of 20"
    assert not fs.problems


def test_what_a_firmlink_hides_or_misses_is_said():
    system = SYSTEM + [_file("/Users/planted.txt", 11), _dir("/opt", 12, "opt")]
    fs = _merged(system, DATA)
    paths = {e.path for e in fs.entries()}
    assert "/Users/planted.txt" not in paths       # hidden, as macOS hides it ...
    assert any("/Users holds 1 entries on the system volume" in p for p in fs.problems)   # ... and said
    assert "/opt" in paths                         # a firmlink whose target is missing: the system folder stays
    assert any("firmlink /opt names /opt, which the Data volume does not have" in p for p in fs.problems)


class Unwalked(Reader):
    def entries(self):
        raise AssertionError("walked the volume")


def test_a_file_is_opened_by_its_reference_without_walking_either_volume():
    fs = _merged([], [])
    fs.system = Unwalked("Macintosh HD", [], fs.system.contents)
    fs.data = Unwalked("Data", [], fs.data.contents)
    assert fs.open_ref(10).read() == b"system ls"
    assert fs.open_ref(20 | DATA_TAG).read() == b"alice's notes"
    assert fs.open_ref(22 | MOUNT_TAG).read() == b"loose"
    # an extended attribute the same way, from the volume that holds it, by its own inode number
    assert fs.open_stream_ref(20 | DATA_TAG, "x").read() == b"x of 20"
    assert fs.open_stream_ref(10, "x").read() == b"x of 10"


def test_once_listed_a_reference_is_opened_as_the_listing_has_it():
    fs = _merged(SYSTEM, DATA)
    by_path = {e.path: e for e in fs.entries()}
    for e in by_path.values():
        if e.kind == "file":
            assert fs.open_ref(e.ref).read() == fs.open(e).read(), e.path
    with pytest.raises(apple.AppleError, match="no inode"):
        fs.open_ref(11)                     # hidden under a firmlink: not in the merged view


@pytest.mark.parametrize("ref", [20 | DATA_TAG | MOUNT_TAG, (1 << 60) | DATA_TAG, 1 << 60, 0])
def test_a_reference_no_volume_gives_is_looked_up_in_the_listing(ref):
    fs = _merged(SYSTEM, DATA)
    with pytest.raises(apple.AppleError, match="no inode"):
        fs.open_ref(ref)
    assert fs._entries is not None          # listed, as open() would, rather than guessed at
    with pytest.raises(apple.AppleError, match="no inode"):
        fs.open_stream_ref(ref, "x")        # looked up in the listing too


def test_merged_data_label():
    assert disk.merged_data_label("1:apfs0+apfs4") == "1:apfs4"
    assert disk.merged_data_label("1:apfs4") is None and disk.merged_data_label("0:apfs1@snap2") is None


def test_install_pairs_are_found_by_volume_group(monkeypatch):
    group = bytes(range(16))

    def vol(role, g=bytes(16)):
        return SimpleNamespace(object=SimpleNamespace(apfs_role=role, apfs_volume_group_id=g))

    other = bytes(range(1, 17))
    volumes = [vol(0x1, group), vol(0x10), vol(0x40, group), vol(0x1, other), vol(0x40), vol(0x40, other)]
    import dissect.apfs

    monkeypatch.setattr(dissect.apfs, "APFS", lambda fh: SimpleNamespace(volumes=volumes))
    assert apple.apfs_groups(io.BytesIO()) == [(0, 2), (3, 5)]


def test_the_merged_volume_is_listed_beside_the_volumes(monkeypatch):
    monkeypatch.setattr(apple, "is_apfs_container", lambda fh: True)
    monkeypatch.setattr(apple, "apfs_volumes", lambda fh: [(0, "Macintosh HD", None, False, None),
                                                          (1, "Data", None, False, None)])
    monkeypatch.setattr(apple, "apfs_groups", lambda fh: [(0, 1)])
    container = disk.Volume("1", 0, 4096, "type=apfs", disk.SubFile(io.BytesIO(bytes(4096)), 0, 4096))
    found = disk._apfs_volumes(container)
    assert [(v.label, v.tree) for v in found] == [("1:apfs0", "apfs:0"), ("1:apfs1", "apfs:1"),
                                                  ("1:apfs0+apfs1", "apfsmac:0:1")]
    assert found[2].description == "macOS as it boots: APFS volume 'Macintosh HD' with 'Data' at its firmlinks"


@pytest.mark.parametrize("label", ["1:apfs0+apfs4"])
def test_a_locked_data_volume_locks_the_merged_one(monkeypatch, label):
    """FileVault on the Data volume: the merged volume opens with the Data volume's saved password."""
    seen = {}

    class Merged:
        def __init__(self, fh, system, data, password=None):
            seen.update(system=system, data=data, password=password)

    monkeypatch.setattr(apple, "MergedMacFS", Merged)
    vol = disk.Volume(label, 0, 4096, "", io.BytesIO())
    vol.tree = "apfsmac:0:4"
    disk.apply_saved_password(vol, {"password": "pw"})
    assert seen == {"system": 0, "data": 4, "password": "pw"} and vol.fs_type == "apfs"


def test_an_attribute_name_that_is_not_utf8_does_not_end_a_listing():
    """The engineering review's D-507 (2026-12-15): dissect's XAttr.name decodes strictly, and the firmlink lookup by
    name sat outside the per-entry try, so a folder holding an attribute whose name is not UTF-8 ended the listing.
    _records gives every attribute a name with its odd bytes kept as surrogates, so a lookup by name just misses."""
    import struct
    import types

    from cdexp import apple

    def key(name):
        return struct.pack("<QH", 0, len(name) + 1) + name + b"\0"

    def value(data):
        return struct.pack("<HH", 2, len(data)) + data          # XATTR_DATA_EMBEDDED

    raw = [(None, key(b"bad\xff\xfename"), value(b"x")), (None, key(b"com.apple.fs.firmlink"), value(b"Users\0"))]
    fs = types.SimpleNamespace(volume=types.SimpleNamespace(_records=lambda oid, kind: iter(raw)))
    attrs = apple.ApfsFS._records(fs, types.SimpleNamespace(oid=5))
    assert [a.name for a in attrs] == ["bad\udcff\udcfename", "com.apple.fs.firmlink"]
    assert next(a for a in attrs if a.name == apple.FIRMLINK).open().read() == b"Users\0"
    # listed apart from a name that is that escape's text (the commit security review of bab394d6)
    assert apple._xattr_name("bad\udcff") != apple._xattr_name("bad\\uDCFF")
    assert apple._xattr_name("bad\udcff") == "bad\\uDCFF" and apple._xattr_name("a\\b") == "a\\x5cb"
