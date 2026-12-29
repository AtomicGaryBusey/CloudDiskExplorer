"""HFS+ files whose extended attributes are lost. One damaged node of the attributes file makes libfshfs give every file with
an attribute 0 bytes, with no word: their sizes and data are in the catalog, which is whole."""

import io
import json
import lzma
import struct
import tarfile
from pathlib import Path

import pytest

import fixturecopy
from cdexp import apple, cli, files, index
from cdexp.disk import volumes

FIXTURES = Path(__file__).parent / "fixtures"
PLAIN = {"/dl.txt": b"downloaded\n", "/forked.txt": b"data fork\n", "/refused.txt": b"plain data\n", "/fake.txt": b""}


def _attributes(raw) -> tuple[int, int, int]:
    """(where the attributes file starts, its node size, its root node)"""
    block, = struct.unpack_from(">I", raw, 1024 + 0x28)
    at = apple._hfs_fork(raw[1024:1536], 0x160)[1][0][0] * block
    return at, struct.unpack_from(">H", raw, at + 32)[0], struct.unpack_from(">I", raw, at + 16)[0]


@pytest.fixture(scope="module")
def mac(tmp_path_factory):
    """The HFS+ volume macOS wrote, as bytes."""
    return _volume(tmp_path_factory.mktemp("mac"), "hfs.dmg")


def _volume(out, name: str) -> bytes:
    with lzma.open(FIXTURES / "mac-xattrs.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(out, filter="data")
    disk = cli.open_any(str(out / name))
    try:
        fh = next(v for v in volumes(disk) if v.fs_type == "hfs").fs.fh
        fh.seek(0)
        return fh.read()
    finally:
        disk.close()


def _entries(raw) -> tuple[apple.HfsFS, dict]:
    fs = apple.HfsFS(io.BytesIO(bytes(raw)))
    return fs, {e.path: e for e in fs.entries()}


def test_files_whose_attributes_are_lost_keep_their_size_and_data(tmp_path):
    path = fixturecopy.gunzip("hfs-finder.img.gz", tmp_path / "v.img")
    data = bytearray(path.read_bytes())
    at, node, root = _attributes(data)
    data[at + root * node:at + root * node + 512] = bytes(512)     # one sector
    path.write_bytes(data)
    disk = cli.open_any(str(path))
    volume = next(v for v in volumes(disk) if v.fs_type == "hfs")
    said = []
    idx = index.build_index(volume, disk, tmp_path / "index.db", log=lambda *a: said.append(str(a)))
    try:
        rows = idx.db.execute("SELECT * FROM entries WHERE kind = 'file'").fetchall()
        assert len(rows) > 60 and all(row["size"] for row in rows)
        row = idx.lookup("/old.txt")
        assert row["size"] == 7 and b"".join(files.stream(volume, disk, row)) == b"old.txt"
        assert json.loads(row["ntfs"])["recovery_note"] == apple.ATTRIBUTES_ONLY
        assert "unreadable extended attributes of /" in "".join(said)
    finally:
        idx.db.close()
        disk.close()


def test_what_macos_wrote_with_the_attributes_lost(mac):
    fs, entries = _entries(_root_lost(mac))
    for path, want in PLAIN.items():
        entry = entries[path]
        assert (entry.size, fs.open(entry).read(), entry.note) == (len(want), want, apple.ATTRIBUTES_ONLY), path
    link = entries["/link"]
    assert (link.kind, link.link, link.size) == ("symlink", "dl.txt", 6)
    # a resource fork is in the catalog too, and is listed once and read
    assert [(s.name, s.size) for s in entries["/forked.txt"].streams] == [(apple.RESOURCE_FORK, 5120)]
    assert fs.open_stream(entries["/forked.txt"], apple.RESOURCE_FORK).read() == bytes(range(256)) * 20
    for path in ("/small.z", "/large.z"):
        assert entries[path].note == apple.NO_DECMPFS
        with pytest.raises(apple.AppleError, match="its size and contents are not known"):
            fs.open(entries[path])


def test_a_compressed_file_without_its_attribute_is_not_an_empty_one(mac):
    """The attributes can be read, and the one that says how the file is compressed is not among them."""
    name = apple.DECMPFS.encode("utf-16-be")
    fs, entries = _entries(mac.replace(name, name[:-1] + b"X"))
    for path in ("/small.z", "/large.z"):
        assert entries[path].note == apple.NO_DECMPFS
        with pytest.raises(apple.AppleError, match="its size and contents are not known"):
            fs.open(entries[path])
    assert entries["/dl.txt"].note is None and entries["/fake.txt"].note is None


def _root_lost(mac) -> bytearray:
    raw = bytearray(mac)
    at, node, root = _attributes(raw)
    raw[at + root * node:at + (root + 1) * node] = bytes(node)
    return raw


def _marked(mac, name: str) -> bytearray:
    """The volume with a file marked as compressed."""
    raw = bytearray(mac)
    record = struct.pack(">H", len(name)) + name.encode("utf-16-be") + b"\0\2"     # its key's name, then the file record
    at = raw.find(record)
    assert at > 0
    while at > 0:                                               # (older nodes keep a copy)
        raw[at + len(record) - 2 + 41] |= apple.UF_COMPRESSED
        at = raw.find(record, at + 1)
    return raw


@pytest.mark.parametrize("answered", [True, False])
def test_a_symlink_whose_target_cannot_be_read_costs_no_other_file(mac, monkeypatch, answered):
    from cdexp import optical

    def failing(fh, runs, size):
        raise ValueError("damaged") if answered else TimeoutError("no answer")

    monkeypatch.setattr("cdexp.index.DIR_RETRY_WAITS", ())
    monkeypatch.setattr(optical, "RunStream", failing)
    fs, entries = _entries(_root_lost(mac))
    assert (entries["/link"].kind, entries["/link"].link, entries["/dl.txt"].size) == ("symlink", None, 11)
    assert any("/link: where it leads could not be read" in p for p in fs.problems)
    assert ("/" in fs.unreadable) is not answered       # a source that did not answer is asked again later


def test_an_attribute_past_the_most_that_are_listed_is_not_a_lost_one(mac, monkeypatch):
    """Thousands of attributes on a compressed file do not have its contents refused."""
    monkeypatch.setattr(apple, "MAX_XATTRS", 0)
    fs, entries = _entries(mac)
    said = "more than 0 extended attributes: the rest are not listed"
    small = entries["/small.z"]
    assert (small.size, small.note, len(fs.open(small).read())) == (60000, said, 60000)
    assert entries["/large.z"].streams == []        # libfshfs found the attribute, and the fork holds compressed data
    # a file that only has the mark: its data, and its resource fork, are not hidden by it
    fs, entries = _entries(_marked(mac, "forked.txt"))
    forked = entries["/forked.txt"]
    assert (forked.size, forked.note) == (10, said)
    assert [(s.name, s.size) for s in forked.streams] == [(apple.RESOURCE_FORK, 5120)]
    # with none among the rest either, libfshfs gives 0 bytes: that is no empty file
    name = apple.DECMPFS.encode("utf-16-be")
    fs, entries = _entries(mac.replace(name, name[:-1] + b"X"))
    assert entries["/small.z"].note == f"{said}; {apple.NO_DECMPFS}"
    with pytest.raises(apple.AppleError, match="its size and contents are not known"):
        fs.open(entries["/small.z"])


def test_what_a_try_without_an_answer_left_is_not_said_of_the_next(mac):
    fs = apple.HfsFS(io.BytesIO(mac))
    root = fs.volume.get_root_directory()
    at = next(i for i in range(root.number_of_sub_file_entries) if root.get_sub_file_entry(i).name == "dl.txt")
    ref = root.get_sub_file_entry(at).identifier
    fs._no_attributes[ref] = apple.NO_ATTRIBUTES
    entry, _, refused = fs._entry_at(root, at, "/")
    assert not refused and entry.size == 11 and not fs._no_attributes
    fs._no_attributes[ref], fs._forks[ref] = apple.NO_ATTRIBUTES, None     # of a whole walk that is made again
    fs._from_fork.add(ref)
    entry = next(e for e in fs.entries() if e.ref == ref)
    assert entry.note is None and fs.open(entry).read() == b"downloaded\n" and not fs._forks.get(ref)


def test_a_second_record_of_an_id_does_not_unsay_the_loss_of_the_first(mac):
    """Two records of a crafted catalog can have one ID (the commit security review of 61d14f64)."""
    fs = apple.HfsFS(io.BytesIO(mac))
    root = fs.volume.get_root_directory()
    at = next(i for i in range(root.number_of_sub_file_entries) if root.get_sub_file_entry(i).name == "dl.txt")
    entry, _, _ = fs._entry_at(root, at, "/")
    fs._by_ref[entry.ref], fs._no_attributes[entry.ref] = entry, apple.NO_DECMPFS
    assert fs._entry_at(root, at, "/")[2] and fs._no_attributes[entry.ref] == apple.NO_DECMPFS


def test_each_name_of_a_file_says_the_same_of_it(mac):
    """Its catalog record is read once for each name: the second did not say that the file is marked as compressed."""
    fs = apple.HfsFS(io.BytesIO(mac))
    entry = next(e for e in fs.entries() if e.path == "/dl.txt")
    fs._no_attributes[entry.ref], fs._forks[entry.ref] = apple.NO_DECMPFS, None
    fs._read_forks([entry, entry])
    assert fs._lost_said(entry.ref) == apple.FORK_READ


@pytest.mark.parametrize("found", ["all", "no fork", "no record", "no catalog"])
def test_a_resource_fork_listed_already_is_still_read_from_the_catalog(tmp_path, monkeypatch, found):
    """libfshfs reads one of more than eight extents wrongly: that it is listed does not choose who reads it (the commit security
    review of cca2cf64)."""
    fs, entries = _entries(_volume(tmp_path, "hfs-fragmented.dmg"))
    entry = entries["/plain.bin"]
    want = fs.open_stream(entry, apple.RESOURCE_FORK).read()
    assert len(want) == 204809 and entry.ref in fs._overflowing
    fs._forks[entry.ref] = None                 # as of a file whose attributes are lost
    del fs._resource_forks[entry.ref]
    real = apple.hfs_data_forks

    def forks(fh, ids):
        if found == "no catalog":
            raise apple.AppleError("damaged")
        return {} if found == "no record" else {i: (f[0], f[1] if found == "all" else None) for i, f in real(fh, ids).items()}

    monkeypatch.setattr(apple, "hfs_data_forks", forks)
    fs._read_forks([entry])
    assert [s.name for s in entry.streams].count(apple.RESOURCE_FORK) == 1
    if found == "all":
        assert fs._resource_forks[entry.ref][0] == 204809 and fs.open_stream(entry, apple.RESOURCE_FORK).read() == want
    else:
        with pytest.raises(apple.AppleError, match="resource fork not readable"):
            fs.open_stream(entry, apple.RESOURCE_FORK)


def test_with_nothing_lost_nothing_is_said(mac):
    fs, entries = _entries(mac)
    assert all(e.note is None for e in entries.values()) and not fs.problems
    assert entries["/small.z"].size == 60000 and entries["/link"].link == "dl.txt"


def test_a_file_marked_compressed_with_data_of_its_own_gives_that(mac):
    """The mark can be set on any file: one with data in its data fork is not refused for it."""
    fs, entries = _entries(_marked(mac, "dl.txt"))
    entry = entries["/dl.txt"]
    assert (entry.size, fs.open(entry).read(), entry.note) == (11, b"downloaded\n", apple.FORK_READ)
