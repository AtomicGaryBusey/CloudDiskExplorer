"""Security review regressions: file system walkers, the index, and file extraction.

Crafted inputs are built here from the repo's fixtures (or are small stand-ins for a parsed structure), so each
test is fast and needs no network."""

import gzip
import hashlib
import io
import itertools
import json
import random
import stat
import struct
import time
import tracemalloc
from pathlib import Path
from types import SimpleNamespace
from types import SimpleNamespace as NS

import dissect.extfs.extfs
import dissect.fat.fat
import pytest
from workcount import at_most

from cdexp import allocation, apple, diskcheck, extfix, fatfix, files, index, lzx, mftfast, names, ops, targets
from cdexp import udf, volcheck, wof, xfsfix
from cdexp.blob import LocalDisk
from cdexp.disk import get_volume
from cdexp.index import build_index
from cdexp.names import unescape_lone_surrogates
from cdexp.udf import UdfError, UdfFS, _tag
from test_mftfast import _attr, _named_attr, file_name, make_record
import portable

FIXTURES = Path(__file__).parent / "fixtures"
QUIET = lambda *_: None  # noqa: E731


# -- helpers -------------------------------------------------------------------------------------------------

def _floppy() -> bytearray:
    return bytearray(gzip.decompress((FIXTURES / "floppy-1440.img.gz").read_bytes()))


ROOT_DIR = (1 + 2 * 9) * 512   # floppy-1440: 1 reserved sector, 2 FATs of 9 sectors
FAT_BYTES = 9 * 512


def _set_fat12(img: bytearray, cluster: int, value: int) -> None:
    for fat in (512, 512 + FAT_BYTES):
        at = fat + cluster + cluster // 2
        word = struct.unpack_from("<H", img, at)[0]
        word = (word & 0x000F) | (value << 4) if cluster & 1 else (word & 0xF000) | value
        struct.pack_into("<H", img, at, word)


def _build(tmp_path, img: bytes, name: str = "img"):
    path = tmp_path / f"{name}.img"
    path.write_bytes(img)
    disk = LocalDisk(str(path))
    volume = get_volume(disk, "0")
    db = tmp_path / f"{name}.sqlite"
    messages = []
    index.build_index(volume, disk, db, log=messages.append)
    return volume, disk, index.open_index(db), messages


class Node:
    """A stand-in directory entry for index._walk (the shape of dissect.extfs/xfs inodes)."""

    def __init__(self, name, inum, mode, kids=()):
        self.name, self.inum, self.filetype, self._kids, self.size = name, inum, mode, list(kids), 0

    def iterdir(self):
        return iter(self._kids)


def _walk(tmp_path, root):
    idx = index.Index(tmp_path / "walk.sqlite")
    idx._reset()
    messages = []
    info = index._walk(root, idx, messages.append, index._generic_kind)
    idx._finish(info)
    return idx, info, messages


# -- filesystems-01: one bad APFS/HFS+ record must not make the volume unreadable -----------------------------

class _ApfsDir:
    def __init__(self, records):
        self.records = records

    def iterdir(self):
        return iter(self.records)


def test_apfs_directory_record_without_an_inode_is_skipped_not_fatal():
    good = SimpleNamespace(name="good.txt", file_id=20, value=SimpleNamespace(date_added=7))
    dangling = SimpleNamespace(name="bad.txt", file_id=125269879, value=SimpleNamespace(date_added=8))
    times = SimpleNamespace(create_time=1, mod_time=2, change_time=3, access_time=4, owner=501, group=20)   # the inode's own integers
    inodes = {20: SimpleNamespace(mode=stat.S_IFREG | 0o644, size=5, inode=times)}

    def inode(ref):
        if ref not in inodes:
            raise KeyError(f"INode {ref} not found in volume")
        return inodes[ref]

    fs = object.__new__(apple.ApfsFS)
    fs.root_entry, fs._xattrs = apple.Entry("/", "", "dir", 0, 2), lambda *_: []   # attributes: test_dmg.py
    fs._records, fs._size = lambda node: [], lambda node, records: getattr(node, "size", 0)
    fs.volume = SimpleNamespace(get=lambda path: _ApfsDir([dangling, good]), inode=inode)
    fs._entries, fs._by_ref, fs.problems = None, {}, []
    assert [e.path for e in fs.entries()] == ["/good.txt"]
    assert fs.entry(20).name == "good.txt"
    assert (fs.entry(20).btime, fs.entry(20).mtime, fs.entry(20).ctime, fs.entry(20).atime, fs.entry(20).added) == \
        (1, 2, 3, 4, 7)
    assert len(fs.problems) == 1 and "125269879" in fs.problems[0]


def test_hfs_unreadable_catalog_record_is_skipped_not_fatal():
    class Dir:
        number_of_sub_file_entries = 2
        identifier = 2

        def get_sub_file_entry(self, i):
            if i == 0:
                raise OSError("libfshfs: unable to read catalog record")
            return SimpleNamespace(name="ok.txt", file_mode=stat.S_IFREG | 0o644, size=3, identifier=30,
                                   owner_identifier=501, group_identifier=20, creation_time=None, modification_time=None, entry_modification_time=None,
                                   access_time=None, number_of_extents=0, get_link_identifier=lambda: None)

    fs = object.__new__(apple.HfsFS)
    fs.root_entry, fs._xattrs = apple.Entry("/", "", "dir", 0, 2), lambda *_, **__: []   # attributes: test_dmg.py
    fs._forks, fs._resource_forks, fs.compressed, fs._overflowing = {}, {}, set(), set()
    fs._finder, fs._flags, fs._slots, fs._links, fs._linked = {}, {}, {}, apple.HfsLinks(), []
    fs._no_attributes, fs._from_fork, fs._cut = {}, set(), set()
    fs.volume = SimpleNamespace(get_root_directory=lambda: Dir())
    fs._entries, fs._by_ref, fs.problems = None, {}, []
    assert [e.path for e in fs.entries()] == ["/ok.txt"]
    assert len(fs.problems) == 1


# -- filesystems-04, -06, -07: '/' inside a name must not place an entry in another directory ----------------

def test_escape_component():
    assert names.escape_component("plain.txt") == "plain.txt"
    assert names.escape_component("etc/shadow") == "etc\\x2fshadow"
    assert names.escape_component("a\x00b") == "a\\x00b"


def test_walked_name_with_slash_does_not_impersonate_a_real_path(tmp_path):
    shadow = Node("shadow", 50, stat.S_IFREG)
    decoy = Node("etc/shadow", 12, stat.S_IFREG)          # lower inode than the real file
    root = Node("", 2, stat.S_IFDIR, [Node("etc", 20, stat.S_IFDIR, [shadow]), decoy])
    idx, info, messages = _walk(tmp_path, root)
    assert [r["ref"] for r in idx.lookup_all("/etc/shadow")] == [50]
    assert [r["name"] for r in idx.children("/etc")] == ["shadow"]
    escaped = idx.lookup_all("/etc\\x2fshadow")
    assert [(r["ref"], r["parent_path"]) for r in escaped] == [(12, "/")]
    assert info["escaped_names"] == 1 and any("'/' or NUL" in m for m in messages)


def test_fat_long_name_with_slash_stays_in_its_directory(tmp_path):
    img = _floppy()
    lfn = ROOT_DIR + 15 * 32                               # first long-name entry of "A long file name.txt"
    at = img.index("g f".encode("utf-16-le"), lfn, lfn + 32)
    img[at + 2:at + 4] = "/".encode("utf-16-le")           # the name becomes "A long/file name.txt"
    volume, disk, idx, _ = _build(tmp_path, bytes(img))
    assert idx.lookup_all("/A long/file name.txt") == []
    assert idx.children("/A long") == []
    row = idx.lookup("/A long\\x2ffile name.txt")
    assert row is not None and row["parent_path"] == "/"
    assert b"".join(files.stream(volume, disk, row)) == b"long name\r\n"


def test_udf_name_with_slash_is_not_listed_in_another_directory(tmp_path):
    img = bytearray(gzip.decompress((FIXTURES / "optical-udf.img.gz").read_bytes()))
    pos = img.find(b"\x08hello.txt")
    assert pos > 0 and img.find(b"\x08hello.txt", pos + 1) == -1
    img[pos:pos + 10] = b"\x08sub/x.txt"                   # same length: the FID layout is unchanged
    volume, disk, idx, _ = _build(tmp_path, bytes(img))
    assert "sub/x.txt" not in [r["name"] for r in idx.children("/sub")]
    assert idx.lookup_all("/sub/x.txt") == []
    row = idx.lookup("/sub\\x2fx.txt")
    assert row is not None and row["parent_path"] == "/"


def test_index_schema_version_changed_so_old_indexes_are_rebuilt():
    assert index.SCHEMA_VERSION != "8"


# -- filesystems-05: prefetch planners must not explode on crafted counts ------------------------------------

class _Disk:
    def __init__(self, data: bytes):
        self.data, self.pos, self.reads = data, 0, 0

    def seek(self, offset):
        self.pos = offset

    def read(self, n):
        self.reads += 1
        return self.data[self.pos:self.pos + n]

    def prefetch_ranges(self, ranges, progress=None):
        pass


def test_xfs_planner_reads_each_inobt_block_once():
    bs, sect, header, fanout = 4096, 512, 56, 40
    img = bytearray(64 * bs)
    struct.pack_into(">4s", img, 2 * sect, b"XAGI")
    struct.pack_into(">II", img, 2 * sect + 20, 1, 4)      # root block 1, 4 levels
    maxrecs = (bs - header) // 8
    for level, block in ((3, 1), (2, 2), (1, 3)):
        at = block * bs
        struct.pack_into(">4sHH", img, at, b"IAB3", level, fanout)
        struct.pack_into(f">{fanout}I", img, at + header + maxrecs * 4, *([block + 1] * fanout))
    struct.pack_into(">4sHH", img, 4 * bs, b"IAB3", 0, 0)  # an empty leaf
    sb = SimpleNamespace(sb_blocksize=bs, sb_sectsize=sect, sb_agblocks=64, sb_versionnum=5, sb_features_incompat=0,
                         sb_inopblog=4, sb_agblklog=6, sb_agcount=1, sb_inodesize=512)
    fs = SimpleNamespace(sb=sb, get_inode=lambda n: None)
    disk = _Disk(bytes(img))
    index._xfs_prefetch(SimpleNamespace(offset=0, fetch_at=0, fh=disk, size=len(img)), disk, fs, QUIET)
    assert disk.reads < 20   # before: 1 + 40 + 40 * 40 + 40 ** 3 block reads


def test_ext_planner_refuses_an_impossible_inodes_per_group():
    sb = SimpleNamespace(s_inodes_per_group=0x7FFFFFFF, s_inode_size=256, s_inodes_count=0xFFFFFFFF)
    fs = SimpleNamespace(block_size=1024, sb=sb, groups_count=4,
                         _read_group_desc=lambda g: SimpleNamespace(bg_inode_table_lo=10 + g))
    with pytest.raises(ValueError, match="inodes per group"):
        index._ext_prefetch(SimpleNamespace(offset=0, size=4 << 20), _Disk(b""), fs, QUIET)


# -- filesystems-08 and -12: FAT entries are opened from their own directory entry ---------------------------

def test_fat_entries_sharing_a_name_each_export_their_own_data(tmp_path):
    img = _floppy()
    entry = ROOT_DIR + 13 * 32                              # a deleted 8.3 entry: make it a second README.TXT
    img[entry:entry + 11] = b"README  TXT"
    img[entry + 11] = 0x20
    struct.pack_into("<H", img, entry + 26, 27)
    struct.pack_into("<I", img, entry + 28, 200)   # one cluster: read from the entry, the FAT is not needed
    from dissect.fat.fat import FATFS

    fat = FATFS(io.BytesIO(bytes(img)))
    at = fat.first_data_sector * fat.sector_size + 25 * fat.cluster_size
    hidden = bytes(img[at:at + 200])
    volume, disk, idx, _ = _build(tmp_path, bytes(img))
    rows = idx.lookup_all("/README.TXT")
    assert len(rows) == 2 and len({r["ref"] for r in rows}) == 2 and None not in {r["ref"] for r in rows}
    contents = {r["size"]: b"".join(files.stream(volume, disk, r)) for r in rows}
    assert contents == {21: b"hello from a floppy\r\n", 200: hidden}
    assert idx.lookup_ref(rows[1]["ref"])["size"] == rows[1]["size"]


def test_fat_file_whose_chain_loops_is_refused_not_endless(tmp_path):
    img = _floppy()
    volume, disk, idx, _ = _build(tmp_path, bytes(img), "plain")
    entry = idx.lookup("/DOCS/NOTES.TXT")
    from dissect.fat.fat import FATFS

    first = FATFS(io.BytesIO(bytes(img))).get("DOCS/NOTES.TXT").cluster
    _set_fat12(img, first, first)                       # the file's chain points back at its first cluster
    looped = tmp_path / "looped.img"
    looped.write_bytes(bytes(img))
    looped_disk = LocalDisk(str(looped))
    with pytest.raises(files.ContentsUnavailable, match="loops"):
        b"".join(files.stream(get_volume(looped_disk, "0"), looped_disk, entry))


# -- filesystems-10: deep directory chains --------------------------------------------------------------------

def test_deep_ntfs_chain_paths_are_bounded(tmp_path, monkeypatch):
    from cdexp import mftfast, mftmirror

    depth = 400

    def parse(stream, record_size, corrupt=None):
        records = {}
        root = mftfast.Record(5)
        root.sequence, root.in_use, root.is_dir = 5, True, True
        records[5] = root
        for i in range(depth):
            r = mftfast.Record(100 + i)
            r.sequence, r.in_use, r.is_dir = 1, True, True
            parent = 5 if i == 0 else 99 + i
            r.names = [mftfast.FileName(parent=parent, parent_seq=5 if i == 0 else 1, name="abcdefgh", namespace=1,
                                        btime=None, mtime=None, ctime=None, atime=None)]
            records[r.segment if hasattr(r, "segment") else 100 + i] = r
        return records

    monkeypatch.setattr(mftfast, "parse_mft", parse)
    monkeypatch.setattr(mftmirror, "compare", lambda fh: [])
    monkeypatch.setattr(mftmirror, "describe", lambda m: "")
    monkeypatch.setattr(index, "_resolve_nonresident_eas", lambda *a: None)
    monkeypatch.setattr(index, "MAX_PATH", 400)
    fs = SimpleNamespace(mft=SimpleNamespace(get=lambda n: SimpleNamespace(open=lambda: None)), _record_size=1024)
    idx = index.Index(tmp_path / "deep.sqlite")
    messages = []
    info = index._build_ntfs(SimpleNamespace(fs=fs, is_contiguous=False, fh=None), None, idx, messages.append)
    longest = idx.db.execute("SELECT max(length(path)) FROM entries").fetchone()[0]
    assert longest <= 400
    assert info["too_deep"] > 0 and any("nested so deep" in m for m in messages)
    count = idx.db.execute("SELECT count(*) FROM entries WHERE path != '/' AND path != ?", (index.ORPHAN_DIR,)).fetchone()[0]
    assert count == depth   # every directory is still listed


def test_deep_walk_paths_are_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(index, "MAX_PATH", 300)
    node = Node("leaf", 10_000, stat.S_IFREG)
    for i in range(200):
        node = Node("abcdefgh", 1000 + i, stat.S_IFDIR, [node])
    idx, info, _ = _walk(tmp_path, Node("", 2, stat.S_IFDIR, [node]))
    assert idx.db.execute("SELECT max(length(path)) FROM entries").fetchone()[0] <= 300
    assert info["too_deep"] > 0 and idx.lookup(index.ORPHAN_DIR) is not None


# -- filesystems-11: a short read is an error, never a complete copy -----------------------------------------

def test_image_cut_inside_a_file_is_not_exported_as_complete(tmp_path):
    img = bytes(_floppy())
    volume, disk, idx, _ = _build(tmp_path, img, "full")
    entry = idx.lookup("/DOCS/NOTES.TXT")
    assert len(b"".join(files.stream(volume, disk, entry))) == entry["size"]
    # The same index on a copy of the image cut 32 KiB before the end of NOTES.TXT's last cluster.
    from dissect.fat.fat import FATFS

    fat = FATFS(io.BytesIO(img))
    runs = fat.get("DOCS/NOTES.TXT").dataruns()
    end = fat.first_data_sector * fat.sector_size + max((start + count) * fat.cluster_size for start, count in runs)
    cut = tmp_path / "cut.img"
    cut.write_bytes(img[:end - 32768])
    cut_disk = LocalDisk(str(cut))
    cut_volume = get_volume(cut_disk, "0")
    with pytest.raises(files.ShortRead, match="short read"):
        b"".join(files.stream(cut_volume, cut_disk, entry))
    with pytest.raises(files.ContentsUnavailable):
        files.extract(cut_volume, cut_disk, entry, io.BytesIO())


# -- filesystems-13: a file must not block the export of a directory of the same name ------------------------

def test_file_and_directory_with_one_name_both_export(tmp_path):
    out, taken = tmp_path / "out", set()
    first = files.safe_destination(out, {"path": "/home/user", "deleted": 0, "ref": 5}, taken)
    first.parent.mkdir(parents=True, exist_ok=True)
    first.write_bytes(b"decoy")
    second = files.safe_destination(out, {"path": "/home/user/.bash_history", "deleted": 0, "ref": 6}, taken)
    second.parent.mkdir(parents=True, exist_ok=True)
    second.write_bytes(b"history")
    assert second.parent.name == "user (dir)" and first.read_bytes() == b"decoy"
    third = files.safe_destination(out, {"path": "/home/user/.ssh/authorized_keys", "deleted": 0, "ref": 7}, taken)
    assert third.parent.parent == second.parent


# -- filesystems-14: attributes whose size comes from the evidence are streamed ------------------------------

def test_directory_data_and_ea_are_streamed_not_joined(monkeypatch):
    chunk = bytes(range(256)) * 4096   # 1 MiB

    def fake_stream(volume, disk, entry, size=None, ads="", attr_type=None, raw=False):
        for _ in range(32):
            yield chunk

    monkeypatch.setattr(files, "stream", fake_stream)
    entry = {"path": "/d", "size": 0, "attributes": 0, "reparse_tag": None, "ref": 40}

    class Sink:
        def write(self, data):
            pass

    for target in (files.DIR_DATA_TARGET, files.EA_TARGET):
        tracemalloc.start()
        result = files.extract(None, None, entry, Sink(), ads=target)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        assert result["size"] == 32 << 20 and peak < 8 << 20
        assert result["sha256"] == hashlib.sha256(chunk * 32).hexdigest()
    assert "more than NTFS allows" in result["notes"]


def test_efs_metadata_of_a_huge_attribute_is_refused_without_reading(monkeypatch):
    class Huge(io.RawIOBase):
        size = 1 << 40

        def read(self, n=-1):
            raise AssertionError("read a 1 TiB $EFS attribute")

    monkeypatch.setattr(files, "open_entry", lambda *a, **k: (Huge(), [], 4096))
    with pytest.raises(files.ContentsUnavailable, match="\\$EFS"):
        files.efs_metadata(SimpleNamespace(fs_type="ntfs"), {"ref": 40})


# -- filesystems-15 and -18: NTFS streams are opened by their exact name ----------------------------------------

def _data_attr(name, data):
    header = SimpleNamespace(name=name, resident=True, lowest_vcn=0, open=lambda: io.BytesIO(data))
    return SimpleNamespace(header=header, name=name)


def test_streams_differing_only_in_case_open_their_own_data():
    record = SimpleNamespace(attributes={0x80: [_data_attr("", b"main"), _data_attr("A.", b"upper data"),
                                                _data_attr("a.", b"lower data!!")]}, segment=81)
    assert files._exact_stream(record, "A.").open().read() == b"upper data"
    assert files._exact_stream(record, "a.").open().read() == b"lower data!!"
    assert files._exact_stream(record, "") is None          # unambiguous: dissect's own lookup is used


def test_two_unnamed_data_attributes_are_ambiguous():
    record = SimpleNamespace(attributes={0x80: [_data_attr("", b"one"), _data_attr("", b"two")]}, segment=81)
    with pytest.raises(files.ContentsUnavailable, match="ambiguous"):
        files._exact_stream(record, "")


def test_stream_name_with_lone_surrogate_is_opened_by_its_raw_name():
    raw = "payload\ud800"

    class Record:
        attributes = {0x80: [_data_attr("", b"main"), _data_attr(raw, b"hidden")]}
        segment = 70

        def has_stream(self, name, attr_type=None):
            return name in ("", raw)

        def dataruns(self, name=""):
            raise TypeError("resident")

        def open(self, name="", attr_type=None):
            return {"": io.BytesIO(b"main"), raw: io.BytesIO(b"hidden")}[name]

    volume = SimpleNamespace(fs_type="ntfs", fs=SimpleNamespace(mft=SimpleNamespace(get=lambda ref: Record()),
                                                                 cluster_size=4096))
    entry = {"ref": 70, "size": 4, "reparse_tag": None}
    fh, _, _ = files.open_entry(volume, entry, names.escape_lone_surrogates(raw))
    assert fh.read() == b"hidden"


# -- filesystems-25: collect skips (and names) files over a size limit ----------------------------------------

def test_collect_skips_files_over_the_size_limit(capsys):
    small = {"path": "/tmp/a", "size": 10, "streams": None}
    huge = {"path": "/tmp/sparse", "size": 16 << 40, "streams": None}
    kept, skipped = targets.split_oversized([(small, ""), (huge, "")], targets.MAX_FILE_SIZE)
    assert kept == [(small, "")] and skipped == [(huge, "")]
    assert targets.split_oversized([(huge, "")], 0) == ([(huge, "")], [])


def test_select_collect_applies_the_limit(monkeypatch, capsys):
    small = {"id": 1, "path": "/tmp/a", "size": 10, "streams": None, "kind": "file"}
    huge = {"id": 2, "path": "/tmp/sparse", "size": 16 << 40, "streams": None, "kind": "file"}
    monkeypatch.setattr(targets, "select", lambda *a, **k: iter([(small, ""), (huge, "")]))
    session = SimpleNamespace(volume=SimpleNamespace(fs_type="ext"), case_insensitive=False, index=None)
    opts = SimpleNamespace(target=None, deleted=False, no_streams=True, max_size=1 << 30)
    _, selected, total, warning = ops.select_collect(session, opts)
    assert selected == [(small, "")] and total == 10
    assert "/tmp/sparse" in warning and "1 file(s) larger than" in warning


def test_detached_luks_header_read_is_bounded(monkeypatch):
    from cdexp import disk as diskmod

    asked = []

    class Huge:
        def read(self, n=-1):
            asked.append(n)
            if n is None or n < 0:
                raise AssertionError("read a whole attacker-sized file")
            return b"LUKS\xba\xbe" + bytes(n - 6)

    fs = SimpleNamespace(get=lambda path: SimpleNamespace(open=lambda: Huge()))
    monkeypatch.setattr(diskmod, "detect_filesystem", lambda fh: ("ext", fs))
    monkeypatch.setattr(diskmod, "MAX_DETACHED_HEADER", 1 << 20)
    with pytest.raises(diskmod.UnlockError, match="larger than .* not a LUKS header"):
        diskmod.read_detached_header([SimpleNamespace(label="1", fh=None)], "1:/luks/osluksheader")
    assert asked == [diskmod.MAX_DETACHED_HEADER + 1]


# == UDF directory aliasing and declared sizes, WOF chunk bounds, LZX Huffman codes (filesystems-02, -03, -19, -20)

B = 2048


def _image(name: str) -> bytearray:
    with gzip.open(FIXTURES / name) as src:
        return bytearray(src.read())


def _tagged(buf: bytearray, ident: int, location: int) -> bytearray:
    struct.pack_into("<HH", buf, 0, ident, 2)
    struct.pack_into("<I", buf, 12, location)
    buf[4] = (sum(buf[:4]) + sum(buf[5:16])) & 0xFF
    return buf


def _planted_root(fids: int, info_len: int | None = None, aliased_maps: bool = True) -> bytes:
    """optical-udf.img with a new root directory (File Entry at partition block 3000, data at 3001).

    With aliased_maps, the logical volume declares 256 type-1 maps that all name partition 0, and every
    FID is a directory pointing back at the root's own File Entry through map 1..255."""
    img = _image("optical-udf.img.gz")
    fs = UdfFS(io.BytesIO(bytes(img)))
    partition = fs.partition_starts[fs.maps[0][1]]
    lvd = next(s for s in range(16, 300) if _tag(bytes(img[s * B:s * B + 16])) == 6) * B
    if aliased_maps:
        struct.pack_into("<I", img, lvd + 268, 256)
        for k in range(256):
            img[lvd + 440 + 6 * k:lvd + 446 + 6 * k] = bytes([1, 6]) + struct.pack("<HH", 1, fs.maps[0][1])
    _, fsd_lbn, _ = struct.unpack_from("<IIH", img, lvd + 248)
    fe_lbn, data_lbn = 3000, 3001
    data = bytearray()
    for k in range(fids):
        name = bytes([8]) + b"D%03d" % k
        fid = bytearray(38) + name
        fid[18], fid[19] = 2, len(name)
        struct.pack_into("<IIH", fid, 20, B, fe_lbn, (k % 255) + 1 if aliased_maps else 0)
        _tagged(fid, 257, 0)
        data += fid + bytes((-len(fid)) % 4)
    img[(partition + data_lbn) * B:(partition + data_lbn) * B + len(data)] = data
    fe = bytearray(B)
    fe[27] = 4
    struct.pack_into("<H", fe, 34, 0)  # short allocation descriptors
    struct.pack_into("<Q", fe, 56, len(data) if info_len is None else info_len)
    struct.pack_into("<II", fe, 168, 0, 8)
    struct.pack_into("<II", fe, 176, len(data), data_lbn)
    _tagged(fe, 261, fe_lbn)
    img[(partition + fe_lbn) * B:(partition + fe_lbn + 1) * B] = fe
    struct.pack_into("<IIH", img, (partition + fsd_lbn) * B + 400, B, fe_lbn, 0)
    return bytes(img)


def test_udf_directory_aliased_through_partition_maps_is_walked_once():
    """filesystems-02: the loop guard keys on the File Entry's byte offset, not on (block, partition map)."""
    entries = UdfFS(io.BytesIO(_planted_root(20))).entries()
    assert len(entries) == 20
    assert max(e.path.count("/") for e in entries) == 1


def test_udf_directory_with_huge_declared_length_reads_only_recorded_data():
    """filesystems-03: one recorded block and a 256 MiB declared length must not allocate the zeros."""
    image = _planted_root(5, info_len=256 << 20, aliased_maps=False)
    tracemalloc.start()
    try:
        entries = UdfFS(io.BytesIO(image)).entries()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert [e.name for e in entries] == [f"D{k:03d}" for k in range(5)]
    assert peak < 48 << 20


def test_udf_directory_above_the_cap_is_refused(monkeypatch):
    monkeypatch.setattr(udf, "MAX_DIRECTORY", 64)
    with pytest.raises(UdfError, match="larger than 64 bytes"):
        UdfFS(io.BytesIO(_planted_root(5, aliased_maps=False))).entries()


def test_udf_vat_with_huge_declared_length_is_refused():
    """filesystems-03: a VAT File Entry with one recorded block and info_len 256 MiB."""
    img = _image("optical-vat.img.gz")
    fs = UdfFS(io.BytesIO(bytes(img)))
    assert fs.entries() is not None and len(fs._vat) > 0  # the fixture itself still reads
    o = fs.vat_sector * fs.block
    efe = struct.unpack_from("<H", img, o)[0] == 266
    ea_len = struct.unpack_from("<I", img, o + (208 if efe else 168))[0]
    start = (216 if efe else 176) + ea_len
    struct.pack_into("<H", img, o + 34, struct.unpack_from("<H", img, o + 34)[0] & ~7)
    struct.pack_into("<I", img, o + (212 if efe else 172), 8)
    struct.pack_into("<II", img, o + start, fs.block, 0)
    struct.pack_into("<Q", img, o + 56, 256 << 20)
    tracemalloc.start()
    try:
        with pytest.raises(UdfError, match="virtual allocation table of 268435456 bytes"):
            UdfFS(io.BytesIO(bytes(img)))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 64 << 20


class _SparseStream(io.RawIOBase):
    """Stands in for a sparse non-resident WofCompressedData stream with a 1 TiB declared size."""

    def __init__(self, size=1 << 40):
        self.size, self.pos, self.largest = size, 0, 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def seek(self, offset, whence=0):
        self.pos = {0: 0, 1: self.pos, 2: self.size}[whence] + offset
        return self.pos

    def tell(self):
        return self.pos

    def read(self, n=-1):
        self.largest = max(self.largest, n)
        if n > 64 << 20:
            raise AssertionError(f"read({n}) would allocate it")
        n = max(0, min(n, self.size - self.pos))
        self.pos += n
        return bytes(n)


def test_wof_chunk_larger_than_chunk_size_is_refused_before_reading():
    """filesystems-19: one chunk spanning the whole 1 TiB stream."""
    stream = _SparseStream()
    wof_stream = wof.WofStream(stream, 4096, "xpress", 4096)
    with pytest.raises(wof.WofError, match="larger than the 4096-byte chunk size"):
        wof_stream.read(10)
    assert stream.largest <= 4096


def test_wof_chunk_table_is_not_read_whole_for_a_huge_declared_size():
    """filesystems-19: a 1 TiB declared size means a 1 GiB chunk table; it is read a window at a time."""
    stream = _SparseStream()
    wof_stream = wof.WofStream(stream, 1 << 40, "xpress", 4096)
    with pytest.raises(wof.WofError):
        wof_stream.read(10)  # zero offsets: an empty first chunk, which can't decompress to 4096 bytes
    assert stream.largest <= wof.WofStream.TABLE_WINDOW * 8


def test_wof_stream_shorter_than_its_table_is_refused_without_reading():
    stream = _SparseStream(size=100)
    with pytest.raises(wof.WofError, match="shorter than its chunk table"):
        wof.WofStream(stream, 1 << 40, "xpress", 4096)
    assert stream.largest == 0


def test_lzx_rejects_over_subscribed_huffman_code():
    """filesystems-20: three symbols of length 1."""
    with pytest.raises(lzx.LzxError, match="over-subscribed"):
        lzx._Code([1, 1, 1])
    with pytest.raises(lzx.LzxError, match="over-subscribed"):
        lzx._Code([2, 2, 2, 2, 2])
    code = lzx._Code([1, 2, 2])  # complete codes still build
    assert code.table == {(1, 0): 0, (2, 2): 1, (2, 3): 2}


# == check-volume and check-disk: survey robustness and bounded reads (filesystems-21 to -24) ======================

MiB = 1 << 20
REC = 1024


class Sparse(io.RawIOBase):
    """A seekable stream of `size` bytes produced by filler(start, n), recording the largest read."""

    def __init__(self, size, filler=lambda start, n: bytes(n)):
        self.size, self.pos, self.filler, self.largest, self.allocated = size, 0, filler, 0, None

    def seek(self, offset, whence=0):
        self.pos = offset if whence == 0 else self.size + offset
        return self.pos

    def read(self, n=-1):
        n = self.size - self.pos if n is None or n < 0 else n
        n = max(0, min(n, self.size - self.pos))
        self.largest = max(self.largest, n)
        start, self.pos = self.pos, self.pos + n
        return self.filler(start, n)


def _boot(total_sectors):
    boot = bytearray(512)
    boot[3:11] = b"NTFS    "
    struct.pack_into("<H", boot, 0x0B, 512)
    struct.pack_into("<Q", boot, 0x28, total_sectors)
    return bytes(boot)


def _record(si_value_offset=0x18, run=None):
    """An in-use MFT record: a resident $STANDARD_INFORMATION, then (optionally) a non-resident $DATA with one
    run (lcn, count)."""
    r = bytearray(REC)
    r[:4] = b"FILE"
    struct.pack_into("<HH", r, 4, 0x30, 3)
    struct.pack_into("<H", r, 0x30, 1)
    r[510:512] = r[1022:1024] = b"\x01\x00"
    struct.pack_into("<HHI", r, 0x14, 0x38, 1, REC)
    struct.pack_into("<IIBB", r, 0x38, 0x10, 0x60, 0, 0)
    struct.pack_into("<IH", r, 0x38 + 0x10, 0x48, si_value_offset)
    end = 0x98
    if run:
        lcn, count = run
        struct.pack_into("<IIBB", r, end, 0x80, 0x48, 1, 0)
        struct.pack_into("<H", r, end + 0x20, 0x40)
        r[end + 0x40:end + 0x48] = bytes([0x34]) + count.to_bytes(4, "little") + lcn.to_bytes(3, "little")
        end += 0x48
    struct.pack_into("<I", r, end, 0xFFFFFFFF)
    return bytes(r)


def _ntfs(mft=b"", total_sectors=1 << 21, size=None, bitmap=b""):
    files = {0: mft, "$Bitmap": bitmap}
    fs = NS(cluster_size=4096, _record_size=REC, mft=NS(get=lambda n: NS(open=lambda: io.BytesIO(files[n]))))
    return NS(fs=fs, fh=io.BytesIO(_boot(total_sectors)), size=size)


# -- filesystems-21: allocation survey ---------------------------------------------------------------------

def test_a_record_with_a_value_offset_outside_it_does_not_abort_the_survey():
    s = allocation.survey(_ntfs(_record(0xFF00, run=(10, 5)) + _record(run=(20, 2))))
    assert s.records == 2
    owned = [c for c in range(64) if s.owned[c >> 3] >> (c & 7) & 1]
    assert owned == [10, 11, 12, 13, 14, 20, 21]  # the first record's runs still count


def test_an_undecodable_record_is_counted_not_fatal():
    raw = bytearray(_record(run=(10, 5)))
    struct.pack_into("<H", raw, 0x98 + 0x20, 0xFFF0)  # mapping pairs far outside the record
    s = allocation.survey(_ntfs(bytes(raw)))
    assert s.records == 1


def test_the_boot_sectors_cluster_count_is_clamped_to_the_volume():
    s = allocation.survey(_ntfs(total_sectors=1 << 40, size=MiB))
    assert s.clusters == MiB // 4096 and len(s.owned) == 32


def test_runs_claiming_the_whole_volume_are_marked_quickly():
    clusters = 1 << 24
    mft = _record(run=(1, clusters)) * 16
    with at_most(20_000, allocation):   # a count, not a time: marked bit by bit, 16 runs are 268 million steps
        s = allocation.survey(_ntfs(mft, total_sectors=clusters * 8, size=clusters * 4096))
    assert s.owned[0] == 0xFE and s.owned[-1] == 0xFF and s.owned.count(0xFF) == len(s.owned) - 1


def test_mark_matches_bit_by_bit_marking():
    rng = random.Random(7)
    for _ in range(300):
        bits, expected = bytearray(16), bytearray(16)
        a = rng.randrange(0, 140)
        b = rng.randrange(a, 140)
        allocation.mark(bits, a, b)
        for c in range(a, min(b, 128)):
            expected[c >> 3] |= 1 << (c & 7)
        assert bits == expected, (a, b)


def test_unowned_runs_match_a_cluster_by_cluster_comparison():
    rng = random.Random(1)
    for clusters in (1, 7, 64, 1000, 4099):
        n = (clusters + 7) // 8
        owned = bytearray(rng.choice((0, 0xFF, rng.randrange(256))) for _ in range(n))
        bitmap = bytes(rng.choice((0, 0xFF, rng.randrange(256))) for _ in range(n + 3))  # $Bitmap is longer
        s = allocation.Survey(4096, clusters, owned)
        runs, start = [], None
        for c in range(clusters):
            if bitmap[c >> 3] >> (c & 7) & 1 and not owned[c >> 3] >> (c & 7) & 1:
                start = c if start is None else start
            elif start is not None:
                runs.append((start, c - start))
                start = None
        if start is not None:
            runs.append((start, clusters - start))
        assert allocation.unowned_runs(_ntfs(bitmap=bitmap), s) == runs


# -- filesystems-22: check-volume extraction and slack -----------------------------------------------------

def _volume(size, filler=lambda start, n: b"\x5a" * n, total_sectors=8):
    fh = Sparse(size, lambda start, n: (_boot(total_sectors) + filler(512, n))[:n] if start == 0 else filler(start, n))
    return NS(fs=NS(cluster_size=4096), fh=fh, size=size)


def test_bad_cluster_runs_are_clipped_to_the_volume(tmp_path):
    volume = _volume(64 * 4096)
    [row] = volcheck.extract_bad(volume, None, [(60, 10**9)], tmp_path / "bad")
    assert row["clusters"] == 4
    assert (tmp_path / "bad" / "badclus-60-4.bin").stat().st_size == 4 * 4096


def test_volume_slack_is_read_in_chunks(tmp_path):
    volume = _volume(64 * MiB)
    regions = volcheck.slack_regions(volume)
    slack = next(r for r in regions if r["kind"] == "volume slack")
    assert slack["nonzero"] == slack["length"] == 64 * MiB - 4096
    assert volume.fh.largest <= volcheck.CHUNK
    [row] = volcheck.extract_slack(volume, [slack], tmp_path / "slack")
    assert volume.fh.largest <= volcheck.CHUNK
    assert (tmp_path / "slack" / f"volume-slack-4096-{64 * MiB - 4096}.bin").stat().st_size == slack["length"]


def test_unowned_clusters_are_extracted_in_chunks(tmp_path):
    volume = _volume(64 * MiB)
    volume.fs = NS(cluster_size=4096)
    [row] = allocation.extract_clusters(volume, [(16, 1 << 30)], tmp_path / "u", "unowned")
    assert volume.fh.largest <= allocation.CHUNK
    assert row["clusters"] == 64 * MiB // 4096 - 16


# -- filesystems-23 and -24: check-disk ---------------------------------------------------------------------

def _disk(monkeypatch, size, filler):
    monkeypatch.setattr(diskcheck, "_partitions", lambda disk: [(MiB, 2 * MiB, "0")])
    return Sparse(size, filler)


def test_a_ferp_header_does_not_label_the_data_after_it(monkeypatch):
    def fill(start, n):
        out = bytearray(b"\x41" * n)
        if start < MiB:
            out[:min(n, MiB - start)] = bytes(min(n, MiB - start))
        k = 2 * MiB - start
        if 0 <= k < n:
            header = bytearray(512)
            header[:4] = b"ferP"
            struct.pack_into("<I", header, 4, 1)
            struct.pack_into("<Q", header, 0x10, 0x50)
            struct.pack_into("<I", header, 0x18, 1 << 30)
            out[k:k + 512] = header[:n - k]
        return bytes(out)

    report = diskcheck.survey(_disk(monkeypatch, 8 * MiB, fill))
    assert sum(r.end - r.start for r in report["unexplained"]) >= 6 * MiB - 512


def test_a_grub_string_labels_only_its_own_sector(monkeypatch):
    def fill(start, n):
        out = bytearray(n)
        for p in range(max(start, 512), min(start + n, MiB)):
            out[p - start] = 0x42
        if start <= 900_000 < start + n:
            out[900_000 - start:900_000 - start + 4] = b"GRUB"
        return bytes(out)

    report = diskcheck.survey(_disk(monkeypatch, 2 * MiB, fill))
    grub = [r for r in report["regions"] if r.kind == diskcheck.GRUB]
    assert sum(r.end - r.start for r in grub) == 512
    assert sum(r.end - r.start for r in report["unexplained"]) == MiB - 2 * 512


def test_grub_core_img_is_bounded_by_its_block_list(monkeypatch):
    def fill(start, n):
        out = bytearray(n)
        for p in range(max(start, 512), min(start + n, 64 * 1024)):
            out[p - start] = 0x42
        if start <= 512 < start + n:
            struct.pack_into("<QHH", out, 512 - start + 500, 2, 3, 0x820)  # diskboot.img: 3 more sectors
        return bytes(out)

    report = diskcheck.survey(_disk(monkeypatch, 2 * MiB, fill))
    grub = [r for r in report["regions"] if r.kind == diskcheck.GRUB]
    assert [(r.start, r.end) for r in grub] == [(512, 5 * 512)]
    assert [(r.start, r.end) for r in report["unexplained"]] == [(5 * 512, 64 * 1024)]


def test_a_large_run_outside_the_partitions_is_read_in_windows(monkeypatch):
    disk = _disk(monkeypatch, 2 * MiB + 64 * MiB, lambda start, n: b"\x5a" * n)
    report = diskcheck.survey(disk)
    assert disk.largest <= diskcheck.SCAN
    assert sum(r.nonzero for r in report["unexplained"]) >= 64 * MiB


# == dissect hardening: FAT chains, ext extent trees and block maps, XFS B+trees (filesystems-08, -09) =============

FIX = FIXTURES


@pytest.fixture(autouse=True)
def _patched():
    fatfix.patch()
    extfix.patch()
    xfsfix.patch()


def _fixture(name: str) -> bytearray:
    """A gzipped fixture, decompressed straight into one buffer of its size (gzip's ISIZE): the prealloc images are
    ~320 MB, and read() then bytearray() held two of them (with each bytes() copy after, 1.6 GB per test)."""
    with open(FIX / name, "rb") as raw:
        raw.seek(-4, 2)
        size = struct.unpack("<I", raw.read(4))[0]
    data = bytearray(size)
    view, at = memoryview(data), 0
    with gzip.open(FIX / name) as f:
        while at < size and (n := f.readinto(view[at:at + (1 << 20)])):
            at += n
        assert at == size and not f.read(1), name
    return data


class _View(io.RawIOBase):
    """A read-only file over a buffer, without copying it (io.BytesIO copies a bytearray)."""

    def __init__(self, buffer):
        self.buffer, self.pos = buffer, 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def seek(self, offset, whence=0):
        self.pos = (offset, self.pos + offset, len(self.buffer) + offset)[whence]
        return self.pos

    def tell(self):
        return self.pos

    def readinto(self, out):
        piece = memoryview(self.buffer)[self.pos:self.pos + len(out)]
        out[:len(piece)] = piece
        self.pos += len(piece)
        return len(piece)


def _index(tmp_path, data: bytes):
    image = tmp_path / "crafted.img"
    image.write_bytes(data)
    disk = LocalDisk(str(image))
    volume = get_volume(disk, "0")
    messages = []
    # a count of the walkers' lines, not a time: a chain or tree that loops is stopped where it is, on every system
    # (SIGALRM is not on Windows, and a bound on the time looked at after the call never gets to fail)
    fatfix.patch()
    extfix.patch()
    with at_most(60_000, dissect.fat.fat, dissect.extfs.extfs, fatfix, extfix):
        index = build_index(volume, disk, tmp_path / "index.sqlite", log=messages.append)
    return index, messages


# FAT (filesystems-08)

def _fat12_set(data: bytearray, fs, cluster: int, value: int) -> None:
    bps, rsvd, fsz = fs.bpb.BPB_BytsPerSec, fs.bpb.BPB_RsvdSecCnt, fs.fat_size
    for k in range(fs.bpb.BPB_NumFATs):
        off = (rsvd + k * fsz) * bps + cluster + cluster // 2
        v = struct.unpack_from("<H", data, off)[0]
        v = (v & 0x000F) | (value << 4) if cluster & 1 else (v & 0xF000) | value
        struct.pack_into("<H", data, off, v)


def _floppy_with_loop(*links):
    from dissect.fat import fat

    data = _fixture("floppy-1440.img.gz")
    fs = fat.FATFS(io.BytesIO(bytes(data)))
    for cluster, value in links:
        _fat12_set(data, fs, cluster, value)
    return data


@pytest.mark.parametrize("links", [[(45, 45)], [(45, 300), (300, 301), (301, 45)]], ids=["self", "cycle-of-3"])
def test_fat_chain_loop_raises(links):
    from dissect.fat import exceptions, fat

    fs = fat.FATFS(io.BytesIO(bytes(_floppy_with_loop(*links))))
    with pytest.raises(exceptions.Error, match="loops"):
        list(itertools.islice(fs.fat.runlist(45), 1_000_000))


def test_fat_chain_loop_does_not_hang_index(tmp_path):
    # Cluster 45 is the DOCS directory of the floppy fixture; FAT[45] = 45 used to hang the walk.
    index, messages = _index(tmp_path, bytes(_floppy_with_loop((45, 45))))
    assert any("1 unreadable directories" in m for m in messages)
    assert index.db.execute("SELECT count(*) FROM entries").fetchone()[0] > 1


def test_fat_normal_chains_unchanged():
    from dissect.fat import fat

    fs = fat.FATFS(io.BytesIO(bytes(_fixture("floppy-1440.img.gz"))))
    for entry in fs.get("/").iterdir():
        if entry.cluster:
            assert sum(count for _, count in entry.dataruns()) * fs.cluster_size >= entry.size


# ext4 extent trees and ext2/3 block maps (filesystems-09)

def _ext4_with_root(i_block: bytes, blocks: dict[int, bytes]) -> bytearray:
    from dissect.extfs import ExtFS

    data = _fixture("prealloc-ext4.img.gz")
    fs = ExtFS(_View(data))
    bs, isz = fs.block_size, fs.sb.s_inode_size
    table = fs._read_group_desc(0).bg_inode_table_lo
    iblock = table * bs + (2 - 1) * isz + 0x28  # root directory inode (2), i_block
    data[iblock:iblock + 60] = i_block.ljust(60, b"\0")
    for block, content in blocks.items():
        data[block * bs:(block + 1) * bs] = content.ljust(bs, b"\0")
    return data


def _hdr(entries, mx, depth):
    return struct.pack("<HHHHI", 0xF30A, entries, mx, depth, 0)


def _idx(block):
    return struct.pack("<IIHH", 0, block & 0xFFFFFFFF, block >> 32, 0)


def _leaf(lblk, start):
    return struct.pack("<IHHI", lblk, 1, start >> 32, start & 0xFFFFFFFF)


BLK_B, BLK_C, BLK_D = 81000, 81001, 81002


def _extent_dag() -> bytearray:
    n = (4096 - 12) // 12
    return _ext4_with_root(_hdr(4, 4, 3) + _idx(BLK_B) * 4, {
        BLK_B: _hdr(n, n, 2) + _idx(BLK_C) * n,
        BLK_C: _hdr(n, n, 1) + _idx(BLK_D) * n,
        BLK_D: _hdr(n, n, 0) + _leaf(0, 5168) * n,
    })


def test_ext_extent_dag_raises():
    from dissect.extfs import ExtFS
    from dissect.extfs.exceptions import Error

    from dissect.extfs import extfs

    fs = ExtFS(_View(_extent_dag()))
    root = fs.get_inode(2)
    with pytest.raises(Error, match="twice"):  # 4 * 340^3 extents from three blocks without the check
        list(itertools.islice(extfs._parse_extents(root, io.BytesIO(root.inode.i_block)), 5_000_000))
    with pytest.raises(Error, match="twice"):
        root.dataruns()


def test_ext_extent_dag_does_not_hang_index(tmp_path):
    _, messages = _index(tmp_path, _extent_dag())
    assert any("unreadable directories" in m for m in messages)


@pytest.mark.parametrize("i_block, blocks, message", [
    (_hdr(1, 4, 1) + _idx(BLK_B), {BLK_B: _hdr(1, 340, 1) + _idx(BLK_B)}, "depth"),          # child not one level down
    (_hdr(5, 4, 0) + _leaf(0, 5168) * 4, {}, "entries"),                          # more entries than eh_max
    (_hdr(1, 4, 1) + _idx(BLK_B), {BLK_B: _hdr(1, 400, 0) + _leaf(0, 5168)}, "entries"),  # eh_max beyond the block
    (_hdr(1, 4, 6) + _idx(BLK_B), {}, "depth"),                                      # deeper than ext4 allows
], ids=["depth-not-decreasing", "entries-over-max", "max-over-capacity", "too-deep"])
def test_ext_extent_tree_checks(i_block, blocks, message):
    from dissect.extfs import ExtFS
    from dissect.extfs.exceptions import Error

    fs = ExtFS(_View(_ext4_with_root(i_block, blocks)))
    with pytest.raises(Error, match=message):
        fs.get_inode(2).dataruns()


def _block_map_inode(i_block: list[int], size: int, blocks: dict[int, list[int]], block_size=1024):
    image = bytearray(block_size * 64)
    for block, pointers in blocks.items():
        struct.pack_into(f"<{len(pointers)}I", image, block * block_size, *pointers)
    return SimpleNamespace(
        _runlist=None, size=size,
        inode=SimpleNamespace(i_flags=0, i_block=struct.pack("<15I", *i_block)),
        extfs=SimpleNamespace(block_size=block_size, fh=io.BytesIO(bytes(image))),
    )


def test_ext2_sparse_block_map_is_one_run():
    # A 1 TiB file of holes: dissect used to build one list item per block the map can address.
    from dissect.extfs import extfs

    inode = _block_map_inode([0] * 15, 1 << 40, {})
    assert extfs.INode.dataruns(inode) == [(None, 12 + 256 + 256**2 + 256**3)]


def test_ext2_block_map_runs():
    from dissect.extfs import extfs

    # 12 direct blocks, a single indirect block 40 holding 3 pointers, a hole, then a double indirect.
    i_block = list(range(20, 32)) + [40, 41, 0]
    blocks = {40: [32, 33, 0] + [0] * 253, 41: [42], 42: [50, 51]}
    inode = _block_map_inode(i_block, 1024 * (12 + 256 + 2), blocks)
    assert extfs.INode.dataruns(inode) == [(20, 14), (None, 254), (50, 2)]


def test_ext2_block_map_reused_indirect_block_raises():
    from dissect.extfs import extfs
    from dissect.extfs.exceptions import Error

    inode = _block_map_inode([0] * 13 + [41, 0], 1024 * (12 + 256 + 256 * 256), {41: [42] * 256, 42: [50] * 256})
    with pytest.raises(Error, match="twice"):
        extfs.INode.dataruns(inode)


# XFS B+tree (BTREE-format data fork) (filesystems-09)

def _xfs_btree_file(build):
    """The prealloc XFS fixture with one regular file's data fork turned into a crafted B+tree root."""
    from dissect.xfs import XFS

    data = _fixture("prealloc-xfs.img.gz")
    fs = XFS(_View(data))
    target = next(n for n in fs.root.iterdir() if n.filetype == 0o100000)
    ag, bs, isz = target.ag, fs.block_size, fs.sb.sb_inodesize
    assert ag.num == 0 and target.inode.di_version == 3
    ino = target.relative_inum * isz
    data[ino + 5] = 3  # di_format = XFS_DINODE_FMT_BTREE
    fork = ino + 0xB0
    fork_size = target.inode.di_forkoff * 8 or isz - 0xB0
    free = fs.sb.sb_agblocks - 8  # blocks at the end of AG 0 (fsb == linear block in AG 0)

    def root(level, ptrs):
        maxrecs = (fork_size - 4) // 16
        data[fork:fork + fork_size] = bytes(fork_size)
        struct.pack_into(">HH", data, fork, level, len(ptrs))
        struct.pack_into(f">{len(ptrs)}Q", data, fork + 4 + maxrecs * 8, *ptrs)
        return maxrecs

    def node(block, level, ptrs=(), records=0):
        hdr = struct.pack(">IHHQQQQ16sQII", 0x424D4133, level, len(ptrs) or records, 0, 0, 0, 0, bytes(16), 0, 0, 0)
        body = bytearray(bs)
        body[:len(hdr)] = hdr
        if ptrs:
            maxrecs = (bs - len(hdr)) // 16
            struct.pack_into(f">{len(ptrs)}Q", body, len(hdr) + maxrecs * 8, *ptrs)
        data[block * bs:(block + 1) * bs] = body
        return (bs - len(hdr)) // 16

    build(root, node, free)
    return XFS(_View(data)).get_inode(target.inum)


def test_xfs_bmbt_dag_raises():
    from dissect.xfs.exceptions import Error

    def build(root, node, free):
        b, c, d = free, free + 1, free + 2
        n = node(b, 2, [c])
        maxrecs = root(3, [b])
        root(3, [b] * maxrecs)
        node(b, 2, [c] * n)
        node(c, 1, [d] * n)
        node(d, 0, records=n)

    inode = _xfs_btree_file(build)
    with pytest.raises(Error, match="twice"):
        list(itertools.islice(inode._iter_blocks(), 5_000_000))


def test_xfs_planner_reads_each_bmbt_block_once():
    """The planner's walk of a B+tree-format inode's extent tree: a crafted tree whose pointers all name the same
    blocks is read once per block, not once per pointer (maxrecs ** 3 reads)."""
    def build(root, node, free):
        b, c, d = free, free + 1, free + 2
        n = node(b, 2, [c])
        maxrecs = root(3, [b])
        root(3, [b] * maxrecs)
        node(b, 2, [c] * n)
        node(c, 1, [d] * n)
        node(d, 0, records=n)

    inode = _xfs_btree_file(build)
    fs = inode.xfs
    disk = _Disk(fs.fh.buffer)
    index._xfs_prefetch_bmbt(SimpleNamespace(offset=0, fetch_at=0, fh=disk), disk, fs, [inode], QUIET)
    assert disk.reads == 3


def test_xfs_bmbt_level_and_count_checks():
    from dissect.xfs.exceptions import Error

    def self_loop(root, node, free):
        root(2, [free])
        node(free, 1, [free])

    with pytest.raises(Error, match="level|twice"):
        list(itertools.islice(_xfs_btree_file(self_loop)._iter_blocks(), 1_000_000))

    def too_many(root, node, free):
        root(1, [free])
        node(free, 0, records=60000)

    with pytest.raises(Error, match="records"):
        list(_xfs_btree_file(too_many)._iter_blocks())


# == NTFS MFT parsing: Interix links, extension records, stream names (filesystems-16 to -18) ======================

SI_TIMES = struct.pack("<QQQQ", 0, 0, 0, 0)


def _si(attributes):
    return SI_TIMES + struct.pack("<I", attributes) + b"\0" * 12


def _attribute_list(*segments):
    """A resident $ATTRIBUTE_LIST naming the given (segment, sequence) records."""
    entries = b""
    for segment, sequence in segments:
        entries += struct.pack("<IHBBQQH", mftfast.FILE_NAME, 32, 0, 26, 0, segment | (sequence << 48), 0).ljust(32, b"\0")
    return _attr(mftfast.ATTRIBUTE_LIST, entries)


INTERIX = b"IntxLNK\x01" + "\r\n@echo off\r\n".encode("utf-16-le")


def test_interix_magic_without_system_attribute_is_a_plain_file():
    """filesystems-16: any user can write a file starting with IntxLNK\\x01; without the SYSTEM attribute
    it is ordinary data, not a symlink (which exports would skip)."""
    record = mftfast.parse_record(0, make_record(1, 0x1, [_attr(0x10, _si(0x20)),
                                                          _attr(0x30, file_name(5, 5, "run.bat")),
                                                          _attr(0x80, INTERIX)]))
    assert record.link is None and record.reparse_tag is None
    assert record.size == len(INTERIX)


def test_interix_symlink_with_system_attribute_still_detected():
    target = "/etc/hosts".encode("utf-16-le")
    record = mftfast.parse_record(0, make_record(1, 0x1, [_attr(0x10, _si(0x4 | 0x20)),
                                                          _attr(0x30, file_name(5, 5, "hosts")),
                                                          _attr(0x80, b"IntxLNK\x01" + target)]))
    assert record.link == "/etc/hosts" and record.reparse_tag == 0


def _mft_with_extension(base_flags=0x1, base_seq=3, ext_base_seq=3, attr_list=True, ext_flags=0x1):
    mft = make_record(1, 0x1, [_attr(0x30, file_name(5, 5, "$MFT"))])
    base_attrs = [_attr(0x30, file_name(5, 5, "a.txt"))]
    if attr_list:
        base_attrs.insert(0, _attribute_list((1, base_seq), (2, 1)))
    base = make_record(base_seq, base_flags, base_attrs)
    ext = make_record(1, ext_flags, [_attr(0x30, file_name(5, 5, "alias.exe"))], base_ref=1 | (ext_base_seq << 48))
    return io.BytesIO(mft + base + ext)


def test_extension_merges_when_base_matches():
    parsed = mftfast.parse_mft(_mft_with_extension(), 1024)
    assert [n.name for n in parsed[1].names] == ["a.txt", "alias.exe"]


def test_extension_with_stale_base_sequence_is_not_merged():
    """filesystems-17: an extension record whose base reference names an older sequence number belongs to a
    file that no longer exists; its names must not be attached to the record now in that slot."""
    unmerged = []
    parsed = mftfast.parse_mft(_mft_with_extension(ext_base_seq=2), 1024, unmerged=unmerged)
    assert [n.name for n in parsed[1].names] == ["a.txt"]
    assert unmerged == [2]


def test_extension_into_unused_base_is_not_merged():
    parsed = mftfast.parse_mft(_mft_with_extension(base_flags=0x0), 1024)
    assert [n.name for n in parsed[1].names] == ["a.txt"]


def test_extension_not_in_base_attribute_list_is_not_merged():
    mft = make_record(1, 0x1, [_attr(0x30, file_name(5, 5, "$MFT"))])
    base = make_record(3, 0x1, [_attribute_list((1, 3), (7, 1)), _attr(0x30, file_name(5, 5, "a.txt"))])
    ext = make_record(1, 0x1, [_attr(0x30, file_name(5, 5, "alias.exe"))], base_ref=1 | (3 << 48))
    parsed = mftfast.parse_mft(io.BytesIO(mft + base + ext), 1024)
    assert [n.name for n in parsed[1].names] == ["a.txt"]


def test_extension_into_base_without_attribute_list_is_not_merged():
    parsed = mftfast.parse_mft(_mft_with_extension(attr_list=False), 1024)
    assert [n.name for n in parsed[1].names] == ["a.txt"]


def test_stream_name_with_lone_surrogate_is_escaped():
    """filesystems-18: a lone surrogate in an ADS name cannot be encoded for SQLite, paths or URLs."""
    stream = _named_attr(0x80, "payload#", b"hidden").replace("#".encode("utf-16-le"), b"\x00\xd8")  # U+D800
    record = mftfast.parse_record(0, make_record(1, 0x1, [_attr(0x30, file_name(5, 5, "f.txt")), stream]))
    assert record.streams == {"payload\\uD800": 6}
    "".join(record.streams).encode("utf-8")  # storable and printable
    assert unescape_lone_surrogates("payload\\uD800") == "payload\ud800"
    assert unescape_lone_surrogates("plain\\u0041") == "plain\\u0041"   # only surrogate escapes are reversed


def test_exported_zeros_are_holes_and_the_bytes_and_hashes_are_unchanged(tmp_path, monkeypatch):
    import hashlib

    from cdexp import files as files_mod

    body = [b"head" * 1024, bytes(64 << 20), b"tail" * 1024, bytes(1 << 20)]   # ends in zeros too
    monkeypatch.setattr(files_mod, "stream", lambda *a, **k: iter(body))
    entry = {"attributes": 0, "reparse_tag": None, "ref": None, "size": sum(map(len, body))}
    with open(tmp_path / "out.bin", "xb") as out:
        result = files_mod.extract(None, None, entry, out)
    data = (tmp_path / "out.bin").read_bytes()
    assert data == b"".join(body)
    assert result["sha256"] == hashlib.sha256(data).hexdigest() and result["size"] == len(data)
    assert portable.allocated(tmp_path / "out.bin") < 8 << 20           # the 65 MiB of zeros take no space

    import io
    piped = io.BytesIO()                                # not a file: every byte is written
    files_mod.extract(None, None, entry, piped)
    assert piped.getvalue() == data


def test_mft_prefetch_is_cut_to_the_attribute_and_the_volume():
    """A crafted $MFT record can name data runs worth terabytes: the planner fetches no more than $MFT's own size,
    and nothing past the volume."""
    from cdexp import index as index_mod

    class Mft:
        def __init__(self, size, runs):
            self._size, self._runs = size, runs

        def open(self):
            return SimpleNamespace(size=self._size)

        def dataruns(self):
            return self._runs

    volume = SimpleNamespace(offset=1 << 20, size=64 << 20)
    fs = SimpleNamespace(cluster_size=4096)
    hostile = Mft(1 << 20, [(16, 1 << 40), (32, 1 << 40)])     # 1 MiB of $MFT, runs that claim 8 PiB
    assert index_mod._mft_prefetch_ranges(volume, fs, hostile) == [((1 << 20) + 16 * 4096, 1 << 20)]
    past_end = Mft(32 << 20, [(16000, 1000), (100, 10)])        # the first run starts near the volume's end
    ranges = index_mod._mft_prefetch_ranges(volume, fs, past_end)
    assert all(start + length <= (1 << 20) + (64 << 20) for start, length in ranges)
    assert ranges[-1] == ((1 << 20) + 100 * 4096, 10 * 4096)


def test_an_unlisted_stream_is_sized_from_the_volume_for_the_limit_and_the_total(monkeypatch):
    """The engineering review's D-314 (2026-12-15): NTFS leaves system files' streams ($UsnJrnl:$J) out of an entry's
    `streams`, so split_oversized and the total read $J's size as 0: --max-size never skipped it, and the total left it
    out. Its size is asked of the volume (once) when the index does not have it."""
    import io

    from cdexp import files

    journal = {"id": 9, "path": "/$Extend/$UsnJrnl", "size": 0, "streams": None, "kind": "file"}
    small = {"id": 1, "path": "/tmp/a", "size": 10, "streams": None, "kind": "file"}
    monkeypatch.setattr(targets, "select", lambda *a, **k: iter([(small, ""), (journal, "$J")]))
    opened = []

    def open_entry(volume, entry, stream=""):
        opened.append((entry["id"], stream))
        return io.BytesIO(bytes(5000)), [], 512

    monkeypatch.setattr(files, "open_entry", open_entry)
    session = SimpleNamespace(volume=SimpleNamespace(fs_type="ntfs"), case_insensitive=True, index=None)
    capped = SimpleNamespace(target=["windows"], deleted=False, no_streams=True, max_size=4096)
    _, selected, total, warning = ops.select_collect(session, capped)
    assert selected == [(small, "")] and "$UsnJrnl:$J" in warning and total == 10
    roomy = SimpleNamespace(target=["windows"], deleted=False, no_streams=True, max_size=1 << 30)
    _, selected, total, _ = ops.select_collect(session, roomy)
    assert (journal, "$J") in selected and total == 5010
    assert targets.item_size(journal, "$J") == 0 and targets.item_size(small, "") == 10      # with nothing to ask
