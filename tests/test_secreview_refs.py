"""Hostile ReFS metadata (security review, group refs): crafted volumes must end in an error or a finding, never a
hang, a crash or another file's data. Small crafted images and unit-level calls, plus the committed ReFS 1.2 and
upgrade fixtures where a real volume is needed."""

import io
import lzma
import struct
import types
from pathlib import Path

import pytest

from cdexp import cli, ops
from cdexp.disk import SubFile, volumes
from cdexp.refs import RefsVolume, open_refs
from cdexp.refs import allocation, check, history
from cdexp.refs.fs import Entry, Extent, RefsFS, Stream, entry_name
from cdexp.refs.minstore import Minstore, PageRef, RefsError, Stats
from cdexp.refs.v1 import BLOCK, Ref1, Refs1FS, Store1

from test_floppy import FIXTURES
import fixturecopy

C = 4096


# -- crafted ReFS 3.x images -----------------------------------------------------------------------------------

def _pageref(lcn):
    ref = bytearray(0x30)
    struct.pack_into("<4Q", ref, 0, lcn, lcn + 1, lcn + 2, lcn + 3)
    return bytes(ref)


def _node(level, child_lcn, rows):
    """A 16 KiB MSB+ page whose `rows` index rows all point at the same child page."""
    page = bytearray(16384)
    page[:4] = b"MSB+"
    struct.pack_into("<Q", page, 0x48, 0xB)
    struct.pack_into("<I", page, 0x50, 0x10)
    header, start = 0x60, 0x30
    page[header + 0x0C] = level
    struct.pack_into("<II", page, header + 0x10, start, rows)
    struct.pack_into("<I", page, header + 0x20, start + 4 * rows)
    row = struct.pack("<IHHHHH", 0x40, 0x10, 0, 0, 0x10, 0x30) + bytes(2) + _pageref(child_lcn)
    first = start + 4 * rows
    for i in range(rows):
        struct.pack_into("<HH", page, header + start + 4 * i, first + i * 0x40, 0)
        page[header + first + i * 0x40:header + first + (i + 1) * 0x40] = row
    return bytes(page)


def _volume(clusters, checkpoint=None):
    img = bytearray(C * clusters)
    img[3:7], img[0x10:0x14] = b"ReFS", b"FSRS"
    struct.pack_into("<QII", img, 0x18, len(img) // 512, 512, 8)
    struct.pack_into("<BBHI", img, 0x28, 3, 14, 2, 0)
    sb = 30 * C
    img[sb:sb + 4] = b"SUPB"
    struct.pack_into("<Q", img, sb + 0x68, 1)
    struct.pack_into("<II", img, sb + 0x70, 0xC0, 2)
    struct.pack_into("<2Q", img, sb + 0xC0, 40, 40)
    cp = 40 * C
    img[cp:cp + 4] = b"CHKP"
    struct.pack_into("<HHII", img, cp + 0x54, 3, 14, 0, 0x30)
    struct.pack_into("<I", img, cp + 0x90, 13)
    return img, cp


def test_a_tree_whose_rows_share_children_is_refused_not_walked(monkeypatch):
    """refs-06: 16 pages, 200 rows each all pointing at the next page down (no loop): 200**15 leaf visits before."""
    levels, base = 16, 100
    img, cp = _volume(base + 4 * levels + 8)
    offsets = [0x200 + 0x30 * i for i in range(13)]
    struct.pack_into("<13I", img, cp + 0x94, *offsets)
    for o in offsets:
        img[cp + o:cp + o + 0x30] = _pageref(base + 4 * (levels - 1))
    for k in range(levels):
        lcn = base + 4 * k
        img[lcn * C:lcn * C + 16384] = _node(k, base + 4 * (k - 1) if k else 0, 200 if k else 0)
    reads = [0]
    original = Minstore.read_page

    def counting(self, ref, physical=False):
        reads[0] += 1
        assert reads[0] < 10_000, "the walk is fanning out over a DAG of a few pages"
        return original(self, ref, physical)

    monkeypatch.setattr(Minstore, "read_page", counting)
    found = open_refs(io.BytesIO(bytes(img)))
    assert isinstance(found, RefsVolume) and "referenced twice in one tree" in found.reason


def test_out_of_range_checkpoint_offset_means_unreadable_not_a_crash():
    """refs-07: an indirect root table at 0xFFFFFF00 raised struct.error out of detection (every volume lost)."""
    img, cp = _volume(64)
    struct.pack_into("<I", img, cp + 0x78, 0x200)
    struct.pack_into("<I", img, cp + 0x94, 0xFFFFFF00)
    found = open_refs(io.BytesIO(bytes(img)))
    assert isinstance(found, RefsVolume) and "metadata unreadable" in found.reason


def test_short_page_reference_is_a_refs_error():
    with pytest.raises(RefsError):
        PageRef.parse(b"\0" * 0x20)
    with pytest.raises(RefsError):
        Ref1.parse(b"\0" * 8)


# -- the 1.x tree walk ----------------------------------------------------------------------------------------

def _block(number, level, children):
    """A 1.x 16 KiB block (its own number first) holding an index node whose rows point at `children`."""
    page = bytearray(BLOCK)
    struct.pack_into("<Q", page, 0, number)
    struct.pack_into("<I", page, 0x30, 0x10)
    header, start = 0x40, 0x20
    page[header + 0x0C] = level
    rows = len(children)
    struct.pack_into("<III", page, header + 0x10, start, rows, start + 4 * rows)
    first = start + 4 * rows
    for i, child in enumerate(children):
        value = struct.pack("<QHBBH", child, 0, 0, 0, 0) + bytes(6)
        row = struct.pack("<IHHHHH", 0x30, 0x10, 0, 0, 0x10, len(value)) + bytes(2) + value
        row += bytes(0x30 - len(row))
        struct.pack_into("<HH", page, header + start + 4 * i, first + i * 0x30, 0)
        page[header + first + i * 0x30:header + first + (i + 1) * 0x30] = row
    return bytes(page)


def test_v1_tree_whose_rows_share_children_is_refused():
    blocks = {100 + k: _block(100 + k, k, [100 + k - 1] * 64 if k else []) for k in range(12)}
    store = Store1.__new__(Store1)
    store.stats, reads = Stats(), [0]

    def read_page(ref):
        reads[0] += 1
        assert reads[0] < 10_000, "the walk is fanning out over a DAG of a few blocks"
        return blocks[ref.block]

    store.read_page = read_page
    with pytest.raises(RefsError, match="referenced twice"):
        list(store.walk(Ref1(111, 0, b"")))
    with pytest.raises(RefsError, match="referenced twice"):
        list(store.leaf_pages(Ref1(111, 0, b"")))


# -- lookups, names, sharing ----------------------------------------------------------------------------------

def _entry(name, is_dir, file_id, size=1):
    return Entry(name, is_dir, file_id, 0, 0, 0, 0, 0x10 if is_dir else 0x20, size,
                 None if is_dir else b"record of " + name.encode(), False)


def _fake_fs(tree):
    fs = RefsFS.__new__(RefsFS)
    fs.list = lambda oid=0x600: tree[oid]
    return fs


def test_lookup_needs_directories_on_the_way_and_the_indexed_file():
    """refs-04: a file "DOCS" before a directory "Docs" hid /Docs/*, and /A.TXT opened a.txt's data."""
    fs = _fake_fs({0x600: [_entry("DOCS", False, (0x600, 5)), _entry("Docs", True, (0x701, 0)),
                           _entry("a.txt", False, (0x600, 7), 10), _entry("A.TXT", False, (0x600, 8), 99)],
                   0x701: [_entry("secret.txt", False, (0x701, 1))]})
    assert fs.lookup("/Docs/secret.txt").file_id == (0x701, 1)
    assert fs.lookup("/A.TXT").file_id == (0x600, 8)                        # an exact match wins
    assert fs.lookup("/a.TXT", RefsFS.pack_id((0x600, 8))).file_id == (0x600, 8)    # the index's ref decides
    assert fs.lookup("/a.TXT", RefsFS.pack_id((0x600, 9))) is None
    assert fs.lookup("/docs").name == "DOCS"


def test_open_entry_resolves_live_refs_entries_by_ref(monkeypatch):
    from cdexp import files

    fs = _fake_fs({0x600: [_entry("a.txt", False, (0x600, 7)), _entry("A.TXT", False, (0x600, 8))]})
    row = {"path": "/A.txt", "deleted": 0, "ref": RefsFS.pack_id((0x600, 8)), "parent_path": "/", "name": "A.txt"}
    assert files._refs_found_in(fs, row).file_id == (0x600, 8)


def test_names_with_a_slash_or_nul_cannot_name_another_path():
    assert entry_name("Windows/System32/x.exe".encode("utf-16-le")) == "Windows\\x2fSystem32\\x2fx.exe"
    assert entry_name("a\0b".encode("utf-16-le")) == "a\\x00b"
    assert entry_name("plain.txt".encode("utf-16-le")) == "plain.txt"


def test_sharing_counts_shared_clusters_without_walking_every_cluster():
    """refs-03: one extent of 2**62 clusters looped forever (the GUI held its lock meanwhile)."""
    fs = RefsFS.__new__(RefsFS)
    fs.store = types.SimpleNamespace(shared=lambda: {5: 1, 6: 2, 1 << 61: 1, (1 << 63) + 1: 1})
    fs.streams = lambda e: [Stream("", 0, 0, extents=[Extent(0, 1, 1 << 62, 0x10)])]
    assert fs.sharing(None) == (3, 1 << 62)
    fs.store = types.SimpleNamespace(shared=set)          # ReFS 1.x: nothing decoded
    assert fs.sharing(None) == (0, 1 << 62)


# -- check-volume -------------------------------------------------------------------------------------------

def test_integrity_walk_reads_each_directory_once():
    """refs-02 (a, b): a directory listing itself twice made 2**64 calls (1.x) or a RecursionError (3.x)."""
    for v1 in (True, False):
        calls = [0]

        def listing(oid=0x600):
            calls[0] += 1
            return [_entry("x", True, (0x600, 0)), _entry("y", True, (0x600, 0))]

        fs = types.SimpleNamespace(v1=v1, list=listing, streams=lambda e: [], data_checksums_bad=[])
        assert check._integrity(fs, lambda *a: None) == 0 and calls[0] == 1


def test_filetime_past_year_9999_is_shown_raw():
    """refs-02 (c): OverflowError ended check-volume."""
    assert check._filetime_text(0xFFFFFFFFFFFFFFFF) == "0xffffffffffffffff (not a valid time)"
    assert check._filetime_text(132000000000000000).startswith("2019-")


def test_integrity_stream_is_read_in_chunks(monkeypatch):
    """refs-05: check-volume --integrity read each integrity stream whole (fs.read(stream))."""
    reads = []
    fs = types.SimpleNamespace(cluster=C, read=lambda s, offset, length: reads.append((offset, length)))
    monkeypatch.setattr(check, "CHUNK", 8 * C)
    stream = Stream("", 20 * C, 20 * C, extents=[Extent(0, 50, 20, 0x10, digests=(b"x" * 4,) * 20)])
    check._read_checked(fs, stream)
    assert reads == [(0, 8 * C), (8 * C, 8 * C), (16 * C, 4 * C)]


# -- deleted-file recovery ---------------------------------------------------------------------------------

def test_recovery_refuses_a_stream_larger_than_the_volume():
    """refs-05: a deleted record claiming 2**50 bytes made the index build allocate them (MemoryError)."""
    fs = RefsFS.__new__(RefsFS)
    fs.cluster = C
    fs.store = types.SimpleNamespace(readable_clusters=1000, container_clusters=0)
    huge = Stream("", 1 << 50, 1 << 50, extents=[Extent(0, 0, 1, 0x20)])
    fs.streams = lambda e: [huge]
    entry = _entry("big.bin", False, (0x600, 3), 1 << 50)
    assert history._recoverable(fs, entry) is None
    small = Stream("", 2 * C, 2 * C, extents=[Extent(0, 0, 2, 0x20)])
    fs.streams = lambda e: [small]
    fs.physical_runs = lambda s: [(None, 2)]
    assert history._recoverable(fs, entry) is small


def test_index_slack_extract_never_overwrites_the_manifest(tmp_path, monkeypatch):
    """refs-09: a deleted file named cdexp-recovered.csv was overwritten by the manifest; a rerun replaced the first
    run's manifest."""
    entry = _entry("cdexp-recovered.csv", False, (0x600, 9), 8)
    entry.deleted = True

    def fake_scan(fs, old_pages=False, log=None):
        hit = history.Hit(0x600, entry, "node slack", 1, 1, status="deleted", content=b"evidence",
                          path="/cdexp-recovered.csv", stream=Stream("", 8, 8, inline=b"evidence"))
        return history.History(hits=[hit], directories=1)

    monkeypatch.setattr(history, "scan", fake_scan)
    fs = RefsFS.__new__(RefsFS)
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs=fs), entry=lambda p: {"path": "/"})
    out = tmp_path / "out"
    opts = types.SimpleNamespace(path="/", all=False, old_pages=False, extract=str(out))
    for _run in range(2):
        result = ops._refs_index_slack(session, opts, lambda *a: None)
        rows = list(result.rows)
        assert rows[0]["recovered"] is True
    assert len(list(out.iterdir())) == 4
    manifests = [out / "cdexp-recovered.csv", out / "cdexp-recovered-2.csv"]
    for m in manifests:
        assert m.read_text(encoding="utf-8").startswith("path,file,size,sha256")
    recovered = [p for p in out.iterdir() if p not in manifests]
    assert len(recovered) == 2 and all(p.read_bytes() == b"evidence" for p in recovered)


# -- allocation sized by the image, not the boot record --------------------------------------------------

def test_allocation_sets_are_cut_to_the_image():
    """refs-01: a boot record claiming 2**50 sectors let crafted rows and extents expand into billions of entries."""
    assert allocation._expand([(0, 10), (5, 10), (5, 10), (100, 1 << 40)], 120) == set(range(15)) | set(range(100, 120))
    with pytest.raises(ValueError, match="more than twice"):
        allocation._check_total([(0, 1 << 40), (0, 1 << 40)], 1000, "allocator table")
    allocation._check_total([(0, 500), (500, 500)], 1000, "allocator table")


@pytest.fixture(scope="module")
def v1_image(tmp_path_factory):
    out = tmp_path_factory.mktemp("secreview-refs1x") / "refs-2012r2.vhd"
    with lzma.open(FIXTURES / "refs-2012r2.vhd.xz") as src, open(out, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    yield out
    fixturecopy.remove(out.parent, "secreview-refs1x")   # tmp_path_factory's folders stay otherwise


PARTITION_1X = 33619968


_V1_FILES: list = []


def _v1(path):
    f = open(path, "rb")
    _V1_FILES.append(f)
    return Refs1FS(SubFile(f, PARTITION_1X, path.stat().st_size - PARTITION_1X - 512))


@pytest.fixture(autouse=True)
def _close_v1_files():
    """_v1's image files (Refs1FS does not close its file), closed when the test ends."""
    yield
    while _V1_FILES:
        _V1_FILES.pop().close()


def test_boot_record_cannot_claim_more_than_the_image(v1_image, tmp_path):
    fs = _v1(v1_image)
    real = fs.store.readable_clusters
    assert real == fs.store.size // BLOCK
    with open(v1_image, "r+b") as fh:                    # sector count at 0x18: claim 2**50 sectors
        fh.seek(PARTITION_1X + 0x18)
        saved = fh.read(8)
        fh.seek(PARTITION_1X + 0x18)
        fh.write(struct.pack("<Q", 1 << 50))
    try:
        crafted = _v1(v1_image)
        held = (v1_image.stat().st_size - PARTITION_1X - 512) // BLOCK     # what the partition holds
        assert crafted.store.size == (1 << 50) * 512 and crafted.store.readable_clusters == held >= real
        coverage, _ = allocation.check(crafted)
        assert "16 KiB blocks allocated" in coverage["allocation"]
    finally:
        with open(v1_image, "r+b") as fh:
            fh.seek(PARTITION_1X + 0x18)
            fh.write(saved)


def test_old_pages_inside_a_live_file_are_not_old_directory_tables(v1_image, tmp_path):
    """refs-08: a directory block planted in an ordinary file's data was reported as a deleted entry."""
    fs = _v1(v1_image)
    target, todo = None, [0x600]
    while todo and target is None:
        oid = todo.pop()
        for e in fs.list(oid):
            if e.is_dir:
                todo.append(e.file_id[0])
                continue
            for s in fs.streams(e):
                runs = [at for at, n in fs.physical_runs(s) if at is not None] if s.inline is None else []
                if runs:
                    target, home = runs[0], oid
    assert target is not None
    leaf = next(p for p in fs.store.leaf_pages(fs.store.objects()[home].root)        # one holding file records
                if any(key[:4] == b"\x30\x00\x01\x00" for _live, key, _v in fs.page_rows(p)))
    planted = bytearray(leaf)
    struct.pack_into("<Q", planted, 0, target)            # a 1.x block carries its own number
    copy = tmp_path / "planted.vhd"
    copy.write_bytes(b"")
    with open(v1_image, "rb") as src, open(copy, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    with open(copy, "r+b") as fh:
        fh.seek(PARTITION_1X + target * BLOCK)
        fh.write(planted)
    found = history.scan(_v1(copy), old_pages=True)
    assert found.inside_live_data >= 1
    assert all(h.page_cluster != target for h in found.hits)


# -- check-volume on a real 3.x volume with crafted fields ------------------------------------------------

UPGRADE = Path(__file__).parent / "fixtures" / "refs-upgrade"


@pytest.fixture
def upgrade_image(tmp_path):
    path = tmp_path / "stage0.vhd"
    fixturecopy.unpack(UPGRADE / "stage0-formatted.vhd.xz", path)
    return path


def _refs_volume(path):
    from cdexp import cli

    return next(v for v in volumes(cli.open_any(str(path))) if v.fs_type == "refs")


def test_check_volume_survives_a_bad_superblock_copy_and_a_bad_time(upgrade_image, tmp_path):
    """refs-02 (c, d): a superblock copy's checkpoint offset outside it, and a volume-information time past 9999,
    each ended check-volume with a traceback (and so hid every other finding)."""
    vol = _refs_volume(upgrade_image)
    store = vol.fs.store
    created = None
    for key, value in store.walk(store.objects()[0x500].root):
        if bytes(key)[:8] == struct.pack("<Q", 0x520):
            created = check._record(bytes(value))["created"]
    assert created
    # the volume alone, as a raw image, written block by block (held whole, and copied once, it took 4.1 GB)
    stamp, block = struct.pack("<Q", created), 1 << 20
    replaced, tail = 0, b""
    vol.fh.seek(0)
    with open(tmp_path / "volume.img", "wb") as out:
        for at in range(0, vol.size, block):
            data = vol.fh.read(min(block, vol.size - at))
            assert stamp not in tail + data[:7]          # none across two blocks, where it would be missed
            tail = data[-7:]
            replaced += data.count(stamp)
            fixturecopy.copyfileobj(io.BytesIO(data.replace(stamp, b"\xff" * 8)), out)
    assert replaced >= 1
    copy = (store.boot.clusters - 2) * store.cluster
    with open(tmp_path / "volume.img", "r+b") as image:
        image.seek(copy)
        assert image.read(4) == b"SUPB"
        image.seek(copy + 0x70)
        image.write(struct.pack("<II", 0xFFFFFF00, 2))
    with open(tmp_path / "volume.img", "rb") as image:
        coverage, findings = check.run(RefsFS(image))
    assert "not a valid time" in coverage["volume information"]
    assert any(f["check"] == "superblock" and "different checkpoints" in f["detail"] for f in findings)
    assert "allocation" in coverage


def test_the_count_of_checksummed_bytes_takes_no_byte_twice_and_says_what_it_missed():
    def extent(vcn, length, digests=(b"x",)):
        return Extent(vcn, 0, length, 0x10, digests=digests)

    def entry(name, is_dir=False, oid=0):
        return types.SimpleNamespace(name=name, is_dir=is_dir, file_id=(oid, 0), attributes=0)
    held = {"a": [Stream("", 10 * 4096, 10 * 4096, extents=[extent(0, 4), extent(2, 4), extent(6, 2, ()), extent(8, 100)])],
            "part": [Stream("", 4096 * 4, 5000, extents=[extent(0, 4)])]}

    def streams(e):
        if e.name == "bad":
            raise RefsError("damaged")
        return held[e.name]

    def entries(oid):
        if oid == 7:
            raise RefsError("damaged")
        return [entry("a"), entry("part"), entry("bad"), entry("sub", True, 7), entry("again", True, 0x600)]
    fs = types.SimpleNamespace(cluster=4096, list=entries, streams=streams)
    # a: clusters 0-5 and 8-9 (the file ends there); part: its valid data
    assert check._not_checked(fs) == (f"not checked (--integrity): {8 * 4096 + 5000} bytes have a checksum, without those of "
                                      f"2 file(s) or folder(s) whose metadata could not be read")


@pytest.mark.parametrize("integrity", [False, True])
def test_a_crafted_file_or_folder_does_not_end_check_volume(monkeypatch, tmp_path, integrity):
    """The commit security review of 8fc358dd: the count runs on every check, and an error that was none of three
    ended it, with every finding lost."""
    path = tmp_path / "v.vhd"
    with lzma.open(FIXTURES / "refs-2022.vhd.xz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    fs = RefsFS(cli.open_any(str(path)), 16 << 20)
    streams, listing = fs.streams, fs.list
    data = next(e for e in fs.list() if e.name == "data").file_id[0]
    folder = next(e for e in fs.list() if e.is_dir and e.file_id[0] != data).file_id[0]

    def crafted_streams(e):
        if e.name == "integrity.bin":
            return fs._extents(struct.pack("<I", 0xFFFFFF00) + bytes(64), 0)
        if e.name == "pattern-17m.bin":
            return [][0]
        return streams(e)

    def crafted_list(oid=0x600):
        return [entry_name(b"a")] if oid == folder else listing(oid)
    monkeypatch.setattr(fs, "streams", crafted_streams)
    monkeypatch.setattr(fs, "list", crafted_list)
    coverage, findings = check.run(fs, integrity=integrity)
    assert "allocation" in coverage and "volume information" in coverage
    if integrity:
        said = [f["detail"] for f in findings if f["check"] == "integrity"]
        assert len(said) == 3 and any("/data/integrity.bin: unreadable: extent node header outside" in d for d in said)
        assert any("the directory is unreadable: " in d for d in said)
    else:
        assert coverage["integrity streams"].endswith("without those of 3 file(s) or folder(s) whose metadata could not be read")


def test_a_source_that_does_not_answer_ends_the_count():
    def gone(oid=0x600):
        raise RefsError("page") from TimeoutError("timed out")
    fs = types.SimpleNamespace(cluster=4096, list=gone)
    with pytest.raises(RefsError):
        check._not_checked(fs)
