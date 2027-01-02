"""sparse.data_ranges: what a disk stored, through its layers, so whole-volume scans need not read the zeros of
blocks an image never wrote (the ReFS MLog scan of the empty 50 GiB Dev Drive read 50 GiB of them)."""

import io
import os
import sys
from pathlib import Path

import pytest
from test_refs_mlog_scan import _page, _Store, _volume

from cdexp import sparse
from cdexp.blob import LocalDisk
from cdexp.disk import SubFile
from cdexp.refs import mlog


def test_merged_joins_what_touches_and_holds_data_finds_overlaps():
    ranges = sparse.merged([(10, 5), (0, 4), (15, 5), (30, 0), (2, 3)])
    assert ranges == [(0, 5), (10, 10)]
    assert sparse.holds_data(ranges, 4, 6) and sparse.holds_data(ranges, 19, 40)
    assert not sparse.holds_data(ranges, 5, 10) and not sparse.holds_data(ranges, 20, 99)
    assert sparse.holds_data(ranges, 4, 5) and not sparse.holds_data(ranges, 4, 4)     # empty: nothing (D-526)


def test_a_layer_that_cannot_say_gives_the_whole_range():
    assert sparse.data_ranges(object(), 100, 50) == [(100, 50)]
    assert sparse.data_ranges(None, 0, 0) == []


class _Stored:
    """A disk that stored only [at, at + n) for each of `pieces`."""

    def __init__(self, *pieces):
        self.pieces = pieces

    def data_ranges(self, offset, length):
        return [(max(a, offset), min(a + n, offset + length) - max(a, offset)) for a, n in self.pieces
                if a < offset + length and a + n > offset]


def test_ranges_are_joined_as_a_layer_gives_them():
    out = []
    for run in [(0, 512), (512, 512), (2048, 512), (2560, 0), (2560, 100)]:
        sparse.joined(out, *run)
    assert out == [(0, 1024), (2048, 612)]


def test_a_partly_present_vhdx_block_gives_one_run_per_owner_not_per_sector():
    """The commit security review of 23fae7ee: a block whose sector bitmap alternates gave one tuple per 512-byte
    sector, and a whole volume's answer was built at once. Neighbouring sectors with the same owner are one run."""
    from cdexp import vhdx

    disk = vhdx.VhdxDisk.__new__(vhdx.VhdxDisk)
    disk.size, disk.block_size, disk.logical_sector, disk.chunk_ratio = 4 << 20, 2 << 20, 512, 4
    disk.fh, disk.parent = io.BytesIO(), None     # what close() needs: the object is never opened
    bitmap = bytearray(1 << 20)
    bitmap[0:8] = b"\xff" * 8                                    # the first 64 sectors of block 0 here, the rest the parent's
    disk._entry_for = lambda block: (vhdx.PARTIALLY_PRESENT, 8 << 20)
    disk._bitmap = lambda block: bytes(bitmap)
    disk.parent = object()
    runs = list(disk.block_runs(0, 2 << 20))
    disk.parent = None
    assert runs == [(0, 64 * 512, 8 << 20), (64 * 512, (2 << 20) - 64 * 512, "parent")]


def test_a_window_gives_its_parents_ranges_in_its_own_offsets():
    window = SubFile(_Stored((1000, 100), (5000, 100)), 900, 4150)
    assert sparse.data_ranges(window, 0, window.size) == [(100, 100), (4100, 50)]
    assert sparse.data_ranges(window, 200, 3000) == []


def test_a_local_sparse_files_holes_are_left_out(tmp_path):
    path = tmp_path / "sparse.img"
    marked = True
    with open(path, "wb") as f:
        if sys.platform == "win32":
            marked = sparse.mark_sparse(f)                    # NTFS stores a seek's gap as zeros unless marked
        f.seek(64 << 20)
        f.write(b"x" * 4096)
        f.seek(128 << 20)
        f.write(b"y" * 4096)
    disk = LocalDisk(str(path))
    try:
        ranges = sparse.data_ranges(disk, 0, disk.size)
        if not marked or (sys.platform != "win32" and not hasattr(os, "SEEK_DATA")):
            assert ranges == [(0, disk.size)]                 # not sparse, or no way to ask: all of it may hold data
            return
        assert sum(n for _, n in ranges) < 16 << 20, ranges   # the file system's allocation unit, not 128 MiB
        for start, length in [(0, 64 << 20), (64 << 20, 4096), (128 << 20, 4096)]:
            disk.seek(start)
            data = disk.read(length)
            assert data.count(0) == len(data) or sparse.holds_data(ranges, start, start + length)
        assert sparse.holds_data(ranges, 64 << 20, (64 << 20) + 4096)
        assert sparse.holds_data(ranges, 128 << 20, (128 << 20) + 4096)
    finally:
        disk.close()


def test_the_mlog_scan_reads_only_what_the_image_stored():
    """Three pages in a 48 MiB volume, of which the image stored only the 4 MiB pieces holding them: three reads,
    the same records as a full scan."""
    pages = 12 * 1024
    data = _volume(pages, {5: _page(9), 5000: _page(3), pages - 1: _page(7)})
    full = _Store(data)
    expected = mlog._records(full)
    assert full.reads == 12
    stored = _Store(data)
    stored.fh, stored.offset = _Stored((0, 8192), (5000 * 4096, 4096), ((pages - 1) * 4096, 4096)), 0
    assert mlog._records(stored) == expected and [lsn for lsn, _ in expected] == [3, 7, 9]
    assert stored.reads == 3


def _left_out_reads_as_zeros(disk, check_bytes: int = 1 << 62) -> list:
    """sparse.data_ranges over the whole disk, each range in bounds, and every byte left out read and found zero
    (at most `check_bytes` of each gap, from both ends, for a large virtual disk)."""
    ranges = sparse.data_ranges(disk, 0, disk.size)
    assert all(0 <= at and n > 0 and at + n <= disk.size for at, n in ranges)
    pos = 0
    for at, n in ranges + [(disk.size, 0)]:
        spans = [(pos, at)] if at - pos <= 2 * check_bytes else [(pos, pos + check_bytes), (at - check_bytes, at)]
        for first, last in spans:
            while first < last:
                disk.seek(first)
                data = disk.read(min(4 << 20, last - first))
                assert data and data.count(0) == len(data), first
                first += len(data)
        pos = at + n
    return ranges


@pytest.mark.parametrize("name", ["v3", "v2", "packed", "base", "child", "grandchild", "onraw", "snap", "zstd"])
def test_a_qcow2_images_unstored_clusters_are_left_out(tmp_path, monkeypatch, name):
    """Self-serve item 5: qcow2's L1 and L2 tables say which clusters are stored (compressed ones too); the rest,
    and zero clusters, read as zeros, and a backing file's stored ranges count where a cluster is left to it."""
    import tarfile

    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    with tarfile.open(Path(__file__).parent / "fixtures" / "qcow-sets.tar.gz") as t:
        t.extractall(tmp_path, filter="data")
    disk = cli.open_any(str(tmp_path / f"{name}.qcow2"))
    try:
        ranges = _left_out_reads_as_zeros(disk)
        if name == "onraw":     # its backing file is a raw file the tar wrote densely: it cannot say, so all of it
            assert ranges == [(0, disk.size)]
        else:
            assert sum(n for _, n in ranges) < disk.size // 2, ranges
    finally:
        disk.close()


@pytest.mark.parametrize("name", ["base", "child", "grandchild", "split", "flat"])
def test_a_vmdks_unwritten_grains_are_left_out(tmp_path, monkeypatch, name):
    """Self-serve item 5: a sparse VMDK's grain tables say which grains are stored, through a snapshot's parents
    and a composite's extents; a flat extent is its file's (a plain file: all of it)."""
    import tarfile

    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    with tarfile.open(Path(__file__).parent / "fixtures" / "vmdk-sets.tar.gz") as t:
        t.extractall(tmp_path, filter="data")
    disk = cli.open_any(str(tmp_path / f"{name}.vmdk"))
    try:
        ranges = _left_out_reads_as_zeros(disk, 8 << 20)
        stored = sum(n for _, n in ranges)
        assert stored < disk.size // 2 if name != "flat" else stored >= 0, ranges
    finally:
        disk.close()


def _pages(ranges, size):
    """A fake FSCTL_QUERY_ALLOCATED_RANGES that answers at most `size` ranges a call, as a full buffer does."""
    asked = []

    def query(start, length):
        asked.append(start)
        inside = [(a, n) for a, n in ranges if a + n > start and a < start + length]
        return inside[:size], len(inside) > size
    return query, asked


def test_allocated_ranges_are_asked_again_from_the_last_one_while_the_buffer_was_full():
    ranges = [(i * 1000, 10) for i in range(7)]
    query, asked = _pages(ranges, 3)
    assert sparse.allocated_ranges(query, 0, 7000) == ranges
    assert asked == [0, 2010, 5010]                           # three pages, each from where the last ended


def test_allocated_ranges_are_cut_to_the_range_asked_and_a_page_that_moves_nothing_gives_up():
    query, _ = _pages([(0, 100), (500, 100)], 5)
    assert sparse.allocated_ranges(query, 50, 500) == [(50, 50), (500, 50)]
    assert sparse.allocated_ranges(lambda start, n: ([], True), 0, 100) is None


def test_a_file_whose_ranges_cannot_be_asked_is_read_whole(tmp_path, monkeypatch):
    path = tmp_path / "f.img"
    path.write_bytes(b"x" * 100)
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(sparse, "_windows_allocated", lambda *a: (_ for _ in ()).throw(OSError(1, "refused")))
    assert sparse.file_data_ranges(str(path), 0, 100) == [(0, 100)]
    monkeypatch.setattr(sparse, "_windows_allocated", lambda path, offset, length: [(10, 5)])
    assert sparse.file_data_ranges(str(path), 0, 100) == [(10, 5)]


@pytest.mark.parametrize("name", ["dynamic", "base", "child", "grandchild"])
def test_a_vdis_free_and_zero_blocks_are_left_out(tmp_path, monkeypatch, name):
    """VDI's block map says which blocks are stored; free and zero blocks read as zeros, and a snapshot's parent's
    stored ranges count where it leaves a block to it (before 2026-12-03 a VDI gave its whole range)."""
    import tarfile

    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    fixtures = Path(__file__).parent / "fixtures"
    with tarfile.open(fixtures / ("vdi-sets.tar.gz" if name == "dynamic" else "vdi-chain.tar.xz")) as t:
        t.extractall(tmp_path, filter="data")
    disk = cli.open_any(str(next(tmp_path.rglob(f"{name}.vdi"))))     # a snapshot finds its parents beside it
    try:
        ranges = _left_out_reads_as_zeros(disk)
        if name == "dynamic":                           # the chain's base stores every block: nothing to leave out
            assert sum(n for _, n in ranges) < disk.size // 2, ranges
    finally:
        disk.close()


@pytest.mark.parametrize("name", ["sparse-hfs-4k.sparseimage", "sparse-apfs.sparseimage", "bundle-apfs.sparsebundle",
                                  "segmented.dmg"])
def test_apple_sparse_images_bundles_and_dmgs_leave_out_what_they_never_stored(tmp_path, monkeypatch, name):
    """A sparse image's and a sparse bundle's bands never written, and a DMG's zero and ignored chunks, read as
    zeros and are left out (before 2026-12-03 these gave their whole range). Every byte left out is read and is
    zero; what is kept is under the whole disk."""
    import lzma
    import tarfile

    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    with lzma.open(Path(__file__).parent / "fixtures" / "dmg-sparse.tar.xz") as src, tarfile.open(fileobj=src) as t:
        t.extractall(tmp_path, filter="data")
    disk = cli.open_any(str(tmp_path / name))
    try:
        missing = getattr(disk, "missing", None)
        ranges = _left_out_reads_as_zeros(disk)
        assert sum(n for _, n in ranges) < disk.size, ranges
        if missing is not None:
            assert sparse.data_ranges(disk, 0, disk.size) == ranges
    finally:
        disk.close()


def test_asking_a_bundle_which_bands_it_stores_does_not_count_them_as_read_missing(tmp_path, monkeypatch):
    import lzma
    import tarfile

    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    with lzma.open(Path(__file__).parent / "fixtures" / "dmg-sparse.tar.xz") as src, tarfile.open(fileobj=src) as t:
        t.extractall(tmp_path, filter="data")
    disk = cli.open_any(str(tmp_path / "bundle-apfs.sparsebundle"))
    try:
        base = disk
        while not hasattr(base, "missing") and hasattr(base, "fh"):
            base = base.fh
        if not hasattr(base, "missing"):
            pytest.skip("the bundle is wrapped by a layer with no count of its own")
        before = base.missing
        sparse.data_ranges(base, 0, base.size)
        assert base.missing == before
        # and a read after the question still finds each missing band itself and counts it: remembering the answer
        # kept the count at zero, and the count is what the description reports (a review, 2026-12-03)
        base.seek(0)
        while base.read(4 << 20):
            pass
        asked_first = base.missing
    finally:
        disk.close()
    fresh = cli.open_any(str(tmp_path / "bundle-apfs.sparsebundle"))
    try:
        plain = fresh
        while not hasattr(plain, "missing") and hasattr(plain, "fh"):
            plain = plain.fh
        plain.seek(0)
        while plain.read(4 << 20):
            pass
        assert asked_first == plain.missing > 0
    finally:
        fresh.close()


def test_a_parallels_disks_clusters_no_image_holds_are_left_out(tmp_path, monkeypatch):
    """An expanding Parallels image's block table says which clusters it stores, through its snapshots' chain."""
    import json
    import lzma
    import tarfile

    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    fixtures = Path(__file__).parent / "fixtures"
    with lzma.open(fixtures / "parallels-bundle.tar.xz") as src, tarfile.open(fileobj=src) as t:
        t.extractall(tmp_path, filter="data")
    bundle = tmp_path / json.loads((fixtures / "parallels-bundle.json").read_text(encoding="utf-8"))["bundle"]
    disk = cli.open_any(str(bundle))
    try:
        ranges = _left_out_reads_as_zeros(disk)
        assert sum(n for _, n in ranges) < disk.size // 2, ranges
    finally:
        disk.close()


def _overlapping_dmg():
    """A DMG whose tables overlap: a zero chunk over sectors 0-15, and a stored chunk at sectors 4-7 inside it."""
    import plistlib
    import struct

    from cdexp import udif

    stored = b"S" * (4 * 512)
    mish = bytearray(0xCC + 40 * 3)
    mish[:4] = b"mish"
    struct.pack_into(">QQQ", mish, 8, 0, 16, 0)
    struct.pack_into(">I", mish, 0xC8, 3)
    struct.pack_into(">IIQQQQ", mish, 0xCC, udif.ZERO, 0, 0, 16, 0, 0)
    struct.pack_into(">IIQQQQ", mish, 0xCC + 40, udif.RAW, 0, 4, 4, 0, len(stored))
    struct.pack_into(">IIQQQQ", mish, 0xCC + 80, udif.END, 0, 16, 0, len(stored), 0)
    plist = plistlib.dumps({"resource-fork": {"blkx": [{"Name": "x", "Data": bytes(mish)}]}})
    koly = bytearray(512)
    koly[:4] = b"koly"
    struct.pack_into(">II", koly, 0x38, 1, 1)
    struct.pack_into(">QQ", koly, 0xD8, len(stored), len(plist))
    struct.pack_into(">Q", koly, 0x1EC, 16)
    return udif.UdifDisk(io.BytesIO(stored + plist + bytes(koly)))


def test_a_zero_chunk_laid_over_a_stored_one_hides_nothing_from_a_scan_or_a_read():
    """A commit security review, 2026-12-03: with overlapping tables (an image made by hand), data_ranges skipped
    the whole zero chunk and so the stored chunk inside it, and a read gave zeros or data for the same sectors
    depending on where it began. A scan is now told all of such an image may hold data, and every read gives the
    later chunk from where it starts."""
    disk = _overlapping_dmg()
    assert disk.overlapping
    assert sparse.data_ranges(disk, 0, disk.size) == [(0, disk.size)]
    want = bytes(4 * 512) + b"S" * (4 * 512) + bytes(8 * 512)
    disk.seek(0)
    assert disk.read() == want                          # read from the start: the stored chunk is not skipped
    for start in (0, 512, 4 * 512 - 1, 4 * 512, 5 * 512, 8 * 512):
        disk.seek(start)
        assert disk.read(6 * 512) == want[start:start + 6 * 512], start
    disk.close()


def test_an_image_whose_own_file_is_sparse_leaves_out_what_the_file_never_wrote(tmp_path, monkeypatch):
    """A fixed (preallocated) image's map calls every block stored. Written with holes, as a copy of mostly-empty
    disk often is, the file itself knows better: each stored run is asked of the image's own file too. A fixed VDI
    copied sparsely: before, all of it was given; and through a file that cannot say, all of it still is."""
    import tarfile

    import fixturecopy

    from cdexp import cli, vdi

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    with tarfile.open(Path(__file__).parent / "fixtures" / "vdi-sets.tar.gz") as t:
        t.extractall(tmp_path, filter="data")
    dense = tmp_path / "static.vdi"
    holes = fixturecopy.copy(dense, tmp_path / "static-sparse.vdi")      # zero pieces left as holes
    disk = cli.open_any(str(holes))
    try:
        assert disk.kind == "fixed"
        whole = sparse.data_ranges(disk, 0, disk.size)
        if sparse.file_data_ranges(str(holes), 0, holes.stat().st_size) == [(0, holes.stat().st_size)]:
            pytest.skip("this file system keeps no holes: nothing to leave out")
        assert sum(n for _, n in whole) < disk.size // 2, whole
        _left_out_reads_as_zeros(disk)
    finally:
        disk.close()
    with open(dense, "rb") as plain:                    # a file object with no data_ranges: it cannot say
        assert sparse.data_ranges(vdi.VdiDisk(io.BytesIO(plain.read())), 0, 1 << 20) == [(0, 1 << 20)]


def test_an_ex01s_chunks_of_zeros_are_left_out(tmp_path, monkeypatch):
    """EnCase's Ex01 keeps an all-zero chunk as a pattern, with no data in the file: those are left out of a scan
    (before 2026-12-03 an Ex01 gave its whole range). A chunk of another pattern is kept: it is not zeros."""
    import tarfile

    from cdexp import cli, ewf2

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    with tarfile.open(Path(__file__).parent / "fixtures" / "ex01-sets.tar.gz") as t:
        t.extractall(tmp_path, filter="data")
    seen = {"zero": 0, "other": 0}
    for path in sorted(tmp_path.glob("*.Ex01")):
        disk = cli.open_any(str(path))
        try:
            assert isinstance(disk, ewf2.Ewf2Disk)
            patterns = [c.pattern for c in disk.chunks if c.pattern is not None]
            seen["zero"] += sum(1 for p in patterns if not any(p))
            seen["other"] += sum(1 for p in patterns if any(p))
            ranges = _left_out_reads_as_zeros(disk)
            if any(not any(p) for p in patterns):
                assert sum(n for _, n in ranges) < disk.size, path.name
        finally:
            disk.close()
    assert seen["zero"] > 0, seen                # the fixtures do hold chunks of zeros to leave out
