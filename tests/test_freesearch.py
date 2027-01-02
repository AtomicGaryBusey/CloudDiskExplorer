"""A keyword search of an ext volume's free blocks only (cdexp/freesearch.py; `cdexp free-search`; the cdexp MCP
server's round 24: a Linux agent read a 32.8 GB volume whole at 0.93 MB/s for a deleted file's string). On
tests/fixtures/linux-ext4.img.gz, with strings written into blocks its bitmap marks free, and into a live file.
The real check was the OSDFCon 2019 webserver (30.5 GB, 28.9 GB free): its free space is 925,961 E01 chunks, 902,441
of them stored in 128 bytes or less, 293 MiB in all."""

import gzip
import io
import types
from pathlib import Path

import pytest

from cdexp import extdeleted, freesearch, ops

FIXTURES = Path(__file__).parent / "fixtures"
SECRET = "Project Aurora budget"


def _fs(data):
    from dissect.extfs import ExtFS

    return ExtFS(io.BytesIO(bytes(data)))


@pytest.fixture
def planted():
    data = bytearray(gzip.decompress((FIXTURES / "linux-ext4.img.gz").read_bytes()))
    fs = _fs(data)
    layout = extdeleted.Layout(fs, [])
    bs = fs.block_size
    runs = freesearch.ext_free_runs(layout, [])
    start, count = next((s, c) for s, c in runs if c >= 4)
    data[start * bs + 100:start * bs + 100 + len(SECRET)] = SECRET.encode()                  # UTF-8
    wide = SECRET.upper().encode("utf-16-le")
    data[(start + 1) * bs + 7:(start + 1) * bs + 7 + len(wide)] = wide                        # UTF-16LE, upper case
    across = (start + 3) * bs - 5                                                              # over a block edge
    data[across:across + len(SECRET)] = SECRET.encode()
    live = fs.get("/home/alice/notes.txt").dataruns()[0][0]                                   # a live file's block
    data[live * bs:live * bs + len(SECRET)] = SECRET.encode()
    return data, bs, start, across, live


def _session(data):
    fs = _fs(data)
    return types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ext", fs=fs, offset=1048576,
                                                              is_contiguous=True), disk=None, index=None)


def test_free_blocks_only_in_both_encodings(planted, record_property):
    from cdexp import validation

    data, bs, start, across, live = planted
    opts = types.SimpleNamespace(text=[SECRET], hex=[], ignore_case=True, max_bytes=None)
    result = ops.run_free_search(_session(data), opts, lambda m: None)
    hits = sorted((h["offset"], h["encoding"]) for h in result.rows)
    want = [(start * bs + 100, "utf-8"), ((start + 1) * bs + 7, "utf-16le"), (across, "utf-8")]
    validation.record(record_property, "hits in free blocks against the copies planted there (a live block's copy "
                      "is not one)", set(want), set(hits))
    assert hits == want
    assert not any(live * bs <= offset < (live + 1) * bs for offset, _ in hits)      # the live file's block: not read
    first = next(h for h in ops.run_free_search(_session(data), opts, lambda m: None).rows)
    assert first["block"] == start and first["disk_offset"] == 1048576 + start * bs + 100
    assert "[Project Aurora budget]" in first["context"]


def test_case_and_hex(planted):
    data, bs, start, *_ = planted
    exact = types.SimpleNamespace(text=[SECRET], hex=[], ignore_case=False, max_bytes=None)
    assert len(list(ops.run_free_search(_session(data), exact, lambda m: None).rows)) == 2   # not the upper-case one
    raw = types.SimpleNamespace(text=[], hex=[SECRET.encode().hex()], ignore_case=False, max_bytes=None)
    assert [h["encoding"] for h in ops.run_free_search(_session(data), raw, lambda m: None).rows] == ["bytes", "bytes"]


def test_limits(planted):
    data, bs, *_ = planted
    opts = types.SimpleNamespace(text=[SECRET], hex=[], ignore_case=True, max_bytes=1)
    result = ops.run_free_search(_session(data), opts, lambda m: None)
    assert list(result.rows) == [] and any("--max-bytes" in n for n in result.notes)
    notes = []
    runs = freesearch.ext_free_runs(extdeleted.Layout(_fs(data), []), [])
    rows = list(freesearch.search(_fs(data).fh, runs, bs, *freesearch.compile_patterns([SECRET], [], True),
                                  max_hits=1, notes=notes))
    assert len(rows) == 1 and any("more than 1 hits" in n for n in notes)
    with pytest.raises(SystemExit, match="no pattern"):
        ops.run_free_search(_session(data), types.SimpleNamespace(text=[], hex=[], ignore_case=False, max_bytes=None),
                            lambda m: None)


def test_windows_split_a_long_run_and_still_find_a_match_across(planted, monkeypatch):
    data, bs, start, across, _ = planted
    monkeypatch.setattr(freesearch, "WINDOW", bs)            # a window per block: the match across must still be found
    opts = types.SimpleNamespace(text=[SECRET], hex=[], ignore_case=False, max_bytes=None)
    assert across in {h["offset"] for h in ops.run_free_search(_session(data), opts, lambda m: None).rows}


def test_other_file_systems_are_refused():
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="refs", fs=None), disk=None)
    with pytest.raises(SystemExit, match="ext, NTFS, FAT and exFAT volumes; this volume is refs"):
        ops.run_free_search(session, types.SimpleNamespace(text=["x"], hex=[], ignore_case=False, max_bytes=None),
                            lambda m: None)


def test_the_api_and_cli_take_it():
    from cdexp import cli
    from cdexp.gui import analysis, server

    opts = analysis.Analyses._options("free-search", {"text": ["a b"], "hex": ["4d5a"], "ignore_case": True,
                                                      "max_bytes": 1024})
    assert (opts.text, opts.hex, opts.ignore_case, opts.max_bytes) == (["a b"], ["4d5a"], True, 1024)
    assert "free-search" in server.FEATURES
    args = cli.build_parser().parse_args(["free-search", "d", "--text", "x", "--text", "y", "-i"])
    assert args.func is cli.cmd_free_search and args.text == ["x", "y"] and args.ignore_case


def test_progress_says_the_speed_and_time_left_and_a_cancel_keeps_the_hits_found(planted, monkeypatch):
    """The cdexp MCP server's eval runs of 2026-11-04: free-search gave no idea how long it would take, and a cancelled
    job lost every hit it had found. Each progress line now says the speed and the time left (and "read N of M", which
    the GUI's progress is taken from); a cancelled analysis keeps the rows found before the cancel, marked partial."""
    import time as _time

    from cdexp.gui.analysis import Analyses
    from cdexp.gui.jobs import JobManager
    from cdexp.gui.state import Library

    data, bs, start, across, _ = planted
    monkeypatch.setattr(freesearch, "WINDOW", bs)
    opts = types.SimpleNamespace(text=[SECRET], hex=[], ignore_case=True, max_bytes=None)
    said = []
    list(ops.run_free_search(_session(data), opts, said.append).rows)
    progress = [m for m in said if m.strip().startswith("read ")]
    assert progress and all("MiB/s, about " in m and m.endswith(" left)") for m in progress)
    assert freesearch._duration(30) == "30 s" and freesearch._duration(600) == "10 min"
    assert freesearch._duration(4 * 3600 + 120) == "4 h 2 min"

    class App:
        jobs = JobManager()
        library = Library()

    analyses = Analyses(App())
    holder = {}

    def build(job, log):
        def cancel_after_a_hit(message):
            stored = analyses.results.get(job.id)
            if stored is not None and stored.offsets:          # a hit is stored: cancel at the next progress line
                job.cancel_requested.set()
            log(message)
        holder["job"] = job
        return ops.run_free_search(_session(data), opts, cancel_after_a_hit)

    job = App.jobs.jobs[analyses._run("Free", "free-search", "d", "0", build)["job"]["id"]]
    for _ in range(500):
        if job.status != "running":
            break
        _time.sleep(0.01)
    assert job.status == "cancelled" and job.meta["partial_rows"] >= 1
    page = analyses.page(job.id, {})
    assert page["total"] == job.meta["partial_rows"] < 3 and page["rows"][0]["offset"] == start * bs + 100
    assert page["summary"]["cancelled"] is True
    assert page["summary"]["notes"][0].startswith(f"cancelled: these {page['total']} row(s) are what was found before "
                                                  f"the cancel, not the whole result; it had read ")


class _Unstored(io.BytesIO):
    """An image whose `holes` (offset, length) were never stored: zeros, as sparse.data_ranges is told. It counts
    the bytes read."""

    def __init__(self, data: bytes, holes):
        buf = bytearray(data)
        for at, n in holes:
            buf[at:at + n] = bytes(n)
        super().__init__(bytes(buf))
        self.holes, self.bytes_read = sorted(holes), 0

    def read(self, n=-1):
        data = super().read(n)
        self.bytes_read += len(data)
        return data

    def data_ranges(self, offset, length):
        out, pos, end = [], offset, offset + length
        for at, n in self.holes:
            if at + n <= pos or at >= end:
                continue
            if at > pos:
                out.append((pos, at - pos))
            pos = max(pos, at + n)
        if pos < end:
            out.append((pos, end - pos))
        return out


@pytest.mark.parametrize("seed", range(12))
def test_skipping_what_an_image_never_stored_finds_the_same_hits(seed):
    """Self-serve item 4: free-search skips the zeros of blocks an image never stored, and finds exactly what a
    whole read finds, context included: patterns planted across each hole's edges, UTF-16 ones at odd offsets."""
    import random

    rng = random.Random(seed)
    block, size = 4096, 4 << 20
    data = bytearray(rng.choice([b"x", b"\x00", b"q"]) * size)
    for _ in range(2000):
        at = rng.randrange(size - 64)
        data[at:at + 16] = rng.randbytes(16)
    holes = []
    for _ in range(6):
        at = rng.randrange(0, size - (512 << 10), block)
        holes.append((at, rng.choice([64 << 10, 256 << 10, 512 << 10])))
    holes = [(a, n) for a, n in sorted(holes)]
    words = ["needle", "Kéy", "TOKEN99"]
    for at, n in holes:
        for edge in (at, at + n):
            for word in words:
                for encoding in ("utf-8", "utf-16-le"):
                    raw = word.encode(encoding)
                    for shift in (-len(raw), -len(raw) // 2 - 1, 0, 1):
                        pos = edge + shift + rng.choice([0, 1])
                        if 0 <= pos and pos + len(raw) <= size and not any(a <= pos < a + m or a < pos + len(raw) <= a + m
                                                                            for a, m in holes):
                            data[pos:pos + len(raw)] = raw
    runs = [(0, size // block // 3), (size // block // 3 + 5, size // block - size // block // 3 - 5)]
    regex, names, longest = freesearch.compile_patterns(words, ["dead beef"], ignore_case=True)
    plain = io.BytesIO(bytes(_Unstored(bytes(data), holes).getvalue()))
    sparse_fh = _Unstored(bytes(data), holes)
    want = list(freesearch.search(plain, runs, block, regex, names, longest))
    notes = []
    got = list(freesearch.search(sparse_fh, runs, block, regex, names, longest, notes=notes))
    assert got == want and want
    assert sparse_fh.bytes_read < size - sum(n for _, n in holes) // 2
    assert any("not read: the image never stored" in n for n in notes)


def test_a_pattern_that_matches_zeros_reads_everything():
    """A hex pattern of zero bytes matches the zeros an image never stored: nothing is skipped then."""
    data = b"a" * 8192 + bytes(8192) + b"b" * 8192
    regex, names, longest = freesearch.compile_patterns([], ["00 00 00 00"], ignore_case=False)
    fh = _Unstored(data, [(8192, 8192)])
    notes = []
    got = list(freesearch.search(fh, [(0, 6)], 4096, regex, names, longest, notes=notes))
    want = list(freesearch.search(io.BytesIO(data), [(0, 6)], 4096, regex, names, longest))
    assert got == want and len(got) == 2048 and fh.bytes_read >= len(data)
    assert not any("not read" in n for n in notes)


@pytest.fixture
def opened(tmp_path, monkeypatch):
    """Opens a fixture image, changed first by `change(bytearray)` if given: a cli.Session on its first volume."""
    import argparse

    import fixturecopy

    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")

    def make(name, change=None):
        image = tmp_path / f"{len(list(tmp_path.iterdir()))}-{name.removesuffix('.gz')}"
        fixturecopy.gunzip(name, image)
        if change:
            with open(image, "r+b") as fh:
                change(fh)
        return cli.Session(argparse.Namespace(disk=str(image), volume="auto", rebuild=False))
    return make


def _hits(session, text):
    opts = types.SimpleNamespace(text=[text], hex=[], ignore_case=False, max_bytes=None)
    result = ops.run_free_search(session, opts, lambda m: None)
    return list(result.rows), result


@pytest.mark.parametrize("name, kind", [("ntfs-meta.img.gz", "ntfs"), ("fat32-test.img.gz", "fat"), ("exfat.img.gz", "exfat")])
def test_ntfs_fat_and_exfat_free_space(opened, name, kind):
    """The free ranges hold none of the live files' data (found in the image by its bytes, not by cdexp's extents),
    and a phrase is found in free clusters, over a cluster's edge too, and never in a live file's."""
    from cdexp import files

    session = opened(name)
    volume = session.volume
    assert volume.fs_type == kind
    ranges, block_of = freesearch.free_space(volume, [])
    assert ranges == sorted(ranges) and all(a + n < b for (a, n), (b, _) in zip(ranges, ranges[1:]))
    volume.fh.seek(0)
    raw = volume.fh.read(volume.size)
    free = [(a, a + n) for a, n in ranges]
    assert 0 < sum(b - a for a, b in free) < volume.size and free[-1][1] <= volume.size
    placed = []
    for row in session.index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND size >= 20"):
        piece = b"".join(files.stream(volume, session.disk, row))[:4096]
        if len(set(piece)) > 5 and raw.count(piece) == 1:
            placed.append(raw.index(piece))
    assert placed and not any(a <= at < b for at in placed for a, b in free), placed

    unit = volume.fs.cluster_size
    start, end = next((a, b) for a, b in free if b - a >= 4 * unit)
    inside, across, live = start + 10, start + 2 * unit - 5, placed[0]

    def plant(fh):
        for at in (inside, across, live):
            fh.seek(volume.offset + at)
            fh.write(SECRET.encode())
    hits, result = _hits(opened(name, plant), SECRET)
    assert [h["offset"] for h in hits] == [inside, across]
    assert [h["block"] for h in hits] == [block_of(start), block_of(start) + 1]
    assert [h["disk_offset"] for h in hits] == [volume.offset + inside, volume.offset + across]
    assert not any("ext-deleted" in n for n in result.notes)


def test_a_fat_entry_overwritten_is_searched_and_an_exfat_bitmap_not_read_is_refused(opened):
    import struct

    from cdexp import fatdeleted

    session = opened("fat32-test.img.gz")
    volume, fs = session.volume, session.volume.fs
    cluster = next(c for c in fatdeleted.free_clusters(fs) if c > 100)
    fat = volume.offset + fs.bpb.BPB_RsvdSecCnt * fs.sector_size
    copies, size = fs.bpb.BPB_NumFATs, (fs.bpb.BPB_FATSz16 or fs.bpb_ext.BPB_FATSz32) * fs.sector_size
    at = fatdeleted.cluster_offset(fs, cluster)

    def overwrite(fh):
        for copy in range(copies):
            fh.seek(fat + copy * size + 4 * cluster)
            fh.write(struct.pack("<I", 0x0ABCDEF0))
        fh.seek(volume.offset + at)
        fh.write(SECRET.encode())
    hits, result = _hits(opened("fat32-test.img.gz", overwrite), SECRET)
    assert [h["offset"] for h in hits] == [at] and hits[0]["block"] == cluster
    assert any(n.startswith("1 clusters whose FAT entry was overwritten") for n in result.notes)

    session = opened("exfat.img.gz")
    session.volume.fs._bitmap_at = None
    with pytest.raises(SystemExit, match="allocation bitmap cannot be read: what is free is not known"):
        _hits(session, SECRET)


def test_a_bitmap_cut_short_is_said_and_an_empty_one_refused(opened):
    """The commit security review of the four file systems' free space: a $Bitmap or exFAT bitmap that ends too soon
    left the rest of the volume out with no word, and exFAT's cluster count was believed whatever it said."""
    volume = opened("ntfs-meta.img.gz").volume
    notes: list = []
    whole, _ = freesearch.free_space(volume, notes)
    assert notes == []
    clusters, bitmap = volume.size // volume.fs.cluster_size, volume.fs.mft.get("$Bitmap").open().read()

    def with_bitmap(raw):
        entry = types.SimpleNamespace(open=lambda: io.BytesIO(raw))
        fs = types.SimpleNamespace(cluster_size=volume.fs.cluster_size, mft=types.SimpleNamespace(get=lambda name: entry))
        return types.SimpleNamespace(fs=fs, fs_type="ntfs", size=volume.size)
    short, _ = freesearch.free_space(with_bitmap(bitmap[:300]), notes)
    assert sum(n for _, n in short) < sum(n for _, n in whole)
    assert notes == [f"$Bitmap ends before the volume does: its last {clusters - 2400} of {clusters} clusters are not "
                     f"searched, as whether they are free is not known"]
    with pytest.raises(ValueError, match="Bitmap cannot be read: what is free is not known"):
        freesearch.free_space(with_bitmap(b""), [])

    volume, notes = opened("exfat.img.gz").volume, []
    fs = volume.fs
    whole, _ = freesearch.free_space(volume, notes)
    assert notes == [] and fs.has_bitmap()
    count, fs.cluster_count = fs.cluster_count, 0xFFFFFFF0        # no such volume: only what it can hold is looked at
    held = (volume.size - fs.heap) // fs.cluster_size
    larger, _ = freesearch.free_space(volume, notes)
    assert larger[:-1] == whole[:-1] and larger[-1][0] + larger[-1][1] <= volume.size
    assert notes == []                                            # nor are the clusters it does not hold missed
    fs.cluster_count, fs._bitmap, notes = count, fs._bitmap[:100], []
    freesearch.free_space(volume, notes)
    assert notes == [f"the allocation bitmap ends before the volume does: its last {min(count, held) - 800} of "
                     f"{min(count, held)} clusters are not searched, as whether they are free is not known"]


def test_an_ext_block_bitmap_cut_short_is_said(planted, monkeypatch):
    real = extdeleted.Layout._bitmap
    monkeypatch.setattr(extdeleted.Layout, "_bitmap", lambda self, kind, group: (real(self, kind, group) or b"")[:8] or None)
    notes: list = []
    freesearch.ext_free_runs(extdeleted.Layout(_fs(planted[0]), []), notes)
    assert any(n.startswith("block bitmaps cut short: ") for n in notes)


@pytest.mark.parametrize("seed", range(20))
def test_bit_runs_are_the_clear_bits(seed):
    import random
    rng = random.Random(seed)
    bitmap = bytes(rng.choice((0, 0, 0xFF, 0xFF, rng.randrange(256))) for _ in range(40))
    count = rng.randrange(330)
    free = [n for first, k in freesearch._bit_runs(bitmap, count) for n in range(first, first + k)]
    assert free == [b for b in range(min(count, 320)) if not bitmap[b // 8] >> b % 8 & 1]
