"""A map of a volume's non-zero ranges (cdexp/nonzero.py; `cdexp nonzero-map`), the MCP server's round r1109 ask:
runs of at least min_run bytes, joined across shorter zero gaps, in blocks of `granularity`; at most max_runs, with
where to go on from."""

import contextlib
import io
import json
import time

import pytest
from workcount import at_most

from cdexp import cli, nonzero
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

K = 4096


def _scan(data, **kw):
    found = list(nonzero.scan(io.BytesIO(data), len(data), **kw))
    return found[:-1], found[-1]


def _image():
    """8 MiB: a 2 MiB run at 1 MiB with a 64 KiB zero gap inside; a lone 4 KiB block at 5 MiB; data to the end from
    7 MiB less one block."""
    data = bytearray(8 << 20)
    data[1 << 20:3 << 20] = b"\xaa" * (2 << 20)
    data[2 << 20:(2 << 20) + (64 << 10)] = bytes(64 << 10)
    data[(5 << 20) + 100] = 1
    data[(7 << 20) - K:] = b"\x55" * ((1 << 20) + K)
    return bytes(data)


def test_runs_join_across_short_gaps_and_short_runs_are_counted():
    runs, totals = _scan(_image())
    assert runs == [(1 << 20, 2 << 20), ((7 << 20) - K, (1 << 20) + K)]          # the gap inside the first is joined
    assert (totals["runs"], totals["small_runs"], totals["small_bytes"]) == (2, 1, K)
    assert totals["scanned_to"] == 8 << 20 and not totals["truncated"]
    assert totals["run_bytes"] == (3 << 20) + K
    # a smaller min_run lists the lone block, and splits nothing more (the gap is 64 KiB, under 1 MiB and over 16 KiB)
    runs, totals = _scan(_image(), min_run=16 << 10, granularity=K)
    assert [r for r in runs if r[1] == K] == [] and totals["small_runs"] == 1    # 4 KiB is still under 16 KiB
    assert len(runs) == 3 and runs[0] == (1 << 20, 1 << 20)                     # the 64 KiB gap now splits the run
    runs, _ = _scan(_image(), min_run=K)
    assert (5 << 20, K) in runs


def test_the_run_limit_says_where_to_go_on():
    runs, totals = _scan(_image(), max_runs=1)
    assert runs == [(1 << 20, 2 << 20)] and totals["truncated"]
    assert totals["next_offset"] == (7 << 20) - K
    # what was read is not where the map stops: the piece that held the cut run was read whole (asked by the MCP
    # server, 2026-11-12, for its pace)
    assert totals["scanned_to"] == (7 << 20) - K and totals["bytes_read"] == 8 << 20
    assert _scan(_image())[1]["bytes_read"] == 8 << 20 and _scan(_image(), start=4 << 20)[1]["bytes_read"] == 4 << 20
    rest, after = _scan(_image(), start=totals["next_offset"])
    assert rest == [((7 << 20) - K, (1 << 20) + K)] and not after["truncated"]
    assert _scan(bytes(1 << 20))[0] == [] and _scan(b"")[1]["runs"] == 0


def test_options_are_checked_and_zeros_are_fast():
    for bad in (dict(granularity=1000), dict(granularity=256), dict(min_run=512), dict(start=100),
                dict(start=1 << 30)):
        with pytest.raises(ValueError):
            _scan(bytes(1 << 20), **bad)
    # a piece that is all zeros is passed over whole: looked at block by block it is 65,536 blocks. A count, not a
    # time: that took 0.3 s here, far inside the 10 seconds this was
    with at_most(5_000, nonzero):
        _scan(bytes(256 << 20))


def test_the_command_and_the_job_on_a_volume(env, tmp_path, capsys, server):  # noqa: F811
    """A raw image with no partition table or file system: the whole disk as volume at:0, no index needed."""
    image = tmp_path / "blank.img"
    image.write_bytes(_image())
    cli.main(["nonzero-map", "-v", "at:0", "--format", "json", str(image)])
    out = capsys.readouterr()
    rows = [json.loads(line) for line in out.out.splitlines()]
    assert [(r["offset"], r["length"], r["disk_offset"]) for r in rows] == [
        (1 << 20, 2 << 20, 1 << 20), ((7 << 20) - K, (1 << 20) + K, (7 << 20) - K)]
    assert "1 shorter run(s) (4096 bytes) are not listed" in out.err
    with pytest.raises(SystemExit, match="granularity must be a power of two"):
        cli.main(["nonzero-map", "-v", "at:0", "--granularity", "1000", str(image)])
    server.json("POST", "/api/disks", {"name": "z", "url": str(image)}, expect=201)
    job = server.json("POST", vol_url("z", "at:0", "analysis/nonzero-map"), {"max_runs": 1}, expect=202)["job"]
    done = server.wait_job(job["id"])
    assert done["status"] == "done"
    server.json("POST", vol_url("z", "at:0", "analysis/nonzero-map"), {"min_run": True}, expect=400)
    # option errors are a 400 at once, not a job that starts and fails (asked by the MCP server, 2026-11-12)
    for bad, why in (({"granularity": 3000}, "granularity must be a power of two"),
                     ({"granularity": "0x100"}, "granularity must be a power of two"),
                     ({"min_run": 512}, "min_run must be at least the granularity"),
                     ({"granularity": 8192, "min_run": 4096}, "min_run must be at least"),
                     ({"start": 100}, "start must be a multiple of the granularity (4096)"),
                     ({"start": 4096, "granularity": 8192, "min_run": 8192}, "start must be a multiple")):
        refused = server.json("POST", vol_url("z", "at:0", "analysis/nonzero-map"), bad, expect=400)
        assert why in refused["error"] and refused["code"] == "bad_request", bad
    # a start past the end needs the volume: still the job's to say
    job = server.json("POST", vol_url("z", "at:0", "analysis/nonzero-map"), {"start": 1 << 40}, expect=202)["job"]
    late = server.wait_job(job["id"])
    assert late["status"] == "error" and "within the volume's" in late["message"]


def test_counts_resume_exactly_and_a_short_read_is_said():
    """The adversarial review of 2026-11-12: nonzero_blocks counted the blocks of the run the limit stopped at, so the
    sum over resumed scans was too high; a read that ended early ended the scan with nothing said; and the note named
    the limit asked for, not the one applied."""
    import random

    rng = random.Random(7)
    for _ in range(40):
        data = bytearray(64 * K)
        for block in rng.sample(range(64), rng.randint(1, 20)):
            data[block * K] = 1
        whole = _scan(bytes(data), min_run=K)[1]
        at, blocks, runs = 0, 0, 0
        while True:
            got, totals = _scan(bytes(data), min_run=K, max_runs=1, start=at)
            blocks, runs = blocks + totals["nonzero_blocks"], runs + len(got)
            if not totals["truncated"]:
                break
            at = totals["next_offset"]
        assert (blocks, runs) == (whole["nonzero_blocks"], whole["runs"])

    class Short(io.BytesIO):
        def read(self, n=-1):
            return super().read(max(0, min(n, 40 * 1024 - self.tell())))        # nothing past 40 KiB
    found = list(nonzero.scan(Short(b"\x01" * (256 << 10)), 256 << 10, min_run=K))
    assert found[-1]["read_ended_early"] and found[-1]["scanned_to"] < 256 << 10
    assert _scan(bytes(K), max_runs=0)[1]["max_runs"] == 1 and _scan(bytes(K), max_runs=10 ** 9)[1]["max_runs"] == 100_000


def test_a_job_says_how_long_its_reads_waited_out_an_outage(env, tmp_path, server, monkeypatch):  # noqa: F811
    """outage_waited_seconds, in the result's summary and the job: the clock's time with a read waiting, two reads
    of one outage counted once; absent from a job that never waited (asked by the MCP server, 2026-11-12)."""
    import threading
    import time

    from cdexp import nonzero
    from cdexp.gui import state as gui_state

    waits = gui_state.Waits()
    assert waits.waited() == 0
    def wait(seconds):
        waits("the disk's source did not answer")
        time.sleep(seconds)
        waits(None)
    threads = [threading.Thread(target=wait, args=(0.3,)) for _ in range(2)]
    [t.start() for t in threads], [t.join() for t in threads]
    assert 0.3 <= waits.waited() < 0.55                      # not 0.6: the two waited together
    waits("again")
    time.sleep(0.1)
    assert waits.waited() >= 0.4                              # a wait still going on counts

    image = tmp_path / "blank.img"
    image.write_bytes(_image())
    server.json("POST", "/api/disks", {"name": "w", "url": str(image)}, expect=201)
    job = server.json("POST", vol_url("w", "at:0", "analysis/nonzero-map"), {}, expect=202)["job"]
    assert "outage_waited_seconds" not in server.wait_job(job["id"])
    real = nonzero.scan

    def slow(*args, **kwargs):
        mine = gui_state._WAITS["w"][-1]
        mine("the disk's source did not answer")
        time.sleep(0.25)
        mine(None)
        return real(*args, **kwargs)
    monkeypatch.setattr(nonzero, "scan", slow)
    job = server.json("POST", vol_url("w", "at:0", "analysis/nonzero-map"), {}, expect=202)["job"]
    done = server.wait_job(job["id"])
    assert done["status"] == "done" and 0.2 <= done["outage_waited_seconds"] < 2
    assert "source_waiting" not in done
    features = server.json("GET", "/api/info")["features"]
    assert "outage-waited-seconds" in features and "nonzero-bytes-read" in features


def test_live_says_how_much_of_a_run_is_in_live_files(env, fat_image, capsys, server, tmp_path):  # noqa: F811
    """Asked by the MCP server (2026-11-12): the map alone cannot tell a live file's data from what nothing accounts
    for. /big.bin (3 MiB and 123 bytes) is the one run of the FAT fixture at this run size."""
    cli.main(["nonzero-map", "--live", "--min-run", "65536", "--format", "json", str(fat_image)])
    out = capsys.readouterr()
    (row,) = [json.loads(line) for line in out.out.splitlines()]
    size = 3 * 1024 * 1024 + 123
    assert size <= row["live_bytes"] <= row["length"] and row["live_bytes"] - size < 65536
    # and where: the parts in no live file, which with the live bytes make up the run exactly
    holes = [tuple(map(int, part.split("+"))) for part in row["not_live"].split(";") if part]
    assert len(holes) == row["not_live_ranges"] and sum(n for _, n in holes) == row["length"] - row["live_bytes"]
    assert all(row["offset"] <= o and o + n <= row["end"] and n > 0 for o, n in holes)
    assert holes == sorted(holes) and all(a + n <= b for (a, n), (b, _) in zip(holes, holes[1:]))
    assert "are in no live file" in out.err
    cli.main(["nonzero-map", "--min-run", "65536", "--format", "json", str(fat_image)])
    plain = json.loads(capsys.readouterr().out.splitlines()[0])
    assert plain["live_bytes"] is None and plain["not_live"] is None and plain["not_live_ranges"] is None
    import shutil

    fresh = tmp_path / "fresh.img"          # a copy the command above did not index
    shutil.copy(fat_image, fresh)
    server.json("POST", "/api/disks", {"name": "l", "url": str(fresh)}, expect=201)
    label = server.json("GET", "/api/disks/l")["volumes"][0]["label"]
    url = vol_url("l", label, "analysis/nonzero-map")
    assert server.json("POST", url, {"live": True}, expect=409)["code"] == "not_indexed"
    assert server.json("POST", url, {"live": "yes"}, expect=400)["code"] == "bad_request"
    job = server.json("POST", vol_url("l", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    done = server.wait_job(server.json("POST", url, {"live": True, "min_run": 65536}, expect=202)["job"]["id"])
    assert done["status"] == "done" and "nonzero-live" in server.json("GET", "/api/info")["features"]


def test_live_counts_an_ext_folders_own_blocks(env, tmp_path, capsys):  # noqa: F811
    """Checked against dissect.extfs's own walk of the ext4 fixture (2026-11-12): its live files and folders hold 22
    non-zero blocks of 1 KiB. The map had given 4,096 bytes, the four files alone: a folder's blocks had no owner."""
    import gzip
    import io
    from pathlib import Path

    from dissect.extfs import ExtFS

    data = gzip.decompress((Path(__file__).parent / "fixtures" / "linux-ext4.img.gz").read_bytes())
    image = tmp_path / "ext4.img"
    image.write_bytes(data)
    fs = ExtFS(io.BytesIO(data))
    blocks = {b for start, count in fs.root.dataruns() for b in range(start, start + count)}

    def walk(node, depth=0):
        for name, child in node.listdir().items():
            if name in (".", ".."):
                continue
            blocks.update(b for start, count in child.dataruns() if start is not None
                          for b in range(start, start + count))
            if child.filetype == 0x4000 and depth < 8:
                walk(child, depth + 1)
    walk(fs.root)
    bs = fs.block_size
    want = sum(bs for b in blocks if data[b * bs:(b + 1) * bs].strip(b"\0"))
    cli.main(["nonzero-map", "--live", "--min-run", str(bs), "--granularity", str(bs), "--max-runs", "100000",
              "--format", "json", str(image)])
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert want == 22 * 1024 and sum(r["live_bytes"] for r in rows) == want


def test_live_is_not_given_where_no_file_can_be_located(env, fat_image, capsys, monkeypatch):  # noqa: F811
    """Found on the APFS test image (2026-11-12): its reader gives no file's place on the volume, and every run read
    "0 live", the opposite of what is known. With no extent in the table, live_bytes is not given, and said."""
    import sqlite3

    from cdexp import owner

    image = fat_image
    real = owner.build

    def empty(volume, index, log=lambda m: None):
        path = real(volume, index, log)
        db = sqlite3.connect(path)
        db.execute("DELETE FROM extents")
        db.commit()
        db.close()
        return path
    monkeypatch.setattr(owner, "build", empty)
    cli.main(["nonzero-map", "--live", "--min-run", "65536", "--format", "json", str(image)])
    out = capsys.readouterr()
    rows = [json.loads(line) for line in out.out.splitlines()]
    assert rows and all(r["live_bytes"] is None and r["not_live"] is None for r in rows)
    assert "live_bytes is not given: no file of this volume could be located on it" in out.err


def test_apfs_files_have_places_live_bytes_owners_and_allocated(env, tmp_path, capsys):  # noqa: F811
    """APFS gave no file's place on the volume (TODO, 2026-11-12): allocated was null, owner named nothing and the
    map's live_bytes was withheld. From the file extent records now. The check that does not lean on them: each
    file's extents, read from the volume, are its bytes exactly (a clone's shared ones, a sparse file's holes as
    zeros), on a test image macOS made."""
    import lzma
    import tarfile
    from pathlib import Path

    from cdexp import files
    from cdexp.disk import volumes

    with lzma.open(Path(__file__).parent / "fixtures" / "apfs-clones.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(tmp_path, filter="data")
    image = str(tmp_path / "apfs-clones.dmg")
    disk = cli.open_any(image)
    volume = next(v for v in volumes(disk) if v.fs_type == "apfs")
    unit, placed, blocks = None, {}, set()
    for entry in volume.fs.entries():
        if entry.kind != "file" or not entry.size:
            continue
        row = {"kind": "file", "size": entry.size, "ref": entry.ref, "path": entry.path, "deleted": 0}
        fh, runs, unit = files.open_entry(volume, row)
        assert runs, entry.path
        whole = b""
        for start, count in runs:
            if start is None:
                whole += bytes(count * unit)
                continue
            volume.fh.seek(start * unit)
            whole += volume.fh.read(count * unit)
            blocks.update(range(start, start + count))
        assert whole[:entry.size] == fh.read(), entry.path
        assert files.allocated_bytes(volume, row) == sum(n for s, n in runs if s is not None) * unit
        placed[entry.path] = runs
    assert any(start is None for runs in placed.values() for start, _ in runs)     # a sparse file's hole
    label = volume.label

    # owner: an offset inside a file's first extent names it
    path, runs = next((p, r) for p, r in sorted(placed.items()) if r[0][0] is not None)
    cli.main(["owner", "-v", label, "--format", "json", image, str(runs[0][0] * unit + 10)])
    said = capsys.readouterr().out
    assert path in said, said[:500]

    # nonzero-map --live: the non-zero blocks of the live files' extents, each counted once
    volume.fh.seek(0)
    want = 0
    for block in blocks:
        volume.fh.seek(block * unit)
        want += unit if volume.fh.read(unit).strip(b"\0") else 0
    cli.main(["nonzero-map", "-v", label, "--live", "--min-run", str(unit), "--granularity", str(unit),
              "--max-runs", "100000", "--format", "json", image])
    out = capsys.readouterr()
    rows = [json.loads(line) for line in out.out.splitlines()]
    assert want > 0 and sum(r["live_bytes"] for r in rows) == want
    assert "live_bytes is not given" not in out.err


def _live_total(image, label) -> int:
    import contextlib
    import io

    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        cli.main(["nonzero-map", "-v", label, "--live", "--min-run", "512", "--granularity", "512",
                  "--max-runs", "1000000", "--format", "json", str(image)])
    return sum(json.loads(line)["live_bytes"] for line in out.getvalue().splitlines())


def _nonzero_in(data: bytes, spans) -> int:
    covered = set()
    for start, end in spans:
        covered.update(range(start // 512, -(-end // 512)))
    return sum(512 for sector in covered if data[sector * 512:(sector + 1) * 512].strip(b"\0"))


@pytest.mark.parametrize("name", ["fat32-test.img.gz", "fat16-zip.img.gz", "fat32-cloud.img.gz"])
def test_live_counts_a_fat_folders_own_clusters(env, tmp_path, name):  # noqa: F811
    """FAT folders' clusters counted as in no live file (TODO, 2026-11-12). Checked against dissect.fat's own walk:
    each live file's runs and each folder's FAT chain, and FAT16's fixed root region. The code before gave 3,146,752,
    18,944 and 2,560 bytes where these give 3,148,288, 19,456 and 13,824."""
    import gzip
    import io
    from pathlib import Path

    from dissect.fat import fat as dfat

    from cdexp.disk import volumes

    image = tmp_path / name[:-3]
    image.write_bytes(gzip.decompress((Path(__file__).parent / "fixtures" / name).read_bytes()))
    volume = next(v for v in volumes(cli.open_any(str(image))) if v.fs_type == "fat")
    volume.fh.seek(0)
    data = volume.fh.read(volume.size)
    fs = dfat.FATFS(io.BytesIO(data))
    base, size = fs.first_data_sector * fs.sector_size, fs.cluster_size

    def chain(first):
        return [(base + (c - 2) * size, base + (c - 1) * size) for c in fs.fat.chain(first)]
    if fs.bpb.BPB_RootEntCnt:
        start = (fs.bpb.BPB_RsvdSecCnt + fs.fat_size * fs.bpb.BPB_NumFATs) * fs.sector_size
        spans = [(start, start + fs.bpb.BPB_RootEntCnt * 32)]
    else:
        spans = chain(fs.bpb_ext.BPB_RootClus)

    def walk(folder, depth=0):
        for entry in folder.iterdir():
            if entry.name in (".", "..") or not entry.cluster:
                continue
            if entry.is_directory():
                spans.extend(chain(entry.cluster))
                if depth < 16:
                    walk(entry, depth + 1)
            else:
                spans.extend((base + s * size, base + (s + n) * size) for s, n in entry.dataruns())
    walk(fs.root)
    assert _live_total(image, volume.label) == _nonzero_in(data, spans) > 0


@pytest.mark.parametrize("name", ["exfat.img.gz", "exfat-macos.img.gz", "exfat-windows.vhd.gz",
                                  "exfat-deleted-dirs.img.gz"])
def test_live_counts_an_exfat_folders_own_clusters(env, tmp_path, name):  # noqa: F811
    """The same on exFAT, against a walk of the exFAT reader's own listing (not the index or the extent table): each
    live entry's clusters, and the root's chain. The code before gave 292,352, 552,448, 516,608 and 5,120 bytes where
    these give 334,848, 562,688, 522,752 and 7,168."""
    import gzip
    from pathlib import Path

    from cdexp.disk import volumes

    image = tmp_path / name[:-3]
    image.write_bytes(gzip.decompress((Path(__file__).parent / "fixtures" / name).read_bytes()))
    volume = next(v for v in volumes(cli.open_any(str(image))) if v.fs_type == "exfat")
    fs = volume.fs
    volume.fh.seek(0)
    data = volume.fh.read(volume.size)
    spans = [(fs.cluster_offset(c), fs.cluster_offset(c) + fs.cluster_size) for c in fs._chain(fs.root_cluster)]

    def walk(folder, depth=0):
        for entry in fs.directory(folder):
            if entry.deleted:
                continue
            spans.extend((offset, offset + length) for offset, length in fs.runs(entry))
            if entry.is_dir and depth < 16:
                walk(entry, depth + 1)
    walk(None)
    assert _live_total(image, volume.label) == _nonzero_in(data, spans) > 0


def test_find_shared_names_a_clones_shared_bytes_and_a_job_gives_its_busy_time(server, tmp_path):  # noqa: F811
    """Asked by the MCP server (2026-11-12): what of a file's extents other live files hold too, so a clone's bytes
    count once in what a diff reads. On the APFS clone image macOS made, against the files' own extents; and a job's
    busy_seconds, its time less its reads' waits."""
    import lzma
    import tarfile
    from pathlib import Path

    from cdexp import files
    from cdexp.disk import volumes

    with lzma.open(Path(__file__).parent / "fixtures" / "apfs-clones.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(tmp_path, filter="data")
    image = str(tmp_path / "apfs-clones.dmg")
    volume = next(v for v in volumes(cli.open_any(image)) if v.fs_type == "apfs")
    blocks, unit = {}, None
    for entry in volume.fs.entries():
        if entry.kind == "file" and entry.size:
            row = {"kind": "file", "size": entry.size, "ref": entry.ref, "path": entry.path, "deleted": 0}
            _, runs, unit = files.open_entry(volume, row)
            blocks[entry.path] = {b for start, count in runs if start is not None for b in range(start, start + count)}
    want = {path: (len(mine & set().union(*(o for p, o in blocks.items() if p != path))) * unit,
                   sorted(p for p, o in blocks.items() if p != path and o & mine)) for path, mine in blocks.items()}
    assert want["/orig.bin"][1] and "/clone.bin" in want["/orig.bin"][1]        # the image has what is tested

    server.json("POST", "/api/disks", {"name": "c", "url": image}, expect=201)
    label = volume.label
    job = server.json("POST", vol_url("c", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    assert {"find-shared", "job-busy-seconds"} <= set(server.json("GET", "/api/info")["features"])
    url = vol_url("c", label, "find", pattern="*", shared=1)
    assert server.json("GET", url, expect=409)["code"] == "extents_not_built"
    done = server.wait_job(server.json("POST", vol_url("c", label, "analysis/owner"), {"offsets": [0]},
                                       expect=202)["job"]["id"])
    assert done["status"] == "done"
    assert 0 <= done["busy_seconds"] <= done["finished"] - done["started"] + 0.1
    assert "outage_waited_seconds" not in done
    found = {r["path"]: r for r in server.json("GET", url) if not r.get("stream")}     # not its attributes' rows
    for path, (shared_bytes, others) in want.items():
        got = found[path]
        assert (got["shared_bytes"], got["shared_with"], got["shared_with_more"]) == (shared_bytes, others[:5], 0), got
        assert got["shared_cut"] is False
    folder = next(r for r in found.values() if r["kind"] == "dir")
    assert folder["shared_bytes"] is None and folder["shared_with"] is None
    assert folder["shared_cut"] is None
    from cdexp import owner as owner_module          # past the limit: cut, and said
    limit = owner_module.MAX_SHARED_EXTENTS
    owner_module.MAX_SHARED_EXTENTS = 1
    try:
        cut = {r["path"]: r for r in server.json("GET", url) if not r.get("stream")}["/orig.bin"]
    finally:
        owner_module.MAX_SHARED_EXTENTS = limit
    assert cut["shared_cut"] is True and cut["shared_bytes"] <= want["/orig.bin"][0]
    assert "find-shared-cut" in server.json("GET", "/api/info")["features"]
    listed = {r["path"]: r for r in server.json("GET", vol_url("c", label, "ls", path="/", shared=1))}
    assert listed["/orig.bin"]["shared_with"] == want["/orig.bin"][1]
    assert "shared_bytes" not in server.json("GET", vol_url("c", label, "find", pattern="*"))[0]


def test_the_cli_find_gives_allocated_and_shared_as_the_api_does(tmp_path, monkeypatch, capsys):
    """`find --allocated --shared` (2026-11-19: the API had both, the CLI neither). On the APFS clone image macOS
    made, against the files' own extents: the extent table is built when it is not, and a clone names its original."""
    import lzma
    import tarfile
    from pathlib import Path

    from cdexp import files
    from cdexp.disk import volumes

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    with lzma.open(Path(__file__).parent / "fixtures" / "apfs-clones.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(tmp_path, filter="data")
    image = str(tmp_path / "apfs-clones.dmg")
    volume = next(v for v in volumes(cli.open_any(image)) if v.fs_type == "apfs")
    blocks, sizes, unit = {}, {}, None
    for entry in volume.fs.entries():
        if entry.kind == "file" and entry.size:
            row = {"kind": "file", "size": entry.size, "ref": entry.ref, "path": entry.path, "deleted": 0}
            _, runs, unit = files.open_entry(volume, row)
            blocks[entry.path] = {b for start, count in runs if start is not None for b in range(start, start + count)}
    for path, mine in blocks.items():
        sizes[path] = len(mine) * unit
    cli.main(["find", image, "-v", volume.label, "*.bin", "--allocated", "--shared"])
    said = capsys.readouterr()
    assert "building the volume's extent table" in said.err
    import re

    lines = {m[1]: line for line in said.out.splitlines() if (m := re.match(r"\S+\s+\S+\s+(\S+)", line))
             and m[1] in blocks}
    assert "/orig.bin" in lines and "/clone.bin" in lines
    for path, line in lines.items():
        assert f"[allocated: {cli._size(sizes[path])}]" in line, line
        others = sorted(p for p, o in blocks.items() if p != path and o & blocks[path])
        if others:
            shared = len(blocks[path] & set().union(*(blocks[p] for p in others))) * unit
            assert f"[shared: {cli._size(shared)} with " in line and all(p in line.split("[shared:")[1] for p in others)
        else:
            assert "[shared:" not in line, line
    cli.main(["find", image, "-v", volume.label, "*.bin", "--shared"])     # built: not again
    again = capsys.readouterr()
    assert "building" not in again.err and "[allocated:" not in again.out and "[shared:" in again.out


def test_a_waiting_job_says_how_long_is_left_of_its_wait():
    """Asked by the MCP server (2026-11-12): a running job's source_waiting named the wait's length, not what was
    left of it. source_waiting_left gives the seconds until the soonest waiting read tries again, as a 503's
    retry_after does; none when nothing waits."""
    import threading
    import time

    from cdexp.gui import server as gui_server
    from cdexp.gui.jobs import Job
    from cdexp.gui.state import Waits

    job = Job("1", "analysis", "t")
    job.waits = waits = Waits()
    assert "source_waiting_left" not in job.to_json()
    waits.ends_in(30)
    waits("a read failed (HTTP 503); waiting 30 s, try 2 of 4")
    job.meta["source_waiting"] = waits.text()
    told = job.to_json()
    assert told["source_waiting"].startswith("a read failed") and 28 <= told["source_waiting_left"] <= 30
    # a second read whose wait ends sooner: the soonest is given
    ended = threading.Event()

    def other():
        waits.ends_in(3)
        waits("another read failed; waiting 3 s")
        ended.wait(5)
        waits(None)

    thread = threading.Thread(target=other)
    thread.start()
    time.sleep(0.2)
    assert job.to_json()["source_waiting_left"] <= 3
    ended.set()
    thread.join()
    waits(None)
    job.meta.pop("source_waiting")
    assert "source_waiting_left" not in job.to_json()
    assert "job-source-waiting-left" in gui_server.FEATURES


@pytest.mark.parametrize("image", ["dmg-hfs-zlib.dmg", "mac-xattrs.tar.xz:hfs-fragmented.dmg", "mac-xattrs.tar.xz:hfs.dmg"])
def test_live_counts_hfs_files_blocks(env, tmp_path, image):  # noqa: F811
    """HFS+ files were not tried with nonzero-map --live (TODO, 2026-11-19). Each file's runs, read from the volume,
    are its bytes (a file macOS compressed into its resource fork excepted: its runs are the compressed bytes on
    disk, fewer than its size), and live_bytes is exactly the non-zero blocks of the files' runs, on images macOS
    made (hfs-fragmented.dmg: 476 files, most in several extents). A file whose data is inside its decmpfs
    attribute has no runs, and the run says so."""
    import lzma
    import tarfile
    from pathlib import Path

    from cdexp import files
    from cdexp.disk import volumes

    fixtures = Path(__file__).parent / "fixtures"
    if ":" in image:
        archive, name = image.split(":")
        with lzma.open(fixtures / archive) as src, tarfile.open(fileobj=src) as tar:
            tar.extractall(tmp_path, filter="data")
        path = str(tmp_path / name)
    else:
        path = str(fixtures / image)
    volume = next(v for v in volumes(cli.open_any(path)) if v.fs_type == "hfs")
    unit, blocks, read, compressed, unplaced = None, set(), 0, 0, 0
    for entry in volume.fs.entries():
        if entry.kind != "file" or not entry.size:
            continue
        row = {"kind": "file", "size": entry.size, "ref": entry.ref, "path": entry.path, "deleted": 0}
        fh, runs, unit = files.open_entry(volume, row)
        if not runs:
            unplaced += 1
            continue
        whole = b""
        for start, count in runs:
            volume.fh.seek(start * unit)
            whole += volume.fh.read(count * unit)
            blocks.update(range(start, start + count))
        if whole[:entry.size] == fh.read():
            read += 1
        else:                       # compressed: fewer bytes on disk than the file holds
            compressed += 1
            assert len(whole) < entry.size, entry.path
    assert read and (image != "mac-xattrs.tar.xz:hfs-fragmented.dmg" or read == 476)
    if image == "mac-xattrs.tar.xz:hfs.dmg":
        assert compressed == 1 and unplaced == 1                            # /large.z, and /small.z in its attribute
    want = 0
    for block in blocks:
        volume.fh.seek(block * unit)
        want += unit if volume.fh.read(unit).strip(b"\0") else 0
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        cli.main(["nonzero-map", "-v", volume.label, "--live", "--min-run", str(unit), "--granularity", str(unit),
                  "--max-runs", "100000", "--format", "json", path])
    assert want > 0 and sum(json.loads(line)["live_bytes"] for line in out.getvalue().splitlines()) == want
    assert ("could not be located" in err.getvalue()) == bool(unplaced)


@pytest.mark.parametrize("name", ["fat32-test.img.gz", "fat16-zip.img.gz", "fat32-cloud.img.gz"])
def test_fat_files_have_their_allocated_bytes(env, tmp_path, name):  # noqa: F811
    """allocated (find, ls, diff-root) was null for every FAT file, found 2026-11-20 by trying each file system: a FAT
    file's clusters are its stream's runlist, not volume runs. Each live file's allocated is now the bytes of its FAT
    chain, checked against dissect.fat's own walk of the chain."""
    import gzip
    import io
    import types
    from pathlib import Path

    from dissect.fat import fat as dfat

    from cdexp import files

    image = tmp_path / name[:-3]
    image.write_bytes(gzip.decompress((Path(__file__).parent / "fixtures" / name).read_bytes()))
    session = cli.Session(types.SimpleNamespace(disk=str(image), volume="auto", rebuild=False))
    volume = session.volume
    volume.fh.seek(0)
    fs = dfat.FATFS(io.BytesIO(volume.fh.read(volume.size)))
    expected = {}

    def walk(folder, path, depth=0):
        for entry in folder.iterdir():
            if entry.name in (".", "..") or entry.is_volume_id():
                continue
            where = f"{path.rstrip('/')}/{entry.name}"
            if entry.is_directory():
                if depth < 16 and entry.cluster:
                    walk(entry, where, depth + 1)
            elif entry.size:
                expected[where.lower()] = sum(n for _, n in entry.dataruns()) * fs.cluster_size
    walk(fs.root, "/")
    got = {row["path"].lower(): files.allocated_bytes(volume, row) for row in session.index.db.execute(
        "SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND size > 0")}
    assert got and got == expected
    session.close()


def test_what_the_image_did_not_store_is_not_read_and_the_map_is_the_same():
    """sparse.data_ranges: a piece the image never stored is zeros by its own map, so it is not read; the runs and
    counts are those of a full read, and bytes_not_stored says how much was left unread."""
    data = bytearray(24 << 20)                          # data at 1 MiB and at 20 MiB; 16 MiB between never stored
    data[1 << 20:2 << 20] = b"\xaa" * (1 << 20)
    data[(20 << 20) + 100] = 1
    data = bytes(data)

    class Stored(io.BytesIO):
        def data_ranges(self, offset, length):          # as a block map gives them: 1 MiB blocks, within the range asked
            return [(max(a, offset), min(a + n, offset + length) - max(a, offset))
                    for a, n in [(1 << 20, 1 << 20), (20 << 20, 1 << 20)] if a < offset + length and a + n > offset]

    full_runs, full = _scan(data, min_run=K)
    found = list(nonzero.scan(Stored(data), len(data), min_run=K, granularity=K))
    runs, totals = found[:-1], found[-1]
    assert runs == full_runs and totals["nonzero_blocks"] == full["nonzero_blocks"]
    assert totals["bytes_read"] + totals["bytes_not_stored"] == len(data) and totals["bytes_not_stored"] == 16 << 20
    assert totals["scanned_to"] == len(data) and not totals["read_ended_early"]


def test_a_volume_past_the_end_of_its_image_file_still_says_the_read_ended_early(tmp_path):
    """A file cut short under a window that is longer: the bytes past its end are not taken for unwritten ones."""
    from cdexp.blob import LocalDisk
    from cdexp.disk import SubFile

    path = tmp_path / "cut.img"
    path.write_bytes(b"\x01" * (8 << 20))
    disk = LocalDisk(str(path))
    try:
        found = list(nonzero.scan(SubFile(disk, 0, 32 << 20), 32 << 20, min_run=K))
        assert found[-1]["read_ended_early"] and found[-1]["scanned_to"] == 8 << 20
    finally:
        disk.close()


@pytest.mark.parametrize("fixture", ["ntfs-meta.img.gz", "linux-ext4.img.gz"])
def test_live_gives_no_live_files_data_as_in_no_file_on_ntfs_and_ext(env, tmp_path, capsys, fixture):
    """--live was checked on FAT only (the MCP server's note, 2026-11-12: try NTFS, ext). Checked by content, not by
    the extent table it is built from: every live file is exported, and none of its 512-byte blocks (but ones of a
    single repeated byte, which anything may hold) is found in what the map says is in no live file."""
    import gzip
    import hashlib
    from pathlib import Path

    image = tmp_path / fixture[:-3]
    image.write_bytes(gzip.decompress((Path(__file__).parent / "fixtures" / fixture).read_bytes()))
    cli.main(["nonzero-map", "--live", "--min-run", "512", "--granularity", "512", "--format", "json", str(image)])
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert rows and all(r["live_bytes"] is not None for r in rows)
    holes = [tuple(map(int, part.split("+"))) for r in rows for part in (r["not_live"] or "").split(";") if part]
    out = tmp_path / "live"
    cli.main(["cp", "-r", "-o", str(out), str(image), "/"])
    capsys.readouterr()
    blocks = set()
    for path in out.rglob("*"):
        if path.is_file() and path.name != "cdexp-manifest.csv":
            data = path.read_bytes()
            for at in range(0, len(data), 512):
                block = data[at:at + 512].ljust(512, b"\0")    # a last part as ext stores it: zeros after
                if block.count(block[:1]) != 512:
                    blocks.add(hashlib.sha256(block).digest())
    assert blocks
    disk = cli.open_any(str(image))
    try:
        volume = cli.get_volume(disk, "0")
        found = []
        for offset, length in holes:
            volume.fh.seek(offset)
            data = volume.fh.read(length)
            first = -offset % 512
            for at in range(first, len(data) - 511, 512):
                if hashlib.sha256(data[at:at + 512]).digest() in blocks:
                    found.append(offset + at)
        if fixture.startswith("ntfs"):
            # NTFS's backup boot sector, the volume's last, repeats $Boot's first sector and is in no file
            assert volume.size - 512 in found
            found.remove(volume.size - 512)
        assert not found, f"live files' blocks given as in no live file, at {found[:5]}"
    finally:
        disk.close()


def test_a_runs_first_bytes_are_typed(env, fat_image, tmp_path, capsys):  # noqa: F811
    """The MCP server's round r1218: nonzero-map's runs in no live file were untyped. Each run's first bytes, and with
    --live each not-live range's, are matched against the formats file-types knows; what begins there, said as such."""
    import shutil

    image = tmp_path / "planted.img"
    shutil.copyfile(fat_image, image)
    size = image.stat().st_size
    at = size - (128 << 10)                 # the volume's last clusters, which no file of the fixture holds
    png = bytes.fromhex("89504e470d0a1a0a0000000d") + b"IHDR" + bytes(range(1, 256)) * 400
    with open(image, "r+b") as fh:
        fh.seek(at)
        fh.write(png[:96 << 10])
    cli.main(["nonzero-map", "--live", "--min-run", "65536", "--format", "json", str(image)])
    out = capsys.readouterr()
    rows = [json.loads(line) for line in out.out.splitlines()]
    planted = next(r for r in rows if r["offset"] <= at - (r["disk_offset"] - r["offset"]) < r["end"])
    skip = at - planted["disk_offset"]     # the volume starts at byte 512: its 4 KiB blocks are not the disk's
    assert planted["live_bytes"] == 0 and 0 < skip < 4096
    assert planted["first_bytes_type"] == f"PNG image (at +{skip})"
    assert planted["not_live_first_bytes"] == f"{planted['offset']}+{planted['length']}: PNG image (at +{skip})"
    big = next(r for r in rows if r is not planted)
    assert "PNG" not in (big["first_bytes_type"] or "")
    assert "what begins there, not what the whole run is" in out.err
