"""diff --hash-estimate (hashplan.py): what a hashed diff would read and fetch, held against what one then does."""

import argparse
import gzip
import http.server
import io
import json
import tarfile
import threading
import zipfile
from pathlib import Path

import pytest
from rangehttp import RangeHandler
from test_diff_options import SEC, _index, _session

from cdexp import blob, cli, files, hashplan, ops

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def own_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")


@pytest.fixture
def reads(monkeypatch):
    """What files.stream gives, (path, bytes) for each file read, and the bytes the remote readers ask for."""
    seen = {"files": [], "fetched": 0}
    stream, request = files.stream, blob.RemoteDisk._request

    def counted(volume, disk, row, *args, **kwargs):
        seen["files"].append(row["path"])
        for data in stream(volume, disk, row, *args, **kwargs):
            seen["bytes"] = seen.get("bytes", 0) + len(data)
            yield data

    def asked(self, method, byte_range, *args, **kwargs):
        if method == "GET" and byte_range:
            seen["fetched"] += byte_range[1] - byte_range[0] + 1
        return request(self, method, byte_range, *args, **kwargs)
    monkeypatch.setattr(files, "stream", counted)
    monkeypatch.setattr(blob.RemoteDisk, "_request", asked)
    return seen


@pytest.fixture
def served():
    """Serve files over HTTP, each at its own name (a set's next part is then not there): a source to fetch from."""
    servers = []

    def serve(path: Path) -> str:
        class Handler(RangeHandler):
            path_on_disk, requests_seen = path, []

            def do_HEAD(self):
                there = self.path == f"/{path.name}"
                self.send_response(200 if there else 404)
                self.send_header("Content-Length", str(path.stat().st_size) if there else "0")
                self.send_header("ETag", f'"{path.name}"')
                self.end_headers()
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_port}/{path.name}"
    yield serve
    for server in servers:
        server.shutdown()
        server.server_close()


def _run(capsys, *args):
    capsys.readouterr()
    cli.main(["diff", *args, "--json"])
    out = capsys.readouterr()
    return json.loads(out.out), out.err


def _moves(tmp_path) -> tuple[Path, Path]:
    with tarfile.open(FIXTURES / "ntfs-moves-windows.tar.xz") as tar:
        tar.extractall(tmp_path, filter="data")
    return tmp_path / "moves-before.vhd", tmp_path / "moves-after.vhd"


@pytest.mark.parametrize("cap, options", [(4096, ["--deleted"]), (None, ["--deleted"]), (1 << 20, []),
                                          (None, ["--exclude", "*copyme*", "--exclude", "*doomed*"])])
def test_a_run_reads_and_fetches_what_the_estimate_said(tmp_path, own_cache, reads, served, capsys, cap, options):
    """Asked by the evaluation rounds: nothing said what a hashed diff would cost before it ran. Two NTFS disks Windows
    changed, over HTTP."""
    args = [*(served(path) for path in _moves(tmp_path)), *options]
    _run(capsys, *args)                         # indexed: only the hashing's own reads are left
    reads.update(files=[], bytes=0, fetched=0)
    rows, said = _run(capsys, *args, "--hash-estimate", *([] if cap is None else ["--hash-max-size", str(cap)]))
    assert reads == {"files": [], "bytes": 0, "fetched": 0}         # it reads no contents
    row = next(r for r in rows if r["max_size"] == cap)
    _run(capsys, *args, "--hash", *([] if cap is None else ["--hash-max-size", str(cap)]))
    certain = row["files_a"] + row["files_b"], row["bytes_a"] + row["bytes_b"]
    assert certain[0] <= len(reads["files"]) <= certain[0] + row["possible_files"]
    assert certain[1] <= reads["bytes"] <= certain[1] + row["possible_bytes"]
    assert certain[0] and row["fetch_unknown_files"] == 0
    assert (row["possible_files"] == 0) == ("*copyme*" in options)      # files only their contents could match
    # the possible files are in the fetch too: at most a page less each, none here being larger
    assert row["fetch_both"] - row["possible_files"] * blob.PAGE <= reads["fetched"] <= row["fetch_both"]
    assert reads["fetched"] > 0
    assert row["fetch_a"] + row["fetch_b"] == row["fetch_both"]     # two sources: no page is both sides'
    assert "an estimate, no file's contents read" in said


@pytest.mark.parametrize("why, kept", [("", True), ("unversioned", False), ("disk full", False), ("too large", False)])
def test_whether_what_is_fetched_is_kept_is_said(tmp_path, own_cache, served, capsys, monkeypatch, why, kept):
    """The MCP server starts a run by itself on the estimate's figure, which holds only where a page is fetched once."""
    from cdexp.analyses import casework

    summaries, table = [], casework._table_csv
    monkeypatch.setattr(casework, "_table_csv", lambda result: (summaries.append(result.summary), table(result)))
    sources = [served(path) for path in _moves(tmp_path)]
    _run(capsys, *sources)
    made = blob.RemoteDisk.__init__

    def init(self, *args, **kwargs):
        made(self, *args, **kwargs)
        if why == "unversioned":
            self.reuse = False
        elif why == "disk full":
            self.store.failed = "No space left on device"
    monkeypatch.setattr(blob.RemoteDisk, "__init__", init)
    if why == "too large":
        monkeypatch.setattr(blob, "MAX_CACHED_PAGES", 0)
    _rows, said = _run(capsys, *sources, "--hash-estimate")
    assert summaries[-1]["fetch_pages_kept"] is kept
    assert ("a page several files share is fetched again for each" in " ".join(said.split())) is not kept
    assert ("a source here is not strongly versioned, so what is read is not kept" in said) is (why == "unversioned")


def test_an_image_inside_is_estimated_as_it_is_then_read(tmp_path, own_cache, reads, served, capsys):
    """Nothing gave per-file sizes for what is inside an inner image: here a VHD in each of two ZIPs."""
    sources = []
    for name, vhd, year in zip(("a.zip", "b.zip"), _moves(tmp_path), (2024, 2025)):
        with zipfile.ZipFile(tmp_path / name, "w", zipfile.ZIP_STORED) as z:
            z.writestr(zipfile.ZipInfo("vm/disk.vhd", date_time=(year, 1, 1, 0, 0, 0)), vhd.read_bytes())
        sources.append(served(tmp_path / name))
    _run(capsys, *sources, "--into-images")
    reads.update(files=[], bytes=0, fetched=0)
    rows, said = _run(capsys, *sources, "--into-images", "--hash-estimate")
    assert reads == {"files": [], "bytes": 0, "fetched": 0}
    whole = {r["where"]: r for r in rows if r["max_size"] is None}
    assert list(whole) == ["(volumes)", "/vm/disk.vhd", "(all)"]
    assert whole["(volumes)"]["files_a"] == 1 and whole["/vm/disk.vhd"]["files_a"] > 10
    for key in ("files_a", "bytes_a", "files_b", "bytes_b", "possible_files", "possible_bytes"):
        assert whole["(all)"][key] == whole["(volumes)"][key] + whole["/vm/disk.vhd"][key]
    under = {r["where"]: r for r in rows if r["max_size"] == 4 << 20}
    assert under["(volumes)"]["files_a"] == 0 and under["(all)"]["files_a"] == whole["/vm/disk.vhd"]["files_a"]
    # the image's file is read whole on both sides, so its own files' pages are fetched with it, not once more
    assert whole["(all)"]["fetch_both"] == whole["(volumes)"]["fetch_both"] > whole["/vm/disk.vhd"]["fetch_both"] > 0
    assert "inside /vm/disk.vhd: volume 0 against 0" in said
    for cap, row in ((4 << 20, under["(all)"]), (None, whole["(all)"])):
        reads.update(files=[], bytes=0, fetched=0)
        _run(capsys, *sources, "--into-images", "--hash", *(["--hash-max-size", str(cap)] if cap else []))
        certain = row["bytes_a"] + row["bytes_b"]
        assert certain <= reads["bytes"] <= certain + row["possible_bytes"]
        if cap:
            assert row["fetch_both"] - row["possible_files"] * blob.PAGE <= reads["fetched"] <= row["fetch_both"]


def test_an_image_that_does_not_open_is_not_estimated_and_said(tmp_path, own_cache, capsys):
    for name, year in (("a.zip", 2024), ("b.zip", 2025)):
        with zipfile.ZipFile(tmp_path / name, "w") as z:
            z.writestr(zipfile.ZipInfo("x.vhd", date_time=(year, 1, 1, 0, 0, 0)), b"no image" * 100)
    rows, said = _run(capsys, str(tmp_path / "a.zip"), str(tmp_path / "b.zip"), "--into-images", "--hash-estimate")
    assert {r["where"] for r in rows} == {"(volumes)"}
    assert "inside /x.vhd: not estimated: " in said
    # local files: nothing is fetched, and no 0 says it was looked at
    assert rows[-1]["fetch_both"] is None and "no remote source was found" in said


def test_an_image_whose_comparison_fails_part_way_is_left_out(tmp_path, own_cache, capsys, monkeypatch):
    """What was counted of it before the failure is not what a run would read."""
    sources = []
    for name, vhd, year in zip(("a.zip", "b.zip"), _moves(tmp_path), (2024, 2025)):
        with zipfile.ZipFile(tmp_path / name, "w", zipfile.ZIP_STORED) as z:
            z.writestr(zipfile.ZipInfo("disk.vhd", date_time=(year, 1, 1, 0, 0, 0)), vhd.read_bytes())
        sources.append(str(tmp_path / name))
    real = hashplan.Place.finish

    def finish(place):
        if place.where == "/disk.vhd":
            assert sum(map(sum, place.counts))
            raise OSError("bad sector")
        real(place)
    monkeypatch.setattr(hashplan.Place, "finish", finish)
    rows, said = _run(capsys, *sources, "--into-images", "--hash-estimate")
    assert {r["where"] for r in rows} == {"(volumes)"} and "not estimated: OSError: bad sector" in said


def test_the_remote_parts_of_a_split_image_are_found(range_server, tmp_path):
    from cdexp import parts

    path = tmp_path / "d"
    path.write_bytes(bytes(1000))
    remote = [blob.RemoteDisk(range_server(path), None) for _ in range(2)]
    found = blob.readers_under(parts.ConcatDisk(remote, ["a", "b"]))
    assert {id(r) for r in found} == {id(r) for r in remote}


def test_the_remote_part_behind_many_others_is_found(range_server, tmp_path):
    """Of a list only the first 64 were looked at: a disk with a remote part behind them passed for a local one."""
    from cdexp import parts

    path = tmp_path / "d"
    path.write_bytes(bytes(1000))
    local = [blob.LocalDisk(str(path)) for _ in range(300)]
    remote = blob.RemoteDisk(range_server(path), None)
    assert blob.readers_found(parts.ConcatDisk([*local, remote], ["p"] * 301)) == ([remote], True)
    for disk in (*local, remote):
        disk.close()


def _estimate(a, b, **opts):
    result = ops.run_diff(a, b, argparse.Namespace(only=None, hash_estimate=True, **opts))
    return list(result.rows), result


def _hashed(monkeypatch, a, b, contents, **opts):
    read = []

    def stream(volume, disk, row):
        read.append((volume.label, row["path"]))
        return iter([contents.get(row["path"], b"x")])
    monkeypatch.setattr(files, "stream", stream)
    rows = list(ops.run_diff(a, b, argparse.Namespace(only=None, hash=True, **opts)).rows)
    return rows, read


def test_files_matched_by_contents_are_possible_reads_each_once(tmp_path, monkeypatch):
    """Which of the files that left and appeared are read depends on their contents: the most a run reads, whatever
    they hold. Each is read once: three files that left were each held against the same three, twelve reads."""
    a = _index(tmp_path / "a", [("/pair", "file", 9, 50, SEC, SEC, 0)]
               + [(f"/old{n}", "file", 100, 60 + n, None, SEC, 0) for n in range(3)])
    b = _index(tmp_path / "b", [("/pair", "file", 9, 50, SEC, SEC, 0)]
               + [(f"/new{n}", "file", 100, 70 + n, None, SEC, 0) for n in range(3)])
    a, b = _session(a, "ext", "a"), _session(b, "ext", "b")
    rows, result = _estimate(a, b)
    last = rows[-1]
    assert (last["files_a"], last["bytes_a"], last["files_b"], last["bytes_b"]) == (1, 9, 1, 9)
    assert (last["possible_files"], last["possible_bytes"]) == (6, 600)
    assert result.summary["possible_bytes"] == 600 and result.summary["fetch_pages_kept"] is None     # nothing remote
    different = {f"/{side}{n}": f"{side}{n}".encode() for side in ("old", "new") for n in range(3)}
    _, read = _hashed(monkeypatch, a, b, different)
    assert len(read) == len(set(read)) == 8                     # the most: none is any other's
    rows, read = _hashed(monkeypatch, a, b, {f"/{side}{n}": bytes([n]) for side in ("old", "new") for n in range(3)})
    assert sum(r["change"] == "moved" for r in rows) == 3 and len(read) == len(set(read)) == 8


def test_a_match_that_contents_could_change_is_not_counted_as_certain(tmp_path, monkeypatch):
    """/b's record says it became /new2. But /a, looked at first, can turn out to have /new2's contents, and what is
    then read is not the pair. So none of that size is certain; of another size, the match by record is."""
    a = _index(tmp_path / "a", [("/a", "file", 100, 60, None, SEC, 0), ("/b", "file", 100, 61, None, SEC, 0),
                                ("/c", "file", 50, 62, None, SEC, 0)])
    b = _index(tmp_path / "b", [("/new1", "file", 100, 80, None, SEC, 0), ("/new2", "file", 100, 61, None, SEC, 0),
                                ("/new3", "file", 50, 62, None, SEC, 0)])
    a, b = _session(a, "ext", "a"), _session(b, "ext", "b")
    last = _estimate(a, b)[0][-1]
    assert (last["files_a"], last["files_b"], last["possible_files"]) == (1, 1, 4)
    for contents in ({"/a": b"2", "/new2": b"2"}, {"/a": b"1", "/new1": b"1"}, {"/a": b"9"}):
        read = _hashed(monkeypatch, a, b, contents)[1]
        assert 2 <= len(read) <= 6, contents


def test_every_limit_is_one_estimate_and_the_callers_own_is_shown(tmp_path):
    entries = [("/s", "file", 10, 1, SEC, SEC, 0), ("/m", "file", 5000, 2, SEC, SEC, 0),
               ("/l", "file", 70000, 3, SEC, SEC, 0), ("/empty", "file", 0, 4, SEC, SEC, 0),
               ("/changed", "file", 7, 5, SEC, SEC, 0), ("/d", "dir", 0, 6, SEC, SEC, 0)]
    a = _session(_index(tmp_path / "a", entries), "ext", "a")
    entries[4] = ("/changed", "file", 8, 5, SEC, SEC, 0)                # sizes differ: a run does not hash it
    b = _session(_index(tmp_path / "b", entries), "ext", "b")
    rows, result = _estimate(a, b, hash_max_size=5000)
    assert [(r["max_size"], r["files_a"], r["bytes_a"]) for r in rows] == [
        (4096, 2, 10), (5000, 3, 5010), (65536, 3, 5010), (1 << 20, 4, 75010), (None, 4, 75010)]
    assert result.summary["max_size"] == 5000 and result.summary["bytes"] == 10020
    text = "".join(result.render("txt", rows)).splitlines()
    assert text[0].split()[:2] == ["max_size", "files_a"] and "no limit" in text[-1] and "fetch" not in text[0]
    huge = _estimate(a, b, hash_max_size=1 << 40)[0]
    assert huge[-2]["max_size"] == 1 << 40 and huge[-2]["bytes_a"] == 75010


def test_a_path_that_names_nothing_is_said(tmp_path):
    a = _session(_index(tmp_path / "a", [("/s", "file", 10, 1, SEC, SEC, 0)]), "ext", "a")
    rows, result = _estimate(a, a, under="/typo")
    assert rows[-1]["files_a"] == 0 and any(n.startswith("--under /typo: nothing at") for n in result.notes)


def test_an_unchanged_image_is_said_to_depend_on_its_contents(tmp_path):
    a = _session(_index(tmp_path / "a", [("/vm.vhd", "file", 100, 1, SEC, SEC, 0)]), "ext", "a")
    b = _session(_index(tmp_path / "b", [("/vm.vhd", "file", 100, 1, SEC, SEC, 0)]), "ext", "b")
    _, result = _estimate(a, b, into_images=True)
    assert result.summary["images_if_changed"] == 1
    assert any("only if its contents turn out to differ" in n and "/vm.vhd" in n for n in result.notes)


class _Remote(blob.RemoteDisk):
    store = audit = None

    def __init__(self, size, page=10, held=()):
        self.size, self.page, self.identity, self.held = size, page, "it", set(held)

    def has_page(self, page):
        return page in self.held


def test_pages_are_counted_once_and_not_when_held(monkeypatch):
    ranges = {"/a": [(0, 25)], "/b": [(20, 10), (95, 50)], "/none": None}
    monkeypatch.setattr(files, "fetch_ranges", lambda volume, row: ranges[row["path"]])
    disk = _Remote(98, held=[1])
    session = argparse.Namespace(disk=disk, volume=None)
    plan = hashplan.Plan()
    place = plan.place("(volumes)")
    place.add(session, {"path": "/a", "size": 25}, 0, 25)
    place.add(session, {"path": "/b", "size": 5000}, 1, 5000)
    place.add(session, {"path": "/none", "size": 40}, 1, 40)
    place.finish()
    small, large = plan.rows()[0], plan.rows()[-1]
    # /a: pages 0 and 2 (1 is held); /b: page 2, which /a has too, and the last page, 8 bytes long
    assert (small["fetch_a"], small["fetch_b"], small["fetch_both"]) == (20, 0, 20)
    assert (large["fetch_a"], large["fetch_b"], large["fetch_both"]) == (20, 18, 28)
    assert (large["fetch_unknown_files"], large["fetch_unknown_bytes"]) == (1, 40)
    # a side none of whose files' places are known: not 0
    plan = hashplan.Plan()
    place = plan.place("(volumes)")
    place.add(session, {"path": "/a", "size": 25}, 0, 25)
    place.add(session, {"path": "/none", "size": 40}, 1, 40)
    place.finish()
    assert (plan.rows()[-1]["fetch_a"], plan.rows()[-1]["fetch_b"], plan.rows()[-1]["fetch_both"]) == (20, None, 20)


def test_a_layer_that_cannot_map_is_not_counted_as_free(monkeypatch):
    class Unmapped:
        def __init__(self, fh):
            self.fh = fh

        def prefetch_ranges(self, ranges, progress=None):
            return blob.not_mapped()
    monkeypatch.setattr(files, "fetch_ranges", lambda volume, row: [(0, 5)])
    plan = hashplan.Plan()
    place = plan.place("(volumes)")
    place.add(argparse.Namespace(disk=Unmapped(_Remote(100)), volume=None), {"path": "/a", "size": 5}, 0, 5)
    place.finish()
    assert plan.rows()[-1]["fetch_a"] is None and plan.rows()[-1]["fetch_unknown_files"] == 1


def test_pages_no_longer_kept_by_the_estimates_end_are_said(monkeypatch):
    """Whether a reader keeps its pages was asked once, before the first file, and only of the readers found by a look
    through the disk (a commit's security review, 2026-12-26)."""
    monkeypatch.setattr(files, "fetch_ranges", lambda volume, row: [(0, 5)])
    store = argparse.Namespace(failed=None)
    disk = _Remote(100)
    disk.store = store
    for fails, found in ((False, True), (True, True), (False, False)):
        with monkeypatch.context() as m:
            if not found:
                m.setattr(blob, "readers_found", lambda disk: ([], False))
                disk.store = None
            plan = hashplan.Plan()
            place = plan.place("(volumes)")
            place.add(argparse.Namespace(disk=disk, volume=None), {"path": "/a", "size": 5}, 0, 5)
            assert plan.not_kept is not found
            store.failed = "No space left on device" if fails else None
            place.finish()
            assert plan.rows()[-1]["fetch_a"] == 10 and plan.not_kept is (fails or not found)
        store.failed = None


def test_crafted_files_that_each_name_the_whole_disk_are_bounded(monkeypatch):
    monkeypatch.setattr(files, "fetch_ranges", lambda volume, row: [(0, 1000)])
    monkeypatch.setattr(hashplan, "MAX_PAGE_VISITS", 250)
    plan = hashplan.Plan()
    place = plan.place("(volumes)")
    session = argparse.Namespace(disk=_Remote(1000), volume=None)
    for n in range(50):
        place.add(session, {"path": f"/{n}", "size": 1000}, 0, 1000)
    place.finish()
    assert plan.stopped and plan.visits <= 251
    assert place.known[0] == 2 and plan.rows()[-1]["fetch_unknown_files"] == 48     # counted, not dropped
    assert plan.rows()[-1]["files_a"] == 50


def test_a_prefetch_while_planning_fetches_nothing(range_server, tmp_path):
    path = tmp_path / "d"
    path.write_bytes(bytes(300_000))
    disk = blob.RemoteDisk(range_server(path), None)
    told = []
    plan = argparse.Namespace(wanted=lambda reader, spans: told.extend(spans), unmapped=False)
    with blob.planning(plan):
        assert disk.prefetch_ranges([(0, 10), (200_000, 10)]) == 0
    assert told == [[0, 1], [3, 4]] and disk.stats.bytes == 0
    assert disk.prefetch_ranges([(0, 10)]) == 1 and disk.stats.bytes > 0        # and again fetches after it


def test_the_place_of_a_zips_and_a_tars_member_is_found_without_its_data(tmp_path, own_cache, monkeypatch):
    data = bytes(range(256)) * 40
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as z:
        z.writestr("stored", data)
        z.writestr("packed", data, compress_type=zipfile.ZIP_DEFLATED)
    with tarfile.open(tmp_path / "a.tar", "w") as t:
        info = tarfile.TarInfo("stored")
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    (tmp_path / "a.tar.gz").write_bytes(gzip.compress((tmp_path / "a.tar").read_bytes()))
    found = {}
    for name in ("a.zip", "a.tar", "a.tar.gz"):
        session = cli.Session(argparse.Namespace(disk=str(tmp_path / name), volume="auto", rebuild=False))
        for row in session.index.db.execute("SELECT * FROM entries WHERE kind = 'file'"):
            found[name, row["name"]] = files.fetch_ranges(session.volume, row)
        session.close()
    for name in ("a.zip", "a.tar"):
        (offset, length), = found[name, "stored"]
        assert (tmp_path / name).read_bytes()[offset:offset + length] == data
    (offset, length), = found["a.zip", "packed"]
    assert 0 < length < len(data)
    assert found["a.tar.gz", "stored"] is None          # its place is in the decompressed stream


def test_the_api_takes_hash_estimate():
    from cdexp.gui import analysis

    assert analysis.Analyses._options("diff", {"hash_estimate": True}).hash_estimate is True
    assert analysis.Analyses._options("diff", {}).hash_estimate is False
    for bad in (1, "yes", None):        # not taken as no: that would run the whole hashed diff
        with pytest.raises(Exception, match="hash_estimate must be"):
            analysis.Analyses._options("diff", {"hash_estimate": bad})
