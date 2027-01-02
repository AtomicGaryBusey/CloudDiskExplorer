"""The ReFS reader (cdexp/refs/minstore.py, cdexp/refs/fs.py) against volumes Windows made.

tests/fixtures/refs-2019.vhd.xz (ReFS 3.4, Windows Server 2019), refs-2022.vhd.xz (ReFS 3.7, Server 2022) and
refs-2025.vhd.xz (ReFS 3.14, Server 2025): 2 GiB fixed VHDs built by tests/azure/seed-refs.ps1, each with a manifest Windows wrote of every entry
(128-bit file ID, the four times, attributes, SHA-256 of the data and of each named stream) and of what was
deleted, renamed, moved and overwritten. Each VHD was detached on the VM that made it and copied out of a
snapshot of that VM's disk with cdexp; its SHA-256 matches the one Windows recorded after detaching it.
Except refs-2022: it was made on a BitLocker volume, where space never written (or trimmed) on the Azure disk
reads back as BitLocker's decryption of zeros, random-looking bytes. Every 4 KiB block whose ciphertext was all
zeros (503,887 of them, none holding file data) was zeroed before compression, so its hash differs.
"""

import hashlib
import json
import lzma
import struct

import pytest

from cdexp import cli, files, index
from cdexp.disk import get_volume
from cdexp.refs import fs as refs_fs
from cdexp.refs.minstore import Minstore, crc32c, crc64_nvme

from test_floppy import FIXTURES
import fixturecopy

# A 64 KiB-cluster volume from Server 2025 also reads with no differences, but is not committed.
VOLUMES = {"2019": ("3.4", 2040, 4096), "2022": ("3.7", 2041, 4096), "2025": ("3.14", 2040, 4096)}
PARTITION = 16 << 20   # the ReFS partition's offset in each VHD (GPT, after the Microsoft reserved partition)

_FILES: list = []           # image files the tests open themselves (_open): closed when each test ends


@pytest.fixture(autouse=True)
def _close_files():
    yield
    while _FILES:
        _FILES.pop().close()


def _open(path):
    _FILES.append(open(path, "rb"))
    return _FILES[-1]


def _unpack(name: str, out):
    """Decompress a fixture VHD into a sparse file (2 GiB, nearly all zeros)."""
    with lzma.open(FIXTURES / f"refs-{name}.vhd.xz") as src, open(out, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return out


@pytest.fixture(scope="module", params=list(VOLUMES))
def volume(request, tmp_path_factory):
    name = request.param
    path = _unpack(name, tmp_path_factory.mktemp("refs") / f"refs-{name}.vhd")
    manifest = json.loads(lzma.decompress((FIXTURES / f"refs-{name}.json.xz").read_bytes()).decode("utf-8-sig"))
    yield name, path, manifest
    fixturecopy.remove(path.parent, f"refs-{name}")     # tmp_path_factory's folders stay otherwise


def test_checksum_functions():
    assert crc64_nvme(b"123456789") == 0xAE8B14860A799888
    assert crc32c(b"123456789") == 0xE3069283


def test_metadata(volume):
    name, path, manifest = volume
    version, _, cluster = VOLUMES[name]
    m = Minstore(cli.open_any(str(path)), PARTITION)
    s = m.summary()
    assert s["version"] == version and s["boot_checksum_ok"] and s["cluster_size"] == cluster
    assert s["containers"] == 31 and s["clusters_per_container"] == (64 << 20) // cluster   # 64 MiB containers
    assert all(c.checksum_ok is not False for c in (m._read_checkpoint(lcn) for lcn in m.checkpoint_lcns))
    objects = m.objects()
    assert {0x7, 0x8, 0x9, 0xA, 0xD, 0x500, 0x501, 0x520, 0x530, 0x540, 0x541, 0x600} <= set(objects)
    assert f"{0x600:016x}{0:016x}" == manifest["root_id"]
    assert not m.stats.checksums_bad


def test_every_entry_matches_windows(volume):
    name, path, manifest = volume
    fs = refs_fs.RefsFS(cli.open_any(str(path)), PARTITION)
    got = {}

    def walk(oid, prefix):
        for e in fs.list(oid):
            p = f"{prefix}/{e.name}"
            if p != "/System Volume Information":
                got[p] = e
                if e.is_dir:
                    walk(e.file_id[0], p)
    walk(refs_fs.ROOT, "")
    want = {e["path"]: e for e in manifest["entries"]}
    assert set(got) == set(want) and len(got) == VOLUMES[name][1]
    streams = 0
    for p, w in want.items():
        e = got[p]
        assert f"{e.file_id[0]:016x}{e.file_id[1]:016x}" == w["id"], p
        assert (e.created, e.modified, e.changed, e.accessed, e.attributes) == \
            (w["created"], w["modified"], w["changed"], w["accessed"], w["attributes"]), p
        if w["kind"] != "file":
            continue
        by_name = {s.name: s for s in fs.streams(e)}
        data = fs.read(by_name[""])
        assert len(data) == w["size"] and hashlib.sha256(data).hexdigest() == w["sha256"], p
        for stream, ws in (w.get("streams") or {}).items():
            assert hashlib.sha256(fs.read(by_name[stream])).hexdigest() == ws["sha256"], f"{p}:{stream}"
            streams += 1
    assert streams >= 3
    assert not fs.store.stats.checksums_bad


def test_features_each_version_has(volume):
    name, path, manifest = volume
    fs = refs_fs.RefsFS(cli.open_any(str(path)), PARTITION)
    sparse = {s.name: s for s in fs.streams(fs.lookup("/data/sparse.bin"))}[""]
    assert any(e.sparse for e in sparse.extents) or sum(e.length for e in sparse.extents) * fs.cluster < sparse.size
    readme = fs.lookup("/docs/readme.txt")
    if name == "2019":      # ReFS 3.4: no hard links, streams below 128 KiB only (the 200 KiB one is left empty)
        assert fs.lookup("/docs/hardlink.txt") is None
        assert {s.name: s.size for s in fs.streams(readme)}["big"] == 0
    elif name == "2022":    # ReFS 3.7: hard links, but streams below 128 KiB only, kept inline in chunks
        assert fs.lookup("/docs/hardlink.txt").file_id == readme.file_id
        sizes = {s.name: s.size for s in fs.streams(readme)}
        assert sizes["big"] == 0 and sizes["mid"] == 64 * 1024
    else:
        assert fs.lookup("/docs/hardlink.txt").file_id == readme.file_id
        assert {s.name: s.size for s in fs.streams(readme)}["big"] == 200 * 1024
    moved = fs.lookup("/data/moved.txt")
    assert moved.file_id[0] == 0x702          # keeps the ID it had in /docs, where it was created


class _OneByteFlipped:
    """A read-only file with one byte inverted: damage without copying a 2 GiB image."""

    def __init__(self, path, at: int):
        self.f, self.at, self.pos = _open(path), at, 0

    def seek(self, offset, whence=0):
        self.pos = self.f.seek(offset, whence)
        return self.pos

    def read(self, n=-1):
        start = self.pos
        data = bytearray(self.f.read(n))
        self.pos += len(data)
        if start <= self.at < start + len(data):
            data[self.at - start] ^= 0xFF
        return bytes(data)


def test_damaged_metadata_page_is_reported_not_trusted(volume):
    name, path, _ = volume
    m = Minstore(_open(path), PARTITION)
    ref = m.objects()[0x702].root                     # /docs' directory table
    at = PARTITION + m.translate(ref.lcns[0]) * m.cluster + 0x200
    fs = refs_fs.RefsFS(_OneByteFlipped(path, at), PARTITION)
    try:
        fs.list(0x702)
    except Exception:
        pass                                          # a damaged row may not parse; that is acceptable
    assert fs.store.stats.checksums_bad, "a page whose checksum does not match must be reported"


def test_cli_lists_and_reads_it(volume, tmp_path, capsys, monkeypatch):
    name, path, manifest = volume
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    want = {e["path"]: e for e in manifest["entries"]}
    cli.main(["info", str(path)])
    assert f"refs {VOLUMES[name][0]}" in capsys.readouterr().out
    cli.main(["ls", "-l", "-v", "1", str(path), "/docs"])
    listed = capsys.readouterr().out
    assert "café" in listed and "readme.txt" in listed and "streams:" in listed   # named streams are shown
    out = tmp_path / "out"
    cli.main(["cp", "-v", "1", "-o", str(out), "-r", str(path), "/data", "/docs/readme.txt"])
    for p in ("/data/pattern-17m.bin", "/data/frag-a.bin", "/data/sparse.bin", "/data/clone.bin", "/docs/readme.txt"):
        assert hashlib.sha256((out / p.lstrip("/")).read_bytes()).hexdigest() == want[p]["sha256"], p
    for stream, ws in want["/docs/readme.txt"]["streams"].items():       # exported beside the file
        assert hashlib.sha256((out / f"docs/readme.txt[{stream}]").read_bytes()).hexdigest() == ws["sha256"]
    disk = cli.open_any(str(path))
    vol = get_volume(disk, "1")
    db = index.build_index(vol, disk, tmp_path / "i.db", log=lambda *_: None)
    entry = db.lookup("/docs/readme.txt")
    for stream, ws in want["/docs/readme.txt"]["streams"].items():
        assert hashlib.sha256(b"".join(files.stream(vol, disk, entry, ws["size"], ads=stream))).hexdigest() == ws["sha256"]


def test_gui_browses_it(volume, tmp_path, monkeypatch):
    import threading

    from cdexp.gui.server import make_server

    from test_gui import Client, vol_url

    name, path, manifest = volume
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    want = {e["path"]: e for e in manifest["entries"]}
    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    gui = Client(app.port, app.token)
    try:
        gui.json("POST", "/api/disks", {"name": "r", "url": str(path)}, expect=201)
        vol = next(v for v in gui.json("GET", "/api/disks/r")["volumes"] if v["fs_type"] == "refs")
        job = gui.json("POST", f"/api/disks/r/volumes/{vol['label']}/index", {}, expect=202)["job"]
        assert gui.wait_job(job["id"])["status"] == "done"
        names = {row["name"] for row in gui.json("GET", vol_url("r", vol["label"], "ls", path="/many"))}
        assert len(names) == 2000
        response, raw = gui.request("GET", vol_url("r", vol["label"], "download", path="/data/pattern-1m.bin"))
        assert response.status == 200 and hashlib.sha256(raw).hexdigest() == want["/data/pattern-1m.bin"]["sha256"]
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.library.close()


def test_links_resolve_to_what_windows_reported(volume, tmp_path):
    name, path, manifest = volume
    disk = cli.open_any(str(path))
    vol = get_volume(disk, "1")
    db = index.build_index(vol, disk, tmp_path / "i.db", log=lambda *_: None)
    links = [e for e in manifest["entries"] if e["kind"] in ("symlink", "junction")]
    assert len(links) >= 2
    for w in links:
        row = db.lookup(w["path"])
        assert (row["kind"], row["link"]) == (w["kind"], w["target"]), w["path"]


def test_integrity_stream_checksums_verify(volume):
    name, path, manifest = volume
    fs = refs_fs.RefsFS(cli.open_any(str(path)), PARTITION)
    stream = {s.name: s for s in fs.streams(fs.lookup("/data/integrity.bin"))}[""]
    assert all(e.digests for e in stream.extents)
    fs.read(stream)
    assert fs.data_checksums_ok == 256 * 1024 // fs.cluster and not fs.data_checksums_bad
    damaged = bytearray(fs.store.read_clusters(fs.store.translate(stream.extents[0].vlcn)))
    damaged[100] ^= 1
    assert fs.cluster_ok(bytes(damaged), stream.extents[0].digests[0]) is False


def test_index_over_http_matches_and_prefetches(volume, range_server, tmp_path, monkeypatch):
    name, path, manifest = volume
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    batches = []
    real = index._prefetch_refs

    def recording(volume_, disk_, fs_, log_):
        real(volume_, disk_, fs_, log_)
        batches.append(volume_.label)               # the planner ran for this remote volume
    monkeypatch.setattr(index, "_prefetch_refs", recording)
    disk = cli.open_any(range_server(path))
    vol = get_volume(disk, "1")
    db = index.build_index(vol, disk, tmp_path / "remote.db", log=lambda *_: None)
    paths = {row["path"] for row in db.db.execute("SELECT path FROM entries")}
    assert batches and {e["path"] for e in manifest["entries"]} <= paths
    entry = db.lookup("/data/pattern-17m.bin")
    data = b"".join(files.stream(vol, disk, entry))
    assert hashlib.sha256(data).hexdigest() == {e["path"]: e for e in manifest["entries"]}["/data/pattern-17m.bin"]["sha256"]


def test_check_volume_passes_clean_volumes_and_catches_damage(volume):
    from cdexp.refs.check import run

    name, path, _ = volume
    coverage, findings = run(refs_fs.RefsFS(cli.open_any(str(path)), PARTITION), integrity=True)
    # The 2019 volume keeps one earlier copy of a metadata page allocated that neither checkpoint references
    expected = [f"cluster 372 (0x174000): a metadata page (MSB+)"] if name == "2019" else []
    assert [f["detail"][:len(e)] for f, e in zip(findings, expected)] == expected and len(findings) == len(expected), \
        findings
    assert "0 bad" in coverage["metadata pages"] and "0 bad" in coverage["integrity streams"]
    assert "0 allocated, unreferenced and holding data" in coverage["allocation"] or name == "2019"
    assert coverage["allocation"].endswith("0 referenced but marked free"), coverage["allocation"]
    m = Minstore(_open(path), PARTITION)
    at = PARTITION + m.translate(m.objects()[0x702].root.lcns[0]) * m.cluster + 0x200
    coverage, findings = run(refs_fs.RefsFS(_OneByteFlipped(path, at), PARTITION))
    assert any(f["check"] == "pages" and "fails its checksum" in f["detail"] for f in findings)


def test_check_volume_says_how_much_integrity_would_read(volume, monkeypatch):
    """The cdexp MCP server's ask of 2026-12-28, as on Btrfs: as many bytes as the check then reads."""
    from cdexp.refs.check import run

    name, path, _ = volume
    fs = refs_fs.RefsFS(cli.open_any(str(path)), PARTITION)
    read, real = [], fs.read
    monkeypatch.setattr(fs, "read", lambda stream, *at: (read.append(at[1] if len(at) > 1 else None), real(stream, *at))[1])
    said = run(fs)[0]["integrity streams"]
    assert read == []                               # from the metadata alone
    run(fs, integrity=True)
    assert sum(read) >= 256 * 1024                  # integrity.bin, and what else has checksums
    assert said == f"not checked (--integrity): {sum(read)} bytes have a checksum"


def test_gui_check_volume_matches_the_cli(volume, tmp_path, monkeypatch):
    import threading

    from cdexp.gui.server import make_server

    from test_gui import Client
    from test_gui_parity import _cli, _saved

    name, path, _ = volume
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    gui = Client(app.port, app.token)
    try:
        gui.json("POST", "/api/disks", {"name": "r", "url": str(path)}, expect=201)
        job = gui.json("POST", "/api/disks/r/volumes/1/index", {}, expect=202)["job"]
        assert gui.wait_job(job["id"])["status"] == "done"
        job = gui.json("POST", "/api/disks/r/volumes/1/analysis/check-volume", {"integrity": True}, expect=202)["job"]
        job = gui.wait_job(job["id"], timeout=120)
        assert job["status"] == "done", job["message"]
        assert _saved(gui, job, "json") == _cli(["check-volume", "-v", "1", str(path), "--integrity", "--json"])
        job = gui.json("POST", "/api/disks/r/volumes/1/analysis/mlog", {}, expect=202)["job"]
        job = gui.wait_job(job["id"], timeout=120)
        assert job["status"] == "done", job["message"]
        assert _saved(gui, job, "csv") == _cli(["mlog", "-v", "1", str(path)])
        job = gui.json("POST", "/api/disks/r/volumes/1/analysis/journal", {}, expect=202)["job"]
        job = gui.wait_job(job["id"], timeout=120)
        assert job["status"] == "done", job["message"]
        assert _saved(gui, job, "csv") == _cli(["journal", "-v", "1", str(path)])
        response, raw = gui.request("POST", "/api/disks/r/volumes/1/analysis/check-times", {})
        assert response.status == 400 and b"check-times works on NTFS, APFS, FAT and exFAT volumes only" in raw
        # a kind whose file system the refusal once had no name for (a KeyError: 500)
        response, raw = gui.request("POST", "/api/disks/r/volumes/1/analysis/xfs-log", {})
        assert response.status == 400 and b"xfs-log works on XFS volumes only" in raw
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.analyses.close()
        app.library.close()


def _actions(manifest, *ops):
    return {a["id"]: a for a in manifest["actions"] if a["op"] in ops}


def test_deleted_renamed_and_moved_entries_are_recovered(volume, tmp_path):
    from cdexp.refs.history import scan, sha256

    name, path, manifest = volume
    fs = refs_fs.RefsFS(cli.open_any(str(path)), PARTITION)
    hits = {h.path: h for h in scan(fs, old_pages=True).hits if h.status != "stale copy"}
    deletes = _actions(manifest, "delete")
    for fid, w in deletes.items():                  # every deleted file, byte for byte (on these four volumes)
        hit = hits[w["path"]]
        assert hit.status == "deleted" and f"{hit.entry.file_id[0]:016x}{hit.entry.file_id[1]:016x}" == fid
        assert sha256(hit.content) == w["sha256"], w["path"]
    for w in _actions(manifest, "rename", "move").values():
        hit = hits[w["path"]]
        assert (hit.status, hit.now) == ({"rename": "renamed", "move": "moved"}[w["op"]], w["to"])
    assert hits["/gone/deleted-dir"].entry.is_dir and hits["/gone/deleted-dir"].status == "deleted"
    # Node slack alone (no old pages) is what the index uses: the deleted names, without most of their data.
    slack = {h.path for h in scan(fs).hits if h.status == "deleted"}
    assert {"/gone/deleted-100k.bin", "/gone/deleted-small.txt"} <= slack


def test_index_lists_deleted_entries_and_index_slack_extracts_them(volume, tmp_path, capsys, monkeypatch):
    name, path, manifest = volume
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    disk = cli.open_any(str(path))
    vol = get_volume(disk, "1")
    db = index.build_index(vol, disk, tmp_path / "i.db", log=lambda *_: None)
    gone = {row["name"]: row for row in db.children("/gone")}
    assert {"deleted-100k.bin", "deleted-small.txt"} <= set(gone) and all(r["deleted"] for r in gone.values())
    out = tmp_path / "recovered"
    cli.main(["index-slack", "-v", "1", "--old-pages", "--extract", str(out), "--format", "json", str(path)])
    capsys.readouterr()
    for w in _actions(manifest, "delete").values():
        assert hashlib.sha256((out / w["path"].lstrip("/")).read_bytes()).hexdigest() == w["sha256"], w["path"]
    assert (out / "cdexp-recovered.csv").read_text(encoding="utf-8").count("\n") == 1 + len(_actions(manifest, "delete"))


def test_gui_index_slack_matches_the_cli(volume, tmp_path, monkeypatch):
    import threading

    from cdexp.gui.server import make_server

    from test_gui import Client
    from test_gui_parity import _cli, _saved

    name, path, _ = volume
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    gui = Client(app.port, app.token)
    try:
        gui.json("POST", "/api/disks", {"name": "r", "url": str(path)}, expect=201)
        job = gui.json("POST", "/api/disks/r/volumes/1/index", {}, expect=202)["job"]
        assert gui.wait_job(job["id"])["status"] == "done"
        job = gui.json("POST", "/api/disks/r/volumes/1/analysis/index-slack", {"old_pages": True}, expect=202)["job"]
        job = gui.wait_job(job["id"], timeout=120)
        assert job["status"] == "done", job["message"]
        assert _saved(gui, job, "csv") == _cli(["index-slack", "-v", "1", str(path), "--old-pages"])
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.analyses.close()
        app.library.close()


def test_change_journal_records_every_action(volume, tmp_path, capsys, monkeypatch):
    import json as _json

    name, path, manifest = volume
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    cli.main(["journal", "-v", "1", "--format", "json", str(path)])
    records = [_json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(records) > 5000
    for a in manifest["actions"]:
        if a["op"] not in ("delete", "rename", "move"):
            continue
        fid = f"0x{int(a['id'][:16], 16):x}:0x{int(a['id'][16:], 16):x}"
        mine = [r for r in records if r["file"] == fid]
        if a["op"] == "delete":
            assert any("FILE_DELETE" in r["reasons"] and r["path"] == a["path"] for r in mine), a
        else:                                       # a rename or a move: old and new names, with full paths
            assert any("RENAME_OLD_NAME" in r["reasons"] and r["path"] == a["path"] for r in mine), a
            assert any("RENAME_NEW_NAME" in r["reasons"] and r["path"] == a["to"] for r in mine), a


def test_block_cloned_clusters_are_marked_shared(volume, tmp_path, monkeypatch):
    import threading

    from cdexp.gui.server import make_server

    from test_gui import Client, vol_url

    name, path, _ = volume
    fs = refs_fs.RefsFS(cli.open_any(str(path)), PARTITION)
    clone_bytes = 1 << 20                           # seed-refs.ps1 clones 1 MiB of clone-src.bin into clone.bin
    for f in ("/data/clone.bin", "/data/clone-src.bin"):
        assert fs.sharing(fs.lookup(f)) == (clone_bytes // fs.cluster, 2 * clone_bytes // fs.cluster), f
    assert fs.sharing(fs.lookup("/data/pattern-1m.bin"))[0] == 0
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    gui = Client(app.port, app.token)
    try:
        gui.json("POST", "/api/disks", {"name": "r", "url": str(path)}, expect=201)
        job = gui.json("POST", "/api/disks/r/volumes/1/index", {}, expect=202)["job"]
        assert gui.wait_job(job["id"])["status"] == "done"
        details = gui.json("GET", vol_url("r", "1", "entry", path="/data/clone.bin"))
        assert details["refs"] == {"shared_clusters": clone_bytes // fs.cluster, "clusters": 2 * clone_bytes // fs.cluster}
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.library.close()


def test_metadata_log_timeline_matches_windows(volume, tmp_path, capsys, monkeypatch):
    import json as _json

    name, path, manifest = volume
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    cli.main(["mlog", "-v", "1", "--format", "json", str(path)])
    events = [_json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    seen = {(e["action"], e["path"], e["old_path"]) for e in events}
    for a in manifest["actions"]:
        if a["op"] == "delete":
            assert ("delete", a["path"], None) in seen, a
        elif a["op"] in ("rename", "move"):
            assert (a["op"], a["to"], a["path"]) in seen, a
    assert ("delete", "/gone/deleted-dir", None) in seen
    if name != "2019":                              # ReFS 3.4 has no hard links
        assert ("hard link", "/docs/hardlink.txt", "/docs/readme.txt") in seen
    # Every creation the change journal recorded is in the log too (the log also has the ones from before the
    # journal was turned on: System Volume Information, ReFS's metadata files).
    cli.main(["journal", "-v", "1", "--format", "json", str(path)])
    journal = [_json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    created_by_journal = {r["path"] for r in journal if "FILE_CREATE" in r["reasons"]}
    created_by_log = {e["path"] for e in events if e["action"] == "create"}
    assert created_by_journal <= created_by_log


def test_extract_never_writes_outside_its_folder(volume, tmp_path, monkeypatch):
    """Recovered names come from the evidence: a hostile one must not escape --extract's folder."""
    from cdexp import ops
    from cdexp.refs import history

    name, path, _ = volume
    if name != "2025":
        pytest.skip("one volume is enough")
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    real = history.scan

    def hostile(fs, old_pages=False, log=None, **options):
        found = real(fs, old_pages=old_pages, **options)
        for hit in found.hits:
            if hit.path == "/gone/deleted-small.txt":
                hit.path = "/../../escaped.txt"
        return found
    monkeypatch.setattr(history, "scan", hostile)
    out = tmp_path / "out" / "recovered"
    cli.main(["index-slack", "-v", "1", "--extract", str(out), "--format", "json", str(path)])
    assert not (tmp_path / "escaped.txt").exists() and not (tmp_path / "out" / "escaped.txt").exists()
    written = [p for p in out.rglob("*") if p.is_file() and p.name != "cdexp-recovered.csv"]
    assert written and all(p.resolve().is_relative_to(out.resolve()) for p in written)


def _allocation_sets(fs):
    """(allocated, referenced, reserved) as allocation.check computes them."""
    from cdexp.refs import allocation

    captured = {}
    report = allocation._report
    try:
        allocation._report = lambda fs_, unit, a, r, res, name, *rest: captured.update(a=a, r=r, res=res) or ({}, [])
        allocation.check(fs)
    finally:
        allocation._report = report
    return captured["a"], captured["r"], set().union(*captured["res"].values())


def test_allocation_finds_unreferenced_data_and_free_clusters_in_use(volume):
    """Data written into an allocated cluster nothing points at is reported; an allocator bit cleared under a
    file's data is reported as in use but free."""
    from cdexp.refs.allocation import check

    name, path, _ = volume
    fs = refs_fs.RefsFS(cli.open_any(str(path)), PARTITION)
    allocated, referenced, reserved = _allocation_sets(fs)
    store = fs.store
    spare = min(c for c in allocated - referenced - reserved if not any(store.read_clusters(c)))
    _, findings = check(refs_fs.RefsFS(_OneByteFlipped(path, PARTITION + spare * store.cluster + 100), PARTITION))
    assert any(f"at {spare} " in f["detail"] and "hold data" in f["detail"] for f in findings), findings
    # the medium allocator's bitmap byte for a referenced cluster (outside the ranges it hands to the other
    # allocators), inverted: that cluster now reads as free
    handed = set()
    for index in (2, 12):
        for _key, value in store.walk(store.checkpoint.roots[index], physical=index == 12):
            start, count = struct.unpack_from("<QQ", value, 0)
            handed.update(range(start, start + count))
    for page in store.leaf_pages(store.checkpoint.roots[1]):
        for _key, value in store.parse_node(page).rows:
            start, count = struct.unpack_from("<QQ", value, 0)
            inside = sorted(c for c in referenced if start <= c < start + count and c not in handed)
            if len(value) <= 24 or not inside:
                continue
            target = inside[0]
            at_value = page.find(bytes(value[:24]))
            lcn = store.translate(struct.unpack_from("<Q", page, 0x20)[0])
            at = PARTITION + lcn * store.cluster + at_value + 0x18 + ((target - start) >> 3)
            _, findings = check(refs_fs.RefsFS(_OneByteFlipped(path, at), PARTITION))
            assert any(f["severity"] == "inconsistent" and "in use but the allocator marks them free" in f["detail"]
                       for f in findings), findings
            return
    pytest.fail("no allocator row with a bitmap covers a referenced cluster")


FORMATTED = {"2019": ("3.4", "2026-10-13T07:56:16.981355Z"), "2022": ("3.7", "2026-10-13T07:59:27.364495Z"),
             "2025": ("3.14", "2026-10-13T07:26:55.939683Z")}


def test_volume_information(volume):
    """The volume information (object 0x500 and copy 0x501, row 0x520): the versions at creation and at the last
    mount, flags, the creation time and the time of the last mount (Nordvik et al. 2019, Table 9). The test volumes
    were never mounted again: each manifest noted the format 0.8-2.5 s after the last-mount time."""
    from cdexp.refs.check import run

    name, path, _ = volume
    coverage, _ = run(refs_fs.RefsFS(cli.open_any(str(path)), PARTITION))
    version, start = FORMATTED[name]
    line = coverage["volume information"]
    assert line.startswith(f"created {start}, last mounted ") and f"versions {version} and {version}," in line
    assert "copy (object 0x501) is identical" in line and "the backup (cluster 35): versions" in line
    assert line.endswith("the same creation time")
    # one byte of the table's version changed: the copies differ, and the versions disagree
    with open(path, "rb") as fh:
        fh.seek(PARTITION)
        data = fh.read(64 << 20)
    from datetime import datetime, timezone

    when = datetime.strptime(start, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    ticks = round((when - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 1_000_000) * 10
    probe = struct.pack("<Q", ticks)[1:]   # the FILETIME's sub-microsecond digit is not in the text: skip that byte
    places = [i - 1 for i in range(len(data)) if data.startswith(probe, i) and (i - 1) // 4096 != 35]
    seen = set()
    for at in places:   # the table's two copies: one change in each
        _, findings = run(refs_fs.RefsFS(_OneByteFlipped(path, PARTITION + at - 0x10 + 3), PARTITION))
        details = [f["detail"] for f in findings if f["check"] == "volume information"]
        assert any("and its copy (0x501) differ" in d for d in details), findings
        seen.update("upgraded" if "upgraded in place" in d else "newer" if "newer than the boot" in d else "differ"
                    for d in details)
    assert seen == {"newer", "differ"}, seen   # object 0x500's version made newer than the boot record's


def test_a_volume_that_can_compress_says_compression_is_not_decoded(volume):
    """Limit refs-compression: ReFS 3.9 and later can compress files, which is not decoded, and how a compressed file
    is marked is not known here, so the volume says so once; the 3.4 and 3.7 volumes cannot compress."""
    name, path, _ = volume
    from cdexp.disk import SubFile

    disk = cli.open_any(str(path))
    fs = refs_fs.RefsFS(SubFile(disk, PARTITION, disk.size - PARTITION))
    if name == "2025":
        assert fs.problems == ["ReFS 3.14 can compress files (LZ4, ZSTD), which is not decoded: a compressed file's "
                               "contents would be read as stored"]
    else:
        assert fs.problems == []
    disk.close()


def test_stat_says_why_a_refs_file_reads_as_zeros():
    """The RTX laptop's Dev Drive ReFS 3.14 image of 2026-12-03, detached before a flush: every file kept its size
    and read as zeros, its one extent sparse, its text in the volume's free space. stat says so; a file whose data
    is allocated whole says nothing more."""
    import types

    from cdexp import cli

    def fs(stream):
        return types.SimpleNamespace(lookup=lambda path, ref=None: object(), streams=lambda entry: [stream])

    def extent(sparse=False, unwritten=False, length=10):
        return types.SimpleNamespace(sparse=sparse, unwritten=unwritten, length=length)

    row = {"path": "/data/text.txt", "ref": 1}
    lost = types.SimpleNamespace(name="", size=5748890, valid=5748890, inline=None, extents=[extent(True, length=1404)])
    assert cli.refs_data_note(fs(lost), row).startswith("not allocated: its 1404 cluster(s) are all sparse")
    short = types.SimpleNamespace(name="", size=100, valid=40, inline=None, extents=[extent()])
    assert cli.refs_data_note(fs(short), row) == ("valid data length 40 of 100 bytes: the 60 after it read as zeros "
                                                  "(written past it, or never written)")
    whole = types.SimpleNamespace(name="", size=100, valid=100, inline=None, extents=[extent(), extent(True)])
    assert cli.refs_data_note(fs(whole), row) is None              # partly sparse: a sparse file's holes, said nowhere
    inline = types.SimpleNamespace(name="", size=10, valid=10, inline=b"x" * 10, extents=[])
    assert cli.refs_data_note(fs(inline), row) is None


def test_no_live_page_of_a_directory_is_an_old_page(volume):
    """The engineering review's D-510 (2026-12-15): old_table_pages took only each directory table's root page as
    live, so in a table of more than one level every live leaf page was yielded as an old page (on these volumes
    111 to 134 of 156 to 187), and history reported its live names as stale copies from old pages."""
    name, path, manifest = volume
    fs = refs_fs.RefsFS(cli.open_any(str(path)), PARTITION)
    store = fs.store
    directories = list(store.objects())
    live = set()
    for oid in directories:
        seen: set = set()
        try:
            for _page in store.leaf_pages(store.objects()[oid].root, seen=seen):
                pass
        except Exception:
            continue
        live |= {store.translate(lcn) for physical, lcn in seen if not physical}
    assert any(store.parse_node(store.read_page(store.objects()[oid].root)).level for oid in directories)
    old = [lcn for _table, _page, lcn in fs.old_table_pages(directories)]
    assert old and not set(old) & live


def test_a_live_table_page_that_cannot_be_read_stays_an_old_one(volume, monkeypatch):
    """Our commit security review of f41b9170: a page was counted live when the walk reached it, before it was read,
    so one whose cluster could not be translated ended the history scan with RefsError, and one whose read failed
    was never scanned. Only pages read through the walk count as live now."""
    from cdexp.refs.minstore import RefsError as StoreError

    name, path, manifest = volume
    fs = refs_fs.RefsFS(cli.open_any(str(path)), PARTITION)
    store = fs.store
    directories = list(store.objects())
    whole = fs.live_table_pages(directories)
    real_read = store.read_page
    failed = []

    def failing(ref, physical=False):           # every page below a root, read through the walk, fails once
        if not physical and not failed and ref.lcns[0] not in {o.root.lcns[0] for o in store.objects().values()}:
            failed.append(store.translate(ref.lcns[0]))
            raise StoreError("a page that cannot be read")
        return real_read(ref, physical)

    monkeypatch.setattr(store, "read_page", failing)
    partial = fs.live_table_pages(directories)                  # no RefsError out of it
    assert failed and failed[0] in whole and failed[0] not in partial


def test_journal_places_a_folder_whose_id_is_past_64_bits(volume, tmp_path, capsys, monkeypatch):
    """journal on ReFS maps each live folder's packed ID to its path; one past 2^63 (a crafted object ID) was the
    ref column's rounded float there, so no record ever found it and its files' paths were <parent ...>."""
    import argparse

    from cdexp import journal

    name, path, manifest = volume
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    session = cli.Session(argparse.Namespace(disk=str(path), volume="1"))
    crafted = 0x123456789ABCDEF << 32
    session.index._insert([("/crafted", "/", "crafted", "dir", 0, crafted, 0)])
    session.index.db.commit()
    session.close()
    seen = []
    real = journal.RefsPaths
    monkeypatch.setattr(journal, "RefsPaths", lambda live: seen.append(live) or real(live))
    cli.main(["journal", "-v", "1", "--format", "json", str(path)])
    capsys.readouterr()
    assert seen and seen[0].get(crafted) == "/crafted"
    assert real(seen[0]).directory((0x123456789ABCDEF, 0)) == "/crafted"


def test_a_folder_the_source_did_not_give(volume, tmp_path, monkeypatch):
    """The index lacks it and says so, and its live files are not found "deleted" in the space around them. A page that
    is not given while it is read ahead costs nothing."""
    from cdexp import index
    from cdexp.blob import RemoteError
    from cdexp.disk import volumes
    from cdexp.refs.fs import ROOT, RefsFS
    from cdexp.refs.minstore import Minstore

    monkeypatch.setattr(index, "DIR_RETRY_WAITS", (0, 0))
    disk = cli.open_any(str(volume[1]))
    vol = next(v for v in volumes(disk) if v.fs_type == "refs")
    listed, read, failed = RefsFS.list, Minstore.read_page, []

    def once(self, *args, **kwargs):
        if not failed:
            failed.append(1)
            raise RemoteError("no answer")
        return read(self, *args, **kwargs)
    monkeypatch.setattr(Minstore, "read_page", once)
    ix = index.build_index(vol, disk, tmp_path / "whole", log=lambda m: None)
    folder = next(r for r in ix.db.execute("SELECT * FROM entries WHERE kind = 'dir' AND parent_path = '/' AND deleted = 0 "
                                           "AND path IN (SELECT parent_path FROM entries WHERE deleted = 0)"))
    assert failed and ix.unanswered() == 0
    ix.db.close()

    def lost(self, oid):
        if oid != ROOT and oid == folder["ref"] >> 32:
            raise RemoteError("no answer")
        return listed(self, oid)
    monkeypatch.setattr(RefsFS, "list", lost)
    ix = index.build_index(vol, disk, tmp_path / "short", log=lambda m: None)
    assert json.loads(ix.meta()["unanswered_paths"]) == [folder["path"], "/"]
    assert "not searched for deleted entries" in ix.unreadable()["/"]
    assert not list(ix.db.execute("SELECT 1 FROM entries WHERE deleted = 1"))
    ix.db.close()
