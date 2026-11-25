"""The ReFS 1.x reader (cdexp/refs/v1.py) against a volume Windows Server 2012 R2 made.

tests/fixtures/refs-2012r2.vhd.xz: a 2 GiB fixed VHD with ReFS 1.2 (64 KiB clusters) built by tests/azure/seed-refs.ps1
in a Server 2012 R2 guest (tests/azure/refs1x/); refs-2012r2.json.xz is Windows' manifest of every entry. ReFS 1.2
refused hard links, block cloning and a 200 KiB named stream (the manifest's notes say so).
"""

import hashlib
import json
import lzma
import struct

import pytest

from cdexp import cli, files
from cdexp.disk import SubFile, get_volume, volumes
from cdexp.refs.fs import ROOT
from cdexp.refs.v1 import Refs1FS

from test_floppy import FIXTURES
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
import fixturecopy

PARTITION = 33619968   # after a 32 MiB Microsoft reserved partition (Windows 2012 R2's diskpart layout)


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    out = tmp_path_factory.mktemp("refs1x") / "refs-2012r2.vhd"
    with lzma.open(FIXTURES / "refs-2012r2.vhd.xz") as src, open(out, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    yield out
    fixturecopy.remove(out.parent, "refs1x")   # tmp_path_factory's folders stay otherwise


@pytest.fixture(scope="module")
def manifest():
    return json.loads(lzma.decompress((FIXTURES / "refs-2012r2.json.xz").read_bytes()).decode("utf-8-sig"))


@pytest.fixture(scope="module")
def fs(image):
    with open(image, "rb") as f:
        yield Refs1FS(SubFile(f, PARTITION, image.stat().st_size - PARTITION - 512))


def test_metadata(fs, manifest):
    store = fs.store
    assert (store.boot.major, store.boot.minor, store.boot.cluster_size) == (1, 2, 65536)
    assert store.checkpoint.checksum_ok and store.checkpoint.sequence == 277     # the newer of two (276, 277)
    assert len(store.checkpoint.roots) == 6
    objects = store.objects()
    assert {0x500, 0x520, 0x530, 0x600} <= set(objects) and len([o for o in objects if o >= 0x701]) == 19
    assert manifest["root_id"] == f"{0:016x}{ROOT:016x}"
    assert fs.describe() == "ReFS 1.2, 64 KiB clusters, serial a0943dd6943db020"


def test_every_entry_matches_windows(fs, manifest):
    got = {}
    stack = [("", ROOT)]
    while stack:
        prefix, oid = stack.pop()
        for e in fs.list(oid):
            path = f"{prefix}/{e.name}"
            if path == "/System Volume Information":
                continue
            got[path] = e
            if e.is_dir and not e.attributes & 0x400:
                stack.append((path, e.file_id[0]))
    want = {e["path"]: e for e in manifest["entries"]}
    assert set(got) == set(want) and len(got) == 2040
    for path, w in want.items():
        e = got[path]
        assert f"{e.file_id[1]:016x}{e.file_id[0]:016x}" == w["id"], path
        assert (e.created, e.modified, e.changed, e.accessed, e.attributes) == \
            (w["created"], w["modified"], w["changed"], w["accessed"], w["attributes"]), path
        if w["kind"] != "file":
            continue
        assert e.size == w["size"], path
        streams = {s.name: s for s in fs.streams(e)}
        data = fs.read(streams[""]) if "" in streams else b""
        assert hashlib.sha256(data).hexdigest() == w["sha256"], path
        for name, s in (w.get("streams") or {}).items():
            assert hashlib.sha256(fs.read(streams[name])).hexdigest() == s["sha256"], f"{path}:{name}"
    assert not fs.store.stats.checksums_bad and fs.store.stats.checksums_ok >= 190


def test_index_links_and_cli(image, manifest, capsys, tmp_path):
    disk = cli.open_any(str(image))
    vol = next(v for v in volumes(disk) if v.fs_type == "refs")
    assert vol.fs.describe().startswith("ReFS 1.2") and vol.offset == PARTITION
    cli.main(["ls", str(image), "/links"])
    assert set(capsys.readouterr().out.split()) == {"junction", "relative.txt", "to-readme.txt"}
    from cdexp import index

    volume = get_volume(disk, vol.label)
    db = tmp_path / "index.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    idx = index.open_index(db)
    junction = idx.lookup("/links/junction")
    assert (junction["kind"], junction["link"]) == ("junction", next(
        e["target"] for e in manifest["entries"] if e["path"] == "/links/junction"))
    # Windows' manifest has no target for the two file symlinks (the seed's PowerShell 4 fallback did not capture
    # them); what is read is what seed-refs.ps1 gave mklink, a relative target kept as written.
    assert idx.lookup("/links/to-readme.txt")["link"] == "R:\\docs\\readme.txt"
    assert idx.lookup("/links/relative.txt")["link"] == "..\\docs\\one.bin"
    cli.main(["cat", str(image), "/docs/readme.txt:small"])
    assert capsys.readouterr().out == "s" * 98 + "\r\n"


def test_mlog_says_there_is_no_log(image):
    # ReFS 1.x has no metadata log: every block of this volume is accounted for without one (refs-plan, phase 6)
    with pytest.raises(SystemExit, match="no metadata log to read on ReFS 1.x"):
        cli.main(["mlog", str(image)])


def test_deleted_renamed_and_moved_entries(fs, manifest):
    from cdexp.refs.history import scan

    deleted = {a["path"]: a["sha256"] for a in manifest["actions"] if a["op"] == "delete"}
    hits = scan(fs).hits
    slack = {h.path: h.status for h in hits if h.status != "stale copy"}
    # Node slack: what the directory blocks still hold, also past each node's data-area end, where deleting the
    # last rows leaves them (the deleted folder is there)
    assert slack == {"/docs/before-rename.txt": "renamed", "/docs/moving.txt": "moved",
                     "/gone/deleted-100k.bin": "deleted", "/gone/deleted-small.txt": "deleted",
                     "/gone/deleted-dir": "deleted"}
    # Windows truncates a file before deleting it: the data attribute's sizes are 0 and its runs deleted rows. The
    # runs stay in the attribute's slack and the entry keeps the size, so the data comes back from node slack alone
    # (deleted-100k.bin has two runs).
    rebuilt = {h.path: h for h in hits if h.status == "deleted" and h.content is not None}
    assert set(rebuilt) == {"/gone/deleted-100k.bin", "/gone/deleted-small.txt"}
    for path, hit in rebuilt.items():
        assert hit.stream.rebuilt and hashlib.sha256(hit.content).hexdigest() == deleted[path], path
    live = {e["path"] for e in manifest["entries"]}
    assert {h.path for h in hits if h.status == "stale copy"} <= live   # older copies of rows of live entries
    # Old copies of directory blocks: every deleted file back, byte for byte, the deleted folder's too.
    old = {h.path: h for h in scan(fs, old_pages=True).hits if h.status == "deleted"}
    assert set(old) == set(deleted) | {"/gone/deleted-dir"}
    for path, digest in deleted.items():
        assert hashlib.sha256(old[path].content).hexdigest() == digest, path


def test_rebuilt_runs_must_be_whole(fs):
    """The runs of a truncated deleted file come from slack, which nothing checks: they are used only when they
    start at the file's first unit, follow one another, all point somewhere, and cover the size with no run to
    spare. Anything else rebuilds nothing."""
    from cdexp.refs.history import scan
    from cdexp.refs.v1 import _rebuilt_runs1, all_rows1

    hit = next(h for h in scan(fs).hits if h.path == "/gone/deleted-100k.bin")
    value = next(v for k, v in fs.attributes(hit.entry.record) if struct.unpack_from("<H", k, 8)[0] == 0x80)
    runs = [v for live, _k, v in all_rows1(value, 0) if not live]
    assert len(runs) == 2 and [e.length for e in _rebuilt_runs1(value, 102400)] == [4, 4]

    def changed(run: int, field: int, number: int) -> bytes:
        at = value.index(runs[run]) + 8 * field
        return value[:at] + struct.pack("<Q", number) + value[at + 8:]

    assert _rebuilt_runs1(changed(0, 0, 1), 102400) == []       # does not start at the first unit
    assert _rebuilt_runs1(changed(1, 0, 5), 102400) == []       # a gap between the runs
    assert _rebuilt_runs1(changed(1, 2, 0), 102400) == []       # a run that points nowhere
    assert _rebuilt_runs1(value, 8 * 16384 + 1) == []           # too short for the size
    assert _rebuilt_runs1(value, 4 * 16384) == []               # a run more than the size needs
    assert _rebuilt_runs1(value[:0x40], 102400) == []           # cut short


def _tampered(image, tmp_path, block: int, name: str):
    bad = tmp_path / name
    fixturecopy.copy(image, bad)
    with open(bad, "r+b") as f:
        f.seek(PARTITION + block * 16384 + 0x200)
        byte = f.read(1)
        f.seek(-1, 1)
        f.write(bytes([byte[0] ^ 0xFF]))
    return bad


def test_check_volume_clean_and_tampered(image, fs, tmp_path, capsys):
    cli.main(["check-volume", str(image)])
    out = capsys.readouterr().out
    assert "superblock: 3 of 3 copies readable" in out and "self-checksum ok" in out and "0 finding(s)" in out
    assert "checksums 389 ok, 0 bad block(s)" in out
    # One byte changed in a leaf block of /many (2,000 files): reported, and (as on 3.x) still read.
    many = next(e for e in fs.list() if e.name == "many").file_id[0]
    leaf = sorted(struct.unpack_from("<Q", page, 0)[0] for page in fs.store.leaf_pages(fs.store.objects()[many].root))[1]
    cli.main(["check-volume", str(_tampered(image, tmp_path, leaf, "leaf.vhd"))])
    out = capsys.readouterr().out
    assert f"metadata block {leaf} fails its checksum" in out and "1 bad block(s)" in out and "1 finding(s)" in out
    assert "2021 file records" in out
    # One byte changed in the object table's root (block 182): reported too.
    cli.main(["check-volume", str(_tampered(image, tmp_path, 182, "objects.vhd"))])
    assert "metadata block 182 fails its checksum" in capsys.readouterr().out


def test_change_journal(image, manifest, capsys):
    cli.main(["journal", str(image)])
    rows = capsys.readouterr().out.splitlines()
    deletes = {line.split(",")[6] for line in rows if "FILE_DELETE" in line}
    renames = {line.split(",")[6] for line in rows if "RENAME_NEW_NAME" in line}
    assert {a["path"] for a in manifest["actions"] if a["op"] == "delete"} | {"/gone/deleted-dir"} == deletes
    assert renames == {a["to"] for a in manifest["actions"] if a["op"] in ("rename", "move")}


def test_gui_browses_refs_1x(image, env, server):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "r12", "url": str(image)}, expect=201)
    vol = next(v for v in server.json("GET", "/api/disks/r12")["volumes"] if v["fs_type"] == "refs")
    assert vol["description"].startswith("ReFS 1.2, 64 KiB clusters")
    job = server.json("POST", f"/api/disks/r12/volumes/{vol['label']}/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    names = {row["name"] for row in server.json("GET", vol_url("r12", vol["label"], "ls", path="/docs"))}
    assert {"readme.txt", "backdated.txt", "one.bin"} <= names
    # A deleted file whose data was rebuilt from slack says so, as `cdexp stat` does
    entry = server.json("GET", vol_url("r12", vol["label"], "entry", path="/gone/deleted-small.txt"))
    assert entry["deleted"] and entry["refs"]["data"].startswith("rebuilt: Windows truncated the file")
    assert "data" not in (server.json("GET", vol_url("r12", vol["label"], "entry", path="/docs/readme.txt"))
                          .get("refs") or {})


def test_stat_says_data_was_rebuilt(image, manifest, capsysbinary):
    cli.main(["stat", str(image), "/gone/deleted-small.txt"])
    lines = capsysbinary.readouterr().out.decode().splitlines()
    assert lines[lines.index(next(x for x in lines if x.startswith("deleted")))].split() == ["deleted", "True"]
    assert any(x.split(None, 1) == ["data", files.REFS_REBUILT] for x in lines)
    cli.main(["cat", str(image), "/gone/deleted-small.txt"])
    want = next(a["sha256"] for a in manifest["actions"] if a["path"] == "/gone/deleted-small.txt")
    assert hashlib.sha256(capsysbinary.readouterr().out).hexdigest() == want
    cli.main(["stat", str(image), "/docs/readme.txt"])
    assert b"rebuilt: Windows truncated" not in capsysbinary.readouterr().out


def test_integrity_stream_checksums(image, fs, tmp_path, capsys):
    """ReFS 1.2 integrity streams: a CRC-64/NVME per 16 KiB unit after the run (data/integrity.bin, 256 KiB)."""
    entry = fs.lookup("/data/integrity.bin")
    stream = {s.name: s for s in fs.streams(entry)}[""]
    (extent,) = stream.extents
    assert extent.length == 16 and len(extent.digests) == 16
    before = fs.data_checksums_ok
    data = fs.read(stream)
    assert fs.data_checksums_ok - before == 16 and not fs.data_checksums_bad
    assert data.startswith(b"integrity block 0\n")
    cli.main(["check-volume", "--integrity", str(image)])
    out = capsys.readouterr().out
    assert "integrity streams: 1 stream(s), 16 16 KiB units ok, 0 bad" in out and "0 finding(s)" in out
    # one byte changed in the file's ninth 16 KiB: that unit fails, and the finding names the file
    cli.main(["check-volume", "--integrity", str(_tampered(image, tmp_path, extent.vlcn + 8, "data.vhd"))])
    out = capsys.readouterr().out
    assert "/data/integrity.bin: 1 cluster(s) fail their checksum" in out and "15 16 KiB units ok, 1 bad" in out


def test_gui_integrity_check_matches_the_cli(image, env, server):  # noqa: F811
    from test_gui_parity import _cli, _saved

    server.json("POST", "/api/disks", {"name": "r12", "url": str(image)}, expect=201)
    job = server.json("POST", "/api/disks/r12/volumes/1/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    job = server.json("POST", "/api/disks/r12/volumes/1/analysis/check-volume", {"integrity": True}, expect=202)["job"]
    job = server.wait_job(job["id"], timeout=120)
    assert job["status"] == "done", job["message"]
    saved = _saved(server, job, "json")
    assert b"16 16 KiB units ok, 0 bad" in saved
    assert saved == _cli(["check-volume", "-v", "1", str(image), "--integrity", "--json"])


def test_gui_mlog_explains_there_is_no_log(image, env, server):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "r12", "url": str(image)}, expect=201)
    job = server.json("POST", "/api/disks/r12/volumes/1/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    job = server.json("POST", "/api/disks/r12/volumes/1/analysis/mlog", {}, expect=202)["job"]
    job = server.wait_job(job["id"], timeout=120)
    assert job["status"] == "error" and "no metadata log to read on ReFS 1.x" in job["message"], job


def test_allocation_check(image, fs, tmp_path, capsys):
    """1.x: the cluster allocator (one bit per 64 KiB) and, in the metadata areas, the 16 KiB block allocator,
    against every referenced block. Clean, then with data written into an allocated block nothing points at."""
    from cdexp.refs import allocation

    coverage, findings = allocation.check(fs)
    assert not findings and coverage["allocation"].endswith(
        "13 allocated, unreferenced and all zero; 0 allocated, unreferenced and holding data; 0 referenced but marked free")
    captured = {}
    report = allocation._report
    allocation._report = lambda fs_, unit, a, r, res, name, *rest: captured.update(a=a, r=r, res=res) or ({}, [])
    try:
        allocation.check(fs)
    finally:
        allocation._report = report
    spare = min(captured["a"] - captured["r"] - set().union(*captured["res"].values()))
    cli.main(["check-volume", str(_tampered(image, tmp_path, spare, "spare.vhd"))])
    out = capsys.readouterr().out
    assert f"1 16 KiB block(s) at {spare} " in out and "hold data" in out


def test_allocator_rows_are_bounded():
    """A crafted allocator row's first block and count are cut to the volume, so it cannot drive a huge loop."""
    from cdexp.refs.allocation import _bounded

    row = struct.pack("<QQ", 10, 1 << 60) + bytes(48)
    assert _bounded(row, 1000) == (10, 990)
    assert _bounded(struct.pack("<QQ", 1 << 62, 5) + bytes(48), 1000) == (1000, 0)


def test_volume_information(image, capsys):
    cli.main(["check-volume", str(image)])
    # the live record is row 0x520 (as in the SweetScape ReFS.bt template and Georges' tool); row 0x540 names the
    # block holding the backup of the record (flags 0x184 there, 0x180 here: as formatting left it)
    assert ("volume information: created 2026-10-14T02:39:31.246472Z, last mounted 2026-10-14T02:39:31.644845Z "
            "(UTC); versions 1.2 and 1.2, flags 0x180; the backup (block 204, named by row 0x540): versions 1.2 and "
            "0.0, last mounted 2026-10-14T02:39:31.644845Z, the same creation time") in capsys.readouterr().out


def test_preview_versions_are_named_and_refused(image):
    """On-disk 2.0 and the other preview majors (7.2-22.2) came only from 2014-2015 preview builds: refused, and
    said to be one ("Windows ReFS versions" tables by 0xbadfca11 and XenoPanther)."""
    import io

    from cdexp import refs

    with open(image, "rb") as fh:
        fh.seek(PARTITION)
        boot = bytearray(fh.read(1 << 20))
    for (major, minor), preview in (((2, 0), True), ((22, 2), True), ((4, 1), False)):
        boot[0x28:0x2A] = bytes((major, minor))
        found = refs.open_refs(io.BytesIO(bytes(boot)))
        assert found.reason.startswith(f"ReFS {major}.{minor}") and "not supported yet" in found.reason
        assert ("preview format" in found.reason) is preview


def test_the_volume_says_its_reference_counts_are_not_read(fs):
    """Limit refs1x-refcounts, said once per volume: the index logs each of a file system's problems as a note."""
    assert fs.problems == ["ReFS 1.2: block reference counts are not read"]
