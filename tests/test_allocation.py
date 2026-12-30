"""check-volume's allocation checks: clusters marked used that no file owns, whole clusters allocated beyond a
stream's size, a larger $Boot, RAM slack (opt-in), and a non-default cluster size (Cheong Kai Wee, 2006).

Uses tests/fixtures/ntfs-meta.img.gz (ntfs-3g); MFT record 70 is a 5,000-byte non-resident file. Real-volume
baselines are in cdexp/allocation.py.
"""

import gzip
import io
import json
import struct
from contextlib import redirect_stdout
from pathlib import Path

import pytest
from dissect.ntfs import NTFS

from cdexp import allocation, cli
import fixturecopy
from test_gui import server  # noqa: F401  (a fixture)

FIX = Path(__file__).parent / "fixtures"
FILE = 70


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@pytest.fixture
def image(env, tmp_path):
    path = tmp_path / "meta.img"
    with gzip.open(FIX / "ntfs-meta.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


def _report(*args) -> dict:
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        cli.main(["check-volume", *map(str, args), "--json"])
    return json.loads(buffer.getvalue())


def patch_record(image: Path, segment: int, edit) -> None:
    """Edit an MFT record as a disk editor would: undo the fixups, call edit(raw), redo them."""
    with open(image, "r+b") as fh:
        fs = NTFS(fh)
        size = fs._record_size
        position = fs.mft.get(0).dataruns()[0][0] * fs.cluster_size + segment * size
        fh.seek(position)
        raw = bytearray(fh.read(size))
        usa_offset, usa_count = struct.unpack_from("<HH", raw, 4)
        usn = bytes(raw[usa_offset:usa_offset + 2])
        for i in range(1, usa_count):
            raw[i * 512 - 2:i * 512] = raw[usa_offset + 2 * i:usa_offset + 2 * i + 2]
        edit(raw)
        for i in range(1, usa_count):
            raw[usa_offset + 2 * i:usa_offset + 2 * i + 2] = raw[i * 512 - 2:i * 512]
            raw[i * 512 - 2:i * 512] = usn
        fh.seek(position)
        fh.write(raw)


def _data_attribute(raw: bytearray) -> int:
    offset = struct.unpack_from("<H", raw, 0x14)[0]
    while struct.unpack_from("<I", raw, offset)[0] != 0x80:
        offset += struct.unpack_from("<I", raw, offset + 4)[0]
    return offset


def test_a_clean_volume(image):
    report = _report(image, "--ram-slack")
    assert report["coverage"]["allocation"].split("; ")[1:] == [
        "0 used cluster(s) no file owns", "0 stream(s) allocated whole clusters beyond their size",
        "$Boot 8192 bytes", "cluster size 4096 (default)"]
    # make-ntfs-meta.sh wrote 8 KiB and truncated the file to 5,000 bytes: ntfs-3g keeps the old bytes
    # after the end in the last sector, so this "clean" volume has RAM slack data by design.
    assert report["coverage"]["ram slack"].startswith("1 files checked, 1 with data (only files whose main stream is "
                                                      "non-resident")
    assert "resident files have no slack" in report["coverage"]["ram slack"]
    assert [(f["check"], f["ref"]) for f in report["findings"]] == [("ramslack", FILE)]


def test_clusters_used_that_no_file_owns(image, tmp_path):
    with open(image, "r+b") as fh:
        fs = NTFS(fh)
        bitmap = fs.mft.get("$Bitmap").open().read()
        free = next(c for c in range(2000, 0, -1) if not bitmap[c // 8] >> (c % 8) & 1)
        fh.seek(free * fs.cluster_size)
        fh.write(b"hidden in a cluster no file owns")
        lcn, _ = fs.mft.get("$Bitmap").dataruns()[0]
        fh.seek(lcn * fs.cluster_size + free // 8)
        byte = fh.read(1)[0]
        fh.seek(lcn * fs.cluster_size + free // 8)
        fh.write(bytes([byte | 1 << (free % 8)]))
    out = tmp_path / "unowned"
    report = _report(image, "--extract-unowned", out)
    finding = next(f for f in report["findings"] if f["check"] == "unowned")
    assert f"LCN {free}+1" in finding["detail"]
    assert Path(report["extracted"][0]["file"]).read_bytes().startswith(b"hidden in a cluster no file owns")


def test_whole_clusters_beyond_the_size(image):
    def grow(raw):
        attr = _data_attribute(raw)
        allocated = struct.unpack_from("<Q", raw, attr + 0x28)[0]
        struct.pack_into("<Q", raw, attr + 0x28, allocated + 2 * 4096)
    patch_record(image, FILE, grow)
    finding = next(f for f in _report(image)["findings"] if f["check"] == "overalloc")
    assert finding["ref"] == FILE and finding["detail"].startswith("2 whole cluster(s) allocated beyond")


def test_a_larger_boot_file(image):
    def grow(raw):
        attr = _data_attribute(raw)
        struct.pack_into("<Q", raw, attr + 0x28, 16384)
    patch_record(image, 7, grow)
    finding = next(f for f in _report(image)["findings"] if f["check"] == "boot")
    assert "$Boot has 16384 bytes allocated; Windows gives it 8192" in finding["detail"]


def test_ram_slack(image):
    with open(image, "r+b") as fh:
        fs = NTFS(fh)
        lcn, _ = fs.mft.get(FILE).dataruns()[-1]
        last = (lcn + 1) * fs.cluster_size  # the file's second (last) cluster
        fh.seek(last + 5000 % fs.cluster_size)  # from the end of the file to its sector's end
        fh.write(b"\0" * 120)
    assert not [f for f in _report(image, "--ram-slack")["findings"] if f["check"] == "ramslack"]
    with open(image, "r+b") as fh:
        fh.seek(last + 5000 % 4096 + 10)
        fh.write(b"RAM")
    assert not [f for f in _report(image)["findings"] if f["check"] == "ramslack"]  # opt-in
    finding = next(f for f in _report(image, "--ram-slack")["findings"] if f["check"] == "ramslack")
    assert finding["ref"] == FILE and finding["detail"].startswith("3 non-zero byte(s) between the end of the file")


def test_default_cluster_sizes():
    assert allocation.default_cluster_size(100 << 30) == 4096
    assert allocation.default_cluster_size(20 << 40) == 8192
    assert allocation.default_cluster_size(300 << 40) == 128 << 10


def test_refs_page_clusters_and_a_v1_bitmap_larger_than_its_row():
    """The engineering review's D-509 (2026-12-15):
    - the ReFS 3.x check recorded all four clusters of every page reference, while a page is read from only its first
      `slots`; on 64 KiB clusters (slots 1) the other three, 0 or all ones, were counted referenced, or ended the
      check on an unlisted container;
    - a ReFS 1.x allocator row whose bitmap is larger than its stated size read from a negative start, another part
      of the row taken for the bitmap."""
    import struct
    from types import SimpleNamespace

    from cdexp.refs import allocation

    ref = SimpleNamespace(lcns=(0x1234, 0, 0xFFFFFFFFFFFFFFFF, 0))
    assert allocation._page_lcns(ref, 1) == [0x1234]
    assert allocation._page_lcns(SimpleNamespace(lcns=(1, 2, 3, 4)), 4) == [1, 2, 3, 4]

    row = struct.pack("<QQII", 8, 0, 40, 64) + bytes(8) + b"\xff" * 8
    assert allocation._v1_bitmap(row, 1000) == (8, 64, b"\xff" * 8)
    short = struct.pack("<QQII", 8, 0, 4, 64) + b"\xff" * 24          # 8 bytes of bitmap, a size of 4
    assert allocation._v1_bitmap(short, 1000) is None


def test_a_boot_sector_with_no_size_is_said_not_matched_with_itself(image):
    """The engineering review's D-606: with the boot sector's total sectors 0, "the volume's last sector" was byte 0,
    the boot sector itself, and check_boot reported its backup as matching. It is said as a boot sector with no
    size, an inconsistency (Windows writes neither field as 0)."""
    from cdexp import volcheck

    with open(image, "r+b") as fh:
        fh.seek(0x28)
        fh.write(bytes(8))
    findings = [f for f in _report(image)["findings"] if f["check"] == "boot"]
    assert any("gives 0 sectors of 512 bytes: its backup cannot be placed" in f["detail"]
               and f["severity"] == "inconsistent" for f in findings), findings
    import types

    volume = types.SimpleNamespace(fh=open(image, "rb"), size=image.stat().st_size, offset=0)
    try:
        assert volcheck.check_boot(volume, None)["status"] == "no size"
    finally:
        volume.fh.close()


def test_the_survey_of_a_disk_under_one_sector(tmp_path):
    """The engineering review's D-606: diskcheck.survey sought size - 512 with no check, before the start of a
    disk smaller than a sector."""
    import io

    from cdexp import diskcheck

    class Tiny(io.BytesIO):
        size, allocated = 100, None
    report = diskcheck.survey(Tiny(b"\0" * 100))
    assert report["size"] == 100


def test_a_deleted_files_clusters_in_use_again_are_said(image):
    """The MCP server's round r1218 (W10 r1 item 5): a deleted file read by its record gave its old clusters' bytes,
    200 of them for QuickCrypto.ini, with nothing to say whether those clusters were its own still. $Bitmap says how
    many are in use again now. Record 70's clusters: in use (a live file here), then freed in $Bitmap."""
    from cdexp import files

    with open(image, "r+b") as fh:
        fs = NTFS(fh)
        record = fs.mft.get(FILE)
        runs = [(lcn, count) for lcn, count in record.dataruns("") if lcn is not None]
        found = files.ntfs_clusters_in_use(fs, record)
        assert found == {"clusters": sum(c for _, c in runs), "in_use_now": found["clusters"],
                         "contents": "all in use again now: what is read there is a later file's, not this one's"}
        bitmap = fs.mft.get("$Bitmap")
        (start, _), = [(lcn, n) for lcn, n in bitmap.dataruns("") if lcn is not None][:1]
        for lcn, count in runs:                       # free them in $Bitmap, as deleting the file does
            for c in range(lcn, lcn + count):
                fh.seek(start * fs.cluster_size + c // 8)
                byte = fh.read(1)[0]
                fh.seek(start * fs.cluster_size + c // 8)
                fh.write(bytes([byte & ~(1 << (c % 8))]))
    with open(image, "rb") as fh:
        fs = NTFS(fh)
        freed = files.ntfs_clusters_in_use(fs, fs.mft.get(FILE))
    assert freed["in_use_now"] == 0 and freed["contents"].startswith("free now")


def _set_bitmap(image, clusters, used: bool) -> None:
    with open(image, "r+b") as fh:
        fs = NTFS(fh)
        start = next(lcn for lcn, _ in fs.mft.get("$Bitmap").dataruns("") if lcn is not None)
        for c in clusters:
            at = start * fs.cluster_size + c // 8
            fh.seek(at)
            byte = fh.read(1)[0]
            fh.seek(at)
            fh.write(bytes([byte | 1 << c % 8 if used else byte & ~(1 << c % 8)]))


def test_a_deleted_files_download_says_its_clusters_are_in_use_again(image, server, monkeypatch):  # noqa: F811
    """Asked by the MCP server's session (2026-12-23): a deleted file's bytes came with nothing to say they can be a
    later file's. The header says how many clusters and how many in use, "unknown" on any doubt, and nothing for a
    live file."""
    from types import SimpleNamespace

    from cdexp import files
    from test_gui import vol_url

    with open(image, "rb") as fh:
        clusters = [c for lcn, n in NTFS(fh).mft.get(FILE).dataruns("") if lcn is not None for c in range(lcn, lcn + n)]
    assert len(clusters) > 1

    def header(name, **query):
        server.json("POST", "/api/disks", {"name": name, "url": str(image)}, expect=201)
        job = server.json("POST", vol_url(name, "0", "index"), {}, expect=202)["job"]
        assert server.wait_job(job["id"])["status"] == "done"
        response, raw = server.request("GET", vol_url(name, "0", "download", path=f"@{FILE}", **query))
        assert response.status == 200 and raw
        return response.getheader("X-Cdexp-Recovery")
    assert header("live") is None

    def delete(raw):
        struct.pack_into("<H", raw, 0x16, struct.unpack_from("<H", raw, 0x16)[0] & ~1)
    patch_record(image, FILE, delete)
    assert header("reused") == f"{len(clusters)} {len(clusters)}"
    _set_bitmap(image, clusters[1:], False)
    assert header("partly") == f"{len(clusters)} 1"
    _set_bitmap(image, clusters[:1], False)
    assert header("free") == f"{len(clusters)} 0"

    with open(image, "rb") as fh:
        fs = NTFS(fh)
        volume = SimpleNamespace(fs_type="ntfs", fs=fs)
        row = {"deleted": 1, "kind": "file", "ref": FILE, "size": 5000, "ntfs": None}
        assert files.deleted_clusters(volume, row) == (len(clusters), 0)
        assert files.deleted_clusters(volume, dict(row, deleted=0)) is None
        # any doubt is said: no record, no such stream, an extended attribute, another file system, a failed read
        assert files.deleted_clusters(volume, dict(row, ref=None)) == "unknown"
        assert files.deleted_clusters(volume, row, "nope") == "unknown"
        assert files.deleted_clusters(volume, row, "x", "ea") == "unknown"
        assert files.deleted_clusters(SimpleNamespace(fs_type="ext", fs=None), row) == "unknown"
        assert files.deleted_clusters(SimpleNamespace(fs_type="ntfs", fs=None), row) == "unknown"
        # a resident stream is in no cluster
        resident = next(n for n in range(24, 200) if _resident(fs, n))
        assert files.deleted_clusters(volume, dict(row, ref=resident)) is None
        # a reparse point: Windows' own compression keeps the contents in its stream's clusters, others elsewhere
        from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

        class Attributes(dict):
            DATA = [SimpleNamespace(name=n, header=SimpleNamespace(resident=False)) for n in ("", "WofCompressedData")]

        def reparse(tag):
            return SimpleNamespace(attributes=Attributes({ATTRIBUTE_TYPE_CODE.REPARSE_POINT: [1]}),
                                   open=lambda name, kind: io.BytesIO(struct.pack("<I", tag) + bytes(20)),
                                   dataruns=lambda name: [(clusters[0], 1)] if name else [(None, 2)])
        for tag, said in ((0x80000017, (1, 0)), (0x80000013, "unknown")):
            fake = SimpleNamespace(mft=SimpleNamespace(
                get=lambda ref, tag=tag: fs.mft.get(ref) if ref == "$Bitmap" else reparse(tag)))
            assert files.deleted_clusters(SimpleNamespace(fs_type="ntfs", fs=fake), row) == said
        # clusters past the end of $Bitmap, or more than are looked up: not counted as free
        end = len(fs.mft.get("$Bitmap").open().read()) * 8
        assert files._clusters_marked(fs, [(end - 3, 10)])[::2] == (3, False)
        monkeypatch.setattr(files, "MAX_CLUSTERS_CHECKED", 1)
        assert files.deleted_clusters(volume, row) == "unknown"
        assert files.ntfs_clusters_in_use(fs, fs.mft.get(FILE))["contents"].startswith("not all of its clusters")


def test_the_clusters_in_use_are_counted_wherever_a_run_starts():
    """Runs that start and end inside a byte of $Bitmap, against a count bit by bit."""
    from types import SimpleNamespace

    from cdexp import files

    bits = bytes((0b10110001, 0b00001111, 0b11100000, 0b01010101))
    fs = SimpleNamespace(mft=SimpleNamespace(get=lambda name: SimpleNamespace(open=lambda: io.BytesIO(bits))))
    for start in range(32):
        for count in range(1, 33 - start):
            used = sum(bits[c // 8] >> c % 8 & 1 for c in range(start, start + count))
            assert files._clusters_marked(fs, [(start, count)]) == (count, used, True), (start, count)


def _resident(fs, segment: int) -> bool:
    try:
        data = [a for a in fs.mft.get(segment).attributes.DATA if a.name == ""]
        return bool(data) and all(a.header.resident for a in data)
    except Exception:
        return False


def test_a_deleted_files_hash_row_says_its_clusters_are_in_use_again(image, tmp_path, capsys, monkeypatch):
    def delete(raw):
        struct.pack_into("<H", raw, 0x16, struct.unpack_from("<H", raw, 0x16)[0] & ~1)
    patch_record(image, FILE, delete)
    known = tmp_path / "known.txt"
    known.write_text("d41d8cd98f00b204e9800998ecf8427e\n")
    cli.main(["hashset", str(image), "--known-bad", str(known), "--show", "all", "--deleted", "--format", "json"])
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.startswith("{")]
    gone = [r for r in rows if r["deleted"] and r["size"] == 5000]
    assert gone and gone[0]["clusters"] == gone[0]["clusters_in_use"] > 0
    assert "most likely not the file's hash" in gone[0]["note"]
    assert all(r["clusters"] is None for r in rows if not r["deleted"])
    # beside it, that a file has no block and its attributes could not be read (overlayfs.py; tests/test_overlayfs.py has real ones)
    from cdexp import overlayfs

    monkeypatch.setattr(overlayfs, "not_known_said", lambda volume, entry: "NOT KNOWN")
    cli.main(["hashset", str(image), "--known-bad", str(known), "--show", "all", "--deleted", "--format", "json"])
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.startswith("{")]
    assert [r["note"] for r in rows if r["deleted"] and r["size"] == 5000] == [gone[0]["note"] + "; NOT KNOWN"]


def test_cat_says_a_deleted_files_clusters_are_in_use_again(image, capsysbinary):
    def delete(raw):
        struct.pack_into("<H", raw, 0x16, struct.unpack_from("<H", raw, 0x16)[0] & ~1)

    def said(*options):
        cli.main(["cat", str(image), f"@{FILE}", *options])
        out, err = capsysbinary.readouterr()
        assert out
        return "a later file's bytes" in err.decode()
    assert not said()
    patch_record(image, FILE, delete)
    assert said() and said("--slack") and said("--length", "5")


def test_a_deleted_files_manifest_row_says_its_clusters_are_in_use_again(image, tmp_path, server):  # noqa: F811
    """The copy most relied on later: its row in cdexp-manifest.csv says so, from cp and from the GUI's export. A
    manifest an older build began has no such columns, and its notes say it."""
    import csv

    from cdexp import files
    from test_gui import vol_url

    def delete(raw):
        struct.pack_into("<H", raw, 0x16, struct.unpack_from("<H", raw, 0x16)[0] & ~1)

    def rows(folder):
        with open(folder / "cdexp-manifest.csv", encoding="utf-8", newline="") as f:
            return list(csv.DictReader(f))
    cli.main(["cp", str(image), f"@{FILE}", "-o", str(tmp_path / "live")])
    live, = rows(tmp_path / "live")
    assert live["clusters"] == live["clusters_in_use"] == "" and "deleted" not in live["notes"]
    patch_record(image, FILE, delete)
    gone = tmp_path / "gone"
    cli.main(["cp", str(image), f"@{FILE}", "--deleted", "-o", str(gone)])
    row, = rows(gone)
    assert int(row["clusters"]) == int(row["clusters_in_use"]) > 0 and "a later file's bytes" in row["notes"]
    old = tmp_path / "old"
    old.mkdir()
    (old / "cdexp-manifest.csv").write_bytes((",".join(files.MANIFEST_COLUMNS[:19]) + "\r\n").encode())
    cli.main(["cp", str(image), f"@{FILE}", "--deleted", "-o", str(old)])
    row, = rows(old)
    assert "clusters" not in row and None not in row and "a later file's bytes" in row["notes"]
    handle, write_row = files.open_manifest(tmp_path / "m.csv")
    with handle:
        write_row(["s"], recovery="unknown")
        write_row(["s"], recovery=(3, 0))
    (tmp_path / "m").mkdir()
    (tmp_path / "m.csv").rename(tmp_path / "m" / "cdexp-manifest.csv")
    unknown, free = rows(tmp_path / "m")
    assert (unknown["clusters"], unknown["clusters_in_use"]) == ("unknown", "unknown") and "not known" in unknown["notes"]
    assert (free["clusters"], free["clusters_in_use"]) == ("3", "0") and "later file" not in free["notes"]

    server.json("POST", "/api/disks", {"name": "x", "url": str(image)}, expect=201)

    server.request("POST", vol_url("x", "0", "index"), {})       # cp indexed it already: no job to wait for
    path = server.json("GET", vol_url("x", "0", "entry", path=f"@{FILE}"))["path"]
    out = tmp_path / "gui"
    done = server.json("POST", vol_url("x", "0", "export"),
                       {"paths": [{"path": path, "ref": FILE}], "output": str(out)},
                       expect=202)["job"]
    assert server.wait_job(done["id"])["status"] == "done"
    row, = rows(out)
    assert int(row["clusters"]) == int(row["clusters_in_use"]) > 0
