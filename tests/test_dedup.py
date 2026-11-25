"""Windows Data Deduplication (cdexp/dedup.py): deduplicated files rebuilt from the chunk store.

tests/fixtures/dedup-{2012r2,2016,2019,2022,2025}.vhd.xz: 1 GiB NTFS volumes that Windows Server 2012 R2, 2016,
2019, 2022 and 2025 deduplicated, made by tests/azure/seed-dedup.ps1 (free clusters zeroed afterwards with
tests/fixtures/zero-free-clusters.py). The .json files beside them are Windows' manifests: every file's
SHA-256 as Windows read it, after each optimization and at the end. In the end state random-copy.bin has been
optimized again after an edit, and text.txt was written to after the last optimization, so it is partly recalled.
"""

import contextlib
import csv
import hashlib
import io
import json
import lzma
import mmap
import struct
import zlib
from pathlib import Path

import pytest

from cdexp import cli, dedup, files
from cdexp.disk import volumes

from test_floppy import FIXTURES
import fixturecopy

VERSIONS = ("2012r2", "2016", "2019", "2022", "2025")
MANIFESTS = {v: json.loads((FIXTURES / f"dedup-{v}.json").read_text(encoding="utf-8-sig")) for v in VERSIONS}

pytestmark = pytest.mark.usefixtures("close_opened")   # the disks and sessions tests open, closed (conftest)


def _unpack(name: str, out):
    with lzma.open(FIXTURES / name) as src, open(out, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return out


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    d = tmp_path_factory.mktemp("dedup")
    yield {v: _unpack(f"dedup-{v}.vhd.xz", d / f"dedup-{v}.vhd") for v in VERSIONS}
    fixturecopy.remove(d, "dedup")   # tmp_path_factory's folders stay otherwise


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def _volume(path):
    return next(v for v in volumes(cli.open_any(str(path))) if v.fs_type == "ntfs")


def _final(version):
    return {f["path"]: f for f in MANIFESTS[version]["phases"]["final"]["files"]}


@pytest.mark.parametrize("version", VERSIONS)
def test_every_file_matches_windows(images, env, version, capsys):
    out = env / "out"
    cli.main(["cp", str(images[version]), "-v", "1", "-r", "/", "-o", str(out)])
    capsys.readouterr()
    for path, f in _final(version).items():
        assert hashlib.sha256((out / path.lstrip("/")).read_bytes()).hexdigest() == f["sha256"], path
    deduplicated = [p for p, f in _final(version).items() if "ReparsePoint" in f["attributes_text"]]
    assert sorted(deduplicated) == ["/random-copy.bin", "/random-edited.bin", "/random.bin", "/repeated.bin",
                                    "/sub/nested.txt", "/text.txt"]


@pytest.mark.parametrize("version", VERSIONS)
def test_reparse_data_and_recall(images, version):
    fs = _volume(images[version]).fs
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    def reparse(name):
        return dedup.parse_reparse(fs.mft.get(name).open("", ATTRIBUTE_TYPE_CODE.REPARSE_POINT).read())

    random = reparse("random.bin")
    assert random.format == {"2012r2": 0x0201, "2016": 0x0102}.get(version, 0x0103)
    assert [(r.stream_id, r.sequence, r.begin, r.end) for r in random.refs] == [(0x10000, 1, 0, 8 << 20)]
    assert random.recall_bitmap is None
    # The edit after the last optimization: 4 KiB at 3 MiB, unit 768. From 2019 on the bitmap in the reparse data
    # says so; on 2012 R2 and 2016 the reparse data marks page 0 of a bitmap kept in the chunk store's COW folder,
    # whose bits are 512-byte units on 2012 R2 (6144-6151).
    text = reparse("text.txt")
    assert text.recall_pages == (1 if version in ("2012r2", "2016") else 0)
    contents = files.open_entry(_volume(images[version]), {"ref": fs.mft.get("text.txt").segment,
                                                           "reparse_tag": dedup.TAG, "size": 6 << 20})[0]
    assert contents.recalled == (list(range(6144, 6152)) if version == "2012r2" else [768])
    # Without the recalled unit, the chunk store still has the file as it was before the edit.
    before = [f for f in MANIFESTS[version]["phases"]["reoptimized"]["files"] if f["path"] == "/text.txt"][0]
    contents.recalled = []
    assert hashlib.sha256(contents.read()).hexdigest() == before["sha256"]


def test_an_entry_without_the_tag_is_never_read_as_its_sparse_data(images):
    """An index from before non-resident reparse points were read has no tag for these files: the record says."""
    volume = _volume(images["2022"])
    segment = volume.fs.mft.get("random.bin").segment
    fh = files.open_entry(volume, {"ref": segment, "reparse_tag": None, "size": 8 << 20})[0]
    assert hashlib.sha256(fh.read()).hexdigest() == _final("2022")["/random.bin"]["sha256"]


def _patch(image, path: str, offset: int, data: bytes):
    """Overwrite `data` at `offset` of the file `path` inside the image's NTFS volume."""
    volume = _volume(image)
    fs = volume.fs
    position = 0
    for lcn, count in fs.mft.get(path).dataruns():
        size = count * fs.cluster_size
        if position <= offset < position + size:
            with open(image, "r+b") as fh:
                fh.seek(volume.offset + lcn * fs.cluster_size + offset - position)
                fh.write(data)
            return
        position += size
    raise AssertionError("offset not in the file")


@pytest.mark.parametrize("what", ["chunk", "stream map", "store"])
def test_damage_is_reported_not_returned(images, tmp_path, what):
    image = tmp_path / "damaged.vhd"
    fixturecopy.copy(images["2022"], image)
    store = "System Volume Information/Dedup/ChunkStore/{CCDBEB41-D021-4065-8684-1D8F1905F5B3}.ddp"
    if what == "chunk":      # a byte of random.bin's first chunk (stored as it is, at 0x5000 + its 0x58 header)
        _patch(image, store + "/Data/00000001.00010000.ccc", 0x5000 + 0x58 + 100, b"\xff")
        expected = "SHA-512"
    elif what == "stream map":  # the container of random.bin's first stream map entry
        _patch(image, store + "/Stream/00010000.00010000.ccc", 0x5000 + 0x68 + 8 + 4, struct.pack("<I", 7))
        expected = "not readable"
    else:                    # the stream map's header
        _patch(image, store + "/Stream/00010000.00010000.ccc", 0x5000 + 8, struct.pack("<I", 99))
        expected = "no chunk 1"
    volume = _volume(image)
    entry = {"ref": volume.fs.mft.get("random.bin").segment, "reparse_tag": dedup.TAG, "size": 8 << 20}
    with pytest.raises(files.ContentsUnavailable, match=expected):
        files.open_entry(volume, entry)[0].read()


def _reparse(data: bytes) -> bytes:
    """A reparse point around `data` (without its CRC-32), with the CRC-32 it needs."""
    data += struct.pack("<I", zlib.crc32(data))
    return struct.pack("<IHH", dedup.TAG, len(data), 0) + data


def test_reparse_data_is_checked():
    value = bytearray(_reparse(struct.pack("<HH", 0x0301, 12) + bytes(4)))
    with pytest.raises(dedup.DedupError, match="format 0x0301: not supported"):
        dedup.parse_reparse(bytes(value))
    value[12] ^= 1
    with pytest.raises(dedup.DedupError, match="CRC-32"):
        dedup.parse_reparse(bytes(value))
    with pytest.raises(dedup.DedupError):
        dedup.parse_reparse(b"\x13\x00\x00\x80" + bytes(4))


def test_0201_layouts_not_seen_are_refused(images):
    """Format 0x0201 (2012 R2): only the two layouts seen are read, and only 512-byte recall units with them."""
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    fs = _volume(images["2012r2"]).fs
    plain = fs.mft.get("random.bin").open("", ATTRIBUTE_TYPE_CODE.REPARSE_POINT).read()[8:-4]
    recalled = fs.mft.get("text.txt").open("", ATTRIBUTE_TYPE_CODE.REPARSE_POINT).read()[8:-4]
    assert dedup.parse_reparse(_reparse(plain)).recall_shift == 9

    def with_length(data):
        return data[:2] + struct.pack("<H", len(data) + 4) + data[4:]

    with pytest.raises(dedup.DedupError, match="a layout not seen yet"):   # an extra entry's worth of bytes
        dedup.parse_reparse(_reparse(with_length(plain + bytes(64))))
    with pytest.raises(dedup.DedupError, match="1 recall bitmap pages without"):   # pages without a bitmap
        dedup.parse_reparse(_reparse(plain[:20] + struct.pack("<I", 1) + plain[24:]))
    with pytest.raises(dedup.DedupError, match="0 recall bitmap pages with a"):   # a bitmap without pages
        dedup.parse_reparse(_reparse(recalled[:20] + struct.pack("<I", 0) + recalled[24:]))
    with pytest.raises(dedup.DedupError, match="length field"):
        dedup.parse_reparse(_reparse(plain[:2] + struct.pack("<H", 0x80) + plain[4:]))


def test_malformed_reparse_data_only_raises_dedup_error(images):
    """Random damage to real reparse data (both formats) gives DedupError, never another exception."""
    import random

    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    rng = random.Random(17)
    for version in VERSIONS:
        fs = _volume(images[version]).fs
        for name in ("random.bin", "text.txt"):
            value = fs.mft.get(name).open("", ATTRIBUTE_TYPE_CODE.REPARSE_POINT).read()
            for _ in range(300):
                damaged = bytearray(value)
                for _ in range(rng.randrange(1, 6)):
                    damaged[rng.randrange(8, len(damaged))] = rng.randrange(256)
                if rng.random() < 0.3:
                    damaged = damaged[:rng.randrange(len(damaged))]
                # Keep the CRC-32s right half of the time, so the damage reaches the parsers behind them.
                if rng.random() < 0.5 and len(damaged) > 16:
                    length = min(struct.unpack_from("<H", damaged, 4)[0], len(damaged) - 8)
                    struct.pack_into("<I", damaged, 8 + length - 4, zlib.crc32(bytes(damaged[8:8 + length - 4])))
                try:
                    dedup.parse_reparse(bytes(damaged))
                except dedup.DedupError:
                    pass
    with pytest.raises(dedup.DedupError):
        dedup.parse_reparse(bytes(dedup.REPARSE_MAX + 1))


def test_lznt1_is_read_a_block_at_a_time():
    stored = bytes(range(256)) * 16                       # 4 KiB
    block = struct.pack("<H", 0x3000 | (len(stored) - 1)) + stored  # an uncompressed LZNT1 block
    assert dedup._decompress(1, block * 3, 3 * 4096) == stored * 3
    # More blocks than the chunk's size: decoding stops after the size, and the length check refuses it.
    assert len(dedup._lznt1(block * 1000, 8192)) == 3 * 4096
    with pytest.raises(dedup.DedupError, match="decompresses to"):
        dedup._decompress(1, block * 1000, 8192)


def _before_edit(version, path):
    return [f for f in MANIFESTS[version]["phases"]["reoptimized"]["files"] if f["path"] == path][0]["sha256"]


@pytest.mark.parametrize("version", VERSIONS)
def test_before_recall(images, env, version, capsys):
    """A file written to since it was optimized: marked in the index, its ranges shown by stat, and its earlier
    contents read from the chunk store by cat --before-recall and exported by cp as NAME[before-recall]."""
    image = str(images[version])
    cli.main(["find", image, "-v", "1", "*", "--with", "recalled"])
    assert capsys.readouterr().out.split()[-1] == "/text.txt"
    cli.main(["ls", image, "-v", "1", "-l", "/"])
    marked = [line for line in capsys.readouterr().out.splitlines() if "[recalled]" in line]
    assert len(marked) == 1 and "text.txt" in marked[0]
    cli.main(["stat", image, "-v", "1", "/text.txt"])
    stat = capsys.readouterr().out
    assert "4096 bytes in 1 range(s), written to since it was optimized: 3145728-3149824" in stat
    assert "chunks in chunk store {" in stat

    buffer = io.BytesIO()
    with contextlib.redirect_stdout(io.TextIOWrapper(buffer)) as wrapper:
        cli.main(["cat", image, "-v", "1", "/text.txt", "--before-recall"])
        wrapper.flush()
    assert hashlib.sha256(buffer.getvalue()).hexdigest() == _before_edit(version, "/text.txt")
    for path, refusal in (("/random.bin", "not written to since it was optimized"),
                          ("/small.txt", "not a deduplicated file")):
        capsys.readouterr()
        with pytest.raises(SystemExit):
            cli.main(["cat", image, "-v", "1", path, "--before-recall"])
        assert refusal in capsys.readouterr().err

    out = env / "out"
    cli.main(["cp", image, "-v", "1", "-r", "/", "-o", str(out)])
    capsys.readouterr()
    assert hashlib.sha256((out / "text.txt").read_bytes()).hexdigest() == _final(version)["/text.txt"]["sha256"]
    earlier = out / "text.txt[before-recall]"
    assert hashlib.sha256(earlier.read_bytes()).hexdigest() == _before_edit(version, "/text.txt")
    assert sorted(p.name for p in out.rglob("*[[]before-recall]")) == ["text.txt[before-recall]"]
    with open(out / "cdexp-manifest.csv", newline="", encoding="utf-8") as fh:
        rows = {row["path"]: row for row in csv.DictReader(fh)}
    assert "before it was last written to" in rows["/text.txt::before-recall"]["notes"]
    assert "NAME[before-recall]" in rows["/text.txt"]["notes"]
    assert rows["/random.bin"]["notes"] == "Data Deduplication: rebuilt from the chunk store"


def test_before_recall_in_the_gui(images, env):
    import threading
    from urllib.parse import quote

    from cdexp.gui.server import make_server
    from test_gui import Client

    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        gui = Client(app.port, app.token)
        gui.json("POST", "/api/disks", {"name": "dedup", "url": str(images["2022"])}, expect=201)
        label = next(v["label"] for v in gui.json("GET", "/api/disks/dedup")["volumes"] if v["fs_type"] == "ntfs")
        base = f"/api/disks/dedup/volumes/{quote(label, safe='')}"
        job = gui.json("POST", f"{base}/index", {}, expect=202)["job"]
        if job:
            gui.wait_job(job["id"])
        assert [e["path"] for e in gui.json("GET", f"{base}/find?with=recalled")] == ["/text.txt"]
        entry = gui.json("GET", f"{base}/entry?path=/text.txt")
        assert entry["dedup"]["recalled"] == [[3145728, 3149824]]
        assert gui.json("GET", f"{base}/entry?path=/random.bin")["dedup"]["recalled"] == []
        assert gui.json("GET", f"{base}/entry?path=/small.txt")["dedup"] is None
        ticket = gui.json("POST", f"{base}/download-ticket", {"path": "/text.txt", "variant": "before-recall"},
                          expect=201)["ticket"]
        response, raw = gui.request("GET", f"{base}/download?ticket={ticket}", token=False)
        assert response.status == 200
        assert hashlib.sha256(raw).hexdigest() == _before_edit("2022", "/text.txt")
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.analyses.close()
        app.library.close()


# -- What the chunk store keeps that no file names --------------------------------------------------------------
#
# tests/fixtures/dedup-orphans-{2016,2019,2022,2025}.vhd.xz (tests/azure/seed-dedup-orphans.ps1):
# dedup's schedules disabled, so garbage collection never ran; gone.bin, gone-copy.bin (a copy of keep.bin) and
# gone-text.txt deleted after optimization, rewritten.bin overwritten whole and optimized again. The manifests hold
# Windows' hash of every file before that ("optimized") and after ("final").

ORPHANS = {v: json.loads((FIXTURES / f"dedup-orphans-{v}.json").read_text(encoding="utf-8-sig")) for v in VERSIONS}
GONE = ("/gone.bin", "/gone-copy.bin", "/gone-text.txt", "/rewritten.bin")


@pytest.fixture(scope="module")
def orphan_images(tmp_path_factory):
    d = tmp_path_factory.mktemp("dedup-orphans")
    yield {v: _unpack(f"dedup-orphans-{v}.vhd.xz", d / f"dedup-orphans-{v}.vhd") for v in VERSIONS}
    fixturecopy.remove(d, "dedup-orphans")   # tmp_path_factory's folders stay otherwise


def _dedup_rows(image, capsys, *extra):
    capsys.readouterr()
    cli.main(["dedup", str(image), "-v", "1", *extra])
    return list(csv.DictReader(io.StringIO(capsys.readouterr().out)))


@pytest.mark.parametrize("version", VERSIONS)
def test_deleted_and_rewritten_files_are_rebuilt_from_the_chunk_store(orphan_images, env, version, capsys):
    before = {f["path"]: f["sha256"] for f in ORPHANS[version]["phases"]["optimized"]["files"]}
    rows = _dedup_rows(orphan_images[version], capsys, "--extract", str(env / "recovered"))
    assert sorted(r["files"] for r in rows if r["status"] == "in use") == ["/keep.bin", "/rewritten.bin"]
    deleted = [r for r in rows if r["status"] == "deleted"]
    assert len(deleted) == 4 and all(r["recovered"] == "yes" for r in deleted)
    assert sorted(r["sha256"] for r in deleted) == sorted(before[path] for path in GONE)
    with open(env / "recovered" / "cdexp-recovered.csv", newline="", encoding="utf-8") as fh:
        written = list(csv.DictReader(fh))
    assert sorted(w["sha256"] for w in written) == sorted(r["sha256"] for r in deleted)
    for w in written:
        assert hashlib.sha256(Path(w["file"]).read_bytes()).hexdigest() == w["sha256"]


def test_a_stream_the_delete_log_does_not_vouch_for_is_unused(orphan_images, env, tmp_path, capsys):
    """An entry that fails its CRC-32 is not taken: its stream is listed as unused, and still rebuilt."""
    image = tmp_path / "damaged.vhd"
    fixturecopy.copy(orphan_images["2022"], image)
    store = next(iter(dedup.chunk_stores(_volume(image).fs)))
    fs = _volume(image).fs
    log = next(n for n in fs.mft.get(f"{store.path}/Stream").listdir() if n.endswith(".delete.log"))
    data = fs.mft.get(f"{store.path}/Stream/{log}").open().read()
    with open(image, "r+b") as fh, mmap.mmap(fh.fileno(), 0) as mapped:   # resident: in its MFT record
        at = mapped.find(data)
        assert at > 0 and mapped.find(data, at + 1) == -1
        mapped[at + 16 + 40 + 30] ^= 0xEE   # the second entry's zeros
    rows = _dedup_rows(image, capsys)
    assert sorted(r["status"] for r in rows) == ["deleted"] * 3 + ["in use"] * 2 + ["unused"]
    assert [r["recovered"] for r in rows if r["status"] == "unused"] == ["yes"]


@pytest.mark.parametrize("version", VERSIONS)
def test_after_garbage_collection_every_stream_is_in_use(images, env, version, capsys):
    rows = _dedup_rows(images[version], capsys)
    assert len(rows) == 6 and {r["status"] for r in rows} == {"in use"}


def test_dedup_in_the_gui_saves_what_the_cli_prints(orphan_images, env, capsys):
    import threading
    from urllib.parse import quote

    from cdexp.gui.server import make_server
    from test_gui import Client

    expected = io.StringIO()
    with contextlib.redirect_stdout(expected):
        cli.main(["dedup", str(orphan_images["2022"]), "-v", "1"])
    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        gui = Client(app.port, app.token)
        gui.json("POST", "/api/disks", {"name": "orphans", "url": str(orphan_images["2022"])}, expect=201)
        label = next(v["label"] for v in gui.json("GET", "/api/disks/orphans")["volumes"] if v["fs_type"] == "ntfs")
        base = f"/api/disks/orphans/volumes/{quote(label, safe='')}"
        job = gui.json("POST", f"{base}/analysis/dedup", {}, expect=202)["job"]
        job = gui.wait_job(job["id"], timeout=120)
        assert job["status"] == "done", job["message"]
        ticket = gui.json("POST", f"/api/jobs/{job['id']}/result-ticket", {"format": "csv"}, expect=201)["ticket"]
        response, raw = gui.request("GET", f"/api/jobs/{job['id']}/result/download?ticket={ticket}", token=False)
        assert response.status == 200 and raw == expected.getvalue().encode()
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.analyses.close()
        app.library.close()


def test_dedup_rebuilds_only_up_to_max_size(orphan_images, env, capsys):
    """A stream map can name one chunk many times (a few MB of evidence describing terabytes): streams over
    --max-size are listed, not rebuilt or written."""
    rows = _dedup_rows(orphan_images["2022"], capsys, "--max-size", "400000", "--extract", str(env / "x"))
    deleted = [r for r in rows if r["status"] == "deleted"]
    assert sorted(r["recovered"] == "yes" for r in deleted) == [False, False, False, True]   # gone.bin is 384 KiB
    assert all("--max-size" in r["recovered"] for r in deleted if r["recovered"] != "yes")
    assert len(list((env / "x").glob("*.bin"))) == 1


def test_only_well_formed_container_names_are_read():
    assert dedup._CONTAINER.fullmatch("00010000.00000001.ccc")
    for name in ("00010000.0000000g.ccc", "00010000.00000001.ccc/../x", "0001000.00000001.ccc", "x.00000001.ccc",
                 "00010000.00000001.ccc.ccc", "00010000.00000001.ccc\n"):
        assert not dedup._CONTAINER.fullmatch(name), name


# -- Writes far into a file, and a file too large for one stream map --------------------------------------------
#
# tests/fixtures/dedup-recall-{2012r2,2016,2019}.vhd.xz (tests/azure/seed-dedup-recall.ps1): 5 GiB volumes, schedules
# off. big.bin (300 MiB, one random 1 MiB block repeated) was written to after optimization, 4 KiB at 20 MiB and at
# 200 MiB: past the first page of a recall bitmap kept in COW\...RB (16 MiB of 512-byte units on 2012 R2, 128 MiB of
# 4 KiB units on 2016 and 2019). huge.bin (3 GiB of the same block) is too large for one stream map: 2016 and 2019
# name three streams of 1 GiB in their reparse data, 2012 R2 one stream whose map is a chain of three segments. On
# 2019 only (the seed's later version), huge.bin was also written to at 2.5 GiB: page 20 of its bitmap, in the third
# stream.

RECALL = ("2012r2", "2016", "2019", "2022", "2025")
RECALL_MANIFESTS = {v: json.loads((FIXTURES / f"dedup-recall-{v}.json").read_text(encoding="utf-8-sig"))
                    for v in RECALL}


@pytest.fixture(scope="module")
def recall_images(tmp_path_factory):
    d = tmp_path_factory.mktemp("dedup-recall")
    yield {v: _unpack(f"dedup-recall-{v}.vhd.xz", d / f"dedup-recall-{v}.vhd") for v in RECALL}
    fixturecopy.remove(d, "dedup-recall")   # tmp_path_factory's folders stay otherwise


def _recall(version, phase):
    return {f["path"]: f for f in RECALL_MANIFESTS[version]["phases"][phase]["files"]}


def _sha256(fh) -> str:
    digest = hashlib.sha256()
    while block := fh.read(16 << 20):
        digest.update(block)
    return digest.hexdigest()


def _open(volume, name, size, **kwargs):
    return files.open_entry(volume, {"ref": volume.fs.mft.get(name).segment, "reparse_tag": dedup.TAG,
                                     "size": size}, **kwargs)[0]


@pytest.mark.parametrize("version", RECALL)
def test_writes_past_the_first_recall_bitmap_page(recall_images, version):
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    volume = _volume(recall_images[version])
    final, optimized = _recall(version, "final")["/big.bin"], _recall(version, "optimized")["/big.bin"]
    contents = _open(volume, "big.bin", final["size"])
    assert _sha256(contents) == final["sha256"]
    assert contents.recalled_ranges() == [(20 << 20, (20 << 20) + 4096), (200 << 20, (200 << 20) + 4096)]
    # The bitmap in the reparse data names the current copy of each COW page: bit b, slot b + 2, page b // 2.
    reparse = dedup.parse_reparse(volume.fs.mft.get("big.bin").open("", ATTRIBUTE_TYPE_CODE.REPARSE_POINT).read())
    top = [i * 8 + b for i, byte in enumerate(reparse.recall_bitmap[:-4]) for b in range(8) if byte >> b & 1]
    assert top == {"2012r2": [2, 24], "2016": [0, 2], "2019": [0, 2], "2022": [0, 2], "2025": [0, 2]}[version]
    assert _sha256(_open(volume, "big.bin", final["size"], before_recall=True)) == optimized["sha256"]


@pytest.mark.parametrize("version", RECALL)
def test_a_file_over_several_streams_or_stream_map_segments(recall_images, env, version, capsys):
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    volume = _volume(recall_images[version])
    final = _recall(version, "final")["/huge.bin"]
    assert _sha256(_open(volume, "huge.bin", final["size"])) == final["sha256"]
    reparse = dedup.parse_reparse(volume.fs.mft.get("huge.bin").open("", ATTRIBUTE_TYPE_CODE.REPARSE_POINT).read())
    if version != "2012r2":
        assert [(r.begin, r.end, r.segments) for r in reparse.refs] == [(i << 30, (i + 1) << 30, 1) for i in range(3)]
    else:
        assert [(r.begin, r.end, r.segments) for r in reparse.refs] == [(0, 3 << 30, 3)]
    # The listing names every stream, a chained stream map once, and rebuilds none (all in use).
    rows = _dedup_rows(recall_images[version], capsys)
    assert {r["status"] for r in rows} == {"in use"}
    assert sorted(r["files"] for r in rows) == ["/big.bin"] + ["/huge.bin"] * len(reparse.refs)
    chunks = {"2012r2": 36865, "2016": 36867, "2019": 36867, "2022": 36867, "2025": 36867}[version]
    assert sum(int(r["chunks"]) for r in rows if r["files"] == "/huge.bin") == chunks


@pytest.mark.parametrize("version", ["2019", "2022", "2025"])
def test_a_far_write_in_a_later_stream(recall_images, version):
    """huge.bin on 2019 (and 2022 and 2025, which write the same), 4 KiB written at 2.5 GiB: bit 40 of the reparse data's bitmap names slot 42 (page 20) of the
    COW file of the first stream, though the write is in the third; that file's header gives the sequence number
    before the stream (2016's the other way round)."""
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    volume = _volume(recall_images[version])
    final, optimized = _recall(version, "final")["/huge.bin"], _recall(version, "optimized")["/huge.bin"]
    contents = _open(volume, "huge.bin", final["size"])
    assert _sha256(contents) == final["sha256"]
    assert contents.recalled_ranges() == [(2560 << 20, (2560 << 20) + 4096)]
    reparse = dedup.parse_reparse(volume.fs.mft.get("huge.bin").open("", ATTRIBUTE_TYPE_CODE.REPARSE_POINT).read())
    top = [i * 8 + b for i, byte in enumerate(reparse.recall_bitmap[:-4]) for b in range(8) if byte >> b & 1]
    assert top == [40] and reparse.recall_pages == 1
    assert _sha256(_open(volume, "huge.bin", final["size"], before_recall=True)) == optimized["sha256"]
    # The header must name the file's first stream, in 0x0103's order.
    store = dedup.ChunkStore(volume.fs, reparse.store)
    assert dedup._page(store.recall_slot(reparse.refs[0], 42, 0x0103))
    with pytest.raises(dedup.DedupError, match="does not belong"):
        store.recall_slot(reparse.refs[0], 42, 0x0102)


def test_a_0103_recall_value_not_seen_is_refused(recall_images):
    """0x0103's RbRp value beside the unit was 0 (bitmap in the reparse data) or 1 (in the COW file); 2 is refused,
    with every CRC-32 (RbRp, FeRp, the whole) made to hold, so only the value is wrong."""
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    volume = _volume(recall_images["2019"])
    raw = bytearray(volume.fs.mft.get("big.bin").open("", ATTRIBUTE_TYPE_CODE.REPARSE_POINT).read())
    assert dedup.parse_reparse(bytes(raw)).recall_pages == 1
    body = 12                                       # tag, length, reserved; then format and size (4 bytes)
    fe_entries = dedup._record(bytes(raw[body:-4]), b"FeRp")
    rb = bytes(raw[body:-4]).index(fe_entries[7][1]) + body
    _, size, offset = struct.unpack_from("<HHI", raw, rb + 16 + 8 * 2)
    struct.pack_into("<I", raw, rb + offset, 2)
    rb_len = len(fe_entries[7][1])
    struct.pack_into("<I", raw, rb + 4, zlib.crc32(raw[rb + 8:rb + rb_len]))
    struct.pack_into("<I", raw, body + 4, zlib.crc32(raw[body + 8:-4]))
    struct.pack_into("<I", raw, len(raw) - 4, zlib.crc32(raw[8:-4]))
    with pytest.raises(dedup.DedupError, match="recall value 2: not seen"):
        dedup.parse_reparse(bytes(raw))


def test_a_stream_map_segment_must_point_back_at_the_one_before(recall_images, tmp_path):
    """2012 R2's huge.bin: its second segment's back pointer changed, the chain is refused, not read past."""
    image = tmp_path / "damaged.vhd"
    fixturecopy.copy(recall_images["2012r2"], image)
    fs = _volume(image).fs
    store = next(iter(dedup.chunk_stores(fs)))
    path = f"{store.path}/Stream/00010000.00000001.ccc"
    head = bytearray(fs.mft.get(path).open().read()[0x13e000:0x13e000 + 0x68])
    assert head[:4] == b"Ckhr" and struct.unpack_from("<I", head, 0x28)[0] == 2   # it points back at segment 2
    struct.pack_into("<I", head, 0x28, 1)                                          # now at segment 1
    struct.pack_into("<Q", head, 0x60, dedup._crc64(bytes(head[:0x60])))           # and its CRC-64 still holds
    _patch(image, path, 0x13e000, bytes(head))
    volume = _volume(image)
    with pytest.raises(files.ContentsUnavailable, match="stream map 3 is not the one the file names"):
        _open(volume, "huge.bin", 3 << 30).read(1)


def test_a_stream_map_chain_is_bounded_in_total():
    """Each segment may be up to the stream map limit, the chain together no more."""
    ref = dedup.StreamRef(2, 0x10000, 0x3d4b0, 262216, bytes(16), 3 << 30, 0, segments=3)
    store = dedup.ChunkStore.__new__(dedup.ChunkStore)
    sizes = iter([8, dedup._SMAP_MAX])   # an empty first segment, then one that takes the chain over the limit
    store._container = lambda folder, prefix: "s"
    store._segment = lambda *a: (0, 0x68, next(sizes))
    store._read = lambda path, offset, size: b"Smap" + bytes(4)
    with pytest.raises(dedup.DedupError, match="over"):
        store.stream_map(ref)


def test_recalled_units_are_kept_as_pages_and_counted_without_listing():
    """Runs across a page boundary join; the summary counts bytes and runs from the pages; the last unit ends at the
    file's size."""
    fh = dedup.DedupFile.__new__(dedup.DedupFile)
    fh.shift, fh.size = 12, (2 * dedup._PAGE_UNITS) << 12
    fh.recalled = [0, 1, 5, dedup._PAGE_UNITS - 1, dedup._PAGE_UNITS, dedup._PAGE_UNITS + 1, 2 * dedup._PAGE_UNITS - 1]
    assert fh.recalled_summary() == (7 << 12, 4)
    page = dedup._PAGE_UNITS
    runs = [(0, 2), (5, 6), (page - 1, page + 2), (2 * page - 1, 2 * page)]
    assert fh.recalled_ranges() == [(a << 12, b << 12) for a, b in runs]
    assert fh.recalled_ranges(2) == [(0, 2 << 12), (5 << 12, 6 << 12)]
    fh.size -= 100                                     # the last unit is 100 bytes short
    assert fh.recalled_summary() == ((7 << 12) - 100, 4)


def test_a_recall_page_past_the_end_of_the_file_is_refused_before_it_is_read(recall_images):
    """A top bitmap naming a page past the file's units is refused without reading that page's COW slot."""
    volume = _volume(recall_images["2016"])
    store = next(iter(dedup.chunk_stores(volume.fs)))
    reparse = dedup.parse_reparse(volume.fs.mft.get("big.bin").open(
        "", __import__("dissect.ntfs.c_ntfs", fromlist=["x"]).ATTRIBUTE_TYPE_CODE.REPARSE_POINT).read())
    top = bytearray(reparse.recall_bitmap)
    top[100] = 0xFF                                    # pages 400-403: far past a 300 MiB file's two
    struct.pack_into("<I", top, 4092, zlib.crc32(bytes(top[:4092])))
    reparse.recall_bitmap = bytes(top)
    read = []
    original = store.recall_slot
    store.recall_slot = lambda ref, slot, *args: read.append(slot) or original(ref, slot, *args)
    with pytest.raises(dedup.DedupError, match="past the end of the file"):
        dedup.DedupFile(store, reparse, 300 << 20, None)
    assert all(slot < 800 for slot in read)
