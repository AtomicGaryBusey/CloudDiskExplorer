"""Apple disk images (cdexp/udif.py; sparse images and bundles, cdexp/applesparse.py) and the file systems inside
(cdexp/apple.py: HFS+, APFS).

Fixtures from tests/fixtures/make-dmg.sh (macOS hdiutil): HFS+ with zlib, ADC and bzip2 chunks, APFS with
LZFSE and LZMA chunks, and an AES-encrypted image (and make-dmg-encrypted.sh: encrypted DMGs, sparse images and
sparse bundles; see the section below). On 2026-10-13 the decompressed disks of twelve such images
(six chunk formats x HFS+/APFS) were byte-identical to hdiutil's own raw conversion (UDTO). The sparse and
segmented images of make-dmg-sparse.sh are checked against the attached image instead, since that conversion fills
"ignored" chunks with stale bytes (docs/findings/hdiutil-convert-ignored-chunks.md).
"""

import hashlib
import http.server
import io
import json
import os
import lzma
import random
import re
import shutil
import struct
import tarfile
import threading
from pathlib import Path

import pytest

pytest.importorskip("pyfshfs")
pytest.importorskip("dissect.apfs")

from cdexp import applecrypt, applesparse, cli, files, index, udif  # noqa: E402
from cdexp.disk import get_volume, volumes  # noqa: E402

from test_gui import env, server, vol_url  # noqa: E402,F401 (fixtures)
import fixturecopy  # noqa: E402
import portable  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
random.seed(5)
CONTENT = {"/hello.txt": b"hello dmg\n", "/random.bin": random.randbytes(64 * 1024 + 7),
           "/text.txt": b"compressible text line\n" * 5000, "/sub/nested.txt": b"nested\n",
           "/sub/rocket \U0001F680.txt": b"emoji\n"}
IMAGES = {"hfs-zlib": ("hfs", "zlib"), "hfs-adc": ("hfs", "ADC"), "hfs-bzip2": ("hfs", "bzip2"),
          "apfs-lzfse": ("apfs", "LZFSE"), "apfs-lzma": ("apfs", "LZMA")}


@pytest.mark.parametrize("name", list(IMAGES))
def test_every_file_reads_back(name, env, tmp_path):  # noqa: F811
    fs_type, chunks = IMAGES[name]
    disk = cli.open_any(str(FIXTURES / f"dmg-{name}.dmg"))
    assert isinstance(disk, udif.UdifDisk) and chunks in disk.kinds
    label = next(v.label for v in volumes(disk) if v.fs_type == fs_type)
    volume = get_volume(disk, label)
    db = tmp_path / "index.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    idx = index.open_index(db)
    for path, content in CONTENT.items():
        entry = idx.lookup(path)
        assert entry is not None, f"{name}: {path!r} missing"
        assert b"".join(files.stream(volume, disk, entry)) == content, f"{name}: {path!r}"


def test_apfs_volumes_are_listed_with_names(env):  # noqa: F811
    vols = volumes(cli.open_any(str(FIXTURES / "dmg-apfs-lzfse.dmg")))
    apfs = [v for v in vols if v.fs_type == "apfs"]
    assert [v.label for v in apfs] == ["0:apfs0"] and "TULFO" in apfs[0].description
    assert any("APFS container" in v.description for v in vols)


def test_a_bare_apfs_container_lists_its_volumes(env, tmp_path):  # noqa: F811
    # No partition map: a dd of a Mac's APFS container disk (/dev/diskN), or one of Apple's cryptex images.
    container = next(v for v in volumes(cli.open_any(str(FIXTURES / "dmg-apfs-lzfse.dmg"))) if "APFS container" in
                     v.description)
    container.fh.seek(0)
    (tmp_path / "container.img").write_bytes(container.fh.read(container.size))
    disk = cli.open_any(str(tmp_path / "container.img"))
    apfs = [v for v in volumes(disk) if v.fs_type == "apfs"]
    assert [v.label for v in apfs] == ["0:apfs0"] and "TULFO" in apfs[0].description
    volume = get_volume(disk, "0:apfs0")
    index.build_index(volume, disk, tmp_path / "index.db", log=lambda *_: None)
    idx = index.open_index(tmp_path / "index.db")
    for path, content in CONTENT.items():
        assert b"".join(files.stream(volume, disk, idx.lookup(path))) == content, path


def test_encrypted_dmg_without_its_password_says_how_to_unlock_it(env):  # noqa: F811
    with pytest.raises(applecrypt.ImageLocked, match=r"encrypted Apple disk image \(AES-128\).*cdexp unlock DISK -v image"):
        cli.open_any(str(FIXTURES / "dmg-encrypted.dmg"))


def test_adc():
    # A literal run of 4 ("abcd"), then a 2-byte reference: length 3 + 3, back 4 (overlapping copy).
    data = bytes([0x83]) + b"abcd" + bytes([(3 << 2) | 0, 3])
    assert udif.adc_decompress(data, 10) == b"abcdabcdab"


def test_prefetch_maps_to_compressed_chunks(env):  # noqa: F811
    disk = cli.open_any(str(FIXTURES / "dmg-hfs-zlib.dmg"))
    seen = []
    disk.fh.prefetch_ranges = lambda ranges, progress=None: seen.extend(ranges) or 0
    disk.prefetch_ranges([(0, 4096), (disk.size - 512, 512)])
    assert seen and all(offset < disk.fh.size for offset, _ in seen)


def test_gui_reads_a_dmg(env, server):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "mac", "url": str(FIXTURES / "dmg-apfs-lzma.dmg")}, expect=201)
    layout = server.json("GET", "/api/disks/mac")
    label = next(v["label"] for v in layout["volumes"] if v["fs_type"] == "apfs")
    job = server.json("POST", f"/api/disks/mac/volumes/{label}/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    names = {row["name"] for row in server.json("GET", vol_url("mac", label, "ls", path="/sub"))}
    assert "rocket \U0001F680.txt" in names
    response, raw = server.request("GET", vol_url("mac", label, "download", path="/random.bin"))
    assert response.status == 200 and hashlib.sha256(raw).digest() == hashlib.sha256(CONTENT["/random.bin"]).digest()


@pytest.mark.parametrize("kind,compress", [(udif.ZLIB, __import__("zlib").compress),
                                           (udif.BZIP2, __import__("bz2").compress),
                                           (udif.LZMA, __import__("lzma").compress)])
def test_decompression_is_capped_at_the_chunk_size(kind, compress):
    bomb = compress(bytes(8 << 20))  # 8 MiB of zeros in a few kilobytes
    assert len(bomb) < 64 << 10
    with pytest.raises(udif.UdifError, match="decompresses to more than its 4096 bytes"):
        udif._decompress(kind, bomb, 4096)  # never more than the chunk's declared size, nor cut down to it
    data = bytes(range(256)) * 16
    assert udif._decompress(kind, compress(data), 4096) == data       # a stream that ends at the size reads


@pytest.mark.parametrize("kind,compress", [(udif.ZLIB, __import__("zlib").compress),
                                           (udif.BZIP2, __import__("bz2").compress),
                                           (udif.LZMA, __import__("lzma").compress)])
def test_a_chunk_cut_short_is_refused_not_zero_filled(kind, compress):
    """The zlib truncation audit (2026-10-24): a stream cut short gave what it had without an error, and the chunk
    was zero-filled to its size: a damaged chunk read as other bytes."""
    stream = compress(bytes(range(256)) * 16)
    with pytest.raises(udif.UdifError, match="cut short"):
        udif._decompress(kind, stream[: len(stream) // 2], 4096)
    if kind == udif.ZLIB:                                              # its Adler-32 missing: not verified
        with pytest.raises(udif.UdifError, match="cut short"):
            udif._decompress(kind, stream[:-4], 4096)


def test_lzfse_bomb_is_refused_before_decompressing():
    lzfse = pytest.importorskip("lzfse")
    bomb = lzfse.compress(bytes(8 << 20))
    assert udif._lzfse_raw_size(bomb) == 8 << 20
    with pytest.raises(udif.UdifError, match="declares more"):
        udif._decompress(udif.LZFSE, bomb, 4096)
    assert udif._decompress(udif.LZFSE, lzfse.compress(b"x" * 5000), 5000) == b"x" * 5000
    with pytest.raises(udif.UdifError, match="larger than any"):
        udif._decompress(udif.ZLIB, b"", 128 << 20)


def test_hfs_planner_reads_the_catalog_extents():
    """The volume header's catalog, extents overflow and attributes extents: what the planner fetches in one batch."""
    from cdexp import cli
    from cdexp.disk import get_volume
    from cdexp.planners import hfs_metadata

    disk = cli.open_any(str(FIXTURES / "dmg-hfs-zlib.dmg"))
    volume = get_volume(disk, "auto")
    assert volume.fs_type == "hfs" and hfs_metadata(volume.fh) > 0


def test_apfs_planner_fetches_every_node_the_walk_reads(monkeypatch):
    """The object map and file system tree, a level per batch: listing the volume afterwards reads no B-tree node
    the planner did not fetch."""
    from cdexp import planners

    disk = cli.open_any(str(FIXTURES / "dmg-apfs-lzfse.dmg"))
    volume = get_volume(disk, next(v.label for v in volumes(disk) if v.fs_type == "apfs"))
    fs = volume.fs
    block = fs.container.block_size
    fetched, batches = set(), []

    def record(fh, ranges):
        batches.append(len(ranges))
        fetched.update(offset // block for offset, _ in ranges)

    monkeypatch.setattr(planners, "_fetch", record)
    assert planners.apfs_metadata(fs.fh, fs.container, fs.volume) == len(fetched) > 0
    assert len(batches) >= 2   # the object map's levels, then the file system tree's

    nodes = set()
    read_block = fs.container._read_block

    def watch(address, count=1):
        data = read_block(address, count)
        if int.from_bytes(data[24:26], "little") in (2, 3):   # OBJECT_TYPE_BTREE, OBJECT_TYPE_BTREE_NODE
            nodes.add(address)
        return data

    monkeypatch.setattr(fs.container, "_read_block", watch)
    monkeypatch.setattr(planners, "apfs_metadata", lambda *a: 0)
    assert {e.path for e in fs.entries()} >= set(CONTENT)
    assert nodes and nodes <= fetched


def test_apfs_planner_survives_damaged_nodes():
    from cdexp import planners

    rng = random.Random(3)
    for _ in range(2000):
        node = bytearray(rng.randbytes(4096))
        node[32:34] = rng.choice([b"\x00\x00", b"\x07\x00", b"\x03\x00"])   # root/leaf/fixed flags, or none
        parsed = planners._btree_values(bytes(node))
        assert parsed is None or isinstance(parsed[1], list)
    assert planners._btree_values(b"short") is None


def test_apfs_planner_is_bounded_on_a_crafted_tree(monkeypatch):
    """Every node an index node pointing at 500 new nodes: the planner fetches at most its byte budget of nodes,
    whatever the block size, and never holds more children than it may still fetch."""
    import io
    import struct
    from types import SimpleNamespace

    from cdexp import planners

    class Fanout(io.RawIOBase):
        def __init__(self, block):
            self.block, self.pos = block, 0

        def seek(self, pos, whence=0):
            self.pos = pos
            return pos

        def read(self, n=-1):
            address = self.pos // self.block
            node = bytearray(self.block)
            # a fixed-size index node (level 1) of 500 child pointers, each to a block not seen before
            struct.pack_into("<HHIHH", node, 32, planners._BTNODE_FIXED, 1, 500, 0, 4 * 500)
            for i in range(500):
                struct.pack_into("<HH", node, 56 + 4 * i, 16 * i, 8 * (i + 1))
                struct.pack_into("<Q", node, self.block - 8 * (i + 1), (address * 500 + i + 1) % (1 << 40))
            struct.pack_into("<Q", node, 48, 1)   # the object map's tree, when read as an omap_phys
            return bytes(node)

    monkeypatch.setattr(planners, "_APFS_MAX_BYTES", 8 << 20)   # 2,048 nodes of 4 KiB, 128 of 64 KiB
    for block in (4096, 65536):
        fetched, largest = [], []
        monkeypatch.setattr(planners, "_fetch", lambda fh, ranges: (fetched.append(len(ranges)),
                                                                    largest.append(len(ranges))))
        container = SimpleNamespace(block_size=block)
        volume = SimpleNamespace(xid=1, object=SimpleNamespace(apfs_omap_oid=1, apfs_root_tree_oid=1,
                                                               apfs_root_tree_type=planners._OBJ_PHYSICAL))
        total = planners.apfs_metadata(Fanout(block), container, volume)
        assert total == sum(fetched) <= planners._APFS_MAX_BYTES // block
        assert total == planners._APFS_MAX_BYTES // block   # it did reach the budget, and stopped there


# -- Sparse images, sparse bundles and segmented images -------------------------------------------------------
#
# tests/fixtures/dmg-sparse.tar.xz (make-dmg-sparse.sh, hdiutil): an HFS+ sparse image in 4 KiB bands (its band table
# over four headers), an APFS sparse image in 1 MiB bands, an APFS sparse bundle in 1 MiB bands with most band files
# never written, and a UDZO image cut by `hdiutil segment` into four parts. dmg-sparse.json has the tree's SHA-256s
# and each image's whole disk as macOS reads it attached (not hdiutil's raw conversion, UDTO: see
# docs/findings/hdiutil-convert-ignored-chunks.md).

SPARSE = json.loads((FIXTURES / "dmg-sparse.json").read_text(encoding="utf-8"))
SPARSE_FS = {"sparse-hfs-4k.sparseimage": "hfs", "sparse-apfs.sparseimage": "apfs",
             "bundle-apfs.sparsebundle": "apfs", "segmented.dmg": "hfs"}


@pytest.fixture(scope="module")
def sparse_dir(tmp_path_factory):
    out = tmp_path_factory.mktemp("dmg-sparse")
    with lzma.open(FIXTURES / "dmg-sparse.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(out, filter="data")
    return out


def _whole(disk) -> str:
    digest, position = hashlib.sha256(), 0
    while position < disk.size:
        disk.seek(position)
        block = disk.read(min(1 << 20, disk.size - position))
        digest.update(block)
        position += len(block)
    return digest.hexdigest()


@pytest.mark.parametrize("name", list(SPARSE_FS))
def test_sparse_and_segmented_disks_match_hdiutil(sparse_dir, name, env, tmp_path):  # noqa: F811
    """The whole disk, byte for byte as macOS reads it attached, and every file of the tree written into it."""
    disk = cli.open_any(str(sparse_dir / name))
    want = SPARSE["images"][name]
    assert disk.size == want["raw_size"] and _whole(disk) == want["raw_sha256"]
    label = next(v.label for v in volumes(disk) if v.fs_type == SPARSE_FS[name])
    volume = get_volume(disk, label)
    db = tmp_path / "index.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    idx = index.open_index(db)
    for path, sha in SPARSE["files"].items():
        entry = idx.lookup(path)
        assert entry is not None, f"{name}: {path!r} missing"
        assert hashlib.sha256(b"".join(files.stream(volume, disk, entry))).hexdigest() == sha, f"{name}: {path!r}"


def test_sparse_image_headers_and_bundle_bands(sparse_dir):
    image = applesparse.SparseImageDisk(open(sparse_dir / "sparse-hfs-4k.sparseimage", "rb"))
    assert image.band == 4096 and image.stored > 3 * 1008   # past the first header's 1,008 entries, and more
    bundle = cli.open_any(str(sparse_dir / "bundle-apfs.sparsebundle" / "Info.plist"))   # from its Info.plist too
    assert isinstance(bundle, applesparse.SparseBundleDisk) and bundle.band == 1 << 20
    stored = {int(p.name, 16) for p in (sparse_dir / "bundle-apfs.sparsebundle" / "bands").iterdir()}
    assert len(stored) < bundle.size // bundle.band   # most bands never written: they read as zeros
    gap = next(n for n in range(bundle.size // bundle.band) if n not in stored)
    bundle.seek(gap * bundle.band)
    assert bundle.read(bundle.band) == bytes(bundle.band) and bundle.missing >= 1


def test_sparse_image_refuses_a_crafted_band_table(sparse_dir, tmp_path):
    data = bytearray((sparse_dir / "sparse-apfs.sparseimage").read_bytes())
    data[0x40:0x44] = struct.pack(">I", 1 << 30)   # band 1,073,741,824 of a 24 MiB disk
    with pytest.raises(applesparse.SparseError, match="band 1073741824 of 24"):
        applesparse.SparseImageDisk(io.BytesIO(bytes(data)))
    data = bytearray((sparse_dir / "sparse-hfs-4k.sparseimage").read_bytes())
    first_next, = struct.unpack_from(">Q", data, 0x14)
    struct.pack_into(">Q", data, first_next + 0x0C, first_next)   # the second header names itself as the next
    with pytest.raises(applesparse.SparseError, match="seen before"):
        applesparse.SparseImageDisk(io.BytesIO(bytes(data)))
    data = bytearray((sparse_dir / "sparse-apfs.sparseimage").read_bytes())
    struct.pack_into(">I", data, 0x44, 1)   # band 1 named in two slots
    with pytest.raises(applesparse.SparseError, match="named twice"):
        applesparse.SparseImageDisk(io.BytesIO(bytes(data)))


def test_sparse_image_slots_must_be_inside_the_file(sparse_dir):
    """A slot that would start past the end of the file is refused: the table can never name more bands than the
    file has room for, whatever the headers chain."""
    data = bytearray((sparse_dir / "sparse-apfs.sparseimage").read_bytes())
    slots = (len(data) - 4096) // (1 << 20)   # 1 MiB bands
    named = set(struct.unpack_from(">1008I", data, 0x40))
    free = next(n for n in range(1, 25) if n not in named)
    struct.pack_into(">I", data, 0x40 + 4 * (slots + 3), free)   # a band not stored, named in a slot past the end
    with pytest.raises(applesparse.SparseError, match="past the end of the file"):
        applesparse.SparseImageDisk(io.BytesIO(bytes(data)))


@pytest.mark.parametrize("kind", ["symlink", "fifo", "outside"])
def test_sparse_bundle_files_must_be_regular_files_inside_it(sparse_dir, tmp_path, env, kind):  # noqa: F811
    """A bundle is evidence: a band that is a symbolic link (to a file of the examiner's), a FIFO (a read that would
    never return), or a bands folder that leads outside the bundle is refused, not followed."""
    bundle = tmp_path / "b.sparsebundle"
    shutil.copytree(sparse_dir / "bundle-apfs.sparsebundle", bundle)
    secret = tmp_path / "examiner.txt"
    secret.write_bytes(b"not the bundle's" * 100)
    if kind == "symlink":
        (bundle / "bands" / "0").unlink()
        portable.symlink(bundle / "bands" / "0", secret)
        match = "not opened|outside the sparse bundle"
    elif kind == "fifo":
        (bundle / "bands" / "0").unlink()
        if not hasattr(os, "mkfifo"):
            pytest.skip("Windows has no FIFOs")
        os.mkfifo(bundle / "bands" / "0")
        match = "not a regular file"
    else:
        outside = tmp_path / "elsewhere"
        shutil.move(str(bundle / "bands"), outside)
        portable.symlink(bundle / "bands", outside, directory=True)
        match = "outside the sparse bundle"
    disk = cli.open_any(str(bundle))
    with pytest.raises(applesparse.SparseError, match=match):
        disk.seek(0)
        disk.read(4096)


def test_encrypted_sparse_bundle_is_refused(sparse_dir, tmp_path, env):  # noqa: F811
    bundle = tmp_path / "enc.sparsebundle"
    shutil.copytree(sparse_dir / "bundle-apfs.sparsebundle", bundle)
    (bundle / "token").write_bytes(b"encrcdsa" + bytes(56))
    with pytest.raises(SystemExit, match="encrypted sparse bundle"):
        cli.open_any(str(bundle))


def test_segmented_dmg_needs_every_part_in_order(sparse_dir, tmp_path, env):  # noqa: F811
    disk = cli.open_any(str(sparse_dir / "segmented.dmg"))
    assert "split into 4 parts" in disk.fh.describe()
    work = tmp_path / "parts"
    shutil.copytree(sparse_dir, work)
    (work / "segmented.003.dmgpart").unlink()
    with pytest.raises(SystemExit, match="4-part segmented image, but a part is missing"):
        cli.open_any(str(work / "segmented.dmg"))
    with pytest.raises(SystemExit, match="open the first part"):
        cli.open_any(str(sparse_dir / "segmented.002.dmgpart"))
    swapped = "+".join(str(sparse_dir / n) for n in ("segmented.dmg", "segmented.003.dmgpart",
                                                     "segmented.002.dmgpart", "segmented.004.dmgpart"))
    with pytest.raises(SystemExit, match="part 2 of the set is segment 3 of 4"):
        cli.open_any(f"parts:{swapped}")


class _FolderHandler(http.server.BaseHTTPRequestHandler):
    """A folder over HTTP with Range support; a missing file is a 404, as a blob store answers."""

    root: Path = None

    def log_message(self, *args):
        pass

    def _file(self):
        path = (self.root / self.path.split("?", 1)[0].lstrip("/")).resolve()
        return path if path.is_file() and self.root in path.parents else None

    def do_HEAD(self):
        path = self._file()
        self.send_response(200 if path else 404)
        if path:
            self.send_header("Content-Length", str(path.stat().st_size))
            self.send_header("ETag", '"test"')
        self.end_headers()

    def do_GET(self):
        path = self._file()
        if path is None:
            self.send_response(404)
            self.end_headers()
            return
        start, end = (int(x) for x in re.match(r"bytes=(\d+)-(\d+)", self.headers["Range"]).groups())
        with open(path, "rb") as f:
            f.seek(start)
            data = f.read(end - start + 1)
        self.send_response(206)
        self.send_header("Content-Range", f"bytes {start}-{end}/*")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("ETag", '"test"')
        self.end_headers()
        self.wfile.write(data)


def test_sparse_bundle_over_https_reads_missing_bands_as_zeros(sparse_dir, env):  # noqa: F811
    """From its Info.plist's URL, the bands are fetched beside it; one never written is a 404, read as zeros."""
    handler = type("Handler", (_FolderHandler,), {"root": sparse_dir.resolve()})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/bundle-apfs.sparsebundle/Info.plist?sv=test&sig=SECRET"
        disk = cli.open_any(url)
        want = SPARSE["images"]["bundle-apfs.sparsebundle"]
        assert _whole(disk) == want["raw_sha256"] and disk.missing >= 1
        assert disk.stats.requests > 0
    finally:
        server.shutdown()
        server.server_close()


def test_a_bundles_bands_read_after_its_opening_are_kept_out_of_files_too(sparse_dir, env):  # noqa: F811
    """The commit security review: a band is opened when it is first read, after open_any has returned. For a disk held in
    memory only (blob.never_written) its URL, in the same secret folder, went into the cache's source.json then."""
    from cdexp import blob

    folder = sparse_dir.resolve()
    handler = type("Handler", (_FolderHandler,), {"root": folder})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/bundle-apfs.sparsebundle/Info.plist?sv=test&sig=SECRET"
        blob.never_written(url)
        assert _whole(cli.open_any(url)) == SPARSE["images"]["bundle-apfs.sparsebundle"]["raw_sha256"]
        written = [p.read_text(encoding="utf-8") for p in cli.CACHE.rglob("*.json*")]
        assert sum("held in memory only" in text for text in written) > 2
        assert not any("sparsebundle" in text or "bands" in text for text in written)
    finally:
        server.shutdown()
        server.server_close()


# -- Encrypted images --------------------------------------------------------------------------------------------
#
# tests/fixtures/dmg-encrypted.tar.xz (make-dmg-encrypted.sh, hdiutil create -encryption, test-only password): an
# AES-256 UDZO image, an AES-128 read-write image, an AES-256 sparse image in 4 KiB bands and an AES-256 sparse bundle
# with one band deleted and one cut short. dmg-encrypted.json has each disk as macOS reads it attached (with the
# password on standard input) and the tree's SHA-256s; dmg-encrypted.dmg (make-dmg.sh, password "test") is in it too.

ENCRYPTED = json.loads((FIXTURES / "dmg-encrypted.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def encrypted_dir(tmp_path_factory):
    out = tmp_path_factory.mktemp("dmg-encrypted")
    with lzma.open(FIXTURES / "dmg-encrypted.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(out, filter="data")
    shutil.copy(FIXTURES / "dmg-encrypted.dmg", out)
    return out


@pytest.mark.parametrize("name", list(ENCRYPTED["images"]))
def test_encrypted_images_decrypt_as_macos_reads_them(encrypted_dir, name, env, tmp_path):  # noqa: F811
    want = ENCRYPTED["images"][name]
    password = want.get("password", ENCRYPTED["password"])
    disk = cli.open_any(str(encrypted_dir / name), {"image": {"password": password}})
    assert "encrypted (AES-" in disk.describe()
    assert disk.size == want["raw_size"] and _whole(disk) == want["raw_sha256"]
    if name == "dmg-encrypted.dmg":   # make-dmg.sh's tree, checked with the other DMGs
        return
    volume = get_volume(disk, next(v.label for v in volumes(disk) if v.fs_type == "hfs"))
    db = tmp_path / "index.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    idx = index.open_index(db)
    for path, sha in ENCRYPTED["files"].items():
        entry = idx.lookup(path)
        assert entry is not None, f"{name}: {path!r} missing"
        assert hashlib.sha256(b"".join(files.stream(volume, disk, entry))).hexdigest() == sha, f"{name}: {path!r}"


def test_encrypted_images_refuse_a_wrong_password_and_name_the_way_in(encrypted_dir, env):  # noqa: F811
    for name in ("e256-udzo.dmg", "e256-hfs.sparseimage", "e256-hfs.sparsebundle"):
        with pytest.raises(applecrypt.ImageLocked, match="AES-256.*cdexp unlock DISK -v image"):
            cli.open_any(str(encrypted_dir / name))
        with pytest.raises(SystemExit, match="does not unlock this image"):
            cli.open_any(str(encrypted_dir / name), {"image": {"password": "wrong"}})


def test_unlock_an_encrypted_image_from_the_cli(encrypted_dir, env, monkeypatch, capsys):  # noqa: F811
    cli.main(["add", "sealed", str(encrypted_dir / "e256-hfs.sparsebundle")])
    with pytest.raises(SystemExit, match="cdexp unlock sealed -v image"):
        cli.main(["ls", "sealed", "/"])
    with pytest.raises(SystemExit, match="unlock it first with `cdexp unlock sealed -v image`"):
        cli.main(["unlock", "sealed", "-v", "0", "--passphrase", "x"])
    monkeypatch.setattr("sys.stdin", io.StringIO("wrong\n"))
    with pytest.raises(SystemExit, match="does not unlock"):
        cli.main(["unlock", "sealed", "-v", "image", "--password-stdin"])
    monkeypatch.setattr("sys.stdin", io.StringIO(f"wrong\n{ENCRYPTED['password']}\n"))   # tried in order
    cli.main(["unlock", "sealed", "-v", "image", "--password-stdin"])
    saved = json.loads(next((env / "config" / "keys").glob("*.json")).read_text(encoding="utf-8"))
    assert saved["volumes"]["image"] == {"password": ENCRYPTED["password"]}
    capsys.readouterr()
    cli.main(["cat", "sealed", "/hello.txt"])
    assert capsys.readouterr().out == "hello encrypted\n"
    cli.main(["add", "plain", str(FIXTURES / "dmg-hfs-zlib.dmg")])
    monkeypatch.setattr("sys.stdin", io.StringIO("x\n"))
    with pytest.raises(SystemExit, match="not an encrypted Apple disk image"):
        cli.main(["unlock", "plain", "-v", "image", "--password-stdin"])


def test_gui_unlocks_an_encrypted_image(encrypted_dir, env, server):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "gui-sealed", "url": str(encrypted_dir / "e256-udzo.dmg")}, expect=201)
    body = server.json("GET", "/api/disks/gui-sealed", expect=423)
    assert body["code"] == "image_locked" and "AES-256" in body["error"]
    assert body["unlock"] == "cdexp unlock gui-sealed -v image"
    for bad in ({}, {"password": ""}, {"password": 7}, {"password": "x", "other": 1}):
        server.json("POST", "/api/disks/gui-sealed/unlock-image", bad, expect=400)
    wrong = server.json("POST", "/api/disks/gui-sealed/unlock-image", {"password": "wrong-guess"}, expect=422)
    assert wrong["code"] == "bad_key"
    server.json("POST", "/api/disks/gui-sealed/unlock-image", {"password": ENCRYPTED["password"]}, expect=200)
    vols = server.json("GET", "/api/disks/gui-sealed")["volumes"]
    assert any(v["fs_type"] == "hfs" for v in vols)
    bodies = b"".join(server.bodies)
    assert ENCRYPTED["password"].encode() not in bodies and b"wrong-guess" not in bodies
    saved = cli.load_keys("gui-sealed")["image"]
    assert saved == {"password": ENCRYPTED["password"]}   # as `cdexp unlock -v image` saves it
    # a disk that is not an encrypted image, and too many wrong passwords
    server.json("POST", "/api/disks", {"name": "gui-plain", "url": str(FIXTURES / "dmg-hfs-zlib.dmg")}, expect=201)
    assert server.json("POST", "/api/disks/gui-plain/unlock-image", {"password": "x"}, expect=409)["code"] == "not_encrypted"
    server.json("POST", "/api/disks", {"name": "gui-bundle", "url": str(encrypted_dir / "e256-hfs.sparsebundle")},
                expect=201)
    for _ in range(5):
        server.json("POST", "/api/disks/gui-bundle/unlock-image", {"password": "nope"}, expect=422)
    limited = server.json("POST", "/api/disks/gui-bundle/unlock-image", {"password": ENCRYPTED["password"]}, expect=429)
    assert limited["code"] == "rate_limited"


def _header(encrypted_dir, name="e256-udzo.dmg") -> bytearray:
    with open(encrypted_dir / name, "rb") as fh:
        return bytearray(applecrypt.read_header(fh))


def test_crafted_encryption_headers_are_refused(encrypted_dir):
    """Every field that steers the work (the iteration count, sizes, ciphers) is checked before it is used."""
    head = _header(encrypted_dir)
    entry = struct.unpack_from(">Q", head, 0x50)[0]
    cases = {
        "version 1": (8, ">I", 1),
        "cipher 0x00000011": (0x14, ">I", 17),
        "7-byte blocks": (0x34, ">I", 7),
        "16-byte blocks": (0x34, ">I", 16),         # a Cipher and an HMAC per 16 bytes
        "1048576-byte blocks": (0x34, ">I", 1 << 20),  # a 1 MiB fetch for every small read
        "1000 key entries": (0x48, ">I", 1000),
        "4000000000 iterations": (entry + 8, ">I", 4_000_000_000),
        "33-byte salt": (entry + 12, ">I", 33),
        "wrapped with 3DES": (entry + 88, ">I", 17),
        "no passphrase key entry": (0x4C, ">I", 2),
    }
    for message, (at, fmt, value) in cases.items():
        crafted = bytearray(head)
        struct.pack_into(fmt, crafted, at, value)
        with pytest.raises(applecrypt.AppleCryptError) as raised:
            applecrypt.AppleCipher(bytes(crafted), ENCRYPTED["password"])
        assert message in str(raised.value), message
    # many passphrase entries: each tried once, and their PBKDF2 work bounded together. The slots are copied to the
    # header's end first: the entry table grows over where the first slot was.
    def with_entries(slots: list[bytes], table: list[int]) -> bytes:
        crafted, at = bytearray(head), []
        for slot in slots:
            at.append(len(crafted))
            crafted += slot
        struct.pack_into(">I", crafted, 0x48, len(table))
        for k, n in enumerate(table):
            struct.pack_into(">IQQ", crafted, 0x4C + 20 * k, 1, at[n], 616)
        return bytes(crafted)

    real = bytes(head[entry:entry + 616])
    costly = bytearray(real)
    struct.pack_into(">I", costly, 8, applecrypt.MAX_ITERATIONS)   # wrong for the key, but within each entry's cap
    with pytest.raises(applecrypt.AppleCryptError, match="more than 20000000 PBKDF2 iterations in all"):
        applecrypt.AppleCipher(with_entries([bytes(costly)] * 3, [0, 1, 2]), ENCRYPTED["password"])
    # 64 entries naming one slot (the real one, last): tried once, and it unlocks
    assert applecrypt.AppleCipher(with_entries([real], [0] * 64), ENCRYPTED["password"]).bits == 256
    # a key entry that points past the header is not read
    crafted = bytearray(head)
    struct.pack_into(">Q", crafted, 0x50, len(head))
    with pytest.raises(applecrypt.AppleCryptError, match="shorter than its fields"):
        applecrypt.AppleCipher(bytes(crafted), ENCRYPTED["password"])


def test_block_numbers_use_all_32_bits_and_no_more(encrypted_dir):
    cipher = applecrypt.AppleCipher(bytes(_header(encrypted_dir)), ENCRYPTED["password"])
    assert len(cipher.decrypt(0xFFFFFFFF, bytes(cipher.block))) == cipher.block   # the last number there is
    with pytest.raises(applecrypt.AppleCryptError, match="past 32 bits"):
        cipher.decrypt(0xFFFFFFFF, bytes(2 * cipher.block))


# -- Encrypted APFS volumes (FileVault) ---------------------------------------------------------------------------
#
# tests/fixtures/apfs-encrypted.tar.xz (make-apfs-encrypted.sh, macOS diskutil): an APFS container in a sparse image with
# a plain volume and one macOS encrypted (`diskutil apfs addVolume -stdinpassphrase`, test-only password, a hint), the
# same tree copied into each through macOS. apfs-encrypted.json has the tree's SHA-256s, the password and the hint.

APFS_ENC = json.loads((FIXTURES / "apfs-encrypted.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def apfs_encrypted(tmp_path_factory):
    out = tmp_path_factory.mktemp("apfs-encrypted")
    with lzma.open(FIXTURES / "apfs-encrypted.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(out, filter="data")
    return out / "apfs-encrypted.sparseimage"


def _tree(volume, disk, tmp_path) -> dict:
    db = tmp_path / f"index-{volume.label.replace(':', '_')}.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    idx = index.open_index(db)
    out = {}
    for path in APFS_ENC["files"]:
        entry = idx.lookup(path)
        out[path] = hashlib.sha256(b"".join(files.stream(volume, disk, entry))).hexdigest() if entry else None
    return out


def test_encrypted_apfs_volume_is_listed_locked_with_its_hint(apfs_encrypted, env):  # noqa: F811
    disk = cli.open_any(str(apfs_encrypted))
    listed = {v.label: v for v in volumes(disk)}
    plain = next(v for v in listed.values() if "'PLAIN'" in v.description)
    sealed = next(v for v in listed.values() if "'ENC'" in v.description)
    assert plain.fs_type == "apfs" and "encrypted" not in plain.description
    assert sealed.fs_type is None
    assert f"encrypted (FileVault), password hint {APFS_ENC['hint']!r}" in sealed.description
    locked = get_volume(disk, sealed.label)
    assert (locked.encryption, locked.unlocked, locked.fs) == ("apfs", False, None)
    from cdexp.apple import ApfsFS, ApfsWrongPassword

    with pytest.raises(ApfsWrongPassword, match="the password does not unlock this APFS volume"):
        ApfsFS(locked.fh, int(locked.tree[5:]), password="wrong")


def test_unlock_an_encrypted_apfs_volume_from_the_cli(apfs_encrypted, env, monkeypatch, capsys, tmp_path):  # noqa: F811
    cli.main(["add", "mac", str(apfs_encrypted)])
    disk = cli.open_any(str(apfs_encrypted))
    label = next(v.label for v in volumes(disk) if "'ENC'" in v.description)
    plain = next(v.label for v in volumes(disk) if "'PLAIN'" in v.description)
    with pytest.raises(SystemExit, match=rf"apfs-encrypted; unlock it first with `cdexp unlock mac -v {label}"):
        cli.main(["ls", "mac", "-v", label, "/"])
    monkeypatch.setattr("sys.stdin", io.StringIO("wrong\n"))
    with pytest.raises(SystemExit, match="the password does not unlock this APFS volume"):
        cli.main(["unlock", "mac", "-v", label, "--password-stdin"])
    monkeypatch.setattr("sys.stdin", io.StringIO(f"wrong\n{APFS_ENC['password']}\n"))   # tried in order
    cli.main(["unlock", "mac", "-v", label, "--password-stdin"])
    with pytest.raises(SystemExit, match="is an APFS volume that is not encrypted"):
        cli.main(["unlock", "mac", "-v", plain, "--passphrase", "x"])
    keys = cli.load_keys("mac")
    unlocked = get_volume(disk, label, keys=keys)
    assert (unlocked.encryption, unlocked.unlocked, unlocked.fs_type) == ("apfs", True, "apfs")
    assert _tree(unlocked, disk, tmp_path) == APFS_ENC["files"]               # as macOS wrote them, encrypted
    assert _tree(get_volume(disk, plain), disk, tmp_path) == APFS_ENC["files"]  # and the plain volume beside it
    capsys.readouterr()
    cli.main(["info", "mac"])
    assert "apfs (key saved)" in capsys.readouterr().out


def test_gui_unlocks_an_encrypted_apfs_volume(apfs_encrypted, env, server):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "gui-mac", "url": str(apfs_encrypted)}, expect=201)
    vols = server.json("GET", "/api/disks/gui-mac")["volumes"]
    sealed = next(v for v in vols if "'ENC'" in v["description"])
    assert sealed["encryption"] == "apfs" and sealed["locked"] and APFS_ENC["hint"] in sealed["description"]
    base = f"/api/disks/gui-mac/volumes/{sealed['label']}"
    assert server.json("GET", f"{base}/ls?path=/", expect=423)["code"] == "locked"
    assert server.json("POST", f"{base}/unlock", {"password": "wrong-guess"}, expect=422)["code"] == "bad_key"
    # as `passphrase` too, as the MCP server's cdexp_unlock sends it (it answered 409 not_encrypted)
    assert server.json("POST", f"{base}/unlock", {"passphrase": "wrong-guess"}, expect=422)["code"] == "bad_key"
    assert server.json("POST", f"{base}/unlock", {"passphrase": APFS_ENC["password"]})["encryption"] == "apfs"
    vols = server.json("GET", "/api/disks/gui-mac")["volumes"]
    sealed = next(v for v in vols if "'ENC'" in v["description"])
    assert sealed["fs_type"] == "apfs" and not sealed["locked"] and "unlocked with the saved password" in sealed["description"]
    bodies = b"".join(server.bodies)
    assert APFS_ENC["password"].encode() not in bodies and b"wrong-guess" not in bodies
    plain = next(v for v in vols if "'PLAIN'" in v["description"])
    server.json("POST", f"/api/disks/gui-mac/volumes/{plain['label']}/unlock", {"password": "x"}, expect=409)


def test_gui_snapshot_of_a_locked_apfs_volume_is_unlocked_by_its_volume(apfs_encrypted, env, server, monkeypatch):  # noqa: F811
    """A locked volume's snapshots are listed locked; the message names the volume to unlock, and Unlock… on a
    snapshot unlocks its volume. (No fixture has an encrypted volume with snapshots: the list is stood in for.)"""
    from cdexp import apple

    real = apple.apfs_snapshots
    monkeypatch.setattr(apple, "apfs_snapshots", lambda fh, index: real(fh, index) or [(1, "stand-in", None, 9)])
    server.json("POST", "/api/disks", {"name": "gui-locked-snaps", "url": str(apfs_encrypted)}, expect=201)
    vols = server.json("GET", "/api/disks/gui-locked-snaps")["volumes"]
    sealed = next(v for v in vols if "'ENC'" in v["description"])["label"]
    snap = next(v for v in vols if v["label"] == f"{sealed}@snap1")
    assert snap["locked"] and f"unlock volume {sealed} to read it" in snap["description"]
    base = f"/api/disks/gui-locked-snaps/volumes/{sealed}@snap1"
    locked = server.json("GET", f"{base}/ls?path=/", expect=423)
    assert f"-v {sealed} ..." in locked["error"] and "@snap" not in locked["error"]
    assert server.json("POST", f"{base}/unlock", {"password": APFS_ENC["password"]})["encryption"] == "apfs"
    vols = server.json("GET", "/api/disks/gui-locked-snaps")["volumes"]
    assert not next(v for v in vols if v["label"] == sealed)["locked"]
    assert not next(v for v in vols if v["label"] == f"{sealed}@snap1")["locked"]


def test_apfs_key_derivation_is_bounded_before_any_work(monkeypatch):
    """The unlock records' iteration counts come from the evidence: one record, or all together, past the bound is
    refused before a password is tried."""
    from types import SimpleNamespace

    from cdexp import apple

    monkeypatch.setattr(apple, "_check_keybags", lambda _v: True)   # the extents: test_apfs_keybag_extents_...

    class Kek(dict):
        verified = True

        def verify(self):
            return self.verified

    def volume(*counts):
        keks = [Kek(blob={"iterations": SimpleNamespace(native=n)}) for n in counts]
        tried = []
        keybag = SimpleNamespace(keks=lambda: iter(keks))
        container = SimpleNamespace(keybag=SimpleNamespace(vek=lambda _u: object()))
        return SimpleNamespace(keybag=keybag, container=container, object=SimpleNamespace(apfs_vol_uuid=b"u"),
                               unlock=lambda p: tried.append(p)), tried

    v, tried = volume(apple.MAX_KEK_ITERATIONS + 1)
    with pytest.raises(apple.AppleError, match="PBKDF2 iterations: more than macOS writes"):
        apple.unlock_apfs(v, "pw")
    v, tried = volume(apple.MAX_KEK_ITERATIONS, apple.MAX_KEK_ITERATIONS, 1)
    with pytest.raises(apple.AppleError, match="iterations in all"):
        apple.unlock_apfs(v, "pw")
    assert tried == []   # refused before the password was used
    v, tried = volume(apple.MAX_KEK_ITERATIONS, apple.MAX_KEK_ITERATIONS, apple.MAX_KEK_ITERATIONS, -apple.MAX_KEK_ITERATIONS)
    with pytest.raises(apple.AppleError, match="asking for -10000000 PBKDF2"):   # would cancel one out of the total
        apple.unlock_apfs(v, "pw")
    v, tried = volume(*[1] * (apple.MAX_KEKS + 1))
    with pytest.raises(apple.AppleError, match="unlock records: more than macOS writes"):
        apple.unlock_apfs(v, "pw")
    assert tried == []
    v, tried = volume(500_000, 500_000)
    apple.unlock_apfs(v, "pw")
    assert tried == ["pw"]


def test_apfs_keys_tied_to_a_secure_enclave_are_said_so(monkeypatch):
    """FileVault on a Mac with Apple silicon or a T2 chip (a virtual Mac's too: macOS 27 in Parallels) wraps the unlock
    records with a key of its Secure Enclave: none passes the HMAC that a record wrapped in software carries, and the
    right password and recovery key both fail. That is said, rather than "the password does not unlock" it."""
    from types import SimpleNamespace

    from cdexp import apple

    monkeypatch.setattr(apple, "_check_keybags", lambda _v: True)
    blob = {"blob": {"iterations": SimpleNamespace(native=500_000)}}
    tried = []

    class Kek(dict):
        def __init__(self, verified):
            super().__init__(blob)
            self.verified = verified

        def verify(self):
            return self.verified

    def volume(*verified):
        keks = [Kek(v) for v in verified]
        return SimpleNamespace(keybag=SimpleNamespace(keks=lambda: iter(keks)),
                               container=SimpleNamespace(keybag=SimpleNamespace(vek=lambda _u: object())),
                               object=SimpleNamespace(apfs_vol_uuid=b"u"), unlock=tried.append)

    with pytest.raises(apple.AppleError, match="tied to the Mac that encrypted it .its Secure Enclave."):
        apple.unlock_apfs(volume(False, False), "pw")
    assert tried == []
    apple.unlock_apfs(volume(False, True), "pw")    # one record a password can open is enough to try
    assert tried == ["pw"]


# -- APFS snapshots ------------------------------------------------------------------------------------------------
#
# tests/fixtures/apfs-snapshots.tar.xz (make-apfs-snapshots.sh, in a macOS 27 virtual Mac): a 40 MB APFS disk image
# whose volume has two Time Machine local snapshots macOS took, with files changed, removed and added in between and
# after. apfs-snapshots.json has what macOS read in each snapshot (mounted read-only) and in the live volume.

APFS_SNAP = json.loads((FIXTURES / "apfs-snapshots.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def apfs_snapshots(tmp_path_factory):
    out = tmp_path_factory.mktemp("apfs-snapshots")
    with lzma.open(FIXTURES / "apfs-snapshots.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(out, filter="data")
    return out / "apfs-snapshots.dmg"


def _files(volume, disk, tmp_path) -> dict:
    """{path: SHA-256} of every file in a volume but macOS's own .fseventsd."""
    db = tmp_path / f"index-{volume.label.replace(':', '_').replace('@', '_')}.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    idx = index.open_index(db)
    paths = [e.path for e in volume.fs.entries() if e.kind == "file" and not e.path.startswith("/.fseventsd/")]
    return {p: hashlib.sha256(b"".join(files.stream(volume, disk, idx.lookup(p)))).hexdigest() for p in paths}


def test_apfs_snapshots_are_listed_oldest_first(apfs_snapshots, capsys):
    from cdexp.apple import apfs_snapshots as listed

    disk = cli.open_any(str(apfs_snapshots))
    volume = next(v for v in volumes(disk) if f"'{APFS_SNAP['volume']}'" in v.description)
    found = listed(volume.fh, int(volume.tree[5:]))
    assert [(n, name, xid) for n, name, _, xid in found] == [
        (i, s["name"], s["xid"]) for i, s in enumerate(APFS_SNAP["snapshots"], 1)]
    assert all(created for _, _, created, _ in found)
    cli.main(["info", str(apfs_snapshots)])
    out = capsys.readouterr().out
    assert (f"[{volume.label}@snap2] APFS snapshot '{APFS_SNAP['snapshots'][1]['name']}' of volume {volume.label}, "
            "created 2026-10-20T20:03:46Z") in out


def test_each_apfs_snapshot_reads_as_macos_read_it(apfs_snapshots, tmp_path):
    disk = cli.open_any(str(apfs_snapshots))
    label = next(v.label for v in volumes(disk) if f"'{APFS_SNAP['volume']}'" in v.description)
    for n, snap in enumerate(APFS_SNAP["snapshots"], 1):
        volume = get_volume(disk, f"{label}@snap{n}")
        assert volume.fs.describe() == f"APFS volume {APFS_SNAP['volume']!r}, snapshot {n}"
        assert _files(volume, disk, tmp_path) == snap["files"]
    assert _files(get_volume(disk, label), disk, tmp_path) == APFS_SNAP["live"]
    with pytest.raises(KeyError, match="no snapshot 3 .it has 2."):
        get_volume(disk, f"{label}@snap3")


def test_apfs_snapshots_from_the_cli(apfs_snapshots, env, capsysbinary):  # noqa: F811
    cli.main(["add", "snaps", str(apfs_snapshots)])
    disk = cli.open_any(str(apfs_snapshots))
    label = next(v.label for v in volumes(disk) if f"'{APFS_SNAP['volume']}'" in v.description)
    x = APFS_SNAP["xattr"]
    capsysbinary.readouterr()
    cli.main(["cat", "snaps", "-v", f"{label}@snap1", f"{x['path']}:{x['name']}"])
    assert capsysbinary.readouterr().out == x["value"].encode()
    big = {}
    for n in (1, 2):
        cli.main(["cat", "snaps", "-v", f"{label}@snap{n}", "/docs/big.bin"])
        big[n] = capsysbinary.readouterr().out
    start, end = APFS_SNAP["big_bin_changed"]
    changed = [i for i, (a, b) in enumerate(zip(big[1], big[2])) if a != b]
    assert len(big[1]) == len(big[2]) == 300000 and start <= changed[0] and changed[-1] < end
    cli.main(["diff", "snaps", "snaps", "-a", f"{label}@snap1", "-b", f"{label}@snap2"])
    captured = capsysbinary.readouterr()
    out = captured.out.decode()
    assert "1 added, 1 removed, 2 modified" in captured.err.decode()
    assert "- /gone.txt" in out and "+ /new.txt" in out and "M /a.txt" in out and "M /docs/big.bin" in out


def test_gui_lists_and_reads_apfs_snapshots(apfs_snapshots, env, server):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "gui-snaps", "url": str(apfs_snapshots)}, expect=201)
    vols = server.json("GET", "/api/disks/gui-snaps")["volumes"]
    snaps = [v for v in vols if "@snap" in v["label"]]
    assert [APFS_SNAP["snapshots"][i]["name"] in s["description"] for i, s in enumerate(snaps)] == [True, True]
    label = snaps[0]["label"]
    job = server.json("POST", f"/api/disks/gui-snaps/volumes/{label}/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    names = {row["name"] for row in server.json("GET", vol_url("gui-snaps", label, "ls", path="/"))}
    assert {"a.txt", "gone.txt", "docs"} <= names and "new.txt" not in names
    response, raw = server.request("GET", vol_url("gui-snaps", label, "download", path="/a.txt"))
    assert response.status == 200 and hashlib.sha256(raw).hexdigest() == APFS_SNAP["snapshots"][0]["files"]["/a.txt"]


def test_apfs_keybag_extents_are_bounded_before_they_are_read(apfs_encrypted):
    """A keybag's size comes from the evidence, and dissect.apfs reads and decrypts it whole: listing the volumes (for
    the hint) or unlocking must refuse a large one first, and a damaged keybag is an AppleError, not a crash."""
    from dissect.apfs import APFS

    from cdexp import apple

    disk = cli.open_any(str(apfs_encrypted))
    container = next(v for v in volumes(disk, detect=False) if (v.tree or "").startswith("apfs:"))

    def sealed():
        container.fh.seek(0)
        return next(v for v in APFS(container.fh).volumes if v.is_encrypted)

    volume = sealed()
    volume.container.sb.object.nx_keylocker.pr_block_count = 25_000   # about 100 MB
    with pytest.raises(apple.AppleError, match="container keybag of 25000 blocks"):
        apple.unlock_apfs(volume, APFS_ENC["password"])

    volume = sealed()
    from dissect.apfs.c_apfs import c_apfs

    entry = volume.container.keybag.entries[(volume.object.apfs_vol_uuid, c_apfs.KB_TAG.VOLUME_UNLOCK_RECORDS.value)]
    prange = c_apfs.prange(entry.ke_keydata)
    prange.pr_block_count = 10 ** 9
    entry.ke_keydata = prange.dumps()
    with pytest.raises(apple.AppleError, match="volume keybag of 1000000000 blocks"):
        apple.unlock_apfs(volume, APFS_ENC["password"])

    for start in (-5, 1 << 63):                                       # paddr_t is signed: negative, or wrapped
        volume = sealed()
        volume.container.sb.object.nx_keylocker.pr_start_paddr = start
        with pytest.raises(apple.AppleError, match="container keybag of 1 blocks"):
            apple.unlock_apfs(volume, APFS_ENC["password"])

    volume = sealed()
    volume.container.sb.object.nx_keylocker.pr_start_paddr = 0   # no keylocker at all
    with pytest.raises(apple.AppleError, match="holds no key for it"):
        apple.unlock_apfs(volume, APFS_ENC["password"])

    volume = sealed()
    keybag = volume.keybag
    for key, record in keybag.entries.items():
        if record.ke_tag == c_apfs.KB_TAG.VOLUME_UNLOCK_RECORDS.value:
            record.ke_keydata = b"\x30\x03\x02\x01"   # truncated DER
    with pytest.raises(apple.AppleError, match="a damaged APFS keybag"):
        apple.unlock_apfs(volume, APFS_ENC["password"])

    apple.unlock_apfs(sealed(), APFS_ENC["password"])   # the untouched keybag still opens


# -- Extended attributes and resource forks on HFS+ and APFS -------------------------------------------------------
#
# tests/fixtures/mac-xattrs.tar.xz (make-mac-xattrs.sh): an HFS+ and an APFS DMG holding the same tree, copied in by
# macOS: a download's quarantine and where-from attributes, a resource fork, a 20,000-byte attribute, a directory, a
# symlink and the root with attributes of their own, and two files macOS compressed (one's data in its decmpfs
# attribute, the other's in its resource fork). mac-xattrs.json is what macOS's `xattr -s` lists on each, with SHA-256s.

MAC_XATTRS = json.loads((FIXTURES / "mac-xattrs.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def mac_xattrs(tmp_path_factory):
    out = tmp_path_factory.mktemp("mac-xattrs")
    with lzma.open(FIXTURES / "mac-xattrs.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(out, filter="data")
    return out


@pytest.mark.parametrize("kind", ["hfs", "apfs"])
def test_extended_attributes_read_as_macos_lists_them(mac_xattrs, kind, tmp_path):
    """Every path's attributes, the root's and the resource fork included, have the names, sizes and contents macOS
    lists; the compressed files' internals (decmpfs, their resource fork) and APFS's own (a symlink's target) are not
    listed, as macOS does not list them, and their data reads decompressed. Two names that would escape alike stay
    apart, each with its own value; a decmpfs attribute on a file not marked compressed hides nothing, and the file
    reads as its (empty) data fork, as on macOS."""
    from cdexp.apple import _xattr_name

    want = MAC_XATTRS[kind]
    disk = cli.open_any(str(mac_xattrs / f"{kind}.dmg"))
    volume = next(v for v in volumes(disk) if v.fs_type == kind)
    db = tmp_path / "index.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    idx = index.open_index(db)
    for path, attributes in want["xattrs"].items():
        entry = idx.lookup(path)
        assert entry is not None, path
        listed = {_xattr_name(name): (size, digest) for name, (size, digest) in attributes.items()}
        assert len(listed) == len(attributes), path
        assert json.loads(entry["streams"] or "{}") == {name: size for name, (size, _) in listed.items()}, path
        for name, (size, digest) in listed.items():
            data = b"".join(files.stream(volume, disk, entry, size=size, ads=name))
            assert hashlib.sha256(data).hexdigest() == digest, (path, name)
    for path, digest in want["data"].items():   # compressed by macOS: on HFS+ these were not listed at all before
        entry = idx.lookup(path)
        assert entry["size"] == len(b"".join(files.stream(volume, disk, entry))), path
        assert hashlib.sha256(b"".join(files.stream(volume, disk, entry))).hexdigest() == digest, path
    assert not volume.fs.problems


def test_extended_attributes_from_the_cli(mac_xattrs, env, capfdbinary, tmp_path):  # noqa: F811
    """`cat PATH:NAME` with a name that holds a colon, `ls` naming them, and `cp` writing them as NAME[STREAM]."""
    want = MAC_XATTRS["apfs"]["xattrs"]
    cli.main(["add", "macx", str(mac_xattrs / "apfs.dmg")])
    capfdbinary.readouterr()
    cli.main(["cat", "macx", "/dl.txt:com.apple.metadata:kMDItemWhereFroms"])
    where = capfdbinary.readouterr().out
    assert hashlib.sha256(where).hexdigest() == want["/dl.txt"]["com.apple.metadata:kMDItemWhereFroms"][1]
    assert b"https://example.com/dl.txt" in where
    cli.main(["ls", "macx", "/"])
    err = capfdbinary.readouterr().err
    assert b"itself has 2 extended attributes" in err and b"user.on-root" in err
    with pytest.raises(SystemExit, match="has no stream 'nope'"):
        cli.main(["cat", "macx", "/dl.txt:nope"])
    out = tmp_path / "out"
    cli.main(["cp", "macx", "/forked.txt", "-o", str(out)])
    fork = (out / "forked.txt[com.apple.ResourceFork]").read_bytes()
    assert fork == bytes(range(256)) * 20 and (out / "forked.txt").read_bytes() == b"data fork\n"


def test_gui_downloads_an_extended_attribute(mac_xattrs, env, server):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "gui-x", "url": str(mac_xattrs / "hfs.dmg")}, expect=201)
    label = next(v["label"] for v in server.json("GET", "/api/disks/gui-x")["volumes"] if v["fs_type"] == "hfs")
    job = server.json("POST", vol_url("gui-x", label, "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    rows = {row["name"]: row for row in server.json("GET", vol_url("gui-x", label, "ls", path="/"))}
    want = MAC_XATTRS["hfs"]["xattrs"]["/dl.txt"]
    assert rows["dl.txt"]["streams"] == {name: size for name, (size, _) in want.items()}
    response, raw = server.request("GET", vol_url("gui-x", label, "download", path="/dl.txt",
                                                  stream="com.apple.quarantine"))
    assert response.status == 200 and hashlib.sha256(raw).hexdigest() == want["com.apple.quarantine"][1]
    found = server.json("GET", vol_url("gui-x", label, "find", pattern="*quarantine*"))
    assert [(row["path"], row.get("stream")) for row in found] == [("/dl.txt", "com.apple.quarantine")]


def test_attribute_names_cannot_make_directories_on_export(tmp_path):
    """An attribute name comes from the evidence and may hold '/': it is listed escaped, as file names are, so NAME[STREAM]
    stays one file under the export folder."""
    from cdexp.apple import _xattr_name

    assert _xattr_name("a/../../b") == "a\\x2f..\\x2f..\\x2fb"
    destination = files.safe_destination(tmp_path, {"path": f"/f[{_xattr_name('a/../../b')}]", "ref": 1, "deleted": 0},
                                         set())
    assert destination.parent == tmp_path.resolve() and "/" not in destination.name


def test_apfs_attribute_records_read_are_bounded(mac_xattrs, monkeypatch):
    """At most MAX_XATTRS attribute records are read from the tree for one inode, for its listing, its size and a symlink's
    target alike (dissect's node.xattr, node.size and readlink read them all first)."""
    from dissect.apfs.c_apfs import c_apfs

    from cdexp import apple

    monkeypatch.setattr(apple, "MAX_XATTRS", 2)
    disk = cli.open_any(str(mac_xattrs / "apfs.dmg"))
    fs = next(v for v in volumes(disk) if v.fs_type == "apfs").fs
    read: dict[int, int] = {}
    records = fs.volume._records

    def counting(oid, kind):
        for item in records(oid, kind):
            if kind == c_apfs.APFS_TYPE.XATTR:
                read[oid] = read.get(oid, 0) + 1
            yield item
    fs.volume._records = counting
    entries = {e.path: e for e in fs.entries()}
    assert len(MAC_XATTRS["apfs"]["xattrs"]["/dl.txt"]) == 3 and len(entries["/dl.txt"].streams) == 2
    assert read[entries["/dl.txt"].ref] <= 2 and max(read.values()) <= 2


def test_hfs_compression_flags_come_from_the_catalog(mac_xattrs):
    """The catalog's UF_COMPRESSED flags: the two files macOS compressed, not the one with only a decmpfs attribute."""
    from cdexp.apple import hfs_compressed_ids

    disk = cli.open_any(str(mac_xattrs / "hfs.dmg"))
    volume = next(v for v in volumes(disk) if v.fs_type == "hfs")
    marked = hfs_compressed_ids(volume.fh)
    by_path = {e.path: e.ref for e in volume.fs.entries()}
    assert {path for path, ref in by_path.items() if ref in marked} == {"/small.z", "/large.z"}


def test_hfs_fragmented_forks_follow_the_extents_overflow_file(mac_xattrs, tmp_path):
    """hfs-fragmented.dmg: files macOS scattered over more than the eight extents a catalog record holds. plain.bin is
    read by libfshfs; refused.bin, which libfshfs refuses (a decmpfs attribute, not compressed), through the catalog and
    the extents overflow file: both forks of both files as macOS read them."""
    from cdexp.apple import RESOURCE_FORK, hfs_data_forks

    want = MAC_XATTRS["hfs-fragmented"]
    disk = cli.open_any(str(mac_xattrs / "hfs-fragmented.dmg"))
    volume = next(v for v in volumes(disk) if v.fs_type == "hfs")
    db = tmp_path / "index.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    idx = index.open_index(db)
    for path, digests in want.items():
        entry = idx.lookup(path)
        streams = json.loads(entry["streams"])
        data = b"".join(files.stream(volume, disk, entry))
        fork = b"".join(files.stream(volume, disk, entry, size=streams[RESOURCE_FORK], ads=RESOURCE_FORK))
        assert (hashlib.sha256(data).hexdigest(), hashlib.sha256(fork).hexdigest()) == \
            (digests["data"], digests["rsrc"]), path
    refused = idx.lookup("/refused.bin")
    data_fork, resource_fork = hfs_data_forks(volume.fh, {refused["ref"]})[refused["ref"]]
    assert len(data_fork[1]) > 8 and len(resource_fork[1]) > 8   # past the catalog record's own eight
    assert not volume.fs.problems


def test_libfshfs_still_misreads_an_overflowing_resource_fork(mac_xattrs):
    """A canary for the workaround above: libfshfs (20260922) reads a resource fork past its eighth extent from the data
    fork's overflow records, so plain.bin's fork turns into its data at 64 KiB. HfsFS reads such forks from the catalog
    itself. When this fails, libfshfs has been fixed and the workaround (HfsFS._overflowing) can go."""
    disk = cli.open_any(str(mac_xattrs / "hfs-fragmented.dmg"))
    fs = next(v for v in volumes(disk) if v.fs_type == "hfs").fs
    root = fs.volume.get_root_directory()
    fe = next(e for e in (root.get_sub_file_entry(i) for i in range(root.number_of_sub_file_entries))
              if e.name == "plain.bin")
    fork = fe.get_resource_fork()
    data = fork.read_buffer(fork.size)
    assert hashlib.sha256(data).hexdigest() != MAC_XATTRS["hfs-fragmented"]["/plain.bin"]["rsrc"]
    assert b"plain data" in data[65536:65536 + 64] and b"plain data" not in data[:65536]


# tests/fixtures/hfs-catalog-overflow.tar.xz (make-hfs-catalog-overflow.sh): an HFS+ volume macOS filled, fragmented and
# then filled with names, so that its catalog has more extents than the volume header's eight and continues in the
# extents overflow file. hfs-catalog-overflow.json is what macOS listed and read.
CATALOG_OVERFLOW = json.loads((FIXTURES / "hfs-catalog-overflow.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def catalog_overflow(tmp_path_factory):
    out = tmp_path_factory.mktemp("hfs-catalog-overflow")
    with lzma.open(FIXTURES / "hfs-catalog-overflow.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(out, filter="data")
    disk = cli.open_any(str(out / "hfs-catalog-overflow.dmg"))
    yield disk, next(v for v in volumes(disk) if v.fs_type == "hfs")
    disk.close()


def _catalog_extents(fh):
    """The catalog's extents as macOS wrote them: the header's eight, then the extents overflow file's (file ID 4)."""
    from cdexp.apple import _hfs_complete, _hfs_fork, _hfs_overflow

    fh.seek(1024)
    header = fh.read(512)
    block, = struct.unpack_from(">I", header, 0x28)
    catalog = _hfs_fork(header, 0x110)
    return block, catalog, _hfs_complete(catalog, _hfs_overflow(fh, block, header, {(0, 4)}).get((0, 4)), block)


def test_hfs_catalog_in_the_extents_overflow_file(catalog_overflow, tmp_path):
    """A catalog past its eight extents: every name macOS listed, and every file's contents as macOS read them, through
    libfshfs (the listing) and through cdexp's own catalog walk (the compression flags), with no problem reported."""
    disk, volume = catalog_overflow
    want = CATALOG_OVERFLOW
    block, catalog, extents = _catalog_extents(volume.fh)
    held = sum(count for _, count in catalog[1])
    assert (held, sum(count for _, count in extents)) == (want["catalog_blocks"]["in_header"],
                                                        want["catalog_blocks"]["total"])
    assert held * block < catalog[0]   # the header alone does not reach the catalog's end
    db = tmp_path / "index.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    idx = index.open_index(db)
    names = sorted(row["name"] for row in idx.children("/") if row["name"].startswith(("fill", "name-")))
    digest = lambda lines: hashlib.sha256("\n".join(lines).encode()).hexdigest()
    assert (len(names), digest(names)) == (want["names"], want["listing"])
    contents = [f"{n} {hashlib.sha256(b''.join(files.stream(volume, disk, idx.lookup('/' + n)))).hexdigest()}"
                for n in names]
    assert digest(contents) == want["contents"]
    assert volume.fs.compressed == set() and not volume.fs.problems   # the catalog walked to its end


def test_hfs_planner_fetches_the_catalog_past_its_eight_extents(catalog_overflow, monkeypatch):
    """The prefetch covers every block of a catalog that continues in the extents overflow file, not only the blocks
    the volume header lists, and no more than the catalog's size."""
    from cdexp import planners

    _, volume = catalog_overflow
    block, catalog, extents = _catalog_extents(volume.fh)
    fetched = []
    monkeypatch.setattr(planners, "_fetch", lambda fh, ranges: fetched.extend(ranges))
    planners.hfs_metadata(volume.fh)
    blocks = {(offset + n) // block for offset, length in fetched for n in range(0, length, block)}
    wanted = {start + n for start, count in extents for n in range(count)}
    in_header = {start + n for start, count in catalog[1] for n in range(count)}
    assert wanted - in_header and wanted <= blocks


def test_hfs_special_file_reads_bisect_their_extents():
    """A catalog's extents come from the evidence (up to MAX_FORK_EXTENTS through the extents overflow file): a read
    looks only at the extents it touches, found by bisection, not at every extent before them, and returns the bytes in
    order across them."""
    from cdexp.apple import AppleError, MAX_FORK_EXTENTS, _hfs_read

    block = 512
    image = bytes(range(256)) * (2 * MAX_FORK_EXTENTS * block // 256)

    class Looked(list):   # counts the extents a read looks at
        looked = 0

        def __iter__(self):
            for item in super().__iter__():
                Looked.looked += 1
                yield item

        def __getitem__(self, i):
            Looked.looked += 1
            return super().__getitem__(i)

    extents = Looked((2 * n + 1, 1) for n in range(MAX_FORK_EXTENTS - 1))   # every other block of the image
    read = _hfs_read(io.BytesIO(image), block, extents, len(extents) * block, "catalog")
    Looked.looked = 0
    at = (len(extents) - 3) * block + 100
    data = read(at, 2 * block)
    want = b"".join(image[(2 * n + 1) * block:(2 * n + 2) * block] for n in range(len(extents) - 3, len(extents)))
    assert data == want[100:100 + 2 * block] and Looked.looked <= 4
    with pytest.raises(AppleError, match="the catalog ends at"):
        read(len(extents) * block - 10, 20)


def test_a_band_rewritten_in_place_changes_the_bundles_cache_identity(sparse_dir, tmp_path, env):  # noqa: F811
    """A band written in place (same size) changes neither the bundle folder's size nor its time, so an index built
    before was reused after the image changed. The bands' names, sizes and times are part of the identity now."""
    import os

    bundle = tmp_path / "b.sparsebundle"
    shutil.copytree(sparse_dir / "bundle-apfs.sparsebundle", bundle)

    def key():
        disk = cli.open_any(str(bundle))
        try:
            return cli._local_identity(str(bundle)) + cli._chain_identity(disk)
        finally:
            disk.close()

    before = key()
    assert key() == before                                                    # stable while nothing changes
    band = sorted((bundle / "bands").iterdir())[0]
    times = {p: os.stat(p) for p in (bundle, bundle / "bands")}
    data = bytearray(band.read_bytes())
    data[0] ^= 0xFF
    band.write_bytes(bytes(data))
    for p, st in times.items():                                               # the folders look untouched
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
    os.utime(band, ns=(os.stat(band).st_atime_ns, os.stat(band).st_mtime_ns + 1_000_000))
    assert key() != before


def test_an_lzfse_dmg_reads_the_same_without_the_lzfse_package(monkeypatch):
    """Windows on Arm has no lzfse wheel: LZFSE chunks are then decoded by dissect.util's Python decoder, the same
    bytes (slower), where before the image was refused. Checked by hiding the package: the whole disk hashes the same
    either way, and a chunk declaring more than its table entry allows is still refused first."""
    import builtins
    import hashlib

    def sha(disk):
        disk.seek(0)
        digest = hashlib.sha256()
        while block := disk.read(4 << 20):
            digest.update(block)
        disk.close()
        return digest.hexdigest()

    real = builtins.__import__
    hidden = []

    def no_lzfse(name, *args, **kwargs):
        if name == "lzfse":
            hidden.append(name)
            raise ImportError("No module named 'lzfse'")
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_lzfse)
    without = sha(cli.open_any(str(FIXTURES / "dmg-apfs-lzfse.dmg")))
    assert hidden, "the LZFSE branch was not taken"
    monkeypatch.undo()
    if pytest.importorskip("lzfse", reason="the comparison needs the package itself"):
        assert without == sha(cli.open_any(str(FIXTURES / "dmg-apfs-lzfse.dmg")))


def test_cut_off_adc_and_lzfse_headers_and_native_lzfse_errors_are_udif_errors(monkeypatch):
    """The engineering review's D-521 (2026-12-15): an ADC back-reference cut off by the chunk's end raised
    IndexError, an LZFSE block header cut off raised struct.error, and the native lzfse package's own error came out
    as is. Each is a UdifError, as every other damaged chunk is."""
    import struct
    import sys
    import types

    with pytest.raises(udif.UdifError, match="inside a back-reference"):
        udif.adc_decompress(bytes([0x83]) + b"abcd" + bytes([0x40]), 10)          # a 3-byte reference, 1 byte of it
    for magic in (b"bvxn", b"bvx1", b"bvx2"):
        with pytest.raises(udif.UdifError, match="header cut short"):
            udif._lzfse_raw_size(magic + struct.pack("<I", 10))
    def broken(data):
        raise RuntimeError("native lzfse failed")
    monkeypatch.setitem(sys.modules, "lzfse", types.SimpleNamespace(decompress=broken))
    with pytest.raises(udif.UdifError, match="does not decompress: RuntimeError"):
        udif._decompress(udif.LZFSE, b"bvx-" + struct.pack("<I", 1) + b"x" + b"bvx$", 1)


# tests/fixtures/hfs-finder.img.gz (make-hfs-finder.sh): an HFS+ volume whose hard links' private folder begins a catalog
# node, with Finder information, written by macOS. hfs-finder.json is what macOS gave for each entry.
HFS_FINDER = json.loads((FIXTURES / "hfs-finder.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def hfs_finder(tmp_path_factory):
    out = tmp_path_factory.mktemp("hfs-finder")
    disk = cli.open_any(str(fixturecopy.gunzip("hfs-finder.img.gz", out / "hfs.img")))
    volume = next(v for v in volumes(disk) if v.fs_type == "hfs")
    index.build_index(volume, disk, out / "index.db", log=lambda *_: None).db.close()
    idx = index.open_index(out / "index.db")
    yield disk, volume, idx
    idx.db.close()
    disk.close()


def test_hfs_files_libfshfs_finds_by_no_id_are_read(hfs_finder):
    """Listed, but refused by libfshfs's search by ID: each file's contents as macOS read them."""
    disk, volume, idx = hfs_finder
    missed = 0
    for path, want in HFS_FINDER.items():
        row = idx.lookup(path)
        assert (row["ref"], row["mtime"]) == (want["inode"], want["mtime"]), path
        if want["contents"] is None:
            continue
        try:
            volume.fs.volume.get_file_entry_by_identifier(row["ref"])
        except OSError:
            missed += 1
        assert b"".join(files.stream(volume, disk, row)).decode() == want["contents"], path
    assert missed           # else the fixture no longer shows it, or libfshfs was mended


def test_hfs_finder_information_and_date_added(hfs_finder):
    disk, volume, idx = hfs_finder
    for path, want in HFS_FINDER.items():
        row = idx.lookup(path)
        listed = json.loads(row["streams"] or "{}").get("com.apple.FinderInfo")
        assert listed == (len(want["finder"]) // 2 if want["finder"] else None), path
        if want["finder"]:
            told = b"".join(files.stream(volume, disk, row, size=listed, ads="com.apple.FinderInfo"))
            assert told.hex() == want["finder"], path
        assert row["added"] == want["added"], path
    assert sum(1 for w in HFS_FINDER.values() if w["finder"]) == 3


def _finder_edited(tmp_path, was: bytes, new: bytes):
    """({path: {stream: contents}}, the reader's problems) of the fixture with every `was` written as `new`."""
    image = fixturecopy.gunzip("hfs-finder.img.gz", tmp_path / "edited.img")
    data = image.read_bytes()
    assert was in data and len(was) == len(new)
    image.write_bytes(data.replace(was, new))
    disk = cli.open_any(str(image))
    try:
        volume = next(v for v in volumes(disk) if v.fs_type == "hfs")
        index.build_index(volume, disk, tmp_path / "i.db", log=lambda *_: None).db.close()
        idx = index.open_index(tmp_path / "i.db")
        rows = {r["path"]: dict(r) for r in idx.db.execute("SELECT * FROM entries")}
        idx.db.close()
        found = {path: {name: b"".join(files.stream(volume, disk, row, size=size, ads=name))
                        for name, size in json.loads(row["streams"] or "{}").items()} for path, row in rows.items()}
        return found, list(volume.fs.problems)
    finally:
        disk.close()


def test_an_attribute_named_as_the_finder_information_is_listed_beside_it(tmp_path):
    """macOS never writes com.apple.FinderInfo to the attributes file. A crafted one neither hides the catalog's nor is
    hidden by it (com.apple.provenance, which each file here has, renamed in the attributes file)."""
    finder = "com.apple.FinderInfo"
    plain, _ = _finder_edited(tmp_path, b"TEXTttxt", b"TEXTttxt")
    found, problems = _finder_edited(tmp_path, "com.apple.provenance".encode("utf-16-be"), finder.encode("utf-16-be"))
    want = bytes.fromhex(HFS_FINDER["/typed.txt"]["finder"])
    assert found["/typed.txt"] == {finder: want, finder + "\\attributes-file": plain["/typed.txt"]["com.apple.provenance"]}
    assert plain["/typed.txt"]["com.apple.provenance"] not in (b"", want)
    assert list(found["/old.txt"]) == [finder + "\\attributes-file"]       # with no Finder information of its own too
    assert any("/typed.txt: the attributes file holds an attribute named com.apple.FinderInfo" in p for p in problems) \
        or problems[-1] == "more problems not listed"


def test_a_symlinks_type_and_creator_on_a_regular_file_are_shown(tmp_path):
    found, _ = _finder_edited(tmp_path, b"TEXTttxt", b"slnkrhap")
    assert found["/typed.txt"]["com.apple.FinderInfo"] == b"slnkrhap" + bytes(24)
    assert "com.apple.FinderInfo" not in found["/link"]         # a symlink's own: macOS leaves them out


def test_attributes_of_one_name_are_each_listed():
    """Names libfshfs would give from a crafted attributes file: none hides another, and a compressed file's second
    decmpfs attribute is not hidden with its first."""
    import types

    from cdexp import apple

    attributes = [types.SimpleNamespace(name=n, size=i + 1) for i, n in enumerate(
        ["com.apple.decmpfs", "com.apple.decmpfs", "a", "a", "a", "a\\attributes-file", "com.apple.ResourceFork"])]
    fe = types.SimpleNamespace(number_of_extended_attributes=len(attributes), get_extended_attribute=attributes.__getitem__,
                               identifier=20, has_resource_fork=lambda: True,
                               get_resource_fork=lambda: types.SimpleNamespace(size=99))
    fs = apple.HfsFS.__new__(apple.HfsFS)
    fs._finder, fs.problems, fs.compressed = {}, [], {20}
    assert [(s.name, s.size) for s in fs._xattrs(fe, "/x")] == [
        ("com.apple.decmpfs", 2), ("a", 3), ("a\\attributes-file", 4), ("a\\attributes-file-2", 5),
        ("a\\x5cattributes-file", 6), ("com.apple.ResourceFork\\attributes-file", 7)]
    fs.compressed = set()
    listed = {s.name: s.size for s in fs._xattrs(fe, "/x")}
    assert len(listed) == 8 and listed["com.apple.ResourceFork"] == 99


# -- a DMG without its trailer -------------------------------------------------------------------------------------

NO_TRAILER = "no DMG trailer at its end, and no file system in it"


@pytest.mark.parametrize("name", ["apfs-lzfse", "apfs-lzma", "hfs-adc", "hfs-bzip2", "hfs-zlib"])
def test_a_dmg_cut_short_is_said_to_be(name, tmp_path, env, capsys):  # noqa: F811
    """It passed for an empty raw disk, or for the xz or bzip2 data that its first chunk is."""
    whole = (FIXTURES / f"dmg-{name}.dmg").read_bytes()
    for ending, said in ((".dmg", 1), (".DMG", 1), (".bin", 0)):
        path = tmp_path / f"cut{len(ending)}{ending}"
        path.write_bytes(whole[:len(whole) * 7 // 10])
        cli.main(["info", str(path)])
        out, err = capsys.readouterr()
        assert (out.count(NO_TRAILER), err.count(NO_TRAILER)) == (said, said), (ending, out, err)
        path.unlink()
    path = tmp_path / "whole.dmg"
    path.write_bytes(whole)
    cli.main(["info", str(path)])
    assert NO_TRAILER not in "".join(capsys.readouterr())


def test_a_dmg_cut_short_inside_an_image_is_said_to_be(tmp_path, env, capsys):  # noqa: F811
    import zipfile

    with zipfile.ZipFile(tmp_path / "a.zip", "w") as z:
        z.writestr("in/cut.dmg", (FIXTURES / "dmg-hfs-zlib.dmg").read_bytes()[:60000])
    cli.main(["info", f"inner:{tmp_path / 'a.zip'}#/in/cut.dmg"])
    assert NO_TRAILER in capsys.readouterr().out


def test_a_plain_disk_named_dmg_is_not_said_to_be_cut_short(tmp_path, env, capsys):  # noqa: F811
    """hdiutil also writes disks with no trailer. One with a file system, partitions or encryption is what it is."""
    import gzip
    import zipfile

    with zipfile.ZipFile(tmp_path / "a.zip", "w") as z:
        z.writestr("a.txt", b"a")
    empty = bytearray(4 << 20)                      # a partition table, and nothing known in its partition
    struct.pack_into("<B3xB3xII", empty, 446, 0, 0x83, 2048, 2048)
    empty[510:512] = b"\x55\xaa"
    for data in (gzip.decompress((FIXTURES / "floppy-1440.img.gz").read_bytes()), bytes(empty),
                 gzip.decompress((FIXTURES / "luks2.img.gz").read_bytes()),
                 gzip.decompress((FIXTURES / "optical-xorriso.iso.gz").read_bytes()),
                 (tmp_path / "a.zip").read_bytes()):
        path = tmp_path / "plain.dmg"
        path.write_bytes(data)
        cli.main(["info", str(path)])
        assert NO_TRAILER not in "".join(capsys.readouterr())


def test_a_dmg_whose_start_cannot_be_read_is_not_said_to_be_cut_short():
    from test_ntfs_damage import BadDisk

    cut = (FIXTURES / "dmg-hfs-zlib.dmg").read_bytes()[:60000]
    for bad, said in ((range(0), True), (range(512), False), (range(9216, 9728), None), (range(16384, 16896), None)):
        disk = BadDisk(cut, bad)
        cli._say_no_trailer(disk, "/x/cut.dmg")
        assert (NO_TRAILER in (getattr(disk, "cdexp_incomplete", None) or "")) == said or said is None      # None: it opens
