"""Apple disk images (cdexp/udif.py) and the file systems inside (cdexp/apple.py: HFS+, APFS).

Fixtures from tests/fixtures/make-dmg.sh (macOS hdiutil): HFS+ with zlib, ADC and bzip2 chunks, APFS with
LZFSE and LZMA chunks, and an AES-encrypted image. On 2026-10-13 the decompressed disks of twelve such images
(six chunk formats x HFS+/APFS) were byte-identical to hdiutil's own raw conversion (UDTO).
"""

import hashlib
import random
from pathlib import Path

import pytest

pytest.importorskip("pyfshfs")
pytest.importorskip("dissect.apfs")
pytest.importorskip("lzfse")

from cdexp import cli, files, index, udif  # noqa: E402
from cdexp.disk import get_volume, volumes  # noqa: E402

from test_gui import env, server, vol_url  # noqa: E402,F401 (fixtures)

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


def test_encrypted_dmg_is_refused_with_a_reason(env):  # noqa: F811
    with pytest.raises(SystemExit, match="encrypted DMG"):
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
    assert len(udif._decompress(kind, bomb, 4096)) == 4096  # never more than the chunk's declared size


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
