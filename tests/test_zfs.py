"""cdexp's ZFS reader (cdexp/zfs), layer by layer, on pools OpenZFS 2.2.2 made (tests/fixtures/zfs, by its
make-pools.sh), checked against that pool's own `zdb -C`."""

import lzma
import os
import random
import re
from pathlib import Path

import pytest

from cdexp.zfs import label, nvlist

FIXTURES = Path(__file__).parent / "fixtures" / "zfs"
PART_AT = 1 << 20          # zpool create's GPT puts the pool's partition at 1 MiB


@pytest.fixture(scope="module", params=["tank1", "tank2"])
def pool(request):
    data = lzma.decompress((FIXTURES / f"{request.param}.img.xz").read_bytes())
    return request.param, bytearray(data)


def _gpt_first(data) -> tuple[int, int]:
    """The first GPT partition's (offset, size) in bytes: zpool create's pool partition."""
    import struct

    entries_lba, = struct.unpack_from("<Q", data, 512 + 72)
    first, last = struct.unpack_from("<QQ", data, entries_lba * 512 + 32)
    return first * 512, (last - first + 1) * 512


def _vdev(data):
    at, size = _gpt_first(data)
    assert at == PART_AT

    def read_at(offset, length):
        return bytes(data[at + offset:at + offset + length])
    return read_at, size


def _zdb(name):
    """zdb -C's scalar lines (key: value) for the pool and for its one disk vdev."""
    text = (FIXTURES / f"{name}.zdb-config").read_text(encoding="utf-8")
    pool, disk = {}, {}
    target = pool
    for line in text.splitlines():
        if "children[0]:" in line:
            target = disk
        found = re.match(r"\s+(\w+): '?([^']*)'?$", line)
        if found:
            target.setdefault(found.group(1), found.group(2))
    return pool, disk


def test_the_labels_say_what_zdb_says(pool):
    name, data = pool
    labels = label.read(*_vdev(data))
    want_pool, want_disk = _zdb(name)
    config, tree = labels.config, labels.config["vdev_tree"]
    assert config["name"] == want_pool["name"] == name
    assert str(config["pool_guid"]) == want_pool["pool_guid"]
    assert (tree["type"], str(tree["guid"]), str(tree["ashift"]), str(tree["asize"])) == (
        "disk", want_disk["guid"], want_disk["ashift"], want_disk["asize"])
    assert labels.labels_valid == [0, 1, 2, 3] and labels.problems == []
    active = labels.active
    assert active.txg >= int(want_pool["txg"]) and active.version == 5000
    assert all(u.txg <= active.txg for u in labels.uberblocks)
    # 2026-12-06T11:49Z, when make-pools.sh exported it, to within the hour
    assert abs(active.timestamp - 1796557773) < 3600


def test_a_damaged_label_is_said_and_the_others_read(pool):
    name, data = pool
    damaged = bytearray(data)
    damaged[PART_AT + label.NVLIST_AT + 100] ^= 0xFF                     # label 0's configuration
    labels = label.read(*_vdev(damaged))
    assert labels.labels_valid == [1, 2, 3] and labels.config["name"] == name
    assert labels.problems == ["label 0: its configuration's checksum does not hold"]
    wiped = bytearray(data)
    _, size = _vdev(wiped)
    for at in label.places(size):
        wiped[PART_AT + at:PART_AT + at + label.LABEL_SIZE] = bytes(label.LABEL_SIZE)
    with pytest.raises(label.LabelError, match="no label's configuration verifies"):
        label.read(*_vdev(wiped))
    with pytest.raises(label.LabelError, match="smaller than four ZFS labels"):
        label.read(lambda o, n: bytes(n), 3 * label.LABEL_SIZE)


def test_crafted_name_value_lists_are_refused_not_followed():
    def pair(name: bytes, kind: int, count: int, value: bytes, size=None) -> bytes:
        body = len(name).to_bytes(4, "big") + name + bytes((4 - len(name) % 4) % 4) + kind.to_bytes(4, "big") + \
            count.to_bytes(4, "big", signed=True) + value
        return (size if size is not None else 8 + len(body)).to_bytes(4, "big", signed=True) + \
            (8 + len(body)).to_bytes(4, "big") + body

    head = bytes([1, 1, 0, 0]) + bytes(8)
    end = bytes(8)
    assert nvlist.unpack(head + pair(b"name", nvlist.STRING, 1, (5).to_bytes(4, "big") + b"tank1\0\0\0") + end) == \
        {"name": "tank1"}
    for bad, why in ((head + pair(b"x", nvlist.UINT64_ARRAY, 10**9, b""), "elements"),
                     (head + pair(b"x", nvlist.STRING, 1, (10**6).to_bytes(4, "big")), "string of"),
                     (head + pair(b"x", nvlist.UINT64, 1, bytes(8), size=10**6), "a pair of"),
                     (head + pair(b"x", 99, 1, bytes(8)) + end, "data type 99"),
                     (bytes([2, 1, 0, 0]) + bytes(8), "not XDR")):
        with pytest.raises(nvlist.NvlistError, match=why):
            nvlist.unpack(bad)
    nested = head
    for _ in range(nvlist.MAX_DEPTH + 2):          # a list in a list in a list...: refused at MAX_DEPTH
        nested += (100).to_bytes(4, "big") + (100).to_bytes(4, "big") + (1).to_bytes(4, "big") + b"n\0\0\0" + \
            nvlist.NVLIST.to_bytes(4, "big") + (1).to_bytes(4, "big") + bytes(8)
    with pytest.raises(nvlist.NvlistError):
        nvlist.unpack(nested + bytes(400))


def test_random_bytes_never_raise_anything_else():
    rng = random.Random(7)
    for _ in range(300):
        blob = bytes([1, rng.randrange(2), 0, 0]) + rng.randbytes(rng.randrange(0, 300))
        try:
            nvlist.unpack(blob)
        except nvlist.NvlistError:
            pass


def _rootbp(data):
    from cdexp.zfs import blkptr

    read_at, size = _vdev(data)
    ub = label.read(read_at, size).active
    return read_at, blkptr.parse(ub.rootbp, ub.byteorder)


def test_the_root_block_is_the_pools_meta_object_set(pool):
    """The active uberblock's root pointer: an object set (type 11), three copies (ZFS keeps its own metadata in
    triplicate), its fletcher4 checksum holding, and os_type 1, the MOS."""
    import struct

    from cdexp.zfs import blkptr

    _, data = pool
    read_at, bp = _rootbp(data)
    assert (bp.type, bp.level, len(bp.dvas), blkptr.CHECKSUMS[bp.checksum]) == (11, 0, 3, "fletcher4")
    block = blkptr.read(read_at, bp)
    assert len(block) == bp.lsize and struct.unpack_from("<Q", block, 512 + 192)[0] == 1     # DMU_OST_META


def test_a_copy_whose_checksum_fails_gives_way_to_the_next(pool):
    from cdexp.zfs import blkptr

    _, data = pool
    damaged = bytearray(data)
    read_at, bp = _rootbp(damaged)
    first = PART_AT + blkptr.VDEV_DATA_START + bp.dvas[0].offset
    good = blkptr.read(read_at, bp)
    damaged[first + 10] ^= 0xFF
    assert blkptr.read(read_at, bp) == good                           # a ditto copy
    for dva in bp.dvas[1:]:
        damaged[PART_AT + blkptr.VDEV_DATA_START + dva.offset + 10] ^= 0xFF
    with pytest.raises(blkptr.BlockError, match="no copy of the block .of 3. has a checksum that holds"):
        blkptr.read(read_at, bp)


def test_decompressors_and_an_embedded_pointer():
    import struct
    import zlib

    import zstandard

    from cdexp.zfs import blkptr

    plain = b"the quick brown fox " * 50

    def bp(method, psize, lsize=len(plain)):
        return blkptr.BlockPointer(b"", [], lsize, psize, method, 7, 19, 0, True, False, False, False, 1, 1, ())
    assert blkptr.decompress(bp(10, 0), zlib.compress(plain, 6)) == plain                  # gzip-6
    framed = zstandard.ZstdCompressor().compress(plain)[4:]       # ZFS's frames are magicless
    assert blkptr.decompress(bp(16, 0), len(framed).to_bytes(4, "big") + bytes(4) + framed) == plain
    # a small frame that would expand to 64 MiB gives only the logical size (the commit review of c6e67d1f)
    bomb = zstandard.ZstdCompressor().compress(bytes(64 << 20))[4:]
    out = blkptr.decompress(bp(16, 0, lsize=4096), len(bomb).to_bytes(4, "big") + bytes(4) + bomb)
    assert out == bytes(4096)
    assert blkptr.zle(bytes([2]) + b"abc" + bytes([64 + 4]) + bytes([0]) + b"z", 9) == b"abc" + bytes(5) + b"z"
    # LZJB: four literals, then a match of 3 back 4 (a copy byte), within one 8-item copymap
    assert blkptr.lzjb(bytes([0b10000]) + b"abcd" + bytes([0, 4]), 7) == b"abcdabc"
    with pytest.raises(blkptr.BlockError, match="a match before the start"):
        blkptr.lzjb(bytes([1, 0, 9]), 10)
    with pytest.raises(blkptr.BlockError, match="at most"):
        blkptr.decompress(bp(2, 0, lsize=blkptr.MAX_BLOCK + 1), b"")
    assert blkptr.decompress(bp(2, 0, lsize=5), b"hello world") == b"hello"            # cut at the logical size
    for broken in (b"\x00\x00\x00\x03\xf0\x01\x02", b"\x00\x00\x00\x03\x10a\x05"):     # literals past, match before
        with pytest.raises(blkptr.BlockError, match="LZ4: "):                              # the start: BlockError,
            blkptr.decompress(bp(15, 0, lsize=64), broken)                                 # not the EROFS error
    # an embedded pointer: payload in words 0-5, 7-9, 11-15; lsize 11, psize 11, no compression (2), type 19
    payload = b"hello world"
    raw = bytearray(128)
    raw[0:len(payload)] = payload
    struct.pack_into("<Q", raw, 48, (10) | (10 << 25) | (2 << 32) | (1 << 39) | (19 << 48) | (1 << 63))
    ebp = blkptr.parse(bytes(raw))
    assert ebp.embedded and (ebp.lsize, ebp.psize) == (11, 11)
    assert blkptr.read(lambda o, n: b"", ebp) == payload


def test_fletcher4_and_a_checksum_not_computed_here_is_said():
    from cdexp.zfs import blkptr

    assert blkptr.fletcher4(b"\x01\x00\x00\x00\x02\x00\x00\x00", True) == (3, 4, 5, 6)
    bp = blkptr.BlockPointer(b"", [blkptr.Dva(0, 0, 512, False)], 512, 512, 2, 12, 19, 0, True, False, False, False,
                             1, 1, (0, 0, 0, 0))                                          # skein: not computed
    problems = []
    assert blkptr.read(lambda o, n: bytes(n), bp, problems) == bytes(512)
    assert problems == ["a block's skein checksum is not computed here: read unverified"]


def _mos(data):
    from cdexp.zfs import blkptr, dmu

    read_at, size = _vdev(data)
    ub = label.read(read_at, size).active
    return dmu.ObjectSet(read_at, blkptr.parse(ub.rootbp, ub.byteorder))


def test_the_mos_object_directory_config_and_features(pool):
    """The MOS's object directory (object 1, a fat ZAP) has the entries zdb counts; its config object is the pool's
    packed configuration, which says what the labels say; and features_for_read gives each feature zdb -C lists as
    one the pool uses (a count above zero)."""
    import struct

    from cdexp.zfs import nvlist

    name, data = pool
    mos = _mos(data)
    assert mos.os_type == 1
    directory = mos.zap(mos.dnode(1))
    zdb = (FIXTURES / f"{name}.zdb-objects").read_text(encoding="utf-8")
    counted = int(re.search(r"object directory\n(?:.*\n){1,12}?\s+ZAP entries: (\d+)", zdb).group(1))
    assert len(directory) == counted and {"root_dataset", "config", "features_for_read"} <= set(directory)
    config = mos.dnode(directory["config"])
    packed = nvlist.unpack(mos.data(config, struct.unpack_from("<Q", config.bonus)[0]))
    labels = label.read(*_vdev(data)).config
    assert (packed["name"], packed["pool_guid"]) == (labels["name"], labels["pool_guid"])
    features = mos.zap(mos.dnode(directory["features_for_read"]))
    listed = re.findall(r"^\s+(\S+:\S+)$", (FIXTURES / f"{name}.zdb-config").read_text(encoding="utf-8").split("features_for_read:")[1],
                        re.M)
    assert listed and all(features.get(f, 0) > 0 for f in listed), (listed, features)


def test_a_crafted_zap_leaf_is_refused_not_followed():
    """A ZAP leaf whose entry's name chain loops back on itself for longer than the leaf has chunks, or points
    outside the leaf, is DmuError (a short loop only repeats bytes up to the stated length, and stops)."""
    import struct

    from cdexp.zfs import dmu

    size = 16384
    leaf = bytearray(size)
    struct.pack_into("<QQQI", leaf, 0, dmu.ZBT_LEAF, 0, 0, dmu.LEAF_MAGIC)
    chunks_at = 48 + 2 * (1 << 9)
    entry, array = chunks_at, chunks_at + dmu.CHUNK
    leaf[entry] = dmu.CHUNK_ENTRY
    leaf[entry + 1] = 8
    struct.pack_into("<HHHH", leaf, entry + 4, 1, 60000, 1, 1)             # name: 60000 bytes from chunk 1
    leaf[array] = dmu.CHUNK_ARRAY
    struct.pack_into("<H", leaf, array + 22, 1)                            # its next chunk: itself
    with pytest.raises(dmu.DmuError, match="loops"):
        dmu._leaf(bytes(leaf), "little", {})
    # two entries sharing one array chain (each would replay it): refused (the commit review of d6948fc0)
    shared = bytearray(leaf)
    struct.pack_into("<H", shared, array + 22, 0xFFFF)
    struct.pack_into("<HHHH", shared, entry + 4, 1, 10, 1, 1)              # its name and its value: the same chunk
    with pytest.raises(dmu.DmuError, match="reached twice"):
        dmu._leaf(bytes(shared), "little", {})
    struct.pack_into("<H", leaf, array + 22, 60000)                        # its next chunk: past the leaf
    with pytest.raises(dmu.DmuError, match="outside its leaf"):
        dmu._leaf(bytes(leaf), "little", {})


def test_blocks_are_found_through_several_indirect_levels(monkeypatch):
    """An object of three levels whose indirect blocks hold two pointers each (indblkshift 8): every level-0 block
    id reaches its own leaf. The fixtures' objects have one indirect level at most, so this is built here."""
    import struct

    from cdexp.zfs import blkptr, dmu

    def bp(tag: int, level: int, kind: int = 19) -> bytes:     # a pointer whose first DVA's offset names it
        raw = bytearray(128)
        struct.pack_into("<QQ", raw, 0, 1, tag)                 # asize 1 sector, offset `tag` sectors
        # little-endian, no compression, lsize/psize 512, the object's type and the pointer's level, as OpenZFS writes
        struct.pack_into("<Q", raw, 48, (1 << 63) | (level << 56) | (kind << 48) | (2 << 32))
        return bytes(raw)

    blocks = {}
    for top in range(2):                        # level 2 (in the dnode): 2 pointers; each to a level-1 block of 2
        level1 = 100 + top
        blocks[level1] = b"".join(bp(1000 + top * 2 + k, 1) for k in range(2)) + bytes(256)
        for k in range(2):
            blocks[1000 + top * 2 + k] = b"".join(bp(5000 + (top * 2 + k) * 2 + j, 0) for j in range(2)) + bytes(256)
    monkeypatch.setattr(blkptr, "read", lambda read_at, p, problems=None, key=None, salt=None: blocks.get(
        p.dvas[0].offset >> 9, f"leaf {(p.dvas[0].offset >> 9) - 5000}".encode().ljust(512, b"\0")))
    os = dmu.ObjectSet.__new__(dmu.ObjectSet)
    os.read_at, os.problems, os.order, os._cache = None, [], "little", {}
    node = dmu.Dnode(19, 8, 3, [blkptr.parse(bp(100, 2)), blkptr.parse(bp(101, 2))], 512, 7, 0, b"", b"")
    assert [os.block(node, i).rstrip(b"\0") for i in range(8)] == [f"leaf {i}".encode() for i in range(8)]
    # the commit review of 69386a6a: a pointer whose level or type is not its place's is refused, whatever it claims
    blocks[1000] = bp(5000, 1) + bp(5001, 0) + bytes(256)          # a leaf pointer claiming to be an indirect one
    os._cache.clear()
    with pytest.raises(dmu.DmuError, match="type 19 at level 1 where its object .type 19. has level 0"):
        os.block(node, 0)
    blocks[1000] = bp(5000, 0, 25) + bp(5001, 0) + bytes(256)      # a leaf claiming a type that is not encrypted
    os._cache.clear()
    with pytest.raises(dmu.DmuError, match="type 25 at level 0"):
        os.block(node, 0)


def test_object_and_zap_sizes_from_the_image_are_bounded():
    from cdexp.zfs import dmu

    os = dmu.ObjectSet.__new__(dmu.ObjectSet)
    os.read_at, os.problems, os.order, os._cache = None, [], "little", {}
    with pytest.raises(dmu.DmuError, match="at most"):
        os.data(dmu.Dnode(19, 17, 1, [], 512, 0, 0, b"", b""), dmu.MAX_DATA + 1)
    huge = dmu.Dnode(1, 17, 1, [], 16384, dmu.MAX_ZAP_BLOCKS + 1, 0, b"", b"")
    os.block = lambda node, blkid: (dmu.ZBT_HEADER).to_bytes(8, "little") + dmu.ZAP_MAGIC.to_bytes(8, "little") + \
        bytes(16368)
    with pytest.raises(dmu.DmuError, match="blocks .at most"):
        os.zap(huge)


def test_a_dnode_past_zfss_own_size_limits_is_refused():
    import struct

    from cdexp.zfs import dmu

    raw = bytearray(512)
    struct.pack_into("<8BHHB", raw, 0, 19, 17, 1, 1, 0, 0, 0, 0, 0xFFFF, 0, 0)     # 0xFFFF sectors: 32 MiB blocks
    with pytest.raises(dmu.DmuError, match="past ZFS's own limits"):
        dmu.parse_dnode(bytes(raw))
    # an indirect shift of 1 to 6 holds no block pointer, and the walk's shift was -1 (the engineering review's D-513)
    struct.pack_into("<8BHHB", raw, 0, 19, 6, 2, 1, 0, 0, 0, 0, 1, 0, 0)
    with pytest.raises(dmu.DmuError, match="indirect shift 6"):
        dmu.parse_dnode(bytes(raw))


def test_an_extended_attribute_of_an_unread_object_is_refused_not_a_type_error():
    """D-513 too: xattrs() gives size None for an attribute whose object's inode could not be read, and xattr() passed
    it on, so min(None, ...) raised TypeError. It is a DmuError."""
    import types

    from cdexp.zfs import dmu, zpl

    fs = zpl.FileSystem.__new__(zpl.FileSystem)
    fs.xattrs = lambda ino: [("user.note", None, 77)]
    with pytest.raises(dmu.DmuError, match="object 77 was not read"):
        fs.xattr(types.SimpleNamespace(obj=5), "user.note")


def test_the_datasets_and_snapshots_are_the_ones_zdb_names(pool):
    """The DSL walk gives every dataset and snapshot zdb -dddd lists, with its object ID and creation txg; each one's
    object set reads as a ZPL file system (os_type 2). (zdb ran before `zpool export`, which writes one more txg,
    so a dataset still syncing then has another root block now: the root pointers are not compared.)"""
    from cdexp.zfs import blkptr, dmu, dsl

    name, data = pool
    mos = _mos(data)
    problems = []
    found = {d.name: d for d in dsl.datasets(mos, name, problems)}
    want = {m.group(1): (int(m.group(2)), int(m.group(3))) for m in re.finditer(
        r"^Dataset (\S+) \[ZPL\], ID (\d+), cr_txg (\d+),", (FIXTURES / f"{name}.zdb-objects").read_text(encoding="utf-8"), re.M)}
    assert problems == [] and {k: (d.obj, d.creation_txg) for k, d in found.items()} == want
    assert found.get(f"{name}/lz4@snap1", found[name]).snapshot is (name == "tank1")
    for ds in found.values():
        if ds.bp.encrypted:
            assert ds.name == "tank2/enc"           # native encryption: Z-6
            continue
        assert dmu.ObjectSet(_vdev(data)[0], ds.bp).os_type == 2, ds.name


def test_hostile_dataset_names_are_listed_and_said_not_hidden_or_spliced():
    """The commit review of 6f5012a6: a child named "$anything" was hidden like the pool's own $MOS; a name holding
    "/" or "@" could pass for another dataset's; the snapshot loop ignored the cap. Now only $MOS, $FREE and $ORIGIN
    directly under the root are left out; anything else is listed, flagged; separators are shown escaped."""
    import struct
    import types

    from cdexp.zfs import dmu, dsl

    dirs = {10: {"head": 20, "children": 11}, 30: {"head": 40, "children": 0}, 31: {"head": 41, "children": 0},
            32: {"head": 42, "children": 0}, 33: {"head": 43, "children": 0},
            34: {"head": 45, "children": 0}, 35: {"head": 46, "children": 0}}
    zaps = {1: {"root_dataset": 10}, 11: {"$MOS": 33, "$hidden": 30, "a/b": 31, "ok": 32, "a\\x2fb": 34,
                                         "$x\n\u202e": 35}, 50: {"s@t": 44}}

    def dnode(obj):
        if obj in dirs:
            bonus = struct.pack("<QQQQQ", 0, dirs[obj]["head"], 0, 0, dirs[obj]["children"]) + bytes(200)
        else:
            bonus = bytearray(256)
            struct.pack_into("<Q", bonus, 32, 50 if obj == 42 else 0)
            struct.pack_into("<Q", bonus, 56, obj)
        return dmu.Dnode(0, 0, 1, [], 512, 0, 0, bytes(bonus), b"")
    which = {}                      # a dnode's id -> its object number, so zap() knows which ZAP it was given

    def tracked(obj):
        node = dnode(obj)
        which[id(node)] = obj
        return node
    mos = types.SimpleNamespace(order="little", dnode=tracked, zap=lambda node: zaps.get(which.get(id(node)), {}))
    problems = []
    names = {d.name for d in dsl.datasets(mos, "tank", problems)}
    # $MOS directly under the root is the pool's own: left out; everything else listed, separators escaped
    # a literal backslash is escaped too, so "a\\x2fb" typed in a name does not pass for "a/b"; a newline and a bidi
    # override are escaped, in the $-name's own problem as well
    assert names == {"tank", "tank/$hidden", "tank/a\\x2fb", "tank/a\\x5cx2fb", "tank/ok", "tank/ok@s\\x40t",
                     "tank/$x\\x0a\\u202e"}
    assert not any("\n" in p or "\u202e" in p for p in problems)
    assert any("$hidden: a dataset name beginning with $" in p for p in problems)
    assert any("'a\\\\x2fb'" in p for p in problems) and any("'s\\\\x40t'" in p for p in problems)


def _hashes(name: str) -> dict:
    out = {}
    for line in (FIXTURES / name).read_text(encoding="utf-8").splitlines():
        digest, path = line.split(None, 1)
        out[path[2:]] = digest
    return out


def test_every_file_reads_to_the_hash_the_vm_recorded(pool):
    """Each readable dataset's (and tank1/lz4@snap1's) files, walked from its root directory, are exactly the files
    sha256sum listed in the VM, and each reads to the same SHA-256: plain, LZ4, zstd, gzip, embedded (hello.txt),
    two-level indirect (pattern.bin), recordsize 16K and copies=2 (tank2). Symbolic links give their targets."""
    import hashlib

    from cdexp.zfs import dmu, dsl, zpl

    name, data = pool
    read_at = _vdev(data)[0]
    mos = _mos(data)
    want = _hashes(f"{name}.sha256")
    got, snap, problems = {}, {}, []
    for ds in dsl.datasets(mos, name, problems):
        if ds.bp.encrypted:
            continue                                # tank2/enc: Z-6; its files are not expected below
        fs = zpl.FileSystem(dmu.ObjectSet(read_at, ds.bp), problems)
        # the VM hashed each dataset from the pool's mount point, and the snapshot from inside the snapshot
        prefix = ds.name.split("/", 1)[1] + "/" if "/" in ds.name and not ds.snapshot else ""
        target = snap if ds.snapshot else got
        for path, obj, kind, ino in fs.walk():
            if kind == zpl.DT_REG:
                digest = hashlib.sha256(fs.read(ino, 0, ino.size)).hexdigest()
                target[prefix + "/".join(path)] = digest
            elif kind == zpl.DT_LNK:
                assert ino.is_link and ino.symlink == b"../text.txt" and path[-1] == "link-to-text"
            else:
                assert kind == zpl.DT_DIR and ino.is_dir and ino.mode & 0o777 == 0o755
    assert problems == []
    if name == "tank2":
        want = {k: v for k, v in want.items() if not k.startswith("enc/")}
    assert got == want
    if name == "tank1":
        # before the snapshot: random.bin still there, text.txt not yet appended to
        assert snap == _hashes("tank1-lz4-snap1.sha256") and len(snap) == 5
        assert "random.bin" in snap and "lz4/random.bin" not in got and snap["text.txt"] != got["lz4/text.txt"]


def test_a_files_attributes_are_the_ones_zdb_prints():
    """tank1/gzip's dir/link-to-text, object 256, as zdb -dddd printed it: mode 120777, size 11, parent 2,
    links 1, gen 21, and its target in the SA symlink attribute; a read past the end is short, one inside a block
    starts where asked."""
    from cdexp.zfs import dmu, dsl, zpl

    data = bytearray(lzma.decompress((FIXTURES / "tank1.img.xz").read_bytes()))
    mos = _mos(data)
    ds = next(d for d in dsl.datasets(mos, "tank1") if d.name == "tank1/gzip")
    fs = zpl.FileSystem(dmu.ObjectSet(_vdev(data)[0], ds.bp))
    link = fs.inode(256)
    assert (link.mode, link.size, link.parent, link.links, link.gen, link.uid) == (0o120777, 11, 2, 1, 21, 0)
    assert link.symlink == b"../text.txt" and set(link.times) == {"atime", "mtime", "ctime", "crtime"}
    assert fs.listdir(2) == [("link-to-text", 256, zpl.DT_LNK), ("sub", 3, zpl.DT_DIR)]
    pattern = fs.inode(129)
    assert pattern.size == 3_072_000 and fs.read(pattern, 131_000, 300) == bytes((131_000 + i) % 256 for i in range(300))
    assert fs.read(pattern, 3_071_990, 100) == bytes((3_071_990 + i) % 256 for i in range(10))


def _sa_fs():
    import struct

    from cdexp.zfs import zpl

    fs = object.__new__(zpl.FileSystem)
    fs.e, fs.problems, fs.root = "<", [], 34
    fs.registry = {0: ("ZPL_MODE", 8), 1: ("ZPL_SIZE", 8), 2: ("ZPL_SYMLINK", 0), 3: ("ZPL_UID", 8)}
    fs.layouts = {2: [0, 1, 2], 3: [0], 4: [3, 1], 5: [0, 9], 6: [2, 0]}

    def sa(layout, values, lengths=(), hdrsz=None):
        hdrsz = hdrsz if hdrsz is not None else (6 + 2 * len(lengths) + 7) // 8 * 8
        head = struct.pack("<IH", zpl.SA_MAGIC, layout | hdrsz // 8 << 10) + struct.pack(f"<{len(lengths)}H", *lengths)
        body = b"".join(v + bytes(-len(v) % 8) for v in values)
        return head.ljust(hdrsz, b"\0") + body
    return fs, sa, struct


def test_system_attributes_that_lie_are_refused_not_read_past():
    """A crafted SA header: an attribute running past the buffer, a header too small for its variable lengths, a
    layout the pool does not hold, a layout naming an attribute the registry does not: each refused by name."""
    from cdexp.zfs import dmu, zpl

    fs, sa, struct = _sa_fs()
    good = sa(2, [struct.pack("<Q", 0o120777), struct.pack("<Q", 11), b"../text.txt"], [11])
    assert fs._sa(good, "t") == {"ZPL_MODE": struct.pack("<Q", 0o120777), "ZPL_SIZE": struct.pack("<Q", 11),
                                 "ZPL_SYMLINK": b"../text.txt"}
    # each attribute starts on an 8-byte boundary: a 3-byte one first puts the next at +8, not +3
    assert fs._sa(sa(6, [b"abc", struct.pack("<Q", 0o40755)], [3]), "t")["ZPL_MODE"] == struct.pack("<Q", 0o40755)
    for buf, words in [(sa(2, [bytes(8), bytes(8), b"abc"], [400]), "runs past the end"),
                       (sa(2, [bytes(8)], [3], hdrsz=0), "an SA header of 0 bytes"),
                       (sa(7, [bytes(8)]), "SA layout 7, which"),
                       (sa(5, [bytes(8), bytes(8)]), "names an attribute the REGISTRY does not"),
                       (b"\0" * 16, "magic"), (b"abc", "no SA header")]:
        with pytest.raises(dmu.DmuError, match=words):
            fs._sa(buf, "t")
    with pytest.raises(dmu.DmuError, match="at most"):
        fs.read(zpl.Inode(5, size=zpl.MAX_READ + 1), 0, zpl.MAX_READ + 1)
    with pytest.raises(dmu.DmuError, match="offset -1"):
        fs.read(zpl.Inode(5, size=10), -1, 5)


def test_a_block_of_the_wrong_size_is_taken_at_the_dnodes_and_said():
    """A block that decompresses to fewer bytes than the dnode's block size (even none) cannot shift the file's
    later bytes or stall the read: it is padded to the block size, and said; a longer one is cut."""
    import types

    from cdexp.zfs import dmu, zpl

    fs, _sa, _s = _sa_fs()
    node = dmu.Dnode(19, 17, 1, [], 4, 2, zpl.DMU_OT_SA, b"", b"")
    blocks = {0: b"", 1: b"ab", 2: b"cdefgh"}
    fs.os = types.SimpleNamespace(dnode=lambda n: node, block=lambda dn, blkid: blocks[blkid])
    assert fs.read(zpl.Inode(9, size=12), 0, 12) == bytes(4) + b"ab" + bytes(2) + b"cdef"
    assert sum("taken at 4" in p for p in fs.problems) == 3


def test_a_spill_block_adds_attributes_and_a_conflict_is_said(monkeypatch):
    """Attributes that do not fit the bonus are in a spill block (dnode flag 4): read and joined. One given in both
    with different values is said, and the bonus's used."""
    import types

    from cdexp.zfs import dmu, zpl

    fs, sa, struct = _sa_fs()
    raw = bytearray(512)
    raw[7] = zpl.SPILL_FLAG
    bonus = sa(3, [struct.pack("<Q", 0o100644)])
    node = dmu.Dnode(19, 17, 1, [], 512, 0, zpl.DMU_OT_SA, bonus, bytes(raw))
    fs.os = types.SimpleNamespace(order="little", read_at=None, dnode=lambda n: node)
    spill = sa(4, [struct.pack("<Q", 1000), struct.pack("<Q", 26)])
    monkeypatch.setattr(zpl.blkptr, "read", lambda read_at, bp, problems=None, key=None, salt=None: spill)
    ino = fs.inode(7)
    assert (ino.mode, ino.uid, ino.size) == (0o100644, 1000, 26) and fs.problems == []
    raw[7] = 0
    node.raw = bytes(raw)
    assert fs.inode(7).uid == 0                     # no flag: no spill read
    raw[7] = zpl.SPILL_FLAG
    node.raw = bytes(raw)
    spill = sa(2, [struct.pack("<Q", 0o100600), struct.pack("<Q", 26), b"x"], [1])
    assert fs.inode(7).mode == 0o100644
    assert any("ZPL_MODE in both the bonus and the spill block" in p for p in fs.problems)


def test_a_directory_loop_and_a_slash_in_a_name_are_said_and_kept_apart():
    """A directory holding itself is walked once and said; an entry named "x/y" stays one name in its path tuple
    (never spliced into two) and is said; "." is said."""
    import types

    from cdexp.zfs import zpl

    fs, _sa, _s = _sa_fs()
    dirent = lambda kind, obj: kind << 60 | obj        # noqa: E731
    zaps = {34: {"loop": dirent(zpl.DT_DIR, 34), "x/y": dirent(zpl.DT_REG, 40), ".": dirent(zpl.DT_REG, 41),
                 "hidden": dirent(zpl.DT_REG, 50)}, 50: {"inside\n": dirent(zpl.DT_DIR, 50)}}
    dirs = {34, 50}
    fs.os = types.SimpleNamespace(dnode=lambda n: n, zap=lambda n: zaps[n])
    fs.inode = lambda obj: zpl.Inode(obj, mode=zpl.S_IFDIR if obj in dirs else zpl.S_IFREG)
    paths = [p for p, _o, _k, _i in fs.walk()]
    # "loop" listed, not entered a second time; "hidden", a directory whose entry says file, entered all the same
    assert sorted(paths) == [(".",), ("hidden",), ("hidden", "inside\n"), ("loop",), ("x/y",)]
    assert any("('hidden',): its entry says type 8, its object's mode says a directory: entered" in p
               for p in fs.problems)
    assert not any("\n" in p for p in fs.problems)              # the looping name is shown escaped
    assert any("('hidden', 'inside\\n'): directory 50 reached again" in p for p in fs.problems)
    assert any("reached again" in p for p in fs.problems)
    assert any("'x/y', which ZFS does not write" in p for p in fs.problems)
    assert any("'.', which ZFS does not write" in p for p in fs.problems)


@pytest.fixture(scope="module")
def tank_files(tmp_path_factory):
    """The two pools as image files on disk, as cdexp opens a source."""
    out = {}
    for name in ("tank1", "tank2"):
        path = tmp_path_factory.mktemp("zfs") / f"{name}.img"
        path.write_bytes(lzma.decompress((FIXTURES / f"{name}.img.xz").read_bytes()))
        out[name] = path
    yield out
    for path in out.values():
        path.unlink()


def test_each_dataset_and_snapshot_is_a_volume_that_reads_back(tank_files):
    """disk.volumes lists each dataset and snapshot zdb names as PART:zfsID, after the pool's partition (whose
    description names the pool and its host); each opens as a zfs file system whose files, through cdexp's own
    open path, read to the hashes the VM recorded; the encrypted one is listed and says why it is not read."""
    import hashlib

    from cdexp import disk

    for name, path in tank_files.items():
        d = disk.open_source(str(path))
        vols = disk.volumes(d)
        want = {m.group(1): int(m.group(2)) for m in re.finditer(
            r"^Dataset (\S+) \[ZPL\], ID (\d+),", (FIXTURES / f"{name}.zdb-objects").read_text(encoding="utf-8"), re.M)}
        zfs = {v.label: v for v in vols if ":zfs" in v.label}
        assert set(zfs) == {f"0:zfs{obj}" for obj in want.values()}
        part = next(v for v in vols if v.label == "0")
        assert f"ZFS pool {name!r}" in part.description and "host 'cdexp-zfs'" in part.description
        assert "problem" not in part.description            # all four labels where GPT says (e1d62c33)
        hashes = _hashes(f"{name}.sha256")
        for ds, obj in want.items():
            vol = zfs[f"0:zfs{obj}"]
            if ds == "tank2/enc":
                assert vol.fs_type is None and vol.fh.cdexp_encrypted == "zfs"     # locked: its passphrase opens it
                continue
            assert vol.fs_type == "zfs" and vol.fs.describe().startswith("ZFS ")
            prefix = "" if "@" in ds or "/" not in ds else ds.split("/", 1)[1] + "/"
            got = {}
            for e in vol.fs.entries():
                if e.kind == "file":
                    fh = vol.fs.open(e)
                    got[prefix + e.path[1:]] = hashlib.sha256(fh.read()).hexdigest()
                elif e.kind == "symlink":
                    assert e.link == "../text.txt" and e.attributes == 0o120777
            expected = _hashes("tank1-lz4-snap1.sha256") if "@" in ds else \
                {k: v for k, v in hashes.items() if k.startswith(prefix) and (prefix or "/" not in k)}
            assert got == expected, ds
            assert vol.fs.problems == []


def test_a_volume_that_is_not_zfs_costs_a_few_small_reads():
    """looks_like_zfs reads 8 bytes at each of two places, and pool_volumes at two more; zeros, random bytes and a short volume are not ZFS."""
    import io

    from cdexp.zfs import volume

    class Counting(io.BytesIO):
        reads = 0

        def read(self, n=-1):
            Counting.reads += 1
            return super().read(n)
    for data in (bytes(2 << 20), random.Random(5).randbytes(2 << 20), bytes(100)):
        Counting.reads = 0
        assert volume.looks_like_zfs(Counting(data)) is False and Counting.reads <= 2
        Counting.reads = 0
        assert volume.pool_volumes(Counting(data)) is None and Counting.reads <= 4


def test_a_pool_whose_start_was_wiped_is_read_by_its_last_labels(tmp_path):
    """Labels 2 and 3, at the volume's end, are enough; a file system's mark at the start, which anyone can write, hides nothing."""
    from cdexp.disk import LocalDisk, volumes, volumes_at

    data = bytearray(lzma.decompress((FIXTURES / "tank1.img.xz").read_bytes()))
    at, path = _gpt_first(data)[0], tmp_path / "wiped.img"
    path.write_bytes(data)
    before = {v.label: v.description for v in volumes(LocalDisk(str(path))) if ":zfs" in v.label}
    data[at:at + 2 * 256 * 1024] = bytes(2 * 256 * 1024)
    path.write_bytes(data)
    after = volumes(LocalDisk(str(path)))
    said = "; known only by what is at the end: the start is damaged or was written over"
    assert before and {v.label: v.description for v in after if ":zfs" in v.label} == {k: v + said for k, v in before.items()}
    assert any("ZFS pool 'tank1'" in v.description and "2 problems reading it" in v.description for v in after)
    size = _gpt_first(data)[1]
    placed = volumes_at(LocalDisk(str(path)), f"at:{at}:{size}")
    assert [v.description for v in placed if ":zfs" in v.label] == [v + said for v in before.values()]
    data[at + 1080:at + 1082] = b"\x53\xef"                               # ext's mark
    path.write_bytes(data)
    flagged = [v for v in volumes(LocalDisk(str(path))) if ":zfs" in v.label]
    assert len(flagged) == len(before) and all("can be left from an earlier use" in v.description for v in flagged)


def test_labels_left_at_a_disks_end_take_no_partitions_place(tmp_path):
    """(The commit security review.) A disk whose sector 0 is damaged and whose GPT is whole: its partitions are listed,
    whatever is left at the end of the disk of a pool that had all of it."""
    from cdexp.disk import LocalDisk, volumes

    data = bytearray(lzma.decompress((FIXTURES / "tank1.img.xz").read_bytes()))
    data[:512] = bytes(512)
    for at in label.places(len(data))[2:]:
        place = at + label.NVLIST_AT + label.NVLIST_SIZE - label.ECK_SIZE
        data[place:place + 8] = label.ECK_MAGIC.to_bytes(8, "little")
    path = tmp_path / "disk.img"
    path.write_bytes(data)
    found = volumes(LocalDisk(str(path)))
    assert found[0].offset == PART_AT and "sector 0 holds no partition table" in found[0].description
    assert any("ZFS dataset" in v.description for v in found) and not any("at the end" in v.description for v in found)


def test_a_pool_of_several_disks_is_listed_and_said_not_read(monkeypatch):
    """A RAID-Z vdev its label cannot describe, or a dRAID, is named on its partition with the reason and gives no
    dataset volumes; a label claiming a second top-level vdev no disk gives lists the pool and names the missing
    vdev; a pool whose listing fails says so on the partition and the disk's other volumes stay."""
    import io

    from cdexp import disk
    from cdexp.zfs import label, volume

    data = lzma.decompress((FIXTURES / "tank1.img.xz").read_bytes())
    at, size = _gpt_first(data)
    part = io.BytesIO(data[at:at + size])
    real = label.read
    for change, words in [({"vdev_tree": {"type": "raidz"}}, "a RAID-Z vdev whose label gives no children"),
                          ({"vdev_tree": {"type": "draid"}}, "a dRAID vdev whose label gives no children, data, parity"),
                          ({"vdev_tree": {"type": "spare"}}, "a 'spare' vdev (several disks): not read yet"),
                          ({"vdev_children": 0}, "a pool of 0 top-level vdevs: not read")]:
        def fake(read_at, n, change=change):
            labels = real(read_at, n)
            labels.config = {**labels.config, **change}
            return labels
        monkeypatch.setattr(label, "read", fake)
        described, datasets = volume.pool_volumes(part)
        assert words in described and datasets == []

    def two(read_at, n):
        labels = real(read_at, n)
        labels.config = {**labels.config, "vdev_children": 2}
        return labels
    monkeypatch.setattr(label, "read", two)
    described, datasets = volume.pool_volumes(part)         # every block is on vdev 0 here: all is read
    assert "2 top-level vdevs (striped), 1 read; top-level vdev 2 of 2: no disk of it given" in described
    assert len(datasets) == 6
    monkeypatch.setattr(label, "read", real)

    def broken(fh, at_end=False):
        raise RuntimeError("a crafted pool")
    monkeypatch.setattr(volume, "pool_volumes", broken)
    vol = disk.Volume("0", 0, size, "partition", disk.SubFile(io.BytesIO(data), at, size))
    assert disk._zfs_volumes(vol) == [] and "its pool not listed: a crafted pool" in vol.description


def test_dot_names_and_long_symlinks_cannot_bend_a_path_or_take_memory():
    """The commit review of 0dce4321: an entry named "..", "." or "" joined as is made a path that climbs or stands
    still; a symlink target in the file's data was read up to 64 MiB per link. Now the names are shown escaped, and a
    target is cut at PATH_MAX and said."""
    import types

    from cdexp.zfs import volume, zpl

    fs, sa, struct = _sa_fs()
    target = b"x" * 5000
    ino = fs._sa(sa(2, [struct.pack("<Q", 0o120777), struct.pack("<Q", 5000), target], [5000]), "t")
    assert len(ino["ZPL_SYMLINK"]) == 5000

    class Fake:
        problems: list = []

        def xattrs(self, ino):
            return []

        def walk(self):
            for name in ("..", ".", ""):
                yield (name,), 9, zpl.DT_REG, zpl.Inode(9, mode=zpl.S_IFREG)
            yield ("d",), 10, zpl.DT_DIR, zpl.Inode(10, mode=zpl.S_IFDIR)
            yield ("d", ".."), 11, zpl.DT_REG, zpl.Inode(11, mode=zpl.S_IFREG)
    zfs = object.__new__(volume.ZfsFS)
    zfs.fs, zfs.problems, zfs._entries, zfs._by_ref = Fake(), [], None, {}
    from cdexp.erofs import Entry
    zfs.Entry = Entry
    paths = [e.path for e in zfs.entries()]
    assert paths == ["/\\x2E\\x2E", "/\\x2E", "/\\(empty)", "/d", "/d/\\x2E\\x2E"]

    node = types.SimpleNamespace(bonustype=zpl.DMU_OT_SA, raw=bytes(512),
                                 bonus=sa(2, [struct.pack("<Q", 0o120777), struct.pack("<Q", 5000), target], [5000]))
    fs.os = types.SimpleNamespace(order="little", dnode=lambda n: node)
    link = fs.inode(3)
    assert link.symlink == target[:zpl.MAX_SYMLINK]
    assert any("more than PATH_MAX: cut to 4096" in p for p in fs.problems)


def test_a_symlink_target_in_the_files_data_is_read_only_to_path_max():
    """A link whose target is its data (none in the bonus), claiming 10 MB: 4096 bytes are read, not 10 MB."""
    import types

    from cdexp.zfs import dmu, zpl

    fs, sa, struct = _sa_fs()
    fs.layouts[7] = [0, 1]
    node = dmu.Dnode(19, 17, 1, [], 512, 20_000, zpl.DMU_OT_SA,
                     sa(7, [struct.pack("<Q", 0o120777), struct.pack("<Q", 10_000_000)]), bytes(512))
    reads = []
    fs.os = types.SimpleNamespace(order="little", dnode=lambda n: node,
                                  block=lambda dn, blkid: reads.append(blkid) or b"y" * 512)
    link = fs.inode(3)
    assert link.symlink == b"y" * zpl.MAX_SYMLINK and len(reads) == zpl.MAX_SYMLINK // 512
    assert any("a symlink target of 10000000 bytes" in p for p in fs.problems)


def _volumes_of(name: str):
    import io

    from cdexp import disk

    class Image(io.BytesIO):
        @property
        def size(self):
            return len(self.getvalue())
    return disk.volumes(Image(lzma.decompress((FIXTURES / name).read_bytes())))


@pytest.mark.parametrize("side", ["sdc", "sdd"])
def test_each_side_of_a_mirror_reads_the_whole_pool_alone(side):
    """tank3, a two-way mirror OpenZFS made (make-pools-2.sh): either disk alone lists the pool, says which side it
    is, and every file reads to the SHA-256 the VM recorded."""
    import hashlib

    vols = _volumes_of(f"tank3-{side}.img.xz")
    part = next(v for v in vols if v.label == "0")
    number = {"sdc": 1, "sdd": 2}[side]
    assert f"ZFS pool 'tank3', side {number} of a 2-way mirror, read alone" in part.description
    ds = next(v for v in vols if v.label == "0:zfs54")
    assert ds.fs_type == "zfs" and ds.fs.problems == []
    got = {e.path[1:]: hashlib.sha256(ds.fs.open(e).read()).hexdigest() for e in ds.fs.entries() if e.kind == "file"}
    assert got == _hashes("tank3.sha256") and len(got) == 5


@pytest.mark.parametrize("disk_name", ["sdb", "sdc", "sdd"])
def test_a_raidz_disk_names_its_pool_and_says_it_is_not_read(disk_name):
    """tank4, RAID-Z1 over three disks: each disk alone names the pool and says to give them all as one source; no
    dataset volume is listed from it."""
    vols = _volumes_of(f"tank4-{disk_name}.img.xz")
    part = next(v for v in vols if v.label == "0")
    assert "ZFS pool 'tank4'" in part.description
    assert "RAID-Z1 of 3 disks, 1 given: give them all as one source, zpool:DISK+DISK" in part.description
    assert not [v for v in vols if ":zfs" in v.label]


def test_a_mirror_side_its_label_does_not_place_says_so(monkeypatch):
    """A label whose own GUID is none of the mirror's sides (crafted, or a side since replaced) is still read, and
    says it cannot tell which side it is; a mirror of non-leaf sides is not read."""
    from cdexp.zfs import label, volume

    data = lzma.decompress((FIXTURES / "tank3-sdc.img.xz").read_bytes())
    at, size = _gpt_first(data)
    import io
    real = label.read
    for change, words in [({"guid": 1}, "one side (its label does not say which) of a 2-way mirror"),
                          ({"vdev_tree": {"type": "mirror", "children": [{"type": "raidz"}]}},
                           "a mirror whose sides are not disks or files")]:
        def fake(read_at, n, change=change):
            labels = real(read_at, n)
            labels.config = {**labels.config, **change}
            return labels
        monkeypatch.setattr(label, "read", fake)
        described, _datasets = volume.pool_volumes(io.BytesIO(data[at:at + size]))
        assert words in described


def test_raidz_columns_are_laid_out_as_openzfs_lays_them():
    """vdev_raidz_map_alloc's layout: a one-sector block on three disks is parity then one data column; bit 20 of
    the offset swaps parity and the first data column on RAID-Z1 only; a row past the last disk wraps to the next
    row's offset; a short last column pads to whole sectors."""
    from cdexp.zfs.blkptr import BlockError
    from cdexp.zfs.raidz import raidz_map

    k = 4096
    assert raidz_map(0, k, 12, 3, 1) == [(0, 0, k), (1, 0, k)]
    # offset 1 MiB: sector 256, first disk 256 % 3 = 1, row 85 * 4 KiB; bit 20 is set, so on RAID-Z1 the parity
    # column and the first data column trade disks and offsets
    assert raidz_map(1 << 20, k, 12, 3, 1) == [(2, 348_160, k), (1, 348_160, k)]
    # the same block under RAID-Z2: no swap, and the third column wraps to disk 0, one sector further on
    assert raidz_map(1 << 20, k, 12, 3, 2) == [(1, 348_160, k), (2, 348_160, k), (0, 352_256, k)]
    # offset 2 MiB (bit 20 clear): sector 512, first disk 2, row 170 * 4 KiB; no swap, the data column wraps
    assert raidz_map(1 << 21, k, 12, 3, 1) == [(2, 696_320, k), (0, 700_416, k)]
    # disk 2 of 3 first: its row's next columns wrap to disks 0 and 1, one sector further on
    assert raidz_map(2 * k, 3 * k, 12, 3, 1) == [(2, 0, 2 * k), (0, k, 2 * k), (1, k, k)]
    assert raidz_map(0, 100, 12, 3, 1) == [(0, 0, k), (1, 0, k)]                  # 100 bytes: one whole sector
    for bad in ((3, 3), (3, 0)):
        with pytest.raises(BlockError):
            raidz_map(0, k, 12, *bad)


@pytest.fixture(scope="module")
def tank4_files(tmp_path_factory):
    folder = tmp_path_factory.mktemp("tank4")
    out = {}
    for name in ("tank4-sdb", "tank4-sdc", "tank4-sdd", "tank3-sdc"):
        out[name] = folder / f"{name}.img"
        out[name].write_bytes(lzma.decompress((FIXTURES / f"{name}.img.xz").read_bytes()))
    yield out
    for path in out.values():
        path.unlink()


def _pool_files(paths):
    from cdexp import disk
    from cdexp.zfs.volume import open_pool

    d = open_pool("zpool:" + "+".join(str(p) for p in paths), lambda n: n, disk.open_source)
    return d, disk.volumes(d)


@pytest.mark.parametrize("given", [("sdb", "sdc", "sdd"), ("sdc", "sdd"), ("sdb", "sdd"), ("sdb", "sdc"),
                                   ("sdd", "sdb", "sdc")])
def test_raidz_read_across_its_disks_and_one_missing_rebuilt(tank4_files, given):
    """tank4 (RAID-Z1, three disks OpenZFS made) named as zpool:A+B+C in any order reads every file to the VM's
    SHA-256; with any one disk left out, its columns are rebuilt from parity and every file still reads the same."""
    import hashlib

    d, vols = _pool_files([tank4_files[f"tank4-{g}"] for g in given])
    try:
        part = next(v for v in vols if v.label == "0")
        assert "RAID-Z1 of 3 disks" in part.description
        if len(given) == 2:
            missing = {"sdb": 1, "sdc": 2, "sdd": 3}[({"sdb", "sdc", "sdd"} - set(given)).pop()]
            assert f"disk {missing} not given: its columns rebuilt from parity" in part.description
        ds = next(v for v in vols if v.label == "0:zfs54")
        got = {e.path[1:]: hashlib.sha256(ds.fs.open(e).read()).hexdigest() for e in ds.fs.entries()
               if e.kind == "file"}
        assert got == _hashes("tank4.sha256") and ds.fs.problems == []
    finally:
        d.close()


def test_a_disk_of_another_pool_is_not_taken_for_a_missing_one(tank4_files):
    """tank3's disk given with one of tank4's: its label names another pool, so it is no member; two of tank4's
    three disks are then missing, which parity cannot rebuild, and the partition says so."""
    d, vols = _pool_files([tank4_files["tank4-sdb"], tank4_files["tank3-sdc"]])
    try:
        part = next(v for v in vols if v.label == "0")
        assert "RAID-Z1 of 3 disks, 1 given" in part.description
        assert not [v for v in vols if v.label.startswith("0:zfs")]
    finally:
        d.close()


def test_a_raidz_read_out_of_bounds_or_two_disks_short_is_refused():
    from cdexp.zfs.blkptr import BlockError, VDEV_DATA_START
    from cdexp.zfs.raidz import RaidzVdev

    with pytest.raises(BlockError, match="2 of the RAID-Z's 3 disks not given"):
        RaidzVdev([None, None, lambda o, n: bytes(n)], 12, 1)
    v = RaidzVdev([lambda o, n: bytes(n)] * 3, 12, 1)
    for offset, length in ((0, 512), (VDEV_DATA_START, 0), (VDEV_DATA_START, (16 << 20) + 1)):
        with pytest.raises(BlockError):
            v.read_at(offset, length)


def test_a_disk_claiming_a_members_guid_from_another_pool_is_not_taken(tank4_files, monkeypatch):
    """A crafted label: tank3's disk claims the GUID of tank4's missing disk. Its pool GUID is not tank4's, so it is
    not put in that place (its blocks would be read as tank4's); two of three are still missing, and said."""
    from cdexp.zfs import label

    real = label.read
    tank4_children = {}

    def fake(read_at, n):
        labels = real(read_at, n)
        if labels.config.get("name") == "tank4":
            tank4_children.update(enumerate(c["guid"] for c in labels.config["vdev_tree"]["children"]))
        elif labels.config.get("name") == "tank3" and tank4_children:
            labels.config = {**labels.config, "guid": tank4_children[2]}      # sdd's place
        return labels
    monkeypatch.setattr(label, "read", fake)
    d, vols = _pool_files([tank4_files["tank4-sdb"], tank4_files["tank4-sdc"], tank4_files["tank3-sdc"]])
    try:
        part = next(v for v in vols if v.label == "0")
        assert "RAID-Z1 of 3 disks, disk 3 not given: its columns rebuilt from parity" in part.description
    finally:
        d.close()


@pytest.fixture(scope="module")
def zfs_image(tmp_path_factory):
    """An image file of a fixture disk, decompressed once into this module's folder when first asked for."""
    folder = tmp_path_factory.mktemp("zfsimg")
    made: dict = {}

    def get(name: str):
        if name not in made:
            made[name] = folder / f"{name}.img"
            made[name].write_bytes(lzma.decompress((FIXTURES / f"{name}.img.xz").read_bytes()))
        return made[name]
    yield get
    for path in made.values():
        path.unlink()


def _read_all(names, image):
    """(the pool partition's description, {path: sha256} of dataset 54's files, {path: error}) from zpool:NAMES."""
    import hashlib

    d, vols = _pool_files([image(n) for n in names])
    try:
        part = next(v for v in vols if v.label == "0")
        got, failed = {}, {}
        ds = next((v for v in vols if v.label == "0:zfs54" and v.fs), None)
        for e in ds.fs.entries() if ds else ():
            if e.kind == "file":
                try:
                    got[e.path[1:]] = hashlib.sha256(ds.fs.open(e).read()).hexdigest()
                except Exception as exc:            # a block only on a vdev not given
                    failed[e.path[1:]] = str(exc)
        return part.description, got, failed
    finally:
        d.close()


def test_a_striped_pool_reads_whole_and_half_says_which_files_it_cannot(zfs_image):
    """tank5, two top-level disks: both give every file. One alone still lists the tree (ZFS keeps metadata's ditto
    copies on different vdevs); a file whose blocks are all on the given disk reads right, and each other file fails
    naming the vdev not given, never giving wrong bytes."""
    want = _hashes("tank5.sha256")
    described, got, failed = _read_all(["tank5-sdb", "tank5-sdc"], zfs_image)
    assert "2 top-level vdevs (striped), 2 read" in described and got == want and not failed
    for alone, other in (("sdb", 1), ("sdc", 0)):
        described, got, failed = _read_all([f"tank5-{alone}"], zfs_image)
        assert f"top-level vdev {other + 1} of 2: no disk of it given" in described
        assert got and failed and set(got) | set(failed) == set(want)
        assert all(want[k] == v for k, v in got.items())
        assert all(f"every copy of the block is on a vdev not given ({other})" in v for v in failed.values())


@pytest.mark.parametrize("given", [("sdb", "sdc", "sdd"), ("sdb", "sdc"), ("sdb", "sdd"), ("sdc", "sdd"),
                                   ("sdb",), ("sdc",), ("sdd",)])
def test_raidz2_of_three_disks_reads_from_any_one(zfs_image, given):
    """tank6, RAID-Z2 over three disks: every file reads to the VM's hashes from all three, any two, or any one (each
    row is one data column with P and Q, so one disk holds it all: a lone data column, or P, or Q alone)."""
    described, got, failed = _read_all([f"tank6-{g}" for g in given], zfs_image)
    assert got == _hashes("tank6.sha256") and not failed
    if len(given) < 3:
        assert "not given:" in described and "rebuilt from parity" in described


@pytest.mark.parametrize("given", [(1, 2, 3, 4, 5), (1, 2, 3, 4), (2, 3, 4, 5), (1, 3, 5), (1, 2, 3), (3, 4, 5),
                                   (1, 4, 5), (2, 3, 5), (2, 4, 5)])
def test_raidz2_of_five_rebuilds_two_columns_with_q(zfs_image, given):
    """tank8, RAID-Z2 over five files (rows of three data columns): with any two left out, the lost data columns are
    solved from P and Q (OpenZFS's GF(2^8) Q, each column weighted 2^(n-1-i)), or one from Q alone where P's disk is
    the other lost; every file reads to the VM's hashes."""
    described, got, failed = _read_all([f"tank8-d{g}" for g in given], zfs_image)
    assert got == _hashes("tank8.sha256") and not failed
    missing = sorted(set(range(1, 6)) - set(given))
    if len(missing) == 2:
        assert f"disks {missing[0]} and {missing[1]} not given: their columns rebuilt from parity" in described


def test_raidz2_three_disks_short_is_said(zfs_image):
    described, got, _failed = _read_all(["tank8-d1", "tank8-d2"], zfs_image)
    assert "RAID-Z2 of 5 disks, 2 given: give them all as one source" in described and not got


def test_a_clone_names_its_origin_and_reads_its_own_files(monkeypatch):
    """tank7: a snapshot, a clone of it, and files then added to and removed from the clone. The clone's volume says
    whose clone it is; its files are its own (the VM's hashes of the clone); the dataset it came from is no clone.
    An origin that is no listed dataset is said by its object number, not dropped."""
    import hashlib

    from cdexp.zfs import dsl

    vols = {v.label: v for v in _volumes_of("tank7-sdd.img.xz")}
    assert vols["0:zfs94"].description == "ZFS dataset 'tank7/copy', a clone of 'tank7@before'"
    assert vols["0:zfs54"].description == "ZFS dataset 'tank7'"
    assert vols["0:zfs87"].description == "ZFS snapshot 'tank7@before'"
    fs = vols["0:zfs94"].fs
    got = {e.path[1:]: hashlib.sha256(fs.open(e).read()).hexdigest() for e in fs.entries() if e.kind == "file"}
    assert got == _hashes("tank7-copy.sha256") and "random.bin" not in got and "clone-only.txt" in got
    monkeypatch.setattr(dsl, "_origin_snapshots", lambda mos, obj: set())
    vols = {v.label: v for v in _volumes_of("tank7-sdd.img.xz")}
    assert vols["0:zfs54"].description == "ZFS dataset 'tank7', a clone of 'dataset object 48 (not listed)'"


def test_gang_blocks_read_through_their_headers():
    """tank9 (make-pools-2.sh extras): gang.bin written with every block over 32 KiB forced to gang, the gang
    children gangs again. Read through each header (its embedded-checksum magic required) and the children joined,
    every file is the VM's; each gang block's own checksum holds over its children's bytes, and the volume says the
    headers' own checksums are not verified. A header without the magic, or gangs nested past the limit, is refused."""
    import hashlib

    from cdexp.zfs import blkptr

    vols = {v.label: v for v in _volumes_of("tank9-sdb.img.xz")}
    fs = vols["0:zfs54"].fs
    want = {k: v for k, v in _hashes("tank9.sha256").items() if not k.startswith(("ccm/", "raw/", "hex/"))}
    got = {e.path[1:]: hashlib.sha256(fs.open(e).read()).hexdigest() for e in fs.entries() if e.kind == "file"}
    assert got == want and "gang.bin" in got
    assert fs.problems == [blkptr.GANG_UNVERIFIED]

    raw = bytearray(128)
    raw[0:16] = (1).to_bytes(8, "little") + ((1 << 63) | 8).to_bytes(8, "little")    # one DVA, the gang bit set
    raw[48:56] = ((1 << 63) | (2 << 32)).to_bytes(8, "little")
    gang = blkptr.parse(bytes(raw))
    assert gang.dvas[0].gang
    with pytest.raises(blkptr.BlockError, match="no copy"):
        blkptr.read(lambda o, n: bytes(n), gang)                       # a header without its magic: no copy
    with pytest.raises(blkptr.BlockError, match="nested"):
        blkptr._gang(lambda o, n: bytes(n), gang, gang.dvas[0], [], None, blkptr.MAX_GANG_DEPTH)


def test_a_real_gang_header_without_its_magic_is_refused():
    """tank9's first gang block, its header's embedded-checksum magic blanked and its children left whole: refused,
    not read through (a header is only one when it ends with the magic)."""
    from cdexp.zfs import blkptr

    vols = {v.label: v for v in _volumes_of("tank9-sdb.img.xz")}
    fs = vols["0:zfs54"].fs
    entry = next(e for e in fs.entries() if e.path == "/gang.bin")
    os_ = fs.fs.os
    indirect = blkptr.read(os_.read_at, os_.dnode(entry.ref).blkptrs[0])
    gang = blkptr.parse(indirect[:128])
    assert gang.dvas[0].gang
    assert len(blkptr.read(os_.read_at, gang)) == gang.lsize            # whole, it reads
    headers = {blkptr.VDEV_DATA_START + d.offset for d in gang.dvas}

    def blanked(offset, length):
        data = bytearray(os_.read_at(offset, length))
        if offset in headers:
            data[-40:-32] = bytes(8)
        return bytes(data)
    with pytest.raises(blkptr.BlockError, match="no copy"):
        blkptr.read(blanked, gang)


def test_a_gang_tree_that_loops_or_sprawls_is_refused(monkeypatch):
    """The commit review of a70810ed: a gang header naming itself, or a tree asking for more headers than a block can
    need, is refused, the budget shared by the whole read."""
    from cdexp.zfs import blkptr

    def pointer(offset_sectors: int) -> bytes:
        raw = bytearray(128)
        raw[0:16] = (1).to_bytes(8, "little") + ((1 << 63) | offset_sectors).to_bytes(8, "little")
        raw[48:56] = ((1 << 63) | (2 << 32)).to_bytes(8, "little")
        return bytes(raw)

    def header_at(children) -> bytes:
        body = b"".join(children).ljust(472, b"\0")
        return body + (0x0210DA7AB10C7A11).to_bytes(8, "little") + bytes(32)
    loop = header_at([pointer(8)])                   # the header at sector 8 names a gang at sector 8: itself
    with pytest.raises(blkptr.BlockError, match="reached twice"):
        blkptr.read(lambda o, n: loop[:n], blkptr.parse(pointer(8)))
    monkeypatch.setattr(blkptr, "MAX_GANG_HEADERS", 5)

    def tree(offset, length):                         # every header names three new gangs below it
        sector = (offset - blkptr.VDEV_DATA_START) >> 9
        return header_at([pointer(sector * 3 + k + 1) for k in range(3)])[:length]
    with pytest.raises(blkptr.BlockError, match="more than 5 gang headers"):
        blkptr.read(tree, blkptr.parse(pointer(1)))


def test_gang_children_must_be_stored_pieces_and_their_bytes_are_bounded(monkeypatch):
    """The commit review of 805e3edf: a gang child that is compressed (or unchecksummed) could give a block's worth for
    a few stored bytes, under every header. Children must be as OpenZFS writes them (uncompressed, lsize = psize,
    checksummed), and all children of one read are bounded in bytes."""
    from cdexp.zfs import blkptr

    def pointer(offset_sectors: int, gang: bool, comp: int = 2, ck: int = 7, sectors: int = 1) -> bytes:
        raw = bytearray(128)
        raw[0:16] = (sectors).to_bytes(8, "little") + (((1 << 63) if gang else 0) | offset_sectors).to_bytes(8, "little")
        size = sectors - 1
        prop = (1 << 63) | (ck << 40) | (comp << 32) | (size << 16) | size
        raw[48:56] = prop.to_bytes(8, "little")
        return bytes(raw)

    def header(children) -> bytes:
        return b"".join(children).ljust(472, b"\0") + (0x0210DA7AB10C7A11).to_bytes(8, "little") + bytes(32)
    for bad in (pointer(16, False, comp=15), pointer(16, False, ck=2)):    # an LZ4 child; a child with checksum off
        top = header([bad])
        with pytest.raises(blkptr.BlockError, match="compressed, embedded or unchecksummed"):
            blkptr.read(lambda o, n: top[:n], blkptr.parse(pointer(8, True)))
    monkeypatch.setattr(blkptr, "MAX_GANG_BYTES", 1024)
    wide = header([pointer(16 + k, False, sectors=1) for k in range(3)])

    def reader(offset, length):
        return wide[:length] if offset == blkptr.VDEV_DATA_START + (8 << 9) else bytes(length)
    with pytest.raises(blkptr.BlockError, match="gang children of more than"):
        blkptr.read(reader, blkptr.parse(pointer(8, True, sectors=8)))


def test_a_dataset_as_it_stood_at_an_earlier_txg_gives_back_deleted_files(tank_files):
    """ZFS writes each txg's new blocks elsewhere, and the labels keep the uberblocks of recent txgs, so an earlier
    tree often still reads. tank1/lz4 at txg 22 (when snap1 was taken) is the snapshot exactly: random.bin, deleted
    at txg 23, and text.txt before its append, read to the hashes the VM recorded in the snapshot; opened as
    LABEL@txgN. A txg not kept, or a dataset that did not exist yet, is said; the pool names the states it keeps."""
    import hashlib

    from cdexp import disk
    from cdexp.zfs.volume import ZfsError

    d = disk.open_source(str(tank_files["tank1"]))
    try:
        part = next(v for v in disk.volumes(d) if v.label == "0")
        assert "earlier pool states kept: txg 30, 24, 23, 22," in part.description
        then = disk.get_volume(d, "0:zfs274@txg22")
        assert then.fs_type == "zfs" and "as it stood at txg 22" in then.description
        got = {e.path[1:]: hashlib.sha256(then.fs.open(e).read()).hexdigest() for e in then.fs.entries()
               if e.kind == "file"}
        assert got == _hashes("tank1-lz4-snap1.sha256") and "random.bin" in got
        now = disk.get_volume(d, "0:zfs274")
        assert "random.bin" not in {e.path[1:] for e in now.fs.entries()}
        with pytest.raises(KeyError, match="no uberblock of txg 7 is kept"):
            disk.get_volume(d, "0:zfs274@txg7")
        with pytest.raises(KeyError, match="no dataset 400 in pool 'tank1' at txg 12"):
            disk.get_volume(d, "0:zfs400@txg12")              # tank1/gzip was made at txg 18
        for bad in ("0:zfs274@txgX", "0@txg22", "9:zfs1@txg22"):
            with pytest.raises(KeyError, match="earlier states are of ZFS datasets"):
                disk.get_volume(d, bad)
        from cdexp.zfs.volume import Pool
        with pytest.raises(ZfsError, match="kept: 39, 30, 24"):
            Pool(part.fh, 7)
    finally:
        d.close()


def test_the_pool_history_is_every_command_run_with_its_host_and_time():
    """tank1's and tank2's history: the commands make-pools.sh ran, in order, each with host cdexp-zfs and uid 0,
    times in the run's second; ZFS's own events beside them."""
    from cdexp.zfs import history

    want = {"tank1": ["zpool create -f -o ashift=12 -O compression=off -O atime=off tank1 /dev/sdb",
                      "zfs create -o compression=off tank1/plain", "zfs create -o compression=lz4 tank1/lz4",
                      "zfs create -o compression=zstd tank1/zstd", "zfs create -o compression=gzip-6 tank1/gzip",
                      "zfs snapshot tank1/lz4@snap1", "zpool export tank1"],
            "tank2": None}
    for name in ("tank1", "tank2"):
        data = bytearray(lzma.decompress((FIXTURES / f"{name}.img.xz").read_bytes()))
        problems = []
        found = history.records(_mos(data), problems)
        commands = [r["history command"] for r in found if "history command" in r]
        assert problems == [] and len(found) > len(commands) > 2
        assert all(r.get("history hostname") == "cdexp-zfs" and r.get("history who") == 0
                   for r in found if "history command" in r)
        if want[name]:
            assert commands == want[name]
        else:
            assert commands[0].startswith("zpool create") and commands[-1] == "zpool export tank2"
            assert any("encryption=aes-256-gcm" in c and "tank2/enc" in c for c in commands)


def _nvpair(name: str, kind: int, value: bytes) -> bytes:
    import struct

    name_b = name.encode() + b"\0"
    padded = name_b.ljust((len(name_b) + 7) & ~7, b"\0")
    body = padded + value.ljust((len(value) + 7) & ~7, b"\0")
    return struct.pack("<ihhii", 16 + len(body), len(name_b), 0, 1, kind) + body


def _nvlist(*pairs) -> bytes:
    import struct

    return bytes([0, 1, 0, 0]) + struct.pack("<ii", 0, 1) + b"".join(pairs) + bytes(4)


def test_history_records_are_bounded_and_a_ring_that_wraps_reads_in_order():
    """Crafted: a native name-value list that is cut short, has a pair running past it, a name longer than its pair,
    or is not native at all is refused by name. A history ring whose records wrap past its end is read in logical
    order (the creation records first, then the ring from its first byte), and a record whose length runs past the
    ring is said."""
    import struct
    import types

    from cdexp.zfs import history

    good = _nvlist(_nvpair("history command", history.STRING, b"zfs destroy tank/x"),
                   _nvpair("history time", history.UINT64, struct.pack("<Q", 1_765_000_000)))
    assert history.native_nvlist(good) == {"history command": "zfs destroy tank/x", "history time": 1_765_000_000}
    for bad, words in [(b"\x01" + good[1:], "not a native"), (good[:13], "cut short"),
                       (good[:12] + struct.pack("<i", 9999) + good[16:], "a pair of 9999 bytes"),
                       (good[:12] + good[12:16] + struct.pack("<h", 999) + good[18:], "a name of 999 bytes")]:
        with pytest.raises(history.HistoryError, match=words):
            history.native_nvlist(bad)

    # lists inside the list: each one's pairs follow its own pair, with no header, and end with a 0; what comes after
    # is the outer list's again
    text = _nvpair("name", history.STRING, b"tank/x")
    end = bytes(4)
    nested = _nvlist(_nvpair("in_nvl", history.NVLIST, bytes(24)) + text + _nvpair("props", history.NVLIST, bytes(24))
                     + end + end, _nvpair("on", history.BOOLEAN_VALUE, struct.pack("<i", 0)),
                     _nvpair("who", history.UINT64, struct.pack("<Q", 7)))
    assert history.native_nvlist(nested) == {"in_nvl": {"name": "tank/x", "props": {}}, "on": False, "who": 7}
    pair = bytearray(_nvpair("lists", history.NVLIST_ARRAY, bytes(64)))
    struct.pack_into("<i", pair, 8, 2)
    assert history.native_nvlist(_nvlist(bytes(pair) + text + end + end, text)) == \
        {"lists": [{"name": "tank/x"}, {}], "name": "tank/x"}
    deep = _nvlist(*[_nvpair("n", history.NVLIST, bytes(24))] * (history.MAX_DEPTH + 1))
    with pytest.raises(history.HistoryError, match="nested more than"):
        history.native_nvlist(deep)
    struct.pack_into("<i", pair, 8, 2**31 - 1)                    # a count no buffer holds
    with pytest.raises(history.HistoryError, match="an array of 2147483647 lists"):
        history.native_nvlist(_nvlist(bytes(pair)))
    half = history.MAX_PAIRS // 2 + 1                             # empty lists count: two arrays of half the limit
    struct.pack_into("<i", pair, 8, half)
    with pytest.raises(history.HistoryError, match=f"an array of {half} lists"):
        history.native_nvlist(_nvlist(*[bytes(pair) + end * half] * 2))
    many = _nvpair("in_nvl", history.NVLIST, bytes(24)) + text * history.MAX_PAIRS
    with pytest.raises(history.HistoryError, match="more than"):   # nested pairs count too
        history.native_nvlist(_nvlist(many))

    def record(command: str) -> bytes:
        body = _nvlist(_nvpair("history command", history.STRING, command.encode()))
        return len(body).to_bytes(8, "little") + body
    create = record("zpool create tank")
    first, second = record("zfs create tank/a"), record("zfs destroy tank/a")
    ring = 160                                                   # smaller than the two ring records: they wrap
    raw = bytearray(len(create) + ring)
    raw[:len(create)] = create
    stream = first + second
    bof = len(create) + ring - 40                                 # the ring's first byte, 40 bytes before its end
    for i, byte in enumerate(stream):
        off = bof + i
        raw[len(create) + (off - len(create)) % ring] = byte
    bonus = struct.pack("<5Q", len(create), len(create) + ring, bof, bof + len(stream), 2)
    node = dmu_node = types.SimpleNamespace(bonus=bonus)
    mos = types.SimpleNamespace(order="little", dnode=lambda n: node if n == 7 else dmu_node,
                                zap=lambda d: {"history": 7}, data=lambda d, limit: bytes(raw[:limit]))
    problems = []
    got = [r["history command"] for r in history.records(mos, problems)]
    assert got == ["zpool create tank", "zfs create tank/a", "zfs destroy tank/a"]
    assert problems == ["2 history records were lost to the ring (overwritten by later ones)"]


def test_extended_attributes_are_streams_from_both_places_zfs_keeps_them(zfs_image):
    """tank10 (make-pools-2.sh xattr): with xattr=sa the small attributes are a packed name-value list in the file's
    system attributes and the 40 KB one a file of its attribute directory; with xattr=dir all are files there. Each
    file and folder lists its attributes as streams, every value read to the bytes the VM recorded (empty, binary,
    large); a file without any lists none."""
    import json

    from cdexp import disk

    want = json.loads((FIXTURES / "tank10.xattrs.json").read_text(encoding="utf-8"))
    d = disk.open_source(str(zfs_image("tank10-sdc")))
    try:
        vols = {v.description.split("'")[1].split("/")[-1]: v for v in disk.volumes(d) if ":zfs" in v.label}
        for key, attrs in want.items():
            ds, path = key.split("/", 1)
            fs = vols[ds].fs
            entry = next(e for e in fs.entries() if e.path == "/" + path)
            assert sorted(s.name for s in entry.streams) == sorted(attrs), key
            assert {s.name: s.size for s in entry.streams} == {n: len(h) // 2 for n, h in attrs.items()}, key
            for name, value in attrs.items():
                assert fs.open_stream(entry, name).read().hex() == value, (key, name)
            assert fs.problems == []
        sa = vols["xsa"].fs
        tagged = sa.fs.inode(next(e for e in sa.entries() if e.path == "/tagged.txt").ref)
        where = {name: type(w).__name__ for name, _size, w in sa.fs.xattrs(tagged)}
        assert where == {"trusted.note": "bytes", "user.binary": "bytes", "user.colour": "bytes", "user.empty": "bytes",
                         "user.big": "int"}                     # the 40 KB one did not fit: a file of the directory
        with pytest.raises(Exception, match="no extended attribute named 'user.none'"):
            sa.open_stream(next(e for e in sa.entries() if e.path == "/tagged.txt"), "user.none")
    finally:
        d.close()


def test_extended_attributes_that_clash_or_do_not_parse_are_said():
    """Crafted: a name both in the system attributes and the attribute directory gives the system attribute's value
    (as ZFS's lookup does) and is said; a packed list that does not parse, or a value that is not bytes, is said."""
    import types

    from cdexp.zfs import nvlist, zpl

    fs, sa, struct = _sa_fs()

    def packed(pairs) -> bytes:              # an XDR name-value list: byte arrays, or a uint64 for a wrong one
        def string(text: str) -> bytes:
            raw = text.encode()
            return struct.pack(">i", len(raw)) + raw + bytes((4 - len(raw) % 4) % 4)
        body = b""
        for name, value in pairs.items():
            if isinstance(value, bytes):
                inner = string(name) + struct.pack(">ii", nvlist.BYTE_ARRAY, len(value)) + value \
                    + bytes((4 - len(value) % 4) % 4)
            else:
                inner = string(name) + struct.pack(">ii", 8, 1) + struct.pack(">Q", value)      # a uint64
            body += struct.pack(">ii", 8 + len(inner), 0) + inner
        return bytes([1, 1, 0, 0]) + struct.pack(">iI", 0, 1) + body + struct.pack(">ii", 0, 0)
    dirs = {9: [("user.a", 20, zpl.DT_REG), ("user.b", 21, zpl.DT_REG)]}
    sizes = {20: 3, 21: 5}
    fs.listdir = lambda obj: dirs[obj]
    fs.inode = lambda obj: zpl.Inode(obj, size=sizes.get(obj, 0), parent=1)    # the directory's parent: object 1
    ino = zpl.Inode(1, attrs={"ZPL_DXATTR": packed({"user.a": b"sa!"}), "ZPL_XATTR": struct.pack("<Q", 9)})
    found = {name: (size, where) for name, size, where in fs.xattrs(ino)}
    assert found == {"user.a": (3, b"sa!"), "user.b": (5, 21)}
    assert any("'user.a' both in its system attributes and in its attribute directory" in p for p in fs.problems)
    fs.problems.clear()
    assert fs.xattrs(zpl.Inode(2, attrs={"ZPL_DXATTR": b"\x01\x01\x00\x00junk"})) == []
    assert any("system-attribute extended attributes not read" in p for p in fs.problems)
    fs.problems.clear()
    assert fs.xattrs(zpl.Inode(3, attrs={"ZPL_DXATTR": packed({"user.n": 7})})) == []
    assert any("'user.n' is not a byte array" in p for p in fs.problems)


def test_an_attribute_directory_shared_or_foreign_is_not_read(monkeypatch):
    """The commit reviews of 4137fe4e and 2d509635: every file of a crafted image could name one large attribute
    directory, and a crafted object naming a file's directory first could claim it and hide the real owner's
    attributes. ZFS gives each object its own, its parent that object: a directory is read once, only after that
    check, so a claimant first in line is refused and the owner still reads all; a later claimant is refused; the
    owner reading again is not charged; once the file system's budget is spent each object left unread says so."""
    from cdexp.zfs import zpl

    fs, _sa, struct = _sa_fs()
    parents = {9: 1, 10: 7, 11: 5, 12: 6}
    listings = []
    fs.listdir = lambda obj: listings.append(obj) or [(f"user.{k}", 100 + k, zpl.DT_REG) for k in range(3)]
    fs.inode = lambda obj: zpl.Inode(obj, size=4, parent=parents.get(obj, 0))
    claimant = zpl.Inode(2, attrs={"ZPL_XATTR": struct.pack("<Q", 9)})
    assert fs.xattrs(claimant) == [] and any("names another parent" in p for p in fs.problems)
    owner = zpl.Inode(1, attrs={"ZPL_XATTR": struct.pack("<Q", 9)})
    assert len(fs.xattrs(owner)) == 3 and len(fs.xattrs(owner)) == 3 and listings == [9]   # read once, kept
    assert fs.xattrs(claimant) == [] and any("is object 1's: not read for this one" in p for p in fs.problems)
    stranger = zpl.Inode(3, attrs={"ZPL_XATTR": struct.pack("<Q", 10)})
    assert fs.xattrs(stranger) == [] and any("names another parent" in p for p in fs.problems)
    monkeypatch.setattr(zpl, "MAX_XATTR_READS", 4)
    fs.problems.clear()                                       # 3 entries read so far (directory 9)
    assert len(fs.xattrs(zpl.Inode(5, attrs={"ZPL_XATTR": struct.pack("<Q", 11)}))) == 3   # under 4: listed
    late = zpl.Inode(6, attrs={"ZPL_XATTR": struct.pack("<Q", 12)})
    assert fs.xattrs(late) == [] and any("object 6: its attribute directory 12 not read: more than 4" in p
                                         for p in fs.problems)


def test_one_unreadable_attribute_hides_none_and_a_failed_listing_is_charged_once():
    """The commit review of 38c9a3f8: one attribute file whose inode does not read dropped every attribute of the
    directory, and a directory whose listing failed was charged to the budget again on each look. Now the others are
    listed (the bad one with no size, said), and a directory's outcome, read or not, is kept."""
    from cdexp.zfs import dmu, zpl

    fs, _sa, struct = _sa_fs()
    calls = []

    def inode(obj):
        if obj == 101:
            raise dmu.DmuError("a damaged dnode")
        return zpl.Inode(obj, size=4, parent=1 if obj in (9, 10) else 0)
    fs.inode = inode

    def listdir(obj):
        calls.append(obj)
        if obj == 10:
            raise dmu.DmuError("a damaged directory")
        return [(f"user.{k}", 100 + k, zpl.DT_REG) for k in range(3)]
    fs.listdir = listdir
    owner = zpl.Inode(1, attrs={"ZPL_XATTR": struct.pack("<Q", 9)})
    found = {name: size for name, size, _w in fs.xattrs(owner)}
    assert found == {"user.0": 4, "user.1": None, "user.2": 4}
    assert any("'user.1' (object 101): its size not read" in p for p in fs.problems)
    broken = zpl.Inode(1, attrs={"ZPL_XATTR": struct.pack("<Q", 10)})
    reads = fs.__dict__.get("_xattr_reads", 0)
    assert fs.xattrs(broken) == [] and fs.xattrs(broken) == []
    assert calls.count(10) == 1 and fs.__dict__.get("_xattr_reads", 0) == reads     # listed once, charged nothing


def test_a_dataset_checksummed_by_sha512_is_verified(zfs_image):
    import types

    """tank11 (make-pools-2.sh checksums): ZFS's "sha512" checksum is SHA-512/256. Its blocks are now checked, not
    read unverified; a changed byte in one is caught. Skein, Edon-R and BLAKE3 are still said as not computed."""
    import hashlib
    import types

    from cdexp import disk
    from cdexp.zfs import blkptr

    want = dict(line.split()[::-1] for line in (FIXTURES / "tank11.sha256").read_text(encoding="utf-8").splitlines())
    d = disk.open_source(str(zfs_image("tank11-sdd")))
    try:
        vols = {v.description.split("'")[1].split("/")[-1]: v for v in disk.volumes(d) if ":zfs" in v.label}
        fs = vols["sha512"].fs
        for name in ("hello.txt", "text.txt", "random.bin"):
            entry = next(e for e in fs.entries() if e.path == "/" + name)
            assert hashlib.sha256(fs.open(entry).read()).hexdigest() == want[f"./sha512/{name}"]
        assert not any("not computed here" in p for p in fs.problems), fs.problems

    finally:
        d.close()
    bp = types.SimpleNamespace(checksum=11, encrypted=False, type=19, little=True,
                               cksum=blkptr._sha512_words(b"block data", True))
    assert blkptr.verify(bp, b"block data") is True and blkptr.verify(bp, b"block dat4") is False


def test_a_dataset_checksummed_by_blake3_is_verified_with_the_pools_salt(zfs_image, monkeypatch):
    """tank11's blake3 dataset: ZFS's blake3 checksum is BLAKE3 keyed by the pool's checksum salt (the MOS directory's
    org.illumos:checksum_salt, as zdb printed it). Its blocks (128 KiB: many 1 KiB chunks, so the tree is exercised)
    are now checked, not read unverified; another salt fails them. BLAKE3 itself against its published values."""
    import hashlib
    import struct
    import types

    from cdexp import disk
    from cdexp.zfs import blake3, blkptr

    assert blake3.hash(b"").hex() == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    assert blake3.hash(b"abc").hex() == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    want = dict(line.split()[::-1] for line in (FIXTURES / "tank11.sha256").read_text(encoding="utf-8").splitlines())
    d = disk.open_source(str(zfs_image("tank11-sdd")))
    try:
        vols = {v.description.split("'")[1].split("/")[-1]: v for v in disk.volumes(d) if ":zfs" in v.label}
        fs = vols["blake3"].fs
        assert fs.pool.checksum_salt.key.hex() == "4b958c9af56f3bc3580b8ca90e98971814b152e67027e47b8d9fb74c5144ad0d"
        for name in ("hello.txt", "text.txt", "random.bin"):
            entry = next(e for e in fs.entries() if e.path == "/" + name)
            assert hashlib.sha256(fs.open(entry).read()).hexdigest() == want[f"./blake3/{name}"]
        assert not any("not computed here" in p for p in fs.problems), fs.problems
    finally:
        d.close()
    salt = bytes(range(32))
    data = bytes(range(256)) * 600            # 150 KiB: more than one chunk
    words = struct.unpack("<4Q", blake3.keyed_hash(salt, data))
    bp = types.SimpleNamespace(checksum=14, encrypted=False, type=19, little=True, cksum=words)
    assert blkptr.verify(bp, data, salt) is True and blkptr.verify(bp, data, bytes(32)) is False
    assert blkptr.verify(bp, data) is None                   # no salt: not checked, said by the caller
    # a budget per pool (the commit review of 7500b3d4): past it, BLAKE3 blocks are read unverified, and said
    budget = blkptr.Salt(salt)
    budget.left = len(data) + 10
    assert blkptr.verify(bp, data, budget) is True and blkptr.verify(bp, data, budget) is None
    problems: list = []
    read_bp = types.SimpleNamespace(**vars(bp), embedded=False, hole=False, ciphertext=False, psize=len(data),
                                    dvas=[types.SimpleNamespace(gang=False, vdev=0, offset=0)], level=0, lsize=len(data),
                                    compression=2)
    monkeypatch.setattr(blkptr, "decompress", lambda b, d: d)
    assert blkptr.read(lambda off, n: data, read_bp, problems, salt=budget) == data
    assert any("more than 32 MiB hashed by BLAKE3, Skein and Edon-R in this pool" in p for p in problems)


def test_a_dataset_checksummed_by_skein_is_verified_with_the_pools_salt(zfs_image):
    """tank11's skein dataset: ZFS's skein checksum is Skein-512 with 256 bits out, keyed by the pool's checksum salt
    (Skein_512_InitExt). Written in Python (zfs/skein.py: Threefish-512 in UBI chaining); every block of the dataset
    checked, a changed byte caught."""
    import hashlib
    import struct
    import types

    from cdexp import disk
    from cdexp.zfs import blkptr, skein

    want = dict(line.split()[::-1] for line in (FIXTURES / "tank11.sha256").read_text(encoding="utf-8").splitlines())
    d = disk.open_source(str(zfs_image("tank11-sdd")))
    try:
        vols = {v.description.split("'")[1].split("/")[-1]: v for v in disk.volumes(d) if ":zfs" in v.label}
        fs = vols["skein"].fs
        for name in ("hello.txt", "text.txt", "random.bin"):
            entry = next(e for e in fs.entries() if e.path == "/" + name)
            assert hashlib.sha256(fs.open(entry).read()).hexdigest() == want[f"./skein/{name}"]
        assert not any("not computed here" in p or "not checked" in p for p in fs.problems), fs.problems
    finally:
        d.close()
    salt = bytes(range(32))
    data = bytes(range(256)) * 40
    bp = types.SimpleNamespace(checksum=12, encrypted=False, type=19, little=True,
                               cksum=struct.unpack("<4Q", skein.skein512(data, 256, salt)))
    assert blkptr.verify(bp, data, salt) is True and blkptr.verify(bp, data[:-1] + b"x", salt) is False
    assert blkptr.verify(bp, data, bytes(32)) is False and blkptr.verify(bp, data) is None


def test_a_dataset_checksummed_by_edonr_is_verified_with_the_pools_salt(zfs_image):
    """tank11's edonr dataset: ZFS's edonr is Edon-R-512 over a salt block (the salt's digest, then that digest's)
    and the data, its first 256 bits kept. Written in Python (zfs/edonr.py); all of tank11's Edon-R blocks checked, so
    every checksum ZFS 2.2 offers is now checked here; a changed byte is caught."""
    import hashlib
    import struct
    import types

    from cdexp import disk
    from cdexp.zfs import blkptr, edonr

    want = dict(line.split()[::-1] for line in (FIXTURES / "tank11.sha256").read_text(encoding="utf-8").splitlines())
    d = disk.open_source(str(zfs_image("tank11-sdd")))
    try:
        vols = {v.description.split("'")[1].split("/")[-1]: v for v in disk.volumes(d) if ":zfs" in v.label}
        fs = vols["edonr"].fs
        for name in ("hello.txt", "text.txt", "random.bin"):
            entry = next(e for e in fs.entries() if e.path == "/" + name)
            assert hashlib.sha256(fs.open(entry).read()).hexdigest() == want[f"./edonr/{name}"]
        assert not any("not computed here" in p or "not checked" in p for p in fs.problems), fs.problems
    finally:
        d.close()
    salt, data = bytes(range(32)), bytes(range(256)) * 9 + b"tail"        # a last block that is not whole
    bp = types.SimpleNamespace(checksum=13, encrypted=False, type=19, little=True,
                               cksum=struct.unpack("<4Q", edonr.zfs_checksum(salt, data)))
    assert blkptr.verify(bp, data, salt) is True and blkptr.verify(bp, data[:-1] + b"X", salt) is False
    assert blkptr.verify(bp, data, bytes(32)) is False
    assert len(edonr.hash512(b"")) == 64 and edonr.hash512(b"a") != edonr.hash512(b"b")


@pytest.mark.parametrize("given", [(1, 2, 3, 4, 5, 6), (4, 5, 6), (1, 2, 3), (1, 3, 5), (2, 4, 6), (1, 2, 6),
                                   (3, 4, 5), (1, 2, 3, 4, 5), (1, 2, 4, 6)])
def test_raidz3_of_six_rebuilds_three_columns_with_p_q_and_r(zfs_image, given):
    """tank12 (make-pools-2.sh raidz3), RAID-Z3 over six files (rows of three data columns): with any three left out
    (parity, data, or both), the lost columns are solved together from the parity columns there: P, Q and R
    (OpenZFS's R weights column j by 4^(n-1-j)); every file reads to the VM's hashes."""
    described, got, failed = _read_all([f"tank12-e{g}" for g in given], zfs_image)
    assert got == _hashes("tank12.sha256") and not failed, (described, failed)


def test_raidz3_four_disks_short_is_said(zfs_image):
    described, got, _failed = _read_all(["tank12-e1", "tank12-e2"], zfs_image)
    assert "RAID-Z3 of 6 disks, 2 given: give them all as one source" in described and not got


def test_a_deduplicated_dataset_reads_through_its_shared_blocks(zfs_image, monkeypatch):
    """tank13 (make-pools-2.sh dedup): dedup=on, the same files written three times and a file of six identical
    128 KiB pieces, 9 entries in the dedup table (tank13.zdb-ddt). ZFS deduplicates as it writes: a block pointer
    still names a real copy, with its dedup bit set, so the files read as any others. Every file reads to the VM's
    hashes, through blocks that are deduplicated (the bit is seen), with no problem said."""
    import hashlib

    from cdexp import disk
    from cdexp.zfs import blkptr

    assert "DDT-sha256-zap-duplicate: 9 entries" in (FIXTURES / "tank13.zdb-ddt").read_text(encoding="utf-8")
    seen: list = []
    real = blkptr.read

    def counting(read_at, bp, *a, **k):
        seen.append(bp.dedup)
        return real(read_at, bp, *a, **k)
    monkeypatch.setattr(blkptr, "read", counting)
    want = dict(line.split()[::-1] for line in (FIXTURES / "tank13.sha256").read_text(encoding="utf-8").splitlines())
    d = disk.open_source(str(zfs_image("tank13-sdd")))
    try:
        vols = {v.description.split("'")[1]: v for v in disk.volumes(d) if ":zfs" in v.label}
        fs = vols["tank13/dd"].fs
        files = [e for e in fs.entries() if e.kind == "file"]
        assert len(files) == 7
        for e in files:
            assert hashlib.sha256(fs.open(e).read()).hexdigest() == want["./dd" + e.path], e.path
        assert fs.problems == [] and sum(seen) >= 9                 # deduplicated blocks among those read
    finally:
        d.close()


def _draid_maps_found() -> bool:
    from cdexp.zfs import draid

    return draid.maps_found()


_DRAID_MAPS = pytest.mark.skipif(not _draid_maps_found(),
                                 reason="no OpenZFS installed here and CDEXP_ZFS_DRAID_MAPS names none: dRAID's maps "
                                        "are read from one (docs/design/zfs-draid.md)")


@_DRAID_MAPS
@pytest.mark.parametrize("given", [(1, 2, 3, 4, 5, 6, 7), (2, 3, 4, 5, 6, 7), (1, 2, 3, 4, 5, 6), (1, 3, 4, 6, 7),
                                   (3, 4, 5, 6, 7), (1, 2, 4, 5, 7)])
def test_draid2_reads_whole_and_rebuilds_two_children(zfs_image, given):
    """tank14 (make-pools-2.sh draid), dRAID2 of seven children (3 data, 2 parity, 1 distributed spare, 6 groups):
    its permutation map read from an installed OpenZFS; every file reads to the VM's hashes, with up to two children
    left out (their columns rebuilt from P and Q). Found the column lengths: a 10-sector block over 3 data columns is
    4, 3, 3 sectors, as RAID-Z's, not a full 4 each."""
    described, got, failed = _read_all([f"tank14-f{g}" for g in given], zfs_image)
    assert "dRAID2 of 7 children (3 data, 1 spare), its permutation map from" in described
    assert got == _hashes("tank14.sha256") and not failed, (described, failed)
    if len(given) < 7:
        assert "not given: rebuilt from parity" in described


@_DRAID_MAPS
def test_draid2_three_children_short_is_said(zfs_image):
    described, got, _failed = _read_all(["tank14-f1", "tank14-f2", "tank14-f3", "tank14-f4"], zfs_image)
    assert "dRAID2 of 7 children (3 data, 1 spare), 4 given: give them all as one source" in described and not got


def test_draid_without_openzfs_is_refused_by_name(zfs_image, monkeypatch):
    """With no OpenZFS to read the maps from, the pool is named and refused, saying how to give one."""
    from cdexp.zfs import draid

    monkeypatch.delenv("CDEXP_ZFS_DRAID_MAPS", raising=False)
    monkeypatch.setattr(draid, "_loaded", {})
    monkeypatch.setattr(draid, "candidates", lambda: [])
    described, got, _failed = _read_all([f"tank14-f{g}" for g in range(1, 8)], zfs_image)
    assert "dRAID2 of 7 children" in described and "CDEXP_ZFS_DRAID_MAPS" in described and not got


def test_a_zstd_block_without_the_zstandard_package(monkeypatch):
    """The engineering review's D-703 (2026-12-15): blkptr imported zstandard bare, with no fallback, so on Python 3.14
    without the package (which doctor says is not needed there) a ZFS zstd block raised ModuleNotFoundError past
    BlockError. 3.14's own compression.zstd reads OpenZFS's magicless frame with the magic put back; before 3.14
    without the package, it is a BlockError that says what is needed."""
    import sys
    from types import SimpleNamespace

    import zstandard

    from cdexp.zfs import blkptr

    plain = b"a ZFS block, compressed with zstd " * 200
    frame = zstandard.ZstdCompressor().compress(plain)
    assert frame[:4] == blkptr.ZSTD_MAGIC
    block = len(frame[4:]).to_bytes(4, "big") + bytes(4) + frame[4:]         # OpenZFS: length, version/level, frame
    bp = SimpleNamespace(compression=16, lsize=len(plain), psize=len(block))
    assert blkptr.decompress(bp, block) == plain                              # with the package
    monkeypatch.setitem(sys.modules, "zstandard", None)                       # without it
    try:
        from compression import zstd  # noqa: F401
    except ImportError:
        with pytest.raises(blkptr.BlockError, match="needs the zstandard package"):
            blkptr.decompress(bp, block)
    else:
        assert blkptr.decompress(bp, block) == plain
        short = SimpleNamespace(compression=16, lsize=10, psize=len(block))  # read no further than its logical size
        assert blkptr.decompress(short, block) == plain[:10]



def test_aws_region_without_boto3_says_what_to_install(monkeypatch):
    """D-703 too: aws.session_region imported boto3 outside the try ebs.client uses, so a missing boto3 was a bare
    ModuleNotFoundError; it says what to install, as ebs.client does."""
    import sys

    from cdexp import aws
    from cdexp.blob import RemoteError

    monkeypatch.setitem(sys.modules, "boto3", None)
    with pytest.raises(RemoteError, match="AWS support needs boto3"):
        aws.session_region(None, None)
    assert aws.session_region("eu-west-1", None) == "eu-west-1"
