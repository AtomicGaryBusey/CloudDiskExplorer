"""cdexp's ZFS reader (cdexp/zfs), layer by layer, on pools OpenZFS 2.2.2 made (tests/fixtures/zfs, by its
make-pools.sh), checked against that pool's own `zdb -C`."""

import lzma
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
    text = (FIXTURES / f"{name}.zdb-config").read_text()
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
    for at in label._label_places(size):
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
    framed = zstandard.ZstdCompressor().compress(plain)
    assert blkptr.decompress(bp(16, 0), len(framed).to_bytes(4, "big") + bytes(4) + framed) == plain
    # a small frame that would expand to 64 MiB gives only the logical size (the commit review of c6e67d1f)
    bomb = zstandard.ZstdCompressor().compress(bytes(64 << 20))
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
