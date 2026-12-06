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
