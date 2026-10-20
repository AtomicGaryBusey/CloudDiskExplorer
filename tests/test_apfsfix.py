"""dissect.apfs: a read that crosses from one extent into the next, and a B-tree node with no keys (cdexp/apfsfix.py)."""

from types import SimpleNamespace

from dissect.apfs import stream
from dissect.apfs.objects import btree
from dissect.util.stream import AlignedStream

from cdexp import apfsfix

BLOCK = 16


def _block(n: int) -> bytes:
    return n.to_bytes(2, "big") * (BLOCK // 2)


class _Cipher:
    def __init__(self):
        self.sectors = []

    def decrypt(self, data, sector):
        self.sectors.append(sector)
        return data


def _file(extents, encrypted=False):
    """A FileStream over extents [(logical block, physical block, blocks, crypto id)]; block N on the disk is _block(N)."""
    cipher = _Cipher()
    container = SimpleNamespace(sectors_per_block=4,
                                _read_block=lambda start, count: b"".join(_block(start + i) for i in range(count)))
    volume = SimpleNamespace(container=container, is_encrypted=encrypted, is_onekey=True, _cipher=cipher)
    f = stream.FileStream.__new__(stream.FileStream)
    f.volume = volume

    def lookup(offset):
        for logical, physical, blocks, crypto_id in extents:
            if logical * BLOCK <= offset < (logical + blocks) * BLOCK:
                return logical * BLOCK, physical, blocks * BLOCK, crypto_id
        raise AssertionError(offset)

    f._lookup = lookup
    AlignedStream.__init__(f, sum(blocks for _, _, blocks, _ in extents) * BLOCK, BLOCK)
    return f, cipher


EXTENTS = [(0, 100, 3, 7), (3, 50, 3, 40)]


def test_a_read_into_the_next_extent_starts_at_that_extents_beginning():
    apfsfix.patch()
    f, _ = _file(EXTENTS)
    f.seek(2 * BLOCK)
    # The last block of the first extent, then the first two of the second. dissect 1.1 skips the second's first two.
    assert f.read(3 * BLOCK) == _block(102) + _block(50) + _block(51)
    f.seek(0)
    assert f.read() == b"".join(_block(n) for n in (100, 101, 102, 50, 51, 52))


def test_an_encrypted_read_inside_an_extent_counts_its_tweak_from_that_block():
    apfsfix.patch()
    f, cipher = _file(EXTENTS, encrypted=True)
    f.seek(4 * BLOCK)
    assert f.read(2 * BLOCK) == _block(51) + _block(52)
    assert cipher.sectors == [(40 + 1) * 4]


def test_a_node_with_no_keys_finds_nothing():
    apfsfix.patch()
    tree = btree.BTree.__new__(btree.BTree)
    assert tree._node_search(SimpleNamespace(nkeys=0), b"key") == -1
    assert tree._node_search(SimpleNamespace(nkeys=0), b"key", exact=True) == -1
