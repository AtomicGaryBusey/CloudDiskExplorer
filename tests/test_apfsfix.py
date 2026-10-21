"""dissect.apfs: a read that crosses from one extent into the next, a B-tree node with no keys, clones, holes in sparse
files and the DIR_STATS_KEY extended field (cdexp/apfsfix.py)."""

import hashlib
import json
import lzma
import tarfile
from pathlib import Path
from types import SimpleNamespace


from dissect.apfs import stream
from dissect.apfs.objects import btree
from dissect.util.stream import AlignedStream

from cdexp import apfsfix, cli
from cdexp.disk import volumes

FIXTURES = Path(__file__).parent / "fixtures"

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


def test_a_hole_reads_as_zeros():
    apfsfix.patch()
    f, _ = _file([(0, 100, 1, 0), (1, 0, 2, 0), (3, 50, 1, 0)])   # physical block 0: a hole
    assert f.read() == _block(100) + bytes(2 * BLOCK) + _block(50)
    f.seek(3 * BLOCK - 3)   # the hole's last 3 bytes, then into the next extent
    assert f.read(BLOCK) == bytes(3) + _block(50)[:BLOCK - 3]


def test_the_dir_stats_key_field_is_an_8_byte_key():
    from dissect.apfs.c_apfs import XF_MAP, c_apfs

    apfsfix.patch()
    parsed = XF_MAP[c_apfs.INO_EXT_TYPE.DIR_STATS_KEY]((0x1234).to_bytes(8, "little"))   # 32 bytes before: EOFError
    assert parsed.hdr.obj_id_and_type == 0x1234


def test_clones_and_sparse_files_read_as_macos_read_them(tmp_path):
    """Made by macOS (make-apfs-clones.sh): without the fixes each clone fails ("Could not find file extent") and the
    sparse file's holes read as the container's superblock."""
    with lzma.open(FIXTURES / "apfs-clones.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(tmp_path, filter="data")
    expected = json.loads((FIXTURES / "apfs-clones.json").read_text())
    disk = cli.open_any(str(tmp_path / "apfs-clones.dmg"))
    volume = next(v for v in volumes(disk) if "'CloneFix'" in v.description)
    fs = volume.fs
    entries = {e.path: e for e in fs.entries()}
    assert fs.volume.get("/clone.bin").private_id != fs.volume.get("/clone.bin").oid
    assert {name: hashlib.sha256(fs.open(entries["/" + name]).read()).hexdigest() for name in expected} == expected
