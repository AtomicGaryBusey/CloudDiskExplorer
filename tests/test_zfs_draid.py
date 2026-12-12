"""ZFS dRAID's permutation maps (cdexp/zfs/draid.py; docs/design/zfs-draid.md). OpenZFS's table of seeds is CDDL and
is not in this repository: the scanner and checker are tested on a table cdexp makes itself; the real table is
checked where CDEXP_ZFS_DRAID_MAPS names an OpenZFS binary (a libzpool or zfs.ko), else that test skips."""

import os
import random
import re
import struct

import pytest

from cdexp.zfs import draid


def synthetic(order: str = "<", counts=range(2, 40), wrong: int | None = None) -> bytes:
    """A table as OpenZFS lays it out, seeds random, checksums computed by cdexp's own generator."""
    rng = random.Random(1212)
    out = bytearray()
    for children in counts:
        nperms, seed = draid.rows_for(children), rng.getrandbits(64)
        check = draid.checksum(draid.generate(children, nperms, seed))
        out += struct.pack(order + "5Q", children, nperms, seed, check + (children == wrong), 0)
    return bytes(out)


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setattr(draid, "_loaded", {})


def test_a_map_is_a_permutation_per_row_each_from_the_one_before():
    perms = draid.generate(7, 256, 0x1234)
    rows = [perms[i:i + 7] for i in range(0, len(perms), 7)]
    assert len(rows) == 256 and all(sorted(r) == list(range(7)) for r in rows)
    assert len(set(rows)) > 100 and draid.generate(7, 256, 0x1234) == perms           # varied, and the same each time
    assert draid.rows_for(31) == 256 and draid.rows_for(32) == 512


@pytest.mark.parametrize("order", "<>")
def test_the_table_is_found_by_its_shape_in_either_byte_order(order):
    data = os.urandom(1001) + struct.pack(order + "QQ", 2, 256) + b"\0" * 24 + synthetic(order) + os.urandom(99)
    found = draid.find_table(data)                                    # a lone false start before it is passed over
    assert sorted(found) == list(range(2, 40))
    assert draid.check_table(found) == []
    assert draid.find_table(synthetic(order, counts=range(2, 20))) is None            # too few records: not taken
    shuffled = synthetic(order)
    broken = shuffled[:40 * 5] + struct.pack(order + "5Q", 7, 512, 0, 0, 0) + shuffled[40 * 6:]   # 7 children, 512 rows
    assert draid.find_table(broken) is None                          # OpenZFS gives 7 children 256: the run stops there


def test_a_map_that_does_not_check_out_is_never_used(tmp_path, monkeypatch):
    path = tmp_path / "libzpool.so"
    path.write_bytes(b"\x7fELF" + synthetic(wrong=7))
    monkeypatch.setenv(draid.ENV, str(path))
    perms, nperms, where = draid.permutations(8)
    assert nperms == 256 and where == str(path) and len(perms) == 8 * 256
    with pytest.raises(draid.DraidError, match="for 7 children does not regenerate to its checksum"):
        draid.permutations(7)
    assert draid.check_table(draid.table()[0]) == [7]
    with pytest.raises(draid.DraidError, match="has no map for 200 children"):
        draid.permutations(200)


def test_with_no_openzfs_dRAID_is_refused_saying_where_it_looked(tmp_path, monkeypatch):
    monkeypatch.delenv(draid.ENV, raising=False)
    monkeypatch.setattr(draid, "candidates", lambda: [])
    with pytest.raises(draid.DraidError, match="none found in no installed OpenZFS.*CDEXP_ZFS_DRAID_MAPS"):
        draid.permutations(7)
    empty = tmp_path / "nothing.so"
    empty.write_bytes(os.urandom(4096))
    monkeypatch.setattr(draid, "candidates", lambda: [str(empty)])
    with pytest.raises(draid.DraidError, match=f"none found in {re.escape(str(empty))}"):
        draid.table()


def test_a_kernel_modules_compression_is_read_through(tmp_path, monkeypatch):
    import lzma

    module = tmp_path / "zfs.ko.xz"
    module.write_bytes(lzma.compress(b"\x7fELF" + synthetic()))
    monkeypatch.setenv(draid.ENV, str(module))
    assert draid.permutations(5)[2] == str(module)


@pytest.mark.skipif(not draid.maps_found(), reason="no OpenZFS installed here and CDEXP_ZFS_DRAID_MAPS names none")
def test_the_installed_openzfs_table_checks_out_whole():
    """An OpenZFS 2.x table: 254 maps, 2 to 255 children, every one regenerating to its checksum."""
    found, path = draid.table()
    assert sorted(found) == list(range(2, 256)) and draid.check_table(found) == []


def test_known_answers_from_the_generator_checked_on_openzfs_own_table():
    """Pins the generator without OpenZFS's table: these seeds are cdexp's own, and the answers are what the generator
    gave on 2026-12-12 after it regenerated all 254 maps of OpenZFS 2.2.2's table to their checksums (a change to the
    universal seed, the shuffle or the checksum word changes them)."""
    five = draid.generate(5, 256, 0x1234)
    assert five[:5].hex() == "0403020100" and draid.checksum(five) == 0x27a939f5a
    forty = draid.generate(40, 512, 0xfeedface)
    assert forty[:4].hex() == "18030a0d" and draid.checksum(forty) == 0x188efeca90e


def test_maps_found_says_whether_a_table_is_found_and_keeps_none(tmp_path, monkeypatch):
    monkeypatch.delenv(draid.ENV, raising=False)
    monkeypatch.setattr(draid, "candidates", lambda: [])
    assert draid.maps_found() is False and draid._loaded == {}
    lib = tmp_path / "libzpool.so"
    lib.write_bytes(synthetic())
    monkeypatch.setattr(draid, "candidates", lambda: [str(lib)])
    assert draid.maps_found() is True and draid._loaded == {}       # found, and not kept for a later lookup
