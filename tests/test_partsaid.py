"""cdexp/partsaid.py and cdexp/disklabel.py: everything a partition table names is listed or named, with what is odd
about it, and the volumes listed before keep their numbers. The tables are made here."""

from __future__ import annotations

import gzip
import io
import random
import struct
import uuid
import zlib
from pathlib import Path

import pytest

from cdexp import disk, diskcheck, parttable

FIXTURES = Path(__file__).parent / "fixtures"
SECTORS = 8192
SIZE = SECTORS * 512
LINUX = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4")
FREEBSD = uuid.UUID("516e7cb4-6ecf-11d6-8ff8-00022d09712b")


class Disk(io.BytesIO):
    allocated = None

    @property
    def size(self):
        return len(self.getbuffer())


def _record(*entries, signature: bool = True) -> bytes:
    raw = bytearray(512)
    for slot, entry in enumerate(entries):
        if entry:
            kind, first, count, *boot = entry
            struct.pack_into("<B3xB3xII", raw, 446 + 16 * slot, boot[0] if boot else 0, kind, first, count)
    raw[510:512] = b"\x55\xaa" if signature else bytes(2)
    return bytes(raw)


def _image(sectors: dict[int, bytes], size: int = SIZE) -> Disk:
    data = bytearray(size)
    for sector, raw in sectors.items():
        data[sector * 512:sector * 512 + len(raw)] = raw
    return Disk(bytes(data[:size]))


def _gpt(entries: list, sectors: dict | None = None, size: int = SIZE) -> Disk:
    """`entries`: (type, first block, last block, name) by slot."""
    table = bytearray(128 * 128)
    for slot, (kind, first, last, name) in enumerate(entries):
        struct.pack_into("<16s16sQQQ72s", table, slot * 128, kind.bytes_le, uuid.UUID(int=slot + 1).bytes_le, first,
                         last, 0, name.encode("utf-16-le"))

    def header(here: int, other: int, at: int) -> bytes:
        raw = bytearray(92)
        struct.pack_into("<8sIIIIQQQQ16sQIII", raw, 0, b"EFI PART", 0x10000, 92, 0, 0, here, other, 34, SECTORS - 34,
                         bytes(16), at, 128, 128, zlib.crc32(table))
        struct.pack_into("<I", raw, 16, zlib.crc32(raw))
        return bytes(raw)

    end = SECTORS - 1
    return _image({0: _record((0xEE, 1, end)), 1: header(1, end, 2), 2: bytes(table), end - 32: bytes(table),
                   end: header(end, 1, end - 32), **(sectors or {})}, size)


def _volumes(image: Disk) -> list[tuple]:
    return [(v.label, v.offset // 512, v.size // 512, v.description) for v in disk.volumes(image, detect=False)]


def _places(image: Disk) -> list[tuple]:
    return [v[:3] for v in _volumes(image)]


P, Q = (0x83, 64, 64), (0x07, 200, 100)
EXT4 = {2: struct.pack("<56xH", 0xEF53)}            # an ext superblock's mark, two sectors into its volume


def _ext4(at: int) -> dict:
    return {at + 2: EXT4[2]}


# --- a table one entry of which cannot be followed

def test_an_extended_partition_past_the_end_does_not_hide_the_others():
    """dissect.volume gave the whole table up, and the disk was listed as one volume, without a word."""
    image = _image({0: _record(P, Q, (5, 100000, 100))})
    found = _volumes(image)
    assert [v[:3] for v in found] == [("0", 0, SECTORS), ("1", 64, 64), ("2", 200, 100)]
    assert found[0][3] == ("whole disk (the extended partition starts at sector 100000, past the disk's end: what its "
                           "chain lists from there cannot be read)")


def test_a_link_past_the_end_does_not_hide_the_partitions_before_it():
    image = _image({0: _record(P, (5, 2048, 100000), (0x07, 200000, 10)),
                    2048: _record((0x83, 64, 128), (5, 50000, 600))})
    found = _volumes(image)
    assert [v[:3] for v in found] == [("0", 0, SECTORS), ("1", 64, 64), ("2", 200000, 10), ("3", 2112, 128)]
    assert "a link in the EBR at sector 2048 names sector 52048, past the disk's end" in found[0][3]


def test_check_disk_looks_outside_the_partitions_added_beside_the_whole_disk():
    image = _image({0: _record(P, Q, (5, 100000, 100)), 3000: b"hidden" * 85 + b"!!"})
    assert [(r.start, r.end) for r in diskcheck.survey(image)["unexplained"]] == [(3000 * 512, 3001 * 512)]


def test_a_second_extended_partitions_own_partitions_are_listed_after_the_others():
    """Its chain was read as if it were counted from the first one's start; Linux reads each from its own."""
    image = _image({0: _record((5, 2048, 1000), P, (5, 4096, 1000)), 2048: _record((0x83, 64, 128)),
                    4096: _record((0x07, 64, 256), (5, 512, 100)), 4608: _record((0x0B, 1, 9))})
    found = _volumes(image)
    assert [v[:3] for v in found] == [("0", 2112, 128), ("1", 64, 64), ("2", 4160, 256), ("3", 4609, 9)]
    said = "(in a second extended partition, which fdisk ignores)"
    assert [said in v[3] for v in found] == [False, False, True, True]


def test_an_entry_that_cannot_be_a_volume_is_named():
    (one,) = _volumes(_image({0: _record(P, (0x07, 300, 0))}))
    assert "an entry of type 0x07 (MBR, slot 1) has no sectors: it starts at byte 153600" in one[3]
    whole, = _volumes(_image({0: _record((0x83, 64, 64, 0x41), (5, 90000, 9))}))
    assert "no entry of it makes sense" in whole[3] and "they name bytes 32768, 46080000" in whole[3]


def test_more_partitions_than_are_added_are_counted():
    chain = {0: _record(P, (5, 2048, 100), (5, 100000, 1), (0x07, 100000, 1))}
    for n in range(200):
        chain[2048 + n * 2] = _record((0x83, 1, 1), (5, n * 2 + 2, 1) if n < 199 else None)
    found = _volumes(_image(chain))
    assert len(found) == 1 + 128 and "74 more partitions the table names are not listed" in found[0][3]


def test_hostile_tables_raise_nothing_and_lose_no_volume():
    rng = random.Random(7)
    kinds = (0, 5, 0x0F, 0x83, 0x07, 0xA5, 0xEE)
    for _ in range(400):
        def entry():
            if rng.random() < 0.3:
                return None
            return (rng.choice(kinds), rng.choice([rng.randrange(SECTORS), rng.getrandbits(32), 0]),
                    rng.choice([rng.randrange(900), rng.getrandbits(32), 0]),
                    rng.choice([0, 0, 0x80, rng.randrange(256)]))
        sectors = {n: _record(*(entry() for _ in range(4)), signature=rng.random() < 0.8)
                   for n in [0, *(rng.randrange(SECTORS) for _ in range(6))]}
        sectors.update({n: rng.randbytes(512) for n in (rng.randrange(1, SECTORS) for _ in range(3))})
        image = _image(sectors)
        found = _volumes(image)
        assert not any("not looked at" in v[3] for v in found)
        assert [int(v[0]) for v in found if v[0].isdigit()] == list(range(sum(v[0].isdigit() for v in found)))
        have = {(v.offset, v.size) for v in disk.volumes(image, detect=False)}
        for e in parttable.read(image)["entries"]:
            if e["in"] == "MBR" and e["type"] not in ("0x00", "0xee") and not e["extended"] and e["size"]:
                assert (e["start"], e["size"]) in have or str(e["start"]) in found[0][3]
