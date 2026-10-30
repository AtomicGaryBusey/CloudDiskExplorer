"""The write-back cache of a Storage Spaces parity space (spaces.WriteCache): the "SPACELOG" log of Windows Server
2022 pools, which holds recent writes that are not on the members' data extents yet.

Real data: Parity3 in tests/fixtures/spaces-mirror.tar.xz (Windows Server 2022) has 295 cached writes, NTFS's own
among them; its 42 files must match the SHA-256 values Windows recorded, with every member present and with each one
missing (test_spaces.py). Validated further, outside the suite, on a 17-column dual-parity LRC image whose 774 cached
cells (194 MiB) were on no member: every 4 KiB block of the 512 MiB written read back byte-exact
(docs/forensics/storage-spaces-parity.md). The crafted logs here pin the edge cases: newest record wins, saved
sector-end bytes, a torn record, a record of an unknown shape, a log that wrapped."""

import io
import struct

import pytest

from cdexp import spaces
from cdexp.spaces import SECTOR, WriteCache

GUID = bytes(range(16))
COLUMN_SIZE = 1 << 20


def _stamp(rec: bytearray, header_sectors: int) -> bytes:
    """Save each sector's last u16 in the header's array at 0x60 and replace it with the sector's tag, as the log
    writer does (data sectors' bytes first, then the header sectors', whose array entries are in sector 0)."""
    sectors = len(rec) // SECTOR
    for s in list(range(header_sectors, sectors)) + list(range(header_sectors)):
        rec[0x60 + 2 * s:0x62 + 2 * s] = rec[s * SECTOR + 510:s * SECTOR + 512]
    for s in range(sectors):
        tag = 4 | (0x40 if s == 0 else 0) | (0x20 if s == sectors - 1 else 0)
        rec[s * SECTOR + 510:s * SECTOR + 512] = tag.to_bytes(2, "little")
    return bytes(rec)


def _header(lsn, sectors, header_sectors, kind, guid=GUID):
    rec = bytearray(sectors * SECTOR)
    rec[:8] = b"SPACELOG"
    struct.pack_into("<II", rec, 8, 1, SECTOR)
    rec[0x10:0x20] = guid
    struct.pack_into("<QQ", rec, 0x20, 1, lsn)
    desc = (0x60 + 2 * sectors + 7) & ~7
    struct.pack_into("<IIIII", rec, 0x30, sectors, header_sectors, kind, 0x60, desc)
    return rec, desc


def _superblock(end, first=8):
    rec, _ = _header(0, 8, 8, 2)
    struct.pack_into("<QQQ", rec, 0xB0, end, first, first)
    return _stamp(rec, 8)


def _record(lsn, column, offset, data, shape=6):
    header_sectors = 3
    sectors = header_sectors + len(data) // SECTOR
    rec, desc = _header(lsn, sectors, header_sectors, 3)
    struct.pack_into("<Q", rec, desc, lsn)
    struct.pack_into("<IIIIQ", rec, desc + 0x18, 0x20, len(data), 0x30, 0x198, 2)
    struct.pack_into("<IIIIQ", rec, desc + 0x30, shape, header_sectors * SECTOR, len(data), column, offset)
    rec[header_sectors * SECTOR:] = data
    return _stamp(rec, header_sectors)


def _log(records, end=4096, size=4 << 20):
    """A cache object: header at sector 0, then the records back to back from LSN 8."""
    log = bytearray(size)
    log[:8 * SECTOR] = _superblock(end)
    lsn = 8
    for column, offset, data, *shape in records:
        rec = _record(lsn, column, offset, data, *shape)
        log[lsn * SECTOR:lsn * SECTOR + len(rec)] = rec
        lsn += len(rec) // SECTOR
    return log


def _data(fill, sectors=4):
    """Sectors whose last two bytes are not zero, so a missing restore shows."""
    return bytes([fill]) * (sectors * SECTOR)


def _read(cache, column, offset, n):
    record, at, run = cache.lookup(column, offset, n)
    assert record is not None and run >= n
    record.seek(at)
    return record.read(n)


def test_cached_sectors_read_back_with_their_tail_bytes_restored():
    cache = WriteCache(io.BytesIO(bytes(_log([(2, 4096, _data(0xAB))]))), 0, 4 << 20, 3, COLUMN_SIZE)
    assert cache.records == 1 and not cache.unknown and not cache.wrapped
    assert _read(cache, 2, 4096, 4 * SECTOR) == _data(0xAB)
    assert _read(cache, 2, 4096 + 510, 4) == b"\xab" * 4          # a read starting on a sector's tail
    assert cache.lookup(1, 4096, 100)[0] is None                  # another column
    record, _, run = cache.lookup(2, 0, 8192)                     # before the record: the run stops where it starts
    assert record is None and run == 4096


def test_the_newest_record_wins_and_cuts_an_older_ones_run():
    log = _log([(0, 0, _data(1, 8)), (0, 2 * SECTOR, _data(2, 2))])
    cache = WriteCache(io.BytesIO(bytes(log)), 0, 4 << 20, 3, COLUMN_SIZE)
    record, at, run = cache.lookup(0, 0, 8 * SECTOR)
    assert run == 2 * SECTOR                                      # sectors 2-3 belong to the newer record
    assert _read(cache, 0, 2 * SECTOR, 2 * SECTOR) == _data(2, 2)
    assert _read(cache, 0, 4 * SECTOR, 4 * SECTOR) == _data(1, 4)


def test_a_torn_record_ends_the_log():
    log = _log([(0, 0, _data(1)), (1, 0, _data(2))])
    second = (8 + 7) * SECTOR                                     # 3 header + 4 data sectors after the first
    log[second + 3 * SECTOR + 510] ^= 0xFF                        # a data sector's tag is wrong: torn write
    cache = WriteCache(io.BytesIO(bytes(log)), 0, 4 << 20, 3, COLUMN_SIZE)
    assert cache.records == 1 and cache.lookup(1, 0, SECTOR)[0] is None


def test_a_record_of_an_unknown_shape_is_counted_not_read():
    log = _log([(0, 0, _data(1), 7), (1, 0, _data(2))])
    cache = WriteCache(io.BytesIO(bytes(log)), 0, 4 << 20, 3, COLUMN_SIZE)
    assert (cache.records, cache.unknown) == (1, 1)
    assert cache.lookup(0, 0, SECTOR)[0] is None and _read(cache, 1, 0, SECTOR) == _data(2, 1)


def test_a_record_naming_a_column_or_offset_outside_the_space_is_not_read():
    log = _log([(3, 0, _data(1)), (0, COLUMN_SIZE - SECTOR, _data(2))])
    cache = WriteCache(io.BytesIO(bytes(log)), 0, 4 << 20, 3, COLUMN_SIZE)
    assert (cache.records, cache.unknown) == (0, 2)


def test_a_log_that_reached_its_end_is_marked_wrapped():
    log = _log([(0, 0, _data(1)), (1, 0, _data(2))], end=8 + 7 + 3)  # the second record would cross the end
    cache = WriteCache(io.BytesIO(bytes(log)), 0, 4 << 20, 3, COLUMN_SIZE)
    assert cache.records == 1 and cache.wrapped


def test_an_unreadable_log_header_is_refused():
    log = _log([(0, 0, _data(1))])
    log[0x1FE] ^= 0xFF
    with pytest.raises(spaces.SpacesError, match="log header"):
        WriteCache(io.BytesIO(bytes(log)), 0, 4 << 20, 3, COLUMN_SIZE)
