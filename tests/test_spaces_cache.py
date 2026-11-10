"""The write-back cache of a Storage Spaces parity space (spaces.WriteCache): the "SPACELOG" log of Windows Server
2022 pools, which holds recent writes that are not on the members' data extents yet.

Real data: Parity3 in tests/fixtures/spaces-mirror.tar.xz (Windows Server 2022) has 295 cached writes, NTFS's own
among them; its 42 files must match the SHA-256 values Windows recorded, with every member present and with each one
missing (test_spaces.py). Validated further, outside the suite, on a 17-column dual-parity LRC image whose 774 cached
cells (194 MiB) were on no member: every 4 KiB block of the 512 MiB written read back byte-exact
(docs/forensics/storage-spaces-parity.md). The crafted logs here pin the edge cases: newest record wins, saved
sector-end bytes, a torn record, a record of an unknown shape, a log that wraps (laps), extent runs."""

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
    rec, _ = _header(first & ~0xFFFFFFFF, 8, 8, 2)
    struct.pack_into("<QQQ", rec, 0xB0, end, first, first)
    return _stamp(rec, 8)


def _record(lsn, column, offset, data, shape=6, run=0):
    header_sectors = 3
    sectors = header_sectors + len(data) // SECTOR
    rec, desc = _header(lsn, sectors, header_sectors, 3)
    struct.pack_into("<Q", rec, desc, lsn)
    struct.pack_into("<IIIIQ", rec, desc + 0x18, 0x20, len(data), 0x30, 0x198, 2)
    struct.pack_into("<IIIIQQ", rec, desc + 0x30, shape, header_sectors * SECTOR, len(data), column, offset, run)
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


def test_a_log_goes_on_at_its_start_with_the_next_lap():
    # As Windows Server 2022 writes it: an LSN's low 32 bits are its sector, the high bits count laps, and where the
    # next record would not fit the writer goes on at sector 8 with the next lap. Read from the header's first LSN
    # (lap 1) across the wrap; lap 1's older records before it and anything after lap 2's last are not read.
    end = 8 + 3 * 7 + 3                       # room for three records of 7 sectors, and 3 sectors to spare
    log = bytearray(4 << 20)
    log[:8 * SECTOR] = _superblock(end, first=1 << 32 | 15)
    for lsn, fill in ((1 << 32 | 8, 1), (1 << 32 | 15, 2), (1 << 32 | 22, 3), (2 << 32 | 8, 4)):
        rec = _record(lsn, 0, (fill - 1) * 4 * SECTOR if fill != 4 else 0, _data(fill))
        log[(lsn & 0xFFFFFFFF) * SECTOR:(lsn & 0xFFFFFFFF) * SECTOR + len(rec)] = rec
    cache = WriteCache(io.BytesIO(bytes(log)), 0, 4 << 20, 3, COLUMN_SIZE)
    assert (cache.records, cache.laps, cache.end, cache.wrapped) == (3, 1, (1, 15), False)
    assert _read(cache, 0, 0, 4 * SECTOR) == _data(4)                 # lap 2's record, at sector 8 again
    assert _read(cache, 0, 4 * SECTOR, 4 * SECTOR) == _data(2) and _read(cache, 0, 8 * SECTOR, SECTOR) == _data(3, 1)


def test_a_record_names_its_extent_run():
    # A space of several extent runs: a record's offset is within its column's extent in the run that starts at the
    # space offset at +0x48 (a 6-run Server 2022 space: 20,000 writes read back as Windows read them only so).
    log = bytearray(4 << 20)
    log[:8 * SECTOR] = _superblock(4096)
    for lsn, run, fill in ((8, 0, 1), (15, 2 << 30, 2)):
        rec = _record(lsn, 1, 0, _data(fill), run=run)
        log[lsn * SECTOR:lsn * SECTOR + len(rec)] = rec
    cache = WriteCache(io.BytesIO(bytes(log)), 0, 4 << 20, 3, COLUMN_SIZE)
    assert _read(cache, 1, 0, SECTOR) == _data(1, 1)
    record, at, _ = cache.lookup(1, 0, SECTOR, start=2 << 30)
    record.seek(at)
    assert record.read(SECTOR) == _data(2, 1) and cache.lookup(1, 0, SECTOR, start=1 << 30)[0] is None


def test_an_unreadable_log_header_is_refused():
    log = _log([(0, 0, _data(1))])
    log[0x1FE] ^= 0xFF
    with pytest.raises(spaces.SpacesError, match="log header"):
        WriteCache(io.BytesIO(bytes(log)), 0, 4 << 20, 3, COLUMN_SIZE)


# -- SPCACHE (Windows 11 24H2 and later) --------------------------------------------------------------------------
# Real data: tests/fixtures/spaces-spcache.tar.xz (test_spaces.py), 46 cached chunks of a 3-column parity space.
# The crafted caches here pin the replay rules that image does not reach: newest entry, destaging, a block handed to
# another chunk, provisional entries, checkpoints, the end of the log, copies that differ, and refused shapes.

SP_GUID = bytes(range(16))
CHUNK = 0x2000                  # 2 data columns x 4 KiB interleave
SLOTS, SLOT = 8, 0x1000
SLOT_AT, CHECK_AT, CHECK, DATA_AT, BLOCKS = 0x2000, 0xA000, 0x2000, 0x10000, 16


def _crc(buf: bytearray, at: int = 0x24) -> bytes:
    import zlib

    buf[at:at + 4] = bytes(4)
    struct.pack_into("<I", buf, at, zlib.crc32(buf))
    return bytes(buf)


def _sp_header(guid=SP_GUID, chunk=CHUNK, data_at=DATA_AT, slots=SLOTS, check_at=CHECK_AT):
    h = bytearray(0x60)
    h[:8] = spaces.SPCACHE_MAGIC
    h[8:24] = guid
    struct.pack_into("<II", h, 0x18, 1, 0x60)
    struct.pack_into("<QQIIQIIQII", h, 0x28, 1, SLOT_AT, SLOT, slots, check_at, CHECK, 2, data_at, chunk, BLOCKS)
    return _crc(h)


def _entry(offset, block, state=3, sectors=None):
    """sectors: [(count, valid)] for a state 2 entry."""
    words = b"".join(struct.pack("<H", n | (0x8000 if v else 0)) for n, v in sectors or ())
    return (struct.pack("<QIHH", offset, block, state, len(words)) + words).ljust((0x10 + len(words) + 7) & ~7, b"\0")


def _sp_slot(sequence, entries, kind=0):
    s = bytearray(SLOT)
    s[:8] = b"SPSLOT\0\0"
    s[8:24] = SP_GUID
    struct.pack_into("<IIIIQI", s, 0x18, 1, SLOT, kind, 0, sequence, len(entries))
    body = b"".join(entries)
    s[0x38:0x38 + len(body)] = body
    return _crc(s)


def _sp_checkpoint(sequence, next_slot, entries):
    c = bytearray(CHECK)
    body = b"".join(entries)
    c[:8] = b"SPCHECK\0"
    c[8:24] = SP_GUID
    struct.pack_into("<IIII", c, 0x18, 1, 0x50, 1, 0)
    import zlib

    struct.pack_into("<QIII", c, 0x28, sequence, zlib.crc32(body), 0x200 + len(body), next_slot)
    struct.pack_into("<IIII", c, 0x40, 0x200, 0, len(body), len(entries))
    c[0x200:0x200 + len(body)] = body
    c[:0x50] = _crc(bytearray(c[:0x50]))
    return bytes(c)


def _sp_cache(slots: dict, checkpoint=None, header=None, other: dict | None = None):
    """A SpCache over one or two copies: slots {position: slot bytes}; `other` the second copy's slots."""
    copies = []
    for slot_map in [slots] + ([other] if other is not None else []):
        buf = bytearray(DATA_AT + CHUNK * BLOCKS)
        buf[:0x60] = header or _sp_header()
        for k, raw in slot_map.items():
            buf[SLOT_AT + k * SLOT:SLOT_AT + (k + 1) * SLOT] = raw
        if checkpoint is not None:
            buf[CHECK_AT:CHECK_AT + CHECK] = checkpoint
        for b in range(BLOCKS):
            buf[DATA_AT + b * CHUNK:DATA_AT + (b + 1) * CHUNK] = bytes([b + 1]) * CHUNK
        copies.append((spaces.Member(io.BytesIO(bytes(buf)), b"", {}, {}), 0))
    return spaces.SpCache(spaces._SideSpace({(0, 0): copies}), CHUNK, SP_GUID, 1 << 20)


def _block(cache, offset):
    """The cache block `offset` of the space is read from, or None."""
    member, physical, _ = cache.lookup(offset, 1)
    return None if member is None else (physical - DATA_AT) // CHUNK


def test_spcache_maps_whole_and_partly_valid_chunks():
    cache = _sp_cache({0: _sp_slot(1, [_entry(8, 1)], kind=1),          # the set-up slot: no mappings
                       1: _sp_slot(2, [_entry(0, 2), _entry(CHUNK, 3, 2, [(4, True), (12, False)])])})
    assert cache.chunks == 2 and not cache.unknown
    member, physical, run = cache.lookup(100, 1 << 20)
    assert physical == DATA_AT + 2 * CHUNK + 100 and run == CHUNK - 100
    member.fh.seek(physical)
    assert member.fh.read(1) == b"\x03"
    assert _block(cache, CHUNK + 2047) == 3 and cache.lookup(CHUNK, 1 << 20)[2] == 2048
    assert cache.lookup(CHUNK + 2048, 1 << 20) == (None, 0, CHUNK - 2048)    # not valid: the members hold it
    assert cache.lookup(2 * CHUNK, 4096) == (None, 0, 4096)


def test_spcache_newest_entry_wins_destaged_and_reused_blocks_drop_out():
    cache = _sp_cache({0: _sp_slot(2, [_entry(0, 1), _entry(CHUNK, 2), _entry(2 * CHUNK, 3)]),
                       1: _sp_slot(3, [_entry(0, 4),                        # chunk 0 moved to block 4
                                       _entry(CHUNK, 0xFFFFFFFF, 0),        # chunk 1 destaged
                                       _entry(3 * CHUNK, 3)])})             # block 3 handed to chunk 3
    assert (_block(cache, 0), _block(cache, CHUNK), _block(cache, 2 * CHUNK), _block(cache, 3 * CHUNK)) == \
        (4, None, None, 3)
    assert cache.unknown == 0           # a destaging entry is understood, not counted as a shape not seen


def test_spcache_provisional_entries_count_only_once_committed():
    p = 1 << 63
    cache = _sp_cache({0: _sp_slot(2, [_entry(0 | p, 1), _entry(CHUNK | p, 2)]),
                       1: _sp_slot(3, [_entry(0, 1)])})
    assert _block(cache, 0) == 1 and _block(cache, CHUNK) is None and cache.provisional == 1


def test_spcache_replay_stops_where_the_sequence_stops_rising_or_a_slot_is_torn():
    torn = bytearray(_sp_slot(5, [_entry(3 * CHUNK, 4)]))
    torn[0x40] ^= 1
    cache = _sp_cache({0: _sp_slot(2, [_entry(0, 1)]), 1: _sp_slot(3, [_entry(CHUNK, 2)]),
                       2: _sp_slot(1, [_entry(2 * CHUNK, 3)]),             # an older lap's slot: the end
                       3: _sp_slot(9, [_entry(3 * CHUNK, 4)])})
    assert [_block(cache, k * CHUNK) for k in range(4)] == [1, 2, None, None]
    cache = _sp_cache({0: _sp_slot(2, [_entry(0, 1)]), 1: bytes(torn), 2: _sp_slot(6, [_entry(CHUNK, 2)])})
    assert [_block(cache, k * CHUNK) for k in range(2)] == [1, None]


def test_spcache_a_checkpoint_carries_the_map_and_names_where_the_log_goes_on():
    # the log wrapped: slots 6 and 7 follow the checkpoint, then slot 0; slots 1-5 are older than it
    checkpoint = _sp_checkpoint(20, 6, [_entry(0, 1), _entry(CHUNK, 2)])
    slots = {k: _sp_slot(10 + k, [_entry(5 * CHUNK, 9)]) for k in range(1, 6)}
    slots.update({6: _sp_slot(21, [_entry(2 * CHUNK, 3)]), 7: _sp_slot(22, [_entry(CHUNK, 0xFFFFFFFF, 0)]),
                  0: _sp_slot(23, [_entry(3 * CHUNK, 4)])})
    cache = _sp_cache(slots, checkpoint)
    assert [_block(cache, k * CHUNK) for k in range(6)] == [1, None, 3, 4, None, None]


def test_spcache_copies_that_differ_are_read_newest_slot_first_and_said():
    first = {0: _sp_slot(2, [_entry(0, 1)])}
    cache = _sp_cache(first, other={**first, 1: _sp_slot(3, [_entry(CHUNK, 2)])})
    assert _block(cache, CHUNK) == 2 and cache.differs == 1
    assert _sp_cache(first, other=first).differs == 0


def test_spcache_entries_of_unknown_shape_are_counted_not_read():
    cache = _sp_cache({0: _sp_slot(2, [_entry(0, 1, 5),                           # a state not seen
                                       _entry(CHUNK, 2, 2, [(4, True), (5, False)]),  # runs short of the chunk
                                       _entry(2 * CHUNK + 512, 3),                 # not on a chunk boundary
                                       _entry(3 * CHUNK, BLOCKS)])})               # past the data area
    assert cache.chunks == 0 and cache.unknown == 4


@pytest.mark.parametrize("header, match", [
    (_sp_header(guid=bytes(16)), "another space"),
    (_sp_header(chunk=CHUNK * 2), "shape not seen"),
    (_sp_header(data_at=CHECK_AT), "overlap"),
    (bytes(0x60), "not readable"),
])
def test_spcache_headers_that_do_not_fit_the_space_are_refused(header, match):
    with pytest.raises(spaces.SpacesError, match=match):
        _sp_cache({}, header=header)


def test_an_extent_flagged_as_a_cache_extent_is_parsed():
    # 0x04 is a flags byte, not an integer's length: read as one it swallowed the next four fields
    raw = bytes.fromhex("04 06 00 00 00 00 00 15 00 01 02 00 04 01 01 01 20 01 03 00 01 01 04 ff ff ff ff 01 02 01 02")
    sequence, slab = spaces._extent(raw)
    assert (sequence, slab.length, slab.owner, slab.virtual, slab.column, slab.copy, slab.disk, slab.physical) == \
        (2, 1, 32, 3, 0, 1, 2, 2)


def test_a_cache_object_claiming_more_than_windows_makes_is_not_read():
    # an extent's slab count comes from the metadata: 2**40 slabs must not become a loop or a map of that size
    import types

    vdisk = types.SimpleNamespace(cache_note=None, spcache=None)
    huge = spaces.Slab(virtual=0, column=0, disk=1, physical=0, length=1 << 40, owner=32)
    spaces.VirtualDisk._open_spcache(vdisk, 32, [huge], [(huge, None)])
    assert vdisk.spcache is None and "more than a cache Windows makes" in vdisk.cache_note


def test_a_cache_object_is_only_as_large_as_its_slabs_from_the_start():
    member = (spaces.Member(io.BytesIO(), b"", {}, {}), 0)
    side = spaces._SideSpace({(0, 0): [member], (1, 0): [member], (5, 0): [member] * 9})
    assert side.size == 2 * spaces.UNIT and side.copies == 3


def test_a_slot_area_larger_than_windows_makes_is_refused_before_it_is_read():
    # 256 MiB of slots that fit a cache of two slabs: well-formed, but never read whole into memory
    area = SLOT * 0x10000
    head = _sp_header(slots=0x10000, check_at=SLOT_AT + area, data_at=SLOT_AT + area + 2 * CHECK)
    member = (spaces.Member(io.BytesIO(head), b"", {}, {}), 0)
    with pytest.raises(spaces.SpacesError, match="outside it"):
        spaces.SpCache(spaces._SideSpace({(0, 0): [member], (1, 0): [member]}), CHUNK, SP_GUID, 1 << 20)


def test_a_cache_object_striped_over_two_columns_maps_like_a_mirror_space():
    # Server 2025's cache of a dual-parity space: two columns, 256 KiB units, three copies of each slab
    a, b = (spaces.Member(io.BytesIO(), b"a", {}, {}), 0), (spaces.Member(io.BytesIO(), b"b", {}, {}), 0)
    side = spaces._SideSpace({(0, 0): [a], (0, 1): [b], (1, 0): [a], (1, 1): [b]}, 2, 256 << 10)
    assert side.size == 4 * spaces.UNIT
    member, physical, left = side.where(3 * (256 << 10) + 10)      # unit 3: column 1, its second unit
    assert (member.disk_guid, physical, left) == (b"b", (256 << 10) + 10, (256 << 10) - 10)
    member, physical, _ = side.where(2 * spaces.UNIT + (256 << 10))  # row 1, unit 1: column 1
    assert (member.disk_guid, physical) == (b"b", 0)
    assert spaces._SideSpace({(0, 0): [a]}, 2, 256 << 10).size == 0   # a row without all its columns


def _index(lsn, prev, entries, kind=6):
    """An index record (descriptor kind 0x105): the descriptors of data records, 40 bytes each, as (LSN, column,
    offset, length, run)."""
    header_sectors = 1
    body = bytearray(-(-len(entries) * 40 // SECTOR) * SECTOR)
    for i, (named, column, offset, length, run) in enumerate(entries):
        struct.pack_into("<IIIIQQQ", body, 40 * i, kind, 3 * SECTOR, length, column, offset, run, named)
    rec, desc = _header(lsn, header_sectors + len(body) // SECTOR, header_sectors, 3)
    struct.pack_into("<Q", rec, desc, lsn)
    struct.pack_into("<IIIIQQQ", rec, desc + 0x30, 0x105, header_sectors * SECTOR, len(body), 0, prev, lsn, prev)
    struct.pack_into("<I", rec, desc + 0x60, len(entries))
    rec[header_sectors * SECTOR:] = body
    return _stamp(rec, header_sectors)


def _indexed_log(entries_of=lambda written: written, kind=6):
    """20 data records of 4 sectors (LSN 8, 15, ...), then an index naming them: 20 entries, so some cross the ends
    of the index's sectors, whose last two bytes its tags replace."""
    written = [(8 + 7 * i, i % 3, 4096 * i, 4 * SECTOR, 0) for i in range(20)]
    log = _log([(column, offset, _data(i + 1)) for i, (_, column, offset, _, _) in enumerate(written)])
    at = 8 + 7 * 20
    rec = _index(at, 0, entries_of(written), kind)
    log[at * SECTOR:at * SECTOR + len(rec)] = rec
    return log


def test_an_index_record_is_checked_against_the_writes_it_names():
    # Windows Server 2022 (research log 94): descriptor kind 0x105, every 2,033 data records or so
    cache = WriteCache(io.BytesIO(bytes(_indexed_log())), 0, 4 << 20, 3, COLUMN_SIZE)
    assert (cache.records, cache.indexes, cache.unknown, cache.index_disagrees) == (20, 1, 0, 0)
    assert _read(cache, 2, 4096 * 5, SECTOR) == _data(6, 1)


def test_an_index_naming_a_write_not_read_as_it_says_is_counted():
    def moved(written):
        named, column, offset, length, run = written[7]
        return written[:7] + [(named, column, offset + SECTOR, length, run)] + written[8:]

    cache = WriteCache(io.BytesIO(bytes(_indexed_log(moved))), 0, 4 << 20, 3, COLUMN_SIZE)
    assert (cache.indexes, cache.index_disagrees) == (1, 1)


def test_an_index_of_another_shape_is_counted_not_read():
    cache = WriteCache(io.BytesIO(bytes(_indexed_log(kind=7))), 0, 4 << 20, 3, COLUMN_SIZE)
    assert (cache.records, cache.indexes, cache.unknown) == (20, 0, 1)


@pytest.mark.parametrize("kind", [6, 0x105])
def test_a_descriptor_at_the_end_of_its_header_is_counted_not_a_crash(kind):
    # crafted (the commit security review of 453169c): the descriptor's fields past the header sector must not be
    # read; struct.error would have stopped the whole image
    rec, _ = _header(8, 1, 1, 3)
    desc = SECTOR - 0x4C                                          # +0x48 still fits, +0x50 and +0x64 do not
    struct.pack_into("<I", rec, 0x40, desc)
    struct.pack_into("<Q", rec, desc, 8)
    struct.pack_into("<I", rec, desc + 0x30, kind)
    log = bytearray(4 << 20)
    log[:8 * SECTOR] = _superblock(4096)
    log[8 * SECTOR:9 * SECTOR] = _stamp(rec, 1)
    cache = WriteCache(io.BytesIO(bytes(log)), 0, 4 << 20, 3, COLUMN_SIZE)
    assert (cache.records, cache.indexes, cache.unknown) == (0, 0, 1)


# The parity journal (research log 95): Windows marks a row before writing it on the members. Newer pools keep it in
# an object of its own (SPVDT), Server 2022 as the second log of its SPACELOG cache object. Real images:
# spaces-2022-cut, spaces-2025-regen and spaces-2025-repair (test_spaces.py).

ROW = 512 << 10


def _parity_log_record(lsn, parts):
    """A second-log record (header sector, then data): per part u64 region start, u32 kind, u32 length, the bits."""
    body = bytearray()
    for start, kind, bits in parts:
        body += struct.pack("<QII", start, kind, len(bits)) + bits
        body += bytes(-len(body) % 8)
    sectors = 1 + -(-len(body) // SECTOR)
    rec, _desc = _header(lsn, sectors, 1, 3)
    rec[SECTOR:SECTOR + len(body)] = body
    return _stamp(rec, 1)


def _runs(*runs):
    """Kind-2 bits: u16 counts, the high bit for marked rows."""
    return b"".join(struct.pack("<H", n | (0x8000 if marked else 0)) for n, marked in runs)


def test_the_second_log_marks_rows_of_each_region_from_its_newest_record():
    log = bytearray(1 << 20)
    older = _parity_log_record(8, [(0, 2, _runs((4096, True)))])
    # a plain bitmap of 512 bytes: its last two bytes (rows 4080-4095) fall on the data sector's tag and are put back
    bitmap = bytearray(512)
    bitmap[0] = 0b101                      # rows 0 and 2
    bitmap[495] = 0x02                     # row 3961, in the bytes the tag replaced (as on the Server 2022 image)
    newer = _parity_log_record(16, [(0, 1, bytes(bitmap)), (1 << 31, 2, _runs((5, False), (2, True), (4089, False)))])
    log[8 * SECTOR:8 * SECTOR + len(older)] = older
    log[16 * SECTOR:16 * SECTOR + len(newer)] = newer
    journal = spaces.read_parity_log(io.BytesIO(bytes(log)), 0, len(log), ROW, 4 << 30)
    assert journal.sequence == 16 and not journal.unknown
    assert journal.marked == [(0, ROW), (2 * ROW, ROW), (3961 * ROW, ROW), ((1 << 31) + 5 * ROW, 2 * ROW)]


def test_a_second_log_part_of_another_kind_is_said_not_read():
    log = bytearray(1 << 20)
    rec = _parity_log_record(8, [(0, 3, b""), (1 << 31, 2, _runs((1, True), (4095, False)))])
    log[8 * SECTOR:8 * SECTOR + len(rec)] = rec
    journal = spaces.read_parity_log(io.BytesIO(bytes(log)), 0, len(log), ROW, 4 << 30)
    assert journal.unknown == [(0, 3)] and journal.marked == [(1 << 31, ROW)]


def _spvdt(slots, count=1024, region=1 << 31, unit=ROW):
    """An SPVDT object: its header, then 4 KiB slots (sequence, region start, kind, bits) from 0x2000."""
    obj = bytearray(0x2000 + count * 0x1000)
    obj[:8] = b"SPVDT\0\0\0"
    struct.pack_into("<II", obj, 0x38, 0x1000, count)
    struct.pack_into("<QII", obj, 0x50, region, unit, 2)
    for i, (sequence, start, kind, bits) in enumerate(slots):
        at = 0x2000 + i * 0x1000
        obj[at:at + 8] = b"SPSLOT\0\0"
        struct.pack_into("<I", obj, at + 0x28, sequence)
        struct.pack_into("<QHH", obj, at + 0x38, start, kind, len(bits))
        obj[at + 0x44:at + 0x44 + len(bits)] = bits
    return bytes(obj)


def test_spvdt_counts_the_newest_slot_of_each_region():
    # each slot sets one more row (Windows writes one per row it marks); the slots of the two regions interleave
    first = bytearray(512)
    first[0] = 1
    newest = bytearray(512)
    newest[0] = 0b11
    obj = _spvdt([(1, 0, 1, bytes(first)), (2, 1 << 31, 2, _runs((7, False), (1, True), (4088, False))),
                  (3, 0, 1, bytes(newest))])
    journal = spaces.read_journal(io.BytesIO(obj), 0)
    assert journal.sequence == 3 and journal.unit == ROW
    assert journal.marked == [(0, 2 * ROW), ((1 << 31) + 7 * ROW, ROW)]


@pytest.mark.parametrize("field, value", [(0x3C, 1 << 20), (0x3C, 0), (0x38, 0x800), (0x58, 0), (0x58, 3000)])
def test_spvdt_of_crafted_sizes_is_not_read(field, value):
    # a slot count past what was seen would read gigabytes; another slot size, a unit of 0 or one not dividing the
    # region is not a layout seen
    obj = bytearray(_spvdt([(1, 0, 1, b"\x01")], count=4))
    assert spaces.read_journal(io.BytesIO(bytes(obj)), 0).marked == [(0, ROW)]
    struct.pack_into("<I", obj, field, value)
    assert spaces.read_journal(io.BytesIO(bytes(obj)), 0) is None


def test_spvdt_bits_past_its_slot_or_its_region_are_not_read():
    # a length larger than the slot is cut to the slot; bits past the region's rows are dropped
    obj = bytearray(_spvdt([(1, 0, 1, b"")], region=4 * ROW))
    struct.pack_into("<H", obj, 0x2000 + 0x42, 0xFFFF)
    obj[0x2044] = 0xFF                    # rows 0-7, of which the region holds 4
    journal = spaces.read_journal(io.BytesIO(bytes(obj)), 0)
    assert journal.marked == [(0, 4 * ROW)]


@pytest.mark.parametrize("where", ["spvdt", "second log"])
def test_journal_runs_of_crafted_lengths_stay_ranges_within_the_space(where):
    # runs of 32,767 marked units each, a slot or part full of them: decoded as ranges, clipped to the region or the
    # space, never listed unit by unit (that was half a billion integers for one crafted part)
    runs = _runs(*[(0x7FFF, True)] * 2000)
    if where == "spvdt":
        journal = spaces.read_journal(io.BytesIO(_spvdt([(1, 0, 2, runs)])), 0)
        assert journal.marked == [(0, 1 << 31)]
    else:
        log = bytearray(1 << 20)
        rec = _parity_log_record(8, [(0, 2, runs)])
        log[8 * SECTOR:8 * SECTOR + len(rec)] = rec
        journal = spaces.read_parity_log(io.BytesIO(bytes(log)), 0, len(log), ROW, 4 << 30)
        assert journal.marked == [(0, 4 << 30)]
