import random
from types import SimpleNamespace

from cdexp import fvefix

ENC, PLAIN = 3, 0  # BitlockerStream.RUN_ENCRYPTED / RUN_PLAIN


def _naive_bits(bitmap, size, start, count):
    return [(bitmap[i >> 3] >> (i & 7)) & 1 for i in range(start, min(start + count, size))]


def test_bitmap_runs_matches_bit_by_bit_reading():
    rng = random.Random(3)
    for _ in range(300):
        size = rng.randrange(1, 200)
        bitmap = bytes(rng.randrange(256) for _ in range((size + 7) // 8))
        start = rng.randrange(0, size)
        count = rng.randrange(1, 64)
        expanded = [bit for bit, n in fvefix.bitmap_runs(bitmap, size, start, count) for _ in range(n)]
        assert expanded == _naive_bits(bitmap, size, start, count)


def _fake_stream(bits, spc=8, region_sector=16):
    bitmap = bytes(sum(b << i for i, b in enumerate(bits[j : j + 8])) for j in range(0, len(bits), 8))
    record = SimpleNamespace(bitmap=bitmap, bitmap_size=len(bits))
    bm = SimpleNamespace(region_offset=region_sector * 512, active_record=record)
    return SimpleNamespace(is_eow=True, sector_size=512, _eow_sectors_per_chunk=spc,
                           _eow_bitmaps=[bm], _eow_bitmap_lookup=[region_sector])


def _states(stream, sector, count):
    import dissect.fve.bde.bde  # noqa: F401  (RUN_* constants come from here)

    out = []
    for kind, start, n in fvefix._iter_run_state(stream, sector, count):
        assert start == sector + len(out)
        out.extend([kind] * n)
    return out


def test_reads_starting_mid_chunk_keep_chunk_boundaries():
    bits = [1, 0, 1, 1, 0, 0, 1, 0, 0, 1]
    stream = _fake_stream(bits)
    truth = [ENC if b else PLAIN for b in bits for _ in range(8)]
    for sector in range(16, 16 + 80):
        for count in (1, 3, 8, 13, 40, 96):
            count = min(count, 16 + 80 - sector)
            assert _states(stream, sector, count) == truth[sector - 16 : sector - 16 + count], (sector, count)


def test_damaged_eow_values_are_refused_as_such():
    """The engineering review's D-503 (2026-12-15): a sector before the first bitmap's region took index -1 (the last
    bitmap) and a negative chunk; 0 sectors per chunk divided by zero; a bitmap shorter than its size raised
    IndexError. Each is a ValueError naming a damaged volume."""
    import pytest

    with pytest.raises(ValueError, match="before the first bitmap"):
        _states(_fake_stream([1, 0]), 15, 1)
    with pytest.raises(ValueError, match="sectors per chunk"):
        _states(_fake_stream([1, 0], spc=0), 16, 1)
    stream = _fake_stream([1, 0])
    stream._eow_bitmaps[0].active_record.bitmap_size = 64           # one byte of bitmap, said to hold 64 bits
    with pytest.raises(ValueError, match="said to hold 64"):
        _states(stream, 16, 1)
