"""LZMS (cdexp/lzms.py) by itself. Whole files that DISM packed with it are in test_wim.py, by their SHA-1."""

from __future__ import annotations

import random
import struct

import pytest

from cdexp import lzms


def _do(data: bytes) -> bytes:
    """What a compressor does to machine code before LZMS: targets of calls and loads from relative to absolute."""
    out, targets, code_at, at = bytearray(data), {}, -1024, 1
    kinds = [(b"\x48\x8b\x05", 3), (b"\x48\x8b\x0d", 3), (b"\xf0\x83\x05", 3), (b"\xff\x15", 2), (b"\xe8", 1)]
    kinds += [(bytes([rex, 0x8D, low | 5]), 3) for rex in (0x48, 0x4C) for low in range(0, 256, 8)]
    while at < len(data) - 16:
        if data[at] == 0xE9:
            at += 5
            continue
        skip = next((size for code, size in kinds if data.startswith(code, at)), 0)
        if not skip:
            at += 1
            continue
        value, = struct.unpack_from("<I", data, at + skip)
        if at - code_at <= (511 if skip == 1 else 1023):
            struct.pack_into("<I", out, at + skip, value + at & 0xFFFFFFFF)
        target, end = at + value & 0xFFFF, at + skip + 3
        if end - targets.get(target, -65536) <= 65535:
            code_at = end
        targets[target] = end
        at += skip + 4
    return bytes(out)


def _undone(data: bytes, step: int) -> bytes:
    """The filter on `data`, given `step` bytes at a time as the decoder gives them."""
    decoder, given = lzms.Decoder(bytes(4), len(data)), []
    for at in range(0, len(data), step):
        decoder.raw += data[at:at + step]
        decoder._filter()
        given.append(bytes(decoder.out))
    whole = bytes(decoder.out)
    assert all(whole.startswith(part) for part in given)        # what was given is not changed afterwards
    return whole


@pytest.mark.parametrize("step", (1, 7, 1000, 1 << 20))
def test_the_filter_for_machine_code_is_undone(step):
    """Each of the instructions that it knows, near each other and to few targets, as in real code; in pieces of any size."""
    chance = random.Random(12)
    codes = [b"\xe8", b"\xe9", b"\xff\x15", b"\x48\x8b\x05", b"\x48\x8b\x0d", b"\x48\x8d\x3d", b"\x4c\x8d\x05", b"\xf0\x83\x05",
             b"\x48\x8b\x15", b"\x4c\x8b\x05", b"\xff\x25", b"\x48"]
    data = bytearray()
    while len(data) < (6000 if step < 1000 else 200_000):
        code = chance.choice(codes)
        data += code + struct.pack("<i", chance.choice((100, 5000, 9000)) - len(data)) + chance.randbytes(chance.choice((0, 1, 3, 600)))
    packed = _do(bytes(data))
    assert sum(a != b for a, b in zip(packed, data)) > 50
    assert _undone(packed, step) == data


def test_short_data_is_not_filtered():
    data = b"\x00" + b"\xe8\x01\x00\x00\x00" * 3 + b"\x00"
    assert len(data) == 17 and _undone(data, 100) == data


def test_the_slots():
    assert (len(lzms.OFFSETS), lzms.OFFSETS[:12], lzms.OFFSETS[-1], lzms.OFFSET_BITS[-1]) == (
        799, [1, 2, 3, 4, 5, 6, 7, 8, 9, 13, 17, 21], lzms.OFFSETS[-2] + (1 << 20), 30)
    assert (len(lzms.LENGTHS), lzms.LENGTHS[26:30], lzms.LENGTHS[-1], lzms.LENGTH_BITS[-1]) == (54, [27, 29, 31, 33], 0x108AB, 30)


def test_codes_are_whole_and_none_is_too_long():
    """Counts that grow as Fibonacci's numbers give the longest codes there are."""
    code = lzms._Code(30, 5)
    a, b = 1, 1
    for n in range(30):
        code.counts[n], a, b = a, b, a + b
    code._make()
    short = {entry >> 4: entry & 15 for entry in code.fast if entry}
    longer = {symbol: length for length, _, some in code.long for symbol in some}
    lengths = {**short, **longer}
    assert len(lengths) == 30 and max(lengths.values()) == 15 and sum(2.0 ** -n for n in lengths.values()) == 1


@pytest.mark.parametrize("data", (b"", b"ab", b"abc", bytes(5)))
def test_data_of_a_size_that_cannot_be(data):
    with pytest.raises(ValueError):
        lzms.decompress(data, 10)


def test_a_chunk_larger_than_is_kept_is_refused():
    with pytest.raises(ValueError):
        lzms.Decoder(bytes(8), lzms.MAX_CHUNK + 1)


def test_noise_ends_in_an_error_or_in_so_many_bytes():
    chance = random.Random(9)
    for size in range(4, 400, 2):
        data = chance.randbytes(size)
        try:
            assert len(lzms.decompress(data, 5000)) == 5000
        except ValueError as exc:
            assert "outside of the data" in str(exc) or "a code that is none" in str(exc)


def test_what_comes_before_the_damage_is_given():
    chance, seen = random.Random(10), 0
    for _ in range(200):
        decoder = lzms.Decoder(chance.randbytes(300), 5000)
        try:
            decoder.upto(5000)
        except ValueError as exc:
            held = bytes(decoder.out)
            with pytest.raises(ValueError, match="outside|none"):
                decoder.upto(5000)          # said again, not begun again
            assert bytes(decoder.upto(len(held))) == held and f"after {len(decoder.raw)} of 5000" in str(exc)
            seen += bool(held)
    assert seen > 5


def test_one_long_match_is_not_one_step(monkeypatch):
    """A match can be as long as the chunk: a read of little would have to wait for all of it, and be charged for little."""
    import tarfile
    from pathlib import Path

    with tarfile.open(Path(__file__).parent / "fixtures" / "wim-dism.tar.xz") as t:
        solid = t.extractfile("solid.esd").read()
    size, chunk, kind, packed = struct.unpack_from("<QIII", solid, 208)
    assert (size, kind) == (553930, 3)
    data = solid[208 + 20:208 + 20 + packed]
    whole = lzms.decompress(data, size)
    monkeypatch.setattr(lzms, "STEP", 1000)
    decoder, most = lzms.Decoder(data, size), 0
    while len(decoder.out) < size:
        made = decoder.made
        decoder.upto(len(decoder.out) + 1)
        most = max(most, decoder.made - made)
    assert decoder.out == whole and most <= 2000 and decoder.made == size
