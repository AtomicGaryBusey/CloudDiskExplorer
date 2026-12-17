"""WOF decompression against files compressed by Windows (tests/fixtures/wof)."""

import hashlib
import io
from pathlib import Path

import pytest

from cdexp import lzx, wof, xpress

FIX = Path(__file__).parent / "fixtures" / "wof"
CASES = {
    "xpress": (64893, "b02e28c23856b01e054bb785262030d8a9743ee62fe9fae2d54c0b8cf9a4af77", ("xpress", 4096)),
    "lzx": (55893, "4c46fda8ee365a99c7832f621113527a9b09b60d06ddaadefd17751bf6d09b76", ("lzx", 32768)),
}


@pytest.mark.parametrize("name", CASES)
def test_wof_file_decompresses_to_windows_hash(name):
    size, digest, algorithm = CASES[name]
    assert wof.algorithm_of((FIX / f"{name}.reparse").read_bytes()) == algorithm
    stream = wof.WofStream(io.BytesIO((FIX / f"{name}.WofCompressedData").read_bytes()), size, *algorithm)
    assert hashlib.sha256(stream.read()).hexdigest() == digest
    stream.seek(size - 100)  # random access lands in the right chunk
    tail = stream.read()
    stream.seek(0)
    assert stream.read()[-100:] == tail


@pytest.mark.parametrize("name", CASES)
def test_truncated_stream_raises_instead_of_returning_data(name):
    size, _, algorithm = CASES[name]
    data = (FIX / f"{name}.WofCompressedData").read_bytes()
    with pytest.raises((wof.WofError, ValueError)):
        wof.WofStream(io.BytesIO(data[: len(data) // 2]), size, *algorithm).read()
    # Truncating only the last chunk keeps the table valid; decompression itself must then fail.
    last_chunk_cut = data[:-max(1, (len(data) % 4096) // 2 or 50)]
    with pytest.raises((wof.WofError, ValueError)):
        wof.WofStream(io.BytesIO(last_chunk_cut), size, *algorithm).read()


def test_xpress_stops_at_requested_size_not_input_end():
    # A chunk whose last symbols sit in the bit buffer when the input runs out (dissect.util drops them).
    data = (FIX / "xpress.WofCompressedData").read_bytes()
    stream = wof.WofStream(io.BytesIO(data), 64893, "xpress", 4096)
    for index in range(stream.chunks):
        expected = min(4096, 64893 - index * 4096)
        assert len(stream._chunk(index)) == expected


def test_lzx_rejects_garbage():
    with pytest.raises(lzx.LzxError):
        lzx.decompress(b"\xff" * 64, 32768)


def test_xpress_rejects_garbage():
    with pytest.raises(ValueError):
        xpress.decompress(b"\x00" * 300, 4096)


def test_corrupt_streams_fail_cleanly(monkeypatch):
    """Mutated WofCompressedData either decodes to the full size or raises WofError, never anything else."""
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).parent / "fuzz"))
    import fuzz_wof

    monkeypatch.setattr(sys, "argv", ["fuzz_wof", "300", "5"])
    assert fuzz_wof.main() == 0


def _lzx_bits(fields):
    """An LZX bitstream: (value, width) pairs, most significant bit first, in 16-bit little-endian words."""
    bits = "".join(format(v, f"0{w}b") for v, w in fields)
    bits += "0" * (-len(bits) % 16)
    return b"".join(int(bits[i:i + 16], 2).to_bytes(2, "little") for i in range(0, len(bits), 16))


def test_an_lzx_match_past_its_blocks_end_is_refused():
    """The engineering review's D-516 (2026-12-15): a match running past its block's end was copied, and every later
    block began that much late. wimlib refuses one; so does lzx.decompress. Here a verbatim block of 2 bytes holds
    'A' and then a match of 3 (recent offset 1)."""
    def lengths(entries, changed):
        # a pre-code of symbols 0 (no change) and 16 (0 -> 1), each 1 bit; then one symbol per entry
        pre = [(1 if s in (0, 16) else 0, 4) for s in range(20)]
        return pre + [(1 if i in changed else 0, 1) for i in range(entries)]

    fields = [(1, 3), (0, 1), (2, 16)]                                   # verbatim, a block of 2 bytes
    fields += lengths(256, {65})                                         # literal 'A': 1 bit
    fields += lengths(lzx.NUM_MAIN_SYMS - 256, {1})                      # slot 0, length header 1: 1 bit
    fields += [(1, 4)] + [(0, 4)] * 19 + [(0, 1)] * lzx.NUM_LEN_SYMS     # no length code
    fields += [(0, 1), (1, 1)]                                           # 'A', then the match of 3
    with pytest.raises(lzx.LzxError, match="past its block's end"):
        lzx.decompress(_lzx_bits(fields), 4)
