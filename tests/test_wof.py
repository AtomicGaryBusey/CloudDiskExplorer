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
