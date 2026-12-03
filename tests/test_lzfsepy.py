"""cdexp/lzfsepy.py, the LZFSE decoder in Python used where Apple's library (the `lzfse` package) is not installed,
tested without that package: its results were written down on macOS with the library
(tests/fixtures/lzfse-vectors.json), so these tests run on Windows on Arm, the platform that depends on the decoder
(there test_applecompress.py, which needs the package to make its streams, skips as a module)."""

import base64
import hashlib
import json
import struct
from pathlib import Path

import pytest

from cdexp import cli, lzfsepy, udif

FIXTURES = Path(__file__).parent / "fixtures"
VECTORS = json.loads((FIXTURES / "lzfse-vectors.json").read_text(encoding="utf-8"))


def _stream(name: str) -> tuple[bytes, dict]:
    vector = VECTORS["streams"][name]
    return base64.b64decode(vector["base64"]), vector


@pytest.mark.parametrize("name", sorted(VECTORS["streams"]))
def test_each_stream_decodes_as_apples_library_decoded_it(name):
    """Raw, compressed (bvx2) and LZVN (bvxn) blocks, and an empty stream."""
    stream, vector = _stream(name)
    assert stream[:4].decode("latin-1") == vector["magic"]
    out = lzfsepy.decompress(stream, limit=vector["size"])
    assert (len(out), hashlib.sha256(out).hexdigest()) == (vector["size"], vector["sha256"])


def test_every_lzfse_chunk_of_a_dmg_hdiutil_made_decodes_as_the_library_decoded_it(monkeypatch):
    """One chunk in six has a match that reaches into an earlier block of its stream, which dissect.util 3.24's own
    decoder refuses ("Invalid match distance"); all six must come out as the library gave them."""
    chunks = []
    real = udif._decompress

    def keep(kind, chunk, size):
        if kind == udif.LZFSE:
            chunks.append(chunk)
        return real(kind, chunk, size)

    monkeypatch.setattr(udif, "_decompress", keep)
    disk = cli.open_any(str(FIXTURES / "dmg-apfs-lzfse.dmg"))
    disk.seek(0)
    while disk.read(4 << 20):
        pass
    disk.close()
    assert [hashlib.sha256(c).hexdigest() for c in chunks] == [v["compressed_sha256"] for v in VECTORS["dmg_chunks"]]
    for chunk, vector in zip(chunks, VECTORS["dmg_chunks"]):
        out = lzfsepy.decompress(chunk, limit=vector["size"])
        assert (len(out), hashlib.sha256(out).hexdigest()) == (vector["size"], vector["sha256"])
        with pytest.raises(ValueError, match="more data than the caller allows|more than it declares"):
            lzfsepy.decompress(chunk, limit=vector["size"] - 1)


def test_a_crafted_block_is_held_to_its_size_while_it_decodes():
    """A commit security review, 2026-12-03: the limit was checked only between blocks, so one block of crafted
    matches could grow without bound. A block is held to the size its header declares and to the caller's limit
    before each match is copied; an oversized raw block is refused before it is read; an LZVN block larger than
    LZFSE writes is refused; a count LZFSE does not allow is refused."""
    stream, vector = _stream("repeats")                 # one bvx2 block, nearly all matches: 350 bytes for 320,000
    lowered = stream[:4] + struct.pack("<I", 1000) + stream[8:]         # its header now declares 1,000 bytes
    with pytest.raises(ValueError, match="more than it declares"):
        lzfsepy.decompress(lowered)
    with pytest.raises(ValueError, match="more data than the caller allows"):
        lzfsepy.decompress(stream, limit=vector["size"] - 1)            # refused at the header, not after
    with pytest.raises(ValueError, match="more data than the caller allows"):
        lzfsepy.decompress(b"bvx-" + struct.pack("<I", 1 << 31) + b"x")           # a raw block of 2 GiB
    with pytest.raises(ValueError, match="larger than LZFSE writes"):
        lzfsepy.decompress(b"bvxn" + struct.pack("<II", 1 << 20, 16) + bytes(16))
    with pytest.raises(ValueError, match="Invalid LZFSE block magic"):
        lzfsepy.decompress(b"nope" + bytes(16))
    assert lzfsepy.DEFAULT_LIMIT == 64 << 20
    with pytest.raises(ValueError, match="more data than the caller allows"):   # no size named: the default holds
        lzfsepy.decompress(b"bvx-" + struct.pack("<I", (64 << 20) + 1))
