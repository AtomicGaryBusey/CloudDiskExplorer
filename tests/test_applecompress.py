"""LZVN and LZFSE through Apple's lzfse library (cdexp/applecompress.py), on files macOS compressed and read
(apfs-compressed.tar.xz, made by make-apfs-compressed.sh)."""

import hashlib
import json
import lzma
import random
import struct
import tarfile
from pathlib import Path

import pytest

lzfse_lib = pytest.importorskip("lzfse")

from cdexp import applecompress, cli  # noqa: E402
from cdexp.disk import volumes  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
EXPECTED = json.loads((FIXTURES / "apfs-compressed.json").read_text())


@pytest.fixture(scope="module")
def volume(tmp_path_factory):
    out = tmp_path_factory.mktemp("apfs-compressed")
    with lzma.open(FIXTURES / "apfs-compressed.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(out, filter="data")
    disk = cli.open_any(str(out / "apfs-compressed.dmg"))
    yield next(v for v in volumes(disk) if f"'{EXPECTED['volume']}'" in v.description)
    disk.close()            # a module's fixture is outside close_opened: it closes what it opened itself


def _read_all(volume) -> dict:
    fs = volume.fs
    return {e.name: hashlib.sha256(fs.open(e).read()).hexdigest() for e in fs.entries() if e.kind == "file"}


def test_each_file_reads_as_macos_read_it_through_apples_decoder(volume, monkeypatch):
    from dissect.util.compression import lzfse as py_lzfse, lzvn as py_lzvn

    def refuse(_):
        raise AssertionError("fell back to dissect.util")

    monkeypatch.setattr(py_lzvn, "decompress", refuse)
    monkeypatch.setattr(py_lzfse, "decompress", refuse)
    assert _read_all(volume) == {name: f["sha256"] for name, f in EXPECTED["files"].items()}
    assert all(f["sha256"] == f["written_sha256"] and f["compressed_flag"] for f in EXPECTED["files"].values())


def test_without_apples_decoder_the_files_read_the_same(volume, monkeypatch):
    monkeypatch.setattr(applecompress, "lzvn", lambda chunk, size: None)
    monkeypatch.setattr(applecompress, "lzfse", lambda chunk, size: None)
    assert _read_all(volume) == {name: f["sha256"] for name, f in EXPECTED["files"].items()}


def _lzvn_stream(data: bytes) -> bytes:
    """A raw LZVN stream (Apple's encoder writes an LZVN block for inputs under 4 KiB: its payload)."""
    block = lzfse_lib.compress(data)
    assert block[:4] == b"bvxn"
    raw, payload = struct.unpack_from("<II", block, 4)
    return block[12:12 + payload]


def test_the_end_of_an_lzvn_stream_is_found_past_copies_of_its_opcode():
    data = bytes(random.Random(1).choice(b"abcdefgh ") for _ in range(3000))
    stream = _lzvn_stream(data)
    junk = b"".join(bytes([n]) * 3 + applecompress.EOS for n in range(20))   # 20 false ends after the real one
    assert applecompress.lzvn(stream + junk, len(data)) == data
    assert applecompress.lzvn(stream, len(data)) == data
    assert applecompress.lzvn(stream + junk, len(data) + 1) is None      # the size must be the chunk's own
    many = b"".join(b"\x01" + applecompress.EOS for _ in range(applecompress.MAX_TRIES + 1))
    assert applecompress.lzvn(stream + many, len(data)) is None           # bounded: dissect.util decodes it then
    assert applecompress.lzvn(b"\x00" * 64, 10) is None                   # no end at all


def test_an_lzfse_chunk_declaring_another_size_is_not_decoded_by_the_library(monkeypatch):
    data = b"lzfse " * 5000
    chunk = lzfse_lib.compress(data)
    assert applecompress.lzfse(chunk, len(data)) == data
    calls = []
    monkeypatch.setattr(lzfse_lib, "decompress", lambda c: calls.append(c) or b"")
    assert applecompress.lzfse(chunk, 65536) is None and calls == []   # refused from its headers, not decompressed
    assert applecompress.lzfse(b"not lzfse", 10) is None


def test_without_the_library_nothing_changes(monkeypatch):
    monkeypatch.setattr(applecompress, "_lzfse", lambda: None)
    assert applecompress.lzvn(b"\x06" + bytes(7), 0) is None and applecompress.lzfse(b"bvx$", 0) is None


def test_an_lzfse_block_that_does_not_advance_is_refused_not_looped_on():
    """A crafted bvx2 header of size 0 with nothing in it kept the block walk at the same place forever (the DMG reader
    walks it too). Found by an automated security review, 2026-10-20."""
    import threading

    from cdexp.udif import UdifError, _lzfse_raw_size

    stuck = b"bvx2" + bytes(4) + bytes(24) + b"bvx$"
    outcome = {}

    def walk():     # in a thread joined with a time limit: a loop fails the test on every OS (no SIGALRM on Windows)
        try:
            _lzfse_raw_size(stuck)
        except UdifError as exc:
            outcome["refused"] = str(exc)
        outcome["lzfse"] = applecompress.lzfse(stuck, 65536)

    thread = threading.Thread(target=walk, daemon=True)
    thread.start()
    thread.join(5)
    assert not thread.is_alive(), "looped"
    assert "does not advance" in outcome.get("refused", "") and outcome["lzfse"] is None


def test_without_the_library_cdexps_python_decoder_reads_streams_dissects_refuses(monkeypatch):
    """Windows on Arm has no lzfse wheel. dissect.util 3.24's Python decoder gives each block a buffer of its own
    and refuses a match that reaches into an earlier block ("Invalid match distance": one chunk in six of
    dmg-apfs-lzfse.dmg, 2026-12-03); cdexp/lzfsepy.py keeps one buffer through the stream, as Apple's decoder does,
    and applecompress.patch gives it to dissect.apfs where the library is missing."""
    from pathlib import Path

    from dissect.util.compression import lzfse as py_lzfse

    from cdexp import lzfsepy

    from cdexp import cli, udif

    # every LZFSE chunk of a DMG hdiutil made, as the library decodes it
    chunks = []
    real = udif._decompress

    def keep(kind, chunk, size):
        if kind == udif.LZFSE:
            chunks.append(chunk)
        return real(kind, chunk, size)

    monkeypatch.setattr(udif, "_decompress", keep)
    disk = cli.open_any(str(Path(__file__).parent / "fixtures" / "dmg-apfs-lzfse.dmg"))
    disk.seek(0)
    while disk.read(4 << 20):
        pass
    disk.close()
    refused = 0
    for chunk in chunks:
        want = lzfse_lib.decompress(chunk)
        assert lzfsepy.decompress(chunk) == want
        with pytest.raises(ValueError, match="more data than the caller allows"):
            lzfsepy.decompress(chunk, limit=len(want) - 1)
        try:
            refused += py_lzfse.decompress(chunk) != want
        except ValueError:
            refused += 1
    assert len(chunks) == 6
    for size in (0, 1, 5000):
        assert lzfsepy.decompress(lzfse_lib.compress(b"lzfse " * size)) == b"lzfse " * size
    if not refused:
        pytest.skip("this dissect.util reads matches across blocks: cdexp's loop may be dropped")
    monkeypatch.setattr(applecompress, "_lzfse", lambda: None)
    monkeypatch.setattr(applecompress, "_patched", False)
    monkeypatch.setattr(py_lzfse, "decompress", py_lzfse.decompress)       # restored after the test
    applecompress.patch()
    assert py_lzfse.decompress is lzfsepy.decompress


def test_the_python_decoder_holds_a_crafted_block_to_its_size_while_decoding():
    """A commit security review, 2026-12-03: the limit was checked only between blocks, so one block of crafted
    matches could grow without bound. A block is held to the size its header declares and to the caller's limit
    before each match is copied; counts LZFSE does not allow are refused; an LZVN block larger than LZFSE writes too."""
    import struct

    from cdexp import lzfsepy

    data = b"abcdefgh" * 40000                                   # one block, nearly all matches
    stream = bytearray(lzfse_lib.compress(data))
    assert stream[:4] == b"bvx2" and lzfsepy.decompress(bytes(stream)) == data
    lowered = bytes(stream[:4]) + struct.pack("<I", 1000) + bytes(stream[8:])     # the header now declares 1000 bytes
    with pytest.raises(ValueError, match="more than it declares"):
        lzfsepy.decompress(lowered)
    with pytest.raises(ValueError, match="more data than the caller allows"):
        lzfsepy.decompress(bytes(stream), limit=len(data) - 1)                    # refused at the header, not after
    with pytest.raises(ValueError, match="more data than the caller allows"):
        lzfsepy.decompress(b"bvx-" + struct.pack("<I", 1 << 31) + b"x")           # a raw block of 2 GiB
    with pytest.raises(ValueError, match="larger than LZFSE writes"):
        lzfsepy.decompress(b"bvxn" + struct.pack("<II", 1 << 20, 16) + bytes(16))
    assert lzfsepy.DEFAULT_LIMIT == 64 << 20


def test_an_inline_file_over_one_block_reads_from_where_it_is_asked():
    """The engineering review's D-514 (2026-12-15): for an inline compressed file (decmpfs data in the attribute, no
    resource fork) every block's turn appended the whole decompressed data from its start, so a read of the second
    64 KiB gave the first bytes again and a two-block read gave double the length. It is decompressed once and read
    from the offset asked."""
    import types

    from dissect.apfs import stream
    from dissect.apfs.c_apfs import c_apfs

    applecompress.patch()
    payload = bytes(random.Random(14).getrandbits(8) for _ in range(70400))       # not periodic
    fake = types.SimpleNamespace(_header=types.SimpleNamespace(algorithm=c_apfs.DECMPFS_LZVN_ATTR,
                                                               uncompressed_size=len(payload)),
                                 _fork=None, _data=b"\x06" + payload, align=65536)
    read = stream.DecmpfsStream._read
    assert read(fake, 65536, 65536) == payload[65536:]
    assert read(fake, 0, 131072) == payload
    assert read(fake, 0, 65536) == payload[:65536]
