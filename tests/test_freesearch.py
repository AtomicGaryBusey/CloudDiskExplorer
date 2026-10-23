"""A keyword search of an ext volume's free blocks only (cdexp/freesearch.py; `cdexp free-search`; the cdexp MCP
server's round 24: a Linux agent read a 32.8 GB volume whole at 0.93 MB/s for a deleted file's string). On
tests/fixtures/linux-ext4.img.gz, with strings written into blocks its bitmap marks free, and into a live file.
The real check was the OSDFCon 2019 webserver (30.5 GB, 28.9 GB free): its free space is 925,961 E01 chunks, 902,441
of them stored in 128 bytes or less, 293 MiB in all."""

import gzip
import io
import types
from pathlib import Path

import pytest

from cdexp import extdeleted, freesearch, ops

FIXTURES = Path(__file__).parent / "fixtures"
SECRET = "Project Aurora budget"


def _fs(data):
    from dissect.extfs import ExtFS

    return ExtFS(io.BytesIO(bytes(data)))


@pytest.fixture
def planted():
    data = bytearray(gzip.decompress((FIXTURES / "linux-ext4.img.gz").read_bytes()))
    fs = _fs(data)
    layout = extdeleted.Layout(fs, [])
    bs = fs.block_size
    runs = freesearch.ext_free_runs(layout, [])
    start, count = next((s, c) for s, c in runs if c >= 4)
    data[start * bs + 100:start * bs + 100 + len(SECRET)] = SECRET.encode()                  # UTF-8
    wide = SECRET.upper().encode("utf-16-le")
    data[(start + 1) * bs + 7:(start + 1) * bs + 7 + len(wide)] = wide                        # UTF-16LE, upper case
    across = (start + 3) * bs - 5                                                              # over a block edge
    data[across:across + len(SECRET)] = SECRET.encode()
    live = fs.get("/home/alice/notes.txt").dataruns()[0][0]                                   # a live file's block
    data[live * bs:live * bs + len(SECRET)] = SECRET.encode()
    return data, bs, start, across, live


def _session(data):
    fs = _fs(data)
    return types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ext", fs=fs, offset=1048576,
                                                              is_contiguous=True), disk=None, index=None)


def test_free_blocks_only_in_both_encodings(planted):
    data, bs, start, across, live = planted
    opts = types.SimpleNamespace(text=[SECRET], hex=[], ignore_case=True, max_bytes=None)
    result = ops.run_free_search(_session(data), opts, lambda m: None)
    hits = sorted((h["offset"], h["encoding"]) for h in result.rows)
    assert hits == [(start * bs + 100, "utf-8"), ((start + 1) * bs + 7, "utf-16le"), (across, "utf-8")]
    assert not any(live * bs <= offset < (live + 1) * bs for offset, _ in hits)      # the live file's block: not read
    first = next(h for h in ops.run_free_search(_session(data), opts, lambda m: None).rows)
    assert first["block"] == start and first["disk_offset"] == 1048576 + start * bs + 100
    assert "[Project Aurora budget]" in first["context"]


def test_case_and_hex(planted):
    data, bs, start, *_ = planted
    exact = types.SimpleNamespace(text=[SECRET], hex=[], ignore_case=False, max_bytes=None)
    assert len(list(ops.run_free_search(_session(data), exact, lambda m: None).rows)) == 2   # not the upper-case one
    raw = types.SimpleNamespace(text=[], hex=[SECRET.encode().hex()], ignore_case=False, max_bytes=None)
    assert [h["encoding"] for h in ops.run_free_search(_session(data), raw, lambda m: None).rows] == ["bytes", "bytes"]


def test_limits(planted):
    data, bs, *_ = planted
    opts = types.SimpleNamespace(text=[SECRET], hex=[], ignore_case=True, max_bytes=1)
    result = ops.run_free_search(_session(data), opts, lambda m: None)
    assert list(result.rows) == [] and any("--max-bytes" in n for n in result.notes)
    notes = []
    runs = freesearch.ext_free_runs(extdeleted.Layout(_fs(data), []), [])
    rows = list(freesearch.search(_fs(data).fh, runs, bs, *freesearch.compile_patterns([SECRET], [], True),
                                  max_hits=1, notes=notes))
    assert len(rows) == 1 and any("more than 1 hits" in n for n in notes)
    with pytest.raises(SystemExit, match="no pattern"):
        ops.run_free_search(_session(data), types.SimpleNamespace(text=[], hex=[], ignore_case=False, max_bytes=None),
                            lambda m: None)


def test_windows_split_a_long_run_and_still_find_a_match_across(planted, monkeypatch):
    data, bs, start, across, _ = planted
    monkeypatch.setattr(freesearch, "WINDOW", bs)            # a window per block: the match across must still be found
    opts = types.SimpleNamespace(text=[SECRET], hex=[], ignore_case=False, max_bytes=None)
    assert across in {h["offset"] for h in ops.run_free_search(_session(data), opts, lambda m: None).rows}


def test_other_file_systems_are_refused():
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs"))
    with pytest.raises(SystemExit, match="ext2, ext3 and ext4"):
        ops.run_free_search(session, types.SimpleNamespace(text=["x"], hex=[], ignore_case=False, max_bytes=None),
                            lambda m: None)


def test_the_api_and_cli_take_it():
    from cdexp import cli
    from cdexp.gui import analysis, server

    opts = analysis.Analyses._options("free-search", {"text": ["a b"], "hex": ["4d5a"], "ignore_case": True,
                                                      "max_bytes": 1024})
    assert (opts.text, opts.hex, opts.ignore_case, opts.max_bytes) == (["a b"], ["4d5a"], True, 1024)
    assert "free-search" in server.FEATURES
    args = cli.build_parser().parse_args(["free-search", "d", "--text", "x", "--text", "y", "-i"])
    assert args.func is cli.cmd_free_search and args.text == ["x", "y"] and args.ignore_case
