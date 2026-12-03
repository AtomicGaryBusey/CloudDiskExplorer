"""Files' allocated bytes count whole blocks on F2FS and ReiserFS (files.allocated_bytes, through each reader's
run_unit). Their runs fell back to the 2 KiB unit of a disc, so a partly filled last block counted short: F2FS's
/docs/big.bin, 174,000 bytes, was 174,080 allocated where its 43 blocks hold 176,128 (the MCP server's note,
2026-11-20; fixed 2026-12-03)."""

import gzip
import io
import contextlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from cdexp import cli, files

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize("fixture, block", [("f2fs-default", 4096), ("reiserfs-3.6", 4096)])
def test_allocated_bytes_are_whole_blocks(tmp_path, monkeypatch, fixture, block):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    image = tmp_path / f"{fixture}.img"
    image.write_bytes(gzip.decompress((FIXTURES / f"{fixture}.img.gz").read_bytes()))
    listing = io.StringIO()
    with contextlib.redirect_stdout(listing), contextlib.redirect_stderr(io.StringIO()):
        cli.main(["find", str(image), "*"])
    paths = [line.split()[2] for line in listing.getvalue().splitlines() if line.startswith("-")]
    session = cli.Session(SimpleNamespace(disk=str(image), volume="auto", rebuild=False))
    try:
        counted = {}
        for path in paths:
            row = session.entry(path)
            if row["kind"] == "file" and row["size"]:
                allocated = files.allocated_bytes(session.volume, row)
                if allocated is not None:
                    counted[path] = (row["size"], allocated)
    finally:
        session.close()
    assert counted and all(allocated % block == 0 for _, allocated in counted.values())
    size, allocated = counted["/docs/big.bin"]
    assert allocated == -(-size // block) * block                     # no hole in it: its blocks, whole
