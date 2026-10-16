"""XFS with directory blocks larger than the file system block (mkfs.xfs -n size=16384, as on Amazon Linux 2023).

tests/fixtures/make-xfs-dirblocks.sh builds the image; dissect.xfs alone lists /one-block as empty and 800 of the
3000 names in /multi-block (cdexp/xfsfix.py).
"""

import gzip
import json
from pathlib import Path

import pytest

import fixturecopy
from cdexp import cli

FIX = Path(__file__).parent / "fixtures"
MANIFEST = json.loads((FIX / "xfs-dirblocks.json").read_text(encoding="utf-8"))


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@pytest.fixture
def image(env):
    path = env / "xfs-dirblocks.img"
    with gzip.open(FIX / "xfs-dirblocks.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


def test_every_directory_lists_every_name(image, capsys):
    for directory, names in MANIFEST.items():
        cli.main(["ls", str(image), directory])
        listed = capsys.readouterr().out.split()
        assert sorted(listed) == sorted(names), directory


def test_files_in_a_large_directory_block_read_back(image, capsys):
    for directory, names in MANIFEST.items():
        last = names[-1]
        cli.main(["cat", str(image), f"{directory}/{last}"])
        assert capsys.readouterr().out == f"{directory[1:]}/{last}\n"


def test_a_bad_block_tail_is_an_error_not_an_empty_directory():
    """A one-block directory whose tail claims more leaf entries than the block holds is refused."""
    from types import SimpleNamespace

    from dissect.xfs import xfs
    from dissect.xfs.c_xfs import c_xfs
    from cdexp import xfsfix

    xfsfix.patch()
    block = bytearray(16384)
    block[0:4] = c_xfs.XFS_DIR3_BLOCK_MAGIC.to_bytes(4, "big")
    block[-8:-4] = (100000).to_bytes(4, "big")   # count
    stream = SimpleNamespace(seek=lambda n: None, read=lambda n: bytes(block))
    fs = SimpleNamespace(block_size=4096, sb=SimpleNamespace(sb_dirblklog=2), version=5, _has_ftype=True)
    node = SimpleNamespace(xfs=fs, size=16384, open=lambda: stream)
    with pytest.raises(xfs.Error, match="bad tail"):
        list(xfsfix._directory_entries(node, xfs, c_xfs))
