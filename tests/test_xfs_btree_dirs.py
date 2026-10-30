"""XFS directories in B+tree format: their extent lists are B+trees rooted in the inode (very large or fragmented
directories). The prefetch planner fetches those trees level by level, so indexing them needs no round trip per
tree block.

tests/fixtures/make-xfs-btree-dirs.sh builds the image: /wide has a one-level tree (272 extents), /deep a
two-level one (3,514 extents, 80,000 names), /small is in extent format. xfs-btree-dirs.json has what xfs_db and
Linux reported: each directory's format, tree level, entry count and a SHA-256 of its sorted names.
"""

import hashlib
import json
import lzma
from pathlib import Path

import pytest

from cdexp import index
from cdexp.sparse import mark_sparse
from cdexp.blob import RemoteDisk
from cdexp.disk import volumes

FIX = Path(__file__).parent / "fixtures"
MANIFEST = json.loads((FIX / "xfs-btree-dirs.json").read_text(encoding="utf-8"))
QUIET = lambda *_: None  # noqa: E731


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("xfs-btree") / "xfs-btree-dirs.img"
    zero = bytes(1 << 20)
    with lzma.open(FIX / "xfs-btree-dirs.img.xz") as src, open(path, "wb") as dst:
        mark_sparse(dst)   # NTFS fills a skipped gap with allocated zeros unless marked
        while block := src.read(1 << 20):   # 2 GiB, nearly all zeros: written sparse
            if block == zero[:len(block)]:
                dst.seek(len(block), 1)
            else:
                dst.write(block)
        dst.truncate()
    return path


def _open(range_server, image, tmp_path):
    disk = RemoteDisk(range_server(image), cache_dir=tmp_path / "cache")
    return disk, next(v for v in volumes(disk) if v.fs_type == "xfs")


def _index(volume, disk, tmp_path):
    built = index.Index(tmp_path / "x.sqlite")
    index._walk(volume.fs.root, built, QUIET, kind_of=index._generic_kind)
    built._finish({})
    return index.open_index(tmp_path / "x.sqlite")


def test_the_fixture_has_btree_directories():
    assert MANIFEST["/wide"]["format"] == MANIFEST["/deep"]["format"] == "3 (btree)"
    assert (MANIFEST["/wide"]["bmbt_level"], MANIFEST["/deep"]["bmbt_level"]) == ("1", "2")
    assert MANIFEST["/small"]["format"] == "2 (extents)"


def test_planner_then_walk_lists_every_name(range_server, image, tmp_path):
    """After the planner the walk needs no request, and every name Linux listed is there."""
    disk, volume = _open(range_server, image, tmp_path)
    index._xfs_prefetch(volume, disk, volume.fs, QUIET)
    planned = disk.stats.requests
    built = _index(volume, disk, tmp_path)
    assert disk.stats.requests == planned
    for directory, expected in MANIFEST.items():
        names = sorted(row["name"] for row in built.walk(directory) if row["parent_path"] == directory)
        assert len(names) == expected["count"], directory
        assert hashlib.sha256("\n".join(names).encode()).hexdigest() == expected["names_sha256"], directory


def test_extent_trees_are_fetched_level_by_level(range_server, image, tmp_path):
    """The trees of all B+tree-format directories come in one batch per level (two here: /deep's tree has two
    levels below its root); their extent lists are then read from cache. Without that step each directory's tree
    is read block by block, one round trip each."""
    disk, volume = _open(range_server, image, tmp_path)
    fs = volume.fs
    directories = [fs.get("/wide"), fs.get("/deep")]
    batches = []
    prefetch = disk.prefetch_ranges
    disk.prefetch_ranges = lambda ranges, progress=None: batches.append(len(ranges)) or prefetch(ranges, progress)
    index._xfs_prefetch_bmbt(volume, disk, fs, directories, QUIET)
    assert len(batches) == 2 and sum(batches) > 10
    before = disk.stats.requests
    extents = [len(node.dataruns) for node in directories]
    assert disk.stats.requests == before
    assert extents[0] >= int(MANIFEST["/wide"]["extents"]) and extents[1] >= int(MANIFEST["/deep"]["extents"])

    cold, cold_volume = _open(range_server, image, tmp_path / "cold")
    before = cold.stats.requests
    for path in ("/wide", "/deep"):
        cold_volume.fs.get(path).dataruns
    assert cold.stats.requests - before >= 4   # sequential reads of the same tree blocks
