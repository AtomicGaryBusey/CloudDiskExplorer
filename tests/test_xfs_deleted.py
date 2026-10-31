"""XFS deleted files (cdexp/xfsdeleted.py; `cdexp xfs-deleted`). tests/fixtures/make-xfs-deleted.sh builds the image:
Linux (in a container) deleted known files from a short-form, a block and a leaf directory and the root, after a
remount; xfs-deleted.json has each one's inode, size, extents (xfs_bmap) and SHA-256 from before the deletion, and
xfs-deleted-fresh.txt the inode of a file made and deleted within one mount."""

import hashlib
import json
import lzma
import struct
from pathlib import Path

import pytest

from cdexp import cli, xfsdeleted as X
import fixturecopy

FIX = Path(__file__).parent / "fixtures"
MANIFEST = json.loads((FIX / "xfs-deleted.json").read_text(encoding="utf-8"))
BLOCK = 4096


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("xfs-deleted") / "xfs-deleted.img"
    with lzma.open(FIX / "xfs-deleted.img.xz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


def test_the_deleted_files_and_their_data(image, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    out = tmp_path / "out.json"
    cli.main(["xfs-deleted", str(image), "--format", "json", "-o", str(out)])
    rows = {r["inode"]: r for r in map(json.loads, out.read_text().splitlines()) if "inode" in r}
    raw = image.read_bytes()
    for path, before in MANIFEST.items():
        row = rows[before["inode"]]
        # the extents, as volume bytes: xfs_bmap's 512-byte units / 8 are volume blocks
        want = "; ".join(f"{fb}+{count}@{block * BLOCK}" for fb, block, count in before["extents"])
        assert row["extents"] == want, path
        assert row["blocks_state"] == "free" and row["size_up_to"] >= before["size"]
        data = b"".join(raw[block * BLOCK:(block + count) * BLOCK] for _, block, count in before["extents"])
        assert hashlib.sha256(data[:before["size"]]).hexdigest() == before["sha256"], path
        if path.startswith(("/block/", "/leaf/")):
            assert row["names"] == path                       # the name left in the directory block
        else:
            assert row["names"] is None                       # a short-form directory or the root: compacted
        assert row["deleted"] >= row["modified"] and row["created"]
    # made and deleted within one mount: XFS never wrote its inode with its extents in place, so nothing is left
    fresh = int((FIX / "xfs-deleted-fresh.txt").read_text())
    assert fresh not in rows and fresh not in MANIFEST.values()
    big = rows[MANIFEST["/big.txt"]["inode"]]
    assert big["file_type"] == "text" and len(big["blocks_sha256"]) == 64


def test_extent_records_and_free_names():
    hi = (5 << 9) | (98 >> 43)
    lo = ((98 & ((1 << 43) - 1)) << 21) | 1465
    assert X.bmbt_record(struct.pack(">QQ", hi, lo)) == (5, 98, 1465, False)
    geo = type("G", (), {"ftype": True})()
    block = bytearray(b"XDD3" + bytes(60))
    entry = struct.pack(">Q", 262279) + bytes([6]) + b"b7.txt" + b"\x01"
    entry += bytes((-len(entry) - 2) % 8) + struct.pack(">H", 64)
    block += entry
    block[64:68] = b"\xff\xff" + struct.pack(">H", len(entry))          # freed: the first four bytes overwritten
    block += bytes(64)
    found = X.freed_names(bytes(block), geo)
    assert [(e["name"], e["inode"], e["inode_low32"]) for e in found] == [(b"b7.txt", None, 262279)]
    block[64 + len(entry) - 2:64 + len(entry)] = b"\x00\x09"              # a tag that is not its offset: not taken
    assert X.freed_names(bytes(block), geo) == []


def test_a_free_inode_without_extents_is_not_a_file():
    geo = type("G", (), {"agblklog": 16, "agcount": 4, "agblocks": 20480})()
    geo.fsb_valid = lambda fsb, count: X.Geometry.fsb_valid(geo, fsb, count)
    raw = bytearray(512)
    raw[0:2], raw[4], raw[5] = b"IN", 3, 2
    assert X.deleted_inode(bytes(raw), geo) is None                     # no extent records left
    raw[176:192] = struct.pack(">QQ", 0, (11 << 21) | 1)
    assert X.deleted_inode(bytes(raw), geo)["extents"] == [(0, 11, 1, False)]
    raw[2:4] = b"\x81\xa4"                                              # a mode: in use, not deleted
    assert X.deleted_inode(bytes(raw), geo) is None
    raw[2:4] = b"\x00\x00"
    raw[176:192] = struct.pack(">QQ", 0, (999_999 << 21) | 1)           # past the volume: not an extent
    assert X.deleted_inode(bytes(raw), geo) is None


def test_overlapping_free_records_are_merged():
    geo = type("G", (), {"agblklog": 16, "agblocks": 20480})()
    crafted = [(100, 50)] * 10_000 + [(120, 100), (300, 10)]          # the same extent many times, and overlaps
    free = X.FreeMap(crafted)
    assert free.free == [(100, 120), (300, 10)]
    assert X.block_state([(0, 100, 120, False)], geo, free) == "free"
    assert X.block_state([(0, 210, 100, False)], geo, free) == "partly free"
    assert X.block_state([(0, 500, 5, False)], geo, free) == "reused"


def test_other_file_systems_are_refused():
    from types import SimpleNamespace

    from cdexp import ops

    session = SimpleNamespace(volume=SimpleNamespace(fs_type="ext"))
    with pytest.raises(SystemExit, match="XFS volumes only"):
        ops.run_xfs_deleted(session, SimpleNamespace(), lambda m: None)
    args = cli.build_parser().parse_args(["xfs-deleted", "--no-hash", "d"])
    assert args.func is cli.cmd_xfs_deleted and args.no_hash
