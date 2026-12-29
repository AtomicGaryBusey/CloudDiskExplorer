"""One damaged file beside a whole one and one that really is empty, listed, copied and hashed together: the damaged one alone is
refused, and the empty one is still an empty one (the controls the Codex security review asked for on 2026-12-29)."""

import argparse
import csv
import hashlib

import pytest

from cdexp import cli, disk
from test_damaged_folders import _ext
from test_hfs_lost_attributes import _attributes, _volume

EMPTY = hashlib.sha256(b"").hexdigest()


def _copied(image, folder, out) -> dict:
    """The manifest's rows of a copy of the whole folder; each copy is hashed again."""
    try:
        cli.main(["cp", str(image), folder, "-r", "-o", str(out)])
        status = 0
    except SystemExit as ended:
        status = ended.code
    with open(out / "cdexp-manifest.csv", newline="", encoding="utf-8-sig") as fh:
        rows = {row["path"]: row for row in csv.DictReader(fh)}
    for row in rows.values():
        if row["output"]:
            assert hashlib.sha256((out / row["output"]).read_bytes()).hexdigest() == row["sha256"]
    rows["status"] = status
    return rows


def _sizes(image) -> dict:
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    try:
        return {row["path"]: (row["kind"], row["size"]) for row in session.index.db.execute("SELECT * FROM entries")}
    finally:
        session.close()


def _inode(data, image, path) -> tuple[int, int]:
    """(where the path's inode is in the image, its size)"""
    volume = disk.volumes(cli.open_any(str(image)))[0]
    size = volume.fs.sb.s_inode_size
    raw = volume.fs.get(path).inode.dumps()[:size]
    assert data.count(raw) == 1
    return data.find(raw), size


@pytest.mark.parametrize("name, folder, lost, empty, whole", [
    ("ext4-inline.img.gz", "/", "/bytes-1", "/bytes-0", "/bytes-150"),
    ("xattrs-ext2.img.xz", "/etc", "/etc/acl.txt", "/etc/short.txt", "/etc/block.txt")])
def test_a_lost_ext_inode_beside_an_empty_file_and_a_whole_one(tmp_path, monkeypatch, capsys, name, folder, lost, empty, whole):
    data, image = _ext(tmp_path, monkeypatch, name)
    if "ext2" in name:                          # it has no empty file: this one is made so, as ext2 would
        at, _size = _inode(data, image, empty)
        data[at + 4:at + 8] = data[at + 28:at + 32] = bytes(4)          # i_size, i_blocks
        data[at + 40:at + 100] = bytes(60)                              # i_block
        image.write_bytes(data)
    before, good = _sizes(image), _copied(image, folder, tmp_path / "before")
    assert good["status"] == 0 and before[lost][1] and before[whole][1]
    assert (good[empty]["size"], good[empty]["sha256"]) == ("0", EMPTY)
    at, size = _inode(data, image, lost)
    data[at:at + size] = bytes(size)
    image.write_bytes(data)
    after, bad = _sizes(image), _copied(image, folder, tmp_path / "after")
    assert after.pop(lost) == ("file", 0) and before.pop(lost) and after == before
    row = bad.pop(lost)
    assert row["notes"].startswith("NOT EXPORTED: ") and (row["size"], row["sha256"], row["output"]) == ("", "", "")
    assert bad.pop("status") == 1 and good.pop(lost) and good.pop("status") == 0
    assert {p: (r["size"], r["sha256"]) for p, r in bad.items()} == {p: (r["size"], r["sha256"]) for p, r in good.items()}


def test_lost_hfs_attributes_beside_an_empty_file_and_a_whole_one(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    data, image = bytearray(_volume(tmp_path, "hfs.dmg")), tmp_path / "v.img"
    image.write_bytes(data)
    good = _copied(image, "/", tmp_path / "before")
    at, node, root = _attributes(data)
    data[at + root * node:at + root * node + node] = bytes(node)
    image.write_bytes(data)
    bad = _copied(image, "/", tmp_path / "after")
    assert (bad["/collide.txt"]["size"], bad["/collide.txt"]["sha256"]) == ("0", EMPTY)
    assert (bad["/big.txt"]["size"], bad["/dl.txt"]["size"]) == ("4", "11")
    refused = {p for p, r in bad.items() if p != "status" and r["notes"].startswith("NOT EXPORTED: ")}
    assert refused and bad["status"] == 1 and good["status"] == 0
    for path, row in bad.items():
        if path != "status" and path in good and path not in refused:
            assert (row["size"], row["sha256"]) == (good[path]["size"], good[path]["sha256"]), path
    assert all(good[path]["sha256"] != EMPTY for path in refused)
