"""Files of a container's upper layer that are metadata only (cdexp/overlayfs.py). Each kernel-overlay-*.img.xz has the layers of an
overlay that a real Linux 6.8 mounted with metacopy and redirect_dir on, and /hand: files with the same mark set by hand, among
them those that have a block or contents of their own (tests/linuxvm/recipes.py, `overlay`)."""

import csv
import hashlib
import json
import lzma
import struct
import types
from pathlib import Path

import pytest

from cdexp import cli, files, overlayfs, xattrs
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
KINDS = ["ext4", "ext3", "xfs", "xfs-v4", "btrfs", "btrfs-holes", "f2fs"]
# what Linux copied up without its contents, and what is marked by hand and has nothing
REFUSED = {f"/upper/{n}" for n in ("mode.txt", "owner.txt", "renamed.txt", "small.txt", "hole.bin")} | {"/hand/user", "/hand/nested"}
# marked, with a block or contents of their own, or nothing to read
MARKED_AND_READ = {"/hand/reserved", "/hand/whole", "/hand/tail", "/hand/inline", "/hand/empty"}


@pytest.fixture
def overlay(tmp_path, monkeypatch):
    """(the image's path, what Linux saw: path -> its SHA-256)"""
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")

    def made(kind):
        image = tmp_path / f"{kind}.img"
        image.write_bytes(lzma.decompress((FIXTURES / f"kernel-overlay-{kind}.img.xz").read_bytes()))
        return image
    return made


def _entries(image):
    session = cli.Session(types.SimpleNamespace(disk=str(image), volume="0", rebuild=False))
    return session, {r["path"]: r for r in session.index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0")}


@pytest.mark.parametrize("kind", KINDS)
def test_a_file_that_is_metadata_only_is_not_read_as_zeros(overlay, kind):
    session, rows = _entries(overlay(kind))
    refused = {}
    for path, row in rows.items():
        try:
            data = b"".join(files.stream(session.volume, session.disk, row))
        except files.ContentsUnavailable as exc:
            refused[path] = str(exc)
            continue
        assert len(data) == row["size"], path
        # zeros only where Linux too reads zeros in this very file, with no mark on it or with blocks reserved for it
        assert any(data) or not data or path in ("/lower/hole.bin", "/hand/plain", "/hand/lookalike", "/hand/reserved"), path
    assert set(refused) == REFUSED
    assert "overlayfs marks it as metadata only (trusted.overlay.metacopy)" in refused["/upper/mode.txt"]
    assert "(user.overlay.metacopy)" in refused["/hand/user"] and "(trusted.overlay.overlay.metacopy)" in refused["/hand/nested"]
    assert all("in a lower layer" in said for said in refused.values())
    session.close()


@pytest.mark.parametrize("kind", KINDS)
def test_no_command_gives_zeros_for_one(overlay, kind, tmp_path, capfdbinary):
    image, zeros = overlay(kind), hashlib.sha256(bytes(60_000)).hexdigest()
    for path in sorted(REFUSED):
        with pytest.raises(SystemExit) as ended:
            cli.main(["cat", str(image), path])
        said = capfdbinary.readouterr()
        assert ended.value.code == 2 and said.out == b"" and b"metadata only" in said.err

    with pytest.raises(SystemExit) as ended:
        cli.main(["cp", str(image), "-r", "/upper", "/hand", "-o", str(tmp_path / "out")])
    assert ended.value.code == 1
    manifest = (tmp_path / "out" / "cdexp-manifest.csv").read_text(encoding="utf-8-sig")
    rows = {r["path"]: r for r in csv.DictReader(manifest.splitlines())}
    assert {p for p, r in rows.items() if r["notes"].startswith("NOT EXPORTED: its contents are not in it")} == REFUSED
    for path in REFUSED:
        assert not (rows[path]["sha256"] or rows[path]["md5"] or rows[path]["output"]) and not (tmp_path / "out" / path[1:]).exists()
    assert MARKED_AND_READ <= {p for p, r in rows.items() if r["sha256"]}

    known = tmp_path / "known.txt"
    known.write_text(zeros + "\n")
    capfdbinary.readouterr()
    try:
        cli.main(["hashset", str(image), "--known-bad", str(known), "--show", "all", "--format", "json"])
    except SystemExit:
        pass
    hashed = {r["path"]: r for r in map(json.loads, capfdbinary.readouterr().out.splitlines())}
    assert hashed["/hand/whole"]["sha256"] and not any(hashed.get(p, {}).get("sha256") for p in REFUSED)

    try:
        cli.main(["grep", str(image), "--hex", "00" * 32, "--format", "json"])
    except SystemExit:
        pass
    hits = {json.loads(line)["path"] for line in capfdbinary.readouterr().out.splitlines()}
    assert "/hand/plain" in hits and not hits & REFUSED

    cli.main(["stat", str(image), "/upper/mode.txt"])
    assert b"not known: its contents cannot be read" in capfdbinary.readouterr().out


@pytest.mark.parametrize("kind", ["ext4", "xfs", "btrfs", "f2fs"])
def test_the_api_sends_no_zeros_for_one(overlay, server, kind):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "x", "url": str(overlay(kind))}, expect=201)
    label = server.json("GET", "/api/disks/x")["volumes"][0]["label"]
    cli.main(["index", "x", "-v", label])
    for path in sorted(REFUSED):
        response, body = server.request("GET", vol_url("x", label, "download", path=path))
        assert response.status >= 400 and b"metadata only" in body, (path, response.status, body[:200])
    response, body = server.request("GET", vol_url("x", label, "download", path="/hand/tail"))
    assert response.status == 200 and body.endswith(b"the end")
    rows = server.json("GET", vol_url("x", label, "find", **{"with": "metacopy"}))
    assert {r["path"] for r in rows} == REFUSED | MARKED_AND_READ
    assert "overlay-metacopy" in server.json("GET", "/api/info")["features"]


@pytest.mark.parametrize("name,taken", [
    ("trusted.overlay.metacopy", True), ("user.overlay.metacopy", True), ("trusted.overlay.overlay.overlay.metacopy", True),
    ("user.overlay.metacopy2", False), ("security.overlay.metacopy", False), ("trusted.overlay.redirect", False),
    ("user.x.trusted.overlay.metacopy", False), ("trusted.overlay.metacopy\n", False)])
def test_the_names_of_the_mark(name, taken):
    assert xattrs.is_metacopy(name) is taken


def test_a_file_with_a_block_costs_no_read(overlay, monkeypatch):
    """Nor one with a hole: its attributes are asked for only where it has no block at all."""
    session, rows = _entries(overlay("ext4"))
    asked = []
    of_entry = xattrs.of_entry
    monkeypatch.setattr(overlayfs.xattrs, "of_entry", lambda volume, ref, many=None: asked.append(ref) or of_entry(volume, ref, many))
    for path in ("/hand/whole", "/hand/tail", "/hand/inline", "/hand/reserved", "/hand/empty", "/upper/written.txt"):
        files.open_entry(session.volume, rows[path])
    assert asked == []
    files.open_entry(session.volume, rows["/hand/plain"])
    assert asked == [rows["/hand/plain"]["ref"]]
    session.close()


def _extents(entries=0, depth=0, magic=0xF30A):
    return struct.pack("<4HI", magic, entries, 4, depth, 0).ljust(60, b"\0")


@pytest.mark.parametrize("flags,own,none", [
    (0x80000, _extents(), True), (0x80000, _extents(entries=1), False), (0x80000, _extents(depth=1), False),
    (0x80000, _extents(magic=0), False),                    # what lists its blocks is damaged: whether it has any is not known
    (0, bytes(60), True), (0, bytes(48) + struct.pack("<3I", 77, 0, 0), False),       # a block of block numbers
    (0x10000000, bytes(60), False)])                        # contents in the inode, that begin with zeros
def test_whether_an_ext_inode_has_a_block(flags, own, none):
    assert overlayfs._none_ext(types.SimpleNamespace(inode=types.SimpleNamespace(i_flags=flags, i_block=own))) is none


@pytest.mark.parametrize("form,extents,none", [(2, 0, True), (2, 1, False), (3, 0, False), (1, 0, False)])
def test_whether_an_xfs_inode_has_a_block(form, extents, none):
    node = types.SimpleNamespace(inode=types.SimpleNamespace(di_format=form), data_extents=extents)
    assert overlayfs._none_xfs(node) is none


@pytest.mark.parametrize("items,none", [
    ([], True), ([(1, 0)], True), ([(1, 0), (1, 4096)], False), ([(2, 4096)], False),
    ([(0, 0)], False),                                      # inline contents that are zeros
    ([None], False)])                                       # an item cut short
def test_whether_a_btrfs_file_has_a_block(items, none):
    from cdexp import btrfs

    held = [(None, bytes(20) + struct.pack("<BQQQQ", *item, 0, 0, 0) if item else bytes(21)) for item in items]
    tree = types.SimpleNamespace(cursor=lambda: types.SimpleNamespace(iter=lambda *a, **k: iter(held)))
    inode = types.SimpleNamespace(inum=257, subvolume=types.SimpleNamespace(tree=tree))
    assert btrfs.BtrfsFS.no_block(types.SimpleNamespace(_inodes={1: inode}), 1) is none
    assert btrfs.BtrfsFS.no_block(types.SimpleNamespace(_inodes={}), 1) is False
