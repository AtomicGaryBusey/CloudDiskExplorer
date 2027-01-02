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
KINDS = ["ext4", "ext3", "xfs", "xfs-v4", "btrfs", "btrfs-holes", "f2fs", "erofs"]
# what Linux copied up without its contents, and what is marked by hand and has nothing
REFUSED = {f"/upper/{n}" for n in ("mode.txt", "owner.txt", "renamed.txt", "small.txt", "hole.bin")} | {"/hand/user", "/hand/nested"}
# marked, with a block or contents of their own, or nothing to read
MARKED_AND_READ = {"/hand/reserved", "/hand/whole", "/hand/tail", "/hand/inline", "/hand/empty"}


def refused(kind):
    """EROFS records no block that is only reserved: there that file has none."""
    return REFUSED | ({"/hand/reserved"} if kind == "erofs" else set())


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
    said = {}
    for path, row in rows.items():
        try:
            data = b"".join(files.stream(session.volume, session.disk, row))
        except files.ContentsUnavailable as exc:
            said[path] = str(exc)
            continue
        assert len(data) == row["size"], path
        # zeros only where Linux too reads zeros in this very file, with no mark on it or with blocks reserved for it
        assert any(data) or not data or path in ("/lower/hole.bin", "/hand/plain", "/hand/lookalike", "/hand/reserved"), path
    assert set(said) == refused(kind)
    assert "overlayfs marks it as metadata only (trusted.overlay.metacopy)" in said["/upper/mode.txt"]
    assert "(user.overlay.metacopy)" in said["/hand/user"] and "(trusted.overlay.overlay.metacopy)" in said["/hand/nested"]
    assert all("in a lower layer" in text for text in said.values())
    session.close()


@pytest.mark.parametrize("kind", KINDS)
def test_no_command_gives_zeros_for_one(overlay, kind, tmp_path, capfdbinary):
    image, zeros = overlay(kind), hashlib.sha256(bytes(60_000)).hexdigest()
    for path in sorted(refused(kind)):
        with pytest.raises(SystemExit) as ended:
            cli.main(["cat", str(image), path])
        said = capfdbinary.readouterr()
        assert ended.value.code == 2 and said.out == b"" and b"metadata only" in said.err

    with pytest.raises(SystemExit) as ended:
        cli.main(["cp", str(image), "-r", "/upper", "/hand", "-o", str(tmp_path / "out")])
    assert ended.value.code == 1
    manifest = (tmp_path / "out" / "cdexp-manifest.csv").read_text(encoding="utf-8-sig")
    rows = {r["path"]: r for r in csv.DictReader(manifest.splitlines())}
    assert {p for p, r in rows.items() if r["notes"].startswith("NOT EXPORTED: its contents are not in it")} == refused(kind)
    for path in refused(kind):
        assert not (rows[path]["sha256"] or rows[path]["md5"] or rows[path]["output"]) and not (tmp_path / "out" / path[1:]).exists()
    assert MARKED_AND_READ - refused(kind) <= {p for p, r in rows.items() if r["sha256"]}

    known = tmp_path / "known.txt"
    known.write_text(zeros + "\n", encoding="utf-8")
    capfdbinary.readouterr()
    try:
        cli.main(["hashset", str(image), "--known-bad", str(known), "--show", "all", "--format", "json"])
    except SystemExit:
        pass
    hashed = {r["path"]: r for r in map(json.loads, capfdbinary.readouterr().out.splitlines())}
    assert hashed["/hand/whole"]["sha256"] and not any(hashed.get(p, {}).get("sha256") for p in refused(kind))

    try:
        cli.main(["grep", str(image), "--hex", "00" * 32, "--format", "json"])
    except SystemExit:
        pass
    hits = {json.loads(line)["path"] for line in capfdbinary.readouterr().out.splitlines()}
    assert "/hand/plain" in hits and not hits & refused(kind)

    cli.main(["stat", str(image), "/upper/mode.txt"])
    assert b"not known: its contents cannot be read" in capfdbinary.readouterr().out


@pytest.mark.parametrize("kind", ["ext4", "xfs", "btrfs", "f2fs", "erofs"])
def test_the_api_sends_no_zeros_for_one(overlay, server, kind):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "x", "url": str(overlay(kind))}, expect=201)
    label = server.json("GET", "/api/disks/x")["volumes"][0]["label"]
    cli.main(["index", "x", "-v", label])
    for path in sorted(refused(kind)):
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


# -- EROFS, and composefs --------------------------------------------------------------------------------------------------

@pytest.fixture
def composefs(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    image = tmp_path / "composefs.img"
    image.write_bytes(lzma.decompress((FIXTURES / "composefs.img.xz").read_bytes()))
    return image, json.loads((FIXTURES / "composefs.json").read_text(encoding="utf-8"))


def test_an_image_of_composefs_gives_no_zeros_for_its_files(composefs, tmp_path):
    """Linux, where the image is mounted as EROFS, gives zeros for each file whose contents are in the store."""
    image, linux = composefs
    elsewhere = {path for path, seen in linux.items() if "trusted.overlay.metacopy" in seen["xattrs"]}
    assert elsewhere == {"/etc/large.conf", "/usr/lib/library.so", "/usr/lib/twice.so", "/zeros.bin", "/marked"}
    assert all(linux[path]["zeros"] for path in elsewhere)
    with pytest.raises(SystemExit) as ended:
        cli.main(["cp", str(image), "-r", "/", "-o", str(tmp_path / "out")])
    assert ended.value.code == 1
    manifest = (tmp_path / "out" / "cdexp-manifest.csv").read_text(encoding="utf-8-sig")
    rows = {r["path"]: r for r in csv.DictReader(manifest.splitlines())}
    assert {p for p, r in rows.items() if r["notes"].startswith("NOT EXPORTED: its contents are not in it")} == elsewhere
    assert {p: r["sha256"] for p, r in rows.items() if r["sha256"]} == \
        {p: seen["sha256 of its contents"] for p, seen in linux.items() if p not in elsewhere}


@pytest.mark.parametrize("layout,places,none", [
    (4, [None, None], True), (4, [None, 4096], False), (4, [0], False),       # chunks: an address of 0 is one
    (0, [None], False), (2, [None], False), (1, [None], False)])              # flat, its tail beside the inode, compressed
def test_whether_an_erofs_file_has_a_block(layout, places, none):
    from cdexp import erofs

    fs = types.SimpleNamespace(inode=lambda nid: {"nid": nid, "layout": layout},
                               _pieces=lambda ino: [(i * 4096, 4096, at, None) for i, at in enumerate(places)])
    assert erofs.ErofsFS.no_block(fs, 36) is none


# -- attributes that cannot be read ------------------------------------------------------------------------------------------

def _damaged(image, kind) -> set:
    """Damages the attributes of files that are metadata only; which files those are."""
    session, rows = _entries(image)
    fs, paths = session.volume.fs, {"/upper/mode.txt"}
    if kind == "erofs":
        inode = fs.inode(rows["/upper/mode.txt"]["ref"])
        at, put = inode["xattrs_at"] + 4, b"\xff"            # how many shared attributes it has
    else:
        block = fs.get_inode(rows["/upper/mode.txt"]["ref"]).inode.i_file_acl_lo
        paths = {p for p, r in rows.items() if fs.get_inode(r["ref"]).inode.i_file_acl_lo == block} & REFUSED
        at, put = block * fs.block_size, bytes(4)             # the block's magic
    session.close()
    with open(image, "r+b") as fh:
        fh.seek(at)
        fh.write(put)
    return paths


@pytest.mark.parametrize("kind", ["ext4", "erofs"])
def test_a_file_whose_attributes_cannot_be_read_gives_no_zeros(overlay, server, kind, tmp_path, capfdbinary):  # noqa: F811
    """The mark can be among the attributes that are lost. By every way to a file's contents: it has none, and no hash."""
    image, said = overlay(kind), "it has no block, and its attributes could not all be read"
    paths = _damaged(image, kind)
    assert "/upper/mode.txt" in paths
    capfdbinary.readouterr()
    with pytest.raises(SystemExit) as ended:
        cli.main(["cat", str(image), "/upper/mode.txt"])
    got = capfdbinary.readouterr()
    assert ended.value.code == 2 and got.out == b"" and said.encode() in got.err
    cli.main(["cat", str(image), "/hand/plain"])                            # a hole, and its attributes were read
    hole = capfdbinary.readouterr().out
    assert hole and not any(hole)
    cli.main(["stat", str(image), "/upper/mode.txt"])
    assert b"not known: its contents cannot be read" in capfdbinary.readouterr().out

    with pytest.raises(SystemExit):
        cli.main(["cp", str(image), "-r", "/upper", "/hand", "-o", str(tmp_path / "out")])
    manifest = (tmp_path / "out" / "cdexp-manifest.csv").read_text(encoding="utf-8-sig")
    noted = {r["path"]: r for r in csv.DictReader(manifest.splitlines()) if said in r["notes"]}
    assert set(noted) == paths and not any(r["sha256"] or r["output"] for r in noted.values())

    known = tmp_path / "known.txt"
    known.write_text(hashlib.sha256(bytes(60_000)).hexdigest() + "\n", encoding="utf-8")
    for command in (["hashset", str(image), "--known-bad", str(known), "--show", "all"], ["grep", str(image), "--hex", "00" * 32]):
        capfdbinary.readouterr()
        try:
            cli.main([*command, "--format", "json"])
        except SystemExit:
            pass
        rows = [json.loads(line) for line in capfdbinary.readouterr().out.splitlines()]
        assert "/hand/plain" in {r["path"] for r in rows}                   # the command did read files, and zeros
        assert not {r["path"] for r in rows if r.get("sha256") or command[0] == "grep"} & (paths | refused(kind))

    server.json("POST", "/api/disks", {"name": "d", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/d")["volumes"][0]["label"]
    cli.main(["index", "d", "-v", label])
    for path in sorted(paths):
        for query in ({}, {"offset": 100, "length": 50}, {"view": 1}):
            response, body = server.request("GET", vol_url("d", label, "download", path=path, **query))
            assert response.status >= 400 and said.encode() in body, (path, query, response.status, body[:200])
    assert "overlay-metacopy-erofs" in server.json("GET", "/api/info")["features"]


def test_a_hole_with_an_attribute_that_a_stop_left_half_set_is_read(tmp_path, monkeypatch):
    """Linux's own: the file system was shut down while it set a large attribute of a file with no block (recipes.py, xfs-half-set)."""
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    image = tmp_path / "half.img"
    image.write_bytes(lzma.decompress((FIXTURES / "kernel-xfs-half-set.img.xz").read_bytes()))
    linux = {bytes.fromhex(e["path"]).decode(): e for e in json.loads(lzma.decompress((FIXTURES / "kernel-xfs-half-set.json.xz").read_bytes()))["view"]}
    session, rows = _entries(image)
    volume = session.volume
    for name, kept in (("half.bin", []), ("whole.bin", ["user.large"])):
        row = rows["/" + name]
        found, problems = xattrs.of_entry(volume, row["ref"])
        assert [a["name"] for a in found] == kept == [bytes.fromhex(n).decode() for n in linux[name].get("xattrs", {})]
        assert len(problems) == (name == "half.bin") and all("which Linux does not show: user.large" in p for p in problems)
        fh = files.open_entry(volume, row)[0]
        assert hashlib.sha256(fh.read()).hexdigest() == linux[name]["sha256"] == hashlib.sha256(bytes(50_000)).hexdigest()
    session.close()
