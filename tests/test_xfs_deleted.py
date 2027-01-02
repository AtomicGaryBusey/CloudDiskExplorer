"""XFS deleted files (cdexp/xfsdeleted.py; `cdexp xfs-deleted`). tests/fixtures/make-xfs-deleted.sh builds the image:
Linux (in a container) deleted known files from a short-form, a block and a leaf directory and the root, after a
remount; xfs-deleted.json has each one's inode, size, extents (xfs_bmap) and SHA-256 from before the deletion, and
xfs-deleted-fresh.txt the inode of a file made and deleted within one mount."""

import argparse
import hashlib
import json
import lzma
import struct
from pathlib import Path

import pytest

from cdexp import cli, ops, xfsdeleted as X
import fixturecopy
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

FIX = Path(__file__).parent / "fixtures"
MANIFEST = json.loads((FIX / "xfs-deleted.json").read_text(encoding="utf-8"))
BLOCK = 4096


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("xfs-deleted") / "xfs-deleted.img"
    with lzma.open(FIX / "xfs-deleted.img.xz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


def test_the_deleted_files_and_their_data(image, tmp_path, monkeypatch, capsys, record_property):
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    out = tmp_path / "out.json"
    cli.main(["xfs-deleted", str(image), "--format", "json", "-o", str(out)])
    rows = {r["inode"]: r for r in map(json.loads, out.read_text(encoding="utf-8").splitlines()) if "inode" in r}
    from cdexp import validation

    deleted = {before["inode"] for before in MANIFEST.values()}       # the files the fixture's script deleted
    validation.record(record_property, "deleted files found against the files deleted", deleted, set(rows) & deleted,
                      false_positives=False)
    raw = image.read_bytes()
    for path, before in MANIFEST.items():
        row = rows[before["inode"]]
        # the extents, as volume bytes: xfs_bmap's 512-byte units / 8 are volume blocks
        want = "; ".join(f"{fb}+{count}@{block * BLOCK}" for fb, block, count in before["extents"])
        assert row["extents"] == want, path
        assert row["blocks_state"] == "free now (they may still have been overwritten while free, " \
            "and the file may have been changed after this copy)"
        assert row["size_up_to"] >= before["size"]
        data = b"".join(raw[block * BLOCK:(block + count) * BLOCK] for _, block, count in before["extents"])
        assert hashlib.sha256(data[:before["size"]]).hexdigest() == before["sha256"], path
        # the name the log has for it (a short-form directory and the root keep none), or left in the directory block and
        # in the log for no file: then the inode number alone does not say that it was this one's
        flag = " (a freed entry: perhaps an earlier file with this number)"
        assert row["names"] in ((path, path + flag) if path.startswith(("/block/", "/leaf/")) else (path, None)), path
        assert row["deleted"] >= row["modified"] and row["created"]
    # made and deleted within one mount: XFS never wrote its inode with its extents in place, so nothing is left
    fresh = int((FIX / "xfs-deleted-fresh.txt").read_text(encoding="utf-8"))
    assert fresh not in rows and fresh not in MANIFEST.values()
    said = "does not show that the deleted file was unknown"
    assert said in capsys.readouterr().err
    cli.main(["xfs-deleted", str(image), "--no-hash", "--format", "json", "-o", str(tmp_path / "none.json")])
    assert said not in capsys.readouterr().err
    assert not any("modified again" in (row["note"] or "") for row in rows.values())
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


def test_ls_lists_the_deleted_names_a_folders_blocks_hold(image, tmp_path, monkeypatch, capsys):
    """The audit of 2026-10-27: deleted XFS entries were not in the GUI's tree (nor in ls). The names Linux deleted
    from the block and leaf folders come back, each with the inode number it had (xfs-deleted.json, written before
    the deletion) and that inode's times while it is free; a short-form folder keeps none, and says nothing."""
    import json as _json

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    expected = _json.loads((FIX / "xfs-deleted.json").read_text(encoding="utf-8"))
    cli.main(["ls", "-l", str(image), "/block"])
    said = capsys.readouterr()
    assert "b7.txt" in said.out and "b30.txt" in said.out and "2 deleted name(s)" in said.err
    from cdexp.disk import volumes

    volume = next(v for v in volumes(cli.open_any(str(image))) if v.fs_type == "xfs")
    found = {}
    for folder in ("/", "/short", "/block", "/leaf"):
        row = {"kind": "dir", "ref": volume.fs.get(folder).inum, "deleted": 0, "path": folder}
        rows, note = cli.xfs_slack_entries(volume, row)
        assert note is None
        for r in rows:
            found[r["path"]] = r
    in_blocks = {p: v for p, v in expected.items() if p.startswith(("/block/", "/leaf/"))}
    assert set(found) == set(in_blocks)                     # the short-form folder and the root keep none
    for path, row in found.items():
        extra = _json.loads(row["ntfs"])
        assert extra["inode"] == in_blocks[path]["inode"] and row["deleted"] == 1 and row["ref"] is None
        assert row["kind"] == "file" and "free and keeps its extents" in extra["carved"]
        # the inode's times as the inode's, never the name's own: a later file may have held the number
        assert [row[c] for c in ("btime", "mtime", "ctime", "atime")] == [None] * 4
        assert extra["inode_fields"]["modified"].startswith("20") and "a later file's" in extra["carved"]
    # stat and cat of such a path say it is a slack name, not an absence (2026-11-19, as the API does)
    for command in ("stat", "cat"):
        with pytest.raises(SystemExit) as refused:
            cli.main([command, str(image), "/leaf/leaf-entry-number-17.txt"])
        assert "not an absence" in str(refused.value) and "/leaf's directory blocks" in str(refused.value), command
    with pytest.raises(SystemExit) as refused:
        cli.main(["stat", str(image), "/leaf/never-there.txt"])
    assert "not an absence" not in str(refused.value) and "not found" in str(refused.value)


def test_the_api_ls_gives_them_after_the_indexed_entries(image, server):  # noqa: F811
    """The GUI's tree reads GET .../ls: the same names, after the folder's indexed entries, with the counts in the
    headers as on ext."""
    server.json("POST", "/api/disks", {"name": "xd", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/xd")["volumes"][0]["label"]
    job = server.json("POST", vol_url("xd", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    response, raw = server.request("GET", vol_url("xd", label, "ls", path="/leaf", limit=1000))
    rows = json.loads(raw)
    deleted = [r for r in rows if r["deleted"] and r["path"] in MANIFEST]
    assert sorted(r["path"] for r in deleted) == ["/leaf/leaf-entry-number-17.txt", "/leaf/leaf-entry-number-400.txt"]
    assert response.headers["X-Cdexp-Slack-Names"] == "2" and response.headers["X-Cdexp-Slack-State"] == "read"
    assert {r["path"] for r in rows[-2:]} == {r["path"] for r in deleted}     # after the indexed entries
    # each with carved and the inode number it named, as ext's have ext_recovery (the MCP server, 2026-11-19: the
    # number had stayed in the index row's ntfs JSON, out of the API's reach)
    for r in deleted:
        assert r["carved"].startswith(cli.XFS_SLACK_NOTE) and r["ref"] is None
        recovery = r["xfs_recovery"]
        assert recovery["inode"] == MANIFEST[r["path"]]["inode"] and recovery["inode_low32"] is not None
        assert isinstance(recovery["offset_in_directory"], int) and recovery["inode_fields"]["changed"].startswith("20")
    live = [r for r in rows if not r["deleted"]]
    assert live and all("xfs_recovery" not in r and "carved" not in r for r in live)
    # and a 404 for such a path says it is a slack name, not an absence, on stat, the downloads and ls alike
    gone = "/leaf/leaf-entry-number-17.txt"
    for method, url, body in (("GET", vol_url("xd", label, "entry", path=gone), None),
                              ("POST", vol_url("xd", label, "download-ticket"), {"path": gone}),
                              ("GET", vol_url("xd", label, "ls", path=gone), None),
                              ("GET", vol_url("xd", label, "registry", hive=gone), None)):
        refused = server.json(method, url, body, expect=404) if body else server.json(method, url, expect=404)
        assert refused["slack_name"] is True and refused["inode"] == MANIFEST[gone]["inode"], url
        assert "not an absence" in refused["error"] and "unread" not in refused, url
    for there in ("/leaf/never-there.txt", "/short/anything", "/no-folder/x"):
        refused = server.json("GET", vol_url("xd", label, "entry", path=there), expect=404)
        assert "slack_name" not in refused, there
    assert {"xfs-slack-recovery", "slack-name-404"} <= set(server.json("GET", "/api/info")["features"])


def test_a_deleted_name_a_live_file_shares_names_it(image, monkeypatch):
    """As on ext (2026-11-20): an XFS deleted name has no ref, so its path alone opens a live file of the same name in
    the folder, if there is one. The row names that live file's inode, and says its path opens that file."""
    from cdexp.disk import volumes

    volume = next(v for v in volumes(cli.open_any(str(image))) if v.fs_type == "xfs")
    fs = volume.fs
    folder = fs.get("/block")
    other = fs.get("/short").inum
    real = type(folder).listdir
    # a live entry named as one of the folder's deleted names: listdir as Linux would give it after `ln` there
    monkeypatch.setattr(type(folder), "listdir", lambda self: {**real(self), **(
        {"b7.txt": fs.get_inode(other)} if self.inum == folder.inum else {})})
    rows, _ = cli.xfs_slack_entries(volume, {"kind": "dir", "ref": folder.inum, "deleted": 0, "path": "/block"})
    by_name = {r["name"]: json.loads(r["ntfs"]) for r in rows}
    assert by_name["b7.txt"]["live_namesake"] == other
    assert "the path /block/b7.txt opens that file, not this name" in by_name["b7.txt"]["carved"]
    assert all("live_namesake" not in e for n, e in by_name.items() if n != "b7.txt")


def test_a_sparse_deleted_files_bytes_keep_their_offsets():
    """The engineering review's D-714 (2026-12-15): the bytes hashed were the extents joined end to end over the
    count of blocks, so an extent past a hole was cut off or moved, and blocks_sha256 was of other bytes than the
    file's. They are read by file offset now: holes and unwritten extents as zeros, each block at its own place."""
    import io
    import types

    from cdexp import ops

    geo = types.SimpleNamespace(block_size=4, fsb_to_byte=lambda fsb: fsb * 4)
    volume = io.BytesIO(b"...." + b"AAAA" + b"BBBB" + b"CCCC")              # blocks 1, 2, 3
    extents = [(0, 1, 1, False), (3, 2, 1, False), (5, 3, 1, True)]        # A at 0, B at 3, C unwritten at 5
    whole = ops.xfs_file_bytes(volume, geo, extents, 0, 6 * 4)
    assert whole == b"AAAA" + bytes(8) + b"BBBB" + bytes(4) + bytes(4)
    assert ops.xfs_file_bytes(volume, geo, extents, 13, 3) == b"BBB"         # a read from inside an extent


def test_xfs_deleted_says_a_file_was_modified_after_the_logs_last_copy(image, tmp_path, monkeypatch):
    from cdexp.analyses import linuxfs

    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    real = linuxfs._xfs_last_logged

    def notes(change):
        def logged(*args):
            out, *rest = real(*args)
            for seen in out.values():
                seen["modified"] = change(seen["modified"])
            return (out, *rest)

        monkeypatch.setattr(linuxfs, "_xfs_last_logged", logged)
        session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
        rows = list(ops.run_xfs_deleted(session, argparse.Namespace(), lambda m: None).rows)
        session.close()
        return [r["note"] for r in rows if r["extents"] and "modified again after the log's last copy of it" in (r["note"] or "")]
    assert notes(lambda t: t) == []
    assert notes(lambda t: "2001" + t[4:]) and all("(2001-" in n for n in notes(lambda t: "2001" + t[4:]))
