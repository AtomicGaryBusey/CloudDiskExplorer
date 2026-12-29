"""A JFFS2 file with a lost or damaged node was given with its own older bytes, or zeros, and no word of it (found 2026-12-28 by
zeroing, one at a time, each sector read for a file)."""

import csv
import io
from urllib.parse import unquote

import pytest

import fixturecopy
from cdexp import cli, files
from cdexp import jffs2 as J
from test_flashfs import FIX, _dirent, _fs, _inode, _node
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

O = "<"
PLACES = "neither a whole node nor erased flash"


def _spoiled(node: bytes, at: int = 70) -> bytes:
    """The node with one byte of its data changed: its head still says whose it is."""
    return node[:at] + bytes([node[at] ^ 1]) + node[at + 1:]


def _file(*nodes):
    fs = _fs(O, _dirent(O, 1, 1, 2, b"f"), *nodes)
    entry = next(e for e in fs.entries() if e.path == "/f")
    return fs, entry


def test_a_damaged_node_is_said_and_what_was_there_before_it_is_given():
    fs, entry = _file(_inode(O, 2, 1, 8, 0, b"original"), _spoiled(_inode(O, 2, 2, 8, 0, b"tampered")))
    assert fs.open(entry).read() == b"original"
    assert entry.note == ("1 of its nodes are damaged (a wrong checksum), so what they wrote is given as it was before, or as zeros: "
                          "bytes 0-7")
    assert files.DAMAGED_NODES.fullmatch(entry.note) and any(str(p) == f"/f: {entry.note}" for p in fs.problems)
    assert any(PLACES in p for p in fs.problems) and PLACES in fs.unreadable["/"]


def test_a_damaged_node_that_a_later_one_wrote_over_is_no_loss():
    fs, entry = _file(_spoiled(_inode(O, 2, 1, 8, 0, b"original")), _inode(O, 2, 2, 8, 0, b"replaced"))
    assert fs.open(entry).read() == b"replaced" and entry.note is None
    fs, entry = _file(_spoiled(_inode(O, 2, 1, 16, 8, b"cut away")), _inode(O, 2, 2, 4, 0, b"left"))
    assert fs.open(entry).read() == b"left" and entry.note is None          # past the size it has now
    fs, entry = _file(_inode(O, 2, 1, 4, 0, b"left"), _spoiled(_inode(O, 2, 2, 12, 4, b"appended")))
    assert fs.open(entry).read() == b"left" and "bytes 4-11" in entry.note  # the newest: its size is lost too


def test_bytes_in_no_node_are_said():
    fs, entry = _file(_inode(O, 2, 1, 4, 0, b"head"), _inode(O, 2, 3, 12, 8, b"tail"))
    assert fs.open(entry).read() == b"head\0\0\0\0tail" and not fs.unreadable
    assert entry.note == "4 of its 12 bytes are in no node left (a node of it is damaged or lost) and read as zeros: bytes 4-7"
    assert files.LOST_BYTES.fullmatch(entry.note)
    fs, entry = _file(_inode(O, 2, 1, 4, 0, b"head"), _inode(O, 2, 2, 8, 4, b"", compr=J.COMPR_ZERO, dsize=4),
                      _inode(O, 2, 3, 12, 8, b"tail"))
    assert fs.open(entry).read() == b"head\0\0\0\0tail" and entry.note is None      # a hole of its own has a node


def test_a_file_with_no_node_left_is_refused_and_not_empty():
    fs, entry = _file()
    assert entry.note == J.NO_NODE
    with pytest.raises(J.Jffs2Error, match="its size, times and contents are not known"):
        fs.open(entry)


def test_padding_and_erased_flash_are_no_damage_and_a_lost_name_is_not_called_deleted_for_sure():
    whole = [_dirent(O, 1, 1, 2, b"f"), _inode(O, 2, 1, 2, 0, b"ok")]
    fs = _fs(O, whole[0], bytes(8), b"\xff" * 32, whole[1])
    assert [e.path for e in fs.entries()] == ["/f"] and not fs.problems and not fs.unreadable
    fs = _fs(O, bytes(len(whole[0])), whole[1])
    lost, = fs.entries()
    assert "the entry that names it can be there, and the file not deleted" in lost.note
    assert f"{len(whole[0])} bytes in 1 places hold {PLACES}" in fs.unreadable["/"]
    lost, = _fs(O, whole[1]).entries()
    assert "damaged" not in lost.note
    fs = _fs(O, *whole, _node(O, 0x2006, b"summary"))                       # a node of another kind is a node
    assert not fs.problems


def _damaged(image) -> str:
    """The path of the file of most nodes in a volume mkfs.jffs2 made, one of its nodes damaged."""
    fixturecopy.unpack(FIX / "jffs2.img.xz", image)
    data = bytearray(image.read_bytes())
    fs = J.JFFS2(io.BytesIO(bytes(data)))
    entry = max((e for e in fs.entries() if e.kind == "file"), key=lambda e: len(fs.data[e.ino]))
    node = fs.data[entry.ino][len(fs.data[entry.ino]) // 2]
    data[node.at + 4:node.at + 12] = bytes(8)
    image.write_bytes(data)
    return entry.path


def test_a_lost_sector_is_in_the_manifest_and_the_index(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    image = tmp_path / "v.img"
    path = _damaged(image)
    cli.main(["cp", str(image), path, "-o", str(tmp_path / "out")])
    said = capsys.readouterr().err
    with open(tmp_path / "out" / "cdexp-manifest.csv", newline="", encoding="utf-8-sig") as fh:
        row, = csv.DictReader(fh)
    assert "are in no node left (a node of it is damaged or lost)" in row["not_whole"]
    assert "1 of its nodes are damaged (a wrong checksum)" in row["not_whole"] and "not the whole file(s)" in said
    own = row["notes"].partition(" problems noted when")[0]         # (then what the index says of the volume)
    assert own.count("in no node left") == own.count("nodes are damaged") == 1
    cli.main(["stat", str(image), path])
    assert "".join(capsys.readouterr()).count("a node of it is damaged or lost") == 1
    cli.main(["cat", str(image), path])
    assert "a node of it is damaged or lost" in capsys.readouterr().err


def test_a_file_of_an_odd_name_too_has_both_said_once(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    fs = _fs(O, _dirent(O, 1, 1, 2, b".."), _inode(O, 2, 1, 4, 0, b"head"), _inode(O, 2, 3, 12, 8, b"tail"))
    entry, = fs.entries()
    odd, _, lost = entry.note.partition("; ")
    assert odd and lost.startswith("4 of its 12 bytes")
    (tmp_path / "v.img").write_bytes(fs.image + b"\xff" * (65536 - len(fs.image)))
    cli.main(["stat", str(tmp_path / "v.img"), "@2"])
    said = capsys.readouterr().out
    assert said.count(lost) == 1 and said.count(odd) == 1


def test_a_download_of_a_damaged_file_says_so(server, env):  # noqa: F811
    path = _damaged(env / "v.img")
    server.json("POST", "/api/disks", {"name": "web01", "url": str(env / "v.img")}, expect=201)
    label = server.json("GET", "/api/disks/web01")["volumes"][0]["label"]
    server.wait_job(server.json("POST", vol_url("web01", label, "index"), {}, expect=202)["job"]["id"])
    said = server.json("GET", vol_url("web01", label, "entry", path=path))["entry_note"]
    assert "a node of it is damaged or lost" in said
    for route in ("download", "view"):
        answer, body = server.request("GET", vol_url("web01", label, route, path=path))
        assert answer.status == 200 and body and unquote(answer.getheader("X-Cdexp-Damage-Passed")) == said
    rows = server.json("GET", vol_url("web01", label, "find", pattern="*"))
    whole = next(e["path"] for e in rows if e["path"] != path and e["size"] and not e.get("entry_note"))
    answer, _ = server.request("GET", vol_url("web01", label, "download", path=whole))
    assert answer.status == 200 and answer.getheader("X-Cdexp-Damage-Passed") is None
