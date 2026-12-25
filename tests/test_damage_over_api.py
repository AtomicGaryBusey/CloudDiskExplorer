"""What a file or a folder was read past, as the GUI's API says it (asked by the MCP server, 2026-12-25)."""

import gzip
from pathlib import Path
from urllib.parse import unquote

import pytest

from cdexp import cli
from cdexp import index as indexmod
from test_btrfs_copies import _blocks, _image, _leaf_of
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

FIX = Path(__file__).parent / "fixtures"


def _damaged_btrfs(path, copies=2):
    """The top level's leaf changed, by a harmless byte, in one of its copies or in both."""
    data = bytearray(_image())
    for place in _leaf_of(b"hello.txt", _blocks(), data)[:copies]:
        at = data.index(b"hello.txt", place)
        data[at:at + 9] = b"jello.txt"
    path.write_bytes(data)
    return path


def _open(server, path):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "web01", "url": str(path)}, expect=201)
    label = next(v for v in server.json("GET", "/api/disks/web01")["volumes"] if v["fs_type"])["label"]
    job = server.wait_job(server.json("POST", vol_url("web01", label, "index"), {"rebuild": True}, expect=202)["job"]["id"])
    return label, job


@pytest.mark.parametrize("copies", [1, 2])
def test_a_btrfs_file_read_through_damaged_blocks_says_so_beside_its_bytes(server, env, copies):  # noqa: F811
    label, _ = _open(server, _damaged_btrfs(env / "btrfs.img", copies))
    entry = server.json("GET", vol_url("web01", label, "entry", path="/dir/nested.txt"))
    for route in ("download", "view"):
        answer, body = server.request("GET", vol_url("web01", label, route, path="/dir/nested.txt"))
        assert answer.status == 200 and len(body) == entry["size"]
        said = answer.getheader("X-Cdexp-Damage-Passed")
        if copies == 1:
            assert said is None and not entry.get("entry_note")
        else:
            assert "damaged in every copy" in unquote(said) and unquote(said) == entry["entry_note"]
    assert "damage-passed" in server.json("GET", "/api/info")["features"]


def test_an_ntfs_file_of_a_damaged_record_says_so_beside_its_bytes(server, env):  # noqa: F811
    with gzip.open(FIX / "ntfs-meta.img.gz") as src:
        raw = bytearray(src.read())
    at = 4 * 4096 + 64 * 1024               # record 64, /ea.txt: its second sector lost
    assert raw[at:at + 4] == b"FILE"
    raw[at + 512:at + 1024] = bytes(512)
    (env / "ntfs.img").write_bytes(raw)
    label, _ = _open(server, env / "ntfs.img")
    answer, body = server.request("GET", vol_url("web01", label, "download", path="/ea.txt"))
    assert answer.status == 200 and body
    assert "its MFT record 64 is damaged from byte 512 on" in unquote(answer.getheader("X-Cdexp-Damage-Passed"))
    answer, _ = server.request("GET", vol_url("web01", label, "download", path="/stomped.txt"))
    assert answer.status == 200 and answer.getheader("X-Cdexp-Damage-Passed") is None


def test_folders_read_in_part_are_told_from_those_not_read(server, env, capsys):  # noqa: F811
    path = _damaged_btrfs(env / "btrfs.img")
    label, job = _open(server, path)
    count = job["unreadable_dirs"]
    assert count > 1 and job["partial_dirs"] == count and job["incomplete"] is True
    words = f"{count} directories were read in part, so some of their entries can be missing or wrong"
    assert words in job["message"] and "could not be read" not in job["message"]
    meta, = [v for v in server.json("GET", "/api/disks/web01")["volumes"] if v["label"] == label]
    assert any(p.startswith(words) for p in meta["problems"])
    assert not any("could not be read, so what" in p for p in meta["problems"])
    answer, _ = server.request("GET", vol_url("web01", label, "find", pattern="nothing-of-this-name"))
    note = unquote(answer.getheader("X-Cdexp-Note") or "")
    assert f"{count} folder(s) under the volume were read in part" in note and "could not be" not in note, note
    answer, _ = server.request("GET", vol_url("web01", label, "ls", path="/"))
    assert unquote(answer.getheader("X-Cdexp-Note")).startswith("this directory was read in part when the index was built")
    cli.main(["ls", str(path)])
    capsys.readouterr()
    cli.main(["ls", str(path)])
    assert f"{count} directories were read in part when this index was built" in capsys.readouterr().err


@pytest.mark.parametrize("count, partial, words", [
    (1, 0, "1 directory could not be read, so what it holds is missing from the index"),
    (3, 0, "3 directories could not be read, so what they hold is missing from the index"),
    (1, 1, "1 directory was read in part, so some of its entries can be missing or wrong"),
    (3, 1, "2 directories could not be read, so what they hold is missing from the index, and 1 was read in part, so "
           "some of its entries can be missing or wrong")])
def test_the_words_for_each(count, partial, words):
    assert indexmod.gaps_said(count, partial) == words


def test_a_root_that_was_read_in_part_and_then_not_answered_is_not_in_part():
    gaps = indexmod._Unreadable(lambda m: None)
    gaps.record("/", ValueError("a bad block"), indexmod.IN_PART)
    gaps.record("/a", ValueError("a bad block"), indexmod.IN_PART)
    gaps.record("/b", ValueError("a bad entry"))
    assert gaps.report({})["partial_dirs"] == 2
    gaps.whole_volume("no answer")
    info = gaps.report({})
    assert (info["unreadable_dirs"], info["partial_dirs"]) == (3, 1) and not gaps.paths["/"].startswith(indexmod.IN_PART)
