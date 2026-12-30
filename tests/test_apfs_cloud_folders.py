"""APFS folders whose files are in iCloud or another cloud service: macOS marks such a folder dataless and lists it when it
is opened, so on the disk it holds nothing, or a part. Such a folder was listed as empty, with no word of it.

The mark is set in the image's own bytes (apfs-times.tar.xz, made by macOS), as no program can set it."""

import csv
import json
import lzma
import struct
import tarfile
from pathlib import Path

import pytest

pytest.importorskip("dissect.apfs")

from cdexp import cli, index  # noqa: E402
from cdexp.disk import volumes  # noqa: E402
from cdexp.unread import IN_PART, NOT_HERE  # noqa: E402
from test_apfs_merged import DATA, SYSTEM, _merged  # noqa: E402
from test_gui import env, server, vol_url  # noqa: E402, F401

FIXTURE = Path(__file__).parent / "fixtures" / "apfs-times.tar.xz"
EMPTY, PART = "/sub1", "/sub2"          # on the disk: nothing in the one, t-move in the other
SAID = "indexing again would not bring them back: they are not on this disk"


def _label(image):
    disk = cli.open_any(str(image))
    try:
        return next(v.label for v in volumes(disk) if "'TimeFix'" in v.description)
    finally:
        disk.close()


@pytest.fixture
def plain(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    with lzma.open(FIXTURE) as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(tmp_path, filter="data")
    return tmp_path / "apfs-times.dmg"


@pytest.fixture
def cloud(plain, tmp_path):
    """The image with both folders marked, in every copy of their inodes."""
    disk = cli.open_any(str(plain))
    volume = next(v for v in volumes(disk) if "'TimeFix'" in v.description)
    built = index.build_index(volume, disk, tmp_path / "first.db", log=lambda *_: None)
    data = bytearray(plain.read_bytes())
    for path in (EMPTY, PART):
        row = built.lookup(path)
        times = struct.pack("<4Q", *(int(row[k]) for k in ("btime", "mtime", "ctime", "atime")))
        at, found = data.find(times), 0
        while at >= 0:                  # then the inode's own flags, the count of its entries, two numbers, and the flags of chflags
            struct.pack_into("<I", data, at + 52, struct.unpack_from("<I", data, at + 52)[0] | 0x40000000)
            at, found = data.find(times, at + 1), found + 1
        assert found
    built.db.close()
    disk.close()
    image = tmp_path / "cloud.dmg"
    image.write_bytes(data)
    return image


def test_the_index_says_which_folders_are_not_all_here(plain, cloud, capsys):
    for image, folders in ((plain, set()), (cloud, {EMPTY, PART})):
        cli.main(["index", str(image), "-v", _label(image)])
        meta = json.loads(capsys.readouterr().out)
        assert set(json.loads(meta["unreadable_paths"])) == folders
        assert (int(meta["unreadable_dirs"]), int(meta["partial_dirs"]), int(meta["not_here_dirs"]), int(meta["unanswered_dirs"])) \
            == (len(folders),) * 3 + (0,)
        assert ("2 folders (the first: " in meta.get("problems", "")) is bool(folders)


def test_every_listing_says_so(cloud, tmp_path, capsys):
    label = _label(cloud)
    cli.main(["index", str(cloud), "-v", label])
    capsys.readouterr()                 # (the build's own warning)
    for path in (EMPTY, PART):
        cli.main(["ls", str(cloud), path, "-v", label])
        got = capsys.readouterr()
        assert "can be missing from the index; " + SAID in got.err and "macOS marks it dataless" in got.err
        assert ("t-move" in got.out) is (path == PART)
    cli.main(["ls", str(cloud), "/tarx", "-v", label])
    got = capsys.readouterr()
    assert "macOS marks it dataless" not in got.err and "2 problems noted" in got.err
    cli.main(["tree", str(cloud), "-v", label])
    got = capsys.readouterr()
    assert "sub1/ (not all on this disk)" in got.out and "sub2/ (not all on this disk)" in got.out and "tarx/  [+1" in got.out
    assert "2 problems noted" in got.err
    cli.main(["info", str(cloud)])
    assert "2 folders (the first: " in capsys.readouterr().out
    cli.main(["stat", str(cloud), EMPTY, "-v", label])
    assert "macOS marks it dataless" in capsys.readouterr().out
    cli.main(["cp", str(cloud), "-r", "/", "-o", str(tmp_path / "out"), "-v", label])
    manifest = (tmp_path / "out" / "cdexp-manifest.csv").read_text(encoding="utf-8-sig")
    assert "macOS marks it dataless" in manifest
    assert "/sub2/t-move" in {r["path"] for r in csv.DictReader(manifest.splitlines())}
    with pytest.raises(SystemExit) as ended:
        cli.main(["stat", str(cloud), "/sub1/a.txt", "-v", label])
    assert SAID in str(ended.value)


def test_the_api_says_so(cloud, server):  # noqa: F811
    label = _label(cloud)
    server.json("POST", "/api/disks", {"name": "d", "url": str(cloud)}, expect=201)
    job = server.wait_job(server.json("POST", vol_url("d", label, "index"), {}, expect=202)["job"]["id"])
    assert job["status"] == "done" and job["incomplete"] is True
    assert [job[k] for k in ("unreadable_dirs", "partial_dirs", "not_here_dirs", "unanswered_dirs")] == [2, 2, 2, 0]
    response, _ = server.request("GET", vol_url("d", label, "ls", path=EMPTY))
    assert response.status == 200 and response.headers["X-Cdexp-Unread"] == "1" and "macOS marks it dataless" in response.headers["X-Cdexp-Note"].replace("%20", " ")
    response, _ = server.request("GET", vol_url("d", label, "ls", path="/tarx"))
    assert response.status == 200 and response.headers["X-Cdexp-Unread"] == "0"
    response, _ = server.request("GET", vol_url("d", label, "find", pattern="a.txt"))
    assert response.status == 200 and "read in part" in response.headers["X-Cdexp-Note"].replace("%20", " ")
    assert "macOS marks it dataless" in server.json("GET", vol_url("d", label, "entry", path=EMPTY))["entry_note"]
    assert "apfs-cloud-folders" in server.json("GET", "/api/info")["features"]


def test_the_macos_volume_group_keeps_what_tells_a_folder_read_in_part():
    fs = _merged(SYSTEM, DATA)
    fs.data.unreadable = {"/Users/alice": IN_PART + NOT_HERE, "/System": "damaged"}
    fs.entries()
    assert fs.unreadable["/Users/alice"] == f"{IN_PART}Data volume: {NOT_HERE}"
    assert fs.unreadable["/System/Volumes/Data/System"] == "Data volume: damaged"


@pytest.mark.parametrize("count,unanswered,not_here,said", [
    (2, 0, 0, "indexing again would not bring them back: they are damaged or overwritten on the disk"),
    (2, 0, 2, SAID), (3, 0, 1, "they are damaged or overwritten on the disk, or not on it"),
    (3, 1, 2, "(the rest are not on this disk)"), (3, 1, 0, "(the rest are damaged or overwritten on the disk)")])
def test_what_to_do_about_them(count, unanswered, not_here, said):
    assert index.try_again(count, unanswered, not_here).endswith(said)
