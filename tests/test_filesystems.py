"""Index and extract from real ext4, XFS and NTFS filesystems (tests/fixtures/multi-fs.img.gz).

The fixture is built by tests/fixtures/make-images.sh. Reads go through the HTTP range server, so
the prefetch planners and the page cache run exactly as they do against Azure.
"""

import gzip
import hashlib
import io
import json
from pathlib import Path

import pytest

from cdexp import files, index, validation
from cdexp.blob import RemoteDisk
from cdexp.disk import get_volume
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
VOLUMES = {"ext": "0", "xfs": "1", "ntfs": "2"}


@pytest.fixture(scope="session")
def multi_fs_image(tmp_path_factory):
    path = tmp_path_factory.mktemp("multi") / "disk.img"
    with gzip.open(FIXTURES / "multi-fs.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


def _open(range_server, image, tmp_path, label):
    disk = RemoteDisk(range_server(image), cache_dir=tmp_path / "cache")
    return disk, get_volume(disk, label)


@pytest.mark.parametrize("fs_type", ["ext", "xfs", "ntfs"])
def test_index_and_extract_every_file(fs_type, multi_fs_image, range_server, tmp_path, record_property):
    disk, volume = _open(range_server, multi_fs_image, tmp_path, VOLUMES[fs_type])
    assert volume.fs_type == fs_type
    idx = index.build_index(volume, disk, tmp_path / "index.sqlite", log=lambda *_: None)
    idx = index.open_index(tmp_path / "index.sqlite")

    right = set()
    for path, digest in MANIFEST["files"].items():
        entry = idx.lookup(path)
        if entry is not None and files.extract(volume, disk, entry, io.BytesIO())["sha256"] == digest:
            right.add(path)
    validation.record(record_property, f"{fs_type}: files listed with the manifest's contents",
                      set(MANIFEST["files"]), right, false_positives=False)
    for path, digest in MANIFEST["files"].items():
        assert path in right, f"{fs_type}: {path} missing from index or its content differs"
    assert len(idx.children("/dir1")) >= 300  # multi-block directory


def test_ntfs_deleted_entry_and_stream(multi_fs_image, range_server, tmp_path):
    disk, volume = _open(range_server, multi_fs_image, tmp_path, VOLUMES["ntfs"])
    index.build_index(volume, disk, tmp_path / "index.sqlite", log=lambda *_: None)
    idx = index.open_index(tmp_path / "index.sqlite")
    deleted = idx.lookup(MANIFEST["deleted"])
    assert deleted is not None and deleted["deleted"] == 1
    known = idx.lookup("/known.txt")
    streams = json.loads(known["streams"])
    assert "Zone.Identifier" in streams
    data = b"".join(files.stream(volume, disk, known, size=streams["Zone.Identifier"], ads="Zone.Identifier"))
    assert data.startswith(b"[ZoneTransfer]")


@pytest.mark.parametrize("fs_type", ["ext", "xfs", "ntfs"])
def test_planner_index_matches_plain_walk(fs_type, multi_fs_image, range_server, tmp_path, monkeypatch):
    """A prefetch planner may only change speed, never the result. On ext and XFS the index is compared with a plain
    directory walk; NTFS has no walk (its index comes from the MFT), so there it is compared with the index built
    with its planner, the MFT prefetch, turned off (until 2026-12-03 this case only skipped, which left
    validation's listing-2 partly met on every platform: found by the Linux ARM64 session)."""
    disk, volume = _open(range_server, multi_fs_image, tmp_path, VOLUMES[fs_type])
    index.build_index(volume, disk, tmp_path / "planned.sqlite", log=lambda *_: None)
    planned = {(r["path"], r["kind"], r["size"]) for r in index.open_index(tmp_path / "planned.sqlite").walk("/")
               if not r["deleted"] and not r["path"].startswith("/$")}

    if fs_type == "ntfs":
        asked = []
        real = index._mft_prefetch_ranges
        monkeypatch.setattr(index, "_mft_prefetch_ranges", lambda *a, **k: asked.append(real(*a, **k)) or [])
        disk2, volume2 = _open(range_server, multi_fs_image, tmp_path / "again", VOLUMES[fs_type])
        index.build_index(volume2, disk2, tmp_path / "unplanned.sqlite", log=lambda *_: None)
        unplanned = {(r["path"], r["kind"], r["size"]) for r in index.open_index(tmp_path / "unplanned.sqlite").walk("/")
                     if not r["deleted"] and not r["path"].startswith("/$")}
        assert asked and any(asked[0])      # the planner had ranges to fetch, and this build fetched none of them
        assert planned == unplanned and planned
        return
    walked_index = index.Index(tmp_path / "walked.sqlite")
    root = volume.fs.get("/")
    index._walk(root, walked_index, lambda *_: None, kind_of=index._generic_kind if fs_type == "xfs" else index._ext_kind)
    walked_index._finish({})
    walked = {(r["path"], r["kind"], r["size"]) for r in index.open_index(tmp_path / "walked.sqlite").walk("/")
              if not r["path"].startswith("/$")}
    assert planned == walked


def test_xfs_planner_prefetches_inode_chunks(multi_fs_image, range_server, tmp_path):
    """After the XFS planner, the directory walk should need (almost) no further requests."""
    disk, volume = _open(range_server, multi_fs_image, tmp_path, VOLUMES["xfs"])
    assert volume.fs.sb.sb_agcount >= 4
    index._xfs_prefetch(volume, disk, volume.fs, lambda *_: None)
    before = disk.stats.requests
    index._walk(volume.fs.root, index.Index(tmp_path / "x.sqlite"), lambda *_: None, kind_of=index._generic_kind)
    assert disk.stats.requests - before <= 2


def test_diff_volumes(multi_fs_image, tmp_path, monkeypatch, capsys):
    import json

    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    cli.main(["add", "m", str(multi_fs_image)])
    capsys.readouterr()
    cli.main(["diff", "m", "m", "-a", "0", "-b", "0", "--json"])
    assert json.loads(capsys.readouterr().out) == []
    cli.main(["diff", "m", "m", "-a", "0", "-b", "2", "--json"])
    changes = {c["path"]: c["change"] for c in json.loads(capsys.readouterr().out)}
    assert changes["/$MFT"] == "added"  # only on the NTFS volume
    assert "removed" in changes.values()  # ext's lost+found

    cli.main(["diff", "m", "m", "-a", "0", "-b", "2", "--json", "--only", "added"])
    assert {c["change"] for c in json.loads(capsys.readouterr().out)} == {"added"}
