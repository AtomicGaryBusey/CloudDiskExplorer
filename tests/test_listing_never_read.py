"""An index says when what the list of files is made from (folders, inodes, maps, the MFT) lies on sectors that the image's
acquisition could not read: nothing else did, and a folder that reads as zeros can look like an empty one."""

import argparse
import contextlib
import json
import shutil
import sqlite3

import fixturecopy
import pytest
from test_gui import env, server, vol_url  # noqa: F401  (fixtures)
from test_not_replayed import _raw
from test_never_read import EWF, recorded, with_errors  # noqa: F401

from cdexp import cli, files, neverread

START = "of what the list of files is made from, up to 512 of the bytes read for it lie on sectors the acquisition could not"


def _session(path):
    return cli.Session(argparse.Namespace(disk=str(path), volume="0"))


def _image(env, name):  # noqa: F811
    image = env / f"{name}.img"
    if name.endswith(("-v5", "-cut")):
        image.write_bytes(_raw(name))
    else:
        fixturecopy.unpack(next(EWF.parent.glob(f"{name}.img.?z")), image)
    return image


def _said(session) -> list[str]:
    return [p for p in session.index.problems() if p.startswith("of what the list")]


@pytest.mark.parametrize("name", ["ext4-metabg", "xfs-v5", "ntfs-slack", "f2fs-default", "ufs2"])
def test_a_lost_sector_under_the_list_is_said_and_one_under_a_file_is_not(env, recorded, name, monkeypatch):  # noqa: F811
    image = _image(env, name)
    asked = []
    listing = neverread.Listing.asked
    monkeypatch.setattr(neverread.Listing, "asked", lambda self, disk, at, n: (asked.append((at, n)), listing(self, disk, at, n)))
    recorded.lost[image.name] = [image.stat().st_size // 512 - 1]         # (so the list's reads are watched)
    session = _session(image)
    try:
        assert not _said(session) and session.index.meta()["never_read_bytes"] == "0"
        rows = session.index.db.execute("select * from entries where kind='file' and size>=512 and deleted=0").fetchall()
        places = [p[0] for row in rows if (p := files.placed(session.volume, row)) and p[0]]
    finally:
        session.close()
    monkeypatch.setattr(neverread.Listing, "asked", listing)
    of_list = neverread.Record(asked)
    # (None: the image's files are all in blocks that the list was read with)
    at = next((at for of_file in places for _, at, n in of_file
               if n >= 512 and not at % 512 and not list(of_list.within(at, 512))), None)
    assert at is not None or name in ("ext4-metabg", "xfs-v5")
    under = next(at for at, n in reversed(asked) if n >= 512 and not at % 512)
    for lost, said in ((at, False), (under, True)) if at is not None else ((under, True),):
        recorded.lost[image.name] = [lost // 512]
        shutil.rmtree(env / "cache", ignore_errors=True)
        session = _session(image)
        try:
            told = _said(session)
            if not said:
                assert told == []
            else:
                assert len(told) == 1 and told[0].startswith(START) and f"disk bytes {lost}-{lost + 511}" in told[0]
                assert "Files can be missing from it" in told[0]
                assert int(session.index.meta()["never_read_bytes"]) == 512
        finally:
            session.close()


def test_blocks_that_agree_with_their_checksums_are_not_lost(env, recorded):  # noqa: F811
    """On Btrfs: every sector is in the record here, and what is in them is what was written."""
    image = _image(env, "btrfs-two-copies")
    recorded.lost[image.name] = range(image.stat().st_size // 512)
    session = _session(image)
    try:
        assert not _said(session)
    finally:
        session.close()


def test_an_e01_with_a_lost_folder_says_it_at_every_door(env, server, capsys):  # noqa: F811
    source = EWF / "encase6-best.E01"
    session = _session(source)
    kind = session.volume.fs_type
    session.close()
    assert kind == "fat"
    lost = with_errors(source, env / "lost.E01", [(1, 40)])         # its FATs and the root directory
    cli.main(["index", str(lost)])
    out = capsys.readouterr()
    assert "warning: of what the list of files is made from, up to " in out.err
    assert int(json.loads(out.out)["never_read_bytes"]) >= 512
    cli.main(["info", str(lost)])
    assert "note: of what the list of files is made from" in capsys.readouterr().out
    server.json("POST", "/api/disks", {"name": "x", "url": str(lost)}, expect=201)
    job = server.json("POST", vol_url("x", "0", "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    volume, = [v for v in server.json("GET", "/api/disks/x")["volumes"] if v["label"] == "0"]
    assert volume["problems"][0].startswith("of what the list of files is made from")
    assert volume["never_read_bytes"] >= 512 and "index-never-read" in server.json("GET", "/api/info")["features"]


def test_what_a_journal_holds_is_still_said_first(env, recorded):  # noqa: F811
    image = _image(env, "ext4-cut")
    recorded.lost[image.name] = range(image.stat().st_size // 512)
    session = _session(image)
    try:
        first, second = session.index.problems()[:2]
        assert first.startswith("the journal needs recovery") and second.startswith("of what the list of files")
    finally:
        session.close()


def test_it_is_not_after_all_else_a_build_warns_of(env, recorded, monkeypatch):  # noqa: F811
    """Lists of problems show the first twenty."""
    from cdexp import index

    real = index._build_ext

    def noisy(volume, disk, made, log):
        for n in range(30):
            log(f"warning: odd {n}")
        return real(volume, disk, made, log)
    monkeypatch.setattr(index, "_build_ext", noisy)
    image = _image(env, "ext4-metabg")
    recorded.lost[image.name] = range(image.stat().st_size // 512)
    session = _session(image)
    try:
        problems = session.index.problems()
        assert problems[0].startswith("of what the list of files") and problems[1] == "odd 0" and len(problems) == 31
    finally:
        session.close()


@pytest.mark.parametrize("made, field", [("clean", 0), ("older", None)])
def test_an_index_that_did_not_look_is_told_from_one_that_found_none(env, server, capsys, made, field):  # noqa: F811
    lost = with_errors(EWF / "encase6-best.E01", env / "lost.E01", [(2800, 1)])        # under no folder and no FAT
    cli.main(["index", str(lost)])
    assert json.loads(capsys.readouterr().out)["never_read_bytes"] == "0"
    server.json("POST", "/api/disks", {"name": "x", "url": str(lost)}, expect=201)
    if server.json("GET", "/api/disks/x")["volumes"][0].get("indexed") is not True:
        job = server.json("POST", vol_url("x", "0", "index"), {}, expect=202)["job"]
        assert job is None or server.wait_job(job["id"])["status"] == "done"
    if made == "older":
        paths = list((env / "cache").rglob("*.sqlite"))
        assert paths
        for path in paths:
            with contextlib.closing(sqlite3.connect(path)) as db, db:
                db.execute("DELETE FROM meta WHERE key = 'never_read_bytes'")
    volume = server.json("GET", "/api/disks/x")["volumes"][0]
    assert volume["indexed"] is True and volume["never_read_bytes"] == field and "never_read_bytes" in volume
    cli.main(["info", str(lost)])
    assert ("this index was made before cdexp noted" in capsys.readouterr().out) is (field is None)


def test_an_image_that_records_no_such_sectors_has_no_field(env, server, capsys):  # noqa: F811
    source = EWF / "encase6-best.E01"
    server.json("POST", "/api/disks", {"name": "x", "url": str(source)}, expect=201)
    assert "never_read_bytes" not in server.json("GET", "/api/disks/x")["volumes"][0]
    job = server.json("POST", vol_url("x", "0", "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    assert "never_read_bytes" not in server.json("GET", "/api/disks/x")["volumes"][0]
    cli.main(["info", str(source)])
    assert "this index was made before" not in capsys.readouterr().out


def test_the_view_of_a_replayed_journal_counts_for_itself(env, recorded):  # noqa: F811
    """The view takes a block from its copy in the journal, so its list rests on nothing lost where the block's own
    place is, and the volume's as it lies does."""
    image = _image(env, "ext4-cut")

    def counts(lost):
        recorded.lost[image.name] = lost
        shutil.rmtree(env / "cache", ignore_errors=True)
        found = {}
        for label in ("0", "0@replayed"):
            session = cli.Session(argparse.Namespace(disk=str(image), volume=label))
            try:
                found[label] = int(session.index.meta()["never_read_bytes"])
                assert len(_said(session)) == bool(found[label])
                if label != "0":
                    size = session.volume.fs.block_size
                    copied = [block for block, _ in session.volume.fh.copies(0, session.volume.size)]
            finally:
                session.close()
        return found, [sector for block in copied for sector in range(block * size // 512, (block + 1) * size // 512)]
    found, homes = counts([image.stat().st_size // 512 - 1])
    assert found == {"0": 0, "0@replayed": 0} and homes
    found, _ = counts(homes)
    assert found["0"] > 0 and found["0@replayed"] == 0
