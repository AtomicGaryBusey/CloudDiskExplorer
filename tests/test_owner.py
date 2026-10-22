"""Which file's data is at a byte offset (cdexp/owner.py; cdexp owner and the owner analysis)."""

import argparse
import gzip
import json
from pathlib import Path

import pytest

from cdexp import cli, files, owner
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"


def _image(tmp_path, name):
    path = tmp_path / name.replace(".gz", "")
    path.write_bytes(gzip.decompress((FIXTURES / name).read_bytes()))
    return path


def _rows(capsys, *args) -> list:
    cli.main(["owner", "--format", "json", *map(str, args)])
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


def _session(image):
    return cli.Session(argparse.Namespace(disk=str(image), volume="auto"))


def test_exfat_files_fragments_and_the_rest(env, tmp_path, capsys):
    image = _image(tmp_path, "exfat.img.gz")
    session = _session(image)
    _, runs, unit = files.open_entry(session.volume, session.index.lookup("/frag-a.bin"))
    second = runs[1][0] * unit + 5                    # the second fragment: the file's second run
    stale = session.volume.fs.cluster_offset(624) + 10   # a deleted file's cluster a live file has now
    session.close()
    rows = _rows(capsys, image, second, "0x100", stale)
    assert rows[0]["path"] == "/frag-a.bin" and rows[0]["offset_in_file"] == runs[0][1] * unit + 5
    assert rows[1]["path"] is None and rows[1]["note"].startswith("before the cluster heap")
    both = {r["path"]: r for r in rows[2:]}
    assert set(both) == {"/extended.bin", "/staging/stale.bin"}
    assert both["/staging/stale.bin"]["deleted"] and both["/staging/stale.bin"]["claimed"]
    assert not both["/extended.bin"]["deleted"] and "given to the live file since" in both["/extended.bin"]["note"]


def test_every_byte_named_is_that_files_byte(env, tmp_path, capsys):
    image = _image(tmp_path, "ntfs-meta.img.gz")
    session = _session(image)
    entry = session.index.lookup("/slack.bin")
    fh, runs, unit = files.open_entry(session.volume, entry)
    probe = runs[0][0] * unit + 1000
    fh.seek(1000)
    expected = fh.read(1)
    mft = files.open_entry(session.volume, session.index.lookup("/$MFT"))[1][0][0] * unit
    record = session.index.lookup("/ea.txt")["ref"]
    session.close()
    rows = _rows(capsys, image, probe, mft + record * 1024 + 10)
    assert rows[0]["path"] == "/slack.bin" and rows[0]["offset_in_file"] == 1000
    assert image.read_bytes()[probe:probe + 1] == expected         # the volume starts the image here
    assert rows[1]["path"] == "/$MFT" and rows[1]["mft_record"] == record and rows[1]["mft_record_is"] == "/ea.txt"


def test_disk_offsets_and_the_table_is_kept(env, fat_image, capsys):
    session = _session(fat_image)
    start, size = session.volume.offset, session.volume.size
    table = owner.table_path(session.index)
    session.close()
    assert start > 0
    at = fat_image.read_bytes().index(b"hello from fat\n")     # found in the disk's bytes, not through cdexp
    rows = _rows(capsys, fat_image, "--disk-offset", at + 3)
    assert rows[0]["path"] == "/Windows/System32/hello.txt" and rows[0]["offset_in_file"] == 3
    assert rows[0]["disk_offset"] == start + rows[0]["offset"]
    built = table.stat().st_mtime_ns
    assert _rows(capsys, fat_image, 0)[0]["note"].startswith("before the data area")
    assert table.stat().st_mtime_ns == built                          # read again, not built again
    with pytest.raises(SystemExit, match="outside volume"):
        cli.main(["owner", str(fat_image), "--disk-offset", "0"])
    with pytest.raises(SystemExit, match="past the end"):
        cli.main(["owner", str(fat_image), str(size)])
    with pytest.raises(SystemExit, match="must be a number"):
        cli.main(["owner", str(fat_image), "12x"])


def test_gui_analysis(server, tmp_path):
    image = _image(tmp_path, "exfat.img.gz")
    server.json("POST", "/api/disks", {"name": "x", "url": str(image)}, expect=201)
    job = server.json("POST", vol_url("x", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    server.json("POST", vol_url("x", "0", "analysis/owner"), {"offsets": []}, expect=400)
    job = server.json("POST", vol_url("x", "0", "analysis/owner"), {"offsets": ["0x100", 20000000]}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    page = server.json("GET", f"/api/jobs/{job['id']}/result?limit=10")
    assert [r["offset"] for r in page["rows"]] == [256, 20000000] and "free" in page["rows"][1]["note"]
    assert "owner" in server.json("GET", "/api/info")["features"]


def test_ntfs_directory_index_and_streams(env, tmp_path, capsys):
    import sqlite3

    image = _image(tmp_path, "ntfs-meta.img.gz")
    session = _session(image)
    table = owner.build(session.volume, session.index)
    session.close()
    with sqlite3.connect(table) as db:
        starts = dict(db.execute("SELECT stream, start FROM extents WHERE stream != ''"))
    rows = _rows(capsys, image, starts["$I30"] + 8, starts["$SDS"])
    assert rows[0]["stream"] == "$I30" and rows[0]["offset_in_file"] == 8
    assert rows[1]["path"] == "/$Secure" and rows[1]["stream"] == "$SDS" and rows[1]["offset_in_file"] == 0
