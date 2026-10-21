"""Floppy disk images: raw sector dumps of FAT12 floppies (.img, .ima, .vfd, .flp), with no partition table.

Fixtures from tests/fixtures/make-floppy.sh (macOS hdiutil/newfs_msdos): a 1.44 MB and a 720 KB FAT12 floppy,
label FLOPPY, with long file names and a 216 KB file spanning many clusters. They open as a whole-disk FAT
volume through the same path as any raw image; the volume label is not listed as a file. Container formats
(ImageDisk, TeleDisk, HFE and others) are not supported yet (TODO.md).
"""

import gzip
import hashlib
from pathlib import Path

import pytest

from cdexp import cli, files, index
from cdexp.disk import get_volume, volumes

from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"

CONTENT = {"/README.TXT": b"hello from a floppy\r\n", "/A long file name.txt": b"long name\r\n",
           "/DOCS/NOTES.TXT": "".join(f"line {i:05d} of the notes\r\n" for i in range(9000)).encode(),
           "/DOCS/Grüße.txt": b"gruesse\r\n"}


def _image(tmp_path, size: int, suffix: str = ".img"):
    path = tmp_path / f"floppy-{size}{suffix}"
    path.write_bytes(gzip.decompress((FIXTURES / f"floppy-{size}.img.gz").read_bytes()))
    return path


@pytest.mark.parametrize("size,suffix", [(1440, ".img"), (720, ".vfd")])
def test_floppy_opens_as_a_whole_disk_fat12_volume(size, suffix, env, tmp_path):  # noqa: F811
    path = _image(tmp_path, size, suffix)
    assert path.stat().st_size == size * 1024
    disk = cli.open_any(str(path))
    vols = volumes(disk)
    assert [(v.label, v.fs_type, v.offset) for v in vols] == [("0", "fat", 0)]
    volume = get_volume(disk, "0")
    db = tmp_path / "index.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    idx = index.open_index(db)
    for p, content in CONTENT.items():
        entry = idx.lookup(p)
        assert entry is not None, f"{p!r} missing"
        assert b"".join(files.stream(volume, disk, entry)) == content, p
    root = {row["name"] for row in idx.children("/") if not row["deleted"]}
    assert "FLOPPY" not in root and not any(n.startswith("._") for n in root)
    # The image maker removed macOS's ._ files: they are listed as deleted, as FAT keeps them.
    assert all(row["deleted"] for row in idx.children("/") if row["name"].startswith("._"))


def test_gui_reads_a_floppy(env, server, tmp_path):  # noqa: F811
    path = _image(tmp_path, 1440)
    server.json("POST", "/api/disks", {"name": "floppy", "url": str(path)}, expect=201)
    layout = server.json("GET", "/api/disks/floppy")
    assert [(v["label"], v["fs_type"]) for v in layout["volumes"]] == [("0", "fat")]
    job = server.json("POST", "/api/disks/floppy/volumes/0/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    names = {row["name"] for row in server.json("GET", vol_url("floppy", "0", "ls", path="/DOCS"))}
    assert names >= {"NOTES.TXT", "Grüße.txt"}
    response, raw = server.request("GET", vol_url("floppy", "0", "download", path="/DOCS/NOTES.TXT"))
    assert response.status == 200 and hashlib.sha256(raw).digest() == hashlib.sha256(CONTENT["/DOCS/NOTES.TXT"]).digest()
