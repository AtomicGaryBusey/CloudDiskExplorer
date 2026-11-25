"""ReFS: recognized from its boot record; a volume whose metadata cannot be read says why (the reader itself:
test_refs_reader.py)."""

import json
import struct
import threading

import pytest

from cdexp import cli
from cdexp.gui.server import make_server
from cdexp.refs import RefsUnsupported, recognize

from test_gui import Client


def refs_image(path, major=3, minor=7, cluster=65536):
    boot = bytearray(512)
    boot[3:11] = b"ReFS\0\0\0\0"
    boot[0x10:0x14] = b"FSRS"
    struct.pack_into("<QII", boot, 0x18, 8192, 512, cluster // 512)
    boot[0x28], boot[0x29] = major, minor
    struct.pack_into("<Q", boot, 0x38, 0x1234ABCD5678EF00)
    path.write_bytes(bytes(boot) + bytes(4 << 20))
    return path


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def test_recognize(tmp_path):
    with open(refs_image(tmp_path / "r.img", 3, 14, 4096), "rb") as fh:
        found = recognize(fh)
    assert (found.version, found.cluster_size, found.serial) == ("3.14", 4096, 0x1234ABCD5678EF00)
    with open(tmp_path / "r.img", "r+b") as fh:
        fh.write(b"\0" * 16)
        assert recognize(fh) is None


def test_info_names_it_and_browsing_says_why_not(env, tmp_path, capsys):
    image = refs_image(tmp_path / "r.img")
    cli.main(["info", str(image)])
    out = capsys.readouterr().out
    assert "refs 3.7" in out and "ReFS 3.7, 64 KiB clusters, serial 1234abcd5678ef00: metadata unreadable" in out
    with pytest.raises(SystemExit):
        cli.main(["ls", str(image), "/"])
    assert "metadata unreadable (no readable superblock" in capsys.readouterr().err


def test_gui_describes_it(env, tmp_path):
    image = refs_image(tmp_path / "r.img")
    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    gui = Client(app.port, app.token)
    try:
        gui.json("POST", "/api/disks", {"name": "r", "url": str(image)}, expect=201)
        volume = gui.json("GET", "/api/disks/r")["volumes"][0]
        assert volume["fs_type"] == "refs" and volume["description"].startswith("ReFS 3.7")
        job = gui.json("POST", "/api/disks/r/volumes/0/index", {}, expect=202)["job"]
        done = gui.wait_job(job["id"])
        assert done["status"] == "error" and "metadata unreadable" in done["message"]
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.library.close()
