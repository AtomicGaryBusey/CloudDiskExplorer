"""A directory's unnamed $DATA attribute: NTFS never creates one, Windows never shows one, and chkdsk accepts it,
so it hides data (Cheong Kai Wee, "Analysis of hidden data in the NTFS file system", 2006). Before, Cloud Disk
Explorer did not see it either. The tests add one to a directory of an ntfs-3g volume, as a disk editor would.
"""

import csv
import gzip
import io
import json
import struct
import threading
from contextlib import redirect_stdout
from pathlib import Path

import pytest
from dissect.ntfs import NTFS

from cdexp import cli
from cdexp.gui.server import make_server

from test_gui import Client
import fixturecopy

FIX = Path(__file__).parent / "fixtures"
HIDDEN = b"hidden in the unnamed $DATA of a directory\n"


def inject_dir_data(image: Path, directory: str, payload: bytes) -> None:
    """Insert a resident unnamed $DATA attribute into a directory's MFT record (fixups included)."""
    with open(image, "r+b") as fh:
        fs = NTFS(fh)
        segment = fs.mft.get(directory).segment
        size = fs._record_size
        position = fs.mft.get(0).dataruns()[0][0] * fs.cluster_size + segment * size
        fh.seek(position)
        raw = bytearray(fh.read(size))
        usa_offset, usa_count = struct.unpack_from("<HH", raw, 4)
        usn = bytes(raw[usa_offset:usa_offset + 2])
        for i in range(1, usa_count):  # undo the fixups
            assert raw[i * 512 - 2:i * 512] == usn
            raw[i * 512 - 2:i * 512] = raw[usa_offset + 2 * i:usa_offset + 2 * i + 2]
        used, allocated = struct.unpack_from("<II", raw, 0x18)
        next_id = struct.unpack_from("<H", raw, 0x28)[0]
        offset = struct.unpack_from("<H", raw, 0x14)[0]
        while struct.unpack_from("<I", raw, offset)[0] < 0x80:
            offset += struct.unpack_from("<I", raw, offset + 4)[0]
        value = payload + b"\0" * (-len(payload) % 8)
        attribute = struct.pack("<IIBBHHHIHBB", 0x80, 24 + len(value), 0, 0, 0x18, 0, next_id, len(payload), 0x18,
                                0, 0) + value
        assert used + len(attribute) <= allocated
        raw[offset:used + len(attribute)] = attribute + raw[offset:used]
        struct.pack_into("<I", raw, 0x18, used + len(attribute))
        struct.pack_into("<H", raw, 0x28, next_id + 1)
        for i in range(1, usa_count):  # redo them
            raw[usa_offset + 2 * i:usa_offset + 2 * i + 2] = raw[i * 512 - 2:i * 512]
            raw[i * 512 - 2:i * 512] = usn
        fh.seek(position)
        fh.write(raw)


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("dirdata") / "ntfs.img"
    with gzip.open(FIX / "ntfs-slack.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    inject_dir_data(path, "/other", HIDDEN)
    return path


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def _out(args) -> str:
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        cli.main(args)
    return buffer.getvalue()


def test_the_cli_sees_reads_and_exports_it(env, image, tmp_path, capsysbinary):
    assert "$DATA (directory)    43 bytes in an unnamed $DATA attribute" in _out(["stat", str(image), "/other"])
    found = _out(["find", str(image), "*", "--with", "dir-data"])
    assert [line.split()[-1] for line in found.splitlines()] == ["/other"]
    with pytest.raises(SystemExit, match=r"is a directory; it has an unnamed \$DATA attribute"):
        cli.main(["cat", str(image), "/other"])
    capsysbinary.readouterr()
    cli.main(["cat", str(image), "/other::$DATA"])
    assert capsysbinary.readouterr().out == HIDDEN
    report = json.loads(_out(["check-volume", str(image), "--json"]))
    assert report["coverage"]["dirdata"] == "1 directories with an unnamed $DATA attribute"
    assert [(f["check"], f["path"]) for f in report["findings"]] == [("dirdata", "/other")]
    out = tmp_path / "export"
    cli.main(["cp", str(image), "/other", "-r", "-o", str(out)])
    assert (out / "other[$DATA]").read_bytes() == HIDDEN
    with open(out / "cdexp-manifest.csv", encoding="utf-8") as written:
        rows = list(csv.DictReader(written))
    row = next(r for r in rows if r["path"].endswith("::$DATA"))
    assert row["path"] == "/other::$DATA" and "hidden data" in row["notes"]


def test_stat_names_it(env, image, capsys):
    from cdexp import ntfsmeta

    cli.main(["index", str(image)])
    capsys.readouterr()
    session = cli.Session(type("A", (), {"disk": str(image), "volume": "auto", "rebuild": False})())
    row = session.entry("/other")
    assert ntfsmeta.details(session.volume.fs, row)["dir_data"] == len(HIDDEN)
    session.close()


def test_the_gui_shows_downloads_and_exports_it(env, image, tmp_path):
    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    gui = Client(app.port, app.token)
    try:
        gui.json("POST", "/api/disks", {"name": "d", "url": str(image)}, expect=201)
        gui.wait_job(gui.json("POST", "/api/disks/d/volumes/0/index", {}, expect=202)["job"]["id"])
        assert gui.json("GET", "/api/disks/d/volumes/0/entry?path=/other")["ntfs"]["dir_data"] == len(HIDDEN)
        assert [e["path"] for e in gui.json("GET", "/api/disks/d/volumes/0/find?with=dir-data")] == ["/other"]
        ticket = gui.json("POST", "/api/disks/d/volumes/0/download-ticket", {"path": "/other", "variant": "dir-data"},
                          expect=201)["ticket"]
        response, raw = gui.request("GET", f"/api/disks/d/volumes/0/download?ticket={ticket}", token=False)
        assert response.status == 200 and raw == HIDDEN
        out = tmp_path / "gui-export"
        job = gui.json("POST", "/api/disks/d/volumes/0/export", {"paths": ["/other"], "output": str(out)},
                       expect=202)["job"]
        assert gui.wait_job(job["id"])["status"] == "done"
        assert (out / "other[$DATA]").read_bytes() == HIDDEN
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.library.close()


def test_find_filters_on_the_command_line(image, env):
    """find --deleted-only, --under, --kind and --exclude, on a real NTFS image."""
    every = _out(["find", str(image), "*"]).splitlines()
    gone = _out(["find", str(image), "*", "--deleted-only"]).splitlines()
    assert gone and all("@" in line for line in gone) and len(gone) < len(every)
    folders = _out(["find", str(image), "*", "--kind", "dir"]).splitlines()
    assert folders and all(line.startswith("d") for line in folders)
    under = _out(["find", str(image), "*", "--under", "/OTHER"]).splitlines()   # NTFS: any case
    assert under and all(" /other/" in line for line in under)
    rest = _out(["find", str(image), "*", "--exclude", "/other*"]).splitlines()
    assert not any(" /other" in line for line in rest) and len(rest) == len(every) - len(under) - 1


def test_tail_of_a_directorys_data_is_its_end_and_the_suffix_any_case(env, image, capsysbinary):
    """The engineering review's D-708 (2026-12-15): --tail of an attribute took the entry's size (0 for a directory),
    so `cat /other::$DATA --tail 7` gave its first 7 bytes as its last; and '/other::$data' found the stream, then
    was answered as a directory, the suffix compared case-sensitively."""
    capsysbinary.readouterr()
    cli.main(["cat", str(image), "/other::$DATA", "--tail", "7"])
    assert capsysbinary.readouterr().out == HIDDEN[-7:]
    cli.main(["cat", str(image), "/other::$data"])
    assert capsysbinary.readouterr().out == HIDDEN
