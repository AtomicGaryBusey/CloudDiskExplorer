"""A local image that is written to while the GUI's server has it open, as the disk of a running virtual machine is: its jobs
use the index that is in use, and an index built from it then is not taken for one of the changed file (2026-12-29)."""

import gzip
import os
from pathlib import Path

import pytest

from cdexp import blob, cli, sourcereads
from test_account import source  # noqa: F401 (a fixture)
from test_gui import env, server, vol_url  # noqa: F401

FIXTURE = Path(__file__).parent / "fixtures" / "ufs1.img.gz"


def _touched(path):
    os.utime(path, ns=(1, 1_000_000_000))


def _longer(path):
    with open(path, "ab") as out:
        out.write(bytes(1 << 20))


def _rewritten(path):
    """As many bytes as before, with one text of a file changed: what is read then is what is there then."""
    data = path.read_bytes()
    at = data.index(b"hello")
    with open(path, "r+b") as out:
        out.seek(at)
        out.write(b"HELLO")
    os.utime(path, ns=(1, 2_000_000_000))


@pytest.mark.parametrize("change", [_touched, _longer, _rewritten])
def test_jobs_on_an_image_that_changed_give_their_rows(env, server, tmp_path, change):  # noqa: F811
    path = tmp_path / "disk.img"
    path.write_bytes(gzip.decompress(FIXTURE.read_bytes()))
    cli.main(["add", "near", str(path)])
    label = next(v["label"] for v in server.json("GET", "/api/disks/near")["volumes"] if v["fs_type"])

    def job(what, body):
        return server.wait_job(server.json("POST", vol_url("near", label, what), body, expect=202)["job"]["id"])

    def rows(kind, body):
        done = job(f"analysis/{kind}", body)
        assert done["status"] == "done", done["message"]
        page = server.json("GET", f"/api/jobs/{done['id']}/result?limit=1000")
        return page["rows"], page["summary"].get("source_changed", False)

    assert job("index", {})["status"] == "done"
    asked = [("grep", {"text": ["x"]}), ("timeline", {})]
    before = [rows(*one) for one in asked]
    assert all(found and not changed for found, changed in before)
    change(path)
    assert [rows(*one) for one in asked] == [(found, True) for found, _changed in before]
    # an index built now is of what this server opened, and not taken by one that opens the changed file
    done = job("index", {"rebuild": True})
    assert done["status"] == "done" and done["message"].endswith(sourcereads.CHANGED_NOTE)
    assert [rows(*one) for one in asked] == [(found, True) for found, _changed in before]
    state = server.app.library.disk("near").volume(label)
    built = state.index_file()
    from cdexp.gui.state import index_is_complete
    assert index_is_complete(built, label, disk=state.disk_state.disk)
    again = cli.open_any(str(path))
    try:
        assert not index_is_complete(built, label, disk=again)
    finally:
        again.close()


def test_the_disk_itself_says_whether_its_source_changed(env, server, tmp_path):  # noqa: F811
    """For what runs no job: a listing, a file read, a client's own record of a range (the MCP session's ask, 2026-12-29)."""
    path = tmp_path / "disk.img"
    path.write_bytes(gzip.decompress(FIXTURE.read_bytes()))
    cli.main(["add", "near", str(path)])

    def said():
        return server.json("GET", "/api/disks/near/source")

    assert said() == {"source_changed": None} and server.app.library.opened("near") is None     # not opened for it
    assert server.json("GET", "/api/disks/near")["source_changed"] is False and said() == {"source_changed": False}
    _touched(path)
    assert said() == {"source_changed": True} and server.json("GET", "/api/disks/near")["source_changed"] is True
    server.app.refresh_disk("near")                                     # opened again, as it is now
    assert server.json("GET", "/api/disks/near")["source_changed"] is False
    there = server.app.library.opened("near").disk
    away = path.with_name("away.img")
    there.cdexp_sources = [f"{away}|1|1"]                               # a file that cannot be looked at
    assert said() == {"source_changed": None}
    for unknown in ([], [None], [lambda: "x"], ["a remote file whose reader is not found"]):
        there.cdexp_sources = unknown
        assert said() == {"source_changed": None}
    assert server.json("GET", "/api/disks/nowhere/source", expect=404)["code"] == "no_disk"


def test_a_remote_disk_says_it_after_a_read_that_found_it(source):  # noqa: F811
    far = cli.open_any(source.url)
    try:
        source.asked.clear()
        assert sourcereads.of_disk(far) is False and not source.asked       # it asks for nothing
    finally:
        far.close()
    far = blob.RemoteDisk(source.url)
    try:
        assert not sourcereads.of_disk(far)
        far.etag_header = '"another"'
        whole = far._sent

        def sent(*args, **options):
            answer = whole(*args, **options)
            answer.headers["ETag"] = '"one"'
            return answer
        far._sent = sent
        with pytest.raises(blob.RemoteError, match="changed since it was opened"):
            far.pread(512, 0)
        assert sourcereads.of_disk(far) is True
    finally:
        far.close()
    again = cli.open_any(source.url)
    try:
        assert sourcereads.of_disk(again) is False                          # the one opened now did not
    finally:
        again.close()
