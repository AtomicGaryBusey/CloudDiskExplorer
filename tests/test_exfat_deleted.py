"""Deleted exFAT directories (cdexp/exfat.py, index._build_exfat): entered while their clusters are free, named when
a live directory now starts at their first cluster (a move, or the Recycle Bin), never counted as directory loops, and
reachable by @ref in the GUI. The volume is macOS's own exFAT driver's (tests/fixtures/make-exfat-deleted-dirs.sh)."""

import json
from pathlib import Path
from urllib.parse import unquote

import pytest

from cdexp import cli
from cdexp.disk import get_volume
from cdexp.blob import LocalDisk
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def image(tmp_path):
    path = tmp_path / "exfat-deleted.img"
    fixturecopy.unpack(FIXTURES / "exfat-deleted-dirs.img.gz", path)
    return path


def _paths(capsys, image, *extra) -> list:
    cli.main(["find", str(image), "*", *extra])
    return [line.split("  /", 1)[1].rsplit("  @", 1)[0] for line in capsys.readouterr().out.splitlines()
            if "  /" in line and "/._" not in line]


def test_a_deleted_tree_is_entered_and_read(env, image, capsysbinary, record_property):
    from cdexp import validation

    cli.main(["find", str(image), "*", "--deleted-only"])
    found = [line.split("  /", 1)[1].rsplit("  @", 1)[0] for line in capsysbinary.readouterr().out.decode().splitlines()
             if "  /" in line and "/._" not in line]
    want = ["gone dir", "gone dir/a gone file.txt", "gone dir/inner", "gone dir/inner/deep.txt", "moving dir"]
    validation.record(record_property, "deleted names found against the names deleted", set(want), set(found))
    assert found == want
    cli.main(["cat", str(image), "/gone dir/a gone file.txt"])
    cli.main(["cat", str(image), "/gone dir/inner/deep.txt"])
    assert capsysbinary.readouterr().out == b"gone file contents\ninner\n"
    cli.main(["stat", str(image), "/gone dir"])
    assert "read from its free clusters" in capsysbinary.readouterr().out.decode()


def test_a_moved_directory_is_named_not_a_loop(env, image, capsys):
    cli.main(["index", str(image)])
    err = capsys.readouterr().err
    assert "directory loops" not in err                          # the live copy was skipped as one before
    assert "target/moving dir/m.txt" in _paths(capsys, image)
    cli.main(["ls", str(image), "/moving dir"])
    out = capsys.readouterr()
    assert out.out == "" and "a live directory starts there now: /target/moving dir" in out.err
    cli.main(["stat", str(image), "/moving dir"])
    assert "first cluster in use again; a live directory starts there now: /target/moving dir" in \
        capsys.readouterr().out


def test_a_deleted_file_whose_clusters_are_in_use_again_is_not_read(env, image, tmp_path, capsys):
    vol = get_volume(LocalDisk(str(image)), "0")
    fs = vol.fs
    gone = next(e for e in fs.directory(next(d for d in fs.directory(None) if d.name == "gone dir"))
                if e.name == "a gone file.txt")
    data = bytearray(image.read_bytes())
    bitmap = fs.cluster_offset(fs._bitmap_at[0])
    index = gone.first_cluster - 2
    data[bitmap + index // 8] |= 1 << (index % 8)               # another file has that cluster now
    edited = tmp_path / "reused.img"
    edited.write_bytes(data)
    cli.main(["stat", str(edited), "/gone dir/a gone file.txt"])
    assert "clusters in use again" in capsys.readouterr().out
    # the error names the cluster and what holds it now (in the exit's message since 2c948f4, not on stderr before it)
    with pytest.raises(SystemExit, match=f"cluster {gone.first_cluster} is in use again .*; its clusters are"):
        cli.main(["cat", str(edited), "/gone dir/a gone file.txt"])


def test_gui_ls_by_ref_and_the_reason(server, image):
    server.json("POST", "/api/disks", {"name": "x", "url": str(image)}, expect=201)
    job = server.json("POST", vol_url("x", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    moved = server.json("GET", vol_url("x", "0", "entry", path="/moving dir"))
    assert moved["exfat_recovery"] == {"cluster": moved["exfat_recovery"]["cluster"],
                                       "contents": "first cluster in use again", "now_at": "/target/moving dir"}
    response, raw = server.request("GET", vol_url("x", "0", "ls", path=f"@{moved['ref']}"))
    assert response.status == 200 and json.loads(raw) == []
    assert unquote(response.getheader("X-Cdexp-Note")) == ("a deleted directory whose first cluster is in use again; "
                                                           "a live directory starts there now: /target/moving dir")
    gone = server.json("GET", vol_url("x", "0", "entry", path="/gone dir"))
    names = {e["name"] for e in server.json("GET", vol_url("x", "0", "ls", path=f"@{gone['ref']}"))}
    assert {"a gone file.txt", "inner"} <= names
