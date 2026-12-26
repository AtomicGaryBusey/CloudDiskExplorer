"""A client of the GUI's API can tell that a volume was indexed again, by whichever program (the MCP server, 2026-12-25: what
it had estimated from an index stood after the command line had built that index again)."""

import json
from pathlib import Path

import pytest

from cdexp import cli, index
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def two(server, tmp_path):  # noqa: F811
    import gzip

    for name in ("a", "b"):
        path = tmp_path / f"{name}.img"
        path.write_bytes(gzip.decompress((FIXTURES / "fat32-names.img.gz").read_bytes()))
        server.json("POST", "/api/disks", {"name": name, "url": str(path)}, expect=201)
    return server


def _volume(server, name) -> dict:  # noqa: F811
    return server.json("GET", f"/api/disks/{name}")["volumes"][0]


def _indexed(server, name) -> str:  # noqa: F811
    job = server.json("POST", vol_url(name, _volume(server, name)["label"], "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    return _volume(server, name)["index_build"]


def _diff(server, label, **options) -> dict:  # noqa: F811
    job = server.json("POST", vol_url("a", label, "analysis/diff"), {"other_disk": "b", "other_volume": label, **options},
                      expect=202)["job"]
    done = server.wait_job(job["id"])
    assert done["status"] == "done", done
    return server.json("GET", f"/api/jobs/{job['id']}/result")["summary"]


def test_the_command_lines_build_of_an_index_is_seen_in_the_api(two, capsys):
    label = _volume(two, "a")["label"]
    assert "index_build" not in _volume(two, "a")
    a, b = _indexed(two, "a"), _indexed(two, "b")
    assert a and b and a != b                                               # the same volume, built twice in a second
    two.json("GET", vol_url("a", label, "ls", path="/"))                 # the server holds the first one open
    for options in ({"hash_estimate": True}, {}):
        assert _diff(two, label, **options)["index_builds"] == {"a": a, "b": b}
    assert _volume(two, "a")["index_build"] == a                            # reading it changes nothing
    cli.main(["index", "a"])
    capsys.readouterr()
    again = _volume(two, "a")["index_build"]
    assert again not in (a, b, None) and _volume(two, "b")["index_build"] == b
    for options in ({"hash_estimate": True}, {}):
        assert _diff(two, label, **options)["index_builds"] == {"a": again, "b": b}


def test_an_index_from_before_there_was_an_id_gives_its_time():
    assert index.build_of({"built_at": "1766700000"}) == "time-1766700000"
    assert index.build_of({"built_at": "1766700000", "build_id": "ab"}) == "ab" and index.build_of({}) is None
    assert json.dumps(index.build_of({})) == "null"
