"""find's time ranges (--created-after/-before, --modified-after/-before; the API's created_after, ...)."""

import pytest

from cdexp import cli
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
from test_owner import _image

SEC = 1_000_000_000


def test_filter_keeps_entries_in_range():
    times = cli.find_times({"created_after": "2012-07-10T16:00:00Z", "modified_before": "2012-07-11T00:00:00+00:00"})
    after = times["btime"][0]
    assert times == {"btime": (after, None), "mtime": (None, after + 8 * 3600 * SEC)}
    keep = cli.find_filter(times=times)
    row = {"path": "/a", "kind": "file", "btime": after, "mtime": after}
    assert keep(row)
    assert not keep({**row, "btime": after - 1}) and not keep({**row, "mtime": after + 8 * 3600 * SEC})
    assert not keep({**row, "btime": None})                     # no such time: left out
    with pytest.raises(SystemExit, match="not an ISO 8601 time"):
        cli.find_times({"created_after": "yesterday"})


def test_cli_and_api(env, server, tmp_path, capsys):
    image = _image(tmp_path, "exfat.img.gz")
    cli.main(["find", "--no-deleted", str(image), "*"])
    every = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    cli.main(["find", "--no-deleted", "--created-after", "2100-01-01T00:00:00Z", str(image), "*"])
    out = capsys.readouterr()
    assert every and not out.out.strip() and "compared here as if UTC" in out.err
    cli.main(["find", "--no-deleted", "--created-before", "2100-01-01T00:00:00Z", str(image), "*"])
    kept = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert kept and set(kept) < set(every)                       # those without a created time are left out
    server.json("POST", "/api/disks", {"name": "t", "url": str(image)}, expect=201)
    job = server.json("POST", vol_url("t", "0", "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    assert server.json("GET", vol_url("t", "0", "find", pattern="*", created_after="2100-01-01T00:00:00Z")) == []
    server.json("GET", vol_url("t", "0", "find", pattern="*", modified_before="soon"), expect=400)
    assert {"find-times", "journal-under", "diff-roots"} <= set(server.json("GET", "/api/info")["features"])


def test_changed_times(env, server, tmp_path):
    """The cdexp MCP server's round 21: a ctime filter (the inode change time, the MFT entry's modified time), the
    time a timestamp forger who sets the others often leaves."""
    times = cli.find_times({"changed_after": "2012-07-10T16:00:00Z"})
    assert list(times) == ["ctime"]
    keep = cli.find_filter(times=times)
    row = {"path": "/a", "kind": "file", "ctime": times["ctime"][0], "mtime": 0, "btime": 0}
    assert keep(row) and not keep({**row, "ctime": times["ctime"][0] - 1}) and not keep({**row, "ctime": None})
    args = cli.build_parser().parse_args(["find", "d", "*", "--changed-after", "2012-07-10", "--changed-before",
                                          "2012-07-11"])
    assert (args.changed_after, args.changed_before) == ("2012-07-10", "2012-07-11")
    image = _image(tmp_path, "exfat.img.gz")
    server.json("POST", "/api/disks", {"name": "t", "url": str(image)}, expect=201)
    job = server.json("POST", vol_url("t", "0", "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    assert server.json("GET", vol_url("t", "0", "find", pattern="*", changed_after="2000-01-01T00:00:00Z")) == []
    server.json("GET", vol_url("t", "0", "find", pattern="*", changed_before="soon"), expect=400)
    assert "find-changed" in server.json("GET", "/api/info")["features"]
