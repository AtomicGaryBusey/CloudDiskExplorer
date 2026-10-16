"""A ReFS volume formatted on Windows Server 2019 (3.4), mounted again there, then upgraded by Server 2025 (3.14):
tests/fixtures/refs-upgrade/, made by tests/azure/seed-refs-upgrade.ps1 (the three stages are copies of one VHD,
with Windows' log of each step). What it shows: the volume information's second time is the last mount; the
creation time never changes; the backup of the volume information (cluster 35) is rewritten on each mount; an
upgrade rewrites the boot record's version but not the backup boot record's, and leaves the earlier version in the
backup of the volume information."""

import json
import lzma
from pathlib import Path

import pytest

from cdexp import cli
from cdexp.disk import volumes
from cdexp.refs.check import run
from cdexp.refs.fs import ROOT
from test_gui import env, server  # noqa: F401 (fixtures)

HERE = Path(__file__).parent / "fixtures" / "refs-upgrade"
STAGES = ("stage0-formatted", "stage1-remounted", "stage2-upgraded")


@pytest.fixture(scope="module")
def stages(tmp_path_factory):
    out = tmp_path_factory.mktemp("refs-upgrade")
    paths = {}
    for name in STAGES:
        paths[name] = out / f"{name}.vhd"
        paths[name].write_bytes(lzma.decompress((HERE / f"{name}.vhd.xz").read_bytes()))
    return paths


def _log(stage):
    return json.loads((HERE / f"log-{stage}.json").read_text(encoding="utf-8"))


def _check(path):
    vol = next(v for v in volumes(cli.open_any(str(path))) if v.fs_type == "refs")
    return vol, run(vol.fs)


def test_hashes_match_windows(stages):
    import hashlib

    windows = _log("2025")["hashes"]
    for name, path in stages.items():
        assert hashlib.sha256(path.read_bytes()).hexdigest().upper() == windows[f"{name}.vhd"]


def test_last_mount_and_creation_times(stages):
    log = _log("2019")
    lines = {name: _check(path)[1][0]["volume information"] for name, path in stages.items()}
    created = {line.split("created ")[1].split(",")[0] for line in lines.values()}
    assert created == {"2026-10-16T00:05:37.417385Z"}   # between Format-Volume's start and end, never rewritten
    assert log["format_start"] < "2026-10-16T00:05:37.417385Z" < log["format_end"]
    mounted = {name: line.split("last mounted ")[1].split(" ")[0] for name, line in lines.items()}
    assert mounted["stage0-formatted"] < log["format_end"]                       # the format's own mount
    assert log["mount2"] < mounted["stage1-remounted"] < log["dismount2"]        # the remount on 2019
    event = _log("2025")["event_138"]   # Windows' event of the 2025 mount (the seed script calls the key "events")
    assert event.startswith(mounted["stage2-upgraded"][:19]) and " 138 " in event


def test_backup_of_the_volume_information(stages):
    backups = {name: _check(path)[1][0]["volume information"].split("the backup (cluster 35): versions ")[1][:12]
               for name, path in stages.items()}
    assert backups == {"stage0-formatted": "3.4 and 0.0,", "stage1-remounted": "3.4 and 3.4,",
                       "stage2-upgraded": "3.14 and 3.4"}


def test_upgrade_is_a_note_not_damage(stages):
    for name, path in stages.items():
        vol, (coverage, findings) = _check(path)
        if name != "stage2-upgraded":
            assert findings == [] and coverage["boot"].endswith("backup identical")
            continue
        assert vol.fs.describe().startswith("ReFS 3.14")
        assert coverage["boot"].endswith("backup differs (only in the version it names: ReFS 3.4)")
        assert [(f["check"], f["severity"]) for f in findings] == [("volume information", "note")]
        assert "upgraded in place to ReFS 3.14 from 3.4" in findings[0]["detail"]


def test_files_written_at_each_stage(stages):
    expected = {"stage0-formatted": {"a-2019-first.txt"},
                "stage1-remounted": {"a-2019-first.txt", "b-2019-remount.txt"},
                "stage2-upgraded": {"a-2019-first.txt", "b-2019-remount.txt", "c-2025.txt"}}
    for name, path in stages.items():
        vol, _ = _check(path)
        names = {e.name for e in vol.fs.list(ROOT) if not e.name.startswith("System Volume")}
        assert names == expected[name]
    assert set(_log("2025")["files"]) >= expected["stage2-upgraded"]


def test_gui_check_volume_reports_the_upgrade(stages, env, server, tmp_path):  # noqa: F811
    """The GUI's Check volume… gives the same note and the same text, byte for byte, as the CLI."""
    import io
    from contextlib import redirect_stdout

    path = stages["stage2-upgraded"]
    server.json("POST", "/api/disks", {"name": "up", "url": str(path)}, expect=201)
    vol = next(v for v in server.json("GET", "/api/disks/up")["volumes"] if v["fs_type"] == "refs")
    job = server.json("POST", f"/api/disks/up/volumes/{vol['label']}/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    job = server.json("POST", f"/api/disks/up/volumes/{vol['label']}/analysis/check-volume", {}, expect=202)["job"]
    job = server.wait_job(job["id"], timeout=120)
    assert job["status"] == "done", job
    ticket = server.json("POST", f"/api/jobs/{job['id']}/result-ticket", {"format": "txt"}, expect=201)["ticket"]
    response, saved = server.request("GET", f"/api/jobs/{job['id']}/result/download?ticket={ticket}", token=False)
    assert response.status == 200
    assert b"upgraded in place to ReFS 3.14 from 3.4" in saved
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        cli.main(["check-volume", str(path)])
    assert saved == buffer.getvalue().encode()
