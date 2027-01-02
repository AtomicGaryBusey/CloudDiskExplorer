"""Google Cloud through a reader VM (cdexp/gcp.py): the gcp:// source end to end against a local reader
(cdexp/gcp_reader.py in place of the VM, a fake tunnel in place of IAP), and the `gcp open`/`close` rules
with gcloud replaced."""

import gzip
import io
import json
import os
import threading
from pathlib import Path

import pytest

from cdexp import cli, files, gcp, gcpmade, gcptls, index, placement, winpath
from cdexp.disk import get_volume, open_source
import fixturecopy
import gcpserver
import portable

FIXTURES = Path(__file__).parent / "fixtures"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
PROJECT, ZONE = "case-42", "europe-west1-b"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    return tmp_path


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("gcp") / "disk.img"
    with gzip.open(FIXTURES / "multi-fs.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


fake_cloud_extra: dict = {}


@pytest.fixture
def fake_cloud(env, image, monkeypatch):
    """gcloud replaced: a reader 'VM' is a local gcp_reader server over the fixture image."""
    servers, made, stopped, deleted = {}, [], [], []
    world = {
        "web-1-boot": {"kind": "disk", "name": "web-1-boot", "zone": ZONE, "sizeGb": 10, "state": "READY",
                       "instance": "web-1", "source": None, "created_by_cdexp": False},
        "nightly": {"kind": "snapshot", "name": "nightly", "id": "1234", "zone": None, "sourceZone": ZONE, "sizeGb": 10,
                    "state": "READY", "instance": "web-1", "source": "web-1-boot", "created_by_cdexp": False},
    }

    def find(target, project):
        if target not in world:
            raise gcp.GcpError("none")
        return world[target]

    def create_snapshot(disk, zone, project, log):
        made.append(disk)
        world["cdexp-snap"] = {**world["nightly"], "name": "cdexp-snap", "created_by_cdexp": True}
        return "cdexp-snap"

    by_id = image.parent / "by-id"
    by_id.mkdir(exist_ok=True)
    for name in ("google-evidence", "google-evidence-2"):
        if not (by_id / name).exists():
            try:
                (by_id / name).symlink_to(image)
            except OSError as exc:      # WinError 1314: no symbolic links without Developer Mode; a link will do
                if getattr(exc, "winerror", None) != 1314:
                    raise
                os.link(image, by_id / name)
    started, attached, released = [], [], []

    def start_reader(snapshot, zone, project, token, log, hours=8, spot=False, number=None):
        vm = f"cdexp-{snapshot}-{len(started) + 1}-vm"
        servers[vm], reader = gcpserver.serve(by_id, vm, token, project, zone, number=str(900 + len(started)))
        gcpmade.made("instances", vm, project, zone, reader.number)
        started.append((vm, hours, spot))
        return {"vm": vm, "disk": f"cdexp-{snapshot}-disk", "zone": zone, "device": "evidence",
                "expires": int(__import__("time").time() + hours * 3600), "spot": spot,
                "id": reader.number, "certificate": reader.certificate, "client": reader.client}

    def attach_to_reader(vm, snapshot, zone, project, device, log, number=None):
        attached.append((vm, snapshot, device))
        return f"cdexp-{snapshot}-disk2"

    class FakeTunnel:
        def __init__(self, vm, zone, project, timeout=240, log=None):
            self.port = servers[vm].server_address[1]
            self.closed = False

        def close(self):
            self.closed = True

    def stop_reader(vm, disk, zone, project, log):
        stopped.append((vm, disk))
        server = servers.pop(vm)
        server.shutdown()
        server.server_close()

    monkeypatch.setattr(gcp, "default_project", lambda: PROJECT)
    monkeypatch.setattr(gcp, "find", find)
    monkeypatch.setattr(gcp, "create_snapshot", create_snapshot)
    monkeypatch.setattr(gcp, "start_reader", start_reader)
    monkeypatch.setattr(gcp, "Tunnel", FakeTunnel)
    monkeypatch.setattr(gcp, "stop_reader", stop_reader)
    monkeypatch.setattr(gcp, "attach_to_reader", attach_to_reader)
    monkeypatch.setattr(gcp, "release_disk", lambda vm, disk, zone, project, log: released.append(disk))
    monkeypatch.setattr(gcp, "reader_running", lambda vm, zone, project: vm in servers)
    monkeypatch.setattr(gcp, "number_of_new_snapshot", lambda name, disk, number, project: "4242")
    fake_cloud_extra.update(started=started, attached=attached, released=released)
    monkeypatch.setattr(gcp, "delete_snapshot", lambda snapshot, project: deleted.append(snapshot))
    yield made, stopped, deleted
    for server in servers.values():
        server.shutdown()
        server.server_close()


def test_source_names():
    source = gcp.make_source(PROJECT, ZONE, "cdexp-x-vm", "evidence-2", "987")
    assert gcp.parse_full(source) == (PROJECT, ZONE, "cdexp-x-vm", "evidence-2", "987")
    assert gcp.parse_full(f"gcp://{PROJECT}/{ZONE}/vm-1") == (PROJECT, ZONE, "vm-1", "evidence", None)
    for bad in ("gcp://a/b", "gcp://A/b/c", "gcp://a/b/c/d", "gcp://a/b/c?x=1", "gcp://a/b/c/evidence?snapshot=x",
                "ebs://snap-1"):
        with pytest.raises(gcp.GcpError):
            gcp.parse(bad)


def test_open_read_every_file_and_close(fake_cloud, env):
    made, stopped, deleted = fake_cloud
    cli.gcp_open("nightly", "web", False, None, None, lambda *_: None)
    state = cli._gcp_state()["web"]
    assert made == [] and state["snapshot"] == "nightly" and state["zone"] == ZONE and not state["created_by_cdexp"]
    token_path = gcptls.reader_file(state["vm"])
    portable.assert_private(token_path)
    source = cli._load_sources()["web"]
    assert source == f"gcp://{PROJECT}/{ZONE}/{state['vm']}/evidence?snapshot=1234"
    kept = gcptls.load(PROJECT, ZONE, state["vm"])
    assert kept.token not in source and "PRIVATE KEY" not in source and "PRIVATE KEY" not in cli._gcp_state_file().read_text(encoding="utf-8")

    disk = open_source(cli.resolve_source("web"), cache_dir=env / "cache")
    for label, fs_type in (("0", "ext"), ("1", "xfs"), ("2", "ntfs")):
        volume = get_volume(disk, label)
        assert volume.fs_type == fs_type
        index.build_index(volume, disk, env / f"{label}.db", log=lambda *_: None)
        idx = index.open_index(env / f"{label}.db")
        for path, digest in MANIFEST["files"].items():
            assert files.extract(volume, disk, idx.lookup(path), io.BytesIO())["sha256"] == digest
    cache = disk.cache_path
    disk.close()
    # The tunnel's local port changes between opens; the cache must not.
    again = open_source(cli.resolve_source("web"), cache_dir=env / "cache")
    assert again.cache_path == cache
    again.close()

    p = placement.of("web", source)
    assert (p["cloud"], p["project"], p["zone"], p["instance"]) == ("gcp", PROJECT, ZONE, "web-1")
    assert any("VM instances" in line for line in cli.source_tree(cli._load_sources()))

    with pytest.raises(SystemExit, match="did not create"):
        cli.gcp_close("web", True, lambda *_: None)
    assert stopped == []
    cli.gcp_close("web", False, lambda *_: None)
    assert stopped == [(state["vm"], state["disk"])] and deleted == []
    assert "web" not in cli._load_sources() and not token_path.exists()


@pytest.mark.parametrize("which", ["another-key", "an-earlier-version", "silent"])
def test_a_running_reader_that_does_not_show_what_it_is_gets_no_more_evidence(fake_cloud, monkeypatch, which):
    """Codex's review of 8fe761ed: a VM keeps its number when it starts again, perhaps from the evidence. It got the next disk,
    and only then was it asked who it is."""
    cli.gcp_open("nightly", "one", False, None, None, lambda *_: None)
    vm = cli._gcp_state()["one"]["vm"]
    path = gcptls.reader_file(vm)
    kept = json.loads(path.read_text(encoding="utf-8"))
    if which == "another-key":          # what this computer trusts is not what answers there now
        path.write_text(json.dumps({**kept, "certificate": gcpserver.make_certificate(vm, 8)[0]}), encoding="utf-8")
    elif which == "an-earlier-version":
        path.write_text(json.dumps({**kept, "key": gcptls.ON_ITS_DISK}), encoding="utf-8")
    else:
        real = gcp.Tunnel

        def tunnel(name, *args, **more):
            if name == vm:
                raise gcp.GcpError("no IAP tunnel")
            return real(name, *args, **more)
        monkeypatch.setattr(gcp, "Tunnel", tunnel)
    said = []
    cli.gcp_open("nightly", "two", False, None, None, said.append)
    assert fake_cloud_extra["attached"] == [] and len(fake_cloud_extra["started"]) == 2
    assert cli._gcp_state()["two"]["vm"] != vm
    assert any(f"reader {vm} runs, and does not show" in s for s in said) == (which != "an-earlier-version")


def test_a_failed_open_says_what_was_made_and_how_to_delete_it(fake_cloud, monkeypatch):
    def refused(*args, **more):
        raise gcp.GcpError("it is another")
    monkeypatch.setattr(gcp, "wait_until_serving", refused)
    with pytest.raises(gcp.GcpError, match="it is another. Saved as 'one' all the same, with disk .* `cdexp gcp close one`"):
        cli.gcp_open("nightly", "one", False, None, None, lambda *_: None)
    cli.gcp_close("one", False, lambda *_: None)
    assert "one" not in cli._load_sources()


def test_a_disk_needs_the_snapshot_flag(fake_cloud):
    made, stopped, deleted = fake_cloud
    with pytest.raises(SystemExit, match="--snapshot"):
        cli.gcp_open("web-1-boot", "boot", False, None, None, lambda *_: None)
    assert made == [] and "boot" not in cli._load_sources()
    cli.gcp_open("web-1-boot", "boot", True, None, None, lambda *_: None)
    assert made == ["web-1-boot"] and cli._gcp_state()["boot"]["created_by_cdexp"]
    cli.gcp_close("boot", True, lambda *_: None)
    assert deleted == ["cdexp-snap"]


def test_startup_script_serves_read_only():
    script = gcp.startup_script("cdexp-x-vm", 8)
    assert "DynamicUser=yes" in script and "/dev/disk/by-id" in script and str(gcp.PORT) in script
    assert "ProtectSystem=strict" in script and "NoNewPrivileges=yes" in script


def test_stop_reader_refuses_what_it_did_not_make(monkeypatch, env):
    calls = []

    def fake(*args, project=None, json_out=True, timeout=None):
        calls.append(args)
        if args[:3] == ("compute", "instances", "list"):
            return [{"name": "web-1", "id": "7", "zone": ZONE, "labels": {"created-by": "clouddiskexplorer"}}]
        return []

    monkeypatch.setattr(gcp, "gcloud", fake)
    with pytest.raises(gcp.GcpError, match="refusing"):
        gcp.stop_reader("web-1", "web-1-boot", ZONE, PROJECT)
    assert not any("delete" in call for call in calls)


# -- the GUI's Google Cloud view ----------------------------------------------------------------

@pytest.fixture
def gui(fake_cloud):
    from cdexp.gui.server import make_server
    from test_gui import Client

    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    client = Client(app.port, app.token)
    yield client
    httpd.shutdown()
    httpd.server_close()
    app.library.close()


def test_gui_open_read_and_close(gui, fake_cloud):
    made, stopped, deleted = fake_cloud
    job = gui.json("POST", "/api/gcp/open", {"target": "web-1-boot", "name": "boot"}, expect=202)["job"]
    assert gui.wait_job(job["id"])["status"] == "error" and made == []  # a disk needs snapshot: true
    job = gui.json("POST", "/api/gcp/open", {"target": "nightly", "name": "web"}, expect=202)["job"]
    assert gui.wait_job(job["id"])["status"] == "done"
    disk = next(d for d in gui.json("GET", "/api/disks") if d["name"] == "web")
    assert disk["placement"]["cloud"] == "gcp" and disk["placement"]["instance"] == "web-1"
    layout = gui.json("GET", "/api/disks/web")
    assert [v["fs_type"] for v in layout["volumes"]] == ["ext", "xfs", "ntfs"]
    token = gcptls.load(PROJECT, ZONE, gui.json("GET", "/api/gcp/opened")["web"]["vm"]).token
    assert all(token.encode() not in body for body in gui.bodies)
    gui.json("POST", "/api/gcp/opened/web/close", {"delete_snapshot": True}, expect=409)
    job = gui.json("POST", "/api/gcp/opened/web/close", {}, expect=202)["job"]
    assert gui.wait_job(job["id"])["status"] == "done" and len(stopped) == 1
    assert gui.json("GET", "/api/gcp/opened") == {}
    gui.json("POST", "/api/gcp/opened/web/close", {}, expect=404)


def test_gui_rejects_bad_input(gui):
    gui.json("GET", "/api/gcp/resources?project=Bad_Project", expect=400)
    gui.json("POST", "/api/gcp/open", {"target": "x; rm", "name": "n"}, expect=400)
    gui.json("POST", "/api/disks", {"name": "g", "url": f"gcp://{PROJECT}/{ZONE}/vm-1"}, expect=400)


def test_a_second_snapshot_shares_the_running_reader(fake_cloud):
    cli.gcp_open("nightly", "one", False, None, None, lambda *_: None, hours=2)
    cli.gcp_open("nightly", "two", False, None, None, lambda *_: None)
    extra = fake_cloud_extra
    vm = cli._gcp_state()["one"]["vm"]
    assert extra["started"] == [(vm, 2, False)]
    assert extra["attached"] == [(vm, "nightly", "evidence-2")]
    two = cli._gcp_state()["two"]
    assert (two["vm"], two["device"], two["expires"]) == (vm, "evidence-2", cli._gcp_state()["one"]["expires"])
    assert cli._load_sources()["two"].endswith("/evidence-2?snapshot=1234")
    # A Spot request, or --new-reader, does not share it.
    cli.gcp_open("nightly", "three", False, None, None, lambda *_: None, spot=True)
    assert len(extra["started"]) == 2 and extra["started"][1][2] is True
    # Closing one of two disks on a reader keeps the VM.
    cli.gcp_close("two", False, lambda *_: None)
    assert extra["released"] == [two["disk"]] and fake_cloud[1] == []
    cli.gcp_close("one", False, lambda *_: None)
    assert [vm for vm, _ in fake_cloud[1]] == [vm]


def test_hours_are_bounded(fake_cloud):
    with pytest.raises(SystemExit, match="--hours"):
        cli.gcp_open("nightly", "x", False, None, None, lambda *_: None, hours=500)


def test_gui_passes_options_and_cleans_up(gui, fake_cloud, monkeypatch):
    job = gui.json("POST", "/api/gcp/open", {"target": "nightly", "name": "s", "hours": 2.5, "spot": True}, expect=202)
    assert gui.wait_job(job["job"]["id"])["status"] == "done"
    assert fake_cloud_extra["started"][-1][1:] == (2.5, True)
    gui.json("POST", "/api/gcp/open", {"target": "nightly", "name": "t", "hours": "8"}, expect=400)
    vm, disk = (gui.json("GET", "/api/gcp/opened")["s"][k] for k in ("vm", "disk"))
    # Google deleted the reader at its time limit: its disk is left over.
    left = [{"name": disk, "zone": ZONE, "sizeGb": 1, "created": "2026-10-12T20:00:00Z", "made_here": True,
             "why": None}]
    deleted = []
    monkeypatch.setattr(gcp, "leftover_disks", lambda project: left)
    monkeypatch.setattr(gcp, "delete_leftovers", lambda project, log: deleted.extend(d["name"] for d in left) or
                        [d["name"] for d in left])
    assert gui.json("GET", f"/api/gcp/leftovers?project={PROJECT}") == left
    assert gui.json("POST", "/api/gcp/cleanup", {"project": PROJECT}) == {"deleted": [disk]}
    assert deleted == [disk] and "s" not in gui.json("GET", "/api/gcp/opened")
    assert all(d["name"] != "s" for d in gui.json("GET", "/api/disks"))
    assert not gcptls.reader_file(vm).exists()


def test_compute_disabled_is_short_and_named(monkeypatch):
    """gcloud's message for a project without Compute Engine (repeated, with a long URL) becomes one short line, and
    the GUI gets the code compute_disabled, which it uses to pass over such a project."""
    import subprocess

    from cdexp.gui.server import _gcp_call
    from cdexp.gui.state import ApiError

    said = ("Compute Engine API has not been used in project p-1 before or it is disabled. Enable it by visiting "
            "https://console.developers.google.com/apis/api/compute.googleapis.com/overview?project=p-1 then retry.")
    stderr = f"ERROR: (gcloud.compute.disks.list) PERMISSION_DENIED: {said} {said}\n"
    monkeypatch.setattr(winpath, "program", lambda name: "/usr/bin/gcloud")
    monkeypatch.setattr(gcp.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 1, stdout="", stderr=stderr))
    with pytest.raises(gcp.ComputeDisabled, match=r"^Compute Engine is not enabled in project p-1$"):
        gcp.instances("p-1")
    with pytest.raises(ApiError) as caught:
        _gcp_call(lambda: gcp.instances("p-1"))
    assert caught.value.code == "compute_disabled" and "console.developers" not in caught.value.message

    other = "ERROR: (gcloud.compute.disks.list) PERMISSION_DENIED: Required 'compute.disks.list' permission\n"
    monkeypatch.setattr(gcp.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 1, stdout="", stderr=other))
    with pytest.raises(ApiError) as caught:
        _gcp_call(lambda: gcp.instances("p-1"))
    assert caught.value.code == "gcp"


def test_the_cloud_clis_run_with_no_stdin_and_a_time_limit(monkeypatch):
    """The engineering review's D-604: az and gcloud ran with stdin inherited and no timeout, so one waiting on a
    prompt or a stalled network hung the command, or a GUI request, with no end. Each runs with stdin closed and a
    time limit, and one that passes it is stopped and said."""
    import subprocess

    from cdexp import azure, winpath

    seen = []

    def run(command, **kwargs):
        seen.append((kwargs.get("stdin"), kwargs.get("timeout")))
        raise subprocess.TimeoutExpired(command, kwargs.get("timeout"))
    monkeypatch.setattr(winpath, "program", lambda name, scripts=False: f"/usr/bin/{name}")
    monkeypatch.setattr(winpath, "cli_command", lambda name: [f"/usr/bin/{name}"])
    monkeypatch.setattr(gcp.subprocess, "run", run)
    monkeypatch.setattr(azure.subprocess, "run", run)
    with pytest.raises(gcp.GcpError, match="gave no answer in 30 minutes"):
        gcp.gcloud("compute", "disks", "list")
    with pytest.raises(azure.AzureError, match="gave no answer in 30 minutes"):
        azure.az("account", "show")
    assert seen == [(subprocess.DEVNULL, 1800), (subprocess.DEVNULL, 1800)]


CMEK = "projects/case-42/locations/europe-west1/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
SHA = "mAaoU6zvyVIOGmZmeCkYvLUZxkbMNMHk1Xk2pSg+TzA="


@pytest.mark.parametrize("key, kind, said", [
    (None, None, None),
    ({"kmsKeyName": CMEK}, "managed", f"key {CMEK} \\(CMEK\\).*does not say"),
    ({"kmsKeyName": CMEK, "sha256": SHA}, "managed", "CMEK"),
    ({"sha256": SHA}, "supplied", "CSEK.*cannot open"),
    ({}, "unknown", "not known"), ("odd", "unknown", "not known"), ([], "unknown", "not known"),
    ({"kmsKeyName": "", "sha256": None}, "unknown", "not known"),
])
def test_the_listing_says_whose_key_and_what_it_takes(monkeypatch, capsys, key, kind, said):
    """gcloud's lists as the Compute API gives them (disks.diskEncryptionKey, snapshots.snapshotEncryptionKey)."""
    import re
    from types import SimpleNamespace

    disk = {"name": "d", "zone": f"zones/{ZONE}", "sizeGb": "10", "status": "READY"}
    snap = {"name": "s", "id": "1", "diskSizeGb": "10", "status": "READY"}
    if key is not None:
        disk["diskEncryptionKey"] = snap["snapshotEncryptionKey"] = key
    asked = []

    def fake(*args, project=None, json_out=True, timeout=None):
        asked.append(args)
        return {"disks": [disk], "snapshots": [snap]}[args[1]]

    monkeypatch.setattr(gcp, "gcloud", fake)
    rows = gcp.resources(PROJECT)
    assert [(r["customer_key"], r["encrypted"]) for r in rows] == [(kind, kind is not None)] * 2
    assert all(r["kms_key"] == (CMEK if kind == "managed" else None) for r in rows)
    assert all((r["warning"] is None) if said is None else re.search(said, r["warning"]) for r in rows)
    assert SHA not in json.dumps(rows)
    assert asked == [("compute", "disks", "list"), ("compute", "snapshots", "list")]      # no call added
    cli.cmd_gcp_disks(SimpleNamespace(project=PROJECT))
    assert capsys.readouterr().out.count("         ! ") == (0 if said is None else 2)


def test_a_snapshot_whose_source_disk_had_a_customers_key_is_not_called_readable(monkeypatch):
    snap = {"name": "s", "diskSizeGb": "10", "status": "READY", "sourceDiskEncryptionKey": {"sha256": SHA}}
    monkeypatch.setattr(gcp, "gcloud", lambda *a, **k: [snap] if a[1] == "snapshots" else [])
    row, = gcp.resources(PROJECT)
    assert (row["encrypted"], row["customer_key"], row["source_customer_key"]) == (False, None, "supplied")
    assert "not known" in row["warning"]


@pytest.mark.parametrize("target", ["web-1-boot", "nightly"])
@pytest.mark.parametrize("snapshot", [False, True])
def test_open_refuses_a_customer_supplied_key_before_making_anything(fake_cloud, monkeypatch, target, snapshot):
    row = {**gcp.find(target, PROJECT), **gcp._key_fields({"sha256": SHA})}
    monkeypatch.setattr(gcp, "find", lambda *a: row)
    with pytest.raises(SystemExit, match="CSEK.*Nothing was created") as caught:
        cli.gcp_open(target, "web", snapshot, None, None, lambda *_: None)
    assert SHA not in str(caught.value)
    assert fake_cloud[0] == [] and fake_cloud_extra["started"] == [] and "web" not in cli._load_sources()


def test_open_warns_of_a_cloud_kms_key_and_goes_on(fake_cloud, monkeypatch):
    row = {**gcp.find("nightly", PROJECT), **gcp._key_fields({"kmsKeyName": CMEK})}
    monkeypatch.setattr(gcp, "find", lambda *a: row)
    said = []
    cli.gcp_open("nightly", "web", False, None, None, said.append)
    assert said[0].startswith("warning: nightly:") and CMEK in said[0] and "web" in cli._load_sources()
    cli.gcp_close("web", False, lambda *_: None)
