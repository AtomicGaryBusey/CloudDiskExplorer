"""Google Cloud through a reader VM (cdexp/gcp.py): the gcp:// source end to end against a local reader
(cdexp/gcp_reader.py in place of the VM, a fake tunnel in place of IAP), and the `gcp open`/`close` rules
with gcloud replaced."""

import gzip
import io
import json
import secrets
import shutil
import threading
from pathlib import Path

import pytest

from cdexp import cli, files, gcp, index, placement
from cdexp.disk import get_volume, open_source
from cdexp.gcp_reader import make_server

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
        shutil.copyfileobj(src, dst)
    return path


@pytest.fixture
def fake_cloud(env, image, monkeypatch):
    """gcloud replaced: a reader 'VM' is a local gcp_reader server over the fixture image."""
    servers, made, stopped, deleted = {}, [], [], []
    world = {
        "web-1-boot": {"kind": "disk", "name": "web-1-boot", "zone": ZONE, "sizeGb": 10, "state": "READY",
                       "instance": "web-1", "source": None, "created_by_cdexp": False},
        "nightly": {"kind": "snapshot", "name": "nightly", "zone": None, "sourceZone": ZONE, "sizeGb": 10,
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

    def start_reader(snapshot, zone, project, token, log):
        vm = f"cdexp-{snapshot}-vm"
        server = make_server(str(image), 0, token, host="127.0.0.1")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers[vm] = server
        return {"vm": vm, "disk": f"cdexp-{snapshot}-disk", "zone": zone}

    class FakeTunnel:
        def __init__(self, vm, zone, project, timeout=240, log=None):
            self.port = servers[vm].server_address[1]
            self.closed = False

        def close(self):
            self.closed = True

    def stop_reader(vm, disk, zone, project, log):
        stopped.append((vm, disk))
        servers.pop(vm).shutdown()

    monkeypatch.setattr(gcp, "default_project", lambda: PROJECT)
    monkeypatch.setattr(gcp, "find", find)
    monkeypatch.setattr(gcp, "create_snapshot", create_snapshot)
    monkeypatch.setattr(gcp, "start_reader", start_reader)
    monkeypatch.setattr(gcp, "Tunnel", FakeTunnel)
    monkeypatch.setattr(gcp, "stop_reader", stop_reader)
    monkeypatch.setattr(gcp, "delete_snapshot", lambda snapshot, project: deleted.append(snapshot))
    yield made, stopped, deleted
    for server in servers.values():
        server.shutdown()


def test_source_names():
    source = gcp.make_source(PROJECT, ZONE, "cdexp-x-vm")
    assert gcp.parse(source) == (PROJECT, ZONE, "cdexp-x-vm")
    for bad in ("gcp://a/b", "gcp://A/b/c", "gcp://a/b/c/d", "gcp://a/b/c?x=1", "ebs://snap-1"):
        with pytest.raises(gcp.GcpError):
            gcp.parse(bad)


def test_open_read_every_file_and_close(fake_cloud, env):
    made, stopped, deleted = fake_cloud
    cli.gcp_open("nightly", "web", False, None, None, lambda *_: None)
    state = cli._gcp_state()["web"]
    assert made == [] and state["snapshot"] == "nightly" and state["zone"] == ZONE and not state["created_by_cdexp"]
    token_path = gcp.token_file(state["vm"])
    assert token_path.stat().st_mode & 0o777 == 0o600
    source = cli._load_sources()["web"]
    assert source == f"gcp://{PROJECT}/{ZONE}/{state['vm']}" and token_path.read_text() not in source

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
    script = gcp.STARTUP.format(port=gcp.PORT)
    assert "DynamicUser=yes" in script and "google-evidence" in script and str(gcp.PORT) in script
    assert "ProtectSystem=strict" in script and "NoNewPrivileges=yes" in script


def test_stop_reader_refuses_what_it_did_not_make(monkeypatch):
    calls = []

    def fake(*args, project=None, json_out=True):
        calls.append(args)
        if args[:3] == ("compute", "instances", "list"):
            return [{"name": "web-1", "labels": {}}]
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
    token = gcp.token_file(gui.json("GET", "/api/gcp/opened")["web"]["vm"]).read_text()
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
