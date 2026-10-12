"""Where each saved disk lives (the GUI's Explorer tree, `cdexp sources --tree`), with `az` stubbed out."""

import json
import threading

import pytest

from cdexp import azure, cli, placement
from cdexp.gui.server import make_server

from test_gui import Client

SUB = "11111111-2222-3333-4444-555555555555"
TENANT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
SNAP = f"/subscriptions/{SUB}/resourceGroups/rg-Web/providers/Microsoft.Compute/snapshots/web01-snap"
DISK = f"/subscriptions/{SUB}/resourceGroups/RG-WEB/providers/Microsoft.Compute/disks/web01-os"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(azure, "accounts", lambda: [{"id": SUB, "name": "Production", "isDefault": True,
                                                      "tenantId": TENANT, "tenantName": "Contoso",
                                                      "tenantDomain": "contoso.example"}])
    monkeypatch.setattr(azure, "list_resources", lambda kind, sub: (
        [{"id": DISK, "name": "web01-os", "managedBy": "/subscriptions/x/virtualMachines/web01"}] if kind == "disk"
        else [{"id": SNAP, "name": "web01-snap", "source": DISK}]))
    monkeypatch.setattr(azure, "storage_accounts", lambda sub: [{"name": "evidence01", "resourceGroup": "rg-store",
                                                                  "id": "/x", "kind": "StorageV2"}])
    return tmp_path


def _save(name, value):
    sources = cli._load_sources()
    sources[name] = value
    cli._save_sources(sources)


def test_placement_from_the_url_and_from_azure(env, tmp_path):
    image = tmp_path / "disk.img"
    image.write_bytes(b"\0" * 1024)
    _save("local", str(image))
    _save("blob", "https://evidence01.blob.core.windows.net/vhds/case%2042/web01.vhd?sv=x&sig=SECRET")
    _save("managed", "https://md-abc123.z33.blob.storage.azure.net/xyz/abcd?sv=x&sig=SECRET")
    assert placement.of("local", str(image)) == {"cloud": "local", "path": str(image)}
    blob = placement.of("blob", cli._load_sources()["blob"])
    assert (blob["kind"], blob["storage_account"], blob["container"], blob["blob"], blob["subscription_id"]) == \
        ("blob", "evidence01", "vhds", "case 42/web01.vhd", None)
    assert placement.of("managed", "") == {"cloud": "unplaced", "host": "md-abc123.z33.blob.storage.azure.net"}
    located = placement.locate("blob")
    assert (located["subscription_name"], located["tenant_name"], located["resource_group"]) == \
        ("Production", "Contoso", "rg-store")
    with pytest.raises(SystemExit, match="place managed"):
        placement.locate("managed")
    placed = placement.place("managed", SNAP)
    assert (placed["kind"], placed["resource_name"], placed["source_disk"], placed["vm"]) == \
        ("snapshot", "web01-snap", "web01-os", "web01")
    cli.main(["remove", "managed"])
    assert "managed" not in json.loads((cli.CONFIG / "placements.json").read_text())


def test_sources_tree_groups_case_insensitively(env, capsys):
    _save("a", "https://md-a.z33.blob.storage.azure.net/x/abcd?sig=S")
    _save("b", "https://md-b.z33.blob.storage.azure.net/x/abcd?sig=S")
    placement.place("a", SNAP)                                  # resource group "rg-Web"
    placement.place("b", DISK.replace("disks/web01-os", "disks/data1"))  # "RG-WEB", no VM
    cli.main(["sources", "--tree"])
    lines = capsys.readouterr().out.splitlines()
    assert lines[:3] == ["Azure", "  Contoso (aaaaaaaa…)", "    Production (11111111…)"]
    assert [line for line in lines if line.strip().lower() == "rg-web"] == ["      rg-Web"]  # one group
    assert "          web01" in lines and "            web01-snap  [a]" in lines
    assert "          data1  [b]" in lines  # under Disks and snapshots (no VM)
    assert all("SECRET" not in line for line in lines)


def test_azure_open_a_blob_with_a_user_delegation_sas(env, monkeypatch):
    calls = []
    monkeypatch.setattr(azure, "blob_read_url", lambda sub, account, container, blob, seconds: calls.append(
        (sub, account, container, blob, seconds)) or "https://evidence01.blob.core.windows.net/vhds/w.vhd?sig=S")
    cli.azure_open("evidence01/vhds/w.vhd", "w", False, "1d", None, lambda *_: None)
    assert calls == [(SUB, "evidence01", "vhds", "w.vhd", 86400)]
    assert placement.of("w", "")["resource_group"] == "rg-store"
    cli.azure_renew("w", "2h", lambda *_: None)
    assert calls[-1][-1] == 7200
    notes = []
    cli.azure_close("w", False, notes.append)
    assert "stays valid until" in notes[0] and "w" not in cli._load_sources()


def test_gui_lists_placements_and_browses(env, monkeypatch):
    _save("managed", "https://md-abc123.z33.blob.storage.azure.net/xyz/abcd?sv=x&sig=SECRET")
    monkeypatch.setattr(azure, "containers", lambda sub, account: ["vhds"])
    monkeypatch.setattr(azure, "blobs", lambda sub, account, container: [{"name": "w.vhd", "size": 512, "type": "PageBlob"}])
    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    gui = Client(app.port, app.token)
    try:
        disk = gui.json("GET", "/api/disks")[0]
        assert disk["placement"] == {"cloud": "unplaced", "host": "md-abc123.z33.blob.storage.azure.net"}
        assert gui.json("GET", "/api/azure/tenants")[0]["name"] == "Contoso"
        placed = gui.json("POST", "/api/disks/managed/place", {"resource_id": SNAP})
        assert placed["vm"] == "web01" and placed["tenant_name"] == "Contoso"
        assert gui.json("GET", f"/api/azure/storage-accounts?subscription={SUB}")[0]["name"] == "evidence01"
        assert gui.json("GET", f"/api/azure/containers?subscription={SUB}&account=evidence01") == ["vhds"]
        assert gui.json("GET", f"/api/azure/blobs?subscription={SUB}&account=evidence01&container=vhds")[0]["name"] == "w.vhd"
        response, _ = gui.request("GET", f"/api/azure/containers?subscription={SUB}&account=Bad..Name")
        assert response.status == 400
        assert all(b"SECRET" not in body for body in gui.bodies)
    finally:
        httpd.shutdown()
        httpd.server_close()
