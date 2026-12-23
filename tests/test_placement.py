"""Where each saved disk lives (the GUI's Explorer tree, `cdexp sources --tree`), with `az` stubbed out."""

import json
import threading

import pytest
import settings

from cdexp import azure, cli, placement, winpath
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
    settings.save_sources(sources)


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
    _save("iso", "https://releases.example.org/24.04/server.iso")
    assert placement.of("iso", "") == {"cloud": "web", "host": "releases.example.org"}
    with pytest.raises(SystemExit, match="not an Azure storage host"):
        placement.locate("iso")
    located = placement.locate("blob")
    assert (located["subscription_name"], located["tenant_name"], located["resource_group"]) == \
        ("Production", "Contoso", "rg-store")
    with pytest.raises(SystemExit, match="place managed"):
        placement.locate("managed")
    placed = placement.place("managed", SNAP)
    assert (placed["kind"], placed["resource_name"], placed["source_disk"], placed["vm"]) == \
        ("snapshot", "web01-snap", "web01-os", "web01")
    cli.main(["remove", "managed"])
    assert "managed" not in json.loads((cli.CONFIG / "placements.json").read_text(encoding="utf-8"))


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
    monkeypatch.setattr(azure, "blob_read_url", lambda sub, account, container, blob, seconds, key=None: calls.append(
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
    monkeypatch.setattr(azure, "containers", lambda sub, account, key=None: ["vhds"])
    monkeypatch.setattr(azure, "blobs", lambda sub, account, container, key=None: [{"name": "w.vhd", "size": 512, "type": "PageBlob"}])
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
        app.library.close()


# -- the storage account's secondary access key -------------------------------------------------------

KEY1 = "PRIMARY" + "a" * 81
KEY2 = "SECONDARY" + "b" * 79


@pytest.fixture
def fake_az(env, monkeypatch):
    """Stand in for `az`: record every call, answer key listings with key2 only (as the JMESPath asks)."""
    calls = []

    def run(*args, subscription=None, secret_env=None):
        calls.append({"args": args, "env": secret_env})
        if args[:4] == ("storage", "account", "keys", "list"):
            query = args[args.index("--query") + 1]
            return KEY2 if "key2" in query else [{"keyName": "key1", "value": KEY1}, {"keyName": "key2", "value": KEY2}]
        if args[:3] == ("storage", "container", "list"):
            if not secret_env:
                raise azure.AzureError('please use the "--auth-mode" parameter and "key" value.')
            return ["vhds"]
        if args[:3] == ("storage", "blob", "generate-sas"):
            return "https://evidence01.blob.core.windows.net/vhds/w.vhd?sig=SIGNED"
        raise AssertionError(args)
    monkeypatch.setattr(azure, "az", run)
    return calls


def test_only_the_secondary_key_is_ever_used(fake_az):
    assert azure.secondary_key(SUB, "evidence01") == KEY2
    assert "[?keyName=='key2'].value | [0]" in fake_az[-1]["args"]  # the primary never leaves az
    azure.verify_secondary_key(SUB, "evidence01", f"  {KEY2}\n")
    with pytest.raises(azure.AzureError, match="never the primary"):
        azure.verify_secondary_key(SUB, "evidence01", KEY1)
    with pytest.raises(azure.AzureError, match="not the secondary key"):
        azure.verify_secondary_key(SUB, "evidence01", "x" * 88)
    with pytest.raises(azure.AzureError, match="no blob data role.*secondary access key"):
        azure.containers(SUB, "evidence01")
    assert azure.containers(SUB, "evidence01", KEY2) == ["vhds"]
    keyed = fake_az[-1]
    assert keyed["env"]["AZURE_STORAGE_KEY"] == KEY2 and keyed["env"]["AZURE_STORAGE_ACCOUNT"] == "evidence01"
    assert f"AccountKey={KEY2};" in keyed["env"]["AZURE_STORAGE_CONNECTION_STRING"]
    assert all(KEY2 not in a and KEY1 not in a for call in fake_az for a in call["args"])  # never on the command line


def test_unconfirmed_key_is_refused(env, monkeypatch):
    monkeypatch.setattr(azure, "az", lambda *a, **k: (_ for _ in ()).throw(azure.AzureError("AuthorizationFailed")))
    with pytest.raises(azure.AzureError, match="cannot confirm that this is the secondary key"):
        azure.verify_secondary_key(SUB, "evidence01", KEY2)


def test_az_errors_never_carry_the_key(env, monkeypatch):
    import subprocess

    monkeypatch.setattr(winpath, "program", lambda name: "/usr/bin/az")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: type("R", (), {
        "returncode": 1, "stdout": "", "stderr": f"bad key {KEY2} for account"})())
    with pytest.raises(azure.AzureError) as caught:
        azure.az("storage", "container", "list", secret_env={"AZURE_STORAGE_KEY": KEY2})
    assert KEY2 not in str(caught.value) and "<redacted>" in str(caught.value)


def test_cli_open_renew_close_with_the_secondary_key(fake_az, tmp_path, monkeypatch):
    key_file = tmp_path / "key2.txt"
    key_file.write_text(KEY1, encoding="utf-8")
    with pytest.raises(azure.AzureError, match="never the primary"):
        cli.azure_open("evidence01/vhds/w.vhd", "w", False, "1d", SUB, lambda *_: None, key_file=str(key_file))
    key_file.write_text(KEY2 + "\n", encoding="utf-8")
    cli.azure_open("evidence01/vhds/w.vhd", "w", False, "1d", SUB, lambda *_: None, key_file=str(key_file))
    sas = [c for c in fake_az if c["args"][:3] == ("storage", "blob", "generate-sas")][-1]
    assert sas["env"]["AZURE_STORAGE_KEY"] == KEY2 and "--as-user" not in sas["args"] and "r" in sas["args"]
    assert cli._azure_state()["w"]["signed_with"] == "secondary key"
    assert KEY2 not in (cli.CONFIG / "azure.json").read_text(encoding="utf-8")
    assert not any(KEY2 in p.read_text(errors="ignore", encoding="utf-8") for p in cli.CONFIG.rglob("*") if p.is_file())
    cli.azure_renew("w", "2h", lambda *_: None)  # fetches key2 again (nothing held by the CLI)
    notes = []
    cli.azure_close("w", False, notes.append)
    assert "rotating the account's secondary key revokes it" in notes[0]


def test_gui_holds_only_a_verified_secondary_key(fake_az):
    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    gui = Client(app.port, app.token)
    try:
        response, raw = gui.request("POST", "/api/azure/storage-key", {"subscription": SUB, "account": "evidence01",
                                                                       "key": KEY1})
        assert response.status == 422 and b"never the primary" in raw
        assert gui.json("GET", "/api/azure/storage-keys") == []
        response, _ = gui.request("GET", f"/api/azure/containers?subscription={SUB}&account=evidence01")
        assert response.status == 502
        taken = gui.json("POST", "/api/azure/storage-key", {"subscription": SUB, "account": "evidence01", "key": KEY2})
        assert taken["key"] == "secondary (key2), verified"
        assert gui.json("GET", f"/api/azure/containers?subscription={SUB}&account=evidence01") == ["vhds"]
        assert gui.json("GET", "/api/azure/storage-keys") == ["evidence01"]
        gui.json("DELETE", "/api/azure/storage-key/evidence01")
        assert gui.json("GET", "/api/azure/storage-keys") == []
        gui.json("POST", "/api/azure/storage-key", {"subscription": SUB, "account": "evidence01", "fetch": True})
        assert gui.json("GET", "/api/azure/storage-keys") == ["evidence01"]
        assert all(KEY1.encode() not in body and KEY2.encode() not in body for body in gui.bodies)
        assert not any(KEY2 in p.read_text(errors="ignore", encoding="utf-8") for p in cli.CONFIG.rglob("*") if p.is_file())
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.library.close()


def test_a_connection_string_in_the_environment_cannot_override_key2(env, monkeypatch):
    """A connection string (often built from the primary key) already in the environment or az config must
    not be used: the secondary key is pinned as the only credential az sees."""
    import subprocess

    seen = {}
    monkeypatch.setenv("AZURE_STORAGE_CONNECTION_STRING", f"AccountName=other;AccountKey={KEY1}")
    monkeypatch.setenv("AZURE_STORAGE_SAS_TOKEN", "sv=x&sig=PRIMARYSAS")
    monkeypatch.setattr(winpath, "program", lambda name: "/usr/bin/az")

    def run(command, env=None, **kwargs):
        seen.update(env=env, command=command)
        return type("R", (), {"returncode": 0, "stdout": '["vhds"]', "stderr": ""})()
    monkeypatch.setattr(subprocess, "run", run)
    assert azure.containers(SUB, "evidence01", KEY2) == ["vhds"]
    env_seen = seen["env"]
    assert KEY1 not in " ".join(env_seen.values()) and "AZURE_STORAGE_SAS_TOKEN" not in env_seen
    assert env_seen["AZURE_STORAGE_CONNECTION_STRING"].startswith("DefaultEndpointsProtocol=https;AccountName=evidence01;")
    assert f"AccountKey={KEY2};" in env_seen["AZURE_STORAGE_CONNECTION_STRING"]
    assert KEY2 not in " ".join(seen["command"])


def test_renew_keeps_user_delegation_unless_a_key_is_asked_for(fake_az, monkeypatch):
    monkeypatch.setattr(azure, "blob_read_url", lambda sub, a, c, b, s, key=None: "https://x.blob.core.windows.net/c/b?sig=S")
    cli.azure_open("evidence01/vhds/w.vhd", "w", False, "1d", SUB, lambda *_: None)
    assert cli._azure_state()["w"]["signed_with"] == "user delegation"
    cli.azure_renew("w", "1h", lambda *_: None)
    assert cli._azure_state()["w"]["signed_with"] == "user delegation"
    cli.azure_renew("w", "1h", lambda *_: None, fetch_key=True)
    assert cli._azure_state()["w"]["signed_with"] == "secondary key"


def test_a_malformed_ebs_source_is_unplaced_and_locate_is_for_azure_only(env):
    """The engineering review's D-313 (2026-12-15): placement.of let ebs.parse's RemoteError out, so one malformed
    saved ebs:// source broke every listing of the disks; and locate sent an EBS snapshot's ID to Azure's resource
    parser, an AzureError past the command's SystemExit. The first is unplaced (as a malformed gcp:// is), the second
    says locate is for Azure disks."""
    assert placement.of("bad-ebs", "ebs://not-a-snapshot") == {"cloud": "unplaced", "host": "ebs"}
    good = placement.of("good-ebs", "ebs://snap-0123456789abcdef0?region=us-east-2")
    assert good["cloud"] == "aws" and good["resource_id"] == "snap-0123456789abcdef0"
    sources = cli._load_sources()
    settings.save_sources({**sources, "good-ebs": "ebs://snap-0123456789abcdef0?region=us-east-2"})
    with pytest.raises(SystemExit, match="Azure disks only"):
        placement.locate("good-ebs")
