import os
import json

import pytest

from cdexp import azure, cli

SUB = "00000000-0000-0000-0000-000000000000"
DISK = f"/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.Compute/disks/web01-os"
SNAP = f"/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.Compute/snapshots/evidence"


class FakeAz:
    def __init__(self):
        self.calls = []

    def __call__(self, *args, subscription=None):
        self.calls.append(args)
        if args[:2] == ("resource", "list"):
            kind = args[3].split("/")[-1]
            return [DISK] if kind == "disks" else [SNAP]
        if args[1] == "show":
            if args[0] == "disk" and "--query" in args and args[args.index("--query") + 1] == "location":   # create_snapshot
                return "eastus2"
            if args[0] == "disk":
                return {"id": DISK, "name": "web01-os", "resourceGroup": "rg", "location": "x", "ade": None}
            return {"id": SNAP, "name": "evidence", "resourceGroup": "rg", "location": "x", "ade": None}
        if args[:2] == ("snapshot", "create"):
            return {"id": SNAP.replace("evidence", args[args.index("-n") + 1])}
        if args[:2] == ("snapshot", "grant-access"):
            return {"accessSAS": "https://md-x.blob.storage.azure.net/abc/abcd?sv=1&sig=SECRET"}
        return None

    def writes(self):
        return [c[:2] for c in self.calls if c[1] in ("create", "grant-access", "revoke-access", "delete")]


@pytest.fixture
def fake(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    fake = FakeAz()
    monkeypatch.setattr(azure, "az", fake)
    return fake


def test_disk_requires_explicit_snapshot_flag(fake):
    with pytest.raises(SystemExit, match="--snapshot"):
        cli.main(["azure", "open", "web01-os", "--name", "w"])
    assert fake.writes() == []


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_open_snapshot_saves_secret_privately(fake, tmp_path):
    cli.main(["azure", "open", "evidence", "--name", "ev", "--duration", "30m"])
    sas = tmp_path / "config" / "sas" / "ev"
    assert sas.read_text(encoding="utf-8").strip().endswith("sig=SECRET")
    assert oct(sas.stat().st_mode & 0o777) == "0o600"
    assert "SECRET" not in (tmp_path / "config" / "sources.json").read_text(encoding="utf-8")
    assert cli.resolve_source("ev").endswith("sig=SECRET")
    assert fake.writes() == [("snapshot", "grant-access")]


def test_close_refuses_to_delete_foreign_snapshot_without_changes(fake):
    cli.main(["azure", "open", "evidence", "--name", "ev"])
    before = len(fake.writes())
    with pytest.raises(SystemExit, match="nothing was changed"):
        cli.main(["azure", "close", "ev", "--delete-snapshot"])
    assert len(fake.writes()) == before


def test_open_disk_with_snapshot_then_close_deletes_it(fake, tmp_path):
    cli.main(["azure", "open", "web01-os", "--name", "w", "--snapshot"])
    state = json.loads((tmp_path / "config" / "azure.json").read_text(encoding="utf-8"))
    assert state["w"]["created_by_cdexp"] is True
    cli.main(["azure", "close", "w", "--delete-snapshot"])
    assert fake.writes()[-2:] == [("snapshot", "revoke-access"), ("snapshot", "delete")]
    assert "w" not in json.loads((tmp_path / "config" / "sources.json").read_text(encoding="utf-8"))


def test_parse_duration():
    assert cli._parse_duration("90m") == 5400
    assert cli._parse_duration("4h") == 14400
    assert cli._parse_duration("120") == 120


def test_snapshot_is_made_in_the_disks_region(fake):
    """az puts a snapshot in the resource group's region unless told: a disk in another region failed
    ("Target: sourceResourceId") before."""
    from cdexp import azure

    azure.create_snapshot(DISK)
    create = next(c for c in fake.calls if c[:2] == ("snapshot", "create"))
    assert create[create.index("--location") + 1] == "eastus2"


def test_az_error_names_the_message_line(monkeypatch):
    import subprocess
    import types

    from cdexp import azure

    stderr = "ERROR: (BadRequest) The snapshot must be in the disk's region.\nCode: BadRequest\nTarget: sourceResourceId\n"
    monkeypatch.setattr(azure.shutil, "which", lambda _: "/usr/bin/az")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: types.SimpleNamespace(returncode=1, stderr=stderr, stdout=""))
    with pytest.raises(azure.AzureError, match="must be in the disk's region"):
        azure.az("snapshot", "create")
