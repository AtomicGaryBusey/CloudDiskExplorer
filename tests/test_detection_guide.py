"""docs/detecting-cdexp.md tells defenders how to find cdexp. Each indicator there is compared with the code that makes
it: a name changed here and not there would leave security teams with a rule that no longer matches."""

import hashlib
import json
import re
from pathlib import Path

import pytest

from cdexp import aws, blob, build, cli, gcp, gcp_reader
from cdexp.gui import server as gui_server

ROOT = Path(__file__).resolve().parent.parent
GUIDE = (ROOT / "docs" / "detecting-cdexp.md").read_text(encoding="utf-8")


def test_the_names_the_guide_gives_are_the_codes(monkeypatch):
    monkeypatch.delenv(blob.USER_AGENT_ENV, raising=False)
    handler = next(v for v in vars(gui_server).values()
                   if isinstance(v, type) and getattr(v, "server_version", "").startswith("cdexp"))
    names = {
        # without the version, which the page gives as an example: with it, each new version made the page wrong
        "User-Agent": "User-Agent: " + blob.user_agent().partition("/")[0] + "/",
        "User-Agent setting": blob.USER_AGENT_ENV,
        "x-ms-version": f"x-ms-version: {blob.X_MS_VERSION}",
        "settings folder": f"~/.config/{cli.APP_DIR}`",
        "cache folder": f"~/.cache/{cli.APP_DIR}`",
        "earlier folder": f"`{cli.LEGACY_DIR}`",
        "GUI header": f"Server: {handler.server_version}",
        "AWS tag": f"`{aws.TAG_KEY}={aws.TAG_VALUE}`",
        "AWS preserve tag": f"`{aws.TAG_KEY}={aws.PRESERVED}`",
        "Google label": f"`{gcp.LABEL}`",
        "Google firewall rule": f"`{gcp.FIREWALL}`: `{gcp.IAP_RANGE}` to TCP port {gcp.PORT}",
        "Google network tag": f"Network tag | `{gcp.NETWORK_TAG}`",
        "Google VM": f"`{gcp.MACHINE}`, image family `{gcp.IMAGE[1]}`",
    }
    missing = {what: text for what, text in names.items() if text not in GUIDE}
    assert not missing, f"docs/detecting-cdexp.md no longer names what the code uses: {missing}"
    assert gcp_reader.AUTH_HEADER.startswith("X-Cdexp-")


def test_the_azure_names_are_the_ones_a_snapshot_gets(monkeypatch):
    from cdexp import azure

    calls = []
    monkeypatch.setattr(azure, "az", lambda *a, **k: calls.append(a) or {"id": "x"})
    azure.create_snapshot("/subscriptions/s/resourceGroups/g/providers/Microsoft.Compute/disks/web01")
    made = next(c for c in calls if c[:2] == ("snapshot", "create"))
    assert made[made.index("-n") + 1].startswith("cdexp-web01-") and "`cdexp-DISK-YYYYMMDDHHMMSS`" in GUIDE
    tags = [t.split("=")[0] for t in made[made.index("--tags") + 1:]]
    assert tags == ["created-by", "cdexp-source", "cdexp-created"] and all(t in GUIDE for t in tags)
    assert f"`{made[made.index('--tags') + 1]}`" in GUIDE


def test_the_live_scripts_hash_is_its_current_one():
    data = (ROOT / "tools" / "live" / "cdexp-flush-hives.ps1").read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(data).hexdigest() in GUIDE, "cdexp-flush-hives.ps1 changed: give its new SHA-256 in the guide"


def test_the_yara_rules_match_cdexp_and_not_other_text():
    yara_x = pytest.importorskip("yara_x")
    rules = yara_x.compile(re.search(r"```yara\n(.*?)```", GUIDE, re.S)[1])

    def found(data: bytes) -> set:
        return {r.identifier for r in rules.scan(data).matching_rules}

    for module in ("gcp.py", "azure.py", "gui/server.py"):
        assert "CloudDiskExplorer_Code" in found((ROOT / "cdexp" / module).read_bytes()), module
    # the audit log's first line, as blob.RemoteDisk writes it
    line = (json.dumps({"t": 1797916897.3, "event": "session", **build.stamp()}) + "\n").encode()
    assert found(line) == {"CloudDiskExplorer_Audit_Log"}
    assert found(b"import requests\nprint('Cloud Disk Explorer is a tool')\n") == set()
    assert found(b'{"event": "session", "tool": "another"}\n') == set()
