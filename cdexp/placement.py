"""Where each saved disk lives, for the Explorer tree and `cdexp sources --tree`.

Azure: tenant → subscription → resource group → (a VM's disks | disks and snapshots | storage account →
container → blob). Managed disks and snapshots are reached through Microsoft-managed storage accounts
(`md-....blob.storage.azure.net`, a random container, a blob named `abcd`), so their SAS URL says nothing
about which snapshot they are: the placement is recorded when the disk is opened through Azure (`azure
open`), or given by hand (`place`). A SAS URL to a blob in one of your own storage accounts names the
account, container and blob; `locate` finds its subscription and resource group.

Placements are kept in CONFIG/placements.json; subscription and tenant names in CONFIG/azure-accounts.json
(refreshed whenever `az account list` runs).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

from . import cli, private

_BLOB_HOST = re.compile(r"(?P<account>[a-z0-9]{3,24})\.blob\.core\.(windows\.net|chinacloudapi\.cn|usgovcloudapi\.net)$")
_MANAGED_HOST = re.compile(r"^md-[a-z0-9]+\.")
_AZURE_DISK_HOST = re.compile(r"\.blob\.storage\.azure\.net$")


def _file(name: str) -> Path:
    return cli.CONFIG / name


def _load(name: str) -> dict:
    try:
        return json.loads(private.read_text(_file(name)))
    except (OSError, ValueError):
        return {}


def _save(name: str, data: dict) -> None:
    from .azure import write_secret

    write_secret(_file(name), json.dumps(data, indent=2))


def remember_accounts(accounts: list[dict]) -> None:
    _save("azure-accounts.json", {a["id"]: {"name": a["name"], "tenant_id": a["tenantId"],
                                            "tenant_name": a.get("tenantName")} for a in accounts})


def _names(subscription_id: str | None) -> dict:
    known = _load("azure-accounts.json").get(subscription_id or "", {})
    return {"tenant_id": known.get("tenant_id"), "tenant_name": known.get("tenant_name"),
            "subscription_name": known.get("name")}


def from_resource_id(resource_id: str, vm: str | None = None, source_disk: str | None = None) -> dict:
    from .azure import parse_id

    parts = parse_id(resource_id)
    return {"cloud": "azure", "subscription_id": parts["sub"], **_names(parts["sub"]),
            "resource_group": parts["rg"], "kind": parts["kind"], "resource_name": parts["name"],
            "resource_id": resource_id, "vm": vm, "source_disk": source_disk}


def from_blob(account: str, container: str, blob: str, subscription_id: str | None = None,
              resource_group: str | None = None) -> dict:
    return {"cloud": "azure", "subscription_id": subscription_id, **_names(subscription_id),
            "resource_group": resource_group, "kind": "blob", "storage_account": account, "container": container,
            "blob": blob}


def from_aws(account: str | None, region: str | None, snapshot_id: str, name: str | None = None,
             instance: str | None = None, instance_name: str | None = None, volume: str | None = None) -> dict:
    """An EBS snapshot: account → region → (an instance's volumes | volumes and snapshots)."""
    return {"cloud": "aws", "account": account, "region": region, "kind": "snapshot", "resource_id": snapshot_id,
            "resource_name": name, "instance": instance, "instance_name": instance_name, "volume": volume}


def from_gcp(project: str, zone: str | None, snapshot: str, instance: str | None = None,
             source_disk: str | None = None) -> dict:
    """A Google Cloud snapshot read through a reader VM: project → zone → (a VM's disks | disks and snapshots)."""
    return {"cloud": "gcp", "project": project, "zone": zone, "kind": "snapshot", "resource_name": snapshot,
            "instance": instance, "source_disk": source_disk}


def record(name: str, placement: dict) -> dict:
    with private.changing(_file("placements.json")) as placements:
        placements[name] = placement
    return placement


def forget(name: str) -> None:
    """What is kept of a saved disk that is given up: its placement, and its files' known-bad marks."""
    from . import knownbad

    knownbad.forget(name)
    if name in _load("placements.json"):
        with private.changing(_file("placements.json")) as placements:
            placements.pop(name, None)


def of(name: str, value: str) -> dict:
    """The placement of a saved source (fast: no network)."""
    saved = _load("placements.json").get(name)
    if saved:
        if saved.get("subscription_id") and not saved.get("subscription_name"):
            saved = {**saved, **{k: v for k, v in _names(saved["subscription_id"]).items() if v}}
        return saved
    opened = cli._azure_state().get(name)
    if opened and opened.get("snapshot"):
        return from_resource_id(opened["snapshot"])
    try:
        source = cli.resolve_source(name)
    except (SystemExit, OSError):
        source = value
    if source.startswith("gcp://"):
        from .gcp import GcpError, parse as parse_gcp

        try:
            project, zone, vm = parse_gcp(source)
        except GcpError:
            return {"cloud": "unplaced", "host": "gcp"}
        return from_gcp(project, zone, vm)
    if source.startswith("ebs://"):
        from .blob import RemoteError
        from .ebs import parse

        try:            # as a malformed gcp:// is: one saved source broke every listing of the disks (D-313)
            snapshot, region, _ = parse(source)
        except RemoteError:
            return {"cloud": "unplaced", "host": "ebs"}
        return from_aws(None, region, snapshot)
    if not source.startswith(("http://", "https://")):
        return {"cloud": "local", "path": source}
    url = urlsplit(source)
    host = url.hostname or ""
    match = _BLOB_HOST.search(host)
    if match and not _MANAGED_HOST.match(host):
        container, _, blob = unquote(url.path).lstrip("/").partition("/")
        return from_blob(match["account"], container, blob)
    if match or _AZURE_DISK_HOST.search(host):
        return {"cloud": "unplaced", "host": host}   # a managed disk's or snapshot's SAS URL: `place` says which
    return {"cloud": "web", "host": host}          # any other web server (a distribution's ISO, ...)


def locate(name: str) -> dict:
    """Fill in where a source lives through `az` and save it."""
    from . import azure

    current = of(name, cli._load_sources().get(name, ""))
    if current.get("cloud") == "web":
        raise SystemExit(f"{name}: {current.get('host')} is not an Azure storage host; nothing to locate")
    if current.get("cloud") in ("aws", "gcp"):
        # an EBS snapshot's ID was sent to Azure's resource parser, an AzureError past this command's SystemExit
        # (the engineering review's D-313); its placement is already what its source says
        raise SystemExit(f"{name}: {current['cloud'].upper()} disks are placed from their source; locate looks up "
                         f"Azure disks only")
    remember_accounts(azure.accounts())
    current = of(name, cli._load_sources().get(name, ""))
    if current.get("kind") == "blob":
        found = azure.find_storage_account(current["storage_account"])
        if found is None:
            raise SystemExit(f"no storage account {current['storage_account']!r} in the subscriptions you can see")
        return record(name, from_blob(current["storage_account"], current["container"], current["blob"],
                                      found["subscription"], found["resourceGroup"]))
    if current.get("resource_id"):
        return record(name, describe_resource(current["resource_id"]))
    raise SystemExit(f"{name}: its URL does not say which snapshot it is; use `cdexp place {name} RESOURCE_ID`")


def describe_resource(resource_id: str) -> dict:
    """A disk's or snapshot's placement, with its VM (a snapshot's: its source disk's VM)."""
    from . import azure

    parts = azure.parse_id(resource_id)
    vm = source_disk = None
    try:
        for disk in azure.list_resources("disk", parts["sub"]):
            if parts["kind"] == "disk" and disk["id"].lower() == resource_id.lower():
                vm = disk["managedBy"].rsplit("/", 1)[-1] if disk.get("managedBy") else None
        if parts["kind"] == "snapshot":
            snapshot = next((s for s in azure.list_resources("snapshot", parts["sub"])
                             if s["id"].lower() == resource_id.lower()), None)
            if snapshot and snapshot.get("source"):
                source_disk = snapshot["source"].rsplit("/", 1)[-1]
                disk = next((d for d in azure.list_resources("disk", parts["sub"])
                             if d["id"].lower() == snapshot["source"].lower()), None)
                vm = disk["managedBy"].rsplit("/", 1)[-1] if disk and disk.get("managedBy") else None
    except azure.AzureError:
        pass
    return from_resource_id(resource_id, vm, source_disk)


def place(name: str, resource_id: str) -> dict:
    from . import azure

    if name not in cli._load_sources():
        raise SystemExit(f"unknown name {name!r}")
    try:
        azure.parse_id(resource_id)
    except Exception:
        raise SystemExit("give the full resource ID of a disk or snapshot (/subscriptions/.../snapshots/NAME)")
    try:
        remember_accounts(azure.accounts())
        return record(name, describe_resource(resource_id))
    except azure.AzureError:
        return record(name, from_resource_id(resource_id))
