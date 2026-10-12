"""Azure helpers built on the `az` CLI: list disks and snapshots, grant and revoke read-only SAS.

Using the user's existing `az login` keeps cdexp free of Azure SDK dependencies and works with
whatever account, tenant and cloud the investigator already uses.

Writes to Azure happen only in `open` (grant access; with --snapshot, also create a snapshot),
`renew` and `close`. The source disk is never modified: cdexp reads snapshots, never the disk.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path


class AzureError(RuntimeError):
    pass


def az(*args: str, subscription: str | None = None) -> object:
    if shutil.which("az") is None:
        raise AzureError("the Azure CLI (az) is not installed; see https://aka.ms/azure-cli")
    command = ["az", *args, "-o", "json"]
    if subscription:
        command += ["--subscription", subscription]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        message = result.stderr.strip().splitlines()
        raise AzureError(message[-1] if message else f"az {' '.join(args)} failed")
    return json.loads(result.stdout) if result.stdout.strip() else None


def subscriptions() -> list[dict]:
    return [s for s in az("account", "list") if s.get("state") == "Enabled"]


DISK_QUERY = (
    "[].{id:id, name:name, resourceGroup:resourceGroup, location:location, osType:osType, "
    "sizeGb:diskSizeGB, sku:sku.name, state:diskState, managedBy:managedBy, "
    "ade:encryptionSettingsCollection.enabled, security:securityProfile.securityType, "
    "generation:hyperVGeneration, created:timeCreated}"
)
SNAPSHOT_QUERY = (
    "[].{id:id, name:name, resourceGroup:resourceGroup, location:location, osType:osType, "
    "sizeGb:diskSizeGB, state:diskState, source:creationData.sourceResourceId, incremental:incremental, "
    "ade:encryptionSettingsCollection.enabled, security:securityProfile.securityType, "
    "created:timeCreated, tags:tags}"
)


def list_resources(kind: str, subscription: str | None) -> list[dict]:
    """kind is "disk" or "snapshot"."""
    query = DISK_QUERY if kind == "disk" else SNAPSHOT_QUERY
    # `az disk list` without -g is broken in some CLI versions, so list by resource type.
    ids = az("resource", "list", "--resource-type", f"Microsoft.Compute/{kind}s", "--query", "[].id",
             subscription=subscription) or []
    if not ids:
        return []
    # `show --ids` returns an object for one ID and a list for several.
    result = az(kind, "show", "--ids", *ids, "--query", query if len(ids) > 1 else query[3:])
    return result if isinstance(result, list) else [result]


def readability_warning(resource: dict) -> str | None:
    if resource.get("security") and "Confidential" in str(resource["security"]):
        return "Confidential VM disk: contents are encrypted with keys bound to the VM and can't be read"
    if resource.get("ade"):
        return "Azure Disk Encryption (BitLocker/dm-crypt inside the guest): files need the key from Key Vault"
    return None


_ID = re.compile(r"/subscriptions/(?P<sub>[^/]+)/resourceGroups/(?P<rg>[^/]+)/providers/Microsoft\.Compute/"
                 r"(?P<kind>disks|snapshots)/(?P<name>[^/]+)$", re.IGNORECASE)


def parse_id(resource_id: str) -> dict:
    match = _ID.match(resource_id)
    if not match:
        raise AzureError(f"not a disk or snapshot resource ID: {resource_id}")
    return {**match.groupdict(), "kind": match["kind"].lower().rstrip("s")}


def find(target: str, subscription: str | None) -> dict:
    """Resolve a resource ID or a unique disk/snapshot name to {id, kind, ...}."""
    if target.startswith("/subscriptions/"):
        return {"id": target, **parse_id(target)}
    matches = []
    for kind in ("snapshot", "disk"):
        for resource in list_resources(kind, subscription):
            if resource["name"].lower() == target.lower():
                matches.append({**resource, **parse_id(resource["id"])})
    if not matches:
        raise AzureError(f"no disk or snapshot named {target!r}")
    if len(matches) > 1:
        raise AzureError(f"{target!r} is ambiguous; pass the full resource ID:\n  " + "\n  ".join(m["id"] for m in matches))
    return matches[0]


def create_snapshot(disk_id: str, name: str | None = None) -> str:
    parts = parse_id(disk_id)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    name = name or f"cdexp-{parts['name'][:50]}-{stamp}"
    result = az("snapshot", "create", "-g", parts["rg"], "-n", name, "--source", disk_id, "--incremental", "true",
                "--tags", "created-by=CloudDiskExplorer", f"cdexp-source={parts['name']}", f"cdexp-created={stamp}",
                subscription=parts["sub"])
    return result["id"]


def grant_read(snapshot_id: str, seconds: int) -> str:
    parts = parse_id(snapshot_id)
    result = az("snapshot", "grant-access", "-g", parts["rg"], "-n", parts["name"], "--access-level", "Read",
                "--duration-in-seconds", str(seconds), subscription=parts["sub"])
    # The output key's capitalization has varied between CLI versions.
    for key in ("accessSAS", "accessSas", "accessSasUri"):
        if result and result.get(key):
            return result[key]
    raise AzureError("grant-access returned no SAS URL")


def revoke(snapshot_id: str) -> None:
    parts = parse_id(snapshot_id)
    az("snapshot", "revoke-access", "-g", parts["rg"], "-n", parts["name"], subscription=parts["sub"])


def delete_snapshot(snapshot_id: str) -> None:
    parts = parse_id(snapshot_id)
    az("snapshot", "delete", "-g", parts["rg"], "-n", parts["name"], subscription=parts["sub"])


def write_secret(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value + "\n")
    os.replace(tmp, path)
