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
import subprocess
from datetime import datetime, timezone
from pathlib import Path


class AzureError(RuntimeError):
    pass


CLI_TIMEOUT = 30 * 60      # seconds one az call may take: longer than any it makes (a snapshot, a SAS grant)

def az(*args: str, subscription: str | None = None, secret_env: dict | None = None) -> object:
    """Run `az`. `secret_env` passes secrets (a storage key) as environment variables, never as arguments
    (which other local users can read in the process list); they are removed from any error message."""
    import os

    from .winpath import cli_command, program

    az = cli_command("az")
    if az is None and program("az", scripts=True):
        raise AzureError("the Azure CLI here is az.cmd, a batch file, and its own Python (..\\python.exe running "
                         "azure.cli) was not found beside it: cdexp does not run a batch file with arguments, since "
                         "cmd.exe would read them as commands")
    if az is None:
        raise AzureError("the Azure CLI (az) is not installed; see https://aka.ms/azure-cli")
    command = [*az, *args, "-o", "json"]
    if subscription:
        command += ["--subscription", subscription]
    env = None
    if secret_env:
        # Nothing else may supply a storage credential: a connection string or SAS token already in the
        # environment would win over our key (and is often built from the primary key).
        env = {k: v for k, v in os.environ.items()
               if k not in ("AZURE_STORAGE_CONNECTION_STRING", "AZURE_STORAGE_SAS_TOKEN", "AZURE_STORAGE_AUTH_MODE",
                            "AZURE_STORAGE_ACCOUNT", "AZURE_STORAGE_KEY")}
        env.update(secret_env)
    # no stdin, so a prompt fails at once, and a time limit, so a stalled network ends: an az waiting on either hung
    # the command, or a GUI request, with no end (the engineering review's D-604)
    try:
        result = subprocess.run(command, capture_output=True, text=True, env=env, encoding="utf-8",
                                stdin=subprocess.DEVNULL, timeout=CLI_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise AzureError(f"az {' '.join(args[:3])} gave no answer in {CLI_TIMEOUT // 60} minutes: stopped") from None
    if result.returncode != 0:
        message = [line.strip() for line in result.stderr.strip().splitlines() if line.strip()]
        # az ends some errors with a detail line ("Target: ..."): prefer its own "Message:" or "ERROR:" line
        said = [line for line in message if line.startswith(("Message:", "ERROR:"))]
        text = (said[0] if said else message[-1]) if message else f"az {' '.join(args)} failed"
        for name, value in (secret_env or {}).items():
            if name != "AZURE_STORAGE_ACCOUNT":
                text = text.replace(value, "<redacted>")
        raise AzureError(text)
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
    # In the disk's region: without --location az uses the resource group's, which a disk need not share
    location = az("disk", "show", "--ids", disk_id, "--query", "location", subscription=parts["sub"])
    result = az("snapshot", "create", "-g", parts["rg"], "-n", name, "--source", disk_id, "--incremental", "true",
                *(("--location", location) if location else ()),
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
    from . import private

    private.mkdir(path.parent)
    tmp = path.with_suffix(".tmp")
    fd = private.open_fresh(tmp)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(value + "\n")
    os.replace(tmp, path)


# -- tenants, storage accounts, containers and blobs (the Explorer tree; `azure tenants`, `azure blobs`) --

DISK_IMAGE_SUFFIXES = (".vhd", ".vhdx", ".img", ".raw", ".dd", ".bin", ".iso", ".udf", ".dmg", ".mdf", ".mds", ".cue")
MAX_BLOBS = 5000
USER_DELEGATION_MAX = 7 * 86400  # Azure's limit for a user delegation key


def accounts() -> list[dict]:
    """Every subscription the signed-in account sees, with its tenant (`az account list`)."""
    return az("account", "list", "--query", "[].{id:id, name:name, isDefault:isDefault, tenantId:tenantId, "
                                            "tenantName:tenantDisplayName, tenantDomain:tenantDefaultDomain}") or []


def tenants() -> list[dict]:
    grouped: dict[str, dict] = {}
    for sub in accounts():
        tenant = grouped.setdefault(sub["tenantId"], {"id": sub["tenantId"], "name": sub.get("tenantName"),
                                                       "domain": sub.get("tenantDomain"), "subscriptions": []})
        tenant["subscriptions"].append({"id": sub["id"], "name": sub["name"], "isDefault": bool(sub.get("isDefault"))})
    return sorted(grouped.values(), key=lambda t: (t["name"] or t["id"]).lower())


def storage_accounts(subscription: str) -> list[dict]:
    return az("storage", "account", "list", "--query", "[].{name:name, resourceGroup:resourceGroup, id:id, kind:kind}",
              subscription=subscription) or []


def containers(subscription: str, account: str, key: str | None = None) -> list[str]:
    auth = [] if key else ["--auth-mode", "login"]
    return _data_plane(account, lambda: az(
        "storage", "container", "list", "--account-name", account, *auth, "--query", "[].name",
        subscription=subscription, secret_env=_key_env(account, key) if key else None) or [])


NO_DATA_ROLE = "no_data_role"


def _data_plane(account: str, call):
    """Run a blob data-plane call with the signed-in identity; explain a missing data role plainly."""
    try:
        return call()
    except AzureError as exc:
        if "auth-mode" in str(exc) or "AuthorizationPermissionMismatch" in str(exc):
            raise AzureError(f"your sign-in has no blob data role on storage account {account}: listing blobs and "
                             f"reading them needs Storage Blob Data Reader (and Storage Blob Delegator for a "
                             f"read-only SAS) on the account or container, or the account's secondary access key "
                             f"({NO_DATA_ROLE})") from None
        raise


# -- the storage account's secondary access key -----------------------------------------------------
#
# Where a sign-in has no blob data role, the account key can list and read blobs. Only the SECONDARY key
# (key2) is ever used: fetched alone (`az` filters the listing, so the primary never reaches Cloud Disk
# Explorer), or, when typed in, accepted only once it is confirmed to be key2. Keys are never stored on
# disk, logged, or put on a command line; `az` gets them as AZURE_STORAGE_KEY. A SAS signed with key2
# stops working when key2 is rotated, without disturbing anyone who uses the primary key.

def _key_env(account: str, key: str) -> dict:
    """The verified secondary key, pinned: an explicit connection string in the environment outranks both
    `~/.azure/config` ([storage] connection_string) and any other variable, so az can use nothing else."""
    return {"AZURE_STORAGE_ACCOUNT": account, "AZURE_STORAGE_KEY": key,
            "AZURE_STORAGE_CONNECTION_STRING": f"DefaultEndpointsProtocol=https;AccountName={account};"
                                               f"AccountKey={key};EndpointSuffix=core.windows.net"}


def secondary_key(subscription: str, account: str) -> str:
    """The account's secondary key (key2), through the management plane (needs listKeys permission)."""
    key = az("storage", "account", "keys", "list", "--account-name", account,
             "--query", "[?keyName=='key2'].value | [0]", subscription=subscription)
    if not isinstance(key, str) or not key:
        raise AzureError(f"storage account {account} returned no secondary key (key2)")
    return key


def verify_secondary_key(subscription: str, account: str, key: str) -> None:
    """Accept `key` only if it is the account's secondary key (the primary is refused)."""
    import hmac

    key = key.strip()
    try:
        secondary = secondary_key(subscription, account)
    except AzureError as exc:
        raise AzureError(f"cannot confirm that this is the secondary key of {account}: your sign-in cannot list "
                         f"the account's keys ({exc}). Only a key confirmed as the secondary (key2) is used") from None
    if not hmac.compare_digest(key.encode(), secondary.encode()):
        raise AzureError(f"this is not the secondary key (key2) of storage account {account}; Cloud Disk "
                         f"Explorer uses only the secondary key, never the primary")


def blobs(subscription: str, account: str, container: str, key: str | None = None) -> list[dict]:
    """Page blobs and blobs named like disk images (anything else is not a disk)."""
    return _data_plane(account, lambda: _blobs(subscription, account, container, key))


def _blobs(subscription: str, account: str, container: str, key: str | None) -> list[dict]:
    auth = [] if key else ["--auth-mode", "login"]
    found = az("storage", "blob", "list", "--account-name", account, "--container-name", container, *auth,
               "--num-results", str(MAX_BLOBS),
               "--query", "[].{name:name, size:properties.contentLength, type:properties.blobType}",
               subscription=subscription, secret_env=_key_env(account, key) if key else None) or []
    return [b for b in found if b.get("type") == "PageBlob" or b["name"].lower().endswith(DISK_IMAGE_SUFFIXES)]


def blob_read_url(subscription: str, account: str, container: str, blob: str, seconds: int,
                  key: str | None = None) -> str:
    """A read-only SAS URL for one blob, at most 7 days: a user delegation SAS with the sign-in, or with
    `key` (the verified secondary key) a service SAS signed with it."""
    import datetime

    if seconds > USER_DELEGATION_MAX:
        raise AzureError("a read-only blob SAS from Cloud Disk Explorer lasts at most 7 days")
    expiry = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%MZ")
    auth = [] if key else ["--auth-mode", "login", "--as-user"]
    url = _data_plane(account, lambda: az(
        "storage", "blob", "generate-sas", "--account-name", account, "--container-name", container, "--name", blob,
        "--permissions", "r", "--expiry", expiry, *auth, "--https-only", "--full-uri",
        subscription=subscription, secret_env=_key_env(account, key) if key else None))
    if not isinstance(url, str) or not url.startswith("https://"):
        raise AzureError("az did not return a SAS URL")
    return url


def find_storage_account(account: str) -> dict | None:
    """The subscription and resource group of a storage account, searched across every subscription."""
    for sub in accounts():
        for found in storage_accounts(sub["id"]):
            if found["name"].lower() == account.lower():
                return {**found, "subscription": sub["id"]}
    return None
