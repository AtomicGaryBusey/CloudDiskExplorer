"""Google Cloud through `gcloud` (`cdexp gcp ...` and the GUI's GCP view). See docs/design/gcp.md.

Google Cloud has no API that reads snapshot data. `open` therefore makes a disk from the snapshot and
attaches it read-only to a small reader VM (no external IP, no service account) that runs
cdexp/gcp_reader.py: it serves the raw disk by HTTP range reads behind a random token. Cloud Disk Explorer
reaches it through an IAP TCP tunnel (`gcloud compute start-iap-tunnel`) and reads it with RemoteDisk.

Everything Cloud Disk Explorer creates carries the label created-by=clouddiskexplorer, and `close` deletes
only that: the reader VM, the disk made from the snapshot, the snapshot when Cloud Disk Explorer took it,
and the IAP firewall rule when no reader is left. Credentials stay with gcloud.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from pathlib import Path

LABEL = "created-by=clouddiskexplorer"
LABEL_KEY, LABEL_VALUE = LABEL.split("=")
PORT = 8443
NETWORK_TAG = "cdexp-reader"
FIREWALL = "cdexp-allow-iap-to-reader"
IAP_RANGE = "35.235.240.0/20"  # where IAP TCP forwarding connects from
MACHINE = "e2-small"
IMAGE = ("debian-cloud", "debian-12")


class GcpError(RuntimeError):
    pass


def gcloud(*args: str, project: str | None = None, json_out: bool = True):
    if shutil.which("gcloud") is None:
        raise GcpError("the Google Cloud CLI (gcloud) is not installed; see https://cloud.google.com/sdk")
    command = ["gcloud", *args, "--quiet"]
    if project:
        command += ["--project", project]
    if json_out:
        command += ["--format", "json"]
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8")
    if result.returncode != 0:
        lines = [line for line in result.stderr.strip().splitlines()
                 if line.strip() and "environment' tag" not in line and not line.startswith(("Please", "  $"))]
        text = next((line for line in lines if "ERROR" in line), lines[-1] if lines else f"gcloud {args[0]} failed")
        if "auth tokens" in text or "gcloud auth login" in result.stderr:
            text = "gcloud is not signed in (or its token expired): run `gcloud auth login`"
        raise GcpError(text.replace("ERROR: ", ""))
    if not json_out:
        return result.stdout
    return json.loads(result.stdout) if result.stdout.strip() else None


def _short(url: str | None) -> str | None:
    return url.rsplit("/", 1)[-1] if url else None


def default_project() -> str | None:
    value = gcloud("config", "get-value", "project", json_out=False).strip()
    return value or None


def projects() -> list[dict]:
    return [{"id": p["projectId"], "name": p.get("name"), "number": p.get("projectNumber")}
            for p in gcloud("projects", "list") or []]


def instances(project: str) -> list[dict]:
    return [{"name": i["name"], "zone": _short(i["zone"]), "status": i["status"],
             "disks": [_short(d.get("source")) for d in i.get("disks", [])]}
            for i in gcloud("compute", "instances", "list", project=project) or []]


def resources(project: str) -> list[dict]:
    """Disks and snapshots of a project (`gcp disks`), each with the VM using the disk."""
    found = []
    for d in gcloud("compute", "disks", "list", project=project) or []:
        labels = d.get("labels", {})
        found.append({"kind": "disk", "name": d["name"], "zone": _short(d.get("zone")),
                      "region": _short(d.get("region")), "sizeGb": int(d.get("sizeGb", 0)),
                      "state": d.get("status"), "instance": _short((d.get("users") or [None])[0]),
                      "source": _short(d.get("sourceSnapshot") or d.get("sourceImage")),
                      "encrypted": "diskEncryptionKey" in d, "reader": labels.get("cdexp-role") == "reader",
                      "created_by_cdexp": labels.get(LABEL_KEY) == LABEL_VALUE})
    by_disk = {(r["name"]): r for r in found}
    for s in gcloud("compute", "snapshots", "list", project=project) or []:
        source = _short(s.get("sourceDisk"))
        disk = by_disk.get(source or "")
        labels = s.get("labels", {})
        found.append({"kind": "snapshot", "name": s["name"], "zone": disk["zone"] if disk else None,
                      "region": None, "sizeGb": int(s.get("diskSizeGb", 0)), "state": s.get("status"),
                      "instance": disk["instance"] if disk else None, "source": source,
                      "sourceZone": _short(s.get("sourceDisk", "").split("/disks/")[0]) if s.get("sourceDisk") else None,
                      "created": s.get("creationTimestamp"), "encrypted": "snapshotEncryptionKey" in s,
                      "reader": False, "created_by_cdexp": labels.get(LABEL_KEY) == LABEL_VALUE})
    return [r for r in found if not r["reader"]]


def find(target: str, project: str) -> dict:
    matches = [r for r in resources(project) if r["name"] == target]
    if not matches:
        raise GcpError(f"no disk or snapshot {target!r} in project {project}")
    if len(matches) > 1:
        raise GcpError(f"{target!r} names {len(matches)} resources; use the snapshot's name")
    return matches[0]


def _safe(name: str) -> str:
    """A Compute Engine resource name: lowercase letters, digits and hyphens, starting with a letter."""
    text = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")
    return ("x" + text if not text[:1].isalpha() else text)[:40]


def create_snapshot(disk: str, zone: str, project: str, log=lambda *_: None) -> str:
    name = f"cdexp-{_safe(disk)[:30]}-{time.strftime('%Y%m%d%H%M%S', time.gmtime())}"
    log(f"creating snapshot {name} of {disk}")
    gcloud("compute", "disks", "snapshot", disk, "--zone", zone, "--snapshot-names", name, "--labels", LABEL,
           project=project)
    return name


def snapshot_created_by_us(snapshot: str, project: str) -> bool:
    found = gcloud("compute", "snapshots", "describe", snapshot, project=project)
    return (found.get("labels") or {}).get(LABEL_KEY) == LABEL_VALUE


def _ensure_firewall(project: str, log) -> None:
    existing = gcloud("compute", "firewall-rules", "list", "--filter", f"name={FIREWALL}", project=project) or []
    if existing:
        return
    log(f"creating firewall rule {FIREWALL}: IAP ({IAP_RANGE}) to tcp:{PORT} on VMs tagged {NETWORK_TAG} only")
    gcloud("compute", "firewall-rules", "create", FIREWALL, "--network", "default", "--direction", "INGRESS",
           "--action", "allow", "--rules", f"tcp:{PORT}", "--source-ranges", IAP_RANGE,
           "--target-tags", NETWORK_TAG, "--description",
           "Cloud Disk Explorer: IAP TCP forwarding to its reader VMs (deleted with the last reader)",
           project=project)


STARTUP = """#!/bin/bash
# Cloud Disk Explorer reader: serve /dev/disk/by-id/google-evidence (attached read-only) on port {port}.
set -eu
M=http://metadata.google.internal/computeMetadata/v1/instance/attributes
install -d -m 0755 /opt/cdexp
curl -sfH 'Metadata-Flavor: Google' "$M/cdexp-reader" -o /opt/cdexp/reader.py
install -d -m 0700 /run/cdexp
curl -sfH 'Metadata-Flavor: Google' "$M/cdexp-token" -o /run/cdexp/token
chmod 0644 /opt/cdexp/reader.py
systemctl stop cdexp-reader 2>/dev/null || true
# A throwaway user that can only read block devices, in a read-only file system view, no new privileges.
systemd-run --unit cdexp-reader -p DynamicUser=yes -p SupplementaryGroups=disk -p LoadCredential=token:/run/cdexp/token \\
  -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes -p NoNewPrivileges=yes \\
  /bin/sh -c 'exec python3 /opt/cdexp/reader.py /dev/disk/by-id/google-evidence {port} "$CREDENTIALS_DIRECTORY/token"'
"""


def start_reader(snapshot: str, zone: str, project: str, token: str, log=lambda *_: None) -> dict:
    """Make a disk from the snapshot and a reader VM with it attached read-only. Returns their names."""
    base = f"cdexp-{_safe(snapshot)[:28]}-{time.strftime('%H%M%S', time.gmtime())}"
    disk, vm = f"{base}-disk", f"{base}-vm"
    _ensure_firewall(project, log)
    log(f"creating disk {disk} from snapshot {snapshot} in {zone}")
    gcloud("compute", "disks", "create", disk, "--zone", zone, "--source-snapshot", snapshot, "--type",
           "pd-balanced", "--labels", f"{LABEL},cdexp-role=reader", project=project)
    reader = (Path(__file__).parent / "gcp_reader.py").read_text(encoding="utf-8")
    meta = Path(_scratch()) / f"{vm}.meta"
    meta.mkdir(parents=True, exist_ok=True)
    try:
        (meta / "startup").write_text(STARTUP.format(port=PORT), encoding="utf-8")
        (meta / "reader").write_text(reader, encoding="utf-8")
        token_file = meta / "token"
        token_file.write_text(token, encoding="ascii")
        token_file.chmod(0o600)
        log(f"creating reader VM {vm} ({MACHINE}, no external IP, no service account; the disk read-only)")
        try:
            gcloud("compute", "instances", "create", vm, "--zone", zone, "--machine-type", MACHINE,
                   "--image-project", IMAGE[0], "--image-family", IMAGE[1], "--no-address",
                   "--no-service-account", "--no-scopes", "--shielded-secure-boot", "--shielded-vtpm",
                   "--tags", NETWORK_TAG, "--labels", f"{LABEL},cdexp-role=reader",
                   "--disk", f"name={disk},device-name=evidence,mode=ro,auto-delete=no",
                   "--metadata-from-file",
                   f"startup-script={meta / 'startup'},cdexp-reader={meta / 'reader'},cdexp-token={token_file}",
                   project=project)
        except GcpError:
            _delete_quietly("disks", disk, zone, project)
            raise
    finally:
        shutil.rmtree(meta, ignore_errors=True)
    return {"vm": vm, "disk": disk, "zone": zone}


def _scratch() -> str:
    import tempfile

    return tempfile.mkdtemp(prefix="cdexp-gcp-")


def _delete_quietly(kind: str, name: str, zone: str | None, project: str) -> None:
    try:
        gcloud("compute", kind, "delete", name, *(["--zone", zone] if zone else []), project=project, json_out=False)
    except GcpError:
        pass


def stop_reader(vm: str, disk: str, zone: str, project: str, log=lambda *_: None) -> None:
    for kind, name in (("instances", vm), ("disks", disk)):
        found = gcloud("compute", kind, "list", "--filter", f"name={name}", project=project) or []
        if not found:
            continue
        if (found[0].get("labels") or {}).get(LABEL_KEY) != LABEL_VALUE:
            raise GcpError(f"refusing to delete {name}: it is not labelled {LABEL}")
        log(f"deleting {kind[:-1]} {name}")
        gcloud("compute", kind, "delete", name, "--zone", zone, project=project, json_out=False)
    readers = gcloud("compute", "instances", "list", "--filter", f"labels.cdexp-role=reader", project=project) or []
    if not readers:
        if gcloud("compute", "firewall-rules", "list", "--filter", f"name={FIREWALL}", project=project):
            log(f"deleting firewall rule {FIREWALL} (no reader VMs left)")
            gcloud("compute", "firewall-rules", "delete", FIREWALL, project=project, json_out=False)


def delete_snapshot(snapshot: str, project: str) -> None:
    if not snapshot_created_by_us(snapshot, project):
        raise GcpError(f"refusing to delete snapshot {snapshot}: it is not labelled {LABEL}")
    gcloud("compute", "snapshots", "delete", snapshot, project=project, json_out=False)


# -- the tunnel -------------------------------------------------------------------------------

def _free_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Tunnel:
    """`gcloud compute start-iap-tunnel` to the reader's port, on a free local port, for as long as needed.

    gcloud tests the connection when it starts and exits if the VM is not reachable yet (just created, still
    booting, or IAP has not caught up: "Failed to lookup instance"), so starting is retried until `timeout`.
    """

    def __init__(self, vm: str, zone: str, project: str, timeout: float = 240, log=lambda *_: None):
        import atexit
        import socket

        if shutil.which("gcloud") is None:
            raise GcpError("the Google Cloud CLI (gcloud) is not installed")
        self.process = None
        atexit.register(self.close)
        deadline = time.monotonic() + timeout
        told = False
        error = ""
        while time.monotonic() < deadline:
            self.port = _free_port()
            self.process = subprocess.Popen(
                ["gcloud", "compute", "start-iap-tunnel", vm, str(PORT), f"--local-host-port=127.0.0.1:{self.port}",
                 "--zone", zone, "--project", project],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            while self.process.poll() is None and time.monotonic() < deadline:
                try:
                    socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                    return
                except OSError:
                    time.sleep(0.5)
            if self.process.poll() is None:
                break
            error = self.process.stderr.read().strip().splitlines()[-1:] or [""]
            error = error[0].replace("ERROR: ", "")
            if not told:
                log("waiting for the reader VM to be reachable through IAP (a minute or two after it is created)")
                told = True
            time.sleep(5)
        self.close()
        raise GcpError(f"no IAP tunnel to {vm} within {timeout:.0f}s: {error}")

    def close(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(5)
            except subprocess.TimeoutExpired:
                self.process.kill()


def wait_until_serving(tunnel: Tunnel, token: str, timeout: float = 240, log=lambda *_: None) -> int:
    """Wait for the reader to answer through the tunnel; returns the disk size."""
    import requests

    deadline = time.monotonic() + timeout
    told = False
    while time.monotonic() < deadline:
        try:
            response = requests.head(f"http://127.0.0.1:{tunnel.port}/disk", params={"token": token}, timeout=10)
            if response.status_code == 200:
                return int(response.headers["Content-Length"])
        except requests.RequestException:
            pass
        if not told:
            log("waiting for the reader VM to boot and serve the disk (about a minute)")
            told = True
        time.sleep(5)
    raise GcpError("the reader VM did not start serving in time; see its serial console "
                   "(gcloud compute instances get-serial-port-output)")


# -- gcp:// sources ----------------------------------------------------------------------------

SCHEME = "gcp://"


def make_source(project: str, zone: str, vm: str) -> str:
    return f"{SCHEME}{project}/{zone}/{vm}"


def parse(source: str) -> tuple[str, str, str]:
    parts = source[len(SCHEME):].split("/") if source.startswith(SCHEME) else []
    if len(parts) != 3 or not all(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", p) for p in parts):
        raise GcpError(f"not a Cloud Disk Explorer GCP reader source: {source}")
    return parts[0], parts[1], parts[2]


def token_file(vm: str) -> Path:
    from . import cli

    return cli.CONFIG / "gcp" / f"{vm}.token"


def open_reader(source: str, cache_dir: Path | None = None):
    """Open a gcp:// source: an IAP tunnel to its reader VM, read with RemoteDisk; closing the disk closes
    the tunnel."""
    from .blob import RemoteDisk, RemoteError

    project, zone, vm = parse(source)
    try:
        token = token_file(vm).read_text(encoding="ascii").strip()
    except OSError:
        raise RemoteError(f"no token for reader VM {vm}; it was not opened with `cdexp gcp open` here") from None
    try:
        tunnel = Tunnel(vm, zone, project)
    except GcpError as exc:
        raise RemoteError(str(exc)) from None

    class ReaderDisk(RemoteDisk):
        def close(self):
            try:
                super().close()
            finally:
                tunnel.close()

    try:
        return ReaderDisk(f"http://127.0.0.1:{tunnel.port}/disk?token={token}", cache_dir=cache_dir,
                          cache_key=source, workers=8)
    except Exception:
        tunnel.close()
        raise
