"""Google Cloud through `gcloud` (`cdexp gcp ...` and the GUI's GCP view). See docs/design/gcp.md.

Google Cloud has no API that reads snapshot data. `open` therefore makes a disk from the snapshot and
attaches it read-only to a small reader VM (no external IP, no service account) that runs
cdexp/gcp_reader.py: it serves the raw disk by HTTPS range reads, with a certificate made for it here (gcptls.py), to clients that prove they hold a random token
(the token itself never travels, and every answer is authenticated with it too). Cloud Disk Explorer
reaches it through an IAP TCP tunnel (`gcloud compute start-iap-tunnel`) and reads it with RemoteDisk.

Everything Cloud Disk Explorer creates carries the label created-by=clouddiskexplorer, for people and listings. What
may be deleted is told by Google's own number of each resource, kept on this computer when it was made (gcpmade.py):
the reader VM, the disk made from the snapshot, the snapshot when Cloud Disk Explorer took it, and the IAP firewall
rule when no reader is left. Credentials stay with gcloud.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from . import gcpmade, gcptls
from .winpath import remove_tree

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


class ComputeDisabled(GcpError):
    """The project does not have the Compute Engine API enabled."""


class NoAnswer(GcpError):
    """gcloud was still running when its time was up."""


class ReadersBusy(GcpError):
    """Another open, close or cleanup kept the project's readers for as long as this one would wait."""


BATCH_GCLOUD = ("the Google Cloud CLI here is gcloud.cmd, a batch file, and no Python to run its ..\\lib\\gcloud.py "
                "was found as gcloud.cmd looks (CLOUDSDK_PYTHON as an absolute path, the SDK's bundled Python, or python "
                "on the PATH): cdexp does not run a batch file with arguments, since cmd.exe would read them as commands")


CLI_TIMEOUT = 30 * 60      # seconds one gcloud call may take: longer than any it makes (a snapshot, an image)

def gcloud(*args: str, project: str | None = None, json_out: bool = True, timeout: float | None = None):
    """What gcloud says. `timeout`: seconds for a call that something waits for, in place of CLI_TIMEOUT."""
    from .winpath import cli_command, program

    found = cli_command("gcloud")
    if found is None and program("gcloud", scripts=True):
        raise GcpError(BATCH_GCLOUD)
    if found is None:
        raise GcpError("the Google Cloud CLI (gcloud) is not installed; see https://cloud.google.com/sdk")
    command = [*found, *args, "--quiet"]
    if project:
        command += ["--project", project]
    if json_out:
        command += ["--format", "json"]
    # no stdin and a time limit, as for az (the engineering review's D-604): --quiet answers gcloud's own prompts,
    # not a credential helper's, and a stalled network hung the call with no end
    try:
        result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                                stdin=subprocess.DEVNULL, timeout=timeout or CLI_TIMEOUT)
    except subprocess.TimeoutExpired:
        within = f"{timeout:.0f} seconds" if timeout else f"{CLI_TIMEOUT // 60} minutes"
        raise NoAnswer(f"gcloud {' '.join(args[:3])} gave no answer in {within}: stopped") from None
    if result.returncode != 0:
        lines = [line for line in result.stderr.strip().splitlines()
                 if line.strip() and "environment' tag" not in line and not line.startswith(("Please", "  $"))]
        first = next((i for i, line in enumerate(lines) if "ERROR" in line), None)
        if first is None:
            text = lines[-1] if lines else f"gcloud {args[0]} failed"
        else:  # gcloud puts the reason on the lines after "Could not fetch resource:"
            text = " ".join(line.strip(" -") for line in lines[first:first + 4])
        if "auth tokens" in text or "gcloud auth login" in result.stderr:
            text = "gcloud is not signed in (or its token expired): run `gcloud auth login`"
        elif "Compute Engine API has not been used" in result.stderr:   # gcloud repeats it with a long URL
            raise ComputeDisabled(f"Compute Engine is not enabled in project {project or '(gcloud default)'}")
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


def customer_key(key) -> str | None:
    """Whose key a disk's `diskEncryptionKey` or a snapshot's `snapshotEncryptionKey` names: "managed" (CMEK: a Cloud
    KMS key, by its name), "supplied" (CSEK: Google keeps only the key's SHA-256), "unknown" (neither is given), or None
    when there is no such field (Google's own keys)."""
    if key is None:
        return None
    if isinstance(key, dict) and key.get("kmsKeyName"):
        return "managed"
    return "supplied" if isinstance(key, dict) and key.get("sha256") else "unknown"


def readability_warning(resource: dict) -> str | None:
    """What has to be true before a listed disk or snapshot can be read, as azure.readability_warning says it. Only
    what the listing proves; a supplied key's SHA-256 is not shown."""
    key = resource.get("customer_key")
    if key == "supplied":
        return ("encrypted with a customer-supplied key (CSEK), which Google does not keep: `gcp open` cannot give "
                "Google that key, so it cannot open this")
    if key == "managed":
        return (f"encrypted with the customer's Cloud KMS key {resource.get('kms_key')} (CMEK): it opens only if that "
                f"key is enabled and Compute Engine's service agent (or the service account set for the key) may decrypt "
                f"with it, which the listing does not say")
    if key:
        return "encrypted with a customer's key; Google does not say which kind, so whether this opens is not known"
    if resource.get("source_customer_key"):
        return ("its source disk was encrypted with a customer's key, but the snapshot names no key of its own: whether "
                "it opens is not known")
    return None


def _key_fields(key, source_key=None) -> dict:
    kind = customer_key(key)
    fields = {"encrypted": kind is not None, "customer_key": kind,
              "kms_key": key["kmsKeyName"] if kind == "managed" else None,
              "source_customer_key": customer_key(source_key)}
    return {**fields, "warning": readability_warning(fields)}


def resources(project: str) -> list[dict]:
    """Disks and snapshots of a project (`gcp disks`), each with the VM using the disk."""
    found = []
    for d in gcloud("compute", "disks", "list", project=project) or []:
        labels = d.get("labels", {})
        found.append({"kind": "disk", "name": d["name"], "id": d.get("id"), "zone": _short(d.get("zone")),
                      "region": _short(d.get("region")), "sizeGb": int(d.get("sizeGb", 0)),
                      "state": d.get("status"), "instance": _short((d.get("users") or [None])[0]),
                      "source": _short(d.get("sourceSnapshot") or d.get("sourceImage")),
                      **_key_fields(d.get("diskEncryptionKey")), "reader": labels.get("cdexp-role") == "reader",
                      "created_by_cdexp": labels.get(LABEL_KEY) == LABEL_VALUE})
    by_disk = {(r["name"]): r for r in found}
    for s in gcloud("compute", "snapshots", "list", project=project) or []:
        source = _short(s.get("sourceDisk"))
        disk = by_disk.get(source or "")
        labels = s.get("labels", {})
        found.append({"kind": "snapshot", "name": s["name"], "id": s.get("id"), "zone": disk["zone"] if disk else None,
                      "region": None, "sizeGb": int(s.get("diskSizeGb", 0)), "state": s.get("status"),
                      "instance": disk["instance"] if disk else None, "source": source,
                      "sourceZone": _short(s.get("sourceDisk", "").split("/disks/")[0]) if s.get("sourceDisk") else None,
                      "created": s.get("creationTimestamp"),
                      **_key_fields(s.get("snapshotEncryptionKey"), s.get("sourceDiskEncryptionKey")),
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


def _stamp(form: str = "%H%M%S") -> str:
    """The end of a name made here: the time, and what makes it another name than any made in that second (an operation
    is found by the name, and two of one name prove nothing)."""
    return f"{time.strftime(form, time.gmtime())}-{secrets.token_hex(3)}"


def create_snapshot(disk: str, zone: str, project: str, log=lambda *_: None) -> str:
    name = f"cdexp-{_safe(disk)[:30]}-{_stamp('%Y%m%d%H%M%S')}"
    log(f"creating snapshot {name} of {disk}")
    gcpmade.asked("snapshots", name, project)
    # `snapshots create`, not `disks snapshot`: the operation of that one is about the disk, so has the disk's number
    gcloud("compute", "snapshots", "create", name, "--source-disk", disk, "--source-disk-zone", zone,
           "--labels", LABEL, project=project)
    against = _keep_number("snapshots", name, project, None, log)
    if against:
        raise GcpError(f"snapshot {name} is not shown to be the one made here: {against}. Nothing was read from it")
    return name


# -- what was made here, by Google's numbers (gcpmade.py) ---------------------------------------------------------

OPERATION_TRIES = 4             # Google lists an operation a moment after it is done
OPERATION_WAIT = 2.0            # seconds between them


def _insertions(kind: str, name: str, project: str, zone: str | None) -> list[dict]:
    """The operations, as Google keeps them, that made a resource of this name here (its Operation resource's
    `operationType` and `targetLink`)."""
    place = f"zones/{zone}" if zone else "global"
    link = f"/projects/{project}/{place}/{'firewalls' if kind == 'firewall-rules' else kind}/{name}"
    found = gcloud("compute", "operations", "list", *(["--zones", zone] if zone else ["--global"]),
                   "--filter", f"operationType=insert AND targetLink~/{name}$", project=project)
    return [o for o in found if isinstance(o, dict) and o.get("operationType") == "insert"
            and str(o.get("targetLink") or "").endswith(link)] if isinstance(found, list) else []


def _keep_number(kind: str, name: str, project: str, zone: str | None, log, before=()) -> str | None:
    """The receipt of a resource just made: the number in the operation that made it (`targetId`). Never the number of
    what has the name now: gcloud's own answer and `describe` both look the name up after the making, and whoever can
    edit the project can have put another thing there by then (Codex's review of acf_b56e9f2f, 2026-12-25). Where not
    exactly one finished operation made it, `before` (the ones known earlier) left out, there is no receipt, so it is
    never deleted. Returned: what Google lists against its being the one made here, or None; that no operation is
    listed is not that."""
    reason, against = "Google lists no operation that made it", None
    try:
        for again in range(OPERATION_TRIES):
            if again:
                time.sleep(OPERATION_WAIT)
            found = [o for o in _insertions(kind, name, project, zone) if o.get("name") not in before]
            if len(found) > 1:
                reason = against = f"{len(found)} operations made one of this name"
                break
            if found and found[0].get("status") == "DONE":
                if found[0].get("error"):
                    reason = against = "the operation that made it says that it failed"
                elif gcpmade.made(kind, name, project, zone, found[0].get("targetId")):
                    return None
                else:
                    reason = "the operation that made it does not give its number"
                break
    except GcpError as exc:
        reason = str(exc)
    log(f"warning: {_one(kind)} {name} was made, but which one it is could not be kept ({reason}): Cloud Disk Explorer "
        f"will not delete it. Afterwards: {_by_hand(kind, name, project, zone)}")
    return against


def _one(kind: str) -> str:
    return {"firewall-rules": "firewall rule"}.get(kind, kind[:-1])


def _by_hand(kind: str, name: str, project: str, zone: str | None) -> str:
    return f"gcloud compute {kind} delete {name}" + (f" --zone {zone}" if zone else "") + f" --project {project}"


def _why_not_ours(kind: str, name: str, project: str, zone: str | None, found: dict) -> str | None:
    try:
        return gcpmade.why_not(kind, name, project, zone, found)
    except gcpmade.Damaged as exc:
        return str(exc)


def _there(kind: str, name: str, project: str, zone: str | None, timeout: float | None = None) -> dict | None:
    """The resource of that name (and zone) as Google lists it now, or None."""
    found = gcloud("compute", kind, "list", "--filter", f"name={name}", project=project, timeout=timeout) or []
    return next((f for f in found if f.get("name") == name and (zone is None or _short(f.get("zone")) == zone)), None)


def _owned(kind: str, name: str, project: str, zone: str | None) -> dict | None:
    """The resource, None when it is not there, GcpError when it is not shown to be the one made here."""
    found = _there(kind, name, project, zone)
    why = found and _why_not_ours(kind, name, project, zone, found)
    if why:
        raise GcpError(f"refusing to delete {_one(kind)} {name} in {project}: {why}. If it is yours to delete: "
                       f"{_by_hand(kind, name, project, zone)}")
    return found


def _delete(kind: str, name: str, project: str, zone: str | None = None, log=lambda *_: None) -> bool:
    """Delete a resource this computer made, its number compared just before; False when it is not there. Every
    deletion here goes through this."""
    if _owned(kind, name, project, zone) is None:
        return False
    log(f"deleting {_one(kind)} {name}")
    gcloud("compute", kind, "delete", name, *(["--zone", zone] if zone else []), project=project, json_out=False)
    gcpmade.forget(kind, name, project, zone)
    return True


FIREWALL_DESCRIPTION = "Cloud Disk Explorer: IAP TCP forwarding to its reader VMs (deleted with the last reader)"


def _firewall_ours(rule: dict) -> bool:
    """Whether a rule named FIREWALL says that Cloud Disk Explorer made it (firewall rules take no labels: its
    description does). Enough to use a rule that allows only what ours would, never to delete one."""
    return (rule.get("description") or "") == FIREWALL_DESCRIPTION


def _firewall_as_made(rule: dict) -> bool:
    """Whether the rule still allows only what Cloud Disk Explorer made it allow: IAP to tcp:PORT on readers."""
    return (_firewall_ours(rule) and rule.get("direction", "INGRESS") == "INGRESS"
            and list(rule.get("sourceRanges") or []) == [IAP_RANGE]
            and list(rule.get("targetTags") or []) == [NETWORK_TAG]
            and not rule.get("sourceTags") and not rule.get("sourceServiceAccounts") and not rule.get("disabled")
            and [(a.get("IPProtocol"), list(a.get("ports") or [])) for a in rule.get("allowed") or []]
            == [("tcp", [str(PORT)])])


def _ensure_firewall(project: str, log) -> None:
    existing = gcloud("compute", "firewall-rules", "list", "--filter", f"name={FIREWALL}", project=project) or []
    if existing:
        if not _firewall_as_made(existing[0]):
            raise GcpError(f"a firewall rule named {FIREWALL} exists but is not Cloud Disk Explorer's (or no longer "
                           f"allows only IAP, {IAP_RANGE}, to tcp:{PORT} on VMs tagged {NETWORK_TAG}); check it, then "
                           f"delete it to let Cloud Disk Explorer make its own")
        return
    log(f"creating firewall rule {FIREWALL}: IAP ({IAP_RANGE}) to tcp:{PORT} on VMs tagged {NETWORK_TAG} only")
    gcpmade.asked("firewall-rules", FIREWALL, project)
    # its name is the same every time, so the operations of earlier ones are listed too
    try:
        before = {o.get("name") for o in _insertions("firewall-rules", FIREWALL, project, None)}
    except GcpError:
        before = set()      # then an earlier one makes two, and there is no receipt; the rule is made all the same
    gcloud("compute", "firewall-rules", "create", FIREWALL, "--network", "default", "--direction", "INGRESS",
           "--action", "allow", "--rules", f"tcp:{PORT}", "--source-ranges", IAP_RANGE,
           "--target-tags", NETWORK_TAG, "--description", FIREWALL_DESCRIPTION, project=project)
    _keep_number("firewall-rules", FIREWALL, project, None, log, before)


def _reader_disk(disk: str, snapshot: str, zone: str, project: str, log) -> None:
    """A disk made from `snapshot` by a call of its own, so that Google has an operation with its number: one made in
    the call that makes a VM has none."""
    gcpmade.asked("disks", disk, project, zone)
    gcloud("compute", "disks", "create", disk, "--zone", zone, "--source-snapshot", snapshot, "--type", "pd-balanced",
           "--labels", f"{LABEL},cdexp-role=reader", project=project)
    _keep_number("disks", disk, project, zone, log)


def _check_attached(vm: str, disk: str, device: str, wanted: str, zone: str, project: str) -> None:
    """GcpError unless the reader is the one made here and has, read-only and as `device`, the disk made here from the
    snapshot with the number `wanted`, which nothing else has or had: a VM that had it could have written to it.
    gcloud attaches it by its name, which another can have by then (commit security reviews, 2026-12-25). Asked once it
    is attached: Google deletes no disk that a VM uses."""
    found = _there("disks", disk, project, zone)
    why = "it is not there" if found is None else _why_not_ours("disks", disk, project, zone, found)
    users = [] if found is None else found.get("users") or []
    if why is None and not (len(users) == 1 and str(users[0]).endswith(f"/zones/{zone}/instances/{vm}")):
        why = f"Google does not say that {vm} uses it, and nothing else"
    if why is None and found.get("lastDetachTimestamp"):
        why = f"it was detached from a VM before ({found['lastDetachTimestamp']}), which could have written to it"
    if why is None and str(found.get("sourceSnapshotId")) != wanted:
        why = "Google does not say that it was made from this snapshot"
    if why is None:
        reader = _there("instances", vm, project, zone)
        why = "the reader is not there" if reader is None else _why_not_ours("instances", vm, project, zone, reader)
        why = f"of the reader itself, {why}" if why else None
        if why is None and [d.get("mode") for d in reader.get("disks") or [] if d.get("deviceName") == device
                            and str(d.get("source")).endswith(f"/zones/{zone}/disks/{disk}")] != ["READ_ONLY"]:
            why = f"Google does not say that {vm} has it read-only as {device}"
    if why:
        raise GcpError(f"disk {disk} of reader {vm} is not shown to be the copy made of the snapshot: {why}. Nothing was "
                       f"read from it")


def _number_of_snapshot(snapshot: str, project: str) -> str:
    number = snapshot_id(snapshot, project)
    if number is None:
        raise GcpError(f"Google does not give the number of snapshot {snapshot}; nothing was made")
    return number


def number_of_new_snapshot(name: str, disk: str, disk_number: str | None, project: str) -> str:
    """The number of a snapshot just made here of the disk with the number `disk_number`; GcpError unless Google says
    that the one with its name now is of that very disk, and is the one made here. With no receipt it is refused: it can
    be another of the same disk, put in its place moments later, so of another moment of that disk (Codex's review of
    acf_b56e9f2f, 2026-12-25). Whoever looks at it and finds it right can open it as any other snapshot, by its name."""
    found = describe("snapshots", name, project)
    why = _why_not_ours("snapshots", name, project, None, found)
    if why == gcpmade.NOT_SEEN:
        why = "Google has no record of which one was made"
    if why is None and (not disk_number or str(found.get("sourceDiskId")) != disk_number):
        why = f"Google does not say that it is of the disk {disk} that was asked for"
    if why is None and not found.get("id"):
        why = "Google does not give its number"
    if why:
        raise GcpError(f"snapshot {name} is not shown to be the one made here: {why}. Nothing was read from it, and it was not "
                       f"deleted. Look at its disk and its time (gcloud compute snapshots describe {name} --project={project}); if they "
                       f"are right, open it by its name: cdexp gcp open {name} --project {project}")
    return str(found["id"])


def _drop_disk(disk: str, zone: str, project: str, log) -> None:
    """Delete a disk made for a reader that did not get it; it is said where that is not done."""
    try:
        _delete("disks", disk, project, zone, log)
    except GcpError as exc:
        log(f"disk {disk} is left: {exc}")


# The reader's private key, made on the reader and kept in its memory only (KEYS is under /run). A VM that starts again may start
# from the evidence (see start_reader), and must not be taken for the reader: it makes another key, which is not trusted here.
MAKE_KEY = """install -d -m 0700 "$KEYS"
if [ ! -s "$KEYS/certificate" ]; then
  cat > "$KEYS/config" <<END
[req]
distinguished_name = name
x509_extensions = reader
prompt = no
[name]
CN = cdexp reader
[reader]
basicConstraints = critical,CA:FALSE
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
subjectAltName = DNS:$NAME
END
  (umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -sha256 -days "$DAYS" \\
    -config "$KEYS/config" -keyout "$KEYS/key" -out "$KEYS/new" 2>/dev/null)
  mv "$KEYS/new" "$KEYS/certificate"
fi
openssl x509 -in "$KEYS/certificate" -outform DER | openssl base64 -A > "$KEYS/published"
"""

PUBLISHED = "cdexp/certificate"     # the guest attribute with the reader's certificate

STARTUP = """#!/bin/bash
# Cloud Disk Explorer reader: serve the disks attached read-only as evidence, evidence-2, ... on port {port}.
set -euo pipefail
I=http://metadata.google.internal/computeMetadata/v1/instance
M=$I/attributes
KEYS=/run/cdexp-own NAME={name} DAYS={days}
sysctl -qw kernel.panic=0       # after a kernel panic it stays down, and does not start again with the evidence attached
""" + MAKE_KEY + """
install -d -m 0755 /opt/cdexp
curl -sfH 'Metadata-Flavor: Google' "$M/cdexp-reader" -o /opt/cdexp/reader.py
install -d -m 0700 /run/cdexp
for SECRET in token client; do
  curl -sfH 'Metadata-Flavor: Google' "$M/cdexp-$SECRET" -o "/run/cdexp/$SECRET"
done
chmod 0644 /opt/cdexp/reader.py
systemctl stop cdexp-reader 2>/dev/null || true
# A throwaway user that can only read block devices, in a read-only file system view, no new privileges.
systemd-run --unit cdexp-reader -p DynamicUser=yes -p SupplementaryGroups=disk -p LoadCredential=token:/run/cdexp/token \\
  -p LoadCredential=certificate:/run/cdexp-own/certificate -p LoadCredential=key:/run/cdexp-own/key \\
  -p LoadCredential=client:/run/cdexp/client \\
  -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes -p NoNewPrivileges=yes \\
  /bin/sh -c 'exec python3 /opt/cdexp/reader.py /dev/disk/by-id {port} "$CREDENTIALS_DIRECTORY/token" \\
  "$CREDENTIALS_DIRECTORY/certificate" "$CREDENTIALS_DIRECTORY/key" "$CREDENTIALS_DIRECTORY/client"'
curl -sf --retry 5 -X PUT -H 'Metadata-Flavor: Google' --data-binary @/run/cdexp-own/published "$I/guest-attributes/{published}"
"""


def startup_script(vm: str, hours: float) -> str:
    """What the reader `vm` runs as it starts. Its certificate is for a day or two longer than it may run."""
    return STARTUP.format(port=PORT, name=gcptls.name_of(vm), days=int(hours // 24) + 2, published=PUBLISHED)


CERTIFICATE_WAIT = 300.0        # seconds for the VM to start and publish its certificate
CERTIFICATE_AGAIN = 10.0        # seconds between two looks: Google allows 10 in a minute
CERTIFICATE_CALL = 60.0         # seconds for one look, or for what is left of the wait


def _published_certificate(vm: str, zone: str, project: str, log=lambda *_: None) -> str:
    """The certificate (PEM) that the reader made for itself, as Google's API gives it to this computer's own sign-in:
    never what answers on the tunnel. GcpError when there is none in time, or it is not as a reader makes one.

    Google gives guest attributes by the VM's name, not by its number. So the VM of that name is looked at again afterwards,
    and must be the one made here. Somebody who can delete and make VMs in the project, and swaps them between the two
    questions, is not seen by that. Nor is a program on the VM: any can write there."""
    until, told = time.monotonic() + CERTIFICATE_WAIT, False
    late = "it has published none"
    while True:
        found = None
        try:
            found = gcloud("compute", "instances", "get-guest-attributes", vm, "--zone", zone, "--query-path", PUBLISHED,
                           project=project, timeout=max(1.0, min(CERTIFICATE_CALL, until - time.monotonic())))
        except NoAnswer as exc:
            late = str(exc)
        except GcpError as exc:
            if "not found" not in str(exc).lower():         # there is none yet; anything else is not cured by waiting
                raise GcpError(f"the certificate of reader VM {vm} cannot be read ({exc}). It takes the permission "
                               f"compute.instances.getGuestAttributes, and an organization can turn guest attributes off "
                               f"(constraints/compute.disableGuestAttributesAccess)") from None
        if found:
            texts = [i.get("value") for i in found if isinstance(i, dict)
                     and f"{str(i.get('namespace')).rstrip('/')}/{i.get('key')}" == PUBLISHED] if isinstance(found, list) else []
            if len(texts) != 1 or not isinstance(texts[0], str):
                raise GcpError(f"Google's answer about the certificate of reader VM {vm} is not understood")
            try:
                certificate = gcptls.published(texts[0], vm)
                break
            except gcptls.NotYet as exc:        # a clock a little behind Google's
                late = f"{exc}: set the clock right"
            except ValueError as exc:
                raise GcpError(f"what reader VM {vm} published is not used: {exc}") from None
        if time.monotonic() + CERTIFICATE_AGAIN > until:
            raise GcpError(f"no certificate of reader VM {vm} in {CERTIFICATE_WAIT:.0f} s: {late}")
        if not told:
            log("waiting for the reader VM to start and to make its key (about a minute)")
            told = True
        time.sleep(CERTIFICATE_AGAIN)
    reader = _there("instances", vm, project, zone, timeout=CERTIFICATE_CALL)
    why = "it is not there" if reader is None else _why_not_ours("instances", vm, project, zone, reader)
    if why:
        raise GcpError(f"the certificate is not shown to be of the reader VM {vm} made here: {why}. Nothing was read from it")
    return certificate

DEFAULT_HOURS = 8


def start_reader(snapshot: str, zone: str, project: str, token: str, log=lambda *_: None, hours: float = DEFAULT_HOURS,
                 spot: bool = False, number: str | None = None) -> dict:
    """Create a reader VM, then a disk from the snapshot (whose own number is `number`), and attach it read-only.

    The disk is attached only once the VM has started and its own service has published the certificate. Linux looks for
    the partition to start from by its ID, and a disk made from the same public image has the same ones: a reader that
    starts with such evidence attached starts the evidence's system in place of its own (seen with Debian 12 in a local
    virtual machine, 2026-12-26; on Google the reader did not start). So it is not restarted by Google either.

    Google deletes the VM after `hours` (--max-run-duration with the DELETE action), even if Cloud Disk
    Explorer is not running. The disk stays: Google allows auto-delete only on disks attached read-write,
    and read-only attachment is the stronger guarantee, so a disk left by a deleted reader is found and
    deleted by `leftover_disks` / `gcp cleanup`. A Spot VM costs 60-91% less and may be reclaimed (and so
    deleted) at any time.
    """
    base = f"cdexp-{_safe(snapshot)[:28]}-{_stamp()}"
    disk, vm = f"{base}-disk", f"{base}-vm"
    number = number or _number_of_snapshot(snapshot, project)
    _ensure_firewall(project, log)
    reader = (Path(__file__).parent / "gcp_reader.py").read_text(encoding="utf-8")
    meta = Path(_scratch()) / f"{vm}.meta"
    from . import private

    private.mkdir(meta)     # the token goes in it
    minutes = max(10, int(hours * 60))
    try:
        (meta / "startup").write_bytes(startup_script(vm, minutes / 60).encode())      # write_text gives CRLF on Windows
        (meta / "reader").write_bytes(reader.encode())
        client, client_key = gcptls.make_client(minutes / 60)      # the VM gets the certificate alone
        for part, text in (("token", token), ("client", client)):
            private.write_text(meta / part, text)
        log(f"creating reader VM {vm} ({'Spot ' if spot else ''}{MACHINE}, no external IP, no service account); Google "
            f"deletes it after {minutes // 60}h{minutes % 60:02d}m")
        gcpmade.asked("instances", vm, project, zone)
        gcloud("compute", "instances", "create", vm, "--zone", zone, "--machine-type", MACHINE,
               "--image-project", IMAGE[0], "--image-family", IMAGE[1], "--no-address",
               "--no-service-account", "--no-scopes", "--shielded-secure-boot", "--shielded-vtpm",
               "--tags", NETWORK_TAG, "--labels", f"{LABEL},cdexp-role=reader", "--no-restart-on-failure",
               "--max-run-duration", f"{minutes}m", "--instance-termination-action", "DELETE",
               *(["--provisioning-model", "SPOT"] if spot else []),
               "--metadata", "enable-guest-attributes=TRUE", "--metadata-from-file",
               f"startup-script={meta / 'startup'},cdexp-reader={meta / 'reader'},cdexp-token={meta / 'token'},"
               f"cdexp-client={meta / 'client'}",
               project=project)
    finally:
        remove_tree(meta.parent)
    _keep_number("instances", vm, project, zone, log)
    try:
        certificate = _published_certificate(vm, zone, project, log)
        log(f"the reader has started; creating disk {disk} from snapshot {snapshot} and attaching it read-only")
        _reader_disk(disk, snapshot, zone, project, log)
        _attach(vm, disk, "evidence", zone, project)
        _check_attached(vm, disk, "evidence", number, zone, project)
    except BaseException:       # stopped by its user too: nothing names this VM yet, so `gcp close` could not delete it
        for kind, name in (("instances", vm), ("disks", disk)):
            try:
                _delete(kind, name, project, zone, log)
            except GcpError as exc:
                log(f"{_one(kind)} {name} is left: {exc}")
        raise
    return {"vm": vm, "disk": disk, "zone": zone, "device": "evidence", "expires": int(time.time()) + minutes * 60,
            "spot": spot, "id": gcpmade.number("instances", vm, project, zone), "certificate": certificate, "client": client + client_key}


def reader_running(vm: str, zone: str, project: str) -> bool:
    found = gcloud("compute", "instances", "list", "--filter", f"name={vm} AND zone:{zone}", project=project) or []
    # the one made here, by its number: evidence is not attached to another VM that has its name by now
    return any(f.get("status") == "RUNNING" and _why_not_ours("instances", vm, project, zone, f) is None for f in found)


CHECK_WAIT = 60.0       # seconds for a running reader to show again that it is the one made here


def not_the_reader(reader: gcptls.Reader, device: str) -> str | None:
    """None when what runs as `reader` now shows, through a tunnel of its own, that it is the one made here: its private key,
    this computer's certificate and the token. Else why not. Asked before more evidence is made for it: Google's number of a VM
    stays the same when it starts again, perhaps from the evidence (Codex's review, 2026-12-26)."""
    tunnel = None
    try:
        tunnel = Tunnel(reader.vm, reader.zone, reader.project, timeout=CHECK_WAIT)
        wait_until_serving(tunnel, reader, timeout=CHECK_WAIT, device=device)
    except GcpError as exc:
        return str(exc)
    finally:
        if tunnel is not None:
            tunnel.close()
    return None


def attach_to_reader(vm: str, snapshot: str, zone: str, project: str, device: str, log=lambda *_: None,
                     number: str | None = None) -> str:
    """Add a disk made from `snapshot` (whose own number is `number`) to a running reader VM, read-only, as `device`."""
    number = number or _number_of_snapshot(snapshot, project)
    disk = f"cdexp-{_safe(snapshot)[:28]}-{_stamp()}-disk"
    log(f"creating disk {disk} from snapshot {snapshot} and attaching it read-only to the running reader {vm}")
    _reader_disk(disk, snapshot, zone, project, log)
    try:
        _attach(vm, disk, device, zone, project)
    except GcpError:
        _drop_disk(disk, zone, project, log)
        raise
    try:
        _check_attached(vm, disk, device, number, zone, project)
    except GcpError:
        try:
            _detach(vm, disk, zone, project)
        except GcpError as exc:
            log(f"disk {disk} is left attached to {vm}: {exc}")
        _drop_disk(disk, zone, project, log)
        raise
    return disk


def _attach(vm: str, disk: str, device: str, zone: str, project: str) -> None:
    gcloud("compute", "instances", "attach-disk", vm, "--zone", zone, "--disk", disk, "--mode", "ro",
           "--device-name", device, project=project, json_out=False)


def _detach(vm: str, disk: str, zone: str, project: str) -> None:
    gcloud("compute", "instances", "detach-disk", vm, "--zone", zone, "--disk", disk, project=project, json_out=False)


def _scratch() -> str:
    import tempfile

    return tempfile.mkdtemp(prefix="cdexp-gcp-")


def release_disk(vm: str, disk: str, zone: str, project: str, log=lambda *_: None) -> None:
    """Detach one disk from a reader that keeps serving others, and delete it."""
    if _owned("disks", disk, project, zone) is None:
        return
    if _owned("instances", vm, project, zone) is not None:
        log(f"detaching disk {disk} from {vm}")
        try:
            _detach(vm, disk, zone, project)
        except GcpError as exc:
            if "not attached" not in str(exc).lower() and "not found" not in str(exc).lower():
                raise
    _delete("disks", disk, project, zone, log)


def leftover_disks(project: str) -> list[dict]:
    """Reader disks that no VM uses: left when Google deleted their reader at its time limit (or reclaimed a Spot
    reader). `made_here`: by its number this computer made it, whatever its labels say now, and only such a one is
    deleted; else `why` says what is not shown, of a disk with the reader's labels or of a name asked for here."""
    left = []
    for d in gcloud("compute", "disks", "list", project=project) or []:
        if d.get("users"):
            continue
        labels, zone = d.get("labels") or {}, _short(d.get("zone"))
        why = _why_not_ours("disks", d["name"], project, zone, d)
        labelled = labels.get("cdexp-role") == "reader" and labels.get(LABEL_KEY) == LABEL_VALUE
        if why is None or labelled or why in (gcpmade.NOT_SEEN, gcpmade.OTHER):
            left.append({"name": d["name"], "zone": zone, "sizeGb": int(d.get("sizeGb", 0)),
                         "created": d.get("creationTimestamp"), "made_here": why is None, "why": why})
    return left


def delete_leftovers(project: str, log=lambda *_: None) -> list[str]:
    deleted = []
    for d in leftover_disks(project):
        if not d["made_here"]:
            log(f"not deleting disk {d['name']} ({d['zone']}): {d['why']}")
        elif _delete("disks", d["name"], project, d["zone"], log):
            deleted.append(d["name"])
    drop_firewall_if_unused(project, log)
    return deleted


def stop_reader(vm: str, disk: str, zone: str, project: str, log=lambda *_: None) -> None:
    """Delete a reader VM and its disk (the VM is already gone if Google deleted it at the time limit)."""
    for kind, name in (("instances", vm), ("disks", disk)):
        _delete(kind, name, project, zone, log)
    drop_firewall_if_unused(project, log)


def drop_firewall_if_unused(project: str, log=lambda *_: None) -> None:
    """Delete the IAP firewall rule when no reader VM is left in the project."""
    readers = gcloud("compute", "instances", "list", "--filter", "labels.cdexp-role=reader", project=project) or []
    if readers:
        return
    rule = _there("firewall-rules", FIREWALL, project, None)
    why = rule and _why_not_ours("firewall-rules", FIREWALL, project, None, rule)
    if why:
        log(f"not deleting firewall rule {FIREWALL}, though no reader VM is left: {why}. If no one needs it: "
            f"{_by_hand('firewall-rules', FIREWALL, project, None)}")
    elif rule:
        _delete("firewall-rules", FIREWALL, project, None, log)


def delete_snapshot(snapshot: str, project: str) -> None:
    if not _delete("snapshots", snapshot, project):
        raise GcpError(f"there is no snapshot {snapshot} in {project} to delete")


# -- gcp preserve -------------------------------------------------------------------------------------------------

PRESERVED_LABEL = f"{LABEL_KEY}=clouddiskexplorer-preserve"   # not LABEL: `gcp close --delete-snapshot` refuses it


def label_value(text: str) -> str:
    """A Compute Engine label value: lowercase letters, digits, - and _, at most 63 characters."""
    return re.sub(r"[^a-z0-9_-]+", "-", text.lower())[:63]


def describe(kind: str, name: str, project: str, zone: str | None = None) -> dict:
    return gcloud("compute", kind, "describe", name, *(["--zone", zone] if zone else []), project=project) or {}


def copy_snapshot(source_project: str, snapshot: str, project: str, zone: str, name: str, labels: dict,
                  storage_location: str | None = None, log=lambda *_: None) -> dict:
    """A snapshot of `snapshot` (in `source_project`) made in `project`: a temporary disk from it in `zone`, a
    snapshot of that disk, then the disk deleted. Google has no snapshot-to-snapshot copy. Returns what Google
    recorded about each step, for the custody record."""
    temp = f"cdexp-preserve-{_safe(snapshot)[:24]}-{_stamp()}"
    source = f"projects/{source_project}/global/snapshots/{snapshot}"
    log(f"creating temporary disk {temp} in {project} ({zone}) from {source}")
    gcpmade.asked("disks", temp, project, zone)
    gcloud("compute", "disks", "create", temp, "--zone", zone, "--source-snapshot", source, "--type", "pd-balanced",
           "--labels", f"{LABEL},cdexp-role=preserve-temp", project=project)
    _keep_number("disks", temp, project, zone, log)
    try:
        disk = describe("disks", temp, project, zone)
        log(f"snapshotting it as {name}")
        gcloud("compute", "snapshots", "create", name, "--source-disk", temp, "--source-disk-zone", zone,
               "--labels", ",".join(f"{k}={v}" for k, v in labels.items()),
               "--description", f"Cloud Disk Explorer preserved copy of {source}",
               *(["--storage-location", storage_location] if storage_location else []), project=project)
    finally:
        try:
            _delete("disks", temp, project, zone, log)
        except GcpError as exc:
            log(f"could not delete temporary disk {temp} in {project} ({zone}): {exc}; delete it yourself")
    copy = describe("snapshots", name, project)
    return {"temporary_disk": {"name": temp, "id": disk.get("id"), "source_snapshot": disk.get("sourceSnapshot"),
                               "source_snapshot_id": disk.get("sourceSnapshotId"), "size_gb": disk.get("sizeGb")},
            "snapshot": {"name": name, "id": copy.get("id"), "status": copy.get("status"),
                         "created": copy.get("creationTimestamp"), "disk_size_gb": copy.get("diskSizeGb"),
                         "storage_bytes": copy.get("storageBytes"), "storage_locations": copy.get("storageLocations"),
                         "source_disk_id": copy.get("sourceDiskId"), "labels": copy.get("labels")}}


def add_labels(kind: str, name: str, project: str, labels: dict) -> None:
    gcloud("compute", kind, "add-labels", name, "--labels", ",".join(f"{k}={v}" for k, v in labels.items()),
           project=project, json_out=False)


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

        from .winpath import cli_command, program

        found = cli_command("gcloud")
        if found is None and program("gcloud", scripts=True):
            raise GcpError(BATCH_GCLOUD)
        if found is None:
            raise GcpError("the Google Cloud CLI (gcloud) is not installed")
        self.process = None
        atexit.register(self.close)
        deadline = time.monotonic() + timeout
        told = False
        error = ""
        while time.monotonic() < deadline:
            self.port = _free_port()
            self.process = subprocess.Popen(
                [*found, "compute", "start-iap-tunnel", vm, str(PORT), f"--local-host-port=127.0.0.1:{self.port}",
                 "--zone", zone, "--project", project],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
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


class ReaderAuth:
    """Mutual authentication with a reader VM over its tunnel (see gcp_reader.py): TLS to the certificate made for that
    reader and to no other (gcptls), from this computer's own certificate for that reader, and in it each request carries an HMAC made with the token, never the token, and
    each answer must carry the reader's HMAC over the request's nonce and the bytes. Whatever listens on the tunnel's
    local port (gcloud, or another user's program that took the port first or after gcloud exited) therefore reads
    nothing that passes, learns no token, and its answers are refused."""

    NOT_THE_READER = ("what answers on the tunnel's local port is not authenticated as the reader VM (another program "
                      "may hold the port); nothing it sent is used")

    TURNED_AWAY = ("what answers on the tunnel's local port does not take this computer's certificate: the reader VM was not "
                   "opened with this record, or another program holds the port. `cdexp gcp close` it and `gcp open` it again")

    def __init__(self, reader: gcptls.Reader):
        self._token, self._vm = reader.token, reader.vm
        try:
            self._tls = gcptls.context(reader.certificate, reader.client)
        except (OSError, ValueError, TypeError):    # (TypeError: a key with a password)
            raise GcpError(f"the certificate kept of reader VM {reader.vm} is damaged: `cdexp gcp close` it and `gcp "
                           f"open` it again") from None

    def session(self):
        """What its requests are to be made with, and nothing else: one per thread."""
        return gcptls.session(self._tls, self._vm)

    def refused(self, exc: BaseException) -> str | None:
        """What to say when a failed request shows that the other end is not the reader, or that it does not take this
        computer for the one it serves; None for any other failure."""
        return self.TURNED_AWAY if gcptls.turned_away(exc) else self.NOT_THE_READER if gcptls.refused(exc) else None

    def __repr__(self) -> str:
        return "ReaderAuth(<redacted>)"

    def sign(self, method: str, url: str, headers: dict) -> str:
        """Add the request's MAC to `headers`; returns the nonce to check the answer with."""
        import secrets
        from urllib.parse import urlsplit

        from .gcp_reader import AUTH_HEADER, request_mac

        nonce = secrets.token_hex(16)
        mac = request_mac(self._token, nonce, method, urlsplit(url).path, headers.get("Range", ""))
        headers[AUTH_HEADER] = f"{nonce} {mac}"
        return nonce

    def check(self, nonce: str, response) -> None:
        """Raise RemoteError unless `response` was made by the reader for this request."""
        import hashlib
        import hmac

        from .blob import RemoteError
        from .gcp_reader import PROOF_HEADER, response_mac

        expected = response_mac(self._token, nonce, response.status_code, response.headers.get("Content-Length", ""),
                                response.headers.get("Content-Range", ""), hashlib.sha256(response.content).hexdigest())
        if not hmac.compare_digest(response.headers.get(PROOF_HEADER, "").encode(), expected.encode()):
            raise RemoteError(self.NOT_THE_READER)


def wait_until_serving(tunnel: Tunnel, reader: gcptls.Reader, timeout: float = 240, log=lambda *_: None,
                       device: str = "evidence") -> int:
    """Wait for the reader to answer through the tunnel; returns the disk size."""
    import requests

    from .blob import RemoteError

    auth = ReaderAuth(reader)
    deadline = time.monotonic() + timeout
    told = False
    while time.monotonic() < deadline:
        try:
            url = f"https://127.0.0.1:{tunnel.port}/disk/{device}"
            headers: dict = {}
            nonce = auth.sign("HEAD", url, headers)
            with auth.session() as session:
                response = session.head(url, headers=headers, timeout=10)
            if response.status_code == 200:
                auth.check(nonce, response)
                return int(response.headers["Content-Length"])
        except requests.RequestException as exc:
            if auth.refused(exc):
                raise GcpError(auth.refused(exc)) from None
        except RemoteError as exc:   # something that is not the reader answers on the port: stop here
            raise GcpError(str(exc)) from None
        if not told:
            log("waiting for the reader VM to boot and serve the disk (about a minute)")
            told = True
        time.sleep(5)
    raise GcpError("the reader VM did not start serving in time; see its serial console "
                   "(gcloud compute instances get-serial-port-output)")


# -- gcp:// sources ----------------------------------------------------------------------------

SCHEME = "gcp://"


def make_source(project: str, zone: str, vm: str, device: str = "evidence", snapshot_id: str | None = None) -> str:
    return f"{SCHEME}{project}/{zone}/{vm}/{device}" + (f"?snapshot={snapshot_id}" if snapshot_id else "")


def parse(source: str) -> tuple[str, str, str]:
    project, zone, vm, _, _ = parse_full(source)
    return project, zone, vm


def parse_full(source: str) -> tuple[str, str, str, str, str | None]:
    """(project, zone, VM, device, snapshot ID) of a gcp:// source."""
    if not source.startswith(SCHEME):
        raise GcpError(f"not a Cloud Disk Explorer GCP reader source: {source}")
    path, _, query = source[len(SCHEME):].partition("?")
    parts = path.split("/")
    if len(parts) == 3:
        parts.append("evidence")
    snapshot_id = query[len("snapshot="):] if query.startswith("snapshot=") else None
    if (len(parts) != 4 or not all(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", p) for p in parts)
            or not re.fullmatch(r"evidence(-[0-9]{1,3})?", parts[3]) or (query and not snapshot_id)
            or (snapshot_id and not snapshot_id.isdigit())):
        raise GcpError(f"not a Cloud Disk Explorer GCP reader source: {source}")
    return parts[0], parts[1], parts[2], parts[3], snapshot_id


READERS_WAIT = CLI_TIMEOUT      # seconds a command waits for another's: as long as one gcloud call may take
READERS_SAID = 10.0             # seconds between a waiting command's messages
_READERS: dict[str, threading.Lock] = {}


def readers_lock_file(project: str) -> Path:
    from . import cli

    # a domain-scoped project is "example.com:name"; two names that came to one file would only wait for each other
    return cli.CONFIG / "gcp" / f"project-{re.sub(r'[^a-z0-9-]', '_', project.lower())[:100]}.lock"


@contextmanager
def readers_held(project: str, log=lambda *_: None, wait: float | None = None):
    """Held while the readers of `project` are chosen, made, attached to, detached from or deleted, and until the list
    of opened disks (gcp.json) says so: by one thread of one cdexp process at a time. Without it a `gcp close` that
    found nobody else on a reader deleted it under a `gcp open` that had just attached a disk to it. It is the
    project's, not one reader's: the firewall rule is shared by all its readers, and `gcp cleanup` takes a disk made
    but not attached yet for a leftover.

    The system lets the lock go when its holder ends, however it ends. A second waits, saying so, for up to `wait`
    seconds (READERS_WAIT), then ReadersBusy. Always taken before private.changing's lock, never inside it, and never
    two projects' at once, so no two commands can wait for each other. Snapshots are made outside it, and a reader is
    waited for outside it once its certificate is here. Where the file system has no locks it holds for this process's
    threads only, and says so."""
    from . import private, proclock
    from .winpath import io_path

    path = readers_lock_file(project)
    private.mkdir(path.parent)
    inside = _READERS.setdefault(str(path), threading.Lock())
    wait = READERS_WAIT if wait is None else wait
    with os.fdopen(os.open(io_path(path), os.O_RDWR | os.O_CREAT, 0o600), "r+b") as fh:

        def take() -> bool | None:
            """True: held. None: held for this process only (no locks here). False: another has it."""
            if not inside.acquire(blocking=False):
                return False
            held: bool | None = False
            try:
                held = proclock.try_hold(fh)
            except OSError:
                held = None
            finally:
                if held is False:
                    inside.release()
            return held

        started, said = time.monotonic(), None
        while (held := take()) is False:
            waited = time.monotonic() - started
            if waited >= wait:
                raise ReadersBusy(f"another cdexp command is still opening, closing or cleaning up Google Cloud "
                                  f"readers in project {project} after {waited:.0f} seconds: no reader was changed; "
                                  f"run this again when it has finished")
            if said is None or waited - said >= READERS_SAID:
                log(f"waiting for another cdexp command that is opening, closing or cleaning up Google Cloud readers "
                    f"in project {project}" + (f" ({waited:.0f} seconds)" if said is not None else ""))
                said = waited
            time.sleep(0.2)
        try:
            if held is None:
                log(f"note: {path.parent} is on a file system without locks: run no other `cdexp gcp` command in "
                    f"project {project} until this one ends")
            yield
        finally:
            try:
                if held:
                    proclock.release(fh)
            finally:
                inside.release()


NO_ALLOCATION = "Google Cloud does not say which parts of a disk were written"     # limit gcp-no-allocation


def open_reader(source: str, cache_dir: Path | None = None):
    """Open a gcp:// source: an IAP tunnel to its reader VM, read with RemoteDisk; closing the disk closes
    the tunnel."""
    from .blob import RemoteDisk, RemoteError

    project, zone, vm, device, snapshot_id = parse_full(source)
    try:
        auth = ReaderAuth(gcptls.load(project, zone, vm))
        tunnel = Tunnel(vm, zone, project)
    except GcpError as exc:
        raise RemoteError(str(exc)) from None

    class ReaderDisk(RemoteDisk):
        no_allocation = NO_ALLOCATION

        def close(self):
            try:
                super().close()
            finally:
                tunnel.close()

    try:
        # The cache follows the snapshot (immutable), so opening it again through a new reader reuses it.
        key = f"gcp-snapshot:{project}/{snapshot_id}" if snapshot_id else source
        return ReaderDisk(f"https://127.0.0.1:{tunnel.port}/disk/{device}", cache_dir=cache_dir, cache_key=key,
                          workers=8, auth=auth)
    except Exception:
        tunnel.close()
        raise


def snapshot_id(snapshot: str, project: str) -> str | None:
    found = gcloud("compute", "snapshots", "describe", snapshot, project=project)
    return str(found["id"]) if found and found.get("id") else None
