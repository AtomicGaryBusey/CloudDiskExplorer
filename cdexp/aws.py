"""Amazon EC2 and EBS through boto3 (`cdexp aws ...` and the GUI's AWS view).

Credentials come from boto3's usual chain: `--profile` (or AWS_PROFILE), `aws login`, SSO, the environment.
Cloud Disk Explorer never stores them. Every call here only reads, except `create_snapshot` and
`delete_snapshot`; snapshots it creates are tagged `CreatedBy=CloudDiskExplorer`, and it deletes no others.
"""

from __future__ import annotations

from .ebs import client as _client

TAG_KEY, TAG_VALUE = "CreatedBy", "CloudDiskExplorer"


class AwsError(Exception):
    pass


def _call(func, *args, **kwargs):
    try:
        return func(*args, **kwargs)
    except Exception as exc:
        name = type(exc).__name__
        if name == "MissingDependencyException":
            raise AwsError(f"{exc} (pip install \"CloudDiskExplorer[aws]\" includes it)") from None
        if name in ("NoCredentialsError", "TokenRetrievalError", "UnauthorizedSSOTokenError"):
            raise AwsError("no AWS credentials: sign in with `aws login --profile PROFILE` (or `aws sso login`) "
                           "and pass --profile") from None
        if name == "ProfileNotFound":
            raise AwsError(str(exc)) from None
        if name == "NoRegionError":
            raise AwsError("no AWS region: pass --region, or set one with `aws configure set region REGION`") from None
        if name in ("ClientError", "ParamValidationError", "WaiterError", "EndpointConnectionError"):
            raise AwsError(str(exc)) from None
        raise


def ec2(region: str | None, profile: str | None):
    return _call(_client, "ec2", region, profile)


def session_region(region: str | None, profile: str | None) -> str | None:
    """The region a call goes to: the given one, else the profile's."""
    if region:
        return region
    import boto3

    return _call(lambda: boto3.Session(profile_name=profile).region_name)


def identity(profile: str | None, region: str | None = None) -> dict:
    """The account and the signed-in principal (`aws accounts`)."""
    sts = _call(_client, "sts", session_region(region, profile) or "us-east-1", profile)
    me = _call(sts.get_caller_identity)
    return {"account": me["Account"], "arn": me["Arn"], "profile": profile,
            "region": session_region(region, profile)}


def _tags(resource: dict) -> dict:
    return {t["Key"]: t["Value"] for t in resource.get("Tags", [])}


def _pages(client, operation: str, key: str, **kwargs) -> list[dict]:
    paginator = client.get_paginator(operation)
    return [item for page in _call(lambda: list(paginator.paginate(**kwargs))) for item in page[key]]


def instances(region: str | None, profile: str | None) -> list[dict]:
    client = ec2(region, profile)
    found = []
    for reservation in _pages(client, "describe_instances", "Reservations"):
        for i in reservation["Instances"]:
            found.append({"id": i["InstanceId"], "name": _tags(i).get("Name"), "state": i["State"]["Name"],
                          "platform": i.get("PlatformDetails"), "zone": i["Placement"]["AvailabilityZone"],
                          "volumes": [m["Ebs"]["VolumeId"] for m in i.get("BlockDeviceMappings", []) if "Ebs" in m]})
    return found


def volumes(region: str | None, profile: str | None) -> list[dict]:
    client = ec2(region, profile)
    return [{"kind": "volume", "id": v["VolumeId"], "name": _tags(v).get("Name"), "sizeGb": v["Size"],
             "zone": v["AvailabilityZone"], "state": v["State"], "encrypted": v.get("Encrypted", False),
             "instance": next((a["InstanceId"] for a in v.get("Attachments", [])), None),
             "device": next((a["Device"] for a in v.get("Attachments", [])), None)}
            for v in _pages(client, "describe_volumes", "Volumes")]


def snapshots(region: str | None, profile: str | None) -> list[dict]:
    client = ec2(region, profile)
    return [{"kind": "snapshot", "id": s["SnapshotId"], "name": _tags(s).get("Name"), "sizeGb": s["VolumeSize"],
             "state": s["State"], "volume": s.get("VolumeId") if s.get("VolumeId") != "vol-ffffffff" else None,
             "started": s["StartTime"].isoformat() if s.get("StartTime") else None,
             "description": s.get("Description") or None, "encrypted": s.get("Encrypted", False),
             "created_by_cdexp": _tags(s).get(TAG_KEY) == TAG_VALUE}
            for s in _pages(client, "describe_snapshots", "Snapshots", OwnerIds=["self"])]


def resources(region: str | None, profile: str | None) -> list[dict]:
    """Volumes and the account's own snapshots in a region, each with its instance (`aws disks`, the GUI)."""
    found = volumes(region, profile)
    by_volume = {v["id"]: v for v in found}
    for s in snapshots(region, profile):
        source = by_volume.get(s["volume"] or "")
        s["instance"] = source["instance"] if source else None
        found.append(s)
    names = {i["id"]: i["name"] for i in instances(region, profile)} if any(r["instance"] for r in found) else {}
    for r in found:
        r["instance_name"] = names.get(r["instance"]) if r["instance"] else None
    return found


def find(target: str, region: str | None, profile: str | None) -> dict:
    """A volume or snapshot by ID or Name tag."""
    matches = [r for r in resources(region, profile) if target in (r["id"], r["name"])]
    if not matches:
        raise AwsError(f"no volume or snapshot {target!r} in {session_region(region, profile)}")
    if len(matches) > 1:
        raise AwsError(f"{target!r} names {len(matches)} resources: " + ", ".join(m["id"] for m in matches))
    return matches[0]


def create_snapshot(volume_id: str, region: str | None, profile: str | None, log=lambda *_: None) -> str:
    """Snapshot a volume (tagged as Cloud Disk Explorer's) and wait until it is complete."""
    client = ec2(region, profile)
    reply = _call(client.create_snapshot, VolumeId=volume_id,
                  Description=f"Cloud Disk Explorer snapshot of {volume_id}",
                  TagSpecifications=[{"ResourceType": "snapshot", "Tags": [{"Key": TAG_KEY, "Value": TAG_VALUE}]}])
    snapshot_id = reply["SnapshotId"]
    log(f"created {snapshot_id}; waiting for it to complete (minutes for a large volume)")
    waiter = client.get_waiter("snapshot_completed")
    _call(waiter.wait, SnapshotIds=[snapshot_id], WaiterConfig={"Delay": 10, "MaxAttempts": 360})
    return snapshot_id


def created_by_us(snapshot_id: str, region: str | None, profile: str | None) -> bool:
    client = ec2(region, profile)
    reply = _call(client.describe_snapshots, SnapshotIds=[snapshot_id])
    return any(_tags(s).get(TAG_KEY) == TAG_VALUE for s in reply["Snapshots"])


def delete_snapshot(snapshot_id: str, region: str | None, profile: str | None) -> None:
    if not created_by_us(snapshot_id, region, profile):
        raise AwsError(f"refusing to delete {snapshot_id}: it is not tagged {TAG_KEY}={TAG_VALUE}")
    _call(ec2(region, profile).delete_snapshot, SnapshotId=snapshot_id)


def wait_readable(snapshot_id: str, region: str | None, profile: str | None, log=lambda *_: None,
                  timeout: float = 300) -> None:
    """Wait until the EBS direct APIs see a snapshot. They lag EC2: a snapshot that DescribeSnapshots reports
    as completed gave SNAPSHOT_NOT_FOUND from ListSnapshotBlocks for about a minute (us-east-2, 2026-10-12)."""
    import time

    ebs = _call(_client, "ebs", region, profile)
    deadline = time.monotonic() + timeout
    told = False
    while True:
        try:
            ebs.list_snapshot_blocks(SnapshotId=snapshot_id, MaxResults=100)
            return
        except Exception as exc:
            if type(exc).__name__ != "ResourceNotFoundException" or time.monotonic() > deadline:
                _call(lambda: (_ for _ in ()).throw(exc))
        if not told:
            log("waiting for the EBS direct APIs to see the snapshot (they lag EC2 by a minute or two)")
            told = True
        time.sleep(10)
