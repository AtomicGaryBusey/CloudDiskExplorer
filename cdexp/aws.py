"""Amazon EC2 and EBS through boto3 (`cdexp aws ...` and the GUI's AWS view).

Credentials come from boto3's usual chain: `--profile` (or AWS_PROFILE), `aws login`, SSO, the environment.
Cloud Disk Explorer never stores them. Every call here only reads, except `create_snapshot`, `delete_snapshot`
and, for `aws preserve`, `copy_snapshot`, `tag` and `lock_governance`; snapshots it creates are tagged
`CreatedBy=CloudDiskExplorer`, and it deletes no others. Preserved copies are tagged
`CreatedBy=CloudDiskExplorer-preserve` instead, so that `aws close --delete-snapshot` never deletes one.
"""

from __future__ import annotations

from .ebs import client as _client, key_refusal

TAG_KEY, TAG_VALUE = "CreatedBy", "CloudDiskExplorer"
PRESERVED = "CloudDiskExplorer-preserve"


class AwsError(Exception):
    pass


def _call(func, *args, **kwargs):
    try:
        return func(*args, **kwargs)
    except Exception as exc:
        name = type(exc).__name__
        if name == "MissingDependencyException":
            raise AwsError(f"{exc} (pip install -e \".[aws]\" in the checkout includes it)") from None
        if name in ("NoCredentialsError", "TokenRetrievalError", "UnauthorizedSSOTokenError", "LoginRefreshRequired"):
            raise AwsError("no AWS credentials: sign in with `aws login --profile PROFILE` (or `aws sso login`) "
                           "and pass --profile") from None
        if name == "ProfileNotFound":
            raise AwsError(str(exc)) from None
        if name == "NoRegionError":
            raise AwsError("no AWS region: pass --region, or set one with `aws configure set region REGION`") from None
        # by type, not name: botocore's modelled errors (EBS AccessDeniedException, ValidationException,
        # ResourceNotFoundException; STS ExpiredTokenException) are ClientError subclasses of other names, and went out
        # raw past every caller's AwsError (the engineering review's D-316)
        try:
            from botocore.exceptions import BotoCoreError, ClientError
        except ImportError:
            BotoCoreError = ClientError = ()
        if isinstance(exc, (ClientError, BotoCoreError)) or name in (
                "ClientError", "ParamValidationError", "WaiterError", "EndpointConnectionError"):
            raise AwsError(str(exc)) from None
        raise


def ec2(region: str | None, profile: str | None):
    return _call(_client, "ec2", region, profile)


def session_region(region: str | None, profile: str | None) -> str | None:
    """The region a call goes to: the given one, else the profile's."""
    if region:
        return region
    try:
        import boto3
    except ImportError:     # said as ebs.client says it (a bare ModuleNotFoundError before: D-703)
        from .blob import RemoteError

        raise RemoteError('AWS support needs boto3: pip install -e ".[aws]" in the checkout') from None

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


# what an encrypted volume or snapshot of a listing means for reading it (`aws disks` says it once, under the list)
AT_REST = ("EBS decrypts it as it is read, if this sign-in may use its KMS key (kms:Decrypt); the listing does not say "
           "whether it may")
IN_GUEST = ("BitLocker or LUKS set up inside the guest is separate, and AWS does not list it: once open, `cdexp info` "
            "shows it and `cdexp unlock` takes its key")
SHARED_KEY = "shared by another account: sharing a snapshot does not share its key, which has to be shared too"


def readability_warning(resource: dict) -> str | None:
    """What has to be true before a listed volume or snapshot can be read, as azure.readability_warning says it. Only
    what the listing proves: whether this sign-in may use the key is not in it (nor is whether AWS or the customer
    manages the key), and finding out would take another permission (kms:DescribeKey)."""
    if not resource.get("encrypted"):
        return None
    key = resource.get("kms_key")
    return (f"encrypted at rest with {f'KMS key {key}' if key else 'a KMS key the listing does not name'}: {AT_REST}. "
            + (f"It is {SHARED_KEY}. " if resource.get("shared") else "") + IN_GUEST)


def volumes(region: str | None, profile: str | None) -> list[dict]:
    client = ec2(region, profile)
    return [{"kind": "volume", "id": v["VolumeId"], "name": _tags(v).get("Name"), "sizeGb": v["Size"],
             "zone": v["AvailabilityZone"], "state": v["State"], "encrypted": v.get("Encrypted", False),
             "kms_key": v.get("KmsKeyId"),
             "instance": next((a["InstanceId"] for a in v.get("Attachments", [])), None),
             "device": next((a["Device"] for a in v.get("Attachments", [])), None)}
            for v in _pages(client, "describe_volumes", "Volumes")]


def _snapshot_row(s: dict, shared: bool) -> dict:
    return {"kind": "snapshot", "id": s["SnapshotId"], "name": _tags(s).get("Name"), "sizeGb": s["VolumeSize"],
            "state": s["State"], "volume": s.get("VolumeId") if s.get("VolumeId") != "vol-ffffffff" else None,
            "started": s["StartTime"].isoformat() if s.get("StartTime") else None,
            "description": s.get("Description") or None, "encrypted": s.get("Encrypted", False),
            "kms_key": s.get("KmsKeyId"),
            # a shared snapshot's tags are its owner's: cdexp's own tag there is no sign cdexp made it here
            "created_by_cdexp": not shared and _tags(s).get(TAG_KEY) == TAG_VALUE,
            "shared": shared, "owner": s.get("OwnerId")}


def snapshots(region: str | None, profile: str | None) -> list[dict]:
    """The account's own snapshots, then those another account shared with it (RestorableByUserIds=self: the owner's
    choice of 2026-12-18, D-604), marked shared with their owner. Public snapshots are not listed."""
    client = ec2(region, profile)
    own = [_snapshot_row(s, False) for s in _pages(client, "describe_snapshots", "Snapshots", OwnerIds=["self"])]
    mine = {r["id"] for r in own}
    shared = [_snapshot_row(s, True)
              for s in _pages(client, "describe_snapshots", "Snapshots", RestorableByUserIds=["self"])
              if s["SnapshotId"] not in mine]
    return own + shared


def resources(region: str | None, profile: str | None) -> list[dict]:
    """Volumes, the account's own snapshots and those shared with it in a region, each with its instance (`aws disks`,
    the GUI)."""
    found = volumes(region, profile)
    by_volume = {v["id"]: v for v in found}
    for s in snapshots(region, profile):
        source = by_volume.get(s["volume"] or "")
        s["instance"] = source["instance"] if source else None
        found.append(s)
    names = {i["id"]: i["name"] for i in instances(region, profile)} if any(r["instance"] for r in found) else {}
    for r in found:
        r["instance_name"] = names.get(r["instance"]) if r["instance"] else None
        r["warning"] = readability_warning(r)
    return found


def find(target: str, region: str | None, profile: str | None) -> dict:
    """A volume or snapshot by ID or Name tag. An ID matches exactly first; a Name tag matches only the account's own
    resources, so a snapshot another account shared opens only by its ID, never by a name its owner chose."""
    found = resources(region, profile)
    matches = [r for r in found if r["id"] == target] or \
        [r for r in found if not r.get("shared") and r["name"] is not None and r["name"] == target]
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
            hint = key_refusal(exc)
            if hint:        # its key, also when "not found": waiting would not help
                raise AwsError(f"{snapshot_id}: {exc}. {hint}") from None
            if type(exc).__name__ != "ResourceNotFoundException" or time.monotonic() > deadline:
                _call(lambda: (_ for _ in ()).throw(exc))
        if not told:
            log("waiting for the EBS direct APIs to see the snapshot (they lag EC2 by a minute or two)")
            told = True
        time.sleep(10)


# -- aws preserve -------------------------------------------------------------------------------------------------

def describe_snapshot(snapshot_id: str, region: str | None, profile: str | None) -> dict:
    reply = _call(ec2(region, profile).describe_snapshots, SnapshotIds=[snapshot_id])
    if not reply["Snapshots"]:
        raise AwsError(f"no snapshot {snapshot_id} in {region}")
    snapshot = reply["Snapshots"][0]
    return {"id": snapshot["SnapshotId"], "state": snapshot["State"], "progress": snapshot.get("Progress"),
            "volume": snapshot.get("VolumeId"), "size_gib": snapshot.get("VolumeSize"),
            "encrypted": snapshot.get("Encrypted", False), "kms_key": snapshot.get("KmsKeyId"),
            "owner": snapshot.get("OwnerId"), "started": str(snapshot.get("StartTime", "")),
            "description": snapshot.get("Description", ""), "tags": _tags(snapshot)}


def find_copies(source_id: str, region: str | None, profile: str | None) -> list[dict]:
    """Copies an earlier `aws preserve` started of `source_id` in `region` (for --resume)."""
    found = _pages(ec2(region, profile), "describe_snapshots", "Snapshots", OwnerIds=["self"],
                   Filters=[{"Name": "tag:cdexp-copy-of", "Values": [source_id]},
                            {"Name": f"tag:{TAG_KEY}", "Values": [PRESERVED]}])
    return sorted(({"id": s["SnapshotId"], "state": s["State"], "started": str(s.get("StartTime", ""))} for s in found),
                  key=lambda s: s["started"])


def copy_snapshot(source_id: str, source_region: str, region: str, profile: str | None, description: str,
                  tags: dict, kms_key: str | None = None) -> str:
    """CopySnapshot into `region` of the same account (the copy is made by EBS, not through this computer)."""
    kwargs: dict = {"SourceSnapshotId": source_id, "SourceRegion": source_region, "Description": description[:255],
                    "TagSpecifications": [{"ResourceType": "snapshot",
                                           "Tags": [{"Key": k, "Value": v} for k, v in tags.items()]}]}
    if kms_key:
        kwargs.update(Encrypted=True, KmsKeyId=kms_key)
    return _call(ec2(region, profile).copy_snapshot, **kwargs)["SnapshotId"]


def wait_copied(snapshot_id: str, region: str, profile: str | None, log, poll: float = 15,
                timeout: float | None = None) -> dict:
    import time

    started, last = time.monotonic(), None
    while True:
        snapshot = describe_snapshot(snapshot_id, region, profile)
        if snapshot["state"] == "completed":
            return snapshot
        if snapshot["state"] == "error":
            raise AwsError(f"the copy {snapshot_id} failed (state error)")
        if snapshot["progress"] != last:
            log(f"  copying: {snapshot['progress'] or '0%'}")
            last = snapshot["progress"]
        if timeout is not None and time.monotonic() - started > timeout:
            raise AwsError(f"the copy {snapshot_id} is still running; rerun with --resume to wait for it and verify")
        time.sleep(poll)


def tag(snapshot_id: str, region: str, profile: str | None, tags: dict) -> None:
    _call(ec2(region, profile).create_tags, Resources=[snapshot_id],
          Tags=[{"Key": k, "Value": v} for k, v in tags.items()])


def lock_governance(snapshot_id: str, region: str, profile: str | None, days: int) -> dict:
    """An EBS snapshot lock in governance mode: users with the IAM permission can still remove it. Compliance
    mode, which nobody can undo once its cooling-off period ends, is never set here."""
    reply = _call(ec2(region, profile).lock_snapshot, SnapshotId=snapshot_id, LockMode="governance",
                  LockDuration=days)
    return {"mode": reply.get("LockMode"), "state": reply.get("LockState"), "days": reply.get("LockDuration"),
            "expires": str(reply.get("LockExpiresOn", "")), "created": str(reply.get("LockCreatedOn", ""))}
