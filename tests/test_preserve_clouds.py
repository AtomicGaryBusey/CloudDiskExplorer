"""`aws preserve` and `gcp preserve` offline: a stub EBS service holding two snapshots (the source and its copy),
a fake EC2, and a fake gcloud. What is checked: the copy is made with the right calls and tags, verified (blocks,
samples, volumes, hashes), locked only in governance mode and only once it verifies, and recorded; a copy that
differs is reported and not locked; resuming finds the earlier copy; the GUI runs the same code."""

import base64
import datetime
import gzip
import hashlib
import io
import json
import os
from pathlib import Path

import pytest
import settings

from cdexp import aws, cli, ebs, gcp
import portable

FIXTURES = Path(__file__).parent / "fixtures"
BLOCK = 512 * 1024
SOURCE, COPY = "snap-0123456789abcdef0", "snap-0fedcba9876543210"


class TwoSnapshots:
    """ListSnapshotBlocks / GetSnapshotBlock over two images, by snapshot ID."""

    def __init__(self, images: dict):
        self.images = images

    def _blocks(self, snapshot):
        image = self.images[snapshot]
        return [i for i in range(-(-len(image) // BLOCK)) if any(image[i * BLOCK:(i + 1) * BLOCK])]

    def list_snapshot_blocks(self, SnapshotId, MaxResults, NextToken=None):
        blocks = self._blocks(SnapshotId)
        return {"Blocks": [{"BlockIndex": i, "BlockToken": f"t-{i}"} for i in blocks], "BlockSize": BLOCK,
                "VolumeSize": 1, "ExpiryTime": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)}

    def get_snapshot_block(self, SnapshotId, BlockIndex, BlockToken):
        data = self.images[SnapshotId][BlockIndex * BLOCK:(BlockIndex + 1) * BLOCK].ljust(BLOCK, b"\0")
        return {"BlockData": io.BytesIO(data), "DataLength": BLOCK, "ChecksumAlgorithm": "SHA256",
                "Checksum": base64.b64encode(hashlib.sha256(data).digest()).decode()}


class FakeEc2:
    def __init__(self):
        self.calls = []
        self.snapshots = {SOURCE: {"SnapshotId": SOURCE, "State": "completed", "VolumeId": "vol-1", "VolumeSize": 1,
                                   "Encrypted": False, "OwnerId": "111122223333", "Tags": []}}

    def describe_snapshots(self, SnapshotIds=None, **kwargs):
        self.calls.append(("describe_snapshots", SnapshotIds))
        return {"Snapshots": [self.snapshots[i] for i in SnapshotIds or [] if i in self.snapshots]}

    def get_paginator(self, operation):
        fake = self

        class Paginator:
            def paginate(self, Filters, **kwargs):
                want = {f["Name"]: f["Values"][0] for f in Filters}
                yield {"Snapshots": [s for s in fake.snapshots.values()
                                     if all({t["Key"]: t["Value"] for t in s["Tags"]}.get(k[4:]) == v
                                            for k, v in want.items())]}
        return Paginator()

    def copy_snapshot(self, **kwargs):
        self.calls.append(("copy_snapshot", kwargs))
        self.snapshots[COPY] = {"SnapshotId": COPY, "State": "completed", "VolumeSize": 1, "OwnerId": "111122223333",
                                "Encrypted": kwargs.get("Encrypted", False), "KmsKeyId": kwargs.get("KmsKeyId"),
                                "Tags": kwargs["TagSpecifications"][0]["Tags"]}
        return {"SnapshotId": COPY}

    def create_tags(self, Resources, Tags):
        self.calls.append(("create_tags", Resources, Tags))
        self.snapshots[Resources[0]]["Tags"] += Tags

    def lock_snapshot(self, **kwargs):
        self.calls.append(("lock_snapshot", kwargs))
        return {"LockMode": kwargs["LockMode"], "LockState": "governance", "LockDuration": kwargs["LockDuration"]}


@pytest.fixture(scope="module")
def image():
    with gzip.open(FIXTURES / "multi-fs.img.gz") as fh:
        return fh.read()


@pytest.fixture
def aws_env(tmp_path, monkeypatch, image):
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    fake = FakeEc2()
    images = {SOURCE: image, COPY: image}
    monkeypatch.setattr(aws, "ec2", lambda region, profile: fake)
    monkeypatch.setattr(ebs, "client", lambda service, region, profile: TwoSnapshots(images))
    monkeypatch.setattr(aws, "identity", lambda profile, region=None: {"account": "111122223333",
                                                                      "arn": "arn:aws:iam::111122223333:user/examiner"})
    monkeypatch.setattr(aws, "wait_readable", lambda *a, **k: None)
    settings.save(cli._aws_state_file(), {"ev": {"snapshot": SOURCE, "region": "us-east-2", "profile": "case42",
                                "created_by_cdexp": False}})
    settings.save_sources({"ev": ebs.make_source(SOURCE, "us-east-2", "case42")})
    return fake, images, tmp_path


def test_aws_preserve_copies_verifies_locks_and_records(aws_env):
    fake, _, tmp = aws_env
    record = cli.aws_preserve("ev", lambda *_: None, to_region="us-west-2", kms_key="alias/evidence", lock_days=30,
                              compare_full=True)
    (copy_call,) = [c[1] for c in fake.calls if c[0] == "copy_snapshot"]
    assert copy_call["SourceSnapshotId"] == SOURCE and copy_call["SourceRegion"] == "us-east-2"
    assert copy_call["Encrypted"] is True and copy_call["KmsKeyId"] == "alias/evidence"
    tags = {t["Key"]: t["Value"] for t in copy_call["TagSpecifications"][0]["Tags"]}
    assert tags["CreatedBy"] == aws.PRESERVED != aws.TAG_VALUE   # `aws close --delete-snapshot` refuses it
    assert tags["cdexp-copy-of"] == SOURCE
    v = record["verification"]
    assert v["ok"] and v["full_match"] and v["written_ranges"]["match"] and v["volumes"]["match"]
    assert v["sha256"] == v["source_sha256"]
    (lock,) = [c[1] for c in fake.calls if c[0] == "lock_snapshot"]
    assert lock == {"SnapshotId": COPY, "LockMode": "governance", "LockDuration": 30}
    assert {"Key": "cdexp-sha256", "Value": v["sha256"]} in fake.snapshots[COPY]["Tags"]
    custody = Path(record["custody_file"])
    portable.assert_private(custody)
    saved = json.loads(custody.read_text(encoding="utf-8"))
    assert saved["destination"]["snapshot"] == COPY and saved["destination"]["region"] == "us-west-2"
    assert saved["command"] == ("cdexp aws preserve ev --to-region us-west-2 --kms-key alias/evidence "
                                "--lock-days 30 --compare")
    assert saved["examiner"].endswith(":user/examiner")


def test_aws_preserve_reports_a_copy_that_differs_and_does_not_lock(aws_env, image):
    fake, images, _ = aws_env
    damaged = bytearray(image)
    damaged[BLOCK * 3 + 100] ^= 0xFF
    images[COPY] = bytes(damaged)
    with pytest.raises(SystemExit, match="does not verify"):
        cli.aws_preserve("ev", lambda *_: None, lock_days=7, compare_full=True)
    assert not [c for c in fake.calls if c[0] == "lock_snapshot"]
    record = json.loads(next((cli.CONFIG / "custody").glob("aws_*.json")).read_text(encoding="utf-8"))
    assert record["verification"]["full_match"] is False
    assert record["protection"] == {"skipped": "the copy did not verify"}


def test_aws_preserve_refuses_a_second_copy_unless_resuming(aws_env):
    fake, _, _ = aws_env
    cli.aws_preserve("ev", lambda *_: None)
    with pytest.raises(SystemExit, match="--resume"):
        cli.aws_preserve("ev", lambda *_: None)
    # a copy found by its tag alone proves nothing (anyone allowed to tag can set it): only --compare resumes
    with pytest.raises(SystemExit, match="resume with --compare"):
        cli.aws_preserve("ev", lambda *_: None, resume=True)
    record = cli.aws_preserve("ev", lambda *_: None, resume=True, compare_full=True)
    assert record["verification"]["full_match"]
    assert len([c for c in fake.calls if c[0] == "copy_snapshot"]) == 1
    assert "earlier run" in record["destination"]["resumed"]


def test_aws_preserve_checks_its_arguments(aws_env):
    with pytest.raises(SystemExit, match="not opened with"):
        cli.aws_preserve("nope", lambda *_: None)
    with pytest.raises(SystemExit, match="1 to 36500"):
        cli.aws_preserve("ev", lambda *_: None, lock_days=0)


# -- gcp ----------------------------------------------------------------------------------------------------------

class FakeGcloud:
    def __init__(self):
        self.calls = []
        self.snapshots = {("case42-src", "evidence-snap"): {"id": "111", "diskSizeGb": "10", "status": "READY",
                                                            "creationTimestamp": "2026-10-16T00:00:00Z"}}
        self.disks = {}

    def __call__(self, *args, project=None, json_out=True, timeout=None):
        self.calls.append((args, project))
        if args[:2] == ("config", "get-value"):
            return "examiner@contoso.example\n"
        kind, verb, name = args[1], args[2], args[3] if len(args) > 3 else None
        if (kind, verb) == ("operations", "list"):      # which disk its making made
            return [{"operationType": "insert", "status": "DONE", "targetId": d["id"], "targetLink":
                     f"https://x/projects/{p}/zones/{d['zone']}/disks/{n}"} for (p, n), d in self.disks.items()]
        if (kind, verb) == ("disks", "create"):
            source = args[args.index("--source-snapshot") + 1]
            snap = self.snapshots[(source.split("/")[1], source.rsplit("/", 1)[1])]
            self.disks[(project, name)] = {"id": "222", "sourceSnapshotId": snap["id"], "sizeGb": snap["diskSizeGb"],
                                           "sourceSnapshot": source}
            self.disks[(project, name)].update(name=name, zone=args[args.index("--zone") + 1])
            return [self.disks[(project, name)]]
        if (kind, verb) == ("disks", "describe"):
            return self.disks[(project, name)]
        if (kind, verb) == ("disks", "list"):   # its number is compared before a deletion
            wanted = args[args.index("--filter") + 1].split("=", 1)[1]
            return [d for (p, n), d in self.disks.items() if p == project and n == wanted]
        if (kind, verb) == ("disks", "delete"):
            del self.disks[(project, name)]
            return ""
        if (kind, verb) == ("snapshots", "create"):
            labels = dict(kv.split("=") for kv in args[args.index("--labels") + 1].split(","))
            self.snapshots[(project, name)] = {"id": "333", "diskSizeGb": "10", "status": "READY",
                                               "sourceDiskId": self.disks[(project, args[args.index("--source-disk") + 1])]["id"],
                                               "labels": labels}
            return []
        if (kind, verb) == ("snapshots", "describe"):
            if (project, name) not in self.snapshots:
                raise gcp.GcpError(f"The resource 'projects/{project}/global/snapshots/{name}' was not found")
            return self.snapshots[(project, name)]
        if (kind, verb) == ("snapshots", "add-labels"):
            labels = dict(kv.split("=") for kv in args[args.index("--labels") + 1].split(","))
            self.snapshots[(project, name)].setdefault("labels", {}).update(labels)
            return ""
        raise AssertionError(f"unexpected gcloud call {args}")


@pytest.fixture
def gcp_env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    fake = FakeGcloud()
    monkeypatch.setattr(gcp, "gcloud", fake)
    settings.save(cli._gcp_state_file(), {"ev": {"project": "case42-src", "zone": "us-central1-a", "snapshot": "evidence-snap",
                                "vm": "cdexp-r-vm", "disk": "cdexp-r-disk", "device": "evidence",
                                "created_by_cdexp": False, "started": 0, "expires": 0, "spot": False}})
    return fake


def test_gcp_preserve_makes_a_labelled_snapshot_and_deletes_the_temporary_disk(gcp_env):
    record = cli.gcp_preserve("ev", "case42-evidence", lambda *_: None, snapshot_name="ev-copy")
    assert gcp_env.disks == {}   # the temporary disk is gone
    copy = gcp_env.snapshots[("case42-evidence", "ev-copy")]
    assert copy["labels"]["created-by"] == "clouddiskexplorer-preserve"   # `gcp close --delete-snapshot` refuses it
    assert copy["labels"]["cdexp-copy-of"] == "evidence-snap"
    v = record["verification"]
    assert v["ok"] and v["provenance"] == {"temporary_disk_from_source": True, "copy_from_temporary_disk": True}
    assert v["content_checked"] is False
    saved = json.loads(Path(record["custody_file"]).read_text(encoding="utf-8"))
    assert saved["examiner"] == "examiner@contoso.example" and saved["source"]["id"] == "111"
    assert saved["destination"]["snapshot"] == "ev-copy" and saved["destination"]["copy"]["id"] == "333"
    assert saved["destination"]["temporary_disk"]["source_snapshot_id"] == "111"
    with pytest.raises(SystemExit, match="already exists"):
        cli.gcp_preserve("ev", "case42-evidence", lambda *_: None, snapshot_name="ev-copy")
    # resuming has no provenance left (the temporary disk is gone) and labels can be forged: --compare is required
    with pytest.raises(SystemExit, match="resume with --compare"):
        cli.gcp_preserve("ev", "case42-evidence", lambda *_: None, snapshot_name="ev-copy", resume=True)


def test_gcp_resume_with_compare_reads_both(gcp_env, monkeypatch, image):
    cli.gcp_preserve("ev", "case42-evidence", lambda *_: None, snapshot_name="ev-copy")

    class Disk(io.BytesIO):
        size, allocated = len(image), None

    monkeypatch.setattr(cli, "gcp_open", lambda *a, **k: None)
    monkeypatch.setattr(cli, "gcp_close", lambda *a, **k: None)
    ev = gcp.make_source("case42-src", "us-central1-a", "cdexp-r-vm")   # what `gcp open` saved for ev
    monkeypatch.setattr(cli, "resolve_source", lambda name: ev if name == "ev" else name)
    monkeypatch.setattr(gcp, "reader_running", lambda *a: True)
    copies = {"ev": image, "other": image[:-1] + b"\x01"}
    monkeypatch.setattr(gcp, "open_reader", lambda source: Disk(copies["ev"]) if source == ev else Disk(copies["copy"]))
    copies["copy"] = image
    again = cli.gcp_preserve("ev", "case42-evidence", lambda *_: None, snapshot_name="ev-copy", resume=True,
                             compare_full=True)
    assert again["verification"]["ok"] and again["verification"]["full_match"]
    assert "earlier run" in again["destination"]["resumed"]
    copies["copy"] = copies["other"]   # a lookalike with the right label but other content is caught
    with pytest.raises(SystemExit, match="does not verify"):
        cli.gcp_preserve("ev", "case42-evidence", lambda *_: None, snapshot_name="ev-copy", resume=True,
                         compare_full=True)


def test_gcp_compare_refuses_a_name_that_reads_another_reader(gcp_env, monkeypatch):
    cli.gcp_preserve("ev", "case42-evidence", lambda *_: None, snapshot_name="ev-copy")
    monkeypatch.setattr(cli, "gcp_open", lambda *a, **k: None)
    monkeypatch.setattr(cli, "gcp_close", lambda *a, **k: None)
    other = gcp.make_source("case42-src", "us-central1-a", "someone-elses-vm")
    monkeypatch.setattr(cli, "resolve_source", lambda name: other if name == "ev" else name)
    monkeypatch.setattr(gcp, "reader_running", lambda *a: True)
    monkeypatch.setattr(gcp, "open_reader", lambda source: io.BytesIO())
    with pytest.raises(SystemExit, match="no longer reads through"):
        cli.gcp_preserve("ev", "case42-evidence", lambda *_: None, snapshot_name="ev-copy", resume=True,
                         compare_full=True)


def test_gcp_preserve_reports_a_size_mismatch(gcp_env, monkeypatch):
    original = gcp_env.__call__

    def shrink(*args, **kwargs):
        result = original(*args, **kwargs)
        if args[1:3] == ("snapshots", "create"):
            gcp_env.snapshots[(kwargs["project"], args[3])]["diskSizeGb"] = "9"
        return result
    monkeypatch.setattr(gcp, "gcloud", shrink)
    with pytest.raises(SystemExit, match="does not verify"):
        cli.gcp_preserve("ev", "case42-evidence", lambda *_: None, snapshot_name="ev-copy")


def test_gcp_preserve_hashes_through_a_reader_and_closes_it(gcp_env, monkeypatch, image):
    opened, closed = [], []

    class Disk(io.BytesIO):
        size, allocated = len(image), None

    monkeypatch.setattr(cli, "gcp_open", lambda target, name, *a, **k: opened.append((target, name)))
    monkeypatch.setattr(cli, "gcp_close", lambda name, delete, log: closed.append(name))
    monkeypatch.setattr(cli, "resolve_source", lambda name: name)
    monkeypatch.setattr(gcp, "open_reader", lambda source: Disk(image))
    record = cli.gcp_preserve("ev", "case42-evidence", lambda *_: None, snapshot_name="ev-copy", sha256=True)
    assert record["verification"]["sha256"] == hashlib.sha256(image).hexdigest()
    assert opened and closed == [opened[0][1]]   # the reader opened for the check is closed again
    labels = gcp_env.snapshots[("case42-evidence", "ev-copy")]["labels"]
    assert labels["cdexp-sha256-1"] + labels["cdexp-sha256-2"] == record["verification"]["sha256"]


def test_gcp_preserve_keeps_its_record_when_the_check_reader_cannot_be_closed(gcp_env, monkeypatch, image):
    """Another command has the project's readers when the check's own is to be closed: the copy and its hash are
    recorded, and the name of the reader still to close is said."""
    said = []

    class Disk(io.BytesIO):
        size, allocated = len(image), None

    def busy(name, delete, log):
        raise gcp.ReadersBusy("another cdexp command is still at it")

    monkeypatch.setattr(cli, "gcp_open", lambda *a, **k: None)
    monkeypatch.setattr(cli, "gcp_close", busy)
    monkeypatch.setattr(cli, "resolve_source", lambda name: name)
    monkeypatch.setattr(gcp, "open_reader", lambda source: Disk(image))
    record = cli.gcp_preserve("ev", "case42-evidence", said.append, snapshot_name="ev-copy", sha256=True)
    assert record["verification"]["sha256"] == hashlib.sha256(image).hexdigest()
    assert any("costs until `cdexp gcp close ev-preserve-check-" in line for line in said)


def test_gcp_preserve_checks_its_arguments(gcp_env):
    with pytest.raises(SystemExit, match="not opened with"):
        cli.gcp_preserve("nope", "case42-evidence", lambda *_: None)
    with pytest.raises(SystemExit, match="project ID"):
        cli.gcp_preserve("ev", "Bad_Project", lambda *_: None)
    with pytest.raises(SystemExit, match="--snapshot-name"):
        cli.gcp_preserve("ev", "case42-evidence", lambda *_: None, snapshot_name="Bad Name")


# -- the GUI ------------------------------------------------------------------------------------------------------

def _gui():
    import threading

    from cdexp.gui.server import make_server
    from test_gui import Client

    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, app, Client(app.port, app.token)


@pytest.fixture
def aws_gui(aws_env):
    httpd, app, client = _gui()
    yield client
    httpd.shutdown()
    httpd.server_close()
    app.library.close()


@pytest.fixture
def gcp_gui(gcp_env):
    httpd, app, client = _gui()
    yield client
    httpd.shutdown()
    httpd.server_close()
    app.library.close()


def test_gui_aws_preserve(aws_gui, aws_env):
    fake, _, _ = aws_env
    for body in ({"to_region": "Mars"}, {"kms_key": "a b"}, {"lock_days": 0}, {"lock_days": True}, {"lock_days": "7"}):
        aws_gui.json("POST", "/api/aws/opened/ev/preserve", body, expect=400)
    aws_gui.json("POST", "/api/aws/opened/nothere/preserve", {}, expect=404)
    job = aws_gui.json("POST", "/api/aws/opened/ev/preserve", {"lock_days": 3, "sha256": True}, expect=202)["job"]
    done = aws_gui.wait_job(job["id"], timeout=120)
    assert done["status"] == "done", done
    assert done["message"].startswith(f"Preserved ev as {COPY} (us-east-2), verified; SHA-256 ")
    assert "locked in governance mode" in done["message"]
    assert [c[1]["LockMode"] for c in fake.calls if c[0] == "lock_snapshot"] == ["governance"]


def test_gui_gcp_preserve(gcp_gui, gcp_env):
    for body in ({}, {"to_project": "Bad_Project"}, {"to_project": "case42-evidence", "snapshot_name": "Bad Name"},
                 {"to_project": "case42-evidence", "storage_location": "us central"}):
        gcp_gui.json("POST", "/api/gcp/opened/ev/preserve", body, expect=400)
    gcp_gui.json("POST", "/api/gcp/opened/nothere/preserve", {"to_project": "case42-evidence"}, expect=404)
    job = gcp_gui.json("POST", "/api/gcp/opened/ev/preserve", {"to_project": "case42-evidence",
                                                                "snapshot_name": "ev-copy"}, expect=202)["job"]
    done = gcp_gui.wait_job(job["id"], timeout=60)
    assert done["status"] == "done", done
    assert done["message"].startswith("Preserved ev as case42-evidence/ev-copy, verified (provenance and size; not read)")
    assert ("case42-evidence", "ev-copy") in gcp_env.snapshots


def test_cli_output(aws_env, capsys):
    cli.main(["aws", "preserve", "ev", "--sha256"])
    out = capsys.readouterr().out.splitlines()
    assert out[0] == f"preserved ev as {COPY} (us-east-2): verified" and out[1].startswith("sha256    ")
    assert out[2].startswith("custody   ") and out[2].endswith(".custody.json")


def test_cli_output_gcp(gcp_env, capsys):
    cli.main(["gcp", "preserve", "ev", "--to-project", "case42-evidence", "--snapshot-name", "ev-copy"])
    out = capsys.readouterr().out.splitlines()
    assert out[0] == ("preserved ev as case42-evidence/ev-copy: verified (provenance and size only; --sha256 or "
                      "--compare reads it)")
