"""EBS snapshots through the EBS direct APIs (cdexp/ebs.py) and the `aws` commands (cdexp/aws.py).

Offline, a stub EBS client serves the multi-filesystem fixture block by block, as ListSnapshotBlocks and
GetSnapshotBlock do. With CDEXP_AWS_SNAPSHOT=ebs://snap-...?region=...&profile=... set (a snapshot made by
tests/aws/make-snapshot.py from multi-fs.img.gz), the same checks run against AWS.
"""

import base64
import datetime
import gzip
import hashlib
import io
import json
import os
from pathlib import Path

import pytest

from cdexp import blob, ebs, files, index
from cdexp.blob import RemoteError
from cdexp.disk import get_volume, volumes

FIXTURES = Path(__file__).parent / "fixtures"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
BLOCK = 512 * 1024
SNAP = "snap-0123456789abcdef0"


class StubEbs:
    """ListSnapshotBlocks and GetSnapshotBlock over an image, with tokens, pages and expiry."""

    def __init__(self, image: bytes, page_size: int = 7, corrupt: int | None = None, expires_in: float = 3600):
        self.image = image
        self.blocks = [i for i in range(-(-len(image) // BLOCK)) if any(image[i * BLOCK:(i + 1) * BLOCK])]
        self.page_size = page_size
        self.corrupt = corrupt
        self.expires_in = expires_in
        self.generation = 0
        self.calls = {"list_snapshot_blocks": 0, "get_snapshot_block": 0}

    def list_snapshot_blocks(self, SnapshotId, MaxResults, NextToken=None):
        assert SnapshotId == SNAP
        self.calls["list_snapshot_blocks"] += 1
        if NextToken is None:
            self.generation += 1
        start = int(NextToken or 0)
        part = self.blocks[start:start + self.page_size]
        reply = {"Blocks": [{"BlockIndex": i, "BlockToken": f"t{self.generation}-{i}"} for i in part],
                 "BlockSize": BLOCK, "VolumeSize": 1,
                 "ExpiryTime": datetime.datetime.now(datetime.timezone.utc)
                 + datetime.timedelta(seconds=self.expires_in)}
        if start + self.page_size < len(self.blocks):
            reply["NextToken"] = str(start + self.page_size)
        return reply

    def get_snapshot_block(self, SnapshotId, BlockIndex, BlockToken):
        assert SnapshotId == SNAP and BlockToken == f"t{self.generation}-{BlockIndex}", "stale or wrong token"
        assert BlockIndex in self.blocks, "an unlisted block was fetched"
        self.calls["get_snapshot_block"] += 1
        data = self.image[BlockIndex * BLOCK:(BlockIndex + 1) * BLOCK].ljust(BLOCK, b"\0")
        checksum = base64.b64encode(hashlib.sha256(data).digest()).decode()
        if BlockIndex == self.corrupt:
            data = b"\xff" + data[1:]
        return {"BlockData": io.BytesIO(data), "DataLength": BLOCK, "Checksum": checksum,
                "ChecksumAlgorithm": "SHA256"}


@pytest.fixture(scope="module")
def image():
    with gzip.open(FIXTURES / "multi-fs.img.gz") as fh:
        return fh.read()


def _disk(stub, tmp_path):
    return ebs.EbsSnapshotDisk(f"ebs://{SNAP}?region=us-east-2", cache_dir=tmp_path / "cache", ebs_client=stub)


def _check_every_file(disk, tmp_path):
    for label, fs_type in (("0", "ext"), ("1", "xfs"), ("2", "ntfs")):
        volume = get_volume(disk, label)
        assert volume.fs_type == fs_type
        db = tmp_path / f"index-{label}.sqlite"
        index.build_index(volume, disk, db, log=lambda *_: None)
        idx = index.open_index(db)
        for path, digest in MANIFEST["files"].items():
            entry = idx.lookup(path)
            assert entry is not None, f"{fs_type}: {path} missing"
            assert files.extract(volume, disk, entry, io.BytesIO())["sha256"] == digest, f"{fs_type}: {path}"


def test_parse_and_make_source():
    source = ebs.make_source(SNAP, "us-east-2", "cdexp")
    assert source == f"ebs://{SNAP}?region=us-east-2&profile=cdexp"
    assert ebs.parse(source) == (SNAP, "us-east-2", "cdexp")
    assert ebs.parse(f"ebs://{SNAP}") == (SNAP, None, None)
    with pytest.raises(RemoteError):
        ebs.parse("ebs://vol-0123")


def test_every_file_through_the_stub(image, tmp_path):
    stub = StubEbs(image)
    disk = _disk(stub, tmp_path)
    assert disk.size == 1 << 30 and disk.page == BLOCK
    assert sum(e - s for s, e in disk.allocated) == len(stub.blocks) * BLOCK
    _check_every_file(disk, tmp_path)
    # Each listed block is fetched at most once; unlisted blocks never.
    assert stub.calls["get_snapshot_block"] <= len(stub.blocks)
    assert (disk.cache_path / "audit.jsonl").read_text(encoding="utf-8").count("get_snapshot_block") \
        == stub.calls["get_snapshot_block"]
    audit = (disk.cache_path / "audit.jsonl").read_text(encoding="utf-8")
    assert "t1-" not in audit, "block tokens must not be logged"


def test_cache_serves_a_second_open(image, tmp_path):
    stub = StubEbs(image)
    disk = _disk(stub, tmp_path)
    assert [v.fs_type for v in volumes(disk)] == ["ext", "xfs", "ntfs"]
    fetched = stub.calls["get_snapshot_block"]
    disk.close()
    stub2 = StubEbs(image)
    again = _disk(stub2, tmp_path)
    assert [v.fs_type for v in volumes(again)] == ["ext", "xfs", "ntfs"]
    assert fetched and stub2.calls["get_snapshot_block"] == 0


def test_checksum_mismatch_is_an_error(image, tmp_path):
    stub = StubEbs(image, corrupt=0)
    disk = _disk(stub, tmp_path)
    with pytest.raises(RemoteError, match="SHA-256"):
        disk.read(512)


@pytest.mark.parametrize("change, said", [
    (lambda r: r.pop("Checksum"), "no SHA-256 to check it by"),
    (lambda r: r.pop("ChecksumAlgorithm"), "no SHA-256 to check it by"),
    (lambda r: r.update(ChecksumAlgorithm="CRC32"), "no SHA-256 to check it by"),
    (lambda r: r.update(DataLength=BLOCK - 1), "declared"),
])
def test_a_block_with_no_sha256_or_a_wrong_length_is_not_cached(image, tmp_path, change, said):
    """The post-quantum evidence review (2026-12-11): a reply with no checksum, or another algorithm, was cached
    unchecked, and a short or long one padded or cut. A written block is now read only whole and checked."""
    stub = StubEbs(image)
    get = stub.get_snapshot_block

    def changed(**kwargs):
        reply = get(**kwargs)
        change(reply)
        return reply
    stub.get_snapshot_block = changed
    disk = _disk(stub, tmp_path)
    with pytest.raises(RemoteError, match=said):
        disk.read(512)


def test_a_short_block_is_not_padded(image, tmp_path):
    stub = StubEbs(image)
    get = stub.get_snapshot_block

    def short(**kwargs):
        reply = get(**kwargs)
        data = reply["BlockData"].read()[:BLOCK // 2]
        return dict(reply, BlockData=io.BytesIO(data), DataLength=len(data),
                    Checksum=base64.b64encode(hashlib.sha256(data).digest()).decode())
    stub.get_snapshot_block = short
    with pytest.raises(RemoteError, match="not a whole block"):
        _disk(stub, tmp_path).read(512)


def test_expired_tokens_are_renewed(image, tmp_path):
    stub = StubEbs(image, expires_in=60)  # inside the five-minute margin: renewed before every use
    disk = _disk(stub, tmp_path)
    lists = stub.calls["list_snapshot_blocks"]
    disk.seek(0)
    assert len(disk.read(4096)) == 4096
    assert stub.calls["list_snapshot_blocks"] > lists


def test_unlisted_blocks_read_as_zeros(image, tmp_path):
    stub = StubEbs(image)
    disk = _disk(stub, tmp_path)
    disk.seek(900 << 20)  # past the image: never listed
    assert disk.read(BLOCK) == bytes(BLOCK)
    assert stub.calls["get_snapshot_block"] == 0


def test_an_index_is_made_of_the_snapshot_by_its_name(image, tmp_path):
    with blob.sources_noted() as noted:
        disk = _disk(StubEbs(image), tmp_path)
    assert noted == [disk.identity] == [f"ebs-{disk.snapshot}"]


@pytest.mark.skipif(not os.environ.get("CDEXP_AWS_SNAPSHOT"), reason="set CDEXP_AWS_SNAPSHOT to test against AWS")
def test_every_file_from_aws(tmp_path):
    disk = ebs.EbsSnapshotDisk(os.environ["CDEXP_AWS_SNAPSHOT"], cache_dir=tmp_path / "cache")
    _check_every_file(disk, tmp_path)


# -- `cdexp aws open` / `close` ----------------------------------------------------------------

@pytest.fixture
def fake_aws(monkeypatch, tmp_path):
    from cdexp import aws, cli

    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    made, deleted = [], []
    world = {
        "vol-1": {"kind": "volume", "id": "vol-1", "name": "web-root", "state": "in-use", "instance": "i-1",
                  "instance_name": "web", "volume": None},
        "snap-9": {"kind": "snapshot", "id": "snap-9", "name": None, "state": "completed", "instance": None,
                   "instance_name": None, "volume": "vol-gone", "created_by_cdexp": False},
    }

    def find(target, region, profile):
        match = [r for r in world.values() if target in (r["id"], r["name"])]
        if not match:
            raise aws.AwsError("none")
        return match[0]

    def create_snapshot(volume, region, profile, log):
        made.append(volume)
        return "snap-new"

    def delete_snapshot(snapshot, region, profile):
        deleted.append(snapshot)

    monkeypatch.setattr(aws, "session_region", lambda region, profile: region or "us-east-2")
    monkeypatch.setattr(aws, "find", find)
    monkeypatch.setattr(aws, "create_snapshot", create_snapshot)
    monkeypatch.setattr(aws, "delete_snapshot", delete_snapshot)
    monkeypatch.setattr(aws, "wait_readable", lambda *a, **k: None)
    monkeypatch.setattr(aws, "identity", lambda profile, region=None: {"account": "111122223333"})
    return made, deleted


def test_open_a_volume_needs_snapshot_flag(fake_aws):
    from cdexp import cli

    with pytest.raises(SystemExit, match="--snapshot"):
        cli.aws_open("web-root", "web", False, None, "p", lambda *_: None)
    assert fake_aws[0] == [] and "web" not in cli._load_sources()


def test_open_and_close_a_volume(fake_aws):
    from cdexp import cli, placement

    made, deleted = fake_aws
    cli.aws_open("web-root", "web", True, None, "p", lambda *_: None)
    assert made == ["vol-1"]
    assert cli._load_sources()["web"] == "ebs://snap-new?region=us-east-2&profile=p"
    p = placement.of("web", cli._load_sources()["web"])
    assert (p["cloud"], p["account"], p["instance"], p["volume"]) == ("aws", "111122223333", "i-1", "vol-1")
    assert any("Instances" in line for line in cli.source_tree(cli._load_sources()))
    cli.aws_close("web", True, lambda *_: None)
    assert deleted == ["snap-new"] and "web" not in cli._load_sources() and "web" not in cli._aws_state()


def test_close_refuses_to_delete_a_snapshot_it_did_not_make(fake_aws):
    from cdexp import cli

    cli.aws_open("snap-9", "old", False, None, None, lambda *_: None)
    with pytest.raises(SystemExit, match="did not create"):
        cli.aws_close("old", True, lambda *_: None)
    assert fake_aws[1] == [] and "old" in cli._load_sources()
    cli.aws_close("old", False, lambda *_: None)
    assert "old" not in cli._load_sources()


def test_delete_snapshot_checks_the_tag(monkeypatch):
    from cdexp import aws

    monkeypatch.setattr(aws, "created_by_us", lambda *a: False)
    monkeypatch.setattr(aws, "ec2", lambda *a: pytest.fail("no call may be made"))
    with pytest.raises(aws.AwsError, match="refusing"):
        aws.delete_snapshot("snap-x", "us-east-2", None)


# -- the GUI's AWS view (the same functions through the API) ------------------------------------

@pytest.fixture
def gui(fake_aws):
    import threading

    from cdexp.gui.server import make_server
    from test_gui import Client

    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    client = Client(app.port, app.token)
    yield client
    httpd.shutdown()
    httpd.server_close()
    app.library.close()


def test_gui_open_and_close(gui, fake_aws):
    made, deleted = fake_aws
    job = gui.json("POST", "/api/aws/open", {"target": "web-root", "name": "web", "profile": "p"}, expect=202)["job"]
    assert gui.wait_job(job["id"])["status"] == "error"  # a volume needs snapshot: true
    assert made == []
    job = gui.json("POST", "/api/aws/open", {"target": "web-root", "name": "web", "snapshot": True, "profile": "p"},
                   expect=202)["job"]
    assert gui.wait_job(job["id"])["status"] == "done" and made == ["vol-1"]
    disk = next(d for d in gui.json("GET", "/api/disks") if d["name"] == "web")
    assert disk["placement"]["cloud"] == "aws" and disk["placement"]["instance"] == "i-1"
    assert gui.json("GET", "/api/aws/opened")["web"]["created_by_cdexp"] is True
    gui.json("POST", "/api/aws/opened/web/close", {"delete_snapshot": True})
    assert deleted == ["snap-new"] and gui.json("GET", "/api/aws/opened") == {}


def test_gui_refuses_to_delete_a_snapshot_it_did_not_make(gui, fake_aws):
    job = gui.json("POST", "/api/aws/open", {"target": "snap-9", "name": "old"}, expect=202)["job"]
    assert gui.wait_job(job["id"])["status"] == "done"
    gui.json("POST", "/api/aws/opened/old/close", {"delete_snapshot": True}, expect=409)
    assert fake_aws[1] == [] and "old" in gui.json("GET", "/api/aws/opened")
    gui.json("POST", "/api/aws/opened/nope/close", {}, expect=404)
    gui.json("GET", "/api/aws/resources?region=us-east-2;rm", expect=400)


def test_gui_lists_with_the_profiles_region(gui, monkeypatch):
    from cdexp import aws

    monkeypatch.setattr(aws, "resources", lambda region, profile: [{"id": "vol-1", "region": region}])
    listing = gui.json("GET", "/api/aws/resources?profile=&region=")
    assert listing["region"] == "us-east-2" and listing["resources"][0]["id"] == "vol-1"


def test_gui_adds_and_reads_an_ebs_source(gui, image, monkeypatch):
    stub = StubEbs(image)
    monkeypatch.setattr(ebs, "client", lambda *a: stub)
    gui.json("POST", "/api/disks", {"name": "e", "url": "ebs://vol-1"}, expect=400)
    gui.json("POST", "/api/disks", {"name": "e", "url": f"ebs://{SNAP}?region=us-east-2"}, expect=201)
    layout = gui.json("GET", "/api/disks/e")
    assert [v["fs_type"] for v in layout["volumes"]] == ["ext", "xfs", "ntfs"]


def test_a_modelled_aws_error_is_said_as_an_aws_error():
    """The engineering review's D-316 (2026-12-15): aws._call recognised errors by class name, so botocore's modelled
    ClientError subclasses (EBS AccessDeniedException, STS ExpiredTokenException, ...) went out raw, past every
    caller's AwsError. Recognised by type now; an error that is not AWS's still goes out as it is."""
    from botocore.exceptions import ClientError

    from cdexp import aws

    class AccessDeniedException(ClientError):        # as botocore makes a service's modelled error
        pass

    def denied():
        raise AccessDeniedException({"Error": {"Code": "AccessDeniedException", "Message": "not yours"}},
                                    "ListSnapshotBlocks")

    with pytest.raises(aws.AwsError, match="AccessDeniedException"):
        aws._call(denied)
    with pytest.raises(ValueError):
        aws._call(lambda: (_ for _ in ()).throw(ValueError("ours")))


def test_snapshots_shared_with_the_account_are_listed_and_marked(monkeypatch, capsys):
    """D-604, the owner's choice of 2026-12-18: snapshots another account shared with this one (RestorableByUserIds=self)
    are listed after the account's own, marked shared with their owner; one of the account's own that also comes back
    as restorable is listed once, as its own; a shared one carrying cdexp's tag is not taken as made here."""
    import datetime
    from types import SimpleNamespace

    from cdexp import aws, cli

    def snap(sid, owner, tags=()):
        return {"SnapshotId": sid, "OwnerId": owner, "VolumeSize": 8, "State": "completed", "VolumeId": "vol-ffffffff",
                "StartTime": datetime.datetime(2026, 12, 1, tzinfo=datetime.UTC), "Encrypted": False,
                "Tags": [{"Key": k, "Value": v} for k, v in tags]}

    own = [snap("snap-own", "111111111111")]
    restorable = [snap("snap-own", "111111111111"),
                  snap("snap-theirs", "222222222222", [(aws.TAG_KEY, aws.TAG_VALUE)])]
    asked = []

    def paginate(operation):
        def pages(**kwargs):
            asked.append((operation, kwargs))
            if operation == "describe_snapshots":
                return [{"Snapshots": own if "OwnerIds" in kwargs else restorable}]
            if operation == "describe_volumes":
                return [{"Volumes": []}]
            return [{"Reservations": []}]
        return SimpleNamespace(paginate=pages)

    monkeypatch.setattr(aws, "ec2", lambda region, profile: SimpleNamespace(get_paginator=paginate))
    rows = aws.snapshots("us-east-2", None)
    assert [(r["id"], r["shared"], r["owner"]) for r in rows] == [
        ("snap-own", False, "111111111111"), ("snap-theirs", True, "222222222222")]
    assert rows[1]["created_by_cdexp"] is False
    assert ("describe_snapshots", {"RestorableByUserIds": ["self"]}) in asked
    assert not any("RestorableByUserIds" in kw and "all" in kw["RestorableByUserIds"] for _, kw in asked)
    monkeypatch.setattr(aws, "session_region", lambda region, profile: "us-east-2")
    cli.cmd_aws_disks(SimpleNamespace(region=None, profile=None))
    out = capsys.readouterr().out
    assert "shared-by=222222222222" in out and out.count("snap-own") == 1


def test_a_shared_snapshot_opens_by_its_id_only_and_its_owner_is_recorded(monkeypatch, tmp_path):
    """The commit security review of be5b88e5: a shared snapshot's Name tag is its owner's choice, so a name never picks
    it (an own resource of that name still does), its ID does, and the saved placement says shared and by whom."""
    from cdexp import aws, cli, placement

    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    rows = [{"kind": "snapshot", "id": "snap-own", "name": "evidence", "state": "completed", "shared": False,
             "owner": "111111111111", "instance": None, "instance_name": None, "volume": None},
            {"kind": "snapshot", "id": "snap-theirs", "name": "evidence", "state": "completed", "shared": True,
             "owner": "222222222222", "instance": None, "instance_name": None, "volume": None}]
    monkeypatch.setattr(aws, "resources", lambda region, profile: rows)
    assert aws.find("evidence", "us-east-2", None)["id"] == "snap-own"
    rows.pop(0)
    try:
        aws.find("evidence", "us-east-2", None)
        raise AssertionError("a shared snapshot was picked by its owner's name")
    except aws.AwsError:
        pass
    assert aws.find("snap-theirs", "us-east-2", None)["shared"] is True
    monkeypatch.setattr(aws, "wait_readable", lambda *a, **k: None)
    monkeypatch.setattr(aws, "identity", lambda profile, region: {"account": "111111111111"})
    monkeypatch.setattr(aws, "session_region", lambda region, profile: "us-east-2")
    said = []
    cli.aws_open("snap-theirs", "theirs", False, "us-east-2", None, said.append)
    where = placement.of("theirs", cli._load_sources()["theirs"])
    assert where["shared"] is True and where["owner"] == "222222222222" and where["account"] == "111111111111"
    assert any("shared with this account by 222222222222" in line for line in said)


KEY = "arn:aws:kms:us-east-2:222222222222:key/1234abcd-12ab-34cd-56ef-1234567890ab"


def test_the_listing_says_what_encryption_at_rest_means_for_reading(monkeypatch, capsys):
    """An encrypted volume or snapshot is listed with its key and what reading it takes; what AWS does not say (whether
    this sign-in may use the key, a key it left out) is said as not known; an unencrypted one gets no note."""
    from types import SimpleNamespace

    from cdexp import aws, cli

    def snap(sid, owner, **more):
        return {"SnapshotId": sid, "OwnerId": owner, "VolumeSize": 8, "State": "completed", **more}

    own = [snap("snap-plain", "111111111111", Encrypted=False), snap("snap-nokey", "111111111111", Encrypted=True)]
    restorable = [snap("snap-theirs", "222222222222", Encrypted=True, KmsKeyId=KEY)]
    volume = {"VolumeId": "vol-1", "Size": 8, "AvailabilityZone": "us-east-2a", "State": "available", "Encrypted": True,
              "KmsKeyId": KEY}

    def paginate(operation):
        return SimpleNamespace(paginate=lambda **kw: [
            {"Volumes": [volume]} if operation == "describe_volumes" else
            {"Snapshots": own if "OwnerIds" in kw else restorable}])

    # nothing but the two describe calls is stubbed: a call to KMS would fail here
    monkeypatch.setattr(aws, "ec2", lambda region, profile: SimpleNamespace(get_paginator=paginate))
    monkeypatch.setattr(aws, "session_region", lambda region, profile: "us-east-2")
    rows = {r["id"]: r for r in aws.resources("us-east-2", None)}
    assert rows["snap-plain"]["warning"] is None and rows["snap-plain"]["kms_key"] is None
    assert rows["vol-1"]["kms_key"] == KEY and KEY in rows["vol-1"]["warning"]
    assert "does not say whether it may" in rows["vol-1"]["warning"] and "cdexp unlock" in rows["vol-1"]["warning"]
    assert "shared" not in rows["vol-1"]["warning"] and "has to be shared too" in rows["snap-theirs"]["warning"]
    assert "does not name" in rows["snap-nokey"]["warning"]

    args = SimpleNamespace(region=None, profile=None)
    cli.cmd_aws_disks(args)
    out = capsys.readouterr().out
    assert out.count("kms:Decrypt") == 1 and out.count("cdexp unlock") == 1      # once, not on every row
    lines = out.splitlines()
    marked = [i for i, line in enumerate(lines) if line.startswith("         ! ")]
    assert len(marked) == 1 and "snap-theirs" in lines[marked[0] - 1]
    own[:], restorable[:], volume["Encrypted"] = own[:1], [], False
    cli.cmd_aws_disks(args)
    assert "KMS" not in capsys.readouterr().out


def test_opening_an_encrypted_snapshot_names_its_key(fake_aws, monkeypatch):
    from cdexp import aws, cli

    row = {**aws.find("snap-9", None, None), "encrypted": True, "kms_key": KEY}
    monkeypatch.setattr(aws, "find", lambda *a: row)
    said = []
    cli.aws_open("snap-9", "old", False, None, None, said.append)
    assert any(KEY in line and line.startswith("note: snap-9") for line in said)


@pytest.fixture
def refusing(monkeypatch):
    """A real boto3 EBS client whose every request is answered here, before it is sent: botocore's own parser and
    service model make the error. Returns a function setting the answer; the operations asked are in `.asked`."""
    import boto3
    from botocore.awsrequest import AWSResponse

    client = boto3.client("ebs", region_name="us-east-2", aws_access_key_id="test", aws_secret_access_key="test")

    class Raw:
        def __init__(self, body):
            self.body = body

        def stream(self, **_):
            yield self.body

    def refuse(status, code, body):
        def answer(request, event_name, **_):
            refuse.asked.append(event_name.rsplit(".", 1)[-1])
            return AWSResponse(request.url, status, {"x-amzn-errortype": code}, Raw(json.dumps(body).encode()))
        client.meta.events.register("before-send.ebs", answer)
        return client

    refuse.asked = []
    monkeypatch.setattr("cdexp.aws._client", lambda *a: client)
    monkeypatch.setattr("time.sleep", lambda s: pytest.fail("waited for a key that will not come"))
    return refuse


@pytest.mark.parametrize("status, code, reason", [
    (403, "AccessDeniedException", "DEPENDENCY_ACCESS_DENIED"),
    (404, "ResourceNotFoundException", "DEPENDENCY_RESOURCE_NOT_FOUND"),
    (400, "ValidationException", "INVALID_CUSTOMER_KEY"),
])
def test_a_key_that_cannot_be_used_is_said_with_the_next_step(refusing, status, code, reason):
    from cdexp import aws

    client = refusing(status, code, {"Message": "no", "Reason": reason})
    with pytest.raises(aws.AwsError, match=f"{SNAP}.*{reason}.*aws preserve NAME --kms-key KEY.*needs the present key too"):
        aws.wait_readable(SNAP, "us-east-2", None)
    assert refusing.asked == ["ListSnapshotBlocks"]
    with pytest.raises(RemoteError, match=f"{reason}.*kms:Decrypt"):      # and from a disk already saved
        ebs.EbsSnapshotDisk(f"ebs://{SNAP}", ebs_client=client)


@pytest.mark.parametrize("body", [
    {"Message": "no"}, {"Message": "no", "Reason": "UNAUTHORIZED_ACCOUNT"}, {"Message": "no", "Reason": None},
    {"Message": "DEPENDENCY_ACCESS_DENIED"},
])
def test_a_refusal_that_does_not_name_the_key_gets_no_key_advice(refusing, body):
    from cdexp import aws

    refusing(403, "AccessDeniedException", body)
    with pytest.raises(aws.AwsError) as caught:
        aws.wait_readable(SNAP, "us-east-2", None)
    assert "AccessDeniedException" in str(caught.value) and "--kms-key" not in str(caught.value)


def test_errors_without_an_aws_answer_have_no_key_advice():
    for response in (None, "DEPENDENCY_ACCESS_DENIED", [], {}, {"Reason": ["DEPENDENCY_ACCESS_DENIED"]}):
        exc = ValueError("x")
        exc.response = response
        assert ebs.key_refusal(exc) is None
    assert ebs.key_refusal(ValueError("x")) is None
