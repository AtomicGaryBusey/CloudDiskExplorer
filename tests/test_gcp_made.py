"""What `gcp close` and `gcp cleanup` may delete (cdexp/gcpmade.py; the Daybreak review, 2026-12-25): only a resource
whose number, given by Google, is the one kept when this computer made it. gcloud is replaced by a made-up project; no
Google Cloud account is used."""

import json
from pathlib import Path

import pytest

import gcpserver
from cdexp import cli, gcp, gcpmade

SNAP = "77"             # the number of the snapshot that is opened
PROJECT, ZONE, OTHER_ZONE = "case-42", "europe-west1-b", "us-central1-a"
READER = {"created-by": "clouddiskexplorer", "cdexp-role": "reader"}


class Cloud:
    """A project: what is in it, by kind; and what was asked to be deleted."""

    def __init__(self):
        self.things, self.deleted, self.fail = [], [], None
        self.operations, self.after = [], lambda kind, name: None       # `after`: what somebody else does once it is made
        self.published = lambda vm: gcpserver.as_published(gcpserver.make_certificate(vm, 8)[0])
        self.numbers = iter(range(1000, 9999))

    def add(self, kind, name, zone=None, project=PROJECT, **more) -> dict:
        thing = {"kind": kind, "project": project, "name": name, "id": str(next(self.numbers)), "labels": dict(READER),
                 "status": "RUNNING", **({"zone": f"https://compute.example/zones/{zone}"} if zone else {}), **more}
        self.things.append(thing)
        place = f"zones/{zone}" if zone else "global"
        self.operations.append({
            "kind": "compute#operation", "name": f"operation-{thing['id']}", "operationType": "insert", "status": "DONE",
            "targetId": thing["id"], "targetLink": f"https://www.googleapis.com/compute/v1/projects/{project}/{place}/"
                                                   f"{'firewalls' if kind == 'firewall-rules' else kind}/{name}"})
        return thing

    def attach(self, vm, disk, device, mode="READ_ONLY"):
        disk["users"] = [f"https://compute.example/zones/{ZONE}/instances/{vm}"]
        machine, = [t for t in self.things if (t["kind"], t["name"]) == ("instances", vm)]
        machine.setdefault("disks", []).append(
            {"deviceName": device, "mode": mode, "source": f"https://compute.example/zones/{ZONE}/disks/{disk['name']}"})

    def __call__(self, *args, project=None, json_out=True, timeout=None):
        kind, verb, rest = args[1], args[2], list(args[3:])

        def option(name):
            return rest[rest.index(name) + 1] if name in rest else None

        def those(name=None):
            return [t for t in self.things if t["kind"] == kind and t["project"] == project
                    and name in (None, t["name"]) and (option("--zone") is None or t["zone"].endswith(option("--zone")))]
        if kind == "operations":
            assert verb == "list" and ("--global" in rest) == (option("--zones") is None)
            place = f"/zones/{option('--zones')}/" if option("--zones") else "/global/"
            name = option("--filter").rsplit("/", 1)[1].rstrip("$")
            return [o for o in self.operations if f"/projects/{project}{place}" in o["targetLink"]
                    and o["targetLink"].endswith(f"/{name}")]
        if verb == "list":
            wanted = option("--filter") or ""
            if wanted.startswith("name="):
                return those(wanted[5:].split(" ")[0])
            return [t for t in those() if not wanted or t["labels"].get("cdexp-role") == "reader"]
        if verb == "describe":
            if kind == "snapshots" and rest[0] == "snap":
                return {"name": "snap", "id": SNAP}
            return those(rest[0])[0]
        if verb == "create":
            if self.fail == kind:
                raise gcp.GcpError("no answer")
            self.add(kind, rest[0], option("--zone"), project,
                     **({"sourceSnapshotId": SNAP} if option("--source-snapshot") else {}))
            assert "--disk" not in rest, "a VM is started without the evidence"
            if self.fail == verb:
                raise gcp.GcpError("no answer")
            self.after(kind, rest[0])
            return those(rest[0])                       # as gcloud: what has the name by now
        if verb == "delete":
            gone, = those(rest[0])
            self.things.remove(gone)
            self.deleted.append(gone["id"])
            for t in self.things:
                t["users"] = [u for u in t.get("users") or [] if not u.endswith("/" + gone["name"])]
        elif verb == "get-guest-attributes":
            assert option("--query-path") == "cdexp/certificate" and those(rest[0])
            value = self.published(rest[0])
            if isinstance(value, Exception):
                raise value
            return [{"namespace": "cdexp", "key": "certificate", "value": value}] if isinstance(value, str) else value
        elif verb in ("attach-disk", "detach-disk"):
            disk, = [t for t in self.things if (t["kind"], t["name"]) == ("disks", option("--disk"))]
            if verb == "attach-disk":
                self.attach(rest[0], disk, option("--device-name"), "READ_ONLY" if option("--mode") == "ro" else "READ_WRITE")
            else:
                disk.update(users=[], lastDetachTimestamp="2026-12-25T17:00:00Z")
        elif verb != "add-labels":
            raise AssertionError(args)
        return None


@pytest.fixture
def cloud(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    found = Cloud()
    monkeypatch.setattr(gcp, "gcloud", found)
    monkeypatch.setattr(gcp, "OPERATION_WAIT", 0)
    monkeypatch.setattr(gcp, "CERTIFICATE_AGAIN", 0)
    return found


def _reader(cloud) -> tuple[dict, dict]:
    """A reader made here, and its disk."""
    made = gcp.start_reader("snap", ZONE, PROJECT, "token")
    vm = next(t for t in cloud.things if t["name"] == made["vm"])
    return vm, next(t for t in cloud.things if t["name"] == made["disk"])


def test_no_private_key_is_handed_to_google(cloud, monkeypatch):
    """All that is handed to gcloud: the arguments, and what each file named in them holds."""
    handed, real = {}, gcp.gcloud

    def gcloud(*args, **options):
        if "--metadata-from-file" in args:
            for part in args[args.index("--metadata-from-file") + 1].split(","):
                name, _, path = part.partition("=")
                handed[name] = Path(path).read_text(encoding="utf-8")
                assert name != "startup-script" or b"\r" not in Path(path).read_bytes()      # bash refuses CRLF
        handed[len(handed)] = repr((args, options))
        return real(*args, **options)

    monkeypatch.setattr(gcp, "gcloud", gcloud)
    said = []
    made = gcp.start_reader("snap", ZONE, PROJECT, "token", said.append)
    certificate, key = made["client"].split("-----BEGIN PRIVATE KEY-----")
    assert handed["cdexp-client"] == certificate and {name for name in handed if isinstance(name, str)} == {
        "startup-script", "cdexp-reader", "cdexp-token", "cdexp-client"}
    assert not any("PRIVATE KEY" in text for text in [*handed.values(), *said]) and "enable-guest-attributes=TRUE" in str(handed)
    secret = key.split("-----")[0].strip()
    assert len(secret) > 100 and not any(line in text for line in secret.split() for text in [*handed.values(), *said])


def _timed_out(cloud) -> dict:
    """A reader made here that Google deleted at its time limit: its disk is left."""
    vm, disk = _reader(cloud)
    cloud.things.remove(vm)
    disk["users"] = []
    return disk


def test_what_was_made_here_is_closed_and_cleaned_up(cloud):
    vm, disk = _reader(cloud)
    rule = next(t for t in cloud.things if t["kind"] == "firewall-rules")
    gcp.stop_reader(vm["name"], disk["name"], ZONE, PROJECT)
    assert cloud.deleted == [vm["id"], disk["id"], rule["id"]] and cloud.things == []
    left = _timed_out(cloud)
    left["labels"] = {}                                 # somebody took its labels off: still the one made here
    assert [(d["name"], d["made_here"]) for d in gcp.leftover_disks(PROJECT)] == [(left["name"], True)]
    assert gcp.delete_leftovers(PROJECT) == [left["name"]] and left["id"] in cloud.deleted
    name = gcp.create_snapshot("d", ZONE, PROJECT)
    gcp.delete_snapshot(name, PROJECT)
    assert cloud.things == [] and json.loads(gcpmade.path().read_text(encoding="utf-8")).keys() == {
        f"instances/{PROJECT}/{ZONE}/{left['name'].removesuffix('-disk')}-vm"}      # Google deleted that one


def test_a_disk_with_the_readers_labels_is_not_deleted(cloud, capsys, monkeypatch):
    ours, evidence = _timed_out(cloud), cloud.add("disks", "evidence", ZONE)
    monkeypatch.setattr(gcp, "default_project", lambda: PROJECT)
    cli.main(["gcp", "cleanup"])
    said = capsys.readouterr().out
    assert "# not deleted by `gcp cleanup`" in said and gcpmade.NOT_HERE in said and "delete the first 1 " in said
    cli.main(["gcp", "cleanup", "--yes"])
    assert evidence in cloud.things and evidence["id"] not in cloud.deleted and ours["id"] in cloud.deleted


@pytest.mark.parametrize("put", [
    lambda cloud, disk: cloud.add("disks", disk["name"], ZONE),                               # the same name, made again
    lambda cloud, disk: cloud.add("disks", disk["name"], OTHER_ZONE, id=disk["id"]),
], ids=["replaced", "another-zone"])
def test_another_disk_of_the_name_is_not_deleted(cloud, put):
    disk = _timed_out(cloud)
    cloud.things.remove(disk)
    other = put(cloud, disk)
    assert gcp.delete_leftovers(PROJECT) == [] and other in cloud.things
    zone = other["zone"].rsplit("/", 1)[-1]
    with pytest.raises(gcp.GcpError, match="refusing to delete disk .*gcloud compute disks delete"):
        gcp.stop_reader("gone-vm", disk["name"], zone, PROJECT)
    assert other in cloud.things


def test_a_disk_of_another_project_is_not_deleted(cloud):
    disk = _timed_out(cloud)
    other = cloud.add("disks", disk["name"], ZONE, project="case-43", id=disk["id"])
    assert gcp.delete_leftovers("case-43") == [] and other in cloud.things


def test_a_vm_that_took_the_readers_name_gets_no_evidence_and_is_not_deleted(cloud):
    vm, disk = _reader(cloud)
    assert gcp.reader_running(vm["name"], ZONE, PROJECT)
    cloud.things.remove(vm)
    other = cloud.add("instances", vm["name"], ZONE)
    assert not gcp.reader_running(vm["name"], ZONE, PROJECT)
    for close in (gcp.stop_reader, gcp.release_disk):
        with pytest.raises(gcp.GcpError, match="refusing to delete instance"):
            close(vm["name"], disk["name"], ZONE, PROJECT)
    assert other in cloud.things and disk in cloud.things


def test_a_rule_with_our_description_is_not_deleted(cloud):
    rule = cloud.add("firewall-rules", gcp.FIREWALL, description=gcp.FIREWALL_DESCRIPTION)
    said = []
    gcp.drop_firewall_if_unused(PROJECT, said.append)
    assert rule in cloud.things and "not deleting firewall rule" in said[0]


@pytest.mark.parametrize("damage", ["{", "[]", '{"%s": 5}', '{"%s": {"id": "%s"}}', None])
def test_a_lost_or_damaged_record_deletes_nothing(cloud, damage):
    vm, disk = _reader(cloud)
    key, path = f"disks/{PROJECT}/{ZONE}/{disk['name']}", gcpmade.path()
    if damage is None:
        path.unlink()
    else:
        path.write_text(damage.replace("%s", key, 1).replace("%s", disk["id"]), encoding="utf-8")
    disk["users"] = []
    cloud.things.remove(vm)
    assert [d["made_here"] for d in gcp.leftover_disks(PROJECT)] == [False]
    assert gcp.delete_leftovers(PROJECT) == []
    with pytest.raises(gcp.GcpError, match="refusing to delete disk"):
        gcp.stop_reader(vm["name"], disk["name"], ZONE, PROJECT)
    assert disk in cloud.things and cloud.deleted == []


def test_one_asked_for_and_not_seen_made_is_told_and_not_deleted(cloud):
    cloud.fail = "create"
    with pytest.raises(gcp.GcpError, match="no answer"):
        gcp.attach_to_reader("vm", "snap", ZONE, PROJECT, "evidence-2")
    disk, = [t for t in cloud.things if t["kind"] == "disks"]
    disk["labels"] = {}
    assert [d["why"] for d in gcp.leftover_disks(PROJECT)] == [gcpmade.NOT_SEEN]
    assert gcp.delete_leftovers(PROJECT) == [] and disk in cloud.things


def test_a_record_that_cannot_be_written_makes_nothing(cloud):
    gcpmade.path().parent.mkdir(parents=True)
    gcpmade.path().write_text("{", encoding="utf-8")
    with pytest.raises(OSError, match="is damaged"):
        gcp.start_reader("snap", ZONE, PROJECT, "token")
    assert cloud.things == []


def test_a_disk_no_vm_uses_and_nobody_labelled_is_not_listed(cloud):
    cloud.add("disks", "theirs", ZONE, labels={})
    assert gcp.leftover_disks(PROJECT) == []


def test_a_firewall_rule_made_again_is_known_by_its_own_operation(cloud):
    for _ in range(2):                                  # one name every time: the first one's operation is listed still
        vm, disk = _reader(cloud)
        gcp.stop_reader(vm["name"], disk["name"], ZONE, PROJECT)
        assert cloud.things == []


@pytest.mark.parametrize("kind", ["disks", "instances", "firewall-rules", "snapshots"])
def test_one_put_in_its_place_before_gcloud_looked_is_not_taken_for_ours(cloud, kind):
    """Codex, of acf_b56e9f2f: `describe` after the making, and gcloud's own answer, tell what has the name by then."""
    others = []

    def swap(made, name):
        if made == kind and not others:
            ours = next(t for t in cloud.things if (t["kind"], t["name"]) == (kind, name))
            cloud.things.remove(ours)
            others.append(cloud.add(kind, name, ZONE if kind in ("disks", "instances") else None,
                                    description=gcp.FIREWALL_DESCRIPTION))
    cloud.after = swap
    said = []
    if kind == "snapshots":
        with pytest.raises(gcp.GcpError, match="2 operations made one of this name. Nothing was read"):
            gcp.create_snapshot("d", ZONE, PROJECT, said.append)
        with pytest.raises(gcp.GcpError, match="refusing to delete snapshot"):
            gcp.delete_snapshot(others[0]["name"], PROJECT)
    else:
        try:
            made = gcp.start_reader("snap", ZONE, PROJECT, "token", said.append)
            gcp.stop_reader(made["vm"], made["disk"], ZONE, PROJECT)
        except gcp.GcpError as exc:
            assert {"firewall-rules": "refusing to delete", "instances": "the certificate is not shown to be of the reader VM",
                    "disks": "is not shown to be the copy"}[kind] in str(exc)
        gcp.delete_leftovers(PROJECT)
    assert others[0] in cloud.things and others[0]["id"] not in cloud.deleted
    assert any("2 operations made one of this name" in s for s in said)


@pytest.mark.parametrize("change, why", [
    ({"targetId": None}, "does not give its number"), ({"targetId": "x1"}, "does not give its number"),
    ({"error": {"errors": [{"code": "X"}]}}, "says that it failed"), ({"status": "RUNNING"}, "lists no operation"),
    ({"operationType": "createSnapshot"}, "lists no operation"),
    # what Google's reference says of an operation that makes a snapshot: its target is the disk
    ({"targetLink": f"https://www.googleapis.com/compute/v1/projects/{PROJECT}/zones/{ZONE}/disks/d"},
     "lists no operation"),
    ({"targetLink": f"https://www.googleapis.com/compute/v1/projects/x-{PROJECT}/global/snapshots/NAME"},
     "lists no operation"),
], ids=["no-number", "not-a-number", "failed", "not-done", "another-type", "the-disk", "another-project"])
def test_an_operation_that_does_not_show_it_gives_no_receipt(cloud, monkeypatch, change, why):
    def others(kind, name):
        cloud.operations[-1].update({k: v.replace("NAME", name) if k == "targetLink" else v for k, v in change.items()})
        monkeypatch.setattr(gcp, "gcloud", lambda *a, **k: list(cloud.operations) if a[1] == "operations" else
                            cloud(*a, **k))
    cloud.after, said = others, []
    if "error" in change:
        with pytest.raises(gcp.GcpError, match="says that it failed. Nothing was read"):
            gcp.create_snapshot("d", ZONE, PROJECT, said.append)
        name = cloud.things[0]["name"]
    else:
        name = gcp.create_snapshot("d", ZONE, PROJECT, said.append)
    assert why in said[-1] and "will not delete it" in said[-1]
    with pytest.raises(gcp.GcpError, match="refusing to delete snapshot"):
        gcp.delete_snapshot(name, PROJECT)
    assert cloud.deleted == []


def test_an_operation_that_is_listed_late_is_waited_for(cloud, monkeypatch):
    asked = []

    def late(*args, **more):
        if args[1] == "operations":
            asked.append(args)
            if len(asked) < 3:
                return []
        return cloud(*args, **more)
    monkeypatch.setattr(gcp, "gcloud", late)
    gcp.delete_snapshot(gcp.create_snapshot("d", ZONE, PROJECT), PROJECT)
    assert len(asked) == 3 and cloud.things == []


@pytest.mark.parametrize("fail, gone", [("instances", 0), ("disks", 1), ("attach-disk", 2)])
def test_a_reader_that_is_not_made_leaves_nothing(cloud, monkeypatch, fail, gone):
    if fail == "attach-disk":
        def no_answer(*args, **more):
            if args[2] == fail:
                raise gcp.GcpError("no answer")
            return cloud(*args, **more)
        monkeypatch.setattr(gcp, "gcloud", no_answer)
    else:
        cloud.fail = fail
    with pytest.raises(gcp.GcpError, match="no answer"):
        gcp.start_reader("snap", ZONE, PROJECT, "token")
    assert [t["kind"] for t in cloud.things] == ["firewall-rules"] and len(cloud.deleted) == gone


def test_a_reader_gets_the_evidence_only_after_it_has_started_from_its_own_disk(cloud, monkeypatch):
    """Evidence made from the public image that the reader starts from has the same partition IDs, and Linux finds the
    partition to start from by its ID: the reader started the evidence's system (2026-12-26)."""
    asked = []

    def gcloud(*args, **more):
        asked.append(args)
        return cloud(*args, **more)
    monkeypatch.setattr(gcp, "gcloud", gcloud)
    made = gcp.start_reader("snap", ZONE, PROJECT, "token")
    order = [args[1:3] for args in asked]
    steps = [("instances", "create"), ("instances", "get-guest-attributes"), ("disks", "create"), ("instances", "attach-disk")]
    assert [order.count(step) for step in steps] == [1] * 4 and [s for s in order if s in steps] == steps
    create = asked[order.index(steps[0])]
    assert "--disk" not in create and "--create-disk" not in create and made["disk"] not in " ".join(create)
    assert "--no-restart-on-failure" in create          # nor does Google start it again with the evidence attached


def _open(cloud, way, said):
    if way == "attached":
        vm = cloud.add("instances", "vm", ZONE)
        gcpmade.made("instances", "vm", PROJECT, ZONE, vm["id"])
        return gcp.attach_to_reader("vm", "snap", ZONE, PROJECT, "evidence-2", said.append)
    return gcp.start_reader("snap", ZONE, PROJECT, "token", said.append)["disk"]


@pytest.mark.parametrize("way", ["new", "attached"])
@pytest.mark.parametrize("swap", [True, False], ids=["replaced", "from-another-snapshot"])
def test_a_reader_with_another_disk_is_not_read(cloud, monkeypatch, way, swap):
    """gcloud attaches a disk by its name (commit security review, 2026-12-25)."""
    put, said = [], []

    def between(*args, **more):
        disk = next((t for t in cloud.things if t["kind"] == "disks"), None)
        if disk and not put and args[1:3] == ("instances", "attach-disk"):
            if swap:                            # after its number was kept, before it is attached
                cloud.things.remove(disk)
                disk = cloud.add("disks", disk["name"], ZONE, sourceSnapshotId=SNAP)
            else:
                disk["sourceSnapshotId"] = "78"
            put.append(disk)
        return cloud(*args, **more)
    monkeypatch.setattr(gcp, "gcloud", between)
    with pytest.raises(gcp.GcpError, match="not shown to be the copy made of the snapshot.*Nothing was read"):
        _open(cloud, way, said)
    assert put[0]["users"] == [] and (put[0] in cloud.things) == swap       # detached; deleted only if made here
    assert [t for t in cloud.things if t["kind"] == "instances" and t["name"] != "vm"] == []


@pytest.mark.parametrize("way", ["new", "attached"])
def test_a_reader_with_the_disk_made_here_is_opened(cloud, way):
    name = _open(cloud, way, [])
    assert next(t for t in cloud.things if t["name"] == name)["users"]


def _other_vm(cloud, vm, disk):
    cloud.things.remove(vm)
    cloud.add("instances", vm["name"], ZONE, disks=vm["disks"])


@pytest.mark.parametrize("way", ["new", "attached"])
@pytest.mark.parametrize("change, why", [
    (lambda cloud, vm, disk: disk.update(users=[f"https://x/zones/{ZONE}/instances/another"]), "does not say that .* uses it"),
    (lambda cloud, vm, disk: disk["users"].append(f"https://x/zones/{ZONE}/instances/another"), "and nothing else"),
    (lambda cloud, vm, disk: disk.update(lastDetachTimestamp="2026-12-25T01:00:00Z"), "could have written to it"),
    (_other_vm, "of the reader itself, .*(another now has its name|did not see it made)"),
    (lambda cloud, vm, disk: vm["disks"][-1].update(mode="READ_WRITE"), "has it read-only as evidence"),
    (lambda cloud, vm, disk: vm["disks"][-1].update(deviceName="else"), "has it read-only as evidence"),
    (lambda cloud, vm, disk: vm["disks"][-1].update(source=f"https://x/zones/{ZONE}/disks/else"), "has it read-only as"),
], ids=["another-vm", "two-vms", "was-attached", "vm-replaced", "writable", "another-device", "another-source"])
def test_a_reader_that_google_does_not_show_to_be_as_made_is_not_read(cloud, monkeypatch, way, change, why):
    def then(*args, **more):
        answer = cloud(*args, **more)
        if args[1:3] == ("instances", "attach-disk"):
            change(cloud, *(next(t for t in cloud.things if t["kind"] == kind) for kind in ("instances", "disks")))
        return answer
    monkeypatch.setattr(gcp, "gcloud", then)
    with pytest.raises(gcp.GcpError, match=why):
        _open(cloud, way, [])


@pytest.mark.parametrize("change, why", [
    ({}, None), ({"sourceDiskId": "6"}, "of the disk web-1 that was asked for"), ({"sourceDiskId": None}, "of the disk web-1"),
    ({"id": "9"}, "another now has its name"),
], ids=["ours", "of-another-disk", "not-said", "replaced"])
@pytest.mark.parametrize("receipt", [True, False])
def test_a_snapshot_made_here_is_opened_only_when_it_is_of_the_disk_asked_for(cloud, change, why, receipt):
    """Its number was asked for by its name, and everything after was compared with that."""
    snapshot = cloud.add("snapshots", "cdexp-1", sourceDiskId="5")
    gcpmade.asked("snapshots", "cdexp-1", PROJECT)
    if receipt:
        gcpmade.made("snapshots", "cdexp-1", PROJECT, None, snapshot["id"])
    snapshot.update(change)
    if not receipt:
        # with nothing that says which one was made here, neither it nor another of the same disk is read (Codex's review)
        with pytest.raises(gcp.GcpError, match="no record of which one was made.*not deleted.*cdexp gcp open cdexp-1 --project"):
            gcp.number_of_new_snapshot("cdexp-1", "web-1", "5", PROJECT)
        assert snapshot in cloud.things
    elif why is None:
        assert gcp.number_of_new_snapshot("cdexp-1", "web-1", "5", PROJECT) == snapshot["id"]
        with pytest.raises(gcp.GcpError, match="not shown to be the one made here"):
            gcp.number_of_new_snapshot("cdexp-1", "web-1", None, PROJECT)
    else:
        with pytest.raises(gcp.GcpError, match=why):
            gcp.number_of_new_snapshot("cdexp-1", "web-1", "5", PROJECT)
