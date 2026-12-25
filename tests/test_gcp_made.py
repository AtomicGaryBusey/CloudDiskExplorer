"""What `gcp close` and `gcp cleanup` may delete (cdexp/gcpmade.py; the Daybreak review, 2026-12-25): only a resource
whose number, given by Google, is the one kept when this computer made it. gcloud is replaced by a made-up project; no
Google Cloud account is used."""

import json

import pytest

from cdexp import cli, gcp, gcpmade

PROJECT, ZONE, OTHER_ZONE = "case-42", "europe-west1-b", "us-central1-a"
READER = {"created-by": "clouddiskexplorer", "cdexp-role": "reader"}


class Cloud:
    """A project: what is in it, by kind; and what was asked to be deleted."""

    def __init__(self):
        self.things, self.deleted, self.fail = [], [], None
        self.numbers = iter(range(1000, 9999))

    def add(self, kind, name, zone=None, project=PROJECT, **more) -> dict:
        thing = {"kind": kind, "project": project, "name": name, "id": str(next(self.numbers)), "labels": dict(READER),
                 "status": "RUNNING", **({"zone": f"https://compute.example/zones/{zone}"} if zone else {}), **more}
        self.things.append(thing)
        return thing

    def __call__(self, *args, project=None, json_out=True):
        kind, verb, rest = args[1], args[2], list(args[3:])

        def option(name):
            return rest[rest.index(name) + 1] if name in rest else None

        def those(name=None):
            return [t for t in self.things if t["kind"] == kind and t["project"] == project
                    and name in (None, t["name"]) and (option("--zone") is None or t["zone"].endswith(option("--zone")))]
        if verb == "list":
            wanted = option("--filter") or ""
            if wanted.startswith("name="):
                return those(wanted[5:].split(" ")[0])
            return [t for t in those() if not wanted or t["labels"].get("cdexp-role") == "reader"]
        if verb == "describe":
            return those(rest[0])[0]
        if verb == "snapshot":
            kind = "snapshots"
            self.add(kind, option("--snapshot-names"), project=project)
            return None
        if verb == "create":
            new = self.add(kind, rest[0], option("--zone"), project)
            if option("--create-disk"):
                disk = option("--create-disk").split(",")[0].split("=")[1]
                self.add("disks", disk, option("--zone"), project, users=[rest[0]])
            if self.fail == verb:
                raise gcp.GcpError("no answer")
            return [new]
        if verb == "delete":
            gone, = those(rest[0])
            self.things.remove(gone)
            self.deleted.append(gone["id"])
            for t in self.things:
                t["users"] = [u for u in t.get("users") or [] if u != gone["name"]]
        elif verb not in ("add-labels", "attach-disk", "detach-disk"):
            raise AssertionError(args)
        return None


@pytest.fixture
def cloud(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    found = Cloud()
    monkeypatch.setattr(gcp, "gcloud", found)
    return found


def _reader(cloud) -> tuple[dict, dict]:
    """A reader made here, and its disk."""
    made = gcp.start_reader("snap", ZONE, PROJECT, "token")
    vm = next(t for t in cloud.things if t["name"] == made["vm"])
    return vm, next(t for t in cloud.things if t["name"] == made["disk"])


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
    assert cloud.things == [] and json.loads(gcpmade.path().read_text()).keys() == {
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
