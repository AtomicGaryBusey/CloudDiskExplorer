"""Google Cloud readers and two cdexp processes at once (gcp.readers_held). gcloud is replaced by one that keeps a
made-up project in a folder, shared by real cdexp processes, and can stop at a given call: no Google Cloud account or
network is used, and what Google itself does with calls that overlap is not shown here."""

import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from cdexp import cli, gcp, proclock

PROJECT, ZONE, OTHER_ZONE = "case-42", "europe-west1-b", "us-central1-a"

# Run as `python -c CLOUD FOLDER STOP_AT cdexp-arguments...`: at the first gcloud call that starts with STOP_AT, the
# process makes FOLDER/stopped and goes on when FOLDER/go is there.
CLOUD = f"import sys; sys.path.append({str(Path(__file__).parent)!r})" + r'''
import json, sys, time
from pathlib import Path

root, stop_at, argv = Path(sys.argv[1]), sys.argv[2], sys.argv[3:]

import gcpserver
from cdexp import cli, gcp

def listed(kind):
    return [json.loads(p.read_text()) for p in sorted((root / kind).glob("*.json"))]

def save(kind, item):
    (root / kind / (item["name"] + ".json")).write_text(json.dumps(item))

def attached(vm, disk, device):
    return {"deviceName": device, "mode": "READ_ONLY", "source": f"https://x/zones/{vm['zone']}/disks/{disk}"}

def option(args, name, default=""):
    return args[args.index(name) + 1] if name in args else default

def labels(args):
    return dict(pair.split("=") for pair in option(args, "--labels").split(",") if pair)

def gcloud(*args, project=None, json_out=True, timeout=None):
    global stop_at
    assert args[0] == "compute", args
    kind, verb, rest = args[1], args[2], args[3:]
    if stop_at and f"{kind} {verb}".startswith(stop_at):
        stop_at = ""
        (root / "stopped").touch()
        while not (root / "go").exists():
            time.sleep(0.01)
    if kind == "operations":
        name = option(args, "--filter").rsplit("/", 1)[1].rstrip("$")
        return [o for o in listed("operations") if o["targetLink"].endswith("/" + name)]
    if verb == "describe":
        return next(i for i in listed(kind) if i["name"] == rest[0])
    if verb == "list":
        found, wanted = listed(kind), option(args, "--filter")
        if wanted.startswith("name="):
            found = [i for i in found if i["name"] == wanted[5:].split(" ")[0]]
        elif wanted.startswith("labels.cdexp-role=reader"):
            found = [i for i in found if i["labels"].get("cdexp-role") == "reader"
                     and not ("-users" in wanted and i.get("users"))]
        return found
    name = rest[0]
    path = root / kind / (name + ".json")
    if verb == "create":
        item = {"name": name, "id": str(time.time_ns()), "labels": labels(args), "zone": option(args, "--zone"), "status": "RUNNING",
                "description": option(args, "--description"), "sourceRanges": [option(args, "--source-ranges")],
                "targetTags": [option(args, "--target-tags")],
                "allowed": [{"IPProtocol": "tcp", "ports": [str(gcp.PORT)]}]}
        save(kind, {**item, "sizeGb": 1, "sourceSnapshotId": next((s["id"] for s in listed("snapshots") if s["name"] == option(args, "--source-snapshot")), None)})
        place = f"zones/{item['zone']}" if item["zone"] else "global"
        (root / "operations").mkdir(exist_ok=True)
        save("operations", {"name": "operation-" + item["id"], "operationType": "insert", "status": "DONE", "targetId": item["id"],
             "targetLink": f"https://x/projects/{project}/{place}/{'firewalls' if kind == 'firewall-rules' else kind}/{name}"})
        if kind == "instances":
            disk = json.loads((root / "disks" / (option(args, "--disk").split(",")[0].split("=")[1] + ".json")).read_text())
            save("disks", {**disk, "users": [f"https://x/zones/{item['zone']}/instances/{name}"]})
            save("instances", {**item, "disks": [attached(item, disk["name"], "evidence")]})
        return [item]
    if not path.exists():
        raise gcp.GcpError(f"{name} was not found")
    item = json.loads(path.read_text())
    if verb == "get-guest-attributes":
        return [{"namespace": "cdexp", "key": "certificate", "value": gcpserver.as_published(gcpserver.make_certificate(name, 8)[0])}]
    if verb == "delete":
        path.unlink()
        for disk in listed("disks") if kind == "instances" else []:
            save("disks", {**disk, "users": [u for u in disk.get("users", []) if not u.endswith("/" + name)]})
    elif verb == "add-labels":
        save(kind, {**item, "labels": {**item["labels"], **labels(args)}})
    elif verb in ("attach-disk", "detach-disk"):
        disk = json.loads((root / "disks" / (option(args, "--disk") + ".json")).read_text())
        save("disks", {**disk, "users": [f"https://x/zones/{item['zone']}/instances/{name}"] if verb == "attach-disk" else []})
        disks = [d for d in item["disks"] if not d["source"].endswith("/" + disk["name"])]
        save("instances", {**item, "disks": disks + ([attached(item, disk["name"], option(args, "--device-name"))]
                                                     if verb == "attach-disk" else [])})
    else:
        raise AssertionError(args)

class Tunnel:
    def __init__(self, *args, **kwargs):
        pass

    def close(self):
        pass

gcp.gcloud = gcloud
gcp.Tunnel = Tunnel
gcp.wait_until_serving = lambda *args, **kwargs: 1
cli.main(argv)
'''


class World:
    """The made-up project, and the cdexp processes that work on it."""

    def __init__(self, root: Path):
        self.root, self.running = root, []
        for kind in ("instances", "disks", "snapshots", "firewall-rules"):
            (root / kind).mkdir(parents=True)
        for name, zone in (("snap-a", ZONE), ("snap-b", ZONE), ("snap-c", OTHER_ZONE)):
            (root / "snapshots" / f"{name}.json").write_text(json.dumps(
                {"name": name, "id": "1", "status": "READY", "labels": {}, "diskSizeGb": 1,
                 "sourceDisk": f"https://compute.example/zones/{zone}/disks/d"}))

    def start(self, *argv, stop_at="") -> subprocess.Popen:
        process = subprocess.Popen([sys.executable, "-c", CLOUD, str(self.root), stop_at, "gcp", *argv],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, encoding="utf-8")
        self.running.append(process)
        return process

    def run(self, *argv) -> str:
        process = self.start(*argv)
        said = process.communicate()[1]
        assert process.returncode == 0, said
        return said

    def stopped(self, process) -> None:
        while not (self.root / "stopped").exists():
            assert process.poll() is None, process.stderr.read()
            time.sleep(0.01)

    def go(self) -> None:
        (self.root / "go").touch()

    def names(self, kind) -> set:
        return {path.stem for path in (self.root / kind).glob("*.json")}

    def lost(self) -> list:
        """What a disk in the list of opened ones reads through that is not there any more."""
        lost = []
        for name, entry in cli._gcp_state().items():
            disk = self.root / "disks" / f"{entry['disk']}.json"
            if entry["vm"] not in self.names("instances"):
                lost.append((name, "reader"))
            elif not disk.exists() or [u.rsplit("/", 1)[1] for u in json.loads(disk.read_text())["users"]] != [entry["vm"]]:
                lost.append((name, "disk"))
            if not self.names("firewall-rules"):
                lost.append((name, "firewall rule"))
        return lost


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    found = World(tmp_path / "cloud")
    yield found
    for process in found.running:
        if process.poll() is None:
            process.kill()
        process.wait()
        process.stderr.close()


def opening(snapshot, name) -> tuple:
    return "open", snapshot, "--name", name, "--project", PROJECT


def until_waiting_or_ended(process) -> str:
    said = ""
    for line in process.stderr:
        said += line
        if line.startswith("waiting for another cdexp command"):
            break
    return said


@pytest.mark.parametrize("before, first, stop_at, second", [
    # the close has found nobody else on the reader and is deleting it: an open must not share it
    pytest.param([("snap-a", "one")], ("close", "one"), "instances delete", opening("snap-b", "two"),
                 id="open-during-close"),
    # the open has chosen the reader and its disk is on the way: a close must not find the reader unshared
    pytest.param([("snap-a", "one")], opening("snap-b", "two"), "disks create", ("close", "one"),
                 id="close-during-open"),
    # the open's disk is made and not attached yet: a cleanup must not take it for a leftover
    pytest.param([("snap-a", "one")], opening("snap-b", "two"), "instances attach-disk",
                 ("cleanup", "--yes", "--project", PROJECT), id="cleanup-during-open"),
    # the close found no reader left and is deleting the rule: a reader opened in another zone needs it
    pytest.param([("snap-a", "one")], ("close", "one"), "firewall-rules delete", opening("snap-c", "three"),
                 id="firewall-rule"),
])
def test_two_processes_never_lose_a_reader(world, before, first, stop_at, second):
    for snapshot, name in before:
        world.run(*opening(snapshot, name))
    one = world.start(*first, stop_at=stop_at)
    world.stopped(one)
    two = world.start(*second)
    said = until_waiting_or_ended(two)      # without the lock it ran to its end here
    world.go()
    assert one.wait() == 0, one.stderr.read()
    said += two.stderr.read()
    assert two.wait() == 0, said
    assert world.lost() == []
    assert "in project case-42" in said


def test_a_cleanup_with_no_leftovers_leaves_an_opening_reader_its_rule(world):
    world.run(*opening("snap-a", "one"))
    for kind in ("instances", "disks"):         # gone at Google, and forgotten here: only the rule is left
        for path in (world.root / kind).iterdir():
            path.unlink()
    cli._gcp_state_file().unlink()              # and not the receipts (gcp-made.json): they prove the rule is ours
    cleanup = world.start("cleanup", "--yes", "--project", PROJECT, stop_at="firewall-rules delete")
    world.stopped(cleanup)
    second = world.start(*opening("snap-b", "two"))
    until_waiting_or_ended(second)
    world.go()
    assert cleanup.wait() == 0 and second.wait() == 0
    assert set(cli._gcp_state()) == {"two"} and world.lost() == []


def test_a_killed_holder_holds_nothing(world):
    world.run(*opening("snap-a", "one"))
    holder = world.start(*opening("snap-b", "two"), stop_at="disks create")
    world.stopped(holder)
    waiting = world.start("close", "one")
    assert "waiting for another" in until_waiting_or_ended(waiting)
    holder.kill()
    holder.wait()
    assert waiting.wait() == 0
    assert cli._gcp_state() == {} and world.names("instances") == set()


def test_a_reader_whose_close_was_cut_short_is_not_shared(world):
    """The close was killed as it asked Google to delete the reader, which can still happen after an open saw the
    reader running."""
    world.run(*opening("snap-a", "one"))
    close = world.start("close", "one", stop_at="instances delete")
    world.stopped(close)
    close.kill()
    close.wait()
    world.run(*opening("snap-b", "two"))
    state = cli._gcp_state()
    assert state["one"]["vm"] in world.names("instances")       # still there: only the mark tells
    assert state["two"]["vm"] != state["one"]["vm"]
    world.run("close", "one")
    assert set(cli._gcp_state()) == {"two"} and world.lost() == []


# -- within one process: the GUI's jobs are threads ---------------------------------------------------------------

@pytest.fixture
def config(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path / "config"


def held_by_another_thread(project):
    """A thread that holds the project's readers until the event returned is set."""
    taken, end = threading.Event(), threading.Event()

    def hold():
        try:
            with gcp.readers_held(project):
                taken.set()
                end.wait()
        finally:
            taken.set()         # an error in it must not leave the test waiting

    thread = threading.Thread(target=hold, daemon=True)
    thread.start()
    taken.wait()
    return thread, end


def test_a_wait_ends_with_a_message_and_another_project_does_not_wait(config):
    thread, end = held_by_another_thread(PROJECT)
    said = []
    with pytest.raises(gcp.ReadersBusy, match="no reader was changed"), gcp.readers_held(PROJECT, wait=0):
        pass
    with gcp.readers_held("case-43", said.append, wait=0):
        pass
    assert said == []
    end.set()
    thread.join()
    with open(gcp.readers_lock_file(PROJECT), "r+b") as other:      # as another process holds it
        assert proclock.try_hold(other)
        with pytest.raises(gcp.ReadersBusy), gcp.readers_held(PROJECT, wait=0):
            pass
        proclock.release(other)
    with gcp.readers_held(PROJECT, said.append, wait=0):
        pass
    assert said == []


@pytest.mark.parametrize("where", ["waiting", "holding"])
def test_ctrl_c_leaves_the_readers_free(config, where):
    def stop(message):          # Ctrl-C arrives while it waits
        raise KeyboardInterrupt

    if where == "waiting":
        thread, end = held_by_another_thread(PROJECT)
        with pytest.raises(KeyboardInterrupt), gcp.readers_held(PROJECT, stop):
            pass
        end.set()
        thread.join()
    else:
        with pytest.raises(KeyboardInterrupt), gcp.readers_held(PROJECT):
            raise KeyboardInterrupt
    with gcp.readers_held(PROJECT, wait=0):
        pass


def test_without_file_locks_threads_still_take_turns(config, monkeypatch):
    def none(fh):
        raise OSError(45, "Operation not supported")

    monkeypatch.setattr(proclock, "try_hold", none)
    said = []
    with gcp.readers_held(PROJECT, said.append):
        with pytest.raises(gcp.ReadersBusy), gcp.readers_held(PROJECT, wait=0):
            pass
    assert len(said) == 1 and "file system without locks" in said[0]


def test_a_name_saved_or_closed_while_waiting(config, monkeypatch):
    """What was true before the wait is looked at again after it."""
    from contextlib import contextmanager

    from cdexp import private

    entry = {"project": PROJECT, "zone": ZONE, "vm": "vm-1", "disk": "disk-1", "snapshot": "s", "created_by_cdexp": False}
    after = {}

    @contextmanager
    def waited(project, log=None, wait=None):       # another command's work, done while this one waited
        with private.changing(cli._gcp_state_file()) as state:
            state.clear()
            state.update(after)
        with private.changing(cli._sources_file()) as sources:
            sources.update({name: "gcp://" for name in after})
        yield

    def never(*args, **kwargs):
        raise AssertionError("no reader may be touched")

    monkeypatch.setattr(gcp, "readers_held", waited)
    monkeypatch.setattr(gcp, "gcloud", never)
    for after, message in (({}, "closed by another"), ({"one": {**entry, "vm": "vm-2"}}, "opened again")):
        with private.changing(cli._gcp_state_file()) as state:
            state["one"] = entry
        with pytest.raises(SystemExit, match=message):
            cli.gcp_close("one", False, lambda *_: None)
    monkeypatch.setattr(gcp, "find", lambda target, project: {"kind": "snapshot", "name": "s", "state": "READY", "id": "1",
                                                              "zone": ZONE, "source": "d", "instance": None})
    after = {"two": entry}
    with pytest.raises(SystemExit, match="saved by another cdexp command meanwhile"):
        cli.gcp_open("s", "two", False, PROJECT, None, lambda *_: None)


def test_the_gui_says_the_readers_are_busy(config):
    from cdexp.gui.server import _gcp_call
    from cdexp.gui.state import ApiError

    thread, end = held_by_another_thread(PROJECT)
    with pytest.raises(ApiError) as caught:
        _gcp_call(lambda: cli.gcp_cleanup(PROJECT, lambda *_: None, wait=0))
    assert (caught.value.status, caught.value.code) == (409, "gcp_busy")
    end.set()
    thread.join()
