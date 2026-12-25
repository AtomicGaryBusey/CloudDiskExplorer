"""Two builds of one volume at the same time, in processes of their own: one builds, the other waits and takes what it
made. They shared one unfinished file before, and the second emptied it under the first."""

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from cdexp import index
from test_gui import env, server, vol_url  # noqa: F401  (fixtures)
from test_source_gone import _build, _entries, _kept, _open, _reads

IMAGE = "ufs1.img.gz"
ROOT = str(Path(index.__file__).parents[1])
# builds the index, and stops at its first message, with the lock held, until `go` is there
HELD = """import sys, time
from pathlib import Path
from cdexp import blob, cli, disk, index
folder = Path(sys.argv[1])
real = index._build
def held(*args):
    (folder / "building").touch()
    while not (folder / "go").exists():
        time.sleep(0.02)
    return real(*args)
index._build = held
if len(sys.argv) > 3:
    cli.main(["index", sys.argv[2]])
else:
    source = blob.LocalDisk(sys.argv[2])
    index.build_index(disk.volumes(source)[0], source, folder / "ix", log=lambda m: None).db.close()
"""


def _start(folder, *args, **env):
    child = subprocess.Popen([sys.executable, "-c", HELD, str(folder), *map(str, args)], stdout=subprocess.DEVNULL,
                             env={**os.environ, "PYTHONPATH": ROOT, **env})
    try:
        for _ in range(6000):
            if (folder / "building").exists():
                return child
            assert child.poll() is None, "it ended before it built"
            time.sleep(0.02)
        raise AssertionError("it did not begin to build")
    except BaseException:
        _end(child)
        raise


def _end(child):
    child.kill()
    child.wait()


def _told(on):
    """A log that calls `on` at the first word of the wait, and keeps what it was told."""
    said = []

    def log(message):
        said.append(message)
        if sum("another cdexp is building" in m for m in said) == 1 and "another cdexp is building" in message:
            on()
    return said, log


def test_the_second_build_waits_and_takes_the_first_ones_index(tmp_path):
    whole = _reads(tmp_path, IMAGE)[0]
    child = _start(tmp_path, tmp_path / "disk.img")
    try:
        source, volume = _open(tmp_path, IMAGE)
        source.asked = 0
        said, log = _told((tmp_path / "go").touch)
        ix = index.build_index(volume, source, tmp_path / "ix", log=log)
        assert _entries(ix) == whole and source.asked == 0 and said[-1] == "the index the other one made is used"
        ix.db.close()
        assert child.wait() == 0
    finally:
        _end(child)
    assert not (tmp_path / "ix.new").exists() and (tmp_path / "ix.lock").exists()


def test_the_second_build_goes_on_when_the_first_is_killed(tmp_path):
    whole = _reads(tmp_path, IMAGE)[0]
    (tmp_path / "ix").unlink()
    (tmp_path / "ix.new").touch()
    child = _start(tmp_path, tmp_path / "disk.img")
    try:
        source, volume = _open(tmp_path, IMAGE)
        said, log = _told(lambda: child.send_signal(getattr(signal, "SIGKILL", signal.SIGTERM)))
        assert _build(volume, source, tmp_path / "ix", log=log)[0] == whole
        assert "the index the other one made is used" not in said
    finally:
        _end(child)
    assert not (tmp_path / "ix.new").exists()


@pytest.mark.parametrize("change", [{"source_version": "another"}, {"source_version": index.NOT_KNOWN}, {"volume": "9"},
                                    {"unanswered_dirs": "1"}, {"complete": "0"}, {"fs_type": "ext"}, {"volume_offset": "7"}])
def test_an_index_that_is_not_as_good_as_a_new_one_is_not_taken(tmp_path, change):
    whole = _reads(tmp_path, IMAGE)[0]
    source, volume = _open(tmp_path, IMAGE)
    taken = index._made_meanwhile(volume, source, tmp_path / "ix")
    assert _entries(taken) == whole
    for key, value in change.items():
        taken.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))
    taken.db.commit()
    taken.db.close()
    assert index._made_meanwhile(volume, source, tmp_path / "ix") is None


def test_builds_started_together_each_end_with_a_whole_index(tmp_path):
    whole = _reads(tmp_path, IMAGE)[0]
    (tmp_path / "ix").unlink()
    (tmp_path / "go").touch()
    children = [subprocess.Popen([sys.executable, "-c", HELD, str(tmp_path), str(tmp_path / "disk.img")],
                                 env={**os.environ, "PYTHONPATH": ROOT}) for _ in range(3)]
    try:
        assert [child.wait() for child in children] == [0, 0, 0]
    finally:
        for child in children:
            _end(child)
    assert _kept(tmp_path / "ix") == whole and not (tmp_path / "ix.new").exists()


def test_without_locks_each_build_has_a_file_of_its_own(tmp_path, monkeypatch):
    whole = _reads(tmp_path, IMAGE)[0]
    names, real = [], index._build

    def none(fh):
        raise OSError(95, "no locks here")

    def build(volume, disk, path, made, log):
        names.append(made.name)
        return real(volume, disk, path, made, log)
    monkeypatch.setattr(index.proclock, "try_hold", none)
    monkeypatch.setattr(index, "_build", build)
    for _ in range(2):
        source, volume = _open(tmp_path, IMAGE)
        assert _build(volume, source, tmp_path / "ix")[0] == whole
    assert len(set(names)) == 2 and all(n.startswith("ix.") and n.endswith(".new") and n != "ix.new" for n in names)
    assert not list(tmp_path.glob("*.new"))


@pytest.mark.parametrize("cancel", [False, True])
def test_the_gui_waits_for_the_command_line(server, env, fat_image, cancel):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = next(v for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "fat")["label"]
    folders = {"CDEXP_CACHE": str(env / "cache"), "CDEXP_CONFIG": str(env / "config")}
    child = _start(env, "t", "cli", **folders)
    try:
        started = server.json("POST", vol_url("t", label, "index"), {}, expect=202)["job"]["id"]
        for _ in range(6000):
            job = next(j for j in server.json("GET", "/api/jobs") if j["id"] == started)
            if "another cdexp is building" in job["message"]:
                break
            assert job["status"] == "running", job
            time.sleep(0.02)
        if cancel:
            server.json("POST", f"/api/jobs/{started}/cancel", {}, expect=200)
            assert server.wait_job(started)["status"] == "cancelled"
        (env / "go").touch()
        job = server.wait_job(started)
        assert job["status"] == ("cancelled" if cancel else "done"), job
        assert child.wait() == 0
        assert server.json("GET", vol_url("t", label, "find", pattern="*"))
    finally:
        _end(child)
    assert not list((env / "cache").rglob("*.new"))
