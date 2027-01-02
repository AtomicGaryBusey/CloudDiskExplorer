"""private.write_text: a saved SAS address, the open case and the timestamp service, put in place in one step by each of
several cdexp processes (2026-12-22: they shared one temporary name). private.changing: the lists of disks, placements,
zones, keys and cloud disks, changed by one process at a time."""

import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from cdexp import azure, case, cli, nameencoding, placement, private, proclock, seal, zoneofrecord
from cdexp.winpath import io_path


def _savers(tmp_path, monkeypatch):
    config = tmp_path / "config"
    monkeypatch.setattr(cli, "CONFIG", config)
    return {
        "secret": (lambda v: azure.write_secret(config / "sas" / "d", v), lambda: (config / "sas" / "d").read_text(encoding="utf-8").strip()),
        "case": (lambda v: case._save(config, {"dir": v}), lambda: case.current(config)["dir"]),
        "seal": (lambda v: seal.set_timestamp_service(config, v),
                 lambda: json.loads((config / seal.SETTINGS).read_text(encoding="utf-8"))["timestamp_service"]),
    }


@pytest.mark.parametrize("what", ["secret", "case", "seal"])
def test_a_save_in_the_middle_of_another_fails_neither(what, tmp_path, monkeypatch):
    save, read = _savers(tmp_path, monkeypatch)[what]
    replace, inside = os.replace, []

    def another_first(src, dst):
        if not inside:
            inside.append(True)
            save("https://second.example")           # the other process, start to end, before this one's last step
            assert read() == "https://second.example"
        replace(src, dst)

    monkeypatch.setattr(os, "replace", another_first)
    save("https://first.example")
    assert read() == "https://first.example" and inside
    assert [p for p in (tmp_path / "config").rglob("*") if p.name.endswith((".tmp", ".new"))] == []


def test_many_saves_at_once_leave_one_whole_file(tmp_path):
    path = tmp_path / "f.json"
    texts = [json.dumps({"n": n, "fill": "x" * 20_000}) for n in range(40)]
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda text: private.write_text(path, text), texts))
    assert path.read_text(encoding="utf-8") in texts and [p.name for p in tmp_path.iterdir()] == ["f.json"]


def test_a_failed_save_keeps_the_old_file_and_leaves_no_temporary_one(tmp_path, monkeypatch):
    path = tmp_path / "f.json"
    private.write_text(path, "old")

    def full(src, dst):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "replace", full)
    with pytest.raises(OSError, match="No space"):
        private.write_text(path, "new, a secret")
    assert path.read_text(encoding="utf-8") == "old" and [p.name for p in tmp_path.iterdir()] == ["f.json"]


def test_a_name_as_long_as_a_file_name_can_be_is_saved(tmp_path):
    path = tmp_path / ("n" * 255)
    private.write_text(path, "x")
    with open(io_path(path), encoding="utf-8") as f:
        assert f.read() == "x"


WORK = """
import sys
from pathlib import Path
from cdexp import cli, nameencoding, placement, private, zoneofrecord
n = sys.argv[1]
sys.stdin.readline()
for k in range(12):
    cli.main(["add", f"d{n}-{k}", "https://example.test/d"])
    placement.record(f"d{n}-{k}", {"cloud": "azure"})
    zoneofrecord.set_examiner_zone(cli.CONFIG, f"d{n}-{k}", None, "UTC")
    nameencoding.choose(cli.CONFIG, f"d{n}-{k}", None, "cp866")
    cli.save_key("shared", f"{n}-{k}", {"recovery": "1"})
    with private.changing(cli._azure_state_file()) as state:
        state[f"d{n}-{k}"] = {"snapshot": "s"}
"""


def test_processes_that_change_the_settings_at_once_lose_no_change(tmp_path, monkeypatch):
    """The disk list, the placements, the examiner's zones, the unlock keys and the cloud's list: each process read a
    whole list, changed it and saved it, and the last to save dropped the others' changes (2026-12-22)."""
    config = tmp_path / "config"
    env = {**os.environ, "PYTHONPATH": str(Path(cli.__file__).parents[1]), "CDEXP_CONFIG": str(config),
           "CDEXP_CACHE": str(tmp_path / "cache")}
    runs = [subprocess.Popen([sys.executable, "-c", WORK, str(n)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, env=env) for n in range(4)]
    try:
        for run in runs:
            run.stdin.write("go\n")
            run.stdin.flush()
        failed = [err[-2000:] for run in runs for _, err in [run.communicate(timeout=120)] if run.returncode]
    finally:
        for run in runs:                # one failure is one: a worker left running failed the next test too
            if run.poll() is None:
                run.kill()
                run.communicate()
    assert not failed, "\n".join(failed)
    names = {f"d{n}-{k}" for n in range(4) for k in range(12)}
    monkeypatch.setattr(cli, "CONFIG", config)
    for file in ("sources.json", "placements.json", "zones.json", "encodings.json", "azure.json"):
        assert set(json.loads((config / file).read_text(encoding="utf-8"))) == names, file
    assert {f"d{label}" for label in cli.load_keys("shared")} == names


def test_a_settings_file_refused_while_another_process_replaces_it_is_read_again(tmp_path, monkeypatch):
    """The Windows x64 session's run of 33f115b2: `cdexp add` ended with an error where another process was saving
    azure.json, and the examiner's zones and the placements, whose readers take an error for none set, would have been
    passed over in silence."""
    from cdexp import case, hashset, placement, seal, zoneofrecord
    from cdexp.gui import settings

    monkeypatch.setattr(cli, "CONFIG", tmp_path)
    monkeypatch.setattr(settings, "path", lambda: tmp_path / "gui.json", raising=True)
    files = {"sources.json": {"d": "@" + str(tmp_path / "sas")}, "azure.json": {"d": {}}, "aws.json": {"d": {}},
             "gcp.json": {"d": {}},
             "placements.json": {"d": {"cloud": "azure"}}, "zones.json": {"d": {"*": "UTC"}}, nameencoding.FILE: {"d": {"*": "cp866"}},
             "case.json": {"dir": "x"}, hashset.REGISTRY: {"s": {"kind": sorted(hashset.KINDS)[0], "path": "p"}},
             seal.SETTINGS: {"timestamp_service": "https://t.test"}, "gui.json": {}}
    for name, data in files.items():
        (tmp_path / name).write_text(json.dumps(data), encoding="utf-8")
    (tmp_path / "sas").write_text("https://sas.test/d", encoding="utf-8")
    cli.save_key("d", "0", {"recovery": "1"})
    readers = {"sources": lambda: cli._load_sources(), "azure": lambda: cli._azure_state(),
               "aws": lambda: cli._aws_state(), "gcp": lambda: cli._gcp_state(), "opened": lambda: cli._cloud_opened("d"),
               "keys": lambda: cli.load_keys("d"), "placements": lambda: placement._load("placements.json"),
               "zones": lambda: zoneofrecord.examiner_zones(tmp_path), "case": lambda: case.current(tmp_path),
               "hash sets": lambda: hashset.registry(tmp_path), "seal": lambda: seal.timestamp_service(tmp_path)}
    real, refused = Path.read_text, []

    def busy(self, *args, **kwargs):
        if len(refused) < 3:
            refused.append(self)
            raise PermissionError(13, "Permission denied", str(self))
        return real(self, *args, **kwargs)
    monkeypatch.setattr(Path, "read_text", busy)
    monkeypatch.setattr(private, "BUSY", True)
    for name, reader in readers.items():
        refused.clear()
        assert reader() and len(refused) == 3, name
    refused.clear()
    assert settings.load() == settings.DEFAULTS and len(refused) == 3
    # a file that stays closed to this user is an error in the end, and at once where nothing refuses for a moment
    monkeypatch.setattr(private, "BUSY", False)
    refused.clear()
    with pytest.raises(PermissionError):
        cli._load_sources()
    assert len(refused) == 1


def test_no_reader_of_the_settings_goes_around_private_read_text():
    """A settings file read with Path.read_text has the fault back, unseen until a Windows run hits the moment."""
    import inspect

    from cdexp import case, hashset, placement, seal, zoneofrecord
    from cdexp.gui import settings

    for reader in (cli._load_sources, cli.load_keys, cli._cloud_opened, cli._azure_state, cli._aws_state, cli._gcp_state,
                   placement._load, zoneofrecord.examiner_zones, case.current, hashset.registry, seal._key_file,
                   seal.timestamp_service, settings.load, settings.recent_cases,
                   private.changing.__wrapped__):
        source = inspect.getsource(reader)
        assert "private." in source or "load(path)" in source, reader
        assert not re.search(r"(?<!private)\.read_text\(", source), reader


def test_a_change_waits_for_the_one_before_it_and_a_failed_one_saves_nothing(tmp_path, monkeypatch):
    path = tmp_path / "f.json"
    with ThreadPoolExecutor(1) as pool:
        def second():
            with private.changing(path) as data:
                data["second"] = data["first"] + 1

        with private.changing(path) as data:
            later = pool.submit(second)
            with pytest.raises(TimeoutError):
                later.result(0.3)               # it has not read the file yet
            data["first"] = 1
        later.result(30)
    with pytest.raises(KeyError), private.changing(path) as data:
        data["third"] = data["nothing"]
    assert json.loads(path.read_text(encoding="utf-8")) == {"first": 1, "second": 2}
    monkeypatch.setattr(private, "CHANGE_WAIT", 0.05)
    with private.changing(path), pytest.raises(OSError, match="does not finish: nothing was saved"):
        with private.changing(path):
            pass
    path.write_text('{"first": 1, "sec', encoding="utf-8")
    with pytest.raises(OSError, match="damaged .*nothing was saved"), private.changing(path):
        pass
    assert path.read_text(encoding="utf-8") == '{"first": 1, "sec'


def test_a_change_is_saved_where_the_file_system_has_no_locks(tmp_path, monkeypatch):
    def none(fh, wait):
        raise OSError(45, "Operation not supported")

    monkeypatch.setattr(proclock, "hold", none)
    with private.changing(tmp_path / "f.json") as data:
        data["a"] = 1
    assert json.loads((tmp_path / "f.json").read_text(encoding="utf-8")) == {"a": 1}


@pytest.mark.parametrize("what", ["add", "remove", "record", "forget", "zone", "encoding", "key", "gcp"])
def test_each_change_waits_for_another_processs_and_keeps_it(what, tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    reader = {"vm": "r1", "project": "p", "disk": "k"}
    file, change, before = {
        "add": (cli._sources_file(), lambda: cli.main(["add", "d", "https://example.test/d"]), {}),
        "remove": (cli._sources_file(), lambda: cli.main(["remove", "d"]), {"d": "/d.img"}),
        "record": (cli.CONFIG / "placements.json", lambda: placement.record("d", {"cloud": "aws"}), {}),
        "forget": (cli.CONFIG / "placements.json", lambda: placement.forget("d"), {"d": {}}),
        "zone": (cli.CONFIG / "zones.json", lambda: zoneofrecord.set_examiner_zone(cli.CONFIG, "d", None, "UTC"), {}),
        "encoding": (cli.CONFIG / "encodings.json", lambda: nameencoding.choose(cli.CONFIG, "d", None, "cp866"), {}),
        "key": (cli._keys_file("d"), lambda: cli.save_key("d", "1", {"recovery": "1"}), {}),
        "gcp": (cli._gcp_state_file(), lambda: cli._forget_gcp("d"), {"d": reader}),
    }[what]
    with private.changing(file) as data:
        data.update(before)
    with ThreadPoolExecutor(1) as pool:
        with private.changing(file) as data:
            running = pool.submit(change)
            with pytest.raises(TimeoutError):
                running.result(0.3)
            data["other"] = dict(reader)
        running.result(30)
    after = json.loads(file.read_text(encoding="utf-8"))
    assert after.pop("other") == reader
    assert bool(after) is (what not in ("remove", "forget", "gcp"))


def test_a_source_given_as_a_url_is_kept_by_its_hash(tmp_path):
    """A zone or a character set for a disk given as a URL put the URL in the settings file, its SAS with it (the security review of 40f4a9a7)."""
    url, renewed = ("https://user:pw@a.test/c/d.vhd?sv=1&sig=SECRET" + n for n in "12")
    both = f"chain:{url}+/local/e.vhd"
    for disk in (url, both):
        nameencoding.choose(tmp_path, disk, "1", "cp866")
        zoneofrecord.set_examiner_zone(tmp_path, disk, "1", "Asia/Tokyo")
    for name in (nameencoding.FILE, zoneofrecord.ZONES_FILE):
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert len(json.loads(text)) == 2 and not any(secret in text for secret in ("SECRET", "pw@", "a.test"))
    assert nameencoding.chosen(tmp_path, renewed) == {"1": "cp866"} and zoneofrecord.examiner_zone(tmp_path, renewed, "1").name == "Asia/Tokyo"
    assert nameencoding.chosen(tmp_path, url.replace("d.vhd", "e.vhd")) == {}
    nameencoding.choose(tmp_path, url, "1", None)
    zoneofrecord.set_examiner_zone(tmp_path, renewed, "1", None)
    assert nameencoding.chosen(tmp_path, url) == {} and zoneofrecord.examiner_zone(tmp_path, url, "1") is None
    assert len(json.loads((tmp_path / zoneofrecord.ZONES_FILE).read_text(encoding="utf-8"))) == 1
    assert private.setting_key("disk1") == "disk1" and private.setting_key("/a/b.img") == "/a/b.img"


def test_zones_kept_under_urls_are_still_read_and_moved_at_the_next_change(tmp_path):
    url, other = "https://a.test/d.vhd?sv=1&sig=SECRET", "https://b.test/e.vhd?sig=HIDDEN"
    renewed, file = url.replace("SECRET", "NEW"), tmp_path / zoneofrecord.ZONES_FILE
    file.write_text(json.dumps({url: {"1": "Asia/Tokyo", "3": "UTC"}, other: {"*": "Europe/Paris"}, "plain": {"*": "UTC"}}), encoding="utf-8")
    assert [zoneofrecord.examiner_zone(tmp_path, disk, "1").name for disk in (url, renewed, other, "plain")] == ["Asia/Tokyo", "Asia/Tokyo", "Europe/Paris", "UTC"]
    zoneofrecord.set_examiner_zone(tmp_path, renewed, "1", "UTC")               # every one is moved, not that disk's alone
    assert "://" not in file.read_text(encoding="utf-8") and "SECRET" not in file.read_text(encoding="utf-8")
    assert sorted(map(str, json.loads(file.read_text(encoding="utf-8")).values())) == sorted(map(str, ({"1": "UTC", "3": "UTC"}, {"*": "Europe/Paris"}, {"*": "UTC"})))
    old = private.without_urls({url: {"1": "old", "2": "kept"}, private.setting_key(url): {"1": "new"}, other: 5})
    assert old == {private.setting_key(url): {"1": "new", "2": "kept"}, private.setting_key(other): 5}


def test_other_evidence_never_shares_a_setting():
    """A snapshot or a version of a blob is named in the URL's query (the security review of the first form of this)."""
    key, url = private.setting_key, "https://a.test/c/d.vhd"
    sas = "sv=2024-11-04&st=x&se=y&sr=b&sp=r&spr=https&sip=1.1.1.1&skoid=a&sktid=b&skt=c&ske=d&sks=b&skv=e&sig=Zz%2B%3D"
    assert len({key(url), key(f"{url}?{sas}"), key(f"https://user:pw@a.test/c/d.vhd?{sas.upper()}"), key(f"{url}?X-Amz-Signature=1&X-Amz-Date=2&Expires=3")}) == 1
    first, second = (f"{url}?snapshot=2026-01-0{n}T00:00:00Z" for n in "12")
    assert len({key(url), key(first), key(second), key(f"{url}?versionid=1"), key(f"{url}?versionId=2")}) == 5
    assert key(first) == key(f"{first}&{sas}") == key(f"{url}?{sas}&snapshot=2026-01-01T00:00:00Z")
    chained = [key(f"chain:{url}?{sas}+/local/{name}#{part}") for name in "ab" for part in "12"]
    assert len(set(chained)) == 4
    assert key("chain:https://user:pw@a.test/d.vhd+/b") == key("chain:https://a.test/d.vhd+/b") != key("chain:https://a.test/d.vhd+/c")
    assert key(f"{url}?unknown=1") != key(url)                  # what is not known to be a credential stays in
