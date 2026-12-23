"""private.write_text: the disk list, a saved SAS address, the open case and the timestamp service, put in place in one
step by each of several cdexp processes (2026-12-22: they shared one temporary name)."""

import json
import os
from concurrent.futures import ThreadPoolExecutor

import pytest

from cdexp import azure, case, cli, private, seal
from cdexp.winpath import io_path


def _savers(tmp_path, monkeypatch):
    config = tmp_path / "config"
    monkeypatch.setattr(cli, "CONFIG", config)
    return {
        "disks": (lambda v: cli._save_sources({"d": v}), lambda: json.loads(cli._sources_file().read_text())["d"]),
        "secret": (lambda v: azure.write_secret(config / "sas" / "d", v), lambda: (config / "sas" / "d").read_text().strip()),
        "case": (lambda v: case._save(config, {"dir": v}), lambda: case.current(config)["dir"]),
        "seal": (lambda v: seal.set_timestamp_service(config, v),
                 lambda: json.loads((config / seal.SETTINGS).read_text())["timestamp_service"]),
    }


@pytest.mark.parametrize("what", ["disks", "secret", "case", "seal"])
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
    assert path.read_text() in texts and [p.name for p in tmp_path.iterdir()] == ["f.json"]


def test_a_failed_save_keeps_the_old_file_and_leaves_no_temporary_one(tmp_path, monkeypatch):
    path = tmp_path / "f.json"
    private.write_text(path, "old")

    def full(src, dst):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "replace", full)
    with pytest.raises(OSError, match="No space"):
        private.write_text(path, "new, a secret")
    assert path.read_text() == "old" and [p.name for p in tmp_path.iterdir()] == ["f.json"]


def test_a_name_as_long_as_a_file_name_can_be_is_saved(tmp_path):
    path = tmp_path / ("n" * 255)
    private.write_text(path, "x")
    with open(io_path(path), encoding="utf-8") as f:
        assert f.read() == "x"
