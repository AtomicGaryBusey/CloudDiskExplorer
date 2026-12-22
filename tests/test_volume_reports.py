"""`cdexp zfs-history` and `cdexp pageranges` whole: their rows, counts and notes. (The ZFS reader's own tests are in
tests/test_zfs.py; the GUI's page ranges in tests/test_gui_parity.py.)"""

import argparse
import csv
import json
import lzma
from pathlib import Path
from types import SimpleNamespace

import pytest

from cdexp import cli, ops

FIXTURES = Path(__file__).parent / "fixtures" / "zfs"


@pytest.fixture
def pool(tmp_path):
    path = tmp_path / "tank1.img"
    path.write_bytes(lzma.decompress((FIXTURES / "tank1.img.xz").read_bytes()))
    return str(path)


def test_zfs_history_gives_each_command_and_zfss_own_events(pool, tmp_path, capsys):
    """The commands make-pools.sh ran on 2026-12-06, in order, by root on cdexp-zfs; every other record ZFS's own."""
    out = tmp_path / "h.json"
    cli.main(["zfs-history", "-v", "0:zfs274", "--format", "json", "-o", str(out), pool])
    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 65 and all(list(r) == ops.ZFS_HISTORY_COLUMNS for r in rows)
    commands = [r for r in rows if r["kind"] == "command"]
    assert [r["command"] for r in commands] == [
        "zpool create -f -o ashift=12 -O compression=off -O atime=off tank1 /dev/sdb",
        "zfs create -o compression=off tank1/plain", "zfs create -o compression=lz4 tank1/lz4",
        "zfs create -o compression=zstd tank1/zstd", "zfs create -o compression=gzip-6 tank1/gzip",
        "zfs snapshot tank1/lz4@snap1", "zpool export tank1"]
    assert all(r["uid"] == 0 and r["hostname"] == "cdexp-zfs" and r["event"] is None for r in commands)
    internal = [r for r in rows if r["kind"] == "internal"]
    assert len(internal) == 58 and all(r["command"] is None and r["event"] for r in internal)
    assert (internal[0]["time"], internal[0]["txg"], internal[0]["event"]) == ("2026-12-06T11:49:28Z", 4, "create")
    assert internal[1]["detail"] == "ashift=12"
    assert all(r["time"].startswith("2026-12-06T11:49:") and r["hostname"] == "cdexp-zfs" for r in rows)
    calls = [r for r in internal if r["event"].startswith("ioctl ")]        # what the zfs command itself asked of ZFS
    assert [r["event"] for r in calls] == ["ioctl reopen"] + ["ioctl create"] * 4 + ["ioctl snapshot"]
    assert all(r["uid"] == 0 and r["zone"] == "linux" for r in calls)
    asked = json.loads(calls[-1]["detail"])
    assert asked["in_nvl"] == {"snaps": {"tank1/lz4@snap1": True}, "props": {}} and asked["elapsed_ns"] == 1871250
    assert all(r["detail"] is None for r in commands)
    snapshot = next(r for r in internal if r["event"] == "snapshot")
    assert snapshot["dataset_id"] and not snapshot["detail"].endswith("}")
    assert snapshot["dataset"] == "tank1/lz4@snap1"
    assert [r["time"] for r in rows] == sorted(r["time"] for r in rows)
    assert "65 record(s) of pool 'tank1': 7 command(s) as typed" in capsys.readouterr().err

    table = tmp_path / "h.csv"
    cli.main(["zfs-history", "-v", "0:zfs274", "--format", "csv", "-o", str(table), pool])
    with open(table, encoding="utf-8-sig", newline="") as fh:
        read = list(csv.reader(fh))
    assert read[0] == ops.ZFS_HISTORY_COLUMNS and len(read) == 66


def test_zfs_history_counts_by_kind_and_host_and_refuses_another_file_system(pool):
    session = SimpleNamespace(volume=SimpleNamespace(fs_type="ntfs", fs=None))
    with pytest.raises(SystemExit, match="zfs-history reads a ZFS dataset's volume"):
        ops.run_zfs_history(session, argparse.Namespace(), lambda message: None)
    opened = cli.Session(argparse.Namespace(disk=pool, volume="0:zfs274"))
    result = ops.run_zfs_history(opened, argparse.Namespace(), lambda message: None)
    assert {k: result.summary[k] for k in ("records", "commands", "internal", "hosts")} == \
        {"records": 65, "commands": 7, "internal": 58, "hosts": ["cdexp-zfs"]}


def _report(monkeypatch, records):
    from cdexp.zfs import history

    monkeypatch.setattr(history, "records", lambda mos, problems: records)
    pool = SimpleNamespace(mos=None, name="p", describe=lambda: "p")
    session = SimpleNamespace(volume=SimpleNamespace(fs_type="zfs", fs=SimpleNamespace(pool=pool)))
    result = ops.run_zfs_history(session, argparse.Namespace(), lambda message: None)
    return list(result.rows), result


def test_a_crafted_record_hides_nothing_and_stops_nothing(monkeypatch):
    """Values of another kind than their name says, a time past the year 9999, and pairs a record of its kind does
    not have: each row is still given, with them in its detail, and the notes count them."""
    rows, result = _report(monkeypatch, [
        {"history command": "zfs destroy p/x", "history hostname": ["a"], "history time": 1 << 39, "history who": True},
        {"internal_name": "destroy", "history internal str": "gone", "ioctl": "create", "dsname": {"a": 1}},
        {"ioctl": "create", "history internal str": "said too", "history command": 5},
        {"internal_name": 7, "history time": -1}])
    assert [(r["kind"], r["event"], r["time"], r["hostname"], r["uid"]) for r in rows] == [
        ("command", None, None, None, None), ("internal", "destroy", None, None, None),
        ("internal", "ioctl create", None, None, None), ("internal", "unrecognized record", None, None, None)]
    assert rows[0]["command"] == "zfs destroy p/x"
    assert json.loads(rows[0]["detail"]) == {"history hostname": ["a"], "history time": 1 << 39, "history who": True}
    assert rows[1]["detail"] == 'gone {"ioctl": "create", "dsname": {"a": 1}}'
    assert json.loads(rows[2]["detail"]) == {"history internal str": "said too", "history command": 5}
    assert json.loads(rows[3]["detail"]) == {"internal_name": 7, "history time": -1}
    assert result.summary["hosts"] == [] and any(n.startswith("7 value(s) are not of the kind") for n in result.notes)
    last, _ = _report(monkeypatch, [{"history time": 253402300799}])
    assert last[0]["time"] == "9999-12-31T23:59:59Z"


def test_an_old_pools_numbered_event_and_an_unknown_record_are_said(monkeypatch):
    records = [{"history time": 1, "history internal event": 14, "history internal str": "pool create"},
               {"history time": 2, "something new": 5}]
    rows, _ = _report(monkeypatch, records)
    assert [(r["event"], r["detail"]) for r in rows] == [("event 14", "pool create"),
                                                        ("unrecognized record", '{"something new": 5}')]


def test_page_ranges_are_given_with_their_sum():
    disk = SimpleNamespace(allocated=[(0, 4096), (1 << 30, 3 << 29)], size=4 << 30)
    result = ops.run_pageranges(disk)
    assert list(result.rows) == [{"start": 0, "end": 4096, "length": 4096},
                                 {"start": 1 << 30, "end": 3 << 29, "length": 1 << 29}]
    assert result.summary == {"written": (1 << 29) + 4096, "size": 4 << 30}
    assert result.notes == ["2 ranges, 0.50 GiB written of 4.00 GiB"]
    with pytest.raises(SystemExit, match="does not support Get Page Ranges"):
        ops.run_pageranges(SimpleNamespace(allocated=None, size=1))
    assert ops.run_pageranges(SimpleNamespace(allocated=[], size=1 << 30)).notes == ["0 ranges, 0.00 GiB written of 1.00 GiB"]
