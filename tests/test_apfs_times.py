"""APFS times to the nanosecond, date_added, and check-times on APFS (apfs-times.tar.xz, made by macOS).

make-apfs-times.sh gave files each common treatment and forged three: mtime set back with touch -t, the creation
date set through Foundation, and both. apfs-times.json has what macOS reported for each.
"""

import json
import lzma
import re
import tarfile
import types
from pathlib import Path

import pytest

pytest.importorskip("dissect.apfs")

from cdexp import cli, files, index, ops  # noqa: E402
from cdexp.disk import volumes  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
TIMES = json.loads((FIXTURES / "apfs-times.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def indexed(tmp_path_factory):
    out = tmp_path_factory.mktemp("apfs-times")
    with lzma.open(FIXTURES / "apfs-times.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(out, filter="data")
    disk = cli.open_any(str(out / "apfs-times.dmg"))
    volume = next(v for v in volumes(disk) if f"'{TIMES['volume']}'" in v.description)
    db = out / "index.db"
    built = index.build_index(volume, disk, db, log=lambda *_: None)
    opened = index.open_index(db)
    yield out / "apfs-times.dmg", volume, opened
    for made in (opened, built):    # a module's fixture is outside close_opened: it closes what it opened itself
        made.db.close()
    disk.close()


def test_times_are_macos_times_to_the_nanosecond(indexed):
    _, _, idx = indexed
    for path, mac in TIMES["files"].items():
        row = idx.lookup(path)
        assert {k: int(row[k]) for k in ("atime", "mtime", "ctime", "btime")} == \
            {k: mac[k] for k in ("atime", "mtime", "ctime", "btime")}, path
        # Foundation gives the date added as a double: equal to the microsecond
        assert abs(int(row["added"]) / 1e9 - mac["added"]) < 1e-5, path


def test_times_before_1970(indexed, tmp_path):
    """macOS writes a time before 1970 as a negative number (os.utime to 1969 on macOS 27 gave these bytes)."""
    image, _, idx = indexed
    was = int(idx.lookup("/t-touch")["mtime"]).to_bytes(8, "little")
    early = -1_500_000_001
    data = image.read_bytes()
    assert was in data
    edited = tmp_path / "early.dmg"
    edited.write_bytes(data.replace(was, early.to_bytes(8, "little", signed=True)))
    disk = cli.open_any(str(edited))
    try:
        volume = next(v for v in volumes(disk) if f"'{TIMES['volume']}'" in v.description)
        built = index.build_index(volume, disk, tmp_path / "i.db", log=lambda *_: None)
        built.db.row_factory = None
        found = built.db.execute("SELECT mtime, typeof(mtime) FROM entries WHERE path = '/t-touch'").fetchone()
        built.db.close()
        assert found == (early, "integer")
    finally:
        disk.close()


def test_date_added_keeps_the_real_time_when_times_are_forged(indexed):
    _, _, idx = indexed
    for path in TIMES["forged"]:
        row = idx.lookup(path)
        assert int(row["btime"]) % 10**9 == 0 and int(row["btime"]) < int(row["added"]) - 60 * 10**9, path
    # a copy keeps its source's birth and gets a new date added; a move gets one too, a rename does not
    source, moved = idx.lookup("/t-source"), idx.lookup("/sub2/t-move")
    assert idx.lookup("/t-cpc")["btime"] == source["btime"] and idx.lookup("/t-cpc")["added"] > source["added"]
    assert moved["added"] > idx.lookup("/t-renamed")["added"]


def test_check_times_on_apfs_finds_the_forged_files(indexed):
    _, volume, idx = indexed
    session = types.SimpleNamespace(index=idx, volume=volume, entry=lambda p: idx.lookup(p))
    result = ops.run_check_times(session, types.SimpleNamespace(path="/", only=None, history=False, also=[]), None)
    rows = list(result.rows)
    assert sorted(r["path"] for r in rows) == sorted(TIMES["forged"]), rows
    assert all(r["check"] == "apfs-added" and r["severity"] == "note" for r in rows)
    assert result.summary["coverage"]["apfs"]["without date_added"] == 0
    with pytest.raises(SystemExit, match="NTFS checks"):
        ops.run_check_times(session, types.SimpleNamespace(path="/", only=["usn"], history=False, also=[]), None)


def test_check_times_apfs_order_rules(tmp_path):
    """Modified or changed before birth: never seen on a clean Mac, so inconsistent; changed before it was added:
    seen once (a system cleanup file), so a note."""
    ix = index.Index(tmp_path / "x.db")
    ix._reset()
    s = 10**9
    rows = [("/", None, "", "dir", 0, 2, 0),
            ("/m", "/", "m", "file", 1, 10, 0, 100 * s, 50 * s, 200 * s, 200 * s),
            ("/c", "/", "c", "file", 1, 11, 0, 100 * s, 150 * s, 90 * s, 200 * s),
            ("/late", "/", "late", "file", 1, 12, 0, 100 * s + 5, 150 * s, 160 * s, 200 * s),
            ("/fine", "/", "fine", "file", 1, 13, 0, 100 * s + 5, 150 * s, 300 * s, 200 * s)]
    added = {"/m": 100 * s, "/c": 100 * s, "/late": 200 * s, "/fine": 300 * s}
    ix._insert([(*r, *([None] * (20 - len(r))), added.get(r[0])) for r in rows])
    ix._finish({})
    session = types.SimpleNamespace(index=ix, volume=types.SimpleNamespace(fs_type="apfs", label="1"),
                                    entry=lambda p: ix.lookup(p))
    found = {(r["path"], r["check"], r["severity"]) for r in ops.run_check_times(
        session, types.SimpleNamespace(path="/", only=None, history=False, also=[]), None).rows}
    assert found == {("/m", "apfs-order", "inconsistent"), ("/c", "apfs-order", "inconsistent"),
                     ("/c", "apfs-added", "note"), ("/late", "apfs-added", "note")}


def test_stat_shows_date_added_in_nanoseconds(indexed, capsys):
    image, volume, _ = indexed
    cli.main(["stat", str(image), "-v", volume.label, "/t-fakebirth"])
    lines = {k.strip(): v.strip() for k, v in (line.split("  ", 1) for line in capsys.readouterr().out.splitlines())}
    assert lines["created"] == "2019-06-01T12:00:00.000000000Z  (whole second)"
    added = TIMES["files"]["/t-fakebirth"]["added"]   # a double from Foundation: the first six digits
    assert re.fullmatch(cli._time_full(int(added * 1e6) * 1000, True)[:26] + r"\d{3}Z", lines["added to its folder"])


def test_a_file_is_read_by_its_inode_without_walking_the_volume(indexed, monkeypatch):
    """The first read used to list the whole volume (entry()), 30 s for each volume of a macOS 27 VM."""
    dmg, _, idx = indexed
    disk = cli.open_any(str(dmg))
    fresh = next(v for v in volumes(disk) if f"'{TIMES['volume']}'" in v.description)
    walks = []
    walk = type(fresh.fs).entries
    monkeypatch.setattr(type(fresh.fs), "entries", lambda self: walks.append(1) or walk(self))
    rows = [r for r in (idx.lookup(p) for p in TIMES["files"]) if r["kind"] == "file"]
    read = {r["path"]: b"".join(files.stream(fresh, disk, r)) for r in rows}
    assert walks == [] and any(read.values())
    assert read == {r["path"]: fresh.fs.open(fresh.fs.entry(r["ref"])).read() for r in rows}
    assert walks


def test_an_extended_attribute_is_read_by_its_inode_without_walking_the_volume(indexed, monkeypatch):
    import json

    dmg, _, idx = indexed
    disk = cli.open_any(str(dmg))
    fresh = next(v for v in volumes(disk) if f"'{TIMES['volume']}'" in v.description)
    walks = []
    walk = type(fresh.fs).entries
    monkeypatch.setattr(type(fresh.fs), "entries", lambda self: walks.append(1) or walk(self))
    rows = [r for r in idx.db.execute("SELECT * FROM entries WHERE deleted = 0 AND streams NOT IN ('', '{}')")]
    pairs = [(r, name) for r in rows for name in json.loads(r["streams"])]
    assert pairs
    read = {(r["path"], name): b"".join(files.stream(fresh, disk, r, size=json.loads(r["streams"])[name], ads=name))
            for r, name in pairs}
    assert walks == []
    listed = {(r["path"], name): fresh.fs.open_stream(fresh.fs.entry(r["ref"]) if r["path"] != "/" else
                                                      fresh.fs.root_entry, name).read() for r, name in pairs}
    assert walks and read == listed
