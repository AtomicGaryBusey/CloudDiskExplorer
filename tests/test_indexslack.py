"""index-slack: entries recovered from the slack of directory indexes ($I30).

Uses tests/fixtures/ntfs-slack.img.gz (make-ntfs-slack.sh: /big held 300 files; 40 were deleted, 10
renamed and 5 moved to /other). Real-volume results, checked against the change journal, are in
cdexp/indexslack.py and docs/forensics/edge-cases.md.
"""

import csv
import gzip
import io
import json
import struct
from pathlib import Path

import pytest

from cdexp import cli, indexslack, validation
import fixturecopy

FIX = Path(__file__).parent / "fixtures"
DONE = json.loads((FIX / "ntfs-slack.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("slack") / "ntfs.img"
    with gzip.open(FIX / "ntfs-slack.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def _rows(capsys, *args) -> list[dict]:
    cli.main(["index-slack", *args])
    return list(csv.DictReader(io.StringIO(capsys.readouterr().out)))


def test_renamed_moved_and_deleted_entries_are_recovered(env, image, capsys, record_property):
    rows = _rows(capsys, str(image))
    by_name = {}
    for row in rows:
        by_name.setdefault(row["path"].removeprefix("/big/"), []).append(row)
    for old, new in DONE["renamed"].items():
        assert [(r["status"], r["now"]) for r in by_name[old]] == [("renamed or moved", f"/big/{new}")]
    for name in DONE["moved"]:  # every moved file; where the reference survived, its new place too
        assert by_name[name]
        assert all(r["now"] == f"/other/{name}" for r in by_name[name] if r["file"])
    deleted = [name for name in DONE["deleted"] if name in by_name]
    assert len(deleted) == 25  # ntfs-3g overwrote the other 15 entries when it shifted the index
    assert all(r["status"] in ("deleted", "deleted or renamed (file reference overwritten)")
               for name in deleted for r in by_name[name])
    touched = set(DONE["deleted"]) | set(DONE["renamed"]) | set(DONE["moved"])
    assert set(by_name) <= touched  # nothing the directory still holds is listed by default
    validation.record(record_property, "deleted names found against the files deleted", set(DONE["deleted"]),
                      set(deleted), false_positives=False)


def test_all_lists_stale_copies_and_formats_work(env, image, capsys):
    every = _rows(capsys, str(image), "/big", "--all")
    assert any(r["status"] == "stale copy" for r in every)
    assert len(every) > len(_rows(capsys, str(image), "/big"))
    cli.main(["index-slack", str(image), "/big", "--format", "json"])
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    renamed = next(x for x in lines if x["path"] == "/big/file-201.txt")
    assert renamed["now"] == "/big/renamed-201.txt" and renamed["namespace"] in ("POSIX", "WIN32_AND_DOS", "WIN32")
    cli.main(["index-slack", str(image), "/big", "--format", "bodyfile"])
    body = capsys.readouterr().out.splitlines()
    assert any(line.split("|")[1] == "/big/file-201.txt ($I30 slack: renamed or moved)" for line in body)


def test_carving_ignores_lookalikes():
    segment = 64
    name = "x.txt".encode("utf-16-le")
    key = struct.pack("<QQQQQQQIIBB", (1 << 48) | segment, *[133_000_000_000_000_000] * 4, 8, 4, 0x20, 0, 5, 1) + name
    header = struct.pack("<QHHI", (3 << 48) | 99, 16 + len(key) + 6, len(key), 0)
    block = bytearray(4096)
    block[0x100:0x100 + 16 + len(key)] = header + key
    hits = list(indexslack.carve(bytes(block), 0x18, 4096, segment))
    assert [(offset, key[0], ref) for offset, key, ref in hits] == [(0x110, "x.txt", (99, 3))]
    assert not list(indexslack.carve(bytes(block), 0x18, 4096, segment + 1))  # another directory's entry
    unaligned = bytearray(4096)
    unaligned[0x104:0x104 + 16 + len(key)] = header + key
    assert not list(indexslack.carve(bytes(unaligned), 0x18, 4096, segment))  # entries are 8-byte aligned
    bad_time = bytearray(block)
    struct.pack_into("<Q", bad_time, 0x110 + 8, 1)  # a created time in 1601
    assert not list(indexslack.carve(bytes(bad_time), 0x18, 4096, segment))
    no_ref = bytearray(block)
    no_ref[0x100:0x110] = struct.pack("<QHHI", 0, 16, 0, 2)  # an end-of-block entry over the header
    assert [ref for _, _, ref in indexslack.carve(bytes(no_ref), 0x18, 4096, segment)] == [None]


def test_stat_shows_sequence_numbers_and_record_slack(env, image, capsys):
    cli.main(["stat", str(image), "@166"])  # /big/file-101.txt, deleted
    out = capsys.readouterr().out
    assert "sequence             2 (the record is free; NTFS raised the sequence number when it was freed)" in out
    cli.main(["stat", str(image), "/big"])
    out = capsys.readouterr().out
    # The directory's record still holds names from before its index grew out of the record.
    assert "names: file-036.txt, file-054.txt" in out


def test_cat_record_slack(env, image, capsysbinary):
    cli.main(["cat", str(image), "/big", "--record-slack"])
    slack = capsysbinary.readouterr().out
    assert len(slack) == 480 and "file-036.txt".encode("utf-16-le") in slack
