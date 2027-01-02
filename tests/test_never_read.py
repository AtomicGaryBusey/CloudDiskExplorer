"""Files that lie on sectors an image's acquisition could not read (cdexp/neverread.py): the export manifest, hashset
and diff --hash say so, and no hash of such a file passes for the file's.

The E01s here are made by the tests: none of the fixtures was written by an acquisition that met a bad sector (it takes
a failing device), so an error2 section is put into a copy of one ewfacquire made (tests/fixtures/ewf), as the format
lays it out. The section's own form is not checked against a tool's here."""

import argparse
import csv
import errno
import gzip
import io
import json
import shutil
import struct
import threading
import zlib
from dataclasses import replace
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace

import pytest

from cdexp import account, aff4, blob, casereport, cli, ewf, files, neverread, ops, qcow, seal, unread
from cdexp.gui.state import DiskView

from dissect.util.stream import AlignedStream, RangeStream     # after cdexp, which sets how much they read at once

import fixturecopy
import test_fat_damage
from test_ewf import ALL, EWF, FLOPPY, _open, _sections
from test_gui import env, server, vol_url  # noqa: F401  (fixtures)

FIX = Path(__file__).parent / "fixtures"
SAID = "lie on sectors the acquisition could not read, so are not the evidence's"


def _descriptor(kind: bytes, following: int, size: int) -> bytes:
    raw = kind.ljust(16, b"\0") + struct.pack("<QQ", following, size) + bytes(40)
    return raw + struct.pack("<I", zlib.adler32(raw))


def with_errors(source: Path, target: Path, errors) -> Path:
    """A copy of a segment file with an error2 section of `errors` [(first sector, count)] before its last section."""
    raw, sections = source.read_bytes(), _sections(source)
    kind, at, _ = sections[-1]
    head = struct.pack("<I", len(errors)) + bytes(512)
    entries = b"".join(struct.pack("<II", *e) for e in errors)
    body = head + struct.pack("<I", zlib.adler32(head)) + entries + struct.pack("<I", zlib.adler32(entries))
    size = 76 + len(body)
    last = _descriptor(kind.encode(), at + size, 76) + raw[at + 76:]
    target.write_bytes(raw[:at] + _descriptor(b"error2", at + size, size) + body + last)
    return target


def test_many_lists_of_unread_ranges_are_sorted_once(tmp_path, monkeypatch):
    """They were sorted after each section, so a small file with one long list and many short ones took minutes to open
    (the Daybreak review, 2026-12-25)."""
    from cdexp import ewf

    sorts = []
    monkeypatch.setattr(ewf, "sorted", lambda what, *a, **k: sorts.append(len(what)) or sorted(what, *a, **k), raising=False)
    source = EWF / "encase6-best.E01"
    for n in range(12):
        source = with_errors(source, tmp_path / f"{n}.E01", [(8 * m, 2) for m in range(100)] if n == 0 else [(800 - n, 1), (0, 2)])
    disk = cli.open_any(str(source))
    found = disk.evidence.errors
    disk.close()
    assert found == sorted({(8 * m, 2) for m in range(100)} | {(800 - n, 1) for n in range(1, 12)})
    assert sum(size >= 100 for size in sorts) == 1
    monkeypatch.setattr(ewf, "MAX_UNREAD_RANGES", 121)      # 122 are listed, some twice: refused, never left out
    with pytest.raises(SystemExit, match="list more than 121 ranges that could not be read"):
        cli.open_any(str(source))
    monkeypatch.setattr(ewf, "MAX_UNREAD_RANGES", 122)
    cli.open_any(str(source)).close()


def test_an_ex01s_error_table_named_by_many_sections_is_not_read_for_each(monkeypatch):
    """What the sections list is counted, not what is new in it, and before the entries are read (the commit security
    review, 2026-12-25)."""
    from cdexp import ewf, ewf2

    entries = b"".join(struct.pack("<QI4x", 8 * n, 1) for n in range(50))
    head = struct.pack("<I12x", 50)
    raw = (head + struct.pack("<I", zlib.adler32(head))).ljust(32, b"\0") + entries + struct.pack("<I", zlib.adler32(entries))
    fh, section, unread = io.BytesIO(raw), SimpleNamespace(size=len(raw), data=0), ewf.UnreadRanges()
    monkeypatch.setattr(ewf, "MAX_UNREAD_RANGES", 120)
    for _ in range(2):
        ewf2._error_table(fh, section, unread)
    assert len(unread.found) == 50 and (392, 1) in unread.found
    with pytest.raises(ewf.EwfError, match="list more than 120 ranges"):
        ewf2._error_table(fh, section, unread)
    assert fh.tell() == 20                                  # refused by its header, its entries not read again


def _where(image, path: str) -> int:
    """The disk byte a file of the image starts at, from the bytes of the image alone."""
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    try:
        row, = session.index.lookup_all(path)
        data = b"".join(files.stream(session.volume, session.disk, row))
    finally:
        session.close()
    assert len(data) > 600 and FLOPPY.count(data[:512]) == 1
    return FLOPPY.index(data[:512])


NOTES = "/DOCS/NOTES.TXT"


@pytest.fixture
def bad(env):  # noqa: F811
    """(an E01 with sector 2 of NOTES.TXT unread, the same image whole, the file's place on the disk)."""
    whole = env / "whole.E01"
    shutil.copy(EWF / "encase6-best.E01", whole)
    at = _where(whole, NOTES)
    return with_errors(whole, env / "bad.E01", [(at // 512 + 1, 1)]), whole, at


def _rows(folder) -> dict:
    with open(folder / "cdexp-manifest.csv", encoding="utf-8", newline="") as f:
        return {r["path"]: r for r in csv.DictReader(f)}


# The record

def test_the_record_joins_overlapping_ranges_and_ends_with_the_disk():
    record = neverread.Record([(4096, 4096), (0, 512), (512, 512), (6000, 9000), (99_000, 5000), (200_000, 512), (50, 0)],
                              100_000)
    assert list(zip(record.starts, record.ends)) == [(0, 1024), (4096, 15_000), (99_000, 100_000)]
    assert list(record.within(1000, 4000)) == [(1000, 24), (4096, 904)]
    assert list(record.within(1024, 3072)) == [] == list(record.within(0, 0))
    assert list(record.within(14_999, 1)) == [(14_999, 1)] and list(record.within(15_000, 1)) == []
    assert not neverread.Record([]) and neverread.recorded(io.BytesIO(b"raw")) is None


def test_an_error_table_past_the_image_and_overlapping_itself_is_read_for_what_it_covers(tmp_path):
    sectors = len(FLOPPY) // 512
    path = with_errors(EWF / "encase6-best.E01", tmp_path / "odd.E01",
                       [(sectors - 1, 5000), (10, 4), (12, 4), (10, 4), (0xFFFFFFFF, 0xFFFFFFFF), (20, 0)])
    record = neverread.recorded(_open([path.name], tmp_path))
    assert [(s // 512, e // 512) for s, e in zip(record.starts, record.ends)] == [(10, 16), (sectors - 1, sectors)]


def test_a_sets_error_tables_are_taken_together(tmp_path):
    """Each segment's own was taken in place of the one before it."""
    first, second = ALL["encase6-split"]
    with_errors(EWF / first, tmp_path / first, [(100, 2)])
    with_errors(EWF / second, tmp_path / second, [(2000, 1)])
    disk = _open([first, second], tmp_path)
    assert disk.evidence.errors == [(100, 2), (2000, 1)]
    disk.seek(0)
    assert disk.read() == FLOPPY


def test_sectors_of_4_kib_are_counted_as_they_are(env):  # noqa: F811
    at = _where(EWF / "linen6-4k.E01", NOTES)
    image = with_errors(EWF / "linen6-4k.E01", env / "4k.E01", [(at // 4096, 1)])
    cli.main(["cp", str(image), NOTES, "-o", str(env / "out")])
    row = _rows(env / "out")[NOTES]
    end = min(at // 4096 * 4096 + 4096, at + int(row["size"]))      # the file starts inside the sector, or on it
    assert row["not_whole"].startswith(f"{end - at} of its {row['size']} bytes {SAID}: file bytes 0-{end - at - 1} at "
                                       f"disk bytes {at}-{end - 1}")


# Where files lie

@pytest.mark.parametrize("name, least", [("ntfs-meta", 3), ("multi-fs", 20), ("floppy-1440", 2), ("exfat", 1),
                                         ("optical-udf", 1), ("ufs2", 3)])
def test_a_files_place_on_the_disk_is_where_its_bytes_are(env, name, least):  # noqa: F811
    """What `placed` says of every file is held against what is there: a mark rests on it."""
    image = env / f"{name}.img"
    with gzip.open(FIX / f"{name}.img.gz") as src, open(image, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    checked = 0
    for label in ("0", "1", "2") if name == "multi-fs" else ("auto",):
        session = cli.Session(argparse.Namespace(disk=str(image), volume=label))
        for row in session.index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND size > 0").fetchall():
            places, logical, size = files.placed(session.volume, row) or ((), False, 0)
            if not places or not logical or row["deleted"]:
                continue
            data = b"".join(files.stream(session.volume, session.disk, row))
            left = bytearray(data)
            for at, disk_at, length in places:
                session.disk.seek(disk_at)
                assert session.disk.read(length) == data[at:at + length], row["path"]
                left[at:at + length] = bytes(length)
            assert size == len(data) and not any(left), row["path"]      # nothing but zeros is in no place
            checked += 1
        session.close()
    assert checked >= least


def _gap(image, path: str, ranges, monkeypatch=None, stream: str = ""):
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    try:
        session.disk.unread_sectors = lambda offset, length: [(o // 512, n // 512) for o, n in ranges]
        session.disk.sector_size = 512
        row = session.index.lookup_all(path)[0]
        return neverread.of_file(session.volume, session.disk, row, stream), files.placed(session.volume, row, stream)
    finally:
        session.close()


def test_part_of_a_file_a_neighbour_and_slack_are_told_apart(env):  # noqa: F811
    image = env / "ntfs.img"
    with gzip.open(FIX / "ntfs-meta.img.gz") as src, open(image, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    row = next(r for r in session.index.db.execute("SELECT * FROM entries WHERE size = 5000 AND kind = 'file'"))
    path = row["path"]
    session.close()
    _, (places, logical, size) = _gap(image, path, [])
    (_, at, length), = places
    assert logical and (size, length) == (5000, 5000)
    assert _gap(image, path, [])[0] is None
    assert _gap(image, path, [(at - 512, 512), (at + 5120, 512)])[0] is None        # before it, and in its slack
    gap = _gap(image, path, [(at - 512, 1024), (at + 1024, 512), (at + 4608, 1024)])[0]
    assert (gap.bytes, list(gap.spots)) == (512 + 512 + 392, [(0, at, 512), (1024, at + 1024, 512), (4608, at + 4608, 392)])
    many = _gap(image, path, [(at + 1024 * n, 512) for n in range(5)])[0]
    assert many.spots.dropped == 0 and len(many.spots) == 5


def test_a_file_is_read_from_the_sound_part_of_its_damaged_record(env, capsysbinary):  # noqa: F811
    """Records whose second sector is not what was written: what the first holds of them is given, and it is said. Not
    where the lost part could say that the contents are elsewhere, nor from a first sector that is itself torn."""
    image, out = env / "ntfs.img", env / "out"
    with gzip.open(FIX / "ntfs-meta.img.gz") as src:
        whole = src.read()

    def ran(*argv):
        capsysbinary.readouterr()
        try:
            code = cli.main([str(arg) for arg in argv]) or 0
        except SystemExit as exc:
            code = exc.code
        output, said = capsysbinary.readouterr()
        return code, output, said.decode() + (code if isinstance(code, str) else "")

    # record 64 goes on after its first sector, 68 ends with it, and 66, 70 (in clusters of its own) end before
    paths = {64: "/ea.txt", 66: "/objid.txt", 68: "/Long File Name.txt", 70: "/slack.bin"}
    first = {n: 4 * 4096 + n * 1024 for n in paths}         # in this volume's one piece of $MFT
    image.write_bytes(whole)
    sound = {n: ran("cat", image, path)[1] for n, path in paths.items()}
    raw = bytearray(whole)
    for at in first.values():
        assert raw[at:at + 4] == b"FILE"
        raw[at + 512:at + 1024] = bytes(512)
    image.write_bytes(raw)
    for n, path in paths.items():
        code, output, said = ran("cat", image, path)
        assert not code and output == sound[n] != b"" and f"MFT record {n} is damaged from byte 512 on" in said
    assert "damaged from byte 512 on" not in ran("cat", image, "/stomped.txt")[2]
    code, _, said = ran("cp", image, "/ea.txt", "-o", out)
    row, = _rows(out).values()
    assert not code and "MFT record 64 is damaged from byte 512 on" in row["notes"]
    assert "its MFT record 64 is damaged from byte 512 on" in ran("stat", image, "/ea.txt")[1].decode()

    def refused(n, change, words):
        torn = bytearray(raw)
        change(torn, first[n])
        image.write_bytes(torn)
        code, output, said = ran("cat", image, paths[n])
        assert code and not output and f"MFT record {n} is damaged" in said and words in said

    refused(64, lambda torn, at: torn.__setitem__(at + 336 + 13, 0x80), "does not tell where all of these")     # sparse
    refused(64, lambda torn, at: torn.__setitem__(at + 56 + 24 + 33, 0x04), "does not tell where all")  # a reparse point's
    refused(64, lambda torn, at: torn.__setitem__(at + 336 + 4, 0xF0), "does not tell where all of these")      # past it

    def broken(segment):
        raise ValueError("Fixup mismatch")

    torn = bytearray(whole)
    torn[first[64] + 510] ^= 0xFF               # (an index made now does not list it; one made before does)
    fs = SimpleNamespace(_record_size=1024, mft=SimpleNamespace(get=broken, fh=io.BytesIO(torn[4 * 4096:])))
    with pytest.raises(files.ContentsUnavailable, match="record 64 is damaged: .* in its first sector"):
        files.ntfs_record(fs, 64)


def test_places_past_the_first_eight_are_counted():
    gap = neverread.Gap(of=100_000)
    for n in range(12):
        gap.add(1024 * n, 5000 + 1024 * n, 512)
    gap.add(1024 * 11 + 512, 5000 + 1024 * 11 + 512, 512)
    assert gap.said().endswith(", and 5 more places") and gap.said().count("file bytes") == 8 and "; " not in gap.said()
    assert files.not_whole({"notes": f"renamed; {gap.said()}"}) == gap.said()
    # touching places are one, only where they touch in the file, on the disk and in one image
    gap = neverread.Gap(of=100_000)
    for place in ((0, 4096, 512), (512, 4608, 512), (1024, 8192, 512), (9000, 8704, 512), (9512, 9216, 512, "m1.img")):
        gap.add(*place)
    assert list(gap.spots) == [(0, 4096, 1024), (1024, 8192, 512), (9000, 8704, 512), (9512, 9216, 512)]
    assert gap.bytes == 2560
    gap = neverread.Gap(of=9, stored=True)
    gap.add(None, 1024, 512)
    assert gap.said() == f"512 of the bytes it is stored in {SAID}: disk bytes 1024-1535"
    assert files.not_whole({"notes": gap.said()}) == gap.said()


# The manifest

def test_the_manifest_the_draft_and_the_seal_say_it_and_other_files_are_not_marked(env, bad, capsys):  # noqa: F811
    image, whole, at = bad
    cli.main(["cp", str(image), "/", "-r", "-o", str(env / "out")])
    err = capsys.readouterr().err
    assert "warning: 1 of them not the whole file(s) copied from" in err
    rows = _rows(env / "out")
    row = rows[NOTES]
    assert row["not_whole"] == row["notes"] == (f"512 of its {row['size']} bytes {SAID}: file bytes 512-1023 at disk "
                                                f"bytes {at + 512}-{at + 1023}")
    assert files.not_whole({**row, "not_whole": None}) == row["not_whole"]          # by the words, in an older one
    assert [p for p, r in rows.items() if r["not_whole"]] == [NOTES] and len(rows) > 2
    checked = casereport._check_export({"manifest": str(env / "out" / "cdexp-manifest.csv")}, env)
    assert checked["not_whole"] == 1 and checked["copies_matching"] == len(rows)
    assert seal._kind_and_counts(env / "out" / "cdexp-manifest.csv")[1]["not_whole"] == 1
    cli.main(["cp", str(whole), "/", "-r", "-o", str(env / "all")])
    assert not any(r["not_whole"] for r in _rows(env / "all").values())


# Hashes

def _status(*argv) -> int:
    """What the command ends with."""
    try:
        return cli.main([*map(str, argv)]) or 0
    except SystemExit as exc:
        return exc.code or 0


def _hashset(capsys, *argv, ends: int = 0) -> tuple[list, str]:
    known = cli.CONFIG.parent / "none.txt"
    known.write_text("0" * 64 + "  none\n", encoding="utf-8")
    capsys.readouterr()
    assert _status("hashset", *argv, "--known-good", known, "--show", "all", "--format", "json") == ends
    out = capsys.readouterr()
    return [json.loads(line) for line in out.out.splitlines() if line.startswith("{")], out.err


def test_hashset_gives_such_a_file_no_hash_so_it_matches_nothing(env, bad, capsys):  # noqa: F811
    import hashlib

    image, whole, _ = bad
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    data = b"".join(files.stream(session.volume, session.disk, session.index.lookup_all(NOTES)[0]))
    session.close()
    known = env / "bad.txt"
    known.write_text(f"{hashlib.sha256(data).hexdigest()}  notes\n", encoding="utf-8")
    rows, err = _hashset(capsys, image, "--known-bad", known)
    row, = [r for r in rows if r["path"] == NOTES]
    assert not (row["md5"] or row["sha1"] or row["sha256"] or row["sha384"] or row["verdict"])
    assert row["note"].startswith("not hashed: 512 of its ") and SAID in row["note"]
    assert f"1 file(s) not hashed, so in no set: they lie partly on sectors the image's acquisition could not read: {NOTES}" in err
    assert all(r["sha256"] for r in rows if r["path"] != NOTES and r["size"])
    rows, err = _hashset(capsys, whole, "--known-bad", known)
    assert [r["verdict"] for r in rows if r["path"] == NOTES] == ["known-bad"] and "could not read" not in err


def _diff(capsys, a, b, *more):
    capsys.readouterr()
    cli.main(["diff", str(a), str(b), *more, "--json"])
    out = capsys.readouterr()
    return json.loads(out.out), out.err


@pytest.mark.parametrize("sides", ["A", "B", "both"])
def test_a_hashed_diff_cannot_tell_whether_such_files_are_the_same(env, bad, capsys, sides):  # noqa: F811
    image, whole, _ = bad
    other = shutil.copy(image, env / "bad2.E01")
    a, b = {"A": (image, whole), "B": (whole, image), "both": (image, other)}[sides]
    rows, err = _diff(capsys, a, b, "--hash")
    row, = rows                                     # nothing else differs
    assert (row["path"], row["change"]) == (NOTES, "undetermined")
    said = {"A": "512 bytes on side A", "B": "512 bytes on side B",
            "both": "512 bytes on side A and 512 bytes on side B"}[sides]
    assert row["hash"] == f"cannot be told: {said} lie on sectors the acquisition could not read"
    assert "1 undetermined" in err or "not hashed: they lie partly on" in err
    assert _diff(capsys, a, b, "--hash", "--only", "undetermined")[0] == rows
    assert _diff(capsys, a, b, "--hash", "--only", "modified")[0] == []
    assert _diff(capsys, a, b)[0] == []             # contents are compared only with --hash
    assert _diff(capsys, whole, shutil.copy(whole, env / "w2.E01"), "--hash")[0] == []


def test_a_moved_file_partly_unread_is_not_said_to_be_the_same(tmp_path, monkeypatch):
    """Matched by its created time; and one made after A, which only its old deleted entry in B can be held against."""
    from test_diff_options import SEC, _diff as compared, _index, _session

    a = _index(tmp_path / "a", [("/x.pdf", "file", 4, 1000, 7 * SEC, 7 * SEC, 0)])
    b = _index(tmp_path / "b", [("/x.pdf", "file", 4, 1000, 7 * SEC, 7 * SEC, 1), ("/sub", "dir", 0, 3000, None, None, 0),
                                ("/sub/x.pdf", "file", 4, 4000, 7 * SEC, 7 * SEC, 0),
                                ("/made.pdf", "file", 5, 1100, 9 * SEC, 9 * SEC, 1),
                                ("/sub/made.pdf", "file", 5, 4100, 9 * SEC, 9 * SEC, 0)])
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([b"alike"]))
    lost = {"/sub/x.pdf", "/made.pdf"}
    monkeypatch.setattr(neverread, "Look", lambda volume, disk, row: SimpleNamespace(
        gap=neverread.Gap(bytes=512, of=4) if row["path"] in lost else None, over=lambda chunks: chunks))
    rows = compared(_session(a, "fat", "a"), _session(b, "fat", "b"), hash=True, deleted=True)[1]
    said = {r["path"]: r["hash"] for r in rows if r.get("from")}
    assert said["/sub/x.pdf"] == "cannot be told: 512 bytes on side B lie on sectors the acquisition could not read"
    assert said["/sub/made.pdf"].startswith("not on side A: made after A; whether it is the same as its old deleted "
                                            "entry in B cannot be told")


def test_the_guis_hashset_and_diff_say_it_too(server, env, bad):  # noqa: F811
    from cdexp import hashset

    image, whole, _ = bad
    known = env / "k.txt"
    known.write_text("0" * 64 + "  x\n", encoding="utf-8")
    hashset.register(cli.CONFIG, "k", "known-bad", str(known))

    def run(disk, action, body):
        job = server.json("POST", vol_url(disk, label[disk], action), body, expect=202)["job"]
        job = server.wait_job(job["id"])
        assert job["status"] == "done", job
        return job if action in ("index", "export") else server.json("GET", f"/api/jobs/{job['id']}/result")
    label = {}
    for name, source in (("bad", image), ("whole", whole)):
        server.json("POST", "/api/disks", {"name": name, "url": str(source)}, expect=201)
        label[name] = server.json("GET", f"/api/disks/{name}")["volumes"][0]["label"]
    run("bad", "index", {})             # (the other was indexed to place the bad sector)
    row, = [r for r in run("bad", "analysis/hashset", {"sets": ["k"], "show": "all"})["rows"] if r["path"] == NOTES]
    assert row["sha256"] is None and SAID in row["note"]
    row, = run("whole", "analysis/diff", {"other_disk": "bad", "other_volume": label["bad"], "hash": True,
                                          "only": ["undetermined"]})["rows"]
    assert row["change"] == "undetermined"
    job = run("bad", "export", {"paths": [NOTES], "output": str(env / "gui")})
    assert SAID in job["not_whole"][0] and "cut_short" not in job


# One file

def test_stat_and_cat_say_it(env, bad, capfdbinary):  # noqa: F811
    image, whole, at = bad

    def run(*argv):
        capfdbinary.readouterr()
        cli.main([*map(str, argv)])
        out = capfdbinary.readouterr()
        return out.out, out.err.decode()
    place = f"file bytes 512-1023 at disk bytes {at + 512}-{at + 1023}"
    line, = [n for n in run("stat", image, NOTES)[0].decode().splitlines() if n.startswith("never read")]
    assert SAID in line and line.endswith(place)
    assert b"never read" not in run("stat", whole, NOTES)[0]
    data, err = run("cat", image, NOTES)
    assert f"warning: {NOTES}: 512 of its {len(data)} bytes {SAID}: {place}" in err
    assert "warning" not in run("cat", whole, NOTES)[1]
    part, err = run("cat", image, NOTES, "--offset", "600", "--length", "100")
    assert part == data[600:700] and f"100 of the 100 bytes read {SAID}: file bytes 600-699 at disk bytes {at + 600}-" in err
    for clean in (("--length", "512"), ("--offset", "1024"), ("--tail", str(len(data) - 1024))):
        assert "warning" not in run("cat", image, NOTES, *clean)[1], clean
    assert "1 of the 2 bytes read" in run("cat", image, NOTES, "--offset", "1023", "--length", "2")[1]


def test_raw_past_the_valid_data_length_and_a_stream_are_looked_at(env, monkeypatch):  # noqa: F811
    """Of a file whose end was never written, only `cat --raw` reads the clusters there; and stat names a stream."""
    unit, end = 4096, 3 * 4096
    monkeypatch.setattr(files, "open_entry", lambda volume, entry, stream="", attr_type=None, raw=False:
                        (io.BytesIO() if stream == "resident" else SimpleNamespace() if raw or stream else
                         SimpleNamespace(valid=5000), [(100 if stream else 10, 3)], unit))
    volume = SimpleNamespace(fs_type="ntfs", offset=1 << 20, is_contiguous=True)
    disk = SimpleNamespace(size=1 << 30, sector_size=512, cdexp_never_read=None)
    row = {"kind": "file", "size": end, "attributes": 0, "ref": 7, "streams": json.dumps({"ads": 600, "resident": 9})}
    lost = (1 << 20) + 10 * unit + 8192
    disk.cdexp_never_read = neverread.Record([(lost, 512)])
    assert neverread.of_file(volume, disk, row) is None and neverread.of_entry(volume, disk, row) == []
    assert list(neverread.of_file(volume, disk, row, raw=True).spots) == [(8192, lost, 512)]
    disk.cdexp_never_read = neverread.Record([((1 << 20) + 100 * unit + 512, 512)])
    (name, gap), = neverread.of_entry(volume, disk, row)
    assert (name, gap.bytes, gap.of) == ("ads", 88, 600)
    assert neverread.of_entry(volume, disk, {**row, "kind": "dir"}) == []


def test_a_bookmark_is_not_given_a_hash_that_is_not_the_files(server, env, bad, tmp_path):  # noqa: F811
    from urllib.parse import quote, unquote

    from cdexp import case

    image, whole, at = bad
    with pytest.raises(SystemExit, match="no case is open"):
        cli.main(["case", "bookmark", str(image), NOTES, "--hash"])
    cli.main(["case", "open", str(tmp_path / "case")])
    try:
        with pytest.raises(SystemExit, match=f"not hashed: 512 of its .* {SAID}"):
            cli.main(["case", "bookmark", str(image), NOTES, "--hash"])
        cli.main(["case", "bookmark", str(whole), NOTES, "--hash"])
        cli.main(["case", "bookmark", str(image), NOTES])           # without a hash there is nothing to refuse
        server.json("POST", "/api/disks", {"name": "bad", "url": str(image)}, expect=201)
        label = server.json("GET", "/api/disks/bad")["volumes"][0]["label"]
        refused = server.json("POST", vol_url("bad", label, "bookmark"), {"path": NOTES, "hash": True}, expect=409)
        assert SAID in refused["error"] and refused["code"] == "never_read"
        gap, = server.json("GET", vol_url("bad", label, f"entry?path={quote(NOTES)}"))["never_read"]
        assert (gap["stream"], gap["bytes"]) == ("", 512) and gap["said"].endswith(f"disk bytes {at + 512}-{at + 1023}")
        for route, said in (("download", gap["said"]), ("view", gap["said"]), ("download&length=512", None),
                            ("download&offset=512&length=1", f"1 of the 1 bytes read {SAID}: file bytes 512-512 at disk "
                                                             f"bytes {at + 512}-{at + 512}")):
            route, _, more = route.partition("&")
            response, _ = server.request("GET", vol_url("bad", label, f"{route}?path={quote(NOTES)}&{more}"))
            header = response.getheader("X-Cdexp-Never-Read")
            assert response.status == 200 and (header and unquote(header)) == said, (route, more)
    finally:
        cli.main(["case", "close"])
    lines = [json.loads(n) for n in (tmp_path / "case" / "examination-record.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [bool(n["item"].get("sha256")) for n in lines if n["event"] == "bookmark"] == [True, False]
    assert sum(SAID in json.dumps(n) and "not_whole" in json.dumps(n) for n in lines) == 3


# Files whose place on the disk is not known: what the image is asked for while they are read

class Recorded(blob.LocalDisk):
    """An image file with a record of what its acquisition could not read (`lost`: by file name, its sectors), and
    sectors its source gives no answer for now (`gone`)."""

    sector_size, lost, gone = 512, {}, {}

    def unread_sectors(self, offset, length):
        return [(sector, 1) for sector in self.lost.get(Path(self.name).name, ())]

    def readinto(self, buffer):
        start = self.tell()
        if any(start < (s + 1) * 512 and start + len(buffer) > s * 512 for s in self.gone.get(Path(self.name).name, ())):
            exc = OSError(errno.ESTALE, "Stale file handle")
            unread.met(exc, self)
            raise exc
        n = super().readinto(buffer)
        neverread.note(self, start, n)
        return n

    def read(self, size=-1):
        held = bytearray(max(0, self.size - self.tell()) if size is None or size < 0 else size)
        return bytes(held[:self.readinto(held)])


@pytest.fixture
def recorded(monkeypatch):
    monkeypatch.setattr("cdexp.disk.LocalDisk", Recorded)
    monkeypatch.setattr(Recorded, "lost", {})
    monkeypatch.setattr(Recorded, "gone", {})
    return Recorded


RANDOM = "/docs/random.bin"


@pytest.fixture
def raid(env, recorded):  # noqa: F811
    """(an ext4 on three members of a RAID5 that Linux's md wrote, as cdexp's source; where RANDOM's first bytes are:
    a member's name, and the sector)."""
    paths = []
    for n in range(3):
        paths.append(env / f"m{n}.img")
        with gzip.open(FIX / "md" / f"fs-raid5-{n}.img.gz") as src, open(paths[-1], "wb") as dst:
            fixturecopy.copyfileobj(src, dst)
    source = "md:" + "+".join(map(str, paths))
    session = cli.Session(argparse.Namespace(disk=source, volume="auto"))
    try:
        assert not session.volume.is_contiguous or neverread.recorded(session.disk) is None
        head = next(files.stream(session.volume, session.disk, session.index.lookup_all(RANDOM)[0]))[:512]
    finally:
        session.close()
    for path in paths:
        at = path.read_bytes().find(head)
        if at >= 0:
            return source, path.name, at // 512
    raise AssertionError("the file's first bytes are in no member")


def test_a_file_on_a_raid_is_known_by_what_its_members_are_asked_for(raid, recorded, env, capsys):  # noqa: F811
    source, member, sector = raid
    rows, err = _hashset(capsys, source)
    assert "could not read" not in err and all(r["sha256"] for r in rows if r["size"])
    whole = {r["path"]: r["sha256"] for r in rows}
    recorded.lost[member] = [sector]
    rows, err = _hashset(capsys, source)
    lost = {r["path"]: r["note"] for r in rows if r["size"] and not r["sha256"]}
    assert lost.pop(RANDOM) == (f"not hashed: up to 512 of the bytes read for it {SAID}: bytes {sector * 512}-"
                                f"{sector * 512 + 511} of {member}")
    # md is read a chunk of 64 KiB at a time, and lines.txt ends in the one RANDOM begins in: "up to" is for that
    assert list(lost) == ["/docs/lines.txt"] and {r["path"]: r["sha256"] for r in rows if r["sha256"]}.items() <= whole.items()
    cli.main(["cp", source, "/docs", "-r", "-o", str(env / "out")])
    row = _rows(env / "out")[RANDOM]
    assert row["not_whole"] == row["notes"] and row["not_whole"].startswith("up to 512 of the bytes read for it")
    assert files.not_whole({**row, "not_whole": None}) == row["not_whole"] and row["sha256"] == whole[RANDOM]
    capsys.readouterr()
    cli.main(["stat", source, RANDOM])
    line, = [n for n in capsys.readouterr().out.splitlines() if n.startswith("never read")]
    assert line.endswith(neverread.NOT_KNOWN)


def test_a_block_kept_from_the_read_before_does_not_hide_a_lost_sector(raid, recorded):
    """Two small files in turn, over and over, in one session: what a reader still holds is asked for again."""
    source, member, sector = raid
    recorded.lost[member] = [sector]
    session = cli.Session(argparse.Namespace(disk=source, volume="auto"))
    try:
        row = session.index.lookup_all(RANDOM)[0]
        for start, length in ((0, 1), (0, 1), (1, 1), (511, 1), (0, 1)):
            look = neverread.Look(session.volume, session.disk, row, start=start, length=length)
            assert look.pending
            assert len(b"".join(look.over(files.stream(session.volume, session.disk, row, start=start, length=length)))) == 1
            assert look.gap and look.gap.watched and not look.pending, start
        (_, at, _), *_ = files.placed(session.volume, row)[0]
        for _ in range(2):          # nothing is read between the two, so the RAID's block of it is still held
            look = neverread.Look(session.volume, session.disk, row)
            look.during(lambda: (session.volume.fh.seek(at - session.volume.offset), session.volume.fh.read(1)))
            assert look.gap
        assert neverread._reading.get() is None
        files_read = b"".join(files.stream(session.volume, session.disk, row))
        assert files_read       # and no one hears of a read that is for no file
    finally:
        session.close()


@pytest.mark.parametrize("name", ["f2fs-default", "erofs-newer-fragments", "btrfs-zlib", "ufs2", "ext4-metabg", "history"])
def test_a_second_look_asks_the_image_for_all_the_first_asked_for(env, recorded, name, monkeypatch):  # noqa: F811
    """A reader keeps records, tree nodes, or the map of the file others are packed in: a file whose own were on a lost
    sector was said to be the first time, and not again. UFS's superblock holds pointers that raise when asked for any name."""
    from cdexp import btrfs

    class Unproven(neverread.proving):      # (what is here is right by its checksums, so none of it would be told)
        right = property(lambda self: False, lambda self, value: None)
    monkeypatch.setattr(btrfs, "proving", Unproven)
    image = env / f"{name}.img"
    fixturecopy.gunzip("history.vhd.gz" if name == "history" else f"{name}.img.gz", image)
    recorded.lost[f"{name}.img"] = range(image.stat().st_size // 512)       # so whatever is asked for is in the gap
    opened = argparse.Namespace(disk=str(image), volume={"ufs2": "0", "history": "0@vss1"}.get(name, "auto"))

    def asked(session, row, **how):
        look = neverread.Look(session.volume, session.disk, row, **how)
        for _ in look.over(files.stream(session.volume, session.disk, row)):
            pass
        return look.gap and (look.gap.bytes, list(look.gap.spots))

    session = cli.Session(opened)
    try:
        rows = session.index.db.execute("select * from entries where kind='file' and size>0 and deleted=0 "
                                        "order by path").fetchall()
        rows = rows[:12] + rows[-12:]
        told = [[asked(session, row) for row in rows] for _ in range(2)]
        assert any(told[0]) and told[0] == told[1]
        assert asked(session, rows[0], before_recall=True)      # as if its place were not known (on a RAID, say)
        for row, gap in zip(rows, told[1]):
            fresh = cli.Session(opened)     # one other file looked at, for what a volume reads once; of this one nothing is kept
            try:
                asked(fresh, rows[0] if row is not rows[0] else rows[1])
                alone = asked(fresh, row)
            finally:
                fresh.close()
            assert gap == alone or name == "history", row["path"]   # (a shadow copy's own map is read once, not here)
    finally:
        session.close()


def test_an_image_kept_in_another_is_asked_of_the_outer_one(env, recorded, capsys):  # noqa: F811
    import zipfile

    with zipfile.ZipFile(env / "outer.zip", "w", zipfile.ZIP_STORED) as z:
        z.writestr("floppy.img", FLOPPY)
    source = f"inner:{env / 'outer.zip'}#/floppy.img"
    at = (env / "outer.zip").read_bytes().find(FLOPPY) + _where(EWF / "encase6-best.E01", NOTES)
    recorded.lost["outer.zip"] = [at // 512 + 1]
    rows, _ = _hashset(capsys, source)
    note = {r["path"]: r["note"] for r in rows if r["size"] and not r["sha256"]}
    assert set(note) == {NOTES} and note[NOTES].startswith("not hashed: up to ") and "of outer.zip" in note[NOTES]


def test_reads_handed_to_other_threads_are_the_files_and_others_are_not():
    from concurrent.futures import ThreadPoolExecutor

    disk = SimpleNamespace(size=1 << 20, unread_sectors=lambda o, n: [(8, 1), (100, 1)], sector_size=512)
    volume = SimpleNamespace(fs_type="ntfs", offset=None, is_contiguous=False, fh=io.BytesIO(), fs=None)
    row = {"kind": "file", "size": 5, "streams": None}

    def ask(sector):
        neverread.note(disk, sector * 512, 512)

    with ThreadPoolExecutor(2) as pool:
        def chunks():
            list(pool.map(account.handed(ask), [7, 8, 9]))      # a pool of the reader's own, as bzip2's
            pool.submit(ask, 100).result()                      # another file's reader
            yield b"alike"
        look = neverread.Look(volume, disk, row)
        assert b"".join(look.over(chunks())) == b"alike"
    assert (look.gap.bytes, list(look.gap.spots)) == (512, [(None, 4096, 512)])


def test_what_is_kept_of_a_long_file_is_bounded():
    disk = SimpleNamespace(size=1 << 30, unread_sectors=lambda o, n: [(0, 1 << 20)], sector_size=512)
    volume = SimpleNamespace(fs_type="ntfs", offset=None, is_contiguous=False, fh=io.BytesIO(), fs=None)
    look, most, asked = neverread.Look(volume, disk, {"kind": "file", "size": 5, "streams": None}), 0, 5 * neverread.KEPT

    def chunks():
        nonlocal most
        for n in range(asked):
            neverread.note(disk, n * 100, 100)
            most = max(most, *map(len, look._seen.values()))
        yield b""
    list(look.over(chunks()))
    assert most <= neverread.KEPT + 1 and look.gap.bytes == asked * 100 and len(look.gap.spots) == 1


@pytest.mark.parametrize("kind", ["e01", "ex01", "aff", "aff4"])
def test_every_image_with_a_record_tells_of_the_reads_it_answers(tmp_path, kind):
    """The E01s and the AFF are made by the tests; the AFF4 by make-aff4.py."""
    import tarfile

    import test_aff

    if kind == "aff":
        disk, _ = test_aff._open(tmp_path, test_aff._image(missing=True)[0])
        bad = 4 * test_aff.PAGE
    elif kind == "aff4":
        with tarfile.open(FIX / "aff4-sets.tar.gz") as tar:
            tar.extract("zlib.aff4", tmp_path, filter="data")
        disk, bad = aff4.Aff4Disk(open(tmp_path / "zlib.aff4", "rb"), "zlib.aff4"), 1562 * 512
    else:
        with_errors(EWF / "encase6-best.E01", tmp_path / "t.E01", [(40, 1)])
        disk, bad = _open(["t.E01"], tmp_path), 40 * 512
        if kind == "ex01":          # its reader is the E01's, and so is its record of errors
            from cdexp import ewf2
            assert ewf2.Ewf2Disk.readinto is ewf.EwfDisk.readinto and ewf2.Ewf2Disk.pread is ewf.EwfDisk.pread
    volume = SimpleNamespace(fs_type="ext", offset=None, is_contiguous=False, fh=io.BytesIO(), fs=None)
    row = {"kind": "file", "size": 9, "streams": None}

    def asked(read):
        look = neverread.Look(volume, disk, row)
        look.during(read)
        return look.gap

    def at(offset, n):
        disk.seek(offset)
        return disk.read(n)
    assert neverread._name(disk) == {"e01": "t.E01", "ex01": "t.E01", "aff": "t.aff", "aff4": "zlib.aff4"}[kind]
    assert asked(lambda: at(bad - 512, 512)) is None
    assert list(asked(lambda: at(bad - 512, 513)).spots) == [(None, bad, 1)]
    if hasattr(disk, "pread"):
        assert list(asked(lambda: disk.pread(10, bad + 5)).spots) == [(None, bad + 5, 10)]
    disk.close()


# Beside what the disk's source did not give (cdexp/account.py)

def test_a_failed_read_and_a_sector_never_read_in_one_file_are_said_apart(raid, recorded, env, capsys):  # noqa: F811
    """While the source gives no answer for one of the file's sectors, that is what is said of it, counted among the
    run's failures; when it answers again, the sector the acquisition could not read is still lost, and no failure."""
    source, member, sector = raid
    recorded.lost[member], recorded.gone[member] = [sector], [sector + 1]
    rows, err = _hashset(capsys, source, "/docs", ends=account.EXIT_STATUS)
    row, = [r for r in rows if r["path"] == RANDOM]
    assert row["note"] == account.NOT_READ and not row["sha256"]
    assert "the source did not answer" in err and "acquisition" not in err
    recorded.gone.clear()
    rows, err = _hashset(capsys, source, "/docs")
    row, = [r for r in rows if r["path"] == RANDOM]
    assert SAID in row["note"] and "not read:" not in row["note"] and not row["sha256"]
    assert "source did not answer" not in err and "INCOMPLETE" not in err


def test_a_copy_with_both_is_said_by_the_failed_read_and_then_by_the_lost_sector(env, recorded, capsys):  # noqa: F811
    """The same of a file whose place on the disk is known."""
    image, at = env / "floppy.img", _where(EWF / "encase6-best.E01", NOTES) // 512
    image.write_bytes(FLOPPY)
    cli.main(["index", str(image)])
    recorded.lost["floppy.img"], recorded.gone["floppy.img"] = [at], [at + 1]
    assert _status("cp", str(image), NOTES, "-o", str(env / "a")) == account.EXIT_STATUS
    row = _rows(env / "a")[NOTES]
    assert row["notes"].startswith("NOT EXPORTED: ") and "acquisition" not in row["notes"] and not row["sha256"]
    recorded.gone.clear()
    assert _status("cp", str(image), NOTES, "-o", str(env / "b")) == 0
    row = _rows(env / "b")[NOTES]
    assert row["not_whole"].startswith("512 of its ") and account.NO_ANSWER not in row["notes"] and row["sha256"]


def test_diff_says_which_side_was_not_read_and_which_has_lost_sectors(env, recorded, capsys):  # noqa: F811
    at = _where(EWF / "encase6-best.E01", NOTES) // 512
    for name in ("a.img", "b.img"):
        (env / name).write_bytes(FLOPPY)
        cli.main(["index", str(env / name)])
    recorded.lost["a.img"], recorded.gone["b.img"] = [at], [at + 1]
    capsys.readouterr()
    assert _status("diff", str(env / "a.img"), str(env / "b.img"), "--hash", "--json") == account.EXIT_STATUS
    row, = json.loads(capsys.readouterr().out)
    assert row["hash"] == ("cannot be told: 512 bytes on side A lie on sectors the acquisition could not read; "
                           f"{account.NOT_READ} on side B")
    assert row["change"] == "undetermined"


def test_a_download_of_a_file_on_a_raid_says_it_or_that_it_is_not_known_yet(server, raid, recorded, tmp_path, monkeypatch):  # noqa: F811
    from urllib.parse import quote, unquote

    from cdexp.gui import server as gui

    source, member, sector = raid
    recorded.lost[member] = [sector]
    cli.main(["case", "open", str(tmp_path / "case")])
    try:
        server.json("POST", "/api/disks", {"name": "r5", "url": source}, expect=201)
        label = server.json("GET", "/api/disks/r5")["volumes"][0]["label"]
        gap, = server.json("GET", vol_url("r5", label, f"entry?path={quote(RANDOM)}"))["never_read"]
        assert gap == {"stream": "", "bytes": None, "said": neverread.NOT_KNOWN}
        got = []
        for ahead in (gui.READ_AHEAD, 0):
            monkeypatch.setattr(gui, "READ_AHEAD", ahead)
            response, body = server.request("GET", vol_url("r5", label, f"download?path={quote(RANDOM)}"))
            got.append((unquote(response.getheader("X-Cdexp-Never-Read")), body))
        assert got[0][0].startswith("up to 512 of the bytes read for it") and got[0][1] == got[1][1] != b""
    finally:
        cli.main(["case", "close"])
    lines = [json.loads(n) for n in (tmp_path / "case" / "examination-record.jsonl").read_text(encoding="utf-8").splitlines()]
    assert sum("up to 512 of the bytes read for it" in json.dumps(n) and "not_whole" in json.dumps(n) for n in lines) == 2


def test_a_file_known_by_the_second_fat_and_partly_never_read_has_both_said(server, env, recorded, capsys):  # noqa: F811
    """The loss first, then the second FAT, wherever both are said."""
    from urllib.parse import unquote

    data = test_fat_damage._fat32()     # F61's two clusters: the link from the one to the other is in the FAT's sector 1
    data[test_fat_damage.FAT1 + 512:test_fat_damage.FAT1 + 1024] = bytes(512)
    image, at, path = env / "both.img", test_fat_damage._cluster(300), "/BIG/F61"
    image.write_bytes(data)
    recorded.lost["both.img"] = [at // 512]
    lost, second = f"488 of its 1000 bytes {SAID}: file bytes 512-999", "the first FAT is damaged at 1 of the 1 links"

    def both(text):
        assert 0 <= text.find(lost) < text.find(second), text

    rows, _ = _hashset(capsys, image)
    row, = [r for r in rows if r["path"] == path]
    both(row["note"])
    assert not row["sha256"]
    assert not cli.main(["stat", str(image), path])
    both(capsys.readouterr().out)
    assert not cli.main(["cat", str(image), path])
    both(capsys.readouterr().err)
    assert _status("cp", image, path, "-o", env / "out") == 0
    row, = _rows(env / "out").values()
    both(row["notes"])
    assert lost in row["not_whole"] and second not in row["not_whole"]
    cli.main(["case", "open", str(env / "case")])
    try:
        with pytest.raises(SystemExit) as refused:
            cli.main(["case", "bookmark", str(image), path, "--hash"])
    finally:
        cli.main(["case", "close"])
    both(str(refused.value))
    server.json("POST", "/api/disks", {"name": "both", "url": str(image)}, expect=201)
    label = next(v["label"] for v in server.json("GET", "/api/disks/both")["volumes"] if v["fs_type"] == "fat")
    job = server.json("POST", vol_url("both", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    entry = server.json("GET", vol_url("both", label, "entry", path=path))
    assert lost in entry["never_read"][0]["said"] and second in entry["entry_note"]
    response, _ = server.request("GET", vol_url("both", label, "download", path=path))
    assert lost in unquote(response.getheader("X-Cdexp-Never-Read"))
    assert response.getheader("X-Cdexp-Second-Fat") == "1 1"


def test_the_guis_own_position_over_a_disk_is_the_disk_itself(env, bad):  # noqa: F811
    """A DiskView gives the image's record as its own: the image under it is no second one to watch, or a file whose
    place is known would be marked for what else was read with it."""
    session = cli.Session(argparse.Namespace(disk=str(bad[0]), volume="auto"))
    try:
        row, view = session.index.lookup_all(NOTES)[0], DiskView(session.disk)
        look = neverread.Look(session.volume, view, row)
        assert look.gap and not look.gap.watched and not look.pending and not look._watched
        assert neverread._beneath(view) == neverread._beneath(session.disk) == [session.disk]
    finally:
        session.close()


def test_an_image_with_no_record_is_looked_through_once_and_nothing_is_watched(env, monkeypatch):  # noqa: F811
    image = env / "floppy.img"
    image.write_bytes(FLOPPY)
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    walks, held = [], neverread._reached
    monkeypatch.setattr(neverread, "_reached", lambda *args: walks.append(1) or held(*args))
    monkeypatch.setattr(files, "placed", lambda *args, **kwargs: pytest.fail("no place is asked for"))
    try:
        for row in session.index.db.execute("SELECT * FROM entries WHERE kind = 'file'").fetchall():
            look = neverread.Look(session.volume, session.disk, row)
            assert not look.pending and look.gap is None
        assert walks == [1]
    finally:
        session.close()


def test_the_recovery_commands_count_from_the_same_record():
    disk = SimpleNamespace(size=10_000, sector_size=512, unread_sectors=lambda o, n: [(2, 2), (3, 2), (19, 9)])
    session = SimpleNamespace(disk=disk, volume=SimpleNamespace(offset=1000, is_contiguous=True))
    assert ops.unread_ranges(disk, 0, 10_000) == [(1024, 1536), (9728, 272)]
    assert ops.unread_in_runs(session, [(0, 100), (None, 5), (1000, 1000)]) == 76 + 560
    assert ops.unread_in_runs(SimpleNamespace(disk=object(), volume=session.volume), [(0, 1)]) is None


class _Members(AlignedStream):
    """A RAID's stream, over an image with a record."""

    def __init__(self, image):
        super().__init__(image.size, 4096)
        self.image = image

    def _read(self, offset, length):
        self.image.seek(offset)
        return self.image.read(length)


@pytest.fixture
def lossy(tmp_path, recorded):
    path = tmp_path / "member.img"
    path.write_bytes(bytes(range(256)) * 256)
    recorded.lost["member.img"] = [9]           # bytes 4608 to 5119
    return Recorded(str(path))


def _looked(disk, volume, read, meanwhile=lambda: None):
    look = neverread.Look(volume, disk, None, before_recall=True)       # (whose place is never asked for)
    neverread._ready(volume)
    meanwhile()
    look.during(read)
    return look.gap


def _aside(work):
    """`work`, done by another thread, which looks at no file."""
    thread = threading.Thread(target=work)
    thread.start()
    thread.join(10)
    assert not thread.is_alive()


def test_a_block_another_volume_kept_tells_of_its_lost_sectors_too(lossy):
    """Volumes on one RAID share its stream, and the GUI reads each under a lock of its own: another can have read the
    block at any moment before this file is."""
    stream = _Members(lossy)
    one, two = (SimpleNamespace(fh=RangeStream(stream, at, 16384, align=512), fs=None) for at in (0, 4096))

    def other():
        two.fh.seek(1024)
        assert len(two.fh.read(100)) == 100

    def mine():
        one.fh.seek(4096 + 2048)                # of the same block of 4096, not of its lost sector
        assert len(one.fh.read(100)) == 100

    for meanwhile in (lambda: None, lambda: _aside(other), lambda: _aside(other)):
        gap = _looked(stream, one, mine, meanwhile)
        assert gap is not None and gap.bytes == 512 and list(gap.spots) == [(None, 4608, 512)]
    one.fh.seek(8192)
    assert _looked(stream, one, lambda: one.fh.read(100)) is None      # another block, and nothing of the one before


def test_a_block_kept_before_any_file_was_looked_at_is_read_again(lossy):
    stream = _Members(lossy)
    stream.seek(4096 + 10)
    assert stream.read(10) and stream._buf
    volume = SimpleNamespace(fh=stream, fs=None)
    stream.seek(4096 + 10)
    assert _looked(stream, volume, lambda: stream.read(10)).bytes == 512


def test_a_file_systems_cache_is_each_looked_at_files_own(lossy):
    """What is in it may read more later, so it is not shared between files; nor is it emptied under another's read."""
    class Reader:
        def __init__(self):
            self.node = lru_cache(8)(self.node)
            self.made = 0

        def node(self, at):
            self.made += 1
            lossy.seek(at)
            return lossy.read(16)

    fs = Reader()
    old = fs.node
    volume = SimpleNamespace(fh=lossy, fs=fs)
    old(4608)
    for _ in range(2):
        assert _looked(lossy, volume, lambda: (fs.node(4608), fs.node(4608))).bytes == 16
    assert fs.made == 3                         # once for each file, twice asked for or not
    old(4608 + 16)                              # as a read under way does, that had the old one
    fs.node(4608), fs.node(4608)
    assert fs.made == 5 and fs.node is not old and fs.node.cache_info().hits == 1
    assert _looked(lossy, volume, lambda: fs.node(4608 + 16)).bytes == 16


def test_what_is_made_from_kept_blocks_tells_what_they_were_made_from(lossy):
    keeper, inner = SimpleNamespace(), SimpleNamespace()
    volume = SimpleNamespace(fh=lossy, fs=None)
    with neverread.making(inner, 1):
        lossy.seek(4608)
        lossy.read(512)
    with neverread.making(keeper, "x"):         # as one image inside another, neither read for a file yet
        neverread.again(inner, 1)
    assert _looked(lossy, volume, lambda: neverread.again(keeper, "x")).bytes == 512
    assert _looked(lossy, volume, lambda: neverread.again(keeper, "y")) is None


def test_what_is_remembered_of_kept_things_is_bounded_and_never_less(lossy, monkeypatch):
    monkeypatch.setattr(neverread, "KEPT_THINGS", 3)
    made = neverread._MadeFrom()
    for i in range(100):
        made.add("many", lossy, i * 1000, 10)
    assert len(made.of("many")) == neverread.MADE_FROM
    held = made.of("many")
    assert all(any(at <= i * 1000 and i * 1000 + 10 <= at + n for _, at, n in held) for i in range(100))
    for key in range(50):
        made.add(key, lossy, key, 1)
        made.add(key, lossy, key, 1)
    assert len(made.reads) == 3 and len(made.rest) <= neverread.MADE_FROM
    assert all(any(at <= key < at + n for _, at, n in made.of(key)) for key in range(50))


def _qcow2() -> bytes:
    """FLOPPY as a qcow2 of compressed clusters."""
    cluster = 65536
    table, data, first = [], bytearray(), 4 * cluster
    for i in range(0, len(FLOPPY), cluster):
        engine = zlib.compressobj(9, zlib.DEFLATED, -12)
        packed = engine.compress(FLOPPY[i:i + cluster].ljust(cluster, b"\0")) + engine.flush()
        where = first + len(data)
        table.append(1 << 62 | (where % 512 + len(packed) - 1) // 512 << 54 | where)
        data += packed
    data += bytes(-len(data) % cluster)
    head = struct.pack(">4sIQIIQIIQQIIQ", b"QFI\xfb", 2, 0, 0, 16, len(FLOPPY), 0, 1, cluster, 0, 0, 0, 0)
    return (head.ljust(cluster, b"\0") + struct.pack(">Q", 1 << 63 | 2 * cluster).ljust(cluster, b"\0")
            + struct.pack(f">{len(table)}Q", *table).ljust(2 * cluster, b"\0") + data)


def _kept_by(kind, folder):
    """(the bytes of an image whose reader keeps what it unpacks or looks up, how to open it)."""
    import tarfile

    import test_aff
    import test_vmdk
    import test_vmdk_esxi
    import vmdkwriter
    from cdexp import aff, ewf2, udif, vmdk

    def of(tar, name):
        with tarfile.open(FIX / tar) as sets:
            return next(sets.extractfile(m).read() for m in sets if m.name.endswith(name))

    def unchecked(fh):              # as EnCase writes a chunk with neither compression nor checksum: none of ours is one
        disk = ewf2.Ewf2Disk([fh], ["in"])
        disk.chunks = [replace(c, checksummed=c.compressed) for c in disk.chunks]
        return disk

    if kind == "sesparse":
        test_vmdk_esxi._sesparse(folder, bytes(8 << 20), {n: bytes([n + 1]) * 4096 for n in range(20)})
    return {
        "e01": lambda: ((EWF / "encase6-best.E01").read_bytes(), lambda fh: ewf.EwfDisk([fh], ["in"])),
        "ex01": lambda: (of("ex01-sets.tar.gz", "stored.Ex01"), lambda fh: ewf2.Ewf2Disk([fh], ["in"])),
        "ex01-unchecked": lambda: (of("ex01-sets.tar.gz", "stored.Ex01"), unchecked),
        "aff": lambda: (test_aff._image()[0], lambda fh: aff.AffDisk(fh, "in")),
        "aff4": lambda: (of("aff4-sets.tar.gz", "zlib.aff4"), lambda fh: aff4.Aff4Disk(fh, "in")),
        "dmg": lambda: ((FIX / "dmg-hfs-zlib.dmg").read_bytes(), udif.UdifDisk),
        "qcow2": lambda: (_qcow2(), qcow.QcowDisk),
        "vmdk": lambda: (vmdkwriter.monolithic_sparse(test_vmdk._disk()), vmdk.VmdkDisk),
        "vmdk-compressed": lambda: (vmdkwriter.stream_optimized(test_vmdk._disk()), vmdk.VmdkDisk),
        "sesparse": lambda: ((folder / "snap-sesparse.vmdk").read_bytes(), vmdk.SeSparseDisk),
    }[kind]()


@pytest.mark.parametrize("kind", ["e01", "ex01", "ex01-unchecked", "aff", "aff4", "dmg", "qcow2", "vmdk", "vmdk-compressed", "sesparse"])
def test_a_second_file_in_a_kept_block_of_an_inner_image_has_the_same_said(tmp_path, recorded, kind):
    """An image inside another keeps what it unpacks and its tables: only the first of two files in one block asked the
    outer image for it, and the second was hashed as if nothing were lost."""
    data, opened = _kept_by(kind, tmp_path)
    path = tmp_path / "outer.img"
    path.write_bytes(data)
    recorded.lost["outer.img"] = range(len(data) // 512 + 1)         # every sector
    disk, said = opened(Recorded(str(path))), 0

    def looked(disk, at):
        found = []

        def read():
            disk.seek(at)
            found.append(disk.read(10))

        gap = _looked(disk, SimpleNamespace(fh=disk, fs=None), read)
        return found, gap and gap.said()

    for at in range(0, min(disk.size, 8 << 20), 32768):
        fresh = opened(Recorded(str(path)))         # which has kept nothing but what opening it did
        first, second, alone = looked(disk, at), looked(disk, at), looked(fresh, at)
        fresh.close()
        assert first == second == alone
        said += first[1] is not None
    assert said
    disk.close()


def test_a_view_of_a_disk_hears_of_the_same_images(tmp_path):
    """The GUI's view passes on what it has not itself: the disk's kept list, asked for through it, had the view in the
    disk's place, and a file whose place is not known went unmarked (a commit security review, 2026-12-24)."""
    path = tmp_path / "lost.E01"
    with_errors(Path(__file__).parent / "fixtures" / "ewf" / "encase6-best.E01", path, [(0, 3)])
    for order in ("dv", "vd"):                      # whichever is asked first
        disk = cli.open_any(str(path))
        view = DiskView(disk)
        for asked in (disk if which == "d" else view for which in order * 2):
            assert [at is disk for at in neverread._beneath(asked)] == [True]
            asked.seek(0)
            gap = _looked(asked, SimpleNamespace(fh=asked, fs=None), lambda: asked.read(512))
            assert gap is not None and gap.bytes >= 512
        disk.close()


@pytest.mark.parametrize("over", ["disk", "stream"])
def test_a_file_looked_at_leaves_nothing_that_holds_itself(tmp_path, recorded, close_opened, over):
    """An image dropped without close() was kept, and its file open, until the garbage collector ran: on Windows such a
    file cannot be deleted (found there, 2026-12-24)."""
    import gc
    import weakref

    from dissect.util.stream import RangeStream

    (tmp_path / "outer.img").write_bytes(bytes(1 << 16))
    recorded.lost["outer.img"] = range(3)

    def looked_at():
        disk = Recorded(str(tmp_path / "outer.img"))
        fh = disk if over == "disk" else RangeStream(disk, 0, 1 << 16)
        volume, said = SimpleNamespace(fh=fh, fs=None), []
        for _ in range(2):
            fh.seek(100)
            said.append(_looked(disk, volume, lambda: fh.read(10)).bytes)
        disk.close()            # (only so that no warning says it was not: what is asked is whether it is let go)
        return said, weakref.ref(disk), weakref.ref(fh)

    gc.collect()
    gc.disable()
    try:
        said, disk, fh = looked_at()
        close_opened.clear()        # (conftest's list of what a test opened holds the disk too)
        assert said[0] == said[1] >= 10 and disk() is None and fh() is None
    finally:
        gc.enable()


def test_an_aff4s_kept_index_tells_of_its_lost_sectors(tmp_path, recorded):
    data, opened = _kept_by("aff4", tmp_path)
    (tmp_path / "outer.img").write_bytes(data)
    recorded.lost["outer.img"] = range(len(data) // 512 + 1)
    disk = opened(Recorded(str(tmp_path / "outer.img")))
    volume = SimpleNamespace(fh=disk, fs=None)
    disk.read(1 << 20)
    (key, reads), *_ = ((k, r) for k, r in vars(disk)["cdexp_made_from"].reads.items() if k[0] == "index")
    assert disk._index_get(key[1]) is not None and reads
    gap = _looked(disk, volume, lambda: disk._index_get(key[1]))
    assert gap.bytes >= sum(n for _, _, n in reads)
    disk.close()


def test_a_vhdxs_kept_bitmap_tells_of_its_lost_sectors_again(lossy):
    from cdexp import vhdx

    def read_at(at, n):
        lossy.seek(4096)
        return lossy.read(4096)

    disk = SimpleNamespace(chunk_ratio=1, bat=[0, 1 << 20 | vhdx.SB_PRESENT], lock=threading.Lock(), _bitmaps={},
                           overlay=SimpleNamespace(read_at=read_at))
    volume = SimpleNamespace(fh=lossy, fs=None)
    for _ in range(2):
        assert _looked(lossy, volume, lambda: vhdx.VhdxDisk._bitmap(disk, 0)).bytes == 512
    disk.overlay = None                         # (the second came from memory)
    assert vhdx.VhdxDisk._bitmap(disk, 0)
