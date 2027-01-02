"""Deleted FAT entries (cdexp/fatdeleted.py): 0xE5 entries and deleted directories in the index, their contents read
from free contiguous clusters, FAT32's cleared high cluster bits, and orphaned directories (cdexp fat-orphans).

The volumes are Windows 11's own (tests/fixtures/make-fat-deleted-windows.ps1, make-fat-orphan-windows.ps1): files
deleted by Windows after their data was flushed, a FAT32 image kept before the deletions too, and a directory left
with no parent when Windows reused its parent's cluster."""

import json
import re
import struct
import types
import tarfile
from pathlib import Path

import pytest

from cdexp import bounded, cli, fatdeleted, files, validation
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"
LONG = b"deleted contents " * 1000


@pytest.fixture(scope="module")
def windows(tmp_path_factory):
    folder = tmp_path_factory.mktemp("fatdel")
    with tarfile.open(FIXTURES / "fat-deleted-windows.tar.xz") as tar:
        tar.extractall(folder, filter="data")
    return folder


def _out(capsysbinary) -> str:
    return capsysbinary.readouterr().out.decode()


def _err(capsysbinary) -> str:
    return capsysbinary.readouterr().err.decode()


def _paths(capsysbinary, image) -> set:
    cli.main(["find", "--deleted-only", str(image), "*"])
    return {line.split("  /", 1)[1].rsplit("  @", 1)[0] for line in _out(capsysbinary).splitlines() if "  /" in line}


def _cat(image, path, capsysbinary) -> bytes:
    cli.main(["cat", str(image), path])
    return capsysbinary.readouterr().out


def test_windows_fat16_deletions(env, windows, capsysbinary, record_property):
    image = windows / "windel-FAT.vhd"
    want = {"A long deleted name.txt", "?HORT.TXT", "?ower.txt", "Gone dir", "Gone dir/B.TXT", "Gone dir/inner file.txt"}
    found = _paths(capsysbinary, image)
    validation.record(record_property, "deleted names found against the names Windows deleted", want, found)
    assert found == want
    assert _cat(image, "/A long deleted name.txt", capsysbinary) == LONG
    assert _cat(image, "/?HORT.TXT", capsysbinary) == b"short"
    assert _cat(image, "/?ower.txt", capsysbinary) == b"lower"          # lower case kept from DIR_NTRes
    assert _cat(image, "/Gone dir/inner file.txt", capsysbinary) == b"inside"
    cli.main(["stat", str(image), "/A long deleted name.txt"])
    out = _out(capsysbinary)
    assert "ALONGD~1.TXT (first character from the long name, checked by its checksum)" in out
    assert "long name entries: checksum matched" in out and "contiguous run" in out
    cli.main(["stat", str(image), "/?HORT.TXT"])
    assert "?HORT.TXT (first character lost)" in _out(capsysbinary)


def test_windows_clears_fat32s_high_cluster_bits(env, windows, capsysbinary):
    before = (windows / "windel-FAT32-before.vhd").read_bytes()
    after = (windows / "windel-FAT32.vhd").read_bytes()
    at = before.find(b"LONGD~1TXT") - 1
    assert before[at] == ord("A") and after[at] == 0xE5
    assert struct.unpack_from("<HH", before, at + 20)[0] == 1 and struct.unpack_from("<H", after, at + 20)[0] == 0
    image = windows / "windel-FAT32.vhd"
    part = struct.unpack_from("<I", after, 446 + 8)[0] * 512
    bps, spc, reserved, nfats = struct.unpack_from("<HBHB", after, part + 11)
    fat_size, = struct.unpack_from("<I", after, part + 36)
    offset = (reserved + nfats * fat_size) * bps + (81927 - 2) * bps * spc
    cli.main(["read", "-v", "0", str(image), str(offset), str(len(LONG))])
    assert capsysbinary.readouterr().out == LONG         # the second candidate holds it: the place 'before' named
    # It starts at 16391 or 81927. 16391 is blank (never written on this new disk): 81927 is inferred, and said so.
    assert _cat(image, "/A long deleted name.txt", capsysbinary) == LONG
    cli.main(["stat", str(image), "/A long deleted name.txt"])
    out = _out(capsysbinary)
    assert "candidates 16391, 81927" in out and "inferred: the only one of 2 candidates" in out and "1 only zeros" in out
    # A deleted directory's own "." entry keeps all 32 bits: its contents are found.
    assert _cat(image, "/Gone dir/inner file.txt", capsysbinary) == b"inside"
    cli.main(["stat", str(image), "/Gone dir"])
    assert "its own \".\" entry, which keeps all 32 bits" in _out(capsysbinary)


def test_orphaned_directory(env, windows, capsysbinary):
    image = windows / "winorph.vhd"
    assert _paths(capsysbinary, image) == {"Parent folder"}     # its cluster is in use again: nothing below it reachable
    cli.main(["fat-orphans", "--format", "json", str(image)])
    rows = [json.loads(line) for line in _out(capsysbinary).splitlines()]
    assert [r["name"] for r in rows] == ["", "secret notes.txt"]
    assert all(r["directory"] == "orphan@5" and r["parent"] == "/Parent folder (deleted)" for r in rows)
    assert rows[0]["name_from"].startswith("unrecoverable")     # the parent's listing that named it is gone
    secret = rows[1]
    assert secret["contents"] == fatdeleted.READABLE and secret["size"] == 12 and secret["name_from"] == "long name"
    import hashlib

    assert secret["sha256"] == hashlib.sha256(b"child secret").hexdigest() and secret["file_type"] == "text"
    assert secret["data_runs"] == f"{secret['data_offset']}+12"
    data = image.read_bytes()                     # its contents, where the entry says, while that cluster is free
    part = struct.unpack_from("<I", data, 446 + 8)[0] * 512
    bps, spc, reserved, nfats, root_entries, _, _, fat_size = struct.unpack_from("<HBHBHHBH", data, part + 11)
    first_data = (reserved + nfats * fat_size) * bps + root_entries * 32
    cli.main(["read", "-v", "0", str(image), str(first_data + (secret["first_cluster"] - 2) * bps * spc), "12"])
    assert capsysbinary.readouterr().out == b"child secret"


def _lfn(name: str, checksum: int, order: int) -> bytes:
    chars = (name.encode("utf-16-le") + b"\x00\x00" + b"\xff\xff" * 13)[:26]
    return bytes([order]) + chars[:10] + b"\x0f\x00" + bytes([checksum]) + chars[10:22] + b"\x00\x00" + chars[22:26]


def _short(name11: bytes, first=0xE5) -> bytes:
    return bytes([first]) + name11[1:] + b"\x20" + bytes(20)


def test_long_name_recovery_rules():
    name11 = b"REPORT~1DOC"
    good = fatdeleted.short_checksum(name11)
    slot = _short(name11)
    found = fatdeleted.recover_name(slot, [b"\xe5" + _lfn("report.doc", good, 0x41)[1:]], kept=False)
    assert found["long_name"] == "report.doc" and found["first_char"] == "R" and \
        found["first_char_status"] == "from the long name, checked by its checksum"
    wrong = fatdeleted.recover_name(slot, [b"\xe5" + _lfn("other.doc", good ^ 0x55, 0x41)[1:]], kept=False)
    assert "may be another entry's long name" in wrong["long_name_status"] and wrong["first_char"] is None
    kept = fatdeleted.recover_name(_short(name11, first=ord("R")), [_lfn("other.doc", good ^ 0x55, 0x41)], kept=True)
    assert kept["long_name"] is None and "does not match" in kept["long_name_status"]
    thirteen, basis = "abcdefghijklm", b"ABCDEF~1   "                # fills its piece: no terminator written
    sum13 = fatdeleted.short_checksum(basis)
    full = fatdeleted.recover_name(_short(basis), [b"\xe5" + _lfn(thirteen, sum13, 0x41)[1:13] + bytes([sum13]) +
                                                   thirteen.encode("utf-16-le")[10:22] + b"\x00\x00" +
                                                   thirteen.encode("utf-16-le")[22:26]], kept=False)
    assert full["long_name"] == thirteen and "may be missing" in full["long_name_status"]
    alone = fatdeleted.recover_name(slot, [], kept=False)
    assert alone == {"long_name": None, "long_name_status": "none", "first_char": None, "first_byte": None, "first_char_status": "lost"}


def test_an_older_fat_index_is_rebuilt(env, windows, capsysbinary):
    from cdexp.index import open_index

    image = windows / "windel-FAT.vhd"
    cli.main(["index", str(image)])
    capsysbinary.readouterr()
    path = next(Path(cli.CACHE).rglob("index-0.sqlite"))
    index = open_index(path)
    assert index.complete
    index.db.execute("DELETE FROM meta WHERE key = 'fat_reader'")
    index.db.commit()
    assert not index.complete                                   # built before deleted entries were indexed


def test_gui_recovery_fields_and_the_orphan_analysis(server, windows):
    server.json("POST", "/api/disks", {"name": "w", "url": str(windows / "windel-FAT32.vhd")}, expect=201)
    job = server.json("POST", vol_url("w", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    entry = server.json("GET", vol_url("w", "0", "entry", path="/A long deleted name.txt"))
    recovery = entry["fat_recovery"]
    assert entry["deleted"] and recovery["short_name"] == "ALONGD~1.TXT" and recovery["cluster"] == 81927
    assert recovery["cluster_candidates"] == [16391, 81927] and recovery["contents"] == fatdeleted.READABLE
    assert recovery["cluster_from"].startswith("inferred: the only one of 2 candidates")
    response, raw = server.request("GET", vol_url("w", "0", "download", path="/A long deleted name.txt"))
    assert response.status == 200 and raw == LONG
    count, used = map(int, response.getheader("X-Cdexp-Recovery").split())      # read only while its clusters are free
    assert count >= 1 and used == 0
    server.json("POST", "/api/disks", {"name": "o", "url": str(windows / "winorph.vhd")}, expect=201)
    job = server.json("POST", vol_url("o", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    job = server.json("POST", vol_url("o", "0", "analysis/fat-orphans"), {}, expect=202)["job"]
    done = server.wait_job(job["id"])
    assert done["status"] == "done", done
    page = server.json("GET", f"/api/jobs/{job['id']}/result")
    assert [r["name"] for r in page["rows"]] == ["", "secret notes.txt"]
    response, raw = server.request("POST", vol_url("w", "0", "analysis/fat-orphans"), {})
    assert response.status == 202
    info = server.json("GET", "/api/info")
    assert {"fat-deleted", "fat-orphans"} <= set(info["features"])


def test_analyses_run_on_a_volume_at_an_offset(server, windows, tmp_path):
    """A FAT volume the partition table does not list (at:OFFSET) gets FAT's analyses (the kind check read the
    partition list, where at: volumes are not, and refused it)."""
    data = (windows / "winorph.vhd").read_bytes()
    start = struct.unpack_from("<I", data, 446 + 8)[0] * 512
    hidden = tmp_path / "hidden.img"
    hidden.write_bytes(bytes(1 << 20) + data[start:])
    server.json("POST", "/api/disks", {"name": "h", "url": str(hidden)}, expect=201)
    label = "at:1048576"
    job = server.json("POST", vol_url("h", label, "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    job = server.json("POST", vol_url("h", label, "analysis/fat-orphans"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    assert [r["name"] for r in server.json("GET", f"/api/jobs/{job['id']}/result")["rows"]] == ["", "secret notes.txt"]
    response, raw = server.request("POST", vol_url("h", label, "analysis/mlog"), {})
    assert response.status == 400 and b"ReFS" in raw


def test_fat_times_do_not_depend_on_the_machines_zone(env, windows, tmp_path, capsysbinary):
    """FAT records local times with no zone. They are kept as that wall clock (as if UTC), whatever the zone of the
    machine indexing them: dissect.fat's naive datetimes were read in it, so the same image gave other times on
    another machine. Each zone's index is built in its own process (TZ in POSIX form, which Windows' C runtime reads
    too: time.tzset is not on Windows), which also says its own zone took."""
    import json
    import os
    import subprocess
    import sys
    from datetime import datetime, timezone

    from cdexp.gui.state import entry_json
    from cdexp.index import open_index

    image = windows / "windel-FAT.vhd"
    data = image.read_bytes()
    entry = data.find(b"KEEP    TXT")
    wtime, wdate = struct.unpack_from("<HH", data, entry + 22)
    wall = datetime(1980 + (wdate >> 9), (wdate >> 5) & 15, wdate & 31, wtime >> 11, (wtime >> 5) & 63,
                    (wtime & 31) * 2, tzinfo=timezone.utc)
    build = ("import json, sys, time\n"
             "from cdexp.blob import LocalDisk\nfrom cdexp.disk import get_volume\n"
             "from cdexp.index import build_index, open_index\n"
             "build_index(get_volume(LocalDisk(sys.argv[1]), '0'), None, sys.argv[2], log=lambda *_: None)\n"
             "print(json.dumps([time.localtime(0).tm_hour, open_index(sys.argv[2]).lookup('/keep.txt')['mtime']]))\n")
    seen, hours = [], []
    for zone in ("PST8PDT", "JST-9"):
        db = tmp_path / f"fat-times-{zone}.sqlite"
        done = subprocess.run([sys.executable, "-c", build, str(image), str(db)], capture_output=True, text=True,
                              env={**os.environ, "TZ": zone}, cwd=Path(__file__).parent.parent, check=True)
        hour, mtime = json.loads(done.stdout)
        hours.append(hour)
        seen.append(mtime)
    assert hours == [16, 9]                     # 1970-01-01 00:00 UTC in each zone: the zone did change
    assert seen[0] == seen[1] == int(wall.timestamp()) * 1_000_000_000
    row = open_index(db).lookup("/keep.txt")
    assert entry_json(row, "fat")["local_times"] is True
    cli.main(["stat", str(image), "/keep.txt"])
    assert "FAT records the writer's local time with no zone" in capsysbinary.readouterr().out.decode()


def test_nested_orphans_are_named_and_the_search_is_counted(env, windows, tmp_path, capsysbinary):
    """An orphan another orphan lists gets its name and path from that listing (rm#2's orphan@4 is "design" in
    orphan@3); and every run says how much it searched (MCP round 10). The nesting is added to Windows' own orphan:
    a directory cluster in a free cluster, named from a free slot of orphan@5's listing."""
    import argparse
    import shutil
    import struct

    image = tmp_path / "nested.vhd"
    shutil.copy(windows / "winorph.vhd", image)
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    fs, base = session.volume.fs, session.volume.offset
    inner = next(c for c in fatdeleted.free_clusters(fs) if c > 20)
    listing_at = fatdeleted.cluster_offset(fs, 5)
    fs.fh.seek(listing_at)
    listing = fs.fh.read(fs.cluster_size)
    slot = next(i for i in range(0, len(listing), 32) if listing[i] == 0)
    inner_at = fatdeleted.cluster_offset(fs, inner)
    session.close()

    def entry(name: bytes, cluster: int) -> bytes:
        raw = bytearray(32)
        raw[0:11], raw[11] = name, 0x10
        struct.pack_into("<H", raw, 20, cluster >> 16)
        struct.pack_into("<H", raw, 26, cluster & 0xFFFF)
        return bytes(raw)
    with open(image, "r+b") as f:
        f.seek(base + inner_at)
        f.write(entry(b".          ", inner) + entry(b"..         ", 5) + entry(b"NOTES   TXT", 0)[:11] + b"\x20"
                + bytes(20))
        f.seek(base + listing_at + slot)
        f.write(entry(b"INNER      ", inner))
    cli.main(["fat-orphans", "--format", "json", str(image)])
    out = capsysbinary.readouterr()
    rows = [json.loads(line) for line in out.out.decode().splitlines()]
    top = next(r for r in rows if r["directory"] == "orphan@5" and r["name"] == "")
    assert top["path"] == "/Parent folder (deleted)/(orphan@5: name lost)" and top["name_from"].startswith("unrecoverable")
    # INNER is one row: its entry in orphan@5's listing (its own orphan@N row was a second one; MCP round 22)
    (named,) = [r for r in rows if r["kind"] == "dir" and r["name"] == "INNER"]
    assert named["directory"] == "orphan@5" and named["path"] == "/Parent folder (deleted)/(orphan@5: name lost)/INNER"
    assert named["contents"] == f"directory of 1 entry, listed as the rows of orphan@{inner}"
    # an unnamed orphan's own row: its entry count, and its times from its "." entry (round r1205)
    own = sum(1 for r in rows if r["directory"] == "orphan@5" and r["name"])
    # pointing to its rows, its folders counted (the MCP server's round r1221: matched by decoding its bytes)
    folders = sum(1 for r in rows if r["directory"] == "orphan@5" and r["name"] and r["kind"] == "dir")
    assert folders and top["contents"] == (f"directory of {own} entries ({folders} of them folders), listed as the "
                                           f"rows of orphan@5") and top["name_from"].endswith("times from its own \".\" entry")
    assert top["created"] and top["modified"] and not top["created"].endswith("Z")       # FAT's local clock
    assert len({r["path"] for r in rows}) == len(rows)                     # no path twice
    notes = next(r for r in rows if r["directory"] == f"orphan@{inner}" and r["name"] == "NOTES.TXT")
    assert notes["path"] == named["path"] + "/NOTES.TXT"
    assert next(r for r in rows if r["name"] == "secret notes.txt")["path"] == top["path"] + "/secret notes.txt"
    assert b"searched " in out.err and b"marks free; 2 begin a directory" in out.err
    # the count against the rows: one orphan with a row of its own, one named by it (the MCP server's round r1218:
    # "7 orphaned directories" beside 2 header rows, reconciled by hand)
    assert b"2 orphaned directories (deleted, and named by no directory still on the volume): 1 with a row each of " \
           b"its own (name empty), 1 named by one of those" in b" ".join(out.err.split())


def test_an_overwritten_fat_is_named_and_searched(env, windows, tmp_path, capsysbinary):
    """Entries holding values no FAT writes are counted, searched and set against FSInfo's free count (MCP round 11:
    on rm#2, partition 0's boot sector overwrote the earlier FAT32's first FAT from cluster 9472, so fat-orphans
    counted 313 fewer free clusters than FSInfo with nothing to say why). Here eight free clusters' entries get such
    values, and one of those clusters holds a deleted directory's "." and ".." entries."""
    import argparse
    import shutil

    image = tmp_path / "overwritten.vhd"
    shutil.copy(windows / "windel-FAT32.vhd", image)
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    fs, base = session.volume.fs, session.volume.offset
    before = fatdeleted.census(fs)
    fsinfo = fatdeleted.fsinfo_free(fs)
    free = [c for c in fatdeleted.free_clusters(fs) if c > 100][:8]
    fat_at = fs.bpb.BPB_RsvdSecCnt * fs.sector_size
    hidden_at = fatdeleted.cluster_offset(fs, free[3])
    session.close()
    assert fsinfo == before["free"] and before["impossible"] == 0 and before["copies_differ"] == 0

    def entry(name: bytes, cluster: int) -> bytes:
        raw = bytearray(32)
        raw[0:11], raw[11] = name, 0x10
        struct.pack_into("<H", raw, 20, cluster >> 16)
        struct.pack_into("<H", raw, 26, cluster & 0xFFFF)
        return bytes(raw)
    with open(image, "r+b") as f:
        for c in free:
            f.seek(base + fat_at + 4 * c)
            f.write(struct.pack("<I", 0x0ABCDEF0))        # past the last cluster, below the bad mark
        f.seek(base + hidden_at)
        f.write(entry(b".          ", free[3]) + entry(b"..         ", 0) + entry(b"KEPT    TXT", 0)[:11] + b"\x20"
                + bytes(20))
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    after = fatdeleted.census(session.volume.fs)
    session.close()
    assert (after["free"], after["impossible"]) == (before["free"] - 8, 8)
    assert (after["impossible_first"], after["impossible_last"], after["copies_differ"]) == (free[0], free[-1], 8)
    cli.main(["fat-orphans", "--format", "json", str(image)])
    out = capsysbinary.readouterr()
    rows = [json.loads(line) for line in out.out.decode().splitlines()]
    assert any(r["directory"] == f"orphan@{free[3]}" and r["name"] == "KEPT.TXT" for r in rows)
    err = out.err.decode()
    assert f"the {before['free'] - 8} the first FAT marks free and the 8 whose entries hold impossible values" in err
    assert f"8 FAT entries (clusters {free[0]} to {free[-1]}) hold values no FAT writes" in err
    assert f"FSInfo says {fsinfo} clusters are free, the first FAT {fsinfo - 8}: the FAT has 8 fewer; the 8 " \
           f"overwritten entries account for 8 of them\n" in err
    assert "the second FAT differs from the first in 8 entries" in err


def test_a_quick_format_is_said_where_the_root_holds_nothing(env, windows, tmp_path, capsysbinary):
    """The cdexp MCP server's round 28: say "reformatted" where that holds. Windows deleted winorph.vhd's folders, and
    its root still holds their entries, marked deleted: no such note. A quick format of it (both FATs and the root
    rewritten empty, the data area left alone, as Format /Q does) leaves the same orphan with nothing in the tree: the
    note says what a quick format leaves, as consistent with it, not proof."""
    import shutil

    from cdexp.disk import volumes

    def err(image):
        cli.main(["fat-orphans", "--format", "json", str(image)])
        return capsysbinary.readouterr().err.decode()
    assert "quick format" not in err(windows / "winorph.vhd")
    copy = tmp_path / "formatted.vhd"
    shutil.copyfile(windows / "winorph.vhd", copy)
    disk = cli.open_any(str(copy))
    try:
        base = next(v.offset for v in volumes(disk) if v.fs_type == "fat")
    finally:
        disk.close()
    with open(copy, "r+b") as fh:
        fh.seek(base)
        boot = fh.read(512)
        sector, = struct.unpack_from("<H", boot, 11)
        reserved, fats, root_entries, _total16, _media, fat_sectors = struct.unpack_from("<HBHHBH", boot, 14)
        for number in range(fats):                      # each FAT: the two reserved entries kept, the rest free
            at = base + (reserved + number * fat_sectors) * sector
            fh.seek(at)
            head = fh.read(4)
            fh.seek(at)
            fh.write(head + bytes(fat_sectors * sector - 4))
        fh.seek(base + (reserved + fats * fat_sectors) * sector)
        fh.write(bytes(root_entries * 32))               # an empty root
    said = err(copy)
    assert "what a quick format leaves" in said and "Consistent with the volume reformatted, not proof" in said
    # and as fields, not only words (the MCP server's round r1220: a 1,500-character paragraph of counts and caveats)
    import argparse
    import types as _types

    from cdexp import ops
    from cdexp.gui.analysis import KINDS

    def summary(image):
        session = cli.Session(argparse.Namespace(disk=str(image), volume="auto", rebuild=False))
        try:
            result = ops.run_fat_orphans(session, _types.SimpleNamespace(**KINDS["fat-orphans"][1]), lambda m: None)
            list(result.rows)
            return result.summary
        finally:
            session.close()
    after, before = summary(copy), summary(windows / "winorph.vhd")
    assert after["consistent_with_quick_format"] is True and before["consistent_with_quick_format"] is False
    assert (after["live_entries"], after["deleted_entries"]) == (0, 0) and before["deleted_entries"] > 0
    assert after["orphans_with_own_row"] + after["orphans_named_by_another"] == after["orphaned_directories"]
    # an empty volume with no orphans either is not called a quick format: nothing of earlier files is left
    blank = tmp_path / "blank.vhd"
    shutil.copyfile(copy, blank)
    disk = cli.open_any(str(blank))
    try:
        size = next(v.size for v in volumes(disk) if v.fs_type == "fat")
    finally:
        disk.close()
    data = base + (reserved + fats * fat_sectors) * sector + root_entries * 32
    with open(blank, "r+b") as fh:
        fh.seek(data)
        fh.write(bytes(base + size - data))             # the data area zeroed: no directory left in it
    empty = summary(blank)
    assert empty["orphaned_directories"] == 0 and empty["consistent_with_quick_format"] is False


@pytest.fixture(scope="module")
def long_folder(tmp_path_factory):
    """winorph-long.vhd (make-fat-orphan-long-windows.ps1): Windows 11 deleted "Parent folder", whose "Child folder"
    held 20 empty files with long names and one with contents: 64 entries in clusters 6 and 8 to 12 of 512 bytes,
    with p.txt's data in cluster 7 between them."""

    path = tmp_path_factory.mktemp("fatlong") / "winorph-long.vhd"
    fixturecopy.unpack(FIXTURES / "fat-orphan-long-windows.vhd.xz", path)
    return path


def test_a_deleted_directory_past_its_first_cluster(env, long_folder, capsysbinary):
    """TODO: directories past their first cluster. The child's later clusters are found as the free clusters that
    look like a directory's middle, past cluster 7 (a file's data), and each entry from them says so."""
    cli.main(["find", str(long_folder), "*"])
    listed = [line for line in _out(capsysbinary).splitlines() if "/Parent folder/Child folder/" in line]
    assert len(listed) == 21 and any("a long file name number 20.txt" in line for line in listed)
    cli.main(["stat", str(long_folder), "/Parent folder/Child folder/the last one, with contents.txt"])
    said = _out(capsysbinary)
    assert "cluster 12, read as its directory's next" in said and "past 1 cluster(s) of something else" in said
    cli.main(["cat", str(long_folder), "/Parent folder/Child folder/the last one, with contents.txt"])
    assert capsysbinary.readouterr().out == b"the last secret"
    cli.main(["stat", str(long_folder), "/Parent folder/Child folder/a long file name number 01.txt"])
    assert "entry read in" not in _out(capsysbinary)                       # in the first cluster: nothing assumed


def test_an_orphan_past_its_first_cluster(env, long_folder, tmp_path, capsysbinary):
    """The same folder as an orphan: the parent's cluster (5) no longer begins with "." (written over), so nothing
    names the child; fat-orphans reads its 21 entries through the same continuation."""
    import shutil

    from cdexp.disk import volumes

    copy = tmp_path / "orphaned.vhd"
    shutil.copyfile(long_folder, copy)
    disk = cli.open_any(str(copy))
    try:
        volume = next(v for v in volumes(disk) if v.fs_type == "fat")
        base, parent = volume.offset, fatdeleted.cluster_offset(volume.fs, 5)
    finally:
        disk.close()
    with open(copy, "r+b") as fh:
        fh.seek(base + parent)
        fh.write(b"X" * 64)
    cli.main(["fat-orphans", "--format", "json", str(copy)])
    captured = capsysbinary.readouterr()
    rows = [json.loads(line) for line in captured.out.decode().splitlines()]
    files = [r for r in rows if r["name"]]
    assert len(files) == 21 and {r["directory"] for r in files} == {"orphan@6"}
    later = [r for r in files if "read as its directory's next" in r["name_from"]]
    assert len(later) == 18 and all("past 1 cluster(s) of something else" in r["name_from"] for r in later)
    assert "orphaned directories fill their first cluster" in captured.err.decode()


def test_the_continuation_is_budgeted_for_the_volume(long_folder, monkeypatch):
    """Clusters looked at past directories' first clusters are capped per volume, so a crafted volume of many full
    first clusters cannot make the scan read MAX_GAP clusters for each of them without end."""
    from cdexp.disk import volumes

    disk = cli.open_any(str(long_folder))
    try:
        fs = next(v for v in volumes(disk) if v.fs_type == "fat").fs
        monkeypatch.setattr(fatdeleted, "CONTINUATION_BUDGET", 3)
        looked = []
        real = fatdeleted._directory_like
        monkeypatch.setattr(fatdeleted, "_directory_like", lambda fs, at: looked.append(at) or real(fs, at))
        for _ in range(4):
            list(fatdeleted.directory_entries(fs, 6))
        assert len(looked) == 3
    finally:
        disk.close()


def test_a_file_fat_orphans_recovered_is_an_entry_by_its_offset(env, server, windows, capsysbinary):
    """The cdexp MCP server's eval round 7: fat-orphans' files were rows only, not entries the file commands and
    routes take. On FAT, @N for an offset the index has no entry at is the directory entry at that byte, decoded
    there: fat-orphans' entry_offset."""
    image = windows / "winorph.vhd"
    cli.main(["fat-orphans", "--format", "json", str(image)])
    secret = [json.loads(line) for line in _out(capsysbinary).splitlines()][1]
    at = secret["entry_offset"]
    assert _cat(image, f"@{at}", capsysbinary) == b"child secret"
    assert _cat(image, f"@at:{at}", capsysbinary) == b"child secret"         # FAT's @N is that byte already
    cli.main(["stat", str(image), f"@{at}"])
    out, err = capsysbinary.readouterr()
    assert b"secret notes.txt" in out and b"not in the index" in err
    for bad, why in ((at + 1, "multiples of 32"), (at - 32, "long-name slot"), (1, "multiples of 32")):
        with pytest.raises(SystemExit, match=why):
            cli.main(["cat", str(image), f"@{bad}"])
    server.json("POST", "/api/disks", {"name": "c", "url": str(image)}, expect=201)
    job = server.json("POST", vol_url("c", "0", "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    entry = server.json("GET", vol_url("c", "0", "entry", path=f"@{at}"))
    assert entry["name"] == "secret notes.txt" and entry["deleted"] and entry["size"] == 12
    assert "not in the index" in entry["carved"] and entry["fat_recovery"]["contents"] == fatdeleted.READABLE
    response, raw = server.request("GET", vol_url("c", "0", "download", path=f"@{at}"))
    assert response.status == 200 and raw == b"child secret"
    ticket = server.json("POST", vol_url("c", "0", "download-ticket"), {"path": f"@{at}"}, expect=201)["ticket"]
    assert server.request("GET", vol_url("c", "0", "download", ticket=ticket), token=False)[1] == b"child secret"
    server.json("GET", vol_url("c", "0", "entry", path=f"@{at + 1}"), expect=404)
    assert server.json("GET", vol_url("c", "0", "entry", path=f"@at:{at}"))["name"] == "secret notes.txt"
    listed = server.json("GET", vol_url("c", "0", "ls", path=f"@{at}"))
    assert [e["name"] for e in listed] == ["secret notes.txt"]
    # exported and bookmarked as it is shown and downloaded (the engineering review's D-813: both said not found)
    import csv
    import hashlib

    from cdexp import case

    out = env / "carved-export"
    job = server.json("POST", vol_url("c", "0", "export"), {"paths": [f"@{at}"], "output": str(out)},
                      expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    with open(out / "cdexp-manifest.csv", encoding="utf-8") as f:
        (row,) = list(csv.DictReader(f))
    assert row["sha256"] == hashlib.sha256(b"child secret").hexdigest()
    server.json("POST", vol_url("c", "0", "export"), {"paths": [f"@{at + 1}"], "output": str(env / "none")},
                expect=404)
    case.open_case(cli.CONFIG, env / "carved-case", "carved", None)
    written = server.json("POST", vol_url("c", "0", "bookmark"), {"path": f"@{at}", "hash": True}, expect=201)
    assert written["item"]["sha256"] == hashlib.sha256(b"child secret").hexdigest()


def test_orphans_entries_are_read_with_progress(env, windows, capsysbinary):
    """The MCP server's round r1110b, item 6: after the scan, the entries found are typed and hashed with progress."""
    cli.main(["fat-orphans", "--format", "json", str(windows / "winorph.vhd")])
    said = capsysbinary.readouterr().err.decode()
    # ... and with the bytes there are to hash, known before the reading starts, so a pace can go by bytes (the
    # entries are uneven)
    import re

    first = re.search(r"read 0 of 1 entries of the directories found \(phase 2 of 2\), 0 of (\d+) bytes", said)
    assert first and int(first[1]) > 0
    cli.main(["fat-orphans", "--no-hash", "--format", "json", str(windows / "winorph.vhd")])
    assert b"read 0 of 1 entries of the directories found (phase 2 of 2), 0 bytes" in capsysbinary.readouterr().err


def test_the_summary_counts_the_rows_with_unread_bytes(env, windows, server, tmp_path, capsysbinary):  # noqa: F811
    """Asked by the MCP server (2026-11-19): rows_with_unread_bytes in the summary, as udf-history has. The orphan
    image laid in an AFF file with the 512-byte page of the recovered file's data left out (AFF's record of what an
    acquisition could not read): that one row has unread bytes, and the summary says 1."""
    from cdexp import aff
    from cdexp.disk import volumes
    from test_aff import _quad, _segment

    cli.main(["fat-orphans", "--format", "json", str(windows / "winorph.vhd")])
    secret = [json.loads(line) for line in _out(capsysbinary).splitlines()][1]
    disk = cli.open_any(str(windows / "winorph.vhd"))
    place = volumes(disk)[0].offset + int(secret["data_runs"].split("+")[0])       # the file's data, on the disk
    disk.seek(0)
    media = disk.read(disk.size)
    page = 512                  # the orphaned directory is two clusters before: only the file's sector is left out
    lost = place // page
    with open(tmp_path / "winorph.aff", "wb") as out:
        out.write(aff.MAGIC + _segment("pagesize", arg=page) + _segment("imagesize", _quad(len(media)), 2))
        for number in range(-(-len(media) // page)):
            piece = media[number * page:(number + 1) * page]
            if number == lost:
                continue
            if piece.strip(bytes(1)):
                out.write(_segment(f"page{number}", piece))
            else:               # an all-zero page, kept as AFF keeps one
                out.write(_segment(f"page{number}", struct.pack(">I", len(piece)), aff.COMPRESSED | 0x2 | aff.ALG_ZERO))

    def summary_and_rows(name, path):
        server.json("POST", "/api/disks", {"name": name, "url": str(path)}, expect=201)
        label = server.json("GET", f"/api/disks/{name}")["volumes"][0]["label"]
        job = server.json("POST", vol_url(name, label, "index"), {}, expect=202)["job"]
        assert job is None or server.wait_job(job["id"])["status"] == "done"
        done = server.wait_job(server.json("POST", vol_url(name, label, "analysis/fat-orphans"), {},
                                           expect=202)["job"]["id"])
        assert done["status"] == "done", done
        _, raw = server.request("GET", f"/api/jobs/{done['id']}/result?limit=100")
        result = json.loads(raw)
        return result["summary"], result["rows"]

    summary, rows = summary_and_rows("w", tmp_path / "winorph.aff")
    with_some = [r for r in rows if r["unread_bytes"]]
    assert [(r["name"], r["unread_bytes"]) for r in with_some] == [("secret notes.txt", 12)], rows
    assert summary["rows_with_unread_bytes"] == 1
    assert "recovery-unread-rows" in server.json("GET", "/api/info")["features"]
    # and absent where the image keeps no record (the VHD itself)
    assert "rows_with_unread_bytes" not in summary_and_rows("v", windows / "winorph.vhd")[0]


def test_a_wiped_root_with_no_orphans_says_recovery_is_unlikely(env, windows, tmp_path, capsysbinary):
    """The MCP server's eval round r1205: a zeroed root and an overwritten FAT left fat-orphans with no rows and nothing
    said. Here the root's cluster is zeroed, every free cluster's "." start wiped and three FAT entries overwritten:
    the notes say recovery by directory is unlikely, why, and that carve is left; the volume as it was says nothing."""
    import argparse
    import shutil

    image = tmp_path / "wiped.vhd"
    shutil.copy(windows / "windel-FAT32.vhd", image)
    cli.main(["fat-orphans", "--format", "json", str(image)])
    assert b"recovery by directory is unlikely" not in capsysbinary.readouterr().err
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    fs, base = session.volume.fs, session.volume.offset
    root_at = fatdeleted.cluster_offset(fs, fs.bpb_ext.BPB_RootClus)
    fat_at = fs.bpb.BPB_RsvdSecCnt * fs.sector_size
    starts = []
    for c in fatdeleted.free_clusters(fs):
        at = fatdeleted.cluster_offset(fs, c)
        fs.fh.seek(at)
        if fs.fh.read(11) == b".          ":
            starts.append(at)
    free = [c for c in fatdeleted.free_clusters(fs) if c > 100][:3]
    size = fs.cluster_size
    session.close()
    with open(image, "r+b") as f:
        f.seek(base + root_at)
        f.write(bytes(size))
        for at in starts:
            f.seek(base + at)
            f.write(bytes(64))
        for c in free:
            f.seek(base + fat_at + 4 * c)
            f.write(struct.pack("<I", 0x0ABCDEF0))
    shutil.rmtree(tmp_path / "cache", ignore_errors=True)
    cli.main(["fat-orphans", "--format", "json", str(image)])
    err = _err(capsysbinary)
    assert "recovery by directory is unlikely here: the root names nothing" in err
    assert "3 FAT entries are overwritten" in err and "`cdexp carve` (PhotoRec) carves them on the command line" in err
    # the MCP server's round r1212: through the API there is no carver; the note says what to do there:
    # free-search, which reads FAT since 2026-12-22
    assert "through the GUI's API, which has no carver" in err and "free-search looks in it" in err


def test_a_name_starting_with_0xe5_is_checked_as_stored():
    """The engineering review's D-505 (2026-12-15): an 8.3 name whose first character is 0xE5 is stored with 0x05,
    and Windows and Linux compute the long name's checksum over the stored bytes. recover_name changed 0x05 to 0xE5
    first, so such a file's long name was refused. The 0xE5 is how the name is shown, not what is checked."""
    stored = b"\x05ODE~1  TXT"
    found = fatdeleted.recover_name(_short(stored, first=0x05), [_lfn("σode.txt", fatdeleted.short_checksum(stored),
                                                                       0x41)], kept=True)
    assert found["long_name"] == "σode.txt" and found["first_char"] == b"\xe5".decode("cp437"), found


def test_a_fat16_folders_reserved_high_word_does_not_hide_it_as_a_parent(env, windows, tmp_path, capsysbinary):
    """The engineering review's D-713: fat-orphans read a live folder's cluster as bytes 20-21 << 16 | bytes 26-27 on
    every FAT; on FAT12 and FAT16 bytes 20-21 are reserved (OS/2's EA index), so a nonzero value there made the
    folder unknown and an orphan whose ".." names it got "no directory found there". Here winorph.vhd's (FAT16)
    System Volume Information gets 1 in that word, and a planted orphan names it as its parent."""
    import argparse
    import shutil
    import struct

    image = tmp_path / "reserved.vhd"
    shutil.copy(windows / "winorph.vhd", image)
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    fs, base = session.volume.fs, session.volume.offset
    assert getattr(fs.fat, "bits_per_entry", 0) < 28                       # FAT12/16: the word is reserved
    svi = session.index.lookup("/System Volume Information")
    fs.fh.seek(svi["ref"])
    svi_cluster = struct.unpack_from("<H", fs.fh.read(32), 26)[0]
    orphan = next(c for c in fatdeleted.free_clusters(fs) if c > 20)
    orphan_at = fatdeleted.cluster_offset(fs, orphan)
    session.close()

    def entry(name: bytes, cluster: int) -> bytes:
        raw = bytearray(32)
        raw[0:11], raw[11] = name, 0x10
        struct.pack_into("<H", raw, 26, cluster & 0xFFFF)
        return bytes(raw)
    with open(image, "r+b") as f:
        f.seek(base + svi["ref"] + 20)
        f.write(struct.pack("<H", 1))                                   # the reserved word, nonzero
        f.seek(base + orphan_at)
        f.write(entry(b".          ", orphan) + entry(b"..         ", svi_cluster)
                + b"NOTES   TXT\x20" + bytes(20))
    cli.main(["fat-orphans", "--format", "json", str(image)])
    rows = [json.loads(line) for line in _out(capsysbinary).splitlines()]
    planted = [r for r in rows if r["directory"] == f"orphan@{orphan}"]
    assert planted and all(r["parent"] == "/System Volume Information" for r in planted), rows


def test_cp_says_a_named_entrys_notes_once(env, windows, tmp_path, capsysbinary):
    """The engineering review's D-709: cmd_cp looked each named path up a second time to keep a deleted one named
    explicitly, so the notes of its lookup (here: a directory entry the index lacks, decoded where it is) were logged
    twice."""
    image = windows / "winorph.vhd"
    cli.main(["fat-orphans", "--format", "json", str(image)])
    at = [json.loads(line) for line in _out(capsysbinary).splitlines()][1]["entry_offset"]
    cli.main(["cp", "-o", str(tmp_path / "out"), str(image), f"@{at}"])
    err = capsysbinary.readouterr().err.decode()
    assert err.count("not in the index") == 1, err
    assert (tmp_path / "out").is_dir()


def _slot(name: bytes, cluster: int, attributes: int = 0x10, size: int = 0) -> bytes:
    raw = bytearray(32)
    raw[0:11], raw[11] = name, attributes
    struct.pack_into("<H", raw, 14, 0x6000)                             # 12:00:00
    struct.pack_into("<HHHH", raw, 16, 0x5A21, 0x5A21, cluster >> 16, 0x6000)
    struct.pack_into("<HHI", raw, 24, 0x5A21, cluster & 0xFFFF, size)
    return bytes(raw)


def test_a_directory_of_another_geometry_is_listed_and_nothing_read_by_it(env, windows, tmp_path, capsysbinary):
    """The MCP server's round r1225 (rm#2): a free cluster began with "." naming cluster 11492 while lying at the
    current format's cluster 45007, and fat-orphans passed it over. It is a directory of an earlier geometry: listed
    by name and time, with nothing read by the cluster numbers it records."""
    import argparse
    import shutil

    image = tmp_path / "foreign.vhd"
    shutil.copy(windows / "winorph.vhd", image)
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    fs, base = session.volume.fs, session.volume.offset
    assert getattr(fs.fat, "bits_per_entry", 0) < 28
    free = [c for c in fatdeleted.free_clusters(fs) if c > 30]
    foreign, data_cluster, odd = free[0], free[1], free[2]
    at, data_at = fatdeleted.cluster_offset(fs, foreign), fatdeleted.cluster_offset(fs, data_cluster)
    size = fs.cluster_size
    session.close()
    # an 8.3 file whose recorded cluster is a free one here, holding bytes that are not its own
    directory = (_slot(b".          ", 11492) + _slot(b"..         ", 7)
                 + _slot(b"\xe5ECRET  TXT", data_cluster, 0x20, 100) + _slot(b"OLD     DIR", 11500) + bytes(32))
    with open(image, "r+b") as f:
        f.seek(base + at)
        f.write(directory.ljust(size, b"\0"))
        f.seek(base + data_at)
        f.write(b"NOT ITS CONTENTS " * 10)
        f.seek(base + fatdeleted.cluster_offset(fs, odd))          # "." and ".." alone in name: not a directory
        f.write(_slot(b".          ", 99) + _slot(b"..         ", 0, size=5))

    cli.main(["fat-orphans", "--format", "json", str(image)])
    out = capsysbinary.readouterr()
    rows = [json.loads(line) for line in out.out.decode().splitlines()]
    listed = [r for r in rows if r["directory"].startswith("unplaced@")]
    assert [r["directory"] for r in listed] == [f"unplaced@{at}"] * 3          # the odd cluster is not one
    folder, secret, old = listed
    assert folder["first_cluster"] == 11492 and folder["data_offset"] == at and folder["size"] is None
    assert "does not fit this volume's geometry" in folder["contents"] and "cluster 11492" in folder["contents"]
    assert folder["created"].startswith("2025-01-01T12:00:00")
    assert secret["name"] == "?ECRET.TXT" and secret["size"] == 100 and secret["first_cluster"] == data_cluster
    assert secret["sha256"] is None and secret["data_runs"] is None and secret["data_offset"] is None
    assert "cannot be told" in secret["contents"] and old["kind"] == "dir"
    err = out.err.decode()
    assert "1 more free cluster(s) begin with directory entries" in err
    assert "not of this volume's geometry, the only one tried" in err
    assert "the geometry of those directories: no two that name different clusters agree on one" in err

    # the same through the entry's offset: decoded, and its contents refused rather than read as this volume's
    entry_at = str(secret["entry_offset"])
    cli.main(["stat", str(image), f"@{entry_at}"])
    said = capsysbinary.readouterr().out.decode()
    assert "not this volume's" in said and "does not fit this volume's geometry" in said
    with pytest.raises(SystemExit):
        cli.main(["cat", str(image), f"@{entry_at}"])
    refused = capsysbinary.readouterr()
    assert b"NOT ITS" not in refused.out and b"does not fit this volume's geometry" in refused.err


def test_the_geometry_that_directories_of_another_one_agree_on(env, windows, tmp_path, capsysbinary):
    """The MCP server asked which geometries were tried: this volume's only. Two directories or more tell their own."""
    import argparse
    import shutil

    data, size = 0x4400, 4096
    placed = [(data + (c - 2) * size, c) for c in (5, 9, 100)]
    assert fatdeleted.geometries(placed + [(77 * 512, 5), (0, 0), (512, 1)]) == [(size, data, 3)]
    assert fatdeleted.geometries(placed[:1] * 3) == [] == fatdeleted.geometries([])
    before = [(512, 10), (512 + 1024, 11)]                                  # its data area began before this volume
    assert fatdeleted.geometries(before) == [(1024, 512 - 8 * 1024, 2)] == fatdeleted.geometries(before, 1 << 20)
    assert fatdeleted.geometries(before, 4096) == []                        # and not before the disk

    image = tmp_path / "earlier.vhd"
    shutil.copy(windows / "winorph.vhd", image)
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    fs, base = session.volume.fs, session.volume.offset
    places = [fatdeleted.cluster_offset(fs, c) for c in [c for c in fatdeleted.free_clusters(fs) if c > 30][:60]]
    places = [at for at in places if (at - places[0]) % (20 * 1024) == 0]
    assert fs.cluster_size == 512 and len(places) > 1
    session.close()
    start = places[0] - 10 * 1024                                           # clusters of two sectors, the first of them 12
    with open(image, "r+b") as f:
        for at in places:
            f.seek(base + at)
            f.write((_slot(b".          ", (at - start) // 1024 + 2) + _slot(b"..         ", 0)).ljust(512, b"\0"))
    cli.main(["fat-orphans", "--format", "json", str(image)])
    err = capsysbinary.readouterr().err.decode()
    assert (f"{len(places)} that name different clusters lie where a file system with clusters of 1024 bytes, whose data area starts at "
            f"byte {start} of this volume, has them") in err


def test_an_earlier_boot_sector_outside_the_partitions_is_tried_on_unplaced_directories(env, windows, tmp_path, capsysbinary,
                                                                                          monkeypatch):
    """The MCP server's round r1229: agents found no way to apply the boot sectors that check-disk names."""
    import argparse
    import shutil

    from cdexp import diskcheck
    from cdexp.analyses import recovery

    image = tmp_path / "earlier.vhd"
    shutil.copy(windows / "winorph.vhd", image)
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    fs, base, size = session.volume.fs, session.volume.offset, session.disk.size
    free = [c for c in fatdeleted.free_clusters(fs) if c > 30]
    places = [base + fatdeleted.cluster_offset(fs, c) for c in free[:200]]
    session.close()
    boot_at = 60 * 512                          # between the partition table and the partition
    assert base > boot_at + 512
    boot = bytearray(512)                       # FAT16, clusters of 1024 bytes, FATs of 64 sectors
    boot[0:3], boot[3:11], boot[510:512] = b"\xeb\x3c\x90", b"MSDOS5.0", b"\x55\xaa"
    struct.pack_into("<HBHBHHBH", boot, 11, 512, 2, 1, 2, 512, 0, 0xF8, 64)
    struct.pack_into("<I", boot, 28, boot_at // 512)
    struct.pack_into("<I", boot, 32, (size - 512 - boot_at) // 512)
    layout = diskcheck.boot_sector(bytes(boot))["layout"]
    data = boot_at + layout["data"]
    fitting = [at for at in places if at > data and (at - data) % 1024 == 0][:2]
    odd = next(at for at in places if at not in fitting)
    assert len(fitting) == 2
    with open(image, "r+b") as f:
        f.seek(boot_at)
        f.write(boot)
        for at, named in [(at, (at - data) // 1024 + 2) for at in fitting] + [(odd, 9999)]:
            f.seek(at)
            f.write((_slot(b".          ", named) + _slot(b"..         ", 0)
                     + _slot(b"OLD     TXT", 40, 0x20, 10)).ljust(512, b"\0"))

    def run():
        session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
        try:
            result = recovery.run_fat_orphans(session, argparse.Namespace(no_hash=True), lambda m: None)
            rows = [r for r in result.rows if str(r["directory"]).startswith("unplaced@")]
            return rows, result.summary["unplaced_boot_sectors"], "\n".join(result.notes)
        finally:
            session.close()
    rows, tried, notes = run()
    (one,) = tried
    label = one["volume"]
    assert label.startswith(f"at:{boot_at}:")
    assert (one["offset"], one["fs"], one["cluster_size"], one["data_start"], one["directories"]) == (
        boot_at, "FAT16", 1024, data - base, 2)
    named = {r["directory"] for r in rows if label in r["contents"]}
    assert named == {f"unplaced@{at - base}" for at in fitting}
    assert sum(label in r["contents"] for r in rows) == 4                  # each folder and its file
    assert all("cannot be told" in r["contents"] or "can be placed" in r["contents"] for r in rows
               if r["directory"] == f"unplaced@{odd - base}")
    assert f"places 2 of the 3 listed: volume {label} opens it" in notes
    said = "1 boot sector(s) of earlier file systems, outside the partitions, were tried, and none has that cluster here"
    assert {r["directory"] for r in rows if said in r["contents"]} == {f"unplaced@{odd - base}"}
    assert sum(said in r["contents"] for r in rows) == 2                   # the folder and its file
    own = fs.first_data_sector * fs.sector_size
    assert own != data - base and f"this volume's own data area starts at byte {own} of it, with clusters of {fs.cluster_size}" in notes
    # crafted boot sectors before it, of FAT and of other kinds and more than are named, do not hide it (the commit security
    # review of 42e72ada); each FAT one is said to have been tried
    other = bytearray(512)
    other[3:11], other[510:512] = b"NTFS    ", b"\x55\xaa"
    struct.pack_into("<H", other, 11, 512)
    struct.pack_into("<Q", other, 0x28, 5000)
    assert diskcheck.boot_sector(bytes(other))["fs"] == "NTFS"
    with open(image, "r+b") as f:
        for k in range(40):
            wrong = bytearray(boot)
            struct.pack_into("<H", wrong, 14, 4 + 2 * k)                    # an odd number of sectors on: no data area fits
            struct.pack_into("<I", wrong, 28, 2 + k)
            f.seek((2 + k) * 512)
            f.write(wrong if k < 5 else other)
    monkeypatch.setattr(diskcheck, "MAX_TRIED", 2)
    rows, tried, notes = run()
    assert [(t["offset"], t["directories"]) for t in tried] == [(boot_at, 2), (2 * 512, 0), (3 * 512, 0)]
    assert sum(r["contents"].count("6 boot sector(s) of earlier file systems") for r in rows) == 2
    assert "3 more boot sector(s) that place none (each tried) are counted, not named" in notes
    assert "the FAT16 one at byte 1024 of the disk places none of the 3 listed (tried, and does not fit)" in notes
    # a copy with one field changed does not stand for the whole one, whichever comes first, and none that places a directory
    # is left out for others that place more (the commit security reviews of 67e41593 and ec90a8b3)
    places = [(at, (at - data) // 1024 + 2) for at in fitting]
    short = bytearray(boot)                                     # as many clusters as reach the first directory only
    struct.pack_into("<I", short, 32, layout["data"] // 512 + 2 * (places[0][1] - 1))
    held = bytearray(size)
    held[boot_at:boot_at + 512], held[boot_at + 512:boot_at + 1024] = short, boot
    disk = types.SimpleNamespace(size=size, allocated=None)
    with monkeypatch.context() as patched:
        patched.setattr(diskcheck, "_partitions", lambda _: [(boot_at + 1024, size, "0")])
        patched.setattr(diskcheck, "_read", lambda _, start, end: bytes(held[start:end]))
        patched.setattr(diskcheck.Boots, "_main", lambda *_: boot_at)               # both say they are of the one file system
        for first, second in ((short, boot), (boot, short)):
            held[boot_at:boot_at + 512], held[boot_at + 512:boot_at + 1024] = first, second
            (got,) = diskcheck.earlier_fats(disk, places, 1 << 30, 0)["fitting"]
            assert got["directories"] == 2 and got["size"] == (size - 512 - boot_at) // 512 * 512
            assert [*got["alike"]] == [f"at:{boot_at}:{(layout['data'] // 512 + 2 * (places[0][1] - 1)) * 512}"]
        tiny = bytearray(boot)                                  # one that ends before them all is tried, and hides nothing
        struct.pack_into("<I", tiny, 32, layout["data"] // 512 + 2 * (places[0][1] - 3))
        held[boot_at:boot_at + 512], held[boot_at + 512:boot_at + 1024] = tiny, boot
        got = diskcheck.earlier_fats(disk, places, 1 << 30, 0)
        assert [f["directories"] for f in got["fitting"]] == [2] and len(got["others"]) == 1
        held[boot_at:boot_at + 512] = boot
        # a third directory, which only a boot sector with another data area places
        moved = bytearray(boot)
        struct.pack_into("<H", moved, 14, 3)                                        # its data area 1024 bytes on
        held[boot_at + 512:boot_at + 1024] = moved
        lone = (data + 1024 + 50 * 1024, 52)
        got = diskcheck.earlier_fats(disk, [*places, lone], 1 << 30, 0)["fitting"]
        assert [f["directories"] for f in got] == [2, 1] and fatdeleted.fits(got[1], *lone)
    # and more alike than are named are said, in the row and in the note (the commit security review of f4a98c07)
    found = diskcheck.earlier_fats

    def crowded(*a):
        got = found(*a)
        for f in got["fitting"]:
            f["alike"] = bounded.Capped(1)
            for v in ("at:1:1", "at:2:2", "at:3:3"):
                f["alike"].add(v)
        return got
    with monkeypatch.context() as patched:
        patched.setattr(diskcheck, "earlier_fats", crowded)
        rows, tried, notes = run()
    assert sum("and 2 more boot sectors that give the same place, not named here" in r["contents"] for r in rows) == 4          # 2, and their entries
    assert tried[0]["alike_more"] == 2 and "2 more give the same places as those named" in notes
    # where there is more than is read whole, the first part is looked at (the MCP server's round r1229), and what was not
    # looked at is not said to hold none; what could not be read there is said
    monkeypatch.setattr(recovery, "MAX_OUTSIDE", 0)
    monkeypatch.setattr(recovery, "PART_OUTSIDE", boot_at + 512)
    rows, tried, notes = run()
    assert tried[0]["offset"] == boot_at and tried[0]["directories"] == 2
    left = re.search(r"(\d+) bytes written outside the partitions, from byte (\d+) of the disk on, were not looked at", notes)
    assert int(left[1]) > 0 and int(left[2]) >= boot_at + 512 and "check-disk` reads them all" in notes
    monkeypatch.setattr(recovery, "PART_OUTSIDE", 512)
    rows, tried, notes = run()
    assert all(t["offset"] != boot_at for t in tried) and "were not looked at, so one can be there" in notes
    held = bytearray(8192)                                      # in pieces: the part ends inside the second, or with the first
    held[4096:4608] = boot
    with monkeypatch.context() as patched:
        patched.setattr(diskcheck, "_partitions", lambda _: [(2048, 4096, "0")])
        patched.setattr(diskcheck, "_outside", lambda *_: [(512, 2048), (4096, 8192)])
        patched.setattr(diskcheck, "_read", lambda _, start, end: bytes(held[start:end]))
        disk = types.SimpleNamespace(size=8192, allocated=None)
        for part, here, begins in ((1536, 0, 4096), (2048, 1, 4608), (5632, 1, None)):
            got = diskcheck.earlier_fats(disk, places, 0 if begins else 1 << 30, part)
            assert (len(got["others"]) + len(got["fitting"]), got["from"], got["not_looked"]) == (here, begins, 5632 - part)
    monkeypatch.setattr(recovery, "MAX_OUTSIDE", 1 << 30)
    monkeypatch.setattr(diskcheck, "_pieces", lambda *_: iter([(512, 1536, b"", "damaged")]))
    rows, tried, notes = run()
    assert tried == []
    assert re.search(r"none of a FAT file system was found; \d+ bytes there could not be read, so one can have been missed", notes)


def test_a_directory_of_another_geometry_is_capped_and_fat16s_high_word_ignored(env, windows, tmp_path,
                                                                                capsysbinary, monkeypatch):
    import argparse
    import shutil

    image = tmp_path / "many.vhd"
    shutil.copy(windows / "winorph.vhd", image)
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    fs, base = session.volume.fs, session.volume.offset
    free = [c for c in fatdeleted.free_clusters(fs) if c > 30][:4]
    places = [fatdeleted.cluster_offset(fs, c) for c in free]
    session.close()
    with open(image, "r+b") as f:
        for at in places[:3]:
            f.seek(base + at)
            f.write((_slot(b".          ", 9999) + _slot(b"..         ", 0)).ljust(512, b"\0"))
        # this volume's own orphan, with something in FAT16's reserved high word: its low word names it
        f.seek(base + places[3])
        f.write((_slot(b".          ", free[3] | 0x10000) + _slot(b"..         ", 0)).ljust(512, b"\0"))
    monkeypatch.setattr(fatdeleted, "MAX_UNPLACED", 2)
    cli.main(["fat-orphans", "--format", "json", str(image)])
    out = capsysbinary.readouterr()
    rows = [json.loads(line) for line in out.out.decode().splitlines()]
    assert len([r for r in rows if r["directory"].startswith("unplaced@")]) == 2
    assert any(r["directory"] == f"orphan@{free[3]}" for r in rows)
    err = out.err.decode()
    assert "3 more free cluster(s)" in err and "the first 2 are listed, 1 are not" in err


def test_each_recovered_files_end_is_checked_against_its_type(env, windows, tmp_path, capsysbinary):
    """The MCP server's round r1225: a recovered file is read as one run of its recorded size, an assumption; whether
    that run ends as the file's type ends says something of it."""
    import argparse
    import shutil

    image = tmp_path / "ends.vhd"
    shutil.copy(windows / "winorph.vhd", image)
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    fs, base = session.volume.fs, session.volume.offset
    free = [c for c in fatdeleted.free_clusters(fs) if c > 30][:4]
    places = [fatdeleted.cluster_offset(fs, c) for c in free]
    session.close()
    good = b"\xff\xd8\xff\xe0" + b"x" * 90 + b"\xff\xd9"
    cut = b"\xff\xd8\xff\xe0" + b"x" * 92
    entries = (_slot(b".          ", free[0]) + _slot(b"..         ", 0)
               + _slot(b"\xe5OOD    JPG", free[1], 0x20, len(good)) + _slot(b"\xe5UT     JPG", free[2], 0x20, len(cut))
               + _slot(b"\xe5OTES   TXT", free[3], 0x20, 5))
    with open(image, "r+b") as f:
        for at, data in zip(places, (entries, good, cut, b"notes")):
            f.seek(base + at)
            f.write(data.ljust(512, b"\0"))
    cli.main(["fat-orphans", "--format", "json", str(image)])
    out = capsysbinary.readouterr()
    ends = {r["name"]: r["end_check"] for r in map(json.loads, out.out.decode().splitlines())
            if r["directory"] == f"orphan@{free[0]}" and r["name"]}
    assert ends == {"?OOD.JPG": "ends as a JPEG should: its FF D9 end marker is at its end",
                    "?UT.JPG": "does not end as a JPEG should: no FF D9 end marker at its end, nor anywhere in its "
                               "last 96 bytes",
                    "?OTES.TXT": "not checked: no end mark is checked for this type"}, ends
    assert "end_check: whether a readable file's bytes" in out.err.decode()


def test_the_attributes_of_every_entry(env, windows, capsysbinary):
    """The API's documents said that a FAT entry has its attributes, and the index left them out (found by the comparison with
    macOS, 2026-12-30). Here against the byte in each directory entry of a volume that Windows wrote, deleted ones too."""
    import argparse

    from cdexp.gui.state import entry_json

    image = windows / "winorph.vhd"
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    seen = {}
    for row in session.index.db.execute("SELECT * FROM entries WHERE ref IS NOT NULL AND path != '/'"):
        session.volume.fh.seek(row["ref"])
        slot = session.volume.fh.read(32)
        assert row["attributes"] == slot[11], row["path"]
        seen[row["path"]] = entry_json(row, "fat")["attributes"], row["deleted"]
    session.close()
    assert len(seen) > 5 and {deleted for _, deleted in seen.values()} == {0, 1}
    hidden = [path for path, (words, _) in seen.items() if "hidden" in words and "system" in words]
    assert hidden, seen
    cli.main(["stat", str(image), hidden[0]])
    assert "hidden, system" in _out(capsysbinary)
