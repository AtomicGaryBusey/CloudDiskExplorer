"""Earlier UDF directory versions (cdexp/udfhistory.py; cdexp udf-history and the udf-history analysis).

The fixture is CFReDS's Data Leakage rm#3 disc (a DVD±RW Windows wrote as UDF 2.01 with a VAT) reduced to its UDF
descriptors: every sector whose descriptor tag and CRC hold, the volume recognition sequence and the last sectors, and
the data of one file (diary_#1d.txt); all else zeros. Its current tree shows ten deleted folders and three pictures;
the earlier versions of the root and of five folders name the rest, which the same scenario's USB stick (rm#2) holds
byte for byte (docs/research-log.md)."""

import hashlib
import json
import re
from pathlib import Path

import pytest

from cdexp import cli, udfhistory
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"
DIARY_SHA256 = "54a73cf3ad1e0239ccb2bdf9809952f72e0cc2edbd5b46e9f7a8397b7fca8c4a"   # the same file on rm#2


@pytest.fixture
def disc(tmp_path):
    path = tmp_path / "rm3-udf.img"
    fixturecopy.unpack(FIXTURES / "udf-history-rm3.img.gz", path)
    return path


def _rows(capsys, *args) -> list:
    cli.main(["udf-history", "--format", "json", *args])
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


def test_deleted_and_renamed_folders_come_back(env, disc, capsys):
    rows = _rows(capsys, str(disc))
    paths = [r["path"] for r in rows]
    assert [p for p in paths if p.count("/") == 1] == ["/de", "/pd", "/prog", "/prop", "/tr"]
    assert len([r for r in rows if r["kind"] == "file"]) == 17
    folder = next(r for r in rows if r["path"] == "/de")
    assert folder["earlier_names"] == "design" and folder["unique_id"] == 16 and folder["versions"] == 3
    assert json.loads(folder["earlier_names_json"]) == ["design"]       # separator-safe beside the joined text
    # The cdexp MCP server's round 20: a folder's row points to what was found under it
    below = [r for r in rows if r["path"].startswith("/de/")]
    files = [r for r in below if r["kind"] == "file"]
    assert files and folder["inside"] == (
        f"{len(files)} file(s) ({sum(r['contents'].startswith('recorded') for r in files)} with data recorded) and "
        f"{len(below) - len(files)} folder(s) under it: the rows whose path starts with /de/")
    assert all(r["inside"] is None for r in files)
    storm = next(r for r in rows if r["path"] == "/de/winter_storm.amr")
    assert storm["data_runs"] == "669696+14547968" and storm["contents"] == "recorded"   # sector 327
    gift = next(r for r in rows if r["path"] == "/prop/a_gift_from_you.gif")
    assert gift["data_runs"].count(";") == 1 and gift["size"] == 35226880        # two extents, the latest version's
    assert not {"/Koala.jpg", "/Penguins.jpg", "/Tulips.jpg"} & set(paths)       # in the current tree
    diary = next(r for r in rows if r["path"] == "/tr/diary_#1d.txt")     # hashed and typed without --extract
    assert diary["sha256"] == DIARY_SHA256 and diary["extracted"] is None
    assert diary["file_type"] == "Word document (Office Open XML)"
    assert diary["type_mismatch"] == "the extension .txt does not fit the contents: Word document (Office Open XML)"
    assert all(r["sha256"] is None for r in _rows(capsys, str(disc), "--no-hash"))


def test_extract_writes_recorded_files_with_hashes(env, disc, tmp_path, capsys):
    out = tmp_path / "recovered"
    rows = _rows(capsys, str(disc), "--extract", str(out))
    diary = next(r for r in rows if r["path"] == "/tr/diary_#1d.txt")
    assert diary["sha256"] == DIARY_SHA256
    assert hashlib.sha256(Path(diary["extracted"]).read_bytes()).hexdigest() == DIARY_SHA256
    manifest = (out / "cdexp-recovered.csv").read_text(encoding="utf-8").splitlines()
    assert manifest[0] == "path,file,size,sha256,note" and len(manifest) == 18
    assert all(Path(r["extracted"]).resolve().is_relative_to(out.resolve()) for r in rows if r["extracted"])
    rows = _rows(capsys, str(disc), "--extract", str(out))      # again: nothing overwritten, a second manifest
    assert (out / "cdexp-recovered-2.csv").exists()
    assert len({r["extracted"] for r in rows if r["extracted"]} & {str(p) for p in out.rglob("*")}) == 17


def test_descriptor_checks():
    assert udfhistory.crc_itu(b"123456789") == 0x31C3          # CRC-ITU-T with initial value 0 (XMODEM)
    raw = bytearray(2048)
    raw[0:2] = (261).to_bytes(2, "little")
    raw[10:12] = (100).to_bytes(2, "little")                   # a CRC over 100 bytes ...
    raw[8:10] = udfhistory.crc_itu(bytes(raw[16:116])).to_bytes(2, "little")
    raw[4] = (sum(raw[:4]) + sum(raw[5:16])) & 0xFF
    assert udfhistory.descriptor_ok(bytes(raw))
    raw[50] = 1                                                # ... that no longer holds
    assert not udfhistory.descriptor_ok(bytes(raw))


def test_other_file_systems_are_refused(env, tmp_path):
    image = tmp_path / "fat.img"
    fixturecopy.unpack(FIXTURES / "exfat-deleted-dirs.img.gz", image)
    with pytest.raises(SystemExit, match="UDF volumes only"):
        cli.main(["udf-history", str(image)])


def test_gui_analysis(server, disc):
    server.json("POST", "/api/disks", {"name": "rm3", "url": str(disc)}, expect=201)
    job = server.json("POST", vol_url("rm3", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    job = server.json("POST", vol_url("rm3", "0", "analysis/udf-history"), {}, expect=202)["job"]
    done = server.wait_job(job["id"])
    assert done["status"] == "done", done
    page = server.json("GET", f"/api/jobs/{job['id']}/result?limit=100")
    assert page["total"] == 22 and page["summary"]["files"] == 17
    assert "udf-history" in server.json("GET", "/api/info")["features"]


def test_damaged_ranges_name_earlier_versions_files(env, disc, capsys):
    """check-image's placement (ops.place_findings) names files only earlier directory versions still name, as an
    examiner placed rm#3's unreadable sectors by hand."""
    import argparse

    from cdexp import ops

    session = cli.Session(argparse.Namespace(disk=str(disc), volume="auto"))
    session.index                                                         # indexed, as place_findings needs
    rows = [{"offset": 669696 + 4096, "length": 2048, "finding": True},  # inside winter_storm.amr's data
            {"offset": 2048, "length": 2048, "finding": True}]           # the system area: no file's
    ops.place_findings(rows, session.indexed_volumes())
    session.close()
    assert rows[0]["files"] == ("volume 0: /de/winter_storm.amr (an earlier directory version names it: "
                                "udf-history)")
    # Nothing there: the row says the earlier versions' files were checked too (MCP round 11, rm#3).
    assert rows[1]["files"].startswith("volume 0: no indexed file's data, and none of the ")
    assert rows[1]["files"].endswith(" files earlier directory versions name (udf-history)")


def test_the_note_names_every_route_to_the_data(env, disc, capsys):
    """Any client can act on the note: the GUI API's raw read as well as the command, and the hash and extract."""
    cli.main(["udf-history", str(disc)])
    err = capsys.readouterr().err
    assert "GET /api/disks/DISK/bytes?volume=LABEL" in err and "`cdexp read -v LABEL OFFSET LENGTH`" in err
    assert "sha256 is in its row" in err and "--extract" in err


def test_ls_of_a_deleted_folder_points_to_udf_history(env, disc, capsys, server):
    """A deleted UDF folder whose file entry is gone lists nothing, with no times: ls and the API say why and where to
    look (MCP round 6)."""
    from urllib.parse import unquote

    from test_gui import vol_url

    cli.main(["ls", str(disc), "/de"])
    assert "note: /de: a deleted UDF directory whose own file entry is gone" in capsys.readouterr().err
    server.json("POST", "/api/disks", {"name": "d", "url": str(disc)}, expect=201)
    job = server.json("POST", vol_url("d", "0", "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"   # None: the CLI's index is there
    response, _ = server.request("GET", vol_url("d", "0", "ls", path="/de"))
    assert unquote(response.getheader("X-Cdexp-Note")).endswith("udf-history")
    cli.main(["ls", str(disc), "/"])
    assert "udf-history" not in capsys.readouterr().err                   # a listing with entries: no note


def test_owner_names_udfs_descriptors_and_earlier_sessions_vats(disc):
    """The cdexp MCP server's round 32: owner on UDF names the descriptor at an offset in a descriptor sequence, and on
    a write-once disc an earlier session's Virtual Allocation Table file entry (the Data Leakage CD keeps eight)."""
    from cdexp.disk import volumes

    fs = next(v for v in volumes(cli.open_any(str(disc))) if v.fs_type == "udf").fs
    fs.entries()
    assert fs.space_at(33 * 2048) == "the volume descriptor sequence: the partition descriptor (tag 5, sector 33)"
    assert fs.space_at(96 * 2048 + 100).startswith("the logical volume integrity sequence: a logical volume integrity "
                                                  "descriptor (tag 9")
    assert fs.space_at(319 * 2048) == ("block 31 of partition 8192: a Virtual Allocation Table's file entry (tag 261, "
                                       "sector 319), no current entry's (an earlier session's; see udf-history)")
    assert fs.space_at(52511 * 2048) == "the Virtual Allocation Table's file entry"        # the current one
    # an unowned sector says what it sits between (the MCP server's eval round r1205)
    assert fs.space_at(291 * 2048).endswith("; nearest descriptors: a file set descriptor (tag 256, sector 289) 2 "
                                             "sectors before")
    assert fs.space_at(312 * 2048).endswith("; nearest descriptors: a Virtual Allocation Table's file entry (tag 261, "
                                             "sector 319) 7 sectors after")


def test_an_unrecorded_extent_moves_no_later_run(env, disc, capsys, monkeypatch):
    """The cdexp MCP server's round 12 adversarial review: data_runs leave out unrecorded (allocated but not
    recorded, or sparse) extents, so summing their lengths to place a byte in the file came out low. data_map gives
    each run its place in the file, and runs_complete says the runs do not cover it."""
    import dataclasses

    real = udfhistory.history

    def history(fs, log):
        found = real(fs, log)
        for i, item in enumerate(found):
            if item.path == "/de/winter_storm.amr":     # one extent at 669696 (sector 327): a hole after 2 KiB
                (at, n), = item.version.runs
                runs = [(at, 2048), (None, 4096), (at + 6144, n - 6144)]
                found[i] = dataclasses.replace(item, version=dataclasses.replace(item.version, runs=runs),
                                               contents="not recorded")
        return found

    monkeypatch.setattr(udfhistory, "history", history)
    storm = next(r for r in _rows(capsys, str(disc)) if r["path"] == "/de/winter_storm.amr")
    assert storm["data_runs"] == "669696+2048;675840+14541824"          # as before: recorded runs only
    assert storm["data_map"] == "0@669696+2048;6144@675840+14541824" and storm["runs_complete"] is False
    assert storm["sha256"] is None
    monkeypatch.setattr(udfhistory, "history", real)
    storm = next(r for r in _rows(capsys, str(disc)) if r["path"] == "/de/winter_storm.amr")
    assert storm["data_map"] == "0@669696+14547968" and storm["runs_complete"] is True


def test_a_file_udf_history_recovers_is_an_entry_by_its_file_entry(env, disc, capsysbinary, server):
    """The cdexp MCP server's eval round 7, for UDF: udf-history's files existed only as rows, so read_file and
    hash_files could not take them. `@at:ENTRY_OFFSET` is the (Extended) File Entry at that byte, decoded where it
    is, in cat, stat, cp and the API (on UDF, @N stays cdexp's own entry number)."""
    cli.main(["udf-history", "--format", "json", str(disc), "--no-hash"])
    rows = [json.loads(line) for line in capsysbinary.readouterr().out.decode().splitlines()]
    diary = next(r for r in rows if r["path"] == "/tr/diary_#1d.txt")
    at = diary["entry_offset"]
    assert at % 2048 == 0
    cli.main(["cat", str(disc), f"@at:{at}"])
    out, err = capsysbinary.readouterr()
    assert hashlib.sha256(out).hexdigest() == DIARY_SHA256 and b"udf-history names it by entry_offset" in err
    cli.main(["stat", str(disc), f"@at:{at}"])
    out, _ = capsysbinary.readouterr()
    assert f"(file entry at {at})".encode() in out
    folder = next(r for r in rows if r["path"] == "/de")
    cli.main(["stat", str(disc), f"@at:{folder['entry_offset']}"])
    assert b"dir" in capsysbinary.readouterr()[0]
    for bad, why in ((at + 1, "multiple of the volume's block size"), (at + 2048 * 4096, "outside|no File Entry"),
                     (0, "outside")):
        with pytest.raises(SystemExit, match=why):
            cli.main(["cat", str(disc), f"@at:{bad}"])
    server.json("POST", "/api/disks", {"name": "rm3", "url": str(disc)}, expect=201)
    job = server.json("POST", vol_url("rm3", "0", "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    entry = server.json("GET", vol_url("rm3", "0", "entry", path=f"@at:{at}"))
    assert entry["size"] == diary["size"] and entry["deleted"] and "entry_offset" in entry["carved"]
    response, raw = server.request("GET", vol_url("rm3", "0", "download", path=f"@at:{at}"))
    assert response.status == 200 and hashlib.sha256(raw).hexdigest() == DIARY_SHA256
    ticket = server.json("POST", vol_url("rm3", "0", "download-ticket"), {"path": f"@at:{at}"}, expect=201)["ticket"]
    raw = server.request("GET", vol_url("rm3", "0", "download", ticket=ticket), token=False)[1]
    assert hashlib.sha256(raw).hexdigest() == DIARY_SHA256
    by_path = server.request("GET", vol_url("rm3", "0", "download", path=f"/(file entry at {at})"))[1]
    assert hashlib.sha256(by_path).hexdigest() == DIARY_SHA256          # the path the entry was given, passed back
    server.json("GET", vol_url("rm3", "0", "entry", path=f"@at:{at + 1}"), expect=404)
    assert [e["name"] for e in server.json("GET", vol_url("rm3", "0", "ls", path=f"@at:{at}"))] == \
        [f"(file entry at {at})"]
    assert "at-ref" in server.json("GET", "/api/info")["features"]


def test_at_refs_are_refused_where_entries_are_not_found_by_their_byte(env, tmp_path):
    """@at:OFFSET names an entry by the byte it is recorded at: UDF's File Entries, FAT's and exFAT's directory
    entries. On ext, whose @N is an inode, it says so."""
    image = tmp_path / "ext4.img"
    fixturecopy.unpack(FIXTURES / "linux-ext4.img.gz", image)
    with pytest.raises(SystemExit, match="on UDF, FAT and exFAT; this volume is ext"):
        cli.main(["cat", str(image), "@at:4096"])


def test_the_files_found_are_read_with_progress(env, disc, capsys):
    """The MCP server's round r1110b, item 6: the job showed its scan's last line ("1 file entries") for minutes while
    the files found were typed and hashed. That second phase says how far it is, in the form the GUI job reads."""
    cli.main(["udf-history", "--format", "json", str(disc)])
    said = capsys.readouterr().err
    assert re.search(r"read 0 of \d+ file entries found \(phase 2 of 2\), 0 of \d+ bytes", said)
    # and the scan before it is phase 1 of 2, by partition (the MCP server's list, 2026-12-19, item 3)
    assert re.search(r"read \d+ of \d+ blocks of partition \d+ \(phase 1 of 2\): ", said)


def test_unread_bytes_counts_a_runs_bytes_in_sectors_the_image_could_not_read():
    """The MCP server's round r1113: a recovered file's row said runs_complete and gave a sha256 with nothing on
    sectors the image's acquisition could not read (zeros in the image)."""
    import types

    from cdexp import ops

    class Image:                    # sectors 100 to 103 and 200 not read, 2048 bytes each
        sector_size = 2048

        def unread_sectors(self, offset, length):
            bad = [(100, 4), (200, 1)]
            first, last = offset // 2048, (offset + length - 1) // 2048
            return [(s, c) for s, c in bad if s <= last and s + c > first]

    def session(image, contiguous=True, offset=0):
        return types.SimpleNamespace(disk=image, volume=types.SimpleNamespace(is_contiguous=contiguous, offset=offset))
    count = ops.unread_in_runs
    assert count(session(Image()), [(0, 2048 * 50)]) == 0
    assert count(session(Image()), [(2048 * 99, 2048 * 3)]) == 2048 * 2             # sectors 100 and 101 of the run
    assert count(session(Image()), [(2048 * 101 + 100, 500)]) == 500                # inside one unread sector
    assert count(session(Image()), [(0, 2048 * 300), (None, 4096)]) == 2048 * 5     # every one; a hole has none
    assert count(session(Image(), offset=2048 * 100), [(0, 2048 * 2)]) == 2048 * 2  # the volume's place on the disk
    assert count(session(object()), [(0, 4096)]) is None                            # an image with no such record
    assert count(session(Image(), contiguous=False), [(0, 4096)]) is None


def test_unread_bytes_on_a_real_image_format_with_a_page_not_read(tmp_path, monkeypatch, capsys):
    """End to end, where it had rested on a stand-in: the rm3 test image laid in an AFF file with one 1 MiB page
    left out (AFF's way of recording what an acquisition could not read; zeros when read). The recovered files
    whose runs lie in that page say how many of their bytes it took, and the API's unread route gives the range."""
    import gzip
    import json
    import struct

    from cdexp import aff, cli
    from test_aff import _quad, _segment

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    media = gzip.decompress((Path(__file__).parent / "fixtures" / "udf-history-rm3.img.gz").read_bytes())
    page, lost = 1 << 20, 95                    # page 95: bytes 99,614,720 to 100,663,296
    with open(tmp_path / "rm3.aff", "wb") as out:
        out.write(aff.MAGIC + _segment("pagesize", arg=page) + _segment("imagesize", _quad(len(media)), 2))
        for number in range(-(-len(media) // page)):
            if number != lost:
                out.write(_segment(f"page{number}", media[number * page:(number + 1) * page]))
    cli.main(["udf-history", str(tmp_path / "rm3.aff"), "--format", "json"])
    said = capsys.readouterr()
    rows = {r["path"]: r for r in map(json.loads, said.out.splitlines())}
    took = {path.rsplit("/", 1)[-1]: row["unread_bytes"] for path, row in rows.items() if row["kind"] == "file"}
    lo, hi = lost * page, (lost + 1) * page

    def in_page(row):               # by the row's own data_runs: the bytes of them inside the page left out
        runs = [tuple(map(int, run.split("+"))) for run in (row["data_runs"] or "").split(";") if run]
        return sum(max(0, min(start + size, hi) - max(start, lo)) for start, size in runs)
    files = {path: row for path, row in rows.items() if row["kind"] == "file" and row["data_runs"]}
    assert all(row["unread_bytes"] == in_page(row) for row in files.values())
    # landscape.png ends 150,038 bytes into the page; #1d and #1p lie wholly in it; #2d begins in it
    assert took["landscape.png"] == 150038 and took["diary_#1d.txt"] == 121441 and took["diary_#1p.txt"] == 458267
    assert took["diary_#2d.txt"] == hi - 100347904 and took["diary_#3d.txt"] == 0
    some = sum(1 for row in files.values() if row["unread_bytes"])
    assert all(row["runs_complete"] for row in rows.values() if row["kind"] == "file")      # and yet
    assert f"{some} row(s) have some" in said.err and "zeros in the image, not the disc's bytes" in said.err
    whole = rows["/tr/diary_#1d.txt"]           # its hash is of the zeros the image has there
    import hashlib

    assert whole["sha256"] == hashlib.sha256(bytes(121441)).hexdigest()
    from cdexp import ops

    disk = cli.open_any(str(tmp_path / "rm3.aff"))
    assert ops.unread_ranges(disk, 0, disk.size) == [(lost * page, page)]
    assert ops.unread_ranges(disk, lost * page + 10, 100) == [(lost * page + 10, 100)]
    assert ops.unread_ranges(disk, 0, lost * page) == []


def test_the_reading_line_gives_the_bytes_there_are_to_read(env, disc, capsys):
    """Asked by the cdexp MCP server (2026-11-12): with a total, a client can estimate the read phase."""
    cli.main(["udf-history", str(disc), "--format", "json"])
    said = capsys.readouterr()
    rows = [json.loads(line) for line in said.out.splitlines()]
    total = sum(r["size"] for r in rows if r["kind"] == "file" and r["sha256"])
    lines = re.findall(r"read (\d+) of (\d+) file entries found \(phase 2 of 2\), (\d+) of (\d+) bytes", said.err)
    assert lines and all(int(of) == total for _, _, _, of in lines) and total > 0
    assert int(lines[-1][2]) <= total


def test_every_version_of_an_entry_has_its_time(disc, capsys):
    """The MCP server's eval round r1205: a row gave one version's times, and `versions` only a count. version_times
    lists every File Entry found for it, with its offset and modified time, the row's own marked; on the Data Leakage
    CD, /de's three: two at 20:54:42 and the one the row describes at 20:58:06."""
    rows = _rows(capsys, str(disc))
    for row in rows:
        if row["versions"] > 1:
            said = row["version_times"].split(" | ")
            assert len(said) == row["versions"] and sum(s.endswith("(this row)") for s in said) == 1
            assert f"@{row['entry_offset']}:" in next(s for s in said if s.endswith("(this row)"))
        else:
            assert row["version_times"] is None
    de = next(r for r in rows if r["path"] == "/de")
    assert [s.split("modified ")[1][:19] for s in de["version_times"].split(" | ")] == [
        "2015-03-24T20:54:42", "2015-03-24T20:54:42", "2015-03-24T20:58:06"]


def test_an_unrecorded_extent_reads_as_zeros_and_the_rest_follows():
    """The engineering review's D-511 (2026-12-15): chunks() returned at the first extent with no recorded data, so
    a recovered version stopped there. It reads as zeros, as UDF does, and the extents after it follow."""
    import io
    import types

    from cdexp import udfhistory

    fs = types.SimpleNamespace(fh=io.BytesIO(b"A" * 8 + b"B" * 8))
    version = udfhistory.Version(offset=0, unique_id=1, is_dir=False, size=20, times={},
                                 runs=[(0, 8), (None, 4), (8, 8)], embedded=None)
    assert udfhistory.read(fs, version) == b"A" * 8 + bytes(4) + b"B" * 8


def test_a_folder_says_when_it_left_the_tree(env, disc, capsys):
    """The MCP server's round r1218: no deletion time per UDF folder. Each row gives the modified time of its parent's
    latest version still naming it (last_named) and of the next, the first that does not (removed): rm#3's five
    folders were renamed (still named) and then deleted in one later root version."""
    rows = {r["path"]: r for r in _rows(capsys, str(disc), "--no-hash")}
    folders = [rows[p] for p in ("/de", "/pd", "/prog", "/prop", "/tr")]
    assert {f["removed"] for f in folders} == {"2015-03-24T20:58:06.162908928Z (@107495424)"}
    assert {f["last_named"] for f in folders} == {"2015-03-24T20:57:03.029597952Z (@107450368)"}
    assert all(f["last_named"] < f["removed"] for f in folders)
    assert all(r["removed"] for r in rows.values() if r["kind"] == "file")
    # the rename is not a removal: the last version naming /de names it "de", its old name already deleted; the next
    # marks both deleted
    from cdexp import udf, udfhistory

    with open(disc, "rb") as fh:
        de = next(f for f in udfhistory.history(udf.UdfFS(fh)) if f.path == "/de")
    assert [(n, c, d) for n, c, d, _ in de.last_named.names if n in ("de", "design")] == \
        [("design", None, True), ("de", 16, False)]
    assert [(n, c, d) for n, c, d, _ in de.removed_by.names if n in ("de", "design")] == \
        [("design", None, True), ("de", None, True)]


def test_a_deleted_identifier_that_kept_its_address_is_the_removal():
    """Not every writer clears a deleted identifier's address (Windows does, rm#3): one that keeps it still names the
    child, deleted, and that version is the removal, not the last naming it."""
    from cdexp.udfhistory import Version, removal

    def folder(offset, names):
        return Version(offset, 5, True, 0, {"mtime": None}, [], None, names)

    first = folder(100, [("a", 7, False, True)])
    renamed = folder(200, [("a", 7, True, True), ("b", 7, False, True)])
    gone = folder(300, [("a", 7, True, True), ("b", 7, True, True)])       # deleted, its address kept
    assert removal(7, {7: [(5, "a"), (5, "b")]}, {5: [first, renamed, gone]}) == (renamed, gone)
    assert removal(7, {7: [(5, "b")]}, {5: [first, renamed]}) == (renamed, None)      # still named: not removed
    assert removal(8, {}, {5: [first]}) == (None, None)


def test_the_removal_is_said_in_plain_words_with_its_last_name():
    """The MCP server's round r1220: `last_named` and `removed` gave two timestamps and offsets, read only with the column
    notes. `removal` says it plainly: under which name the folder last listed the entry, and when it was removed."""
    import types

    from cdexp import ops
    from cdexp.udfhistory import Version

    def folder(offset, names, mtime):
        return Version(offset, 5, True, 0, {"mtime": mtime}, [], None, names)

    last = folder(200, [("old.txt", 7, True, False), ("report.doc", 7, False, False)], None)
    gone = folder(300, [("report.doc", 7, True, False)], None)
    said = ops._udf_removal(types.SimpleNamespace(unique_id=7, last_named=last, removed_by=gone))
    assert said["removal"] == ("removed from its folder when the folder was written at a time not recorded; the version "
                               "before, written at a time not recorded, still listed it as 'report.doc'")
    said = ops._udf_removal(types.SimpleNamespace(unique_id=7, last_named=last, removed_by=None))
    assert said["removal"].startswith("last listed as 'report.doc' by its folder's version written at")
    assert said["last_named"] == "not recorded (@200)"           # not "- (@200)": _time_full's dash, said in words
    said = ops._udf_removal(types.SimpleNamespace(unique_id=7, last_named=None, removed_by=None))
    assert said["removal"] is None and said["last_named"] is None


def test_a_file_that_went_with_its_folder_says_so(env, disc, capsys):
    """The MCP server's round r1224 (a repeat): a deleted folder's files said only that no later version of their
    folder was found, though the folder's own removal is on the disc."""
    rows = _rows(capsys, str(disc), "--no-hash")
    files = [r for r in rows if r["kind"] == "file"]
    assert len(files) == 17
    for r in files:
        folder = "/" + r["path"].split("/")[1]
        assert r["removed"] == f"with its folder {folder}: 2015-03-24T20:58:06.162908928Z (@107495424)"
        assert r["removal"].startswith(f"went with its folder {folder}, removed when the folder above that was written "
                                       f"at 2015-03-24T20:58:06.162908928Z (inferred: ")
        assert r["last_named"].split()[0] <= "2015-03-24T20:58:06.162908928Z"     # /tr's: the same moment


def test_only_a_removed_folder_takes_its_files_with_it():
    from cdexp.udfhistory import Version, folder_removal

    def folder(uid, offset, names, mtime=None):
        return Version(offset, uid, True, 0, {"mtime": mtime}, [], None, [(n, c, False, c < 9) for n, c in names])

    # the root (0) named folder 5, which named folder 6, which named file 9; the root's next version drops 5
    named = {5: [(0, "a")], 6: [(5, "b")], 9: [(6, "f")]}
    gone = folder(0, 400, [], 40)
    by_id = {0: [folder(0, 100, [("a", 5)], 10), gone], 5: [folder(5, 200, [("b", 6)], 20)],
             6: [folder(6, 300, [("f", 9)], 30)]}
    assert folder_removal(9, named, by_id, {0}) == (5, gone)              # the nearest above with a removal found
    assert folder_removal(9, named, by_id, {0, 6}) is None                # its folder is in the tree: it did not go
    assert folder_removal(9, named, {**by_id, 0: by_id[0][:1]}, {0}) is None                    # no removal found
    gone.times["mtime"] = 25                                              # before the file was last named, at 30
    assert folder_removal(9, named, by_id, {0}) is None
    assert folder_removal(9, {9: [(6, "f")], 6: [(9, "loop")]}, by_id, {0}) is None             # names in a ring


def test_a_row_says_when_the_entry_was_renamed(env, disc, capsys):
    """The MCP server's evaluation of stable-20261224d: `last_named` says when the old name was last seen, not when the new
    one came."""
    rows = {r["path"]: r for r in _rows(capsys, str(disc), "--no-hash")}
    de = rows["/de"]
    change, = json.loads(de["renamed_json"])
    assert (change["from"], change["to"], change["order_uncertain"]) == (["design"], ["de"], False)
    assert change["before_offset"] < change["offset"] <= 107450368 and change["before_written"] <= change["written"]
    assert de["renamed"].startswith(f"'design' became 'de' when the folder was written at {change['written']} (@{change['offset']})")
    assert all(bool(r["renamed"]) == bool(r["renamed_json"]) for r in rows.values())


def test_only_a_name_in_place_of_another_is_a_rename():
    import types

    from cdexp.analyses.recovery import MAX_UDF_VERSIONS_SAID, _udf_renames
    from cdexp.udfhistory import Version, live_names, renames

    def folder(offset, names, mtime=None):
        return Version(offset, 5, True, 0, {"mtime": mtime}, [], None, [(n, 7, gone, False) for n, gone in names])

    a, linked, b = folder(1, [("a", False)], 20), folder(2, [("a", False), ("b", False)]), folder(3, [("b", False)])
    away, c = folder(4, [("b", True)]), folder(5, [("b", True), ("c", False)], 10)
    assert renames(7, live_names([a, linked, b])) == []             # a second name, then the first taken away
    assert renames(7, live_names([a, away, c])) == [(["a"], ["c"], a, c)]       # the last version that named it is the bound
    assert renames(8, live_names([a, c])) == []
    said = _udf_renames(types.SimpleNamespace(renames=renames(7, live_names([a, c]))))
    assert "which name came first is not certain" in said["renamed"] and json.loads(said["renamed_json"])[0]["order_uncertain"]
    many = [folder(i, [(str(i), False)]) for i in range(MAX_UDF_VERSIONS_SAID + 3)]
    said = _udf_renames(types.SimpleNamespace(renames=renames(7, live_names(many))))
    assert said["renamed"].endswith("| and 2 more") and len(json.loads(said["renamed_json"])) == MAX_UDF_VERSIONS_SAID
    assert _udf_renames(types.SimpleNamespace(renames=[])) == {"renamed": None, "renamed_json": None}
