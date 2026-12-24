"""Which file's data is at a byte offset (cdexp/owner.py; cdexp owner and the owner analysis)."""

import argparse
import contextlib
import json
import sqlite3
import threading
import types
from pathlib import Path

import pytest

from cdexp import cli, files, owner, proclock
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"


def _image(tmp_path, name):
    path = tmp_path / name.replace(".gz", "")
    fixturecopy.unpack(FIXTURES / name, path)
    return path


def _rows(capsys, *args) -> list:
    cli.main(["owner", "--format", "json", *map(str, args)])
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


def _session(image):
    return cli.Session(argparse.Namespace(disk=str(image), volume="auto"))


def test_exfat_files_fragments_and_the_rest(env, tmp_path, capsys):
    image = _image(tmp_path, "exfat.img.gz")
    session = _session(image)
    _, runs, unit = files.open_entry(session.volume, session.index.lookup("/frag-a.bin"))
    second = runs[1][0] * unit + 5                    # the second fragment: the file's second run
    stale = session.volume.fs.cluster_offset(624) + 10   # a deleted file's cluster a live file has now
    session.close()
    rows = _rows(capsys, image, second, "0x100", stale)
    assert rows[0]["path"] == "/frag-a.bin" and rows[0]["offset_in_file"] == runs[0][1] * unit + 5
    assert rows[1]["path"] is None and rows[1]["note"].startswith("before the cluster heap")
    both = {r["path"]: r for r in rows[2:]}
    assert set(both) == {"/extended.bin", "/staging/stale.bin"}
    assert both["/staging/stale.bin"]["deleted"] and both["/staging/stale.bin"]["claimed"]
    assert not both["/extended.bin"]["deleted"] and "now in the live file's runs" in both["/extended.bin"]["note"]


def test_cluster_numbers(env, tmp_path, capsys, fat_image):
    """--cluster takes FAT and exFAT cluster numbers, as fat-orphans and exfat-deleted give them (MCP round 11: the
    agent read exFAT's cluster heap offset from the boot sector by hand to turn them into offsets)."""
    image = _image(tmp_path, "exfat.img.gz")
    session = _session(image)
    entry = session.volume.fs.entry_at(session.index.lookup("/frag-a.bin")["ref"])
    first, heap, unit = entry.first_cluster, session.volume.fs.heap, session.volume.fs.cluster_size
    session.close()
    rows = _rows(capsys, image, "--cluster", first, 2)
    assert (rows[0]["path"], rows[0]["cluster"], rows[0]["offset_in_file"]) == ("/frag-a.bin", first, 0)
    assert rows[0]["offset"] == heap + (first - 2) * unit
    assert rows[-1]["cluster"] == 2 and rows[-1]["offset"] == heap
    assert _rows(capsys, image, 4096)[0]["cluster"] is None             # an offset: no cluster number
    with pytest.raises(SystemExit, match="outside the data area"):
        cli.main(["owner", str(image), "--cluster", "1"])
    with pytest.raises(SystemExit, match="not both"):
        cli.main(["owner", str(image), "--cluster", "--disk-offset", "5"])
    at = fat_image.read_bytes().index(b"hello from fat\n")
    session = _session(fat_image)
    fs, start = session.volume.fs, session.volume.offset
    session.close()
    from cdexp import fatdeleted

    cluster = 2 + (at - start - fatdeleted.cluster_offset(fs, 2)) // fs.cluster_size
    rows = _rows(capsys, fat_image, "--cluster", cluster)
    assert rows[0]["path"] == "/Windows/System32/hello.txt" and rows[0]["cluster"] == cluster


def test_cluster_numbers_need_fat_or_exfat(env, tmp_path):
    image = _image(tmp_path, "ntfs-meta.img.gz")
    with pytest.raises(SystemExit, match="for FAT and exFAT"):
        cli.main(["owner", str(image), "--cluster", "5"])


def test_every_byte_named_is_that_files_byte(env, tmp_path, capsys):
    image = _image(tmp_path, "ntfs-meta.img.gz")
    session = _session(image)
    entry = session.index.lookup("/slack.bin")
    fh, runs, unit = files.open_entry(session.volume, entry)
    probe = runs[0][0] * unit + 1000
    fh.seek(1000)
    expected = fh.read(1)
    mft = files.open_entry(session.volume, session.index.lookup("/$MFT"))[1][0][0] * unit
    record = session.index.lookup("/ea.txt")["ref"]
    session.close()
    rows = _rows(capsys, image, probe, mft + record * 1024 + 10)
    assert rows[0]["path"] == "/slack.bin" and rows[0]["offset_in_file"] == 1000
    assert image.read_bytes()[probe:probe + 1] == expected         # the volume starts the image here
    assert rows[1]["path"] == "/$MFT" and rows[1]["mft_record"] == record and rows[1]["mft_record_is"] == "/ea.txt"


def test_disk_offsets_and_the_table_is_kept(env, fat_image, capsys):
    session = _session(fat_image)
    start, size = session.volume.offset, session.volume.size
    table = owner.table_path(session.index)
    session.close()
    assert start > 0
    at = fat_image.read_bytes().index(b"hello from fat\n")     # found in the disk's bytes, not through cdexp
    rows = _rows(capsys, fat_image, "--disk-offset", at + 3)
    assert rows[0]["path"] == "/Windows/System32/hello.txt" and rows[0]["offset_in_file"] == 3
    assert rows[0]["disk_offset"] == start + rows[0]["offset"]
    built = table.stat().st_mtime_ns
    assert _rows(capsys, fat_image, 0)[0]["note"].startswith("before the data area")
    assert table.stat().st_mtime_ns == built                          # read again, not built again
    with pytest.raises(SystemExit, match="outside volume"):
        cli.main(["owner", str(fat_image), "--disk-offset", "0"])
    with pytest.raises(SystemExit, match="past the end"):
        cli.main(["owner", str(fat_image), str(size)])
    with pytest.raises(SystemExit, match="must be a number"):
        cli.main(["owner", str(fat_image), "12x"])


def test_gui_analysis(server, tmp_path):
    image = _image(tmp_path, "exfat.img.gz")
    server.json("POST", "/api/disks", {"name": "x", "url": str(image)}, expect=201)
    job = server.json("POST", vol_url("x", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    server.json("POST", vol_url("x", "0", "analysis/owner"), {"offsets": []}, expect=400)
    job = server.json("POST", vol_url("x", "0", "analysis/owner"), {"offsets": ["0x100", 20000000]}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    page = server.json("GET", f"/api/jobs/{job['id']}/result?limit=10")
    assert [r["offset"] for r in page["rows"]] == [256, 20000000] and "free" in page["rows"][1]["note"]
    assert "owner" in server.json("GET", "/api/info")["features"]
    job = server.json("POST", vol_url("x", "0", "analysis/owner"), {"offsets": [2], "cluster": True}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    row, = server.json("GET", f"/api/jobs/{job['id']}/result?limit=10")["rows"]
    assert row["cluster"] == 2 and row["offset"] > 256
    assert "owner-cluster" in server.json("GET", "/api/info")["features"]


def test_ntfs_directory_index_and_streams(env, tmp_path, capsys):
    import sqlite3

    image = _image(tmp_path, "ntfs-meta.img.gz")
    session = _session(image)
    table = owner.build(session.volume, session.index)
    session.close()
    # closing: sqlite's own `with` commits and leaves the connection open
    with contextlib.closing(sqlite3.connect(table)) as db:
        starts = dict(db.execute("SELECT stream, start FROM extents WHERE stream != ''"))
    rows = _rows(capsys, image, starts["$I30"] + 8, starts["$SDS"])
    assert rows[0]["stream"] == "$I30" and rows[0]["offset_in_file"] == 8
    assert rows[1]["path"] == "/$Secure" and rows[1]["stream"] == "$SDS" and rows[1]["offset_in_file"] == 0


def _udf_windows(tmp_path):
    import lzma

    path = tmp_path / "udf201.vhd"
    with lzma.open(FIXTURES / "udf-streams-win11-201.vhd.xz") as src:
        path.write_bytes(src.read())
    return path


def test_udf_contents_streams_file_entries_and_the_rest(env, tmp_path, capsys):
    from cdexp.udf import TAG_EFE, _tag

    image = _udf_windows(tmp_path)             # Windows 11's UDF 2.01, 512-byte blocks: runs not on 2 KiB units
    session = _session(image)
    fs, start = session.volume.fs, session.volume.offset
    fs.entries()
    random = next(e for e in fs.entries() if e.path == "/random.bin")
    probe = random.runs[-1][0] + 7
    fh = files.open_entry(session.volume, session.index.lookup("/random.bin"))[0]
    fh.seek(sum(n for _, n in random.runs[:-1]) + 7)
    expected = fh.read(1)
    big = next(s for s in random.streams if s.name == "big")
    nested = next(e for e in fs.entries() if e.path == "/sub/nested.txt")
    session.close()
    disk = image.read_bytes()
    assert disk[start + probe:start + probe + 1] == expected
    assert _tag(disk[start + nested.fe_offset:start + nested.fe_offset + 16]) == TAG_EFE
    rows = _rows(capsys, image, probe, big.runs[0][0] + 100, nested.fe_offset + 3, nested.structures[0][1],
                 big.fe_offset, 0, (288 + 32) * 512, 600 * 512, 256 * 512)
    assert (rows[0]["path"], rows[0]["stream"]) == ("/random.bin", None)
    assert rows[0]["offset_in_file"] == sum(n for _, n in random.runs[:-1]) + 7
    assert (rows[1]["path"], rows[1]["stream"], rows[1]["offset_in_file"]) == ("/random.bin", "big", 100)
    assert (rows[2]["path"], rows[2]["stream"], rows[2]["offset_in_file"]) == ("/sub/nested.txt", "(file entry)", 3)
    assert (rows[3]["path"], rows[3]["stream"]) == ("/sub/nested.txt", "(stream directory)")
    assert (rows[4]["path"], rows[4]["stream"]) == ("/random.bin", "big (file entry)")
    assert [r["path"] for r in rows[5:]] == [None] * 4
    assert rows[5]["note"].startswith("the system area")
    assert rows[6]["note"] == "a partition's space bitmap"          # its partition's block 32, as its header says
    assert rows[7]["note"].endswith("free (the space bitmap)")
    assert rows[8]["note"] == "the anchor volume descriptor pointer"


def test_udf_write_once_and_the_system_stream_directory(env, tmp_path, capsys):
    image = _image(tmp_path, "udf-history-rm3.img.gz")    # rm#3: a write-once disc with a VAT, no space bitmap
    session = _session(image)
    vat_sector = session.volume.fs.vat_sector
    session.close()
    rows = _rows(capsys, image, 300 * 2048, vat_sector * 2048, 16 * 2048)
    assert "write-once partition keeps no space bitmap" in rows[0]["note"] and "udf-history" in rows[0]["note"]
    assert rows[1]["note"] == "the Virtual Allocation Table's file entry"
    assert rows[2]["note"] == "the volume recognition sequence"
    plain = _image(tmp_path, "optical-udf.img.gz")
    rows = _rows(capsys, plain, 258 * 2048, 259 * 2048)
    assert [r["note"] for r in rows] == ["the file set descriptor", "the file set's system stream directory"]


def test_check_image_placement_says_what_it_did_not_check(env, fat_image):
    """On FAT a range no indexed file covers may still hold a file of an orphaned directory: the placement says those
    were not checked, so "nothing here" is not read as "nothing anywhere" (MCP round 11)."""
    from cdexp import ops

    session = _session(fat_image)
    try:
        assert ops.files_in_range(session.volume, session.index, 0, 512) == (
            "no indexed file's data (files in orphaned directories, which fat-orphans finds, were not checked)")
    finally:
        session.close()


def test_stat_names_exfat_clusters_and_who_holds_them_now(env, tmp_path, capsys):
    """stat on a live exFAT entry gives its first cluster and how its clusters are found (MCP round 8); on a deleted
    entry whose clusters are in use again, the live file that holds them now (rounds 5, 6 and 8)."""
    image = _image(tmp_path, "exfat.img.gz")
    session = _session(image)
    fs = session.volume.fs
    frag = fs.entry_at(session.index.lookup("/frag-a.bin")["ref"])
    session.close()

    def fields(path):
        cli.main(["stat", str(image), path])
        return {line[:15].strip(): line[15:].strip() for line in capsys.readouterr().out.splitlines()}
    live = fields("/frag-a.bin")
    assert live["first cluster"] == f"{frag.first_cluster} (volume byte {fs.cluster_offset(frag.first_cluster)})"
    assert live["cluster chain"] == "the FAT's chain" and not frag.contiguous      # fragmented: it needs the FAT
    assert fields("/extended.bin")["cluster chain"].startswith("contiguous (NoFatChain")
    stale = fields("/staging/stale.bin")
    assert stale["contents"] == "clusters in use again" and stale["held now by"] == "/extended.bin"


def test_stat_flags_an_ntfs_time_before_ntfs(env, tmp_path, capsys):
    """A time before Windows NT 3.1 (1993) on NTFS was cleared or forged, never written by Windows (MCP round 12: an
    fn_ctime of 1601-01-01T12:31:37Z on usb-0716's guest). Set in the index here, as stat reads it."""
    image = _image(tmp_path, "ntfs-meta.img.gz")
    session = _session(image)
    old = str(-11_644_428_503 * 10 ** 9)          # 1601-01-01T12:31:37Z, kept as text past 64 bits as the index does
    session.index.db.execute("UPDATE entries SET fn_ctime = ? WHERE path = '/slack.bin'", (old,))
    session.index.db.commit()
    session.close()
    cli.main(["stat", str(image), "/slack.bin"])
    lines = {line[:21].strip(): line for line in capsys.readouterr().out.splitlines()}
    assert "! before NTFS existed (Windows NT 3.1, 1993)" in lines["$FILE_NAME changed"]
    assert "before NTFS existed" not in lines["created"]


def test_doc_meta_names_who_holds_a_deleted_documents_clusters_now(env, tmp_path, capsys):
    """The cdexp MCP server's round 25: doc-meta said a deleted document's clusters were in use again without saying
    by what, which stat already could."""
    import json

    image = _image(tmp_path, "exfat.img.gz")
    cli.main(["doc-meta", str(image), "/staging/stale.bin", "--format", "json"])
    (row,) = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.startswith("{")]
    assert row["deleted"] and "its clusters held now by /extended.bin" in row["note"]


def test_an_offset_the_acquisition_could_not_read_is_said_to_be(env, tmp_path, capsys, monkeypatch):
    """The cdexp MCP server's round 33: an offset in a range the disk image says was not read (EWF's error2, AFF's
    missing pages, AFF4's UnreadableData) says so, whether or not a file's data is there."""
    image = _image(tmp_path, "exfat.img.gz")
    session = _session(image)
    _, runs, unit = files.open_entry(session.volume, session.index.lookup("/frag-a.bin"))
    inside = runs[0][0] * unit + 7
    kind = type(session.disk)
    session.close()
    bad = inside // 512
    monkeypatch.setattr(kind, "unread_sectors", lambda self, offset, length: [(bad, 4)]
                        if offset < (bad + 4) * 512 and offset + length > bad * 512 else [], raising=False)
    rows = _rows(capsys, image, inside, "0x100")
    assert rows[0]["path"] == "/frag-a.bin"
    assert rows[0]["note"].startswith(f"in a range not read (read error): the acquisition could not read disk sectors "
                                      f"{bad} to {bad + 3}")
    assert not (rows[1]["note"] or "").startswith("in a range not read")


def test_aff4_names_its_unreadable_ranges(tmp_path):
    """make-aff4.py lays aff4:UnreadableData over disk bytes 800000 to 802999: sectors 1562 to 1568."""
    import tarfile

    from cdexp import aff4

    with tarfile.open(FIXTURES / "aff4-sets.tar.gz") as tar:
        tar.extract("zlib.aff4", tmp_path, filter="data")
    disk = aff4.Aff4Disk(open(tmp_path / "zlib.aff4", "rb"), "zlib.aff4")
    assert disk.unread_sectors(800000 + 100, 1) == [(1562, 1)]
    assert disk.unread_sectors(799000, 5000) == [(1562, 7)]
    assert disk.unread_sectors(0, 4096) == [] and disk.unread_sectors(600000, 100) == []    # data, a symbolic 61
    disk.close()


def test_a_read_of_a_deleted_file_whose_clusters_are_in_use_again_names_who_holds_them(env, server, tmp_path, capsys):
    """The cdexp MCP server's round 12: hash_files (the download route) on a deleted exFAT entry whose clusters are
    in use again said only that they were, not by what; stat and doc-meta already could. cat says it too."""
    image = _image(tmp_path, "exfat.img.gz")
    with pytest.raises(SystemExit) as exc:
        cli.main(["cat", str(image), "/staging/stale.bin"])
    assert "in use again" in str(exc.value) and "its clusters are held now by /extended.bin" in str(exc.value)
    server.json("POST", "/api/disks", {"name": "x", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/x")["volumes"][0]["label"]
    job = server.json("POST", vol_url("x", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    ticket = server.json("POST", vol_url("x", label, "download-ticket"), {"path": "/staging/stale.bin"},
                         expect=201)["ticket"]
    response, raw = server.request("GET", vol_url("x", label, "download", ticket=ticket), token=False)
    assert response.status == 502 and "its clusters are held now by /extended.bin" in json.loads(raw)["error"]
    # a live file's read is not touched
    ticket = server.json("POST", vol_url("x", label, "download-ticket"), {"path": "/extended.bin"},
                         expect=201)["ticket"]
    assert server.request("GET", vol_url("x", label, "download", ticket=ticket), token=False)[0].status == 200


def test_a_build_that_fails_closes_and_removes_its_partial_table(tmp_path, monkeypatch):
    """The engineering review's D-601 (2026-12-15): owner.build had no try/finally around its table, so a failure
    left the .partial file open (locked, on Windows) and in place. It is closed and removed; the error still comes
    out. And an index has entries_ref, so an @N lookup is not a scan of every row."""
    import sqlite3
    import types

    from cdexp.index import Index

    index = Index(tmp_path / "volume.db")
    index._reset()
    index._insert([("/", None, "", "dir", 0, 5, 0), ("/a.txt", "/", "a.txt", "file", 10, 64, 0)])
    index._finish({})
    plan = index.db.execute("EXPLAIN QUERY PLAN SELECT * FROM entries WHERE ref = 64").fetchall()
    assert any("entries_ref" in " ".join(map(str, tuple(step))) for step in plan), [tuple(s) for s in plan]
    monkeypatch.setattr(owner, "table_path", lambda idx: tmp_path / "owner.db")
    opened = []
    connect = sqlite3.connect
    monkeypatch.setattr(owner.sqlite3, "connect", lambda *a, **k: opened.append(connect(*a, **k)) or opened[-1])

    def broken(volume, row, seen=None):
        raise KeyboardInterrupt
    monkeypatch.setattr(owner, "_other_runs", broken)
    with pytest.raises(KeyboardInterrupt):
        owner.build(types.SimpleNamespace(fs_type="ext"), index)
    assert not [p.name for p in tmp_path.iterdir() if ".partial" in p.name]
    with pytest.raises(sqlite3.ProgrammingError):          # closed
        opened[-1].execute("SELECT 1")


def test_a_long_clause_many_notes_share_is_said_once(env, tmp_path, capsys):
    """The MCP server's round r1218: 16 offsets on rm#3 gave 16 near-identical notes. A long clause in at least three
    rows' notes is said once in the result's notes as [N]; each row keeps its own block number and the rest."""
    from cdexp.ops import shared_clauses

    image = _image(tmp_path, "udf-history-rm3.img.gz")
    cli.main(["owner", "--format", "json", str(image), *map(str, (300 * 2048, 301 * 2048, 302 * 2048, 16 * 2048))])
    out = capsys.readouterr()
    rows, err = [json.loads(line) for line in out.out.splitlines()], out.err
    # whole in the first row that has it, with its number; said in words as the same in the rows after (r1224, r1225)
    assert rows[0]["note"].startswith(f"block {300 - 288} of partition 8192: a write-once partition keeps no space")
    assert rows[0]["note"].split("; ")[0].endswith("]") or "[1]" in rows[0]["note"]
    for row, block in zip(rows[1:], (301 - 288, 302 - 288)):
        assert row["note"].startswith(f"block {block} of partition 8192: (same as [") and "space bitmap …)" not in \
            row["note"].split("(same as")[0]
        assert "[2: " not in row["note"] and "a write-once partition keeps no space" in row["note"]
    assert rows[3]["note"] == "the volume recognition sequence"           # a note of its own stays whole
    assert "in 3 rows' notes: a write-once partition keeps no space bitmap" in err
    # nothing is lost: putting the legend back gives each note it had
    notes = ["at 1: a long explanation that many rows repeat word for word; own part one",
             "at 2: a long explanation that many rows repeat word for word; own part two",
             "at 3: a long explanation that many rows repeat word for word", None, "short; short"]
    out, legend = shared_clauses(notes)
    # the first note keeps the clause whole, so it reads on its own; the later ones say what they are the same as
    assert out[:3] == ["at 1: a long explanation that many rows repeat word for word [1]; own part one",
                       "at 2: (same as [1] above: a long explanation that many rows …); own part two",
                       "at 3: (same as [1] above: a long explanation that many rows …)"]
    assert out[3:] == [None, "short; short"]
    assert legend == [("a long explanation that many rows repeat word for word", 3)]
    two, none = shared_clauses(notes[:2])
    assert two == notes[:2] and none == []                 # in two rows only: left as it was


def test_a_holder_of_the_same_name_and_size_is_said_to_be_this_file_moved(monkeypatch):
    """The MCP server's round r1220 (the USB case): /NGDC_blank.doc's old entry read "in use again (it belongs to another
    file now)", held by /NGDC things/NGDC_blank.doc: the same file, moved. A live holder of the same name and size over
    the entry's first cluster is said to be likely this file moved; the Recycle Bin's $R name with the same size and
    extension likewise; another file is named alone."""
    import types

    sizes = {"/NGDC things/NGDC_blank.doc": 59904, "/$RECYCLE.BIN/$R8FAFWF.doc": 59904, "/other.doc": 59904,
             "/NGDC things/NGDC_blank.doc.bak": 1}
    holders = []
    monkeypatch.setattr(owner, "cluster_start", lambda volume, cluster: 4096)
    monkeypatch.setattr(owner, "overlapping", lambda index, table, lo, hi: (holders, 0))
    session = types.SimpleNamespace(volume=types.SimpleNamespace(fs=types.SimpleNamespace(cluster_size=4096)),
                                    index=types.SimpleNamespace(lookup=lambda p: {"size": sizes[p]}))
    row = {"path": "/NGDC_blank.doc", "size": 59904}

    def held(path):
        holders[:] = [{"path": path, "deleted": False}]
        return cli._held_now(session, row, 393223, table="t")
    assert held("/NGDC things/NGDC_blank.doc").endswith("likely this file, moved there, as a move writes a new entry "
                                                        "and marks the old one deleted)")
    assert "moved to the Recycle Bin, which renames it $R" in held("/$RECYCLE.BIN/$R8FAFWF.doc")
    assert held("/other.doc") == "/other.doc"
    assert held("/NGDC things/NGDC_blank.doc.bak") == "/NGDC things/NGDC_blank.doc.bak"


def test_one_bad_offset_of_several_gets_its_own_row(env, fat_image, capsys):
    """The MCP server's round r1224: one offset past the end of the volume, among good ones, ended the whole run.
    Each offset is looked up on its own: the bad one's row says why, the rest are answered; only when none can be
    looked up does the run end (as before, test_disk_offsets_and_the_table_is_kept)."""
    session = _session(fat_image)
    size, start = session.volume.size, session.volume.offset
    session.close()
    at = fat_image.read_bytes().index(b"hello from fat\n") - start
    rows = _rows(capsys, fat_image, at, size, "12x")
    assert rows[0]["path"] == "/Windows/System32/hello.txt"              # the good one answered
    bad = [r for r in rows if (r["note"] or "").startswith("not looked up")]
    assert len(bad) == 2 and bad[0]["offset"] == size and "past the end" in bad[0]["note"]
    assert "must be a number" in bad[1]["note"] and bad[1]["offset"] is None
    disk = _rows(capsys, fat_image, "--disk-offset", start + at, 0)
    assert disk[-1]["disk_offset"] == 0 and "outside volume" in disk[-1]["note"]    # in its own column


@pytest.mark.parametrize("locks", [True, False])
def test_two_processes_that_build_one_table_both_answer_from_a_whole_one(tmp_path, monkeypatch, locks):
    """2026-12-22: both built it in one file. The second took the first's away, and both ended with an SQLite error
    ("attempt to write a readonly database", "disk I/O error"). The second now waits and uses the first's; where the
    file system has no locks, each builds its own."""
    path = tmp_path / "index.sqlite"
    with contextlib.closing(sqlite3.connect(path)) as made:
        made.execute("CREATE TABLE entries (ref INTEGER, path TEXT, kind TEXT, size INTEGER, deleted INTEGER)")
        made.execute("INSERT INTO entries VALUES (5, '/a', 'file', 4096, 0)")
        made.commit()
    if not locks:
        def none(fh, wait):
            raise OSError(45, "Operation not supported")

        monkeypatch.setattr(proclock, "hold", none)
    second_in, first_done, fills = threading.Event(), threading.Event(), []

    def runs(volume, row, seen):
        fills.append(threading.current_thread().name)
        if len(fills) == 1:
            other.start()
            second_in.wait(1 if locks else 30)          # with locks it never gets here: it waits for this build
        else:
            second_in.set()
            first_done.wait(30)
        return [("", [(10, 1)], 4096)]

    volume, answers = types.SimpleNamespace(fs_type="ext", fs=None), {}
    monkeypatch.setattr(owner, "_other_runs", runs)

    def ask(who):
        db = sqlite3.connect(path)
        db.row_factory = sqlite3.Row
        try:
            index = types.SimpleNamespace(path=str(path), db=db, meta=lambda: {})
            answers[who] = owner.lookup(volume, index, owner.build(volume, index), 40960)["owners"]
        finally:
            db.close()

    other = threading.Thread(target=ask, args=("second",))
    ask("first")
    first_done.set()
    other.join(30)
    assert [[o["path"] for o in answers.get(who, [])] for who in ("first", "second")] == [["/a"], ["/a"]]
    assert len(fills) == (1 if locks else 2)
    assert [p.name for p in tmp_path.iterdir() if ".partial" in p.name] == []


def test_a_byte_that_live_entries_share_says_so(env, tmp_path, capsys, monkeypatch):
    """Two live entries' extents over one byte (hard links, clones, cross-linked files) stood as two rows with no word
    that they share it."""
    from cdexp import owner

    def item(path, deleted=False):
        return {"path": path, "deleted": deleted}
    assert owner._shared_note([item("/a"), item("/a")]) is None
    assert owner._shared_note([item("/a"), item("/b", True)]) is None
    said = owner._shared_note([item("/a"), item("/b")])
    assert said.startswith("shared: this byte is in the data of more than one live entry (/a, /b)")
    monkeypatch.setattr(owner, "SHARED_NAMES", 2)
    assert "(/a, /b and at least 1 more)" in owner._shared_note([item("/a"), item("/b"), item("/c")])


def test_owner_says_that_cross_linked_files_share(env, tmp_path, capsys):
    """A FAT volume with a second root entry at a live file's cluster."""
    import argparse
    import shutil
    import struct
    import tarfile

    from cdexp import fatdeleted

    with tarfile.open(Path(__file__).parent / "fixtures" / "fat-deleted-windows.tar.xz") as tar:
        tar.extractall(tmp_path, filter="data")
    image = tmp_path / "winorph.vhd"
    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto"))
    fs, base = session.volume.fs, session.volume.offset
    row = session.index.db.execute("SELECT ref FROM entries WHERE kind = 'file' AND deleted = 0 AND size > 0 "
                                   "ORDER BY ref").fetchone()
    fs.fh.seek(row["ref"])
    entry = bytearray(fs.fh.read(32))
    start = fatdeleted.cluster_offset(fs, struct.unpack_from("<H", entry, 26)[0])
    root = (fs.bpb.BPB_RsvdSecCnt + fs.fat_size * fs.bpb.BPB_NumFATs) * fs.sector_size
    fs.fh.seek(root)
    slots = fs.fh.read(fs.bpb.BPB_RootEntCnt * 32)
    free = next(root + i for i in range(0, len(slots), 32) if slots[i] in (0, 0xE5))
    session.close()
    entry[:11] = b"TWIN    DAT"
    image = shutil.copy(image, tmp_path / "twin.vhd")           # a new path, so indexed anew
    with open(image, "r+b") as f:
        f.seek(base + free)
        f.write(entry)
    capsys.readouterr()
    cli.main(["owner", "--format", "json", str(image), str(start)])
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(rows) == 2 and "/TWIN.DAT" in {r["path"] for r in rows}
    assert all("shared: this byte is in the data of more than one live entry" in r["note"] for r in rows), rows


@pytest.mark.parametrize("name", ["exfat.img.gz", "ntfs-tricks.img.gz", "ext4-metabg.img.gz"])
def test_no_table_is_kept_from_a_source_that_stopped_answering(env, tmp_path, monkeypatch, name):
    """A cloud source that stops answering while the table is built: files whose places could not be read were left out,
    the table was saved as whole, and every later answer said that their bytes are no file's. Nothing is saved now, the
    error says so, a deleted file's holder is "not known", and the next build is whole."""
    from cdexp import blob

    image = _image(tmp_path, name)
    session = _session(image)
    try:
        whole = owner.build(session.volume, session.index)
        db = sqlite3.connect(whole)
        extents = db.execute("SELECT * FROM extents ORDER BY start, entry, file_offset").fetchall()
        db.close()
        whole.unlink()
    finally:
        session.close()
    session = _session(image)
    try:
        real = type(session.disk).read
        with monkeypatch.context() as patch:
            def read(self, n=-1):
                raise blob.RemoteError("HTTP 503 from the disk's source")
            patch.setattr(type(session.disk), "read", read)
            with pytest.raises(owner.NotBuilt, match="did not answer after .* run it again"):
                owner.build(session.volume, session.index)
            row = {"path": "/x", "size": 10}
            if session.volume.fs_type == "exfat":
                assert cli._held_now(session, row, 624) == cli.HOLDER_UNKNOWN
        assert type(session.disk).read is real
        assert not whole.exists() and owner.ready(session.index) is None
        assert not [p for p in whole.parent.iterdir() if ".partial" in p.name]
        db = sqlite3.connect(owner.build(session.volume, session.index))
        assert db.execute("SELECT * FROM extents ORDER BY start, entry, file_offset").fetchall() == extents and extents
        db.close()
    finally:
        session.close()


def test_a_damaged_record_still_costs_only_itself(env, tmp_path, monkeypatch):
    """A bad sector is no source that stopped answering: the table is built and kept, and the file counted as unknown."""
    import errno

    session = _session(_image(tmp_path, "exfat.img.gz"))
    try:
        real = owner._other_runs

        def runs(volume, row, seen):
            if row["path"] == "/frag-a.bin":
                raise OSError(errno.EIO, "Input/output error")
            return real(volume, row, seen)
        monkeypatch.setattr(owner, "_other_runs", runs)
        table = owner.build(session.volume, session.index)
        assert owner.ready(session.index) == table
        db = sqlite3.connect(table)
        assert int(dict(db.execute("SELECT key, value FROM meta"))["unknown"]) >= 1
        db.close()
    finally:
        session.close()
